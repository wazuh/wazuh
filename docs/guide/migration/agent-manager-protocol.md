# Agent-manager protocol migration from 4.x to 5.0

## What changed

The agent-manager protocol inherited from OSSEC — a proprietary format encrypted with Blowfish or
AES, carried over UDP or a persistent TCP connection on port `1514` — has been replaced by an
**HTTPS API on port 1517**. A 5.x agent enrolls, reports and receives work over that API
exclusively; it has no legacy code path at all.

The manager keeps serving 4.x agents on the old channel while `<remote><legacy>` is enabled. An
absent `<legacy>` block leaves it off, and the installer does not write one, so a freshly installed
manager serves only 5.x agents. To serve 4.x agents, install with `WAZUH_REMOTE_LEGACY_ENABLED=yes`, or add
`<legacy><enabled>yes</enabled></legacy>` inside `<remote>` afterwards on every manager node the 4.x agents reach (in a cluster
behind a load balancer, every node: see [Migrating a 4.x fleet](../../ref/modules/cluster/lb.md#9-migrating-a-4x-fleet)) and restart the manager, before you connect or upgrade them;
[retire the legacy channel](#retiring-the-legacy-channel) once none is left.

This guide covers the **channel**: which listeners exist, what moved where on the wire, and what an
operator has to change around the manager. For the `wazuh-manager.conf` edits themselves, see
[Manager configuration migration](manager-configuration-migration.md#remote-section). For the agent's
side of the configuration, see [Agent configuration](../../ref/modules/client/configuration.md).

### Why

The old design was hard to scale. A persistent connection pinned each agent to one node, so load
balancing meant balancing connections rather than requests, and every manager-to-agent feature had to
know which node "owned" an agent. Request-per-operation HTTPS removes that coupling: any node can
answer any request, and standard HTTP infrastructure — load balancers, TLS termination, proxies —
works without a custom protocol in the middle.

The consequence to plan for is that **the manager no longer tracks which node an agent is connected
to**. Anything that relied on that mapping is gone or reworked.

## Listeners and ports

| Port | Listener | 5.0 status |
| --- | --- | --- |
| `1517` | Remoted HTTPS agent API | **Default.** Always enabled. Serves 5.x agents, enrollment included. |
| `1514` | Remoted legacy AES TCP/UDP | Bound only when `<remote><legacy>` is present and enabled. Absent from the configuration it is off, and the installer writes no `<legacy>` block (`WAZUH_REMOTE_LEGACY_ENABLED=yes` at install time writes one with `<enabled>yes</enabled>`). Serves 4.x agents. |
| `1515` | `authd` TLS enrollment | Follows `<remote><legacy>` unless `<auth><legacy_enrollment>` sets it explicitly, so it is closed on an installed manager until the legacy channel is enabled. Only needed by 4.x agents. |

Open `1517/tcp` on the manager before migrating any agent. If your fleet is fully on 5.x, `1514` and
`1515` can both be closed — see [Retiring the legacy channel](#retiring-the-legacy-channel).

> Both listeners default to every IPv4 interface: `<remote><https><bind_addr>` and
> `<remote><legacy><local_ip>` are `0.0.0.0` unless set (`::` for `local_ip` when `<legacy><ipv6>` is
> `yes`), so a fresh manager accepts agents from other hosts out of the box. Set a specific address to restrict a listener -- see
> [Manager configuration migration](manager-configuration-migration.md#remote-section).

## Message mapping

Everything the legacy channel carried now maps onto a route. Routes are written here by their
logical path; on the wire every one is served under `<remote><https><global_prefix>`, `/wazuh-manager/`
by default (`POST /wazuh-manager/control`). Full contracts in
[HTTPS Agent API](../../ref/modules/remoted/https-events-api.md#endpoints).

| 4.x mechanism | 5.0 equivalent |
| --- | --- |
| `OSSEC A:'<name>'` enrollment on port 1515 | `POST /enroll` on 1517, which bridges to `authd` over its local socket |
| `#!-agent startup` control message | `POST /control` with `{"type":"startup"}` |
| `#!-` keep-alive carrying the agent's OS, version and `merged.mg` checksum (answered with `#!-agent ack`) | `POST /control` with `{"type":"notify"}` |
| `#!-agent shutdown` | `POST /control` with `{"type":"shutdown"}` |
| `#!-req` manager-to-agent requests | The `tasks` array in a `notify` response — the agent pulls work instead of the manager pushing it |
| Event messages (logs, SCA, rootcheck, ...) | `POST /stateless`, as an H/E batch |
| `5:` dbsync deltas | **Removed.** Not supported in 5.0. |
| `s:` incremental inventory sync | `POST /stateful` — whole sessions only; the manager no longer accepts incremental syncs |
| `merged.mg` pushed down the connection | `POST /download` with `{"resource_type":"config"}`, triggered by a `config_hash` change in a `notify` response |
| WPK package pushed for remote upgrade | `POST /download` with `{"resource_type":"wpk","resource_id":"<file>.wpk"}` |
| `u:upgrade_module:` upgrade acknowledgment | Still honored on the legacy channel, so remote upgrade of a 4.x agent keeps working (agents connected over TCP only, see [Remote agent upgrade](remote-agent-upgrade.md#5-confirm-the-agents-connect-over-tcp)) |
| Feed-update rescan driven by the manager | `POST /scan/vd`, requested by the agent when a `notify` response reports a newer `vd_feed_offset` |
| `GET /agents/{id}/stats/{component}` on the server API | `POST /stats`, reported by the agent when `<agent><stats_report>` enables it (off by default) and indexed into `wazuh-agent-stats` |
| `GET /agents/{id}/config/{component}/{configuration}` on the server API | `POST /config`, reported by the agent (`<agent><config_report>`) and indexed into `wazuh-agent-config` |

### Authentication

The pre-shared key in `client.keys` is still the credential, and **`client.keys` migrates as-is** —
the 64-hex secret `authd` has always generated is exactly the 32-byte key the new scheme needs, so no
re-enrollment is required for the key itself. What changed is how the key is used: instead of deriving a session cipher, each request carries a bearer token the agent signs
with it — a JWT of the closed profile `wazuh-agent+jwt` (HS256, 60-second lifetime, fresh `jti` per
request; see [HTTPS Agent API](../../ref/modules/remoted/https-events-api.md#authentication-jwt-bearer)):

```text
Authorization: Bearer <header>.<claims>.<signature>
protocol-version: 1
```

The key is never transmitted. A token is accepted while `now - iat <= 60 s + 30 s` of tolerated
skew and is never accepted more than 30 s before it was issued, so **the manager and its agents need
roughly synchronized clocks** — a skewed agent clock is a new failure mode with no 4.x equivalent. It
surfaces as `401 Invalid client authentication` (the agent corrects itself from the manager's `Date`
header once and retries). The token does not sign the method, path or body: TLS protects them, so a
proxy that rewrites the path yields a `404`, not a `401`.

The `ip` column of `client.keys` is enforced exactly as the legacy listener enforced it: `any`, a
single address, a CIDR or dotted mask, an IPv6 prefix. A leading `!` is read positively, not as a
negation, matching the legacy keystore — which is what lets a migrated `client.keys` authorize the
same agents it did in 4.x. The peer address is deliberately **not** part of the token, so NAT
between agent and manager does not invalidate it.

### Error semantics

Three differences worth knowing before reading logs:

- Every credential failure — unknown agent, key mismatch, address not allowed, bad signature, stale
  or malformed token — answers **`401`** with the same generic message. What the agent gets is a
  coarse **failure class** — `unknown_agent`, `stale_token`, `invalid_signature` or
  `invalid_request` — in the body's `code` and in the `WWW-Authenticate: Bearer` challenge, which
  tells it what to do (re-enroll, fix its clock, keep its credential, send one). The precise cause is
  deliberately not exposed; it is in the manager log and in the `remoted.auth.reject.*` metrics. See
  [Error responses](../../ref/modules/remoted/https-events-api.md#error-responses).
- Capacity is shed with **`503`**. The manager processes what it has capacity for instead of buffering into a fixed queue, which is why `<queue_size>` no longer applies to this channel.
- Rate limiting is a separate mechanism that answers **`429 Too Many Requests`** with a `Retry-After`. It applies only to `POST /enroll` and `GET /cacerts`; see [HTTPS Agent API](../../ref/modules/remoted/https-events-api.md) and [the `remote.https` rate options](../../ref/modules/remoted/configuration.md#rate-limits-of-the-unauthenticated-routes).

## What the legacy channel still carries

With `<remote><legacy>` enabled, a 4.x agent keeps working for events, keep-alives, centralized
configuration and remote upgrade. It does **not** get:

- **Active response.** There is no delivery path for agents below 5.0.0; a task targeting one is
  dropped.
- **Inventory synchronization.** `s:` messages are discarded — a 4.x agent's inventory is not synced
  to a 5.0 manager.
- **dbsync deltas.** `5:` messages are discarded.
- **Rootcheck signature and audit files.** The 5.0 `default` group carries only `agent.conf`, so
  `rootkit_files.txt`, `rootkit_trojans.txt` and the CIS and system audit files leave the agent's
  `etc/shared/` with its first 5.0 `merged.mg`. Rootcheck keeps running without them, and the agent
  only logs `WARNING: No rootcheck_files file`. To keep these checks until the agents are upgraded,
  copy the files from the 4.x `etc/shared/default/` into the 5.0 one; see
  [Migrating a Wazuh manager from 4.x to 5.0](manager-4x-to-5x.md#1-back-up-the-4x-manager).

Treat the legacy channel as a migration bridge for event collection and upgrade, not as feature
parity. See [Remote agent upgrade](remote-agent-upgrade.md) for the upgrade path itself.

## Options that changed

Three distinct categories, which are easy to conflate:

**Moved** — same meaning, new location. Leaving them directly under `<remote>` is a startup error;
there is no automatic migration.

| 4.x | 5.0 |
| --- | --- |
| `<remote><port>` | `<remote><legacy><port>` |
| `<remote><protocol>` | `<remote><legacy><protocol>` |
| `<remote><ipv6>` | `<remote><legacy><ipv6>` |
| `<remote><local_ip>` | `<remote><legacy><local_ip>` — default `0.0.0.0` (any IPv4 interface), as an unset 4.x `<local_ip>` behaved |
| `<remote><queue_size>` | `<remote><legacy><queue_size>` — legacy channel only; the HTTPS channel uses back-pressure instead |
| `<remote><rids_closing_time>` | `<remote><legacy><rids_closing_time>` |
| `<remote><connection_overtake_time>` | `<remote><legacy><connection_overtake_time>` |

**Removed** — rejected outright; the manager will not start.

| 4.x | Notes |
| --- | --- |
| `<remote><connection>` | All agent-manager communication uses the secure protocol |
| `<remote><allowed-ips>` | Use the `ip` column in `client.keys` |
| `<remote><denied-ips>` | Same |

**New** — the HTTPS listener's own block, `<remote><https>`: `port`, `bind_addr`, `global_prefix`,
`certificate`, `key`, `ca`, `ca_certificate`, `verification_mode`, `ciphers`, `groups`, `max_body_size`,
`dual_stack`, `enroll_rate_limit`, `cacerts_rate_limit`; and `<remote><legacy><enabled>` and
`<ca_delivery>` for the legacy channel. `<remote><agents>` is unchanged. See
[Remoted configuration](../../ref/modules/remoted/configuration.md#https-configuration).

On the agent side, a 4.x `ossec.conf` still starts a 5.x agent, so an in-place upgrade works: the
5.x agent reads its manager from `<agent><manager>`, and from a 4.x `<client>` block it still takes the
`<server><address>` and the whole `<enrollment>` block. Every other child of `<client>` is ignored
with a warning (`<option> inside the legacy <client> block is ignored: …`), and the `<enrollment>`
address, port and certificate options are ignored with a notice because enrollment now uses the same
target and TLS material as every other HTTPS request. No script rewrites the file for you; see
[Agent configuration](../../ref/modules/client/configuration.md).

## Certificates

The HTTPS listener requires a certificate and key, `/etc/wazuh-manager/certs/remoted.pem` and
`remoted-key.pem` by default. The installation issues that pair from the manager's CA unless you staged one, and
agents pin the CA it chains to (`certs/root-ca.pem`); a pair from your own PKI, for example one issued with the
same `wazuh-certs-tool` CA as the rest of the platform, is staged in `/etc/wazuh-manager/certs` instead (see
[Using certificates issued elsewhere](../../ref/getting-started/installation.md#using-certificates-issued-elsewhere)
and [Server pairs](../../ref/getting-started/credentials.md#server-pairs)). Starting is **fail-closed**: without
the pair `wazuh-manager-control start` refuses before any daemon runs (`MISSING /etc/wazuh-manager/certs/remoted.pem:
run --install to issue it, or stage the pair`, then `Unresolved credentials. Exiting`), and a pair the service user cannot read stops `wazuh-manager-remoted` at startup (`Cannot start
the HTTPS agent listener: …`) rather than letting it come up without the listener.

`wazuh-manager-authd` and `wazuh-manager-remoted` share that one pair: `<auth><ssl_manager_cert>` and
`<ssl_manager_key>` default to the same two files. A 4.x configuration that pointed them at its own pair (the 4.x
default was `etc/sslmanager.cert`/`etc/sslmanager.key`) should be repointed, or the overrides dropped so the
defaults apply. See [Manager configuration migration](manager-configuration-migration.md#auth-section).

Client-certificate validation is optional and configured with `<remote><https><verification_mode>`: `none`,
`certificate`, or `full` (which additionally requires the address the peer connects from to appear in its
certificate's SAN). The option has no schema default: left unset it resolves to `certificate` when
`<remote><https><ca>` is set (with a warning saying so) and to `none` otherwise. Any mode other than `none`
also makes remote upgrades to 5.x refuse unless forced; see
[`https.verification_mode`](../../ref/modules/remoted/configuration.md#httpsverification_mode).

## Behind a load balancer

HTTPS changes what a load balancer has to do. TLS 1.3 on the backend, aligned body-size and timeout
limits, no PROXY protocol, and the **path forwarded untouched** — remoted serves every route under
`global_prefix` (`/wazuh-manager/` by default), the token does not cover the path, and a rewritten
path is answered `404`. The worked configurations are in
[Remoted load balancers](../../ref/modules/remoted/load-balancers/README.md).

Because requests are independent, an agent's traffic may be spread across nodes, and that is the
intended behavior rather than something to pin down with session affinity. The one thing to keep
whole is a `POST /stateful` session: it is a single request by design, so a load balancer must not
split or retry it partially.

## Retiring the legacy channel

Once no 4.x agents remain on a manager that serves them (legacy enabled at install time or afterwards, or
upgraded from a 5.0 installation, whose installer enabled it):

1. Remove the `<remote><legacy>` block (or set `<enabled>no</enabled>`). The legacy listener, keystore,
   metadata cache, event queue and dispatcher threads are then never created.
2. Port `1515` closes with it: an unset `<auth><legacy_enrollment>` follows `<remote><legacy>`. If your
   configuration sets `<legacy_enrollment>yes</legacy_enrollment>` explicitly, remove it or set it to `no`.
3. Close `1514` and `1515` on the firewall.

Verify with `wazuh-manager-remoted`'s startup line in `/var/wazuh-manager/logs/wazuh-manager.log`:
it reads either `Started (pid: <pid>). Legacy listener disabled (remote.legacy.enabled is false).` or
`Started (pid: <pid>). Listening on port <port>/<protocol> (secure).`

## Verification

```bash
# The HTTPS listener answers its unauthenticated liveness probe under the default global_prefix
curl -k https://<manager>:1517/wazuh-manager/
# -> {"status":"ok","module":"remoted"}
```

For a signed request against any authenticated route, the module ships the same signing tools the
protocol reference uses — `send_stateless.py`, `send_control.py`, `send_enroll.py`,
`send_download.py`, `send_agent_json.py`, `send_scan_vd.py` under
`src/remoted/remoted_module/tools/`. See
[Testing](../../ref/modules/remoted/https-events-api.md#testing).

Per-endpoint outcomes, authentication rejections and back-pressure are exposed on the module's local
admin socket:

```bash
curl --unix-socket /var/wazuh-manager/queue/sockets/remote-admin-http.sock http://localhost/metrics
```

See [Metrics](../../ref/modules/remoted/metrics.md) for the catalog, and
[Diagnosing rejections and capacity problems](../../ref/modules/remoted/https-events-api.md#diagnosing-rejections-and-capacity-problems)
for reading them.

## References

- [HTTPS Agent API](../../ref/modules/remoted/https-events-api.md) — the protocol and all ten agent-facing routes
- [Remoted architecture](../../ref/modules/remoted/architecture.md) — how the two channels sit side by side
- [Remoted configuration](../../ref/modules/remoted/configuration.md) — every `<remote>` option and internal option
- [Manager configuration migration](manager-configuration-migration.md) — the `wazuh-manager.conf` edits
- [Remote agent upgrade](remote-agent-upgrade.md) — upgrading 4.x agents to 5.x
- [Authd](../../ref/modules/authd/README.md) — enrollment logic and the `remote_enrollment` / `legacy_enrollment` matrix
