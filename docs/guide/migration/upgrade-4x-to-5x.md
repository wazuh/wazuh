# Migration from Wazuh Agent 4.X to 5.0.0

This guide describes how to migrate Wazuh agents from 4.X to 5.0.0, including:

- Required upgrade path when the current agent is older than 4.14.X.
- Invalid and deprecated configuration elements in `ossec.conf`.
- Observed startup warnings and errors and their corresponding workarounds.
- Notes about `local_internal_options.conf` compatibility.

> [!IMPORTANT]
> This page covers **agents** only. A Wazuh **manager** cannot be upgraded in place from 4.x: `install.sh`, the
> DEB `preinst` and the RPM `%pre` all refuse a manager whose installed version is older than 5.x, and nothing
> is changed (the messages are in [Install the 5.0 manager](manager-4x-to-5x.md#2-install-the-50-manager)). A 5.0
> manager is always a fresh installation, to which the 4.x data and configuration are carried over by hand — see
> [Manager migration from 4.x to 5.0](manager-4x-to-5x.md).

## Upgrade path requirements

Wazuh Agent 5.0.0 cannot be installed directly on agents running versions earlier than 4.14.0.

Required path:

1. Upgrade `4.X` -> `4.14.X`
2. Upgrade `4.14.X` -> `5.0.0`

If you attempt a direct `4.13.X` -> `5.0.0` package upgrade, installation is blocked by pre-install validation:

On the Dashboard:

![Screenshot](../../images/upgrade-4x-to-5x/direct-upgrade-dashboard.png)

On a Windows Agent:

![Screenshot](../../images/upgrade-4x-to-5x/direct-upgrade-windows.png)

On a Linux terminal, from the DEB `preinst` or the RPM `%pre`:

```console
═════════════════════════════════════════════════════════════════
  UPGRADE BLOCKED: Incompatible version detected
═════════════════════════════════════════════════════════════════

Current version: v4.13.1
Target version:  5.0.0

Upgrade to Wazuh 5.0.0 is only supported from version 4.14.0 or later.

Required action:
  1. Upgrade to version 4.14.0 or later first
  2. Then upgrade to 5.0.0

For more information, visit:
  https://documentation.wazuh.com/current/upgrade-guide/
═════════════════════════════════════════════════════════════════
```

On a macOS terminal the message is less intuitive:

```console
sh-3.2# installer -pkg /Users/vagrant/Downloads/wazuh-agent-5.0.0-beta2.arm64.pkg -target /
installer: Package name is wazuh-agent-5.0.0-beta2.arm64
installer: Upgrading at base path /
installer: The upgrade failed. (The Installer encountered an error that caused the installation to fail. Contact the software manufacturer for assistance. An error occurred while running scripts from the package “wazuh-agent-5.0.0-beta2.arm64.pkg”.)
```

## Recommended migration workflow

1. Upgrade the agent to the latest available `4.14.X` package.
2. Validate the agent starts without new errors on `4.14.X`.
3. Upgrade from `4.14.X` to `5.0.0`.
4. Review `ossec.log` and fix any invalid/deprecated configuration elements listed below.
5. Restart the agent and verify healthy connectivity and module startup.

## Configuration migration (`ossec.conf`)

The following changes were identified during agent startup validation after upgrading to 5.0.0.

| 4.X configuration element | 5.0 status | Agent log message (observed) | Required action |
|---|---|---|---|
| `<client>...</client>` | Renamed | `WARNING: <config-profile> inside the legacy <client> block is ignored. Configure it under <agent>.` | Rename the block to `<agent>` and its inner `<server>` to `<manager>`. Only `<server>`'s `<address>` or `<endpoint>` and the `<enrollment>` sub-block are read out of a `<client>` block; every other option in it (`<config-profile>`, `<notify_time>`, `<crypto_method>`) stops taking effect until the block is renamed, and each one is named in a startup warning. |
| `<client><server><address>` | Read as fallback | `INFO: <agent><manager><endpoint> is not configured. Using <client><server><address> 'MANAGER_IP' with the default port 1517 and the default endpoint prefix 'wazuh-manager'. Replace the <client><server> block with a single <endpoint>MANAGER_IP:1517/wazuh-manager</endpoint>` | None, to keep connecting: the port defaults to `1517` and the request path to the manager's default prefix. Move it to `<agent><manager><endpoint>` for the supported end state — the message quotes the exact line to write. |
| Several `<client><server>` blocks (4.x failover) | Last one used | `WARNING: The legacy <client> block names more than one manager, and only one is supported. Using 'MANAGER_IP_2:1517/wazuh-manager', ignoring 'MANAGER_IP_1'.` | Keep one `<server>`: a load balancer in front of the manager nodes, or the node the agent must use. 5.0 connects to a single manager: the last `<endpoint>`, else the last `<address>`, of the first `<client>` block that has a `<server>`. An `<agent><manager>` anywhere in the file wins over every `<client>`, which then logs `WARNING: <server> inside the legacy <client> block is ignored: the manager is already set to 'MANAGER_IP:1517/wazuh-manager'. Ignoring 'MANAGER_IP_1'.` |
| `<client><enrollment>...</enrollment>` | Read | — | None, if the groups it names exist on the manager the agent enrolls against — see the note below. The enrollment identity — `<agent_name>`, `<groups>`, `<agent_address>`, `<authorization_pass_path>` — is read out of the legacy block, so an upgraded agent that has to re-enroll presents the same identity instead of registering again under its hostname with no group. Move it under `<agent>` when renaming the block. |
| `<client><server><port>1514</port></server></client>` | Changed default | — | The agent talks HTTPS to the manager on `1517`. Under `<agent><manager>` the port is part of `<endpoint>` (`MANAGER_IP:1517/wazuh-manager`, `1517` when omitted); inside a legacy `<client>` block the port is not read at all. |
| `<client><server><protocol>...</protocol></server></client>` | Ignored | — | Remove `<protocol>`. TCP is used. Inside a legacy `<client><server>` block only the address or endpoint is read, and the other options are dropped without a message; the `INFO: Ignoring the 'protocol' option. Switching to TCP.` line comes from `<protocol>` under `<agent>`. |
| `<client><crypto_method>...</crypto_method></client>` | Ignored | `WARNING: <crypto_method> inside the legacy <client> block is ignored: only <server> and <enrollment> are read from it.` | Remove `<crypto_method>`. AES is used. Under `<agent>` the same option reports `INFO: Ignoring the 'crypto_method' option. Switching to AES.` instead. |
| `<client_buffer>...</client_buffer>` (top level, a sibling of `<client>`) | Moved | `INFO: 'client_buffer' is no longer used and will be ignored. Event batching is configured under <agent><batch>.` | Remove `<client_buffer>`; configure batching under `<agent><batch>` if the defaults do not suit you. Nested inside `<client>` instead, it is reported by that block's own message: `WARNING: <client_buffer> inside the legacy <client> block is ignored: only <server> and <enrollment> are read from it.` |
| `<labels>...</labels>` (top level, in `ossec.conf` or pushed through `agent.conf`) | Removed | `WARNING: (1223): 'labels' is no longer supported and will be ignored. Agent labels were removed in 5.0.0.` | Remove the block from the agent's `ossec.conf` and from every group's `agent.conf`. There is no 5.0 replacement for agent labels: `agent.labels.*` no longer reaches events, so rules, dashboards or integrations that used a label need another key, such as group membership (`wazuh.agent.groups`). [`<label>`](../../ref/modules/logcollector/configuration.md#label) under `<localfile>` is a different feature: it only adds fields to the events of a `json` log file. A `<labels>` wrapper inside a `<localfile>` is not this case: it is rejected with `(1230)`. |
| `<syscheck><scan_on_start>...</scan_on_start></syscheck>` | Deprecated | `INFO: The <scan_on_start> option is deprecated and no longer has any effect.` | None required; remove it when convenient. A scan always runs on start. The 4.x default configuration sets it, so an upgraded agent reports it. |
| `<syscheck>` `<alert_new_files>`, `<auto_ignore>`, `<database>`, `<prefilter_cmd>`, `<allow_remote_prefilter_cmd>`, `<remove_old_diff>` | Deprecated | `WARNING: The <prefilter_cmd> option is deprecated and no longer has any effect.` (one line per option) | None required; remove them when convenient. |
| `<syscheck><restart_audit>...</restart_audit></syscheck>` (top level) | Deprecated, still applied | `INFO: The <restart_audit> tag is deprecated, please use <whodata><restart_audit> instead.` | Move it under `<syscheck><whodata>`. A `<whodata><restart_audit>` takes precedence when both are set. |
| `<sca>` `<day>`, `<wday>`, `<time>` | Deprecated | `WARNING: The <day> option is deprecated and no longer has any effect.` (one line per option) | Remove them. SCA scans on its `<interval>` only. |
| `<sca><interval>` with a `w` or `M` suffix (for example `1w`) | Rejected | `ERROR: Invalid interval at module 'sca'` | Rewrite it with an accepted suffix: `s`, `m`, `h` or `d`, or a bare number of seconds (`1w` is `7d`). In `ossec.conf` the error stops `wazuh-modulesd`, so `wazuh-control start` fails with `wazuh-modulesd: Configuration error. Exiting`. |
| `<client><ip_update_interval>...</ip_update_interval></client>` | Ignored | `WARNING: <ip_update_interval> inside the legacy <client> block is ignored: only <server> and <enrollment> are read from it.` | Remove it. Under `<agent>` the option is deprecated and logs `WARNING: The <ip_update_interval> option is deprecated and no longer has any effect.` |
| `<syscheck><synchronization>` `<max_eps>`, `<max_interval>` | Deprecated | `INFO: The <max_eps> option is deprecated and no longer has any effect.` (one line per option) | None required; remove them when convenient. The 4.x default configuration sets them, so an upgraded agent reports them. |
| `<syscheck><synchronization>` `<response_timeout>`, `<queue_size>`, `<registry_enabled>`, `<thread_pool>` | Deprecated | `WARNING: The <queue_size> option is deprecated and no longer has any effect.` (one line per option) | None required; remove them when convenient. |
| `<wodle name="syscollector"><synchronization><max_eps>` | Deprecated | `INFO: The <max_eps> option is deprecated and no longer has any effect.` | None required; remove it when convenient. The 4.x default configuration sets it, so an upgraded agent reports it. |
| `<rootcheck><check_files>...</check_files></rootcheck>` | Removed | `INFO: Rootcheck option 'check_files' is no longer supported. Use the FIM module instead.` | Remove from `rootcheck`; use FIM (`syscheck`) controls. |
| `<rootcheck><check_trojans>...</check_trojans></rootcheck>` | Removed | `INFO: Rootcheck option 'check_trojans' is no longer supported. Use the FIM module instead.` | Remove from `rootcheck`; use FIM (`syscheck`) controls. |
| `<rootcheck><rootkit_files>...</rootkit_files></rootcheck>` | Removed | `INFO: Rootcheck option 'rootkit_files' is no longer supported.` | Remove from `rootcheck`. |
| `<wodle name="cis-cat">...</wodle>` | Removed in 5.0 | `INFO: The 'cis-cat' module is deprecated. Use the SCA module instead.` | Migrate to SCA, then remove the `cis-cat` wodle block. See [Migrating from CIS-CAT and OpenSCAP to SCA](ciscat-openscap-to-sca.md). |
| `<wodle name="osquery">...</wodle>` | Removed in 5.0 | `INFO: The 'osquery' module is deprecated. Use the Syscollector module instead.` | Migrate to IT Hygiene, then remove the `osquery` wodle block. See [Migrating from OSquery to IT Hygiene](osquery-to-it-hygiene.md). |
| `<sca><skip_nfs>...</skip_nfs></sca>` | Deprecated | `INFO: The <skip_nfs> option is deprecated and no longer has any effect.` | Remove `<skip_nfs>` from `sca`. The 4.x default configuration sets it, so an upgraded agent reports it. See [SCA policies from 4.x to 5.x](sca-policies-4x-to-5x.md). |
| `<client><enrollment><auto_method>...</auto_method></enrollment></client>` | Ignored | `INFO: <auto_method> under <enrollment> is no longer used: enrollment always negotiates TLS 1.3. Ignoring.` | None required. The option was removed entirely and is accepted-but-ignored so an upgraded file still starts; remove it when convenient. See [TLS 1.3 enrollment enforcement](#tls-13-enrollment-enforcement-wazuh-manager-authd) below. |
| `<enrollment>`'s `<manager_address>`, `<port>`, `<interface_index>`, `<ssl_cipher>`, `<server_ca_path>`, `<agent_certificate_path>`, `<agent_key_path>` | Ignored | `INFO: <ssl_cipher> under <enrollment> is no longer used: enrollment reuses <agent><manager>/<agent><ssl>. Ignoring.` (one line per option, naming it) | None required; remove them when convenient. A 5.0 agent enrolls against the same `<agent><manager><endpoint>` and with the same `<agent><ssl>` material as every other request. |

### Additional observed parser side-effects

The 4.x options listed above are only reported, so an upgraded `ossec.conf` starts as it is. Any other
element `<syscheck>` or `<rootcheck>` does not know is a configuration error, as it is in the other agent
sections, and so is an invalid value in most of their options (some, such as `<max_eps>` or the `<diff>`
size limits, only log a warning and keep their default). `wazuh-syscheckd -t` then fails and
`wazuh-control start` stops with `wazuh-syscheckd: Configuration error. Exiting`, after logging the cause:

```console
wazuh-syscheckd: ERROR: (1230): Invalid element in the configuration: '<element>'.
wazuh-syscheckd: ERROR: (1202): Configuration error at 'etc/ossec.conf'.
```

Fix or remove the element the first line names. The Windows agent has no `-t` check: it logs the cause
and runs without the affected module, FIM for a `<syscheck>` error and rootcheck for a `<rootcheck>` one,
until it is fixed.

## `ossec.conf` quick before/after examples

### Agent connection block

Before (4.X style):

```xml
<client>
	<server>
		<address>MANAGER_IP</address>
		<port>1514</port>
		<protocol>tcp</protocol>
	</server>
	<crypto_method>aes</crypto_method>
</client>
```

After (5.0 compatible):

```xml
<agent>
	<manager>
		<endpoint>MANAGER_IP:1517</endpoint>
	</manager>
</agent>
```

`<client>` is renamed to `<agent>` in 5.0 and its inner `<server>` to `<manager>`: one block under two names, never both. Options for an agent that is already on 5.0 with the old block:

- **Leave it.** The agent reads `<client><server><address>` and uses port `1517`. It connects, and logs which value it inherited. The `<enrollment>` sub-block is read too, so the agent keeps the name, groups and password path it enrolls with. Nothing else in the block is read: options such as `<config-profile>` stop having an effect, and each one is named in a startup warning.
- **Rename it** to `<agent><manager>`, which is what a fresh 5.0 install ships. Every option in the block is read again. Renaming only the root tag is not enough: `<agent><server>` is rejected.

Recommended: rename it. The fallback exists so a remote upgrade cannot strand an agent, not as a configuration to keep.

#### The groups in the block must exist on the manager

An upgraded agent asks for the groups its `<enrollment>` block names. The manager refuses an enrollment that names a group it does not have, and it refuses the whole request: one unknown group in the list is enough, and the groups that do exist are not applied either. The agent then retries indefinitely without registering, reporting the refusal with the groups it asked for when it starts and once an hour while it lasts:

```console
INFO: Enrolling as 'agent-01'. Groups: web,db,cache.
ERROR: Enrollment rejected by the manager: a group in <enrollment><groups> ('web,db,cache') does not exist on the manager, or its name is not valid there (Invalid Group(s) Name(s)). Create the group on the manager, or fix <groups> in this agent's configuration.
```

with the manager naming the first one it could not find:

```console
wazuh-manager-authd: WARNING: Invalid group: web
```

4.X validates groups the same way, so this is not a change in what a manager accepts. It matters when an agent is upgraded *and* pointed at a different manager than the one it was installed against: a rebuilt manager, a migration, or a group since deleted.

Create the groups on the target manager before upgrading, with `/var/wazuh-manager/bin/agent_groups -a -g <group>`, or remove `<groups>` from the block to let the agent fall back to `default`. An agent that asks for no groups is always accepted.

### Removed modules

The `cis-cat` and `osquery` modules are removed in 5.0, but their capabilities are provided by other components. Migrate the functionality **before** removing the blocks:

- `cis-cat` -> SCA. See [Migrating from CIS-CAT and OpenSCAP to SCA](ciscat-openscap-to-sca.md).
- `osquery` -> IT Hygiene. See [Migrating from OSquery to IT Hygiene](osquery-to-it-hygiene.md).

Once the functionality is migrated, remove the blocks from `ossec.conf`:

```xml
<wodle name="cis-cat">...</wodle>
<wodle name="osquery">...</wodle>
```

### Rootcheck and syscheck cleanup

Remove unsupported elements:

```xml
<syscheck>
	<!-- remove scan_on_start -->
</syscheck>

<rootcheck>
	<!-- remove check_files -->
	<!-- remove check_trojans -->
	<!-- remove rootkit_files -->
</rootcheck>

<sca>
	<!-- remove skip_nfs -->
</sca>
```

## `local_internal_options.conf` migration notes

`local_internal_options.conf` overrides values defined in the default `internal_options.conf`. Comparing the agent default internal options between `4.14.X` and `5.0.0`, no agent-side option keys were renamed. These agent-side keys were removed because nothing in 5.0 reads them, so a copy left in `local_internal_options.conf` has no effect:

- `agent.min_eps`
- `agent.recv_timeout`
- `sca.request_db_interval`

All agent component namespaces remain valid in 5.0:

`agent`, `agent_info` (new in 5.0), `execd`, `logcollector`, `monitord`, `rootcheck`, `sca`, `syscheck`, `wazuh`, `wazuh_command`, `wazuh_modules`, `windows`.

Every other key the 4.x file carried belongs to a **manager-side** component (for example `analysisd.*`, `remoted.*`, `wazuh_db.*`, `vulnerability-detection.*`, and `monitord.*` other than the six rotation keys below); the 5.0 agent file no longer lists them. They never took effect on an agent, so they do not require any migration action on agent hosts.

`monitord.*` is **not** in that set. Those six rotation keys are read by the agent for its own log management and are unchanged in 5.0 — keep them. (On the *manager* they were renamed; see the manager configuration migration guide.)

The agent does not validate `local_internal_options.conf` against a schema. Keys that no module reads are silently ignored: they do not block startup and do not emit warning or error messages. Consequently, there are **no `local_internal_options.conf` entries that prevent a 5.0.0 agent from starting**, and no specific log messages are expected for this file during the upgrade.

Recommended handling:

1. Keep `local_internal_options.conf` as-is during the package upgrade.
2. Optionally, remove any manager-only keys that may have been copied into the agent file (for example `analysisd.*`, `remoted.*`, `wazuh_db.*`); they have no effect on the agent and are kept only for tidiness.

## Connectivity and interoperability checks

After upgrading and cleaning configuration, verify:

1. Agent successfully connects to the manager over HTTPS on port `1517`.
2. Agent and manager versions are both compatible with 5.0 communication protocol.
3. The agent holds a trust anchor at `/var/ossec/etc/certs/root-ca.pem` and verifies the manager. A remote upgrade delivers one — see [Trust anchor delivery to legacy agents](remote-agent-upgrade.md#trust-anchor-delivery-to-legacy-agents). A local Linux package upgrade (`.deb` or `.rpm`) installs one only when `WAZUH_ENROLLMENT_TOKEN` is set; otherwise stop the agent (`systemctl stop wazuh-agent`) and run `wazuh-agent-auth --token-file <file> --certs-only`, which refuses while `wazuh-agentd` is running, then start it again. On Linux, a `(4126)` in `ossec.log` means one was delivered but never installed, usually because the `openssl` command is missing — see [When the CA cannot be validated on the agent](remote-agent-upgrade.md#when-the-ca-cannot-be-validated-on-the-agent).

Port `1515` is the legacy enrollment listener, used only by 4.x agents, and `1514` is the legacy session listener that 4.x agents (and the remote upgrade of a 4.x agent) use. A 5.0 manager opens `1514` only when `<remote><legacy>` is present and enabled (the installer writes it with `<enabled>yes</enabled>` unless `WAZUH_REMOTE_LEGACY_ENABLED=no`), and `1515` follows it unless `<auth><legacy_enrollment>` is set explicitly. An upgraded agent never uses either: it keeps the identity it already has and does not enroll again, and a 5.0 agent registering for the first time does so over `POST /enroll` on `1517`, with an enrollment token.

The following are the messages of an agent still running **4.x** (not yet upgraded, or whose upgrade aborted) that cannot reach those legacy listeners, for example because the 5.0 manager runs with `<remote><legacy><enabled>no</enabled>`. A 5.0 agent does not log them (`(4101)` names the agent's own version, `v4.14.0` here):

```console
ERROR: (1208): Unable to connect to enrollment service at '[MANAGER_IP]:1515'
WARNING: (4101): Waiting for server reply (not started). Tried: 'MANAGER_IP'. Ensure that the manager version is 'v4.14.0' or higher.
ERROR: (1216): Unable to connect to '[MANAGER_IP]:1514/tcp': 'Transport endpoint is not connected'.
```

Workaround checklist:

- Confirm manager is up and reachable from the agent host.
- Confirm the manager is a 5.0 installation (see [Manager migration from 4.x to 5.0](manager-4x-to-5x.md)).
- Confirm firewall/network rules allow `1517/tcp` (agent to manager). `1514/tcp` and `1515/tcp` are needed only while agents still on 4.x connect, enroll or are remotely upgraded.
- Confirm the agent points to the correct manager address. A carried-over 4.X file spells it `<client><server><address>`, which is read as a fallback; the 5.0 spelling is `<agent><manager><endpoint>`.
- Confirm the URL prefix matches the manager's `remote.https.global_prefix`. A mismatch answers every request `404`, never `401`, and is the single most commonly missed cause here.
- Confirm the trust anchor arrived. If verification is the problem, the agent names which check failed — see the message table in [Agent Not Connecting](../../ref/modules/client/README.md#agent-not-connecting).

## Package upgrade on the host

Installing the 5.0.0 package over a 4.14.X agent keeps `client.keys`, `ossec.conf` and `local_internal_options.conf`, by different means per package format. On Debian-based hosts the preinst copies the three files to `/var/ossec/packages_files/agent_config_files/`, and the postinst writes the 5.0 template as `ossec.conf.new` and then restores your copies over the package's. On RPM hosts nothing is staged: `client.keys` and `local_internal_options.conf` are `%config(noreplace)` and `ossec.conf` is `%ghost`, so rpm leaves yours in place and reports any file it did replace as `.rpmsave`/`.rpmnew`. Either way the agent restarts with its 4.X identity and configuration, reads the manager address from the legacy `<client>` block and connects over HTTPS on `1517` with the same id and key; no enrollment happens.

Two things to plan for when the upgrade is not run by hand on a terminal:

- On a Debian-based host where `/etc/init.d/wazuh-agent` was edited locally, `dpkg -i` stops at a conffile prompt for it (`Configuration file '/etc/init.d/wazuh-agent' ... Package distributor has shipped an updated version`), and without a terminal it waits forever. The 4.14 package deletes that script on systemd hosts and leaves it as shipped elsewhere, so an untouched agent is not asked. In automation, run it as `dpkg -i --force-confold wazuh-agent_5.0.0-*.deb` (or the equivalent apt option) anyway: the local file is kept and the upgrade proceeds.
- Between unpack and postinst, `/var/ossec/etc/ossec.conf` and `client.keys` on disk are the package placeholders (a template with `MANAGER_IP`, an empty key file). An agent restarted in that window logs `ERROR: (4112): Invalid server address found: 'MANAGER_IP'` and `ERROR: (1215): Invalid agent configuration (see the error above). Exiting.` Do not restart the agent until the package manager has finished; if it did finish and the files are still the placeholders, the postinst did not run: complete it with `dpkg --configure wazuh-agent` and the backups under `packages_files/agent_config_files/` are restored. Passing a conffile flag there changes nothing, since those prompts belong to the unpack step, not to configure.

A package upgrade supplies no CA and checks nothing: the manager pushes its `root-ca.pem` only on the remote-upgrade path (see [Trust anchor delivery](remote-agent-upgrade.md#trust-anchor-delivery-to-legacy-agents)), and the pre-install gate described under [Certificate trust check](#certificate-trust-check) belongs to the WPK installer, which does not run here.

The consequence is quiet rather than loud. A 4.X `ossec.conf` carries no `<ssl>` block, so the upgraded agent lands on the last row of the resolution table: with no anchor on disk it resolves to `none`, connects, and verifies nothing, logging `TLS verification is DISABLED (verification_mode=none).` It does not refuse to start and it does not fail to connect, so a fleet upgraded this way is working and unverified unless you look. Later remote upgrades do not fix it: they proceed, but the manager delivers its CA only to agents still on 4.X, so the agent stays unverified until it gets an anchor (see [Remote upgrade of an agent with no trust anchor](../../ref/upgrade.md#remote-upgrade-of-an-agent-with-no-trust-anchor)). Before the upgrade, give the agent the manager's CA, or set `<certificate_authorities>` explicitly; the same agent then comes up verifying with `full`. On a Linux `.deb` or `.rpm` upgrade you can set `WAZUH_ENROLLMENT_TOKEN` instead: the agent fetches the CA, checks it against the token's pin, and installs it with the ownership and marker it expects. That upgrade also rewrites the manager address in `ossec.conf` to the token's, replacing every `<server>` block with that one address (so a multi-server failover list is lost), and it does not apply the token at all when a `<server>` block does not open and close on lines of its own, outside any comment. The Windows and macOS packages ignore `WAZUH_ENROLLMENT_TOKEN` on an upgrade, without a warning. Otherwise, place the manager's `/etc/wazuh-manager/certs/root-ca.pem` by hand. No agent package creates `etc/certs` (`certs\` on Windows), so the steps below create it.

On Linux and macOS, run this from the directory that holds `root-ca.pem`, one that no other user can write to such as your home directory (not `/tmp`), and set `i=/Library/Ossec` on macOS. It leaves `etc/certs` at `01770 root:wazuh` and the anchor at `0640 wazuh:wazuh`, the layout the agent uses itself (see the [client module reference](../../ref/modules/client/README.md)):

```bash
sudo sh -c '
i=/var/ossec   # /Library/Ossec on macOS
ca="$PWD/root-ca.pem"
[ -f "$ca" ] && [ ! -L "$ca" ] || { echo "$ca is missing or is a link; run this from the directory that holds the CA" >&2; exit 1; }
grep -q "BEGIN CERTIFICATE" "$ca" && ! grep -q "PRIVATE KEY" "$ca" || { echo "$ca is not a PEM certificate, or it holds a private key" >&2; exit 1; }
r=$(cd -P "$i/etc" && pwd -P) || exit 1
[ -e "$r/certs" ] || [ -L "$r/certs" ] || mkdir -m 700 "$r/certs" || exit 1
cd -P "$r/certs" 2>/dev/null && [ "$(pwd -P)" = "$r/certs" ] || { echo "$r/certs is a link or not a directory; the CA was not installed" >&2; exit 1; }
trap "" HUP INT QUIT TERM
chown 0:wazuh . && chmod 700 . || exit 1
t=
if [ -d root-ca.pem ] && [ ! -L root-ca.pem ]; then echo "$r/certs/root-ca.pem is a directory; the CA was not installed" >&2; rc=1
elif t=$(mktemp ./.root-ca.XXXXXX) && cat "$ca" > "$t" && grep -q "BEGIN CERTIFICATE" "$t" && ! grep -q "PRIVATE KEY" "$t" && chown wazuh:wazuh "$t" && chmod 640 "$t" && { [ ! -L root-ca.pem ] || rm -f root-ca.pem; } && mv -f "$t" root-ca.pem; then rc=0
else [ -z "$t" ] || rm -f "$t"; echo "the CA was not installed" >&2; rc=1; fi
chmod 1770 . || { echo "could not reopen $r/certs to the wazuh group" >&2; rc=1; }
exit $rc
'
```

`etc/` is writable by the `wazuh` group, so the command does not run `install -d` or `chown` on that path, which would follow a link planted there. It checks the source `root-ca.pem` first, refusing one that holds no PEM certificate or holds a private key, creates `certs` only when nothing is there, and works from inside the directory once it has checked that it is the real one. It closes the directory to everyone but root while it works, writes the anchor to a new file that `mktemp` creates under a random name, so nothing left in the directory beforehand can stand in for it, and moves it over `root-ca.pem` (a link found there is not treated as an anchor and is removed first), then opens the directory to the `wazuh` group again, also when it fails. Ctrl-C and a dropped session are ignored while the directory is closed, so it always gets that far. When the source is missing, a link or not a certificate, `certs` is a link or a file, `root-ca.pem` is a directory, the install directory is wrong or the `wazuh` user or group is missing, it prints an error and installs nothing; an anchor file already in place is kept. The agent creates the `.anchor-committed` marker itself on its next start. A `certs` left behind by an earlier attempt gets the right ownership and mode. It uses `0` rather than `root` for the group, since macOS has no `root` group.

On Windows, run this from an elevated PowerShell, adjusting the path if the agent is not installed in the default location. `certs\` inherits the installation directory's permissions, which is all the agent needs there:

```powershell
New-Item -ItemType Directory -Force -Path 'C:\Program Files (x86)\ossec-agent\certs' | Out-Null
Copy-Item root-ca.pem 'C:\Program Files (x86)\ossec-agent\certs\root-ca.pem'
```

## Remote upgrade (WPK)

A remote upgrade from 4.14.X to 5.0.0 never rewrites `ossec.conf`: the file the 4.X agent had is the file the 5.0 agent reads, which is why the `<client>` fallback above exists.

Before installing anything, the WPK installer checks that the manager answers HTTPS on the port/endpoint the upgraded agent will use, retrying a few times in case it's briefly unreachable, and aborts if it still does not. Where the system `curl` rejects the `--tlsv1.3` option, as on macOS, the check runs the same HTTPS request without it and reads the TLS version `curl` reports for the handshake: a manager that answers over TLS 1.2 or lower fails the check, since the upgraded agent requires TLS 1.3, and a `curl` that reports no version passes with a line in `logs/upgrade.log` saying so. When that HTTPS request fails for any reason other than an HTTP error status, as on hosts whose TLS stack can't negotiate the manager's TLS 1.3 minimum (e.g. Amazon Linux 2, whose system curl links OpenSSL 1.0.2), the check falls back to a plain TCP connectivity check instead of treating that incompatibility as "manager unreachable", and logs the `curl` exit code:

```console
2026/07/31 00:26:57 - Checking connectivity to MANAGER_IP:1517/wazuh-manager.
2026/07/31 00:26:58 - Upgrade failed. The manager is not reachable at MANAGER_IP:1517/wazuh-manager, interrupting upgrade.
```

The abort happens before the package manager runs, so the agent stays on 4.14.X, keeps running, and the upgrade can be retried once `1517` is reachable. `upgrade_result` is `2`.

The target address and port come from the same place the agent reads them: `<agent><manager>` first, then `<client><server><address>`, with `1517` as the port default.

### Certificate trust check

A 4.X agent never verified the manager's certificate at all. A 5.0 agent decides what to do from two inputs: what `<agent><ssl>` says, and whether a trust anchor is on disk at `/var/ossec/etc/certs/root-ca.pem` (`<installdir>\certs\root-ca.pem` on Windows). There is no single default:

| `<ssl>` says | Anchor on disk | The upgraded agent |
|---|---|---|
| `<verification_mode>` is set | either | honours it, `none` included |
| only `<certificate_authorities>` is set | either | `certificate`, against that file |
| nothing | present | `full`, with the anchor as the CA |
| nothing | absent | `none`: it connects, and verifies nothing — unless the agent has held an anchor before (`etc/certs/.anchor-committed` exists), in which case it refuses to start with `(4125)` |

An explicit `none` with an anchor present is still honoured, and logged as `(4122)` at warning level for giving up a verification the host was equipped to perform.

Before installing anything, the WPK installer resolves `<ssl>` the same way, and aborts when the combination the upgraded agent will boot into cannot work:

- `full` or `certificate` — set explicitly, or resolved from a `<certificate_authorities>` with no mode — whose CA file is missing or unreadable;
- the same two modes with no `<certificate_authorities>` configured and no anchor on disk;
- `<ssl>` saying nothing, no anchor, and `etc/certs/.anchor-committed` present: the last row of the table, where the agent refuses to start with `(4125)`;
- an explicit `system` with `<certificate_authorities>` also set, which the agent refuses to start with;
- an explicit `system` that the host's own trust store does not verify the manager against, with no anchor to fall back to;
- an explicit `system` whose trust store the installer cannot check, with no anchor, when `ossec.conf` changed after the running agent started or no running agent is found;
- a `<verification_mode>` that is not one of the four accepted values.

For an explicit `system`, the installer checks the host's trust store itself. Some hosts cannot run that check: Windows without TLS 1.3 in SChannel (older than Windows 11 and Windows Server 2022, unless enabled) or with PowerShell 2.0, Linux without a `curl` or a GNU `wget` that can negotiate TLS 1.3 (BusyBox's `wget` is not relied on, since some of its builds validate no certificate), and macOS, where the agent reads the store through its own TLS library and the system `curl` cannot stand in for it. There the installer logs that the store could not be checked and proceeds if the running agent started after `ossec.conf` last changed, judged by the file's change time, which on Linux and macOS (ctime) a copy, a rename or a restored backup also moves, and which counts for both the link and the file it points to when `ossec.conf` is a symbolic link (a link to another link cannot be told, and aborts): a remote upgrade only reaches a connected agent, which under an explicit `system` already verifies the manager against that store, and the upgrade changes neither `<ssl>` nor the store. The agent reads `<ssl>` only when it starts, so when `ossec.conf` changed after that, or no running agent is found, the upgrade aborts instead: restart the agent, check that it connects, and retry. On Windows, an aborted upgrade restarts the agent to report the result only when the agent is not running or started after `ossec.conf` last changed; otherwise, for this abort or any other, the agent is left running, since a restart would load the changed `ossec.conf`, and the result reaches the manager when the agent next starts. Windows tells an edit, a rename or a restored modification time, but not a copy over `ossec.conf` (`Copy-Item`, robocopy, Explorer), which takes its times from the source, nor, when `ossec.conf` is a link to another link, that second link pointed elsewhere: after replacing the file that way, restart the agent before a remote upgrade.

With `<ssl>` saying nothing, the installer does not check the host's trust store, since the agent does not use it. Without an anchor, the upgrade proceeds and the agent lands on the `none` row of the table, running unverified as it already did. That is the case of every 4.X agent that receives no anchor, since a `<client>` block cannot express TLS verification, and of a 5.0 agent installed by package. `logs/upgrade.log` (`upgrade\upgrade.log` on Windows) says so, with the way to install the anchor:

```console
2026/09/14 10:12:33 - No trust anchor is present at ./etc/certs/root-ca.pem; the upgraded agent will run unverified unless <ssl><verification_mode> and <certificate_authorities> are configured explicitly. To enable verification, mint a token on the master (wazuh-manager-authd --create-enrollment-token --address MANAGER_IP --port 1517 --prefix wazuh-manager --no-credential), then stop the agent, run ./bin/wazuh-agent-auth --token-file <file> --certs-only and start the agent.
2026/09/14 10:12:33 - <ssl><verification_mode> is unset and no trust anchor is present, so the upgraded agent resolves to 'none' and runs unverified; proceeding. See the 'No trust anchor' line above for how to install the anchor.
```

The anchor is what changes that outcome. The manager sends it over the upgrade channel by default, and the installer validates it before installing it — see [Trust anchor delivery to legacy agents](remote-agent-upgrade.md#trust-anchor-delivery-to-legacy-agents) and, for the cases where it cannot be validated (including a Linux host without the `openssl` command), [When the CA cannot be validated on the agent](remote-agent-upgrade.md#when-the-ca-cannot-be-validated-on-the-agent). Or you place it at the path above before upgrading. Either way, `ossec.conf` is never edited by the upgrade, and an agent that finds the anchor without a `<verification_mode>` of its own comes up verifying with `full` against it. The manager sends its CA only when upgrading a 4.X agent, so an agent already on 5.0 gets its anchor from [`wazuh-agent-auth --certs-only`](../../ref/modules/client/README.md#enrolling-or-re-pointing-an-agent) instead (see [Remote upgrade of an agent with no trust anchor](../../ref/upgrade.md#remote-upgrade-of-an-agent-with-no-trust-anchor)).

As with the connectivity check, an abort happens before the package manager runs: the agent stays on 4.14.X, keeps running, and the upgrade can be retried. `upgrade_result` is `2`.

This matters most for a fleet whose manager certificate is issued by the deployment's own CA rather than a publicly-trusted one, so that no host's trust store verifies it: without an anchor, agents upgrade into an unverified connection on every platform. Place the CA (or make sure the delivered one validates) ahead of a fleet-wide upgrade rather than discovering the gap one agent at a time.

## TLS 1.3 enrollment enforcement (`wazuh-manager-authd`)

Wazuh 5.0 raises the minimum TLS protocol version of the manager's legacy enrollment listener (`wazuh-manager-authd`, port `1515`) to TLS 1.3 and removes the `ssl_auto_negotiate` fallback that previously allowed negotiating down to TLS 1.0. That listener serves only agents still on 4.x, and only while it is open (see [Connectivity and interoperability checks](#connectivity-and-interoperability-checks)); a 5.0 agent enrolls over `POST /enroll` on `1517`, whose TLS settings are `<remote><https>`'s.

### Manager: `<auth><ciphers>` and `<ssl_auto_negotiate>`

A 4.x `<auth><ciphers>` value, an OpenSSL cipher-list string, and `<auth><ssl_auto_negotiate>` both stop a 5.0 manager from starting. What to write instead is in [Manager configuration migration](manager-configuration-migration.md#auth-section).

### Agent: `<enrollment><ssl_cipher>` is no longer read

A 5.0 agent ignores `<ssl_cipher>` under `<enrollment>` (in `<agent>` or in a legacy `<client>` block), logging `INFO: <ssl_cipher> under <enrollment> is no longer used: enrollment reuses <agent><manager>/<agent><ssl>. Ignoring.`, and `<auto_method>` likewise (see the configuration table above). Enrollment uses the same TLS settings as every other request to the manager. To restrict the agent's TLS 1.3 ciphersuites, set `<agent><ssl><ciphers>` to a colon-separated list of `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_CCM_SHA256` and `TLS_AES_128_CCM_8_SHA256`; it is checked when the configuration is read, and an unknown name stops the agent from starting:

```console
ERROR: Invalid TLS 1.3 cipher suite 'HIGH' in the 'ciphers' option.
```

### Agents not yet upgraded past 4.14.x

A 4.x agent that enrolls against a 5.0 manager does so on `1515`, which negotiates TLS 1.3 only, with the ciphersuites `<auth><ciphers>` allows.

## Validation checklist

Migration is complete when all conditions below are met:

- Agent was upgraded using the required version path.
- No invalid `syscheck`/`rootcheck` element warnings remain.
- The connection block is `<agent><manager><endpoint>`, and no `<client>` fallback message remains in `ossec.log`.
- No deprecated `protocol` or `crypto_method` messages remain.
- Agent stays connected to the manager and sends events normally.
- No `Invalid TLS 1.3 cipher suite ...` error appears in the manager log or in `ossec.log`, and no `under <enrollment> is no longer used` message remains in `ossec.log`.
