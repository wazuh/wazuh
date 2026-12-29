# Migrating a Wazuh manager from 4.x to 5.0

A 4.x manager cannot be upgraded in place. The 5.0 manager is a fresh installation in a new path
(`/var/wazuh-manager/`), run by a new system user (`wazuh-manager`), with a new configuration
format and a new agent protocol. What survives the move is what you carry across yourself.

This guide is the procedure, in the order you execute it. Each step links to the detailed guide
for that area. It was written against a 4.14.x manager with enrolled Linux and Windows 4.14.x
agents, custom groups, agents assigned to groups from the manager side, API users and a populated
indexer.

## What is kept and what is not

| Data | Outcome | How |
|---|---|---|
| Agent identities: ids, names, keys (`client.keys`) | Kept. Agents reconnect without re-enrolling, except, when you use the migration tool, those with an id above `9999999` ([re-enroll them](#if-you-re-enroll-instead)). | Step 3 |
| Agent registry: registration date, last known version and OS, group membership (`global.db`) | Kept, including assignments made from the manager or the API that never reached the agent's `ossec.conf`, except for agents with an id above `9999999` when you use the migration tool. | Step 3 |
| Group folders (`/etc/wazuh-manager/shared/<group>/`) | Kept. `agent.conf` files must be valid for 5.0; settings 5.0 agents ignore are listed in [Groups](#groups). SCA policies shipped in a group folder still work. | Step 3 |
| The `default` group's `agent.conf` | Not overwritten: the 5.0 package ships its own. A customized 4.x one is appended to it, or its settings stop applying to every agent. | [Step 1](#1-back-up-the-4x-manager), [Step 3](#groups) |
| Enrollment password (`authd.pass`) | Kept on the manager only if 4.x agents still have to enroll. 5.0 agents enroll with a token; the 5.0 package upgrade deletes the endpoint's default copy, and an agent uses a password only from a file placed there by hand. | [Step 3](#enrollment-password) |
| API users, roles and policies (`rbac.db`) | Kept, including passwords, which then replace the ones the 5.0 install generated. | [Step 3](#api-users-roles-and-policies) |
| Manager configuration | Rewritten by hand into `wazuh-manager.conf`. | Step 4 |
| TLS material | Not carried automatically. 5.0 needs a CA and an agent-listener certificate issued from it, minted by the manager at install or given to it, and every agent ends up verifying the manager against that CA. | [Step 2](#certificates-and-credentials), [Step 7](#7-upgrade-the-agents-to-50) |
| Alerts, inventory, vulnerability and SCA history in the indexer | Not read by 5.0. The 4.x indices stay in the 4.x indexer for consultation; inventory, FIM, SCA and vulnerability state is rebuilt by each agent once it runs 5.0. | Section [Historical data](#historical-data) |
| Agent labels | Removed in 5.0 on both sides. A `<labels>` block in an `agent.conf` is carried with the file but ignored, and `agent.labels.*` no longer reaches events, rules or dashboards. Group membership (`wazuh.agent.groups`) is the closest replacement. | [Groups](#groups) |
| Agent `000`, the manager monitoring its own host | Removed. Nothing collects the server host's logs, file integrity, SCA or inventory until an agent is installed on it. | [Monitoring the server host](../../ref/getting-started/installation.md#monitoring-the-server-host) |
| Frequency and correlation rules (`frequency`, `timeframe`, `if_matched_sid`), such as 5712 and 5763 for SSH brute force | Removed. Each finding keeps the severity of the single event it matched, so repeated failures never escalate: a brute force produces many `low` findings. | [Repeated events](rules-4x-to-5x.md#alerting-on-repeated-events) |
| Custom rules, decoders and CDB lists | Not migrated. Decoders and CDB lists are rewritten as engine decoders and KVDBs; rules are rewritten as Sigma-based detection rules, which the indexer evaluates (the engine has no rules). | [Rules](rules-4x-to-5x.md), [decoders](xml-decoders-migration.md), [CDB lists](cdb-to-kvdb-migration.md) |
| Modules removed in 5.0 (email, agentless, VirusTotal, syslog output, ...) | Replaced. | The per-feature guides in this section |

## Before you start

- **Manager address.** Every 4.x agent connects to the address in its `<client><server><address>`.
  Give the 5.0 manager the same IP or resolvable name, or plan to edit that value on every agent.
- **Operating system.** The 5.0 manager supports fewer distributions than 4.x (see
  [Requirements](../../ref/getting-started/requirements.md)). A same-host migration may require an
  OS upgrade first.
- **Agent versions.** 4.x agents keep working against a 5.0 manager over the legacy channel, with
  the limitations listed in [Step 6](#6-reconnect-the-4x-agents). Upgrading an agent to 5.0
  requires it to be on 4.14.0 or later first.
- **Ports.** Agents need `1514/tcp` and `1515/tcp` (legacy channel and enrollment) while any 4.x
  agent remains, and `1517/tcp` (HTTPS) for every agent that has been upgraded to 5.0.
- **Certificates.** Decide which CA the 5.0 manager will be trusted under before you install:
  one it mints itself at install, one you hand it, or certificates issued elsewhere from it.
  The agent listener certificate's subjectAltName must carry every address agents dial, which for
  a migration is the address the 4.x fleet already uses. See
  [Step 2](#certificates-and-credentials).
- **Indexer.** The 5.0 manager needs a 5.0 indexer; it cannot use the 4.x one. See
  [Step 2](#certificates-and-credentials).
- **Credentials.** The `wazuh-manager` password on the 5.0 indexer. The manager reads it by itself
  when the indexer runs on the same host; otherwise it is written to
  `/etc/wazuh-manager/local.env` before the first start. The manager generates its own Server API passwords and
  publishes them in `/etc/wazuh-manager/export/credentials.env`. See
  [Step 2](#certificates-and-credentials).
- **Tools.** The manual procedure needs the `sqlite3` command-line tool on the 5.0 host for
  [Step 3](#3-restore-the-identity-data). It is not part of the manager packages and is often absent
  on a minimal server; the Python the manager bundles
  (`/var/wazuh-manager/framework/python/bin/python3`, module `sqlite3`) runs the same statements when
  you would rather not install it. The migration tool needs only Python 3, and that same bundled
  Python runs it on the 5.0 host.

## 1. Back up the 4.x manager

Steps 1, 3 and 5 are what
[`tools/migration/wazuh-migrate-identity.py`](https://github.com/wazuh/wazuh/blob/5.0.1/tools/migration/wazuh-migrate-identity.py)
automates. It reads the same data out of the 4.x files, and recreates it on the 5.0 manager through
the manager's own API rather than by writing its files, so the manager validates every agent and
group and writes `client.keys` and the registry itself. It warns, before writing anything, about the
agents with an id above `9999999` and skips them, since a 5.0.1 or later manager refuses to insert them (see
[If you re-enroll instead](#if-you-re-enroll-instead)). One difference from the manual procedure
follows from that: the tool needs the 5.0 manager **running**, where the steps below need it
stopped. Installing it out of the fleet's reach, as [Step 2](#2-install-the-50-manager) describes,
gives you both at once — the API answers on loopback while no agent can reach the manager.

Read this section either way: the decisions it describes are still yours, and the tool cannot carry
what no endpoint accepts, which is listed in its README. Run its `export` with `--dry-run` first: it
ends with a **Review before going on** list, per group, of the `agent.conf` settings 5.0 agents
ignore and the files it leaves behind, and of the features the 4.x `ossec.conf` configures that stop
at cutover, each with the guide that rebuilds it. The real `export` and the `import` print the same
list.

Every `export` closes the list with a reminder to review the custom rules, decoders and CDB lists
under the 4.x manager's `etc/rules/`, `etc/decoders/` and `etc/lists/`, and anywhere else the
`<ruleset>` block of its `ossec.conf` points, to back them up before the 4.x installation is removed,
and to migrate them by hand ([rules](rules-4x-to-5x.md), [decoders](xml-decoders-migration.md),
[CDB lists](cdb-to-kvdb-migration.md)). It is a reminder, not a finding: the tool does not read those
directories and lists nothing from that block, so it prints the item on every manager, an untouched
one included, and names no file or path. The reminder is stored in the bundle at export, and `import`
only repeats what the bundle holds: a bundle exported before the reminder existed is imported without
it, even by an updated tool.

The two methods do not keep the same things:

| | Migration tool | Manual steps |
|---|---|---|
| Agent ids, names and keys | Kept | Kept |
| Registration date (`dateAdd`) | The time of the import: `POST /agents/insert` accepts none | Kept |
| Version and OS until the agent reconnects | Empty, status `never_connected` | The 4.x values, status `disconnected` |
| Group membership | Exactly the 4.x groups, in the 4.x order | Exactly the 4.x groups, from `global.db` |
| Custom groups' `agent.conf` | Kept, re-formatted by the API: a hand-edited file changes, and its 4.x agents reload once ([why](agent-groups-migration.md#4x-agents-keep-their-configuration-when-their-group-is-unchanged)) | Kept byte for byte |
| `default` group's `agent.conf` | Appended to the 5.0 one when the 4.x one sets anything | Appended by hand ([Groups](#groups)) |
| SCA policies in a group folder | Kept when the group's `agent.conf` loads them | Kept, with the whole folder |
| Other files in a group folder | Named in the review, left behind | Kept, with the whole folder |
| Enrollment password | `--with-password` | [Enrollment password](#enrollment-password) |
| API users, roles and policies | `--with-rbac` | [API users, roles and policies](#api-users-roles-and-policies) |
| Verification | `check` | The queries in [Step 5](#5-start-the-manager-open-it-to-the-fleet-and-verify-the-registry) |

Use the manual steps only if you need the registration dates or the 4.x version and OS before the
agents reconnect. Neither method carries the API users, roles and policies unless you ask for them.

The tool has one command for each of the three steps:

```bash
# Step 1, on the 4.x manager, stopped
sudo python3 wazuh-migrate-identity.py export /root/wazuh-4x-bundle

# Step 3, on the 5.0 manager, running and out of the fleet's reach
sudo /var/wazuh-manager/framework/python/bin/python3 wazuh-migrate-identity.py import /root/wazuh-4x-bundle

# Step 5, once the manager is open to the fleet
sudo /var/wazuh-manager/framework/python/bin/python3 wazuh-migrate-identity.py check /root/wazuh-4x-bundle
```

`export` replaces the identity part of the backup below and keeps a copy of `ossec.conf`,
`local_internal_options.conf` and `api.yaml` in the bundle; rules, decoders and lists are still yours
to copy. `import` replaces the commands of [Step 3](#3-restore-the-identity-data): leave the manager
running and run none of them, except the copy of the rootcheck files into the `default` group, which
the tool leaves to you while 4.x agents remain. On the 5.0 host the tool runs as root with the Python the manager
bundles, under `/var/wazuh-manager/framework/` (`root:wazuh-manager`, `0750`). The bundle holds the agent keys, so move it as carefully as
`client.keys`.

The `import` and `check` commands address the 5.0 manager through two directories:
`--target-dir` (the installation, default `/var/wazuh-manager`) and `--target-conf-dir` (the
configuration directory, default `/etc/wazuh-manager`), which is where `authd.pass` is installed and
`certs/root-ca.pem` is read from.

Stop the 4.x manager so the files are consistent, then copy everything below off the host. The
paths are the 4.x ones; the table says where each item lands on 5.0.

```bash
systemctl stop wazuh-manager
mkdir -p /root/wazuh-4x-backup && cd /var/ossec
cp etc/client.keys etc/authd.pass queue/db/global.db api/configuration/security/rbac.db /root/wazuh-4x-backup/
cp etc/ossec.conf etc/local_internal_options.conf api/configuration/api.yaml /root/wazuh-4x-backup/
(cd /var/ossec/etc && tar -czf /root/wazuh-4x-backup/groups.tar.gz --exclude='shared/default' --exclude='*/merged.mg' shared/*/)
cp etc/shared/default/agent.conf /root/wazuh-4x-backup/default-agent.conf
tar -czf /root/wazuh-4x-backup/ruleset.tar.gz -C /var/ossec/etc rules decoders lists
# Only if 4.x agents must keep their rootkit and audit checks until they are upgraded (see below)
mkdir -p /root/wazuh-4x-backup/rootcheck && cp /var/ossec/etc/shared/default/*.txt /root/wazuh-4x-backup/rootcheck/
```

| 4.x file | Content | 5.0 destination |
|---|---|---|
| `etc/client.keys` | Agent ids, names, allowed addresses and keys | `/etc/wazuh-manager/client.keys` |
| `queue/db/global.db` | Agent registry and group membership | Rows copied into `/var/wazuh-manager/queue/db/global.db` |
| `etc/shared/<group>/` (custom groups only) | Group configuration and files | `/etc/wazuh-manager/shared/<group>/` |
| `etc/authd.pass` | Enrollment password | `/etc/wazuh-manager/authd.pass` |
| `api/configuration/security/rbac.db` | API users, roles, policies | `/var/wazuh-manager/api/configuration/security/rbac.db` |
| `etc/ossec.conf`, `etc/local_internal_options.conf`, `api/configuration/api.yaml` | Configuration to translate by hand | See [Step 4](#4-migrate-the-configuration) |
| `etc/rules/`, `etc/decoders/`, `etc/lists/` | Your content, to translate by hand | See the ruleset guides |

The subshell is not decoration: `shared/*/` is expanded by the shell, in the shell's own directory,
so `-C` does not help it. Run from `/var/ossec` it expands against `/var/ossec/shared`, which does
not exist, and tar writes an empty archive and exits `2`. Check the archive lists your groups before
moving on to step 2, which uninstalls 4.x and takes the originals with it.

The `default` group is excluded on purpose: the 5.0 package ships its own `default` folder and
`shared/*/` would otherwise overwrite it with the 4.x files. Its `agent.conf` is saved on its own
line instead: what it sets applies to every agent, so if you customized it, append it to the 5.0 one
in [step 3](#groups). Nothing warns you if you skip that: every agent silently stops applying those
settings.

**4.x agents lose their rootcheck signatures.** The 4.x `default` folder also carries
`rootkit_files.txt`, `rootkit_trojans.txt` and the CIS and system audit files (`cis_*_rcl.txt`,
`system_audit_*.txt`, `win_*_rcl.txt`), which every 4.x agent reads from its own `etc/shared/` through
its default `<rootkit_files>` and `<rootkit_trojans>` settings. The 5.0 `default` folder has only
`agent.conf`: these checks were removed from 5.0 on purpose, and a 5.0 agent no longer has the options
that read them (see [the agent's configuration migration](upgrade-4x-to-5x.md#configuration-migration-ossecconf)). Once the 5.0 manager sends its first
`merged.mg`, the files disappear from the 4.x agents. Rootcheck keeps running without signatures, and
the only trace is a warning in each agent's `ossec.log`:

```text
rootcheck: WARNING: No rootcheck_files file: 'etc/shared/rootkit_files.txt'
rootcheck: WARNING: No rootcheck_trojans file: 'etc/shared/rootkit_trojans.txt'
```

To keep these checks on the 4.x agents until they are upgraded, save the files with the optional
last line of the backup above and copy them into the 5.0 `default` folder in
[step 3](#groups).

`global.db` is under `queue/db/`, not `var/db/`. Copying a path that does not exist produces a
valid, empty database and no error.

This backup is for the migration. For backing up the 5.0 manager afterwards, whose layout and file
set are different, see [Back up and restore](../../ref/backup-restore.md).

## 2. Install the 5.0 manager

Uninstall 4.x, then install 5.0 following [Installation](../../ref/getting-started/installation.md).
The order is enforced. The DEB `preinst` and the RPM `%pre` refuse to install, fresh install or
upgrade, while a 4.x manager is still on the host (an `/etc/ossec-init.conf` of type `server` or
`local`, or a `/var/ossec` whose `bin/wazuh-control info -t` answers `server`), and `install.sh`
refuses when the `wazuh-manager` installation it finds is older than 5.x. Nothing is changed. An
upgrade of the old `wazuh-manager` package and `install.sh` print the same refusal:

```console
==============================================================
ERROR: Upgrade from Wazuh manager versions prior to 5.x is not supported.

Detected installed version: 4.14.0

A clean installation of Wazuh manager 5.x is required.
Refer to the 5.x migration guide for more information.
==============================================================
```

A package fresh install beside a 4.x manager prints the same block with `ERROR: A Wazuh manager older
than 5.0 is installed on this host: Wazuh manager 5.x can neither upgrade it nor be installed beside it.`
as its error line.

A 4.x **agent** on the same host does not trip these checks, but its package does block the manager
package: the 4.x `wazuh-agent` DEB and RPM declare `Conflicts: wazuh-manager`, so `dpkg` and `rpm` refuse to
install the 5.0 `wazuh-manager` package while it is installed. Upgrade the agent to 5.x first (the 5.x agent
package no longer conflicts with the manager), or remove it, then install the manager.

### Removing the 4.x manager

```bash
sudo apt-get remove wazuh-manager   # Debian-based
sudo rpm -e wazuh-manager           # Red Hat-based
```

Removing the package leaves `/var/ossec` behind, and in it saved copies of the files that matter most:
`etc/client.keys.save`, `etc/authd.pass.save`, `etc/sslmanager.key.save` and `etc/ossec.conf.save`
on a Debian-based host, among the 4.x databases and logs. That is every agent key and the enrollment
password, left on a host that no longer runs anything that needs them. Once the backup of
[Step 1](#1-back-up-the-4x-manager) is checked and off the host, delete the directory:

```bash
sudo rm -rf /var/ossec
```

**Filebeat is its own package** and survives the removal: it keeps running, shipping nothing, with the
4.x indexer's credentials in `/etc/filebeat/filebeat.yml`. 5.0 has no use for it, since the manager
writes to the indexer itself. Remove it once [Step 5](#5-start-the-manager-open-it-to-the-fleet-and-verify-the-registry)
shows the 5.0 manager indexing, as
[Filebeat to Indexer Connector](filebeat-to-indexer-connector.md#6-remove-filebeat) describes.

### Certificates and credentials

The 5.0 manager sets up its credentials with its credential resolver, when the package is installed and again
before every start. A value you supply is looked up in the environment, then in `/etc/wazuh-manager/local.env`;
what the manager owns is generated; its certificates are issued at installation and checked at every start.
[Credentials](../../ref/getting-started/credentials.md) has the whole contract; this is the part a migration has to
get right.

**The indexer password.** The one credential the manager cannot invent is its `wazuh-manager` account on the
indexer. When a 5.0 indexer runs on the same host it publishes the password and the manager reads it; for a
5.0 indexer on another host, name it in `<indexer><hosts>`
([Configure the indexer address](../../ref/getting-started/installation.md#configure-the-indexer-address)), copy
the value from its `/etc/wazuh-indexer/export/credentials.env` and write it to `local.env` after installing the
package and before the first start (the package leaves the manager stopped):

```bash
sudo sh -c 'umask 077; [ -e /etc/wazuh-manager/local.env ] || : > /etc/wazuh-manager/local.env'
printf "WAZUH_INDEXER_MANAGER_PASSWORD='%s'\n" '<the wazuh-manager password on the indexer>' \
    | sudo tee -a /etc/wazuh-manager/local.env > /dev/null
```

The first command creates `local.env` (`root:root`, `0600`) only when it does not exist yet, and `tee -a`
appends, so values already staged there are kept. That also means it cannot correct a value: run it
again and the file names the variable twice, which refuses every start with
`INVALID /etc/wazuh-manager/local.env:2: WAZUH_INDEXER_MANAGER_PASSWORD is already set in line 1`. To change a
password already staged, edit its line in place.

**The indexer has to be a 5.0 one.** A 4.x indexer has no `wazuh-manager` user and none of the indices the 5.0
manager reads its content and settings from. Pointed at one, with that user created by hand, the manager starts
and then fails every synchronization:

```console
wazuh-manager-analysisd: WARNING: [CM::Sync] Failed to synchronize namespace for space 'standard': ... no such index [wazuh-threatintel-policies]
wazuh-manager-analysisd: WARNING: [RemoteConfig] Failed to synchronize remote settings: ... no such index [.wazuh-settings]
```

The value must pass the policy for supplied passwords: 12 to 64 characters, only from
`A-Z a-z 0-9 . , _ + : @ % ^ = ~ -`, with at least one lowercase letter, one uppercase letter, one digit and one
symbol from that set. **A password the 4.x installation assistant generated usually fails it**, so do not reuse
one: the generator draws from `A-Za-z0-9.*+?` and always adds one of `.*+?`, and `*` and `?` are outside the set.
The manager then refuses to start:

```console
INVALID WAZUH_INDEXER_MANAGER_PASSWORD: may only use A-Z a-z 0-9 and . , _ + : @ % ^ = ~ - (set in /etc/wazuh-manager/local.env:1)
Invalid credentials. Exiting
```

Validation is of presence and format only; a wrong password passes it and fails as a `401` when the manager
first talks to the indexer.

**The API passwords.** The manager generates the `wazuh` and `wazuh-internal-client` passwords when the package is
installed and publishes them in `/etc/wazuh-manager/export/credentials.env`, readable by root only; nothing prints
them. How to read one is in [The published passwords](../../ref/getting-started/credentials.md#the-published-passwords).
They matter twice in this procedure: the [migration tool](#1-back-up-the-4x-manager) reads
`WAZUH_MANAGER_API_PASSWORD` from there, and carrying the 4.x `rbac.db` in
[Step 3](#api-users-roles-and-policies) replaces both with the 4.x ones.

**The manager's certificates.** Two pairs of the manager's own, issued by its CA: `remoted.pem`/`remoted-key.pem`
for the agent listener on `1517` and `wazuh-manager-authd` on `1515`, and `apid.pem`/`apid-key.pem` for the Server
API on `55000`. The CA lives in `/etc/wazuh-manager/ca/`, and the agents' bundle in `certs/root-ca.pem`
([The manager's CA](../../ref/getting-started/credentials.md#the-managers-ca) has every case). For a migration
there are three choices:

- **Nothing staged.** The manager mints its own CA on this host and issues both pairs from it. Enough for a single
  manager; the CA it mints is the one the fleet will pin.
- **The 4.x CA with its key in `/etc/wazuh-manager/ca/`** (`root-ca.pem` `0644` and `root-ca.key` `0400`,
  `root:root`, in a `root:root 0700` directory). The install issues both pairs from that CA, so agents that already
  trust it keep doing so.
- **Both pairs, issued elsewhere, in `/etc/wazuh-manager/certs/`, with their CA's certificate alone in
  `/etc/wazuh-manager/ca/root-ca.pem`.** The install uses them as they are and issues nothing. Without that CA
  certificate it refuses to mint a second CA beside them (`MISSING /etc/wazuh-manager/ca/root-ca.pem: stage the CA
  that issued the pairs`).

A cluster must give every node the same CA, through either of the last two, because `ca/` and `certs/` are not
synchronized between nodes and an agent that fails over to a node under a different CA refuses it.

**The indexer's trust.** The connector trusts `certs/indexer-ca.pem` and authenticates with the `wazuh-manager`
user and the indexer password; it presents no client certificate unless the configuration names one. A 5.0
indexer on the same host is imported by the install. For one on another host, stage its
`/etc/wazuh-indexer/export/ca.pem` as `indexer-ca.pem`:

```bash
sudo install -m 0640 -o root -g wazuh-manager ca.pem /etc/wazuh-manager/certs/indexer-ca.pem
```

Stage it after installing the package, before the first start: the `wazuh-manager` group exists only from then,
and nothing re-owns a file staged later, so every file in `certs/` must already be `root:wazuh-manager` `0640`. A
file with any other group or mode refuses the start (`UNSAFE /etc/wazuh-manager/certs/indexer-ca.pem: group is
root, not wazuh-manager`, `Unsafe credentials. Exiting`). Staged without an import marker, it is validated at
every start and never replaced. An indexer that requires client certificates needs a pair with `extendedKeyUsage`
`clientAuth`; see
[Configured file names](../../ref/getting-started/credentials.md#configured-file-names).

Two requirements come from the fleet rather than from whoever signs:

- **The subjectAltName must carry every address agents dial.** For a migration that is the address the 4.x agents
  already have in their `ossec.conf`, plus the cluster VIP and any NAT address. When the manager issues the
  listener certificate itself it names every global address of the host's interfaces; set
  `WAZUH_MANAGER_REMOTED_CERT_SANS` in `local.env` to name them yourself, which replaces the discovery rather than
  adding to it. On a new host installed under a provisional name or address, the discovery names those, not what
  the fleet dials, so set the variable before installing. Nothing checks the list against the fleet, and a
  certificate that lacks an address fails only when an agent dials it: a 5.0 agent refuses the manager, and a
  remote upgrade aborts or leaves the agent unable to connect ([Step 7](#7-upgrade-the-agents-to-50)). A pair is never reissued on its own: to reissue one, remove both of its files and run
  `--install` with the CA and its key in `ca/` ([Server pairs](../../ref/getting-started/credentials.md#server-pairs)).
- **Keep the CA and its key.** It is what every 5.0 agent verifies the manager against and what enrollment tokens
  pin, so replacing it later invalidates both. Back up `/etc/wazuh-manager/ca/` before anything else.

`wazuh-manager-apid` generates no certificate of its own: if `https.enabled` is on and its pair is missing, it logs
error `2003` in `logs/api.log` and does not start. A client of the API trusts the manager's CA (published in
`/etc/wazuh-manager/export/ca.pem`) and verifies any name in its certificate; the one the install issues carries
`WAZUH_MANAGER_APID_CERT_SANS` or, when unset, the node's discovered names and addresses (and `localhost` in either
case).

When the install issued no listener pair, the manager refuses to start, before any daemon runs, with the
credential check's verdict:

```console
MISSING /etc/wazuh-manager/certs/remoted.pem: run --install to issue it, or stage the pair
Unresolved credentials. Exiting
```

Place the pair, or run `sudo /var/wazuh-manager/bin/wazuh-manager-resolve-credentials --install` with the CA and
its key in `ca/`, and start it again; nothing has to be reinstalled. A pair with another owner, group or mode is
refused the same way, as unsafe, for example `UNSAFE /etc/wazuh-manager/certs/remoted-key.pem: mode is 0600, not
0640` followed by `Unsafe credentials. Exiting`. Both refusals are also written to
`/var/wazuh-manager/logs/wazuh-manager.log`; with `wazuh-manager-control -j start` they are errors `21` and `22`.

### Install it out of the fleet's reach

The installer leaves the manager stopped and lets you start it, but it has to start once before the
registry is restored, whichever way you restore it: the registry is created by the manager itself on
its first start, from a schema compiled into it, so the manual procedure has nothing to write into
until then, and the migration tool talks to the API, which needs the manager running. That first
start opens a window in which the 5.0 manager answers on the migrated address with an empty
registry.

**On a first migration this is harmless.** Every agent is still 4.x at that point. A 4.x agent whose
key the manager does not recognise gets no answer on `1514`, and after about half a minute it asks
`1515` for a new key, with the 4.x enrollment password or with none, and the new manager accepts
neither: the installation generated its own `authd.pass` and demands it. The request is refused,
the agent keeps its `client.keys` and retries until the registry is restored:

```console
agent:   INFO: Requesting a key from server: 192.0.2.10
agent:   ERROR: Invalid password. Unable to add agent (from manager)
manager: INFO: Invalid password provided by 192.0.2.15. Closing connection.
```

Its identity is safe because the passwords differ. Do not carry the 4.x `authd.pass` into the new
manager before its registry: from then on such an agent enrolls again, and takes a new id. An agent
with an id above `9999999` is the exception: the migration tool cannot insert it, so it has to enroll
again and takes a new id (see [If you re-enroll instead](#if-you-re-enroll-instead)).

It stops being harmless the second time. This procedure is also what a restore comes down to, and a
manager rebuilt after the fleet has been upgraded meets **5.0 agents**. A 5.0 agent told its key is
unknown does exactly what it is specified to do, which is the problem: it re-enrolls, and comes back
with a **new id** — and a new name, its hostname, when `<agent_name>` is not configured. The identity
this whole procedure exists to preserve is gone for that agent, and nothing says so:

```console
agent:   WARNING: https_client: credential rejected (401); re-enrolling.
manager: INFO: Agent key generated for agent 'agent-ubuntu24' (requested by 192.0.2.15)
```

An agent whose re-enrollment is refused fares no better. Its per-agent re-enrollment secret is not
something this procedure carries, so the manager answers that it does not know the agent, and the
agent discards the secret. With no other credential configured it then retries without one, which a
manager that requires the enrollment password refuses, every attempt, at most a minute apart
(`agent.enrollment_retry_max`); it does not go back to its key on its own when the registry
reappears:

```console
wazuh-agentd: WARNING: The manager does not recognize this agent's re-enrollment credential (Invalid client authentication); usually the agent was removed on the manager. The agent discards its stored re-enrollment credential and enrolls again.
wazuh-agentd: INFO: No enrollment credential is configured; retrying enrollment without one. This succeeds only where the manager accepts credential-less enrollment.
wazuh-agentd: ERROR: Enrollment rejected by the manager: it requires an enrollment password or token, and this agent has neither (Invalid client authentication). Put the manager's enrollment password in 'etc/authd.pass', or enroll with an enrollment token.
```

The last line is repeated once an hour while the refusal lasts; the retries in between log at debug level.

Restart it, and it connects with the key it holds.

A new agent installed during the window costs you something too, even on a first migration: it
enrolls legitimately and takes the next free id, which is one the bundle is about to restore. The
import then refuses to start, because the target already holds an agent, and with `--force` it fails
on that agent with the manager's error `1708`. Either way you have two identities to reconcile by hand.

Both are avoided the same way, by closing the window rather than racing it. Install with the agent
listeners pointed away from the fleet, which the installation variables already support:

```bash
sudo WAZUH_REMOTE_HTTPS_BIND_ADDR='127.0.0.1' \
     WAZUH_REMOTE_LEGACY_ENABLED='no' \
     dpkg -i wazuh-manager_*.deb
```

The manager comes up complete — it creates its databases, the API answers, and every step below
works against it — while no agent can reach it on `1514`, `1515` or `1517`. In
[Step 5](#5-start-the-manager-open-it-to-the-fleet-and-verify-the-registry) you set
`<remote><https><bind_addr>` back to `0.0.0.0` and `<remote><legacy><enabled>` back to `yes`, and the
fleet reconnects against a registry that already knows it. It is also what the
[migration tool](#3-restore-the-identity-data) wants: it talks to the API, which answers on loopback
throughout.

Stopping the agents works too. On a fleet of any size the two variables are the cheaper guarantee,
and they need nothing of the endpoints.

A manager that is already installed and running, as on the OVA and the AMI, cannot take the variables.
Set `<remote><https><bind_addr>` to `127.0.0.1` and `<remote><legacy><enabled>` to `no` in
`/etc/wazuh-manager/wazuh-manager.conf` and restart it, or keep the host on a network the fleet does
not reach until [Step 5](#5-start-the-manager-open-it-to-the-fleet-and-verify-the-registry).

**An agent on the server host waits until the end.** An agent installed on the manager's own host
([Monitoring the server host](../../ref/getting-started/installation.md#monitoring-the-server-host)),
which the OVA and the AMI enroll on their first boot, takes id `001` on an empty registry: the id of
the first agent the 4.x manager enrolled. Enroll it after Step 5. If it is already there, stop it and
delete it through the API before restoring the registry. When the 4.x fleet has an agent with that
id, also wait for the id to be released: the manager keeps a deleted id reserved until the deletion finishes, `authd.purge_delay` seconds later
(120 by default), and refuses it meanwhile:

```console
The agent ID cannot be reused yet: 001
```

Re-enroll that agent with a token once the migration is verified. It takes a new id, so the tool's
`check` names it from then on as an agent that was not in the bundle.

Once the installation finishes, start the manager for the first time. It checks its passwords
again, creates its databases and comes up with every daemon running:

```bash
sudo systemctl start wazuh-manager
sudo /var/wazuh-manager/bin/wazuh-manager-control status
```

If you will use the migration tool, leave it running: the tool needs the API. For the manual
procedure below, stop it again before touching any of its files:

```bash
sudo systemctl stop wazuh-manager
```

## 3. Restore the identity data

Run everything in this step as root on the 5.0 host with the manager stopped. Ownership matters,
because the accounts were renamed: what 4.x installed as `wazuh:wazuh` belongs to `wazuh-manager` on
5.0, and `wazuh-manager-authd` reopens `client.keys` for append after dropping privileges. A
`client.keys` the `wazuh-manager` user cannot open, such as one left owned by root, fails authd's own check
and the start is refused (`wazuh-manager-authd: Configuration error. Exiting`) after:

```console
wazuh-manager-authd: ERROR: Unable to open /etc/wazuh-manager/client.keys (key file) for reading and writing as user 'wazuh-manager': Permission denied (13). It must be owned by wazuh-manager:wazuh-manager with mode 0660.
```

The commands below reproduce the ownership and modes a 5.0 installation ships.

### Agent keys

```bash
install -m 660 -o wazuh-manager -g wazuh-manager /root/wazuh-4x-backup/client.keys /etc/wazuh-manager/client.keys
```

The file format is unchanged and the 4.x key is exactly the key the 5.0 protocol uses, so no agent
has to re-enroll (see [Agent-manager protocol](agent-manager-protocol.md#authentication)).

This copy also keeps agents with an id above `9999999`, which `POST /agents/insert` refuses: authd
loads `client.keys` without checking the range, and its id counter continues after the highest id.
Once that counter reaches `99999999`, no automatic id is left and every enrollment is refused with
`9033 No agent ID left` (`1778` through the server API).

### Agent registry

The 4.x `global.db` cannot be copied over: 5.0 tracks the schema with `PRAGMA user_version` and
refuses a 4.x file (`Unsupported schema version 0 ... Disabling database`), and the `agent` table
changed columns. Copy the rows into the database the 5.0 installation created instead:

```bash
sqlite3 /var/wazuh-manager/queue/db/global.db <<'SQL'
ATTACH '/root/wazuh-4x-backup/global.db' AS old;
INSERT OR REPLACE INTO agent
  (id, name, ip, register_ip, internal_key, os_name, os_version, os_major, os_minor, os_type, os_platform, os_arch,
   version, date_add, last_keepalive, `group`, group_hash, group_sync_status, sync_status, connection_status,
   disconnection_time, status_code)
SELECT id, name, ip, register_ip, internal_key, os_name, os_version, os_major, os_minor,
       CASE WHEN os_platform IS NULL THEN NULL
            WHEN os_platform = 'windows' THEN 'windows'
            WHEN os_platform = 'darwin' THEN 'macos'
            WHEN os_platform IN ('bsd', 'unix', 'Unix') THEN 'unix'
            ELSE 'linux' END,
       os_platform, os_arch, version, date_add, last_keepalive, `group`, group_hash, group_sync_status, sync_status,
       'disconnected', 0, status_code
FROM old.agent WHERE id > 0;
INSERT OR IGNORE INTO `group` (name) SELECT name FROM old.`group`;
INSERT OR REPLACE INTO belongs (id_agent, id_group, priority)
SELECT b.id_agent, g5.id, b.priority
FROM old.belongs b JOIN old.`group` g4 ON g4.id = b.id_group JOIN `group` g5 ON g5.name = g4.name
WHERE b.id_agent > 0;
SQL
chown wazuh-manager:wazuh-manager /var/wazuh-manager/queue/db/global.db
```

Row `0` is the manager itself and is skipped; 5.0 has no agent `000`. Agents are inserted as `disconnected`; the first
keepalive marks them `active` and refreshes version and OS. `os_type`, new in 5.0, is derived from
`os_platform` the way `wazuh-manager-remoted` derives it; `reenroll_secret`, also new, stays empty, since
it is only issued when an agent enrolls. The 4.x `labels` and `info` tables
have no counterpart in 5.0 (agent labels were removed). Columns dropped in 5.0 (`os_codename`,
`os_build`, `os_uname`, `config_sum`, `merged_sum`, `manager_host`, `node_name`,
`group_config_status`) are not needed.

### Groups

```bash
tar -xzf /root/wazuh-4x-backup/groups.tar.gz -C /etc/wazuh-manager
# Only if you customized the 4.x default group's agent.conf: keep the 5.0 file and append the 4.x one
cat /root/wazuh-4x-backup/default-agent.conf >> /etc/wazuh-manager/shared/default/agent.conf
# Only if you saved the 4.x rootcheck files in step 1
install -m 0660 -o wazuh-manager -g wazuh-manager /root/wazuh-4x-backup/rootcheck/*.txt /etc/wazuh-manager/shared/default/
chown -R wazuh-manager:wazuh-manager /etc/wazuh-manager/shared/*/
```

An `agent.conf` is a sequence of `<agent_config>` elements, so appending the 4.x file keeps both: the
5.0 file holds only comments and an empty element. The migration tool does the same at `import`.

SCA policy files in a group folder still work on 5.0: the group's agents receive them in their own
`etc/shared/` (`shared\` on Windows), where the `<policy>` path in the group's `agent.conf` names
them. Keep them in the folder.

The rootcheck files are only for 4.x agents; a 5.0 agent receives them in its `etc/shared/` but never
reads them. Remove them from `default` once every agent in it runs 5.0.

Group membership came with `global.db`: an agent assigned to a group from the dashboard, the API
or `agent_groups` in 4.x is in the same group on 5.0, even though its `ossec.conf` never mentioned
it. Review every `agent.conf` against the 5.0 agent configuration reference before starting.
A removed option such as `scan_on_start` or `check_files`, or a top-level `<labels>` block (the
4.x agent labels), only produces a log line, and `verify-agent-conf` still returns OK. The top-level
settings a 5.0 agent ignores this way are `<labels>`, `<integration>`, `<email_alerts>`,
`<reports>`, `<syslog_output>`, `<agentless>`, `<database_output>`, `<alerts>`, `<command>`,
`<ruleset>`, `<rule_test>`, `<agent-key-polling>` and `<fluent-forward>`. Each one logs
`WARNING: (1223): '<name>' is no longer supported and will be ignored.`, followed by the reason, on
the manager when the group is saved and on every agent of the group, repeatedly. `<client_buffer>`
is ignored too, at `INFO` level and with its own line (`'client_buffer' is no longer used and will
be ignored. Event batching is configured under <agent><batch>.`), as are the removed options inside
a section (`INFO: The <scan_on_start> option is deprecated and no longer has any effect.`). Remove
them all. For `<labels>`, nothing
carries `agent.labels.*` into 5.0 events any more: rules, dashboards or integrations that used a
label need another key, such as group membership (`wazuh.agent.groups`). A `<labels>`
wrapper inside a `<localfile>` is different: like invalid content in the group's `<client>`
section, it is rejected (`(1230): Invalid element in the configuration`) and the configuration
does not compile; see [`label`](../../ref/modules/logcollector/configuration.md#label). A
`<label>` key starting with `_` inside a `<localfile>` fails the check as well
(`(1235): Invalid value for element 'label': keys starting with _ are reserved for internal use.`):
remove such labels before distributing the group, since 4.x agents never finish reading a
configuration that carries one.
Do the extraction with the manager stopped: `wazuh-manager-modulesd` drops a group whose
directory it cannot open, and between the extraction and the `chown` these carry the 4.x owner,
which is exactly that. The group comes back on the next synchronization, after a `delete-group`
has already gone out to its agents.

### Enrollment password

```bash
install -m 660 -o wazuh-manager -g wazuh-manager /root/wazuh-4x-backup/authd.pass /etc/wazuh-manager/authd.pass
```

A 4.x password shorter than **16 bytes** cannot be carried: the 5.0 `wazuh-manager-authd` refuses to start
with it (see [`use_password`](../../ref/modules/authd/configuration.md#use_password)), and
`wazuh-migrate-identity.py import --with-password` refuses it first. Set a longer password on the 4.x
manager and on every agent or deployment script that still enrolls with it before you export.

**This step is conditional.** Carry the password only if 4.x agents will still have to enroll
against the 5.0 manager during the migration window — a rebuilt host, an agent whose `client.keys`
was lost, a 4.x agent installed after the cutover, an agent with an id above `9999999` when you use
the migration tool. If every agent keeps its key, as the rest of this guide arranges, nothing enrolls
and the file buys you nothing.

The asymmetry is the reason to think about it rather than copy it by reflex:

- **The manager still uses it.** The installer writes `<auth><use_password>yes</use_password>` (see
  [authd](../../ref/modules/authd/configuration.md#use_password)), so legacy enrollment on `1515`
  demands a password. Skip this step and `wazuh-manager-authd` generates a new random one on its
  first start, which rejects every 4.x agent still holding the old one. In a cluster the file
  belongs to the master and is distributed to the workers.
- **5.0 agents do not.** They enroll with an enrollment token, and an agent that enrolled keeps a per-agent secret it can re-enroll with.
  Nothing on a 5.0 endpoint writes `authd.pass` any more: `WAZUH_REGISTRATION_PASSWORD` is no longer
  a supported install variable, and the package upgrade **deletes** any file it finds. The agent
  still reads one placed there by hand, which is what makes the recovery below work, but it is no
  longer part of how an agent is deployed.

So carrying it extends the life of a fleet-wide shared secret that 5.0 is retiring, and it buys
nothing once the last 4.x agent is gone: an upgraded agent keeps the key it has and holds no secret of its own,
and anything an operator needs is done with a token, as
[What the upgrade does to the agent's credentials](#what-the-upgrade-does-to-the-agents-credentials)
explains. Drop it at that point: delete `/etc/wazuh-manager/authd.pass` and restart
`wazuh-manager-authd` to get a fresh one, or set `<auth><use_password>no</use_password>` once
nothing enrolls over `1515` any more.

New 5.0 agents are covered in [After the migration](#after-the-migration-enrolling-new-agents).

### API users, roles and policies

```bash
install -m 640 -o wazuh-manager -g wazuh-manager /root/wazuh-4x-backup/rbac.db /var/wazuh-manager/api/configuration/security/rbac.db
sqlite3 /var/wazuh-manager/api/configuration/security/rbac.db 'PRAGMA user_version = 0'
```

The API accepts a 4.x database as it is: on start it adds the tables 5.0 introduced, and only the
`PRAGMA user_version` decides whether the database is *upgraded*. Both 4.x and 5.0 stamp version
`1`, so a copied database would be taken for a current one and keep its 4.x **default** roles and
policies: the ones 5.0 added for endpoints that did not exist in 4.x — minting enrollment tokens
among them — would never be created, and no role, `administrator` included, could use them through
the API. Setting the version to `0` is what asks for the upgrade, which the API performs on its
next start and records in `logs/api.log`: it builds a database with the 5.0 defaults, migrates your
own resources into it, and gives the 4.x user `wazuh-wui` (ID `2`) its 5.0 name,
`wazuh-internal-client`, keeping its password.

```console
INFO: RBAC database migration required. Current version is 0 but it should be 1. Upgrading RBAC database to version 1
INFO: /var/wazuh-manager/api/configuration/security/rbac.db database upgraded successfully
INFO: RBAC database integrity check finished successfully
```

What survives that upgrade: the `wazuh` and `wazuh-wui` users with their 4.x passwords (the second
one under its 5.0 name, `wazuh-internal-client`), and every
user, role, policy, rule and relationship you created yourself (ids from 100 up). What it drops:
the 4.x default policies, including those naming endpoints removed in 5.0 (`syscollector:read`,
`active-response:command`, `rootcheck:*`, `ciscat:*`, ...), replaced by the 5.0 set.

Verify after [Step 5](#5-start-the-manager-open-it-to-the-fleet-and-verify-the-registry) that your own users authenticate
and their roles still apply. Minting enrollment tokens never depends on this: the
`wazuh-manager-authd` command line does not go through the API.

Carrying the database also carries the `wazuh` and `wazuh-internal-client` passwords, and that reaches outside
it. The 5.0 install generated both and published them in `/etc/wazuh-manager/export/credentials.env`, which is
where a dashboard installed against this manager took its `wazuh-internal-client` password from. An existing
`rbac.db` is never reseeded, so from the next start both users answer to their 4.x passwords, the
two published values are stale, and that dashboard can no longer log in. Choose one: set both users
back to the published values once the manager is up again,

```bash
sudo sed -n 's/^WAZUH_MANAGER_API_PASSWORD=//p' /etc/wazuh-manager/export/credentials.env \
    | sudo /var/wazuh-manager/bin/rbac_control change-password -u wazuh -p -
sudo sed -n 's/^WAZUH_MANAGER_WUI_PASSWORD=//p' /etc/wazuh-manager/export/credentials.env \
    | sudo /var/wazuh-manager/bin/rbac_control change-password -u wazuh-internal-client -p -
```

The manager writes those lines unquoted (see
[The published passwords](../../ref/getting-started/credentials.md#the-published-passwords)).

or keep the 4.x passwords and give the dashboard the one `wazuh-wui` had on 4.x. The migration tool
prints this same warning when it installs `rbac.db`.

## 4. Migrate the configuration

Follow [Manager configuration migration](manager-configuration-migration.md) to carry your
`ossec.conf`, internal options and `api.yaml` customizations into `wazuh-manager.conf`,
`wazuh-manager-internal-options.conf` and `api.yaml`. Do not copy the 4.x files over the 5.0
ones.

While any 4.x agent remains, the manager needs the legacy channel and legacy enrollment
listening. The installer writes `<remote><legacy><enabled>yes</enabled>` and
`<auth><disabled>no</disabled>`, and `<auth><legacy_enrollment>`, which the installer does not write,
has no default of its own and follows `<remote><legacy><enabled>`, so a default installation already
accepts 4.x agents:

```xml,fragment
<remote>
  <legacy>
    <enabled>yes</enabled>
    <port>1514</port>
    <protocol>tcp</protocol>
  </legacy>
  ...
</remote>
<auth>
  <use_password>yes</use_password>
  ...
</auth>
```

Validate before starting:

```bash
/var/wazuh-manager/bin/wazuh-manager-conf validate
```

## 5. Start the manager, open it to the fleet, and verify the registry

If you installed with the listeners pointed away from the fleet, put them back now that the registry
knows every agent:

```xml,fragment
<remote>
  <https>
    <bind_addr>0.0.0.0</bind_addr>
    ...
  </https>
  <legacy>
    <enabled>yes</enabled>
    ...
  </legacy>
</remote>
```

Then start it, or restart it if you left it running for the migration tool, and enable it, which
the installer deliberately does not do:

```bash
sudo systemctl enable wazuh-manager
sudo /var/wazuh-manager/bin/wazuh-manager-control check && sudo systemctl restart wazuh-manager
sudo /var/wazuh-manager/bin/wazuh-manager-control status
grep -E "client-keys|authd" /var/wazuh-manager/logs/wazuh-manager.log | tail
```

Expected: every daemon running, `wazuh-manager-remoted:client-keys: INFO: Loaded N agent key(s)
from '/etc/wazuh-manager/client.keys'.` with your agent count (a later reload of the file prints `Reloaded N agent key(s)` instead), and authd `Accepting connections on port 1515.
Shared-password enrollment is required.`
Then confirm the registry through the API, with the `wazuh` password published in
`/etc/wazuh-manager/export/credentials.env`, or the 4.x one if you carried `rbac.db`:

```bash
TOKEN=$(curl -sk -u <user>:<password> -X POST "https://localhost:55000/security/user/authenticate?raw=true")
curl -sk "https://localhost:55000/agents?select=id,name,version,status,group,dateAdd" -H "Authorization: Bearer $TOKEN"
curl -sk "https://localhost:55000/groups" -H "Authorization: Bearer $TOKEN"
```

Every agent appears with its 4.x id, name, version, groups and registration date, as
`disconnected` until it reconnects. The exception is an agent with an id above `9999999` when you
used the migration tool: the tool skips it, since a 5.0.1 or later manager refuses to insert it. If
you used the migration tool instead of the SQL in Step 3, three of those differ: `dateAdd` is the moment the tool inserted the agent
(`POST /agents/insert` accepts no registration date), version and OS stay empty until the agent's first keepalive, and the status until
then is `never_connected`. After an `import --with-rbac` the API answers to the 4.x passwords as soon as
the import ends, so `check` is refused with the published one: run the two `rbac_control` commands of
[Step 3](#api-users-roles-and-policies) first, or give it the 4.x password with `--api-password-file`. Its `check`
command compares the manager against the bundle and names any agent missing, renamed, present
without having been in the bundle, or whose groups differ from the 4.x ones (a group missing, an
extra one such as `default`, or a different order). It also checks that the `default` group holds
the 4.x settings the bundle carried and that every carried SCA policy is in its group folder. An agent
with an id above `9999999` counts as missing until it re-enrolls under the same name; from then on
`check` only verifies that it is in the groups the bundle lists for it.

## 6. Reconnect the 4.x agents

If the manager kept its address, there is nothing to do: each agent reconnects on its next
retry, authenticates with its existing key and is marked `active`. Otherwise edit
`<client><server><address>` in each agent's `ossec.conf` and restart it. Do not remove
`client.keys` on the agents.

The exception is an agent with an id above `9999999`, which the migration tool skips: its
key is unknown to the manager, so it keeps logging `(1216)` and retrying until you re-enroll it (see
[If you re-enroll instead](#if-you-re-enroll-instead)).

A 4.x agent on the legacy channel keeps:

- events (the engine indexes them into `wazuh-events-v5-*`, attributed to its original agent id and
  groups (`wazuh.agent.groups`, from the agent's first keepalive on), and the indexer's detectors turn
  the ones that match a rule into findings in `wazuh-findings-v5-*`). Only events the engine decodes
  are indexed: a line no integration recognises is dropped unless
  [unclassified events](../../ref/modules/engine/README.md#unclassified-events) are indexed;
- keepalives, so version, OS and status stay current in the agent list;
- centralized configuration (`agent.conf` of its groups);
- remote upgrade through the manager, when the agent is connected over TCP (an agent connected
  over UDP is not served, see
  [Remote agent upgrade](remote-agent-upgrade.md#5-confirm-the-agents-connect-over-tcp)).

It does not get active response, inventory or FIM state synchronization, or vulnerability
detection: 5.0's `wazuh-states-*` indices stay empty for it until it runs 5.0. Nor does it keep the
rootcheck signature and audit files, unless you copied them into the 5.0 `default` group (see
[step 1](#1-back-up-the-4x-manager)). See
[Agent-manager protocol](agent-manager-protocol.md#what-the-legacy-channel-still-carries).
The API endpoints that served that data in 4.x (`/syscollector/{agent_id}/*`, `PUT /active-response`)
no longer exist in 5.0.

## 7. Upgrade the agents to 5.0

Follow [Agent upgrade 4.x to 5.x](upgrade-4x-to-5x.md) for an in-place agent package upgrade and
[Remote agent upgrade](remote-agent-upgrade.md) for the WPK path. Points that matter for a
migrated fleet:

- **Trust.** A 5.0 agent verifies the manager's certificate, a 4.x agent never did. An agent that
  reaches 5.0 by upgrade holds no trust anchor, and it never enrolls again, so it cannot receive one
  the way a fresh agent does. Which path you use decides who closes that gap:
  - **Remote upgrade (WPK).** The manager pushes `root-ca.pem` to the agent's `var/incoming/` over
    the upgrade channel, immediately before the `upgrade` command, and the agent's installer picks
    it up. On by default (`<remote><legacy><ca_delivery>`). It never fails an upgrade: if the CA
    cannot be sent the upgrade proceeds and the manager logs that step alone, which is worth
    checking before declaring the migration done. A listener certificate without the address the
    agents dial is another matter, so check its subjectAltName before upgrading the fleet. On
    Linux the agent's installer checks the delivered CA against the manager at that address
    before installing anything, aborts, and the agent stays on 4.x (`Upgrade failed. Delivered
    CA ... does not verify the manager's certificate at <address>:1517` in the agent's
    `upgrade.log`, `reported upgrade result (error 2: Upgrade failed)` on the manager). The check
    is skipped where it cannot run, and the Windows installer does not make it: there the agent
    is upgraded and then refuses the manager. Reissue the pair with that address
    ([Step 2](#certificates-and-credentials)) and launch the upgrade again. See
    [Trust anchor delivery](remote-agent-upgrade.md#trust-anchor-delivery-to-legacy-agents).
    A 4.x agent does not fetch its task: `wazuh-manager-remoted` hands it over on its next poll of
    the pending tasks, every `remoted.legacy_task_polling_interval` seconds (default `900`), so an
    upgrade that shows no activity for a quarter of an hour is waiting, not failing. An agent
    connected over UDP is the exception: its task is never handed over (see
    [Confirm the agents connect over TCP](remote-agent-upgrade.md#5-confirm-the-agents-connect-over-tcp)).
    The two lines to look for, in that order:

    ```console
    wazuh-manager-remoted: INFO: legacy_task_delivery: agent '003': delivered the manager CA as 'root-ca.pem' for task '...'; the agent can verify this manager after the upgrade
    wazuh-manager-remoted: INFO: legacy_task_delivery: successfully delivered remote_upgrade task '...' to agent '003' (wpk: '...')
    ```
  - **Package upgrade on the host.** Nothing is delivered. On a Linux `.deb` or `.rpm` upgrade,
    set `WAZUH_ENROLLMENT_TOKEN` (it also rewrites the manager address in `ossec.conf`, see
    [Package upgrade on the host](upgrade-4x-to-5x.md#package-upgrade-on-the-host); the Windows and
    macOS packages ignore it on an upgrade), or place the manager's
    `/etc/wazuh-manager/certs/root-ca.pem` at
    `/var/ossec/etc/certs/root-ca.pem` (`/Library/Ossec/etc/certs/root-ca.pem` on macOS,
    `<installdir>\certs\root-ca.pem` on Windows) before upgrading. Neither the 4.x nor the 5.0
    agent package creates `etc/certs`, and `etc/` is writable by the `wazuh` group, so follow the
    commands in [Package upgrade on the host](upgrade-4x-to-5x.md#package-upgrade-on-the-host)
    rather than a plain `install`: they create the directory safely and give the anchor the
    ownership the agent needs. An anchor the `wazuh` user cannot read fails closed exactly as a
    missing one does, and a listing looks right until the owner is checked. An agent already
    upgraded without one takes it from a token afterwards, keeping its identity: stop the agent
    and run `wazuh-agent-auth --token-file <file> --certs-only` (see below).

  An upgraded agent that holds the anchor and states no `<verification_mode>` of its own comes up
  verifying with `full` against it. One upgraded without an anchor connects and verifies nothing:
  the upgrade is not blocked, so this is a state to check for rather than one you are warned about.
- **Identity.** The upgraded agent keeps `client.keys` and `ossec.conf`, reads the manager address
  from the legacy `<client>` block and connects over HTTPS on `1517` with the same id and key. No
  enrollment happens.
- **Unattended package upgrades.** On a Debian-based host where `/etc/init.d/wazuh-agent` was edited
  locally, `dpkg -i` asks about that conffile and blocks without a terminal; pass `--force-confold`
  in automation, which changes nothing where there is no such edit. Do not
  restart the agent while the package is half installed: until the postinst runs, the
  configuration and keys on disk are the package placeholders.
- **State rebuild.** Within minutes of connecting over HTTPS the agent's inventory, FIM, SCA and
  vulnerability state appears in 5.0's own `wazuh-states-*` indices. The 4.x history is not carried.

### What the upgrade does to the agent's credentials

An upgraded agent keeps its identity and never enrolls, which is the point of this procedure. What
it holds on disk still changes, and it is worth knowing before you upgrade a fleet:

1. The manager delivers its CA (remote upgrades), the installer validates it and writes it to
   the agent's `/var/ossec/etc/certs/root-ca.pem`.
2. The package preserves `client.keys`, `ossec.conf` and `local_internal_options.conf`.
3. The package **deletes the agent's `/var/ossec/etc/authd.pass`**, overwriting it first. The message is on the
   package manager's own output:

   ```console
   wazuh-agent: removed the shared enrollment password at /var/ossec/etc/authd.pass. Wazuh 5.0 agents
   enroll with an enrollment token (WAZUH_ENROLLMENT_TOKEN). An agent enrolled before this upgrade has
   no re-enrollment secret: if the manager stops recognizing its key, enroll it again with a token.
   ```

4. The agent restarts, reads the manager address out of its legacy `<client>` block, and connects
   over `1517` with the same id and key, verifying against the anchor from step 1.
5. The agent keeps the key it has and holds no per-agent secret of its own: that secret is only
   issued when an agent enrolls. Nothing to do while the manager recognises the key.

So the endpoint ends up holding its key and no fleet-wide credential at all. That is the point of
the exercise: the shared password is gone from every host. If the manager later stops recognising
the key (an `unknown_agent` answer), the agent has no credential left unless an enrollment password
path was configured explicitly; re-point it with a token, as below.

Two cases need an operator, and both are handled from the endpoint with `wazuh-agent-auth`
and a token minted on the manager:

```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address mgr.example.com --ttl 1d
```

`wazuh-agent-auth` refuses to run while `wazuh-agentd` is running (`stop the agent first`), so
stop the agent before either command below and start it afterwards: `systemctl stop wazuh-agent`
and `systemctl start wazuh-agent` on Linux (`service wazuh-agent stop`/`start` on hosts without
systemd), `/Library/Ossec/bin/wazuh-control stop` and `start` on macOS, `Stop-Service WazuhSvc`
and `Start-Service WazuhSvc` on Windows.

- **The agent cannot verify the manager**, because no anchor reached it. `--certs-only` installs the
  CA and the address from the token and leaves the identity alone, which is what you want for an
  agent that is otherwise healthy:

  ```bash
  # Linux. On macOS use /Library/Ossec/bin/wazuh-control stop|start, /Library/Ossec/bin/wazuh-agent-auth
  # and a token file under /var/root (root's home there).
  sudo systemctl stop wazuh-agent
  sudo /var/ossec/bin/wazuh-agent-auth --token-file /root/token --certs-only
  sudo systemctl start wazuh-agent
  ```

  ```powershell
  # Windows, from an elevated PowerShell; adjust $dir if the agent is installed elsewhere.
  # The token sits in the installation directory, readable only by SYSTEM and Administrators,
  # and is removed afterwards.
  $dir = 'C:\Program Files (x86)\ossec-agent'
  Stop-Service WazuhSvc
  & "$dir\wazuh-agent-auth.exe" --token-file "$dir\token" --certs-only
  Remove-Item "$dir\token"
  Start-Service WazuhSvc
  ```

- **The identity is gone** from the manager. `--force-enroll`
  registers the agent again; it comes back with a **new id**, which is the cost of that path:

  ```bash
  # Linux. On macOS use /Library/Ossec/bin/wazuh-control stop|start, /Library/Ossec/bin/wazuh-agent-auth
  # and a token file under /var/root (root's home there).
  sudo systemctl stop wazuh-agent
  sudo /var/ossec/bin/wazuh-agent-auth --token-file /root/token --force-enroll
  sudo systemctl start wazuh-agent
  ```

  ```powershell
  # Windows, from an elevated PowerShell; adjust $dir if the agent is installed elsewhere.
  # The token sits in the installation directory, readable only by SYSTEM and Administrators,
  # and is removed afterwards.
  $dir = 'C:\Program Files (x86)\ossec-agent'
  Stop-Service WazuhSvc
  & "$dir\wazuh-agent-auth.exe" --token-file "$dir\token" --force-enroll
  Remove-Item "$dir\token"
  Start-Service WazuhSvc
  ```

`--dry-run` reports what either would change without contacting anything. See
[Enrolling or re-pointing an agent](../../ref/modules/client/README.md#enrolling-or-re-pointing-an-agent) for the full surface.

Back up `client.keys` and `global.db` together as well, so a restore never leaves the registry
behind the keys and sends a fleet down the second path for no reason.

## 8. Retire the legacy channel

Once no 4.x agent remains, set `<remote><legacy><enabled>no</enabled>` (legacy enrollment on `1515`
follows it unless `<auth><legacy_enrollment>` is set explicitly) and close `1514` and `1515`, as
described in
[Retiring the legacy channel](agent-manager-protocol.md#retiring-the-legacy-channel).

## After the migration: enrolling new agents

Migrated agents keep their 4.x identity and never enroll again, except agents with an id above
`9999999` migrated with the tool. An agent installed from scratch against the 5.0 manager does, and
5.0 enrolls it with an **enrollment token**: one value carrying the manager address, a pin of
`root-ca.pem` and the enrollment credential, so the agent verifies the manager on its first
connection instead of trusting it. Mint one on the master, with an address covered by the listener
certificate's SAN:

```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address mgr.example.com --ttl 30d
```

Pass it to the installer as `WAZUH_ENROLLMENT_TOKEN`. `--list-enrollment-tokens` and
`--revoke-enrollment-token` manage them. See
[Agent enrollment lifecycle](../../ref/modules/authd/enrollment-lifecycle.md).

The token is now the **only** registration input a 5.0 agent installer accepts. The variables a 4.x
install command carries — `WAZUH_MANAGER`, `WAZUH_MANAGER_IP`, `WAZUH_MANAGER_PORT`,
`WAZUH_REGISTRATION_PASSWORD`, `WAZUH_REGISTRATION_CA`, `WAZUH_REGISTRATION_SERVER` and the rest of
that family — are read only to tell you they no longer do anything:

```console
wazuh-agent: WAZUH_MANAGER is not supported in 5.0 and was ignored: registration is configured by
WAZUH_ENROLLMENT_TOKEN alone; this variable no longer has any effect.
```

The install is not stopped, so an untouched playbook produces an agent with no manager configured
rather than a failure. Check your deployment automation before the cutover, not after. `SSL_VERIFICATION`
was renamed to `WAZUH_SSL_VERIFICATION` with no alias, and the old spelling is reported the same way.
`WAZUH_AGENT_NAME` and `WAZUH_AGENT_GROUP` are unchanged.

## Historical data

- **Alerts.** The 5.0 manager indexes events into `wazuh-events-v5-*`; findings, the 5.0 replacement
  for alerts, are produced from them in the indexer, into `wazuh-findings-v5-*`. The
  4.x `wazuh-alerts-4.x-*` indices are not read or migrated; keep the 4.x indexer, or a snapshot of
  those indices, for as long as you need to consult them, and expect dashboards built on them to
  need new index patterns.
- **Inventory, FIM, SCA, vulnerabilities.** 5.0 populates its own `wazuh-states-*` indices from each
  agent once that agent runs 5.0, and never reads or updates the 4.x ones, which stay in the 4.x
  indexer. Both versions use that name, so if you restore a snapshot of the 4.x indices into the 5.0
  indexer the two generations sit side by side under one pattern: 4.x appends its cluster name to
  the index, 5.0 does not. Check the suffix before concluding an index is current, or restore them
  under another name.
- **Agent ids.** Because ids are preserved (except for agents above `9999999` migrated with the
  tool), historical documents in the 4.x indices and new
  documents in the 5.0 ones refer to the same agent by the same id. The agents above `9999999`
  that the tool skips do not keep theirs: they re-enroll under new ids, after the highest id the
  manager holds, which in 4.x may have belonged to other agents. Re-enrolling agents instead
  of carrying `client.keys` breaks that: ids are reassigned in enrollment order.

## If you re-enroll instead

If you cannot carry `client.keys` and `global.db`, agents get new ids and only the groups they
declare in `<enrollment><groups>` on their own `ossec.conf`; every assignment made from the manager
side is lost and has to be redone. Agents with an id above `9999999` need this path when you use the
migration tool: the manager refuses to insert them, and they get a new id on enrollment. [Agent
groups migration](agent-groups-migration.md) covers that path.
