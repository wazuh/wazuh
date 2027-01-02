# Migrating Syslog Input to Logcollector with rsyslog

In previous Wazuh versions (4.x), the manager's `remoted` module accepted raw syslog messages from network devices (firewalls, routers, switches) on port 514, configured via `<connection>syslog</connection>` in the manager's `ossec.conf`.

Starting with Wazuh 5.0, this syslog input capability has been removed from `wazuh-manager-remoted`, which now only handles agent connections, and the manager configuration (`wazuh-manager.conf`) has no option for it: a `<connection>`, `<allowed-ips>` or `<denied-ips>` element under `<remote>` is an unknown option, and the manager refuses to start with it. To continue collecting syslog from network devices, you must deploy rsyslog on a collection host to receive the messages, and install a Wazuh agent on that host to forward them to the Wazuh server.

This guide covers two approaches for the rsyslog-to-Wazuh pipeline:

- **[Option A](#option-a-rsyslog--journald--logcollector)** — rsyslog writes to the systemd journal (`omjournal`), which the Wazuh agent reads.
- **[Option B](#option-b-rsyslog--log-file--logcollector)** — rsyslog writes to per-host log files, which the Wazuh agent monitors via a `<localfile>` block.

> **Note:** There is no automatic migration tooling for this change. You must manually configure rsyslog and install a Wazuh agent on the syslog collection host.

## What changed

| Aspect | Wazuh 4.x | Wazuh 5.x |
| ----------------------- | ---------------------------------------------- | --------------------------------------------------- |
| Syslog receiver | Manager `remoted` (port 514) | External syslog daemon (rsyslog) |
| Log ingestion | Direct to `analysisd` | Via Wazuh agent logcollector |
| Configuration location | Manager `ossec.conf` `<remote>` block | rsyslog config + agent `ossec.conf` |
| Wazuh agent on host | Not required | Required — not installed with the manager in 5.0 |
| IP allowlist/denylist | `<allowed-ips>` / `<denied-ips>` in `ossec.conf` | rsyslog `$AllowedSender` or host firewall rules |

## Architecture

**Wazuh 4.x:**

```
Network device ──(UDP/TCP port 514)──► Wazuh manager (remoted) ──► analysisd
```

**Wazuh 5.x — Option A (journald):**

```
Network device ──(UDP/TCP port 514)──► rsyslog (omjournal) ──► systemd journal
                                                                       │
                                                           Wazuh agent (logcollector)
                                                                       │
                                                           Wazuh manager (remoted → analysisd)
```

**Wazuh 5.x — Option B (log file):**

```
Network device ──(UDP/TCP port 514)──► rsyslog ──► /var/log/remote/<host>.log
                                                                   │
                                                       Wazuh agent (logcollector)
                                                                   │
                                                       Wazuh manager (remoted → analysisd)
```

## Choosing an approach

| | Option A — journald | Option B — log file |
| --------------------------- | ----------------------------------------- | ------------------------------------------ |
| **Agent config change** | None when the agent's configuration already reads `journald` (see below) | `<localfile>` block required |
| **Per-host filtering** | Via journald fields (`_HOSTNAME`, etc.) | By file path (`/var/log/remote/<host>.log`) |
| **OS requirement** | systemd-based Linux hosts | Any Linux host |
| **rsyslog module** | `omjournal` — custom templates may fail silently on rsyslog 8.x | Built-in file output |

Option A is simpler to operate: journald handles retention automatically and no agent configuration is needed beyond the default one. Option B is more portable and works on systems without systemd, and gives a clear per-host file for manual inspection.

For syslog from network devices (firewalls, routers, switches), use Option B: Option A rebuilds each message's header in the journald reader, so device decoders that anchor on the original `<PRI>`, timestamp, and hostname can misfile or drop the event (see Option A below).

## Configuration mapping (4.x → 5.x)

| 4.x `ossec.conf` | 5.x equivalent | Option |
| ----------------------------------------- | -------------------------------------------- | ----------- |
| `remote.connection` = `syslog` | rsyslog `imudp` / `imtcp` input modules | Both |
| `remote.port` | rsyslog `input` port | Both |
| `remote.protocol` | rsyslog `imudp` (UDP) or `imtcp` (TCP) | Both |
| `remote.allowed-ips` | rsyslog `$AllowedSender` or firewall rules | Both |
| `remote.denied-ips` | Host firewall rules (`iptables`/`firewalld`) | Both |
| Syslog forwarded directly to `analysisd` | rsyslog `omjournal` → journald reader | Option A |
| Syslog forwarded directly to `analysisd` | Agent `<localfile>` monitoring log files | Option B |

## Wazuh 4.x `ossec.conf` reference

```xml
<!-- Wazuh 4.x manager ossec.conf -->
<ossec_config>
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>192.168.1.0/24</allowed-ips>
  </remote>
</ossec_config>
```

## Prerequisites (both options)

Before proceeding with either option, make sure you have:

- Wazuh 5.0 or later fully deployed (indexer, manager, dashboard)
- A Linux host where rsyslog will run — this can be the same host as the Wazuh manager or a dedicated server
- rsyslog installed on that host
- Network devices configured to send syslog to that host's IP address on port 514
- A Wazuh agent installed on the syslog collection host (see [Installing the Wazuh agent](#installing-the-wazuh-agent) below)

### Installing the Wazuh agent

> **Important:** In Wazuh 5.0, the Wazuh agent is **not installed automatically with the manager**. Even if rsyslog runs on the same host as the Wazuh manager, you must install and enroll a separate Wazuh agent on that host. That agent must be 5.x: Wazuh 4.x agent packages declare a conflict with the `wazuh-manager` package and cannot share a host with a 5.x manager.

From the Wazuh dashboard, go to **Agent management -> Summary** and click **Deploy new agent**.

![Generate Wazuh agent installation command in the Wazuh Dashboard](../../images/syslog-input/agent-command.png)

Complete with your information and use the generated command to install the agent. If the agent runs on the same host as the manager, use `127.0.0.1` as the manager address.

Enable and start the agent service after installation:

```bash
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent
```

The agent appears in the Wazuh dashboard under **Agent management -> Summary** within a few seconds:

![Summary agent panel in the Wazuh Dashboard](../../images/syslog-input/agent-summary.png)

---

## Option A: rsyslog → journald → logcollector

rsyslog receives the syslog messages and writes them directly to the systemd journal using the `omjournal` output module. When the Wazuh agent is installed on a host where `journalctl` is available, its generated `ossec.conf` already includes a `<localfile>` with `<location>journald</location>` and `<log_format>journald</log_format>`, so no additional agent configuration is required. If that block is missing, add it.

> **Not suitable for network-device syslog:** the agent's journald reader rebuilds each message as `TIMESTAMP _HOSTNAME SYSLOG_IDENTIFIER[PID]: MESSAGE`, discarding the device's original `<PRI>`, timestamp, and hostname (`_HOSTNAME` is always the collection host). Device decoders that anchor on the original header may therefore misfile the event or leave it unclassified — in testing, even a plain Linux `sshd` line failed this way. For network devices, use Option B below, which preserves the original line.

> **Important:** The `_HOSTNAME` field in the systemd journal is a *trusted field* — journald always sets it to the local machine's hostname, and no application (including rsyslog) can override it.

### 1. Install the rsyslog journal output module

The `omjournal` module is included in the main rsyslog package on most distributions, but some require a separate package:

```bash
# Debian/Ubuntu
sudo apt install rsyslog

# RHEL/CentOS/Amazon Linux
sudo yum install rsyslog
```

### 2. Configure rsyslog

Create `/etc/rsyslog.d/99-wazuh-remote.conf` with the following content:

```
module(load="imudp")
module(load="imtcp")
module(load="omjournal")

ruleset(name="remote_to_journal") {
    action(type="omjournal")
}

input(type="imudp" port="514" ruleset="remote_to_journal")
input(type="imtcp" port="514" ruleset="remote_to_journal")
```

> **NOTE:** Without a template, writes succeed but the remote hostname will not appear in the `MESSAGE` field.

If you previously used `<allowed-ips>` in Wazuh 4.x to restrict which hosts could send syslog, enforce an equivalent restriction at the firewall:

```bash
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.1.0/24" port port="514" protocol="udp" accept'
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.1.0/24" port port="514" protocol="tcp" accept'
sudo firewall-cmd --reload
```

Restart rsyslog to apply the changes:

```bash
sudo systemctl restart rsyslog
```

Verify rsyslog is listening on port 514:

```bash
sudo ss -ulnp | grep 514
sudo ss -tlnp | grep 514
```

### 3. Verify journal ingestion

Send a test message from a remote host to confirm the pipeline is working:

```bash
# From the remote device or another machine
logger -n <SYSLOG_HOST_IP> -P 514 --udp "Test syslog message from migration"
```

On the collection host, confirm the message arrived in the journal:

```bash
journalctl -f
```

With the `journald` `<localfile>` above in place, the Wazuh agent reads the journal — no other change to `/var/ossec/etc/ossec.conf` is needed.

### 4. Verify events appear in the dashboard

In the Wazuh dashboard, go to **Explore -> Discover**. Events from remote devices will appear with `wazuh.protocol.location: journald`. Which decoder handles them is decided by the Engine's 5.x decoders — see [Decoder and rule compatibility](#decoder-and-rule-compatibility).

---

## Option B: rsyslog → log file → logcollector

rsyslog receives the syslog messages and writes them to per-host log files under `/var/log/remote/`. The Wazuh agent monitors those files via a `<localfile>` block.

### 1. Configure rsyslog

Create `/etc/rsyslog.d/99-wazuh-remote.conf` with the following content:

```
module(load="imudp")
module(load="imtcp")

template(name="RemoteHostLogs" type="string"
         string="/var/log/remote/%FROMHOST-IP%.log")

# Write each message exactly as the device sent it. %rawmsg% preserves the
# original <PRI>, timestamp, hostname, and any RFC 5424 structured data.
# Reformatting the message (for example with %msg%) strips those fields,
# and device decoders that anchor on them then misfile or drop the event.
template(name="RawLine" type="string" string="%rawmsg%\n")

ruleset(name="remote_to_file") {
    action(type="omfile" dynaFile="RemoteHostLogs" template="RawLine")
}

input(type="imudp" port="514" ruleset="remote_to_file")
input(type="imtcp" port="514" ruleset="remote_to_file")
```

If you previously used `<allowed-ips>` in Wazuh 4.x, add the equivalent restriction:

```bash
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.1.0/24" port port="514" protocol="udp" accept'
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.1.0/24" port port="514" protocol="tcp" accept'
sudo firewall-cmd --reload
```

Create the destination directory before starting rsyslog. On Debian/Ubuntu, rsyslog drops privileges to the unprivileged `syslog` user, which cannot create directories under `/var/log` on its own, so the per-host log directory must exist and be writable by that user before rsyslog can write the `%FROMHOST-IP%` files (on RHEL-based systems rsyslog runs as `root` and creates it automatically):

```bash
sudo install -d -o syslog -g adm /var/log/remote
```

Restart rsyslog to apply the changes:

```bash
sudo systemctl restart rsyslog
```

Verify rsyslog is listening on port 514:

```bash
sudo ss -ulnp | grep 514
sudo ss -tlnp | grep 514
```

### 2. Configure the Wazuh agent to monitor syslog files

Edit the agent's configuration file at `/var/ossec/etc/ossec.conf` and add a `<localfile>` block:

```xml
<ossec_config>
  <localfile>
    <location>/var/log/remote/*.log</location>
    <log_format>syslog</log_format>
  </localfile>
</ossec_config>
```

This single block covers all files written by rsyslog under `/var/log/remote/`, regardless of how many source hosts are added in the future.

> **Message format and Wazuh decoder compatibility:** The configuration above writes each message unchanged with the `%rawmsg%` template, so each file holds byte-for-byte what the device sent. Do not reformat network-device syslog with a custom template: `%msg%` drops the leading `<PRI>` and any RFC 5424 structured data, and rsyslog rewrites headers it does not parse as RFC 3164 (for example, inserting a space after the first colon, or replacing the device hostname with the sender's address). Device decoders that anchor on the original header then fall back to `wazuh-core`, match the wrong integration, or extract fewer fields.
>
> ```
> # Correct — the original line is preserved, device decoders match
> template(name="RawLine" type="string" string="%rawmsg%\n")
> action(type="omfile" dynaFile="RemoteHostLogs" template="RawLine")
>
> # Wrong for network devices — <PRI> and structured data are stripped, events are misfiled or left unclassified
> template(name="MsgFmt" type="string" string="%timereported:::date-rfc3164% %HOSTNAME% %app-name%[%procid%]: %msg%\n")
> ```
>
> Events that no integration's decoder matches are unclassified (`wazuh.integration.category: unclassified`): they keep the raw line in `event.original`, but none of the fields a device decoder extracts. They are indexed, into `wazuh-events-v5-unclassified`, only when the policy's `index_unclassified_events` flag is set; it is `false` by default, and such events are then not indexed at all.

Restart the agent to apply the configuration:

```bash
sudo systemctl restart wazuh-agent
```

Confirm the logcollector is reading the files:

```bash
sudo grep "logcollector" /var/ossec/logs/ossec.log | grep "remote"
```

Expected output:

```
2026/06/03 08:16:01 wazuh-logcollector: INFO: (1957): New file that matches the '/var/log/remote/*.log' pattern: '/var/log/remote/<host>.log'.
```

The `(1950): Analyzing file` message is logged at debug level only, so it does not appear at the default log level.

### 3. Verify events appear in the dashboard

In the Wazuh dashboard, go to **Explore -> Discover** and filter by `wazuh.protocol.location`, which holds the path of the file each event was read from (`/var/log/remote/<host>.log`).

---

## Decoder and rule compatibility

The syslog message body forwarded by rsyslog is the same text the 4.x `remoted` received on port 514, so nothing about the message has to change. What changes is what processes it: 4.x XML decoders and rules do not run in 5.x at all.

- **Decoding** is done by the Engine with the 5.x decoders of the integrations available to it (Standard content from Wazuh CTI, plus your Custom space). A 4.x custom XML decoder for a device must be rewritten — see [Migrating decoders from XML to YAML](xml-decoders-migration.md).
- **Detection** is done in the Wazuh Indexer by Sigma rules, which produce findings instead of alerts. A 4.x custom rule must be rewritten — see [Migrating rules from 4.x to 5.x](rules-4x-to-5x.md).

Before retiring the 4.x pipeline, send a sample of each device's log through logtest (see [Finding the right WCS field](rules-4x-to-5x.md#finding-the-right-wcs-field)) to check which integration decodes it.

> **Note:** In Wazuh 4.x, the source IP of the remote device was available because `remoted` received the connection directly. In Wazuh 5.x the agent reads from a local file or the journal, so the original source IP is only preserved if rsyslog records it — either in the file path (Option B uses `%FROMHOST-IP%` in the `dynaFile` template, so each device gets its own file) or as part of the message via a custom template property such as `%fromhost-ip%`.

---

## Migration example

### Wazuh 4.x with syslog configured (4.x manager)

#### Generating remote logs

```bash
ubuntu@ubu24-2:~$ i=22; while true; do logger -n 192.168.70.104 --rfc3164 -P 514 "New remote log $i"; ((i++)); sleep 1; done
```

#### Wazuh manager configuration

Configure `/var/ossec/etc/ossec.conf` to enable remote syslog reception:

```xml
<ossec_config>
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>192.168.70.0/24</allowed-ips>
  </remote>
</ossec_config>
```

Add a rule in `/var/ossec/etc/rules/local_rules.xml` to match the remote logs:

```xml
<group name="syslog,remote_test,">
  <rule id="100002" level="3">
    <match>New remote log</match>
    <description>Remote syslog test message</description>
  </rule>
</group>
```

Alerts appear in `/var/ossec/logs/alerts/alerts.log`:

```
[wazuh-user@wazuh-server ~]$ sudo tail -f /var/ossec/logs/alerts/alerts.log
** Alert 1780935033.426378: - syslog,remote_test,
2026 Jun 08 16:10:33 ubu24-2->192.168.70.105
Rule: 100002 (level 3) -> 'Remote syslog test message'
Jun  8 13:10:24 ubu24-2 ubuntu: New remote log 1619

** Alert 1780935036.426594: - syslog,remote_test,
2026 Jun 08 16:10:36 ubu24-2->192.168.70.105
Rule: 100002 (level 3) -> 'Remote syslog test message'
Jun  8 13:10:26 ubu24-2 ubuntu: New remote log 1620

** Alert 1780935038.426810: - syslog,remote_test,
2026 Jun 08 16:10:38 ubu24-2->192.168.70.105
Rule: 100002 (level 3) -> 'Remote syslog test message'
Jun  8 13:10:29 ubu24-2 ubuntu: New remote log 1621
```

Events visible in the dashboard:

![Events generated by rsyslog in Wazuh 4.x](../../images/syslog-input/4x-rsyslog-event.png)


### Wazuh 5.0 — Option A: rsyslog → journald

#### Generating remote logs

```bash
ubuntu@ubu24-2:~$ i=22; while true; do logger -n 192.168.70.104 -P 514 "New remote log $i"; ((i++)); sleep 1; done
```

#### rsyslog configuration

Create `/etc/rsyslog.d/remote.conf` to forward remote syslog to the systemd journal:

```
module(load="imudp")
module(load="imtcp")
module(load="omjournal")

ruleset(name="remote_to_journal") {
    action(type="omjournal")
}

input(type="imudp" port="514" ruleset="remote_to_journal")
input(type="imtcp" port="514" ruleset="remote_to_journal")
```

Remote logs appear in the journal:

```bash
ubuntu@ubuntu-VirtualBox:~$ journalctl -f
Jun 08 15:55:49 ubuntu-VirtualBox ubuntu[99023]: New remote log 2138
Jun 08 15:55:51 ubuntu-VirtualBox ubuntu[99023]: New remote log 2139
Jun 08 15:55:53 ubuntu-VirtualBox ubuntu[99023]: New remote log 2140
Jun 08 15:55:55 ubuntu-VirtualBox ubuntu[99023]: New remote log 2141
Jun 08 15:55:57 ubuntu-VirtualBox ubuntu[99023]: New remote log 2284
Jun 08 15:55:59 ubuntu-VirtualBox ubuntu[99023]: New remote log 2285
```

Events visible in the dashboard:

![Events generated by rsyslog in Wazuh 5.x — Option A](../../images/syslog-input/5x-rsyslog-journal-event.png)

### Wazuh 5.0 — Option B: rsyslog → log file

#### Generating remote logs

```bash
ubuntu@ubu24-2:~$ i=22; while true; do logger -n 192.168.70.104 --rfc3164 -P 514 "New remote log $i"; ((i++)); sleep 1; done
```

#### Wazuh agent configuration

Add a `<localfile>` block to `/var/ossec/etc/ossec.conf` on the collection host:

```xml
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/*.log</location>
  </localfile>
</ossec_config>
```

#### rsyslog configuration

Create `/etc/rsyslog.d/remote.conf` to forward remote syslog to a file:

```
module(load="imudp")
module(load="imtcp")

template(name="RemoteSyslog" type="string" string="%timereported:::date-rfc3164% %HOSTNAME% %app-name%[%procid%]: %msg%\n")

ruleset(name="remote_syslog") {
    action(type="omfile" file="/var/log/remote-syslog.log" template="RemoteSyslog")
}

input(type="imudp" port="514" ruleset="remote_syslog")
input(type="imtcp" port="514" ruleset="remote_syslog")
```

> **Note:** The template above reformats a generic test line for illustration. For syslog from network devices, use the `%rawmsg%` template from [Option B](#option-b-rsyslog--log-file--logcollector) instead, so the original line reaches the decoders unchanged.

Remote logs appear in the output file:

```bash
ubuntu@ubuntu-VirtualBox:~$ tail -f /var/log/remote-syslog.log
Jun  8 16:12:58 ubu24-2 ubuntu[-]: New remote log 22
Jun  8 16:12:59 ubu24-2 ubuntu[-]: New remote log 23
Jun  8 16:13:00 ubu24-2 ubuntu[-]: New remote log 24
Jun  8 16:13:01 ubu24-2 ubuntu[-]: New remote log 25
```

Events visible in the dashboard:

![Events generated by rsyslog in Wazuh 5.x — Option B](../../images/syslog-input/5x-rsyslog-file-event.png)
