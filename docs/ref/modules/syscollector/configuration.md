# Syscollector Configuration Reference

Complete configuration reference for the Syscollector module that collects system inventory information including hardware, OS, packages, processes, network configuration, and more.

**Configuration file:** `/var/ossec/etc/ossec.conf` (agent)

**XML Section:** `<wodle name="syscollector">`

**Module:** Agent-only

**Internal Options:** None

For module overview and architecture, see [Syscollector Module](README.md).

> **Important:** Syscollector only collects inventory. Vulnerability detection runs on the manager. Syscollector sends the OS, packages and hotfixes tables, which feed it, through a second sync protocol instance of its own (`syscollector_vd`), configured by the same `<synchronization>` block.

---

## Configuration Options

### Basic Module Settings

#### disabled

Enable or disable the Syscollector module.

- **Default value:** `no`
- **Allowed values:** `yes`, `no`
- **Note:** When disabled, no inventory scans are performed. If the Syscollector database already exists, the module notifies the manager to remove the agent's inventory indices and then deletes its local databases

#### interval

How frequently the module performs inventory scans.

- **Default value:** `1h`
- **Allowed values:** Positive time period up to `4294967294` seconds; `0` and larger values are rejected
- **Note:** Accepts time suffixes: `s` (seconds), `m` (minutes), `h` (hours), `d` (days)

#### scan_on_start

Perform an inventory scan when the agent starts.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Provides immediate inventory after agent startup

#### max_eps

Maximum events per second for stateless/real-time inventory events.

- **Default value:** `50`
- **Allowed values:** `0` to `1000000`
- **Note:** `0` is accepted but has no effect: the module keeps the default of `50`, and there is no unlimited setting. This limit applies only to stateless inventory events, not synchronization messages.

#### notify_first_scan

Generate events during the initial inventory scan.

- **Default value:** `no`
- **Allowed values:** `yes`, `no`
- **Note:** When `no`, suppresses events during first scan and only reports changes after baseline establishment. Applies only to the agent's very first scan ever, since installation — it does not reoccur on later restarts.

### Inventory Categories

#### hardware

Collect CPU, memory and serial number information.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Includes the processor (name, cores, speed), memory (total, free, used) and the serial number

#### os

Collect operating system details.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Includes OS name, version, architecture, and kernel information

#### network

Collect network interfaces and configuration.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Includes interface details, IP addresses, MAC addresses, and network protocols

#### packages

Collect installed software packages.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Package collection varies by platform (RPM, DEB, .pkg, Homebrew, MSI, etc.)

#### ports

Collect open network ports.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Accepts an optional `all` attribute (`yes` or `no`, default `no`). With `no`, only TCP ports in the listening state are collected; with `yes`, every TCP port. UDP ports are always collected. Containers apply it to a different set of sockets, see [Container Inventory](#container-inventory).

#### processes

Collect running processes.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Includes process name, PID, parent PID, state, CPU times, start time and command line arguments

#### users

Collect system user accounts.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Includes username, UID, group membership, and home directory

#### groups

Collect system groups.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Includes group name, GID, and member users

#### services

Collect system services.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Platform-specific: systemd units (Linux), services (Windows), launchd (macOS)

#### browser_extensions

Collect browser add-ons and extensions.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Browsers and their `browser.name` values, per platform:
  - Linux: Chrome (`chrome`, `chrome_beta`, `chrome_dev`), Brave (`brave`), Chromium (`chromium`), Yandex (`yandex`), Opera (`opera`), Vivaldi (`vivaldi`) and Firefox (`firefox`)
  - macOS: the Linux list plus Chrome Canary (`chrome_canary`), Edge (`edge`, `edge_beta`), Arc (`arc`), Comet (`comet`) and Safari (`safari`)
  - Windows: the Linux list plus Chrome Canary (`chrome_canary`), Edge (`edge`, `edge_beta`), Comet (`comet`) and Internet Explorer (`ie`)

#### hotfixes

Collect Windows updates and hotfixes.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** Windows only - includes KB updates and patches

---

## Container Inventory

Per-container inventory (processes, ports, packages, users, groups, OS, network
interfaces/protocols/addresses, hardware) for every container the Container
Instances module reports. Linux only.

**XML Section:** `<container_security><syscollector>`, not the `<wodle name="syscollector">` block.
It reads containers from the Container Instances module, so the same
`<container_security>` section needs a `<container_instances>` block for the
runtime in use. Rows are written to the same tables as the host's own,
distinguished by `container_id`, through one scoped DBSync transaction per
container — so change detection and deletion are per container, not per node.

The collectors enabled in the `<wodle name="syscollector">` block apply to
containers too: with `<ports>no</ports>`, for example, container ports are not
read or reported. The ones already stored are removed when the agent starts,
once the manager confirms the clean-up, as the host's are. With every collector
disabled, there is no container inventory.

Container rows use the same names and formats as the host's, but hold less:
ports have no queue sizes, the operating system has no hostname and only the
release of the kernel, users have no login data, network protocols are only the
IPv4 default routes and do not tell whether DHCP is used, and packages are only
those of the image's package manager, not Python or Node.js ones.

A container's operating system is read from its own `/etc/os-release`, or from
`/usr/lib/os-release` when the first is missing or has none of the values read,
and its codename also from `/etc/centos-release`. The files are parsed as on the
host. The version is `VERSION`, or `VERSION_ID` when there is no `VERSION`, and
the major, minor and patch numbers are split from it. When `VERSION` has no
major or no minor number, they are split from `VERSION_ID` instead. A version
longer than 256 characters is not split. A container has no operating system
record when it has neither `os-release` file, or when `/etc/os-release` exists
but cannot be read.

A container's users and groups are read from its own `/etc/passwd` and
`/etc/group`, and their membership is reported as on the host: a group's users
include those whose primary group it is, and a user's groups start with its
primary group. Accounts from a directory service (LDAP, SSSD) configured inside
the container are not included.

The password status, hash algorithm, dates and day limits of a user are read
from the container's `/etc/shadow`; the hash itself is never stored or sent. A
user without an entry there, or a container without that file, has an empty
status, algorithm and expiration date, and 0 in the other fields, as on the
host.

A container's ports are its listening sockets: TCP sockets in the listening
state, and UDP sockets that are bound but not connected, on a port below the
container's ephemeral range (`net.ipv4.ip_local_port_range` in the container's
network namespace, or 32768 when it cannot be read). Connections and the
sockets a client uses to send, such as a DNS lookup, are not reported, and
neither is a UDP server on a port inside the ephemeral range or one that
connects its socket to a single peer. With `<ports all="yes">` in the
`<wodle name="syscollector">` block, which the configuration installed with
the agent sets, every socket is reported except TCP sockets in `TIME_WAIT`,
which remain for 60 seconds after a connection closes. Sockets with the same
address, port and inode, such as connections a listener has not accepted yet,
are reported once, as the first of them in the kernel's socket table, so the
one reported can change between scans.

A container is inventoried on the `interval` below, and as soon as the Container
Instances module reports it added, changed or removed.

### enabled

Enable or disable container inventory.

- **Default value:** `yes` when the `<syscollector>` block is present; container
  inventory is off when the block is absent
- **Allowed values:** `yes`, `no`
- **Note:** Disabling it removes any container rows already in the database,
  once. An invalid value disables container inventory and logs an error.

### interval

How often every container is inventoried, independent of the wodle's `interval`.

- **Default value:** `0`
- **Allowed values:** `0` (follow the wodle's `interval`), or a positive interval
  with the same `d`/`h`/`m`/`s` suffixes
- **Note:** A container's whole lifetime can be far shorter than a sensible host
  `interval`. Setting this gives the container pass its own deadline, served by
  the same thread, so it adds no thread and no second database handle. An
  invalid value disables container inventory and logs an error.
- **Cost:** each pass re-reads every live container's inventory. Under a short
  interval on a node with many containers that is the dominant cost of the
  module, so prefer the largest value that still catches the workloads you care
  about (for example `5m` for short-lived batch pods, and the default for
  long-running services).

**Example:**
```xml
<container_security>
    <container_instances>
        <enabled>yes</enabled>
        <type>docker</type>
    </container_instances>
    <syscollector>
        <enabled>yes</enabled>
        <interval>15m</interval>
    </syscollector>
</container_security>
```

### Changes inside a container

When container inventory is enabled together with `<packages>`, `<users>`,
`<groups>`, `<os>`, `<ports>` or `<processes>`, changes to those inside a
container are re-read without waiting for the `interval`. Only the tables a change can affect are read again.

Installing, upgrading or removing a package needs `<packages>`, and re-reads that
container's packages and services. A package manager locks its
database while it writes it (dpkg and apt, apk, and rpm with dnf, yum,
microdnf and zypper), and the container is refreshed as soon as the process that took the
lock exits: for apt, `apt-get` itself rather than the `dpkg` runs it starts.
Each transaction is read once it is complete and its changes are
reported right away, and a process that keeps a lock open holds back no other
install. A script that runs several installs in a row can have some of them read
together, as described below.
Read-only queries (`dpkg -l`, `rpm -q`, `apk info`) take no lock and cause no
refresh. The new inventory state reaches the indexer on the next
synchronization cycle.

Adding, changing or removing a user or group needs `<users>` or `<groups>`
(either one watches all the files). Any write, truncation, rename or removal of
`/etc/passwd`, `/etc/group` or `/etc/shadow` re-reads that container's users and
groups about 2 seconds later, which covers tools that replace the file
(`useradd`, `groupadd`, `usermod`, `userdel`, `adduser`, `passwd`, `chpasswd`,
`vipw`), edits in place (`echo ... >> /etc/passwd`) and the users a package's
install scripts add.
Further changes that complete within those seconds are read by the same
refresh. Read-only lookups (`id`, `getent`, logins) cause no refresh. A write
that does not replace the file and completes after the refresh has run, such as
one taking more than 2 seconds, is read at the `interval`.

A change to the system record needs `<os>`. A write, rename or removal of
`/etc/os-release` or `/usr/lib/os-release` re-reads that container's OS record
about 2 seconds later, the same way: when an upgrade of the distribution's
release package replaces the file, or when it is edited by hand. A change to
`/etc/centos-release` alone is read at the `interval`.

A service starting or stopping needs `<ports>`. A TCP socket that starts or
stops listening, or a UDP socket bound to a port it chose that is bound or
closed, re-reads that container's ports about 2 seconds later, so a service
that opens several listeners, or restarts, is read once. Connections, the
sockets a client lets the system give a port to (a DNS lookup, `curl`), and a
`listen()` or `bind()` that fails cause no refresh. A program that binds a UDP
port it picks for each request looks like a service starting and stopping: a
DNS forwarder that sends each query from a random port it binds has its
container's ports re-read about every 2 seconds while it forwards queries. A
container on the host network shares the host's sockets and has no ports of its
own, so its refresh reads nothing. A socket that a process outside the
container opens in the container's network namespace, or a listener that one
closes (such as `ss -K` on the host), is read at the `interval`, and so is a
bound UDP socket that connects to a single peer or disconnects from it.

A process starting or ending needs `<processes>`. A process that has run for 5
seconds inside a container re-reads that container's processes about 2 seconds
later, and so does its exit, or the program it later runs in its place (an
entrypoint script that starts its server with `exec`). A process that ends
sooner, such as a health check, a probe or a quick `docker exec`, causes no
refresh, and a refresh made for these changes leaves out the processes that have
run for less than 5 seconds, so such a process is not reported. For these
changes a container's processes are re-read at most every 30 seconds, so a
server that replaces its workers every few seconds, or a build that starts
hundreds of processes, has them re-read every 30 seconds while it does. A
process that has exited but is not yet reaped by its parent is read as a zombie
until the next refresh. A short-lived process that a refresh of every table
reads, such as the one at a container's start, stays in the inventory until the
container's processes are next read. When process records are lost, or more than
256 processes younger than 5 seconds are running, the container's processes are
read once those can have run for 5 seconds; a process that starts after that and
is not tracked is read when they are next read. A process that renames itself or
rewrites its command line without running a new program (a PostgreSQL backend
showing its current query), and one that a process outside the container moves
into it without running a new program, are read at the `interval`.

However often a container changes, at least 2 seconds pass between the end of
one of these refreshes and its next one, and the changes made meanwhile are read
by that next one. A container that keeps rewriting a large package database is
therefore not read without pause. Other containers do not wait for it.

A change to a container's CPU or memory limit, which the runtime makes on the
host (`docker update --cpus` or `--memory`, or an in-place resize of a
Kubernetes pod once the node has applied it), re-reads that container within
seconds. With `<hardware>`, its hardware row then shows the new limit, and a
container with no limit shows the host's CPU count and memory. Swap limits and
memory reservations cause no refresh.

Changes made before a container is watched, as it starts or while the agent
starts, are read by its first scan: the start-up scan, or the first `interval`
when `scan_on_start` is off. A transaction still running then is completed by
the next `interval` pass. A service that an init system inside the container
starts in a cgroup of its own, such as a systemd unit, is watched once the
Container Instances module reports that cgroup; what it changes before then is
read at the `interval`.

A container's files are read up to a size: 4 MiB for `/etc/passwd`,
`/etc/group` and `/etc/shadow`, 64 KiB for `os-release`, 1 MiB for a systemd
unit or a file under `/var/lib/dpkg/status.d`, 32 MiB for the dpkg and apk databases and 512 MiB for
an rpm database with its write-ahead log. A file over its limit, or one that is
not a regular file, such as a named pipe or a device, is treated as if the
container did not have it. These limits apply too:

- A container with more than 100,000 users, groups or packages is reported with
  none of them.
- When the group lists of a container's users add up to more than 64 MiB, its
  users are reported without groups.
- A container whose rpm database has a record over 32 MiB, or more than 32 MiB of
  package data, is reported without packages.
- A directory with more than 4096 entries is not read, and neither are the files
  under `/var/lib/dpkg/status.d` past a total of 32 MiB.

All of these are logged:

```
WARNING: Container inventory: left out data of <table> of container <id>: a file is not of the expected type, or the data is over a limit.
```

A systemd unit over its limit or that is not a regular file, such as a masked
one, is reported without its description and executable, and is not logged. When
the agent itself cannot read a file, for example because the disk is full, or an
rpm database is inconsistent or, for sqlite, takes more than 30 seconds to read,
the rows already stored are kept and this is logged:

```
WARNING: Container inventory: could not read the files behind <table> of container <id>; its stored rows are kept.
```

Both are logged as warnings at most once a day for each container and table, and
as debug messages otherwise.

Symbolic links inside a container are followed within its own file system. This
needs the `openat2` system call, available since Linux 5.6. On a kernel without
it, an absolute symbolic link is followed on the host instead, so the content of
the host's file can be reported for the container.

FIM does not resolve the paths it monitors in containers this way: when a
directory in the middle of a monitored path is an absolute link, FIM can report
files of the host.

Images without a package manager, which list their packages under
`/var/lib/dpkg/status.d`, are inventoried but not watched: nothing inside such a
container can change that list. Debian 9 and older images, whose apt and dpkg
take no frontend lock (`/var/lib/dpkg/lock-frontend`), have their packages
re-read at the `interval` only. An image whose `/etc/passwd`, `/etc/group` or
`/etc/shadow` is a symbolic link is not watched for changes to that file.

Lock use, file changes, listening sockets and processes are detected with eBPF
and are Linux only. When the eBPF engine cannot be used, this is logged once and
container inventory keeps its `interval` and the Container Instances
notifications:

```
INFO: Container inventory: eBPF change detection is not available (<reason>); container changes are picked up by the periodic pass.
```

When only listening sockets cannot be watched, for example on a kernel that
builds IPv6 as a module and has not loaded it, the other changes still are, and
this is logged instead:

```
INFO: Container inventory: eBPF detection of listening ports is not available (<reason>); container ports are picked up by the periodic pass.
```

The same applies to processes:

```
INFO: Container inventory: eBPF detection of process changes is not available (<reason>); container processes are picked up by the periodic pass.
```

When more containers run than the kernel's event filter can hold, the other
changes are watched by receiving every event on the host, which costs CPU.
Processes are not: their detection stops, and this is logged once:

```
WARNING: Container inventory: the kernel event filter is full, so eBPF detection of process changes stopped; container processes are picked up by the periodic pass.
```

---

## Synchronization Configuration

The synchronization feature enables persistent inventory state management through the Agent Sync Protocol. This section is wrapped in `<synchronization>` tags within the wodle configuration.

### enabled

Enable or disable Syscollector synchronization persistence.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Note:** When disabled, Syscollector only generates stateless events without persistence
- **Note:** A `max_eps` element inside `<synchronization>` (accepted by 4.x) is ignored and reported at INFO level

### interval

How often to trigger synchronization with the manager.

- **Default value:** `300` (5 minutes)
- **Allowed values:** `1` to `4294967295` seconds; time suffixes (`s`, `m`, `h`, `d`, `w`) are accepted
- **Note:** Lower values provide faster synchronization but increase manager load. Higher values reduce network traffic but delay inventory delivery.

### integrity_interval

Time between integrity checks for each inventory table.

- **Default value:** `86400` (24 hours)
- **Allowed values:** `0` to `4294967295` seconds; time suffixes (`s`, `m`, `h`, `d`, `w`) are accepted. There is no minimum, and `0` does not disable the check: each table is then validated after every successful synchronization
- **Note:** Each enabled inventory table (osinfo, hwinfo, packages, processes, ports, network_iface, network_protocol, network_address, users, groups, services, browser_extensions and, on Windows, hotfixes) is checked independently. When the interval elapses for a table:
  1. Agent calculates checksum-of-checksums for the table
  2. Sends checksum to manager for validation
  3. If checksums match: integrity confirmed, `last_sync_time` updated
  4. If checksums mismatch: full table recovery initiated (all rows sent to manager)

---

## Internal Options

Syscollector has no agent internal options. The per-index document limits are manager internal options (`syscollector.<type>_limit`) that the manager sends to the agent; see the [`startup` response](../remoted/https-events-api.md#startup) and [Document Limits](architecture.md#document-limits).

---

## Configuration Examples

### Default Configuration

Standard configuration for most deployments:

```xml
<wodle name="syscollector">
    <disabled>no</disabled>
    <interval>1h</interval>
    <scan_on_start>yes</scan_on_start>

    <!-- Inventory categories -->
    <hardware>yes</hardware>
    <os>yes</os>
    <network>yes</network>
    <packages>yes</packages>
    <ports all="no">yes</ports>
    <processes>yes</processes>
    <users>yes</users>
    <groups>yes</groups>
    <services>yes</services>
    <browser_extensions>yes</browser_extensions>
    <hotfixes>yes</hotfixes>

    <!-- Rate limiting -->
    <max_eps>50</max_eps>
    <notify_first_scan>no</notify_first_scan>

    <!-- Synchronization -->
    <synchronization>
        <enabled>yes</enabled>
        <interval>300</interval>
        <integrity_interval>86400</integrity_interval>
    </synchronization>
</wodle>
```

### Performance Optimized (Minimal Configuration)

Reduce resource usage by disabling resource-intensive scans:

```xml
<wodle name="syscollector">
    <disabled>no</disabled>
    <interval>24h</interval>
    <scan_on_start>yes</scan_on_start>

    <!-- Core inventory only -->
    <hardware>yes</hardware>
    <os>yes</os>
    <packages>yes</packages>

    <!-- Disable resource-intensive scans -->
    <network>no</network>
    <processes>no</processes>
    <ports>no</ports>
    <users>no</users>
    <groups>no</groups>
    <services>no</services>
    <browser_extensions>no</browser_extensions>
    <hotfixes>no</hotfixes>

    <synchronization>
        <enabled>yes</enabled>
    </synchronization>
</wodle>
```

### Security-Focused Configuration

Emphasize security-relevant inventory data:

```xml
<wodle name="syscollector">
    <disabled>no</disabled>
    <interval>1h</interval>
    <scan_on_start>yes</scan_on_start>

    <!-- Security-relevant categories -->
    <hardware>yes</hardware>
    <os>yes</os>
    <packages>yes</packages>
    <ports all="yes">yes</ports>
    <users>yes</users>
    <groups>yes</groups>
    <services>yes</services>
    <hotfixes>yes</hotfixes>

    <!-- Optional categories -->
    <network>no</network>
    <processes>no</processes>
    <browser_extensions>no</browser_extensions>

    <synchronization>
        <enabled>yes</enabled>
    </synchronization>
</wodle>
```

### High-Frequency Monitoring

For environments with frequent inventory changes:

```xml
<wodle name="syscollector">
    <disabled>no</disabled>
    <interval>5m</interval>
    <scan_on_start>yes</scan_on_start>

    <!-- Focus on dynamic data -->
    <processes>yes</processes>
    <ports>yes</ports>
    <services>yes</services>

    <!-- Static data less frequently needed -->
    <hardware>no</hardware>
    <os>no</os>
    <network>no</network>
    <packages>no</packages>
    <users>no</users>
    <groups>no</groups>
    <browser_extensions>no</browser_extensions>
    <hotfixes>no</hotfixes>

    <!-- Increased throughput -->
    <max_eps>100</max_eps>

    <synchronization>
        <enabled>yes</enabled>
        <interval>120</interval>         <!-- Sync every 2 minutes -->
        <integrity_interval>3600</integrity_interval>  <!-- Check integrity every hour -->
    </synchronization>
</wodle>
```

### High-Performance Synchronization

Optimized for large-scale deployments with fast networks:

```xml
<wodle name="syscollector">
    <disabled>no</disabled>
    <interval>1h</interval>
    <scan_on_start>yes</scan_on_start>

    <!-- All categories enabled -->
    <hardware>yes</hardware>
    <os>yes</os>
    <network>yes</network>
    <packages>yes</packages>
    <ports all="yes">yes</ports>
    <processes>yes</processes>
    <users>yes</users>
    <groups>yes</groups>
    <services>yes</services>
    <browser_extensions>yes</browser_extensions>
    <hotfixes>yes</hotfixes>

    <max_eps>200</max_eps>
    <notify_first_scan>no</notify_first_scan>

    <synchronization>
        <enabled>yes</enabled>
        <interval>120</interval>
        <integrity_interval>43200</integrity_interval>  <!-- 12 hours -->
    </synchronization>
</wodle>
```

---

## Platform-Specific Notes

### Windows

- **hotfixes:** Windows-specific category for KB updates and patches
- **packages:** Includes MSI packages and Windows installed programs
- **services:** Windows services from Service Control Manager
- **Configuration file:** `C:\Program Files (x86)\ossec-agent\ossec.conf`

### Linux

- **packages:** Varies by distribution (RPM, DEB, APK, etc.)
- **services:** Typically systemd units on modern distributions
- **hotfixes:** Not applicable (the option is ignored with a warning)
- **Configuration file:** `/var/ossec/etc/ossec.conf`

### macOS

- **packages:** Includes .pkg files and Homebrew packages
- **services:** launchd services and agents
- **hotfixes:** Not applicable (the option is ignored with a warning)
- **Configuration file:** `/Library/Ossec/etc/ossec.conf`

### All Platforms

- **browser_extensions:** The browsers collected differ per platform; see [`browser_extensions`](#browser_extensions)
- **network:** Includes IPv4 and IPv6 interfaces and addresses

---

## Event Rate Control

The module-level `max_eps` limits the stateless inventory change events:

```xml
<max_eps>50</max_eps>
```

Synchronization messages are not limited by this option.

---

## Validation and Monitoring

### Validate Configuration

Test the configuration before applying it (Linux and macOS; use `/Library/Ossec` on macOS). `wazuh-modulesd` is the daemon that reads the `syscollector` wodle, so its `-t` is the one that checks it:

```bash
/var/ossec/bin/wazuh-modulesd -t
```

The Windows agent runs the modules inside `wazuh-agent.exe`, which has no `-t` option.

### Monitor Syscollector Activity

View module logs:

```bash
# Linux/Unix
tail -f /var/ossec/logs/ossec.log | grep syscollector

# Windows
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Wait | Select-String "syscollector"
```

### Check Synchronization Status

Monitor synchronization events in the agent log:

```bash
tail -f /var/ossec/logs/ossec.log | grep -E "syscollector|dbsync"
```

---

## Troubleshooting

### No Inventory Data Collected

**Check module is enabled:**
```bash
grep -A2 'wodle name="syscollector"' /var/ossec/etc/ossec.conf
```

**Verify scan interval:**
```bash
grep -A5 'wodle name="syscollector"' /var/ossec/etc/ossec.conf | grep interval
```

**Force manual scan:**
```bash
# Restart agent to trigger scan_on_start
/var/ossec/bin/wazuh-control restart
```

### Synchronization Not Working

**Check synchronization is enabled:**
```bash
grep -A10 '<synchronization>' /var/ossec/etc/ossec.conf
```

**Verify agent-manager connectivity** (`status='connected'` when the agent is connected):
```bash
grep "^status=" /var/ossec/var/run/wazuh-agentd.state
```

**Check for sync errors:**
```bash
grep -i "sync.*error" /var/ossec/logs/ossec.log
```

### High CPU or Memory Usage

**Reduce scan frequency:**
```xml
<interval>24h</interval>  <!-- Increase from default 1h -->
```

**Disable resource-intensive categories:**
```xml
<processes>no</processes>
<ports>no</ports>
<browser_extensions>no</browser_extensions>
```

**Adjust rate limiting:**
```xml
<max_eps>25</max_eps>  <!-- Reduce from default 50 -->
```

### Integrity Check Failures

**Increase integrity interval:**
```xml
<synchronization>
    <integrity_interval>172800</integrity_interval>  <!-- 48 hours -->
</synchronization>
```

---

## See Also

- [Syscollector Module](README.md) - Module overview and features
- [Syscollector Architecture](architecture.md) - Technical architecture and design
- [Syscollector Events](events.md) - Event format and structure
- [Syscollector Database Schema](database-schema.md) - Database tables and fields
- [Agent Configuration Reference](../../configuration/agent/README.md) - All agent configuration options
