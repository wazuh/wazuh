# File Integrity Monitoring Configuration Reference

Complete configuration reference for the File Integrity Monitoring (FIM) module.

File Integrity Monitoring (FIM) is a core security capability in Wazuh that tracks changes to files, directories, and Windows registry entries. The FIM engine, implemented through the **syscheck** module, detects unauthorized modifications, deletions, or creations that could indicate a compromise, misconfiguration, or policy violation.

FIM operates in two complementary modes:

- **Scheduled scans**: Periodic baseline comparisons triggered by the `frequency` setting
- **Real-time monitoring**: Continuous event-driven monitoring via `realtime` or `whodata` directory attributes

For module overview and architecture, see [File Integrity Monitoring Overview](README.md) and [Architecture](architecture.md).

---

## Metadata

**Configuration file:** `/var/ossec/etc/ossec.conf` (agent only; the manager does not run FIM), then the `agent.conf` the agent receives through [centralized configuration](../agent-management/centralized-configuration.md)

**XML Section:** `<syscheck>`

**Module:** Agent-only (`wazuh-syscheckd`)

**Internal Options:** `syscheck.*`

An element under `<syscheck>` that is neither an option below nor one of the [deprecated options](#deprecated-options) is a configuration error (`(1230): Invalid element in the configuration: '<element>'.`). When the configuration has no `<syscheck>` block at all, FIM is disabled.

A configuration error does not stop the agent: `wazuh-syscheckd` logs `(1207): syscheck remote configuration in '<file>' is corrupted.` and runs with FIM [disabled](#disabled), which also clears the agent's FIM state on the manager. Check a change first with `/var/ossec/bin/wazuh-syscheckd -t`, which fails on it.

---

## sregex patterns

With `type="sregex"`, `nodiff` and `ignore` take an `sregex` pattern (`OSMatch` internally), and so does the `restrict` attribute of `directories`. It is not a regular expression:

- `|` separates alternatives. The pattern matches when any alternative matches.
- `^` at the start of an alternative anchors it to the start, and `$` at its end anchors it to the end. Without them, the alternative matches anywhere.
- `!` as the first character of the whole pattern negates it: the pattern matches when no alternative matches.
- Every other character is literal, including `.`, `*` and `\`. There are no escapes, character classes or wildcards: `\.pem$` matches only paths that end in `\.pem`, so write `.pem$`.
- Matching is case-insensitive.
- Patterns are matched against the full path of the file or directory, for example `/etc/ssl/private/server.key`.

---

## Configuration Options

### diff

Configures diff-related settings for change reporting. This block contains sub-elements.

```xml
<diff>
  <disk_quota>
    <enabled>yes</enabled>
    <limit>1GB</limit>
  </disk_quota>
  <file_size>
    <enabled>yes</enabled>
    <limit>50MB</limit>
  </file_size>
  <nodiff>/etc/ssl/private.key</nodiff>
</diff>
```

#### diff > disk_quota

Limits the total size of the compressed snapshots used for diff operations when `report_changes` is enabled. They are stored under `queue/diff/file` (files) and `queue/diff/registry` (registry values). Once the limit is reached, diff information is suppressed from alerts until disk usage drops below the threshold.

| Sub-element | Default | Allowed values | Description |
|---|---|---|---|
| `enabled` | `yes` | `yes`, `no` | Enable or disable the disk quota limit |
| `limit` | `1GB` | Any positive number followed by `KB`, `MB`, `GB` or `TB` (a bare number is KB; minimum 1 KB) | Maximum allowed size |

#### diff > file_size

Limits the maximum individual file size eligible for diff reporting. Files exceeding this threshold will not include diff output in alerts until their size falls back under the limit.

| Sub-element | Default | Allowed values | Description |
|---|---|---|---|
| `enabled` | `yes` | `yes`, `no` | Enable or disable the per-file size limit |
| `limit` | `50MB` | Any positive number followed by `KB`, `MB`, `GB` or `TB` (a bare number is KB; minimum 1 KB) | Maximum file size for diff |

While `file_size` is enabled, a `disk_quota` limit lower than the `file_size` limit is raised to it.

#### diff > nodiff

List of files (one per line) for which diff content must never be computed or sent in alerts. This prevents sensitive data — such as private keys, credentials, or database config files — from leaking through alerts.

- **Allowed values:** Any file path
- **Attribute: `type`** — `sregex` to match multiple files with an [`sregex` pattern](#sregex-patterns)

```xml
<nodiff>/etc/ssl/private.key</nodiff>
<nodiff type="sregex">.key$|.pem$|password</nodiff>
```

A `<nodiff>` written directly under `<syscheck>`, as older configurations do, is still read the same way. For a file matched by `nodiff`, the event's `content_changes` is `Diff truncated due to 'nodiff' configuration detected for this file.`

#### diff > registry_nodiff (Windows only)

Same as `nodiff` but for Windows registry values. The path must include the value name.

- **Allowed values:** Any registry path including the value name
- **Attribute: `type`** — `sregex` to match multiple registry values with an [`sregex` pattern](#sregex-patterns)
- **Attribute: `arch`** — `32bit` (default), `64bit`, `both` to select the Windows registry view

```xml
<registry_nodiff>HKEY_LOCAL_MACHINE\SOFTWARE\test_key\value_name</registry_nodiff>
<registry_nodiff type="sregex">password</registry_nodiff>
<registry_nodiff arch="64bit">HKEY_LOCAL_MACHINE\SOFTWARE\test_key\value_name</registry_nodiff>
```

---

### directories

Defines which directories to monitor. This is the primary configuration element for FIM on Linux, Unix, macOS, and Windows.

- **Default value:** none; the shipped `ossec.conf` sets its own list per OS: the generic Linux/Unix one `<directories>/etc,/usr/bin,/usr/sbin</directories>` and `<directories>/bin,/sbin,/boot</directories>`, the Ubuntu and Red Hat family ones `/etc,/usr/bin,/usr/sbin` and `/boot`, macOS `/private/etc,/usr/bin,/usr/sbin` and `/bin,/sbin`
- **Allowed values:** Any directory path or environment variable

**Rules:**
- Multiple directories can be comma-separated on a single line, or defined across multiple `<directories>` lines
- All subdirectories and files within a monitored path are included recursively (up to `recursion_level`)
- A maximum of **64 comma-separated directories** per line; the rest are discarded with warning `(6930)`
- Wildcard characters `?` and `*` (and `[...]` on Linux/Unix) are supported and are re-evaluated on each scheduled scan
- Drive letters without a trailing backslash are valid on Windows (e.g., `D:`)
- On Windows, a network path is not monitored: it is skipped with warning `(9801): Network path not allowed in configuration.`
- An unknown attribute is ignored with warning `(6701)`; an invalid value of a known attribute discards the whole `<directories>` entry with a warning

```xml
<directories>/etc,/usr/bin,/usr/sbin</directories>
<directories>/bin,/sbin,/boot</directories>
<directories realtime="yes">/var/www/html</directories>
<directories whodata="yes" report_changes="yes">/home</directories>
```

#### Directory Attributes

| Attribute | Default | Allowed values | Description |
|---|---|---|---|
| `realtime` | `no` | `yes`, `no` | Enable real-time (inotify/Windows) monitoring. Applies to directories only, not individual files. |
| `whodata` | `no` | `yes`, `no` | Enable who-data monitoring to capture the user, process, and program triggering each change. When both `whodata` and `realtime` are `yes`, `whodata` is used. |
| `report_changes` | `no` | `yes`, `no` | Report the actual diff of changed text files in alerts. |
| `diff_size_limit` | the [`file_size`](#diff--file_size) `limit` (`50MB`) | Positive number + `KB`/`MB`/`GB`/`TB` (a bare number is KB; minimum 1 KB) | Per-directory override for the maximum file size eligible for diff reporting. |
| `check_all` | `yes` | `yes`, `no` | Master toggle for all `check_*` attributes below. Setting to `no` disables all checks; individual `check_*` attributes can then re-enable specific ones. |
| `check_sum` | `yes` | `yes`, `no` | Shorthand to enable/disable MD5, SHA-1, and SHA-256 hashing simultaneously. |
| `check_md5sum` | `yes` | `yes`, `no` | Check the MD5 hash. |
| `check_sha1sum` | `yes` | `yes`, `no` | Check the SHA-1 hash. |
| `check_sha256sum` | `yes` | `yes`, `no` | Check the SHA-256 hash. |
| `check_size` | `yes` | `yes`, `no` | Check the file size. |
| `check_owner` | `yes` | `yes`, `no` | Check the file owner: UID and user name. On Windows, the owner's SID and account name. |
| `check_group` | `yes` | `yes`, `no` | Check the group owner: GID and group name. UNIX only: no group is collected for files on Windows. |
| `check_perm` | `yes` | `yes`, `no` | Check file/directory permissions. On Windows, lists allowed and denied permissions per user or group (NTFS partitions only). |
| `check_attrs` | `yes` | `yes`, `no` | Check file attributes. Windows only. |
| `check_mtime` | `yes` | `yes`, `no` | Check the file modification time. |
| `check_inode` | `yes` | `yes`, `no` | Check the file inode. Available on UNIX. On Windows, inode is always `0`. |
| `check_device` | `yes` | `yes`, `no` | Check the file device identifier. Available on UNIX only. |
| `restrict` | N/A | `sregex` | Limit monitoring to files whose full path matches the given [`sregex` pattern](#sregex-patterns). |
| `tags` | N/A | Comma-separated strings | Attach custom tags to all alerts from this directory. Spaces, `!` and `:` are removed from the value. |
| `recursion_level` | `syscheck.default_max_depth` (`256`) | Integer `0`–`320` | Maximum recursion depth. `0` means only the top-level directory is monitored. A value above `320` is replaced by `syscheck.default_max_depth`, not clamped. |
| `follow_symbolic_link` | `no` | `yes`, `no` | UNIX only. When enabled, symbolic links are followed and the linked content is monitored. When disabled, the link itself is monitored. |

#### Attribute Precedence Rules

Some `<directories>` attributes can conflict, such as `check_all` and specific `check_*` flags. Syscheck applies these attributes sequentially in the order they appear, so later attributes can override earlier ones:

```xml
<directories check_all="no" check_sha256sum="yes">/etc</directories>

<directories check_sha256sum="yes" check_all="no">/etc</directories>
```

When a path without wildcards overlaps with a wildcard block, the **non-wildcard** (specific) block takes precedence for that exact path:

```xml
<!-- All user Downloads folders monitored in scheduled mode -->
<directories>C:\Users\*\Downloads</directories>

<!-- vagrant's Downloads folder is monitored in real time (specific rule wins) -->
<directories realtime="yes">C:\Users\vagrant\Downloads</directories>
```

---

### disabled

Disables or enables the entire syscheck module.

- **Default value:** `no` when a `<syscheck>` block is present; without any `<syscheck>` block FIM is disabled
- **Allowed values:** `yes`, `no`

```xml
<disabled>no</disabled>
```

When FIM starts disabled and its local database still holds entries, it asks the manager to clear its FIM indices and deletes its local databases before exiting (see [FIM Disabled Cleanup Flow](architecture.md#fim-disabled-cleanup-flow)).

---

### file_limit

Sets a hard cap on the number of files in the agent's local FIM database. Once the database reaches this limit, a newly discovered file is not added to it and no event is generated for it until the count drops below the limit. The scan that finds the database full logs `(6926): File database is 100% full.`, and the scans that find it at 80% and 90% log `(6038)` and `(6040)`; each is logged once, when the fill level reaches it.

```xml
<file_limit>
  <enabled>yes</enabled>
  <entries>100000</entries>
</file_limit>
```

| Sub-element | Default | Allowed values | Description |
|---|---|---|---|
| `enabled` | `yes` | `yes`, `no` | Enable or disable the file limit |
| `entries` | `100000` | Integer `0`–`2147483647` (digits only; anything else is a configuration error) | Maximum number of files to monitor. `0` removes the limit, as `enabled` `no` does |

This limit is local. How many of those files are synchronized to the indexer (`wazuh-states-fim-files`) is a separate limit set on the manager, `fim.file_limit` (default `30000`); see [Document Limits](architecture.md#document-limits).

---

### frequency

Sets how often syscheck runs a full scheduled scan, in seconds.

- **Default value:** `43200` (12 hours)
- **Allowed values:** Any non-negative integer (seconds; digits only, anything else is a configuration error). A value of `0` or an absurdly large one is accepted silently, not rejected

```xml
<frequency>43200</frequency>
```

The first scan always runs when FIM starts. Setting [`scan_day`](#scan_day) or [`scan_time`](#scan_time) replaces `frequency` with one week (`604800` seconds).

---

### ignore

Files or directories to exclude from monitoring and scanning. Paths that match ignore are not processed by syscheck.

- **Default value:** none; the shipped `ossec.conf` of each OS sets its own list
- **Allowed values:** Any file or directory path
- **Attribute: `type`** — `sregex` to match paths with an [`sregex` pattern](#sregex-patterns)

```xml
<ignore>/etc/mtab</ignore>
<ignore>/etc/hosts.deny</ignore>
<ignore type="sregex">.log$|.swp$</ignore>
```

---

### max_eps

Controls the maximum number of FIM alert events sent to the manager per second. This applies to stateless and real-time events. Setting to `0` disables rate limiting.

- **Default value:** `50`
- **Allowed values:** Integer `0`–`1000000`; an invalid value is ignored with a warning and the default is kept
- **Note:** Synchronization messages are not limited by this option

```xml
<max_eps>50</max_eps>
```

---

### max_files_per_second

Limits the number of files processed per second during a scheduled scan, reducing CPU impact. `0` means no limit.

- **Default value:** `0`
- **Allowed values:** Any non-negative integer (digits only; anything else is a configuration error)

```xml
<max_files_per_second>100</max_files_per_second>
```

---

### notify_first_scan

Controls whether the first scan after each agent start sends stateless events for the differences it finds against the FIM database the agent already holds.

- **Default value:** `no`
- **Allowed values:** `yes`, `no`
- **Note:** With `yes`, the first scan after a start reports only the differences between what it collects and the stored baseline (`added`, `modified`, `deleted`). A file collected with the same attributes as stored produces no event
- **Note:** With `yes`, a configuration change applied by the restart can also report files that did not change on disk: `deleted` for entries that are no longer monitored (for example a removed directory or a new `ignore` rule), `added` for newly covered ones, and `modified` when a setting changes what is collected (for example enabling a `check_*` attribute)
- **Note:** With `yes` and no baseline yet (for example, a first start or a newly added directory), each file the scan adds to the database is reported as `added`, which can produce a high event volume. Windows registry keys and values are compared the same way
- **Note:** With `no`, the first scan after every start sends no stateless event at all, including for files that changed while the agent was stopped. Those changes still reach the indexer through synchronization

```xml
<notify_first_scan>no</notify_first_scan>
```

---

### process_priority

Sets the `nice` value for the syscheck process, controlling CPU scheduling priority.

- **Default value:** `10`
- **Allowed values:** Integer `-20` to `19`

On Linux, `-20` is highest priority and `19` is lowest. On Windows, values are mapped to thread priority constants:

| Linux range | Windows priority |
|---|---|
| -20 to -10 | `THREAD_PRIORITY_HIGHEST` |
| -9 to -5 | `THREAD_PRIORITY_ABOVE_NORMAL` |
| -4 to 0 | `THREAD_PRIORITY_NORMAL` |
| 1 to 5 | `THREAD_PRIORITY_BELOW_NORMAL` |
| 6 to 10 | `THREAD_PRIORITY_LOWEST` |
| 11 to 19 | `THREAD_PRIORITY_IDLE` |

```xml
<process_priority>10</process_priority>
```

---

### registry_ignore (Windows only)

Registry keys to exclude from processing. Ignored keys are skipped during enumeration, so no events are generated for them and no further processing is performed. To exclude values by name, use `registry_ignore_value`, which takes the same `arch` and `type` attributes.

- **Attribute: `arch`** — `32bit` (default), `64bit`, `both`
- **Attribute: `type`** — `sregex` to use a regex pattern

```xml
<registry_ignore>HKEY_LOCAL_MACHINE\Security\Policy\Secrets</registry_ignore>
<registry_ignore type="sregex">\Enum$</registry_ignore>
```

Plain entries are matched as a **case-insensitive prefix**, so one entry covers the whole subtree
below it, and the key is skipped before it is opened. `type="sregex"` uses `OSMatch`, which supports
only `|` (alternatives), `^` (prefix), `$` (suffix) and plain substrings: there are no character
classes and no wildcards, and an `sregex` entry applies to **every** monitored registry entry, not
only to the one it was written for.

The `arch` of an ignore entry must equal the `arch` of the `<windows_registry>` entry it is meant to
filter, and both default to `32bit`. An ignore written with `arch="64bit"` alone never matches a
monitored entry left at the default, and nothing warns about it.

---

### registry_ignore_value (Windows only)

Registry values to exclude from processing. Where `registry_ignore` skips whole keys, this skips
individual values: the key and its other values are still monitored, and no event is generated for
an ignored value.

- **Attribute: `arch`** — `32bit` (default), `64bit`, `both`
- **Attribute: `type`** — `sregex` to use a regex pattern

```xml
<registry_ignore_value>HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\W32Time\Config\LastKnownGoodTime</registry_ignore_value>
<registry_ignore_value type="sregex">\\LastWrite</registry_ignore_value>
```

Each value is matched as `<key path>\<value name>`. Plain entries are a **case-insensitive prefix**
of that string, so an entry that ends in the key path alone ignores every value of that key (and of
its subkeys) while still reporting changes to the keys themselves. `type="sregex"` uses the same
`OSMatch` syntax as `registry_ignore` and also applies to every monitored registry entry. The `arch`
rule of `registry_ignore` applies too: the ignore entry must have the `arch` of the
`<windows_registry>` entry it filters.

---

### registry_limit (Windows only)

Sets a hard cap on the number of registry entries in the agent's local FIM database. The limit applies separately to the registry keys table and to the registry values table. The scan that finds it reached logs `(6927): Registry database is 100% full.` once, as for files.

```xml
<registry_limit>
  <enabled>yes</enabled>
  <entries>100000</entries>
</registry_limit>
```

| Sub-element | Default | Allowed values | Description |
|---|---|---|---|
| `enabled` | `yes` | `yes`, `no` | Enable or disable the registry limit |
| `entries` | `100000` | Integer `0`–`2147483647` (digits only; anything else is a configuration error) | Maximum number of registry keys, and of registry values, to monitor. `0` removes the limit |

As with [`file_limit`](#file_limit), the number of keys and values synchronized to the indexer is a separate manager-side limit (`fim.registry_key_limit`, `fim.registry_value_limit`, default `30000` each).

---

### scan_day

Restricts scheduled scans to specific days of the week.

- **Default value:** N/A
- **Allowed values:** Day names or abbreviations (e.g., `monday`, `thu`), `weekdays` or `weekends`, several separated by commas or spaces (`monday,thursday`). A later `<scan_day>` replaces an earlier one. An invalid value is a configuration error

```xml
<scan_day>thursday</scan_day>
```

The scan runs once on each listed day, after `scan_time` when that is set too. `scan_day` also sets the scan interval to one week, replacing [`frequency`](#frequency).

---

### scan_time

Restricts scheduled scans to a specific time of day. Can be combined with `scan_day`.

- **Default value:** N/A
- **Allowed values:** Time in `HH:MM` or `Xpm`/`Xam` format. An invalid value is a configuration error

```xml
<scan_time>8:30</scan_time>
```

The scan runs once a day, at the first check after that time (on the `scan_day` days when that is set). `scan_time` also sets the scan interval to one week, replacing [`frequency`](#frequency). The first scan at startup still runs, and real-time and who-data monitoring start right after it.

---

### skip_dev

Skips scanning the `/dev` directory. Recommended to leave enabled to avoid high noise from device files.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Platforms:** Linux

```xml
<skip_dev>yes</skip_dev>
```

---

### skip_nfs

Skips scanning network-mounted filesystems (CIFS and NFS). Avoids performance issues and alerts from remote mounts.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Platforms:** Linux

```xml
<skip_nfs>yes</skip_nfs>
```

---

### skip_proc

Skips scanning the `/proc` virtual filesystem.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Platforms:** Linux

```xml
<skip_proc>yes</skip_proc>
```

---

### skip_sys

Skips scanning the `/sys` virtual filesystem.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Platforms:** Linux

```xml
<skip_sys>yes</skip_sys>
```

---

### synchronization

Controls how the agent synchronizes its local FIM database with the manager to ensure consistency. Synchronization is the mechanism that guarantees the manager always reflects the current state of monitored files, even after network interruptions or agent restarts.

```xml
<synchronization>
  <enabled>yes</enabled>
  <interval>300</interval>
  <integrity_interval>86400</integrity_interval>
</synchronization>
```

#### Synchronization Parameters

| Parameter | Default | Allowed values | Description |
|---|---|---|---|
| `enabled` | `yes` | `yes`, `no` | Enable or disable FIM synchronization persistence. When disabled, FIM only generates stateless events. |
| `interval` | `300` (5 minutes) | Any integer ≥ 1, with optional suffix `s`, `m`, `h`, `d`, `w` | How often the agent initiates a sync with the manager. |
| `integrity_interval` | `86400` (24h)| Any integer ≥ 1, with optional suffix `s`, `m`, `h`, `d`, `w` | How often the agent performs a full integrity validation by comparing checksums with the manager. |

Unlike the rest of `<syscheck>`, an invalid value here is ignored with warning `(1235)` and the default is kept, and an unknown element inside `<synchronization>` only logs warning `(1230)`; neither fails the configuration.

**Note:** Database files are stored at fixed paths: `queue/fim/db/fim.db` and `queue/fim/db/fim_sync.db`.

---

### whodata

Configures who-data monitoring options. When a directory is monitored with `whodata="yes"`, FIM captures the user account, process, and program responsible for each change.

```xml
<whodata>
  <provider>audit</provider>
  <restart_audit>yes</restart_audit>
  <audit_key>auditkey1,auditkey2</audit_key>
  <startup_healthcheck>yes</startup_healthcheck>
  <queue_size>16384</queue_size>
</whodata>
```

#### Whodata Parameters

| Parameter | Default | Allowed values | Platforms | Description |
|---|---|---|---|---|
| `provider` | `audit` | `audit`, `ebpf` | Linux | Who-data collection backend. On Windows the option is ignored with warning `(6967)`. |
| `restart_audit` | `yes` | `yes`, `no` | Linux | Restarts Auditd after FIM writes its audisp plugin configuration. With `no`, the configuration is written but Auditd is not restarted, so who-data cannot start until Auditd is restarted. |
| `audit_key` | Empty | Comma-separated strings | Linux (Audit) | FIM will also collect events from Audit that use these keys, enabling integration with existing Audit rules. |
| `startup_healthcheck` | `yes` | `yes`, `no` | Linux (Audit) | Validates at startup that Audit rules can be set and events can be captured. Disabling this may cause silent failures. |
| `queue_size` | `16384` | Integer `10`–`1048576` | Linux | Maximum number of queued who-data events, for both the `audit` and the `ebpf` provider. If the queue fills up, some events may be dropped (the next scheduled scan will recover them). An out-of-range value is a configuration error, and so is the element on Windows. |

**Warning:** Disabling `startup_healthcheck` may result in broken who-data monitoring with no error indication.

Who-data falls back on its own: if the eBPF health check fails, FIM logs `(6959): The eBPF healthcheck has failed. Switching all whodata eBPF configuration to audit.` and uses `audit`; if the Audit who-data engine cannot start, FIM logs `(6913): Who-data engine could not start. Switching who-data to real-time.` and monitors those directories in real time. Any other element inside `<whodata>` is a configuration error.

---

### windows_audit_interval (Windows only)

How often (in seconds) the Windows agent checks that Local Audit Policies and SACLs for who-data monitored directories are still correctly configured.

- **Default value:** `300`; the shipped Windows `ossec.conf` sets `60`
- **Allowed values:** A non-negative integer (digits only). The agent checks only that the value is numeric; no upper bound is enforced. `0` means the default (`300`)

```xml
<windows_audit_interval>300</windows_audit_interval>
```

---

### windows_registry (Windows only)

Defines Windows registry paths to monitor. Supports wildcards (`?` and `*`) for scheduled scans.

```xml
<windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\Classes\Protocols</windows_registry>
<windows_registry arch="both" restrict_value="^some_value_name$">HKEY_LOCAL_MACHINE\Software\Policies</windows_registry>
<windows_registry tags="services-registry">HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services</windows_registry>
<windows_registry arch="64bit" recursion_level="3">HKEY_LOCAL_MACHINE\SYSTEM\Setup</windows_registry>
```

#### Windows Registry Attributes

| Attribute | Default | Allowed values | Description |
|---|---|---|---|
| `arch` | `32bit` | `32bit`, `64bit`, `both` | Registry view (32-bit or 64-bit hive). |
| `tags` | N/A | Comma-separated strings | Custom tags for all alerts from this registry path. |
| `report_changes` | `no` | `yes`, `no` | Report value diffs for supported types: `REG_SZ`, `REG_EXPAND_SZ`, `REG_MULTI_SZ`, `REG_DWORD`, `REG_DWORD_BIG_ENDIAN`, `REG_QWORD`. |
| `diff_size_limit` | the [`file_size`](#diff--file_size) `limit` (`50MB`) | Positive number + `KB`/`MB`/`GB`/`TB` (a bare number is KB; minimum 1 KB) | Per-entry override for the maximum value size eligible for diff. |
| `check_all` | `yes` | `yes`, `no` | Master toggle for all `check_*` attributes. |
| `check_sum` | `yes` | `yes`, `no` | Enable MD5, SHA-1, and SHA-256 hashing. |
| `check_md5sum` | `yes` | `yes`, `no` | MD5 hash check. |
| `check_sha1sum` | `yes` | `yes`, `no` | SHA-1 hash check. |
| `check_sha256sum` | `yes` | `yes`, `no` | SHA-256 hash check. |
| `check_size` | `yes` | `yes`, `no` | Size check. |
| `check_owner` | `yes` | `yes`, `no` | Owner check. |
| `check_group` | `yes` | `yes`, `no` | Group check (GID only; group name is always blank). |
| `check_perm` | `yes` | `yes`, `no` | Permissions check (allowed/denied per user or group). |
| `check_mtime` | `yes` | `yes`, `no` | Modification time check. |
| `check_type` | `yes` | `yes`, `no` | Value type check. Detects changes for `REG_NONE`, `REG_SZ`, `REG_EXPAND_SZ`, `REG_BINARY`, `REG_DWORD`, `REG_DWORD_BIG_ENDIAN`, `REG_LINK`, `REG_MULTI_SZ`, `REG_RESOURCE_LIST`, `REG_FULL_RESOURCE_DESCRIPTOR`, `REG_RESOURCE_REQUIREMENTS_LIST`, `REG_QWORD`. |
| `restrict_key` | N/A | `sregex` | Limit checks to registry keys whose full path matches the [`sregex` pattern](#sregex-patterns). |
| `restrict_value` | N/A | `sregex` | Limit checks to registry values whose name matches the [`sregex` pattern](#sregex-patterns). |
| `recursion_level` | `512` | Integer `0`–`512` | Maximum recursion depth. A value above `512` is replaced by `512` with a warning. |

Unlike `<directories>`, an unknown attribute or an invalid attribute value in `<windows_registry>` makes the whole configuration invalid.

#### Registry Precedence

Specific key configurations take precedence over wildcard configurations:

```xml
<!-- Wildcard: no hash checking for all SOFTWARE subkeys -->
<windows_registry arch="both" check_sum="no">HKEY_LOCAL_MACHINE\SOFTWARE\*</windows_registry>

<!-- Specific: hash checking enabled for TEST_KEY (overrides the wildcard) -->
<windows_registry arch="both" check_sum="yes">HKEY_LOCAL_MACHINE\SOFTWARE\TEST_KEY</windows_registry>
```

---

### Deprecated options

**DEPRECATED:** these 4.x options are still recognized, so an upgraded `ossec.conf` keeps loading, but they have no effect. Each one logs `The <option> option is deprecated and no longer has any effect.`, at info level for `scan_on_start`, `max_eps` and `max_interval`, which the 4.x default configuration sets, and as a warning for the rest.

- Under `<syscheck>`: `scan_on_start` (a scan always runs on start), `alert_new_files`, `auto_ignore`, `database`, `prefilter_cmd`, `allow_remote_prefilter_cmd` and `remove_old_diff`.
- Under `<synchronization>`: `max_eps`, `max_interval`, `response_timeout`, `queue_size`, `registry_enabled` and `thread_pool`.

A `<restart_audit>` directly under `<syscheck>` is still applied, but logs an info message; set it under [`<whodata>`](#whodata) instead. When both are present, the `<whodata>` value is used.

---

## Internal Options

FIM reads its internal options with the `syscheck.` prefix. Set them in `local_internal_options.conf`, next to `ossec.conf` (`/var/ossec/etc/` on Linux, `C:\Program Files (x86)\ossec-agent\` on Windows), since an upgrade replaces `internal_options.conf`.

| Option | Default | Allowed values | Description |
|---|---|---|---|
| `syscheck.rt_delay` | `5` | `0`–`1000` (milliseconds) | Delay before a real-time or who-data event is processed, so short-lived files such as editor swap files do not trigger events. |
| `syscheck.max_fd_win_rt` | `256` | `1`–`1024` | Windows only. Maximum number of directories monitored in real time. |
| `syscheck.max_audit_entries` | `256` | `1`–`4096` | Linux only. Maximum number of directories monitored with who-data. |
| `syscheck.default_max_depth` | `256` | `1`–`320` | Recursion level used when a directory sets no `recursion_level`. |
| `syscheck.symlink_scan_interval` | `600` | `1`–`2592000` (seconds) | Linux and Unix only. How often the directories set with `follow_symbolic_link` are checked for a changed link target. |
| `syscheck.file_max_size` | `1024` | `0`–`4095` (MB) | Largest file whose hashes are calculated. `0` disables the limit. |
| `syscheck.sync_flush_batch_size` | `100` | `1`–`100000` | Maximum number of buffered FIM events before an immediate flush to the persistent sync queue database (`fim_sync.db`). Larger values reduce disk write volume at the cost of more data at risk on an abrupt (non-graceful) shutdown. |
| `syscheck.sync_flush_interval_ms` | `500` | `50`–`3600000` (milliseconds) | Maximum time to wait before flushing a non-full buffer of FIM events to the persistent sync queue database (`fim_sync.db`). Larger values reduce disk write volume at the cost of more data at risk on an abrupt (non-graceful) shutdown. |
| `syscheck.sync_wal_autocheckpoint_pages` | `1000` | `100`–`1000000` (SQLite pages, ~4 KiB each) | WAL auto-checkpoint threshold of the FIM persistent sync queue database (`fim_sync.db`). Larger values reduce checkpoint write-back at the cost of a larger WAL file (roughly pages × 4 KiB) and a longer recovery on reopen; durability is unaffected. |
| `syscheck.sync_cache_size_kib` | `256` | `64`–`1048576` (KiB) | SQLite page cache size of the FIM persistent sync queue database (`fim_sync.db`). Larger values may speed up syncing a large backlog at the cost of more resident memory in `wazuh-syscheckd`; SQLite's own default is 2000 KiB. |
| `syscheck.debug` | `0` | `0`–`2` | FIM debug level. |

---

## Configuration Examples

**Note:** These are representative examples. For the exact shipped defaults, refer to `etc/templates/config/generic/syscheck.agent.template` in the source tree, from which the agent's `ossec.conf` is generated.

### Wazuh Agent - Linux/Unix

```xml
<syscheck>
  <disabled>no</disabled>
  <frequency>43200</frequency>
  <directories>/etc,/usr/bin</directories>

  <directories realtime="yes">/home/alice/public_html</directories>
  <directories whodata="yes">/home/bob/sensitive_data</directories>

  <ignore type="sregex">.log$|.swp$</ignore>
  <nodiff>/etc/ssl/private.key</nodiff>
  <process_priority>10</process_priority>
  <max_eps>50</max_eps>
</syscheck>
```

### Wazuh Agent - Windows

```xml
<syscheck>
  <disabled>no</disabled>
  <frequency>43200</frequency>

  <directories recursion_level="0">%WINDIR%\System32\drivers\etc</directories>
  <directories realtime="yes">C:\Users\bob\Documents\Important</directories>
  <ignore type="sregex">.log$|.tmp$|.evtx$</ignore>

  <windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\Policies</windows_registry>
  <registry_ignore>HKEY_LOCAL_MACHINE\Security\Policy\Secrets</registry_ignore>

  <windows_audit_interval>300</windows_audit_interval>
  <process_priority>10</process_priority>
  <max_eps>50</max_eps>
</syscheck>
```

### Wazuh Agent - macOS

```xml
<syscheck>
  <disabled>no</disabled>
  <frequency>43200</frequency>
  <directories>/etc,/usr/bin</directories>
  <directories>/Users/alice/Documents</directories>
  <ignore type="sregex">.log$|.swp$</ignore>
  <process_priority>10</process_priority>
  <max_eps>50</max_eps>
</syscheck>
```

### High-Performance Environment

For systems with high file change rates (CI/CD nodes, busy web servers):

```xml
<syscheck>
  <disabled>no</disabled>
  <frequency>21600</frequency>         <!-- Scan every 6 hours -->
  <max_eps>1000</max_eps>              <!-- High event throughput -->
  <max_files_per_second>500</max_files_per_second>
  <notify_first_scan>no</notify_first_scan>

  <directories realtime="yes">/var/www/html</directories>
  <directories>/etc,/usr/bin,/usr/sbin,/bin,/sbin</directories>

  <synchronization>
    <enabled>yes</enabled>
    <interval>60</interval>
    <integrity_interval>43200</integrity_interval>  <!-- Integrity check every 12 hours -->
  </synchronization>
</syscheck>
```

### Security-Sensitive Deployment (Who-Data + Diff)

For environments that require full audit trails on critical configuration files:

```xml
<syscheck>
  <disabled>no</disabled>
  <frequency>43200</frequency>

  <!-- Monitor /etc with who-data and diff reporting -->
  <directories whodata="yes" report_changes="yes" diff_size_limit="5MB">/etc</directories>

  <!-- Monitor critical binaries — no diff needed, just hash changes -->
  <directories check_all="yes">/usr/bin,/usr/sbin,/bin,/sbin</directories>

  <!-- Protect private key from diff leaking -->
  <diff>
    <nodiff>/etc/ssl/private.key</nodiff>
    <nodiff type="sregex">.pem$|.key$</nodiff>
    <disk_quota>
      <enabled>yes</enabled>
      <limit>2GB</limit>
    </disk_quota>
    <file_size>
      <enabled>yes</enabled>
      <limit>10MB</limit>
    </file_size>
  </diff>

  <whodata>
    <provider>audit</provider>
    <startup_healthcheck>yes</startup_healthcheck>
    <queue_size>32768</queue_size>
  </whodata>

  <synchronization>
    <enabled>yes</enabled>
    <interval>5m</interval>
    <integrity_interval>86400</integrity_interval>
  </synchronization>
</syscheck>
```

### Windows Registry Monitoring

```xml
<syscheck>
  <disabled>no</disabled>
  <frequency>43200</frequency>

  <!-- Monitor run keys for persistence detection (both architectures) -->
  <windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run</windows_registry>
  <windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce</windows_registry>

  <!-- Monitor all SOFTWARE subkeys without hashing (performance optimization) -->
  <windows_registry arch="both" check_sum="no">HKEY_LOCAL_MACHINE\SOFTWARE\*</windows_registry>

  <!-- Override: enable hashing for a specific key -->
  <windows_registry arch="both" check_sum="yes">HKEY_LOCAL_MACHINE\SOFTWARE\CriticalApp</windows_registry>

  <!-- Ignore noisy or known-changing entries -->
  <registry_ignore>HKEY_LOCAL_MACHINE\Security\Policy\Secrets</registry_ignore>
  <registry_ignore type="sregex">\Enum$</registry_ignore>
  <registry_ignore type="sregex">\Performance$</registry_ignore>

  <registry_ignore>HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\bam\State</registry_ignore>
  <registry_ignore>HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\dam\State</registry_ignore>
  <registry_ignore>HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\Tcpip\Parameters\Interfaces</registry_ignore>
  <registry_ignore>HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces</registry_ignore>
  <registry_ignore>HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\W32Time\SecureTimeLimits</registry_ignore>
  <registry_ignore>HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\SharedAccess\Epoch</registry_ignore>

  <registry_limit>
    <enabled>yes</enabled>
    <entries>200000</entries>
  </registry_limit>
</syscheck>
```

### Scheduled Scan on Specific Day and Time

```xml
<syscheck>
  <disabled>no</disabled>
  <scan_day>sunday</scan_day>
  <scan_time>2:00</scan_time>

  <directories>/etc,/usr/bin,/usr/sbin,/bin,/sbin</directories>
  <process_priority>19</process_priority>  <!-- Lowest priority — weekend maintenance window -->
</syscheck>
```

---

## Use Cases and Testing Scenarios

The following use cases describe concrete end-to-end test scenarios for verifying FIM behavior. Each scenario includes preconditions, steps, and expected outcomes.

### UC-01: Detect file modification in a monitored directory (scheduled scan)

**Objective:** Verify that syscheck detects and reports changes to file content and metadata during a scheduled scan.

**Configuration:**
```xml
<syscheck>
  <disabled>no</disabled>
  <frequency>60</frequency>
  <directories>/tmp/fim-test</directories>
</syscheck>
```

**Steps:**
1. Create directory `/tmp/fim-test` and place a file `test.txt` with known content.
2. Wait for the first scheduled scan to complete (baseline).
3. Modify the content of `test.txt`.
4. Wait for the next scheduled scan.

**Expected result:** A modified event is generated. The event includes the modified file path, the changed attributes (hash, size, mtime), and the agent name.

### UC-02: Detect new file creation

**Objective:** Verify that syscheck generates an alert when a new file is created inside a monitored directory.

**Configuration:**
```xml
<syscheck>
  <disabled>no</disabled>
  <frequency>60</frequency>
  <directories>/tmp/fim-test</directories>
</syscheck>
```

**Steps:**
1. Ensure the monitored directory exists and a baseline scan has completed.
2. Create a new file `newfile.txt` inside `/tmp/fim-test`.
3. Wait for the next scheduled scan.

**Expected result:** An added event is generated with the new file's path and attributes.

### UC-03: Detect file deletion

**Objective:** Verify that syscheck detects and reports file deletions.

**Steps:**
1. Ensure a monitored file exists and a baseline scan has completed.
2. Delete the file.
3. Wait for the next scheduled scan.

**Expected result:** A deleted event is generated.

### UC-04: Real-time monitoring - immediate change detection

**Objective:** Verify that real-time monitoring detects changes immediately without waiting for a scheduled scan.

**Configuration:**
```xml
<directories realtime="yes">/tmp/fim-realtime</directories>
```

**Steps:**
1. Create `/tmp/fim-realtime` and wait for FIM to begin monitoring.
2. Create, modify, and delete a file inside the directory.

**Expected result:** Alerts are generated within seconds, not after the next scheduled scan interval.

### UC-05: Who-data monitoring - identity capture

**Objective:** Verify that who-data monitoring captures the user and process responsible for a file change.

**Configuration:**
```xml
<directories whodata="yes">/tmp/fim-whodata</directories>
<whodata>
  <provider>ebpf</provider>
  <startup_healthcheck>yes</startup_healthcheck>
</whodata>
```

**Steps:**
1. Create `/tmp/fim-whodata` and wait for FIM to begin monitoring.
2. As a specific user (e.g., `www-data`), modify a file inside the directory.

**Expected result:** The generated alert includes `data.file.audit.effective_name`, `data.file.audit.process_name`, and `data.file.audit.process_id` fields (all who-data fields live under `data.file.audit.*`) identifying the user and process that made the change.

### UC-06: nodiff - sensitive file content not leaked

**Objective:** Verify that diff content is never included in alerts for files listed in `nodiff`.

**Configuration:**
```xml
<directories report_changes="yes">/tmp/fim-test</directories>
<diff>
  <nodiff>/tmp/fim-test/secret.key</nodiff>
</diff>
```

**Steps:**
1. Create `/tmp/fim-test/secret.key` with content `SECRET_VALUE`.
2. Wait for baseline scan.
3. Change the content of `secret.key`.
4. Wait for next scan.

**Expected result:** An alert is generated for the file change; its `content_changes` is `Diff truncated due to 'nodiff' configuration detected for this file.` and holds no part of the file's contents.

### UC-07: ignore - suppressed alerts for excluded paths

**Objective:** Verify that changes to ignored paths do not produce alerts.

**Configuration:**
```xml
<directories>/tmp/fim-test</directories>
<ignore>/tmp/fim-test/logs</ignore>
<ignore type="sregex">.tmp$</ignore>
```

**Steps:**
1. Create `/tmp/fim-test/logs/app.log` and `/tmp/fim-test/data.tmp`.
2. Wait for baseline scan.
3. Modify both files.
4. Wait for next scan.

**Expected result:** No alerts are generated for either file.

### UC-08: file_limit enforcement

**Objective:** Verify that FIM stops tracking new files once the configured limit is reached.

**Configuration:**
```xml
<file_limit>
  <enabled>yes</enabled>
  <entries>10</entries>
</file_limit>
<directories>/tmp/fim-limit</directories>
```

**Steps:**
1. Create 10 files in `/tmp/fim-limit` and wait for baseline scan.
2. Create an 11th file.
3. Wait for the next scheduled scan.

**Expected result:** No event is generated for the 11th file, which is not added to the database. The scan logs `(6926): File database is 100% full.` After a monitored file is deleted, a new file is added and reported again.

### UC-09: Windows registry change detection

**Objective:** Verify that FIM detects changes to monitored Windows registry values.

**Configuration:**
```xml
<windows_registry arch="both">HKEY_LOCAL_MACHINE\Software\TestApp</windows_registry>
```

**Steps:**
1. Create the registry key `HKEY_LOCAL_MACHINE\Software\TestApp` with a value.
2. Wait for baseline scan.
3. Modify the registry value.
4. Wait for next scan.

**Expected result:** A modified event is generated for the registry value, with its key path, value name and the changed attributes (size, type, hashes).

### UC-10: Synchronization recovery after network interruption

**Objective:** Verify that FIM synchronization correctly reconciles agent and manager databases after a connectivity gap.

**Configuration:**
```xml
<synchronization>
  <enabled>yes</enabled>
  <interval>60</interval>
  <integrity_interval>3600</integrity_interval>
</synchronization>
```

**Steps:**
1. Confirm that the agent and manager databases are in sync.
2. Disconnect the agent from the network.
3. During the disconnected period, modify several files in a monitored directory.
4. Reconnect the agent.

**Expected result:** The changes stay queued in `queue/fim/db/fim_sync.db` while the agent is disconnected; the first synchronization cycle after reconnection sends them, and `wazuh-states-fim-files` then holds the files' current state. The agent log shows `FIM synchronization finished successfully.` At the next `integrity_interval`, the checksum comparison with the manager matches, or triggers a [recovery](architecture.md#recovery-architecture) if it does not.

### UC-11: notify_first_scan - events on the first scan after a start

**Objective:** Verify that, with `notify_first_scan` enabled, the first scan after a start reports every file when there is no stored baseline, and only the changes against the baseline when there is one.

**Configuration:**
```xml
<notify_first_scan>yes</notify_first_scan>
<directories>/tmp/fim-first-scan</directories>
```

**Steps:**
1. Create 10 files in `/tmp/fim-first-scan`, a directory FIM has not monitored before, apply the configuration and restart the Wazuh agent.
2. Wait for the first FIM scan to complete.
3. Stop the agent, append a line to one of the files, and start the agent again.
4. Wait for the first FIM scan to complete.

**Expected result:** For `/tmp/fim-first-scan`, the scan of step 2 sends one `added` event per file, because the directory has no stored baseline. For the same directory, the scan of step 4 sends a single `modified` event, for the changed file; the 9 unchanged files produce no event.

### UC-12: report_changes - diff content in alerts

**Objective:** Verify that text file changes include a diff in the alert when `report_changes` is enabled.

**Configuration:**
```xml
<directories report_changes="yes">/tmp/fim-diff</directories>
```

**Steps:**
1. Create `/tmp/fim-diff/config.txt` with the content `setting=old`.
2. Wait for baseline scan.
3. Change the file content to `setting=new`.
4. Wait for next scan.

**Expected result:** The modified event's `content_changes` holds the output of `diff` (`fc` on Windows) between both versions, here `< setting=old`, `---`, `> setting=new`.

---

## Best Practices

**Scope monitoring carefully.** Start with the directories the shipped configuration monitors (see [directories](#directories)) and expand only as needed. Monitoring too broadly increases CPU usage, alert noise, and database size.

**Use `realtime` or `whodata` for high-priority paths.** Scheduled scans have inherent detection delays. Apply `realtime="yes"` or `whodata="yes"` to directories where immediate detection is required (e.g., `/etc/sudoers`, startup folders, web roots).

**Protect sensitive files with `nodiff`.** Any file containing credentials, private keys, or personal data should be listed in `<nodiff>` to prevent content from appearing in alerts or being forwarded to external systems.

**Tune `max_eps` to match your infrastructure.** The default of `50` events per second is appropriate for most deployments. High-traffic systems may benefit from a higher value; resource-constrained environments should lower it to avoid overwhelming the manager.

**Set `process_priority` conservatively.** The default of `10` (low priority) is appropriate for most production systems. Avoid lowering this below `0` unless scan latency is a documented requirement, as it competes with application workloads.

**Manage `file_limit` proactively.** The default cap of `100,000` files is sufficient for most workloads. Monitor agent logs for warnings about the limit being reached, and raise `entries` if legitimate monitored paths are being excluded.

**Keep `synchronization > integrity_interval` at 24 hours or lower.** This controls how often the agent fully validates its database against the manager. A lower value reduces the window in which undetected divergence can exist, at the cost of slightly more CPU and network usage.

**Use `tags` to enrich alerts.** Adding descriptive tags to directory and registry entries (e.g., `tags="critical-config,pci-dss"`) makes downstream alert triage and SIEM correlation significantly faster.

**Test `sregex` patterns carefully.** `sregex` is not a regular expression (see [sregex patterns](#sregex-patterns)). A pattern written as a regex, such as `\.tmp$`, only matches paths that end in a literal `\.tmp`: an `ignore` or `nodiff` rule with it misses the files it was written for, and a `restrict` with it drops them. Always validate patterns against real file paths before deploying to production to avoid accidentally suppressing genuine alerts.

---

## Troubleshooting

### No alerts are generated

- Confirm `<disabled>no</disabled>` in the agent's `ossec.conf`.
- Verify the agent is connected to the manager (`wazuh-agentd` service running, agent listed as active in the dashboard).
- Check that the monitored path exists on the agent.
- Confirm a baseline scan has run - new-file and modification alerts require a completed initial scan to have a baseline to compare against. Check the agent log (`/var/ossec/logs/ossec.log`) for `wazuh-syscheckd: INFO: (6009): File integrity monitoring scan ended.`

### Real-time monitoring not triggering

- Confirm `realtime="yes"` is set on a **directory**, not an individual file.
- On Linux, check that `inotify` watches are not exhausted: `cat /proc/sys/fs/inotify/max_user_watches`. Increase with `sysctl -w fs.inotify.max_user_watches=524288`.
- If using NFS or virtual filesystems, note that `realtime` does not work on those. Use scheduled scans instead.

### Real-time changes missed during a recovery

- While an integrity check or a recovery runs, realtime monitoring waits for it, including every round trip to the manager (see [Realtime monitoring during a recovery](architecture.md#realtime-monitoring-during-a-recovery)). Changes made in the meantime are reported when it ends.
- On Linux, `Real-time inotify kernel queue is full. Some events may be lost.` in the agent log means the kernel dropped changes while realtime was waiting. On Windows the message is `(6906): Real time process: no data. Probably buffer overflow.` The next scheduled scan reports those changes.
- On Linux, raise the kernel's inotify queue so it holds more changes: `sysctl -w fs.inotify.max_queued_events=65536`, then restart the agent: the kernel applies the limit when FIM opens its inotify descriptor. Add the setting to a file under `/etc/sysctl.d/` to keep it after a reboot.
- Lower `<frequency>` if dropped changes must be found sooner, at the cost of more scans.

### Who-data showing no user information

- On Linux with `ebpf`: look for `(6959): The eBPF healthcheck has failed.` in the agent log; FIM then uses `audit` instead.
- On Linux with `audit`: confirm `auditd` is installed and running, and that the agent can restart it through `service auditd restart` or, on EL images without `initscripts-service`, `/usr/libexec/initscripts/legacy-actions/auditd/restart`. Check that `<startup_healthcheck>yes</startup_healthcheck>` did not report failures in the agent log.
- On Windows: verify that `whodata="yes"` is set and that the Windows agent has sufficient permissions to configure SACLs.

### High CPU usage during scans

- Increase `<process_priority>` (e.g., to `15` or `19`) to reduce scheduling weight.
- Use `<max_files_per_second>` to throttle scan throughput (e.g., `100`).
- Extend `<frequency>` to reduce scan frequency.
- Review monitored directories - remove any that are not security-relevant.

### file_limit warning in logs

- The agent log shows `(6926): File database is 100% full.` (`(6038)` and `(6040)` at 80% and 90%).
- Increase `<entries>` under `<file_limit>` to accommodate the actual monitored file count.
- Alternatively, narrow the monitored scope by adding `<ignore>` entries or reducing `recursion_level`.

### Diff not appearing in alerts

- Confirm `report_changes="yes"` is set on the directory.
- Check `<diff> <file_size> <limit>` - files larger than this will not produce diffs.
- Check `<diff> <disk_quota> <limit>` - if the diff folder has exceeded the disk quota, diffs are suppressed.
- For a binary file, `diff` only reports that the files differ, so `content_changes` carries no line changes.

### Synchronization divergence after agent reinstall

- After reinstalling an agent, the FIM database is rebuilt from scratch. When the agent comes back with a new agent ID (re-enrollment), FIM resends every synchronized entry under the new ID at the next synchronization cycle; otherwise the `integrity_interval` check detects the mismatch and triggers a [recovery](architecture.md#recovery-architecture). Monitor `ossec.log` for `FIM synchronization` messages. If persistent divergence is suspected, reset the agent's FIM database by stopping the agent, deleting `queue/fim/db/fim.db`, and restarting.

---

## See Also

- [File Integrity Monitoring Overview](README.md) - Module overview
- [Architecture](architecture.md) - Event flow, synchronization, document limits and recovery
- [Windows Registry monitoring](windows-registry-monitoring.md) - Registry monitoring walkthrough
- [Centralized Configuration](../agent-management/centralized-configuration.md) - Using `agent.conf` for FIM
