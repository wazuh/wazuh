# Database Schema

This document describes the database schema additions specific to Syscollector (Inventory) persistence implementation used by the Agent Sync Protocol.

---

> **`db_status_field_dm`:** every table synchronized through DBSync also has the column `db_status_field_dm INTEGER DEFAULT 1` in the live database. DBSync adds it at start for change detection; it is internal and not part of the DDL shown here.

## Overview

Syscollector uses a SQLite database with multiple tables to store different types of system inventory data. Each table is designed to track specific system components and their changes over time. The schema is defined in `src/wazuh_modules/syscollector/src/syscollectorTablesDef.hpp`.

### Wazuh Common Schema (WCS)

The schemas according to the Wazuh Common Schema (WCS) are available in `src/external/indexer-plugins` and are downloaded during the agent build process as part of external dependencies (`make deps`):

- `inventory-browser-extensions.json`
- `inventory-groups.json`
- `inventory-hardware.json`
- `inventory-hotfixes.json`
- `inventory-interfaces.json`
- `inventory-networks.json`
- `inventory-packages.json`
- `inventory-ports.json`
- `inventory-processes.json`
- `inventory-protocols.json`
- `inventory-services.json`
- `inventory-system.json`
- `inventory-users.json`

These schemas define the standardized format for inventory data that is sent to the Wazuh indexer.

---

## Database Tables

Every inventory table ends with the same three columns:

- `sync`: `1` once the row is synchronized; `0` while a per-index document limit holds it back.
- `checksum`: hash of the row, used to detect changes. Runtime counters that move between scans (memory free/used in `dbsync_hwinfo`, `utime`/`stime` in `dbsync_processes`, the traffic counters in `dbsync_network_iface`) are left out of it.
- `version`: version of the row, sent as `document_version` in its stateful event.

The package version columns are named `version_` (`dbsync_packages`) and `package_version_` (`dbsync_browser_extensions`), so they do not clash with `version`.

### Operating System Information (`dbsync_osinfo`)

Stores operating system details and characteristics.

```sql
CREATE TABLE dbsync_osinfo (
    hostname TEXT,
    architecture TEXT,
    os_name TEXT,
    os_version TEXT,
    os_codename TEXT,
    os_major TEXT,
    os_minor TEXT,
    os_patch TEXT,
    os_build TEXT,
    os_platform TEXT,
    os_type TEXT,
    os_kernel_name TEXT,
    os_kernel_release TEXT,
    os_kernel_version TEXT,
    os_display_version TEXT,
    os_full TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (os_name, os_version)) WITHOUT ROWID;
```

If DBSync cannot use the stored database with this schema, it creates the database again; Syscollector logs the reason as a warning and the next scan fills it.

**Key Fields:**
- `os_name`, `os_version`: Composite primary key identifying the operating system
- `checksum`: Hash for change detection
- Various OS-specific version and build information

---

### Hardware Information (`dbsync_hwinfo`)

Stores hardware specifications and configuration.

```sql
CREATE TABLE dbsync_hwinfo (
    serial_number TEXT,
    cpu_name TEXT,
    cpu_cores INTEGER,
    cpu_speed DOUBLE,
    memory_total INTEGER,
    memory_free INTEGER,
    memory_used INTEGER,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (serial_number)) WITHOUT ROWID;
```

**Key Fields:**
- `serial_number`: Primary key identifying hardware system
- `cpu_*`: CPU-related specifications
- `memory_*`: Memory usage information in bytes

---

### Software Packages (`dbsync_packages`)

Stores installed software packages and their metadata.

```sql
CREATE TABLE dbsync_packages(
    name TEXT,
    version_ TEXT,
    vendor TEXT,
    installed TEXT,
    path TEXT,
    architecture TEXT,
    category TEXT,
    description TEXT,
    size BIGINT,
    priority TEXT,
    multiarch TEXT,
    source TEXT,
    type TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (name,version_,architecture,type,path)) WITHOUT ROWID;
```

**Key Fields:**
- Composite primary key: `(name,version_,architecture,type,path)`
- `size`: Package size in bytes
- `installed`: Installation time as an ISO 8601 date. deb, npm and pypi keep no install time, so it is the modification time of what is created when the package is installed: the package's `.list` file in `/var/lib/dpkg/info/` (deb), the package folder (npm) or its `.dist-info`/`.egg-info` directory (pypi). For deb it reflects the last install, upgrade or reinstall; for npm and pypi, when the installed version was installed, since reinstalling the same version may keep the earlier time. Packages that come with a system image, or folders copied or extracted with their original times, show those times instead. An entry added or removed directly inside the npm package folder or the pypi metadata directory after the install (for example a nested `node_modules` created by a later install) moves the time to that change. Homebrew takes it from the `time` of the package's `INSTALL_RECEIPT.json`. On Windows, an npm or pypi package whose `package.json` or metadata file path is longer than 260 characters is not reported at all, so its time is never left unknown for that reason. A time after 9999-12-31T23:59:59Z, which an ISO 8601 date cannot hold, is also stored as unknown
- `type`: Package type (rpm, deb, msi, etc.)

---

### Network Interfaces (`dbsync_network_iface`)

Stores network interface configuration and statistics.

```sql
CREATE TABLE dbsync_network_iface (
    interface_name TEXT,
    interface_alias TEXT,
    interface_type TEXT,
    interface_state TEXT,
    interface_mtu INTEGER,
    host_mac TEXT,
    host_network_egress_packages INTEGER,
    host_network_ingress_packages INTEGER,
    host_network_egress_bytes INTEGER,
    host_network_ingress_bytes INTEGER,
    host_network_egress_errors INTEGER,
    host_network_ingress_errors INTEGER,
    host_network_egress_drops INTEGER,
    host_network_ingress_drops INTEGER,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (interface_name,interface_alias,interface_type)) WITHOUT ROWID;
```

**Key Fields:**
- Composite primary key: `(interface_name,interface_alias,interface_type)`
- Traffic statistics: packets, bytes, errors, drops (ingress/egress)

---

### Network Protocol Configuration (`dbsync_network_protocol`)

Stores network protocol settings per interface.

```sql
CREATE TABLE dbsync_network_protocol (
    interface_name TEXT,
    network_type TEXT,
    network_gateway TEXT,
    network_dhcp INTEGER,
    network_metric TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (interface_name,network_type)) WITHOUT ROWID;
```

---

### Network Addresses (`dbsync_network_address`)

Stores IP address assignments per interface.

```sql
CREATE TABLE dbsync_network_address (
    interface_name TEXT,
    network_type INTEGER,
    network_ip TEXT,
    network_netmask TEXT,
    network_broadcast TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (interface_name,network_type,network_ip)) WITHOUT ROWID;
```

---

### Open Ports (`dbsync_ports`)

Stores information about open ports and listening services.

```sql
CREATE TABLE dbsync_ports (
    network_transport TEXT,
    source_ip TEXT,
    source_port BIGINT,
    destination_ip TEXT,
    destination_port BIGINT,
    host_network_egress_queue BIGINT,
    host_network_ingress_queue BIGINT,
    file_inode BIGINT,
    interface_state TEXT,
    process_pid BIGINT,
    process_name TEXT,
    port_key TEXT NOT NULL DEFAULT '',
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (file_inode, network_transport, source_ip, source_port, port_key)) WITHOUT ROWID;
```

**Key Fields:**
- Composite primary key: `(file_inode, network_transport, source_ip, source_port, port_key)`
- `port_key` is empty for a socket with an inode (most Linux sockets). Windows and macOS report no inode (`file_inode` is 0), nor does Linux for half-open (`syn_recv`) and orphaned sockets, so there it holds the remote address and port (`destination_ip:destination_port`), and for a socket with no remote end (UDP, listening) also the process ID (`destination_ip:destination_port:process_pid`): each session a server accepts on one port, and each process bound to one address, is its own row. A session held by several processes (inherited, or passed by `launchd`) is one row; a listening or UDP socket held by several processes (forked workers, `launchd` and its service) is one row per process, since the process is what tells sockets on one address apart. For the same reason, a listening or UDP socket opened again by a restarted process is reported as a new row, and the old one as deleted. Sockets in `time_wait` keep an empty `port_key`, as on Linux, where they have no inode either. It is not sent to the manager.
- Links ports to processes via `process_pid` and `process_name`

---

### Running Processes (`dbsync_processes`)

Stores information about running processes.

```sql
CREATE TABLE dbsync_processes (
    pid TEXT,
    name TEXT,
    state TEXT,
    parent_pid BIGINT,
    utime BIGINT,
    stime BIGINT,
    command_line TEXT,
    args TEXT,
    args_count BIGINT,
    start TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (pid)) WITHOUT ROWID;
```

**Key Fields:**
- `pid`: Process ID (primary key)
- `command_line`: Full command line (executable followed by its arguments)
- `args`: Arguments after the executable, stored as a JSON array string (e.g. `["-o","a,b"]`), empty when there are none
- `utime`/`stime`: CPU time usage
- `start`: Process start timestamp

---

### System Users (`dbsync_users`)

Stores user account information and authentication details.

```sql
CREATE TABLE dbsync_users (
    user_name TEXT,
    user_full_name TEXT,
    user_home TEXT,
    user_id BIGINT,
    user_uid_signed BIGINT,
    user_uuid TEXT,
    user_groups TEXT,
    user_group_id BIGINT,
    user_group_id_signed BIGINT,
    user_created TEXT,
    user_roles TEXT,
    user_shell TEXT,
    user_type TEXT,
    user_is_hidden INTEGER,
    user_is_remote INTEGER,
    user_last_login TEXT,
    user_auth_failed_count BIGINT,
    user_auth_failed_timestamp TEXT,
    user_password_last_change BIGINT,
    user_password_expiration_date TEXT,
    user_password_hash_algorithm TEXT,
    user_password_inactive_days INTEGER,
    user_password_max_days_between_changes INTEGER,
    user_password_min_days_between_changes INTEGER,
    user_password_status TEXT,
    user_password_warning_days_before_expiration INTEGER,
    process_pid BIGINT,
    host_ip TEXT,
    login_status INTEGER,
    login_tty TEXT,
    login_type TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (user_name)) WITHOUT ROWID;
```

**Key Fields:**
- `user_name`: Primary key
- `user_groups`: Comma-separated list of the groups the user belongs to
- Extensive password policy and authentication tracking
- Login session information

---

### System Groups (`dbsync_groups`)

Stores system group information and membership.

```sql
CREATE TABLE dbsync_groups (
    group_id BIGINT,
    group_name TEXT,
    group_description TEXT,
    group_id_signed BIGINT,
    group_uuid TEXT,
    group_is_hidden INTEGER,
    group_users TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (group_name)) WITHOUT ROWID;
```

**Key Fields:**
- `group_name`: Primary key
- `group_users`: Comma-separated list of group members

---

### System Services (`dbsync_services`)

Stores system service configuration and status.

```sql
CREATE TABLE dbsync_services (
    service_id TEXT,
    service_name TEXT,
    service_description TEXT,
    service_type TEXT,
    service_state TEXT,
    service_sub_state TEXT,
    service_enabled TEXT,
    service_start_type TEXT,
    service_restart TEXT,
    service_frequency BIGINT,
    service_starts_on_mount INTEGER,
    service_starts_on_path_modified TEXT,
    service_starts_on_not_empty_directory TEXT,
    service_inetd_compatibility INTEGER,
    process_pid BIGINT,
    process_executable TEXT,
    process_args TEXT,
    process_user_name TEXT,
    process_group_name TEXT,
    process_working_dir TEXT,
    process_root_dir TEXT,
    file_path TEXT,
    service_address TEXT,
    log_file_path TEXT,
    error_log_file_path TEXT,
    service_exit_code INTEGER,
    service_win32_exit_code INTEGER,
    service_following TEXT,
    service_object_path TEXT,
    service_target_ephemeral_id BIGINT,
    service_target_type TEXT,
    service_target_address TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (service_id, file_path)) WITHOUT ROWID;
```

**Key Fields:**
- Composite primary key: `(service_id, file_path)`
- Comprehensive service configuration and runtime information

---

### Browser Extensions (`dbsync_browser_extensions`)

Stores browser extension information across different browsers and user profiles.

```sql
CREATE TABLE dbsync_browser_extensions (
    browser_name TEXT,
    user_id TEXT,
    package_name TEXT,
    package_id TEXT,
    package_version_ TEXT,
    package_description TEXT,
    package_vendor TEXT,
    package_build_version TEXT,
    package_path TEXT,
    browser_profile_name TEXT,
    browser_profile_path TEXT,
    package_reference TEXT,
    package_permissions TEXT,
    package_type TEXT,
    package_enabled INTEGER,
    package_visible INTEGER,
    package_autoupdate INTEGER,
    package_persistent INTEGER,
    package_from_webstore INTEGER,
    browser_profile_referenced INTEGER,
    package_installed TEXT,
    file_hash_sha256 TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (browser_name,user_id,browser_profile_path,package_name,package_version_)) WITHOUT ROWID;
```

**Key Fields:**
- Composite primary key: `(browser_name,user_id,browser_profile_path,package_name,package_version_)`
- Security-relevant extension permissions and source information

---

### Windows Hotfixes (`dbsync_hotfixes`)

Stores Windows system hotfix/patch information.

```sql
CREATE TABLE dbsync_hotfixes(
    hotfix_name TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (hotfix_name)) WITHOUT ROWID;
```

**Key Fields:**
- `hotfix_name`: Primary key (KB number or patch identifier)

---

### Table Metadata (`table_metadata`)

Stores recovery metadata for each inventory table, tracking the last synchronization timestamp.

```sql
CREATE TABLE IF NOT EXISTS table_metadata (
    table_name TEXT PRIMARY KEY,
    last_sync_time INTEGER NOT NULL
    );
```

**Key Fields:**
- `table_name`: Primary key identifying the inventory table
- `last_sync_time`: Unix timestamp of last integrity check/recovery

**Purpose:**
This table enables the recovery mechanism by tracking when each inventory table was last validated against the manager. When `integrity_interval` elapses for a table, Syscollector:
1. Calculates checksum-of-checksums from the inventory table
2. Sends it to manager for validation
3. Updates `last_sync_time` after check completes

The same table also holds module-wide markers, stored in `last_sync_time` under these keys:
- `first_scan_completed`: time the first inventory scan finished; the wodle waits for it before its first synchronization (query `get_first_scan_completed`)
- `first_sync_completed`: time the first synchronization succeeded, and again when a resend under a new agent ID completes (query `get_first_sync_completed`)
- `vd_first_sync_completed`: time the first vulnerability detection synchronization landed. While it is `0` the VD session is sent as the first one (`VDFIRST`), afterwards as `VDSYNC`; DataContext is not built until it is set. It is reset to `0` before the VD tables are resent under a new agent ID (query `get_vd_first_sync_completed`)
- `packages_install_time_version`: which package install times the agent collected in its last packages scan that ran to the end (`0`, or no key, for those of 5.0.x; `1` when it also collects those of dpkg, Homebrew, npm and pypi packages). While it is lower than the running build's, as on the first packages scan after an upgrade that collects more of them, a package `installed` that goes from unknown to a date raises no stateless event
- `synced_agent_id`: Agent ID under which the manager holds this module's whole inventory; when the agent's current ID differs (for example, after re-enrolling), Syscollector resends every table
- `vd_synced_agent_id`: Agent ID under which the vulnerability detection tables (OS, packages and, on Windows, hotfixes) were last resent during a resend still in progress
- `synced_agent_id:<table>`: Agent ID under which that table was last resent during a resend still in progress, so a resend cut short by a restart or by a failed table resumes with the tables still pending

The last two are reset to `0` once `synced_agent_id` records the new ID.
- `scan_baseline:<table>`: time the table last completed a scan while its collector was enabled. Until it is set, the table's changes produce no stateless events when `notify_first_scan` is `no`; it is cleared together with the table
- `vd_lane_rearm`: `1` while the vulnerability detection tables must be resent as a first scan (`VDFIRST`) once their synchronization is enabled again (set when OS or packages, or hotfixes on Windows, is disabled), `0` otherwise

---
