# Database Schema

The FIM module uses multiple database schemas to store and manage file integrity monitoring data. The architecture includes both local FIMDB databases for state comparison and sync protocol databases for reliable message persistence.

> **`db_status_field_dm`:** every table synchronized through DBSync also has the column `db_status_field_dm INTEGER DEFAULT 1` in the live database. DBSync adds it at start for change detection; it is internal and not part of the DDL shown here.

## Wazuh Common Schema (WCS)

The schemas according to the Wazuh Common Schema (WCS) are available in `src/external/indexer-plugins` and are downloaded during the agent build process as part of external dependencies (`make deps`):

- `fim-files.json`
- `fim-registry-keys.json`
- `fim-registry-values.json`

These schemas define the standardized format for FIM data that is sent to the Wazuh indexer.

---

## FIM Local Databases (FIMDB + DBSync)

FIM uses FIMDB as a wrapper around DBSync to maintain local SQLite databases for storing current file and registry states for comparison during monitoring. The actual database operations are handled by DBSync, while FIMDB provides FIM-specific functionality.

### File Entries Table

Stores metadata for monitored files:

```sql
CREATE TABLE IF NOT EXISTS file_entry (
    path TEXT NOT NULL,
    checksum TEXT NOT NULL,
    device INTEGER,
    inode INTEGER,
    size INTEGER,
    permissions TEXT,
    attributes TEXT,
    uid TEXT,
    gid TEXT,
    owner TEXT,
    group_ TEXT,
    hash_md5 TEXT,
    hash_sha1 TEXT,
    hash_sha256 TEXT,
    mtime INTEGER,
    version INTEGER NOT NULL DEFAULT 1,
    sync INTEGER DEFAULT 0,
    PRIMARY KEY(path)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS path_index ON file_entry (path);
CREATE INDEX IF NOT EXISTS inode_index ON file_entry (device, inode);
```

#### Field Descriptions

| Field | Type | Description |
|-------|------|-------------|
| `path` | TEXT | Full file path (primary key) |
| `checksum` | TEXT | File checksum for change detection |
| `device` | INTEGER | Device ID where file resides |
| `inode` | INTEGER | File system inode number |
| `size` | INTEGER | File size in bytes |
| `permissions` | TEXT | File permissions: `rw-r--r--` style on Linux/Unix, the JSON of the allowed and denied ACEs on Windows |
| `attributes` | TEXT | File attributes (Windows only) |
| `uid` | TEXT | User ID of file owner |
| `gid` | TEXT | Group ID of file owner |
| `owner` | TEXT | Username of file owner |
| `group_` | TEXT | Group name of file owner |
| `hash_md5` | TEXT | MD5 hash of file contents |
| `hash_sha1` | TEXT | SHA1 hash of file contents |
| `hash_sha256` | TEXT | SHA256 hash of file contents |
| `mtime` | INTEGER | Last modification time (Unix timestamp) |
| `version` | INTEGER | Document version for change tracking (incremented on updates) |
| `sync` | INTEGER | Synchronization flag (0=not synced, 1=synced to indexer) |

---

### Registry Key Table (Windows Only)

Stores metadata for monitored registry keys:

```sql
CREATE TABLE IF NOT EXISTS registry_key (
    path TEXT NOT NULL,
    permissions TEXT,
    uid TEXT,
    gid TEXT,
    owner TEXT,
    group_ TEXT,
    mtime INTEGER,
    architecture TEXT CHECK (architecture IN ('[x32]', '[x64]')),
    checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    sync INTEGER DEFAULT 0,
    PRIMARY KEY (architecture, path)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS path_index ON registry_key (path);
```

#### Field Descriptions

| Field | Type | Description |
|-------|------|-------------|
| `path` | TEXT | Registry key path |
| `permissions` | TEXT | Registry key permissions |
| `uid` | TEXT | User ID with access |
| `gid` | TEXT | Group ID with access |
| `owner` | TEXT | Owner of registry key |
| `group_` | TEXT | Group with access |
| `mtime` | INTEGER | Last modification time |
| `architecture` | TEXT | Architecture (`[x32]` or `[x64]`) |
| `checksum` | TEXT | Registry key checksum |
| `version` | INTEGER | Document version for change tracking (incremented on updates) |
| `sync` | INTEGER | Synchronization flag (0=not synced, 1=synced to indexer) |

**Primary Key:** `(architecture, path)` - Allows same path in different architectures

SQLite index names are database-wide and the file table is created first, so on Windows `CREATE INDEX IF NOT EXISTS path_index ON registry_key (path)` finds the file table's `path_index` and creates nothing: `registry_key` has no index of its own besides its primary key.

---

### Registry Data Table (Windows Only)

Stores individual registry values:

```sql
CREATE TABLE IF NOT EXISTS registry_data (
    path TEXT,
    architecture TEXT CHECK (architecture IN ('[x32]', '[x64]')),
    value TEXT NOT NULL,
    type INTEGER,
    size INTEGER,
    hash_md5 TEXT,
    hash_sha1 TEXT,
    hash_sha256 TEXT,
    checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    sync INTEGER DEFAULT 0,
    PRIMARY KEY(path, architecture, value),
    FOREIGN KEY (path) REFERENCES registry_key(path),
    FOREIGN KEY (architecture) REFERENCES registry_key(architecture)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS key_name_index ON registry_data (path, value);
```

#### Field Descriptions

| Field | Type | Description |
|-------|------|-------------|
| `path` | TEXT | Registry key path (foreign key) |
| `architecture` | TEXT | Architecture (`[x32]` or `[x64]`) |
| `value` | TEXT | Registry value name |
| `type` | INTEGER | Registry value type, as the numeric `REG_*` code (`REG_SZ`, `REG_DWORD`, etc.) |
| `size` | INTEGER | Size of registry value data |
| `hash_md5` | TEXT | MD5 hash of value data |
| `hash_sha1` | TEXT | SHA1 hash of value data |
| `hash_sha256` | TEXT | SHA256 hash of value data |
| `checksum` | TEXT | Value checksum for change detection |
| `version` | INTEGER | Document version for change tracking (incremented on updates) |
| `sync` | INTEGER | Synchronization flag (0=not synced, 1=synced to indexer) |

**Primary Key:** `(path, architecture, value)` - Unique per registry value
**Foreign Keys:** References `registry_key` table

---

### Table Metadata

Tracks synchronization state for FIM tables to support recovery operations:

```sql
CREATE TABLE IF NOT EXISTS table_metadata (
    table_name TEXT PRIMARY KEY,
    last_sync_time INTEGER NOT NULL
);
```

#### Field Descriptions

| Field | Type | Description |
|-------|------|-------------|
| `table_name` | TEXT | Name of the FIM table being tracked (primary key) |
| `last_sync_time` | INTEGER | Unix timestamp of last synchronization attempt |

#### Purpose

The `table_metadata` table supports FIM recovery functionality by tracking each table's last synchronization attempt. This allows the system to trigger recovery operations with the frequency specified by the `<synchronization><integrity_interval>` option's value.

**Tracked Tables:**
- `file_entry` - File monitoring state
- `registry_key` - Registry key monitoring state (Windows only)
- `registry_data` - Registry value monitoring state (Windows only)

**Identity Markers:** the same table holds the agent ID FIM data was last synchronized under, stored in `last_sync_time`:
- `synced_agent_id`: Agent ID under which the manager holds every FIM table; when the agent's current ID differs (for example, after re-enrolling), FIM resends every monitored entry
- `synced_agent_id:<table>`: Agent ID under which that table was last resent during a resend still in progress, so a resend cut short by a restart or by a failed table resumes with the tables still pending; reset to `0` once `synced_agent_id` records the new ID

---

## Sync Protocol Database

The sync protocol maintains its own persistence layer in a separate SQLite database for reliable message delivery.

### Persistent Queue Table

```sql
CREATE TABLE IF NOT EXISTS persistent_queue (
    id TEXT PRIMARY KEY NOT NULL,
    idx TEXT NOT NULL,
    data TEXT NOT NULL,
    operation INTEGER NOT NULL,
    version INTEGER NOT NULL DEFAULT 0,
    sync_status INTEGER NOT NULL DEFAULT 0,
    create_status INTEGER NOT NULL DEFAULT 0,
    operation_syncing INTEGER NOT NULL DEFAULT 3,
    is_data_context INTEGER NOT NULL DEFAULT 0
);
```

#### Field Descriptions

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `id` | TEXT | - | Unique identifier for FIM entry (SHA1 of the file path; for registry rows, SHA1 of `arch:path` for keys and `path:arch:value` for values, with `arch` as a number: `0` for the 32-bit view, `1` for the 64-bit view) |
| `idx` | TEXT | - | Index identifier for grouping related entries |
| `data` | TEXT | - | JSON serialized FIM data |
| `operation` | INTEGER | - | Type of operation (0=CREATE, 1=MODIFY, 2=DELETE) |
| `version` | INTEGER | 0 | Version of the entry's data. An entry re-created over a queued DELETE gets `0`, so the manager writes it without comparing versions |
| `sync_status` | INTEGER | 0 | Current sync state (0=PENDING, 1=SYNCING, 2=SYNCING_UPDATED) |
| `create_status` | INTEGER | 0 | Creation tracking (0=EXISTING, 1=NEW, 2=NEW_DELETED) |
| `operation_syncing` | INTEGER | 3 | Original operation being synchronized |
| `is_data_context` | INTEGER | 0 | Whether the row is context data rather than a data value; always `0` for FIM |

#### Sync Status Values

```c
enum class SyncStatus : int {
    PENDING = 0,        // Message waiting to be synchronized
    SYNCING = 1,        // Message currently being synchronized
    SYNCING_UPDATED = 2 // Message being synchronized with updated contents
};
```

#### Create Status Values

```c
enum class CreateStatus : int {
    EXISTING = 0,     // Message may already be known to the manager
    NEW = 1,          // Message created and never part of a session
    NEW_DELETED = 2   // Message created, then deleted while its creation was being synchronized
};
```

A `DELETE` of a `NEW` message that is still pending removes both, since the manager never saw the creation. Once a message has been part of a session it is `EXISTING`, whether the session succeeded or failed, because a failed session may still have been applied by the manager; its later `DELETE` is always sent.

### Integrity Progress Table

The same database also holds a table used by the sync protocol's integrity checks:

```sql
CREATE TABLE IF NOT EXISTS integrity_progress (
    idx TEXT PRIMARY KEY NOT NULL,
    mismatches INTEGER NOT NULL,
    last_mismatch_ms INTEGER NOT NULL
);
```

---

## Database Operations Flow

### State Comparison Process

1. **File System Scan**: FIM detects file/registry changes
2. **Database Transaction**: Start transaction with FIMDB
3. **State Comparison**: Compare current state with stored state
4. **Change Detection**: Determine operation type (create/update/delete)
5. **Event Generation**: Generate stateless and stateful events
6. **Persistence**: Store stateful event in sync protocol database

### Database Maintenance

#### Index Optimization

Both databases use indexes to optimize common queries:

**FIMDB Indexes:**
- `path_index`: Fast file path lookups (`file_entry` only; see the note under the registry key table)
- `inode_index`: Detect file moves/renames
- `key_name_index`: Registry value lookups

**Sync Protocol:** Uses primary key for fast ID-based operations

---

## Database File Locations

### Fixed Paths

Database files are stored in fixed locations relative to Wazuh installation:

- **FIM Database**: `queue/fim/db/fim.db`
- **Sync Protocol Database**: `queue/fim/db/fim_sync.db`

### Database Configuration

**SQLite Pragmas** used for optimization:

```sql
-- Sync protocol database optimizations
PRAGMA synchronous = OFF;       -- Never fsync(), not even at WAL checkpoints
PRAGMA journal_mode = WAL;      -- Write-Ahead Logging for concurrency
PRAGMA wal_autocheckpoint = N;  -- N = syscheck.sync_wal_autocheckpoint_pages (default 1000)
```

The durability trade-offs of these settings are described in the sync protocol's [persistence performance](../utils/sync-protocol/persistence-performance.md) page.
