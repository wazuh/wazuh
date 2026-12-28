# Architecture

The **Syscollector module** implements a **dual event architecture** designed to provide both immediate alerting and reliable state synchronization for system inventory monitoring. It combines stateless events with persistent stateful events using the Agent Sync Protocol for guaranteed delivery, with enhanced VD Context routing for vulnerability detection integration.

---

## Main Components

### **Database Integration (DBSync)**

The local database component responsible for storing and comparing system inventory states.
Responsibilities:

* DBSync manages the actual SQLite database operations and synchronization
* Provides transaction-based state comparison through callback mechanisms
* Compares current system state with stored state via database transactions
* Triggers transaction callbacks when changes are detected
* Supports atomic database transactions for consistency
* Manages different inventory tables (hardware, OS, packages, processes, etc.)

### **Agent Sync Protocol Integration (C++ Interface)**

Syscollector integrates with the sync protocol through the C++ interface.
Responsibilities:

* Creates and manages sync protocol instance via `initSyncProtocol()`
* Persists differences using `persistDifference()` when changes detected
* Triggers periodic synchronization via `syncModule()`
* Handles manager responses through `parseResponseBuffer()`
* Manages persistent queue for reliable message delivery
* Uses `IAgentSyncProtocol` interface for better C++ integration

**Note on the vulnerability detection (VD) sync protocol:**

Vulnerability detection runs on the manager; there is no separate VD module on the agent. `initSyncProtocol()` creates two sync protocol instances inside Syscollector:

* **Regular** (`m_spSyncProtocol`, module name `syscollector`, queue `queue/syscollector/db/syscollector_sync.db`): every inventory index except system, packages and hotfixes
* **VD** (`m_spSyncProtocolVD`, module name `syscollector_vd`, queue `queue/syscollector/db/syscollector_vd_sync.db`): the system, packages and hotfixes indices, which feed the manager's vulnerability scanner, plus the DataContext messages it needs

Both are created, started and stopped with Syscollector and use its `<synchronization>` settings.

### **VD Context Integration (v5.0+)**

Syscollector feeds the manager's vulnerability scanner through its VD sync protocol instance and context-aware event routing.
Responsibilities:

* **Context Evaluation**: Determines whether inventory data requires VD processing via `is_data_context` parameter
* **Dual Queue Management**: Keeps a separate sync queue database for each instance (`syscollector_sync.db`, `syscollector_vd_sync.db`)
* **DataContext Event Generation**: Creates specialized events for vulnerability detection when context evaluation triggers
* **VD Sync Protocol Coordination**: Routes DataContext events to the VD sync protocol instance
* **Context-Aware Persistence**: Uses `persistDifference()` with context flags to route data appropriately
* **VD Database Operations**: Uses the VD protocol's `fetchPendingItems()` and `clearAllDataContext()` to build and reset the DataContext

**VD Context Event Flow Integration:**

```cpp
// Syscollector::persistDifference()
if (auto* protocol = protocolForIndex(index)) {
    protocol->persistDifference(id, operation, index, data, version, isDataContext);
}

// Syscollector::protocolForIndex(): VD indices are system, packages and hotfixes
if (isVDIndex(index) && m_spSyncProtocolVD) {
    return m_spSyncProtocolVD.get();
}
return m_spSyncProtocol.get();
```

**Key VD Context Features:**
- **VD Table Detection**: Automatic routing based on sync index (system, packages, hotfixes)
- **Dual Sync Protocols**: Separate `m_spSyncProtocolVD` for VD tables vs `m_spSyncProtocol` for regular inventory
- **DataContext Processing**: Post-scan processing via `processVDDataContext()` method
- **Platform-Specific Rules**: `getDataContextTables()` determines context inclusion based on platform and operation
- **VD Context Batch Operations**: Support for `clearAllDataContext()` and context table fetching (`fetchAllFromTable()`)

### **Transaction Callbacks**

Handle database comparison results and generate appropriate events.
Responsibilities:

* Process database transaction results from DBSync
* Determine change type (create, modify, delete) based on stored state
* Generate both stateless and stateful events for each change
* Handle inventory item hashing for unique identification
* Coordinate event generation and persistence
* Called for all changes detected through database transactions

### **Periodic Scanning Thread**

Dedicated thread that performs system inventory scans at configured intervals.
Responsibilities:

* **`Syscollector::syncLoop()`** - Main scanning thread:
  - Runs periodic inventory collection based on configured interval
  - Triggers scans for enabled inventory types (hardware, OS, packages, etc.)
  - Coordinates with SysInfo provider for data collection
  - Manages scan timing and throttling
  - Respects pause state before initiating scans
* Triggers `updateChanges()` which leads to database transactions and callbacks
* Runs continuously in background thread launched at Syscollector startup

### **Operation State Control**

Syscollector implements atomic state flags to coordinate operations and enable external control:

**State Flags:**
* `m_paused` - Indicates if the module is paused (prevents new operations from starting)
* `m_scanning` - Indicates if a scan operation is currently in progress
* `m_syncing` - Indicates if a synchronization operation is currently in progress

**Coordination Flow:**

```
External Coordination Command (pause)
         │
         ▼
Set m_paused = true
         │
         ▼
Wait for m_scanning = false AND m_syncing = false
         │
         ▼
Operations Complete - Module Paused
         │
         ▼
External Coordination Command (resume)
         │
         ▼
Set m_paused = false
         │
         ▼
Notify Main Loop (m_cv.notify_one())
         │
         ▼
Operations Resume
```

**Operation Protection:**

Before starting scan or sync operations, the module checks the pause state:

```cpp
// Before scan operation
if (!m_paused) {
    m_scanning = true;
    // Perform scan...
    m_scanning = false;
    m_pauseCv.notify_all();  // Notify pause() if waiting
}

// Before sync operation
if (!m_paused) {
    m_syncing = true;
    // Perform sync...
    m_syncing = false;
    m_pauseCv.notify_all();  // Notify pause() if waiting
}
```

This coordination mechanism ensures that:
- Pause commands wait for ongoing operations to complete gracefully
- No new operations start while paused
- Resume commands immediately allow operations to continue
- Module state is consistent and thread-safe

### **Document Limits**

Syscollector implements an inventory limit mechanism to control the number of synchronized items per inventory type. This feature allows the manager to limit resource consumption by restricting how many items are synced to the indexer.

**Configuration:**
- Document limits are set by the manager and delivered to the module through agentd (the `getdoclimits syscollector` query), which Syscollector requests before its first scan loop
- Limits are applied per inventory index (packages, processes, ports, etc.)
- Value of `0` means unlimited (all items are synchronized)
- Non-zero values enforce a maximum number of synchronized items

**Synchronization Control:**

Each inventory item has a `sync` flag in the database:
- `sync=1`: Item is synchronized (its stateful document is queued for the manager)
- `sync=0`: Item is stored locally but not synchronized

The limit applies to the stateful (synchronized) documents only. Stateless events are not subject to it.

**Limit Enforcement Flow:**

```
Inventory Scan Detects Item
         │
         ▼
Check Document Limit
         │
         ├─► Limit = 0 (unlimited) ──────► Set sync=1 ──────► Queue stateful document
         │
         └─► Limit > 0 (limited)
                  │
                  ├─► Item already sync=1 ─► Queue stateful document
                  │
                  └─► New item (sync=0) ───► Store locally; not queued yet
                           │
                           └─► End of scan: promoteItemsAfterScan() promotes pending items
                               into the free slots (sync=0 → sync=1, CREATE queued)

In every case the stateless event is still sent. A DELETE of a sync=0 item queues nothing.
```

**Promotion Mechanism:**

When limits increase or items are deleted, pending items (sync=0) are promoted:

```cpp
// Triggered when:
// 1. Document limit increases
// 2. Document limit changes to unlimited
// 3. At the end of each scan, for the free slots of every index with a limit

promoteUnsyncedItems(index, tableName, availableSlots, reason);
         │
         ├─► Select unsynced items: WHERE sync=0 ORDER BY primary_key ASC
         ├─► Queue a CREATE stateful document for each selected item
         └─► Update sync flag: sync=0 → sync=1
```

**Ordering Strategy:**
- Items are promoted in deterministic alphabetical order (COLLATE NOCASE)
- Uses primary key fields for stable ordering (e.g., packages ordered by `name, type`)
- Ensures consistent behavior across agent restarts
- Decides which pending items fill free slots and which synchronized items a lowered limit returns to `sync=0` (the end of that order). Items already at `sync=1` are never displaced by new ones
- Items a local user can create count toward the limit, such as per-user uninstall entries under `HKEY_USERS` on Windows and user-level PyPI and npm packages. A user who adds more items than the limit (`syscollector.<type>_limit`, `30000` per inventory type by default) can keep items collected later, or after the local database is rebuilt, out of the indexer

**Dynamic Limit Updates:**
- Limits can be updated during agent reconnection
- If new limits differ from previous limits and agent auto-restart is enabled, the agent reloads modules
- Limit changes are logged with promotion/demotion details

---

## Event Flow Architecture

### Complete Syscollector Event Flow with VD Context Integration

```
System Inventory Change Detected
         │
         ▼
scanHardware() / scanPackages() / scan*()
         │
         ▼
updateChanges() ──────────────► DBSync Database Operation
         │                           │
         ▼                           ▼
notifyChange() / processEvent() Compare with stored state
         │
         ├─► Generate Stateless Event ─────► reportDiffFunction() ─────► Manager (immediate)
         │
         └─► Generate Stateful Event ──────► persistDifference()
                                                      │
                                                      ▼
                                              VD Table Detection
                                                      │
                                                      ├─► VD Table (OS/Packages/Hotfixes) ──────► VD Sync Protocol
                                                      │
                                                      └─► Regular Table ──────► Regular Sync Protocol Database
                                                                                         │
                                                                                         ▼
                                                                         Sync thread (wm_sync_module)
                                                                                         │
                                                                                         └─► syncModule()
                                                                                                  │
                                                                                                  ▼
                                                                                               Manager
         │
         ▼
Scan Completion
         │
         ▼
processVDDataContext() ──────► getDataContextTables() ──────► Fetch Context Data ──────► VD Sync Protocol
         │                              │                             │
         ├─► clearAllDataContext()      ├─► Platform Rules            └─► DataContext Events
         ├─► fetchPendingItems()        └─► OS → packages
         └─► fetchAllFromTable()              OS create/modify → packages (+ hotfixes on Windows)
                                              packages create/modify → OS (+ hotfixes on Windows)
                                              packages delete → none
                                              hotfixes (Windows) → OS + packages + hotfixes
```

---

## Dual Event System with VD Context Routing

### Stateless Events

Generated immediately when changes are detected and written to the agent's local message queue (`queue/sockets/queue`, event type `d`) by the wodle's report callback, rate-limited by `max_eps`:

```cpp
if (m_notify && tableHasNotifiableBaseline(table) && !onlyUntrackedFieldsChanged(result, data, table, m_packagesInstallTimeCollected)) {
    // build the stateless event
    m_reportDiffFunction(stateless.dump());
}
```

**Characteristics:**
- Sent immediately when changes detected
- Not sent, when `notify_first_scan` is `no`, for the first scan of an agent or for the first completed scan of a table whose collector was disabled until then (`scan_baseline:<table>` in `table_metadata`)
- Not sent when only volatile counters changed (memory free/used, process `utime`/`stime`, interface traffic counters, package `size`)
- Not sent when only the row checksum changed, as after an upgrade that computes it differently; the stateful document is still refreshed
- Not sent, on the first packages scan after an upgrade from an agent that did not collect them, when only a package install time changed from unknown to a date
- Not sent when the only difference is a column the scan no longer returns, such as `os_codename`; the stateful document then carries it as null
- Not sent when the modified row gives the same event fields as the stored one, as when an older agent stored a value in another format
- Not subject to document limits
- Contain essential inventory change information
- No persistence or retry mechanism
- Lost if network is down or agent restarts

### Stateful Events (Synchronization State) with VD Context Routing

Generated with complete data including checksums and persisted for synchronization:

```cpp
if (shouldQueue && m_persistDiffFunction && checkDocumentLimit(table, aux, result)) {
    m_persistDiffFunction(calculateHashId(aux, table),
                          OPERATION_STATES_MAP.at(result),
                          indexIt->second,   // sync index of the table
                          dataToQueue,
                          version);
}
```

An item is queued only if its stateful document passes the schema validation and the document limit check.

**VD Context Routing for Stateful Events:**

The routing is the one shown above (`protocolForIndex()`).

**Characteristics:**
- Include complete inventory metadata and checksums
- Persisted to sync protocol database
- Survive agent restarts and network failures
- Synchronized periodically with manager
- **VD-relevant tables** (OS, packages, hotfixes) are routed to VD sync protocol
- **Regular tables** continue using standard sync protocol
- Use specific sync indexes for each inventory type

### VD DataContext Processing (Post-Scan)

Additional context data generated after scan completion for VD analysis:

`processVDDataContext()` returns immediately until the first VD synchronization has completed (the first VD session carries the whole inventory). After that it:

1. Clears the DataContext left by a previous scan (`clearAllDataContext()`).
2. Fetches the pending DataValue items of the VD protocol (`fetchPendingItems(true)`); with none, it stops.
3. Asks `getDataContextTables(operation, index)` which tables each pending item needs as context.
4. For each such table, reads its rows with `fetchAllFromTable()` (skipping the IDs already queued as DataValue; hotfixes ignore document limits), validates them and queues each with `persistDifference(itemId, Operation::MODIFY, contextIndex, data, 0, true)`.

**Characteristics:**
- **Post-scan processing** via `processVDDataContext()` method
- **Platform-specific rules** via `getDataContextTables()` determine context inclusion
- **DataContext flag** (`isDataContext=true`) marks context vs regular data
- **Context data routing** to VD sync protocol for vulnerability analysis
- **Exclusion logic** prevents duplicate data submission

---

## Recovery Flow

The Syscollector module includes automatic recovery to detect and resolve synchronization inconsistencies between the agent and manager:

### Recovery Mechanism

1. **Periodic Integrity Checks**: Each time the `integrity_interval` elapses, Syscollector performs an integrity check for each enabled inventory table
2. **Checksum Calculation**: Agent calculates checksum-of-checksums from each inventory table
3. **Manager Validation**: Checksum is sent to manager via `requiresFullSync()` in Agent Sync Protocol
4. **Comparison**: Manager compares agent checksum with its indexed data
5. **Recovery Trigger**: On checksum mismatch, full recovery is initiated for that specific table
6. **Timestamp Tracking**: `last_sync_time` is stored in `table_metadata` table per inventory type

### Recovery Process

`runRecoveryProcess()` runs in the sync thread after each successful synchronization, with the scan mutex held. It does nothing (and logs at debug level) while a flush or the startup DataClean for disabled collectors is running. Otherwise it first runs the agent-ID check (`checkAgentIdentity()`), then the per-table integrity checks.

When a checksum mismatch is detected for a table:

1. **Version Increment**: All entries in the table have their version incremented by 1
   - Uses DBSync's `increaseEachEntryVersion()` method
2. **Data Extraction**: The elements are retrieved from the affected table. When the index has a document limit, only rows with `sync=1` are retrieved
3. **Index Clear**: The manager's index for this table is cleared via `notifyDataClean()` — there
   is no full-replace mode; recovery is a `DataClean` followed by an ordinary delta sync of the
   fresh snapshot. The clean is sent on the protocol that carries the index (the VD protocol for the system, packages and hotfixes indices, the regular one otherwise)
4. **Stateful Message Rebuild**: Each inventory item is:
   - Converted to ECS format
   - Validated against the index schema (invalid items are skipped)
   - Persisted to the queue of the same protocol with CREATE operation via `persistDifference()`
5. **Delta Synchronization**: For a VD index (when VD synchronization is enabled), `processVDDataContext()` first queues the DataContext the session needs. Then a `Mode::DELTA` synchronization is triggered
   - Sends all data for the affected table to the manager, safely split across sessions if needed
6. **Timestamp Update**: `last_sync_time` is updated to the current timestamp, whatever the outcome of the check or the recovery, except when the module is stopping (the table is then checked again after the restart). A table that failed is checked again after the next `integrity_interval`, not in the next synchronization cycle

### Recovery Logging

Integrity checks and recoveries report their outcome in `ossec.log`. A table whose integrity could not be checked is collected and reported once per pass.

| Level | Message |
|-------|---------|
| INFO | `Checksum mismatch confirmed for <index>; starting recovery (index cleanup and full resend).` |
| INFO | `Integrity check for <index> interrupted: module is stopping. It will be checked again after the restart.` (with `; a checksum mismatch reported by the manager was not confirmed` before the period when applicable) |
| WARNING | `Integrity check could not be performed for <N> table(s): <index> (<reason>), ...; they will be checked again in the next integrity_interval (<interval>).` |
| INFO | `Recovery of index <index> interrupted: module is stopping.` (the DataClean was cut short) |
| INFO | `Recovery of index <index> interrupted: module is stopping. The queued entries will be sent by a later synchronization.` (the send was cut short; rows stay in the on-disk queue) |
| INFO | `Recovery of index <index> completed; some entries are still queued and will be sent in the next synchronization.` (the cycle stopped at its block limit) |
| INFO | `Recovery of index <index> completed.` |
| INFO | `Recovery of index <index> did not finish sending; the queued rows will be delivered by the next regular synchronization.` |
| WARNING | `Failed to clear index <index> before recovery resync for table <table> (<reason>); it will be retried in the next integrity_interval (<interval>)` |

A stopped recovery is therefore never logged as completed: the DataClean and the queued rows are kept, and the next synchronization sends them.

### Recovery Flow Diagram

```
Sync thread (wm_sync_module): successful synchronization
         │
         ▼
Lock scan mutex → runRecoveryProcess()
         │
         ▼
checkAgentIdentity()  (resend of every table if the agent ID changed)
         │
         ▼
For each enabled table: has integrity_interval elapsed?
         │
         ├─► No  → Skip integrity check for this table
         │
         └─► Yes → Calculate table checksum
                   │
                   ▼
             Send checksum to manager (requiresFullSync)
                   │
                   ├─► Valid       → No action needed
                   ├─► Not checked → Reported in the end-of-pass warning
                   │
                   └─► Mismatch → Perform recovery for this table
                                  │
                                  ├─► Increase version for all entries
                                  ├─► Load elements from table (sync=1 only with a document limit)
                                  ├─► notifyDataClean() on the index's protocol
                                  ├─► Rebuild and persist stateful messages (CREATE)
                                  ├─► processVDDataContext() for VD indices
                                  └─► Trigger DELTA synchronization
         │
         ▼
Update last_sync_time for the table (unless the module is stopping) → Unlock scan mutex
```

### Configuration

Recovery behavior is controlled by the `integrity_interval` parameter:

```xml
<wodle name="syscollector">
    <synchronization>
        <integrity_interval>86400</integrity_interval>  <!-- 24 hours -->
    </synchronization>
</wodle>
```

**Default**: 86400 seconds (24 hours)
**Allowed values**: 0 to 4294967295 seconds. There is no minimum, and `0` does not disable the check: each table is then validated after every successful synchronization

---

## Database Transaction Flow

### Transaction Process

Syscollector uses database transactions to ensure consistency between change detection and event generation:

```cpp
const auto callback {[this, table](ReturnTypeCallback result, const nlohmann::json& data) {
    if (result == INSERTED || result == MODIFIED || result == DELETED) {
        notifyChange(result, data, table);   // calls processEvent()
    }
}};

DBSyncTxn txn {m_spDBSync->handle(), nlohmann::json{table}, 0, QUEUE_SIZE, callback};
// syncTxnRow() with options.return_old_data, then getDeletedRows(callback)
```

### Transaction Callback Processing

The `processEvent()` function handles the database response:

1. **Receives database comparison result** from DBSync
2. **Determines change type** (create, modify, delete) based on database state
3. **Generates both event types**:
   - Stateless event for immediate alerts (unless `notify_first_scan` suppresses it, or only volatile counters, the row checksum or, after an upgrade, a newly collected install time changed)
   - Stateful event for synchronization (validated against the index schema and the document limit first)
4. **Persists stateful event** to the sync protocol that carries its index

---

## Synchronization Architecture

### Periodic Synchronization Thread

`Syscollector::syncLoop()` is the scanning loop: it runs `scan()` at start (when `scan_on_start` is set) and then every `interval`, skipping an iteration while the module is paused. It never synchronizes.

Synchronization runs in a separate thread, `wm_sync_module()` in `wm_syscollector.c`, which the wodle starts only when `<synchronization><enabled>` is `yes`. Every `synchronization.interval` seconds (default 300) it:

1. Skips the cycle if a scan is in progress.
2. Calls `syscollector_sync_module(MODE_DELTA)`, which calls `Syscollector::syncModule(Mode::DELTA)`. That synchronizes the regular sync protocol and then the VD tables (`synchronizeVDTables()`).
3. After a successful synchronization, takes the scan mutex and runs `runRecoveryProcess()`.

```c
bool sync_succeeded = syscollector_sync_module_ptr(MODE_DELTA);

if (sync_succeeded && sync_module_running && syscollector_run_recovery_process_ptr) {
    syscollector_lock_scan_mutex_ptr();
    syscollector_run_recovery_process_ptr();
    syscollector_unlock_scan_mutex_ptr();
}
```

Before the first cycle the thread waits for `synchronization.interval`, with two exceptions: if no first synchronization has ever completed, it waits for the first scan to finish and then synchronizes at once; if one did complete but the agent ID changed since, it synchronizes at once. The wait before each cycle restarts with every agent start, so the thread also asks whether the agent ID changed since the last full synchronization (for example after the agent was removed and re-enrolled): at startup, and every 30 seconds while it waits. On a change it runs its cycle at once, and the recovery process resends every table under the new ID. Each table records the ID it was resent under, so a resend cut short by a restart or by a failed table resumes with the tables still pending instead of clearing and resending the ones already done; the vulnerability detection tables are still resent together, as one session. While that resend keeps failing (a failed synchronization counts, since the resend only follows a successful one), the 30 seconds double on each attempt, up to the synchronization interval; a cycle skipped because a flush was sending keeps the period.

### Manager Response Handling

The wodle's `wm_sync_message()` receives them. Messages with the `syscollector_sync ` header go to `parseResponseBuffer()` (regular sync protocol); messages with the `syscollector_vd_sync ` header go to `parseResponseBufferVD()` (VD sync protocol). See the [API reference](api-reference.md#sync-message-routing).

### Inventory Type Synchronization

Each inventory type is synchronized with its specific index, with certain types also supporting VD context routing:

| Inventory Type | Database Table | Sync Protocol Index | VD Context Support |
|----------------|----------------|-------------------|-------------------|
| Hardware | `dbsync_hwinfo` | `wazuh-states-inventory-hardware` | No |
| OS | `dbsync_osinfo` | `wazuh-states-inventory-system` | **Yes** → VD Sync Protocol |
| Packages | `dbsync_packages` | `wazuh-states-inventory-packages` | **Yes** → VD Sync Protocol |
| Processes | `dbsync_processes` | `wazuh-states-inventory-processes` | No |
| Ports | `dbsync_ports` | `wazuh-states-inventory-ports` | No |
| Users | `dbsync_users` | `wazuh-states-inventory-users` | No |
| Groups | `dbsync_groups` | `wazuh-states-inventory-groups` | No |
| Services | `dbsync_services` | `wazuh-states-inventory-services` | No |
| Browser Extensions | `dbsync_browser_extensions` | `wazuh-states-inventory-browser-extensions` | No |
| Hotfixes | `dbsync_hotfixes` | `wazuh-states-inventory-hotfixes` | **Yes** → VD Sync Protocol |
| Network Interfaces | `dbsync_network_iface` | `wazuh-states-inventory-interfaces` | No |
| Network Protocols | `dbsync_network_protocol` | `wazuh-states-inventory-protocols` | No |
| Network Address | `dbsync_network_address` | `wazuh-states-inventory-networks` | No |

> **VD Context Routing**: OS, packages and hotfixes documents are queued on the VD sync protocol instance instead of the regular one (`protocolForIndex()`); the manager runs the vulnerability scan on those sessions and then indexes the documents in the same `wazuh-states-inventory-*` indices.

---

## Syscollector Disabled Cleanup Flow

### Overview

When the Syscollector module is disabled, the `wm_handle_sys_disabled_and_notify_data_clean()` function executes a cleanup procedure to notify the manager and remove local databases. This ensures the manager's state remains synchronized with the agent's actual inventory monitoring status.

### Execution Trigger

The function is called during module startup in `wm_sys_main()` when `sys->flags.enabled` is false:

```c
if (!sys->flags.enabled) {
    wm_handle_sys_disabled_and_notify_data_clean(sys);
    mtinfo(WM_SYS_LOGTAG, "Module disabled. Exiting.");
    pthread_exit(NULL);
}
```

### Cleanup Flow

```
Module Startup (wm_sys_main)
      │
      ▼
Check sys->flags.enabled
      │
      ▼ (if disabled)
wm_handle_sys_disabled_and_notify_data_clean()
      │
      ├─► Check for database file ────► w_is_file(SYSCOLLECTOR_DB_DISK_PATH)
      │                                           │
      │                                           ├─► File exists
      │                                           │   (proceed with cleanup)
      │                                           │
      │                                           └─► File not exists
      │                                               (skip notification, exit)
      │
Load Syscollector module dynamically
      │
      ▼
Configure Syscollector minimally
      │
      ├─► Initialize module ──────────────► syscollector_init()
      │
      └─► Initialize sync protocol ──────► syscollector_init_sync()
      │   (module name, sync DB path, VD sync DB path, integrity_interval)
      │
      ▼
Prepare indices array
      │
      ├─► 14 indices (13 inventory + vulnerabilities):
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_SYSTEM
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_HARDWARE
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_HOTFIXES
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_PACKAGES
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_PROCESSES
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_PORTS
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_INTERFACES
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_PROTOCOLS
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_NETWORKS
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_USERS
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_GROUPS
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_SERVICES
      │   ├─► SYSCOLLECTOR_SYNC_INDEX_BROWSER_EXTENSIONS
      │   └─► SYSCOLLECTOR_SYNC_INDEX_VULNERABILITIES
      │
      ▼
Send data clean notification ────────► syscollector_notify_data_clean()
      │                                     │
      │                                     ├─► All 14 indices
      │                                     ├─► Retry on failure
      │                                     │   (wait sync_interval, default 300 s)
      │                                     │
      │                                     └─► Success confirmation
      │
      └─► Delete databases ─────────────► syscollector_delete_database()
          (regular sync, VD sync and DBSync databases)
```

### Behavior Scenarios

#### Scenario 1: Syscollector Disabled with Existing Database

```
1. Agent starts with Syscollector disabled (sys->flags.enabled = false)
2. Syscollector database file exists at SYSCOLLECTOR_DB_DISK_PATH
3. Load Syscollector module dynamically
4. Initialize Syscollector module with the parsed configuration
5. Initialize the sync protocols (regular and VD)
6. Prepare the 14 indices (13 inventory indices plus vulnerabilities)
7. Send data clean notification to manager (retried until it succeeds or the agent shuts down)
8. Manager removes all 14 indices from agent's state
9. Delete the regular sync, VD sync and DBSync databases
10. Exit module startup
```

#### Scenario 2: Syscollector Disabled with No Database

```
1. Agent starts with Syscollector disabled (sys->flags.enabled = false)
2. Syscollector database file does not exist
3. Skip data clean notification (nothing to clean)
4. Exit module startup immediately
```
---

## Coordination Commands Architecture

The coordination commands provide external control over Syscollector operations, allowing the manager or other components to coordinate module behavior. These commands were added to support centralized coordination of module operations across the agent.

### Command Types

#### Pause/Resume Commands

**Purpose:** Allow temporary suspension of Syscollector operations without stopping the module completely.

**Use Cases:**
- Manager-requested coordination during configuration changes
- Agent reconfiguration that requires stable module state
- Coordination with other modules that need Syscollector to be idle
- Testing and maintenance operations

**Implementation:**

The pause command follows this sequence:

```
Pause Command Received
         │
         ▼
Set m_paused = true (atomic flag)
         │
         ▼
Wait for Current Operations
         │
         ├─► Wait for m_scanning = false
         │   (any ongoing scan completes)
         │
         └─► Wait for m_syncing = false
             (any ongoing sync completes)
         │
         ▼
Both Operations Complete
         │
         ▼
Return Success to Caller
```

The resume command is immediate:

```
Resume Command Received
         │
         ▼
Set m_paused = false (atomic flag)
         │
         ▼
Notify Main Loop (m_cv.notify_one())
         │
         ▼
Module Resumes Normal Operations
```

#### Flush Command

**Purpose:** Force immediate synchronization of pending inventory changes, bypassing the normal sync interval. The command is **asynchronous**: `flush()` starts the work in a background worker (`Utils::AsyncFlushController`) and returns at once; the caller polls the `is_flush_completed` command for the outcome.

**Use Cases:**
- Agent shutdown (ensure all inventory is sent before exit)
- Manager-requested immediate inventory update
- Critical inventory changes that need immediate delivery
- Testing and verification operations

**Implementation:**

```
Flush Command Received (flush())
         │
         ├─► No async flush controller → Return -1
         │
         └─► startFlush() → Return 0 (background flush running or already running)

Background worker: executeFlushSync()
         │
         ▼
Neither sync protocol initialized? → ends successfully (nothing to flush)
         │
         ▼
Wait for any synchronization or recovery in progress, then hold both off until done
(module stopping → ends with error)
         │
         ▼
Regular protocol: synchronizeModule(Mode::DELTA)
         │
         ▼
VD protocol: synchronizeVDTables(Mode::DELTA)
         │
         ▼
Success only if both succeed → is_flush_completed reports "completed" with result "success" or "error"
```

The flush operation waits for an ongoing synchronization or recovery to complete before it opens its own session, and a synchronization or recovery due while it sends is skipped until the next cycle. The DataClean for disabled collectors sent at startup waits for a running flush, synchronization or recovery instead of skipping; while it sends, a flush waits for it and a synchronization or recovery due is skipped until the next cycle.

#### Version Management Commands

**Purpose:** Query and set version numbers for tracking scanning operations and coordination state.

**Use Cases:**
- Coordination protocol needs to track which scan produced inventory data
- Manager needs to verify agent scan completion
- Rolling back to a previous inventory state version
- Marking inventory data with specific scan identifiers

**getMaxVersion() Implementation:**

```
getMaxVersion() Called
         │
         ▼
Initialize maxVersion = 0
         │
         ▼
For Each Syscollector Table:
         │
         ├─► Execute: SELECT MAX(version) FROM table
         │
         ├─► Compare result with maxVersion
         │
         └─► Update maxVersion if higher
         │
         ▼
Return maxVersion
```

**setVersion() Implementation:**

```
setVersion(newVersion) Called
         │
         ▼
For Each Syscollector Table:
         │
         ├─► Execute: SELECT * FROM table
         │
         ├─► For Each Row:
         │   │
         │   └─► Update row with new version (one DBSync transaction per table)
         │
         └─► Continue to next table (the total is only logged)
         │
         ▼
Return 0 (or -1 on error)
```

---

## Schema Validation Integration

Syscollector integrates with the [Schema Validator](../utils/schema-validator/README.md) module to ensure all inventory data conforms to the expected Wazuh indexer schema before transmission.

### Purpose

- **Prevent Indexing Errors**: Validate data before it reaches the indexer
- **Prevent Integrity Sync Loops**: Invalid data is removed from local databases to avoid repeated sync attempts
- **Improve Data Quality**: Ensure all indexed data conforms to expected types and structures
- **Provide Detailed Error Reporting**: Specific field paths and validation failures for debugging

### Validation Points

Schema validation occurs at three critical points in the Syscollector lifecycle:

#### 1. During Scans (notifyChange)

When inventory data changes are detected during scans, validation occurs before queuing to the sync protocol:

```cpp
// Validate data against schema before queuing
bool validationPassed = validateSchemaAndLog(statefulToSend, indexIt->second, context);

if (!validationPassed)
{
    // Don't queue invalid message
    m_logFunction(LOG_ERROR, "Discarding invalid Syscollector message (table: " + table + ")");

    // Mark for deferred deletion from DBSync to prevent integrity sync loops
    if (result == INSERTED || result == MODIFIED)
    {
        m_logFunction(LOG_DEBUG, "Marking entry from table " + table + " for deferred deletion due to validation failure");

        // Store the failed item for deletion after transaction completes
        if (m_failedItems)
        {
            m_failedItems->emplace_back(table, aux);
        }
    }

    shouldQueue = false;
}
```

**Key characteristics:**
- Validation happens inside DBSync callback (cannot delete immediately)
- Failed items are accumulated in `m_failedItems` vector
- Items marked with INSERT or MODIFIED operations are candidates for deletion

#### 2. After Scan Completion (scan)

Failed items are deleted in a single batch transaction after all scans complete:

```cpp
// Delete all items that failed schema validation inside a DBSync transaction
deleteFailedItemsFromDB(failedItems);
```

**Implementation:**
```cpp
void Syscollector::deleteFailedItemsFromDB(
    const std::vector<std::pair<std::string, nlohmann::json>>& failedItems) const
{
    if (failedItems.empty() || !m_spDBSync)
    {
        return;
    }

    try
    {
        // Create a transaction scope
        DBSyncTxn deleteTxn(m_spDBSync->handle(), nlohmann::json::array(), 0, 1,
                           [](ReturnTypeCallback, const nlohmann::json&) {});

        // Execute all deletions within the transaction scope
        for (const auto& [tableName, data] : failedItems)
        {
            m_logFunction(LOG_DEBUG, "Deleting entry from table " + tableName +
                         " due to validation failure");

            auto deleteQuery = DeleteQuery::builder()
                               .table(tableName)
                               .data(data)
                               .rowFilter("")
                               .build();

            m_spDBSync->deleteRows(deleteQuery.query());
        }

        // Finalize transaction to commit changes
        deleteTxn.getDeletedRows([](ReturnTypeCallback, const nlohmann::json&) {});

        m_logFunction(LOG_DEBUG, "Deleted " + std::to_string(failedItems.size()) +
                     " item(s) from DBSync due to validation failure");
    }
    catch (const std::exception& e)
    {
        m_logFunction(LOG_ERROR, "Failed to create DBSync transaction for deletion: " +
                     std::string(e.what()));
    }
}
```

**Key characteristics:**
- Uses DBSync transaction for atomicity
- All deletions committed together
- Prevents integrity sync loops

#### 3. During Recovery (runRecoveryProcess)

When performing integrity recovery, only valid items are synchronized:

```cpp
// Validate stateful event before persisting for recovery
bool validationPassed = validateSchemaAndLog(statefulToSend, index, context);

if (!validationPassed)
{
    m_logFunction(LOG_DEBUG, "Skipping persistence of invalid recovery event");
    shouldPersist = false;
}

if (shouldPersist)
{
    // protocol: the one the DataClean above targeted (VD for system, packages and hotfixes)
    protocol->persistDifference(
        calculateHashId(item, tableName),
        Operation::CREATE,
        index,
        statefulToSend,
        item["version"].get<uint64_t>()
    );
}
```

**Key characteristics:**
- Validation before persistence to the sync protocol's persistent queue
- Invalid items are skipped (not persisted)
- Prevents synchronizing invalid recovery data

### Helper Functions

Two helper functions encapsulate common validation and deletion patterns:

#### validateSchemaAndLog()

Validates a JSON message against a schema and logs detailed error information:

```cpp
bool Syscollector::validateSchemaAndLog(const std::string& data,
                                        const std::string& index,
                                        const std::string& context) const;
```

**Behavior:**
- Returns `true` if validation passed or validator not initialized
- Returns `false` if validation failed
- Logs detailed error messages with field paths and expected types
- Logs raw event data for debugging

#### deleteFailedItemsFromDB()

Deletes failed items from DBSync in a batch transaction:

```cpp
void Syscollector::deleteFailedItemsFromDB(
    const std::vector<std::pair<std::string, nlohmann::json>>& failedItems) const;
```

**Behavior:**
- Creates DBSync transaction for atomicity
- Deletes all failed items in a single transaction
- Logs number of items deleted
- Handles deletion errors gracefully

### Supported Indices

Syscollector validates data for the following Wazuh indices:

| Table Name | Index Pattern | Description |
|------------|---------------|-------------|
| `dbsync_hwinfo` | `wazuh-states-inventory-hardware` | Hardware information |
| `dbsync_osinfo` | `wazuh-states-inventory-system` | Operating system details |
| `dbsync_network_iface` | `wazuh-states-inventory-interfaces` | Network interfaces |
| `dbsync_network_protocol` | `wazuh-states-inventory-protocols` | Network protocols |
| `dbsync_network_address` | `wazuh-states-inventory-networks` | Network addresses |
| `dbsync_packages` | `wazuh-states-inventory-packages` | Installed packages |
| `dbsync_hotfixes` | `wazuh-states-inventory-hotfixes` | System hotfixes (Windows) |
| `dbsync_ports` | `wazuh-states-inventory-ports` | Open network ports |
| `dbsync_processes` | `wazuh-states-inventory-processes` | Running processes |
| `dbsync_users` | `wazuh-states-inventory-users` | System users |
| `dbsync_groups` | `wazuh-states-inventory-groups` | System groups |
| `dbsync_services` | `wazuh-states-inventory-services` | System services |
| `dbsync_browser_extensions` | `wazuh-states-inventory-browser-extensions` | Browser extensions |

### Deferred Deletion Pattern

Syscollector uses a deferred deletion pattern to safely remove invalid entries:

**Flow:**

```
1. Initialize Scan
   │
   ├─► Create failedItems vector
   │
   ├─► Set m_failedItems = &failedItems
   │
   ▼
2. Process Scans
   │
   ├─► For each inventory change:
   │   │
   │   ├─► Validate against schema
   │   │
   │   ├─► If validation fails:
   │   │   │
   │   │   ├─► Log error
   │   │   │
   │   │   └─► Add to failedItems vector
   │   │
   │   └─► If validation passes:
   │       │
   │       └─► Queue to sync protocol
   │
   ▼
3. After All Scans
   │
   ├─► Set m_failedItems = nullptr
   │
   ├─► deleteFailedItemsFromDB(failedItems)
   │   │
   │   ├─► Create DBSync transaction
   │   │
   │   ├─► Delete all failed items
   │   │
   │   └─► Commit transaction
   │
   ▼
4. Complete
```

**Why Deferred?**
- **Avoids nested transactions**: Cannot delete during DBSync callback
- **Improves performance**: Single batch transaction instead of multiple deletes
- **Ensures atomicity**: All deletions committed together or rolled back

### Error Handling

**Initialization:**
```
[DEBUG] Schema validator initialized successfully from embedded resources
```

**Validation Failure:**
```
[ERROR] Schema validation failed for Syscollector message (table: dbsync_packages, index: wazuh-states-inventory-packages). Errors:   - package.version: Expected string, got object with value: {"major":1}
[ERROR] Raw event that failed validation: {"package":{"version":{"major":1}}}
[ERROR] Discarding invalid Syscollector message (table: dbsync_packages)
[DEBUG] Marking entry from table dbsync_packages for deferred deletion due to validation failure
```

**Batch Deletion:**
```
[DEBUG] Deleted 3 item(s) from DBSync due to validation failure
```

**Graceful Degradation:**

If the schema validator factory is not initialized:
- Validation is skipped
- Data is processed normally
- A warning is logged on startup:
  ```
  [WARNING] Failed to initialize schema validator. Schema validation will be disabled.
  ```

If the factory is initialized but has no validator for the index, the message is discarded with `[WARNING] No schema validator found for index: <index>. Discarding message.`

### Performance Considerations

- **Deferred Deletion**: Batch transaction minimizes database overhead
- **Early Exit**: Validation happens before queuing (saves sync protocol overhead)
- **Graceful Degradation**: Validation can be disabled without affecting core functionality

### Integration Status

**Integration points:**
- Module initialization (`syscollectorImp.cpp`)
- Scan processing (`syscollectorImp.cpp`)
- Batch deletion (`syscollectorImp.cpp`)
- VD DataContext processing (`syscollectorImp.cpp`)
- Recovery process (`syscollectorImp.cpp`)

### References

- [Schema Validator Overview](../utils/schema-validator/README.md)
- [Schema Validator API Reference](../utils/schema-validator/api-reference.md)
- [Schema Validator Integration Guide](../utils/schema-validator/integration-guide.md)
