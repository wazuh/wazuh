# API Reference

## Overview

The Agent Sync Protocol exposes APIs through both C++ and C interfaces, allowing modules written in different languages to integrate seamlessly. The protocol manages the complete synchronization lifecycle, from persisting differences to handling manager responses. On the wire, a whole session (data and all) crosses as one `FullSession` FlatBuffer message and there is one terminal answer: the HTTP status of the `/stateful` request, routed back to the session as an `HCRESULT:<session>:<code>:<body>` string (there is no `EndAck` message) — see [Protocol Lifecycle](lifecycle.md) for the message-level detail.

## C++ Interface

### Headers

```cpp
#include "agent_sync_protocol.hpp"
#include "iagent_sync_protocol.hpp"
#include "agent_sync_protocol_types.hpp"
```

### Class: `AgentSyncProtocol`

Implements the `IAgentSyncProtocol` interface for synchronization operations.

#### Constructor

```cpp
AgentSyncProtocol(const std::string& moduleName,
                  std::optional<std::string> dbPath,
                  LoggerFunc logger,
                  std::shared_ptr<IPersistentQueue> queue = nullptr,
                  std::shared_ptr<ISyncSessionTransport> syncTransport = nullptr,
                  bool isFeedBased = false,
                  std::optional<std::size_t> flushBatchSize = std::nullopt,
                  std::optional<std::chrono::milliseconds> flushInterval = std::nullopt,
                  std::optional<int32_t> walAutocheckpointPages = std::nullopt)
```

**Parameters:**
- `moduleName`: Unique identifier for the module (e.g., "fim", "sca", "syscollector")
- `dbPath`: Path to the SQLite database file for persistent storage, or `std::nullopt` for an instance without a queue (unless a `queue` is injected through the constructor's `queue` argument). Without a queue, `persistDifference()`, `synchronizeModule()`, `fetchPendingItems()`, `clearAllDataContext()` and `deleteDatabase()` only log an error, and `notifyDataClean()` reports `success = false` even when the manager accepted the clean; only `synchronizeMetadataOrGroups()` and `requiresFullSync()` work (agent-info uses it this way)
- `logger`: Callback function for logging messages
- `queue`: Optional custom persistent queue implementation (mainly for testing)
- `syncTransport`: Optional custom carrier for whole sessions (mainly for testing); defaults to `SyncSocketTransport`, which streams the session over the agent's local `queue-sync` socket
- `isFeedBased`: `true` when the manager checks this instance's sessions against a feed position instead of a checksum. Only syscollector's vulnerability-detection instance sets it; it changes only the wording of the failure reason for an HTTP `409` whose body does not name the mismatch kind
- `flushBatchSize`, `flushInterval`, `walAutocheckpointPages`: optional overrides for the persistent queue's flush batch size (default 100 items), flush interval (default 500 ms) and WAL auto-checkpoint threshold in pages (default: SQLite's 1000); the `asp_create()` parameters of the same names feed them

There is no `timeout`/`retries` constructor parameter: HTTP-level timeout and retry are owned exclusively by the HTTPS transport layer (internal options `agent.https_stateful_timeout` and `agent.https_stateful_attempts`). See [Transport-Level Timeout and Retry](lifecycle.md#transport-level-timeout-and-retry).

#### Public Methods

##### `persistDifference()`

```cpp
void persistDifference(const std::string& id,
                       Operation operation,
                       const std::string& index,
                       const std::string& data,
                       uint64_t version,
                       bool isDataContext = false)
```

Persists a data item to the internal SQLite-backed queue for later synchronization.

**Parameters:**
- `id`: Unique identifier for the data source (typically a hash of primary keys, e.g., file-path)
- `operation`: Type of operation (`Operation::CREATE`, `Operation::MODIFY`, `Operation::DELETE_`)
- `index`: Target index or destination for the data
- `data`: JSON string containing the difference data
- `version`: Version of the data
- `isDataContext`: `true` marks the item as a `DataContext` item (vulnerability-detection data, no operation/version semantics on the wire) instead of a regular `DataValue` item. Regular `DataValue` and `DataContext` items can be mixed in the same queue and end up in the same `SyncData` payload of one session.

**Example:**
```cpp
protocol.persistDifference(
    "abc123def456",
    Operation::CREATE,
    "wazuh-states-fim-files",
    "{\"path\": \"/etc/passwd\", \"hash\": \"...\", \"timestamp\": 1234567890}",
    1
);
```

##### `synchronizeModule()`

```cpp
SyncModuleResult synchronizeModule(Mode mode, Option option = Option::SYNC)
```

Synchronizes a module's pending data with the manager. `Mode::DELTA` reads from the persistent queue, split into as many `FullSession` messages as needed to stay under the byte cap (`Option::VDFIRST`/`Option::VDSYNC` are exempt from that cap); `Mode::CHECK` is handled by `requiresFullSync()` instead. There is no `Mode::FULL`: a full-replace resync is `notifyDataClean()` followed by an ordinary `Mode::DELTA` sync of the freshly re-persisted snapshot — see [Protocol Lifecycle](lifecycle.md#full-replace-recovery-dataclean-then-delta) for why.

**Parameters:**
- `mode`: Synchronization mode (only `Mode::DELTA` is valid here)
- `option`: Sync option (default `Option::SYNC`; use `Option::VDFIRST` / `Option::VDSYNC` for VD flows)

**Returns:** `SyncModuleResult` (fields under Result Type below)

**Example:**
```cpp
SyncModuleResult result = protocol.synchronizeModule(Mode::DELTA);
if (!result.success) {
    // items reset to PENDING; next periodic cycle will retry
}
```

A `Mode::DELTA` call sends at most `agent.sync_max_blocks_per_cycle` sessions (50 by default); whatever is left stays queued for the next call, and the result's `reachedBlockLimit` says so.

##### `requiresFullSync()`

```cpp
IntegrityCheckResult requiresFullSync(const std::string& index,
                                      const std::string& checksum)
```

Checks if a module index requires full synchronization by sending one `FullSession` carrying a `ChecksumModule` payload and waiting for the manager's answer. A `409` is only trusted as a mismatch once it repeats on every attempt (`CHECKSUM_MISMATCH_MAX_ATTEMPTS`), because the indexer may not have caught up with a recent write yet. Attempts are spaced 10 s apart. The number of mismatches reported in a row is stored in the instance's queue database, so a confirmation survives a restart; it expires 1 hour after the last mismatch, and a `VALID` answer, `notifyDataClean()` for the index or `clearIntegrityProgress()` discards it.

**Parameters:**
- `index`: The index/table to check
- `checksum`: The calculated checksum for the index

**Returns:** `IntegrityCheckResult` (see [Result Type](#integritycheckresult--integritycheckresult_t)): `VALID` when the manager confirmed the checksum, `MISMATCH` when it reported a mismatch on every attempt, and `NOT_CHECKED` when the check did not complete (the intake socket is unreachable, the manager answered anything other than a `2xx` or `409`, no answer arrived, or the module is stopping). `NOT_CHECKED` says nothing about the checksum, so a caller must never report it as valid.

##### `synchronizeMetadataOrGroups()`

```cpp
SyncModuleResult synchronizeMetadataOrGroups(Mode mode,
                                             const std::vector<std::string>& indices,
                                             uint64_t globalVersion)
```

Synchronizes metadata or groups with the manager without sending any data items. Sent as one `FullSession` carrying `Start` only — `payload` is absent.

**Parameters:**
- `mode`: Synchronization mode (must be `Mode::METADATA_DELTA`, `Mode::METADATA_CHECK`, `Mode::GROUP_DELTA`, or `Mode::GROUP_CHECK`)
- `indices`: Index names that will be updated by the manager
- `globalVersion`: Global version to include in the `Start` message

**Returns:** `SyncModuleResult` with success flag and failure reason if unsuccessful

##### `notifyDataClean()`

```cpp
SyncModuleResult notifyDataClean(const std::vector<std::string>& indices,
                                 Option option = Option::SYNC,
                                 bool trackConsecutiveFailures = false)
```

Notifies the manager about data cleaning for specified indices. Sent as one `FullSession` carrying a `Cleans` payload (one `DataClean` per index). Upon receiving `Ok`, it removes the listed indices' items from the persistent queue.

**Parameters:**
- `indices`: Index names to clean
- `option`: Synchronization option (default `Option::SYNC`)
- `trackConsecutiveFailures`: `true` feeds this call's outcome, success or failure, into the consecutive-failure streaks `synchronizeModule()` reports. Pass `true` only from a periodic-sync path; leave the default `false` for one-off cleanups (for example after a policy is removed), in which case the result's `consecutiveFailures` is `0`. Reaching the local intake resets the local-transport streak either way

**Returns:** `SyncModuleResult` — `success` is `true` when the manager accepted the clean and the indices' queued items were removed. Fields under Result Type below

**Example:**
```cpp
std::vector<std::string> indices = {"wazuh-states-fim-files", "wazuh-states-fim-registry-keys"};
SyncModuleResult result = protocol.notifyDataClean(indices);
if (!result.success) {
    // retry on the next cycle
}
```

##### `fetchPendingItems()`

```cpp
std::vector<PersistedData> fetchPendingItems(bool onlyDataValues = true)
```

Fetches pending items from the persistent queue without marking them as syncing.

**Parameters:**
- `onlyDataValues`: If `true`, only returns items with `is_data_context = false`

**Returns:** Vector of pending items

##### `clearAllDataContext()`

```cpp
void clearAllDataContext()
```

Clears all `DataContext` items (vulnerability-detection data) from the persistent queue. Should be called before adding new `DataContext` items to prevent inconsistencies.

##### `deleteDatabase()`

```cpp
void deleteDatabase()
```

Deletes the database file. This method closes the database connection and removes the database file from disk.

**Example:**
```cpp
protocol.deleteDatabase();
```

##### `clearIntegrityProgress()`

```cpp
void clearIntegrityProgress(const std::string& index)
```

Removes the checksum mismatches stored for `index` by `requiresFullSync()`. `notifyDataClean()` already does it for the indices it cleans; call this directly when the index is checked on one instance and cleaned on another, on the instance that checked it. A no-op on an instance without a queue.

##### `setSessionMaxBytes()` (static)

```cpp
static void setSessionMaxBytes(size_t maxBytes)
```

Sets the byte ceiling for one `FullSession`, process-wide. The value belongs to `<agent><batch><size>`; the daemon hosting the modules reads it and calls this before any module creates its instance. Each instance copies the value at construction, so a later call does not affect existing instances. `0` leaves the current value unchanged: the built-in 1 MiB unless an earlier call set another.

##### `setMaxBlocksPerSync()` (static)

```cpp
static void setMaxBlocksPerSync(size_t maxBlocks)
```

Sets how many `FullSession` blocks one `Mode::DELTA` cycle may send, process-wide. The value belongs to the `agent.sync_max_blocks_per_cycle` internal option (default 50); the hosting daemon reads it and calls this before any module creates its instance, and each instance copies it at construction. `0` leaves the current value unchanged.

##### `currentAgentId()` (static)

```cpp
static long currentAgentId()
```

Returns the agent id this process synchronizes under, read from the same metadata provider that stamps `Start.agentid` on every session. Returns `0` when no id is published yet or the value is not a plain number; treat `0` as unknown, never as a changed id. Modules compare it against the id of their last full synchronization to detect a re-enrollment.

##### `stop()` / `reset()` / `shouldStop()`

```cpp
void stop()
void reset()
bool shouldStop() const
```

`stop()` signals the protocol to abort any ongoing or pending synchronization; call it when the module is shutting down. `reset()` clears the stop flag so the module can restart operations. `shouldStop()` reports whether a stop is currently in effect.

##### `parseResponseBuffer()`

```cpp
bool parseResponseBuffer(const uint8_t* data, size_t length)
```

Processes a response from the manager: the `"HCRESULT:<session>:<code>:<body>"` string the HTTPS transport uses to route an HTTP status code back to the originating session. A payload without the `HCRESULT:` prefix, or without the session and code fields, is rejected as malformed. A result whose session is not the one in flight, session 0 included, is discarded as stale.

**Parameters:**
- `data`: Pointer to the response buffer
- `length`: Size of the buffer in bytes

**Returns:** `true` if the message was successfully parsed and processed

## C Interface

### Headers

```c
#include "agent_sync_protocol_c_interface.h"
#include "agent_sync_protocol_c_interface_types.h"
```

### Functions

#### `asp_set_session_max_bytes()`

```c
void asp_set_session_max_bytes(uint64_t max_session_bytes);
```

C wrapper for `setSessionMaxBytes()`. Process-wide, takes no handle. `wazuh-modulesd`, `wazuh-syscheckd` and the Windows agent call it at startup with `<agent><batch><size>`.

**Parameters:**

- `max_session_bytes`: Maximum bytes per session, or `0` to leave the current value unchanged

#### `asp_set_max_blocks_per_sync()`

```c
void asp_set_max_blocks_per_sync(uint32_t max_blocks);
```

C wrapper for `setMaxBlocksPerSync()`. Process-wide, takes no handle. `wazuh-modulesd`, `wazuh-syscheckd` and the Windows agent call it at startup with `agent.sync_max_blocks_per_cycle`.

**Parameters:**

- `max_blocks`: Maximum blocks per `Mode::DELTA` cycle, or `0` to leave the current value unchanged

#### `asp_get_agent_id()`

```c
long asp_get_agent_id(void);
```

C wrapper for `currentAgentId()`. Process-wide, takes no handle. Use it rather than reading `client.keys`: during re-enrollment the two disagree, and the manager answers a session stamped with the wrong id with `403`.

**Returns:** The agent id, or `0` when unknown

#### `asp_create()`

```c
AgentSyncProtocolHandle* asp_create(const char* module,
                                   const char* db_path,
                                   asp_logger_t logger,
                                   uint64_t flush_batch_size,
                                   uint64_t flush_interval_ms,
                                   uint64_t wal_autocheckpoint_pages)
```

Creates a new Agent Sync Protocol instance.

**Parameters:**
- `module`: Module name string (e.g. `"fim"`, `"syscollector"`)
- `db_path`: SQLite database file path for the persistent queue (`NULL` for an instance without a queue; see the `dbPath` note above)
- `logger`: Logging callback function
- `flush_batch_size`: Persistent queue flush batch size override, or `0` to use the built-in default
- `flush_interval_ms`: Persistent queue flush interval override in milliseconds, or `0` to use the built-in default
- `wal_autocheckpoint_pages`: WAL auto-checkpoint threshold override, in pages, for this instance's own database connection, or `0` to keep SQLite's own default (1000 pages)

Each of the three overrides accepts `0` (use the default) or a value up to `2147483647` (`INT32_MAX`). A larger value is not applied: the built-in default is used instead and a warning is logged through `logger`.

**Returns:** Opaque handle to the protocol instance, or NULL on failure

#### `asp_destroy()`

```c
void asp_destroy(AgentSyncProtocolHandle* handle)
```

Destroys a protocol instance and releases resources.

**Parameters:**
- `handle`: Protocol handle to destroy

#### `asp_persist_diff()`

```c
void asp_persist_diff(AgentSyncProtocolHandle* handle,
                     const char* id,
                     Operation_t operation,
                     const char* index,
                     const char* data,
                     uint64_t version)
```

C wrapper for `persistDifference()`, always with `isDataContext = false`.

**Parameters:**
- `handle`: Protocol handle
- `id`: Data source identifier
- `operation`: Operation type (`OPERATION_CREATE`, `OPERATION_MODIFY`, `OPERATION_DELETE`, `OPERATION_NO_OP`)
- `index`: Target index
- `data`: JSON data string
- `version`: Version of the data

#### `asp_sync_module()`

```c
SyncModuleResult_t asp_sync_module(AgentSyncProtocolHandle* handle, Mode_t mode)
```

C wrapper for `synchronizeModule()` with the default `Option_t` (`OPTION_SYNC`).

**Parameters:**
- `handle`: Protocol handle
- `mode`: Sync mode (only `MODE_DELTA` is valid here)

**Returns:** `SyncModuleResult_t` (fields under Result Type below)

#### `asp_requires_full_sync()`

```c
IntegrityCheckResult_t asp_requires_full_sync(AgentSyncProtocolHandle* handle,
                                              const char* index,
                                              const char* checksum)
```

C wrapper for `requiresFullSync()`. Checks if a module index requires full synchronization.

**Parameters:**
- `handle`: Protocol handle
- `index`: The index/table to check
- `checksum`: The calculated checksum for the index

**Returns:** `IntegrityCheckResult_t`, same meaning as `requiresFullSync()`. A `NULL` argument or an exception in the C++ layer is reported as `INTEGRITY_CHECK_NOT_CHECKED` with a reason.

#### `asp_sync_metadata_or_groups()`

```c
SyncModuleResult_t asp_sync_metadata_or_groups(AgentSyncProtocolHandle* handle,
                                               Mode_t mode,
                                               const char** indices,
                                               size_t indices_count,
                                               uint64_t global_version)
```

C wrapper for `synchronizeMetadataOrGroups()`. Synchronizes metadata or groups with the manager without sending data.

**Parameters:**
- `handle`: Protocol handle
- `mode`: Sync mode (`MODE_METADATA_DELTA`, `MODE_METADATA_CHECK`, `MODE_GROUP_DELTA`, or `MODE_GROUP_CHECK`)
- `indices`: Array of index name strings that will be updated by the manager
- `indices_count`: Number of indices in the array
- `global_version`: Global version to include in the `Start` message

**Returns:** `SyncModuleResult_t` with success flag and failure reason if unsuccessful

#### `asp_notify_data_clean()`

```c
bool asp_notify_data_clean(AgentSyncProtocolHandle* handle,
                           const char** indices,
                           size_t indices_count)
```

C wrapper for `notifyDataClean()` with the default `Option_t` (`OPTION_SYNC`) and `trackConsecutiveFailures = false`; returns only the `success` flag. Notifies the manager about data cleaning for specified indices.

**Parameters:**
- `handle`: Protocol handle
- `indices`: Array of index name strings to clean
- `indices_count`: Number of indices in the array

**Returns:** `true` if the manager accepted the clean and the indices' queued items were removed, `false` otherwise

**Example:**
```c
const char* indices[] = {"wazuh-states-fim-files", "wazuh-states-fim-registry-keys"};
bool success = asp_notify_data_clean(handle, indices, 2);
```

#### `asp_notify_data_clean_result()`

```c
SyncModuleResult_t asp_notify_data_clean_result(AgentSyncProtocolHandle* handle,
                                                const char** indices,
                                                size_t indices_count)
```

Same as `asp_notify_data_clean()`, but returns the full outcome instead of only the `success` flag, so the caller can log why the clean failed and tell a manager that is not ready, or a local sync intake that is not reachable, apart from any other failure.

**Parameters:**
- `handle`: Protocol handle
- `indices`: Array of index name strings to clean
- `indices_count`: Number of indices in the array

**Returns:** `SyncModuleResult_t` (fields under Result Type below). On failure, `failure_reason` says why, and `stopped`, `manager_not_ready` and `local_transport_unavailable` classify it. Notes:
- `consecutive_failures` is always 0: like `asp_notify_data_clean()`, this call does not feed the consecutive-failure streak of the periodic sync. A caller that wants a tolerance window for a manager that is not ready has to count the failures itself.
- Invalid arguments (a NULL handle or indices, `indices_count` 0, or no non-NULL index) fail with an empty `failure_reason` and no flag set.
- An exception raised while cleaning fails with `failure_reason` set to `Data clean error: <message>`.

**Example:**
```c
const char* indices[] = {"wazuh-states-fim-files"};
SyncModuleResult_t result = asp_notify_data_clean_result(handle, indices, 1);
if (!result.success && !result.stopped) {
    // result.manager_not_ready / result.local_transport_unavailable: usually clears on its own
    printf("Clean failed: %s\n", result.failure_reason);
}
```

#### `asp_delete_database()`

```c
void asp_delete_database(AgentSyncProtocolHandle* handle)
```

C wrapper for `deleteDatabase()`. Closes the database connection and removes the database file from disk.

**Parameters:**
- `handle`: Protocol handle

**Example:**
```c
asp_delete_database(handle);
```

#### `asp_stop()` / `asp_reset()` / `asp_should_stop()`

```c
void asp_stop(AgentSyncProtocolHandle* handle);
void asp_reset(AgentSyncProtocolHandle* handle);
bool asp_should_stop(const AgentSyncProtocolHandle* handle);
```

C wrappers for `stop()`, `reset()`, and `shouldStop()`.

#### `asp_parse_response_buffer()`

```c
bool asp_parse_response_buffer(AgentSyncProtocolHandle* handle,
                              const uint8_t* data,
                              size_t length)
```

C wrapper for `parseResponseBuffer()`.

#### `asp_set_session_sender()`

```c
void asp_set_session_sender(asp_sync_session_sender_fn sender);
```

Registers the in-process sender that the Windows build of `SyncSocketTransport` uses to hand a session directly to `https_client`, since Windows agents run modules in-process and have no local socket to connect to. A no-op on POSIX, where the real `queue-sync` socket is used instead. Process-global — there is one `sync_protocol` instance per process regardless of how many modules use it. Call with `NULL` to deregister (e.g. when `https_client` is stopping).

**Parameters:**
- `sender`: Function to call for each session, or `NULL` to deregister

## Type Definitions

### Enumerations

#### `Operation` / `Operation_t`

```cpp
enum class Operation : int {
    CREATE = OPERATION_CREATE,
    MODIFY = OPERATION_MODIFY,
    DELETE_ = OPERATION_DELETE, // trailing underscore: DELETE collides with a macro/keyword
    NO_OP = OPERATION_NO_OP     // neutral state, not a synchronized operation
};
```

```c
typedef enum {
    OPERATION_CREATE = 0,
    OPERATION_MODIFY = 1,
    OPERATION_DELETE = 2,
    OPERATION_NO_OP  = 3
} Operation_t;
```

#### `Mode` / `Mode_t`

```cpp
enum class Mode : int {
    DELTA          = MODE_DELTA,          // Delta synchronization mode
    CHECK          = MODE_CHECK,          // Integrity check mode
    METADATA_DELTA = MODE_METADATA_DELTA, // Metadata delta synchronization mode
    METADATA_CHECK = MODE_METADATA_CHECK, // Metadata integrity check mode
    GROUP_DELTA    = MODE_GROUP_DELTA,    // Group delta synchronization mode
    GROUP_CHECK    = MODE_GROUP_CHECK     // Group integrity check mode
};
```

```c
typedef enum {
    MODE_DELTA = 0,
    MODE_CHECK = 1,
    MODE_METADATA_DELTA = 2,
    MODE_METADATA_CHECK = 3,
    MODE_GROUP_DELTA = 4,
    MODE_GROUP_CHECK = 5
} Mode_t;
```

There is no `FULL`/`MODE_FULL`: a full-replace resync is `notifyDataClean()` followed by an ordinary `Mode::DELTA` sync — see [Protocol Lifecycle](lifecycle.md#full-replace-recovery-dataclean-then-delta).

#### `Option` / `Option_t`

```cpp
enum class Option : int {
    SYNC    = OPTION_SYNC,     // Standard synchronization option
    VDFIRST = OPTION_VD_FIRST, // Vulnerability-detection-first synchronization option
    VDSYNC  = OPTION_VD_SYNC   // Vulnerability-detection synchronization option
};
```

```c
typedef enum {
    OPTION_SYNC     = 0,
    OPTION_VD_FIRST = 1,
    OPTION_VD_SYNC  = 2,
    OPTION_VD_CLEAN = 3 // not currently mapped on the C++ Option enum
} Option_t;
```

### Result Type

#### `SyncModuleResult` / `SyncModuleResult_t`

```cpp
struct SyncModuleResult {
    bool success{false};
    std::string failureReason;
    bool stopped{false};
    bool managerNotReady{false};
    unsigned int consecutiveFailures{0};
    bool awaitingPrerequisite{false};
    bool localTransportUnavailable{false};
    bool sessionSkipped{false};
    bool sentAnything{false};
    bool feedNotReady{false};
    bool reachedBlockLimit{false};
};
```

```c
typedef struct SyncModuleResult_t {
    bool success;
    char failure_reason[SYNC_FAILURE_REASON_MAX_LEN];
    bool stopped;
    bool manager_not_ready;
    unsigned int consecutive_failures;
    bool awaiting_prerequisite;
    bool local_transport_unavailable;
    bool sent_anything;
    bool reached_block_limit;
} SyncModuleResult_t;
```

- `success`: whether the synchronization completed successfully.
- `failureReason`/`failure_reason`: human-readable reason, may be empty.
- `stopped`: `true` if the operation was aborted because `stop()` was called — lets the caller demote an expected shutdown-time failure to INFO/DEBUG instead of WARNING.
- `managerNotReady`/`manager_not_ready`: `true` if the manager answered `503` or `415`, or no usable answer arrived (HTTP result `0`, or the 15-minute `SESSION_RESPONSE_TIMEOUT` ran out). Describes what happened, not how serious it is — use it together with `consecutiveFailures` (see `SYNC_MANAGER_NOT_READY_TOLERANCE`) to decide the log level.
- `consecutiveFailures`/`consecutive_failures`: consecutive failed synchronizations for this module, including this one; reset to zero on the first success.
- `awaitingPrerequisite`/`awaiting_prerequisite`: `true` if the sync was aborted because the manager has not yet supplied the agent's groups. Expected right after an agent restart and normally clears within a cycle or two, so the caller can log it at INFO/DEBUG.
- `localTransportUnavailable`/`local_transport_unavailable`: `true` if the local `queue-sync` intake could not be reached (the `wazuh-agentd` HTTPS client is not up yet). Nothing reached the manager, so this is not a manager-side condition. In this case `consecutiveFailures` counts consecutive failures to reach the intake, a streak separate from the sync one.
- `sessionSkipped` (C++ only): `true` if no session ran because another synchronization was already in flight on the same instance. Reported as a success, since the in-flight sync drains the same queue; do not record it as a completed session.
- `sentAnything`/`sent_anything`: `true` if the manager accepted at least one block of queued items. `success` with `sentAnything == false` means the queue was empty or (C++ only, `sessionSkipped`) the session was skipped; the C struct cannot tell the two apart. Always `false` for metadata and group synchronizations and for `notifyDataClean()`.
- `feedNotReady` (C++ only): `true` if the manager answered `503` with `vulnerability feed not ready`, which every new manager does while it loads its vulnerability feed. Only a vulnerability-detection data session gets that answer. `managerNotReady` is set as well, and the failure is left out of `consecutiveFailures`, so a caller should report it at INFO and not escalate it.
- `reachedBlockLimit`/`reached_block_limit`: `true` if a `Mode::DELTA` cycle stopped because it sent its per-cycle block limit (`agent.sync_max_blocks_per_cycle`), not because the queue ran dry, so entries may still be queued for the next cycle. Not an exact count: a queue that empties with the last block allowed still sets it. `Option::VDFIRST`/`Option::VDSYNC` send the whole queue in their first block, so they never set it.

#### `IntegrityCheckResult` / `IntegrityCheckResult_t`

```cpp
enum class IntegrityCheckStatus { VALID, MISMATCH, NOT_CHECKED };

struct IntegrityCheckResult {
    IntegrityCheckStatus status{IntegrityCheckStatus::NOT_CHECKED};
    std::string failureReason;
    bool stopped{false};
    bool managerNotReady{false};
    bool localTransportUnavailable{false};
    bool mismatchUnconfirmed{false};
};
```

```c
typedef enum {
    INTEGRITY_CHECK_VALID = 0,
    INTEGRITY_CHECK_MISMATCH = 1,
    INTEGRITY_CHECK_NOT_CHECKED = 2
} IntegrityCheckStatus_t;

typedef struct IntegrityCheckResult_t {
    IntegrityCheckStatus_t status;
    char failure_reason[SYNC_FAILURE_REASON_MAX_LEN];
    bool stopped;
    bool manager_not_ready;
    bool local_transport_unavailable;
    bool mismatch_unconfirmed;
} IntegrityCheckResult_t;
```

- `status`: `VALID`, `MISMATCH` or `NOT_CHECKED`.
- `failureReason`/`failure_reason`: why the check did not complete. Empty unless `status` is `NOT_CHECKED`.
- `stopped`: `true` if the check was abandoned because `stop()` was called. Expected during shutdown, so a caller should not report it as a failure, and should not count the table as checked.
- `managerNotReady`/`manager_not_ready` and `localTransportUnavailable`/`local_transport_unavailable`: same meaning as in `SyncModuleResult`.
- `mismatchUnconfirmed`/`mismatch_unconfirmed`: `true` if the manager had already answered `409` and the check ended (stopped or failed) before the mismatch was confirmed. The mismatch is not acted on, so a caller should say so in its message.

### Callback Types

#### Logger Function

```cpp
using LoggerFunc = std::function<void(modules_log_level_t level, const std::string& message)>;
```

```c
typedef void (*asp_logger_t)(modules_log_level_t level, const char* message);
```

Where `modules_log_level_t` is defined in `logging_helper.h`.

#### Session Sender Function (Windows in-process transport)

```c
typedef bool (*asp_sync_session_sender_fn)(const char* session_id, const char* agent_id, const char* cluster_name,
                                           const uint8_t* buffer, size_t length);
```

`agent_id` and `cluster_name` are the ones the session's `Start` carries; `https_client` drops the session instead of sending it if the agent's ID or cluster name changed since.

Registered via `asp_set_session_sender()` — see above.

### Transport Abstraction

Modules do not usually need to touch this: `AgentSyncProtocol`'s default constructor argument already wires up the real transport. It exists mainly so tests can drive a session without a socket.

```cpp
class ISyncSessionTransport
{
public:
    virtual bool checkStatus() = 0;
    virtual bool sendSession(uint64_t session, const std::vector<uint8_t>& message,
                             const SyncSessionIdentity& identity) = 0;
};
```

`SyncSocketTransport` is the real implementation: it streams one whole `FullSession` message over the agent's local `queue-sync` `AF_UNIX` STREAM socket (`queue/sockets/queue-sync`), which `agentd`'s HTTPS-client intake binds. Each session is one frame (`sync_session_wire.hpp`): the magic `WZSY`, a 4-byte little-endian id length, the id `<module>-<session>` (at most 256 characters from `[0-9A-Za-z._-]`), the agent ID and the cluster name the `Start` carries (each a 4-byte little-endian length, at most 256, and the bytes), an 8-byte little-endian body length (at most 512 MiB) and the body; the intake answers one status byte, `1` (queued for `/stateful`) or `0` (refused, still the module's to retry). Socket reads and writes time out after 60 s. `sendSession()` reports whether the **agent** took the session, not whether the **manager** accepted it: the manager's verdict arrives asynchronously over the HTTPS response and is routed back through `parseResponseBuffer()`, which hands the status code to the private `applyHttpResult(int httpCode, std::string_view body, uint64_t expectedSession)`.

`MQ_Functions`/`mq_start_fn`/`mq_send_binary_fn` are still declared in `agent_sync_protocol_c_interface_types.h` for ABI reasons but are not used by any current code path — the message-queue-based transport they described predates `SyncSocketTransport`/`FullSession`.

## Error Handling

The protocol uses logging callbacks to report errors. Common error scenarios include:

- **Database errors**: Failed to open/write to SQLite database
- **Queue errors**: Persistent queue unavailable
- **Transport errors**: `queue-sync` socket unreachable, or the HTTPS transport reporting a non-OK result
- **Protocol errors**: Invalid message format or unexpected response

## Thread Safety

The Agent Sync Protocol is designed to be thread-safe:

- Multiple threads can call `persistDifference()` concurrently
- Only one synchronization session (`synchronizeModule()`) should be active at a time per instance — a concurrent caller is expected to skip its cycle, since the in-flight sync already drains the shared queue
- Response parsing (`parseResponseBuffer()`) is synchronized internally

## Memory Management

### C++ Interface
- Uses RAII and smart pointers for automatic memory management
- No manual cleanup required except for destroying the instance

### C Interface
- Caller must explicitly call `asp_destroy()` to release resources
- String parameters are copied internally; caller retains ownership
- Buffer parameters for responses must remain valid during function calls
