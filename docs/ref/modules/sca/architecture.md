# Architecture

The **SCA module** implements a security configuration assessment system that evaluates system compliance against security policies. The module loads these policies from YAML files, executes security checks, and synchronizes results with the manager.

---

## Main Components

### **SCA Implementation (sca_impl)**

The central C++ implementation (`SecurityConfigurationAssessment` class) that coordinates SCA operations.

**Key responsibilities:**
* Manages the main scanning loop
* Coordinates policy loading and execution
* Handles configuration setup and lifecycle management
* Integrates with DBSync for local data persistence
* Manages Agent Sync Protocol for manager communication

### **Policy Loader (`SCAPolicyLoader`)**

Handles loading and parsing of YAML policy files.

**Key responsibilities:**
* Loads policies from configured file paths
* Parses YAML policy structure using the configured YAML-to-JSON callback function
* Validates policy metadata and check definitions
* Creates policy objects for execution
* Stores policy data in the database via DBSync

### **Rule Evaluators**

Individual evaluators for different rule types found in policy checks.

**Available evaluators:**
* **File Rule Evaluator**: Checks file existence and content
* **Command Rule Evaluator**: Executes system commands and evaluates output
* **Registry Rule Evaluator**: Checks Windows registry keys and values (Windows only)
* **Directory Rule Evaluator**: Checks directory existence and the names and content of the files it contains
* **Process Rule Evaluator**: Checks for running processes

Each evaluator processes specific rule syntax and returns whether the rule was found, not found, could not be evaluated (invalid) or could not be run. The rule syntax is described in [Creating custom SCA policies](custom-policies.md).

### **Event Handler (`SCAEventHandler`)**

Manages the generation and delivery of SCA events.

**Key responsibilities:**
* Generates events when policy or check states change
* Handles both stateless (immediate) and stateful (persistent) message delivery
* Calls configured push functions to send events to the message queue
* Reports policy and check deltas during synchronization

### **Database Integration (DBSync)**

Uses the shared DBSync component for local SQLite database operations.

**Key responsibilities:**
* Stores policy metadata in the `sca_policy` table
* Maintains check results in the `sca_check` table
* Provides database abstraction layer for SCA data
* Handles database schema creation and management

### **Agent Sync Protocol**

Integrates with Wazuh's Agent Sync Protocol for reliable manager communication.

**Key responsibilities:**
* Persists SCA data changes for synchronization with the manager
* Handles periodic synchronization requests from the manager
* Manages the sync database and message queues
* Processes synchronization responses from the manager

---

## Data Flow

### **Initialization Flow**
1. `wm_sca_main()` loads the SCA dynamic library, sets up callbacks and the synchronization parameters
2. `sca_init()` creates the SCA implementation, opens `sca.db` and creates the Agent Sync Protocol handle (regardless of whether synchronization is enabled; the setting only controls the synchronization thread and the persistence of stateful events)
3. `wm_sca_main()` waits until wazuh-agentd answers the `getdoclimits sca` query and sets the sync limit
4. `sca_start()` calls `SecurityConfigurationAssessment::Setup` with the configuration values
5. `SecurityConfigurationAssessment::Run` starts the execution flow

### **Scan Execution Flow**
1. `SecurityConfigurationAssessment::Run()` executes the main loop
2. `SCAPolicyLoader` loads the enabled policies from their YAML files, at the start of every scan, and stores policy and check changes in the database, resetting new and changed checks, and the checks of a changed policy, to `Not run`
3. For each policy, checks are executed using appropriate rule evaluators
4. `SCAEventHandler` compares results with stored state
5. Changed results trigger event generation via configured push functions

### **Synchronization Flow**
1. Stateful events are persisted via Agent Sync Protocol
2. Periodic synchronization sends accumulated changes to manager
3. Manager responses are parsed and processed
4. Database state is updated through DBSync

### **Recovery Flow**
The SCA module includes automatic recovery to detect and resolve synchronization inconsistencies:

1. Each time `integrity_interval` elapses, an integrity check is performed
2. Agent calculates checksum-of-checksums from the synced checks of the `sca_check` table
3. Checksum is sent to manager via `requiresFullSync()` in Agent Sync Protocol
4. Manager compares agent checksum with its indexed data
5. On mismatch, full recovery is triggered:
   - The version of every check is increased, so the resent documents outrank those already indexed
   - A DataClean notification clears the manager's index
   - The synced checks are loaded from the local database and their stateful messages are rebuilt in the indexer-required format
   - A DELTA synchronization sends them all to the manager
6. `last_integrity_check` timestamp is stored in `sca_metadata` table

The checksum covers only the checks with `sync = 1` whose result is not `Not run`, and the recovery resends only those rows. The integrity check runs from the synchronization thread right after a successful synchronization, and only if `integrity_interval` is greater than `0`.

```
Sync Thread (wm_sca_sync_module)
         │
         ▼
   DELTA Sync
         │
         ▼
Check if integrity_interval elapsed
         │
         ├─► No  → Skip integrity check
         │
         └─► Yes → Calculate table checksum
                   │
                   ▼
             Send checksum to manager
                   │
                   ├─► Match    → No action needed
                   │
                   └─► Mismatch → Perform full recovery
                                  │
                                  ├─► Increase the version of every check
                                  ├─► Send DataClean for the SCA index
                                  ├─► Load the synced checks from DB
                                  ├─► Rebuild stateful messages
                                  └─► Trigger DELTA synchronization
```

---

## Threading Model

The SCA module operates with the following threads:

* **Main Thread** (`wm_sca_main`): Runs the SCA implementation and handles policy execution
* **Flush Worker** (`Utils::AsyncFlushController`): Runs the flush requested by the `flush` command, so the command returns at once
* **Query and Sync Response Threads**: Coordination queries (`pause`, `flush`, ...) and manager sync responses arrive on the wazuh-modulesd dispatcher thread, and agent-info calls the query handler in-process from its own thread. They are serialized against the resource teardown by a shared/exclusive mutex
* **Sync Thread** (`wm_sca_sync_module`): Handles periodic synchronization with the manager (when enabled). The wait before each cycle restarts with every agent start, so the thread also asks whether the agent ID changed since the last full synchronization (for example after the agent was removed and re-enrolled): at startup, and every 30 seconds while it waits. On a change it runs its cycle at once, which resends the full snapshot under the new ID. While that resend keeps failing, the 30 seconds double on each failed attempt, up to the synchronization interval; a cycle that could not try (for example because a flush was sending) keeps the period

---

## SCA Disabled Cleanup Flow

### Overview

When the SCA module is disabled, the `wm_handle_sca_disable_and_notify_data_clean()` function executes a cleanup procedure to notify the manager and remove local databases. This ensures the manager's state remains synchronized with the agent's actual module status.

### Execution Trigger

The function is called during module startup in `wm_sca_main()` when `data->enabled` is false:

```c
if (data->enabled) {
    mdebug1("Module enabled.");
} else {
    wm_handle_sca_disable_and_notify_data_clean();
    mdebug1("Module disabled. Exiting.");   // debug-level only
    pthread_exit(NULL);
}
```

### Cleanup Flow

```
Module Startup (wm_sca_main)
      │
      ▼
Check data->enabled
      │
      ▼ (if disabled)
wm_handle_sca_disable_and_notify_data_clean()
      │
      ├─► Check for SCA database file ───► w_is_file(SCA_DB_DISK_PATH)
      │                                           │
      │                                           ├─► File exists
      │                                           │   (proceed with cleanup)
      │                                           │
      │                                           └─► File not exists
      │                                               (skip notification, exit)
      │
Load SCA module dynamically
      │
      ▼
Configure SCA module minimally
      │
      ├─► Set logging callback ─────────► sca_set_log_function(sca_log_callback)
      │
      ├─► Set sync parameters ──────────► sca_set_sync_parameters()
      │   (module name, DB path, integrity interval)
      │
      └─► Initialize module ─────────────► sca_init()
      │
      ▼
Send data clean notification ────────► sca_notify_data_clean()
      │                                     │
      │                                     ├─► indices: [SCA_SYNC_INDEX]
      │                                     ├─► Retry on failure
      │                                     │   (wait sca_sync_interval)
      │                                     │
      │                                     └─► Success confirmation
      │
      └─► Delete databases ─────────► sca_delete_database()
```

### Behavior Scenarios

#### Scenario 1: SCA Disabled with Existing Database

```
1. Agent starts with SCA module disabled (enabled = false)
2. SCA database file exists at SCA_DB_DISK_PATH
3. Load SCA module dynamically
4. Configure logging and sync parameters
5. Initialize SCA module structures
6. Send data clean notification to manager (with infinite retries)
7. Manager removes SCA_SYNC_INDEX from agent's state
8. Delete the sync protocol and SCA databases
9. Exit module startup
```

#### Scenario 2: SCA Disabled with No Database

```
1. Agent starts with SCA module disabled (enabled = false)
2. SCA database file does not exist
3. Skip data clean notification (nothing to clean)
4. Exit module startup immediately
```

---

## Policy Removal Cleanup Flow

When all SCA policies are removed from configuration while the module remains enabled, the module detects this when it starts and initiates a cleanup process. The policy list is read once at start, and a configuration change restarts the agent, so a removal is always seen there.

### Behavior

| Scenario | Action |
|----------|--------|
| **All policies removed** | DataClean sent to manager → sync and SCA databases deleted → module exits |
| **Partial removal** | DBSync generates delete events → module continues with remaining policies |
| **Some policies fail to load at a scan** (an enabled policy file fails to parse or is missing while others load) | Stored policies that are not loaded at that scan keep their results, with a warning → no delete events for them until every enabled policy loads |
| **No policy loads at a scan** (every enabled policy file fails to parse or is missing) | Scan skipped with a warning → results and databases kept → next attempt one interval later |

A policy id is only known once its file is parsed, so the agent does not know which stored policy a failed file belongs to. While an enabled policy file fails to load, a policy removed from the configuration therefore keeps its results too, and is deleted at the first scan where every enabled policy loads. The checks that a policy that does load no longer has are deleted as usual, including a check that is skipped because it is not valid.

A policy file that does not exist when the agent starts is dropped while the configuration is read, so it is not part of the policy list and counts as removed.

### Flow

```
Module start
      │
      ▼
No enabled policies in the configuration?
      │
      ├─► No  → Continue normal scanning
      │
      └─► Yes → Check if DB has existing data
                │
                ├─► No data  → Exit (nothing to clean)
                │
                └─► Has data → Send DataClean notification
                              │
                              ├─► Delete the sync protocol database
                              ├─► Delete the SCA database (sca.db)
                              └─► Exit module
```

A failed DataClean is retried one scan interval later. Each attempt waits for a running synchronization or flush and holds a flush off only while it sends, so a flush requested while the module waits to retry is not delayed by that wait.

---

## Coordination Commands Architecture

The coordination commands provide external control over SCA operations, allowing the agent-info to coordinate module behavior. `pause` is a **synchronous blocking** command implemented with C++ threading primitives. `flush` is **asynchronous**: it starts the work in a background worker and returns, and the caller polls `is_flush_completed` for the outcome.

### Command Types

#### Pause/Resume Commands

**Purpose:** Allow temporary suspension of SCA scanning operations without stopping the module completely.

**Implementation:**

The pause command follows this **synchronous sequence**:

```
Pause Command Received
         │
         ▼
Set m_paused = true (atomic flag)
         │
         ▼
Wait for Current Operations
         │
         ├─► Wait for m_scanInProgress = false
         │   (any ongoing scan completes)
         │
         └─► Wait for m_syncInProgress = false
             (any ongoing sync completes)
         │
         ▼
Both Operations Complete
         │
         ▼
Return to Caller (blocking complete)
```

The resume command:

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
SCA Resumes Normal Operations
```

#### Flush Command

**Purpose:** Force immediate synchronization of pending SCA check results, bypassing the normal sync interval.

**Implementation:**

```
Flush Command Received
         │
         ▼
AsyncFlushController::startFlush()
         │
         ├─► No controller → Return -1 (error 1 in the response)
         │
         └─► Flush started, or one already running → Return 0 at once
                      │
                      ▼  (background worker: executeFlushSync())
        Sync protocol not initialized → Done (success, nothing to flush)
                      │
                      ▼
Wait for any SCA synchronization or recovery DataClean in progress, then hold both off until done
                      │  (module stopping → Done with error)
                      ▼
Call synchronizeModule(Mode::DELTA)
                      │
                      ├─► Waits for manager acknowledgment
                      └─► Stores the result (success or error)

is_flush_completed → in_progress while the worker runs, completed + result afterwards
```

#### Version Management Commands

**Purpose:** Query and set version numbers for tracking SCA scanning operations and coordination state.

**getMaxVersion() Implementation:**

```
getMaxVersion() Called
         │
         ▼
Execute SQL Query
         │
         └─► SELECT MAX(version) FROM sca_check
         │
         ▼
Return Maximum Version (or 0 if empty, -1 on error)
```

**setVersion() Implementation:**

```
setVersion(newVersion) Called
         │
         ▼
Start Database Transaction
         │
         ├─► For Each Row in sca_check Table:
         │   │
         │   ├─► Retrieve all columns
         │   │
         │   ├─► Update version = newVersion
         │   │
         │   └─► Continue to next row
         │
         ▼
Commit Transaction
         │
         ▼
Return 0 (success) or -1 (error)
```

---

## Event Types

### Stateful Events
- Persisted via Agent Sync Protocol for reliable delivery
- Synchronized with manager during periodic sync sessions
- Include check and policy data with operation types (CREATE, MODIFY, DELETE)
- Never generated for a check whose result is `Not run`
- Not published until the first synchronization has completed

### Stateless Events
- Sent immediately through the message queue system
- Used for real-time SCA alerts and notifications
- No local persistence or retry mechanism
- Not generated for deleted checks or for a check whose result is `Not run`
- For a modified check, only generated when the result changed from a real result (not from `Not run`), so a policy change, which resets its checks to `Not run`, produces none
- Policy changes found when the policies are loaded are not reported until the first synchronization has completed; check results from a scan are always reported

---

## Schema Validation Integration

SCA integrates with the [Schema Validator](../utils/schema-validator/README.md) module to ensure all security check results conform to the expected Wazuh indexer schema before transmission.

### Purpose

- **Prevent Indexing Errors**: Validate check results before they reach the indexer
- **Prevent Integrity Sync Loops**: Checks that fail validation are removed from the local database to avoid repeated sync attempts
- **Improve Data Quality**: Ensure all indexed data conforms to expected types and structures
- **Provide Detailed Error Reporting**: Specific field paths and validation failures for debugging

### Validation Points

Schema validation occurs at three critical points in the SCA lifecycle:

#### 1. During Policy Delta Reporting (ReportPoliciesDelta)

When policies or checks are modified, validation occurs before sending to the sync protocol:

```cpp
const bool validationPassed = ValidateAndHandleStatefulMessage(
    processedStatefulEvent,
    "policy/check event",
    checkDataForDelete,
    &failedChecks
);

if (validationPassed && shouldPushStateful)
{
    PushStateful(processedStatefulEvent, operation, version);
}
```

**Key characteristics:**
- Validation before stateful event transmission; `shouldPushStateful` is `false` for a check outside the synchronization limit
- Failed checks are accumulated in `failedChecks` vector
- Check data is marked for deferred deletion

#### 2. During Check Result Reporting (ReportCheckResult)

When individual check results are reported:

```cpp
const bool validationPassed = ValidateAndHandleStatefulMessage(
    stateful,
    "checkId: " + checkId,
    dataForDelete,
    &failedChecks
);

if (validationPassed && shouldPushStateful)
{
    PushStateful(stateful, operation, version);
}

// Delete checks that failed schema validation (batch delete with transaction)
HandleFailedChecks(std::move(failedChecks));
```

**Key characteristics:**
- Validation per check result
- Failed checks accumulated
- Batch deletion after all checks processed

#### 3. During Recovery and the First Synchronization (synchronizeDatabaseSnapshot)

When resending the whole local state (integrity recovery, first synchronization, agent ID change), only valid items are synchronized. `<reason>` is the reason of the resend, such as `recovery` or `initial synchronization`:

```cpp
auto validationResult = validator->validate(payload);

if (!validationResult.isValid)
{
    // Log validation errors
    std::string errorMsg = "Schema validation failed for SCA " + syncReason +
                           " message (policy: " + policyId + ", check: " + checkId +
                           ", index: " + std::string(SCA_SYNC_INDEX) + "). Errors: ";

    for (const auto& error : validationResult.errors)
    {
        errorMsg += "  - " + error;
    }

    LoggingHelper::getInstance().log(LOG_ERROR, errorMsg);
    LoggingHelper::getInstance().log(LOG_ERROR, "Raw event that failed validation: " + payload);
    LoggingHelper::getInstance().log(LOG_DEBUG, "Skipping invalid SCA snapshot event for check " + checkId);
    shouldPersist = false;
}
```

**Key characteristics:**
- Validation before in-memory persistence
- Invalid items are skipped (not persisted)
- Prevents synchronizing invalid recovery data

### Helper Functions

The SCA Event Handler provides two helper functions:

#### ValidateAndHandleStatefulMessage()

Validates a stateful SCA message and marks it for deletion if validation fails:

```cpp
bool ValidateAndHandleStatefulMessage(const nlohmann::json& statefulEvent,
                                      const std::string& context,
                                      const nlohmann::json& checkData,
                                      std::vector<nlohmann::json>* failedChecks) const;
```

**Behavior:**
- Returns `true` if validation passed or the validator factory is not initialized
- Returns `false` if validation failed, if the stateful event is empty (for example a `Not run` check), or if no validator exists for the index (a warning is logged and the message is discarded)
- Logs detailed error messages with field paths and expected types
- Logs raw event data for debugging
- Accumulates failed checks in `failedChecks` vector for deferred deletion

#### DeleteFailedChecksFromDB()

Deletes failed checks from DBSync in a batch transaction:

```cpp
void DeleteFailedChecksFromDB(const std::vector<nlohmann::json>& failedChecks) const;
```

**Implementation:**
```cpp
void SCAEventHandler::DeleteFailedChecksFromDB(
    const std::vector<nlohmann::json>& failedChecks) const
{
    if (failedChecks.empty() || !m_dBSync)
    {
        return;
    }

    try
    {
        DBSyncTxn deleteTxn(m_dBSync->handle(), nlohmann::json::array(), 0, 1,
                           [](ReturnTypeCallback, const nlohmann::json&) {});

        for (const auto& failedCheck : failedChecks)
        {
            auto deleteQuery = DeleteQuery::builder()
                               .table("sca_check")
                               .data(failedCheck)
                               .build();

            m_dBSync->deleteRows(deleteQuery.query());
        }

        deleteTxn.getDeletedRows([](ReturnTypeCallback, const nlohmann::json&) {});

        LoggingHelper::getInstance().log(LOG_DEBUG, "Deleted " +
                                         std::to_string(failedChecks.size()) +
                                         " SCA check(s) from DBSync due to validation failure");
    }
    catch (const std::exception& e)
    {
        LoggingHelper::getInstance().log(LOG_ERROR, "Failed to delete from DBSync: " +
                                         std::string(e.what()));
    }
}
```

**Behavior:**
- Creates DBSync transaction for atomicity
- Deletes all failed checks in a single transaction
- Logs number of checks deleted
- Handles deletion errors gracefully

### Deferred Deletion Pattern

SCA uses a deferred deletion pattern to safely remove invalid checks:

**Flow:**

```
1. Start Event Processing
   │
   ├─► Create failedChecks vector
   │
   ▼
2. Process Events
   │
   ├─► For each policy/check event:
   │   │
   │   ├─► Validate against schema
   │   │
   │   ├─► If validation fails:
   │   │   │
   │   │   ├─► Log error
   │   │   │
   │   │   └─► Add to failedChecks vector
   │   │
   │   └─► If validation passes:
   │       │
   │       └─► Push to stateful queue
   │
   ▼
3. After All Events
   │
   ├─► DeleteFailedChecksFromDB(failedChecks)
   │   │
   │   ├─► Create DBSync transaction
   │   │
   │   ├─► Delete all failed checks
   │   │
   │   └─► Commit transaction
   │
   ▼
4. Complete
```

**Why Deferred?**
- **Clean separation**: Validation and deletion are separate concerns
- **Improves performance**: Single batch transaction instead of multiple deletes
- **Ensures atomicity**: All deletions committed together or rolled back
- **Better error recovery**: Transaction rollback on any failure

### Supported Schema

SCA validates data against the `wazuh-states-sca` index:

**Schema Structure:**
- `check.*`: Check details (id, name, description, result, etc.)
- `policy.*`: Policy metadata (id, name, file, references)
- `state.*`: State information (modified_at, document_version)
- `checksum.*`: Integrity checksum

### Check Not Found in DB

When a check result is reported but the check is not found in the database, SCA logs a debug message:

```cpp
LoggingHelper::getInstance().log(LOG_DEBUG,
    "Check " + checkId + " not found in DB (may have been deleted due to validation failure), skipping report");
```

The message is logged at debug level because this is expected behavior, not an error, and it avoids log flooding when checks are deleted due to validation failures.

**Occurs when:**
- A check fails validation and is deleted from the database
- A check result report is later attempted for that check
- The check has been legitimately removed

### Error Handling

**Initialization:**
```
[DEBUG] Schema validator initialized successfully from embedded resources
```

**Validation Failure:**
```
[ERROR] Schema validation failed for SCA message (checkId: cis_rhel7_1.1.1, index: wazuh-states-sca). Errors:   - check.result: Expected string, got number with value: 1
[ERROR] Raw event that failed validation: {"check":{"id":"cis_rhel7_1.1.1","result":1}}
[DEBUG] Marking SCA check for deferred deletion due to validation failure
```

**Batch Deletion:**
```
[DEBUG] Deleted 2 SCA check(s) from DBSync due to validation failure
```

**Check Not Found:**
```
[DEBUG] Check cis_rhel7_1.1.1 not found in DB (may have been deleted due to validation failure), skipping report
```

**Graceful Degradation:**

If the schema validator is not initialized:
- Validation is skipped
- Checks are processed normally
- A warning is logged on startup: `Failed to initialize schema validator. Schema validation will be disabled.`

### Performance Considerations

- **Deferred Deletion**: Batch transaction minimizes database overhead
- **Validator Factory**: The validators are initialized once from embedded resources and shared
- **Early Exit**: Validation happens before queuing (saves sync protocol overhead)
- **Graceful Degradation**: Validation can be disabled without affecting core functionality

### Integration Status

**Integration points:**
- Module initialization (`sca_impl.cpp`)
- Policy delta reporting (`sca_event_handler.cpp`)
- Check result reporting (`sca_event_handler.cpp`)
- Recovery process (`sca_impl.cpp`)

## Reading `reason`

The `reason` column of `sca_check` (see [Database Schema](database-schema.md)), sent as `check.reason`, explains the check's `result`:

| `result` | `reason` |
|----------|----------|
| `Passed` | Empty. |
| `Not applicable`, `Not run` | One line per rule that could not be evaluated, such as a missing file or a command that failed or timed out, or one of the fixed reasons below. |
| `Failed` | A header, then the rules that made the check fail, once each, in policy order. Each rule reads as in the check's `rules`: as the policy writes it, with policy variables already replaced. |

Fixed reasons:

- `Policy requirements not met`: the policy does not apply to the host, or its requirements could not
  be evaluated, so all its checks are `Not applicable`. The agent logs which one at INFO level:
  `Policy "<id>" skipped: its requirements are not met.` or
  `Policy "<id>" skipped: its requirements could not be evaluated: <reason>`.
- `None of the check's rules could be evaluated on this system`: the check has no rule left to run,
  because none of them could be parsed on this agent.
- `Unknown reason`: a rule could not be evaluated and gave no reason.

A rule is *satisfied* when it holds on the host as written, including a leading `not`. Which rules
make a check fail depends on its `condition`:

| `condition` | The check passes when | It fails because of | Header of the reason |
|-------------|-----------------------|---------------------|----------------------|
| `all` | every rule is satisfied | each rule that is not satisfied | `Rules not satisfied (condition 'all'):` |
| `any` | at least one rule is satisfied | no rule being satisfied, so every rule is listed | `Rules not satisfied (condition 'any'):` |
| `none` | no rule is satisfied | each rule that is satisfied | `Rules satisfied (condition 'none'):` |

`Rules satisfied` is still a failure. Every rule of a `none` check describes something that must
not be found, so the listed rules are the ones that were found. For example, check 28736 "Ensure
pam_unix does not include nullok." looks for `nullok` in five PAM files and fails because one of
them has it:

```
Rules satisfied (condition 'none'):
f:/etc/pam.d/common-auth -> !r:^# && r:pam_unix\.so && r:nullok
```

Rules that are not listed either held or could not be evaluated: a `Failed` reason does not carry
the lines that `Not applicable` uses for unevaluated rules.

A reason longer than 1024 bytes is cut at the last whole line that fits and ends with a
`[truncated]` line. When that would leave only the header, the first rule is cut instead.

## References

- [Schema Validator Overview](../utils/schema-validator/README.md)
- [Schema Validator API Reference](../utils/schema-validator/api-reference.md)
- [Schema Validator Integration Guide](../utils/schema-validator/integration-guide.md)
