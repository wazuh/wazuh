/*
 * Wazuh SysCollector
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#include "defs.h"
#include "hashHelper.h"
#include "json.hpp"
#include "stringHelper.h"
#include "syscollector.h"
#include "syscollector.hpp"
#include "timeHelper.h"
#include "wazuhCommon.hpp"
#include "defer.hpp"
#include <limits>
#if defined(__linux__)
// Container lifecycle notifications are a Linux-only path, and this include has
// to say so: the socket helper reaches for <sys/socket.h>, <sys/un.h> and the
// SOCK_NONBLOCK / SOCK_CLOEXEC flags, none of which exist on Windows and the
// last two of which do not exist on macOS either. Guarded exactly like
// container_baseline.h a few lines below, for the same reason.
#include "container_instances_notify_socket.hpp"
#include <poll.h>
#endif
#include <algorithm>
#include <cstdint>
#include <iostream>
#include <stack>
#include <set>
#include <unordered_set>
#include <chrono>
#include <thread>

#include "syscollectorTablesDef.hpp"
#if defined(__linux__)
#include "container_baseline.h"
#include "containerFreshnessPoller.hpp"
#include <filesystem>
#endif
#include "agent_sync_protocol.hpp"
#include "logging_helper.h"
#include "module_query_errors.h"
#include "defs.h"
#include "schemaValidator.hpp"

#ifndef WIN32
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#endif

// Constants for socket communication
constexpr int SYSCOLLECTOR_OS_MAXSTR = 6144;
constexpr int SYSCOLLECTOR_OS_SOCKTERR = -2;

#define TRY_CATCH_TASK(task)                                            \
do                                                                      \
{                                                                       \
    try                                                                 \
    {                                                                   \
        if (!m_stopping.load())                                         \
        {                                                               \
            task();                                                     \
            m_scanErrors.succeeded(#task);                              \
        }                                                               \
    }                                                                   \
    catch(const std::exception& ex)                                     \
    {                                                                   \
        const std::string message {ex.what()};                          \
        /* A repeated error is logged as an error once a day. */        \
        const auto level {m_scanErrors.failed(#task, message)};         \
        if(m_logFunction)                                               \
        {                                                               \
            m_logFunction(level, message);                              \
        }                                                               \
    }                                                                   \
}while(0)

constexpr auto EMPTY_VALUE {""};
constexpr auto UNKNOWN_VALUE {" "};

// Container freshness: lock holders are checked every busy tick while there are
// any.
constexpr std::chrono::milliseconds FRESHNESS_BUSY_TICK {250};

// A watched file's event arrives before its change is final; its tables are
// read this long after the first one.
constexpr std::chrono::seconds FRESHNESS_FILE_WAIT {2};

// The least time between the end of a container's refresh and its next one.
constexpr std::chrono::seconds FRESHNESS_READ_GAP {2};

// A process that runs this long is read; a health check or a probe ends sooner.
constexpr std::chrono::seconds FRESHNESS_PROCESS_SETTLE {5};

// A container's processes are read at most this often for process changes: a
// server that replaces its workers every few seconds is walked once per gap.
constexpr std::chrono::seconds FRESHNESS_PROCESS_GAP {30};

// RAII guard to ensure scanning flag is always cleaned up
class ScanGuard
{
    public:
        explicit ScanGuard(std::atomic<bool>& flag, std::condition_variable& cv)
            : m_flag(flag), m_cv(cv)
        {
            m_flag = true;
        }
        ~ScanGuard()
        {
            m_flag = false;
            m_cv.notify_all();
        }
        // Delete copy and move operations
        ScanGuard(const ScanGuard&) = delete;
        ScanGuard& operator=(const ScanGuard&) = delete;
        ScanGuard(ScanGuard&&) = delete;
        ScanGuard& operator=(ScanGuard&&) = delete;
    private:
        std::atomic<bool>& m_flag;
        std::condition_variable& m_cv;
};

constexpr auto QUEUE_SIZE
{
    4096
};

constexpr auto SYSCOLLECTOR_FIRST_SYNC_COMPLETED_METADATA_KEY {"first_sync_completed"};
constexpr auto SYSCOLLECTOR_FIRST_SCAN_COMPLETED_METADATA_KEY {"first_scan_completed"};
constexpr auto SYSCOLLECTOR_VD_FIRST_SYNC_COMPLETED_METADATA_KEY {"vd_first_sync_completed"};
// The agent id whose manager-side copy of this inventory is the one first_sync_completed refers
// to. Absence means "never recorded" and is adopted without resyncing -- which is what keeps an
// in-place upgrade of an existing fleet from making every agent resync at once. Stored as a
// number: OS_IsValidID() has already rejected anything but at most 8 digits by the time an id
// reaches client.keys, so it fits the INTEGER column the table already has.
constexpr auto SYSCOLLECTOR_SYNCED_AGENT_ID_METADATA_KEY {"synced_agent_id"};
// The VD lane's own record of the identity it last resent under. Separate from the combined
// marker above because that one only advances once *both* lanes have landed: a plain table that
// keeps failing would otherwise keep the whole pass "unfinished" and have the VD inventory
// cleared and resent on every cycle -- each time as a first scan, which suppresses alerts, so a
// genuinely new CVE appearing between two of those cycles would never raise one.
constexpr auto SYSCOLLECTOR_VD_SYNCED_AGENT_ID_METADATA_KEY {"vd_synced_agent_id"};
// Per plain-lane table, followed by the table name: the agent id the table was last resent under,
// so a resync cut short by a restart or a failed table resumes with the tables still pending.
constexpr auto SYSCOLLECTOR_TABLE_SYNCED_AGENT_ID_METADATA_PREFIX {"synced_agent_id:"};
// Per table, followed by the table name: when the table last completed a scan while its collector
// was enabled. Its changes are reported only once it has one. first_scan_completed above cannot
// play this role because it is global: a collector switched off has its table emptied, so when it
// is switched back on, the scan that refills it inserts every item again while every other table
// keeps reporting real changes. Cleared together with the table it describes.
constexpr auto SYSCOLLECTOR_TABLE_SCAN_BASELINE_METADATA_PREFIX {"scan_baseline:"};
// Whether the VD lane has to be resent as a first scan when it is next enabled. While the lane is
// disabled the manager keeps no vulnerabilities for this agent, and vd_first_sync_completed alone
// cannot bring them back without an alert each: the scan that follows re-enabling queues only the
// rows that changed, so a first-scan session sent from that queue would miss the OS or the packages.
constexpr auto SYSCOLLECTOR_VD_LANE_REARM_METADATA_KEY {"vd_lane_rearm"};
// Values of SYSCOLLECTOR_VD_LANE_REARM_METADATA_KEY.
// PENDING: the lane was disabled, and its inventory must be requeued and sent as a first scan. It is
// kept until that session landed.
constexpr int64_t VD_REARM_NONE {0};
constexpr int64_t VD_REARM_PENDING {1};

static std::string scanBaselineKey(const std::string& tableName)
{
    return std::string(SYSCOLLECTOR_TABLE_SCAN_BASELINE_METADATA_PREFIX) + tableName;
}

static const std::map<ReturnTypeCallback, std::string> OPERATION_MAP
{
    // LCOV_EXCL_START
    {MODIFIED, "modified"},
    {DELETED, "deleted"},
    {INSERTED, "created"},
    // LCOV_EXCL_STOP
};

static const std::map<ReturnTypeCallback, Operation_t> OPERATION_STATES_MAP
{
    // LCOV_EXCL_START
    {MODIFIED, OPERATION_MODIFY},
    {DELETED, OPERATION_DELETE},
    {INSERTED, OPERATION_CREATE},
    // LCOV_EXCL_STOP
};

static const std::map<std::string, std::string> INDEX_MAP
{
    // LCOV_EXCL_START
    {OS_TABLE, SYSCOLLECTOR_SYNC_INDEX_SYSTEM},
    {HW_TABLE, SYSCOLLECTOR_SYNC_INDEX_HARDWARE},
    {HOTFIXES_TABLE, SYSCOLLECTOR_SYNC_INDEX_HOTFIXES},
    {PACKAGES_TABLE, SYSCOLLECTOR_SYNC_INDEX_PACKAGES},
    {PROCESSES_TABLE, SYSCOLLECTOR_SYNC_INDEX_PROCESSES},
    {PORTS_TABLE, SYSCOLLECTOR_SYNC_INDEX_PORTS},
    {NET_IFACE_TABLE, SYSCOLLECTOR_SYNC_INDEX_INTERFACES},
    {NET_PROTOCOL_TABLE, SYSCOLLECTOR_SYNC_INDEX_PROTOCOLS},
    {NET_ADDRESS_TABLE, SYSCOLLECTOR_SYNC_INDEX_NETWORKS},
    {USERS_TABLE, SYSCOLLECTOR_SYNC_INDEX_USERS},
    {GROUPS_TABLE, SYSCOLLECTOR_SYNC_INDEX_GROUPS},
    {SERVICES_TABLE, SYSCOLLECTOR_SYNC_INDEX_SERVICES},
    {BROWSER_EXTENSIONS_TABLE, SYSCOLLECTOR_SYNC_INDEX_BROWSER_EXTENSIONS},
    // LCOV_EXCL_STOP
};

// Map from agentd names to full index names
// These names must match exactly what agentd sends
static const std::map<std::string, std::string> AGENTD_TO_INDEX_MAP
{
    // LCOV_EXCL_START
    {"os_info", SYSCOLLECTOR_SYNC_INDEX_SYSTEM},
    {"hardware", SYSCOLLECTOR_SYNC_INDEX_HARDWARE},
    {"hotfixes", SYSCOLLECTOR_SYNC_INDEX_HOTFIXES},
    {"packages", SYSCOLLECTOR_SYNC_INDEX_PACKAGES},
    {"processes", SYSCOLLECTOR_SYNC_INDEX_PROCESSES},
    {"ports", SYSCOLLECTOR_SYNC_INDEX_PORTS},
    {"network_iface", SYSCOLLECTOR_SYNC_INDEX_INTERFACES},
    {"network_protocol", SYSCOLLECTOR_SYNC_INDEX_PROTOCOLS},
    {"network_address", SYSCOLLECTOR_SYNC_INDEX_NETWORKS},
    {"users", SYSCOLLECTOR_SYNC_INDEX_USERS},
    {"groups", SYSCOLLECTOR_SYNC_INDEX_GROUPS},
    {"services", SYSCOLLECTOR_SYNC_INDEX_SERVICES},
    {"browser_extensions", SYSCOLLECTOR_SYNC_INDEX_BROWSER_EXTENSIONS},
    // LCOV_EXCL_STOP
};

static void sanitizeJsonValue(nlohmann::json& input)
{
    if (input.is_structured())
    {
        for (auto& value : input)
        {
            sanitizeJsonValue(value);
        }
    }
    else if (input.is_string())
    {
        // Collected strings can hold arbitrary bytes (e.g. a process name set with prctl), and
        // every later dump() of the item throws on invalid UTF-8.
        std::string stringValue {Utils::sanitizeUtf8(input.get_ref<const std::string&>())};
        // dbsync reads TEXT columns back as C strings, so a value with an embedded NUL would be
        // compared truncated against every new scan and reported as modified each time.
        std::replace(stringValue.begin(), stringValue.end(), '\0', ' ');

        if (stringValue != " ")
        {
            stringValue = Utils::trim(stringValue);
        }

        input = std::move(stringValue);
    }
}

static std::string getItemChecksum(const nlohmann::json& item)
{
    const auto content{item.dump()};
    Utils::HashData hash;
    hash.update(content.c_str(), content.size());
    const auto digest {hash.hash()};
    return wazuh::hex_encode(digest.data(), digest.size());
}

// container_id is row *identity*, never row content, so it may not reach the
// checksum. It is the leading PRIMARY KEY of every table in
// syscollectorTablesDef.hpp, so rows are already told apart by it. Digesting it
// changed every host row's checksum against a pre-container agent ('' is still
// a value), which would have re-synced the whole host inventory of every
// upgraded agent — including agents that run no containers at all.
//
// Strip it here rather than at each call site: nothing about a future caller
// stamping the scope earlier should be able to put it back into the digest.
static std::string getRowChecksum(nlohmann::json item)
{
    item.erase(std::string{CONTAINER_ID_COLUMN});
    return getItemChecksum(item);
}

// Runtime counters that move on their own between scans. They are part of the inventory state, so
// they are stored and synchronized like any other column, but a scan where only these moved is not
// a change worth reporting: it is muted on the stateless path. For host rows they are also left out
// of the item checksum, so integrity stays stable while the state document keeps carrying current
// values.
static const std::map<std::string, std::vector<std::string>> VOLATILE_FIELDS_BY_TABLE
{
    // On Linux cpu_speed is the current clock of the first core, which follows frequency scaling.
    // Most other platforms give a nominal speed; a change to it alone is muted there as well.
    {HW_TABLE, {"memory_free", "memory_used", "cpu_speed"}},
    // A package's size is measured by walking its files, so it can come back different, or not
    // at all, without the package having changed: a file removed mid-walk, an entry cap or a
    // deadline. Keeping it out of the checksum means such a scan neither reports a change nor
    // overwrites the stored value, while the state document still carries the latest reading.
    {PACKAGES_TABLE, {"size"}},
    {PROCESSES_TABLE, {"utime", "stime"}},
    {
        NET_IFACE_TABLE,
        {
            "host_network_egress_packages", "host_network_ingress_packages",
            "host_network_egress_errors",   "host_network_ingress_errors",
            "host_network_egress_bytes",    "host_network_ingress_bytes",
            "host_network_egress_drops",    "host_network_ingress_drops"
        }
    }
};

// The columns that identify a package row, in the order the table declares them.
static const std::vector<std::string> PACKAGE_KEY_FIELDS {"name", "version_", "architecture", "type", "path"};

// A package row's identity as one string, so a stored size can be looked up for the row a scan
// is about to report. Values are separated by a character that cannot appear in any of them.
static std::string packageKey(const nlohmann::json& row)
{
    std::string key;

    for (const auto& field : PACKAGE_KEY_FIELDS)
    {
        const auto it {row.find(field)};

        if (it != row.end() && it->is_string())
        {
            key += it->get<std::string>();
        }

        key += '\x01';
    }

    return key;
}

static void eraseVolatileFields(nlohmann::json& item, const std::string& table)
{
    for (const auto& field : VOLATILE_FIELDS_BY_TABLE.at(table))
    {
        item.erase(field);
    }
}

// True when the only columns that moved are the table's volatile counters. dbsync reports "version"
// as changed on every update and carries "sync" and the primary keys along unchanged, so none of
// those count as a change here. "checksum" counts as volatile: a real change also moves its own
// column, while container rows hash their volatile fields and a stored row may predate the current
// list.
static bool onlyVolatileFieldsChanged(ReturnTypeCallback result, const nlohmann::json& data, const std::string& table)
{
    const auto itTable {VOLATILE_FIELDS_BY_TABLE.find(table)};

    if (MODIFIED != result || VOLATILE_FIELDS_BY_TABLE.end() == itTable
            || !data.contains("old") || !data.contains("new"))
    {
        return false;
    }

    const auto& oldData {data.at("old")};
    const auto& newData {data.at("new")};
    const auto& volatileFields {itTable->second};
    bool anyVolatileChange {false};

    for (const auto& [key, oldValue] : oldData.items())
    {
        if ("version" == key || "sync" == key || !newData.contains(key) || newData.at(key) == oldValue)
        {
            continue;
        }

        if ("checksum" != key && std::find(volatileFields.begin(), volatileFields.end(), key) == volatileFields.end())
        {
            return false;
        }

        anyVolatileChange = true;
    }

    return anyVolatileChange;
}

static std::string getItemId(const nlohmann::json& item, const std::vector<std::string>& idFields)
{
    Utils::HashData hash;

    for (const auto& field : idFields)
    {
        const auto& value{item.at(field)};

        if (value.is_string())
        {
            const auto& valueString{value.get<std::string>()};
            hash.update(valueString.c_str(), valueString.size());
        }
        else
        {
            const auto& valueNumber{value.get<unsigned long>()};
            const auto valueString{std::to_string(valueNumber)};
            hash.update(valueString.c_str(), valueString.size());
        }
    }

    const auto digest {hash.hash()};
    return wazuh::hex_encode(digest.data(), digest.size());
}

// Restricts a DBSync transaction's delete detection to one container's rows
// (or to host rows when containerId is empty), so a scan of one scope cannot
// delete rows belonging to another.
static nlohmann::json scopedTxnTables(const nlohmann::json& tables, const std::string& containerId)
{
    nlohmann::json txnInput;
    txnInput["tables"] = tables.is_array() ? tables : nlohmann::json::array({tables});
    txnInput["scope"] = {{"column", CONTAINER_ID_COLUMN}, {"value", containerId}};
    return txnInput;
}

void Syscollector::notifyChange(ReturnTypeCallback result, const nlohmann::json& data, const std::string& table, bool notify)
{
    if (DB_ERROR == result)
    {
        m_logFunction(LOG_ERROR, data.dump());
        // The row was not written, so the table is not a complete baseline: the next scan inserts
        // it again, and it must not be reported as created.
        m_scanTaskDbError = true;
    }
    else
    {
        // Deliberately NOT gated on m_stopping: this is the per-row DBSync callback for
        // whichever task is currently in flight (wired up by updateChanges() for every
        // scanX() task, called once per changed row within that task's own transaction).
        // TRY_CATCH_TASK already guarantees no *new* task starts once m_stopping is true;
        // gating here as well would let an already-started task report only part of its
        // own transaction if m_stopping flips mid-transaction, which is a worse outcome
        // than letting the in-flight task finish reporting everything it found.
        if (data.is_array())
        {
            for (const auto& item : data)
            {
                processEvent(result, item, table, notify);
            }
        }
        else
        {
            processEvent(result, data, table, notify);
        }
    }
}

void Syscollector::processEvent(ReturnTypeCallback result, const nlohmann::json& data, const std::string& table, bool notify)
{
    nlohmann::json aux = (result == MODIFIED && data.contains("new")) ? data["new"] : data;

    auto [newData, version] = ecsData(aux, table);

    const auto statefulToSend{newData.dump()};
    auto indexIt = INDEX_MAP.find(table);

    if (indexIt != INDEX_MAP.end())
    {
        // Validate data against schema before queuing
        bool shouldQueue = true;
        std::string dataToQueue = statefulToSend;
        std::string context = "table: " + table;

        // Use helper function to validate and log
        bool validationPassed = validateSchemaAndLog(statefulToSend, indexIt->second, context);

        if (!validationPassed)
        {
            // Don't queue invalid message
            if (m_logFunction)
            {
                m_logFunction(LOG_ERROR, "Discarding invalid Syscollector message (table: " + table + ")");
            }

            // Mark for deferred deletion from DBSync to prevent integrity sync loops
            // We cannot delete here as we are inside a DBSync callback (would cause nested transactions)
            if (result == INSERTED || result == MODIFIED)
            {
                if (m_logFunction)
                {
                    m_logFunction(LOG_DEBUG, "Marking entry from table " + table + " for deferred deletion due to validation failure");
                }

                // Store the failed item for deletion after transaction completes
                if (m_failedItems)
                {
                    m_failedItems->emplace_back(table, aux);
                }
            }

            shouldQueue = false;
        }

        if (shouldQueue && m_persistDiffFunction)
        {
            // Check document limit only for stateful events (events that will be persisted)
            // Stateless events are not subject to document limits
            if (!checkDocumentLimit(table, aux, result))
            {
                // Limit reached, do not persist this record
                // The event will still be sent as stateless (below)
                if (m_logFunction)
                {
                    m_logFunction(LOG_DEBUG_VERBOSE, "Document limit reached for table " + table + ", skipping persistence");
                }
            }
            else
            {
                // Within limit, persist the event
                m_persistDiffFunction(calculateHashId(aux, table), OPERATION_STATES_MAP.at(result), indexIt->second, dataToQueue, version);
            }
        }
    }

    // Remove checksum and state from newData to avoid sending them in the diff
    if (newData.contains("checksum"))
    {
        newData.erase("checksum");
    }

    if (newData.contains("state"))
    {
        newData.erase("state");
    }

    // The state document above is refreshed on every scan so the inventory stays current, but a
    // scan where only the volatile counters moved is not reported as a change: that noise is what
    // makes these fields unusable on the stateless path.
    //
    // `notify` rather than `m_notify`: the container passes an explicit override so a
    // container's FIRST sync can stay quiet while the host's does not (see processEvent).
    if (notify && tableHasNotifiableBaseline(table) && !onlyVolatileFieldsChanged(result, data, table))
    {
        nlohmann::json stateless;

        stateless["collector"] = table;
        stateless["module"] = "inventory";

        auto [oldData, oldVersion] = (result == MODIFIED) ? ecsData(data["old"], table, false) : std::make_pair(nlohmann::json{}, uint64_t(0));

        auto changedFields = addPreviousFields(newData, oldData);

        stateless["data"] = newData;
        stateless["data"]["event"]["changed_fields"] = changedFields;
        stateless["data"]["event"]["created"] = Utils::getCurrentISO8601();
        stateless["data"]["event"]["type"] = OPERATION_MAP.at(result);

        const auto statelessToSend{stateless.dump()};
        m_reportDiffFunction(statelessToSend);
        m_logFunction(LOG_DEBUG_VERBOSE, "Delta sent: " + statelessToSend);
    }
}

void Syscollector::updateChanges(const std::string& table,
                                 const nlohmann::json& values,
                                 const std::string& containerId,
                                 std::optional<bool> notifyOverride,
                                 bool detectDeletions)
{
    const bool notify = notifyOverride.has_value() ? *notifyOverride : m_notify;
    const auto callback
    {
        [this, table, notify](ReturnTypeCallback result, const nlohmann::json & data)
        {
            if (result == INSERTED || result == MODIFIED || result == DELETED)
            {
                notifyChange(result, data, table, notify);
            }
        }
    };
    DBSyncTxn txn
    {
        m_spDBSync->handle(),
        scopedTxnTables(nlohmann::json{table}, containerId),
        0,
        QUEUE_SIZE,
        callback
    };

    // An empty row set is valid (e.g. a container that no longer has rows in
    // this table): skipping syncTxnRow leaves every scoped row marked for
    // delete, so getDeletedRows reports them all as DELETED.
    if (!values.empty())
    {
        // container_id is part of every table's PK, so each row must carry it
        // explicitly (the engine reads PK values from the row data).
        nlohmann::json stampedValues = values;

        for (auto& row : stampedValues)
        {
            if (!row.contains(CONTAINER_ID_COLUMN))
            {
                row[CONTAINER_ID_COLUMN] = containerId;
            }
        }

        nlohmann::json input;
        input["table"] = table;
        input["data"] = stampedValues;
        input["options"]["return_old_data"] = true;

        txn.syncTxnRow(input);
    }

    if (detectDeletions)
    {
        txn.getDeletedRows(callback);
    }
    else
    {
        txn.keepUnsyncedRows();
    }
}

Syscollector::Syscollector()
    : m_intervalValue { 0 }
    , m_integrityIntervalValue { 86400 }
    , m_scanOnStart { false }
    , m_hardware { false }
    , m_os { false }
    , m_network { false }
    , m_packages { false }
    , m_ports { false }
    , m_portsAll { false }
    , m_processes { false }
    , m_hotfixes { false }
    , m_stopping { true }
    , m_initialized { false }
    , m_notify { false }
    , m_paused { false }
    , m_scanning { false }
    , m_syncing { false }
    , m_groups { false }
    , m_users { false }
    , m_services { false }
    , m_browserExtensions { false }
    , m_containerBaseline { false }
    , m_containerBaselineInterval { 0 }
    , m_containerRowsPurged { false }
    , m_containerScanRequested { false }
    , m_refreshRequested { false }
    , m_freshnessEnabled { false }
    , m_freshnessWake { false }
    , m_freshnessBusyTick { FRESHNESS_BUSY_TICK }
    , m_freshnessFileWait { FRESHNESS_FILE_WAIT }
    , m_freshnessReadGap { FRESHNESS_READ_GAP }
    , m_processStartTime { processStartTime }
    , m_freshnessListRefresh { false }
    , m_freshnessPollerEnabled { true }
    , m_containerCursorEpoch { 0 }
    , m_containerCursorSeq { 0 }
    , m_vdSyncEnabled { false }
    , m_failedItems { nullptr }
    , m_itemsToUpdateSync { nullptr }
{
    m_asyncFlushController = std::make_unique<Utils::AsyncFlushController>(
                                 "Syscollector",
                                 [this]()
    {
        return executeFlushSync();
    },
    [this](modules_log_level_t level, const std::string & message)
    {
        if (m_logFunction)
        {
            m_logFunction(level, message);
        }
    });

    // Initialize document limits to 0 (unlimited) for all indices, in both
    // scopes: a container row must find its own entry rather than fall through
    // to the host's.
    //
    // Container COUNTS are deliberately not seeded here: they key on the
    // container first, and which containers exist is not knowable at
    // construction. Each is created at zero on first use, and
    // initializeDocumentCounts() fills in those that already hold rows.
    for (const auto& [table, index] : INDEX_MAP)
    {
        m_documentLimits[index] = 0;
        m_documentCounts[index] = 0;
        m_containerDocumentLimits[index] = 0;
    }
}

std::string Syscollector::getCreateStatement() const
{
    std::string ret;

    ret += OS_SQL_STATEMENT;
    ret += HW_SQL_STATEMENT;
    ret += PACKAGES_SQL_STATEMENT;
    ret += HOTFIXES_SQL_STATEMENT;
    ret += PROCESSES_SQL_STATEMENT;
    ret += PORTS_SQL_STATEMENT;
    ret += NETIFACE_SQL_STATEMENT;
    ret += NETPROTO_SQL_STATEMENT;
    ret += NETADDR_SQL_STATEMENT;
    ret += GROUPS_SQL_STATEMENT;
    ret += USERS_SQL_STATEMENT;
    ret += SERVICES_SQL_STATEMENT;
    ret += BROWSER_EXTENSIONS_SQL_STATEMENT;
    ret += TABLE_METADATA_SQL_STATEMENT;
    ret += CONTAINER_CONTEXT_SQL_STATEMENT;
    return ret;
}

/// Schema changes applied to a database that already exists, in order.
///
/// DBSync derives the schema version from this list: a database reports
/// PRAGMA user_version, and every entry from that point on is applied to it.
/// Three properties, all load-bearing:
///
///  - One entry is one SCRIPT. It runs through sqlite3_exec inside a
///    transaction that also carries the version bump, so a step is
///    all-or-nothing. A script must not open a transaction of its own.
///  - This list is APPEND-ONLY, permanently. An agent may skip releases, so it
///    replays the vector from wherever its own database left off. Editing or
///    removing an entry rewrites history that some installed agent still needs.
///  - The DDL below is written out LITERALLY rather than taken from the
///    constants in syscollectorTablesDef.hpp. An edit to a constant must not
///    reach a migration that has already run on real agents; it earns a new
///    entry instead.
///
/// container_id joins every primary key, and SQLite cannot alter a primary key
/// in place, so each table is rebuilt: rename the old one aside, create the new
/// shape under its final name, copy the rows with container_id = '', drop the
/// old one. Rename-aside-then-create rather than create-then-rename, because
/// ALTER TABLE ... RENAME rewrites sqlite_master with the table name quoted,
/// and a migrated database would then differ textually from a freshly created
/// one forever.
///
/// Columns are enumerated rather than copied with SELECT *, because a live
/// table also carries db_status_field_dm, which initializeStatusField() adds
/// lazily on first use and which therefore varies per table and per host. It is
/// per-transaction state, so dropping it here is correct; it comes back on the
/// next transaction.
///
/// Host rows keep their checksums: getRowChecksum() erases container_id before
/// digesting, so no upgraded agent re-syncs its inventory.
///
/// Each rebuild starts with a guard. The copy assigns container_id = '' and is
/// only correct for the published schema, which has no such column. A
/// development database that already has container_id would collide on the
/// primary key or silently turn container rows into host rows.
/// json('container_id') is malformed JSON, so in that case the guard raises
/// SQLITE_ERROR, and DBSync recreates the database instead of migrating it.
///
/// The create statement above must keep producing the same schema this list
/// builds up to, because fresh databases take that path and never replay these.
std::vector<std::string> Syscollector::getUpgradeStatements() const
{
    // The published steps come first and keep their numbers: a 5.0.0 database
    // already reports the version they lead to.
    auto statements {UPGRADE_SQL_STATEMENTS};

    statements.insert(statements.end(),
    {
        // v2 -> v3: store a container's context once, rather than stamping a
        // copy of it onto every row that container owns.
        R"(CREATE TABLE IF NOT EXISTS container_context (
    container_id TEXT PRIMARY KEY,
    context TEXT NOT NULL DEFAULT ''
    ) WITHOUT ROWID;)",

        // v3 -> v4: dbsync_osinfo (20 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_osinfo') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_osinfo_upgrade_v4_old;
ALTER TABLE dbsync_osinfo RENAME TO dbsync_osinfo_upgrade_v4_old;
CREATE TABLE dbsync_osinfo (
    container_id TEXT DEFAULT '',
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
    PRIMARY KEY (container_id, os_name, os_version)) WITHOUT ROWID;
INSERT INTO dbsync_osinfo (container_id,hostname,architecture,os_name,os_version,os_codename,os_major,os_minor,os_patch,os_build,os_platform,os_type,os_kernel_name,os_kernel_release,os_kernel_version,os_display_version,os_full,sync,checksum,version)
    SELECT '',hostname,architecture,os_name,os_version,os_codename,os_major,os_minor,os_patch,os_build,os_platform,os_type,os_kernel_name,os_kernel_release,os_kernel_version,os_display_version,os_full,sync,checksum,version FROM dbsync_osinfo_upgrade_v4_old;
DROP TABLE dbsync_osinfo_upgrade_v4_old;)",

        // v4 -> v5: dbsync_hwinfo (11 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_hwinfo') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_hwinfo_upgrade_v5_old;
ALTER TABLE dbsync_hwinfo RENAME TO dbsync_hwinfo_upgrade_v5_old;
CREATE TABLE dbsync_hwinfo (
    container_id TEXT DEFAULT '',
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
    PRIMARY KEY (container_id, serial_number)) WITHOUT ROWID;
INSERT INTO dbsync_hwinfo (container_id,serial_number,cpu_name,cpu_cores,cpu_speed,memory_total,memory_free,memory_used,sync,checksum,version)
    SELECT '',serial_number,cpu_name,cpu_cores,cpu_speed,memory_total,memory_free,memory_used,sync,checksum,version FROM dbsync_hwinfo_upgrade_v5_old;
DROP TABLE dbsync_hwinfo_upgrade_v5_old;)",

        // v5 -> v6: dbsync_hotfixes (5 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_hotfixes') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_hotfixes_upgrade_v6_old;
ALTER TABLE dbsync_hotfixes RENAME TO dbsync_hotfixes_upgrade_v6_old;
CREATE TABLE dbsync_hotfixes(
    container_id TEXT DEFAULT '',
    hotfix_name TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (container_id, hotfix_name)) WITHOUT ROWID;
INSERT INTO dbsync_hotfixes (container_id,hotfix_name,sync,checksum,version)
    SELECT '',hotfix_name,sync,checksum,version FROM dbsync_hotfixes_upgrade_v6_old;
DROP TABLE dbsync_hotfixes_upgrade_v6_old;)",

        // v6 -> v7: dbsync_packages (17 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_packages') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_packages_upgrade_v7_old;
ALTER TABLE dbsync_packages RENAME TO dbsync_packages_upgrade_v7_old;
CREATE TABLE dbsync_packages(
    container_id TEXT DEFAULT '',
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
    PRIMARY KEY (container_id, name,version_,architecture,type,path)) WITHOUT ROWID;
INSERT INTO dbsync_packages (container_id,name,version_,vendor,installed,path,architecture,category,description,size,priority,multiarch,source,type,sync,checksum,version)
    SELECT '',name,version_,vendor,installed,path,architecture,category,description,size,priority,multiarch,source,type,sync,checksum,version FROM dbsync_packages_upgrade_v7_old;
DROP TABLE dbsync_packages_upgrade_v7_old;)",

        // v7 -> v8: dbsync_processes (14 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_processes') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_processes_upgrade_v8_old;
ALTER TABLE dbsync_processes RENAME TO dbsync_processes_upgrade_v8_old;
CREATE TABLE dbsync_processes (
    container_id TEXT DEFAULT '',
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
    PRIMARY KEY (container_id, pid)) WITHOUT ROWID;
INSERT INTO dbsync_processes (container_id,pid,name,state,parent_pid,utime,stime,command_line,args,args_count,start,sync,checksum,version)
    SELECT '',pid,name,state,parent_pid,utime,stime,command_line,args,args_count,start,sync,checksum,version FROM dbsync_processes_upgrade_v8_old;
DROP TABLE dbsync_processes_upgrade_v8_old;)",

        // v8 -> v9: dbsync_ports (15 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_ports') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_ports_upgrade_v9_old;
ALTER TABLE dbsync_ports RENAME TO dbsync_ports_upgrade_v9_old;
CREATE TABLE dbsync_ports (
       container_id TEXT DEFAULT '',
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
       sync INTEGER DEFAULT 0,
       checksum TEXT,
       version INTEGER NOT NULL DEFAULT 1,
       PRIMARY KEY (container_id, file_inode, network_transport, source_ip, source_port)) WITHOUT ROWID;
INSERT INTO dbsync_ports (container_id,network_transport,source_ip,source_port,destination_ip,destination_port,host_network_egress_queue,host_network_ingress_queue,file_inode,interface_state,process_pid,process_name,sync,checksum,version)
    SELECT '',network_transport,source_ip,source_port,destination_ip,destination_port,host_network_egress_queue,host_network_ingress_queue,file_inode,interface_state,process_pid,process_name,sync,checksum,version FROM dbsync_ports_upgrade_v9_old;
DROP TABLE dbsync_ports_upgrade_v9_old;)",

        // v9 -> v10: dbsync_network_iface (18 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_network_iface') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_network_iface_upgrade_v10_old;
ALTER TABLE dbsync_network_iface RENAME TO dbsync_network_iface_upgrade_v10_old;
CREATE TABLE dbsync_network_iface (
       container_id TEXT DEFAULT '',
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
       PRIMARY KEY (container_id, interface_name,interface_alias,interface_type)) WITHOUT ROWID;
INSERT INTO dbsync_network_iface (container_id,interface_name,interface_alias,interface_type,interface_state,interface_mtu,host_mac,host_network_egress_packages,host_network_ingress_packages,host_network_egress_bytes,host_network_ingress_bytes,host_network_egress_errors,host_network_ingress_errors,host_network_egress_drops,host_network_ingress_drops,sync,checksum,version)
    SELECT '',interface_name,interface_alias,interface_type,interface_state,interface_mtu,host_mac,host_network_egress_packages,host_network_ingress_packages,host_network_egress_bytes,host_network_ingress_bytes,host_network_egress_errors,host_network_ingress_errors,host_network_egress_drops,host_network_ingress_drops,sync,checksum,version FROM dbsync_network_iface_upgrade_v10_old;
DROP TABLE dbsync_network_iface_upgrade_v10_old;)",

        // v10 -> v11: dbsync_network_protocol (9 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_network_protocol') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_network_protocol_upgrade_v11_old;
ALTER TABLE dbsync_network_protocol RENAME TO dbsync_network_protocol_upgrade_v11_old;
CREATE TABLE dbsync_network_protocol (
       container_id TEXT DEFAULT '',
       interface_name TEXT,
       network_type TEXT,
       network_gateway TEXT,
       network_dhcp INTEGER,
       network_metric TEXT,
       sync INTEGER DEFAULT 0,
       checksum TEXT,
       version INTEGER NOT NULL DEFAULT 1,
       PRIMARY KEY (container_id, interface_name,network_type)) WITHOUT ROWID;
INSERT INTO dbsync_network_protocol (container_id,interface_name,network_type,network_gateway,network_dhcp,network_metric,sync,checksum,version)
    SELECT '',interface_name,network_type,network_gateway,network_dhcp,network_metric,sync,checksum,version FROM dbsync_network_protocol_upgrade_v11_old;
DROP TABLE dbsync_network_protocol_upgrade_v11_old;)",

        // v11 -> v12: dbsync_network_address (9 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_network_address') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_network_address_upgrade_v12_old;
ALTER TABLE dbsync_network_address RENAME TO dbsync_network_address_upgrade_v12_old;
CREATE TABLE dbsync_network_address (
       container_id TEXT DEFAULT '',
       interface_name TEXT,
       network_type INTEGER,
       network_ip TEXT,
       network_netmask TEXT,
       network_broadcast TEXT,
       sync INTEGER DEFAULT 0,
       checksum TEXT,
       version INTEGER NOT NULL DEFAULT 1,
       PRIMARY KEY (container_id, interface_name,network_type,network_ip)) WITHOUT ROWID;
INSERT INTO dbsync_network_address (container_id,interface_name,network_type,network_ip,network_netmask,network_broadcast,sync,checksum,version)
    SELECT '',interface_name,network_type,network_ip,network_netmask,network_broadcast,sync,checksum,version FROM dbsync_network_address_upgrade_v12_old;
DROP TABLE dbsync_network_address_upgrade_v12_old;)",

        // v12 -> v13: dbsync_users (35 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_users') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_users_upgrade_v13_old;
ALTER TABLE dbsync_users RENAME TO dbsync_users_upgrade_v13_old;
CREATE TABLE dbsync_users (
        container_id TEXT DEFAULT '',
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
        PRIMARY KEY (container_id, user_name)) WITHOUT ROWID;
INSERT INTO dbsync_users (container_id,user_name,user_full_name,user_home,user_id,user_uid_signed,user_uuid,user_groups,user_group_id,user_group_id_signed,user_created,user_roles,user_shell,user_type,user_is_hidden,user_is_remote,user_last_login,user_auth_failed_count,user_auth_failed_timestamp,user_password_last_change,user_password_expiration_date,user_password_hash_algorithm,user_password_inactive_days,user_password_max_days_between_changes,user_password_min_days_between_changes,user_password_status,user_password_warning_days_before_expiration,process_pid,host_ip,login_status,login_tty,login_type,sync,checksum,version)
    SELECT '',user_name,user_full_name,user_home,user_id,user_uid_signed,user_uuid,user_groups,user_group_id,user_group_id_signed,user_created,user_roles,user_shell,user_type,user_is_hidden,user_is_remote,user_last_login,user_auth_failed_count,user_auth_failed_timestamp,user_password_last_change,user_password_expiration_date,user_password_hash_algorithm,user_password_inactive_days,user_password_max_days_between_changes,user_password_min_days_between_changes,user_password_status,user_password_warning_days_before_expiration,process_pid,host_ip,login_status,login_tty,login_type,sync,checksum,version FROM dbsync_users_upgrade_v13_old;
DROP TABLE dbsync_users_upgrade_v13_old;)",

        // v13 -> v14: dbsync_groups (11 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_groups') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_groups_upgrade_v14_old;
ALTER TABLE dbsync_groups RENAME TO dbsync_groups_upgrade_v14_old;
CREATE TABLE dbsync_groups (
    container_id TEXT DEFAULT '',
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
    PRIMARY KEY (container_id, group_name)) WITHOUT ROWID;
INSERT INTO dbsync_groups (container_id,group_id,group_name,group_description,group_id_signed,group_uuid,group_is_hidden,group_users,sync,checksum,version)
    SELECT '',group_id,group_name,group_description,group_id_signed,group_uuid,group_is_hidden,group_users,sync,checksum,version FROM dbsync_groups_upgrade_v14_old;
DROP TABLE dbsync_groups_upgrade_v14_old;)",

        // v14 -> v15: dbsync_services (36 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_services') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_services_upgrade_v15_old;
ALTER TABLE dbsync_services RENAME TO dbsync_services_upgrade_v15_old;
CREATE TABLE dbsync_services (
        container_id TEXT DEFAULT '',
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
        PRIMARY KEY (container_id, service_id, file_path)) WITHOUT ROWID;
INSERT INTO dbsync_services (container_id,service_id,service_name,service_description,service_type,service_state,service_sub_state,service_enabled,service_start_type,service_restart,service_frequency,service_starts_on_mount,service_starts_on_path_modified,service_starts_on_not_empty_directory,service_inetd_compatibility,process_pid,process_executable,process_args,process_user_name,process_group_name,process_working_dir,process_root_dir,file_path,service_address,log_file_path,error_log_file_path,service_exit_code,service_win32_exit_code,service_following,service_object_path,service_target_ephemeral_id,service_target_type,service_target_address,sync,checksum,version)
    SELECT '',service_id,service_name,service_description,service_type,service_state,service_sub_state,service_enabled,service_start_type,service_restart,service_frequency,service_starts_on_mount,service_starts_on_path_modified,service_starts_on_not_empty_directory,service_inetd_compatibility,process_pid,process_executable,process_args,process_user_name,process_group_name,process_working_dir,process_root_dir,file_path,service_address,log_file_path,error_log_file_path,service_exit_code,service_win32_exit_code,service_following,service_object_path,service_target_ephemeral_id,service_target_type,service_target_address,sync,checksum,version FROM dbsync_services_upgrade_v15_old;
DROP TABLE dbsync_services_upgrade_v15_old;)",

        // v15 -> v16: dbsync_browser_extensions (26 columns)
        R"(SELECT json(name) FROM pragma_table_info('dbsync_browser_extensions') WHERE name = 'container_id';
DROP TABLE IF EXISTS dbsync_browser_extensions_upgrade_v16_old;
ALTER TABLE dbsync_browser_extensions RENAME TO dbsync_browser_extensions_upgrade_v16_old;
CREATE TABLE dbsync_browser_extensions (
        container_id TEXT DEFAULT '',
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
        PRIMARY KEY (container_id, browser_name,user_id,browser_profile_path,package_name,package_version_)) WITHOUT ROWID;
INSERT INTO dbsync_browser_extensions (container_id,browser_name,user_id,package_name,package_id,package_version_,package_description,package_vendor,package_build_version,package_path,browser_profile_name,browser_profile_path,package_reference,package_permissions,package_type,package_enabled,package_visible,package_autoupdate,package_persistent,package_from_webstore,browser_profile_referenced,package_installed,file_hash_sha256,sync,checksum,version)
    SELECT '',browser_name,user_id,package_name,package_id,package_version_,package_description,package_vendor,package_build_version,package_path,browser_profile_name,browser_profile_path,package_reference,package_permissions,package_type,package_enabled,package_visible,package_autoupdate,package_persistent,package_from_webstore,browser_profile_referenced,package_installed,file_hash_sha256,sync,checksum,version FROM dbsync_browser_extensions_upgrade_v16_old;
DROP TABLE dbsync_browser_extensions_upgrade_v16_old;)",
    });

    return statements;
}


void Syscollector::init(const std::shared_ptr<ISysInfo>& spInfo,
                        std::function<void(const std::string&)> reportDiffFunction,
                        std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> persistDiffFunction,
                        std::function<void(const modules_log_level_t, const std::string&)> logFunction,
                        const std::string& dbPath,
                        const std::string& normalizerConfigPath,
                        const std::string& normalizerType,
                        const unsigned int interval,
                        const bool scanOnStart,
                        const bool hardware,
                        const bool os,
                        const bool network,
                        const bool packages,
                        const bool ports,
                        const bool portsAll,
                        const bool processes,
                        const bool hotfixes,
                        const bool groups,
                        const bool users,
                        const bool services,
                        const bool browserExtensions,
                        const bool notifyOnFirstScan,
                        const bool containerBaseline,
                        const unsigned int containerBaselineInterval)
{
    auto dbSync = std::make_unique<DBSync>(HostType::AGENT, DbEngineType::SQLITE3, dbPath, getCreateStatement(), DbManagement::PERSISTENT,
                                           getUpgradeStatements());

    // Logged here, with this module's tag: a recreated database is why the next sync resends
    // the whole inventory.
    if (const auto recreateReason {dbSync->recreateReason()}; !recreateReason.empty() && logFunction)
    {
        logFunction(LOG_WARNING, recreateReason);
    }

    auto normalizer = std::make_unique<SysNormalizer>(normalizerConfigPath, normalizerType);

    std::unique_lock<std::mutex> lock{m_scan_mutex};

    forgetContainerContexts();
    m_spInfo = spInfo;
    m_reportDiffFunction = std::move(reportDiffFunction);
    m_persistDiffFunction = std::move(persistDiffFunction);
    m_logFunction = std::move(logFunction);
    m_intervalValue = interval;
    m_scanOnStart = scanOnStart;
    m_hardware = hardware;
    m_os = os;
    m_network = network;
    m_packages = packages;
    m_ports = ports;
    m_portsAll = portsAll;
#if defined(__linux__)
    cbaseline_set_ports_all(portsAll ? 1 : 0);
    cbaseline_set_settled_process_age(static_cast<unsigned int>(FRESHNESS_PROCESS_SETTLE.count()));
#endif
    m_processes = processes;
    m_hotfixes = hotfixes;
    m_notify = notifyOnFirstScan;
    m_notifyOnFirstScan = notifyOnFirstScan;
    m_vdLaneScanCompleted = false;
    m_vdRearmRequeued = false;
    m_scanTaskDbError = false;
    m_tablesWithoutBaseline.clear();
    m_groups = groups;
    m_users = users;
    m_services = services;
    m_browserExtensions = browserExtensions;
    m_containerBaseline = containerBaseline;
    m_containerBaselineInterval = containerBaselineInterval;
    m_stopping = false;
    m_scanErrors.clear();

    // The singleton outlives a module restart; requests from the last run
    // describe containers this one has not walked yet.
    {
        std::lock_guard<std::mutex> refreshLock{m_refreshMutex};
        m_refreshPending.clear();
        m_refreshRequested = false;
    }

    {
        std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};
        m_freshnessEnabled = containerBaseline && (packages || users || groups || os || ports || processes);
        m_lockHolders.clear();
#if defined(__linux__)
        // A package also ships systemd units.
        m_lockHolders.setHolderClasses(CB_CLASS_PACKAGES | CB_CLASS_SERVICES);
#endif
        m_lockHolders.setFileWait(m_freshnessFileWait);
        m_lockHolders.setReadGap(m_freshnessReadGap);
        m_lockHolders.setProcessTimes(FRESHNESS_PROCESS_SETTLE, FRESHNESS_PROCESS_GAP);
        m_freshnessAdmission.reset();
        m_freshnessWake = false;
        m_freshnessSleepUntil.reset();
    }

    m_spDBSync      = std::move(dbSync);
    m_spNormalizer  = std::move(normalizer);
    m_initialized   = true;

    // Initialize document counts from database
    initializeDocumentCounts();

    // Container inventory reads only what these collectors enable, so it does not count as one.
    m_allCollectorsDisabled = !(m_hardware || m_os || m_network || m_packages || m_ports || m_processes || m_hotfixes || m_groups || m_users || m_services || m_browserExtensions);
    m_dataCleanRetries = 1;  // Default retries for data clean

    // Check disabled collectors with existing data
    checkDisabledCollectorsIndicesWithData();
}

void Syscollector::setAgentdQueryFunction(AgentdQueryFunc queryFunc)
{
    m_agentdQuery = std::move(queryFunc);

    if (m_logFunction)
    {
        m_logFunction(LOG_DEBUG, "Agentd query function set for agentd communication");
    }
}

void Syscollector::start()
{
    // Don't start if initialization failed
    {
        std::scoped_lock<std::mutex> lock{m_scan_mutex};

        if (!m_initialized)
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_ERROR, "Cannot start Syscollector - module initialization failed");
            }

            return;
        }

        m_stopping = false;
    }

    // Reset sync protocol stop flag to allow restarting operations
    if (m_spSyncProtocol)
    {
        m_spSyncProtocol->reset();
    }

    // Deletes the disabled collectors' data itself once the notification is sent.
    bool notifySuccess = handleNotifyDataClean();

    if (notifySuccess)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "Syscollector data clean notification for disabled collectors sent successfully, data deleted.");
        }
    }
    else
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_WARNING, "Syscollector data clean notification for disabled collectors failed, proceeding without deleting data.");
        }
    }

    // If all collectors are disabled, do not start the module
    if (m_allCollectorsDisabled)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_INFO, "All collectors are disabled. Exiting...");
        }

        return;
    }

    // Determine if VD sync should be enabled based on configuration
    // VD-relevant data includes: packages, OS, and hotfixes (Windows only)
    m_vdSyncEnabled = m_packages && m_os;
#ifdef _WIN32
    m_vdSyncEnabled = m_vdSyncEnabled && m_hotfixes;
#endif

    if (!m_vdSyncEnabled)
    {
#ifdef _WIN32
        m_logFunction(LOG_WARNING, "Vulnerability Detector synchronization is disabled. OS, packages, and hotfixes are required to be enabled.");
#else
        m_logFunction(LOG_WARNING, "Vulnerability Detector synchronization is disabled. OS and packages are required to be enabled.");
#endif

        holdVDLaneForRearm();
    }

    // Try to fetch document limits from agentd before starting syncLoop
    // fetchDocumentLimitsFromAgentd() will retry until success or stop signal
    if (m_logFunction)
    {
        m_logFunction(LOG_DEBUG, "Attempting to fetch document limits from agentd...");
    }

    auto limits = fetchDocumentLimitsFromAgentd();

    if (limits.has_value())
    {
        if (setDocumentLimits(limits.value()))
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Document limits successfully configured from agentd");
            }
        }
        else
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_ERROR, "Failed to apply document limits obtained from agentd");
                return;
            }
        }
    }


    // Only when the container baseline is enabled: with it off there is no
    // pass to bring forward, so the thread and its socket would be pure cost.
    if (m_containerBaseline)
    {
        m_containerNotifyThread = std::thread{[this] { containerNotifyLoop(); }};
    }

#if defined(__linux__)
    bool freshnessEnabled = false;
    {
        std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};
        freshnessEnabled = m_freshnessEnabled;
    }

    // Lives on this frame: start() returns only after it has been joined.
    std::unique_ptr<ContainerFreshnessPoller> poller;
    std::thread pollerThread;

    if (freshnessEnabled)
    {
        m_freshnessThread = std::thread{[this] { freshnessLoop(); }};
    }

    if (freshnessEnabled && m_freshnessPollerEnabled)
    {
        // modulesd runs from the install directory.
        ContainerFreshnessPoller::Config config;
        config.bpfObjectPath = std::filesystem::absolute("lib/rt_file.bpf.o").string();
        config.libbpfPath = std::filesystem::absolute("lib/libbpf.so").string();
        config.fileNames = freshnessFileNames(m_packages, m_users || m_groups, m_os);
        // A lock is taken by opening it; account files and os-release can be
        // replaced by a rename.
        config.allFileEvents = m_users || m_groups || m_os;
        config.fileEvents = !config.fileNames.empty();
        config.listenerEvents = m_ports;
        config.processEvents = m_processes;
        config.log = [this](ContainerFreshnessPoller::LogLevel level, const std::string & message)
        {
            switch (level)
            {
                case ContainerFreshnessPoller::LogLevel::error:
                    m_logFunction(LOG_ERROR, message);
                    break;

                case ContainerFreshnessPoller::LogLevel::warning:
                    m_logFunction(LOG_WARNING, message);
                    break;

                case ContainerFreshnessPoller::LogLevel::info:
                    m_logFunction(LOG_INFO, message);
                    break;

                case ContainerFreshnessPoller::LogLevel::debug:
                default:
                    m_logFunction(LOG_DEBUG, message);
                    break;
            }
        };

        ContainerFreshnessPoller::Callbacks callbacks;
        callbacks.fileEvent = [this](const std::string & containerId, const std::string & path, int pid,
                                     std::uint64_t timestampNs)
        {
            noteContainerFileEvent(containerId, path, pid, timestampNs);
        };
        callbacks.containerChanged = [this](const std::string & containerId)
        {
            noteContainerChanged(containerId);
        };
        callbacks.tablesChanged = [this](const std::string & containerId, unsigned classes)
        {
            noteContainerTablesChanged(containerId, classes);
        };
        callbacks.processEvent = [this](const std::string & containerId, unsigned kind, int pid,
                                        std::uint64_t ageNs, const std::string & comm)
        {
            noteContainerProcessEvent(containerId, kind, pid, ageNs, comm);
        };

        poller = std::make_unique<ContainerFreshnessPoller>(std::move(config),
                                                            std::move(callbacks),
                                                            [this]()
        {
            return m_stopping.load();
        },
        m_freshnessListRefresh,
        ContainerFreshnessPoller::Engine {},
        ContainerFreshnessPoller::clientConnector(CB_DEFAULT_CONNECTOR_SOCKET_PATH));
        pollerThread = std::thread{[&poller] { poller->run(); }};
    }

#endif

    std::unique_lock<std::mutex> scan_lock{m_scan_mutex};
    syncLoop(scan_lock);

    // Released BEFORE the join, and that ordering is the whole point. syncLoop()
    // returns still holding this lock, and the watcher takes the SAME mutex after
    // poll() hands it a notification -- so a notification arriving in the moment
    // between the stop flag and this line leaves the watcher blocked on a mutex
    // this thread owns, while this thread waits for that watcher to exit. Neither
    // ever moves again, and modulesd never finishes stopping.
    if (scan_lock.owns_lock())
    {
        scan_lock.unlock();
    }

    // syncLoop only returns once m_stopping is set, which is also what ends the
    // watcher, so joining here needs no additional signal.
    if (m_containerNotifyThread.joinable())
    {
        m_containerNotifyThread.join();
    }

    if (m_freshnessThread.joinable())
    {
        m_freshnessThread.join();
    }

#if defined(__linux__)

    if (pollerThread.joinable())
    {
        pollerThread.join();
    }

#endif
}

bool Syscollector::handleNotifyDataClean()
{
    bool ret = false;
    unsigned int attempt = 0;
    constexpr unsigned int DATACLEAN_RETRY_WAIT_SECONDS = 60;  // Fixed wait time between retries

    // If all collectors are disabled, retry indefinitely until success or stopping
    // Otherwise, respect the configured retry limit
    while (!ret && !m_stopping.load())
    {
        attempt++;

        {
            // Same reason as the recovery: this DataClean would reset a running flush's session.
            // Waits for a flush, a synchronization or a recovery (the sync thread may already be
            // resending after an agent id change) instead of skipping. Holds the recovery slot for
            // the attempt, and on success until the disabled collectors' rows are deleted, so a
            // flush cannot resend them after the DataClean. Released while a failed attempt waits
            // to retry. A synchronization due meanwhile is skipped, as while a flush sends.
            std::optional<ScanGuard> recoveryGuard;
            std::optional<ScanGuard> startupDataCleanGuard;

            if (hasDisabledCollectorsData())
            {
                std::unique_lock<std::mutex> lock(m_pauseMutex);

                while ((m_flushInProgress.load() || m_syncing.load() || m_recoveryInProgress.load()) && !m_stopping.load())
                {
                    m_pauseCv.wait_for(lock, std::chrono::seconds(1));
                }

                if (m_stopping.load())
                {
                    break;
                }

                recoveryGuard.emplace(m_recoveryInProgress, m_pauseCv);
                startupDataCleanGuard.emplace(m_startupDataCleanInProgress, m_pauseCv);
            }

            ret = notifyDisableCollectorsDataClean();

            if (ret)
            {
                deleteDisableCollectorsData();
            }
        }

        if (ret)
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Data clean notification succeeded on attempt " + std::to_string(attempt) + ".");
            }

            break;
        }

        // LCOV_EXCL_START
        // Check if we should continue retrying
        bool shouldRetry = m_allCollectorsDisabled || (attempt < m_dataCleanRetries);

        if (shouldRetry)
        {

            if (m_logFunction)
            {
                m_logFunction(LOG_WARNING, "Syscollector data clean notification failed, retry in " + std::to_string(DATACLEAN_RETRY_WAIT_SECONDS) + " seconds.");
            }

            // Wait before next retry with fixed interval
            for (unsigned int i = 0; i < DATACLEAN_RETRY_WAIT_SECONDS && !m_stopping.load(); i++)
            {
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }

            if (m_stopping.load())
            {
                if (m_logFunction)
                {
                    m_logFunction(LOG_DEBUG, "Data clean notification interrupted by module stop.");
                }

                break;
            }
        }
        else
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_WARNING, "Syscollector data clean notification failed after " + std::to_string(m_dataCleanRetries) + " attempts.");
            }

            break;
        }

        // LCOV_EXCL_STOP
    }

    return ret;
}

void Syscollector::quiesce()
{
    {
        // m_pauseMutex must be held here: pause() checks m_stopping and waits on m_pauseCv
        // under this same mutex, so setting the flag and notifying without it would leave a
        // window where pause() reads m_stopping as false and starts waiting right after this
        // notify_all() fires, missing it (lost wakeup) until some other, unrelated notify
        // (e.g. a scan/sync finishing on its own) happens to wake it instead.
        std::lock_guard<std::mutex> lock(m_pauseMutex);
        m_stopping = true;
        m_pauseCv.notify_all();
    }
    m_cv.notify_all();

    {
        // Under its mutex for the same reason as m_pauseCv above.
        std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};
        m_freshnessCv.notify_all();
    }

    if (m_spSyncProtocol)
    {
        m_spSyncProtocol->stop();
    }

    if (m_spSyncProtocolVD)
    {
        m_spSyncProtocolVD->stop();
    }

    if (m_asyncFlushController)
    {
        m_asyncFlushController->waitForFlushToFinish();
    }
}

void Syscollector::releaseResources()
{
    // Exclude the entry points that other threads keep driving while the module tears
    // down. The scan and sync workers are joined before this runs (see wm_syscollector.c),
    // but query() is not: wcom's dispatcher is detached and agent-info polls it in-process,
    // so without this lock a get_first_sync_completed query could be inside
    // getMetadataValue() dereferencing m_spDBSync while it is reset here (issue #38203).
    std::unique_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);

    // Join any in-flight asynchronous flush before the members it uses are reset.
    // The worker runs executeFlushSync() -> synchronizeModule() on its own thread and
    // takes no lock, so quiesce()'s waitForFlushToFinish() misses a flush accepted
    // afterwards (flush() has no m_stopping check). Holding the exclusive lock here also
    // stops a new flush being accepted, because flush() is only reachable through
    // query(), which takes the lock shared.
    //
    // The controller is joined, not destroyed: it is created once in the constructor of
    // this singleton, so destroying it would leave the module permanently unable to flush
    // for the rest of the process lifetime.
    if (m_asyncFlushController)
    {
        m_asyncFlushController->waitForFlushToFinish();
    }

    // Explicitly release all resources to ensure clean state between tests
    // and prevent use-after-free when Syscollector singleton destructs
    // after static dependencies have already been destroyed
    m_spDBSync.reset();
    forgetContainerContexts();
    m_spNormalizer.reset();
    m_spSyncProtocol.reset();
    m_spSyncProtocolVD.reset();

    if (m_spInfo)
    {
        // Release this thread's per-thread resources (Windows: the hotfixes() COM
        // context) explicitly, on this thread, before m_spInfo is destroyed and before
        // this thread exits -- see releaseThreadResources()'s implementation for why
        // this can no longer be left to automatic thread_local teardown at thread exit.
        m_spInfo->releaseThreadResources();
    }

    m_spInfo.reset();
}

void Syscollector::destroy()
{
    quiesce();

    std::unique_lock<std::mutex> lock{m_scan_mutex, std::try_to_lock};
    const bool scanMutexAvailable = lock.owns_lock();

    if (scanMutexAvailable)
    {
        lock.unlock();
    }

    if (!scanMutexAvailable)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_WARNING, "Stop requested while scan mutex is busy; skipping synchronous syscollector resource teardown.");
        }

        return;
    }

    releaseResources();
}

/// The container block for a row, read from the context stored once per
/// container rather than from a copy carried on the row itself.
///
/// Memoised on the container id. Rows reach here grouped by container on every
/// path -- the scan flushes one container at a time, and every table is
/// WITHOUT ROWID with container_id leading the primary key, so rows read back
/// out of the database arrive clustered too. One lookup per container per
/// flush, not one per row.
///
/// Not guarded by a mutex: every ecsData() call site runs under m_scan_mutex.
nlohmann::json Syscollector::containerContextBlock(const std::string& containerId)
{
    {
        std::lock_guard<std::mutex> lock {m_containerContextMutex};

        if (containerId == m_lastContainerId)
        {
            return m_lastContainerBlock;
        }
    }

    nlohmann::json block;

#if defined(__linux__)

    try
    {
        auto selectQuery = SelectQuery::builder()
                           .table(CONTAINER_CONTEXT_TABLE)
                           .columnList({"context"})
                           .rowFilter("WHERE container_id=?")
                           .rowFilterBindText(containerId)
                           .build();

        const auto callback = [&block](ReturnTypeCallback result, const nlohmann::json & selected)
        {
            if (result == SELECTED && selected.contains("context") && selected.at("context").is_string())
            {
                const auto& stored = selected.at("context").get_ref<const std::string&>();
                const auto parsed = nlohmann::json::parse(stored, nullptr, false);

                if (parsed.is_object() && parsed.contains("container"))
                {
                    block = parsed["container"];
                }
            }
        };

        m_spDBSync->selectRows(selectQuery.query(), callback);
    }
    catch (const std::exception&)
    {
        // Leaves `block` null, which degrades to the fallback below and then
        // to an event without a container block -- never to a malformed one.
        // Retry on the next row instead of memoizing a transient read failure.
        return nullptr;
    }

#endif

    std::lock_guard<std::mutex> lock {m_containerContextMutex};
    m_lastContainerId = containerId;
    m_lastContainerBlock = block;
    return block;
}

std::pair<nlohmann::json, uint64_t> Syscollector::ecsData(const nlohmann::json& data, const std::string& table, bool createFields)
{
    nlohmann::json ret;
    uint64_t document_version = 0;

    if (table == OS_TABLE)
    {
        ret = ecsSystemData(data, createFields);
    }
    else if (table == HW_TABLE)
    {
        ret = ecsHardwareData(data, createFields);
    }
    else if (table == HOTFIXES_TABLE)
    {
        ret = ecsHotfixesData(data, createFields);
    }
    else if (table == PACKAGES_TABLE)
    {
        ret = ecsPackageData(data, createFields);
    }
    else if (table == PROCESSES_TABLE)
    {
        ret = ecsProcessesData(data, createFields);
    }
    else if (table == PORTS_TABLE)
    {
        ret = ecsPortData(data, createFields);
    }
    else if (table == NET_IFACE_TABLE)
    {
        ret = ecsNetworkInterfaceData(data, createFields);
    }
    else if (table == NET_PROTOCOL_TABLE)
    {
        ret = ecsNetworkProtocolData(data, createFields);
    }
    else if (table == NET_ADDRESS_TABLE)
    {
        ret = ecsNetworkAddressData(data, createFields);
    }
    else if (table == USERS_TABLE)
    {
        ret = ecsUsersData(data, createFields);
    }
    else if (table == GROUPS_TABLE)
    {
        ret = ecsGroupsData(data, createFields);
    }
    else if (table == SERVICES_TABLE)
    {
        ret = ecsServicesData(data, createFields);
    }
    else if (table == BROWSER_EXTENSIONS_TABLE)
    {
        ret = ecsBrowserExtensionsData(data, createFields);
    }

    // Option A (container baseline): container-sourced rows name their
    // container, and its runtime context is stored once under that id — join
    // the two and surface the result as the event's container block. Host rows
    // have an empty container_id and are untouched. DELETED events keep the
    // block because the context outlives the rows it describes: it is removed
    // only after the last of them has been swept.
    //
    // One block, with the Kubernetes context nested inside it at
    // container.kubernetes (D15). The producer has nested it since the shape
    // changed, and every wazuh-states-* template is dynamic:strict and rejects
    // a second top-level "kubernetes" sibling, so lifting one here could only
    // ever have produced a document the indexer refuses.
    if (data.contains(CONTAINER_ID_COLUMN) && data[CONTAINER_ID_COLUMN].is_string())
    {
        const auto& containerId = data[CONTAINER_ID_COLUMN].get_ref<const std::string&>();

        if (!containerId.empty())
        {
            const auto block = containerContextBlock(containerId);

            if (!block.is_null())
            {
                ret["container"] = block;
            }
        }
    }

    if (createFields)
    {
        setJsonField(ret, data, "/checksum/hash/sha1", "checksum", true);

        // Add state modified_at and version fields for stateful events only
        nlohmann::json state;
        state["modified_at"] = Utils::getCurrentISO8601();

        // Include document_version field in state for synchronization
        if (data.contains("version"))
        {
            document_version = data["version"].get<uint64_t>();
            state["document_version"] = document_version;
        }

        ret["state"] = state;
    }

    return {ret, document_version};
}

nlohmann::json Syscollector::ecsSystemData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonField(ret, originalData, "/host/architecture", "architecture", createFields);
    setJsonField(ret, originalData, "/host/hostname", "hostname", createFields);
    setJsonField(ret, originalData, "/host/os/build", "os_build", createFields);
    setJsonField(ret, originalData, "/host/os/codename", "os_codename", createFields);
    setJsonField(ret, originalData, "/host/os/display_version", "os_display_version", createFields);
    setJsonField(ret, originalData, "/host/os/full", "os_full", createFields);
    setJsonField(ret, originalData, "/host/os/kernel", "os_kernel_release", createFields);
    setJsonField(ret, originalData, "/host/os/major", "os_major", createFields);
    setJsonField(ret, originalData, "/host/os/minor", "os_minor", createFields);
    setJsonField(ret, originalData, "/host/os/name", "os_name", createFields);
    setJsonField(ret, originalData, "/host/os/type", "os_type", createFields);
    setJsonField(ret, originalData, "/host/os/patch", "os_patch", createFields);
    setJsonField(ret, originalData, "/host/os/platform", "os_platform", createFields);
    setJsonField(ret, originalData, "/host/os/version", "os_version", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsHardwareData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonField(ret, originalData, "/host/cpu/cores", "cpu_cores", createFields);
    setJsonField(ret, originalData, "/host/cpu/name", "cpu_name", createFields);

    // Convert cpu speed to integer for ECS compliance (in case it comes as float)
    if (createFields || originalData.contains("cpu_speed"))
    {
        const nlohmann::json::json_pointer pointer("/host/cpu/speed");

        if (originalData.contains("cpu_speed") && !originalData["cpu_speed"].is_null())
        {
            const auto& value = originalData["cpu_speed"];

            if (value.is_number() && value.get<double>() != 0.0)
            {
                ret[pointer] = value.get<int64_t>();
            }
            else
            {
                ret[pointer] = nullptr;
            }
        }
        else
        {
            ret[pointer] = nullptr;
        }
    }

    setJsonField(ret, originalData, "/host/memory/free", "memory_free", createFields);
    setJsonField(ret, originalData, "/host/memory/total", "memory_total", createFields);
    setJsonField(ret, originalData, "/host/memory/used", "memory_used", createFields);

    // Derived field: used over total, as a fraction between 0 and 1 (the schema stores it as a
    // scaled_float, not a 0-100 percentage). Both operands are already in this document, so it is
    // computed here instead of being collected and stored. On the delta path originalData holds
    // only the changed columns, so the key is left out entirely unless both operands are present.
    if (createFields || (originalData.contains("memory_used") && originalData.contains("memory_total")))
    {
        const nlohmann::json::json_pointer pointer("/host/memory/usage");
        const auto itUsed {originalData.find("memory_used")};
        const auto itTotal {originalData.find("memory_total")};

        if (itUsed != originalData.end() && itUsed->is_number()
                && itTotal != originalData.end() && itTotal->is_number()
                && itTotal->get<double>() > 0.0)
        {
            const auto usage {itUsed->get<double>() / itTotal->get<double>()};
            ret[pointer] = std::clamp(usage, 0.0, 1.0);
        }
        else
        {
            ret[pointer] = nullptr;
        }
    }

    setJsonField(ret, originalData, "/host/serial_number", "serial_number", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsHotfixesData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonField(ret, originalData, "/package/hotfix/name", "hotfix_name", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsPackageData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonField(ret, originalData, "/package/architecture", "architecture", createFields);
    setJsonField(ret, originalData, "/package/category", "category", createFields);
    setJsonField(ret, originalData, "/package/description", "description", createFields);
    setJsonField(ret, originalData, "/package/installed", "installed", createFields);
    setJsonField(ret, originalData, "/package/multiarch", "multiarch", createFields);
    setJsonField(ret, originalData, "/package/name", "name", createFields);
    setJsonField(ret, originalData, "/package/path", "path", createFields);
    setJsonField(ret, originalData, "/package/priority", "priority", createFields);

    // A package never occupies 0 bytes. Collectors store 0 when the size is unknown, because
    // DBSync cannot hold a NULL for this column without every comparison reporting a false
    // change, so the sentinel is translated here rather than in the collectors. Same shape as
    // /host/cpu/speed and the ports /process/pid above.
    if (createFields || originalData.contains("size"))
    {
        const nlohmann::json::json_pointer pointer("/package/size");
        const auto it {originalData.find("size")};

        if (it != originalData.end() && it->is_number() && it->get<int64_t>() > 0)
        {
            ret[pointer] = *it;
        }
        else
        {
            ret[pointer] = nullptr;
        }
    }

    setJsonField(ret, originalData, "/package/source", "source", createFields);
    setJsonField(ret, originalData, "/package/type", "type", createFields);
    setJsonField(ret, originalData, "/package/vendor", "vendor", createFields);
    setJsonField(ret, originalData, "/package/version", "version_", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsProcessesData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonFieldArrayFromJsonString(ret, originalData, "/process/args", "args", createFields);
    setJsonField(ret, originalData, "/process/args_count", "args_count", createFields);
    setJsonField(ret, originalData, "/process/command_line", "command_line", createFields);
    setJsonField(ret, originalData, "/process/name", "name", createFields);
    setJsonField(ret, originalData, "/process/parent/pid", "parent_pid", createFields);

    // Convert pid from string to integer for ECS compliance
    if (createFields || originalData.contains("pid"))
    {
        const nlohmann::json::json_pointer pointer("/process/pid");

        // LCOV_EXCL_START
        if (originalData.contains("pid") && originalData["pid"] != EMPTY_VALUE && originalData["pid"] != UNKNOWN_VALUE)
        {
            try
            {
                ret[pointer] = std::stoll(originalData["pid"].get<std::string>());
            }
            catch (...)
            {
                ret[pointer] = nullptr;
            }
        }
        else
        {
            ret[pointer] = nullptr;
        }

        // LCOV_EXCL_STOP
    }

    setJsonField(ret, originalData, "/process/start", "start", createFields);
    setJsonField(ret, originalData, "/process/state", "state", createFields);
    setJsonField(ret, originalData, "/process/stime", "stime", createFields);
    setJsonField(ret, originalData, "/process/utime", "utime", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsPortData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonFieldArray(ret, originalData, "/destination/ip", "destination_ip", createFields);
    setJsonField(ret, originalData, "/destination/port", "destination_port", createFields);

    // LCOV_EXCL_START
    // Convert inode from number to string for ECS compliance
    if (createFields || originalData.contains("file_inode"))
    {
        const nlohmann::json::json_pointer pointer("/file/inode");

        if (originalData.contains("file_inode") && !originalData["file_inode"].is_null())
        {
            const auto& value = originalData["file_inode"];

            if (value.is_number())
            {
                ret[pointer] = std::to_string(value.get<int64_t>());
            }
            else if (value.is_string())
            {
                ret[pointer] = value.get<std::string>();
            }
            else
            {
                ret[pointer] = nullptr;
            }
        }
        else
        {
            ret[pointer] = nullptr;
        }
    }

    // LCOV_EXCL_STOP

    setJsonField(ret, originalData, "/host/network/egress/queue", "host_network_egress_queue", createFields);
    setJsonField(ret, originalData, "/host/network/ingress/queue", "host_network_ingress_queue", createFields);
    setJsonField(ret, originalData, "/interface/state", "interface_state", createFields);
    setJsonField(ret, originalData, "/network/transport", "network_transport", createFields);
    setJsonField(ret, originalData, "/process/name", "process_name", createFields);

    // process_pid: -1 marks an unresolved owner (see portLinuxWrapper.h); emit null instead of
    // a value that would look like a real pid.
    if (createFields || originalData.contains("process_pid"))
    {
        const nlohmann::json::json_pointer pointer("/process/pid");

        if (originalData.contains("process_pid") && originalData["process_pid"].is_number() &&
                originalData["process_pid"].get<int32_t>() != -1)
        {
            ret[pointer] = originalData["process_pid"];
        }
        else
        {
            ret[pointer] = nullptr;
        }
    }

    setJsonFieldArray(ret, originalData, "/source/ip", "source_ip", createFields);
    setJsonField(ret, originalData, "/source/port", "source_port", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsNetworkInterfaceData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonFieldArray(ret, originalData, "/host/mac", "host_mac", createFields);
    setJsonField(ret, originalData, "/host/network/ingress/bytes", "host_network_ingress_bytes", createFields);
    setJsonField(ret, originalData, "/host/network/ingress/drops", "host_network_ingress_drops", createFields);
    setJsonField(ret, originalData, "/host/network/ingress/errors", "host_network_ingress_errors", createFields);
    setJsonField(ret, originalData, "/host/network/ingress/packets", "host_network_ingress_packages", createFields);
    setJsonField(ret, originalData, "/host/network/egress/bytes", "host_network_egress_bytes", createFields);
    setJsonField(ret, originalData, "/host/network/egress/drops", "host_network_egress_drops", createFields);
    setJsonField(ret, originalData, "/host/network/egress/errors", "host_network_egress_errors", createFields);
    setJsonField(ret, originalData, "/host/network/egress/packets", "host_network_egress_packages", createFields);
    setJsonField(ret, originalData, "/interface/alias", "interface_alias", createFields);

    // Discard invalid MTU values: 4294967295 (UINT32_MAX) is reported by Windows and 0 by UNIX
    // when the MTU is not available
    if (createFields || originalData.contains("interface_mtu"))
    {
        const nlohmann::json::json_pointer pointer("/interface/mtu");

        if (originalData.contains("interface_mtu") && originalData["interface_mtu"].is_number() &&
                originalData["interface_mtu"].get<int64_t>() != UINT32_MAX &&
                originalData["interface_mtu"].get<int64_t>() != 0)
        {
            ret[pointer] = originalData["interface_mtu"];
        }
        else
        {
            ret[pointer] = nullptr;
        }
    }

    setJsonField(ret, originalData, "/interface/name", "interface_name", createFields);
    setJsonField(ret, originalData, "/interface/state", "interface_state", createFields);
    setJsonField(ret, originalData, "/interface/type", "interface_type", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsNetworkProtocolData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonField(ret, originalData, "/interface/name", "interface_name", createFields);
    setJsonField(ret, originalData, "/network/dhcp", "network_dhcp", createFields, true);
    setJsonFieldArray(ret, originalData, "/network/gateway", "network_gateway", createFields);

    // LCOV_EXCL_START
    // Convert metric from string to integer for ECS compliance
    if (createFields || originalData.contains("network_metric"))
    {
        const nlohmann::json::json_pointer pointer("/network/metric");

        if (originalData.contains("network_metric") && !originalData["network_metric"].is_null()
                && originalData["network_metric"] != EMPTY_VALUE && originalData["network_metric"] != UNKNOWN_VALUE)
        {
            const auto& value = originalData["network_metric"];

            if (value.is_string())
            {
                try
                {
                    ret[pointer] = std::stoll(value.get<std::string>());
                }
                catch (...)
                {
                    ret[pointer] = nullptr;
                }
            }
            else if (value.is_number())
            {
                ret[pointer] = value.get<int64_t>();
            }
            else
            {
                ret[pointer] = nullptr;
            }
        }
        else
        {
            ret[pointer] = nullptr;
        }
    }

    // LCOV_EXCL_STOP

    setJsonField(ret, originalData, "/network/type", "network_type", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsNetworkAddressData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonField(ret, originalData, "/interface/name", "interface_name", createFields);
    setJsonFieldArray(ret, originalData, "/network/broadcast", "network_broadcast", createFields);
    setJsonFieldArray(ret, originalData, "/network/ip", "network_ip", createFields);
    setJsonFieldArray(ret, originalData, "/network/netmask", "network_netmask", createFields);

    // Convert network type from number to string for ECS compliance
    if (createFields || originalData.contains("network_type"))
    {
        const nlohmann::json::json_pointer pointer("/network/type");

        // LCOV_EXCL_START
        if (originalData.contains("network_type") && !originalData["network_type"].is_null())
        {
            const auto& value = originalData["network_type"];

            if (value.is_number())
            {
                ret[pointer] = std::to_string(value.get<int64_t>());
            }
            else if (value.is_string())
            {
                ret[pointer] = value.get<std::string>();
            }
            else
            {
                ret[pointer] = nullptr;
            }
        }
        else
        {
            ret[pointer] = nullptr;
        }

        // LCOV_EXCL_STOP
    }

    return ret;
}

nlohmann::json Syscollector::ecsUsersData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonFieldArray(ret, originalData, "/host/ip", "host_ip", createFields);
    setJsonField(ret, originalData, "/login/status", "login_status", createFields, true);
    setJsonField(ret, originalData, "/login/tty", "login_tty", createFields);
    setJsonField(ret, originalData, "/login/type", "login_type", createFields);
    setJsonField(ret, originalData, "/process/pid", "process_pid", createFields);
    setJsonField(ret, originalData, "/user/auth_failures/count", "user_auth_failed_count", createFields);
    setJsonField(ret, originalData, "/user/auth_failures/timestamp", "user_auth_failed_timestamp", createFields);
    setJsonField(ret, originalData, "/user/created", "user_created", createFields);
    setJsonField(ret, originalData, "/user/full_name", "user_full_name", createFields);
    setJsonField(ret, originalData, "/user/group/id", "user_group_id", createFields);
    setJsonField(ret, originalData, "/user/group/id_signed", "user_group_id_signed", createFields);
    setJsonFieldArray(ret, originalData, "/user/groups", "user_groups", createFields);
    setJsonField(ret, originalData, "/user/home", "user_home", createFields);

    // Convert user_id from number to string for ECS compliance
    if (createFields || originalData.contains("user_id"))
    {
        const nlohmann::json::json_pointer pointer("/user/id");

        if (originalData.contains("user_id"))
        {
            const auto& value = originalData["user_id"];

            if (value.is_number())
            {
                ret[pointer] = std::to_string(value.get<int>());
            }
            else
            {
                ret[pointer] = value;
            }
        }
        else
        {
            ret[pointer] = nullptr;
        }
    }

    setJsonField(ret, originalData, "/user/is_hidden", "user_is_hidden", createFields, true);
    setJsonField(ret, originalData, "/user/is_remote", "user_is_remote", createFields, true);
    setJsonField(ret, originalData, "/user/last_login", "user_last_login", createFields);
    setJsonField(ret, originalData, "/user/name", "user_name", createFields);
    setJsonField(ret, originalData, "/user/password/expiration_date", "user_password_expiration_date", createFields);
    setJsonField(ret, originalData, "/user/password/hash_algorithm", "user_password_hash_algorithm", createFields);
    setJsonField(ret, originalData, "/user/password/inactive_days", "user_password_inactive_days", createFields);
    setJsonField(ret, originalData, "/user/password/last_change", "user_password_last_change", createFields);
    setJsonField(ret, originalData, "/user/password/max_days_between_changes", "user_password_max_days_between_changes", createFields);
    setJsonField(ret, originalData, "/user/password/min_days_between_changes", "user_password_min_days_between_changes", createFields);
    setJsonField(ret, originalData, "/user/password/status", "user_password_status", createFields);
    setJsonField(ret, originalData, "/user/password/warning_days_before_expiration", "user_password_warning_days_before_expiration", createFields);
    setJsonFieldArray(ret, originalData, "/user/roles", "user_roles", createFields);
    setJsonField(ret, originalData, "/user/shell", "user_shell", createFields);
    setJsonField(ret, originalData, "/user/type", "user_type", createFields);
    setJsonField(ret, originalData, "/user/uid_signed", "user_uid_signed", createFields);
    setJsonField(ret, originalData, "/user/uuid", "user_uuid", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsGroupsData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonField(ret, originalData, "/group/description", "group_description", createFields);
    setJsonField(ret, originalData, "/group/id", "group_id", createFields);
    setJsonField(ret, originalData, "/group/id_signed", "group_id_signed", createFields);
    setJsonField(ret, originalData, "/group/is_hidden", "group_is_hidden", createFields, true);
    setJsonField(ret, originalData, "/group/name", "group_name", createFields);
    setJsonFieldArray(ret, originalData, "/group/users", "group_users", createFields);
    setJsonField(ret, originalData, "/group/uuid", "group_uuid", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsServicesData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonField(ret, originalData, "/error/log/file/path", "error_log_file_path", createFields);
    setJsonField(ret, originalData, "/file/path", "file_path", createFields);
    setJsonField(ret, originalData, "/log/file/path", "log_file_path", createFields);
    setJsonFieldArrayFromJsonString(ret, originalData, "/process/args", "process_args", createFields);
    setJsonField(ret, originalData, "/process/executable", "process_executable", createFields);
    setJsonField(ret, originalData, "/process/group/name", "process_group_name", createFields);
    setJsonField(ret, originalData, "/process/pid", "process_pid", createFields);
    setJsonField(ret, originalData, "/process/root_directory", "process_root_dir", createFields);
    setJsonField(ret, originalData, "/process/user/name", "process_user_name", createFields);
    setJsonField(ret, originalData, "/process/working_directory", "process_working_dir", createFields);
    setJsonField(ret, originalData, "/service/address", "service_address", createFields);
    setJsonField(ret, originalData, "/service/description", "service_description", createFields);
    setJsonField(ret, originalData, "/service/enabled", "service_enabled", createFields);
    setJsonField(ret, originalData, "/service/exit_code", "service_exit_code", createFields);
    setJsonField(ret, originalData, "/service/following", "service_following", createFields);
    setJsonField(ret, originalData, "/service/frequency", "service_frequency", createFields);
    setJsonField(ret, originalData, "/service/id", "service_id", createFields);
    setJsonField(ret, originalData, "/service/inetd_compatibility", "service_inetd_compatibility", createFields, true);
    setJsonField(ret, originalData, "/service/name", "service_name", createFields);
    setJsonField(ret, originalData, "/service/object_path", "service_object_path", createFields);
    setJsonField(ret, originalData, "/service/restart", "service_restart", createFields);
    setJsonField(ret, originalData, "/service/start_type", "service_start_type", createFields);
    setJsonField(ret, originalData, "/service/starts/on_mount", "service_starts_on_mount", createFields, true);
    setJsonFieldArrayFromJsonString(ret, originalData, "/service/starts/on_not_empty_directory", "service_starts_on_not_empty_directory", createFields);
    setJsonFieldArrayFromJsonString(ret, originalData, "/service/starts/on_path_modified", "service_starts_on_path_modified", createFields);
    setJsonField(ret, originalData, "/service/state", "service_state", createFields);
    setJsonField(ret, originalData, "/service/sub_state", "service_sub_state", createFields);
    setJsonField(ret, originalData, "/service/target/address", "service_target_address", createFields);

    // Convert service_target_ephemeral_id from number to string for ECS compliance
    if (createFields || originalData.contains("service_target_ephemeral_id"))
    {
        const nlohmann::json::json_pointer pointer("/service/target/ephemeral_id");

        if (originalData.contains("service_target_ephemeral_id"))
        {
            const auto& value = originalData["service_target_ephemeral_id"];

            if (value == EMPTY_VALUE || value == UNKNOWN_VALUE)
            {
                ret[pointer] = value;
            }
            else if (value.is_number())
            {
                ret[pointer] = std::to_string(value.get<int>());
            }
            else
            {
                ret[pointer] = value;
            }
        }
        else
        {
            ret[pointer] = nullptr;
        }
    }

    setJsonField(ret, originalData, "/service/target/type", "service_target_type", createFields);
    setJsonField(ret, originalData, "/service/type", "service_type", createFields);
    setJsonField(ret, originalData, "/service/win32_exit_code", "service_win32_exit_code", createFields);

    return ret;
}

nlohmann::json Syscollector::ecsBrowserExtensionsData(const nlohmann::json& originalData, bool createFields)
{
    nlohmann::json ret;

    setJsonField(ret, originalData, "/browser/name", "browser_name", createFields);
    setJsonField(ret, originalData, "/browser/profile/name", "browser_profile_name", createFields);
    setJsonField(ret, originalData, "/browser/profile/path", "browser_profile_path", createFields);
    setJsonField(ret, originalData, "/browser/profile/referenced", "browser_profile_referenced", createFields, true);
    setJsonField(ret, originalData, "/file/hash/sha256", "file_hash_sha256", createFields);
    setJsonField(ret, originalData, "/package/autoupdate", "package_autoupdate", createFields, true);
    setJsonField(ret, originalData, "/package/build_version", "package_build_version", createFields);
    setJsonField(ret, originalData, "/package/description", "package_description", createFields);
    setJsonField(ret, originalData, "/package/enabled", "package_enabled", createFields, true);
    setJsonField(ret, originalData, "/package/from_webstore", "package_from_webstore", createFields, true);
    setJsonField(ret, originalData, "/package/id", "package_id", createFields);

    // package_installed is kept as the raw collector string through dbsync (TEXT column,
    // compared/stored as-is) and only converted to an epoch integer here, for ECS compatibility.
    if (createFields || originalData.contains("package_installed"))
    {
        const nlohmann::json::json_pointer pointer("/package/installed");
        nlohmann::json installed;

        if (originalData.contains("package_installed") && originalData["package_installed"].is_string())
        {
            const auto& timestampStr = originalData["package_installed"].get<std::string>();

            if (!timestampStr.empty() && timestampStr != " " && timestampStr != "0")
            {
                try
                {
                    installed = std::stoll(timestampStr);
                }
                catch (const std::exception&)
                {
                    installed = nullptr;
                }
            }
        }

        ret[pointer] = installed;
    }

    setJsonField(ret, originalData, "/package/name", "package_name", createFields);
    setJsonField(ret, originalData, "/package/path", "package_path", createFields);
    setJsonFieldArray(ret, originalData, "/package/permissions", "package_permissions", createFields);
    setJsonField(ret, originalData, "/package/persistent", "package_persistent", createFields, true);
    setJsonField(ret, originalData, "/package/reference", "package_reference", createFields);
    setJsonField(ret, originalData, "/package/type", "package_type", createFields);
    setJsonField(ret, originalData, "/package/vendor", "package_vendor", createFields);
    setJsonField(ret, originalData, "/package/version", "package_version_", createFields);
    setJsonField(ret, originalData, "/package/visible", "package_visible", createFields, true);
    setJsonField(ret, originalData, "/user/id", "user_id", createFields);

    return ret;
}

nlohmann::json Syscollector::getHardwareData()
{
    nlohmann::json ret;
    ret[0] = m_spInfo->hardware();
    sanitizeJsonValue(ret[0]);

    auto checksumInput = ret[0];
    eraseVolatileFields(checksumInput, HW_TABLE);
    ret[0]["checksum"] = getItemChecksum(checksumInput);
    return ret;
}

void Syscollector::scanHardware()
{
    if (m_hardware)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting hardware scan");
        const auto& hwData{getHardwareData()};
        updateChanges(HW_TABLE, hwData);
        m_logFunction(LOG_DEBUG_VERBOSE, "Ending hardware scan");
    }
}

nlohmann::json Syscollector::getOSData()
{
    nlohmann::json ret;
    ret[0] = m_spInfo->os();
    // Not sent since host.os.kernel became the release alone. Stored, a change in either (e.g. a
    // rebuilt kernel with the same release) would report a modified row with nothing new in it.
    ret[0].erase("os_kernel_name");
    ret[0].erase("os_kernel_version");
    sanitizeJsonValue(ret[0]);
    ret[0]["checksum"] = getItemChecksum(ret[0]);
    return ret;
}

void Syscollector::scanOs()
{
    if (m_os)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting os scan");
        const auto& osData{getOSData()};
        updateChanges(OS_TABLE, osData);
        m_logFunction(LOG_DEBUG_VERBOSE, "Ending os scan");
    }
}

nlohmann::json Syscollector::getNetworkData()
{
    nlohmann::json ret;
    auto networks = m_spInfo->networks();
    nlohmann::json ifaceTableDataList {};
    nlohmann::json protoTableDataList {};
    nlohmann::json addressTableDataList {};
    constexpr auto IPV4 { 0 };
    constexpr auto IPV6 { 1 };
    static const std::map<int, std::string> IP_TYPE
    {
        { IPV4, "ipv4" },
        { IPV6, "ipv6" }
    };

    if (!networks.is_null())
    {
        sanitizeJsonValue(networks);
        const auto& itIface { networks.find("iface") };

        if (networks.end() != itIface)
        {
            for (const auto& item : itIface.value())
            {
                // An incomplete interface is skipped so it does not abort the whole network scan.
                try
                {
                    std::vector<nlohmann::json> protoRows;
                    std::vector<nlohmann::json> addressRows;

                    // Split the resulting networks data into the specific DB tables
                    // "dbsync_network_iface" table data to update and notify
                    nlohmann::json ifaceTableData {};
                    ifaceTableData["interface_name"]                = item.at("interface_name");
                    ifaceTableData["interface_alias"]               = item.at("interface_alias");
                    ifaceTableData["interface_type"]                = item.at("interface_type");
                    ifaceTableData["interface_state"]               = item.at("interface_state");
                    ifaceTableData["interface_mtu"]                 = item.at("interface_mtu");
                    ifaceTableData["host_mac"]                      = item.at("host_mac");
                    ifaceTableData["host_network_egress_packages"]  = item.at("host_network_egress_packages");
                    ifaceTableData["host_network_ingress_packages"] = item.at("host_network_ingress_packages");
                    ifaceTableData["host_network_egress_errors"]    = item.at("host_network_egress_errors");
                    ifaceTableData["host_network_ingress_errors"]   = item.at("host_network_ingress_errors");
                    ifaceTableData["host_network_egress_bytes"]     = item.at("host_network_egress_bytes");
                    ifaceTableData["host_network_ingress_bytes"]    = item.at("host_network_ingress_bytes");
                    ifaceTableData["host_network_egress_drops"]     = item.at("host_network_egress_drops");
                    ifaceTableData["host_network_ingress_drops"]    = item.at("host_network_ingress_drops");

                    auto ifaceChecksumInput = ifaceTableData;
                    eraseVolatileFields(ifaceChecksumInput, NET_IFACE_TABLE);
                    ifaceTableData["checksum"] = getItemChecksum(ifaceChecksumInput);

                    if (item.find("IPv4") != item.end())
                    {
                        // "dbsync_network_protocol" table data to update and notify
                        nlohmann::json protoTableData {};
                        protoTableData["interface_name"]  = item.at("interface_name");
                        protoTableData["network_gateway"] = item.at("network_gateway");
                        protoTableData["network_type"]    = IP_TYPE.at(IPV4);
                        protoTableData["network_dhcp"]    = item.at("IPv4").begin()->at("network_dhcp");
                        protoTableData["network_metric"]  = item.at("IPv4").begin()->at("network_metric");
                        protoTableData["checksum"]        = getItemChecksum(protoTableData);
                        protoRows.push_back(std::move(protoTableData));

                        for (auto addressTableData : item.at("IPv4"))
                        {
                            // "dbsync_network_address" table data to update and notify
                            addressTableData["interface_name"]   = item.at("interface_name");
                            addressTableData["network_type"] = IPV4;
                            addressTableData["checksum"]         = getItemChecksum(addressTableData);
                            // Remove unwanted fields for dbsync_network_address table
                            addressTableData.erase("network_dhcp");
                            addressTableData.erase("network_metric");

                            addressRows.push_back(std::move(addressTableData));
                        }
                    }

                    if (item.find("IPv6") != item.end())
                    {
                        // "dbsync_network_protocol" table data to update and notify
                        nlohmann::json protoTableData {};
                        protoTableData["interface_name"]  = item.at("interface_name");
                        protoTableData["network_gateway"] = item.at("network_gateway6");
                        protoTableData["network_type"]    = IP_TYPE.at(IPV6);
                        protoTableData["network_dhcp"]    = item.at("IPv6").begin()->at("network_dhcp");
                        protoTableData["network_metric"]  = item.at("IPv6").begin()->at("network_metric");
                        protoTableData["checksum"]        = getItemChecksum(protoTableData);
                        protoRows.push_back(std::move(protoTableData));

                        for (auto addressTableData : item.at("IPv6"))
                        {
                            // "dbsync_network_address" table data to update and notify
                            addressTableData["interface_name"]   = item.at("interface_name");
                            addressTableData["network_type"] = IPV6;
                            addressTableData["checksum"]         = getItemChecksum(addressTableData);
                            // Remove unwanted fields for dbsync_network_address table
                            addressTableData.erase("network_dhcp");
                            addressTableData.erase("network_metric");

                            addressRows.push_back(std::move(addressTableData));
                        }
                    }

                    ifaceTableDataList.push_back(std::move(ifaceTableData));

                    for (auto& row : protoRows)
                    {
                        protoTableDataList.push_back(std::move(row));
                    }

                    for (auto& row : addressRows)
                    {
                        addressTableDataList.push_back(std::move(row));
                    }
                }
                catch (const std::exception& e)
                {
                    m_logFunction(LOG_WARNING, "Skipping network interface with incomplete data (" + std::string{e.what()} + "): " + item.dump());
                }
            }

            ret[NET_IFACE_TABLE] = std::move(ifaceTableDataList);
            ret[NET_PROTOCOL_TABLE] = std::move(protoTableDataList);
            ret[NET_ADDRESS_TABLE] = std::move(addressTableDataList);
        }
    }

    return ret;
}

void Syscollector::scanNetwork()
{
    if (m_network)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting network scan");

        const auto networkData(getNetworkData());

        if (!networkData.is_null())
        {
            const auto itIface { networkData.find(NET_IFACE_TABLE) };

            if (itIface != networkData.end())
            {
                updateChanges(NET_IFACE_TABLE, itIface.value());
            }

            const auto itProtocol { networkData.find(NET_PROTOCOL_TABLE) };

            if (itProtocol != networkData.end())
            {
                updateChanges(NET_PROTOCOL_TABLE, itProtocol.value());
            }

            const auto itAddress { networkData.find(NET_ADDRESS_TABLE) };

            if (itAddress != networkData.end())
            {
                updateChanges(NET_ADDRESS_TABLE, itAddress.value());
            }
        }

        m_logFunction(LOG_DEBUG_VERBOSE, "Ending network scan");
    }
}

void Syscollector::scanPackages()
{
    if (m_packages)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting packages scan");

        // A scan that cannot measure a package's size leaves the value out, so the stored one is
        // kept. The record reported to the inventory is built only from what the scan carried,
        // though, so leaving it out there would report the package as having no size while the
        // database still holds the real one, and no later scan would correct it. The sizes already
        // known are therefore read once here and put back into any record that arrives without one.
        // This runs before the transaction opens: reading the same tables from inside it would be
        // querying a database that is midway through being written.
        std::map<std::string, int64_t> knownSizes;
        {
            auto sizeQuery = SelectQuery::builder()
                             .table(PACKAGES_TABLE)
                             .columnList({"name", "version_", "architecture", "type", "path", "size"})
                             .build();

            const auto sizeCallback
            {
                [&knownSizes](ReturnTypeCallback returnType, const nlohmann::json & row)
                {
                    if (SELECTED == returnType)
                    {
                        const auto it {row.find("size")};

                        if (it != row.end() && it->is_number())
                        {
                            knownSizes[packageKey(row)] = it->get<int64_t>();
                        }
                    }
                }
            };

            try
            {
                m_spDBSync->selectRows(sizeQuery.query(), sizeCallback);
            }
            // LCOV_EXCL_START
            catch (const std::exception& ex)
            {
                // Without the stored sizes a package that cannot be measured reports none, which is
                // the behaviour this guards against, so say so rather than fail the whole scan.
                m_logFunction(LOG_WARNING,
                              std::string{"Could not read the stored package sizes: "} + ex.what());
            }

            // LCOV_EXCL_STOP
        }

        const auto callback
        {
            [this](ReturnTypeCallback result, const nlohmann::json & data)
            {
                notifyChange(result, data, PACKAGES_TABLE, m_notify);
            }
        };
        DBSyncTxn txn
        {
            m_spDBSync->handle(),
            scopedTxnTables(nlohmann::json{PACKAGES_TABLE}, HOST_CONTAINER_ID),
            0,
            QUEUE_SIZE,
            callback
        };
        m_spInfo->packages([this, &txn, &knownSizes](nlohmann::json & rawData)
        {
            nlohmann::json input;

            sanitizeJsonValue(rawData);
            rawData[CONTAINER_ID_COLUMN] = HOST_CONTAINER_ID;

            auto checksumInput = rawData;
            eraseVolatileFields(checksumInput, PACKAGES_TABLE);
            rawData["checksum"] = getRowChecksum(checksumInput);

            input["table"] = PACKAGES_TABLE;
            m_spNormalizer->normalize("packages", rawData);
            m_spNormalizer->removeExcluded("packages", rawData);

            if (!rawData.empty())
            {
                // Inside this guard on purpose: removeExcluded empties the row for a package the
                // configuration excludes, and putting a size into an emptied row would report a
                // package that should not be reported at all. After normalising, too, because that
                // is what decides the values the row is stored under, so the identity used for the
                // lookup has to be the normalised one. Restoring the stored size changes nothing
                // the database compares, since it is the value already held, but it keeps the
                // reported record truthful.
                if (!rawData.contains("size"))
                {
                    const auto known {knownSizes.find(packageKey(rawData))};

                    if (known != knownSizes.end())
                    {
                        rawData["size"] = known->second;
                    }
                }

                input["data"] = nlohmann::json::array( { rawData } );
                input["options"]["return_old_data"] = true;

                txn.syncTxnRow(input);
            }
        });
        txn.getDeletedRows(callback);

        m_logFunction(LOG_DEBUG_VERBOSE, "Ending packages scan");
    }
}

void Syscollector::scanHotfixes()
{
    if (m_hotfixes)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting hotfixes scan");
        auto hotfixes = m_spInfo->hotfixes();

        if (!hotfixes.is_null())
        {
            sanitizeJsonValue(hotfixes);

            for (auto& hotfix : hotfixes)
            {
                hotfix["checksum"] = getItemChecksum(hotfix);
            }

            updateChanges(HOTFIXES_TABLE, hotfixes);
        }

        m_logFunction(LOG_DEBUG_VERBOSE, "Ending hotfixes scan");
    }
}

nlohmann::json Syscollector::getPortsData()
{
    nlohmann::json ret;
    constexpr auto PORT_LISTENING_STATE { "listening" };
    constexpr auto TCP_PROTOCOL { "tcp" };
    constexpr auto UDP_PROTOCOL { "udp" };
    auto data(m_spInfo->ports());

    const std::vector<std::string> PORTS_ITEM_ID_FIELDS {"file_inode", "network_transport", "source_ip", "source_port"};

    if (!data.is_null())
    {
        sanitizeJsonValue(data);
        std::unordered_set<std::string> seenItemIds;
        seenItemIds.reserve(data.size());

        for (auto& item : data)
        {
            const auto protocol { item.at("network_transport").get_ref<const std::string&>() };

            if (Utils::startsWith(protocol, TCP_PROTOCOL))
            {
                // All ports.
                if (m_portsAll)
                {
                    const auto& itemId { getItemId(item, PORTS_ITEM_ID_FIELDS) };

                    if (seenItemIds.insert(itemId).second)
                    {
                        item["checksum"] = getItemChecksum(item);
                        item["item_id"] = itemId;
                        ret.push_back(item);
                    }
                }
                else
                {
                    // Only listening ports.
                    const auto isListeningState { item.at("interface_state") == PORT_LISTENING_STATE };

                    if (isListeningState)
                    {
                        const auto& itemId { getItemId(item, PORTS_ITEM_ID_FIELDS) };

                        if (seenItemIds.insert(itemId).second)
                        {
                            item["checksum"] = getItemChecksum(item);
                            item["item_id"] = itemId;
                            ret.push_back(item);
                        }
                    }
                }
            }
            else if (Utils::startsWith(protocol, UDP_PROTOCOL))
            {
                const auto& itemId { getItemId(item, PORTS_ITEM_ID_FIELDS) };

                if (seenItemIds.insert(itemId).second)
                {
                    item["checksum"] = getItemChecksum(item);
                    item["item_id"] = itemId;
                    ret.push_back(item);
                }
            }
        }
    }

    return ret;
}

void Syscollector::scanPorts()
{
    if (m_ports)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting ports scan");
        const auto& portsData { getPortsData() };
        updateChanges(PORTS_TABLE, portsData);
        m_logFunction(LOG_DEBUG_VERBOSE, "Ending ports scan");
    }
}

void Syscollector::scanProcesses()
{
    if (m_processes)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting processes scan");

        const auto callback
        {
            [this](ReturnTypeCallback result, const nlohmann::json & data)
            {
                notifyChange(result, data, PROCESSES_TABLE, m_notify);
            }
        };
        DBSyncTxn txn
        {
            m_spDBSync->handle(),
            scopedTxnTables(nlohmann::json{PROCESSES_TABLE}, HOST_CONTAINER_ID),
            0,
            QUEUE_SIZE,
            callback
        };
        // A record with no start time is one the Windows collector could not read the process
        // times for, whether because no handle opened or because GetProcessTimes failed. The
        // other collectors always set it, so this counter stays at zero there.
        std::size_t processesWithoutStartTime { 0 };

        m_spInfo->processes([this, &txn, &processesWithoutStartTime](nlohmann::json & rawData)
        {
            nlohmann::json input;

            sanitizeJsonValue(rawData);
            rawData[CONTAINER_ID_COLUMN] = HOST_CONTAINER_ID;

            if (!rawData.contains("start"))
            {
                ++processesWithoutStartTime;
            }

            auto checksumInput = rawData;
            eraseVolatileFields(checksumInput, PROCESSES_TABLE);
            rawData["checksum"] = getRowChecksum(checksumInput);

            input["table"] = PROCESSES_TABLE;
            input["data"] = nlohmann::json::array( { rawData } );
            input["options"]["return_old_data"] = true;

            txn.syncTxnRow(input);
        });
        txn.getDeletedRows(callback);

        if (processesWithoutStartTime > 0)
        {
            m_logFunction(LOG_DEBUG_VERBOSE,
                          std::to_string(processesWithoutStartTime) +
                          " process(es) reported without process start time");
        }

        m_logFunction(LOG_DEBUG_VERBOSE, "Ending processes scan");
    }
}

nlohmann::json Syscollector::getGroupsData()
{
    nlohmann::json ret;
    auto groups = m_spInfo->groups();

    if (!groups.is_null())
    {
        for (auto& group : groups)
        {
            sanitizeJsonValue(group);
            group["checksum"] = getItemChecksum(group);
            ret.push_back(std::move(group));
        }
    }

    return ret;
}

nlohmann::json Syscollector::getUsersData()
{
    nlohmann::json ret;
    auto users = m_spInfo->users();

    if (!users.is_null())
    {
        for (auto& user : users)
        {
            sanitizeJsonValue(user);
            user["checksum"] = getItemChecksum(user);
            ret.push_back(std::move(user));
        }
    }

    return ret;
}

nlohmann::json Syscollector::getServicesData()
{
    nlohmann::json ret;
    auto services = m_spInfo->services();

    if (!services.is_null())
    {
        for (auto& service : services)
        {
            sanitizeJsonValue(service);
            service["checksum"] = getItemChecksum(service);
            ret.push_back(std::move(service));
        }
    }

    return ret;
}

nlohmann::json Syscollector::getBrowserExtensionsData()
{
    nlohmann::json ret;
    auto extensions = m_spInfo->browserExtensions();

    if (!extensions.is_null())
    {
        for (auto& extension : extensions)
        {
            sanitizeJsonValue(extension);
            extension["checksum"] = getItemChecksum(extension);
            ret.push_back(std::move(extension));
        }
    }

    return ret;
}

void Syscollector::scanGroups()
{
    if (m_groups)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting groups scan");
        const auto& groupsData { getGroupsData() };
        updateChanges(GROUPS_TABLE, groupsData);
        m_logFunction(LOG_DEBUG_VERBOSE, "Ending groups scan");
    }
}

void Syscollector::scanUsers()
{
    if (m_users)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting users scan");
        const auto& usersData { getUsersData() };
        updateChanges(USERS_TABLE, usersData);
        m_logFunction(LOG_DEBUG_VERBOSE, "Ending users scan");
    }
}

void Syscollector::scanServices()
{
    if (m_services)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting services scan");
        const auto& servicesData { getServicesData() };
        updateChanges(SERVICES_TABLE, servicesData);
        m_logFunction(LOG_DEBUG_VERBOSE, "Ending services scan");
    }
}

void Syscollector::scanBrowserExtensions()
{
    if (m_browserExtensions)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "Starting browser extensions scan");
        const auto& extensionsData { getBrowserExtensionsData() };
        updateChanges(BROWSER_EXTENSIONS_TABLE, extensionsData);
        m_logFunction(LOG_DEBUG_VERBOSE, "Ending browser extensions scan");
    }
}

#if defined(__linux__)
namespace
{
    // Tables the container baseline PRODUCES rows for; each container gets one
    // scoped txn per table so absent rows turn into DELETED events through the
    // same pipeline as host rows. Used by the per-container flush, where a
    // table the scanner never fills must not be handed an empty row set --
    // that would delete on every pass.
    const std::vector<std::string> CONTAINER_BASELINE_TABLES
    {
        PROCESSES_TABLE, PORTS_TABLE, USERS_TABLE, GROUPS_TABLE, PACKAGES_TABLE,
        OS_TABLE, NET_IFACE_TABLE, NET_ADDRESS_TABLE, NET_PROTOCOL_TABLE,
        SERVICES_TABLE, HW_TABLE
    };

    // The group (CB_CLASS_*) each of those tables is read with.
    unsigned containerTableClass(const std::string& table)
    {
        static const std::map<std::string, unsigned> classes
        {
            {PROCESSES_TABLE, CB_CLASS_PROCESSES}, {PORTS_TABLE, CB_CLASS_PORTS},
            {USERS_TABLE, CB_CLASS_ACCOUNTS}, {GROUPS_TABLE, CB_CLASS_ACCOUNTS},
            {PACKAGES_TABLE, CB_CLASS_PACKAGES}, {OS_TABLE, CB_CLASS_OS},
            {NET_IFACE_TABLE, CB_CLASS_NETWORK}, {NET_ADDRESS_TABLE, CB_CLASS_NETWORK},
            {NET_PROTOCOL_TABLE, CB_CLASS_NETWORK}, {SERVICES_TABLE, CB_CLASS_SERVICES},
            {HW_TABLE, CB_CLASS_HARDWARE}
        };

        const auto it = classes.find(table);
        return it == classes.end() ? 0u : it->second;
    }

    std::string containerTablesLabel(unsigned classes)
    {
        if ((classes & CB_CLASS_ALL) == CB_CLASS_ALL)
        {
            return "all tables";
        }

        static const std::vector<std::pair<unsigned, std::string>> names
        {
            {CB_CLASS_PROCESSES, "processes"}, {CB_CLASS_PORTS, "ports"}, {CB_CLASS_ACCOUNTS, "accounts"},
            {CB_CLASS_PACKAGES, "packages"}, {CB_CLASS_OS, "os"}, {CB_CLASS_NETWORK, "network"},
            {CB_CLASS_SERVICES, "services"}, {CB_CLASS_HARDWARE, "hardware"}
        };

        std::string label;

        for (const auto& [bit, name] : names)
        {
            if ((classes & bit) != 0)
            {
                label += label.empty() ? name : ", " + name;
            }
        }

        return label;
    }

    // Tables that CARRY container_id, which is a larger set than the one the
    // baseline fills: hotfixes and browser extensions have the column and the
    // scoped primary key, so a container's rows can exist there, but no
    // scanner produces them on Linux today.
    //
    // The sweeps must use this list rather than the one above. A sweep is the
    // answer to "this container is gone, remove what it left behind", and a
    // row it does not visit is a row that outlives its container -- it would
    // be left pointing at a context that the sweep has already dropped, and
    // emit the context-less DELETE this whole design exists to prevent.
    const std::vector<std::string> CONTAINER_SCOPED_TABLES
    {
        PROCESSES_TABLE, PORTS_TABLE, USERS_TABLE, GROUPS_TABLE, PACKAGES_TABLE,
        OS_TABLE, NET_IFACE_TABLE, NET_ADDRESS_TABLE, NET_PROTOCOL_TABLE,
        SERVICES_TABLE, HW_TABLE, HOTFIXES_TABLE, BROWSER_EXTENSIONS_TABLE
    };

    std::set<std::string> storedContainerIds(DBSync& db)
    {
        std::set<std::string> ids;

        for (const auto& table : CONTAINER_SCOPED_TABLES)
        {
            const auto selectCallback = [&ids](ReturnTypeCallback result, const nlohmann::json & data)
            {
                if (result == SELECTED && data.contains(CONTAINER_ID_COLUMN) && data.at(CONTAINER_ID_COLUMN).is_string())
                {
                    const auto& id = data.at(CONTAINER_ID_COLUMN).get_ref<const std::string&>();

                    if (!id.empty())
                    {
                        ids.insert(id);
                    }
                }
            };

            // DISTINCT so the engine returns at most one row per container instead
            // of one row per stored inventory row.
            auto selectQuery = SelectQuery::builder()
                               .table(table)
                               .columnList({CONTAINER_ID_COLUMN})
                               .rowFilter("WHERE container_id != ''")
                               .distinctOpt(true)
                               .build();
            db.selectRows(selectQuery.query(), selectCallback);
        }

        return ids;
    }
}
#endif

/// Deletes the rows of every container present in the database but absent from
/// `keep`, emitting their DELETED events through the normal scoped-transaction
/// path. Returns how many containers were swept.
///
/// Callers pass the set of containers that still EXIST (not the set that
/// produced rows this scan) — a container that is merely stopped produces no
/// rows but must keep its state so a restart resumes diffing against it rather
/// than re-seeding from empty. Passing an empty set therefore removes ALL
/// container rows, which is what the disabled-collector path wants.
/// Stores one container's context, so its rows can reference it instead of
/// each carrying a copy. Returns false if it could not be stored.
///
/// Skipped when the context has not changed since this process last wrote it.
/// Compared as a string rather than hashed: the comparison is a length check
/// and a memcmp, which costs less than a digest of the same bytes and cannot
/// collide. One comparison per container per scan, not per row.
///
/// Not written through a DBSync transaction. The table is never named in one,
/// so it has no status column and no scoped sweep can reach it — its lifetime
/// is managed explicitly, next to the sweeps that delete the rows pointing at
/// it. table_metadata is driven the same way.
bool Syscollector::storeContainerContext(const std::string& containerId, const std::string& contextJson)
{
#if defined(__linux__)

    if (containerId.empty())
    {
        return false;
    }

    {
        std::lock_guard<std::mutex> lock {m_containerContextMutex};
        const auto it = m_containerContexts.find(containerId);

        if (it != m_containerContexts.end() && it->second == contextJson)
        {
            return true;
        }
    }

    try
    {
        nlohmann::json row;
        row[CONTAINER_ID_COLUMN] = containerId;
        row["context"] = contextJson;

        nlohmann::json input;
        input["table"] = CONTAINER_CONTEXT_TABLE;
        input["data"] = nlohmann::json::array({row});

        // A no-op callback: this table's changes are not events. Nothing
        // downstream is told that a container's labels moved, which is the
        // whole point of keeping the context out of the inventory rows.
        m_spDBSync->syncRow(input, [](ReturnTypeCallback, const nlohmann::json&) {});
    }
    catch (const std::exception& e)
    {
        m_logFunction(LOG_ERROR,
                      "Could not store the context for container '" + containerId + "': " + e.what() +
                      ". Its rows are skipped this pass rather than stored without it.");

        std::lock_guard<std::mutex> lock {m_containerContextMutex};
        m_containerContexts.erase(containerId);
        return false;
    }

    std::lock_guard<std::mutex> lock {m_containerContextMutex};
    m_containerContexts[containerId] = contextJson;

    // The read memo is keyed on the id, so a context that just changed under
    // that id must not keep being served from it.
    if (m_lastContainerId == containerId)
    {
        m_lastContainerId.clear();
        m_lastContainerBlock = nlohmann::json {};
    }

    return true;
#else
    (void)containerId;
    (void)contextJson;
    return false;
#endif
}

/// Deletes one container's stored context, and forgets it.
///
/// Called only AFTER that container's rows have been deleted and their DELETE
/// events emitted, because those events are built from this context. Removing
/// it first produces deletes that cannot say what they refer to, which is the
/// defect the stored context exists to prevent.
void Syscollector::dropContainerContext(const std::string& containerId)
{
#if defined(__linux__)

    if (containerId.empty())
    {
        return;
    }

    try
    {
        // Bound through the query's data rather than spliced into a filter
        // string: container ids come from a runtime this code does not own,
        // and a primary key is exactly what this builder binds.
        auto deleteQuery = DeleteQuery::builder()
                           .table(CONTAINER_CONTEXT_TABLE)
        .data({{CONTAINER_ID_COLUMN, containerId}})
        .rowFilter("")
        .build();

        m_spDBSync->deleteRows(deleteQuery.query());
    }
    catch (const std::exception& e)
    {
        m_logFunction(LOG_DEBUG,
                      "Could not delete the stored context for container '" + containerId + "': " + e.what());
    }

    std::lock_guard<std::mutex> lock {m_containerContextMutex};
    m_containerContexts.erase(containerId);

    if (m_lastContainerId == containerId)
    {
        m_lastContainerId.clear();
        m_lastContainerBlock = nlohmann::json {};
    }

#else
    (void)containerId;
#endif
}

/// Forgets what this process remembers about stored contexts.
///
/// These memos describe one particular database: m_containerContexts says what
/// it already holds, so an unchanged context is not rewritten. Once that
/// database is closed, deleted or replaced, keeping them would skip writing a
/// context the new database does not have, and its rows would be emitted
/// without one. The first-sync memo must also be forgotten so re-seeding that
/// database stays quiet.
void Syscollector::forgetContainerContexts()
{
    std::lock_guard<std::mutex> lock {m_containerContextMutex};
    m_knownContainerIds.clear();
    m_containerContexts.clear();
    m_lastContainerId.clear();
    m_lastContainerBlock = nlohmann::json {};
}

/// Deletes every stored context whose container is not in `keep`.
///
/// This is the crash-safety half of the lifecycle. After the sweep above, any
/// id that legitimately owns a context is live; a container with rows that was
/// not live has just been swept. So "delete every context whose container is
/// not live" is exact, needs no timestamp and no reference count, and recovers
/// a context orphaned by a crash between deleting a container's rows and
/// deleting its context -- which the row scan can never find again, precisely
/// because those rows are gone.
///
/// MUST be given an authoritative live set. A merely incomplete one deletes
/// the contexts of containers that still exist.
std::size_t Syscollector::pruneContainerContexts(const std::set<std::string>& keep)
{
#if defined(__linux__)
    std::set<std::string> stored;

    try
    {
        const auto callback = [&stored](ReturnTypeCallback result, const nlohmann::json & data)
        {
            if (result == SELECTED && data.contains(CONTAINER_ID_COLUMN) && data.at(CONTAINER_ID_COLUMN).is_string())
            {
                const auto& id = data.at(CONTAINER_ID_COLUMN).get_ref<const std::string&>();

                if (!id.empty())
                {
                    stored.insert(id);
                }
            }
        };

        auto selectQuery = SelectQuery::builder()
                           .table(CONTAINER_CONTEXT_TABLE)
                           .columnList({CONTAINER_ID_COLUMN})
                           .rowFilter("")
                           .build();

        m_spDBSync->selectRows(selectQuery.query(), callback);
    }
    catch (const std::exception& e)
    {
        m_logFunction(LOG_DEBUG, std::string("Could not list stored container contexts: ") + e.what());
        return 0;
    }

    std::size_t pruned = 0;

    for (const auto& id : stored)
    {
        if (keep.find(id) == keep.end())
        {
            dropContainerContext(id);
            ++pruned;
        }
    }

    return pruned;
#else
    (void)keep;
    return 0;
#endif
}

std::size_t Syscollector::sweepContainerRowsNotIn(const std::set<std::string>& keep)
{
#if defined(__linux__)
    std::set<std::string> staleIds;

    for (const auto& id : storedContainerIds(*m_spDBSync))
    {
        if (keep.find(id) == keep.end())
        {
            staleIds.insert(id);
        }
    }

    if (staleIds.empty())
    {
        pruneContainerContexts(keep);
        return 0;
    }

    std::set<std::string> unswept;

    for (const auto& staleId : staleIds)
    {
        for (const auto& table : CONTAINER_SCOPED_TABLES)
        {
            updateChanges(table, nlohmann::json::array(), staleId);
        }
    }

    const auto survivingIds = storedContainerIds(*m_spDBSync);

    for (const auto& staleId : staleIds)
    {
        if (survivingIds.count(staleId) != 0)
        {
            m_logFunction(LOG_DEBUG, "Container baseline: could not confirm the rows of removed container '" + staleId +
                          "' were deleted; keeping its context and document budget until a later sweep succeeds.");
            // Shortcut: an unswept container's count is left understated by the DELETEs
            // already emitted for rows that survived. Its cap is per-container and it
            // is departing, so no new rows compete for its slots; a successful retry
            // removes the entry. Upgrade to a recount if budgets ever become shared
            // across containers.
            unswept.insert(staleId);
            continue;
        }

        // After the DELETEs above, never before: those events are built from
        // this context.
        dropContainerContext(staleId);

        {
            std::lock_guard<std::mutex> lock {m_containerContextMutex};
            m_knownContainerIds.erase(staleId);
        }

        m_scanErrors.forget(staleId + "/");

        releaseContainerCounts(staleId);
    }

    // `keep` came from a whole-node list the caller already checked was
    // answered, so it is authoritative and the prune is safe. It recovers
    // contexts orphaned by a crash between the two steps above, which nothing
    // else can find once the rows are gone.
    auto liveIds = keep;
    liveIds.insert(unswept.begin(), unswept.end());
    pruneContainerContexts(liveIds);

    return staleIds.size() - unswept.size();
#else
    (void)keep;
    return 0;
#endif
}

std::size_t Syscollector::sweepContainerRows(const std::vector<std::string>& container_ids)
{
#if defined(__linux__)
    std::size_t swept = 0;
    std::size_t deleted = 0;

    for (const auto& containerId : container_ids)
    {
        if (containerId.empty())
        {
            continue;
        }

        // An empty scoped sync per table emits that container's rows as
        // DELETED. The context row is still present here -- it is dropped only
        // once these are done -- so each event is still self-contained.
        for (const auto& table : CONTAINER_SCOPED_TABLES)
        {
            updateChanges(table, nlohmann::json::array(), containerId);
        }

        ++deleted;
    }

    if (deleted == 0)
    {
        // Nothing was deleted, so nothing can have survived a delete. The scan
        // below reads every container-scoped table, which is too much to pay for
        // an answer that cannot differ from what the caller already knows.
        return 0;
    }

    const auto survivingIds = storedContainerIds(*m_spDBSync);

    for (const auto& containerId : container_ids)
    {
        if (containerId.empty())
        {
            continue;
        }

        if (survivingIds.count(containerId) != 0)
        {
            m_logFunction(LOG_DEBUG, "Container baseline: could not confirm the rows of removed container '" + containerId +
                          "' were deleted; keeping its context and document budget until a later sweep succeeds.");
            // Shortcut: an unswept container's count is left understated by the DELETEs
            // already emitted for rows that survived. Its cap is per-container and it
            // is departing, so no new rows compete for its slots; a successful retry
            // removes the entry. Upgrade to a recount if budgets ever become shared
            // across containers.
            continue;
        }

        // After the DELETEs above, for the same reason as the whole-list sweep.
        dropContainerContext(containerId);

        {
            std::lock_guard<std::mutex> lock {m_containerContextMutex};
            m_knownContainerIds.erase(containerId);
        }

        m_scanErrors.forget(containerId + "/");

        // Deliberately no prune pass here: this path is told which containers
        // went and has no authoritative view of which still exist, so it
        // cannot tell an orphaned context from a live one. The next whole-node
        // sweep covers them.
        //
        // The same release the whole-list sweep does. Omitting it here leaked
        // an entry per container removed through the delta path -- the rows
        // were gone, but the budget they had spent was never returned, so a
        // node that churns containers drifts toward a cap that reports no
        // space while holding none.
        releaseContainerCounts(containerId);
        ++swept;
    }

    return swept;
#else
    (void)container_ids;
    return 0;
#endif
}

bool Syscollector::scanContainerBaselineDelta(const ContainerTables& refresh)
{
#if defined(__linux__)

    // What the module reports, split by what this consumer must do about it.
    struct Collected
    {
        std::vector<std::string> rescan;
        std::vector<std::string> removed;
    };

    Collected collected;

    const auto sink = [](const cb_lifecycle_event_t* event, void* userData)
    {
        auto* out = static_cast<Collected*>(userData);

        if (out == nullptr || event == nullptr || event->container_id == nullptr)
        {
            return;
        }

        if (event->kind == CB_LIFECYCLE_REMOVED)
        {
            out->removed.emplace_back(event->container_id);
            return;
        }

        if (event->kind == CB_LIFECYCLE_ADDED)
        {
            out->rescan.emplace_back(event->container_id);
            return;
        }

        // A change. Two classes move nothing this module stores and are ignored
        // by name:
        //
        //   metadata  labels, annotations, pod identity. Re-walking eleven data
        //             classes for a relabelled pod would cost more than the
        //             delta saves.
        //   keys      the container's other cgroups, which change whenever a
        //             unit starts or stops inside a container running an init
        //             system. That is published for the consumer filtering
        //             events in the kernel, which must admit the new cgroup;
        //             nothing here is keyed on it. Ignored EXPLICITLY, and the
        //             name is mapped to a bit in container_baseline.cpp for the
        //             same reason: an unrecognised class name sets every bit
        //             there, so without both halves a timer firing inside a
        //             container would mean a full re-scan of eleven classes.
        //
        // Anything else, including a class this build has no name for, earns a
        // re-scan.
        constexpr auto ignored = static_cast<unsigned int>(CB_CHANGED_METADATA) |
                                 static_cast<unsigned int>(CB_CHANGED_KEYS);

        if ((event->changed & ~ignored) != 0)
        {
            out->rescan.emplace_back(event->container_id);
        }
    };

    const int result = cbaseline_lifecycle_since(CB_DEFAULT_CONNECTOR_SOCKET_PATH,
                                                 &m_containerCursorEpoch,
                                                 &m_containerCursorSeq,
                                                 sink,
                                                 &collected);

    if (result == CB_DELTA_UNAVAILABLE)
    {
        // Nothing was learned, so nothing may be concluded — in particular not
        // that any container has gone. The cursor is untouched, so whatever
        // happened meanwhile is still waiting when the connector returns.
        m_logFunction(LOG_DEBUG,
                      "Container inventory: lifecycle delta unavailable; leaving stored rows untouched.");
        return false;
    }

    if (result == CB_DELTA_RESYNC)
    {
        // The cursor could not be served. Everything known was reported as
        // added, but a resync says nothing about what has GONE, and acting on
        // the additions alone would leave removed containers' rows for ever.
        // The caller's full pass settles both.
        m_logFunction(LOG_DEBUG, "Container inventory: lifecycle cursor needs a resync; running a full pass.");
        return false;
    }

    // One walk for both: a second would poll admission and index /proc again.
    // What the runtime reports changed says nothing about which tables did.
    ContainerTables targets;

    for (const auto& id : collected.rescan)
    {
        targets[id] = CB_CLASS_ALL;
    }

    mergeContainerTables(targets, refresh);

    if (!targets.empty())
    {
        // Same walk as a full pass, over fewer containers — and explicitly
        // without the absence sweep, which only a whole-node list can justify.
        // It reads admission itself, so this branch needs nothing further.
        scanContainerBaseline(targets, /*sweep_absent=*/false);
    }
    else
    {
        // Nothing to re-walk, so nothing else on this tick would read the
        // verdict -- and an admission shift journals no event, deliberately,
        // so the delta that brought us here cannot carry one. Without this an
        // operator lowering containers.synced_limit left the inventory of the
        // containers it pushed out on the manager until the next whole-node
        // pass.
        //
        // Both no-rescan branches, not just the empty one: a delta carrying
        // only removals skips scanContainerBaseline() too.
        std::map<std::string, bool> discovered;
        bool listComplete = false;
        bool unkeyedKnown = false;
        bool sourcesPending = false;
        pollContainerAdmission(discovered, listComplete, unkeyedKnown, sourcesPending);
    }

    if (targets.empty() && collected.removed.empty())
    {
        // Nothing changed; the common case. Two round trips, not one: the
        // lifecycle delta that got us here, and the admission poll above, which
        // no other call on this tick would make.
        return true;
    }

    // Only on an explicit removal. Absence is never enough here: the delta
    // names what has gone, which is the whole reason this path may delete rows
    // without first establishing what still exists.
    const auto swept = sweepContainerRows(collected.removed);

    m_logFunction(LOG_DEBUG_VERBOSE,
                  "Container inventory delta applied (" + std::to_string(targets.size()) +
                  " rescanned, " + std::to_string(swept) + " container(s) removed).");
    return true;
#else
    return false;
#endif
}

bool Syscollector::tryContainerBaselinePass(bool delta_only, const ContainerTables& refresh)
{
    // The key scan() uses for the same task, so a repeated error is logged as an error once a day.
    const std::string taskKey {"scanContainerBaseline"};

    try
    {
        const bool ran {runContainerBaselinePass(delta_only, refresh)};

        if (ran)
        {
            m_scanErrors.succeeded(taskKey);
        }

        return ran;
    }
    catch (const std::exception& ex)
    {
        const std::string message {ex.what()};
        const auto level {m_scanErrors.failed(taskKey, message)};

        if (m_logFunction)
        {
            m_logFunction(level, message);
        }

        // Restoring the request would re-run the same failure on every loop iteration; the next
        // periodic pass reads these containers again.
        return true;
    }
}

bool Syscollector::runContainerBaselinePass(bool delta_only, const ContainerTables& refresh)
{
    // syncLoop() dispatches the container pass on its own deadline, so it no
    // longer borrows scan()'s stopping/paused checks or its ScanGuard.
    //
    // The guard lives HERE and not inside scanContainerBaseline(), because
    // scan() still calls that directly when the two cadences are coupled
    // (<container_baseline_interval> = 0) and scan() already holds a guard of
    // its own. ScanGuard is a plain set/clear of one flag, so a nested second
    // one would clear m_scanning on the inner exit and let pause() return
    // while the rest of the scan was still writing rows.
    if (m_stopping.load())
    {
        m_logFunction(LOG_DEBUG, "Syscollector is stopping, skipping container baseline.");
        return false;
    }

    if (m_paused)
    {
        m_logFunction(LOG_DEBUG, "Syscollector is paused, skipping container baseline.");
        return false;
    }

    ScanGuard scanGuard(m_scanning, m_pauseCv);

    // The document-limit bookkeeping scan() does around its collectors has to
    // happen here too, and did not when this cadence was introduced
    // (4b365c11d6). m_itemsToUpdateSync is only non-null inside scan(), so on
    // this path checkDocumentLimit() had nowhere to record the rows it let
    // through: they stayed sync=0 even with everything unlimited, which hid
    // them from every sync=1 query (the counters, and VD's DataContext) and
    // left the next host scan's promotion free to re-emit them as CREATEs it
    // had already sent.
    std::vector<std::pair<std::string, nlohmann::json>> itemsToUpdateSync;
    m_itemsToUpdateSync = &itemsToUpdateSync;

    std::vector<std::pair<std::string, nlohmann::json>> failedItems;
    m_failedItems = &failedItems;

    if (!refresh.empty())
    {
        std::string tables;
#if defined(__linux__)
        unsigned classes = 0;

        for (const auto& container : refresh)
        {
            classes |= container.second;
        }

        tables = " (" + containerTablesLabel(classes) + ")";
#endif
        m_logFunction(LOG_DEBUG,
                      "Container inventory: refreshing " + std::to_string(refresh.size()) + " container(s) on request" +
                      tables + ".");
    }

    // A delta pass that cannot be served falls back to the full one rather than
    // skipping: "I could not read what changed" is not "nothing changed", and
    // the cheap path declining is exactly when the thorough one is needed. The
    // refresh ids ride on the delta, so the full pass covers them too.
    if (!delta_only || !scanContainerBaselineDelta(refresh))
    {
        scanContainerBaseline();
    }

    // Same order scan() uses: mark what passed, then fill any freed slots, then
    // drop the pointers, then delete the rows that failed validation.
    updateSyncFlagInDB(itemsToUpdateSync, 1);

    // After the flags, and before the promotion that fills freed slots: a
    // container that lost admission during this pass can have rows that only
    // became sync=1 on the line above. Retracting from inside the scan would not
    // see them.
    retractDeAdmittedContainers();

    promoteItemsAfterScan();

    m_failedItems = nullptr;
    m_itemsToUpdateSync = nullptr;

    deleteFailedItemsFromDB(failedItems);
    return true;
}

void Syscollector::scanContainerBaseline(const ContainerTables& only_these, bool sweep_absent)
{
#if defined(__linux__)

    // Gated like every sibling collector. Previously this ran unconditionally
    // on every Linux agent with no way to turn it off, which also meant paying
    // the connector's cold-start retry on hosts running no containers at all.
    if (!m_containerBaseline)
    {
        // Turning a collector off must not leave its rows behind as permanently
        // stale state, which is what every sibling collector's
        // disabled-with-data cleanup achieves. Container rows share the host
        // tables (scoped by container_id) rather than owning an index of their
        // own, so they are removed here with a one-shot scoped sweep instead.
        if (!m_containerRowsPurged)
        {
            const auto purged = sweepContainerRowsNotIn({});
            m_containerRowsPurged = true;

            if (purged > 0)
            {
                m_logFunction(LOG_DEBUG,
                              "Container baseline is disabled; removed rows of " + std::to_string(purged) +
                              " container(s) left in the database.");
            }
        }

        return;
    }

    m_logFunction(LOG_DEBUG_VERBOSE, "Starting container baseline scan");

    // Every container currently known to container_instances, independent of
    // whether it has a resolvable live PID right now. A container that's
    // merely stopped is still reported here even though it produces no rows
    // in the walk — this is what lets the stale sweep below tell "stopped" apart
    // from "gone" instead of conflating them.
    // id -> may this container report to the manager. Both answers come from
    // the same reply on purpose: listing the containers and then asking about
    // admission separately could straddle a reconcile and attribute one
    // container's verdict to another.
    std::map<std::string, bool> discovered;
    bool listComplete = false;
    bool unkeyedKnown = false;
    bool sourcesPending = false;
    const int listed = pollContainerAdmission(discovered, listComplete, unkeyedKnown, sourcesPending);

    // Apply the verdict BEFORE walking rows. A fresh process has no admission
    // in memory, so walking first would fail open for a container the previous
    // run refused, report its changed rows, and retract them at the tail of the
    // same pass. The one reply also supplies the absence sweep below; polling
    // again there could give it a different view from the one used by the walk.

    // Rows for one container arrive contiguously and are followed by that
    // container's status callback, so a container can be flushed to the DB as
    // soon as its status arrives. Peak memory is therefore ONE container's
    // rows rather than the whole node's — previously every row of every table
    // of every container was held as parsed nlohmann::json before the first
    // write, which on a large node is hundreds of MB.
    struct Accumulator
    {
        Syscollector* self{nullptr};
        // table -> rows, for the container currently being received.
        std::map<std::string, nlohmann::json> tables;
        std::string current;
        // This walk's evidence of liveness, independent of admission. The poll
        // precedes the walk, so a newcomer may not be in its snapshot yet.
        // Keep this per pass: m_knownContainerIds tracks first-sync history
        // across passes and would keep genuinely departed containers forever.
        std::set<std::string> observedIds;
        // The tables walked for each container; null for a whole-node pass,
        // which walks all the enabled ones.
        const ContainerTables* walked{nullptr};
        unsigned enabledClasses{0};
        std::size_t rowCount{0};
        std::size_t partialContainers{0};
        std::size_t hostNetnsContainers{0};
        std::size_t unreadableNetnsContainers{0};

        // A table outside this was not read, so its empty row set is not
        // evidence of deletion. 0 for a container this walk did not ask for.
        unsigned classesOf(const std::string& containerId) const
        {
            if (walked == nullptr)
            {
                return enabledClasses;
            }

            const auto it = walked->find(containerId);
            return it == walked->end() ? 0u : it->second;
        }

        // Why a data class can legitimately have produced no rows, which is
        // never the same fact as "the state was removed".
        struct Absence
        {
            bool partial{false};          // scan truncated / path missing
            bool netnsHostScoped{false};  // shares the host netns; rows are the node's, not the container's
            bool netnsUnreadable{false};  // could not enter the netns (CAP_SYS_ADMIN)
            unsigned unreadableTables{0}; // CB_CLASS_* whose files the agent failed to read
        };

        // Delete detection must be suppressed for exactly the tables whose rows
        // were not collected, and no others. Suppressing all eleven whenever
        // anything was missing would mean that on a host without CAP_SYS_ADMIN
        // no container row could ever be deleted, so stale state would
        // accumulate indefinitely.
        static bool detectDeletionsFor(const std::string& table, const Absence& absence)
        {
            if (absence.partial || (absence.unreadableTables & containerTableClass(table)) != 0)
            {
                return false;
            }

            const bool isNetnsScoped = (table == PORTS_TABLE || table == NET_IFACE_TABLE ||
                                        table == NET_ADDRESS_TABLE || table == NET_PROTOCOL_TABLE);

            if (absence.netnsHostScoped && isNetnsScoped)
            {
                return false;
            }

            const bool isInterfaceTable = (table == NET_IFACE_TABLE || table == NET_ADDRESS_TABLE);

            if (absence.netnsUnreadable && isInterfaceTable)
            {
                return false;
            }

            return true;
        }

        void flush(const Absence& absence)
        {
            if (current.empty())
            {
                return;
            }

            const unsigned classes = classesOf(current);

            if (classes == 0)
            {
                self->m_logFunction(LOG_DEBUG, "Container inventory: ignored rows of container " + current +
                                    ", which this walk did not ask for.");
                tables.clear();
                current.clear();
                return;
            }

            // A container's very first sync is forced quiet (no stateless
            // alert), matching the original one-shot baseline's seed
            // behaviour; every sync after that follows m_notify normally. Only
            // a walk of every enabled table makes it known: the tables a partial one
            // skipped would otherwise be seeded loudly later. The same goes
            // for each table that could not be read.
            unsigned quietTables {CB_CLASS_ALL};
            {
                std::lock_guard<std::mutex> lock {self->m_containerContextMutex};
                const auto known = self->m_knownContainerIds.find(current);

                if (known != self->m_knownContainerIds.end())
                {
                    quietTables = known->second;
                    known->second &= ~classes | absence.unreadableTables;
                }
                else if ((classes & enabledClasses) == enabledClasses)
                {
                    self->m_knownContainerIds.emplace(current, absence.unreadableTables);
                }
            }

            for (const auto& table : CONTAINER_BASELINE_TABLES)
            {
                // Users and groups are read together, so one may be disabled here.
                if ((containerTableClass(table) & classes) == 0 || !self->isCollectorEnabledForTable(table))
                {
                    continue;
                }

                auto it = tables.find(table);
                nlohmann::json tableRows =
                    (it != tables.end()) ? std::move(it->second) : nlohmann::json::array();

                for (auto& row : tableRows)
                {
                    sanitizeJsonValue(row);
                    row["checksum"] = getRowChecksum(row);
                }

                const std::optional<bool> notifyOverride =
                    (containerTableClass(table) & quietTables) != 0 ? std::optional<bool> {false} :
                    std::nullopt;

                self->updateChanges(table, tableRows, current, notifyOverride,
                                    detectDeletionsFor(table, absence));
            }

            tables.clear();
            current.clear();
        }

        void onRow(const char* containerId, const char* table, const char* rowJson)
        {
            if (!containerId || !table || !rowJson)
            {
                return;
            }

            observedIds.insert(containerId);

            if (current != containerId)
            {
                // Defensive: the scanner reports a status per container, so this
                // only fires if a container produced rows without a status.
                flush(Absence {});
                current = containerId;
            }

            auto row = nlohmann::json::parse(rowJson, nullptr, false);

            if (row.is_discarded() || !row.is_object())
            {
                return;
            }

            auto& tableRows = tables[table];

            if (!tableRows.is_array())
            {
                tableRows = nlohmann::json::array();
            }

            tableRows.push_back(std::move(row));
            ++rowCount;
        }

        /// One message per table, a warning once a day even if it stops and
        /// comes back: a container can cause both at will.
        void logTables(unsigned tables, const std::string& what, const std::string& why)
        {
            for (unsigned table = 1; table <= CB_CLASS_ALL; table <<= 1)
            {
                if ((tables & table) == 0)
                {
                    continue;
                }

                const std::string message {"Container inventory: " + what + containerTablesLabel(table) + " of container " + current + why};
                const auto level {self->m_scanErrors.failed(current + "/" + message, message)};
                self->m_logFunction(level == LOG_ERROR ? LOG_WARNING : LOG_DEBUG, message);
            }
        }

        void onStatus(const char* containerId, bool partial, bool hostNetns, bool unreadableNetns, unsigned unreadableTables, unsigned refusedTables)
        {
            if (!containerId)
            {
                return;
            }

            observedIds.insert(containerId);

            if (current != containerId)
            {
                flush(Absence {});
                current = containerId;
            }

            Absence absence;
            absence.partial = partial;
            absence.netnsHostScoped = hostNetns;
            absence.netnsUnreadable = unreadableNetns;
            absence.unreadableTables = unreadableTables;

            logTables(unreadableTables, "could not read the files behind ", "; its stored rows are kept.");
            logTables(refusedTables, "left out data of ", ": a file is not of the expected type, or the data is over a limit.");

            if (partial)
            {
                ++partialContainers;
            }

            if ((classesOf(containerId) & (CB_CLASS_PORTS | CB_CLASS_NETWORK)) != 0)
            {
                if (hostNetns)
                {
                    ++hostNetnsContainers;
                }

                if (unreadableNetns)
                {
                    ++unreadableNetnsContainers;
                }
            }

            flush(absence);
        }
    };

    Accumulator acc;
    acc.self = this;
    acc.enabledClasses = enabledContainerClasses();

    const auto sink = [](const char* containerId, const char* table, const char* rowJson, void* userData)
    {
        if (auto* a = static_cast<Accumulator*>(userData))
        {
            a->onRow(containerId, table, rowJson);
        }
    };

    // The container's context, handed over once before any of its rows. Stored
    // against the container id so its rows need not each carry a copy.
    //
    // Returning non-zero makes the baseline skip the container entirely. That
    // is the right answer to a failed write: rows stored against a context
    // that is not there would, when the container is eventually swept, produce
    // DELETE events describing a container nothing can identify.
    const auto contextSink = [](const char* containerId, const char* contextJson, void* userData) -> int
    {
        auto* a = static_cast<Accumulator*>(userData);

        if (a == nullptr || a->self == nullptr || containerId == nullptr || contextJson == nullptr)
        {
            return 1;
        }

        return a->self->storeContainerContext(containerId, contextJson) ? 0 : 1;
    };

    const auto statusSink = [](const cb_container_status_t* status, void* userData)
    {
        if (status == nullptr)
        {
            return;
        }

        if (auto* a = static_cast<Accumulator*>(userData))
        {
            // The individual reasons behind `partial` (row cap, unreadable
            // rootfs, rejected path) are reported per D17 but not consumed
            // here: the inventory accumulator's only decision is whether
            // absence may be read as removal, which is exactly `partial`.
            a->onStatus(status->container_id,
                        status->partial != 0,
                        status->netns_host_scoped != 0,
                        status->netns_unreadable != 0,
                        status->unreadable_tables,
                        status->refused_tables);
        }
    };

    // Empty selection means the whole node; a delta pass passes the containers
    // it was told changed. One call site either way, so the row-contiguity and
    // one-status-per-container handling above cannot drift between them.
    int baselined = 0;
    // Outlives the final flush below, which still reads it through `acc`.
    ContainerTables targets {only_these};

    if (acc.enabledClasses == 0)
    {
        // The scanner takes a mask of 0 as every table.
        m_logFunction(LOG_DEBUG_VERBOSE, "Container inventory: every collector is disabled, nothing to read.");
    }
    else if (only_these.empty())
    {
        baselined = cbaseline_run_syscollector_dbsync(CB_DEFAULT_CONNECTOR_SOCKET_PATH, acc.enabledClasses, sink, contextSink, statusSink, &acc);
    }
    else
    {
        // A container's first walk reads every enabled table: it seeds them
        // quietly. So does a mask of 0 or with a bit outside CB_CLASS_ALL, for
        // the scanner, and the flush must compare what it read.
        {
            std::lock_guard<std::mutex> lock {m_containerContextMutex};

            for (auto it = targets.begin(); it != targets.end();)
            {
                ContainerTables::value_type& target = *it;
                const unsigned tables = target.second & ~CB_SCAN_SETTLED_ONLY;
                const bool readsAll = tables == 0 || (tables & ~CB_CLASS_ALL) != 0;

                if (readsAll || m_knownContainerIds.count(target.first) == 0)
                {
                    target.second = CB_CLASS_ALL;
                }

                target.second &= acc.enabledClasses | CB_SCAN_SETTLED_ONLY;
                it = (target.second & CB_CLASS_ALL) == 0 ? targets.erase(it) : std::next(it);
            }
        }

        std::vector<const char*> ids;
        std::vector<unsigned int> classes;
        ids.reserve(targets.size());
        classes.reserve(targets.size());

        for (const auto& target : targets)
        {
            ids.push_back(target.first.c_str());
            classes.push_back(target.second);
        }

        acc.walked = &targets;

        if (!ids.empty())
        {
            baselined = cbaseline_run_syscollector_dbsync_for(CB_DEFAULT_CONNECTOR_SOCKET_PATH,
                                                              ids.data(),
                                                              classes.data(),
                                                              static_cast<int>(ids.size()),
                                                              sink,
                                                              contextSink,
                                                              statusSink,
                                                              &acc);
        }
    }

    acc.flush(Accumulator::Absence {}); // defensive: nothing should remain pending

    if (acc.unreadableNetnsContainers > 0)
    {
        m_logFunction(LOG_DEBUG,
                      "Container baseline: could not enter the network namespace of " +
                      std::to_string(acc.unreadableNetnsContainers) +
                      " container(s) (CAP_SYS_ADMIN missing?); their interface and address rows are absent.");
    }

    if (acc.hostNetnsContainers > 0)
    {
        m_logFunction(LOG_DEBUG_VERBOSE,
                      std::to_string(acc.hostNetnsContainers) +
                      " container(s) share the host network namespace; no container-scoped network rows "
                      "were attributed to them.");
    }

    // EVERY known container, admitted or not, keyed or not. The sweep below
    // deletes what is absent from this set, and a container whose rows are
    // merely withheld has not been removed -- leaving it out here would delete
    // the very rows the cap is holding back, turning "do not report this yet"
    // into "this is gone". That distinction is the whole reason the cap
    // withholds instead of shortening the list. `discovered` already holds the
    // unkeyed ids: cbaseline_list_containers_ex() reports them through the id
    // sink as well, since the cap ranks them too.
    // The listing precedes the walk; an id seen by either callback is still
    // live even if absent from that earlier snapshot. Union the two views for
    // retention only: observing an id grants no admission and spends no slot.
    // Nor does it make a partial listing authoritative -- every sweep gate
    // below still depends on the poll's coverage, never on what the walk saw.
    std::set<std::string> discoveredIds = acc.observedIds;

    for (const auto& entry : discovered)
    {
        discoveredIds.insert(entry.first);
    }

    // Containers still in the DB but no longer known to container_instances
    // at all (genuinely removed, not merely stopped): an empty scoped sync
    // per stale id emits their DELETED events, which still find the stored
    // context and so stay self-contained. A container that's still known but
    // just has no live PID right now (stopped) is in `discoveredIds` and is
    // therefore left untouched here, so a later restart resumes diffing
    // against its retained rows instead of re-seeding from empty.
    //
    // Unless the connector never answered (listed < 0), in which case the
    // poll supplied no coverage and the walk alone cannot account for stopped
    // containers. Sweeping against only observed ids would delete their rows
    // and re-insert them next time they run. Keeping stale rows for one cycle
    // is strictly cheaper than that false-delete flood.
    std::size_t staleCount = 0;

    if (!sweep_absent)
    {
        // A partial scan cannot authorise this sweep, and the reason is the
        // whole point: "delete everything absent from this list" is only sound
        // when the list is the whole node. A delta pass walks the containers it
        // was told about, so every container it did NOT visit would look absent
        // — which is most of them. Removals on that path come from the delta
        // naming them, never from absence.
    }
    else if (listed < 0)
    {
        m_logFunction(LOG_WARNING,
                      "Container connector unavailable; skipping stale-container cleanup "
                      "to avoid deleting rows for containers that still exist.");
    }
    else if (!unkeyedKnown && !listComplete && m_admissionPending)
    {
        // The connector is still settling, which forces both flags to 0 and so
        // lands here looking exactly like a version mismatch. It is not one,
        // and it happens on every agent restart: warning about it taught
        // operators to ignore the one message below that means a real one.
        //
        // Read without m_limitsMutex, unlike isContainerAdmittedLocked(). The
        // only writer is pollContainerAdmission(), reached from this function
        // and from the lifecycle-delta path, and syncLoop() dispatches both on
        // one thread -- the notify thread only sets a flag and wakes it. A lock
        // here would guard a value this thread wrote itself.
        m_logFunction(LOG_DEBUG,
                      "Container connector is still settling; deferring stale-container cleanup until it has "
                      "a verdict.");
    }
    else if (!unkeyedKnown && !listComplete && sourcesPending)
    {
        // The verdict applies to the named containers, but the missing source
        // can still account for rows absent from this reply. This is a current
        // connector with incomplete enumeration, not a compatibility failure.
        // pollContainerAdmission() warns once when it installs that verdict,
        // including on delta ticks that never reach this absence sweep.
    }
    else if (!unkeyedKnown && !listComplete)
    {
        // The connector answered, said it is still withholding running
        // containers -- and is too old to say WHICH. They are absent from
        // `discoveredIds` for want of an attribution key, not for want of a
        // container, and this sweep deletes on absence, so it has to wait.
        //
        // A connector that names them needs no wait: they are in the set above,
        // and a container that can never be keyed no longer blocks cleanup for
        // as long as it runs.
        m_logFunction(LOG_WARNING,
                      "Container list is incomplete and this connector does not report which containers "
                      "it could not identify; skipping stale-container cleanup until it does. Rows for "
                      "containers that no longer exist are retained meanwhile.");
    }
    else
    {
        staleCount = sweepContainerRowsNotIn(discoveredIds);
    }

    m_logFunction(LOG_DEBUG_VERBOSE,
                  "Container baseline scan finished (" + std::to_string(baselined) + " container(s), " +
                  std::to_string(acc.rowCount) + " row(s), " +
                  std::to_string(acc.partialContainers) + " partial scan(s), " +
                  std::to_string(staleCount) + " stale container(s) cleaned).");
#else
    // Container baseline acquisition only runs on Linux - the same
    // Linux-only constraint as container_instances and the eBPF module it
    // depends on.
    m_logFunction(LOG_DEBUG_VERBOSE, "Container baseline scan skipped (Linux-only feature).");
#endif
}

bool Syscollector::scan()
{
    if (m_stopping.load())
    {
        m_logFunction(LOG_DEBUG, "Syscollector is stopping, skipping evaluation.");
        return false;
    }

    if (m_paused)
    {
        m_logFunction(LOG_DEBUG, "Syscollector is paused, skipping evaluation.");
        return false;
    }

    // RAII guard ensures m_scanning is set to false even if function exits early
    ScanGuard scanGuard(m_scanning, m_pauseCv);

    // Vector to accumulate items that fail validation for deferred deletion
    // All scan functions will use this shared vector to collect failed items
    std::vector<std::pair<std::string, nlohmann::json>> failedItems;
    m_failedItems = &failedItems;

    // Vector to accumulate items that passed document limit check for deferred sync=1 update
    // All scan functions will use this shared vector to collect items to update
    std::vector<std::pair<std::string, nlohmann::json>> itemsToUpdateSync;
    m_itemsToUpdateSync = &itemsToUpdateSync;

    int64_t firstScanCompleted = 0;
    const bool isFirstScan = !getMetadataValue(SYSCOLLECTOR_FIRST_SCAN_COMPLETED_METADATA_KEY, firstScanCompleted)
                             || firstScanCompleted == 0;

    if (isFirstScan)
    {
        m_logFunction(LOG_DEBUG, "Initial Syscollector scan starting.");
    }
    else
    {
        // This device has already completed a first scan in a previous run: whatever restarted this
        // process (service restart, shared-config reload, upgrade) is not an enrollment, so there is no
        // "flood of created events" risk to guard against. Restoring m_notify here, instead of waiting
        // for this scan to finish, closes the window where a change detected before that point would be
        // silently absorbed into the baseline (marked as known in DBSync) without ever being notified.
        m_notify = true;
    }

    // Before any task opens a transaction: the dispatch threads read this set while one is open.
    loadTablesWithoutBaseline();

    // TRY_CATCH_TASK, plus the baseline of the task's tables once it has completed. Recorded only
    // for a task that ran to the end with every row written: one skipped by a stop, cut short by an
    // exception or with rows DBSync could not write may have left its table partly filled, and the
    // rows its next scan inserts are not changes either.
    const auto runScanTask = [this](void (Syscollector::*task)(), const std::vector<std::string>& tables)
    {
        if (m_stopping.load())
        {
            return false;
        }

        // The task's transactions are drained before it returns, so every DB_ERROR it can raise
        // has been reported by the time the flag is read below.
        m_scanTaskDbError = false;

        // The task's tables name it in the scan error log.
        std::string taskKey;

        for (const auto& table : tables)
        {
            taskKey += table + ",";
        }

        try
        {
            (this->*task)();
            m_scanErrors.succeeded(taskKey);
        }
        catch (const std::exception& ex)
        {
            const std::string message {ex.what()};
            // A repeated error is logged as an error once a day.
            const auto level {m_scanErrors.failed(taskKey, message)};

            if (m_logFunction)
            {
                m_logFunction(level, message);
            }

            return false;
        }

        if (m_scanTaskDbError.load())
        {
            return false;
        }

        recordScanBaseline(tables);
        return true;
    };

    m_logFunction(LOG_INFO, "Starting evaluation.");
    runScanTask(&Syscollector::scanHardware, {HW_TABLE});
    const bool osScanned = runScanTask(&Syscollector::scanOs, {OS_TABLE});
    runScanTask(&Syscollector::scanNetwork, {NET_IFACE_TABLE, NET_PROTOCOL_TABLE, NET_ADDRESS_TABLE});
    const bool packagesScanned = runScanTask(&Syscollector::scanPackages, {PACKAGES_TABLE});
    [[maybe_unused]] const bool hotfixesScanned = runScanTask(&Syscollector::scanHotfixes, {HOTFIXES_TABLE});
    runScanTask(&Syscollector::scanPorts, {PORTS_TABLE});
    runScanTask(&Syscollector::scanProcesses, {PROCESSES_TABLE});
    runScanTask(&Syscollector::scanGroups, {GROUPS_TABLE});
    runScanTask(&Syscollector::scanUsers, {USERS_TABLE});
    runScanTask(&Syscollector::scanServices, {SERVICES_TABLE});
    runScanTask(&Syscollector::scanBrowserExtensions, {BROWSER_EXTENSIONS_TABLE});

    // What the VD lane re-arm waits for: the tables it resends were all scanned in this run. One
    // that failed may still be missing what the disabled-collectors cleanup removed, and a
    // first-scan session sent without it would be incomplete.
    bool vdTablesScanned = osScanned && packagesScanned;
#ifdef _WIN32
    vdTablesScanned = vdTablesScanned && hotfixesScanned;
#endif

    // Container baseline seeds a container's state the first time it
    // is seen (kept quiet — see scanContainerBaseline()'s per-container
    // notifyOverride) and computes real deltas against that seed afterwards,
    // via the same per-container scoped DBSync transactions host rows already
    // use.
    //
    // It rides scan()'s interval ONLY when it has no cadence of its own. With
    // <container_baseline_interval> set, syncLoop() dispatches it directly on
    // that deadline, and calling it here as well would double every pass.
    if (m_containerBaselineInterval == 0)
    {
        TRY_CATCH_TASK(scanContainerBaseline);
    }

    // Update sync=1 flag for all items that passed document limit check (unlimited items)
    // This must be done BEFORE processVDDataContext so that DataContext queries
    // can filter by sync=1 and only include items within document limits
    updateSyncFlagInDB(itemsToUpdateSync, 1);

    // The coupled cadence (<container_baseline_interval> = 0) runs the container
    // pass from here instead of runContainerBaselinePass(), so the retraction it
    // may have queued has to be discharged here too -- and for the same reason,
    // after the flags above. It costs a predicate when nothing is owed.
    retractDeAdmittedContainers();

    // Promote items to fill available slots after scan completes
    // This calculates available space (limit - current count) and promotes
    // unsynced items with deterministic ordering
    promoteItemsAfterScan();

    // Process VD DataContext after scan completes
    // This adds context data (e.g., all packages when OS changes) based on platform-specific rules
    if (m_vdSyncEnabled)
    {
        TRY_CATCH_TASK(processVDDataContext);
    }

    // Clean up after all scans
    m_failedItems = nullptr;
    m_itemsToUpdateSync = nullptr;

    // Delete all items that failed schema validation inside a DBSync transaction
    // This ensures deletions are committed to disk immediately
    deleteFailedItemsFromDB(failedItems);

    if (isFirstScan)
    {
        updateMetadataValue(SYSCOLLECTOR_FIRST_SCAN_COMPLETED_METADATA_KEY, Utils::getSecondsFromEpoch());
        m_logFunction(LOG_DEBUG, "First inventory scan completed — marker persisted.");
    }

    if (m_vdSyncEnabled && vdTablesScanned && !m_stopping.load())
    {
        m_vdLaneScanCompleted = true;
    }
    else if (m_vdSyncEnabled && !m_stopping.load() && !m_vdLaneScanCompleted.load() && !m_vdRearmRequeued.load() &&
             vdLaneRearmState() == VD_REARM_PENDING)
    {
        // Waiting for the first scan is expected; a scan that ran and still did not complete these
        // tables is not, and until one does the manager gets no vulnerability data for this agent.
        m_logFunction(LOG_WARNING, "The vulnerability inventory cannot be resent yet: the OS, packages or hotfixes "
                      "scan did not complete. Vulnerability Detector synchronization stays on hold until it does.");
    }

    m_notify = true;
    m_logFunction(LOG_INFO, "Evaluation finished.");
    return true;
}

void Syscollector::requestContainerRefresh([[maybe_unused]] const ContainerTables& containers)
{
#if defined(__linux__)

    if (m_stopping.load() || containers.empty())
    {
        return;
    }

    {
        // Under the mutex the scan thread waits with, so the flag cannot land
        // between its predicate check and its wait.
        std::lock_guard<std::mutex> scanLock{m_scan_mutex};
        std::lock_guard<std::mutex> refreshLock{m_refreshMutex};
        mergeContainerTables(m_refreshPending, containers);
        m_refreshRequested = true;
    }

    m_cv.notify_all();
#endif
}

ContainerTables Syscollector::takeRefreshPending()
{
    std::lock_guard<std::mutex> refreshLock{m_refreshMutex};
    ContainerTables containers;
    containers.swap(m_refreshPending);
    m_refreshRequested = false;
    return containers;
}

void Syscollector::finishRefresh(const ContainerTables& containers, bool ran)
{
    if (containers.empty())
    {
        return;
    }

    if (!ran)
    {
        std::lock_guard<std::mutex> refreshLock{m_refreshMutex};
        mergeContainerTables(m_refreshPending, containers);
        m_refreshRequested = true;
        return;
    }

    std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};

    if (m_lockHolders.readFinished(containers, LockHolders::Clock::now()))
    {
        m_freshnessWake = true;
        m_freshnessCv.notify_all();
    }
}

void Syscollector::setFreshnessAdmission(std::set<std::string> admitted)
{
    std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};
    m_freshnessAdmission = std::move(admitted);
}

#if defined(__linux__)
void Syscollector::noteContainerFileEvent(const std::string& containerId, const std::string& path, int pid,
                                          std::uint64_t timestampNs)
{
    unsigned fileClasses = 0;

    if (isAccountFilePath(path))
    {
        fileClasses = CB_CLASS_ACCOUNTS;
    }
    else if (isOsReleaseFilePath(path))
    {
        fileClasses = CB_CLASS_OS;
    }

    if (fileClasses != 0)
    {
        std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};

        if (m_freshnessEnabled && m_lockHolders.fileChanged(containerId, fileClasses, LockHolders::Clock::now()))
        {
            m_freshnessWake = true;
            m_freshnessCv.notify_all();
        }

        return;
    }

    if (!isPackageLockPath(path))
    {
        return;
    }

    // Read now: the lock is opened at the start of the write, so its process
    // normally still runs. One that started after the event reuses the pid.
    auto startTime = m_processStartTime(pid);
    const auto ticksPerSecond = sysconf(_SC_CLK_TCK);

    if (startTime && ticksPerSecond > 0 &&
            startedAfter(*startTime, static_cast<std::uint64_t>(ticksPerSecond), timestampNs))
    {
        startTime.reset();
    }

    std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};

    if (m_freshnessEnabled)
    {
        m_lockHolders.note(containerId, pid, startTime);
        m_freshnessWake = true;
        m_freshnessCv.notify_all();
    }
}

void Syscollector::noteContainerChanged(const std::string& containerId)
{
    std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};

    if (m_freshnessEnabled)
    {
        // Lost events say nothing about which tables changed.
        m_lockHolders.markChanged(containerId, CB_CLASS_ALL);
        m_freshnessWake = true;
        m_freshnessCv.notify_all();
    }
}

void Syscollector::noteContainerTablesChanged(const std::string& containerId, unsigned classes)
{
    static_assert(LockHolders::PROCESSES == CB_CLASS_PROCESSES, "LockHolders reads the processes' class");
    static_assert(LockHolders::SETTLED_ONLY == CB_SCAN_SETTLED_ONLY, "LockHolders narrows the processes' read");

    const auto now = LockHolders::Clock::now();
    std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};

    if (!m_freshnessEnabled)
    {
        return;
    }

    const auto others = classes & ~CB_CLASS_PROCESSES;
    bool wake = others != 0 && m_lockHolders.fileChanged(containerId, others, now);

    if ((classes & CB_CLASS_PROCESSES) != 0)
    {
        wake = wakesFreshness(m_lockHolders.processesChanged(containerId, now)) || wake;
    }

    if (wake)
    {
        m_freshnessWake = true;
        m_freshnessCv.notify_all();
    }
}

void Syscollector::noteContainerProcessEvent(const std::string& containerId, unsigned kind, int pid,
                                             std::uint64_t ageNs, const std::string& comm)
{
    const auto now = LockHolders::Clock::now();
    const auto age = std::chrono::duration_cast<LockHolders::Clock::duration>(std::chrono::nanoseconds {ageNs});
    std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};

    if (!m_freshnessEnabled || (m_freshnessAdmission && m_freshnessAdmission->count(containerId) == 0))
    {
        return;
    }

    const bool exited = kind == RT_PROCESS_EXIT;
    const auto note = exited ? m_lockHolders.processExited(containerId, pid, age, now)
                      : m_lockHolders.processStarted(containerId, pid, age, comm, now);

    // One line per refresh: changes that join one already due are not logged.
    if (note.due && note.settled)
    {
        m_logFunction(LOG_DEBUG, "Container inventory: container " + containerId + ": process '" + comm + "' (pid " +
                      std::to_string(pid) + (exited ? ") exited." : ") replaced its program."));
    }
    else if (note.due && note.full)
    {
        m_logFunction(LOG_DEBUG, "Container inventory: container " + containerId + ": more than " +
                      std::to_string(LockHolders::MAX_SETTLING) + " recently started processes are running.");
    }

    // Only when the control thread sleeps past it: a young process is usually
    // due after one it already waits for, and an exit only removes one.
    if (wakesFreshness(note.due))
    {
        m_freshnessWake = true;
        m_freshnessCv.notify_all();
    }
}

bool Syscollector::wakesFreshness(const std::optional<LockHolders::Clock::time_point>& due) const
{
    return due && (!m_freshnessSleepUntil || *due < *m_freshnessSleepUntil);
}

void Syscollector::freshnessTick()
{
    ContainerTables due;

    {
        std::lock_guard<std::mutex> freshnessLock{m_freshnessMutex};
        due = m_lockHolders.takeDue([this](int pid, std::uint64_t startTime)
        {
            return m_processStartTime(pid) == startTime;
        },
        [this](const std::string & containerId)
        {
            return !m_freshnessAdmission || m_freshnessAdmission->count(containerId) != 0;
        });

        for (const auto& process : m_lockHolders.takeSettled())
        {
            m_logFunction(LOG_DEBUG, "Container inventory: container " + process.containerId + ": process '" +
                          process.comm + "' (pid " + std::to_string(process.pid) + ") started.");
        }
    }

    // Outside the freshness lock: the request can wait on the scan mutex.
    requestContainerRefresh(due);
}

void Syscollector::freshnessLoop()
{
    std::unique_lock<std::mutex> freshnessLock{m_freshnessMutex};

    while (!m_stopping.load())
    {
        const auto woken = [this]()
        {
            return m_stopping.load() || m_freshnessWake;
        };

        // With no holders there is nothing to check until an event arrives or
        // an account wait ends.
        const auto deadline = m_lockHolders.nextDeadline();

        if (m_lockHolders.hasHolders())
        {
            m_freshnessSleepUntil = LockHolders::Clock::now() + m_freshnessBusyTick;
        }
        else
        {
            m_freshnessSleepUntil = deadline;
        }

        if (m_freshnessSleepUntil)
        {
            m_freshnessCv.wait_until(freshnessLock, *m_freshnessSleepUntil, woken);
        }
        else
        {
            m_freshnessCv.wait(freshnessLock, woken);
        }

        if (m_stopping.load())
        {
            break;
        }

        m_freshnessWake = false;
        m_freshnessSleepUntil.reset();
        freshnessLock.unlock();
        freshnessTick();
        freshnessLock.lock();
    }
}

void Syscollector::containerNotifyLoop()
{
    wazuh::container_instances_client::NotifySocket notify;

    if (!notify.bind(CI_NOTIFY_SYSCOLLECTOR))
    {
        // Not a failure worth reporting above debug: the interval still covers
        // everything, so this costs latency rather than coverage, and on a host
        // where container_instances is absent it is simply the normal state.
        m_logFunction(LOG_DEBUG, "Container inventory: lifecycle notifications unavailable; the scan "
                      "interval remains the only trigger.");
        return;
    }

    m_logFunction(LOG_DEBUG, "Container inventory: listening for container lifecycle notifications.");

    while (!m_stopping.load())
    {
        pollfd fds[1];
        fds[0].fd      = notify.fd();
        fds[0].events  = POLLIN;
        fds[0].revents = 0;

        // Bounded rather than indefinite: this thread has no second descriptor
        // to be woken through on shutdown, so the timeout IS the shutdown
        // latency. A second of it is imperceptible next to a scan interval.
        const int ready = ::poll(fds, 1, 1000);

        if (ready <= 0)
        {
            continue; // timeout, or EINTR; re-check m_stopping either way.
        }

        // Drained and discarded. The payload names a cursor, but this consumer
        // re-reads the whole container set anyway, and a burst of changes
        // deserves one scan rather than one each.
        static_cast<void>(notify.drain());

        // The eBPF poller re-reads the list too, so a new container's cgroup is
        // allowlisted now rather than at its next interval. Its own flag: the
        // poller never waits on the scan mutex.
        m_freshnessListRefresh.store(true);

        // Under the scan mutex, even though the flag is atomic. The waiter
        // tests it inside its predicate, so a store landing between that test
        // and the wait would be a notification the waiter never sees -- and
        // the next one may be a whole scan interval away.
        {
            std::lock_guard<std::mutex> lock{m_scan_mutex};
            m_containerScanRequested.store(true);
        }
        m_cv.notify_all();
    }
}
#else
void Syscollector::containerNotifyLoop()
{
    // Nothing to be notified about: container monitoring is Linux-only, so no
    // container_instances runs here to send a hint. Returning leaves the scan
    // interval as the only trigger, which is the same state a Linux host with
    // no container_instances socket ends up in.
}
#endif

void Syscollector::syncLoop(std::unique_lock<std::mutex>& scan_lock)
{
    // Coupled cadence (<container_baseline_interval> = 0, the default): the
    // full container pass runs inside scan(), exactly as before, and the host
    // interval is this loop's only deadline.
    //
    // It still honours a lifecycle notification, which is the whole reason the
    // watcher thread is started. It used to wait on a predicate naming only
    // m_stopping, so the flag the watcher set was never read here and a new
    // container waited out the host interval — on the configuration every
    // deployment runs by default.
    //
    // The deadline is ABSOLUTE rather than wait_for's relative timeout, so a
    // notification serves the container without also dragging the host scan
    // forward: waking early must not restart or shorten the host interval.
    if (m_containerBaselineInterval == 0)
    {
        if (m_scanOnStart)
        {
            // scan() walks every container in this mode, so it serves any
            // refresh already requested -- if it runs.
            const auto covered = takeRefreshPending();

            finishRefresh(covered, scan());
        }

        auto nextHostScan = std::chrono::steady_clock::now() + std::chrono::seconds{m_intervalValue};

        while (!m_stopping.load())
        {
            // A refresh does not wake a paused loop: resume() does. Its notify is
            // not under this mutex, so in a rare race the refresh waits for the
            // next wake.
            m_cv.wait_until(scan_lock, nextHostScan, [&]()
            {
                return m_stopping.load() || m_containerScanRequested.load() || (m_refreshRequested.load() && !m_paused);
            });

            if (m_stopping.load())
            {
                break;
            }

            const auto now = std::chrono::steady_clock::now();

            if (m_paused)
            {
                m_logFunction(LOG_DEBUG, "Syscollector scanning paused, skipping scan iteration");

                // An elapsed absolute deadline makes wait_until return at once,
                // so push it forward or the loop spins for the whole pause.
                if (now >= nextHostScan)
                {
                    nextHostScan = now + std::chrono::seconds{m_intervalValue};
                }

                m_containerScanRequested.store(false);
                continue;
            }

            // exchange, not load: a change arriving DURING the pass sets the
            // flag again and is served next time round rather than swallowed.
            const auto pass = decideContainerPass(now >= nextHostScan, m_containerScanRequested.exchange(false), m_refreshRequested.load());

            if (now >= nextHostScan)
            {
                // Runs the full container baseline itself in this mode.
                const auto covered = takeRefreshPending();

                finishRefresh(covered, scan());

                nextHostScan = now + std::chrono::seconds{m_intervalValue};
            }
            else if (pass.run)
            {
                const auto refresh = pass.refresh ? takeRefreshPending() : ContainerTables {};

                finishRefresh(refresh, tryContainerBaselinePass(pass.delta_only, refresh));
            }
        }

        m_cv.notify_all();
        return;
    }

    // Independent cadence: one loop, two deadlines, waking for whichever
    // elapses first — rather than a second thread, which would need its own
    // share of the DBSync handle and its own pause/stop handshake.
    if (m_scanOnStart)
    {
        scan();

        // A whole-node pass serves any refresh already requested -- if it runs.
        const auto covered = takeRefreshPending();

        finishRefresh(covered, tryContainerBaselinePass());
    }

    // Local, not members: their lifetime never outlives this loop.
    auto nextHostScan = std::chrono::steady_clock::now() + std::chrono::seconds{m_intervalValue};
    auto nextContainerScan = std::chrono::steady_clock::now() + std::chrono::seconds{m_containerBaselineInterval};

    while (!m_stopping.load())
    {
        const auto wakeAt = nextHostScan < nextContainerScan ? nextHostScan : nextContainerScan;

        // The request flag joins the predicate so a notification wakes the loop
        // immediately rather than at the next deadline — which, on a long
        // container interval, is most of the point. A refresh does not wake a
        // paused loop: resume() does. Its notify is not under this mutex, so in
        // a rare race the refresh waits for the next wake.
        m_cv.wait_until(scan_lock, wakeAt, [&]()
        {
            return m_stopping.load() || m_containerScanRequested.load() || (m_refreshRequested.load() && !m_paused);
        });

        if (m_stopping.load())
        {
            break;
        }

        const auto now = std::chrono::steady_clock::now();

        if (m_paused)
        {
            m_logFunction(LOG_DEBUG, "Syscollector scanning paused, skipping scan iteration");

            // Push any elapsed deadline forward. wait_for's relative timeout
            // gave this for free; an absolute deadline that has already passed
            // makes wait_until return immediately, so without this the loop
            // spins at full speed for as long as the pause lasts.
            if (now >= nextHostScan)
            {
                nextHostScan = now + std::chrono::seconds{m_intervalValue};
            }

            if (now >= nextContainerScan)
            {
                nextContainerScan = now + std::chrono::seconds{m_containerBaselineInterval};
            }

            // Drop any request that arrived while paused. Keeping it would make
            // resuming fire an immediate pass for a change the pause already
            // outlasted, and the deadline above covers it regardless.
            m_containerScanRequested.store(false);

            continue;
        }

        if (now >= nextHostScan)
        {
            scan();
            nextHostScan = now + std::chrono::seconds{m_intervalValue};
        }

        // exchange, not load: the request is consumed here, so a change
        // arriving DURING the pass sets it again and is served by the next
        // iteration rather than being swallowed by this one.
        const auto pass = decideContainerPass(now >= nextContainerScan, m_containerScanRequested.exchange(false), m_refreshRequested.load());

        if (pass.run)
        {
            // Taken for a whole-node pass too, which serves them by walking
            // every container.
            const auto pending = takeRefreshPending();

            finishRefresh(pending, tryContainerBaselinePass(pass.delta_only, pass.refresh ? pending : ContainerTables {}));
        }

        if (pass.advance_deadline)
        {
            nextContainerScan = now + std::chrono::seconds{m_containerBaselineInterval};
        }
    }

    m_cv.notify_all();
}

std::string Syscollector::getPrimaryKeys([[maybe_unused]] const nlohmann::json& data, const std::string& table)
{
    std::string ret;

    if (table == OS_TABLE)
    {
        std::string osName = data.contains("os_name") ? data["os_name"].get<std::string>() : "";
        std::string osVersion = data.contains("os_version") ? data["os_version"].get<std::string>() : "";
        ret = osName + ":" + osVersion;
    }
    else if (table == HW_TABLE)
    {
        ret = data.contains("serial_number") ? data["serial_number"].get<std::string>() : "";
    }
    else if (table == HOTFIXES_TABLE)
    {
        ret = data.contains("hotfix_name") ? data["hotfix_name"].get<std::string>() : "";
    }
    else if (table == PACKAGES_TABLE)
    {
        std::string name = data.contains("name") ? data["name"].get<std::string>() : "";
        std::string version = data.contains("version_") ? data["version_"].get<std::string>() : "";
        std::string architecture = data.contains("architecture") ? data["architecture"].get<std::string>() : "";
        std::string type = data.contains("type") ? data["type"].get<std::string>() : "";
        std::string path = data.contains("path") ? data["path"].get<std::string>() : "";

        ret = name + ":" + version + ":" + architecture + ":" + type + ":" + path;
    }
    else if (table == PROCESSES_TABLE)
    {
        ret = data.contains("pid") ? data["pid"].get<std::string>() : "";
    }
    else if (table == PORTS_TABLE)
    {
        std::string file_inode = data.contains("file_inode") ? std::to_string(data["file_inode"].get<int>()) : "0";
        std::string transport = data.contains("network_transport") ? data["network_transport"].get<std::string>() : "";
        std::string source_ip = data.contains("source_ip") ? data["source_ip"].get<std::string>() : "";
        std::string source_port = data.contains("source_port") ? std::to_string(data["source_port"].get<int>()) : "0";

        ret = file_inode + ":" + transport + ":" + source_ip + ":" + source_port;
    }
    else if (table == NET_IFACE_TABLE)
    {
        std::string iface_name = data.contains("interface_name") ? data["interface_name"].get<std::string>() : "";
        std::string iface_alias = data.contains("interface_alias") ? data["interface_alias"].get<std::string>() : "";
        std::string iface_type = data.contains("interface_type") ? data["interface_type"].get<std::string>() : "";

        ret = iface_name + ":" + iface_alias + ":" + iface_type;
    }
    else if (table == NET_PROTOCOL_TABLE)
    {
        std::string iface_name = data.contains("interface_name") ? data["interface_name"].get<std::string>() : "";
        std::string net_type = data.contains("network_type") ? data["network_type"].get<std::string>() : "";

        ret = iface_name + ":" + net_type;
    }
    else if (table == NET_ADDRESS_TABLE)
    {
        std::string iface_name = data.contains("interface_name") ? data["interface_name"].get<std::string>() : "";
        std::string net_protocol = data.contains("network_type") ? std::to_string(data["network_type"].get<int>()) : "0";
        std::string net_ip = data.contains("network_ip") ? data["network_ip"].get<std::string>() : "";

        ret = iface_name + ":" + net_protocol + ":" + net_ip;
    }
    else if (table == USERS_TABLE)
    {
        ret = data.contains("user_name") ? data["user_name"].get<std::string>() : "";
    }
    else if (table == GROUPS_TABLE)
    {
        ret = data.contains("group_name") ? data["group_name"].get<std::string>() : "";
    }
    else if (table == SERVICES_TABLE)
    {
        std::string service_id = data.contains("service_id") ? data["service_id"].get<std::string>() : "";
        std::string file_path = data.contains("file_path") ? data["file_path"].get<std::string>() : "";

        ret = service_id + ":" + file_path;
    }
    else if (table == BROWSER_EXTENSIONS_TABLE)
    {
        std::string browser_name = data.contains("browser_name") ? data["browser_name"].get<std::string>() : "";
        std::string user_id = data.contains("user_id") ? data["user_id"].get<std::string>() : "";
        std::string browser_profile_path = data.contains("browser_profile_path") ? data["browser_profile_path"].get<std::string>() : "";
        std::string package_name = data.contains("package_name") ? data["package_name"].get<std::string>() : "";
        std::string package_version = data.contains("package_version_") ? data["package_version_"].get<std::string>() : "";

        ret = browser_name + ":" + user_id + ":" + browser_profile_path + ":" + package_name + ":" + package_version;
    }

    return ret;
}

std::string Syscollector::calculateHashId(const nlohmann::json& data, const std::string& table)
{
    std::string primaryKey = table + ":";

    if (data.contains(CONTAINER_ID_COLUMN) && data[CONTAINER_ID_COLUMN].is_string() &&
            !data[CONTAINER_ID_COLUMN].get_ref<const std::string&>().empty())
    {
        primaryKey += data[CONTAINER_ID_COLUMN].get<std::string>() + ":";
    }

    primaryKey += getPrimaryKeys(data, table);

    Utils::HashData hash(Utils::HashType::Sha1);
    hash.update(primaryKey.c_str(), primaryKey.size());

    const auto digest {hash.hash()};
    return wazuh::hex_encode(digest.data(), digest.size());
}

nlohmann::json Syscollector::addPreviousFields(nlohmann::json& current, const nlohmann::json& previous)
{
    using JsonPair = std::pair<nlohmann::json*, const nlohmann::json*>;
    using PathPair = std::pair<std::string, JsonPair>;

    std::stack<PathPair> stack;
    nlohmann::json modifiedKeys = nlohmann::json::array();

    stack.emplace("", JsonPair(&current, &previous));

    while (!stack.empty())
    {
        auto [path, pair] = stack.top();
        auto [curr, prev] = pair;
        stack.pop();

        for (auto& [key, value] : prev->items())
        {
            std::string currentPath = path;

            if (!path.empty())
            {
                currentPath.append(".").append(key);
            }
            else
            {
                currentPath = key;
            }

            if (curr->contains(key))
            {
                if ((*curr)[key].is_object() && value.is_object())
                {
                    stack.emplace(currentPath, JsonPair(&((*curr)[key]), &value));
                }
                else if ((*curr)[key] != value)
                {
                    modifiedKeys.push_back(currentPath);

                    size_t dotPos = currentPath.find('.');
                    std::string topLevelKey = (dotPos != std::string::npos) ? currentPath.substr(0, dotPos) : currentPath;

                    if (!current[topLevelKey].contains("previous"))
                    {
                        current[topLevelKey]["previous"] = nlohmann::json::object();
                    }

                    if (dotPos != std::string::npos)
                    {
                        std::string relativePath = currentPath.substr(dotPos + 1);
                        nlohmann::json::json_pointer pointer("/" + std::regex_replace(relativePath, std::regex("\\."), "/"));
                        current[std::move(topLevelKey)]["previous"][pointer] = value;
                    }
                    else
                    {
                        current[std::move(topLevelKey)]["previous"][key] = value;
                    }
                }
            }
        }
    }

    return modifiedKeys;
}

void Syscollector::setJsonField(nlohmann::json& target,
                                const nlohmann::json& source,
                                const std::string& keyPath,
                                const std::string& jsonKey,
                                bool createFields,
                                bool is_boolean)
{
    if (createFields || source.contains(jsonKey))
    {
        const nlohmann::json::json_pointer pointer(keyPath);

        if (source.contains(jsonKey) && source[jsonKey] != EMPTY_VALUE && source[jsonKey] != UNKNOWN_VALUE)
        {
            if (is_boolean)
            {
                const auto& value = source[jsonKey];

                if (value.is_number())
                {
                    target[pointer] = (value.get<int>() != 0);
                }
                else if (value.is_string())
                {
                    const std::string strValue = value.get<std::string>();
                    target[pointer] = (strValue != "0");
                }
                else
                {
                    target[pointer] = value;
                }
            }
            else
            {
                target[pointer] = source[jsonKey];
            }
        }
        else
        {
            target[pointer] = nullptr;
        }
    }
}

void Syscollector::setJsonFieldArray(nlohmann::json& target,
                                     const nlohmann::json& source,
                                     const std::string& destPath,
                                     const std::string& sourceKey,
                                     bool createFields)
{
    if (createFields || source.contains(sourceKey))
    {
        const nlohmann::json::json_pointer destPointer(destPath);
        target[destPointer] = nullptr;

        if (source.contains(sourceKey) && !source[sourceKey].is_null() && source[sourceKey] != EMPTY_VALUE && source[sourceKey] != UNKNOWN_VALUE)
        {
            const auto& value = source[sourceKey];
            target[destPointer] = nlohmann::json::array();

            // If the value is a string that contains commas, split it into multiple array elements
            if (value.is_string())
            {
                const auto valueStr = value.get<std::string>();
                const auto splitValues = Utils::split(valueStr, ',');

                for (const auto& splitValue : splitValues)
                {
                    const auto trimmedValue = Utils::trim(splitValue);

                    if (!trimmedValue.empty())
                    {
                        target[destPointer].push_back(trimmedValue);
                    }
                }
            }
            else
            {
                // For non-string values, add as single element
                target[destPointer].push_back(value);
            }
        }
    }
}

void Syscollector::setJsonFieldArrayFromJsonString(nlohmann::json& target,
                                                   const nlohmann::json& source,
                                                   const std::string& destPath,
                                                   const std::string& sourceKey,
                                                   bool createFields)
{
    if (createFields || source.contains(sourceKey))
    {
        const nlohmann::json::json_pointer destPointer(destPath);
        target[destPointer] = nullptr;

        if (source.contains(sourceKey) && source[sourceKey].is_string() && source[sourceKey] != EMPTY_VALUE && source[sourceKey] != UNKNOWN_VALUE)
        {
            const auto& valueStr = source[sourceKey].get_ref<const std::string&>();
            const auto parsed = nlohmann::json::parse(valueStr, nullptr, false);

            const bool isStringArray = parsed.is_array() &&
                                       std::all_of(parsed.begin(), parsed.end(), [](const nlohmann::json & element)
            {
                return element.is_string();
            });

            if (isStringArray)
            {
                // Empty elements are kept: an empty argument is still a distinct argument.
                if (!parsed.empty())
                {
                    target[destPointer] = parsed;
                }
            }
            else
            {
                // A value that is not a JSON string array (e.g. written by an older agent) is kept
                // whole, since there is no reliable way to split it.
                target[destPointer] = nlohmann::json::array({valueStr});
            }
        }
    }
}

// Sync protocol methods implementation
void Syscollector::initSyncProtocol(const std::string& moduleName, const std::string& syncDbPath, const std::string& syncDbPathVD,
                                    uint32_t integrityInterval)
{
    // Publish the protocols under the exclusive lock so a concurrent reader taking the
    // shared lock sees either a fully constructed protocol or none, never a half-assigned one.
    std::unique_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);

    m_dataCleanRetries = 3;  // Fixed default; the transport handles HTTP-level retries.
    m_integrityIntervalValue = integrityInterval;

    auto logger_func = [this](modules_log_level_t level, const std::string & msg)
    {
        this->m_logFunction(level, msg);
    };

    auto logger_func_vd = [moduleName, this](modules_log_level_t level, const std::string & msg)
    {
        this->m_logFunction(level, moduleName + "_vd: " + msg);
    };

    try
    {
        // Initialize regular sync protocol
        m_spSyncProtocol = std::make_unique<AgentSyncProtocol>(moduleName, syncDbPath, logger_func);
        m_logFunction(LOG_DEBUG, "Syscollector sync protocol initialized successfully with database: " + syncDbPath);

        // Initialize VD sync protocol with different module name to avoid routing conflicts.
        // isFeedBased = true: this instance's 409s are checked against the manager's VD feed
        // offset, not a per-item/global-state checksum -- see determineSyncFailureReasonBasedOnSyncResult().
        std::string vdModuleName = moduleName + "_vd";
        m_spSyncProtocolVD = std::make_unique<AgentSyncProtocol>(vdModuleName, syncDbPathVD, logger_func_vd,
                                                                 nullptr, nullptr, /*isFeedBased=*/true);
        m_logFunction(LOG_DEBUG, "Syscollector VD sync protocol initialized successfully with database: " + syncDbPathVD + " and module name: " + vdModuleName);

        // Initialize schema validator factory from embedded resources
        auto& validatorFactory = SchemaValidator::SchemaValidatorFactory::getInstance();

        if (!validatorFactory.isInitialized())
        {
            if (validatorFactory.initialize())
            {
                m_logFunction(LOG_DEBUG, "Schema validator initialized successfully from embedded resources");
            }
            else
            {
                m_logFunction(LOG_WARNING, "Failed to initialize schema validator. Schema validation will be disabled.");
            }
        }

        m_logFunction(LOG_DEBUG, "Integrity interval set to " + std::to_string(integrityInterval) + " seconds");
    }
    catch (const std::exception& ex)
    {
        m_logFunction(LOG_ERROR, "Failed to initialize Syscollector sync protocol: " + std::string(ex.what()));
        // Re-throw to allow caller to handle
        throw;
    }
}

// LCOV_EXCL_START
SyncModuleResult Syscollector::syncModule(Mode mode)
{
    if (m_paused || m_stopping.load())
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "Syscollector module is paused or stopping, skipping synchronization");
        }

        return {false, {}};
    }

    // RAII guard ensures m_syncing is set to false even if function exits early. Claimed under
    // the mutex a flush checks it with, so the two never both start.
    std::optional<ScanGuard> syncGuard;

    {
        std::lock_guard<std::mutex> lock(m_pauseMutex);

        // Checked again under the mutex pause() waits with: a pause() that lands after the check
        // above has already seen no sync running and returned.
        if (m_paused || m_stopping.load())
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Syscollector module is paused or stopping, skipping synchronization");
            }

            return {false, {}};
        }

        if (m_flushInProgress.load())
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Syscollector synchronization skipped: flush in progress");
            }

            return {false, {}};
        }

        if (m_startupDataCleanInProgress.load())
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Syscollector synchronization skipped: DataClean in progress");
            }

            return {false, {}};
        }

        syncGuard.emplace(m_syncing, m_pauseCv);
    }

    m_logFunction(LOG_INFO, "Starting inventory synchronization.");

    // Held for the whole function: setSyncProtocol()/setSyncProtocolVD() replace these
    // pointers under the exclusive lock, and synchronizeModule() below can run for a while
    // (network round trip), so a shared lock is needed for its full duration -- not just
    // around the "if (m_spSyncProtocol)" check -- to keep the object alive while it runs.
    // quiesce() calls stop() on both protocols before releaseResources() takes the
    // exclusive lock, so an in-flight synchronizeModule() call held here returns promptly
    // instead of blocking teardown.
    std::shared_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);

    bool overallSuccess = true;
    // #38601: true once either protocol actually opened a session with queued items. Success
    // alone cannot say that -- an empty queue reports success without contacting the manager.
    bool sentAnything = false;
    // True when either protocol stopped at its per-cycle block limit, so entries may still be
    // queued for the next cycle.
    bool reachedBlockLimit = false;
    // True when either protocol was stopped mid-cycle. A stop between two blocks still reports
    // success, so a caller logging an outcome has to check this first.
    bool stopped = false;
    std::string failureReason;

    // Sync regular (non-VD) data
    if (m_spSyncProtocol)
    {
        SyncModuleResult result = m_spSyncProtocol->synchronizeModule(mode, Option::SYNC);
        sentAnything = sentAnything || result.sentAnything;
        reachedBlockLimit = reachedBlockLimit || result.reachedBlockLimit;
        stopped = stopped || result.stopped;

        if (result.success)
        {
            int64_t firstSyncCompleted = 0;

            if (!getMetadataValue(SYSCOLLECTOR_FIRST_SYNC_COMPLETED_METADATA_KEY, firstSyncCompleted) || firstSyncCompleted == 0)
            {
                updateMetadataValue(SYSCOLLECTOR_FIRST_SYNC_COMPLETED_METADATA_KEY, Utils::getSecondsFromEpoch());
            }
        }
        else
        {
            overallSuccess = false;
            failureReason = result.failureReason;

            if (result.stopped || m_stopping.load())
            {
                // Not a real failure: the sync was aborted because the module is stopping.
                // Report it as an expected event, not a WARNING.
                m_logFunction(LOG_INFO, "Syscollector synchronization aborted: the module is stopping.");
            }
            else if (result.awaitingPrerequisite)
            {
                // Not a real failure either: the manager hasn't synchronized this agent's groups
                // yet, most commonly right after enrollment/restart. Expected to clear on its own.
                m_logFunction(LOG_INFO, "Syscollector synchronization deferred: " + result.failureReason);
            }
            else if ((result.managerNotReady || result.localTransportUnavailable) &&
                     result.consecutiveFailures <= SYNC_MANAGER_NOT_READY_TOLERANCE)
            {
                // Either the manager is not ready for this agent yet, or the local sync intake
                // itself isn't reachable yet -- both mostly right after a restart -- and the sync
                // has not failed enough times in a row to suspect it will not clear.
                m_logFunction(LOG_INFO, "Syscollector synchronization deferred: " + result.failureReason +
                              " Will retry next cycle.");
            }
            else if (result.managerNotReady || result.localTransportUnavailable)
            {
                // Neither condition has cleared for several cycles in a row.
                m_logFunction(LOG_WARNING, "Syscollector synchronization failed " +
                              std::to_string(result.consecutiveFailures) + " times in a row: " + result.failureReason);
            }
            else if (result.consecutiveFailures <= SYNC_MANAGER_NOT_READY_TOLERANCE)
            {
                // Same grace as the managerNotReady/localTransportUnavailable branch above: a
                // session rejection (e.g. 409 checksum/version mismatch) is ordinarily transient
                // -- the state it disagreed about (an index checksum, a feed offset) is expected
                // to catch up within a cycle or two -- so it is not yet worth a WARNING.
                m_logFunction(LOG_INFO, "Syscollector synchronization deferred" +
                              (result.failureReason.empty() ? "." : ": " + result.failureReason) +
                              " Will retry next cycle.");
            }
            else
            {
                m_logFunction(LOG_WARNING, "Syscollector synchronization failed " +
                              std::to_string(result.consecutiveFailures) + " times in a row" +
                              (result.failureReason.empty() ? "." : ": " + result.failureReason));
            }
        }
    }

    // Check if stopping before proceeding with VD sync
    if (m_stopping.load())
    {
        m_logFunction(LOG_DEBUG, "Stop received during synchronization, skipping VD sync");
        return {false, {}};
    }

    // Sync VD data with appropriate option based on first scan status
    if (m_spSyncProtocolVD)
    {
        SyncModuleResult vdResult = synchronizeVDTables(mode);
        sentAnything = sentAnything || vdResult.sentAnything;
        reachedBlockLimit = reachedBlockLimit || vdResult.reachedBlockLimit;
        stopped = stopped || vdResult.stopped;

        if (!vdResult.success)
        {
            overallSuccess = false;

            if (failureReason.empty())
            {
                failureReason = vdResult.failureReason;
            }

            if (vdResult.stopped || m_stopping.load())
            {
                // Not a real failure: the VD sync was aborted because the module is stopping
                m_logFunction(LOG_INFO, "Syscollector VD synchronization aborted: the module is stopping.");
            }
            else if (vdResult.awaitingPrerequisite)
            {
                // Not a real failure either: the groups the manager has to assign have not
                // arrived yet, most commonly during the first cycle(s) after an agent restart,
                // before the first notify round trip completes. Expected to clear on its own
                // within the next cycle or two.
                m_logFunction(LOG_INFO, "Syscollector VD synchronization deferred: " + vdResult.failureReason);
            }
            else if (vdResult.feedNotReady)
            {
                // Not a real failure either: a new manager answers this while it loads its CVE
                // feed, which can take more than half an hour. Checked before managerNotReady,
                // which is also set, so it never reaches the "failed N times in a row" WARNING.
                m_logFunction(LOG_INFO, "Syscollector VD synchronization deferred: " + vdResult.failureReason);
            }
            else if ((vdResult.managerNotReady || vdResult.localTransportUnavailable) &&
                     vdResult.consecutiveFailures <= SYNC_MANAGER_NOT_READY_TOLERANCE)
            {
                // Either the manager is not ready for this agent yet, or the local sync intake
                // itself isn't reachable yet -- both mostly right after a restart -- and the sync
                // has not failed enough times in a row to suspect it will not clear.
                m_logFunction(LOG_INFO, "Syscollector VD synchronization deferred: " + vdResult.failureReason +
                              " Will retry next cycle.");
            }
            else if (vdResult.managerNotReady || vdResult.localTransportUnavailable)
            {
                // Neither condition has cleared for several cycles in a row.
                m_logFunction(LOG_WARNING, "Syscollector VD synchronization failed " +
                              std::to_string(vdResult.consecutiveFailures) + " times in a row: " + vdResult.failureReason);
            }
            else if (vdResult.consecutiveFailures <= SYNC_MANAGER_NOT_READY_TOLERANCE)
            {
                // Same grace as the managerNotReady/localTransportUnavailable branch above: a
                // session rejection (e.g. 409 version_mismatch -- most commonly a fresh agent's
                // first VD sync racing the manager's already-loaded feed, #39543) is ordinarily
                // transient -- the agent's locally known feed offset is expected to catch up
                // within a cycle or two -- so it is not yet worth a WARNING.
                m_logFunction(LOG_INFO, "Syscollector VD synchronization deferred" +
                              (vdResult.failureReason.empty() ? "." : ": " + vdResult.failureReason) +
                              " Will retry next cycle.");
            }
            else
            {
                m_logFunction(LOG_WARNING, "Syscollector VD synchronization failed " +
                              std::to_string(vdResult.consecutiveFailures) + " times in a row" +
                              (vdResult.failureReason.empty() ? "." : ": " + vdResult.failureReason));
            }
        }
    }

    if (!overallSuccess)
    {
        // The identity resend only runs after a successful synchronization, so a failed one is
        // the attempt that failed: the sync thread backs off on it just as on a failed resend.
        m_identityResyncAttempts.fetch_add(1);
    }

    if (overallSuccess)
    {
        m_logFunction(LOG_INFO,
                      sentAnything
                      ? "Syscollector synchronization process finished successfully."
                      : "Syscollector synchronization process finished: nothing to send.");
    }

    // Eight initializers for eight fields: localTransportUnavailable sits between
    // awaitingPrerequisite and sentAnything, and omitting it would silently put sentAnything in
    // its place -- two consecutive bools, so nothing would fail to compile.
    // Designated, not positional: this struct grows from more than one direction and its new
    // fields are all bool, so a list written for the old shape still compiles and binds values
    // to the wrong members. That is not hypothetical -- rebasing onto #38656, which appends
    // sessionSkipped, left this list one short and fed sentAnything into sessionSkipped, which
    // is the field persistVDFirstSyncIfNeeded() gates the VD first-sync marker on.
    return {.success = overallSuccess,
            .failureReason = std::move(failureReason),
            .stopped = stopped,
            .sentAnything = sentAnything,
            .reachedBlockLimit = reachedBlockLimit};
}
// LCOV_EXCL_STOP

void Syscollector::persistDifference(const std::string& id, Operation operation, const std::string& index, const std::string& data, uint64_t version, bool isDataContext)
{
    // Serialize against releaseResources(): this entry point is driven by threads that
    // outlive the module teardown (wcom's detached dispatcher and agent-info's in-process
    // coordination polls), so the members it reaches must not be reset underneath it.
    std::shared_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);

    if (auto* protocol = protocolForIndex(index))
    {
        protocol->persistDifference(id, operation, index, data, version, isDataContext);
    }
}

bool Syscollector::isVDIndex(const std::string& index)
{
    // VD tables: system (os), packages, hotfixes
    return index == SYSCOLLECTOR_SYNC_INDEX_SYSTEM ||
           index == SYSCOLLECTOR_SYNC_INDEX_PACKAGES ||
           index == SYSCOLLECTOR_SYNC_INDEX_HOTFIXES;
}

// Only for the index's queue. Integrity checks run on m_spSyncProtocol for every index, so a clean
// on the VD protocol must also clear the mismatches stored there (see resyncTableToManager()).
IAgentSyncProtocol* Syscollector::protocolForIndex(const std::string& index) const
{
    const bool isVDTable = isVDIndex(index);

    if (isVDTable && m_spSyncProtocolVD)
    {
        return m_spSyncProtocolVD.get();
    }

    return m_spSyncProtocol.get();
}

bool Syscollector::parseResponseBuffer(const uint8_t* data, size_t length)
{
    // Serialize against releaseResources(): this entry point is driven by threads that
    // outlive the module teardown (wcom's detached dispatcher and agent-info's in-process
    // coordination polls), so the members it reaches must not be reset underneath it.
    std::shared_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);

    // Route to regular (non-VD) sync protocol only
    if (m_spSyncProtocol)
    {
        return m_spSyncProtocol->parseResponseBuffer(data, length);
    }

    return false;
}

bool Syscollector::parseResponseBufferVD(const uint8_t* data, size_t length)
{
    // Serialize against releaseResources(): this entry point is driven by threads that
    // outlive the module teardown (wcom's detached dispatcher and agent-info's in-process
    // coordination polls), so the members it reaches must not be reset underneath it.
    std::shared_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);

    // Route to VD sync protocol only
    if (m_spSyncProtocolVD)
    {
        return m_spSyncProtocolVD->parseResponseBuffer(data, length);
    }

    return false;
}

// LCOV_EXCL_START
std::vector<nlohmann::json> Syscollector::fetchAllFromTable(const std::string& tableName, const std::set<std::string>& excludeIds, bool forceAll)
{
    std::vector<nlohmann::json> results;

    if (!m_spDBSync)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_WARNING, "Cannot fetch from table " + tableName + ": DBSync not initialized");
        }

        return results;
    }

    try
    {
        // Determine if we need to filter by sync=1
        // Find the index for this table to check document limits
        auto indexIt = INDEX_MAP.find(tableName);
        std::string rowFilterClause;

        if (forceAll)
        {
            // Force fetching all records regardless of limits (for VD hotfixes)
            rowFilterClause = "";

            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Fetching ALL records from " + tableName + " (forceAll=true)");
            }
        }
        else if (indexIt != INDEX_MAP.end())
        {
            const std::string& index = indexIt->second;

            if (syncFilterRequired(index))
            {
                // With limits: only include items with sync=1 (within document limits)
                rowFilterClause = "WHERE sync=1";
            }
            else
            {
                // No limits: include all items regardless of sync value
                rowFilterClause = "";
            }
        }
        else
        {
            // No index mapping found, default to no filter
            rowFilterClause = "";
        }

        // Build SELECT query to fetch rows from the table
        auto selectQuery = SelectQuery::builder()
                           .table(tableName)
                           .columnList({"*"})
                           .rowFilter(rowFilterClause)
                           .build();

        // Callback to collect selected rows, filtering out excluded IDs in-memory
        // Note: We filter in the callback because excluded IDs are hash values (SHA1),
        // not primary keys, so we cannot use SQL WHERE clause directly
        const auto selectCallback = [&](ReturnTypeCallback returnType, const nlohmann::json & resultData)
        {
            if (returnType == SELECTED)
            {
                // Calculate the hash ID for this row
                std::string rowId = calculateHashId(resultData, tableName);

                // Only include if not in the exclude list
                if (excludeIds.find(rowId) == excludeIds.end())
                {
                    results.push_back(resultData);
                }
            }
        };

        m_spDBSync->selectRows(selectQuery.query(), selectCallback);

        if (m_logFunction)
        {
            std::string filterInfo = rowFilterClause.empty() ? " (no limit filter)" : " with sync=1";
            m_logFunction(LOG_DEBUG_VERBOSE, "Fetched " + std::to_string(results.size()) + " rows" + filterInfo +
                          " from table " + tableName + " (excluded " + std::to_string(excludeIds.size()) + " DataValue items)");
        }
    }
    catch (const std::exception& e)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Failed to fetch from table " + tableName + ": " + std::string(e.what()));
        }
    }

    return results;
}

std::vector<std::string> Syscollector::getDataContextTables(Operation operation, const std::string& index)
{
    std::vector<std::string> tables;

    // Apply platform-specific DataContext inclusion rules
    if (index == SYSCOLLECTOR_SYNC_INDEX_SYSTEM)
    {
        // OS changes → include packages as DataContext
        if (operation == Operation::CREATE || operation == Operation::MODIFY)
        {
            tables.push_back(PACKAGES_TABLE);

#ifdef _WIN32
            // Windows: also include hotfixes
            tables.push_back(HOTFIXES_TABLE);
#endif
        }
    }
    else if (index == SYSCOLLECTOR_SYNC_INDEX_PACKAGES)
    {
        // Package changes
        if (operation == Operation::DELETE_)
        {
            // Package DELETE → NO DataContext
            // (no tables added)
        }
        else  // CREATE or MODIFY
        {
            // Linux/macOS: include OS
            // Windows: include hotfixes (and OS implicitly needed but not in spec)
            tables.push_back(OS_TABLE);

#ifdef _WIN32
            // Windows: also include hotfixes (except on delete, handled above)
            tables.push_back(HOTFIXES_TABLE);
#endif
        }
    }

#ifdef _WIN32
    else if (index == SYSCOLLECTOR_SYNC_INDEX_HOTFIXES)
    {
        tables.push_back(OS_TABLE);
        tables.push_back(PACKAGES_TABLE);
        tables.push_back(HOTFIXES_TABLE);
    }

#endif

    if (m_logFunction && !tables.empty())
    {
        std::string tablesStr;

        for (const auto& table : tables)
        {
            if (!tablesStr.empty()) tablesStr += ", ";

            tablesStr += table;
        }

        m_logFunction(LOG_DEBUG, "DataContext tables for index=" + index +
                      " operation=" + std::to_string(static_cast<int>(operation)) +
                      ": [" + tablesStr + "]");
    }

    return tables;
}

bool Syscollector::isVDFirstSyncDone()
{
    int64_t vdFirstSyncCompleted = 0;
    return getMetadataValue(SYSCOLLECTOR_VD_FIRST_SYNC_COMPLETED_METADATA_KEY, vdFirstSyncCompleted)
           && vdFirstSyncCompleted > 0;
}

SyncModuleResult Syscollector::synchronizeVDTables(const Mode mode)
{
    Option vdOption;
    const bool firstSyncDone = isVDFirstSyncDone();

    if (!m_vdSyncEnabled)
    {
        // If packages, OS or hotfixes are disabled, use regular SYNC option
        vdOption = Option::SYNC;
        m_logFunction(LOG_DEBUG, "Using SYNC option (VD scanning disabled)");
    }
    else if (!m_vdRearmRequeued.load() && vdLaneRearmState() == VD_REARM_PENDING)
    {
        // The lane is back after being disabled, and its inventory has not been requeued yet:
        // what is queued is only what changed since, so a first-scan session sent now would leave
        // without the OS or the packages. rearmVDLaneIfPending() requeues it and sends it. Held
        // like a session another synchronization is already sending: nothing sent, nothing to
        // record, and not a failure, so the plain lane's session still counts.
        m_logFunction(LOG_DEBUG, "VD synchronization held until the vulnerability inventory is resent as a first scan.");
        SyncModuleResult held;
        held.success = true;
        held.sessionSkipped = true;
        return held;
    }
    else
    {
        // Use VDFIRST for first scan, VDSYNC for subsequent syncs
        vdOption = firstSyncDone ? Option::VDSYNC : Option::VDFIRST;
    }

    // Sent whatever the manager's vulnerability feed is doing: the session carries the feed
    // offset this agent last heard about (0 when it never heard one) and the manager decides
    // from there -- 503 + Retry-After while its feed is still loading, accepted and indexed
    // without a scan when its scanner is not running at all.
    const SyncModuleResult vdResult = m_spSyncProtocolVD->synchronizeModule(mode, vdOption);

    // Not for a call that ran no session at all: a flush landing on top of the periodic cycle
    // is reported as a success, and recording a VD first sync for it would tell agent-info a
    // full scan has covered this agent when nothing was sent. #38899: an empty queue takes the
    // same early-success path (sentAnything false), so it must be excluded here too -- success
    // alone does not prove the manager received this agent's first snapshot.
    // Only a VDFIRST session builds the manager's vulnerabilities for this agent. A SYNC one, sent
    // while the lane is disabled, indexes the inventory and scans nothing, so recording it would
    // make the session that follows re-enabling the lane go out as VDSYNC: an alert for every
    // vulnerability the agent already had.
    persistVDFirstSyncIfNeeded(vdOption == Option::VDFIRST && vdResult.success && vdResult.sentAnything &&
                               !vdResult.sessionSkipped, firstSyncDone);

    return vdResult;
}

void Syscollector::persistVDFirstSyncIfNeeded(const bool vdResult, const bool firstSyncDone)
{
    if (vdResult && !firstSyncDone && !m_stopping.load())
    {
        if (updateMetadataValue(SYSCOLLECTOR_VD_FIRST_SYNC_COMPLETED_METADATA_KEY, Utils::getSecondsFromEpoch()))
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_INFO, "VD first sync completed, metadata marker persisted.");
            }
        }
        else if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Failed to persist VD first sync metadata marker.");
        }
    }
    else if (m_stopping.load() && vdResult && !firstSyncDone)
    {
        m_logFunction(LOG_DEBUG, "VD first sync successful but module is stopping, metadata marker not persisted.");
    }
    else if (!vdResult)
    {
        m_logFunction(LOG_DEBUG, "VD sync was not successful, metadata marker not persisted.");
    }
}

int64_t Syscollector::vdLaneRearmState()
{
    int64_t state = VD_REARM_NONE;

    if (!getMetadataValue(SYSCOLLECTOR_VD_LANE_REARM_METADATA_KEY, state))
    {
        return VD_REARM_NONE;
    }

    return state;
}

void Syscollector::holdVDLaneForRearm()
{
    // Recorded before the marker is cleared, never after: with the marker cleared and nothing
    // recorded, the session that follows re-enabling the lane would go out as a first scan carrying
    // only what changed -- no OS or no packages -- and the manager would build an incomplete set of
    // vulnerabilities without saying so. If this write fails the marker is left as it is: the worst
    // outcome is then the alerts this exists to avoid, not missing vulnerabilities.
    if (vdLaneRearmState() != VD_REARM_PENDING &&
            !updateMetadataValue(SYSCOLLECTOR_VD_LANE_REARM_METADATA_KEY, VD_REARM_PENDING))
    {
        m_logFunction(LOG_WARNING, "Could not record that the vulnerability inventory has to be resent as a first scan "
                      "when Vulnerability Detector synchronization is enabled.");
        return;
    }

    // A stop between the two writes leaves the marker set; the re-arm clears it again before it
    // sends anything.
    if (isVDFirstSyncDone() && !updateMetadataValue(SYSCOLLECTOR_VD_FIRST_SYNC_COMPLETED_METADATA_KEY, 0))
    {
        m_logFunction(LOG_WARNING, "Could not reset the VD first-sync marker; it will be reset before the vulnerability "
                      "inventory is resent.");
    }
}

void Syscollector::rearmVDLaneIfPending()
{
    if (!m_vdSyncEnabled || !m_spSyncProtocolVD)
    {
        return;
    }

    if (vdLaneRearmState() != VD_REARM_PENDING)
    {
        return;
    }

    if (m_vdRearmRequeued.load())
    {
        // Requeued earlier in this run, so the queue holds the whole VD inventory and the ordinary
        // cycle sends it as a first scan. Done once that session landed.
        if (isVDFirstSyncDone())
        {
            updateMetadataValue(SYSCOLLECTOR_VD_LANE_REARM_METADATA_KEY, VD_REARM_NONE);
        }

        return;
    }

    if (!m_vdLaneScanCompleted.load())
    {
        // The scan after re-enabling refills the tables the disabled-collectors cleanup emptied;
        // resent before it, the first-scan session would leave with an empty packages table and
        // the manager would scan nothing. synchronizeVDTables() holds the lane meanwhile.
        m_logFunction(LOG_DEBUG, "Vulnerability inventory resend waits for a complete scan.");
        return;
    }

    m_logFunction(LOG_DEBUG, "Vulnerability Detector synchronization is enabled. Resending the vulnerability "
                  "inventory as a first scan.");

    // Before anything is queued: synchronizeVDTables() picks VDFIRST only while this is unset.
    if (!updateMetadataValue(SYSCOLLECTOR_VD_FIRST_SYNC_COMPLETED_METADATA_KEY, 0))
    {
        m_logFunction(LOG_WARNING, "Could not reset the VD first-sync marker; the vulnerability inventory resend will "
                      "be retried on the next sync cycle.");
        return;
    }

    // Queued only, like the VD pass of checkAgentIdentity(): a single session has to carry the
    // whole inventory, since each first-scan session starts by deleting what the previous one
    // indexed for this agent.
    std::vector<std::string> requeued;

    for (const auto& [tableName, index] : INDEX_MAP)
    {
        if (!isVDIndex(index) || !isCollectorEnabledForTable(tableName))
        {
            continue;
        }

        if (m_stopping.load())
        {
            // Still pending, so the next start requeues the lane from the beginning.
            return;
        }

        if (!resyncTableToManager(tableName, index, false, "it will be retried on the next sync cycle"))
        {
            // Still pending: the next cycle requeues every VD table again, and the lane stays held
            // so the tables queued here do not leave without the one that failed.
            return;
        }

        requeued.push_back(tableName);
    }

    if (m_stopping.load())
    {
        return;
    }

    // From here the queue holds the whole inventory and the lane is released for the rest of this
    // run: whichever session sends it next -- the one below or a later cycle's -- is a first scan.
    // Released in memory only. The rows just queued sit in the persistent queue's in-memory buffer
    // until its next flush, so a persisted "requeued" state could outlive them in a crash and let
    // the next run send a first scan with part of the inventory. The persisted state stays pending
    // until the first scan lands, and a run that ends before that requeues the lane again.
    m_vdRearmRequeued = true;

    // Same reason as the identity resync stamps them: the integrity check that follows in this pass
    // would otherwise compare checksums the manager has not recomputed yet and clear these indices
    // again, behind the rows just queued.
    for (const auto& tableName : requeued)
    {
        updateLastSyncTime(tableName, Utils::getSecondsFromEpoch());
    }

    syncModule(Mode::DELTA);

    if (isVDFirstSyncDone())
    {
        updateMetadataValue(SYSCOLLECTOR_VD_LANE_REARM_METADATA_KEY, VD_REARM_NONE);
    }
}

void Syscollector::processVDDataContext()
{
    // Skip DataContext processing on first VD scan or if protocol not initialized
    if (!m_spSyncProtocolVD || !isVDFirstSyncDone())
    {
        return;
    }

    if (m_logFunction)
    {
        m_logFunction(LOG_DEBUG, "Processing VD DataContext after scan");
    }

    try
    {
        // Step 0: Clear any existing DataContext from previous scans
        // This prevents inconsistencies if a scan happens before the previous sync completes
        m_spSyncProtocolVD->clearAllDataContext();

        // Step 1: Fetch pending DataValue items from syscollector_vd_sync.db
        std::vector<PersistedData> pendingDataValues = m_spSyncProtocolVD->fetchPendingItems(true);

        if (pendingDataValues.empty())
        {
            return;
        }

        // Step 2: Build exclusion sets - IDs of items already submitted as DataValue
        // These IDs are calculated from local.db data, so they match what we'll calculate later
        std::map<std::string, std::set<std::string>> dataValueIdsByIndex;

        for (const auto& dataValue : pendingDataValues)
        {
            dataValueIdsByIndex[dataValue.index].insert(dataValue.id);
        }

        // Step 3: Determine what DataContext tables are needed based on platform rules
        std::set<std::string> dataContextTablesToFetch;

        for (const auto& dataValue : pendingDataValues)
        {
            std::vector<std::string> contextTables = getDataContextTables(dataValue.operation, dataValue.index);

            for (const auto& table : contextTables)
            {
                dataContextTablesToFetch.insert(table);
            }
        }

        if (dataContextTablesToFetch.empty())
        {
            return;
        }

        // Step 4: Fetch and submit DataContext for each required table
        size_t totalDataContextItems = 0;

        for (const auto& tableName : dataContextTablesToFetch)
        {
            std::string contextIndex;
            std::set<std::string> excludeIds;

            if (tableName == OS_TABLE)
            {
                contextIndex = SYSCOLLECTOR_SYNC_INDEX_SYSTEM;
                excludeIds = dataValueIdsByIndex[SYSCOLLECTOR_SYNC_INDEX_SYSTEM];
            }
            else if (tableName == PACKAGES_TABLE)
            {
                contextIndex = SYSCOLLECTOR_SYNC_INDEX_PACKAGES;
                excludeIds = dataValueIdsByIndex[SYSCOLLECTOR_SYNC_INDEX_PACKAGES];
            }
            else if (tableName == HOTFIXES_TABLE)
            {
                contextIndex = SYSCOLLECTOR_SYNC_INDEX_HOTFIXES;
                excludeIds = dataValueIdsByIndex[SYSCOLLECTOR_SYNC_INDEX_HOTFIXES];
            }

            if (contextIndex.empty())
            {
                continue;
            }

            // Fetch all items from local.db, excluding those already in DataValue
            // Since local.db is stable during scan, the calculated IDs will match
            // For HOTFIXES_TABLE: fetch ALL hotfixes regardless of document limits (VD needs complete data)
            bool forceAll = (tableName == HOTFIXES_TABLE);
            std::vector<nlohmann::json> contextItems = fetchAllFromTable(tableName, excludeIds, forceAll);

            for (const auto& item : contextItems)
            {
                try
                {
                    const auto ecsPair = ecsData(item, tableName);
                    const auto statefulToSend{ecsPair.first.dump()};

                    // Calculate ID the same way as done during scan for DataValue
                    std::string itemId = calculateHashId(item, tableName);

                    // Validate stateful event before persisting VD DataContext
                    bool shouldPersist = true;
                    std::string context = "VD DataContext, table: " + tableName;

                    // Use helper function to validate and log
                    bool validationPassed = validateSchemaAndLog(statefulToSend, contextIndex, context);

                    if (!validationPassed)
                    {
                        if (m_logFunction)
                        {
                            m_logFunction(LOG_DEBUG, "Skipping persistence of invalid VD DataContext event");
                        }

                        shouldPersist = false;
                    }

                    // Submit as DataContext (isDataContext=true)
                    // Note: operation and version parameters are not used for DataContext
                    if (shouldPersist)
                    {
                        m_spSyncProtocolVD->persistDifference(itemId, Operation::MODIFY, contextIndex, statefulToSend, 0, true);
                        totalDataContextItems++;
                    }
                }
                catch (const std::exception& e)
                {
                    if (m_logFunction)
                    {
                        m_logFunction(LOG_ERROR, "Failed to persist DataContext from " + tableName + ": " + std::string(e.what()));
                    }
                }
            }

            if (m_logFunction && !contextItems.empty())
            {
                m_logFunction(LOG_DEBUG, "Added " + std::to_string(contextItems.size()) + " DataContext items from " + tableName);
            }
        }

        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "VD DataContext complete: " + std::to_string(totalDataContextItems) +
                          " items for " + std::to_string(pendingDataValues.size()) + " DataValues");
        }
    }
    catch (const std::exception& e)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Error processing VD DataContext: " + std::string(e.what()));
        }
    }
}

bool Syscollector::notifyDataClean(const std::vector<std::string>& indices)
{
    // Serialize against releaseResources(): this entry point is driven by threads that
    // outlive the module teardown (wcom's detached dispatcher and agent-info's in-process
    // coordination polls), so the members it reaches must not be reset underneath it.
    std::shared_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);

    if (m_spSyncProtocol)
    {
        return m_spSyncProtocol->notifyDataClean(indices).success;
    }

    return false;
}

void Syscollector::deleteDatabase()
{
    // Serialize against releaseResources(): this entry point is driven by threads that
    // outlive the module teardown (wcom's detached dispatcher and agent-info's in-process
    // coordination polls), so the members it reaches must not be reset underneath it.
    std::shared_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);
    deleteDatabaseUnlocked();
}

void Syscollector::deleteDatabaseUnlocked()
{
    // The caller must already hold m_resourcesMutex. This body is split out of
    // deleteDatabase() so deleteDisableCollectorsData(), which holds the mutex shared for
    // its whole body, does not acquire a second shared lock on the same thread: most
    // std::shared_mutex implementations block new readers once a writer is queued, so the
    // nested acquisition would wait behind a pending releaseResources() or
    // initSyncProtocol() while still holding the outer lock those writers are waiting for.
    if (m_spSyncProtocol)
    {
        m_spSyncProtocol->deleteDatabase();
    }

    if (m_spSyncProtocolVD)
    {
        m_spSyncProtocolVD->deleteDatabase();
    }

    if (m_spDBSync)
    {
        m_spDBSync->closeAndDeleteDatabase();
    }

    forgetContainerContexts();
}
// LCOV_EXCL_STOP

bool Syscollector::pause()
{
    if (m_logFunction)
    {
        m_logFunction(LOG_DEBUG, "Syscollector module pause requested");
    }

    // Set the pause flag first to prevent new operations from starting
    m_paused = true;

    // Wait for BOTH scan and sync operations to complete
    std::unique_lock<std::mutex> lock(m_pauseMutex);
    m_pauseCv.wait(lock, [this]
    {
        bool scanDone = !m_scanning.load();
        bool syncDone = !m_syncing.load();
        return (scanDone && syncDone) || m_stopping.load();
    });

    if (m_logFunction)
    {
        if (m_stopping.load())
        {
            m_logFunction(LOG_DEBUG, "Syscollector module pause interrupted by shutdown");
        }
        else
        {
            m_logFunction(LOG_DEBUG, "Syscollector module paused successfully");
        }
    }

    // Return false if interrupted by shutdown, true if successfully paused
    return !m_stopping.load();
}

void Syscollector::resume()
{
    if (m_logFunction)
    {
        m_logFunction(LOG_INFO, "Resuming Syscollector module");
    }

    m_paused = false;
    m_cv.notify_one();
}

int Syscollector::flush()
{
    if (!m_asyncFlushController)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Syscollector async flush controller not initialized");
        }

        return -1;
    }

    return m_asyncFlushController->startFlush() ? 0 : -1;
}

int Syscollector::executeFlushSync()
{
    if (m_logFunction)
    {
        m_logFunction(LOG_INFO, "Syscollector flush requested - syncing pending messages");
    }

    // Nothing to flush if neither sync protocol is initialized.
    if (!m_spSyncProtocol && !m_spSyncProtocolVD)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_INFO, "Syscollector sync protocol not initialized, flush skipped");
        }

        return 0; // Not an error - just nothing to flush
    }

    // Wait for a running synchronization or recovery before sending: a recovery clears the
    // manager's indices with a DataClean, which has no session guard of its own and would reset
    // this flush's session under it. agent-info polls the flush with no deadline, so waiting here
    // only delays the coordination. The flags are cleared outside this mutex (ScanGuard), so the
    // condition is re-checked every second rather than relying on the notification alone.
    {
        std::unique_lock<std::mutex> lock(m_pauseMutex);

        while ((m_syncing.load() || m_recoveryInProgress.load()) && !m_stopping.load())
        {
            m_pauseCv.wait_for(lock, std::chrono::seconds(1));
        }

        if (m_stopping.load())
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_INFO, "Syscollector flush skipped: module is stopping");
            }

            return -1;
        }

        m_flushInProgress = true;
    }

    DEFER([this]()
    {
        {
            std::lock_guard<std::mutex> lock(m_pauseMutex);
            m_flushInProgress = false;
        }

        m_pauseCv.notify_all();
    });

    // Trigger immediate synchronization to flush pending messages.
    SyncModuleResult result = {true, {}};
    SyncModuleResult vdResult = {true, {}};

    if (m_spSyncProtocol)
    {
        result = m_spSyncProtocol->synchronizeModule(Mode::DELTA);
    }

    if (m_spSyncProtocolVD)
    {
        vdResult = synchronizeVDTables(Mode::DELTA);
    }

    const bool overallSuccess = result.success && vdResult.success;

    if (overallSuccess)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_INFO, "Syscollector flush completed successfully");
        }

        return 0;
    }

    const bool stopping = (m_spSyncProtocol && m_spSyncProtocol->shouldStop()) ||
                          (m_spSyncProtocolVD && m_spSyncProtocolVD->shouldStop());

    if (m_logFunction)
    {
        if (stopping)
        {
            m_logFunction(LOG_INFO, "Syscollector flush skipped: module is stopping");
        }
        else
        {
            std::string failedQueues;

            if (!result.success && !vdResult.success)
                failedQueues = "both syscollector and VD queues";
            else if (!result.success)
                failedQueues = "syscollector queue";
            else
                failedQueues = "VD queue";

            std::string reason;

            if (!result.success && !result.failureReason.empty())
                reason = result.failureReason;

            if (!vdResult.success && !vdResult.failureReason.empty())
                reason += (reason.empty() ? "" : "; VD: ") + vdResult.failureReason;

            const std::string reasonSuffix = reason.empty() ? "" : ": " + reason;

            // A queue that failed counts as "manager not ready" only if that specific sync said so
            // (either the manager itself, or the local sync intake being unreachable -- both share
            // the same restart-hiccup shape); a queue that succeeded does not veto the deferral.
            const bool allFailuresManagerNotReady =
                (result.success   || result.managerNotReady || result.localTransportUnavailable) &&
                (vdResult.success || vdResult.managerNotReady || vdResult.localTransportUnavailable);

            // Longest manager-not-ready streak among the queues that actually failed.
            unsigned int streak = 0;

            if (!result.success && (result.managerNotReady || result.localTransportUnavailable) &&
                    result.consecutiveFailures > streak)
                streak = result.consecutiveFailures;

            if (!vdResult.success && (vdResult.managerNotReady || vdResult.localTransportUnavailable) &&
                    vdResult.consecutiveFailures > streak)
                streak = vdResult.consecutiveFailures;

            if (allFailuresManagerNotReady && streak <= SYNC_MANAGER_NOT_READY_TOLERANCE)
            {
                // The manager is not ready for this agent yet, mostly right after a restart, and the
                // sync has not failed enough times in a row to suspect it will not clear.
                m_logFunction(LOG_INFO, "Syscollector flush deferred: " + failedQueues + reasonSuffix +
                              " Will retry next cycle.");
            }
            else if (allFailuresManagerNotReady)
            {
                // Not a restart hiccup any more: the manager has not been ready for several cycles.
                m_logFunction(LOG_WARNING, "Syscollector flush failed " + std::to_string(streak) +
                              " times in a row: " + failedQueues + reasonSuffix);
            }
            else
            {
                m_logFunction(LOG_WARNING, "Syscollector flush failed: " + failedQueues + reasonSuffix);
            }
        }
    }

    return stopping ? 0 : -1;
}

int Syscollector::getMaxVersion()
{
    int maxVersion = 0;

    if (!m_spDBSync)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "DBSync is null, cannot get max version");
        }

        return -1;
    }

    try
    {
        // Iterate through all Syscollector tables to find the maximum version
        for (const auto& [tableName, indexName] : INDEX_MAP)
        {
            int tableMaxVersion = 0;

            auto selectQuery = SelectQuery::builder()
                               .table(tableName)
                               .columnList({"MAX(version) AS max_version"})
                               .build();

            const auto callback = [&tableMaxVersion](ReturnTypeCallback returnType, const nlohmann::json & resultData)
            {
                if (returnType == SELECTED && resultData.contains("max_version"))
                {
                    if (resultData["max_version"].is_number())
                    {
                        tableMaxVersion = resultData["max_version"].get<int>();
                    }
                    else if (resultData["max_version"].is_null())
                    {
                        tableMaxVersion = 0;
                    }
                }
            };

            m_spDBSync->selectRows(selectQuery.query(), callback);

            // Update global max if this table's max is higher
            if (tableMaxVersion > maxVersion)
            {
                maxVersion = tableMaxVersion;
            }
        }

        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "Syscollector get_version returned: " + std::to_string(maxVersion));
        }
    }
    catch (const std::exception& ex)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Error getting max version: " + std::string(ex.what()));
        }

        return -1;
    }

    return maxVersion;
}

int Syscollector::setVersion(int version)
{
    if (!m_spDBSync)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "DBSync is null, cannot set version");
        }

        return -1;
    }

    try
    {
        int totalRowsUpdated = 0;

        // Iterate through all Syscollector tables to update version
        for (const auto& [tableName, indexName] : INDEX_MAP)
        {
            std::vector<nlohmann::json> rows;

            auto selectQuery = SelectQuery::builder()
                               .table(tableName)
                               .columnList({"*"})
                               .build();

            const auto selectCallback = [&rows](ReturnTypeCallback returnType, const nlohmann::json & resultData)
            {
                if (returnType == SELECTED)
                {
                    rows.push_back(resultData);
                }
            };

            m_spDBSync->selectRows(selectQuery.query(), selectCallback);

            if (!rows.empty())
            {
                const auto txnCallback = [](ReturnTypeCallback, const nlohmann::json&) {};

                DBSyncTxn txn
                {
                    m_spDBSync->handle(),
                    nlohmann::json{tableName},
                    0,
                    QUEUE_SIZE,
                    txnCallback
                };

                for (auto& row : rows)
                {
                    row["version"] = version;

                    nlohmann::json input;
                    input["table"] = tableName;
                    input["data"] = nlohmann::json::array({row});
                    input["options"]["ignore"] = nlohmann::json::array({"sync"});

                    txn.syncTxnRow(input);
                }

                txn.getDeletedRows(txnCallback);
                totalRowsUpdated += rows.size();
            }
        }

        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "Syscollector set_version to " + std::to_string(version) +
                          " for " + std::to_string(totalRowsUpdated) + " total rows across all tables");
        }

        return 0;
    }
    catch (const std::exception& ex)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Error setting version: " + std::string(ex.what()));
        }

        return -1;
    }
}

void Syscollector::lockScanMutex()
{
    m_scan_mutex.lock();
}

void Syscollector::unlockScanMutex()
{
    m_scan_mutex.unlock();
}

std::string Syscollector::query(const std::string& jsonQuery)
{
    // Serialize against releaseResources(): this entry point is driven by threads that
    // outlive the module teardown (wcom's detached dispatcher and agent-info's in-process
    // coordination polls), so the members it reaches must not be reset underneath it.
    std::shared_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);

    // Log the received query
    if (m_logFunction)
    {
        m_logFunction(LOG_DEBUG, "Received query: " + jsonQuery);
    }

    try
    {
        // Parse JSON command
        nlohmann::json query_json = nlohmann::json::parse(jsonQuery);

        if (!query_json.contains("command") || !query_json["command"].is_string())
        {
            nlohmann::json response;
            response["error"] = MQ_ERR_INVALID_PARAMS;
            response["message"] = MQ_MSG_INVALID_PARAMS;
            return response.dump();
        }

        std::string command = query_json["command"];
        nlohmann::json parameters = query_json.contains("parameters") ? query_json["parameters"] : nlohmann::json();

        // Log the command being executed
        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "Executing command: " + command);
        }

        nlohmann::json response;

        // Handle coordination commands with JSON responses
        if (command == "pause")
        {
            bool pauseResult = pause();

            if (pauseResult)
            {
                response["error"] = MQ_SUCCESS;
                response["message"] = "Syscollector module paused successfully";
                response["data"]["module"] = "syscollector";
                response["data"]["action"] = "pause";
            }
            else
            {
                response["error"] = MQ_ERR_INTERNAL;
                response["message"] = "Syscollector module pause interrupted by shutdown";
                response["data"]["module"] = "syscollector";
                response["data"]["action"] = "pause";
            }
        }
        else if (command == "flush")
        {
            int flushResult = flush();

            if (flushResult == 0)
            {
                response["error"] = MQ_SUCCESS;
                response["message"] = "Syscollector module flush requested";
                response["data"]["module"] = "syscollector";
                response["data"]["action"] = "flush";
            }
            else
            {
                response["error"] = MQ_ERR_INTERNAL;
                response["message"] = "Syscollector module flush failed";
                response["data"]["module"] = "syscollector";
                response["data"]["action"] = "flush";
            }
        }
        else if (command == "is_flush_completed")
        {
            const auto flushStatus = m_asyncFlushController ? m_asyncFlushController->getFlushStatus()
                                     : Utils::AsyncFlushController::FlushStatus {false, true};

            response["error"] = MQ_SUCCESS;
            response["data"]["module"] = "syscollector";

            if (flushStatus.running)
            {
                response["message"] = "Syscollector flush in progress";
                response["data"]["status"] = "in_progress";
            }
            else
            {
                response["message"] = flushStatus.successful ? "Syscollector flush completed successfully"
                                      : "Syscollector flush completed with error";
                response["data"]["status"] = "completed";
                response["data"]["result"] = flushStatus.successful ? "success" : "error";
            }
        }
        else if (command == "get_version")
        {
            int maxVersion = getMaxVersion();

            if (maxVersion >= 0)
            {
                response["error"] = MQ_SUCCESS;
                response["message"] = "Syscollector version retrieved";
                response["data"]["version"] = maxVersion;
            }
            else
            {
                response["error"] = MQ_ERR_INTERNAL;
                response["message"] = "Failed to retrieve Syscollector version";
                response["data"]["version"] = -1;
            }
        }
        else if (command == "get_first_sync_completed")
        {
            int64_t firstSyncCompleted = 0;

            if (getMetadataValue(SYSCOLLECTOR_FIRST_SYNC_COMPLETED_METADATA_KEY, firstSyncCompleted))
            {
                response["error"] = MQ_SUCCESS;
                response["message"] = "Syscollector first sync completion retrieved";
                response["data"]["first_sync_completed"] = firstSyncCompleted > 0 ? 1 : 0;
            }
            else
            {
                response["error"] = MQ_ERR_INTERNAL;
                response["message"] = "Failed to retrieve Syscollector first sync completion";
            }
        }
        else if (command == "get_synced_agent_id")
        {
            // #38601: which agent id the manager's copy of this inventory belongs to. Zero means
            // none has been recorded yet, which is adopted rather than resynced. Exposed for the
            // same reason as the markers above -- it decides whether a cycle resends everything,
            // so it has to be observable without opening the database by hand.
            int64_t syncedAgentId = 0;

            if (getMetadataValue(SYSCOLLECTOR_SYNCED_AGENT_ID_METADATA_KEY, syncedAgentId))
            {
                response["error"] = MQ_SUCCESS;
                response["message"] = "Syscollector synced agent id retrieved";
                response["data"]["synced_agent_id"] = syncedAgentId;
            }
            else
            {
                response["error"] = MQ_ERR_INTERNAL;
                response["message"] = "Failed to retrieve Syscollector synced agent id";
            }
        }
        else if (command == "get_identity_changed")
        {
            // Polled by the sync thread so a re-enrolled agent resends its inventory right away,
            // instead of waiting for a sync interval that frequent reloads keep restarting.
            response["error"] = MQ_SUCCESS;
            response["message"] = "Syscollector identity change retrieved";
            response["data"]["identity_changed"] = agentIdentityChangeState();
            response["data"]["resync_attempts"] = m_identityResyncAttempts.load();
        }
        else if (command == "get_first_scan_completed")
        {
            int64_t firstScanCompleted = 0;

            if (getMetadataValue(SYSCOLLECTOR_FIRST_SCAN_COMPLETED_METADATA_KEY, firstScanCompleted))
            {
                response["error"] = MQ_SUCCESS;
                response["message"] = "Syscollector first scan completion retrieved";
                response["data"]["first_scan_completed"] = firstScanCompleted > 0 ? 1 : 0;
            }
            else
            {
                response["error"] = MQ_ERR_INTERNAL;
                response["message"] = "Failed to retrieve Syscollector first scan completion";
            }
        }
        else if (command == "get_vd_first_sync_completed")
        {
            int64_t vdFirstSyncCompleted = 0;

            if (getMetadataValue(SYSCOLLECTOR_VD_FIRST_SYNC_COMPLETED_METADATA_KEY, vdFirstSyncCompleted))
            {
                response["error"] = MQ_SUCCESS;
                response["message"] = "Syscollector VD first sync completion retrieved";
                response["data"]["vd_first_sync_completed"] = vdFirstSyncCompleted > 0 ? 1 : 0;
            }
            else
            {
                response["error"] = MQ_ERR_INTERNAL;
                response["message"] = "Failed to retrieve Syscollector VD first sync completion";
            }
        }
        else if (command == "set_version")
        {
            // Extract version from parameters
            int version = 0;

            if (parameters.is_object() && parameters.contains("version") && parameters["version"].is_number())
            {
                version = parameters["version"].get<int>();
            }
            else
            {
                response["error"] = MQ_ERR_INVALID_PARAMS;
                response["message"] = "Invalid or missing version parameter";
                return response.dump();
            }

            int result = setVersion(version);

            if (result == 0)
            {
                response["error"] = MQ_SUCCESS;
                response["message"] = "Syscollector version set successfully";
                response["data"]["version"] = version;
            }
            else
            {
                response["error"] = MQ_ERR_INTERNAL;
                response["message"] = "Failed to set Syscollector version";
                response["data"]["version"] = version;
            }
        }
        else if (command == "resume")
        {
            resume();
            response["error"] = MQ_SUCCESS;
            response["message"] = "Syscollector module resumed successfully";
            response["data"]["module"] = "syscollector";
            response["data"]["action"] = "resume";
        }
        else
        {
            response["error"] = MQ_ERR_UNKNOWN_COMMAND;
            response["message"] = "Unknown Syscollector command: " + command;
            response["data"]["command"] = command;
        }

        return response.dump();
    }
    catch (const std::exception& ex)
    {
        nlohmann::json response;
        response["error"] = MQ_ERR_INTERNAL;
        response["message"] = "Exception parsing JSON or executing command: " + std::string(ex.what());

        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Query error: " + std::string(ex.what()));
        }

        return response.dump();
    }
}

std::string Syscollector::scopeFilter(LimitScope scope, const std::string& containerId)
{
    // CONTAINER_ID_COLUMN is part of every table's primary key and is stamped
    // '' for host rows (updateChanges() only fills it for container rows), so
    // equality against the empty string is what separates the two populations.
    if (scope == LimitScope::host)
    {
        return " AND container_id=''";
    }

    // A budget is PER CONTAINER, so a scoped query names one.
    // Without an id the caller wants every container's rows — which is right
    // for "how many container rows exist at all" and wrong for anything that
    // spends a budget.
    if (containerId.empty())
    {
        return " AND container_id<>''";
    }

    // Spliced, not bound, because the SelectQuery builder takes a row filter
    // string. Container ids are lowercase hex by construction, so anything else
    // is either a bug or an attempt to reach the query — refuse it rather than
    // quote it, and fall back to the whole-population filter, which is a
    // superset and therefore cannot under-report a budget.
    const bool safe = !containerId.empty()
                      && std::all_of(containerId.begin(), containerId.end(), [](unsigned char c)
    {
        return std::isalnum(c) != 0 || c == '-' || c == '_';
    });

    if (!safe)
    {
        return " AND container_id<>''";
    }

    return " AND container_id='" + containerId + "'";
}

int Syscollector::pollContainerAdmission(std::map<std::string, bool>& discovered,
                                         bool& listComplete,
                                         bool& unkeyedKnown,
                                         bool& sourcesPending)
{
    listComplete = false;
    unkeyedKnown = false;
    sourcesPending = false;

#ifdef __linux__
    const auto idSink = [](const char* containerId, int synced, void* userData)
    {
        auto* ids = static_cast<std::map<std::string, bool>*>(userData);

        if (ids && containerId)
        {
            (*ids)[containerId] = (synced != 0);
        }
    };

    // The connector withholds a running container until its resolver can key it,
    // so a successful reply can still omit one from the KEYED list -- absence
    // from that is not removal. It names those ids anyway and
    // cbaseline_list_containers_ex() reports them through the id sink above with
    // the cap's decision for each, so `discovered` is every container that
    // exists and no separate unkeyed sink is needed here. `unkeyed_known` still
    // says whether the connector is capable of naming them at all, which is what
    // a stale sweep has to wait on.
    cb_list_status_t listStatus {};
    const int listed =
        cbaseline_list_containers_ex(CB_DEFAULT_CONNECTOR_SOCKET_PATH, idSink, &discovered, &listStatus);

    listComplete = (listStatus.complete != 0);
    unkeyedKnown = (listStatus.unkeyed_known != 0);
    sourcesPending = (listStatus.sources_pending != 0);

    // Not while the connector's verdict is PENDING. The `synced` flag the sink
    // received is then not a decision at all -- the reply carries none, and
    // what arrives is the default that stands in for one, which is "admitted".
    // Recording it sets m_admissionKnown against a verdict nobody made, so the
    // containers the cap had pushed out are promoted, their documents are
    // created on the manager, and settlement retracts them seconds later.
    //
    // Leaving the stored admission alone is the whole fix. A container already
    // refused stays refused; one first seen inside the window is absent from
    // m_admittedContainers and so is held back by isContainerAdmittedLocked()
    // until a real verdict arrives.
    //
    // At a cold start nothing is promoted either, which is the part that used
    // to be wrong: this module and the connector are both wmodules and restart
    // together, so "the connector is settling" and "this module has heard
    // nothing" are the same moment, and the rows a previous run left at sync=0
    // are still in the database. promoteItemsAfterScanLocked() holds container
    // scope until a verdict arrives; see the guard there for why it is not in
    // isContainerAdmittedLocked().
    //
    // Distinct from a connector too old to decide, which never sets the flag
    // and must keep being handled as before: that one never decides, so
    // waiting for it would stop the agent reporting for good.
    {
        // Recorded whether or not a verdict follows, because the whole point is
        // to tell "the connector is settling" from "nothing heard yet" -- see
        // m_admissionPending.
        //
        // Cleared when the connector could not be reached. The pending state is
        // a claim the connector made, and an unreachable one has withdrawn it:
        // holding the node's rows on the strength of a claim nobody is making
        // any more would be unbounded, while falling back restores exactly what
        // this path did before the flag existed. A connector that comes back
        // says `pending` again and settles within its own grace.
        std::lock_guard<std::mutex> lock(m_limitsMutex);
        m_admissionPending = (listed >= 0 && listStatus.admission_pending != 0);
    }

    if (listed >= 0 && listStatus.admission_pending == 0)
    {
        // Named verdicts apply even when a source has not enumerated. Only an
        // enumerating reply authorises the global, absence-based reconcile.
        setAdmittedContainers(discovered, listComplete || unkeyedKnown);

        bool warnCleanupDeferred = false;
        {
            std::lock_guard<std::mutex> lock(m_limitsMutex);
            warnCleanupDeferred = sourcesPending && !m_containerCleanupDeferralLogged;
            m_containerCleanupDeferralLogged = sourcesPending;
        }

        if (warnCleanupDeferred)
        {
            m_logFunction(LOG_WARNING,
                          "Container inventory: admission has settled but a configured container source has not enumerated; "
                          "stale-container cleanup is not running. Inventory for containers that no longer exist is "
                          "retained until all configured sources enumerate.");
        }
    }

    return listed;
#else
    // The C API is Linux-only, the same constraint container_instances and the
    // eBPF module it depends on already have. -1 is "could not be reached",
    // which every caller already treats as "conclude nothing".
    (void)discovered;
    return -1;
#endif
}

void Syscollector::setAdmittedContainers(const std::map<std::string, bool>& discovered, bool listEnumerates)
{
    std::set<std::string> admitted;

    for (const auto& [containerId, isAdmitted] : discovered)
    {
        if (isAdmitted)
        {
            admitted.insert(containerId);
        }
    }

    std::unique_lock<std::mutex> lock(m_limitsMutex);
    m_containerAdmissionWithholding = (admitted.size() != discovered.size());

    // A connector too old to say what it could not key leaves absence from
    // `discovered` meaning nothing at all. Dropping those containers from the
    // admitted set would read as a de-admission, retract rows the manager should
    // keep, and re-admit them a cycle later -- the same false DELETE the stale
    // sweep is held back to avoid. Carry them instead.
    if (!listEnumerates)
    {
        for (const auto& containerId : m_admittedContainers)
        {
            if (discovered.count(containerId) == 0)
            {
                admitted.insert(containerId);
            }
        }
    }

    // The first settled poll must also account for sync=1 rows a previous
    // process reported: the admitted set is empty at startup, so the transition
    // loop below cannot see those losses. A named refusal is a decision even
    // when another source has not enumerated, and the global reconcile may stay
    // deferred for ever. Queue only those explicitly refused ids, never absences.
    //
    // After this first poll the transition loop owns every later refusal. A
    // withheld container cannot gain sync=1 rows, so re-queuing it on every poll
    // would only repeat empty scoped reads across all thirteen tables. Use
    // m_admissionKnown, not m_admissionReconciled: a silent source can keep the
    // global reconciliation incomplete for the life of the process.
    if (!m_admissionKnown)
    {
        for (const auto& [containerId, isAdmitted] : discovered)
        {
            if (!isAdmitted)
            {
                m_pendingRetractions.insert(containerId);
            }
        }
    }

    // WHICH containers lost admission, not merely that one did. Recording the ids
    // is what lets the discharge below read only their rows: the alternative is a
    // `WHERE sync=1 AND container_id<>''` over all thirteen tables, which on a node
    // of any size walks every reported container row to find the handful that moved
    // -- and usually finds none at all, because the commonest way to lose admission
    // is to stop existing, and the stale-container sweep has already deleted those
    // rows by the time this runs.
    for (const auto& containerId : m_admittedContainers)
    {
        // `discovered` carries the containers the connector could not key, with
        // the verdict it reached for each, so a container that was reporting and
        // whose record is merely being replaced -- a restart -- is not read here
        // as having lost admission. The connector holds its slot across the
        // restart; this reads its answer rather than guessing one. Retracting it
        // would send a DELETE for every row it holds and re-create them a cycle
        // later.
        if (admitted.count(containerId) == 0)
        {
            m_pendingRetractions.insert(containerId);
        }
    }

    m_admittedContainers = std::move(admitted);
    m_admissionKnown = true;

    // The first poll and later admission losses queue scoped checks above. The
    // GLOBAL check is owed only until the stored flags have been reconciled:
    // nothing can have reported a withheld row since -- every path that sets
    // sync=1 asks isContainerAdmittedLocked() first. Without that latch a biting
    // cap would re-read every container row of all thirteen tables on every scan,
    // under m_limitsMutex, to find the nothing it found last time.
    //
    // The obligation is remembered rather than acted on here, and the caller
    // discharges it once the pass has written its sync flags.
    //
    // This may run before the pass's flags are written: a row reported under
    // an earlier verdict can still have its sync=1 queued for the tail of the
    // pass when admission changes. Retracting from here would therefore read
    // `WHERE sync=1` while this pass's rows are still
    // 0 and miss exactly the rows that were just reported under an admission
    // that no longer holds -- and then clear the latch, so nothing would retry.
    // The manager would keep documents for a container the agent has stopped
    // admitting.
    // Only from a listing that ENUMERATES the node. The global pass decides by
    // absence from the admitted set, so arming it against a listing that cannot
    // say what it left out retracts every container the resolver has not keyed
    // yet -- and then re-promotes each of them once it has, which is a
    // DELETE+CREATE cycle on every restart. The carry-forward above cannot
    // prevent that: at startup m_admittedContainers is empty, so there is
    // nothing yet to carry.
    //
    // Deliberately NOT gated on the listing being keyed-complete. A container
    // whose cgroup no process reports never resolves, so that flag stays false
    // for as long as it runs and this pass would never arm at all -- leaving a
    // container de-admitted while the agent was stopped reported on the manager
    // for ever. Knowing WHICH containers were left out is what makes absence
    // readable, and folding those ids into the admitted set above is what keeps
    // the pass from retracting them.
    //
    // Deferring costs a cycle of rows left at sync=1, which is the reported
    // state they are already in.
    if (listEnumerates && m_containerAdmissionWithholding && !m_admissionReconciled)
    {
        m_globalReconcilePending = true;
    }

    // Change detection drops the marks of containers that may not report.
    auto freshnessAdmitted = m_admittedContainers;
    lock.unlock();
    setFreshnessAdmission(std::move(freshnessAdmitted));
}

/// Sends the stateful DELETEs owed for containers that are no longer admitted, and
/// demotes their rows. Call only after the pass has written its sync flags; see
/// setAdmittedContainers() for why it cannot be done from there.
void Syscollector::retractDeAdmittedContainers()
{
    std::lock_guard<std::mutex> lock(m_limitsMutex);

    if (m_admissionPending || (m_pendingRetractions.empty() && !m_globalReconcilePending) || !m_spDBSync)
    {
        return;
    }

    if (!m_persistDiffFunction)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Cannot retract de-admitted container inventory without persistence.");
        }

        // Deliberately still owed: the rows are reported and must not stay that way.
        return;
    }

    // Keep the obligations armed until their flags have actually been written.
    // A failed read or demotion leaves reported rows for a later pass, even if
    // admission never changes again. A pending verdict above defers the same
    // work without interpreting its temporary refusal as a node-wide retraction.
    const bool globalPass = m_globalReconcilePending;
    const auto owed = m_pendingRetractions;

    // One scoped read per container that actually owes something. The global form
    // survives for the restart case alone: the stored flags are the only record of
    // what an absent container reported, so no named verdict supplies its scope.
    std::vector<std::string> rowFilters;

    if (globalPass)
    {
        rowFilters.emplace_back("WHERE sync=1 AND container_id<>''");
    }
    else
    {
        for (const auto& containerId : owed)
        {
            // scopeFilter() falls back to the broad predicate for an id it cannot
            // safely quote, so a hostile id costs a wide read, never an injection.
            rowFilters.emplace_back("WHERE sync=1" + scopeFilter(LimitScope::container, containerId));
        }
    }

    bool reconciled = true;

    try
    {
        for (const auto& [table, index] : INDEX_MAP)
        {
            std::vector<nlohmann::json> records;

            for (const auto& rowFilter : rowFilters)
            {
                auto query = SelectQuery::builder()
                             .table(table)
                             .columnList({"*"})
                             .rowFilter(rowFilter)
                             .build();
                m_spDBSync->selectRows(query.query(),
                                       [&records, &reconciled, this](ReturnTypeCallback type, const nlohmann::json & row)
                {
                    if (type == DB_ERROR)
                    {
                        reconciled = false;
                    }
                    else if (type == SELECTED &&
                             !isContainerAdmittedLocked(row.at(CONTAINER_ID_COLUMN).get<std::string>()))
                    {
                        records.push_back(row);
                    }
                });
            }

            std::vector<std::pair<std::string, nlohmann::json>> demoted;

            for (const auto& record : records)
            {
                // A global pass can discover rows this process never admitted, so
                // remember those ids too if their demotion needs another attempt.
                m_pendingRetractions.insert(record.at(CONTAINER_ID_COLUMN).get<std::string>());
                auto [data, version] = ecsData(record, table);
                m_persistDiffFunction(calculateHashId(record, table), OPERATION_DELETE, index, data.dump(), version);
                demoted.emplace_back(table, record);
            }

            if (!updateSyncFlagInDB(demoted, 0))
            {
                reconciled = false;
            }
        }
    }
    catch (const std::exception& ex)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Failed to retract container inventory: " + std::string(ex.what()));
        }

        return;
    }

    if (!reconciled)
    {
        return;
    }

    m_pendingRetractions.clear();
    m_globalReconcilePending = false;

    // A successful per-container pass checked only those ids. Only the global
    // pass can acknowledge that every stored reporting flag has been reconciled
    // in this process, and a failed global pass must remain reachable.
    if (globalPass)
    {
        m_admissionReconciled = true;
    }

    for (auto it = m_containerDocumentCounts.begin(); it != m_containerDocumentCounts.end();)
    {
        it = isContainerAdmittedLocked(it->first) ? std::next(it) : m_containerDocumentCounts.erase(it);
    }

    for (auto it = m_limitReported.begin(); it != m_limitReported.end();)
    {
        it = isContainerAdmittedLocked(it->first) ? std::next(it) : m_limitReported.erase(it);
    }
}

bool Syscollector::isContainerAdmittedLocked(const std::string& containerId) const
{
    // The host is not a container and never spends this budget.
    if (containerId.empty())
    {
        return true;
    }

    // Told the verdict is coming: hold, and hold BEFORE the fail-open below.
    //
    // Holding here is what keeps a row's stored flag exactly as the previous
    // run left it. Nothing promotes (checkDocumentLimit() and both promotion
    // paths ask this first), and nothing retracts either, because the
    // retraction pass is armed only by setAdmittedContainers() and that call is
    // skipped for the whole of this window. A DELETE is never gated on this, so
    // a row the manager holds can still be withdrawn.
    //
    // The order is the fix. At a cold start m_admissionKnown is false AND this
    // is true, and without this test the fail-open below wins -- which is the
    // case that actually happens, because this module and the connector share
    // wazuh-modulesd and restart together.
    if (m_admissionPending)
    {
        return false;
    }

    // Nothing heard yet: report, do not withhold. The alternative makes an
    // agent that has not yet reached the connector look exactly like one whose
    // every container was capped. Reached only when the connector has NOT said
    // it is settling -- one too old to say so, or one not yet reached at all.
    //
    // Keep the unheard case fail-open here even when a verdict IS expected.
    // The container pass polls before walking, but an unavailable connector
    // still leaves no decision to apply. Holding at this per-row gate would
    // withhold the whole first pass. The narrower hold -- promoting rows a
    // PREVIOUS process left withheld before this one has heard a verdict --
    // belongs in promoteItemsAfterScanLocked() and syncFilterRequired().
    if (!m_admissionKnown)
    {
        return true;
    }

    // Membership, nothing else. The cap ranks every container the connector knows
    // of, keyed or not, so absence from here is a refusal and not a gap.
    return m_admittedContainers.count(containerId) != 0;
}

std::map<std::string, size_t>& Syscollector::limitsFor(LimitScope scope)
{
    return (scope == LimitScope::host) ? m_documentLimits : m_containerDocumentLimits;
}

size_t& Syscollector::countFor(LimitScope scope, const std::string& index, const std::string& containerId)
{
    // Host counts are keyed by index alone; container counts by (container,
    // index), because the budget they spend is each container's own.
    return (scope == LimitScope::host) ? m_documentCounts[index]
           : m_containerDocumentCounts[containerId][index];
}

void Syscollector::releaseContainerCounts(const std::string& containerId)
{
    if (containerId.empty())
    {
        return;
    }

    // Called once a container's rows are gone. Without it the map keeps an
    // entry for every container the node has ever run, and on a host that
    // churns containers that is a slow leak — of memory, and of the budget
    // those stale entries still appear to hold.
    std::lock_guard<std::mutex> lock(m_limitsMutex);
    m_containerDocumentCounts.erase(containerId);

    // Its saturation state goes with it, or a container id that is reused would
    // inherit a "already reported" flag it never earned.
    for (auto it = m_limitReported.begin(); it != m_limitReported.end();)
    {
        it = (it->first == containerId) ? m_limitReported.erase(it) : std::next(it);
    }
}

size_t Syscollector::unsyncedCountFor(const std::string& tableName,
                                      LimitScope scope,
                                      const std::string& containerId)
{
    size_t count = 0;

    if (!m_spDBSync)
    {
        return count;
    }

    // Only ever called on the saturated path, and only when that scope newly
    // saturated, so this costs one COUNT(*) per saturation event rather than
    // one per scan.
    auto selectQuery = SelectQuery::builder()
                       .table(tableName)
                       .columnList({"COUNT(*)"})
                       .rowFilter("WHERE sync=0" + scopeFilter(scope, containerId))
                       .build();

    m_spDBSync->selectRows(selectQuery.query(),
                           [&count](ReturnTypeCallback, const nlohmann::json & result)
    {
        if (result.contains("COUNT(*)") && result["COUNT(*)"].is_number())
        {
            count = result["COUNT(*)"].get<size_t>();
        }
    });

    return count;
}

std::set<std::string> Syscollector::containersWithRowsIn(const std::string& tableName, bool unsyncedOnly)
{
    std::set<std::string> ids;

    if (!m_spDBSync)
    {
        return ids;
    }

    // DISTINCT so the engine returns one row per container, not one per stored
    // inventory row.
    auto selectQuery = SelectQuery::builder()
                       .table(tableName)
                       .columnList({CONTAINER_ID_COLUMN})
                       .rowFilter(unsyncedOnly ? "WHERE sync=0 AND container_id != ''" : "WHERE container_id != ''")
                       .distinctOpt(true)
                       .build();

    m_spDBSync->selectRows(selectQuery.query(),
                           [&ids](ReturnTypeCallback, const nlohmann::json & row)
    {
        if (row.contains(CONTAINER_ID_COLUMN) && row[CONTAINER_ID_COLUMN].is_string())
        {
            auto id = row[CONTAINER_ID_COLUMN].get<std::string>();

            if (!id.empty())
            {
                ids.insert(std::move(id));
            }
        }
    });

    return ids;
}

namespace
{
    /// The dbsync table backing a sync index, or "" when the index is unknown.
    std::string TableForIndex(const std::string& index)
    {
        for (const auto& [table, syncIndex] : INDEX_MAP)
        {
            if (syncIndex == index)
            {
                return table;
            }
        }

        return {};
    }
} // namespace

void Syscollector::applyDocumentLimit(const std::string& index,
                                      const std::string& tableName,
                                      size_t newLimit,
                                      LimitScope scope,
                                      const std::string& containerId)
{
    const std::string scoped{scopeFilter(scope, containerId)};

    // A SUFFIX, not spliced into the message. These strings are asserted on
    // verbatim by syscollectorImp_test.cpp and are the kind of thing an
    // operator greps for, so the host scope's messages stay byte-identical to
    // what they were before container rows had a budget of their own.
    const std::string scopeSuffix = (scope == LimitScope::host) ? "" : " [container]";

    // Rows of THIS scope already counted against the manager. Every query below
    // carries the scope predicate, so adjusting one budget never moves a row
    // that belongs to the other.
    size_t currentCount = 0;

    if (m_spDBSync)
    {
        auto selectQuery = SelectQuery::builder()
                           .table(tableName)
                           .columnList({"COUNT(*)"})
                           .rowFilter("WHERE sync=1" + scoped)
                           .build();

        m_spDBSync->selectRows(selectQuery.query(),
                               [&currentCount](ReturnTypeCallback, const nlohmann::json & result)
        {
            if (result.contains("COUNT(*)") && result["COUNT(*)"].is_number())
            {
                currentCount = result["COUNT(*)"].get<size_t>();
            }
        });
    }

    limitsFor(scope)[index] = newLimit;

    if (newLimit == 0)
    {
        // No limit: promote ALL unsynced items of this scope.
        if (m_persistDiffFunction)
        {
            std::string reason = "Document limit changed to unlimited" + scopeSuffix;
            size_t promoted = promoteUnsyncedItems(index, tableName, INT_MAX, reason, scope, containerId);
            countFor(scope, index, containerId) = currentCount + promoted;

            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Document limit set to unlimited for index '" + index +
                              "' (promoted " + std::to_string(promoted) + " unsynced items, total synced: " +
                              std::to_string(currentCount + promoted) + ")" + scopeSuffix);
            }
        }

        return;
    }

    if (newLimit < currentCount)
    {
        // Reduced below what is already reported: emit DELETE events for the
        // excess and put those rows back to sync=0 so a later increase can
        // promote them again.
        size_t excessCount = currentCount - newLimit;

        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "Document limit reduced for index '" + index +
                          "' from " + std::to_string(currentCount) + " to " + std::to_string(newLimit) +
                          ". Resetting " + std::to_string(excessCount) + " excess records to sync=0." + scopeSuffix);
        }

        std::vector<nlohmann::json> excessRecords;
        std::string orderFields = getFirstPrimaryKeyField(tableName);

        if (orderFields.empty())
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_ERROR, "Cannot determine ordering fields for table: " + tableName);
            }

            return;
        }

        // DESC: the rows a reduced cap drops are the ones at the far end of the
        // same deterministic ordering promotion fills from, so a shrink and a
        // regrow are inverses of each other.
        std::string orderByClause = buildOrderByClause(orderFields, false);

        auto selectQuery = SelectQuery::builder()
                           .table(tableName)
                           .columnList({"*"})
                           .rowFilter("WHERE sync=1" + scoped)
                           .orderByOpt(orderByClause)
                           .countOpt(static_cast<uint32_t>(excessCount))
                           .build();

        m_spDBSync->selectRows(selectQuery.query(),
                               [&excessRecords](ReturnTypeCallback, const nlohmann::json & result)
        {
            excessRecords.push_back(result);
        });

        if (!excessRecords.empty())
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Generating DELETE events for " + std::to_string(excessRecords.size()) +
                              " excess records from " + tableName);
            }

            for (const auto& record : excessRecords)
            {
                try
                {
                    auto [ecsDataTransformed, version] = ecsData(record, tableName);
                    std::string statefulData = ecsDataTransformed.dump();
                    std::string hashId = calculateHashId(record, tableName);

                    m_persistDiffFunction(hashId, OPERATION_DELETE, index, statefulData, version);

                    if (m_logFunction)
                    {
                        m_logFunction(LOG_DEBUG, "Generated DELETE event for excess record in " + tableName +
                                      " (ID: " + hashId + ")");
                    }
                }
                catch (const std::exception& e)
                {
                    if (m_logFunction)
                    {
                        m_logFunction(LOG_ERROR, "Failed to generate DELETE event for excess record in " + tableName +
                                      ": " + std::string(e.what()));
                    }
                }
            }

            std::vector<std::pair<std::string, nlohmann::json>> itemsToReset;

            for (const auto& record : excessRecords)
            {
                itemsToReset.push_back({tableName, record});
            }

            updateSyncFlagInDB(itemsToReset, 0);
        }

        countFor(scope, index, containerId) = newLimit;
        return;
    }

    // newLimit >= currentCount: fill any new space from this scope's own
    // unsynced backlog.
    if (newLimit > currentCount && m_persistDiffFunction)
    {
        size_t availableSpace = newLimit - currentCount;
        std::string reason = "Document limit increased from " + std::to_string(currentCount) +
                             " to " + std::to_string(newLimit) + scopeSuffix;

        size_t promoted = promoteUnsyncedItems(index, tableName, availableSpace, reason, scope, containerId);
        countFor(scope, index, containerId) = currentCount + promoted;
    }
    else
    {
        countFor(scope, index, containerId) = currentCount;

        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "Document limit set for index '" + index + "': " +
                          std::to_string(newLimit) +
                          " (current synced count: " + std::to_string(currentCount) + ")" + scopeSuffix);
        }
    }
}

bool Syscollector::applyLimitsForScope(const nlohmann::json& limits, LimitScope scope)
{
    try
    {
        if (!limits.is_object())
        {
            return false;
        }

        // Convert agentd short names to full index names
        nlohmann::json normalizedLimits = nlohmann::json::object();

        // One reply carries both scopes, split on the "container_" prefix.
        // A second query bought nothing: the two sets arrive
        // from the same handshake and are applied in the same pass, and keeping
        // them apart meant an agcom module that could silently not exist.
        static const std::string CONTAINER_PREFIX {"container_"};

        for (auto& [rawName, limit] : limits.items())
        {
            const bool isContainerKey =
                rawName.rfind(CONTAINER_PREFIX, 0) == 0;

            if (isContainerKey != (scope == LimitScope::container))
            {
                continue; // Belongs to the other scope's pass.
            }

            const std::string shortName =
                isContainerKey ? rawName.substr(CONTAINER_PREFIX.size()) : rawName;

            if (!limit.is_number_unsigned())
            {
                if (m_logFunction)
                {
                    m_logFunction(LOG_ERROR, "Invalid limit value for index: " + shortName);
                }

                return false;
            }

            auto it = AGENTD_TO_INDEX_MAP.find(shortName);

            if (it == AGENTD_TO_INDEX_MAP.end())
            {
                if (m_logFunction)
                {
                    m_logFunction(LOG_ERROR, "Unknown index from agentd: " + rawName);
                }

                return false;
            }

            normalizedLimits[it->second] = limit;
        }

        std::lock_guard<std::mutex> lock(m_limitsMutex);

        for (auto& [index, limit] : normalizedLimits.items())
        {
            const std::string tableName = TableForIndex(index);

            if (tableName.empty())
            {
                continue;
            }

            if (scope == LimitScope::host)
            {
                applyDocumentLimit(index, tableName, limit.get<size_t>(), scope);
            }
            else
            {
                // A changed limit has to be applied to each container's own
                // budget. Applied once across the population it would promote
                // or demote against a count that belongs to no container, and
                // the per-container counts would then disagree with the rows.
                for (const auto& containerId : containersWithRowsIn(tableName))
                {
                    applyDocumentLimit(index, tableName, limit.get<size_t>(), scope, containerId);
                }
            }
        }

        return true;
    }
    catch (const std::exception& ex)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Exception setting document limits: " + std::string(ex.what()));
        }

        return false;
    }
}

bool Syscollector::setDocumentLimits(const nlohmann::json& limits)
{
    // Both scopes come from one reply, so both are applied here. Splitting them
    // into two calls would let an agent apply the host caps and silently skip
    // the container ones if the second call were ever forgotten.
    return applyLimitsForScope(limits, LimitScope::host)
           && applyLimitsForScope(limits, LimitScope::container);
}


std::optional<nlohmann::json> Syscollector::fetchDocumentLimitsFromAgentd()
{
    if (!m_agentdQuery)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_WARNING, "Agentd query function not set, cannot fetch document limits");
        }

        return std::nullopt;
    }

    constexpr auto REQUEST_COMMAND = "getdoclimits syscollector";

    // Retry loop until success or stop signal
    while (!m_stopping.load())
    {
        // Use std::string for idiomatic C++ memory management
        std::string response_buffer;
        response_buffer.resize(OS_MAXSTR);

        // Call the agentd query function (fills our buffer)
        bool success = m_agentdQuery(REQUEST_COMMAND, response_buffer.data(), response_buffer.size());

        if (!success)
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Failed to fetch document limits from agentd, retrying...");
            }

            std::this_thread::sleep_for(std::chrono::seconds(1));

            continue;
        }

        try
        {
            // Parse the JSON response directly from std::string
            auto limitsJson = nlohmann::json::parse(response_buffer);

            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Successfully fetched document limits from agentd");
                m_logFunction(LOG_DEBUG, "Document limits received:   " + limitsJson.dump());
            }

            return limitsJson;
        }
        catch (const nlohmann::json::exception& ex)
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_ERROR, "Failed to parse document limits JSON: " + std::string(ex.what()));
            }

            return std::nullopt;
        }
    }

    // Only reaches here if stopped before any attempt
    if (m_logFunction)
    {
        m_logFunction(LOG_DEBUG, "Document limits fetch aborted by stop signal");
    }

    return std::nullopt;
}

void Syscollector::initializeDocumentCounts()
{
    if (!m_spDBSync)
    {
        return;
    }

    std::lock_guard<std::mutex> lock(m_limitsMutex);

    const std::vector<std::string> tables =
    {
        OS_TABLE, HW_TABLE, PACKAGES_TABLE, HOTFIXES_TABLE,
        PROCESSES_TABLE, PORTS_TABLE, NET_IFACE_TABLE,
        NET_PROTOCOL_TABLE, NET_ADDRESS_TABLE, USERS_TABLE,
        GROUPS_TABLE, SERVICES_TABLE, BROWSER_EXTENSIONS_TABLE
    };

    for (const auto& table : tables)
    {
        try
        {
            auto indexIt = INDEX_MAP.find(table);

            if (indexIt == INDEX_MAP.end())
            {
                continue;
            }

            const std::string& index = indexIt->second;

            // Once per scope: host and container rows live in the same table and
            // the same sync index, so one COUNT(*) would credit the host budget
            // with every container row already reported.
            // The host's own budget: one count per index.
            {
                auto selectQuery = SelectQuery::builder()
                                   .table(table)
                                   .columnList({"COUNT(*)"})
                                   .rowFilter(std::string{"WHERE sync=1"} + scopeFilter(LimitScope::host))
                                   .build();

                size_t count = 0;
                m_spDBSync->selectRows(selectQuery.query(),
                                       [&count](ReturnTypeCallback, const nlohmann::json & result)
                {
                    // Result format: {"COUNT(*)": N}
                    if (result.contains("COUNT(*)") && result["COUNT(*)"].is_number())
                    {
                        count = result["COUNT(*)"].get<size_t>();
                    }
                });

                countFor(LimitScope::host, index, {}) = count;

                if (m_logFunction)
                {
                    m_logFunction(LOG_DEBUG, "Initialized document count for index '" + index +
                                  "': " + std::to_string(count));
                }
            }

            // One count per CONTAINER per index. Counting every
            // container's rows into one total would restore exactly the shared
            // budget this scope exists to end, and a restart would then hand a
            // busy container the whole allowance before any other was read.
            for (const auto& containerId : containersWithRowsIn(table))
            {
                auto selectQuery = SelectQuery::builder()
                                   .table(table)
                                   .columnList({"COUNT(*)"})
                                   .rowFilter(std::string{"WHERE sync=1"}
                                              + scopeFilter(LimitScope::container, containerId))
                                   .build();

                size_t count = 0;
                m_spDBSync->selectRows(selectQuery.query(),
                                       [&count](ReturnTypeCallback, const nlohmann::json & result)
                {
                    if (result.contains("COUNT(*)") && result["COUNT(*)"].is_number())
                    {
                        count = result["COUNT(*)"].get<size_t>();
                    }
                });

                countFor(LimitScope::container, index, containerId) = count;

                if (m_logFunction)
                {
                    m_logFunction(LOG_DEBUG_VERBOSE, "Initialized document count for index '" + index +
                                  "': " + std::to_string(count) + " [container " + containerId + "]");
                }
            }
        }
        catch (const std::exception& ex)
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_ERROR, "Failed to initialize count for table " + table +
                              ": " + std::string(ex.what()));
            }
        }
    }
}

bool Syscollector::checkDocumentLimit(const std::string& table,
                                      const nlohmann::json& data,
                                      ReturnTypeCallback result)
{
    auto indexIt = INDEX_MAP.find(table);

    if (indexIt == INDEX_MAP.end())
    {
        return true; // No index mapping, allow
    }

    const std::string& index = indexIt->second;

    // Which budget this row spends. A container row carries a non-empty
    // container_id (updateChanges() stamps it from the PK), and the two
    // populations share this index but not a cap — otherwise fifty containers'
    // processes can consume the whole host `processes` limit and starve the
    // agent's own rows, with the survivors decided by scan order.
    const bool isContainerRow = data.contains(CONTAINER_ID_COLUMN) &&
                                data[CONTAINER_ID_COLUMN].is_string() &&
                                !data[CONTAINER_ID_COLUMN].get<std::string>().empty();
    const LimitScope scope = isContainerRow ? LimitScope::container : LimitScope::host;
    // Which container's budget this row spends. Empty for host rows, and the
    // key the container counts are stored under.
    const std::string containerId =
        isContainerRow ? data[CONTAINER_ID_COLUMN].get<std::string>() : std::string {};

    std::lock_guard<std::mutex> lock(m_limitsMutex);

    // Get configured limit (0 = no limit)
    size_t limit = 0;
    auto& limits = limitsFor(scope);
    auto limitIt = limits.find(index);

    if (limitIt != limits.end())
    {
        limit = limitIt->second;
    }

    // Check if the record is already synced (sync=1)
    bool isAlreadySynced = false;

    if (data.contains("sync") && data["sync"].is_number())
    {
        isAlreadySynced = (data["sync"].get<int>() == 1);
    }

    // A hold may withhold new documents, but cannot lose changes to one the
    // manager already holds. DBSync has written the new values before calling
    // us, and promotion only reads sync=0, so suppressing this MODIFY leaves
    // nothing that could replay it. Keep its stored flag exactly as it was:
    // only the retraction pass may withdraw a reported row.
    //
    // Only during a pending hold. An unknown verdict without a hold already
    // fails open below; a settled refusal still suppresses the MODIFY, because
    // that document is about to be retracted, not reported again.
    if (isContainerRow && result == MODIFIED && isAlreadySynced && m_admissionPending)
    {
        return true;
    }

    // Whether this container may report AT ALL -- a question the per-dimension
    // budget above never asks. A container that is not admitted withholds every
    // row in every dimension, and spends no budget doing it: counting a row
    // nobody can see would let an invisible container hold slots against a
    // visible one.
    //
    // Deletes are deliberately not gated here. A DELETE is only ever emitted
    // for a row the manager already holds, and withdrawing one it holds is
    // safe; suppressing it would strand that row on the manager with nothing
    // left that could remove it.
    if ((result == INSERTED || result == MODIFIED) && !isContainerAdmittedLocked(containerId))
    {
        return false;
    }

    if (result == INSERTED || result == MODIFIED)
    {
        if (isAlreadySynced)  // sync=1
        {
            // Already synced, generate event
            return true;
        }
        else  // sync=0, not synced yet
        {
            if (limit > 0)
            {
                // Has limit: don't generate event yet
                // Item stays with sync=0, will be promoted at end of scan
                return false;
            }
            else  // limit == 0 (unlimited)
            {
                // No limit: process immediately, mark sync=1
                if (m_itemsToUpdateSync)
                {
                    m_itemsToUpdateSync->push_back({table, data});
                }

                return true;
            }
        }
    }
    else if (result == DELETED)
    {
        if (isAlreadySynced)  // sync=1
        {
            // Decrement counter immediately to free up slot
            if (limit > 0 && countFor(scope, index, containerId) > 0)
            {
                countFor(scope, index, containerId)--;
            }

            return true;  // Generate DELETE event
        }
        else  // sync=0
        {
            // Not synced, don't generate DELETE event
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG_VERBOSE,
                              "Skipping DELETE event for non-synced record in table '" + table +
                              "' (sync=0).");
            }

            return false;
        }
    }

    return true;
}

size_t Syscollector::promoteUnsyncedItems(const std::string& index,
                                          const std::string& tableName,
                                          size_t maxToPromote,
                                          const std::string& reason,
                                          LimitScope scope,
                                          const std::string& containerId)
{
    // Startup applies the document limits before the first container pass can
    // poll admission. The previous process's withheld rows are still stored,
    // and the ordinary unknown-admission predicate deliberately fails open for
    // in-scan decisions. Promotion must wait here instead: the first pass's
    // tail visits every index, including unlimited ones, after it has polled.
    if (scope == LimitScope::container && m_containerBaseline && !m_admissionKnown)
    {
        return 0;
    }

    if (maxToPromote == 0 || !m_spDBSync || (scope == LimitScope::container && !isContainerAdmittedLocked(containerId)))
    {
        return 0;
    }

    // Scoped, and it matters: without the predicate a host budget with space
    // would promote CONTAINER rows into it, reporting them against the host's
    // cap and leaving the container's own backlog untouched.
    const std::string scoped{scopeFilter(scope, containerId)};

    // No COUNT(sync=0) first: the LIMITed SELECT below already returns at most
    // what is withheld, and this runs once per container per index every scan
    // under m_limitsMutex.
    const size_t toPromote = std::min<size_t>(maxToPromote, std::numeric_limits<uint32_t>::max());

    // Get ordering fields
    std::string orderFields = getFirstPrimaryKeyField(tableName);

    if (orderFields.empty())
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Cannot determine ordering fields for table: " + tableName);
        }

        return 0;
    }

    // Select items to promote with deterministic ordering
    std::string orderByClause = buildOrderByClause(orderFields, true); // ASC
    std::vector<nlohmann::json> recordsToPromote;

    auto selectQuery = SelectQuery::builder()
                       .table(tableName)
                       .columnList({"*"})
                       .rowFilter("WHERE sync=0" + scoped)
                       .orderByOpt(orderByClause)
                       .countOpt(static_cast<uint32_t>(toPromote))
                       .build();

    if (m_logFunction)
    {
        m_logFunction(LOG_DEBUG_VERBOSE, "promoteUnsyncedItems: orderByClause='" + orderByClause +
                      "', query=" + selectQuery.query().dump());
    }

    m_spDBSync->selectRows(selectQuery.query(),
                           [&recordsToPromote](ReturnTypeCallback, const nlohmann::json & result)
    {
        recordsToPromote.push_back(result);
    });

    if (recordsToPromote.empty())
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG_VERBOSE,
                          reason + ": No unsynced items available to promote for index '" + index + "'");
        }

        return 0;
    }

    if (m_logFunction)
    {
        m_logFunction(LOG_DEBUG,
                      reason + ": Promoting " + std::to_string(recordsToPromote.size()) +
                      " unsynced items for index '" + index + "'");
    }

    // Generate INSERT events and mark as sync=1
    std::vector<std::pair<std::string, nlohmann::json>> itemsToMarkSynced;

    for (const auto& record : recordsToPromote)
    {
        try
        {
            uint64_t version = record.value("version", 1);
            auto [ecsDataTransformed, _] = ecsData(record, tableName, true);
            std::string hashId = calculateHashId(record, tableName);

            if (m_persistDiffFunction)
            {
                m_persistDiffFunction(hashId, OPERATION_CREATE, index, ecsDataTransformed.dump(), version);
            }

            itemsToMarkSynced.push_back({tableName, record});
        }
        catch (const std::exception& e)
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Failed to promote record in table " + tableName +
                              ": " + std::string(e.what()));
            }
        }
    }

    // Mark promoted records as sync=1
    if (!itemsToMarkSynced.empty())
    {
        updateSyncFlagInDB(itemsToMarkSynced, 1);

        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, reason + ": Successfully promoted " +
                          std::to_string(itemsToMarkSynced.size()) + " records for index '" + index + "'");
        }
    }

    return itemsToMarkSynced.size();
}

void Syscollector::promoteItemsAfterScan()
{
    std::lock_guard<std::mutex> lock(m_limitsMutex);

    promoteItemsAfterScanLocked(LimitScope::host);
    promoteItemsAfterScanLocked(LimitScope::container);
}

void Syscollector::promoteItemsAfterScanLocked(LimitScope scope)
{
    // A container verdict is expected and none has arrived yet, so promote
    // nothing.
    //
    // The rows this would lift are precisely the ones whose verdict is unknown:
    // a previous process left them at sync=0 because the cap refused them, and
    // they survive in the database across a restart. This module and the
    // connector are both wmodules and restart together, so "the connector is
    // still settling" and "this module has heard nothing yet" are the same
    // moment -- and the HOST scan's tail promotes container scope too, so a
    // host scan landing before the first container pass would lift them all.
    //
    // Only here. The in-scan decision stays fail-open: a container pass writes
    // each row's flag before it polls, so holding there leaves the whole first
    // pass at sync=0 with nothing to lift it. By the time THIS runs from a
    // container pass, that pass has already polled and m_admissionKnown is set.
    if (scope == LimitScope::container && m_containerBaseline && !m_admissionKnown)
    {
        return;
    }

    // For each index with a limit, promote items to fill available slots
    for (const auto& [index, limit] : limitsFor(scope))
    {
        if (limit == 0 && scope == LimitScope::host)
        {
            continue;  // No limit, skip
        }

        const std::string tableName = TableForIndex(index);

        if (tableName.empty())
        {
            continue;
        }

        // One budget per container, so one promotion pass per container — and
        // exactly one pass, with an empty id, for the host.
        // Promoting the container population as a whole is what let one
        // container consume another's allowance, with value-ordered promotion
        // (package name, pid) deciding which rows survived.
        std::set<std::string> targets;

        if (scope == LimitScope::host)
        {
            targets.insert(std::string {});
        }
        else
        {
            // Only containers with something withheld: promotion has nothing to
            // do for the rest, and walking every container cost two queries
            // per container per index on each scan. A container
            // with no backlog withholds nothing, so its saturation notice is
            // re-armed and will fire again once rows are actually held back.
            targets = containersWithRowsIn(tableName, true);

            for (auto it = m_limitReported.begin(); it != m_limitReported.end();)
            {
                it = (it->second == index && !it->first.empty() && targets.count(it->first) == 0)
                     ? m_limitReported.erase(it)
                     : std::next(it);
            }
        }

        for (const auto& containerId : targets)
        {
            // A container that may not report keeps its rows at sync=0. Without
            // this, post-scan promotion would walk straight past the withholding
            // decision checkDocumentLimit() just made and promote the very rows
            // it declined -- the cap would appear to do nothing, intermittently,
            // depending on whether a scan had run.
            if (!isContainerAdmittedLocked(containerId))
            {
                continue;
            }

            // Current count is already updated by DELETEs during scan
            size_t currentCount = countFor(scope, index, containerId);

            // Calculate available space
            size_t availableSpace = limit == 0               ? std::numeric_limits<uint32_t>::max()
                                    : (currentCount < limit) ? (limit - currentCount)
                                    : 0;

            const std::string scopeSuffix = (scope == LimitScope::host)
                                            ? std::string {}
                                            : " [container "
                                            + containerId + "]";

            if (availableSpace == 0)
            {
                // Saturation is reported at a level an operator will see, and
                // ONCE per (scope, index, container) until it clears. A limit
                // nobody can observe is not a limit; a limit that says so every
                // scan is a limit nobody reads. The previous message was
                // LOG_DEBUG_VERBOSE, which is to say invisible.
                const auto key = std::make_pair(containerId, index);

                if (m_limitReported.insert(key).second)
                {
                    const size_t withheld = unsyncedCountFor(tableName, scope, containerId);

                    if (m_logFunction)
                    {
                        m_logFunction(LOG_INFO,
                                      "Inventory limit reached for '" + index + "' (" +
                                      std::to_string(limit) + " documents)" + scopeSuffix +
                                      ". " + std::to_string(withheld) +
                                      " collected row(s) are held back and will not reach the "
                                      "manager until the limit is raised or rows are freed.");
                    }
                }

                continue;
            }

            // Below the limit again: let it report once more if it saturates.
            m_limitReported.erase(std::make_pair(containerId, index));

            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG_VERBOSE, "Index '" + index + "' has " +
                              std::to_string(availableSpace) + " available slots (current: " +
                              std::to_string(currentCount) + ", limit: " + std::to_string(limit) +
                              "). Promoting items with deterministic ordering." + scopeSuffix);
            }

            // Promote first availableSpace items with sync=0 using deterministic order
            std::string reason = std::string{"Post-scan promotion"} +
                                 ((scope == LimitScope::host) ? "" : " [container]");
            size_t promoted = promoteUnsyncedItems(index, tableName, availableSpace, reason, scope, containerId);

            // Update counter with promoted items
            countFor(scope, index, containerId) = currentCount + promoted;

            if (m_logFunction && promoted > 0)
            {
                m_logFunction(LOG_DEBUG_VERBOSE, "Successfully promoted " + std::to_string(promoted) +
                              " items for index '" + index + "' (new count: " +
                              std::to_string(countFor(scope, index, containerId)) + ")" + scopeSuffix);
            }
        }
    }
}


bool Syscollector::tableHasNotifiableBaseline(const std::string& table) const
{
    return m_notifyOnFirstScan || m_tablesWithoutBaseline.find(table) == m_tablesWithoutBaseline.end();
}

void Syscollector::loadTablesWithoutBaseline()
{
    m_tablesWithoutBaseline.clear();

    for (const auto& [tableName, index] : INDEX_MAP)
    {
        int64_t baseline = 0;

        // A failed read counts as no baseline, as a failed read of first_scan_completed counts as a
        // first scan: at worst one scan's changes in that table go unreported, never a flood.
        if (!getMetadataValue(scanBaselineKey(tableName), baseline) || baseline == 0)
        {
            m_tablesWithoutBaseline.insert(tableName);
        }
    }
}

void Syscollector::recordScanBaseline(const std::vector<std::string>& tables)
{
    for (const auto& table : tables)
    {
        // A disabled collector's task returns without scanning, so its table is not baselined:
        // when the collector is enabled, the scan that fills the table is its first.
        if (m_tablesWithoutBaseline.count(table) == 0 || !isCollectorEnabledForTable(table))
        {
            continue;
        }

        // Not removed from the set if the write fails: the table is not scanned again in this
        // scan, and the next one reads the baseline back from the database.
        if (updateMetadataValue(scanBaselineKey(table), Utils::getSecondsFromEpoch()))
        {
            m_tablesWithoutBaseline.erase(table);
        }
    }
}

bool Syscollector::hasDataInTable(const std::string& tableName)
{
    if (!m_spDBSync)
    {
        return false;
    }

    try
    {
        int count = 0;
        auto selectQuery = SelectQuery::builder()
                           .table(tableName)
                           .columnList({"COUNT(*) AS count"})
                           .build();

        const auto callback = [&count](ReturnTypeCallback returnType, const nlohmann::json & resultData)
        {
            if (returnType == SELECTED && resultData.contains("count"))
            {
                if (resultData["count"].is_number())
                {
                    count = resultData["count"].get<int>();
                }
            }
        };

        m_spDBSync->selectRows(selectQuery.query(), callback);
        return count > 0;
    }
    // LCOV_EXCL_START
    catch (const std::exception& ex)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Error checking data in table " + tableName + ": " + std::string(ex.what()));
        }

        return false;
    }

    // LCOV_EXCL_STOP
}

void Syscollector::checkDisabledCollectorsIndicesWithData()
{
    m_disabledCollectorsIndicesWithData.clear();
    bool already_included_vd = false;

    if (!m_hardware && hasDataInTable(HW_TABLE))
    {
        m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_HARDWARE);
    }

    if (!m_os && hasDataInTable(OS_TABLE))
    {
        m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_SYSTEM);

        if (!already_included_vd)
        {
            m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_VULNERABILITIES);
            already_included_vd = true;
        }
    }

    if (!m_packages && hasDataInTable(PACKAGES_TABLE))
    {
        m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_PACKAGES);

        if (!already_included_vd)
        {
            m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_VULNERABILITIES);
            already_included_vd = true;
        }
    }

    if (!m_hotfixes && hasDataInTable(HOTFIXES_TABLE))
    {
        m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_HOTFIXES);

        if (!already_included_vd)
        {
            m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_VULNERABILITIES);
        }
    }

    if (!m_processes && hasDataInTable(PROCESSES_TABLE))
    {
        m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_PROCESSES);
    }

    if (!m_ports && hasDataInTable(PORTS_TABLE))
    {
        m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_PORTS);
    }

    if (!m_users && hasDataInTable(USERS_TABLE))
    {
        m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_USERS);
    }

    if (!m_groups && hasDataInTable(GROUPS_TABLE))
    {
        m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_GROUPS);
    }

    if (!m_services && hasDataInTable(SERVICES_TABLE))
    {
        m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_SERVICES);
    }

    if (!m_browserExtensions && hasDataInTable(BROWSER_EXTENSIONS_TABLE))
    {
        m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_BROWSER_EXTENSIONS);
    }

    if (!m_network)
    {
        if (hasDataInTable(NET_IFACE_TABLE))
        {
            m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_INTERFACES);
        }

        if (hasDataInTable(NET_PROTOCOL_TABLE))
        {
            m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_PROTOCOLS);
        }

        if (hasDataInTable(NET_ADDRESS_TABLE))
        {
            m_disabledCollectorsIndicesWithData.push_back(SYSCOLLECTOR_SYNC_INDEX_NETWORKS);
        }
    }

    if (!m_disabledCollectorsIndicesWithData.empty() && m_logFunction)
    {
        std::string indices;

        for (const auto& idx : m_disabledCollectorsIndicesWithData)
        {
            if (!indices.empty())
            {
                indices += ", ";
            }

            indices += idx;
        }

        m_logFunction(LOG_INFO, "Disabled collectors indices with data detected: " + indices);
    }
}

bool Syscollector::hasDisabledCollectorsData()
{
    std::shared_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);
    return !m_disabledCollectorsIndicesWithData.empty();
}

bool Syscollector::notifyDisableCollectorsDataClean()
{
    // Serialize against releaseResources(): this entry point is driven by threads that
    // outlive the module teardown (wcom's detached dispatcher and agent-info's in-process
    // coordination polls), so the members it reaches must not be reset underneath it.
    std::shared_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);

    if (m_disabledCollectorsIndicesWithData.empty())
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "No disabled collectors indices with data to notify for cleanup");
        }

        return true;
    }

    if (!m_spSyncProtocol)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_INFO, "Sync protocol not initialized, cannot notify data clean");
        }

        return false;
    }

    // LCOV_EXCL_START
    if (m_logFunction)
    {
        std::string indices;

        for (const auto& idx : m_disabledCollectorsIndicesWithData)
        {
            if (!indices.empty())
            {
                indices += ", ";
            }

            indices += idx;
        }

        m_logFunction(LOG_DEBUG, "Notifying DataClean for disabled collectors indices: " + indices);
    }

    return m_spSyncProtocol->notifyDataClean(m_disabledCollectorsIndicesWithData).success;
    // LCOV_EXCL_STOP
}

void Syscollector::deleteDisableCollectorsData()
{
    // Serialize against releaseResources(): this entry point is driven by threads that
    // outlive the module teardown (wcom's detached dispatcher and agent-info's in-process
    // coordination polls), so the members it reaches must not be reset underneath it.
    std::shared_lock<std::shared_mutex> resourcesLock(m_resourcesMutex);

    if (m_disabledCollectorsIndicesWithData.empty())
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "No disabled collectors indices with data to delete");
        }

        return;
    }

    // If all collectors are disabled, delete the entire database instead of going table by table
    if (m_allCollectorsDisabled)
    {
        // LCOV_EXCL_START
        if (m_logFunction)
        {
            m_logFunction(LOG_INFO, "All collectors are disabled. Deleting entire database.");
        }

        // Already holding m_resourcesMutex shared; call the non-locking body so we do not
        // take a second shared lock on this thread (see deleteDatabaseUnlocked()).
        deleteDatabaseUnlocked();
        m_disabledCollectorsIndicesWithData.clear();
        return;
        // LCOV_EXCL_STOP
    }

    // Only some collectors are disabled, delete specific tables
    if (m_logFunction)
    {
        std::string indices;

        for (const auto& idx : m_disabledCollectorsIndicesWithData)
        {
            if (!indices.empty())
            {
                indices += ", ";
            }

            indices += idx;
        }

        m_logFunction(LOG_INFO, "Deleting data for disabled collectors indices: " + indices);
    }

    clearTablesForIndices(m_disabledCollectorsIndicesWithData);
    m_disabledCollectorsIndicesWithData.clear();
}

void Syscollector::clearTablesForIndices(const std::vector<std::string>& indices)
{
    if (!m_spDBSync)
    {
        return;
    }

    auto dbHandle = m_spDBSync->handle();

    if (dbHandle == nullptr)
    {
        return;
    }

    for (const auto& index : indices)
    {
        std::string tableName;

        for (const auto& [table, idx] : INDEX_MAP)
        {
            if (idx == index)
            {
                tableName = table;
                break;
            }
        }

        if (!tableName.empty())
        {
            // The baseline goes first. Emptied without it, the table keeps reporting changes when
            // its collector is enabled again, and the scan that refills it reports every item as
            // created. If it cannot be cleared the table is left as it is: it still holds rows, so
            // the next start-up finds it again and retries the whole cleanup.
            if (!updateMetadataValue(scanBaselineKey(tableName), 0))
            {
                if (m_logFunction)
                {
                    m_logFunction(LOG_ERROR, "Could not clear the scan baseline of table " + tableName +
                                  "; the table is kept and cleared on a later start while its collector stays disabled.");
                }

                continue;
            }

            try
            {
                // Callback for delete operations (no-op, we don't need to process deleted rows)
                const auto deleteCallback = [](ReturnTypeCallback, const nlohmann::json&) {};

                // Create transaction for this table - commits automatically on destruction
                DBSyncTxn txn
                {
                    dbHandle,
                    nlohmann::json {tableName},
                    0,
                    QUEUE_SIZE,
                    deleteCallback
                };

                // Sync with empty data to mark all existing rows as deleted
                nlohmann::json emptyInput;
                emptyInput["table"] = tableName;
                emptyInput["data"] = nlohmann::json::array();

                txn.syncTxnRow(emptyInput);
                txn.getDeletedRows(deleteCallback);

                // Transaction commits here when txn goes out of scope

                if (m_logFunction)
                {
                    m_logFunction(LOG_DEBUG, "Cleared table " + tableName);
                }
            }
            // LCOV_EXCL_START
            catch (const std::exception& ex)
            {
                if (m_logFunction)
                {
                    m_logFunction(LOG_ERROR, "Error clearing table " + tableName + ": " + std::string(ex.what()));
                }
            }

            // LCOV_EXCL_STOP
        }
    }
}

bool Syscollector::syncFilterRequired(const std::string& index)
{
    std::lock_guard<std::mutex> limitsLock(m_limitsMutex);

    // Until the first answer, the flags stored by the previous process are the
    // only record of which container rows the manager holds. Recovery, checksum
    // and VD context reads must respect them even with no document budget;
    // otherwise those paths publish the very backlog promotion is waiting on.
    if (m_containerBaseline && !m_admissionKnown)
    {
        return true;
    }

    if (m_documentLimits[index] > 0 || m_containerDocumentLimits[index] > 0)
    {
        return true;
    }

    // A withheld container leaves every one of its rows at sync=0 whatever the
    // per-dimension budgets say, so the filter is required even when no budget
    // is configured at all.
    return m_containerAdmissionWithholding;
}

// LCOV_EXCL_START
IntegrityCheckResult Syscollector::checkIfFullSyncRequired(const std::string& tableName)
{
    m_logFunction(LOG_DEBUG, "Attempting to get checksum for " + tableName + " table");

    // Determine if we need to filter by sync=1 when calculating checksum
    // Only filter when document limits are configured (limit > 0)
    std::string rowFilter;
    auto indexIt = INDEX_MAP.find(tableName);

    if (indexIt != INDEX_MAP.end())
    {
        const std::string& index = indexIt->second;

        if (syncFilterRequired(index))
        {
            // With limits: only include items with sync=1 in checksum
            // This matches what the manager has (only synced items were sent)
            rowFilter = "WHERE sync=1";
            m_logFunction(LOG_DEBUG, "Calculating checksum with filter 'sync=1'");
        }
        else
        {
            // No limits: include all items in checksum
            rowFilter = "";
            m_logFunction(LOG_DEBUG, "Calculating checksum without filter (no limit)");
        }
    }

    std::string final_checksum = m_spDBSync->calculateTableChecksum(tableName, rowFilter);

    m_logFunction(LOG_DEBUG, "Success! Final file table checksum is: " + std::string(final_checksum));

    auto result = m_spSyncProtocol->requiresFullSync(
                      INDEX_MAP.at(tableName),
                      final_checksum
                  );

    if (result.status == IntegrityCheckStatus::MISMATCH)
    {
        m_logFunction(LOG_DEBUG, "Checksum mismatch detected for table " + tableName + ", full sync required");
    }
    else if (result.status == IntegrityCheckStatus::VALID)
    {
        m_logFunction(LOG_DEBUG, "Checksum valid for table " + tableName + ", delta sync sufficient");
    }
    else
    {
        // Reported by runRecoveryProcess(), once per pass for every table left unchecked.
        m_logFunction(LOG_DEBUG, "Checksum not verified for table " + tableName + ": " + result.failureReason);
    }

    return result;
}
// LCOV_EXCL_STOP

bool Syscollector::getMetadataValue(const std::string& key, int64_t& value)
{
    value = 0;

    // Callers reach this from query(), which holds m_resourcesMutex shared, so the pointer
    // cannot be reset underneath us. Checked anyway, as every other DBSync user in this file
    // does: a null dereference here raises an SEH access violation on Windows, which the
    // catch below cannot handle, and it takes the whole agent process down.
    if (!m_spDBSync)
    {
        return false;
    }

    auto callback = [&value](ReturnTypeCallback result, const nlohmann::json & data)
    {
        if (result == ReturnTypeCallback::SELECTED && data.contains("last_sync_time"))
        {
            value = data.at("last_sync_time").get<int64_t>();
        }
    };

    try
    {
        auto selectQuery = SelectQuery::builder()
                           .table("table_metadata")
                           .columnList({"last_sync_time"})
                           .rowFilter("WHERE table_name = '" + key + "'")
                           .build();

        m_spDBSync->selectRows(selectQuery.query(), callback);
        return true;
    }
    catch (const std::exception& ex)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Failed to get metadata value '" + key + "': " + std::string(ex.what()));
        }
    }

    return false;
}

bool Syscollector::updateMetadataValue(const std::string& key, int64_t value)
{
    // See getMetadataValue()'s identical guard above: init() can leave m_spDBSync null (e.g. a
    // locked/unopenable db), and a null dereference here raises an SEH access violation on
    // Windows, which the catch below cannot handle, and it takes the whole agent process down.
    if (!m_spDBSync)
    {
        return false;
    }

    auto emptyCallback = [](ReturnTypeCallback, const nlohmann::json&) {};

    // The table is rewritten from the snapshot read below, and the rows missing from it are
    // deleted: two writers interleaving here -- the scan thread recording a baseline, the sync
    // thread a sync marker -- would each drop the other's key. Held only around DBSync calls whose
    // callbacks take no lock, so it cannot be part of a lock cycle, and never across a network
    // round trip, so a stop never waits on it.
    std::lock_guard<std::mutex> metadataLock(m_metadataMutex);

    try
    {
        std::map<std::string, int64_t> metadataValues;
        auto selectQuery = SelectQuery::builder()
                           .table("table_metadata")
                           .columnList({"table_name", "last_sync_time"})
                           .build();

        auto selectCallback = [&metadataValues](ReturnTypeCallback result, const nlohmann::json & data)
        {
            if (result == ReturnTypeCallback::SELECTED &&
                    data.contains("table_name") &&
                    data.contains("last_sync_time") &&
                    data.at("table_name").is_string() &&
                    data.at("last_sync_time").is_number())
            {
                metadataValues[data.at("table_name").get<std::string>()] = data.at("last_sync_time").get<int64_t>();
            }
        };

        m_spDBSync->selectRows(selectQuery.query(), selectCallback);
        metadataValues[key] = value;

        DBSyncTxn txn
        {
            m_spDBSync->handle(),
            nlohmann::json{"table_metadata"},
            0,
            QUEUE_SIZE,
            emptyCallback
        };

        nlohmann::json allData = nlohmann::json::array();

        for (const auto& [tableName, timestamp] : metadataValues)
        {
            allData.push_back({{"table_name", tableName}, {"last_sync_time", timestamp}});
        }

        nlohmann::json input;
        input["table"] = "table_metadata";
        input["data"] = allData;

        txn.syncTxnRow(input);
        txn.getDeletedRows(emptyCallback);
        return true;
    }
    catch (const std::exception& ex)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Failed to update metadata value '" + key + "': " + std::string(ex.what()));
        }
    }

    return false;
}

int64_t Syscollector::getLastSyncTime(const std::string& tableName)
{
    int64_t lastSyncTime = 0;

    if (!getMetadataValue(tableName, lastSyncTime))
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Failed to retrieve last sync time for table: " + tableName);
        }

        // Reset to 0: the callback in getMetadataValue may have written a partial value
        // from a previous row before the exception was thrown mid-stream.
        // The caller relies on 0 as the "never synced" sentinel.
        lastSyncTime = 0;
    }

    return lastSyncTime;
}

void Syscollector::updateLastSyncTime(const std::string& tableName, int64_t timestamp)
{
    updateMetadataValue(tableName, timestamp);
}

/// @brief integrity_interval in the largest whole unit that fits (86400 -> "24h").
static std::string formatIntegrityInterval(uint32_t seconds)
{
    if (seconds != 0 && seconds % 3600 == 0)
    {
        return std::to_string(seconds / 3600) + "h";
    }

    if (seconds != 0 && seconds % 60 == 0)
    {
        return std::to_string(seconds / 60) + "m";
    }

    return std::to_string(seconds) + "s";
}

bool Syscollector::recoveryIntervalHasEllapsed(const std::string& tableName, int64_t integrityInterval)
{
    int64_t currentTime = Utils::getSecondsFromEpoch();
    int64_t lastSyncTime = getLastSyncTime(tableName);

    // If never checked before (lastSyncTime == 0), initialize timestamp and don't run check yet
    // This enables integrity checks to run after the configured interval
    if (lastSyncTime == 0)
    {
        updateLastSyncTime(tableName, currentTime);
        return false;
    }

    int64_t elapsedTime = currentTime - lastSyncTime;
    return (elapsedTime >= integrityInterval);
}

unsigned Syscollector::enabledContainerClasses() const
{
    unsigned classes {0};
#if defined(__linux__)

    for (const auto& table : CONTAINER_BASELINE_TABLES)
    {
        if (isCollectorEnabledForTable(table))
        {
            classes |= containerTableClass(table);
        }
    }

#endif
    return classes;
}

bool Syscollector::isCollectorEnabledForTable(const std::string& tableName) const
{
    if (tableName == OS_TABLE) return m_os;

    if (tableName == HW_TABLE) return m_hardware;

    if (tableName == HOTFIXES_TABLE) return m_hotfixes;

    if (tableName == PACKAGES_TABLE) return m_packages;

    if (tableName == PROCESSES_TABLE) return m_processes;

    if (tableName == PORTS_TABLE) return m_ports;

    if (tableName == NET_ADDRESS_TABLE || tableName == NET_IFACE_TABLE || tableName == NET_PROTOCOL_TABLE) return m_network;

    if (tableName == USERS_TABLE) return m_users;

    if (tableName == GROUPS_TABLE) return m_groups;

    if (tableName == SERVICES_TABLE) return m_services;

    if (tableName == BROWSER_EXTENSIONS_TABLE) return m_browserExtensions;

    return true;
}

// #38601: no longer excluded wholesale. The lane choice, the DataClean and the marker gating
// are driven by syscollector_identity_tests.cpp against mocked protocols; only the per-item
// persist loop below still needs a manager, and that is what stays excluded.
bool Syscollector::resyncTableToManager(const std::string& tableName,
                                        const std::string& index,
                                        const bool syncNow,
                                        const std::string& retryNote)
{
    try
    {
        m_spDBSync->increaseEachEntryVersion(tableName);
    }
    catch (const std::exception& ex)
    {
        m_logFunction(LOG_ERROR, "Couldn't update version for every entry in " + tableName + "; " + retryNote);
        return false;
    }

    std::vector<nlohmann::json> items;

    // Determine if we need to filter by sync=1: whenever anything can leave a
    // row at sync=0, including a withheld container.
    std::string rowFilterClause;

    try
    {
        if (syncFilterRequired(index))
        {
            // With limits: only recover items with sync=1
            // Items with sync=0 exceeded the document limit and should not be recovered
            rowFilterClause = "WHERE sync=1";
        }
        else
        {
            // No limits: recover all items regardless of sync value
            rowFilterClause = "";
        }

        auto callback = [&items](ReturnTypeCallback result, const nlohmann::json & data)
        {
            if (result == ReturnTypeCallback::SELECTED)
            {
                items.push_back(data);
            }
        };

        auto selectQuery = SelectQuery::builder()
                           .table(tableName)
                           .columnList({"*"})
                           .rowFilter(rowFilterClause)
                           .build();

        m_spDBSync->selectRows(selectQuery.query(), callback);
    }
    catch (const std::exception& ex)
    {
        m_logFunction(LOG_ERROR, "Failed to retrieve elements from " + tableName + "; " + retryNote);
        return false;
    }

    // Clear the manager's index before resending: a full-replace sync is now a
    // DataClean followed by a DELTA sync of the fresh snapshot, never Mode::FULL
    // (which used to make the manager unconditionally deleteByQuery over a
    // byte-capped/truncated payload and could permanently drop whatever didn't
    // fit in that one session).
    //
    // #38601: on the protocol this index's data actually rides, not unconditionally
    // the plain one. Recovering a VD index while cleaning the plain queue would
    // clear a queue that never held the rows and leave the VD one holding stale
    // ones.
    auto* protocol = protocolForIndex(index);

    if (!protocol)
    {
        m_logFunction(LOG_WARNING, "No sync protocol available to recover table " + tableName + "; " + retryNote);
        return false;
    }

    if (const auto cleanResult = protocol->notifyDataClean({index}); !cleanResult.success)
    {
        if (cleanResult.stopped || m_stopping.load())
        {
            m_logFunction(LOG_INFO, "Recovery of index " + index + " interrupted: module is stopping.");
            return false;
        }

        m_logFunction(LOG_WARNING, "Failed to clear index " + index + " before recovery resync for table " + tableName +
                      (cleanResult.failureReason.empty() ? "" : " (" + Utils::rightTrim(cleanResult.failureReason, ".") + ")") + "; " + retryNote);
        return false;
    }

    // Every index is checked on the plain protocol, so a VD index's stored mismatches live there.
    if (protocol != m_spSyncProtocol.get() && m_spSyncProtocol)
    {
        m_spSyncProtocol->clearIntegrityProgress(index);
    }

    // LCOV_EXCL_START
    for (const auto& item : items)
    {
        // Build stateful event
        auto [newData, version] = ecsData(item, tableName);
        const auto statefulToSend{newData.dump()};

        // Validate stateful event before persisting for recovery
        bool shouldPersist = true;
        std::string context = "recovery event, table: " + tableName;

        // Use helper function to validate and log
        bool validationPassed = validateSchemaAndLog(statefulToSend, index, context);

        if (!validationPassed)
        {
            m_logFunction(LOG_DEBUG, "Skipping persistence of invalid recovery event");
            shouldPersist = false;
        }

        if (shouldPersist)
        {
            // #38601: same protocol the DataClean above targeted. Sending a VD
            // index's rows down the plain protocol repopulates
            // wazuh-states-inventory-* but never reaches the vulnerability
            // scanner, so a recovered agent gets its inventory back while its
            // vulnerability documents stay missing.
            protocol->persistDifference(
                calculateHashId(item, tableName),
                Operation::CREATE,
                index,
                statefulToSend,
                item["version"].get<uint64_t>()
            );
        }
    }

    // LCOV_EXCL_STOP

    m_logFunction(LOG_DEBUG, "Persisted " + std::to_string(items.size()) + " recovery items");

    if (!syncNow)
    {
        // Left in the queue on purpose; the caller sends it. That caller is checkAgentIdentity(),
        // which queues every VD table and clears the first-sync marker, so the session it sends is
        // a VDFirst carrying the whole inventory -- there is no missing context to attach.
        return true;
    }

    if (isVDIndex(index) && m_vdSyncEnabled)
    {
        // A VD session must carry the DataContext its DataValues imply (getDataContextTables).
        // A scan gets that from processVDDataContext() once per cycle; recovery runs no scan, so
        // without this the session leaves with one table's rows and no context: a packages
        // recovery scans against an empty OS release, and an os or hotfixes recovery reconciles
        // against an empty package set and solves away every existing finding.
        processVDDataContext();
    }

    m_logFunction(LOG_DEBUG, "Starting recovery synchronization...");
    const SyncModuleResult recoveryResult = syncModule(Mode::DELTA);

    if (recoveryResult.stopped || m_stopping.load())
    {
        // A stop between two blocks reports success while rows are still queued, so neither
        // "completed" message would be true. The rows stay in the on-disk queue.
        m_logFunction(LOG_INFO, "Recovery of index " + index + " interrupted: module is stopping. The queued entries "
                      "will be sent by a later synchronization.");
    }
    else if (recoveryResult.success && recoveryResult.reachedBlockLimit)
    {
        // The cycle stopped at its block limit, so the queue may still hold rows of this index;
        // the next synchronization sends them.
        m_logFunction(LOG_INFO, "Recovery of index " + index + " completed; some entries are still queued and will "
                      "be sent in the next synchronization.");
    }
    else if (recoveryResult.success)
    {
        m_logFunction(LOG_INFO, "Recovery of index " + index + " completed.");
    }
    else
    {
        // syncModule() already reported why the session failed. The rows are queued, so the
        // ordinary cycle delivers them; nothing about this table has to be redone.
        m_logFunction(LOG_INFO, "Recovery of index " + index + " did not finish sending; the queued rows will be "
                      "delivered by the next regular synchronization.");
    }


    return true;
}

Syscollector::AgentIdentity Syscollector::readAgentIdentity(long& currentId, int64_t& syncedId)
{
    currentId = AgentSyncProtocol::currentAgentId();
    syncedId = 0;

    if (currentId == 0)
    {
        // Nothing published yet. "Unknown" -- an unavailable provider, or one still holding the
        // previous id, must never read as a new identity.
        return AgentIdentity::Unknown;
    }

    if (!getMetadataValue(SYSCOLLECTOR_SYNCED_AGENT_ID_METADATA_KEY, syncedId))
    {
        // The read itself failed -- a busy database, not an answer. Adopting here would be the
        // worst outcome available: a single transient failure in the window right after a
        // re-enrollment would record the new id as already synchronized and suppress the resync
        // permanently. Treat it like an unknown id and try again next cycle.
        return AgentIdentity::Unknown;
    }

    if (syncedId == 0)
    {
        // Read cleanly, and nothing recorded: a clean install, or a database from before this
        // marker existed. The caller adopts it and resyncs nothing -- on a clean install the
        // ordinary first sync covers it, and on an upgraded agent the manager's copy is the one
        // this agent has been maintaining all along.
        return AgentIdentity::Unrecorded;
    }

    return syncedId == currentId ? AgentIdentity::Unchanged : AgentIdentity::Changed;
}

int Syscollector::agentIdentityChangeState()
{
    // Without a sync protocol the resync has nothing to send with, so a change would never be
    // acted on and the sync thread would wake for it every poll period.
    if (!m_spSyncProtocol)
    {
        return -1;
    }

    long currentId = 0;
    int64_t syncedId = 0;

    switch (readAgentIdentity(currentId, syncedId))
    {
        case AgentIdentity::Changed:
            return 1;

        case AgentIdentity::Unknown:
            return -1;

        case AgentIdentity::Unrecorded:
        case AgentIdentity::Unchanged:
        default:
            return 0;
    }
}

void Syscollector::checkAgentIdentity()
{
    long currentId = 0;
    int64_t syncedId = 0;
    const auto identity = readAgentIdentity(currentId, syncedId);

    if (identity == AgentIdentity::Unrecorded)
    {
        updateMetadataValue(SYSCOLLECTOR_SYNCED_AGENT_ID_METADATA_KEY, currentId);
        return;
    }

    if (identity != AgentIdentity::Changed)
    {
        return;
    }

    m_identityResyncAttempts.fetch_add(1);

    bool anyFailed = false;
    bool vdLaneFailed = false;
    std::vector<std::string> vdTablesResent;

    // Has the VD lane already landed for this identity? Only the combined marker below waits for
    // both lanes, so without this a stuck plain table would have the VD inventory wiped and
    // resent every cycle. A read that fails counts as "not done": one redundant resend is noise,
    // while skipping it on a guess leaves the vulnerability inventory missing.
    int64_t vdSyncedId = 0;
    const bool vdAlreadyResent = getMetadataValue(SYSCOLLECTOR_VD_SYNCED_AGENT_ID_METADATA_KEY, vdSyncedId)
                                 && vdSyncedId == static_cast<int64_t>(currentId);

    // Same rule per plain-lane table: one already resent under this id is not cleared again, and
    // a failed read counts as "not done". VD-lane tables follow the lane's marker instead.
    const auto tableMarkerKey = [](const std::string & tableName)
    {
        return std::string(SYSCOLLECTOR_TABLE_SYNCED_AGENT_ID_METADATA_PREFIX) + tableName;
    };
    // The VD lane exists only while m_vdSyncEnabled; otherwise its tables ride the plain lane.
    const auto onVDLane = [this](const std::string & index)
    {
        return isVDIndex(index) && m_vdSyncEnabled;
    };
    std::set<std::string> tablesAlreadyResent;

    for (const auto& [tableName, index] : INDEX_MAP)
    {
        if (!isCollectorEnabledForTable(tableName))
        {
            continue;
        }

        int64_t tableSyncedId = 0;
        const bool alreadyResent = onVDLane(index)
                                   ? vdAlreadyResent
                                   : getMetadataValue(tableMarkerKey(tableName), tableSyncedId)
                                   && tableSyncedId == static_cast<int64_t>(currentId);

        if (alreadyResent)
        {
            tablesAlreadyResent.insert(tableName);
        }
    }

    m_logFunction(LOG_INFO,
                  "Inventory was last synchronized as agent " + std::to_string(syncedId) + ", now running as agent " +
                  std::to_string(currentId) + (tablesAlreadyResent.empty()
                                               ? ". Resending every table."
                                               : ". Resuming the resend with the tables not yet sent under this id."));

    // The plain lane keeps one session per table: an index is cleared immediately before its own
    // rows are queued, so a session that never reaches the manager leaves the others untouched
    // and the marker below stays gated on what each table proved individually.
    //
    // The VD lane cannot work that way. To the manager a re-enrolled agent is a new agent, and a
    // new agent's first scan is the one that indexes its vulnerabilities without raising an alert
    // for each -- the FirstFullScan chain, which drops TEventSendReport. The agent asks for it by
    // sending Option::VDFIRST, which it does only while vd_first_sync_completed is unset. So the
    // three VD indices are cleared and re-persisted here without sending, the marker is reset
    // once they are all queued, and a single session carries them: one VDFirst session over the
    // complete inventory. Sending them table by table would give the first one a partial
    // inventory and re-arm the marker, leaving the rest to go out as VDSYNC and alert; and each
    // VDFirst session opens with a deleteByQuery scoped to this agent, so a second one would
    // delete what the first indexed. The cost is that the three are cleared before any is sent.
    // Two passes, and the order matters: syncModule() drains both protocols, so a plain table's
    // session would also flush whatever the VD lane had queued. Persisting the VD tables only
    // after the last plain session is what keeps their rows together for the single VDFirst
    // session below.
    for (const int pass :
            {
                0, 1
            })
    {
        for (const auto& [tableName, index] : INDEX_MAP)
        {
            if (m_stopping.load())
            {
                // Cut short by shutdown: leave the identity marker alone so the next boot re-fires
                // rather than recording a pass that never finished. The tables already resent keep
                // their own markers, so that pass resumes with the pending ones.
                return;
            }

            if (!isCollectorEnabledForTable(tableName))
            {
                continue;
            }

            // Only while the VD lane exists. With m_vdSyncEnabled false -- packages, os or,
            // on Windows, hotfixes switched off -- synchronizeVDTables() sends Option::SYNC,
            // so these tables gain nothing from the deferred single-session treatment and are
            // routed through the plain lane instead. That also leaves vdTablesResent empty,
            // which is the point: a run with no VD lane must not record vd_synced_agent_id and
            // claim a lane that never ran. A later run that does enable the lane would honour
            // that marker, skip the whole VD inventory, and leave it to go out as VDSYNC --
            // an alert for every finding the manager has never seen for this identity.
            const bool vdTable = onVDLane(index);

            // pass 0 = the plain lane, one session each; pass 1 = the VD lane, queued only.
            if (vdTable != (pass == 1))
            {
                continue;
            }

            if (tablesAlreadyResent.count(tableName) != 0)
            {
                // Already resent under this identity by an earlier, unfinished pass. For the VD
                // lane, clearing and requeueing it again would also cost an alert window.
                continue;
            }

            if (!resyncTableToManager(tableName, index, !vdTable, "it will be retried on the next sync cycle"))
            {
                // Keep going: the tables that can be resent should be, and aborting here would
                // make every later pass re-upload the ones that already succeeded. The marker is
                // what must not move -- recording it would claim the manager holds data it never
                // received -- so remember the failure and leave it alone at the end.
                anyFailed = true;
                vdLaneFailed = vdLaneFailed || vdTable;
            }
            else if (vdTable)
            {
                // Queued, not sent. Its integrity clock waits for the session below to land.
                vdTablesResent.push_back(tableName);
            }
            else
            {
                // Stamp the integrity clock exactly as the checksum loop does after its own
                // resync. Without this, that loop -- same pass, same locked region, immediately
                // behind this one -- can find the interval elapsed for a table this pass just
                // full-replaced, ask the manager for a checksum it has had no chance to
                // recompute, and issue a second notifyDataClean for it. Duplicated work at best,
                // and if that second clean is ordered after the rows queued here, it deletes
                // them.
                updateLastSyncTime(tableName, Utils::getSecondsFromEpoch());

                // Same proof the combined marker waits for: the manager accepted the DataClean
                // and the rows are queued in the persistent sync queue.
                updateMetadataValue(tableMarkerKey(tableName), currentId);
            }
        }
    }

    if (!vdTablesResent.empty())
    {
        // Reset before sending, never after: synchronizeVDTables() reads this to choose the
        // option, and persistVDFirstSyncIfNeeded() re-arms it once the session succeeds.
        if (!updateMetadataValue(SYSCOLLECTOR_VD_FIRST_SYNC_COMPLETED_METADATA_KEY, 0))
        {
            // Send anyway. Alerts for pre-existing findings are noise; VD indices left cleared
            // with their rows still queued locally are missing data.
            m_logFunction(LOG_WARNING,
                          "Could not reset the VD first-sync marker; the vulnerability inventory "
                          "will be resent as an ordinary synchronization.");
        }

        if (syncModule(Mode::DELTA).success && !vdLaneFailed)
        {
            // Recorded here, not with the combined marker at the end: this lane is done for this
            // identity even if a plain table still is not, and the next cycle must not redo it.
            updateMetadataValue(SYSCOLLECTOR_VD_SYNCED_AGENT_ID_METADATA_KEY, currentId);

            for (const auto& tableName : vdTablesResent)
            {
                updateLastSyncTime(tableName, Utils::getSecondsFromEpoch());
            }
        }
        else
        {
            // A session that did not land, or a VD table that could not be cleared: the marker
            // stays unset, so the next cycle resends the whole VD lane as one VDFirst session.
            anyFailed = true;
        }
    }

    if (anyFailed)
    {
        // At least one table did not reach the manager, so the identity is not fully
        // synchronized yet and the next pass has to try again.
        return;
    }

    // currentId was read once, before the loop: if a second re-enrollment lands mid-pass, the
    // rows sent after it go out stamped with the newer id while this records the older one, so
    // the next cycle sees a mismatch and resends everything. One extra pass under rapid
    // re-enrollment churn, never a marker claiming more than was actually sent.
    //
    // Both markers move together, and only once every table proved the manager accepted its
    // DataClean, in this pass or in an earlier one under the same id. Gating on a plain sync
    // result instead would let an empty queue -- which reports success without opening a session
    // at all -- record a cycle that never landed.
    //
    // The per-table and VD markers only mean something while this transition is in progress.
    // Cleared first, so a later enrollment that reuses an id they hold cannot skip a table; if
    // any of them cannot be cleared, the identity is not recorded and the next cycle retries.
    bool resetFailed = false;

    for (const auto& [tableName, index] : INDEX_MAP)
    {
        int64_t tableSyncedId = 0;

        if ((!getMetadataValue(tableMarkerKey(tableName), tableSyncedId) || tableSyncedId != 0)
                && !updateMetadataValue(tableMarkerKey(tableName), 0))
        {
            resetFailed = true;
        }
    }

    if (resetFailed || !updateMetadataValue(SYSCOLLECTOR_VD_SYNCED_AGENT_ID_METADATA_KEY, 0))
    {
        m_logFunction(LOG_DEBUG, "Could not clear the inventory resync progress markers; the identity will be "
                      "recorded on the next sync cycle.");
        return;
    }

    updateMetadataValue(SYSCOLLECTOR_SYNCED_AGENT_ID_METADATA_KEY, currentId);
    updateMetadataValue(SYSCOLLECTOR_FIRST_SYNC_COMPLETED_METADATA_KEY, Utils::getSecondsFromEpoch());
}

void Syscollector::runRecoveryProcess()
{
    // A flush sending right now would have its session reset by the DataClean this may send; the
    // next cycle runs it instead. Claimed under the mutex the flush checks it with. Also stands back
    // from the start-up DataClean for disabled collectors, which holds the same slot: releasing it
    // from here would let a flush start beside that DataClean.
    std::optional<ScanGuard> recoveryGuard;

    {
        std::lock_guard<std::mutex> lock(m_pauseMutex);

        if (m_flushInProgress.load() || m_recoveryInProgress.load())
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, m_flushInProgress.load() ? "Syscollector recovery skipped: flush in progress"
                              : "Syscollector recovery skipped: DataClean in progress");
            }

            return;
        }

        recoveryGuard.emplace(m_recoveryInProgress, m_pauseCv);
    }

    // #38601: identity before integrity. If this agent's id changed, the manager holds nothing
    // under it, and the per-table checksum loop below would only rediscover that one table at a
    // time, an integrity_interval apart each. Safe to drive the resync from here rather than
    // from syncModule(): the wodle calls this after a successful sync, so resyncTableToManager()
    // reaching syncModule() internally cannot recurse.
    //
    // The VD lane re-arm goes first and follows the same rules: it also resends through
    // syncModule(), and holding the VD session back until it has run is what keeps that session
    // complete. An identity resync in the same pass then either finds the lane released and sends
    // its own first-scan session, or has its VD rows held with the rest until the re-arm sends them.
    rearmVDLaneIfPending();
    checkAgentIdentity();

    const auto retryNote = "it will be retried in the next integrity_interval (" +
                           formatIntegrityInterval(m_integrityIntervalValue) + ")";
    std::vector<std::string> notChecked;

    for (const auto& [tableName, index] : INDEX_MAP)
    {
        if (!isCollectorEnabledForTable(tableName)) continue;

        // A stop leaves every remaining table unstamped, so it is checked after the restart
        // instead of being counted as checked without one.
        if (m_stopping.load())
        {
            break;
        }

        if (recoveryIntervalHasEllapsed(tableName, m_integrityIntervalValue))
        {
            m_logFunction(LOG_DEBUG, "Starting integrity validation process for " + tableName);

            const auto check = checkIfFullSyncRequired(tableName);

            // m_stopping too: quiesce() raises it before it stops the protocol, so a check that
            // failed in between does not carry the stopped flag.
            if (check.status == IntegrityCheckStatus::NOT_CHECKED && (check.stopped || m_stopping.load()))
            {
                m_logFunction(LOG_INFO, "Integrity check for " + index + " interrupted: module is stopping" +
                              (check.mismatchUnconfirmed ? "; a checksum mismatch reported by the manager was not confirmed" : "") +
                              ". It will be checked again after the restart.");
                break;
            }

            if (check.status == IntegrityCheckStatus::NOT_CHECKED)
            {
                // Sync-protocol reasons are full sentences; drop the trailing period inside the parentheses.
                notChecked.push_back(index + " (" + Utils::rightTrim(check.failureReason, ".") +
                                     (check.mismatchUnconfirmed ? ", after a checksum mismatch reported by the manager" : "") +
                                     ")");
            }
            else if (check.status == IntegrityCheckStatus::MISMATCH)
            {
                m_logFunction(LOG_INFO, "Checksum mismatch confirmed for " + index +
                              "; starting recovery (index cleanup and full resend).");

                // A failure here is reported by resyncTableToManager() itself. Like any other
                // failure of this pass, the table still counts as checked, so it is not retried
                // until the next integrity_interval -- unless a stop cut it short: the mismatch is
                // confirmed, so the table is left unstamped and checked again after the restart.
                if (!resyncTableToManager(tableName, index, true, retryNote) && m_stopping.load())
                {
                    break;
                }
            }

            // Stamped whatever the outcome: a failed check or recovery is re-evaluated in the
            // next integrity_interval, never in the next sync cycle.
            updateLastSyncTime(tableName, Utils::getSecondsFromEpoch());
        }
    }

    if (!notChecked.empty())
    {
        std::string tables;

        for (const auto& entry : notChecked)
        {
            tables += (tables.empty() ? "" : ", ") + entry;
        }

        m_logFunction(LOG_WARNING, "Integrity check could not be performed for " + std::to_string(notChecked.size()) +
                      " table(s): " + tables + "; they will be checked again in the next integrity_interval (" +
                      formatIntegrityInterval(m_integrityIntervalValue) + ").");
    }
}

bool Syscollector::validateSchemaAndLog(const std::string& data, const std::string& index, const std::string& context) const
{
    auto& validatorFactory = SchemaValidator::SchemaValidatorFactory::getInstance();

    if (!validatorFactory.isInitialized())
    {
        return true;
    }

    auto validator = validatorFactory.getValidator(index);

    if (!validator)
    {
        // No validator for this index: be restrictive and discard the message
        // instead of queuing it unvalidated, since we cannot guarantee it matches
        // the schema the indexer expects.
        if (m_logFunction)
        {
            m_logFunction(LOG_WARNING, "No schema validator found for index: " + index + ". Discarding message.");
        }

        return false;
    }

    auto validationResult = validator->validate(data);

    if (validationResult.isValid)
    {
        return true;
    }

    // Validation failed - log errors
    std::string errorMsg = "Schema validation failed for Syscollector message (" + context + ", index: " + index + "). Errors: ";

    for (const auto& error : validationResult.errors)
    {
        errorMsg += "  - " + error;
    }

    if (m_logFunction)
    {
        m_logFunction(LOG_ERROR, errorMsg);
        m_logFunction(LOG_ERROR, "Raw event that failed validation: " + data);
    }

    return false;
}

void Syscollector::deleteFailedItemsFromDB(const std::vector<std::pair<std::string, nlohmann::json>>& failedItems) const
{
    if (failedItems.empty() || !m_spDBSync)
    {
        return;
    }

    try
    {
        // Create a transaction scope - BEGIN TRANSACTION will be executed
        DBSyncTxn deleteTxn(m_spDBSync->handle(),
                            nlohmann::json::array(),  // Empty table list
                            0,
                            1,
        [](ReturnTypeCallback, const nlohmann::json&) {});

        // Execute all deletions within the transaction scope
        for (const auto& [tableName, data] : failedItems)
        {
            if (m_logFunction)
            {
                m_logFunction(LOG_DEBUG, "Deleting entry from table " + tableName + " due to validation failure");
            }

            try
            {
                auto deleteQuery = DeleteQuery::builder()
                                   .table(tableName)
                                   .data(data)
                                   .rowFilter("")
                                   .build();

                m_spDBSync->deleteRows(deleteQuery.query());
            }
            catch (const std::exception& e)
            {
                if (m_logFunction)
                {
                    m_logFunction(LOG_ERROR, "Failed to delete from DBSync: " + std::string(e.what()));
                }
            }
        }

        // Call getDeletedRows to finalize the transaction properly
        // This triggers the internal commit mechanism in DBSync
        deleteTxn.getDeletedRows([](ReturnTypeCallback, const nlohmann::json&) {});

        if (m_logFunction)
        {
            m_logFunction(LOG_DEBUG, "Deleted " + std::to_string(failedItems.size()) + " item(s) from DBSync due to validation failure");
        }
    }
    catch (const std::exception& e)
    {
        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Failed to create DBSync transaction for deletion: " + std::string(e.what()));
        }
    }
}

bool Syscollector::updateSyncFlagInDB(const std::vector<std::pair<std::string, nlohmann::json>>& itemsToUpdate, int syncValue) const
{
    if (itemsToUpdate.empty())
    {
        return true;
    }

    if (!m_spDBSync)
    {
        return false;
    }

    bool success = true;

    try
    {
        // Strategy: Delete rows, then re-insert with new sync value
        // This is the only way to update fields not part of checksum using DBSync API

        // Step 1: Delete all rows in a transaction
        {
            const auto txnCallback = [&success](ReturnTypeCallback type, const nlohmann::json&)
            {
                if (type == DB_ERROR) success = false;
            };
            DBSyncTxn deleteTxn{m_spDBSync->handle(), nlohmann::json::array(), 0, 1, txnCallback};

            for (const auto& [tableName, data] : itemsToUpdate)
            {
                try
                {
                    auto deleteQuery = DeleteQuery::builder()
                                       .table(tableName)
                                       .data(data)
                                       .rowFilter("")
                                       .build();

                    m_spDBSync->deleteRows(deleteQuery.query());
                }
                catch (const std::exception& e)
                {
                    success = false;

                    if (m_logFunction)
                    {
                        m_logFunction(LOG_ERROR, "Failed to delete row: " + std::string(e.what()));
                    }
                }
            }

            deleteTxn.getDeletedRows(txnCallback);
        }

        // Step 2: Re-insert rows with new sync value in a transaction to force commit
        {
            const auto txnCallback = [&success](ReturnTypeCallback type, const nlohmann::json&)
            {
                if (type == DB_ERROR) success = false;
            };
            DBSyncTxn insertTxn{m_spDBSync->handle(), nlohmann::json::array(), 0, 1, txnCallback};

            for (const auto& [tableName, data] : itemsToUpdate)
            {
                try
                {
                    nlohmann::json updatedData = data;
                    updatedData["sync"] = syncValue;

                    nlohmann::json insertInput;
                    insertInput["table"] = tableName;
                    insertInput["data"] = nlohmann::json::array({updatedData});

                    m_spDBSync->insertData(insertInput);
                }
                catch (const std::exception& e)
                {
                    success = false;

                    if (m_logFunction)
                    {
                        m_logFunction(LOG_ERROR, "Failed to insert row for table " + tableName + ": " + std::string(e.what()));
                    }
                }
            }

            // Force commit of inserts
            insertTxn.getDeletedRows(txnCallback);
        }

        if (success && m_logFunction)
        {
            m_logFunction(LOG_DEBUG_VERBOSE, "Updated sync=" + std::to_string(syncValue) +
                          " for " + std::to_string(itemsToUpdate.size()) + " item(s) in DBSync");
        }
    }
    catch (const std::exception& e)
    {
        success = false;

        if (m_logFunction)
        {
            m_logFunction(LOG_ERROR, "Failed to update sync flag: " + std::string(e.what()));
        }
    }

    return success;
}

std::string Syscollector::getFirstPrimaryKeyField(const std::string& tableName) const
{
    // Map table names to their simplified ordering fields
    // Most use first PK field only, but some (like packages) use multiple for stability
    static const std::map<std::string, const char*> tableOrderByFields =
    {
        {OS_TABLE, OS_ORDER_BY},
        {HW_TABLE, HW_ORDER_BY},
        {HOTFIXES_TABLE, HOTFIXES_ORDER_BY},
        {PACKAGES_TABLE, PACKAGES_ORDER_BY},  // "name, type" for better ordering
        {PROCESSES_TABLE, PROCESSES_ORDER_BY},
        {PORTS_TABLE, PORTS_ORDER_BY},
        {NET_IFACE_TABLE, NET_IFACE_ORDER_BY},
        {NET_PROTOCOL_TABLE, NET_PROTOCOL_ORDER_BY},
        {NET_ADDRESS_TABLE, NET_ADDRESS_ORDER_BY},
        {USERS_TABLE, USERS_ORDER_BY},
        {GROUPS_TABLE, GROUPS_ORDER_BY},
        {SERVICES_TABLE, SERVICES_ORDER_BY},
        {BROWSER_EXTENSIONS_TABLE, BROWSER_EXTENSIONS_ORDER_BY}
    };

    auto it = tableOrderByFields.find(tableName);
    return (it != tableOrderByFields.end()) ? it->second : "";
}

std::string Syscollector::buildOrderByClause(const std::string& fields, bool ascending) const
{
    if (fields.empty())
    {
        return "";
    }

    // Parse fields (e.g., "name, type" -> ["name", "type"])
    std::vector<std::string> fieldList;
    size_t start = 0;
    size_t end = fields.find(',');

    while (end != std::string::npos)
    {
        std::string field = fields.substr(start, end - start);
        // Trim spaces
        field.erase(0, field.find_first_not_of(" "));
        field.erase(field.find_last_not_of(" ") + 1);

        if (!field.empty())
        {
            fieldList.push_back(std::move(field));
        }

        start = end + 1;
        end = fields.find(',', start);
    }

    // Add last field
    std::string lastField = fields.substr(start);
    lastField.erase(0, lastField.find_first_not_of(" "));
    lastField.erase(lastField.find_last_not_of(" ") + 1);

    if (!lastField.empty())
    {
        fieldList.push_back(std::move(lastField));
    }

    // Build ORDER BY with COLLATE NOCASE for case-insensitive ordering
    std::string orderBy;
    const std::string sortOrder = ascending ? " ASC" : " DESC";

    for (size_t i = 0; i < fieldList.size(); ++i)
    {
        if (i > 0)
        {
            orderBy += ", ";
        }

        orderBy += fieldList[i] + " COLLATE NOCASE" + sortOrder;
    }

    return orderBy;
}
