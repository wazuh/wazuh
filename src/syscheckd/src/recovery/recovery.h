/*
 * Wazuh Syscheck
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

// Define EXPORTED for any platform
#ifdef _WIN32
#ifdef WIN_EXPORT
#define EXPORTED __declspec(dllexport)
#else
// We avoid the definition __declspec(dllimport) as a workaround for the MinGW bug
// for delayed loaded DLLs in 32bits (https://www.sourceware.org/bugzilla/show_bug.cgi?id=14339)
#define EXPORTED
#endif
#elif __GNUC__ >= 4
#define EXPORTED __attribute__((visibility("default")))
#else
#define EXPORTED
#endif

#ifdef __cplusplus
#include "agent_sync_protocol.hpp"
#include <string>

extern "C"
{
#else
#include "agent_sync_protocol_c_interface_types.h"
#endif

#include <stdbool.h>
#include <stdint.h>
#include <cJSON.h>
#include "logging_helper.h"
#include "list_op.h"

#ifdef __cplusplus
// Callback type for testing synchronizeModule: allows mocking sync behavior
typedef bool (*SynchronizeModuleCallback)(void);
#else
typedef bool (*SynchronizeModuleCallback)(void);
#endif

/**
 * @brief Re-sends one reported container file row during a recovery resync.
 *
 * @param row The file_entry row, as read from the database (container_id non-empty).
 * @return 1 when the row was queued, 0 when it was skipped (not covered by the container
 *         configuration, or its container is withheld), -1 on error.
 */
typedef int (*fim_recovery_container_row_handler_t)(const cJSON* row);

/**
 * @brief Registers how recovery re-sends container file rows.
 *
 * A container row is identified, shaped and admitted by the container FIM layer, which recovery
 * cannot link against directly. Until a handler is registered -- container file monitoring is
 * off -- container rows are skipped as orphans: nothing is configured to monitor them.
 *
 * @param handler The handler, or NULL to clear it.
 */
EXPORTED void fim_recovery_set_container_row_handler(fim_recovery_container_row_handler_t handler);

/**
 * @brief Takes, or releases, the lock serialising container FIM state.
 */
typedef void (*fim_recovery_container_lock_t)(void);

/**
 * @brief Registers how recovery excludes the container FIM layer while it touches a container row.
 *
 * Recovery runs on the sync thread, under FIM's scan and realtime mutexes. The container layer
 * takes neither: its walks and reconciles run on the drain's own threads under a lock of their
 * own, so without this the two write the same container's rows at the same time -- and a
 * single-row write landing inside one of those walks' open scoped transactions is how 502 of 504
 * rows went missing on a real node.
 *
 * A pair rather than one call around the whole resync: the lock is taken per row, so a walk
 * waits for the row in flight instead of for the entire table.
 *
 * @param lock   Taken before a container row is handled, or NULL to clear.
 * @param unlock Released after. Both or neither; passing one alone clears both.
 */
EXPORTED void fim_recovery_set_container_locking(fim_recovery_container_lock_t lock,
                                                 fim_recovery_container_lock_t unlock);

/**
 * @brief Clears a table's index on the manager and queues the table's full contents to resend it
 * @param table_name The table to resync
 * @param handle Sync Protocol handle
 * @param directories_list The OSList of directory_t objects to use for configuration lookup (must not be NULL)
 * @param retry_note Appended to the message logged when the resync cannot be carried out, saying when the
 *        caller will try again.
 * @return false when the table could not be resynced at all (version bump failed, rows could not be read,
 *         unknown table, or the manager refused the DataClean). true once the manager has accepted the
 *         DataClean and the rows are queued. Nothing is sent here: the caller sends them with
 *         fim_recovery_sync_recovered_tables() once it has released the scan and realtime mutexes.
 */
EXPORTED bool fim_recovery_persist_table_and_resync(char* table_name, AgentSyncProtocolHandle* handle, const OSList* directories_list,
                                                    const char* retry_note);

/**
 * @brief Pseudo-key in table_metadata holding the agent id this module's data was last
 *        synchronized under. Absent means "never recorded" and is adopted without resyncing,
 *        which is what keeps an in-place upgrade of an existing fleet from resyncing at once.
 */
#define FIM_SYNCED_AGENT_ID_METADATA_KEY "synced_agent_id"

/**
 * @brief Prefix of the per-table pseudo-key, followed by the table name, holding the agent id
 *        that table was last resent under, so a resync cut short resumes with the pending tables.
 */
#define FIM_TABLE_SYNCED_AGENT_ID_METADATA_PREFIX "synced_agent_id:"

/**
 * @brief Resends every monitored entry when this agent's id has changed since the last sync.
 *
 * An agent deleted on the manager re-enrolls under a new id while its local database, and the
 * first-sync marker in it, survive untouched -- so every later cycle sends a delta against a
 * baseline the manager no longer has for this identity. Comparing the id each cycle repairs
 * that on the next cycle instead of waiting for integrity_interval to notice it through a
 * checksum mismatch.
 *
 * The id comes from the shared-memory metadata provider: the same value, through the same
 * call, that stamps the outgoing session, so a resync can never be sent under an id different
 * from the one it was compared against.
 *
 * A DataClean refused because the manager (or the local sync intake) is not ready is logged at INFO
 * for up to SYNC_MANAGER_NOT_READY_TOLERANCE passes in a row, like the periodic sync, and at WARNING
 * after that; a pass counts once however many tables it clears. The count belongs to the id being
 * resent to, and only a pass in which every DataClean was accepted ends it: a stop or any other
 * failure leaves it as it is.
 *
 * @param handle Sync Protocol handle
 * @param table_names Tables to resend
 * @param table_count Number of entries in table_names
 * @param directories_list The OSList of directory_t objects to use for configuration lookup
 * @param recovered Optional, table_count entries: set to true for each table whose rows were queued for
 *        resending, so the caller can send them once it releases the scan mutexes. Left untouched otherwise.
 * @return true when the id had changed and every table was resent, so the caller should record
 *         the first-sync marker as current. false when there was nothing to do (unknown id,
 *         nothing recorded yet, or the id is unchanged) or when a table failed to resync, in
 *         which case the identity marker is not recorded and the next cycle tries again with
 *         the tables not yet resent under this id.
 */
EXPORTED bool fim_resync_on_agent_id_change(AgentSyncProtocolHandle* handle, char** table_names, int table_count,
                                            const OSList* directories_list, bool* recovered);

/**
 * @brief Checks if a full sync is required by calculating the checksum-of-checksums for a table and comparing it with the manager's
 * @param table_name The table to check
 * @param handle Sync Protocol handle
 * @returns INTEGRITY_CHECK_MISMATCH if a full sync is required, INTEGRITY_CHECK_VALID if a delta sync is
 *          sufficient, INTEGRITY_CHECK_NOT_CHECKED (with the reason) if the check did not complete.
 */
EXPORTED IntegrityCheckResult_t fim_recovery_check_if_full_sync_required(char* table_name, AgentSyncProtocolHandle* handle);

/**
 * @brief Runs the integrity check of every table whose integrity_interval has elapsed, and the
 *        recovery of each one that mismatches.
 *
 * Any failure -- a check that could not run, or a recovery that could not start -- still counts the
 * table as checked, so it is re-evaluated in the next integrity_interval; the tables left unchecked
 * are reported in a single warning. A shutdown ends the pass and leaves the table being worked on,
 * and every one after it, unchecked, so they are checked after the restart.
 *
 * @param handle Sync Protocol handle
 * @param table_names Tables to check
 * @param table_count Number of entries in table_names
 * @param directories_list The OSList of directory_t objects to use for configuration lookup
 * @param integrity_interval Seconds between integrity checks of a table
 * @param recovered Optional, table_count entries: set to true for each table whose rows were queued for
 *        resending, so the caller can send them once it releases the scan mutexes. Left untouched otherwise.
 */
EXPORTED void fim_recovery_run_integrity_checks(AgentSyncProtocolHandle* handle, char** table_names, int table_count,
                                                const OSList* directories_list, int64_t integrity_interval,
                                                bool* recovered);

/**
 * @brief Sends the rows the recoveries of this cycle queued, and reports each recovered index.
 *
 * Called after the scan and realtime mutexes are released: sending needs neither of them, and
 * holding them across the manager round trips would keep the realtime thread from reading its
 * events. One regular synchronization cycle covers every recovered table, since they share the
 * queue. When that cycle stops at its block limit, the index is reported as completed with
 * entries still queued for the next synchronization. Does nothing when no table was recovered,
 * and sends nothing once a shutdown is in progress.
 *
 * @param handle Sync Protocol handle
 * @param table_names Tables of this cycle
 * @param table_count Number of entries in table_names and recovered
 * @param recovered Which tables had their rows queued for resending
 */
EXPORTED void fim_recovery_sync_recovered_tables(AgentSyncProtocolHandle* handle, char** table_names, int table_count,
                                                 const bool* recovered);

/**
 * @brief Checks if integrity_interval has elapsed for a table
 * @param table_name The table to check
 * @param integrity_interval Value to check
 * @returns true if interval has elapsed, false otherwise
 */
EXPORTED bool fim_recovery_integrity_interval_has_elapsed(char* table_name, int64_t integrity_interval);

/**
 * @brief Build stateful event for a file from cJSON object
 * @param path File path
 * @param file_data cJSON object containing file attributes
 * @param sha1_hash SHA1 hash of the file
 * @param document_version Version number of the document
 * @param directories_list The OSList of directory_t objects to use for configuration lookup (must not be NULL)
 * @return Stateful event as a cJSON object (must be freed by caller), NULL on error
 */
EXPORTED cJSON* buildFileStatefulEvent(const char* path, cJSON* file_data, const char* sha1_hash, uint64_t document_version, const OSList* directories_list);

#ifdef WIN32
/**
 * @brief Build stateful event for a registry key from cJSON object
 * @param path Registry key path
 * @param key_data cJSON object containing registry key attributes
 * @param sha1_hash SHA1 hash of the key
 * @param document_version Version number of the document
 * @param arch Architecture (ARCH_32BIT or ARCH_64BIT)
 * @return Stateful event as a cJSON object (must be freed by caller), NULL on error
 */
EXPORTED cJSON* buildRegistryKeyStatefulEvent(const char* path, cJSON* key_data, const char* sha1_hash, uint64_t document_version, int arch);

/**
 * @brief Build stateful event for a registry value from cJSON object
 * @param path Registry value path
 * @param value Value name
 * @param value_data cJSON object containing registry value attributes
 * @param sha1_hash SHA1 hash of the value
 * @param document_version Version number of the document
 * @param arch Architecture (ARCH_32BIT or ARCH_64BIT)
 * @return Stateful event as a cJSON object (must be freed by caller), NULL on error
 */
EXPORTED cJSON* buildRegistryValueStatefulEvent(const char* path, char* value, cJSON* value_data, const char* sha1_hash, uint64_t document_version, int arch);
#endif // WIN32

#ifdef __cplusplus
}
#endif // _cplusplus
