#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <inttypes.h>
#include <cJSON.h>

#include "debug_op.h"
#include "shared.h"
#include "recovery.h"
#include "syscheck-config.h"
#include "time_op.h"
#include "db.h"
#include "agent_sync_protocol_c_interface.h"
#include "sha1_op.h"
#include "file.h"
#include "schemaValidator_c.h"
#ifdef WIN32
#include "utf8_winapi_wrapper.h"
#include "registry.h"
#endif

/**
 * @brief Returns the sync index a FIM table is stored in, or NULL when the table has none.
 */
static const char* fim_recovery_table_index(const char* table_name) {
    if (strcmp(table_name, FIMDB_FILE_TABLE_NAME) == 0) {
        return FIM_FILES_SYNC_INDEX;
    }
#ifdef WIN32
    if (strcmp(table_name, FIMDB_REGISTRY_KEY_TABLENAME) == 0) {
        return FIM_REGISTRY_KEYS_SYNC_INDEX;
    }
    if (strcmp(table_name, FIMDB_REGISTRY_VALUE_TABLENAME) == 0) {
        return FIM_REGISTRY_VALUES_SYNC_INDEX;
    }
#endif
    return NULL;
}

/**
 * @brief Build stateful event for a file from cJSON object
 * @param path File path
 * @param file_data cJSON object containing file attributes
 * @param sha1_hash SHA1 hash of the file
 * @param document_version Version number of the document
 * @return Stateful event as a cJSON object (must be freed by caller), NULL on error
 */
cJSON* buildFileStatefulEvent(const char* path, cJSON* file_data, const char* sha1_hash, uint64_t document_version, const OSList *directories_list) {
    if (!path || !file_data || !sha1_hash || !directories_list) {
        merror("Invalid parameters to buildFileStatefulEvent");
        return NULL;
    }

    // Patch the inode from int to string, like fim_db_file_update does in file.cpp
    cJSON* inode_item = cJSON_GetObjectItem(file_data, "inode");
    if (inode_item && cJSON_IsNumber(inode_item)) {
        char buf[32];
        snprintf(buf, sizeof(buf), "%lu", (unsigned long)cJSON_GetNumberValue(inode_item));

        if (inode_item->valuestring) {
            free(inode_item->valuestring);
        }
        inode_item->type = cJSON_String;
        inode_item->valuestring = strdup(buf);
    }
    // Call the actual builder
    cJSON* result = build_stateful_event_file(path, sha1_hash, document_version, file_data, NULL, directories_list);

    return result;
}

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
cJSON* buildRegistryKeyStatefulEvent(const char* path, cJSON* key_data, const char* sha1_hash, uint64_t document_version, int arch) {
    return build_stateful_event_registry_key(path, sha1_hash, document_version, arch, key_data, NULL);
}

/**
 * @brief Build stateful event for a registry value from cJSON object
 * @param path Registry value path
 * @param value_data cJSON object containing registry value attributes
 * @param sha1_hash SHA1 hash of the value
 * @param document_version Version number of the document
 * @param arch Architecture (ARCH_32BIT or ARCH_64BIT)
 * @return Stateful event as a cJSON object (must be freed by caller), NULL on error
 */
cJSON* buildRegistryValueStatefulEvent(const char* path, char* value, cJSON* value_data, const char* sha1_hash, uint64_t document_version, int arch) {
    return build_stateful_event_registry_value(path, value, sha1_hash, document_version, arch, value_data, NULL);
}
#endif // WIN32

static fim_recovery_container_row_handler_t container_row_handler = NULL;

void fim_recovery_set_container_row_handler(fim_recovery_container_row_handler_t handler) {
    container_row_handler = handler;
}

static fim_recovery_container_lock_t container_lock = NULL;
static fim_recovery_container_lock_t container_unlock = NULL;

void fim_recovery_set_container_locking(fim_recovery_container_lock_t lock,
                                        fim_recovery_container_lock_t unlock) {
    /* Both or neither. Half a pair is worse than none: taking a lock nothing
     * releases stops the container layer for good. */
    if (lock == NULL || unlock == NULL) {
        container_lock = NULL;
        container_unlock = NULL;
        return;
    }

    container_lock = lock;
    container_unlock = unlock;
}

/**
 * @brief Outcome of resyncing one table, as fim_recovery_resync_table() reports it.
 */
typedef enum {
    FIM_RECOVERY_RESYNC_DONE,             ///< The manager accepted the DataClean and the rows are queued.
    FIM_RECOVERY_RESYNC_FAILED,           ///< Any other failure; already logged.
    FIM_RECOVERY_RESYNC_MANAGER_NOT_READY,///< The DataClean failed because the manager, or the local sync
                                          ///< intake, was not ready; already logged.
    FIM_RECOVERY_RESYNC_STOPPED,          ///< The DataClean was cut short by a stop; already logged.
} fim_recovery_resync_outcome_t;

/**
 * @brief Length of a sync-protocol failure reason without its trailing period. The reasons are full
 *        sentences, and the messages here put them inside parentheses.
 */
static int fim_recovery_reason_len(const char* reason) {
    int len = (int)strlen(reason);
    if (len > 0 && reason[len - 1] == '.') {
        len--;
    }
    return len;
}

/**
 * @brief fim_recovery_persist_table_and_resync(), reporting why the table could not be resynced.
 * @param not_ready_passes NULL to log a DataClean refused by a manager that is not ready as a WARNING
 *        right away. Otherwise, how many earlier passes of the caller in a row already failed for that
 *        reason: up to SYNC_MANAGER_NOT_READY_TOLERANCE passes, counting this one, it is logged as INFO.
 */
static fim_recovery_resync_outcome_t fim_recovery_resync_table(char* table_name, AgentSyncProtocolHandle* handle,
                                                               const OSList *directories_list, const char* retry_note,
                                                               const unsigned int* not_ready_passes) {
    int increase_result = fim_db_increase_each_entry_version(table_name);
    if (increase_result == -1) {
        merror("Failed to increase version for each entry in %s; %s", table_name, retry_note);
        return FIM_RECOVERY_RESYNC_FAILED;
    }
    // sync=1 is the authoritative set of documents currently reported to the manager.
    // Container FIM writes this flag after a successful report, so recovery restores
    // admitted container rows while leaving rows withheld by the reporting limit out.
    cJSON* items = fim_db_get_every_element(table_name, "WHERE sync=1");
    if (!items) {
        merror("Failed to retrieve elements from table: %s; %s", table_name, retry_note);
        return FIM_RECOVERY_RESYNC_FAILED;
    }

    int item_count = cJSON_GetArraySize(items);

    // The sync index only depends on the table, not on any individual item.
    const char* recovery_index = fim_recovery_table_index(table_name);
    if (!recovery_index) {
        merror("Invalid table name: %s; %s", table_name, retry_note);
        cJSON_Delete(items);
        return FIM_RECOVERY_RESYNC_FAILED;
    }

    // Clear the manager's index for this table before resending: recovery is now a
    // DataClean followed by a DELTA sync of the fresh snapshot, never Mode::FULL (which
    // used to make the manager unconditionally deleteByQuery over a byte-capped/truncated
    // payload and could permanently drop whatever didn't fit in that one session).
    const char* clean_indices[] = { recovery_index };
    SyncModuleResult_t clean_result = asp_notify_data_clean_result(handle, clean_indices, 1);
    if (!clean_result.success) {
        cJSON_Delete(items);

        if (clean_result.stopped || fim_shutdown_process_on()) {
            minfo("Recovery of index '%s' interrupted: module is stopping.", recovery_index);
            return FIM_RECOVERY_RESYNC_STOPPED;
        }

        const int reason_len = fim_recovery_reason_len(clean_result.failure_reason);
        const char* reason_open = reason_len > 0 ? " (" : "";
        const char* reason_close = reason_len > 0 ? ")" : "";

        // A manager that is not ready (busy, restarting, no indexer yet) or a local sync intake that is
        // not up yet: what the periodic FIM sync tolerates for a few cycles before warning about it,
        // since it mostly clears on its own.
        const bool not_ready = clean_result.manager_not_ready || clean_result.local_transport_unavailable;
        const unsigned int passes = not_ready_passes ? *not_ready_passes + 1 : 0;

        if (not_ready && not_ready_passes && passes <= SYNC_MANAGER_NOT_READY_TOLERANCE) {
            minfo("Clearing index '%s' before recovery resync for table %s deferred%s%.*s%s; %s", recovery_index,
                  table_name, reason_open, reason_len, clean_result.failure_reason, reason_close, retry_note);
        } else if (not_ready && not_ready_passes) {
            mwarn("Failed to clear index '%s' before recovery resync for table %s in %u sync cycles in a row%s%.*s%s; "
                  "%s", recovery_index, table_name, passes, reason_open, reason_len, clean_result.failure_reason,
                  reason_close, retry_note);
        } else {
            // Warning, not error, like Syscollector's recovery resync: an agent reload landing
            // mid-pass makes this fail too, and the caller tries again later.
            mwarn("Failed to clear index '%s' before recovery resync for table %s%s%.*s%s; %s", recovery_index,
                  table_name, reason_open, reason_len, clean_result.failure_reason, reason_close, retry_note);
        }

        return not_ready ? FIM_RECOVERY_RESYNC_MANAGER_NOT_READY : FIM_RECOVERY_RESYNC_FAILED;
    }

    // Process each item
    for (int i = 0; i < item_count; i++) {
        cJSON* item = cJSON_GetArrayItem(items, i);

        // Create a working copy to avoid any corruption of the items array
        cJSON* item_copy = cJSON_Duplicate(item, 1);
        if (!item_copy) {
            merror("Failed to duplicate item at index %d", i);
            continue;
        }

        // Extract common fields from the copy
        cJSON* path_obj = cJSON_GetObjectItem(item_copy, "path");
        cJSON* checksum_obj = cJSON_GetObjectItem(item_copy, "checksum");
        cJSON* version_obj = cJSON_GetObjectItem(item_copy, "version");

        const char* path = cJSON_GetStringValue(path_obj);
        const char* checksum = cJSON_GetStringValue(checksum_obj);

        if (!path || !checksum || !version_obj) {
            merror("Missing required fields in item at index %d", i);
            cJSON_Delete(item_copy);
            continue;
        }

        uint64_t document_version = (uint64_t)cJSON_GetNumberValue(version_obj);

        // Calculate ID based on table type
        char* id_str = NULL;
        const char* index = recovery_index;

#ifdef WIN32
        int arch = 0;
        char* value = NULL;
#endif
        if (strcmp(table_name, FIMDB_FILE_TABLE_NAME) == 0) {
            // A container row is not a host row with a prefix. The host directory list does
            // not cover it, so the orphan guard below dropped every one of them, and the host
            // builder lacks its container block and its unhashed container_id:path id. Hand it
            // to the layer that sent it in the first place.
            const char* container_id = cJSON_GetStringValue(cJSON_GetObjectItem(item_copy, "container_id"));
            if (container_id && *container_id) {
                int queued = 0;

                /* Around BOTH writes below, for the whole of this row. The handler
                 * charges the container's document budget and hands the document to
                 * the manager, and the demote after it updates file_entry; the
                 * container layer does the same things from its own threads, under
                 * this same lock, and holds it across walks that keep a scoped
                 * transaction open. Taking it per row rather than per table lets
                 * such a walk wait for one row instead of for the whole resync. */
                if (container_lock) {
                    container_lock();
                }

                if (!container_row_handler) {
                    mdebug2("Skipping recovery of container file (container monitoring is off): %s:%s",
                            container_id, path);
                } else {
                    queued = container_row_handler(item_copy);
                    if (queued < 0) {
                        merror("Failed to recover container file %s:%s", container_id, path);
                    }
                }

                if (queued <= 0) {
                    // The DataClean above removed this row's document from the manager and
                    // nothing here put it back, so sync=1 is no longer true. It is also not
                    // harmless: the integrity checksum covers the sync=1 rows and is compared
                    // against a manager that no longer holds this one, so it mismatches, which
                    // orders a full resync, which reaches this same line and skips the row
                    // again -- every integrity_interval, for as long as the agent runs. Unlike
                    // an orphaned HOST path, nothing else ever clears it: handle_orphaned_delete
                    // runs on the scheduled scan, and with container monitoring off there is no
                    // container scan to run it.
                    //
                    // Demoting also leaves the row where the ordinary promotion pass can report
                    // it again if container monitoring comes back.
                    pending_sync_item_t demoted = {.json = item_copy, .sync_value = 0};

                    if (fim_db_set_sync_flag(table_name, &demoted, 0) != 0) {
                        mdebug1("Could not clear the reporting flag of container file %s:%s; the next "
                                "integrity check will order another resync.",
                                container_id, path);
                    }
                }

                if (container_unlock) {
                    container_unlock();
                }

                cJSON_Delete(item_copy);
                continue;
            }
            id_str = strdup(path);
        }
#ifdef WIN32
        else if (strcmp(table_name, FIMDB_REGISTRY_KEY_TABLENAME) == 0) {
            cJSON* arch_obj = cJSON_GetObjectItem(item_copy, "architecture");
            const char* arch_str = cJSON_GetStringValue(arch_obj);
            arch = (strcmp(arch_str, "[x32]") == 0) ? ARCH_32BIT : ARCH_64BIT;

            // Build id as "arch:path"
            size_t id_len = snprintf(NULL, 0, "%d:%s", arch, path) + 1;
            os_calloc(id_len, sizeof(char), id_str);
            snprintf(id_str, id_len, "%d:%s", arch, path);
        }
        else if (strcmp(table_name, FIMDB_REGISTRY_VALUE_TABLENAME) == 0) {
            cJSON* arch_obj = cJSON_GetObjectItem(item_copy, "architecture");
            cJSON* value_obj = cJSON_GetObjectItem(item_copy, "value");
            const char* arch_str = cJSON_GetStringValue(arch_obj);
            value = cJSON_GetStringValue(value_obj);
            arch = (strcmp(arch_str, "[x32]") == 0) ? ARCH_32BIT : ARCH_64BIT;

            // Build id as "path:arch:value"
            size_t id_len = snprintf(NULL, 0, "%s:%d:%s", path, arch, value) + 1;
            os_calloc(id_len, sizeof(char), id_str);
            snprintf(id_str, id_len, "%s:%d:%s", path, arch, value);
        }
#endif // WIN32
        else {
            merror("Invalid table name: %s", table_name);
            cJSON_Delete(item_copy);
            cJSON_Delete(items);
            return FIM_RECOVERY_RESYNC_FAILED;
        }

        // Calculate SHA1 hash of id
        os_sha1 hashed_id;
        OS_SHA1_Str(id_str, -1, hashed_id);

        // Build stateful event using the copy
        cJSON* stateful_event = NULL;

        if (strcmp(table_name, FIMDB_FILE_TABLE_NAME) == 0) {
            // Skip rows whose path is no longer covered by the current FIM configuration
            // (e.g. a group with a realtime rule was removed since the row was synced).
            // The scheduled scan emits the real DELETE for these rows via handle_orphaned_delete.
            if (fim_configuration_directory(path, false, directories_list) == NULL) {
                mdebug2("Skipping recovery of orphaned path (no active configuration): %s", path);
                cJSON_Delete(item_copy);
                os_free(id_str);
                continue;
            }
            stateful_event = buildFileStatefulEvent(path, item_copy, checksum, document_version, directories_list);
        }
#ifdef WIN32
        else if (strcmp(table_name, FIMDB_REGISTRY_KEY_TABLENAME) == 0 ||
                 strcmp(table_name, FIMDB_REGISTRY_VALUE_TABLENAME) == 0) {
            // Same reasoning as the file_entry branch above, resolved against syscheck.registry:
            // a shared-config push can replace the <syscheck> registry entries, leaving rows whose
            // path no longer matches any configured entry for this architecture.
            if (fim_registry_configuration(path, arch) == NULL) {
                mdebug2("Skipping recovery of orphaned path (no active configuration): %s", path);
                cJSON_Delete(item_copy);
                os_free(id_str);
                continue;
            }

            if (strcmp(table_name, FIMDB_REGISTRY_KEY_TABLENAME) == 0) {
                stateful_event = buildRegistryKeyStatefulEvent(path, item_copy, checksum, document_version, arch);
            } else {
                stateful_event = buildRegistryValueStatefulEvent(path, value, item_copy, checksum, document_version, arch);
            }
        }
#endif // WIN32
        if (stateful_event) {
            char* stateful_event_str = cJSON_PrintUnformatted(stateful_event);
            if (stateful_event_str) {
                // Validate stateful event before persisting for recovery
                bool validation_passed = true;
                if (schema_validator_is_initialized()) {
                    char* errorMessage = NULL;

                    if (!schema_validator_validate(index, stateful_event_str, &errorMessage)) {
                        // Validation failed - log but don't persist
                        if (errorMessage) {
                            merror("Schema validation failed for recovery event (table: %s, id: %s, index: %s). Errors: %s",
                                   table_name, id_str, index, errorMessage);
                            os_free(errorMessage);
                        }

                        merror("Raw recovery event that failed validation: %s", stateful_event_str);
                        mdebug1("Skipping persistence of invalid recovery event for %s", id_str);
                        validation_passed = false;
                    }
                }

                // Persist only if validation passed
                if (validation_passed) {
                    asp_persist_diff(handle, hashed_id, OPERATION_CREATE, index, stateful_event_str, document_version);
                }

                os_free(stateful_event_str);
            }
            cJSON_Delete(stateful_event);
        }

        // Clean up the working copy
        cJSON_Delete(item_copy);
        os_free(id_str);
    }

    mdebug1("Persisted %d recovery items", item_count);

    // Clean up items array
    cJSON_Delete(items);

    // No synchronization here: this runs with the scan and realtime mutexes held, and sending
    // needs neither of them. The caller sends the queued rows once it has released them, with
    // fim_recovery_sync_recovered_tables().
    //
    // True from here on: the manager accepted the DataClean above and every row is queued, so
    // a caller gating durable state on this is recording something the manager really saw.
    return FIM_RECOVERY_RESYNC_DONE;
}

bool fim_recovery_persist_table_and_resync(char* table_name, AgentSyncProtocolHandle* handle, const OSList *directories_list,
                                           const char* retry_note) {
    return fim_recovery_resync_table(table_name, handle, directories_list, retry_note, NULL) == FIM_RECOVERY_RESYNC_DONE;
}

/* Declared here rather than by including syscheck.h: that header pulls in audit_op.h and with it
 * the kernel's linux/audit.h, which is not on this translation unit's include path. */
bool fim_shutdown_process_on(void);

/* Builds the table_metadata key holding the agent id a table was last resent under. */
static void fim_table_synced_key(const char* table_name, char* key, size_t key_size) {
    snprintf(key, key_size, "%s%s", FIM_TABLE_SYNCED_AGENT_ID_METADATA_PREFIX, table_name);
}

/* Consecutive identity-resync passes in which a table's DataClean failed because the manager, or the
 * local sync intake, was not ready. The periodic sync's own streak cannot be used for this: the resync
 * only runs after a successful sync in the same cycle, which has just reset it. Only the FIM sync
 * thread runs the resync, so it needs no lock.
 *
 * The count belongs to the transition towards fim_resync_not_ready_id. A pass towards any other id
 * starts it over, so a streak left behind by an unfinished transition never makes the first failure of
 * a later one a WARNING. A cycle in which the published id briefly reads as the synchronized one again
 * (a provider that republished the previous id) leaves it alone, since the transition is not over. */
static unsigned int fim_resync_not_ready_passes = 0;
static long fim_resync_not_ready_id = 0;

bool fim_resync_on_agent_id_change(AgentSyncProtocolHandle* handle, char** table_names, int table_count,
                                   const OSList* directories_list, bool* recovered) {
    const long current_id = asp_get_agent_id();

    if (current_id == 0) {
        // Nothing published yet. "Unknown" -- an unavailable provider, or one still holding the
        // previous id, must never read as a new identity.
        return false;
    }

    int64_t synced_id = 0;

    if (!fim_db_try_get_last_sync_time(FIM_SYNCED_AGENT_ID_METADATA_KEY, &synced_id)) {
        // The read itself failed -- a busy database, not an answer. Adopting here would be the
        // worst outcome available: a single transient failure in the window right after a
        // re-enrollment would record the new id as already synchronized and suppress the resync
        // permanently. Treat it like an unknown id and try again next cycle.
        return false;
    }

    if (synced_id <= 0) {
        if (fim_shutdown_process_on()) {
            // "Absent" is not trustworthy here. FIMDB::executeQuery answers a read with a silent
            // no-op once the database is stopping or not yet initialized, and that reaches this
            // caller as a clean read of an empty row -- the one ambiguity this whole decision
            // procedure exists to avoid. FIMDB::updateItem is gated by the identical condition
            // today, so the adoption below would write nothing anyway, but that is two distant
            // guards happening to agree rather than a contract either of them states. Refuse
            // explicitly and let the next boot decide with a database that can answer.
            return false;
        }

        // Read cleanly, and nothing recorded: a clean install, or a database from before this
        // marker existed. Adopt it and resync nothing -- on a clean install the ordinary first
        // sync covers it, and on an upgraded agent the manager's copy is the one this agent has
        // been maintaining all along.
        fim_db_update_last_sync_time_value(FIM_SYNCED_AGENT_ID_METADATA_KEY, (int64_t)current_id);
        return false;
    }

    if (synced_id == (int64_t)current_id) {
        return false;
    }

    if (fim_resync_not_ready_id != current_id) {
        fim_resync_not_ready_id = current_id;
        fim_resync_not_ready_passes = 0;
    }

    // Tables an earlier, unfinished pass already resent under this id are not cleared again. A
    // failed read counts as "not done": one redundant resend is noise.
    bool* already_resent = NULL;
    bool resuming = false;
    char table_key[OS_SIZE_256];

    os_calloc(table_count > 0 ? table_count : 1, sizeof(bool), already_resent);

    for (int i = 0; i < table_count; i++) {
        int64_t table_synced_id = 0;
        fim_table_synced_key(table_names[i], table_key, sizeof(table_key));
        already_resent[i] = fim_db_try_get_last_sync_time(table_key, &table_synced_id) &&
                            table_synced_id == (int64_t)current_id;
        resuming = resuming || already_resent[i];
    }

    minfo("FIM was last synchronized as agent %ld, now running as agent %ld. %s", (long)synced_id, current_id,
          resuming ? "Resuming the resend with the tables not yet sent under this id." : "Resending every monitored entry.");

    bool any_failed = false;
    // Counted once per pass, not per table: on Windows a pass clears three indices.
    bool not_ready = false;

    for (int i = 0; i < table_count; i++) {
        if (fim_shutdown_process_on()) {
            // Cut short by shutdown, like the integrity loop that follows this one: leave the
            // marker alone so the next boot re-fires rather than recording a partial pass. The
            // tables already resent keep their own markers, so that pass resumes with the rest.
            os_free(already_resent);
            return false;
        }

        if (already_resent[i]) {
            mdebug1("FIM table '%s' was already resent under agent %ld; skipping it.", table_names[i], current_id);
            continue;
        }

        const fim_recovery_resync_outcome_t outcome =
            fim_recovery_resync_table(table_names[i], handle, directories_list, "it will be retried on the next sync cycle",
                                      &fim_resync_not_ready_passes);

        if (outcome != FIM_RECOVERY_RESYNC_DONE) {
            not_ready = not_ready || outcome == FIM_RECOVERY_RESYNC_MANAGER_NOT_READY;

            // Keep going, like Syscollector::checkAgentIdentity(): the tables that can be resent
            // should be, and abandoning the pass here would make every later one re-clear and
            // re-upload the tables that had already succeeded. On Windows this is three tables,
            // not one. The marker is the part that must not move -- recording it would claim the
            // manager holds data it never received -- so remember the failure for the end.
            any_failed = true;
        } else {
            if (recovered) {
                recovered[i] = true;
            }

            // Stamp the integrity clock, so the checksum loop right after this does not clear and
            // resend the same table again.
            fim_db_update_last_sync_time_value(table_names[i], (int64_t)time(NULL));

            // The manager accepted the DataClean and the rows are queued: this table is done for
            // this id even if another one is not.
            fim_table_synced_key(table_names[i], table_key, sizeof(table_key));
            fim_db_update_last_sync_time_value(table_key, (int64_t)current_id);
        }
    }

    os_free(already_resent);

    // Only a pass with nothing left to do ends the streak: the manager accepted every DataClean it
    // got. Any other failure leaves the count as it is, like a stop, which says nothing about the
    // manager: a local database error, or a DataClean refused for another reason, does not show
    // that the manager is ready, and resetting on it would keep a manager that is never ready
    // below the WARNING as long as the two kept alternating.
    if (not_ready) {
        fim_resync_not_ready_passes++;
    } else if (!any_failed) {
        fim_resync_not_ready_passes = 0;
    }

    if (any_failed) {
        // Not fully resynchronized, so the identity is not adopted and the next cycle retries.
        return false;
    }

    // The per-table markers only mean something while this transition is in progress. Cleared
    // first, so a later enrollment that reuses an id they hold cannot skip a table; if any of
    // them cannot be cleared, the identity is not recorded and the next cycle retries.
    for (int i = 0; i < table_count; i++) {
        fim_table_synced_key(table_names[i], table_key, sizeof(table_key));
        if (!fim_db_try_update_last_sync_time_value(table_key, 0)) {
            mdebug1("Could not clear the FIM resync progress markers; the identity will be recorded on the next "
                    "sync cycle.");
            return false;
        }
    }

    fim_db_update_last_sync_time_value(FIM_SYNCED_AGENT_ID_METADATA_KEY, (int64_t)current_id);
    return true;
}

// Excluding from coverage since this function is a simple wrapper around calculateTableChecksum and requiresFullSync
// LCOV_EXCL_START
IntegrityCheckResult_t fim_recovery_check_if_full_sync_required(char* table_name, AgentSyncProtocolHandle* handle){
    mdebug1("Attempting to get checksum for %s table", table_name);

    char* final_checksum = fim_db_calculate_table_checksum(table_name);
    if (!final_checksum) {
        merror("Failed to calculate checksum for table: %s", table_name);

        IntegrityCheckResult_t not_checked = {0};
        not_checked.status = INTEGRITY_CHECK_NOT_CHECKED;
        snprintf(not_checked.failure_reason, sizeof(not_checked.failure_reason), "Failed to calculate the local checksum.");
        return not_checked;
    }

    mdebug1("Success! Final file table checksum is: %s", final_checksum);

    IntegrityCheckResult_t result = asp_requires_full_sync(handle, fim_recovery_table_index(table_name), final_checksum);
    os_free(final_checksum);

    if (result.status == INTEGRITY_CHECK_MISMATCH) {
        mdebug1("Checksum mismatch detected for table %s, full sync required", table_name);
    } else if (result.status == INTEGRITY_CHECK_VALID) {
        mdebug1("Checksum valid for table %s, delta sync sufficient", table_name);
    } else {
        // Reported by fim_recovery_run_integrity_checks(), once per pass for every table left unchecked.
        mdebug1("Checksum not verified for table %s: %s", table_name, result.failure_reason);
    }

    return result;
}
// LCOV_EXCL_STOP

bool fim_recovery_integrity_interval_has_elapsed(char* table_name, int64_t integrity_interval){
    int64_t current_time = (int64_t)time(NULL);
    int64_t last_sync_time = fim_db_get_last_sync_time(table_name);

    // If never checked before (last_sync_time == 0), initialize timestamp and don't run check yet
    // This enables integrity checks to run after the configured interval
    if (last_sync_time == 0) {
        fim_db_update_last_sync_time_value(table_name, current_time);
        return false;
    }

    int64_t new_sync_time = current_time - last_sync_time;
    return (new_sync_time >= integrity_interval);
}

/**
 * @brief Writes integrity_interval in the largest whole unit that fits (86400 -> "24h").
 */
static void fim_recovery_format_interval(int64_t seconds, char* buffer, size_t size) {
    if (seconds != 0 && seconds % 3600 == 0) {
        snprintf(buffer, size, "%" PRId64 "h", seconds / 3600);
    } else if (seconds != 0 && seconds % 60 == 0) {
        snprintf(buffer, size, "%" PRId64 "m", seconds / 60);
    } else {
        snprintf(buffer, size, "%" PRId64 "s", seconds);
    }
}

/**
 * @brief Returns the sync index a FIM table is stored in, or the table name itself when it has none, so
 *        the integrity-pass messages name what the manager and the Indexer call it, as Syscollector does.
 */
static const char* fim_recovery_sync_index(const char* table_name) {
    const char* index = fim_recovery_table_index(table_name);
    return index ? index : table_name;
}

/**
 * @brief Appends "<index> (<reason>)" to the list of tables left unchecked. Sync-protocol reasons are
 *        full sentences, so the trailing period is dropped to let them sit inside parentheses. When the
 *        manager had reported a mismatch that the failed attempt could not confirm, the entry says so.
 */
static void fim_recovery_append_unchecked(char* list, size_t size, const char* index, const char* reason,
                                          bool mismatch_unconfirmed) {
    size_t used = strlen(list);

    snprintf(list + used, size - used, "%s%s (%.*s%s)", used > 0 ? ", " : "", index, fim_recovery_reason_len(reason),
             reason, mismatch_unconfirmed ? ", after a checksum mismatch reported by the manager" : "");
}

void fim_recovery_run_integrity_checks(AgentSyncProtocolHandle* handle, char** table_names, int table_count,
                                       const OSList* directories_list, int64_t integrity_interval, bool* recovered) {
    char interval[32];
    char retry_note[96];
    char* unchecked = NULL;
    int unchecked_count = 0;

    fim_recovery_format_interval(integrity_interval, interval, sizeof(interval));
    snprintf(retry_note, sizeof(retry_note), "it will be retried in the next integrity_interval (%s)", interval);
    os_calloc(OS_MAXSTR, sizeof(char), unchecked);

    for (int i = 0; i < table_count; i++) {
        // A shutdown leaves every remaining table unstamped, so it is checked after the restart
        // instead of being counted as checked without one.
        if (fim_shutdown_process_on()) {
            break;
        }

        if (!fim_recovery_integrity_interval_has_elapsed(table_names[i], integrity_interval)) {
            continue;
        }

        mdebug1("Starting integrity validation process for %s", table_names[i]);
        IntegrityCheckResult_t check = fim_recovery_check_if_full_sync_required(table_names[i], handle);

        // fim_shutdown_process_on() too: the protocol is stopped after the shutdown flag is raised,
        // so a check that failed in between does not carry the stopped flag.
        if (check.status == INTEGRITY_CHECK_NOT_CHECKED && (check.stopped || fim_shutdown_process_on())) {
            minfo("Integrity check for %s interrupted: module is stopping%s. It will be checked again after "
                  "the restart.", fim_recovery_sync_index(table_names[i]),
                  check.mismatch_unconfirmed ? "; a checksum mismatch reported by the manager was not confirmed" : "");
            break;
        }

        if (check.status == INTEGRITY_CHECK_NOT_CHECKED) {
            fim_recovery_append_unchecked(unchecked, OS_MAXSTR, fim_recovery_sync_index(table_names[i]),
                                          check.failure_reason, check.mismatch_unconfirmed);
            unchecked_count++;
        } else if (check.status == INTEGRITY_CHECK_MISMATCH) {
            minfo("Checksum mismatch confirmed for %s; starting recovery (index cleanup and full resend).",
                  fim_recovery_sync_index(table_names[i]));

            // A failure here is reported by fim_recovery_persist_table_and_resync() itself. Like any
            // other failure of this pass, the table still counts as checked, so it is not retried
            // until the next integrity_interval -- unless a shutdown cut it short: the mismatch is
            // confirmed, so the table is left unstamped and checked again after the restart.
            if (fim_recovery_persist_table_and_resync(table_names[i], handle, directories_list, retry_note)) {
                if (recovered) {
                    recovered[i] = true;
                }
            } else if (fim_shutdown_process_on()) {
                break;
            }
        }

        // Stamped whatever the outcome: a failed check or recovery is re-evaluated in the next
        // integrity_interval, never in the next sync cycle.
        fim_db_update_last_sync_time_value(table_names[i], (int64_t)time(NULL));
    }

    if (unchecked_count > 0) {
        mwarn("Integrity check could not be performed for %d table(s): %s; they will be checked again in the next "
              "integrity_interval (%s).", unchecked_count, unchecked, interval);
    }

    os_free(unchecked);
}

void fim_recovery_sync_recovered_tables(AgentSyncProtocolHandle* handle, char** table_names, int table_count,
                                        const bool* recovered) {
    bool any_recovered = false;

    for (int i = 0; i < table_count && !any_recovered; i++) {
        any_recovered = recovered[i];
    }

    if (!any_recovered) {
        return;
    }

    if (fim_shutdown_process_on()) {
        // The rows are already in the on-disk queue, so leaving them for a later cycle loses
        // nothing.
        for (int i = 0; i < table_count; i++) {
            if (recovered[i]) {
                minfo("Recovery of index '%s' interrupted: module is stopping. The queued entries will be sent by "
                      "a later synchronization.", fim_recovery_sync_index(table_names[i]));
            }
        }
        return;
    }

    mdebug1("Starting recovery synchronization...");

    // One cycle for every recovered table: they share the same queue, so a sync per table would
    // only send the same blocks in a different order. The cycle has the regular per-cycle block
    // limit; a table bigger than that leaves the rest for the next synchronization.
    SyncModuleResult_t result = asp_sync_module(handle, MODE_DELTA);

    const int reason_len = fim_recovery_reason_len(result.failure_reason);

    for (int i = 0; i < table_count; i++) {
        if (!recovered[i]) {
            continue;
        }

        const char* index = fim_recovery_sync_index(table_names[i]);

        if (result.stopped) {
            // A stop either fails the session in progress or ends the cycle between two blocks. The
            // latter reports success, because blocks were already sent, while rows are still
            // queued, so neither "completed" message would be true. The rows stay on disk.
            minfo("Recovery of index '%s' interrupted: module is stopping. The queued entries will be sent by "
                  "a later synchronization.", index);
        } else if (!result.success) {
            // The rows are queued, so the ordinary cycle delivers them; nothing about this table
            // has to be redone.
            minfo("Recovery of index '%s' did not finish sending%s%.*s%s; the queued rows will be delivered by the "
                  "next regular synchronization.", index, reason_len > 0 ? " (" : "", reason_len,
                  result.failure_reason, reason_len > 0 ? ")" : "");
        } else if (result.reached_block_limit) {
            // The cycle stopped at its block limit, so the queue may still hold rows of this
            // index. The flag covers the whole cycle, not each index, and a queue that ran dry
            // with the very last block still sets it.
            minfo("Recovery of index '%s' completed; some entries are still queued and will be sent in the next "
                  "synchronization.", index);
        } else {
            minfo("Recovery of index '%s' completed.", index);
        }
    }
}
