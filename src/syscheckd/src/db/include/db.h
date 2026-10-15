/*
 * Wazuh Syscheck
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef FIMDB_H
#define FIMDB_H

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

#include "commonDefs.h"
#include "fimCommonDefs.h"
#include "syscheck.h"

#ifdef __cplusplus
extern "C"
{
#endif

#include <openssl/evp.h>

#define FIM_DB_MEMORY_PATH ":memory:"
#define FIM_DB_DISK_PATH   "queue/fim/db/fim.db"

#define EVP_MAX_MD_SIZE 64

/**
 * @brief Initialize the FIM database.
 *
 * It will be dbsync the responsible of managing the DB.
 * @param storage storage 1 Store database in memory, disk otherwise.
 * @param log_callback Callback to perform logging operations.
 * @param file_limit Maximum number of files to be monitored.
 * @param value_limit Maximum number of registry values to be monitored.
 * @param dbsync_log_function Logging function for dbsync module.
 *
 * @return FIMDB_OK on success, FIMDB_ERROR on error.
 */
EXPORTED FIMDBErrorCode fim_db_init(
    int storage, logging_callback_t log_callback, int file_limit, int value_limit, log_fnc_t dbsync_log_function);

/**
 * @brief Get entry data using path.
 *
 * @param file_path File path can be a pattern or a primary key
 * @param data Pointer to the data structure where the callback context will be stored.
 * @param to_delete True if the entry is to be deleted
 *
 * @retval FIMDB_OK on success.
 * @retval FIMDB_FULL if the table limit was reached.
 * @retval FIMDB_ERR on failure.
 */
EXPORTED FIMDBErrorCode fim_db_get_path(const char* file_path, callback_context_t data, bool to_delete);

/**
 * @brief Find entries whose path starts with a literal prefix.
 *
 * @param pattern Literal path prefix ending in '/' or '\\', followed by '%'. Matched byte for byte; any other value matches nothing.
 * @param data Pointer to the data structure where the callback context will be stored.
 *
 * @retval FIMDB_OK on success.
 * @retval FIMDB_FULL if the table limit was reached.
 * @retval FIMDB_ERR on failure.
 */
EXPORTED FIMDBErrorCode fim_db_file_pattern_search(const char* pattern, callback_context_t data);

/**
 * @brief Get count of all inodes in file_entry table.
 *
 * @return Number of inodes in file_entry table.
 */
EXPORTED int fim_db_get_count_file_inode();

/**
 * @brief Get count of all entries in file_entry table.
 *
 * @return Number of entries in file_entry table.
 */
EXPORTED int fim_db_get_count_file_entry();

/**
 * @brief Get the maximum version from file_entry table.
 *
 * @return Maximum version value, 0 if no entries exist.
 */
EXPORTED int fim_db_get_max_version_file();

/**
 * @brief Set the version for all entries in file_entry table.
 *
 * @param version The version value to set.
 * @return 0 on success, -1 on error.
 */
EXPORTED int fim_db_set_version_file(int version);

/**
 * @brief Clean all file entries from the database.
 *
 * This function deletes all entries from file_entry table.
 * Used when all directory paths are removed from configuration to clean orphaned data.
 */
EXPORTED void fim_db_clean_file_table();

/**
 * @brief Makes any necessary queries to get the entry updated in the DB.
 *
 * @param data The information linked to the path to be created or updated.
 * @param callback Callback to send the fim message.
 *
 * @return FIMDB_OK on success.
 */
EXPORTED FIMDBErrorCode fim_db_file_update(fim_entry* data, callback_context_t callback);

/**
 * @brief Remove a file entry from the database.
 *
 * @param file_path The path of the file to remove.
 *
 * @return FIMDB_OK on success.
 */
EXPORTED FIMDBErrorCode fim_db_file_delete(const char* file_path);

/**
 * @brief Remove ONE container-scoped file entry from the database.
 *
 * Unlike fim_db_file_delete(), which matches on path alone, this filters on
 * both file_entry primary-key columns (container_id, path) so deleting a
 * container's file can never remove a same-path row belonging to a different
 * container or to the host (container_id="").
 *
 * This is what makes it safe to act on RT_EV_FILE_UNLINK: the kernel names the
 * removed file, so deleting exactly that row is not the inference D15 forbids
 * — D15 is about reading a failed lookup as removal, not about an event that
 * states the removal.
 *
 * @param file_path The logical (in-container) path of the file to remove.
 * @param container_id The container the row belongs to.
 *
 * @return FIMDB_OK on success.
 */
EXPORTED FIMDBErrorCode fim_db_container_file_delete(const char* file_path, const char* container_id);

/**
 * @brief Read ONE container-scoped file row and report it as DELETED, optionally
 * removing it.
 *
 * The container counterpart of fim_db_get_path(..., to_delete=true), and the
 * reason it exists rather than the caller pairing a read with
 * fim_db_container_file_delete(): the row that is about to be removed carries
 * the checksum and document version the stateful DELETE event needs, so it has
 * to be read before it is gone. `callback.callback_txn` is invoked with
 * ReturnTypeCallback::DELETED and the full row, which is exactly the shape the
 * container reconcile callback already handles — so the alert and the stateful
 * delete document are produced by the same code path as every other change.
 *
 * A path with no stored row for that container is NOT an error and produces no
 * callback: it is the ordinary case for an unlink of a file that was never
 * baselined.
 *
 * @param file_path The logical (in-container) path of the row.
 * @param container_id The container the row belongs to.
 * @param callback Must supply callback_txn.
 * @param to_delete Remove the row as well as reporting it.
 *
 * @return FIMDB_OK when a row was found and reported.
 */
EXPORTED FIMDBErrorCode fim_db_container_get_path(const char* file_path,
                                                  const char* container_id,
                                                  callback_context_t callback,
                                                  bool to_delete);

/**
 * @brief Upsert ONE container-scoped `file_entry` row OUTSIDE any transaction.
 *
 * The counterpart of fim_db_file_update() for container rows, and the only way
 * a path reconcile may persist what it re-read.
 *
 * A container-scoped transaction cannot be used for that: closing one runs
 * DBSyncImplementation::closeTransaction() -> deleteRowsByStatusField()
 * unconditionally, which DELETEs every row in the scope the transaction did not
 * refresh. `may_detect_deletions == false` suppresses the DELETED *callbacks*
 * and nothing else, so re-reading one named file destroyed the rest of that
 * container's FIM state (C27). Measured on a live agent: modifying one file
 * alerted `modified`, the next file's modification alerted `added` because its
 * row was gone, and 1 of 5 rows survived. Non-transactional means no scope, no
 * status field and no sweep — the row is compared against its stored self and
 * nothing else is touched.
 *
 * `return_old_data` is requested, so a change arrives at the callback as
 * {"old":..., "new":...}, the shape the container reconcile callback derives
 * `changed_fields` from.
 *
 * @param row_json One row in DBSync column format, including container_id
 *        (part of file_entry's primary key) and a non-NULL checksum.
 * @param res_callback Invoked with INSERTED or MODIFIED for the row.
 * @param user_data Passed through to `res_callback`.
 *
 * @return FIMDB_OK on success.
 */
EXPORTED FIMDBErrorCode fim_db_container_file_sync(const char* row_json,
                                                   result_callback_t res_callback,
                                                   void* user_data);

/**
 * @brief Find entries using the inode.
 *
 * @param inode Inode.
 * @param device Device.
 * @param data Pointer to the data structure where the callback context will be stored.
 *
 * @return FIMDB_OK on success.
 */
EXPORTED FIMDBErrorCode fim_db_file_inode_search(unsigned long long int inode,
                                                 unsigned long int device,
                                                 callback_context_t data);

/*
 * @brief Function that starts a new DBSync transaction.
 *
 * @param table Database table that will be used in the DBSync transaction.
 * @param row_callback Callback that is going to be executed for each insertion or modification.
 * param user_data Context that will be used in the callback.
 *
 * @return TXN_HANDLE Transaction handler.
 */
EXPORTED TXN_HANDLE fim_db_transaction_start(const char* table, result_callback_t row_callback, void* user_data);

/**
 * @brief Function to perform a sync row operation (ADD OR REPLACE).
 *
 * @param txn_handler Handler to an active transaction.
 * @param entry FIM entry to be added/updated.
 *
 * @retval FIMDB_OK on success.
 * @retval FIMDB_FULL if the table limit was reached.
 * @retval FIMDB_ERR on failure.
 */
EXPORTED FIMDBErrorCode fim_db_transaction_sync_row(TXN_HANDLE txn_handler, const fim_entry* entry);

/**
 * @brief Function to perform a sync row operation (ADD OR REPLACE) from a raw JSON row.
 *
 * @param txn_handler Handler to an active transaction.
 * @param table Destination table name.
 * @param row_json JSON object string with the row columns (must include all PK columns).
 *
 * @retval FIMDB_OK on success.
 * @retval FIMDB_ERR on failure.
 */
EXPORTED FIMDBErrorCode fim_db_transaction_sync_row_json(TXN_HANDLE txn_handler, const char* table, const char* row_json);

/**
 * @brief Function to perform the deleted rows operation.
 *
 * @param txn_handler Handler to an active transaction.
 * @param callback Function to be executed for each deleted entry.
 *
 * @retval FIMDB_OK on success.
 * @retval FIMDB_FULL if the table limit was reached.
 * @retval FIMDB_ERR on failure.
 */
EXPORTED FIMDBErrorCode fim_db_transaction_deleted_rows(TXN_HANDLE txn_handler,
                                                        result_callback_t callback,
                                                        void* txn_ctx);

/**
 * @brief Function to close a transaction without running the deleted rows operation.
 *
 * For a scan cut short by the shutdown, or one of the two registry transactions when the other
 * could not be opened: the rows it never reached are not missing, so they must not be reported as
 * deleted nor removed from the database, but the transaction still has to be closed to release
 * its context.
 *
 * @param txn_handler Handler to an active transaction.
 *
 * @retval FIMDB_OK on success.
 * @retval FIMDB_ERR on failure.
 */
EXPORTED FIMDBErrorCode fim_db_transaction_close(TXN_HANDLE txn_handler);

/**
 * @brief Turns off the services provided.
 *
 * It will be responsible to close sync and release resources
 */
EXPORTED void fim_db_teardown();

/**
 * @brief Sets a hook to run at the start of fim_db_teardown().
 *
 * Used by the Windows agent to close the inventory synchronization database on the service stop
 * path, which POSIX does from fim_shutdown_waiter().
 *
 * @param hook Function to run, or NULL to clear it. Its return value gates the teardown of the
 *             inventory database: false leaves it open, for when a scan transaction is in flight.
 */
EXPORTED void fim_db_set_teardown_hook(bool (*hook)(void));

/**
 * @brief Closes the database connection and deletes the database file.
 */
EXPORTED void fim_db_close_and_delete_database();

/**
 * @brief Increase the version column for all entries in a table.
 * @return 0 on success, -1 on error.
 */
EXPORTED int fim_db_increase_each_entry_version(const char* table_name);

/**
 * @brief Get all elements from a table with optional filter.
 *
 * @param table_name Name of the table to query.
 * @param row_filter Optional SQL WHERE clause to filter rows (e.g., "WHERE sync=1"). Pass NULL or "" for no filter.
 * @return cJSON array containing all matching table elements (must be freed with cJSON_Delete), NULL on error.
 */
EXPORTED cJSON* fim_db_get_every_element(const char* table_name, const char* row_filter);

/**
 * @brief Get the distinct, non-empty container_id values present in a table.
 *
 * Purpose-built for the container-baseline stale sweep, which needs only "which
 * containers have rows here". Doing that with fim_db_get_every_element() means
 * materialising EVERY container row of the table as cJSON just to read one
 * column off each — hundreds of MB on a node with many containers and monitored
 * files. This projects a single column with DISTINCT applied in SQL instead.
 *
 * @param table_name Name of the table to query (e.g. "file_entry").
 * @return cJSON array of container_id strings (must be freed with
 *         cJSON_Delete), NULL on error.
 */
EXPORTED cJSON* fim_db_get_distinct_container_ids(const char* table_name);

/**
 * @brief Stores one container's context, so its file rows can reference it
 *        rather than each carrying a copy.
 *
 * @param container_id Container the context belongs to. Must not be empty.
 * @param context_json The context document, as the baseline produced it.
 * @return FIMDB_OK, or FIMDB_ERR if it could not be stored -- in which case
 *         the caller must NOT go on to store that container's rows.
 */
EXPORTED int fim_db_set_container_context(const char* container_id, const char* context_json);

/**
 * @brief The container block for @p container_id, or NULL if it has none.
 *
 * The caller OWNS the returned object and must cJSON_Delete() it, or attach it
 * to something that will.
 */
EXPORTED cJSON* fim_db_get_container_context(const char* container_id);

/**
 * @brief Deletes one container's stored context.
 *
 * Call this only AFTER that container's rows have been deleted and their
 * events emitted: the events are built from this context, and removing it
 * first produces deletes that cannot say what they refer to.
 */
EXPORTED int fim_db_delete_container_context(const char* container_id);

/**
 * @brief Deletes every stored context whose container is not in @p keep.
 *
 * Recovers contexts orphaned by a crash between deleting a container's rows
 * and deleting its context -- rows that are gone can never be found again by
 * walking the file table, so only the live container list can identify them.
 *
 * @p keep MUST be an authoritative list of live containers. Passing a list
 * that is merely incomplete deletes the contexts of containers that still
 * exist.
 */
EXPORTED int fim_db_prune_container_contexts(const char* const* keep, int keep_count);

/**
 * @brief Drops every cached container context. Called when the database they
 *        describe is torn down or recreated.
 */
EXPORTED void fim_db_clear_container_contexts(void);

/**
 * @brief Calculate the checksum-of-checksums for a table.
 *
 * @param table_name The table to calculate checksum for.
 * @return The SHA1 checksum-of-checksums as a hex string (must be freed by caller), NULL on error.
 */
EXPORTED char* fim_db_calculate_table_checksum(const char* table_name);

/**
 * @brief Get the last sync time for a table.
 *
 * @param table_name Name of the table.
 * @return Last sync timestamp in seconds since epoch, 0 if never synced or on error.
 */
EXPORTED int64_t fim_db_get_last_sync_time(const char* table_name);

/**
 * @brief Reads a table_metadata value, reporting a failed read separately from an absent row.
 *
 * fim_db_get_last_sync_time() answers 0 for both, which is fine for a timestamp -- an absent
 * marker and an unreadable database both mean "no usable time" -- but not for a caller that
 * treats absence as permission to record something. Use this one there.
 *
 * @param table_name Pseudo-key to read.
 * @param out_value Receives the stored value, or 0 when the row is absent.
 * @return false when the read itself failed; true when it answered, absent row included.
 */
EXPORTED bool fim_db_try_get_last_sync_time(const char* table_name, int64_t* out_value);

/**
 * @brief Update the last sync time for a table.
 *
 * @param table_name Name of the table.
 * @param timestamp Timestamp in seconds since epoch.
 */
EXPORTED void fim_db_update_last_sync_time_value(const char* table_name, int64_t timestamp);

/**
 * @brief Same as fim_db_update_last_sync_time_value(), but reports whether the write succeeded.
 *
 * @param table_name Pseudo-key to write.
 * @param value Value to store.
 * @return false when the write failed.
 */
EXPORTED bool fim_db_try_update_last_sync_time_value(const char* table_name, int64_t value);

/**
 * @brief Set the sync flag for a file document.
 *
 * @param file_path The file path to update.
 * @param sync_value The sync value to set (0 or 1).
 * @param version The version to set for the document.
 * @return 0 on success, -1 on error or if entry not found.
 */
EXPORTED int fim_db_set_sync_flag(char* table_name, pending_sync_item_t* item, int sync_value);

/**
 * @brief Count the number of synced documents in a table.
 *
 * Counts rows where the sync flag is set to 1, indicating they are within
 * the sync limit and will be synchronized to the manager.
 *
 * @param table_name The name of the table to count synced documents from
 *                   (e.g., FIMDB_FILE_TABLE_NAME, FIMDB_REGISTRY_KEY_TABLENAME,
 *                   FIMDB_REGISTRY_VALUE_TABLENAME).
 * @return The count of documents where sync = 1, or 0 on error.
 */
EXPORTED int fim_db_count_synced_docs(const char* table_name);

/**
 * @brief Count one container's documents that have been reported to the manager.
 *
 * The container equivalent of fim_db_count_synced_docs(), and separate from it
 * because the host and each container spend budgets of their own: counting them
 * together would let a container's rows fill the endpoint's allowance.
 *
 * @param container_id The container whose reported documents to count. Must not
 *                     be NULL or empty; the host is counted by
 *                     fim_db_count_synced_docs() instead.
 * @return The count of this container's rows where sync = 1, or -1 on error.
 */
EXPORTED int fim_db_count_synced_container_docs(const char* container_id);

/**
 * @brief Read one container's file rows at one reporting state.
 *
 * Exists so callers scoping a query to a single container do not each spell out
 * the filter, and with it the escaping of an id that is spliced into SQL.
 *
 * @param container_id The container whose rows to read. Must not be NULL or empty.
 * @param sync 1 for rows already reported to the manager, 0 for rows withheld.
 * @return A cJSON array of rows, or NULL on error. The caller owns it.
 */
EXPORTED cJSON* fim_db_get_container_rows(const char* container_id, int sync);

/**
 * @brief Count one container's stored file rows, whatever their reporting state.
 *
 * What the per-container row ceiling is measured against.
 *
 * @param container_id The container whose rows to count. Must not be NULL or empty.
 * @param path NULL to count every row of the container, or one logical path to
 *             ask whether that row is stored (0 or 1).
 * @return The count, or -1 on error.
 */
EXPORTED int fim_db_count_container_rows(const char* container_id, const char* path);

/**
 * @brief Read the logical paths one container has stored, and nothing else.
 *
 * Lets a baseline tell a refresh of a stored row from a new one without reading
 * every column of every row.
 *
 * @param container_id The container whose paths to read. Must not be NULL or empty.
 * @return A cJSON array of strings, or NULL on error. The caller owns it.
 */
EXPORTED cJSON* fim_db_get_container_paths(const char* container_id);

EXPORTED cJSON* fim_db_get_documents_to_promote(char* table_name, int documents);

EXPORTED cJSON* fim_db_get_documents_to_demote(char* table_name, int documents);

#ifdef WIN32

// Registry functions.

/**
 * @brief Get count of all entries in registry data table.
 *
 * @return Number of entries in registry data table.
 */
EXPORTED int fim_db_get_count_registry_data();

/**
 * @brief Get count of all entries in registry key table.
 *
 * @return Number of entries in registry data table.
 */
EXPORTED int fim_db_get_count_registry_key();

/**
 * @brief Get the maximum version from registry tables.
 *
 * @return Maximum version value from registry_key and registry_data tables, 0 if no entries exist.
 */
EXPORTED int fim_db_get_max_version_registry();

/**
 * @brief Set the version for all entries in registry tables.
 *
 * @param version The version value to set.
 * @return 0 on success, -1 on error.
 */
EXPORTED int fim_db_set_version_registry(int version);

/**
 * @brief Clean all registry entries from the database.
 *
 * This function deletes all entries from registry_key and registry_data tables.
 * Used when all registry paths are removed from configuration to clean orphaned data.
 */
EXPORTED void fim_db_clean_registry_tables();

/**
 * @brief Remove a registry key entry from the database.
 *
 * @param path The path of the registry key to remove.
 * @param arch The architecture (ARCH_32BIT or ARCH_64BIT).
 *
 * @return FIMDB_OK on success.
 */
EXPORTED FIMDBErrorCode fim_db_registry_key_delete(const char* path, int arch);

/**
 * @brief Remove a registry value entry from the database.
 *
 * @param path The path of the registry key containing the value.
 * @param value The name of the registry value to remove.
 * @param arch The architecture (ARCH_32BIT or ARCH_64BIT).
 *
 * @return FIMDB_OK on success.
 */
EXPORTED FIMDBErrorCode fim_db_registry_value_delete(const char* path, const char* value, int arch);

#endif /* WIN32 */

#ifdef __cplusplus
}
#endif // _cplusplus
#endif // FIMDB_H
