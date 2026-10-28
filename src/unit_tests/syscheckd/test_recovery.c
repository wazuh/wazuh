/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

#include "../wrappers/common.h"
#include "../../syscheckd/src/recovery/recovery.h"

/* fim_shutdown_process_on() is wrapped rather than driven through is_fim_shutdown, the flag it
 * reports: that flag is a data symbol from another translation unit, and the winagent target
 * already wraps it (see RECOVERY_BASE_FLAGS' sibling flags), so writing to it through an extern
 * declaration there lands on a symbol that is not a variable -- EXCEPTION_ACCESS_VIOLATION.
 * Wrapping the function behaves identically on both targets. Backed by a static rather than
 * cmocka's queue so the cases that do not care about shutdown need not script every call: the
 * resync loop asks once per table. */
static bool mock_fim_shutdown = false;
/* When positive, that many calls answer false before every later one answers true: lets a case
 * raise the shutdown between two steps of the same call (e.g. after the check, during the DataClean). */
static int mock_fim_shutdown_after_calls = 0;

bool __wrap_fim_shutdown_process_on(void) {
    if (mock_fim_shutdown_after_calls > 0) {
        if (--mock_fim_shutdown_after_calls == 0) {
            mock_fim_shutdown = true;
        }
        return false;
    }
    return mock_fim_shutdown;
}
#include "../../syscheckd/src/db/include/db.h"
#include "../../syscheckd/src/file/file.h"
#include "../../shared_modules/sync_protocol/include/agent_sync_protocol_c_interface.h"
#include "syscheck-config.h"
#include "../wrappers/wazuh/shared_modules/agent_sync_protocol_wrappers.h"
#include "../wrappers/wazuh/shared_modules/schema_validator_wrappers.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/posix/time_wrappers.h"

int64_t __wrap_fim_db_get_last_sync_time(const char* table_name);
void __wrap_fim_db_update_last_sync_time_value(const char* table_name, int64_t timestamp);
bool __wrap_fim_db_try_get_last_sync_time(const char* table_name, int64_t* out_value);
char* __wrap_fim_db_calculate_table_checksum(const char* table_name);
cJSON* __wrap_build_stateful_event_file(const char* path, const char* sha1_hash, const uint64_t document_version, const cJSON *dbsync_event, const fim_file_data *file_data);
// __wrap_fim_configuration_directory is provided by create_db_wrappers.c (shared wrapper).

#ifdef WIN32
cJSON* __wrap_build_stateful_event_registry_key(const char* path, const char* sha1_hash, const uint64_t document_version, int arch, const cJSON *dbsync_event, fim_registry_key *data);
cJSON* __wrap_build_stateful_event_registry_value(const char* path, const char* value, const char* sha1_hash, const uint64_t document_version, int arch, const cJSON *dbsync_event, fim_registry_value_data *registry_data);
registry_t* __wrap_fim_registry_configuration(const char* key, int arch);
#endif

// Mock directories list for tests
static OSList mock_directories = {0};

// DataClean answers for __wrap_asp_notify_data_clean_result.
static SyncModuleResult_t data_clean_accepted = { .success = true };
// What any 503 from the manager, or no answer at all, reaches the agent as.
static SyncModuleResult_t data_clean_manager_not_ready = {
    .manager_not_ready = true, .failure_reason = "Failed to communicate with the manager." };

static void expect_data_clean(AgentSyncProtocolHandle* handle, SyncModuleResult_t* answer) {
    expect_value(__wrap_asp_notify_data_clean_result, handle, handle);
    expect_any(__wrap_asp_notify_data_clean_result, indices);
    expect_value(__wrap_asp_notify_data_clean_result, indices_count, 1);
    will_return(__wrap_asp_notify_data_clean_result, answer);
}

// Stand-in directory_t pointer for tests that only need a non-NULL "config exists" signal
static directory_t mock_directory_config = {0};

#ifdef WIN32
// Same idea for the registry config model
static registry_t mock_registry_config = {0};
#endif

bool __wrap_fim_db_try_update_last_sync_time_value(const char* table_name, int64_t value) {
    check_expected(table_name);
    check_expected(value);
    return mock_type(bool);
}

// Per-table identity markers, as fim_resync_on_agent_id_change() builds them
#define FILE_TABLE_SYNCED_KEY FIM_TABLE_SYNCED_AGENT_ID_METADATA_PREFIX FIMDB_FILE_TABLE_NAME
#define REGISTRY_KEY_TABLE_SYNCED_KEY FIM_TABLE_SYNCED_AGENT_ID_METADATA_PREFIX FIMDB_REGISTRY_KEY_TABLENAME
#define REGISTRY_VALUE_TABLE_SYNCED_KEY FIM_TABLE_SYNCED_AGENT_ID_METADATA_PREFIX FIMDB_REGISTRY_VALUE_TABLENAME

// Mock implementations
int64_t __wrap_fim_db_get_last_sync_time(const char* table_name) {
    check_expected(table_name);
    return mock_type(int64_t);
}

bool __wrap_fim_db_try_get_last_sync_time(const char* table_name, int64_t* out_value) {
    check_expected(table_name);
    *out_value = mock_type(int64_t);
    return mock_type(bool);
}

// When set, writing this key turns the shutdown flag on, to cut a resync pass right after it.
static const char* shutdown_after_writing = NULL;

void __wrap_fim_db_update_last_sync_time_value(const char* table_name, int64_t timestamp) {
    check_expected(table_name);
    check_expected(timestamp);

    if (shutdown_after_writing && strcmp(table_name, shutdown_after_writing) == 0) {
        mock_fim_shutdown = true;
    }
}

char* __wrap_fim_db_calculate_table_checksum(const char* table_name) {
    check_expected(table_name);
    return mock_ptr_type(char*);
}

cJSON* __wrap_build_stateful_event_file(const char* path, const char* sha1_hash, const uint64_t document_version, const cJSON *dbsync_event, const fim_file_data *data) {
    check_expected_ptr(path);
    return mock_ptr_type(cJSON*);
}

#ifdef WIN32
cJSON* __wrap_build_stateful_event_registry_key(const char* path, const char* sha1_hash, const uint64_t document_version, int arch, const cJSON *dbsync_event, fim_registry_key *data) {
    check_expected_ptr(path);
    return mock_ptr_type(cJSON*);
}

cJSON* __wrap_build_stateful_event_registry_value(const char* path, const char* value, const char* sha1_hash, const uint64_t document_version, int arch, const cJSON *dbsync_event, fim_registry_value_data *registry_data) {
    check_expected_ptr(path);
    return mock_ptr_type(cJSON*);
}

registry_t* __wrap_fim_registry_configuration(const char* key, int arch) {
    check_expected(key);
    check_expected(arch);
    return mock_ptr_type(registry_t*);
}
#endif

// Test: first time integrity check (last sync time is 0)
static void test_fim_recovery_integrity_interval_has_elapsed_first_time(void **state) {
    (void) state;
    const int64_t integrity_interval = 86400; // 24 hours in seconds
    int64_t current_time = 1000000; // Fixed test time

#ifdef TEST_WINAGENT
    time_mock_value = current_time;
#else
    will_return(__wrap_time, current_time);
#endif

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_get_last_sync_time, 0);

    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FIMDB_FILE_TABLE_NAME);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, current_time);

    bool result = fim_recovery_integrity_interval_has_elapsed(FIMDB_FILE_TABLE_NAME, integrity_interval);

    assert_false(result);
}

// Test: integrity_interval has NOT elapsed (last sync recent)
static void test_fim_recovery_integrity_interval_has_elapsed_not_elapsed(void **state) {
    (void) state;
    const int64_t integrity_interval = 86400; // 24 hours in seconds
    int64_t current_time = 1000000; // Fixed test time

#ifdef TEST_WINAGENT
    time_mock_value = current_time;
#else
    will_return(__wrap_time, current_time);
#endif

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_get_last_sync_time, current_time);

    bool result = fim_recovery_integrity_interval_has_elapsed(FIMDB_FILE_TABLE_NAME, integrity_interval);

    assert_false(result);
}

// Test: integrity_interval HAS elapsed (last sync was long ago)
static void test_fim_recovery_integrity_interval_has_elapsed_elapsed(void **state) {
    (void) state;
    const int64_t integrity_interval = 86400; // 24 hours in seconds
    int64_t current_time = 1000000; // Fixed test time
    int64_t old_sync_time = current_time - (2 * integrity_interval); // 48 hours ago

#ifdef TEST_WINAGENT
    time_mock_value = current_time;
#else
    will_return(__wrap_time, current_time);
#endif

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_get_last_sync_time, old_sync_time);

    bool result = fim_recovery_integrity_interval_has_elapsed(FIMDB_FILE_TABLE_NAME, integrity_interval);

    assert_true(result);
}

// Test: the table is cleared and queued, and nothing is sent: the caller sends it once it has
// released the scan mutexes (no asp_sync_module expectation, so reaching it fails the case).
static void check_fim_recovery_file_id(const char* container_id) {
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234; // Mock handle

    // Create test data - simple file entry
    cJSON* test_items = cJSON_CreateArray();
    cJSON* item = cJSON_CreateObject();
    cJSON_AddStringToObject(item, "path", "/tmp/test.txt");
    cJSON_AddStringToObject(item, "container_id", container_id);
    cJSON_AddStringToObject(item, "checksum", "abc123");
    cJSON_AddNumberToObject(item, "version", 1);
    cJSON_AddNumberToObject(item, "inode", 12345);
    cJSON_AddItemToArray(test_items, item);

    // Expect fim_db_increase_each_entry_version call (called first)
    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, 0);

    // Expect fim_db_get_every_element to return our test items
    expect_string(__wrap_fim_db_get_every_element, table_name, FIMDB_FILE_TABLE_NAME);
    expect_string(__wrap_fim_db_get_every_element, row_filter, "WHERE sync=1");
    will_return(__wrap_fim_db_get_every_element, test_items);

    // Expect asp_notify_data_clean_result call (clears the manager's index before resending)
    expect_data_clean(handle, &data_clean_accepted);

    // Orphan guard: path must still resolve to a config
    expect_string(__wrap_fim_configuration_directory, path, "/tmp/test.txt");
    will_return(__wrap_fim_configuration_directory, &mock_directory_config);

    // Expect build_stateful_event_file to be called for our test item
    expect_string(__wrap_build_stateful_event_file, path, "/tmp/test.txt");
    // Return a mock stateful event
    cJSON* mock_event = cJSON_CreateObject();
    cJSON_AddStringToObject(mock_event, "type", "file");
    will_return(__wrap_build_stateful_event_file, mock_event);

    // Schema validator is not initialized (no validation)
    will_return(__wrap_schema_validator_is_initialized, false);

    // Expect asp_persist_diff call - validate all parameters
    expect_value(__wrap_asp_persist_diff, handle, handle);
    char document_id[128];
    os_sha1 hashed_id;
    snprintf(document_id, sizeof(document_id), "%s%s/tmp/test.txt", container_id, *container_id ? ":" : "");
    OS_SHA1_Str(document_id, -1, hashed_id);
    expect_string(__wrap_asp_persist_diff, id, hashed_id);
    expect_value(__wrap_asp_persist_diff, operation, OPERATION_CREATE);
    expect_string(__wrap_asp_persist_diff, index, FIM_FILES_SYNC_INDEX);
    expect_any(__wrap_asp_persist_diff, data);
    expect_value(__wrap_asp_persist_diff, version, 1);

    // Note: test_items is freed by the function, so don't free it here
    assert_true(fim_recovery_persist_table_and_resync(FIMDB_FILE_TABLE_NAME, handle, &mock_directories, "retry note"));
}

static void test_fim_recovery_persist_table_and_resync_success(void **state) {
    (void)state;
    expect_any_always(__wrap__mdebug1, formatted_msg);
    check_fim_recovery_file_id("");
}

// Recovery runs on the sync thread; the container layer walks and reconciles on
// its own, under a lock recovery does not hold unless it is given one. These
// count the calls so a test can assert the row was handled inside it.
static int container_lock_depth = 0;
static int container_lock_taken = 0;
static int container_locked_during_handler = 0;

static void mock_container_lock(void) {
    ++container_lock_depth;
    ++container_lock_taken;
}

static void mock_container_unlock(void) {
    --container_lock_depth;
}

static int mock_container_row_result = 1;

static int mock_container_row_handler(const cJSON* row) {
    const char* container_id = cJSON_GetStringValue(cJSON_GetObjectItem(row, "container_id"));
    const char* path = cJSON_GetStringValue(cJSON_GetObjectItem(row, "path"));
    container_locked_during_handler = container_lock_depth;
    check_expected(container_id);
    check_expected(path);
    return mock_container_row_result;
}

static void expect_recovery_start(AgentSyncProtocolHandle* handle, cJSON* items) {
    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, 0);
    expect_string(__wrap_fim_db_get_every_element, table_name, FIMDB_FILE_TABLE_NAME);
    expect_string(__wrap_fim_db_get_every_element, row_filter, "WHERE sync=1");
    will_return(__wrap_fim_db_get_every_element, items);

    expect_value(__wrap_asp_notify_data_clean, handle, handle);
    expect_any(__wrap_asp_notify_data_clean, indices);
    expect_value(__wrap_asp_notify_data_clean, indices_count, 1);
    will_return(__wrap_asp_notify_data_clean, true);
}

// A container row the resync did not queue must not stay counted as reported: the
// integrity checksum covers the sync=1 rows and the DataClean already removed this
// one from the manager, so leaving it at 1 mismatches forever.
static void expect_container_demote(void) {
    expect_string(__wrap_fim_db_set_sync_flag, table_name, FIMDB_FILE_TABLE_NAME);
    expect_any(__wrap_fim_db_set_sync_flag, item);
    expect_value(__wrap_fim_db_set_sync_flag, sync_value, 0);
    will_return(__wrap_fim_db_set_sync_flag, 0);
}

static cJSON* container_recovery_item(const char* container_id, const char* path) {
    cJSON* item = cJSON_CreateObject();
    cJSON_AddStringToObject(item, "path", path);
    cJSON_AddStringToObject(item, "container_id", container_id);
    cJSON_AddStringToObject(item, "checksum", "container-sha");
    cJSON_AddNumberToObject(item, "version", 1);
    cJSON_AddNumberToObject(item, "inode", 22222);
    return item;
}

// Container rows are not covered by the host directory list and are not shaped like host
// documents: recovery must hand them to the container layer instead of dropping them as
// orphans, while the host file with the same path keeps its own hashed id.
static void test_fim_recovery_resync_routes_container_rows_to_handler(void **state) {
    (void)state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    const char* path = "/tmp/shared.txt";
    os_sha1 host_id;
    OS_SHA1_Str(path, -1, host_id);
    expect_any_always(__wrap__mdebug1, formatted_msg);

    cJSON* test_items = cJSON_CreateArray();
    cJSON* host_item = cJSON_CreateObject();
    cJSON_AddStringToObject(host_item, "path", path);
    cJSON_AddStringToObject(host_item, "container_id", "");
    cJSON_AddStringToObject(host_item, "checksum", "host-sha");
    cJSON_AddNumberToObject(host_item, "version", 1);
    cJSON_AddNumberToObject(host_item, "inode", 11111);
    cJSON_AddItemToArray(test_items, host_item);
    cJSON_AddItemToArray(test_items, container_recovery_item("abc123", path));

    fim_recovery_set_container_row_handler(mock_container_row_handler);
    mock_container_row_result = 1;
    expect_recovery_start(handle, test_items);

    expect_string(__wrap_fim_configuration_directory, path, path);
    will_return(__wrap_fim_configuration_directory, &mock_directory_config);
    expect_string(__wrap_build_stateful_event_file, path, path);
    cJSON* mock_event = cJSON_CreateObject();
    cJSON_AddStringToObject(mock_event, "type", "file");
    will_return(__wrap_build_stateful_event_file, mock_event);
    will_return(__wrap_schema_validator_is_initialized, false);
    expect_value(__wrap_asp_persist_diff, handle, handle);
    expect_string(__wrap_asp_persist_diff, id, host_id);
    expect_value(__wrap_asp_persist_diff, operation, OPERATION_CREATE);
    expect_string(__wrap_asp_persist_diff, index, FIM_FILES_SYNC_INDEX);
    expect_any(__wrap_asp_persist_diff, data);
    expect_value(__wrap_asp_persist_diff, version, 1);

    expect_string(mock_container_row_handler, container_id, "abc123");
    expect_string(mock_container_row_handler, path, path);

    assert_true(fim_recovery_persist_table_and_resync(FIMDB_FILE_TABLE_NAME, handle, &mock_directories, "retry note"));
    fim_recovery_set_container_row_handler(NULL);
}

// With container monitoring off nothing is configured to monitor a container row, so it is
// an orphan: neither re-sent nor built as a host document.
static void test_fim_recovery_resync_skips_container_rows_without_handler(void **state) {
    (void)state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__mdebug2, formatted_msg);

    cJSON* test_items = cJSON_CreateArray();
    cJSON_AddItemToArray(test_items, container_recovery_item("abc123", "/tmp/c.txt"));

    fim_recovery_set_container_row_handler(NULL);
    expect_recovery_start(handle, test_items);
    expect_container_demote();

    assert_true(fim_recovery_persist_table_and_resync(FIMDB_FILE_TABLE_NAME, handle, &mock_directories, "retry note"));
}

static void test_fim_recovery_resync_reports_container_row_failure(void **state) {
    (void)state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    expect_any_always(__wrap__mdebug1, formatted_msg);

    cJSON* test_items = cJSON_CreateArray();
    cJSON_AddItemToArray(test_items, container_recovery_item("abc123", "/tmp/c.txt"));

    fim_recovery_set_container_row_handler(mock_container_row_handler);
    mock_container_row_result = -1;
    expect_recovery_start(handle, test_items);
    expect_string(mock_container_row_handler, container_id, "abc123");
    expect_string(mock_container_row_handler, path, "/tmp/c.txt");
    expect_string(__wrap__merror, formatted_msg, "Failed to recover container file abc123:/tmp/c.txt");
    expect_container_demote();

    assert_true(fim_recovery_persist_table_and_resync(FIMDB_FILE_TABLE_NAME, handle, &mock_directories, "retry note"));
    fim_recovery_set_container_row_handler(NULL);
    mock_container_row_result = 1;
}

// The container layer writes the same rows from its own threads, holding a lock
// recovery knows nothing about. Both of recovery's writes -- handing the document
// to the manager, and demoting the row it could not send -- have to happen inside
// that lock, or one of them lands in the middle of a walk's open scoped
// transaction. Balance matters as much as coverage: a lock left held stops the
// container layer for the life of the process.
static void test_fim_recovery_container_rows_are_handled_under_the_container_lock(void **state) {
    (void)state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    expect_any_always(__wrap__mdebug1, formatted_msg);

    cJSON* test_items = cJSON_CreateArray();
    cJSON_AddItemToArray(test_items, container_recovery_item("abc123", "/tmp/c.txt"));

    container_lock_depth = 0;
    container_lock_taken = 0;
    container_locked_during_handler = 0;
    fim_recovery_set_container_locking(mock_container_lock, mock_container_unlock);
    fim_recovery_set_container_row_handler(mock_container_row_handler);
    mock_container_row_result = 0; // Not queued, so the demote runs too.

    expect_recovery_start(handle, test_items);
    expect_string(mock_container_row_handler, container_id, "abc123");
    expect_string(mock_container_row_handler, path, "/tmp/c.txt");
    expect_container_demote();

    assert_true(fim_recovery_persist_table_and_resync(FIMDB_FILE_TABLE_NAME, handle, &mock_directories, "retry note"));

    assert_int_equal(container_lock_taken, 1);
    assert_int_equal(container_locked_during_handler, 1);
    assert_int_equal(container_lock_depth, 0);

    fim_recovery_set_container_locking(NULL, NULL);
    fim_recovery_set_container_row_handler(NULL);
    mock_container_row_result = 1;
}

// Half a pair would be worse than none: a lock taken with nothing to release it
// stops the container layer for good, so an incomplete registration clears both.
static void test_fim_recovery_half_a_container_lock_pair_is_refused(void **state) {
    (void)state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__mdebug2, formatted_msg);

    cJSON* test_items = cJSON_CreateArray();
    cJSON_AddItemToArray(test_items, container_recovery_item("abc123", "/tmp/c.txt"));

    container_lock_depth = 0;
    container_lock_taken = 0;
    fim_recovery_set_container_locking(mock_container_lock, NULL);
    fim_recovery_set_container_row_handler(NULL);

    expect_recovery_start(handle, test_items);
    expect_container_demote();

    assert_true(fim_recovery_persist_table_and_resync(FIMDB_FILE_TABLE_NAME, handle, &mock_directories, "retry note"));

    assert_int_equal(container_lock_taken, 0);
    assert_int_equal(container_lock_depth, 0);
}

// Test: Persist and resync with version increase failure
static void test_fim_recovery_persist_table_and_resync_version_increase_failure(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234; // Mock handle

    // Expect fim_db_increase_each_entry_version to fail
    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, -1);

    // Expect one merror call when version increase fails
    expect_any(__wrap__merror, formatted_msg);

    // Call the function - should return early without calling other functions
    fim_recovery_persist_table_and_resync(FIMDB_FILE_TABLE_NAME, handle, &mock_directories, "retry note");

    // Function should return early without crashing
}

// Test: Persist and resync with NULL items (error case)
static void test_fim_recovery_persist_table_and_resync_null_items(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234; // Mock handle

    // Expect fim_db_increase_each_entry_version call (called first)
    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, 0);

    // Expect fim_db_get_every_element to return NULL (error case)
    expect_string(__wrap_fim_db_get_every_element, table_name, FIMDB_FILE_TABLE_NAME);
    expect_string(__wrap_fim_db_get_every_element, row_filter, "WHERE sync=1");
    will_return(__wrap_fim_db_get_every_element, NULL);

    // Expect one merror call when items is NULL
    expect_any(__wrap__merror, formatted_msg);

    // Call the function - should handle NULL gracefully (no sync call expected)
    fim_recovery_persist_table_and_resync(FIMDB_FILE_TABLE_NAME, handle, &mock_directories, "retry note");

    // Function should return early without crashing
}

// A failed clear is logged as a warning, not an error, and says why. Called directly (as the
// integrity check does, which retries only after a whole integrity_interval) there is no tolerance
// for a manager that is not ready: the first failure already warns. Nothing is persisted or synced
// after it.
static void test_fim_recovery_persist_table_and_resync_data_clean_failure(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234; // Mock handle

    cJSON* test_items = cJSON_CreateArray();
    cJSON* item = cJSON_CreateObject();
    cJSON_AddStringToObject(item, "path", "/tmp/test.txt");
    cJSON_AddStringToObject(item, "checksum", "abc123");
    cJSON_AddNumberToObject(item, "version", 1);
    cJSON_AddItemToArray(test_items, item);

    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, 0);

    expect_string(__wrap_fim_db_get_every_element, table_name, FIMDB_FILE_TABLE_NAME);
    expect_string(__wrap_fim_db_get_every_element, row_filter, "WHERE sync=1");
    will_return(__wrap_fim_db_get_every_element, test_items);

    expect_data_clean(handle, &data_clean_manager_not_ready);

    expect_string(__wrap__mwarn, formatted_msg,
                  "Failed to clear index '" FIM_FILES_SYNC_INDEX "' before recovery resync for table "
                  FIMDB_FILE_TABLE_NAME " (Failed to communicate with the manager); retry note");

    // No asp_persist_diff expectation: reaching it would be the bug.
    assert_false(fim_recovery_persist_table_and_resync(FIMDB_FILE_TABLE_NAME, handle, &mock_directories, "retry note"));
}

// Test: Check if full sync required - checksum mismatch
static void test_fim_recovery_check_if_full_sync_required_mismatch(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234; // Mock handle
    char* test_checksum = strdup("test_checksum_123");

    expect_any_always(__wrap__mdebug1, formatted_msg);

    // Expect fim_db_calculate_table_checksum call
    expect_string(__wrap_fim_db_calculate_table_checksum, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_calculate_table_checksum, test_checksum);

    // Expect asp_requires_full_sync call - mismatch
    IntegrityCheckResult_t mismatch = {0};
    mismatch.status = INTEGRITY_CHECK_MISMATCH;
    expect_value(__wrap_asp_requires_full_sync, handle, handle);
    expect_string(__wrap_asp_requires_full_sync, index, FIM_FILES_SYNC_INDEX);
    expect_string(__wrap_asp_requires_full_sync, checksum, test_checksum);
    will_return(__wrap_asp_requires_full_sync, &mismatch);

    IntegrityCheckResult_t result = fim_recovery_check_if_full_sync_required(FIMDB_FILE_TABLE_NAME, handle);

    // Full sync required
    assert_int_equal(result.status, INTEGRITY_CHECK_MISMATCH);
}

// Test: Check if full sync required - checksum match
static void test_fim_recovery_check_if_full_sync_required_match(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234; // Mock handle
    char* test_checksum = strdup("test_checksum_456");

    expect_any_always(__wrap__mdebug1, formatted_msg);

    // Expect fim_db_calculate_table_checksum call
    expect_string(__wrap_fim_db_calculate_table_checksum, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_calculate_table_checksum, test_checksum);

    // Expect asp_requires_full_sync call - match
    IntegrityCheckResult_t valid = {0};
    valid.status = INTEGRITY_CHECK_VALID;
    expect_value(__wrap_asp_requires_full_sync, handle, handle);
    expect_string(__wrap_asp_requires_full_sync, index, FIM_FILES_SYNC_INDEX);
    expect_string(__wrap_asp_requires_full_sync, checksum, test_checksum);
    will_return(__wrap_asp_requires_full_sync, &valid);

    IntegrityCheckResult_t result = fim_recovery_check_if_full_sync_required(FIMDB_FILE_TABLE_NAME, handle);

    // Delta sync sufficient
    assert_int_equal(result.status, INTEGRITY_CHECK_VALID);
}

// Test: Check if full sync required - NULL checksum (error)
static void test_fim_recovery_check_if_full_sync_required_null_checksum(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234; // Mock handle

    expect_any_always(__wrap__merror, formatted_msg);
    expect_any_always(__wrap__mdebug1, formatted_msg);

    // Expect fim_db_calculate_table_checksum to return NULL (error)
    expect_string(__wrap_fim_db_calculate_table_checksum, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_calculate_table_checksum, NULL);

    IntegrityCheckResult_t result = fim_recovery_check_if_full_sync_required(FIMDB_FILE_TABLE_NAME, handle);

    // A checksum that could not be computed checked nothing, so it must not read as valid
    assert_int_equal(result.status, INTEGRITY_CHECK_NOT_CHECKED);
    assert_string_not_equal(result.failure_reason, "");
}

// Test (#36134): Persist and resync skips rows whose path is no longer in the configuration.
// Two items are returned by the DB; the first is "orphaned" (config lookup returns NULL) and
// must be skipped silently; the second still has a config and must follow the normal path.
static void test_fim_recovery_persist_table_and_resync_skips_orphan_paths(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__mdebug2, formatted_msg);

    cJSON* test_items = cJSON_CreateArray();

    cJSON* orphan_item = cJSON_CreateObject();
    cJSON_AddStringToObject(orphan_item, "path", "/home/vagrant/orphan.txt");
    cJSON_AddStringToObject(orphan_item, "checksum", "orphan-sha");
    cJSON_AddNumberToObject(orphan_item, "version", 1);
    cJSON_AddNumberToObject(orphan_item, "inode", 11111);
    cJSON_AddItemToArray(test_items, orphan_item);

    cJSON* live_item = cJSON_CreateObject();
    cJSON_AddStringToObject(live_item, "path", "/etc/passwd");
    cJSON_AddStringToObject(live_item, "checksum", "live-sha");
    cJSON_AddNumberToObject(live_item, "version", 1);
    cJSON_AddNumberToObject(live_item, "inode", 22222);
    cJSON_AddItemToArray(test_items, live_item);

    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, 0);

    expect_string(__wrap_fim_db_get_every_element, table_name, FIMDB_FILE_TABLE_NAME);
    expect_string(__wrap_fim_db_get_every_element, row_filter, "WHERE sync=1");
    will_return(__wrap_fim_db_get_every_element, test_items);

    expect_data_clean(handle, &data_clean_accepted);

    // Orphaned path: config lookup returns NULL -> row is skipped entirely.
    expect_string(__wrap_fim_configuration_directory, path, "/home/vagrant/orphan.txt");
    will_return(__wrap_fim_configuration_directory, NULL);
    // No build_stateful_event_file / asp_persist_diff expectations for the orphan row.

    // Live path: config lookup returns non-NULL -> normal pipeline.
    expect_string(__wrap_fim_configuration_directory, path, "/etc/passwd");
    will_return(__wrap_fim_configuration_directory, &mock_directory_config);

    expect_string(__wrap_build_stateful_event_file, path, "/etc/passwd");
    cJSON* mock_event = cJSON_CreateObject();
    cJSON_AddStringToObject(mock_event, "type", "file");
    will_return(__wrap_build_stateful_event_file, mock_event);

    will_return(__wrap_schema_validator_is_initialized, false);

    expect_value(__wrap_asp_persist_diff, handle, handle);
    expect_any(__wrap_asp_persist_diff, id);
    expect_value(__wrap_asp_persist_diff, operation, OPERATION_CREATE);
    expect_string(__wrap_asp_persist_diff, index, FIM_FILES_SYNC_INDEX);
    expect_any(__wrap_asp_persist_diff, data);
    expect_value(__wrap_asp_persist_diff, version, 1);

    fim_recovery_persist_table_and_resync(FIMDB_FILE_TABLE_NAME, handle, &mock_directories, "retry note");

    // test_items is freed by the function.
}

// Test: buildFileStatefulEvent with valid data
static void test_buildFileStatefulEvent_success(void **state) {
    (void) state;

    // Create test file_data
    cJSON* file_data = cJSON_CreateObject();
    cJSON_AddStringToObject(file_data, "path", "/tmp/test.txt");
    cJSON_AddNumberToObject(file_data, "inode", 12345);
    cJSON_AddNumberToObject(file_data, "size", 1024);

    // Expect build_stateful_event_file to be called
    expect_string(__wrap_build_stateful_event_file, path, "/tmp/test.txt");
    cJSON* mock_result = cJSON_CreateObject();
    cJSON_AddStringToObject(mock_result, "type", "file");
    will_return(__wrap_build_stateful_event_file, mock_result);

    cJSON* result = buildFileStatefulEvent("/tmp/test.txt", file_data, "abc123", 1, &mock_directories);

    assert_non_null(result);
    // Verify inode was converted to string
    cJSON* inode_item = cJSON_GetObjectItem(file_data, "inode");
    assert_non_null(inode_item);
    assert_true(cJSON_IsString(inode_item));
    assert_string_equal(inode_item->valuestring, "12345");

    cJSON_Delete(file_data);
    cJSON_Delete(result);
}

#ifdef WIN32
// Test: buildRegistryKeyStatefulEvent with valid data
static void test_buildRegistryKeyStatefulEvent_success(void **state) {
    (void) state;

    cJSON* key_data = cJSON_CreateObject();
    cJSON_AddStringToObject(key_data, "path", "HKEY_LOCAL_MACHINE\\Software\\Test");

    // Expect build_stateful_event_registry_key to be called
    expect_string(__wrap_build_stateful_event_registry_key, path, "HKEY_LOCAL_MACHINE\\Software\\Test");
    cJSON* mock_result = cJSON_CreateObject();
    cJSON_AddStringToObject(mock_result, "type", "registry_key");
    will_return(__wrap_build_stateful_event_registry_key, mock_result);

    cJSON* result = buildRegistryKeyStatefulEvent("HKEY_LOCAL_MACHINE\\Software\\Test", key_data, "def456", 1, ARCH_64BIT);

    assert_non_null(result);

    cJSON_Delete(key_data);
    cJSON_Delete(result);
}

// Test: buildRegistryValueStatefulEvent with valid data
static void test_buildRegistryValueStatefulEvent_success(void **state) {
    (void) state;

    cJSON* value_data = cJSON_CreateObject();
    cJSON_AddStringToObject(value_data, "path", "HKEY_LOCAL_MACHINE\\Software\\Test");
    cJSON_AddStringToObject(value_data, "value", "TestValue");

    // Expect build_stateful_event_registry_value to be called
    expect_string(__wrap_build_stateful_event_registry_value, path, "HKEY_LOCAL_MACHINE\\Software\\Test");
    cJSON* mock_result = cJSON_CreateObject();
    cJSON_AddStringToObject(mock_result, "type", "registry_value");
    will_return(__wrap_build_stateful_event_registry_value, mock_result);

    cJSON* result = buildRegistryValueStatefulEvent("HKEY_LOCAL_MACHINE\\Software\\Test", "TestValue", value_data, "ghi789", 1, ARCH_32BIT);

    assert_non_null(result);

    cJSON_Delete(value_data);
    cJSON_Delete(result);
}

// Registry rows are filtered the same way as file rows. The orphaned key (its path
// is no longer under any configured <windows_registry> entry) must be skipped before reaching
// buildRegistryKeyStatefulEvent, which would otherwise build an event with a NULL configuration.
static void test_fim_recovery_persist_table_and_resync_skips_orphan_registry_keys(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__mdebug2, formatted_msg);

    cJSON* test_items = cJSON_CreateArray();

    cJSON* orphan_item = cJSON_CreateObject();
    cJSON_AddStringToObject(orphan_item, "path", "HKEY_LOCAL_MACHINE\\Security");
    cJSON_AddStringToObject(orphan_item, "checksum", "orphan-sha");
    cJSON_AddNumberToObject(orphan_item, "version", 1);
    cJSON_AddStringToObject(orphan_item, "architecture", "[x32]");
    cJSON_AddItemToArray(test_items, orphan_item);

    cJSON* live_item = cJSON_CreateObject();
    cJSON_AddStringToObject(live_item, "path", "HKEY_LOCAL_MACHINE\\Software\\WazuhLoadTest");
    cJSON_AddStringToObject(live_item, "checksum", "live-sha");
    cJSON_AddNumberToObject(live_item, "version", 1);
    cJSON_AddStringToObject(live_item, "architecture", "[x64]");
    cJSON_AddItemToArray(test_items, live_item);

    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_REGISTRY_KEY_TABLENAME);
    will_return(__wrap_fim_db_increase_each_entry_version, 0);

    expect_string(__wrap_fim_db_get_every_element, table_name, FIMDB_REGISTRY_KEY_TABLENAME);
    expect_string(__wrap_fim_db_get_every_element, row_filter, "WHERE sync=1");
    will_return(__wrap_fim_db_get_every_element, test_items);

    // Expect asp_notify_data_clean_result call (clears the manager's index before resending)
    expect_data_clean(handle, &data_clean_accepted);

    // Orphaned key: config lookup returns NULL -> row is skipped entirely.
    expect_string(__wrap_fim_registry_configuration, key, "HKEY_LOCAL_MACHINE\\Security");
    expect_value(__wrap_fim_registry_configuration, arch, ARCH_32BIT);
    will_return(__wrap_fim_registry_configuration, NULL);
    // No build_stateful_event_registry_key / asp_persist_diff expectations for it.

    // Live key: config lookup returns non-NULL -> normal pipeline.
    expect_string(__wrap_fim_registry_configuration, key, "HKEY_LOCAL_MACHINE\\Software\\WazuhLoadTest");
    expect_value(__wrap_fim_registry_configuration, arch, ARCH_64BIT);
    will_return(__wrap_fim_registry_configuration, &mock_registry_config);

    expect_string(__wrap_build_stateful_event_registry_key, path, "HKEY_LOCAL_MACHINE\\Software\\WazuhLoadTest");
    cJSON* mock_event = cJSON_CreateObject();
    cJSON_AddStringToObject(mock_event, "type", "registry_key");
    will_return(__wrap_build_stateful_event_registry_key, mock_event);

    will_return(__wrap_schema_validator_is_initialized, false);

    expect_value(__wrap_asp_persist_diff, handle, handle);
    expect_any(__wrap_asp_persist_diff, id);
    expect_value(__wrap_asp_persist_diff, operation, OPERATION_CREATE);
    expect_string(__wrap_asp_persist_diff, index, FIM_REGISTRY_KEYS_SYNC_INDEX);
    expect_any(__wrap_asp_persist_diff, data);
    expect_value(__wrap_asp_persist_diff, version, 1);

    fim_recovery_persist_table_and_resync(FIMDB_REGISTRY_KEY_TABLENAME, handle, &mock_directories, "retry note");

    // test_items is freed by the function.
}
#endif // WIN32


// #38601: an agent deleted on the manager re-enrolls under a new id while fim.db -- the
// first-sync marker in it included -- survives untouched, so every later cycle sends a delta
// against a baseline the manager no longer has for this identity. These cases pin the decision
// procedure that repairs it, and above all the two ways it must NOT fire.

// The marker has never been recorded -- every agent on its first cycle after an upgrade. It must
// be adopted in silence: resyncing here would have an in-place fleet upgrade resend every
// agent's whole database at once.
static void test_fim_resync_on_agent_id_change_absent_marker_is_adopted(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    will_return(__wrap_asp_get_agent_id, 1);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 0);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    // Adopted, and nothing more: no version bump, no DataClean, no table resent. Any of those
    // would mean an upgrading fleet resyncs all at once.
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 1);

    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
}

// The id is unchanged: the steady state, and also what a re-enrollment handing back the SAME id
// looks like -- a key rotation, an authd password change, any 401 that is not a deletion. Getting
// this wrong would resync the whole fleet on every credential refresh.
static void test_fim_resync_on_agent_id_change_same_id_is_noop(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    will_return(__wrap_asp_get_agent_id, 7);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 7);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
}

// The provider has published nothing. "Unknown" must never read as "changed", or an agent whose
// metadata has not been published yet would resync on every single cycle. Not even the marker is
// read here.
static void test_fim_resync_on_agent_id_change_unknown_id_is_noop(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    will_return(__wrap_asp_get_agent_id, 0);

    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
}

// The id changed: the table is resent in full and only then are both markers advanced.
static void test_fim_resync_on_agent_id_change_resends_and_records(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);

    will_return(__wrap_asp_get_agent_id, 2);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    // Not resent under this id yet.
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FILE_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    cJSON* test_items = cJSON_CreateArray();
    cJSON* item = cJSON_CreateObject();
    cJSON_AddStringToObject(item, "path", "/tmp/identity.txt");
    cJSON_AddStringToObject(item, "checksum", "abc123");
    cJSON_AddNumberToObject(item, "version", 1);
    cJSON_AddNumberToObject(item, "inode", 12345);
    cJSON_AddItemToArray(test_items, item);

    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, 0);

    expect_string(__wrap_fim_db_get_every_element, table_name, FIMDB_FILE_TABLE_NAME);
    expect_string(__wrap_fim_db_get_every_element, row_filter, "WHERE sync=1");
    will_return(__wrap_fim_db_get_every_element, test_items);

    // The manager accepting this is what makes the markers below honest.
    expect_data_clean(handle, &data_clean_accepted);

    expect_string(__wrap_fim_configuration_directory, path, "/tmp/identity.txt");
    will_return(__wrap_fim_configuration_directory, &mock_directory_config);

    expect_string(__wrap_build_stateful_event_file, path, "/tmp/identity.txt");
    cJSON* mock_event = cJSON_CreateObject();
    cJSON_AddStringToObject(mock_event, "type", "file");
    will_return(__wrap_build_stateful_event_file, mock_event);

    will_return(__wrap_schema_validator_is_initialized, false);

    expect_value(__wrap_asp_persist_diff, handle, handle);
    expect_any(__wrap_asp_persist_diff, id);
    expect_value(__wrap_asp_persist_diff, operation, OPERATION_CREATE);
    expect_string(__wrap_asp_persist_diff, index, FIM_FILES_SYNC_INDEX);
    expect_any(__wrap_asp_persist_diff, data);
    expect_value(__wrap_asp_persist_diff, version, 1);


    // The table's integrity clock, so the checksum loop right after does not resend it again.
#ifdef TEST_WINAGENT
    time_mock_value = 1000000;
#else
    will_return(__wrap_time, 1000000);
#endif
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FIMDB_FILE_TABLE_NAME);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 1000000);

    // The table's own marker, cleared again once every table is done, then the identity marker.
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FILE_TABLE_SYNCED_KEY);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 2);
    expect_string(__wrap_fim_db_try_update_last_sync_time_value, table_name, FILE_TABLE_SYNCED_KEY);
    expect_value(__wrap_fim_db_try_update_last_sync_time_value, value, 0);
    will_return(__wrap_fim_db_try_update_last_sync_time_value, true);
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 2);

    bool recovered[1] = {false};
    assert_true(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, recovered));
    // Queued, not sent: the caller sends it after releasing the scan mutexes.
    assert_true(recovered[0]);
}

// A table that could not be resent records nothing, so the next cycle tries again. Recording it
// would claim the manager holds data it never received.
static void test_fim_resync_on_agent_id_change_failed_table_records_nothing(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__merror, formatted_msg);

    will_return(__wrap_asp_get_agent_id, 2);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FILE_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 0);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    // Fails at the very first step, so nothing reaches the manager.
    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, -1);

    // No fim_db_update_last_sync_time_value expectation: writing one here would be the bug.
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
}


// A failed read is not an answer. Adopting on it would be the worst outcome available: one
// transient busy database in the window right after a re-enrollment would record the new id as
// already synchronized and suppress the resync permanently.
static void test_fim_resync_on_agent_id_change_failed_read_adopts_nothing(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    will_return(__wrap_asp_get_agent_id, 2);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 0);
    will_return(__wrap_fim_db_try_get_last_sync_time, false);

    // No fim_db_update_last_sync_time_value expectation: writing one here would be the bug.
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
}

// Windows drives this loop with three tables, and a failure in one of them used to abandon the
// pass: the tables behind it were skipped this cycle and re-cleared and re-uploaded the next one.
// All three fail at their first step here, so all three must still be attempted -- cmocka fails
// the test on any expectation left unconsumed, which is the assertion.
static void test_fim_resync_on_agent_id_change_continues_past_a_failed_table(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME, FIMDB_REGISTRY_KEY_TABLENAME, FIMDB_REGISTRY_VALUE_TABLENAME};

    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__merror, formatted_msg);

    will_return(__wrap_asp_get_agent_id, 2);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    const char* table_keys[] = {FILE_TABLE_SYNCED_KEY, REGISTRY_KEY_TABLE_SYNCED_KEY, REGISTRY_VALUE_TABLE_SYNCED_KEY};

    for (int i = 0; i < 3; i++) {
        expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, table_keys[i]);
        will_return(__wrap_fim_db_try_get_last_sync_time, 0);
        will_return(__wrap_fim_db_try_get_last_sync_time, true);

        expect_string(__wrap_fim_db_increase_each_entry_version, table_name, tables[i]);
        will_return(__wrap_fim_db_increase_each_entry_version, -1);
    }

    // No fim_db_update_last_sync_time_value expectation: not one table reached the manager.
    bool recovered[3] = {false, false, false};
    assert_false(fim_resync_on_agent_id_change(handle, tables, 3, &mock_directories, recovered));
    assert_false(recovered[0] || recovered[1] || recovered[2]);
}

// A pass cut short earlier left some tables resent under this id. The next pass leaves those
// alone and works only on the rest; a failed read of a table's marker counts as "not done".
static void test_fim_resync_on_agent_id_change_resumes_with_the_pending_tables(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME, FIMDB_REGISTRY_KEY_TABLENAME, FIMDB_REGISTRY_VALUE_TABLENAME};

    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__merror, formatted_msg);

    will_return(__wrap_asp_get_agent_id, 2);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    // Already resent under agent 2: no version bump, no DataClean for it.
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FILE_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 2);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    // Resent under the previous id only: attempted.
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, REGISTRY_KEY_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);
    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_REGISTRY_KEY_TABLENAME);
    will_return(__wrap_fim_db_increase_each_entry_version, -1);

    // Unreadable marker: attempted too.
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, REGISTRY_VALUE_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 0);
    will_return(__wrap_fim_db_try_get_last_sync_time, false);
    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_REGISTRY_VALUE_TABLENAME);
    will_return(__wrap_fim_db_increase_each_entry_version, -1);

    // No fim_db_update_last_sync_time_value expectation: neither pending table reached the manager.
    assert_false(fim_resync_on_agent_id_change(handle, tables, 3, &mock_directories, NULL));
}

// A per-table marker that cannot be cleared keeps the identity unrecorded, so the next cycle
// retries instead of leaving a marker that a later enrollment reusing this id would trust.
static void test_fim_resync_on_agent_id_change_failed_marker_reset_records_nothing(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME, FIMDB_REGISTRY_KEY_TABLENAME};

    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__mdebug1, formatted_msg);

    will_return(__wrap_asp_get_agent_id, 2);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FILE_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 2);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, REGISTRY_KEY_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 2);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    expect_string(__wrap_fim_db_try_update_last_sync_time_value, table_name, FILE_TABLE_SYNCED_KEY);
    expect_value(__wrap_fim_db_try_update_last_sync_time_value, value, 0);
    will_return(__wrap_fim_db_try_update_last_sync_time_value, false);

    // No fim_db_update_last_sync_time_value expectation: recording the identity here would be the bug.
    assert_false(fim_resync_on_agent_id_change(handle, tables, 2, &mock_directories, NULL));
}

// A shutdown right after the first table leaves the identity marker alone, and the next pass
// resumes with the second table instead of clearing the first one again.
static void test_fim_resync_on_agent_id_change_pass_cut_by_shutdown_resumes(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME, FIMDB_REGISTRY_KEY_TABLENAME};

    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__merror, formatted_msg);

    // First pass: file_entry is resent, then the shutdown lands.
    will_return(__wrap_asp_get_agent_id, 2);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FILE_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 0);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, REGISTRY_KEY_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 0);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    cJSON* test_items = cJSON_CreateArray();
    cJSON* item = cJSON_CreateObject();
    cJSON_AddStringToObject(item, "path", "/tmp/identity.txt");
    cJSON_AddStringToObject(item, "checksum", "abc123");
    cJSON_AddNumberToObject(item, "version", 1);
    cJSON_AddNumberToObject(item, "inode", 12345);
    cJSON_AddItemToArray(test_items, item);

    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, 0);

    expect_string(__wrap_fim_db_get_every_element, table_name, FIMDB_FILE_TABLE_NAME);
    expect_string(__wrap_fim_db_get_every_element, row_filter, "WHERE sync=1");
    will_return(__wrap_fim_db_get_every_element, test_items);

    expect_data_clean(handle, &data_clean_accepted);

    expect_string(__wrap_fim_configuration_directory, path, "/tmp/identity.txt");
    will_return(__wrap_fim_configuration_directory, &mock_directory_config);

    expect_string(__wrap_build_stateful_event_file, path, "/tmp/identity.txt");
    cJSON* mock_event = cJSON_CreateObject();
    cJSON_AddStringToObject(mock_event, "type", "file");
    will_return(__wrap_build_stateful_event_file, mock_event);

    will_return(__wrap_schema_validator_is_initialized, false);

    expect_value(__wrap_asp_persist_diff, handle, handle);
    expect_any(__wrap_asp_persist_diff, id);
    expect_value(__wrap_asp_persist_diff, operation, OPERATION_CREATE);
    expect_string(__wrap_asp_persist_diff, index, FIM_FILES_SYNC_INDEX);
    expect_any(__wrap_asp_persist_diff, data);
    expect_value(__wrap_asp_persist_diff, version, 1);


#ifdef TEST_WINAGENT
    time_mock_value = 1000000;
#else
    will_return(__wrap_time, 1000000);
#endif
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FIMDB_FILE_TABLE_NAME);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 1000000);
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FILE_TABLE_SYNCED_KEY);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 2);

    // No reset and no identity marker: the pass did not finish.
    shutdown_after_writing = FILE_TABLE_SYNCED_KEY;
    assert_false(fim_resync_on_agent_id_change(handle, tables, 2, &mock_directories, NULL));
    shutdown_after_writing = NULL;
    mock_fim_shutdown = false;

    // Next pass: file_entry is skipped and registry_key is attempted.
    will_return(__wrap_asp_get_agent_id, 2);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FILE_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 2);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, REGISTRY_KEY_TABLE_SYNCED_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 0);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_REGISTRY_KEY_TABLENAME);
    will_return(__wrap_fim_db_increase_each_entry_version, -1);

    assert_false(fim_resync_on_agent_id_change(handle, tables, 2, &mock_directories, NULL));
}

// Every table was resent under this id by earlier, unfinished passes: nothing is cleared or sent
// again, and the identity marker is finally recorded.
static void test_fim_resync_on_agent_id_change_records_when_every_table_was_resent_earlier(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME, FIMDB_REGISTRY_KEY_TABLENAME, FIMDB_REGISTRY_VALUE_TABLENAME};
    const char* table_keys[] = {FILE_TABLE_SYNCED_KEY, REGISTRY_KEY_TABLE_SYNCED_KEY, REGISTRY_VALUE_TABLE_SYNCED_KEY};

    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__mdebug1, formatted_msg);

    will_return(__wrap_asp_get_agent_id, 2);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    for (int i = 0; i < 3; i++) {
        expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, table_keys[i]);
        will_return(__wrap_fim_db_try_get_last_sync_time, 2);
        will_return(__wrap_fim_db_try_get_last_sync_time, true);
    }

    // The per-table markers are cleared before the identity marker is recorded.
    for (int i = 0; i < 3; i++) {
        expect_string(__wrap_fim_db_try_update_last_sync_time_value, table_name, table_keys[i]);
        expect_value(__wrap_fim_db_try_update_last_sync_time_value, value, 0);
        will_return(__wrap_fim_db_try_update_last_sync_time_value, true);
    }

    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 2);

    assert_true(fim_resync_on_agent_id_change(handle, tables, 3, &mock_directories, NULL));
}

// "Nothing recorded" is also what a read gets once the database is stopping: FIMDB::executeQuery
// answers with a silent no-op, and that arrives here as a clean read of an empty row. Adopting on
// it would record an id nothing was ever sent under.
static void test_fim_resync_on_agent_id_change_absent_marker_not_adopted_while_stopping(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    will_return(__wrap_asp_get_agent_id, 3);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 0);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    mock_fim_shutdown = true;
    // No fim_db_update_last_sync_time_value expectation: adopting here would be the bug.
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
    mock_fim_shutdown = false;
}

/* fim_recovery_run_integrity_checks(): one table, due (last checked two intervals ago). Each case
 * scripts the interval check, the checksum, and the protocol's answer; the stamp is an expectation
 * only where the table must be stamped. */
#define RUN_CHECKS_NOW ((int64_t)1000000)
#define RUN_CHECKS_INTERVAL ((int64_t)86400)

static void expect_table_due_and_checked(AgentSyncProtocolHandle* handle, IntegrityCheckResult_t* answer) {
#ifdef TEST_WINAGENT
    time_mock_value = RUN_CHECKS_NOW;
#else
    will_return_always(__wrap_time, RUN_CHECKS_NOW);
#endif
    expect_string(__wrap_fim_db_get_last_sync_time, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_get_last_sync_time, RUN_CHECKS_NOW - 2 * RUN_CHECKS_INTERVAL);

    expect_string(__wrap_fim_db_calculate_table_checksum, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_calculate_table_checksum, strdup("run_checks_checksum"));

    expect_value(__wrap_asp_requires_full_sync, handle, handle);
    expect_string(__wrap_asp_requires_full_sync, index, FIM_FILES_SYNC_INDEX);
    expect_string(__wrap_asp_requires_full_sync, checksum, "run_checks_checksum");
    will_return(__wrap_asp_requires_full_sync, answer);
}

/* Same as expect_table_due_and_checked(), for a second table in the same pass: the clock is already
 * scripted. */
static void expect_another_table_due_and_checked(AgentSyncProtocolHandle* handle, IntegrityCheckResult_t* answer) {
    expect_string(__wrap_fim_db_get_last_sync_time, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_get_last_sync_time, RUN_CHECKS_NOW - 2 * RUN_CHECKS_INTERVAL);

    expect_string(__wrap_fim_db_calculate_table_checksum, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_calculate_table_checksum, strdup("run_checks_checksum"));

    expect_value(__wrap_asp_requires_full_sync, handle, handle);
    expect_string(__wrap_asp_requires_full_sync, index, FIM_FILES_SYNC_INDEX);
    expect_string(__wrap_asp_requires_full_sync, checksum, "run_checks_checksum");
    will_return(__wrap_asp_requires_full_sync, answer);
}

/* A mismatch's recovery up to the DataClean, with nothing to resend. */
static void expect_recovery_until_data_clean(AgentSyncProtocolHandle* handle, SyncModuleResult_t* answer) {
    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, 0);
    expect_string(__wrap_fim_db_get_every_element, table_name, FIMDB_FILE_TABLE_NAME);
    expect_string(__wrap_fim_db_get_every_element, row_filter, "WHERE sync=1");
    will_return(__wrap_fim_db_get_every_element, cJSON_CreateArray());
    expect_data_clean(handle, answer);
}

static void expect_table_stamped(void) {
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FIMDB_FILE_TABLE_NAME);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, RUN_CHECKS_NOW);
}

// A check that could not run still counts the table as checked for this interval, but says so --
// once, with the reason -- instead of passing for a valid checksum.
static void test_fim_recovery_run_integrity_checks_unchecked_table_is_stamped_and_reported(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    IntegrityCheckResult_t not_checked = {0};
    not_checked.status = INTEGRITY_CHECK_NOT_CHECKED;
    not_checked.manager_not_ready = true;
    snprintf(not_checked.failure_reason, sizeof(not_checked.failure_reason), "Failed to communicate with the manager.");

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_table_due_and_checked(handle, &not_checked);
    expect_table_stamped();
    expect_string(__wrap__mwarn, formatted_msg,
                  "Integrity check could not be performed for 1 table(s): " FIM_FILES_SYNC_INDEX
                  " (Failed to communicate with the manager); they will be checked again in the next "
                  "integrity_interval (24h).");

    fim_recovery_run_integrity_checks(handle, tables, 1, &mock_directories, RUN_CHECKS_INTERVAL, NULL);
}

// A shutdown in the middle of a check is not a failed check: the table is left unstamped so it is
// checked after the restart, and a mismatch the manager had already reported is mentioned.
static void test_fim_recovery_run_integrity_checks_stop_during_check_leaves_table_unstamped(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    IntegrityCheckResult_t stopped = {0};
    stopped.status = INTEGRITY_CHECK_NOT_CHECKED;
    stopped.stopped = true;
    stopped.mismatch_unconfirmed = true;
    snprintf(stopped.failure_reason, sizeof(stopped.failure_reason), "Module is stopping.");

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_table_due_and_checked(handle, &stopped);
    // No stamp expectation: stamping here is what would hide the table for a whole interval.
    expect_string(__wrap__minfo, formatted_msg,
                  "Integrity check for " FIM_FILES_SYNC_INDEX " interrupted: module is stopping; a checksum "
                  "mismatch reported by the manager was not confirmed. It will be checked again after the restart.");

    fim_recovery_run_integrity_checks(handle, tables, 1, &mock_directories, RUN_CHECKS_INTERVAL, NULL);
}

// A recovery that cannot start is retried in the next integrity_interval, like a failed check:
// the table is stamped and the warning says why and when. Even a manager that is not ready warns at
// once here: tolerating it would leave the recovery pending a whole interval at INFO.
static void test_fim_recovery_run_integrity_checks_refused_data_clean_stamps(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    IntegrityCheckResult_t mismatch = {0};
    mismatch.status = INTEGRITY_CHECK_MISMATCH;

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_table_due_and_checked(handle, &mismatch);
    expect_string(__wrap__minfo, formatted_msg,
                  "Checksum mismatch confirmed for " FIM_FILES_SYNC_INDEX
                  "; starting recovery (index cleanup and full resend).");

    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, 0);
    expect_string(__wrap_fim_db_get_every_element, table_name, FIMDB_FILE_TABLE_NAME);
    expect_string(__wrap_fim_db_get_every_element, row_filter, "WHERE sync=1");
    will_return(__wrap_fim_db_get_every_element, cJSON_CreateArray());
    expect_data_clean(handle, &data_clean_manager_not_ready);
    expect_string(__wrap__mwarn, formatted_msg,
                  "Failed to clear index '" FIM_FILES_SYNC_INDEX "' before recovery resync for table " FIMDB_FILE_TABLE_NAME
                  " (Failed to communicate with the manager); it will be retried in the next integrity_interval (24h)");

    expect_table_stamped();

    fim_recovery_run_integrity_checks(handle, tables, 1, &mock_directories, RUN_CHECKS_INTERVAL, NULL);
}

// A valid checksum stamps the table and reports nothing above DEBUG.
static void test_fim_recovery_run_integrity_checks_valid_table_is_stamped_quietly(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    IntegrityCheckResult_t valid = {0};
    valid.status = INTEGRITY_CHECK_VALID;

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_table_due_and_checked(handle, &valid);
    expect_table_stamped();
    // No _minfo/_mwarn expectation: either one would fail the case.

    fim_recovery_run_integrity_checks(handle, tables, 1, &mock_directories, RUN_CHECKS_INTERVAL, NULL);
}

// A confirmed mismatch whose recovery is queued stamps the table and reports it as recovered.
static void test_fim_recovery_run_integrity_checks_recovered_mismatch_is_stamped(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    IntegrityCheckResult_t mismatch = {0};
    mismatch.status = INTEGRITY_CHECK_MISMATCH;

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_table_due_and_checked(handle, &mismatch);
    expect_string(__wrap__minfo, formatted_msg,
                  "Checksum mismatch confirmed for " FIM_FILES_SYNC_INDEX
                  "; starting recovery (index cleanup and full resend).");
    expect_recovery_until_data_clean(handle, &data_clean_accepted);
    expect_table_stamped();

    // Queued for the caller to send after the unlock; nothing is sent from inside the pass.
    bool recovered[1] = {false};
    fim_recovery_run_integrity_checks(handle, tables, 1, &mock_directories, RUN_CHECKS_INTERVAL, recovered);
    assert_true(recovered[0]);
}

// Every table left unchecked goes into one WARNING, each with its reason; a mismatch the manager
// had reported before the failure is named. Linux FIM has a single table with a sync index, so the
// same table stands in for two.
static void test_fim_recovery_run_integrity_checks_unchecked_tables_share_one_warning(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME, FIMDB_FILE_TABLE_NAME};

    IntegrityCheckResult_t after_mismatch = {0};
    after_mismatch.status = INTEGRITY_CHECK_NOT_CHECKED;
    after_mismatch.manager_not_ready = true;
    after_mismatch.mismatch_unconfirmed = true;
    snprintf(after_mismatch.failure_reason, sizeof(after_mismatch.failure_reason),
             "Failed to communicate with the manager.");

    IntegrityCheckResult_t timed_out = {0};
    timed_out.status = INTEGRITY_CHECK_NOT_CHECKED;
    snprintf(timed_out.failure_reason, sizeof(timed_out.failure_reason), "Timed out waiting for manager response.");

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_table_due_and_checked(handle, &after_mismatch);
    expect_table_stamped();
    expect_another_table_due_and_checked(handle, &timed_out);
    expect_table_stamped();
    expect_string(__wrap__mwarn, formatted_msg,
                  "Integrity check could not be performed for 2 table(s): " FIM_FILES_SYNC_INDEX
                  " (Failed to communicate with the manager, after a checksum mismatch reported by the manager), "
                  FIM_FILES_SYNC_INDEX " (Timed out waiting for manager response); they will be checked again in "
                  "the next integrity_interval (24h).");

    fim_recovery_run_integrity_checks(handle, tables, 2, &mock_directories, RUN_CHECKS_INTERVAL, NULL);
}

// A shutdown that makes the DataClean fail leaves the confirmed mismatch unstamped, so it is
// recovered after the restart, and ends the pass.
static void test_fim_recovery_run_integrity_checks_stop_during_data_clean_leaves_table_unstamped(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME, FIMDB_FILE_TABLE_NAME};

    IntegrityCheckResult_t mismatch = {0};
    mismatch.status = INTEGRITY_CHECK_MISMATCH;

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_table_due_and_checked(handle, &mismatch);
    expect_string(__wrap__minfo, formatted_msg,
                  "Checksum mismatch confirmed for " FIM_FILES_SYNC_INDEX
                  "; starting recovery (index cleanup and full resend).");
    expect_recovery_until_data_clean(handle, &data_clean_manager_not_ready);
    expect_string(__wrap__minfo, formatted_msg,
                  "Recovery of index '" FIM_FILES_SYNC_INDEX "' interrupted: module is stopping.");
    // No stamp and no second table: either one would fail the case.

    mock_fim_shutdown_after_calls = 1; // The pass starts; the DataClean failure finds the shutdown.
    fim_recovery_run_integrity_checks(handle, tables, 2, &mock_directories, RUN_CHECKS_INTERVAL, NULL);
    mock_fim_shutdown_after_calls = 0;
    mock_fim_shutdown = false;
}

// A shutdown before the pass starts checks nothing and stamps nothing.
static void test_fim_recovery_run_integrity_checks_shutdown_checks_nothing(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    mock_fim_shutdown = true;
    fim_recovery_run_integrity_checks(handle, tables, 1, &mock_directories, RUN_CHECKS_INTERVAL, NULL);
    mock_fim_shutdown = false;
}

/* fim_recovery_sync_recovered_tables(): sends what this cycle's recoveries queued, once, and reports
 * each recovered index. Linux FIM has a single table with a sync index, so the same table stands in
 * for two where a case needs more than one. */
static void expect_recovery_sync(AgentSyncProtocolHandle* handle, SyncModuleResult_t* result) {
    expect_string(__wrap__mdebug1, formatted_msg, "Starting recovery synchronization...");
    expect_value(__wrap_asp_sync_module, handle, handle);
    expect_value(__wrap_asp_sync_module, mode, MODE_DELTA);
    __wrap_asp_sync_module_use_full_result(true);
    will_return(__wrap_asp_sync_module, result);
}

// No table was recovered: nothing is sent and nothing is logged.
static void test_fim_recovery_sync_recovered_tables_nothing_recovered(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    bool recovered[1] = {false};

    fim_recovery_sync_recovered_tables(handle, tables, 1, recovered);
}

// The queue ran dry within the cycle: the recovery is complete.
static void test_fim_recovery_sync_recovered_tables_completed(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    bool recovered[1] = {true};
    SyncModuleResult_t result = {0};
    result.success = true;
    result.sent_anything = true;

    expect_recovery_sync(handle, &result);
    expect_string(__wrap__minfo, formatted_msg, "Recovery of index '" FIM_FILES_SYNC_INDEX "' completed.");

    fim_recovery_sync_recovered_tables(handle, tables, 1, recovered);
    __wrap_asp_sync_module_use_full_result(false);
}

// The cycle stopped at its block limit: completed, but it says entries are still queued instead of
// implying the manager has all of them.
static void test_fim_recovery_sync_recovered_tables_block_limit_reports_queued_entries(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    bool recovered[1] = {true};
    SyncModuleResult_t result = {0};
    result.success = true;
    result.sent_anything = true;
    result.reached_block_limit = true;

    expect_recovery_sync(handle, &result);
    expect_string(__wrap__minfo, formatted_msg,
                  "Recovery of index '" FIM_FILES_SYNC_INDEX "' completed; some entries are still queued and "
                  "will be sent in the next synchronization.");

    fim_recovery_sync_recovered_tables(handle, tables, 1, recovered);
    __wrap_asp_sync_module_use_full_result(false);
}

// A failed send leaves the rows queued for the regular cycle, and says why.
static void test_fim_recovery_sync_recovered_tables_failed_sync(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    bool recovered[1] = {true};
    SyncModuleResult_t result = {0};
    result.success = false;
    snprintf(result.failure_reason, sizeof(result.failure_reason), "Failed to communicate with the manager.");

    expect_recovery_sync(handle, &result);
    expect_string(__wrap__minfo, formatted_msg,
                  "Recovery of index '" FIM_FILES_SYNC_INDEX "' did not finish sending (Failed to communicate "
                  "with the manager); the queued rows will be delivered by the next regular synchronization.");

    fim_recovery_sync_recovered_tables(handle, tables, 1, recovered);
    __wrap_asp_sync_module_use_full_result(false);
}

// A stop between two blocks ends the cycle with success set (blocks were already sent) and below
// the block limit: it is reported as interrupted, not completed.
static void test_fim_recovery_sync_recovered_tables_stop_between_blocks(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    bool recovered[1] = {true};
    SyncModuleResult_t result = {0};
    result.success = true;
    result.sent_anything = true;
    result.stopped = true;

    expect_recovery_sync(handle, &result);
    expect_string(__wrap__minfo, formatted_msg,
                  "Recovery of index '" FIM_FILES_SYNC_INDEX "' interrupted: module is stopping. The queued entries "
                  "will be sent by a later synchronization.");

    fim_recovery_sync_recovered_tables(handle, tables, 1, recovered);
    __wrap_asp_sync_module_use_full_result(false);
}

// A stop during a session fails it: reported as interrupted, not as a failed send.
static void test_fim_recovery_sync_recovered_tables_stop_during_session(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    bool recovered[1] = {true};
    SyncModuleResult_t result = {0};
    result.success = false;
    result.stopped = true;
    snprintf(result.failure_reason, sizeof(result.failure_reason), "Synchronization interrupted.");

    expect_recovery_sync(handle, &result);
    expect_string(__wrap__minfo, formatted_msg,
                  "Recovery of index '" FIM_FILES_SYNC_INDEX "' interrupted: module is stopping. The queued entries "
                  "will be sent by a later synchronization.");

    fim_recovery_sync_recovered_tables(handle, tables, 1, recovered);
    __wrap_asp_sync_module_use_full_result(false);
}

// One cycle covers every recovered table, and only the recovered ones are reported.
static void test_fim_recovery_sync_recovered_tables_one_sync_for_every_table(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME, FIMDB_FILE_TABLE_NAME, FIMDB_FILE_TABLE_NAME};
    bool recovered[3] = {true, false, true};
    SyncModuleResult_t result = {0};
    result.success = true;
    result.sent_anything = true;

    // A single asp_sync_module expectation: a second call would fail the case.
    expect_recovery_sync(handle, &result);
    expect_string(__wrap__minfo, formatted_msg, "Recovery of index '" FIM_FILES_SYNC_INDEX "' completed.");
    expect_string(__wrap__minfo, formatted_msg, "Recovery of index '" FIM_FILES_SYNC_INDEX "' completed.");

    fim_recovery_sync_recovered_tables(handle, tables, 3, recovered);
    __wrap_asp_sync_module_use_full_result(false);
}

// Once a shutdown is in progress nothing is sent; the rows stay queued for a later cycle.
static void test_fim_recovery_sync_recovered_tables_shutdown_sends_nothing(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    bool recovered[1] = {true};

    expect_string(__wrap__minfo, formatted_msg,
                  "Recovery of index '" FIM_FILES_SYNC_INDEX "' interrupted: module is stopping. The queued entries "
                  "will be sent by a later synchronization.");

    mock_fim_shutdown = true;
    fim_recovery_sync_recovered_tables(handle, tables, 1, recovered);
    mock_fim_shutdown = false;
}

/* fim_resync_on_agent_id_change(): the manager-not-ready tolerance of the DataClean. Every pass
 * resends from agent 1 to agent 2 unless it says otherwise. The tolerance count is per pass and lives
 * across calls, so each case starts, in its setup, from a pass that completes the transition and
 * resets it: a case that fails halfway cannot hand its count to the next one. */
#define IDENTITY_PASS_STARTED_TO(id) \
    "FIM was last synchronized as agent 1, now running as agent " #id ". Resending every monitored entry."
#define IDENTITY_PASS_STARTED IDENTITY_PASS_STARTED_TO(2)
#define IDENTITY_PASS_RESUMED                                                                                \
    "FIM was last synchronized as agent 1, now running as agent 2. Resuming the resend with the tables not " \
    "yet sent under this id."
#define IDENTITY_TABLE_SKIPPED "FIM table '" FIMDB_FILE_TABLE_NAME "' was already resent under agent 2; skipping it."
#define IDENTITY_CLEAR_DEFERRED_BECAUSE(reason)                                                              \
    "Clearing index '" FIM_FILES_SYNC_INDEX "' before recovery resync for table " FIMDB_FILE_TABLE_NAME     \
    " deferred (" reason "); it will be retried on the next sync cycle"
#define IDENTITY_CLEAR_DEFERRED IDENTITY_CLEAR_DEFERRED_BECAUSE("Failed to communicate with the manager")
#define IDENTITY_CLEAR_FAILED_IN_A_ROW_BECAUSE(n, reason)                                                    \
    "Failed to clear index '" FIM_FILES_SYNC_INDEX "' before recovery resync for table " FIMDB_FILE_TABLE_NAME \
    " in " #n " sync cycles in a row (" reason "); it will be retried on the next sync cycle"
#define IDENTITY_CLEAR_FAILED_IN_A_ROW(n) \
    IDENTITY_CLEAR_FAILED_IN_A_ROW_BECAUSE(n, "Failed to communicate with the manager")
#define IDENTITY_CLEAR_REJECTED                                                                              \
    "Failed to clear index '" FIM_FILES_SYNC_INDEX "' before recovery resync for table " FIMDB_FILE_TABLE_NAME \
    " (Manager rejected the session); it will be retried on the next sync cycle"

static SyncModuleResult_t data_clean_rejected = { .failure_reason = "Manager rejected the session." };

/* The start of an identity pass towards agent_id over table_count file_entry tables. resent, when not
 * NULL, says which of them an earlier pass already resent under agent_id; started_msg is the INFO the
 * pass opens with, which says whether it resumes. */
static void expect_identity_pass_started_to(long agent_id, const char* started_msg, int table_count,
                                            const bool* resent) {
    will_return(__wrap_asp_get_agent_id, agent_id);

    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);

    for (int i = 0; i < table_count; i++) {
        expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FILE_TABLE_SYNCED_KEY);
        will_return(__wrap_fim_db_try_get_last_sync_time, resent && resent[i] ? agent_id : 0);
        will_return(__wrap_fim_db_try_get_last_sync_time, true);
    }

    expect_string(__wrap__minfo, formatted_msg, started_msg);
}

/* The start of an identity pass towards agent 2 over table_count file_entry tables, none resent yet. */
static void expect_identity_pass_started(int table_count) {
    expect_identity_pass_started_to(2, IDENTITY_PASS_STARTED, table_count, NULL);
}

/* A file_entry table of a pass towards agent 2 whose DataClean the manager accepts, with nothing to
 * queue: the table is stamped and marked as resent under agent 2. */
static void expect_identity_table_resent(AgentSyncProtocolHandle* handle) {
    expect_recovery_until_data_clean(handle, &data_clean_accepted);
    expect_string(__wrap__mdebug1, formatted_msg, "Persisted 0 recovery items");
#ifdef TEST_WINAGENT
    time_mock_value = 1000000;
#else
    will_return(__wrap_time, 1000000);
#endif
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FIMDB_FILE_TABLE_NAME);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 1000000);
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FILE_TABLE_SYNCED_KEY);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 2);
}

/* A one-table identity pass whose DataClean is refused by answer, which the manager or the sync intake
 * was not ready for, logged as the INFO deferred_msg or, when warn_in_a_row is not NULL, as that
 * WARNING. The message is queued after the pass start's own INFO, since CMocka checks a wrapper's
 * expected values in order. */
static void identity_pass_refused(AgentSyncProtocolHandle* handle, char** tables, SyncModuleResult_t* answer,
                                  const char* deferred_msg, const char* warn_in_a_row) {
    expect_identity_pass_started(1);
    expect_recovery_until_data_clean(handle, answer);
    if (warn_in_a_row) {
        expect_string(__wrap__mwarn, formatted_msg, warn_in_a_row);
    } else {
        expect_string(__wrap__minfo, formatted_msg, deferred_msg);
    }
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
}

/* A one-table identity pass whose DataClean the manager is not ready for. */
static void identity_pass_not_ready(AgentSyncProtocolHandle* handle, char** tables, const char* warn_in_a_row) {
    identity_pass_refused(handle, tables, &data_clean_manager_not_ready, IDENTITY_CLEAR_DEFERRED, warn_in_a_row);
}

/* A one-table identity pass that fails before reaching the DataClean: the manager was not asked, so the
 * pass says nothing about it, and the tolerance count stays as it is. */
static void identity_pass_failing_before_data_clean(AgentSyncProtocolHandle* handle, char** tables) {
    expect_identity_pass_started(1);
    expect_string(__wrap_fim_db_increase_each_entry_version, table_name, FIMDB_FILE_TABLE_NAME);
    will_return(__wrap_fim_db_increase_each_entry_version, -1);
    expect_string(__wrap__merror, formatted_msg,
                  "Failed to increase version for each entry in " FIMDB_FILE_TABLE_NAME
                  "; it will be retried on the next sync cycle");
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
}

/* A one-table identity pass towards agent 2 that finds the table already resent under it: no DataClean
 * is needed, so the pass fails nothing, records the identity and ends any not-ready streak. */
static void identity_pass_completing(AgentSyncProtocolHandle* handle, char** tables) {
    const bool resent[] = {true};

    expect_identity_pass_started_to(2, IDENTITY_PASS_RESUMED, 1, resent);
    expect_string(__wrap__mdebug1, formatted_msg, IDENTITY_TABLE_SKIPPED);
    expect_string(__wrap_fim_db_try_update_last_sync_time_value, table_name, FILE_TABLE_SYNCED_KEY);
    expect_value(__wrap_fim_db_try_update_last_sync_time_value, value, 0);
    will_return(__wrap_fim_db_try_update_last_sync_time_value, true);
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 2);
    assert_true(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
}

static int setup_not_ready_count_reset(void **state) {
    (void) state;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    identity_pass_completing((AgentSyncProtocolHandle*)0x1234, tables);
    return 0;
}

// A busy manager answers the identity resync's DataClean with 503 for a few cycles: INFO, with the
// reason, while it is within the tolerance the periodic sync applies, and WARNING once it is not.
// Only a pass with nothing left to do ends the streak. A pass that failed for another reason -- a local
// database error, or a DataClean the manager refused for some other cause -- does not show the manager
// is ready, so alternating one with the 503s must not keep them below the WARNING.
static void test_fim_resync_on_agent_id_change_not_ready_manager_is_tolerated(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    for (unsigned int pass = 1; pass <= SYNC_MANAGER_NOT_READY_TOLERANCE; pass++) {
        identity_pass_not_ready(handle, tables, NULL);
    }

    identity_pass_not_ready(handle, tables, IDENTITY_CLEAR_FAILED_IN_A_ROW(4));

    identity_pass_failing_before_data_clean(handle, tables);
    identity_pass_not_ready(handle, tables, IDENTITY_CLEAR_FAILED_IN_A_ROW(5));

    expect_identity_pass_started(1);
    expect_recovery_until_data_clean(handle, &data_clean_rejected);
    expect_string(__wrap__mwarn, formatted_msg, IDENTITY_CLEAR_REJECTED);
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
    identity_pass_not_ready(handle, tables, IDENTITY_CLEAR_FAILED_IN_A_ROW(6));

    identity_pass_completing(handle, tables);
    identity_pass_not_ready(handle, tables, NULL);

    identity_pass_completing(handle, tables);
}

// A sync intake that is not up yet is tolerated like a manager that is not ready.
static void test_fim_resync_on_agent_id_change_unavailable_intake_is_tolerated(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    SyncModuleResult_t no_intake = {
        .local_transport_unavailable = true, .failure_reason = "Failed to reach the sync intake socket." };

    for (unsigned int pass = 1; pass <= SYNC_MANAGER_NOT_READY_TOLERANCE; pass++) {
        identity_pass_refused(handle, tables, &no_intake,
                              IDENTITY_CLEAR_DEFERRED_BECAUSE("Failed to reach the sync intake socket"), NULL);
    }

    identity_pass_refused(handle, tables, &no_intake, NULL,
                          IDENTITY_CLEAR_FAILED_IN_A_ROW_BECAUSE(4, "Failed to reach the sync intake socket"));

    identity_pass_completing(handle, tables);
}

// The count belongs to the id being resent to. A cycle in which the published id reads as the
// synchronized one again -- a provider that republished the previous id for a moment -- does not end
// the transition, so the count carries on; a later re-enrollment under yet another id starts over,
// instead of logging its first 503 as one more failure in a row.
static void test_fim_resync_on_agent_id_change_not_ready_count_follows_the_target_id(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};

    for (unsigned int pass = 1; pass <= SYNC_MANAGER_NOT_READY_TOLERANCE; pass++) {
        identity_pass_not_ready(handle, tables, NULL);
    }

    // Agent 1 published again: nothing to resend, and the transition towards agent 2 is not over.
    will_return(__wrap_asp_get_agent_id, 1);
    expect_string(__wrap_fim_db_try_get_last_sync_time, table_name, FIM_SYNCED_AGENT_ID_METADATA_KEY);
    will_return(__wrap_fim_db_try_get_last_sync_time, 1);
    will_return(__wrap_fim_db_try_get_last_sync_time, true);
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));

    identity_pass_not_ready(handle, tables, IDENTITY_CLEAR_FAILED_IN_A_ROW(4));

    // Re-enrolled as agent 3 before agent 2 was ever recorded.
    expect_identity_pass_started_to(3, IDENTITY_PASS_STARTED_TO(3), 1, NULL);
    expect_recovery_until_data_clean(handle, &data_clean_manager_not_ready);
    expect_string(__wrap__minfo, formatted_msg, IDENTITY_CLEAR_DEFERRED);
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));

    identity_pass_completing(handle, tables);
}

// A stop says nothing about the manager: a pass cut short by one neither counts towards the
// tolerance nor starts it over.
static void test_fim_resync_on_agent_id_change_stop_keeps_the_not_ready_count(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    SyncModuleResult_t stopped = { .stopped = true, .failure_reason = "Module is stopping." };

    identity_pass_not_ready(handle, tables, NULL);
    identity_pass_not_ready(handle, tables, NULL);

    expect_identity_pass_started(1);
    expect_recovery_until_data_clean(handle, &stopped);
    expect_string(__wrap__minfo, formatted_msg,
                  "Recovery of index '" FIM_FILES_SYNC_INDEX "' interrupted: module is stopping.");
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));

    identity_pass_not_ready(handle, tables, NULL);
    identity_pass_not_ready(handle, tables, IDENTITY_CLEAR_FAILED_IN_A_ROW(4));

    identity_pass_completing(handle, tables);
}

// On Windows a pass clears three indices. The tolerance counts sync cycles, so two passes in which
// all three are refused are still within it; counting each table would have warned on the second.
// Linux FIM has a single table with a sync index, so the same table stands in for three.
static void test_fim_resync_on_agent_id_change_not_ready_counts_once_per_pass(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME, FIMDB_FILE_TABLE_NAME, FIMDB_FILE_TABLE_NAME};

    for (int pass = 0; pass < 2; pass++) {
        expect_identity_pass_started(3);
        for (int i = 0; i < 3; i++) {
            expect_recovery_until_data_clean(handle, &data_clean_manager_not_ready);
            expect_string(__wrap__minfo, formatted_msg, IDENTITY_CLEAR_DEFERRED);
        }
        assert_false(fim_resync_on_agent_id_change(handle, tables, 3, &mock_directories, NULL));
    }

    identity_pass_completing(handle, tables);
}

// The tables of a pass can end differently: on Windows the manager may accept two DataCleans and refuse
// the third. The pass still counts as one not-ready pass -- the tables that did go through neither reset
// the count nor add to it -- and the next passes, which only retry the table left, keep counting.
static void test_fim_resync_on_agent_id_change_not_ready_in_a_mixed_pass(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME, FIMDB_FILE_TABLE_NAME, FIMDB_FILE_TABLE_NAME};
    const bool last_two_resent[] = {false, true, true};

    expect_identity_pass_started(3);
    expect_recovery_until_data_clean(handle, &data_clean_manager_not_ready);
    expect_string(__wrap__minfo, formatted_msg, IDENTITY_CLEAR_DEFERRED);
    expect_identity_table_resent(handle);
    expect_identity_table_resent(handle);
    assert_false(fim_resync_on_agent_id_change(handle, tables, 3, &mock_directories, NULL));

    for (unsigned int pass = 2; pass <= SYNC_MANAGER_NOT_READY_TOLERANCE + 1; pass++) {
        expect_identity_pass_started_to(2, IDENTITY_PASS_RESUMED, 3, last_two_resent);
        expect_recovery_until_data_clean(handle, &data_clean_manager_not_ready);
        if (pass <= SYNC_MANAGER_NOT_READY_TOLERANCE) {
            expect_string(__wrap__minfo, formatted_msg, IDENTITY_CLEAR_DEFERRED);
        } else {
            expect_string(__wrap__mwarn, formatted_msg, IDENTITY_CLEAR_FAILED_IN_A_ROW(4));
        }
        expect_string(__wrap__mdebug1, formatted_msg, IDENTITY_TABLE_SKIPPED);
        expect_string(__wrap__mdebug1, formatted_msg, IDENTITY_TABLE_SKIPPED);
        assert_false(fim_resync_on_agent_id_change(handle, tables, 3, &mock_directories, NULL));
    }

    identity_pass_completing(handle, tables);
}

// Any failure other than a manager that is not ready warns at once, with its reason, even within
// the identity resync's tolerance; one without a reason leaves the parentheses out.
static void test_fim_resync_on_agent_id_change_other_data_clean_failure_warns_at_once(void **state) {
    (void) state;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    char* tables[] = {FIMDB_FILE_TABLE_NAME};
    SyncModuleResult_t no_reason = {0};

    expect_identity_pass_started(1);
    expect_recovery_until_data_clean(handle, &data_clean_rejected);
    expect_string(__wrap__mwarn, formatted_msg, IDENTITY_CLEAR_REJECTED);
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));

    expect_identity_pass_started(1);
    expect_recovery_until_data_clean(handle, &no_reason);
    expect_string(__wrap__mwarn, formatted_msg,
                  "Failed to clear index '" FIM_FILES_SYNC_INDEX "' before recovery resync for table "
                  FIMDB_FILE_TABLE_NAME "; it will be retried on the next sync cycle");
    assert_false(fim_resync_on_agent_id_change(handle, tables, 1, &mock_directories, NULL));
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_fim_recovery_integrity_interval_has_elapsed_first_time),
        cmocka_unit_test(test_fim_recovery_integrity_interval_has_elapsed_not_elapsed),
        cmocka_unit_test(test_fim_recovery_integrity_interval_has_elapsed_elapsed),
        cmocka_unit_test(test_fim_recovery_persist_table_and_resync_success),
        cmocka_unit_test(test_fim_recovery_resync_routes_container_rows_to_handler),
        cmocka_unit_test(test_fim_recovery_resync_skips_container_rows_without_handler),
        cmocka_unit_test(test_fim_recovery_resync_reports_container_row_failure),
        cmocka_unit_test(test_fim_recovery_container_rows_are_handled_under_the_container_lock),
        cmocka_unit_test(test_fim_recovery_half_a_container_lock_pair_is_refused),
        cmocka_unit_test(test_fim_recovery_persist_table_and_resync_version_increase_failure),
        cmocka_unit_test(test_fim_recovery_persist_table_and_resync_null_items),
        cmocka_unit_test(test_fim_recovery_persist_table_and_resync_data_clean_failure),
        cmocka_unit_test(test_fim_recovery_persist_table_and_resync_skips_orphan_paths),
        cmocka_unit_test(test_fim_recovery_check_if_full_sync_required_mismatch),
        cmocka_unit_test(test_fim_recovery_check_if_full_sync_required_match),
        cmocka_unit_test(test_fim_recovery_check_if_full_sync_required_null_checksum),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_absent_marker_is_adopted),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_same_id_is_noop),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_unknown_id_is_noop),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_resends_and_records),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_failed_table_records_nothing),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_failed_read_adopts_nothing),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_continues_past_a_failed_table),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_resumes_with_the_pending_tables),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_pass_cut_by_shutdown_resumes),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_records_when_every_table_was_resent_earlier),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_failed_marker_reset_records_nothing),
        cmocka_unit_test(test_fim_resync_on_agent_id_change_absent_marker_not_adopted_while_stopping),
        cmocka_unit_test_setup(test_fim_resync_on_agent_id_change_not_ready_manager_is_tolerated,
                               setup_not_ready_count_reset),
        cmocka_unit_test_setup(test_fim_resync_on_agent_id_change_stop_keeps_the_not_ready_count,
                               setup_not_ready_count_reset),
        cmocka_unit_test_setup(test_fim_resync_on_agent_id_change_not_ready_counts_once_per_pass,
                               setup_not_ready_count_reset),
        cmocka_unit_test_setup(test_fim_resync_on_agent_id_change_unavailable_intake_is_tolerated,
                               setup_not_ready_count_reset),
        cmocka_unit_test_setup(test_fim_resync_on_agent_id_change_not_ready_count_follows_the_target_id,
                               setup_not_ready_count_reset),
        cmocka_unit_test_setup(test_fim_resync_on_agent_id_change_not_ready_in_a_mixed_pass,
                               setup_not_ready_count_reset),
        cmocka_unit_test_setup(test_fim_resync_on_agent_id_change_other_data_clean_failure_warns_at_once,
                               setup_not_ready_count_reset),
        cmocka_unit_test(test_fim_recovery_run_integrity_checks_unchecked_table_is_stamped_and_reported),
        cmocka_unit_test(test_fim_recovery_run_integrity_checks_stop_during_check_leaves_table_unstamped),
        cmocka_unit_test(test_fim_recovery_run_integrity_checks_refused_data_clean_stamps),
        cmocka_unit_test(test_fim_recovery_run_integrity_checks_shutdown_checks_nothing),
        cmocka_unit_test(test_fim_recovery_run_integrity_checks_valid_table_is_stamped_quietly),
        cmocka_unit_test(test_fim_recovery_run_integrity_checks_recovered_mismatch_is_stamped),
        cmocka_unit_test(test_fim_recovery_run_integrity_checks_unchecked_tables_share_one_warning),
        cmocka_unit_test(test_fim_recovery_run_integrity_checks_stop_during_data_clean_leaves_table_unstamped),
        cmocka_unit_test(test_fim_recovery_sync_recovered_tables_nothing_recovered),
        cmocka_unit_test(test_fim_recovery_sync_recovered_tables_completed),
        cmocka_unit_test(test_fim_recovery_sync_recovered_tables_block_limit_reports_queued_entries),
        cmocka_unit_test(test_fim_recovery_sync_recovered_tables_failed_sync),
        cmocka_unit_test(test_fim_recovery_sync_recovered_tables_stop_between_blocks),
        cmocka_unit_test(test_fim_recovery_sync_recovered_tables_stop_during_session),
        cmocka_unit_test(test_fim_recovery_sync_recovered_tables_one_sync_for_every_table),
        cmocka_unit_test(test_fim_recovery_sync_recovered_tables_shutdown_sends_nothing),
        cmocka_unit_test(test_buildFileStatefulEvent_success),
#ifdef WIN32
        cmocka_unit_test(test_buildRegistryKeyStatefulEvent_success),
        cmocka_unit_test(test_buildRegistryValueStatefulEvent_success),
        cmocka_unit_test(test_fim_recovery_persist_table_and_resync_skips_orphan_registry_keys),
#endif
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
