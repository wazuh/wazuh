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
#include <string.h>

#include "shared.h"
#include "list_op.h"
#include "execd.h"
#include "sqlite3.h"

#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

static char old_cwd[PATH_MAX];
static char tmp_dir[] = "/tmp/test_execd_pending_XXXXXX";

extern char pending_boot[128];
extern bool pending_boot_read;
extern bool pending_load_incomplete;
extern bool pending_stuck;
extern bool pending_resync;
extern char pending_retry_reason[];
extern time_t pending_resync_after;
extern sqlite3 *pending_db;

#define DB EXECD_PENDING_DB
#define TEST_AR AR_BINDIR "/test-ar"

/* Helpers */

static void write_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    assert_non_null(fp);
    assert_int_equal(fputs(content, fp) >= 0, 1);
    fclose(fp);
}

static char *read_file(const char *path) {
    return w_get_file_content(path, OS_SIZE_65536);
}

static bool file_exists(const char *path) {
    return access(path, F_OK) == 0;
}

static timeout_data *new_entry(const char *command, const char *rkey, time_t added, int timeout) {
    timeout_data *entry;
    os_calloc(1, sizeof(timeout_data), entry);
    os_calloc(2, sizeof(char *), entry->command);
    os_strdup(command, entry->command[0]);
    os_strdup("{\"command\":\"disable\"}", entry->parameters);
    os_strdup(rkey, entry->rkey);
    entry->time_of_addition = added;
    entry->time_to_block = timeout;
    return entry;
}

static void free_list(OSList *list) {
    for (OSListNode *node = list->first_node; node; node = node->next) {
        FreeTimeoutEntry((timeout_data *)node->data);
        node->data = NULL;
    }
    OSList_Destroy(list);
}

/* Run SQL on the database through a connection of its own, as another process would */
static void run_sql(const char *sql) {
    sqlite3 *db = NULL;
    assert_int_equal(sqlite3_open(DB, &db), SQLITE_OK);
    char *error = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &error);
    if (rc != SQLITE_OK) {
        fail_msg("%s", error ? error : "sqlite error");
    }
    sqlite3_close(db);
}

/* Rows in the table, read through a connection of its own */
static int count_rows(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int rows = -1;
    assert_int_equal(sqlite3_open_v2(DB, &db, SQLITE_OPEN_READONLY, NULL), SQLITE_OK);
    assert_int_equal(sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM " EXECD_PENDING_TABLE ";", -1, &stmt, NULL), SQLITE_OK);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        rows = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rows;
}

/* A database with the schema and no rows */
static void create_db(void) {
    timeout_data *entry = new_entry(TEST_AR, "seed", 1000, 60);
    assert_int_equal(ExecdPendingAdd(entry), 0);
    assert_int_equal(ExecdPendingDelete("seed"), 0);
    FreeTimeoutEntry(entry);
}

#define INSERT "INSERT INTO " EXECD_PENDING_TABLE " (rkey, command, parameters, added, timeout, boot) VALUES "
#define ROW(key, added, timeout, boot) INSERT "('" key "', '" TEST_AR "', '{}', " #added ", " #timeout ", '" boot "');"

/* Setup / teardown: an installation folder with one active response executable */

static int setup(void **state) {
    pending_load_incomplete = false;
    pending_stuck = false;
    pending_resync = false;
    pending_resync_after = 0;
    pending_retry_reason[0] = '\0';
    pending_boot_read = true;
    strcpy(pending_boot, "boot-a");
    assert_non_null(getcwd(old_cwd, sizeof(old_cwd)));
    strcpy(tmp_dir, "/tmp/test_execd_pending_XXXXXX");
    assert_non_null(mkdtemp(tmp_dir));
    assert_int_equal(chdir(tmp_dir), 0);
    assert_int_equal(mkdir("active-response", 0750), 0);
    assert_int_equal(mkdir(AR_BINDIR, 0750), 0);
    write_file(TEST_AR, "#!/bin/sh\n");

    OSList *list = OSList_Create();
    assert_non_null(list);
    *state = list;
    return 0;
}

static int teardown(void **state) {
    ExecdPendingClose();
    free_list((OSList *)*state);
    const char *files[] = {DB, DB "-wal", DB "-shm", DB ".invalid", DB ".invalid-wal", "target", NULL};
    for (int i = 0; files[i]; i++) {
        unlink(files[i]);
    }
    unlink(TEST_AR);
    rmdir(AR_BINDIR);
    rmdir("active-response");
    assert_int_equal(chdir(old_cwd), 0);
    rmdir(tmp_dir);
    return 0;
}

/* Reopen, as the next execd does */
static int reload(OSList *list, time_t now) {
    ExecdPendingClose();
    return ExecdPendingLoad(list, now);
}

/* Tests */

static void test_save_load_roundtrip(void **state) {
    OSList *list = *state;
    OSList *saved = OSList_Create();
    struct stat st;

    OSList_AddData(saved, new_entry(TEST_AR, "test-ar-10.0.0.1", 1000, 600));
    OSList_AddData(saved, new_entry(TEST_AR, "test-ar-10.0.0.2", 1100, 60));
    ((timeout_data *)saved->last_node->data)->failed_reversals = 2;
    assert_int_equal(ExecdPendingSave(saved), 2);
    free_list(saved);

    // Only execd and its group can read it
    assert_int_equal(stat(DB, &st), 0);
    assert_int_equal(st.st_mode & 0137, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'test-ar-10.0.0.1' (500s left).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'test-ar-10.0.0.2' (60s left).");
    assert_int_equal(reload(list, 1100), 2);

    timeout_data *first = (timeout_data *)list->first_node->data;
    assert_string_equal(first->command[0], TEST_AR);
    assert_string_equal(first->parameters, "{\"command\":\"disable\"}");
    assert_int_equal(first->time_of_addition, 1000);
    assert_int_equal(first->time_to_block, 600);
    assert_false(first->other_boot);
    assert_int_equal(first->failed_reversals, 0);
    // A reversal that failed keeps its count across a restart
    assert_int_equal(((timeout_data *)list->last_node->data)->failed_reversals, 2);
}

static void test_add_delete(void **state) {
    OSList *list = *state;
    timeout_data *one = new_entry(TEST_AR, "k1", 1000, 600);
    timeout_data *two = new_entry(TEST_AR, "k2", 1000, 600);

    assert_int_equal(ExecdPendingAdd(one), 0);
    assert_int_equal(ExecdPendingAdd(two), 0);
    assert_int_equal(ExecdPendingDelete("k1"), 0);
    assert_int_equal(count_rows(), 1);
    FreeTimeoutEntry(one);
    FreeTimeoutEntry(two);

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k2' (600s left).");
    assert_int_equal(reload(list, 1000), 1);
}

static void test_add_replaces_same_key(void **state) {
    OSList *list = *state;
    timeout_data *entry = new_entry(TEST_AR, "k", 1000, 60);

    // A countdown restarted by a duplicate
    assert_int_equal(ExecdPendingAdd(entry), 0);
    entry->time_of_addition = 2000;
    entry->time_to_block = 120;
    assert_int_equal(ExecdPendingAdd(entry), 0);
    FreeTimeoutEntry(entry);
    assert_int_equal(count_rows(), 1);

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (120s left).");
    assert_int_equal(reload(list, 2000), 1);
    assert_int_equal(((timeout_data *)list->first_node->data)->time_of_addition, 2000);
}

static void test_save_replaces_rows(void **state) {
    OSList *list = *state;
    OSList *saved = OSList_Create();
    timeout_data *old = new_entry(TEST_AR, "old", 1000, 60);

    assert_int_equal(ExecdPendingAdd(old), 0);
    FreeTimeoutEntry(old);
    OSList_AddData(saved, new_entry(TEST_AR, "new", 1000, 60));
    assert_int_equal(ExecdPendingSave(saved), 1);
    free_list(saved);

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'new' (60s left).");
    assert_int_equal(reload(list, 1000), 1);
}

static void test_save_empty_list(void **state) {
    OSList *empty = OSList_Create();

    // No database is created for nothing
    assert_int_equal(ExecdPendingSave(empty), 0);
    assert_false(file_exists(DB));

    // An existing one is emptied and kept
    create_db();
    run_sql(ROW("k", 1000, 60, "boot-a"));
    assert_int_equal(ExecdPendingSave(empty), 0);
    assert_true(file_exists(DB));
    assert_int_equal(count_rows(), 0);
    OSList_Destroy(empty);
}

static void test_delete_without_db(void **state) {
    // Nothing recorded yet: nothing to delete, and no database created
    assert_int_equal(ExecdPendingDelete("k"), 0);
    assert_false(file_exists(DB));
}

static void test_does_not_follow_symlink(void **state) {
    timeout_data *entry = new_entry(TEST_AR, "k", 1000, 600);

    write_file("target", "untouched");
    assert_int_equal(symlink("../target", DB), 0);

    expect_any(__wrap__mwarn, formatted_msg);
    assert_int_equal(ExecdPendingAdd(entry), -1);
    FreeTimeoutEntry(entry);

    char *content = read_file("target");
    assert_string_equal(content, "untouched");
    os_free(content);
}

static void test_load_no_db(void **state) {
    OSList *list = *state;

    // No warning: the normal state on an agent that never had a pending response, and none created
    assert_int_equal(ExecdPendingLoad(list, 1000), 0);
    assert_int_equal(list->currently_size, 0);
    assert_false(file_exists(DB));
}

#define NOT_A_DB "not a database, but long enough for SQLite to read a header from it: 0123456789abcdef"

static void test_load_not_a_database(void **state) {
    OSList *list = *state;
    timeout_data *entry = new_entry(TEST_AR, "k", 1000, 60);

    write_file(DB, NOT_A_DB);

    expect_string(__wrap__mwarn, formatted_msg, "The pending active responses database '" DB
                  "' is unusable: file is not a database. The reversals it held are lost; the file is kept as '" DB ".invalid'.");
    assert_int_equal(ExecdPendingLoad(list, 1000), -1);

    // Set aside, not deleted, for a person to look at
    assert_false(file_exists(DB));
    char *content = read_file(DB ".invalid");
    assert_string_equal(content, NOT_A_DB);
    os_free(content);

    // The next response starts a new database
    assert_int_equal(ExecdPendingAdd(entry), 0);
    FreeTimeoutEntry(entry);
    assert_int_equal(count_rows(), 1);
}

static void test_set_aside_database_rewritten_with_whole_list(void **state) {
    OSList *list = *state;
    timeout_data *one = new_entry(TEST_AR, "k1", 1000, 600);
    timeout_data *two = new_entry(TEST_AR, "k2", 1000, 600);
    timeout_data *three = new_entry(TEST_AR, "k3", 1000, 600);

    OSList_AddData(list, one);
    OSList_AddData(list, two);
    assert_int_equal(ExecdPendingAdd(one), 0);
    assert_int_equal(ExecdPendingAdd(two), 0);
    // Nothing to rewrite while the database is fine
    assert_int_equal(ExecdPendingSync(list), 0);

    // Found damaged during the run: set aside, and the next change starts a new database with only that row
    ExecdPendingClose();
    write_file(DB, NOT_A_DB);
    OSList_AddData(list, three);
    expect_string(__wrap__mwarn, formatted_msg, "The pending active responses database '" DB
                  "' is unusable: file is not a database. The reversals it held are lost; the file is kept as '" DB ".invalid'.");
    assert_int_equal(ExecdPendingAdd(three), 0);
    assert_int_equal(count_rows(), 1);

    // The responses pending since before are recorded in it too, once
    assert_int_equal(ExecdPendingSync(list), 3);
    assert_int_equal(count_rows(), 3);
    assert_int_equal(ExecdPendingSync(list), 0);
}

static void test_resync_damaged_database_rewritten_at_once(void **state) {
    OSList *list = *state;
    timeout_data *one = new_entry(TEST_AR, "k1", 1000, 600);
    timeout_data *two = new_entry(TEST_AR, "k2", 1000, 600);
    OSList_AddData(list, one);
    OSList_AddData(list, two);
    assert_int_equal(ExecdPendingAdd(one), 0);
    assert_int_equal(ExecdPendingAdd(two), 0);
    ExecdPendingClose();

    // The table's page damaged: the database opens, and the rewrite fails part way
    sqlite3 *check = NULL;
    sqlite3_stmt *stmt = NULL;
    assert_int_equal(sqlite3_open_v2(DB, &check, SQLITE_OPEN_READONLY, NULL), SQLITE_OK);
    assert_int_equal(sqlite3_prepare_v2(check,
                                        "SELECT (SELECT page_size FROM pragma_page_size), rootpage FROM sqlite_master "
                                        "WHERE name = '" EXECD_PENDING_TABLE "';",
                                        -1, &stmt, NULL),
                     SQLITE_OK);
    assert_int_equal(sqlite3_step(stmt), SQLITE_ROW);
    long page_size = sqlite3_column_int(stmt, 0);
    long root_page = sqlite3_column_int(stmt, 1);
    sqlite3_finalize(stmt);
    sqlite3_close(check);
    assert_true(page_size > 0 && root_page > 1);

    char *garbage = calloc(1, page_size);
    assert_non_null(garbage);
    memset(garbage, 0xA5, page_size);
    FILE *fp = fopen(DB, "r+b");
    assert_non_null(fp);
    assert_int_equal(fseek(fp, (root_page - 1) * page_size, SEEK_SET), 0);
    assert_int_equal(fwrite(garbage, 1, page_size, fp), page_size);
    fclose(fp);
    free(garbage);
    pending_resync = true;

    // Set aside, and the whole list written to the new database at once, not a minute later
    expect_any(__wrap__mwarn, formatted_msg);
    assert_int_equal(ExecdPendingSync(list), 2);
    assert_false(pending_resync);
    assert_int_equal(count_rows(), 2);
    assert_int_equal(access(DB ".invalid", F_OK), 0);
}

static void test_failed_resync_not_retried_at_every_change(void **state) {
    OSList *list = *state;
    timeout_data *one = new_entry(TEST_AR, "k1", 1000, 600);
    OSList_AddData(list, one);

    // A rewrite is due, and the database cannot be opened (a folder in its place)
    ExecdPendingClose();
    unlink(DB);
    assert_int_equal(mkdir(DB, 0750), 0);
    pending_resync = true;

    expect_any(__wrap__mwarn, formatted_msg);
    assert_int_equal(ExecdPendingSync(list), -1);

    // Each rewrite writes the whole list: the next one waits for the interval, without logging again
    assert_int_equal(ExecdPendingSync(list), 0);
    assert_true(pending_resync);

    // Tried again once the interval is over; failing again for the same cause, logged at debug level only
    pending_resync_after = time(NULL) - 1;
    expect_any(__wrap__mdebug1, formatted_msg);
    assert_int_equal(ExecdPendingSync(list), -1);
    assert_true(pending_resync);

    // A change for a new event that fails meanwhile is still a warning
    timeout_data *two = new_entry(TEST_AR, "k2", 1000, 600);
    expect_any(__wrap__mwarn, formatted_msg);
    assert_int_equal(ExecdPendingAdd(two), -1);
    FreeTimeoutEntry(two);

    // Then written, and a later failure of a rewrite is a warning again
    rmdir(DB);
    pending_resync_after = time(NULL) - 1;
    assert_int_equal(ExecdPendingSync(list), 1);
    assert_false(pending_resync);
    assert_int_equal(count_rows(), 1);
    assert_string_equal(pending_retry_reason, "");

    // Or sooner, after the clock was set back by more than the interval
    pending_resync = true;
    pending_resync_after = time(NULL) + 3600;
    assert_int_equal(ExecdPendingSync(list), 1);
    assert_false(pending_resync);

    // With nothing pending and no database, a rewrite that was due is done: not tried at every pass
    OSList *empty = OSList_Create();
    ExecdPendingClose();
    unlink(DB);
    pending_resync = true;
    pending_resync_after = 0;
    assert_int_equal(ExecdPendingSync(empty), 0);
    assert_false(pending_resync);
    OSList_Destroy(empty);
}

static void test_set_aside_drops_stale_wal(void **state) {
    OSList *list = *state;

    // The WAL of a file set aside earlier, next to a new unusable file that has none
    write_file(DB ".invalid-wal", "stale");
    write_file(DB, NOT_A_DB);

    expect_string(__wrap__mwarn, formatted_msg, "The pending active responses database '" DB
                  "' is unusable: file is not a database. The reversals it held are lost; the file is kept as '" DB ".invalid'.");
    assert_int_equal(ExecdPendingLoad(list, 1000), -1);

    assert_true(file_exists(DB ".invalid"));
    assert_false(file_exists(DB ".invalid-wal"));
}

static void test_load_later_version(void **state) {
    OSList *list = *state;

    create_db();
    ExecdPendingClose();
    run_sql("PRAGMA user_version = 2;");

    // Written by a later version, after a downgrade
    expect_string(__wrap__mwarn, formatted_msg, "The pending active responses database '" DB
                  "' is unusable: unknown version. The reversals it held are lost; the file is kept as '" DB ".invalid'.");
    assert_int_equal(ExecdPendingLoad(list, 1000), -1);
    assert_false(file_exists(DB));
    assert_true(file_exists(DB ".invalid"));
}

static void test_load_set_aside_fails_removes_file(void **state) {
    OSList *list = *state;

    // A directory in the way makes the rename fail
    assert_int_equal(mkdir(DB ".invalid", 0750), 0);
    write_file(DB, NOT_A_DB);

    expect_any(__wrap__mferror, formatted_msg);
    expect_string(__wrap__mwarn, formatted_msg, "The pending active responses database '" DB
                  "' is unusable: file is not a database. The reversals it held are lost; the file could not be set aside, so it "
                  "was removed.");
    assert_int_equal(ExecdPendingLoad(list, 1000), -1);
    rmdir(DB ".invalid");

    // Removed, so that this run can record its responses
    assert_false(file_exists(DB));
}

/* synchronous of the open connection: 1 NORMAL, 2 FULL */
static int connection_synchronous(void) {
    sqlite3_stmt *stmt = NULL;
    int value = -1;
    assert_non_null(pending_db);
    assert_int_equal(sqlite3_prepare_v2(pending_db, "PRAGMA synchronous;", -1, &stmt, NULL), SQLITE_OK);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        value = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return value;
}

static void test_touch_restarts_countdown(void **state) {
    OSList *list = *state;
    timeout_data *entry = new_entry(TEST_AR, "k", 1000, 60);

    assert_int_equal(ExecdPendingAdd(entry), 0);
    assert_int_equal(connection_synchronous(), 2);

    // A repeated event: written without the sync, then the connection is back to a durable one
    entry->time_of_addition = 2000;
    entry->time_to_block = 120;
    assert_int_equal(ExecdPendingTouch(entry), 0);
    assert_int_equal(connection_synchronous(), 2);
    FreeTimeoutEntry(entry);
    assert_int_equal(count_rows(), 1);

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (120s left).");
    assert_int_equal(reload(list, 2000), 1);
    assert_int_equal(((timeout_data *)list->first_node->data)->time_of_addition, 2000);
}

static void test_stuck_file_warns_once(void **state) {
    OSList *list = *state;
    timeout_data *entry = new_entry(TEST_AR, "k", 1000, 60);

    if (geteuid() == 0) {
        // root renames and removes files in a folder it cannot write
        FreeTimeoutEntry(entry);
        skip();
    }

    // An unusable file in a folder where it can be neither renamed nor removed
    write_file(DB, NOT_A_DB);
    assert_int_equal(chmod("active-response", 0550), 0);

    expect_any(__wrap__mferror, formatted_msg);
    expect_string(__wrap__mwarn, formatted_msg, "The pending active responses database '" DB
                  "' is unusable: file is not a database. The reversals it held are lost; the file could not be set aside or removed "
                  "(Permission denied), so no pending response is recorded until the agent restarts.");
    assert_int_equal(ExecdPendingAdd(entry), -1);

    // Not tried, nor logged, again at every change
    assert_int_equal(ExecdPendingAdd(entry), -1);
    assert_int_equal(ExecdPendingTouch(entry), -1);
    assert_int_equal(ExecdPendingLoad(list, 1000), -1);

    assert_int_equal(chmod("active-response", 0750), 0);
    FreeTimeoutEntry(entry);
}

static void test_load_other_boot(void **state) {
    OSList *list = *state;

    create_db();
    run_sql(ROW("same", 1000, 60, "boot-a") ROW("other", 1000, 60, "boot-b") ROW("unknown", 1000, 60, ""));

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'same' (60s left).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'other' (60s left, from before a reboot).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'unknown' (60s left, from before a reboot).");
    assert_int_equal(reload(list, 1000), 3);

    OSListNode *node = list->first_node;
    assert_false(((timeout_data *)node->data)->other_boot);
    assert_true(((timeout_data *)node->next->data)->other_boot);
    assert_true(((timeout_data *)node->next->next->data)->other_boot);
}

static void test_save_counts_stored_entries(void **state) {
    OSList *saved = OSList_Create();
    timeout_data *bad = new_entry(TEST_AR, "bad", 1000, 60);

    // An entry without parameters has nothing to revert with: not stored, not counted
    os_free(bad->parameters);
    OSList_AddData(saved, new_entry(TEST_AR, "good", 1000, 60));
    OSList_AddData(saved, bad);
    assert_int_equal(ExecdPendingSave(saved), 1);
    free_list(saved);
    assert_int_equal(count_rows(), 1);
}

static void test_save_after_incomplete_load_keeps_unread_rows(void **state) {
    OSList *list = *state;
    OSList *saved = OSList_Create();

    create_db();
    run_sql(ROW("unread", 1000, 600, "boot-a"));
    run_sql(ROW("loaded", 1000, 600, "boot-a"));

    // A load that failed part way: the list holds only what was read, the rest stays for the next start
    pending_load_incomplete = true;
    OSList_AddData(saved, new_entry(TEST_AR, "loaded", 1000, 600));
    OSList_AddData(saved, new_entry(TEST_AR, "new", 1000, 600));
    assert_int_equal(ExecdPendingSave(saved), 2);
    free_list(saved);
    assert_int_equal(count_rows(), 3);

    // The next load that reads everything allows a full rewrite again
    expect_any_count(__wrap__mdebug1, formatted_msg, 3);
    assert_int_equal(reload(list, 1000), 3);
    assert_false(pending_load_incomplete);
}

static void test_save_keeps_other_boot(void **state) {
    OSList *list = *state;
    OSList *saved = OSList_Create();
    timeout_data *entry = new_entry(TEST_AR, "k", 1000, 60);

    // Saved again before a new event applied it: still from another boot
    entry->other_boot = true;
    OSList_AddData(saved, entry);
    assert_int_equal(ExecdPendingSave(saved), 1);
    free_list(saved);

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (60s left, from before a reboot).");
    assert_int_equal(reload(list, 1000), 1);
}

static void test_load_skips_invalid_rows(void **state) {
    OSList *list = *state;

    create_db();
    run_sql(ROW("ok", 1000, 60, "boot-a")
            // Bad values
            INSERT "('bad-added', '" TEST_AR "', '{}', 'x', 60, 'boot-a');"
            INSERT "('neg-added', '" TEST_AR "', '{}', -1, 60, 'boot-a');"
            INSERT "('zero', '" TEST_AR "', '{}', 1000, 0, 'boot-a');"
            INSERT "('huge', '" TEST_AR "', '{}', 1000, 4294967296, 'boot-a');"
            INSERT "('real', '" TEST_AR "', '{}', 1000, 1.5, 'boot-a');"
            INSERT "('blob', '" TEST_AR "', x'7b7d', 1000, 60, 'boot-a');"
            INSERT "('boot', '" TEST_AR "', '{}', 1000, 60, x'61');"
            "INSERT INTO " EXECD_PENDING_TABLE " VALUES ('neg-failed', '" TEST_AR "', '{}', 1000, 60, 'boot-a', -1);"
            "INSERT INTO " EXECD_PENDING_TABLE " VALUES ('all-failed', '" TEST_AR "', '{}', 1000, 60, 'boot-a', 4);"
            "INSERT INTO " EXECD_PENDING_TABLE " VALUES ('text-failed', '" TEST_AR "', '{}', 1000, 60, 'boot-a', 'x');"
            // Executables outside the active response folder
            INSERT "('abs', '/bin/sh', '{}', 1000, 60, 'boot-a');"
            INSERT "('up', '" AR_BINDIR "/../../bin/sh', '{}', 1000, 60, 'boot-a');"
            INSERT "('empty', '" AR_BINDIR "/', '{}', 1000, 60, 'boot-a');"
            // Missing executable
            INSERT "('gone-1', '" AR_BINDIR "/gone', '{}', 1000, 60, 'boot-a');"
            ROW("last", 1000, 60, "boot-a"));

    expect_string_count(__wrap__mwarn, formatted_msg, "Ignoring an invalid entry in the pending active responses "
                        "database '" DB "'.", 13);
    expect_string(__wrap__mwarn, formatted_msg, "Pending active response 'gone-1' cannot be reverted: '"
                  AR_BINDIR "/gone' not found.");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'ok' (60s left).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'last' (60s left).");

    assert_int_equal(reload(list, 1000), 2);
    assert_int_equal(list->currently_size, 2);
}

static void test_load_clamps_future_addition(void **state) {
    OSList *list = *state;

    create_db();
    run_sql(ROW("k", 5000, 60, "boot-a"));

    // The clock was set back: the response stays applied for its whole timeout from now, not longer
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (60s left).");
    assert_int_equal(reload(list, 1000), 1);
    assert_int_equal(((timeout_data *)list->first_node->data)->time_of_addition, 1000);
}

static void test_load_expired_entry(void **state) {
    OSList *list = *state;

    create_db();
    run_sql(ROW("k", 1000, 60, "boot-a"));

    // Loaded with nothing left: the next timeout pass reverts it
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (0s left).");
    assert_int_equal(reload(list, 5000), 1);
}

static void test_load_skips_key_already_in_list(void **state) {
    OSList *list = *state;

    OSList_AddData(list, new_entry(TEST_AR, "k", 2000, 60));
    create_db();
    run_sql(ROW("k", 1000, 60, "boot-a"));

    assert_int_equal(reload(list, 2000), 0);
    assert_int_equal(list->currently_size, 1);
    assert_int_equal(((timeout_data *)list->first_node->data)->time_of_addition, 2000);
}

static void test_change_seen_by_other_connection(void **state) {
    timeout_data *entry = new_entry(TEST_AR, "k", 1000, 60);

    // Committed when the call returns, with the connection still open
    assert_int_equal(ExecdPendingAdd(entry), 0);
    assert_int_equal(count_rows(), 1);
    assert_int_equal(ExecdPendingDelete("k"), 0);
    assert_int_equal(count_rows(), 0);
    FreeTimeoutEntry(entry);
}

static void test_installation_through_symlink(void **state) {
    OSList *list = *state;
    timeout_data *entry = new_entry(TEST_AR, "k", 1000, 60);

    // An installation folder reached through a symbolic link (moved to another disk) still works
    assert_int_equal(rename("active-response", "ar-real"), 0);
    assert_int_equal(symlink("ar-real", "active-response"), 0);

    assert_int_equal(ExecdPendingAdd(entry), 0);
    FreeTimeoutEntry(entry);
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (60s left).");
    assert_int_equal(reload(list, 1000), 1);

    ExecdPendingClose();
    unlink("active-response");
    assert_int_equal(rename("ar-real", "active-response"), 0);
}

static void test_missing_table_recreated(void **state) {
    OSList *list = *state;
    timeout_data *entry = new_entry(TEST_AR, "k", 1000, 60);

    create_db();
    ExecdPendingClose();
    run_sql("DROP TABLE " EXECD_PENDING_TABLE ";");

    // Nothing to load, and the database is usable again
    assert_int_equal(ExecdPendingLoad(list, 1000), 0);
    assert_int_equal(ExecdPendingAdd(entry), 0);
    FreeTimeoutEntry(entry);
    assert_int_equal(count_rows(), 1);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_save_load_roundtrip, setup, teardown),
        cmocka_unit_test_setup_teardown(test_add_delete, setup, teardown),
        cmocka_unit_test_setup_teardown(test_add_replaces_same_key, setup, teardown),
        cmocka_unit_test_setup_teardown(test_touch_restarts_countdown, setup, teardown),
        cmocka_unit_test_setup_teardown(test_stuck_file_warns_once, setup, teardown),
        cmocka_unit_test_setup_teardown(test_save_replaces_rows, setup, teardown),
        cmocka_unit_test_setup_teardown(test_save_empty_list, setup, teardown),
        cmocka_unit_test_setup_teardown(test_delete_without_db, setup, teardown),
        cmocka_unit_test_setup_teardown(test_does_not_follow_symlink, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_no_db, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_not_a_database, setup, teardown),
        cmocka_unit_test_setup_teardown(test_set_aside_database_rewritten_with_whole_list, setup, teardown),
        cmocka_unit_test_setup_teardown(test_failed_resync_not_retried_at_every_change, setup, teardown),
        cmocka_unit_test_setup_teardown(test_resync_damaged_database_rewritten_at_once, setup, teardown),
        cmocka_unit_test_setup_teardown(test_set_aside_drops_stale_wal, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_later_version, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_set_aside_fails_removes_file, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_other_boot, setup, teardown),
        cmocka_unit_test_setup_teardown(test_save_keeps_other_boot, setup, teardown),
        cmocka_unit_test_setup_teardown(test_save_counts_stored_entries, setup, teardown),
        cmocka_unit_test_setup_teardown(test_save_after_incomplete_load_keeps_unread_rows, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_skips_invalid_rows, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_clamps_future_addition, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_expired_entry, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_skips_key_already_in_list, setup, teardown),
        cmocka_unit_test_setup_teardown(test_change_seen_by_other_connection, setup, teardown),
        cmocka_unit_test_setup_teardown(test_installation_through_symlink, setup, teardown),
        cmocka_unit_test_setup_teardown(test_missing_table_recreated, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
