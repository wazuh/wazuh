/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* Pending stateful active responses: the timeout list kept on disk, so that a
 * reversal outlives the execd that scheduled it (restart, crash, host reboot).
 *
 * They live in a SQLite database of execd's own, one row per pending response,
 * written in WAL mode with full synchronization: each change is a transaction
 * that is on disk when it returns. The database is created by the first pending
 * response and stays afterwards.
 *
 * Each row carries the boot it was applied in: a reboot may have undone it
 * (a firewall rule), so a row from another boot is applied again by the next
 * matching event instead of being taken as still in place. */

#include "shared.h"
#include "list_op.h"
#include "execd.h"
#include "sqlite3.h"

#if defined(__MACH__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <sys/sysctl.h>
#endif

#ifdef WIN32
#define pending_lstat stat
#else
#define pending_lstat lstat
#endif

#ifdef WAZUH_UNIT_TESTING
// Remove static qualifier when unit testing
#define STATIC
#else
#define STATIC static
#endif

STATIC const char *pending_path = EXECD_PENDING_DB;

/* Open connection, kept for the life of the process */
STATIC sqlite3 *pending_db = NULL;

/* The last load failed part way: rows it did not read may still be in the database, so a full
 * rewrite must not drop them */
STATIC bool pending_load_incomplete = false;

/* A file that could not be set aside nor removed: nothing is recorded until the agent restarts, instead of
 * failing, and logging, at every change */
STATIC bool pending_stuck = false;

/* The database was set aside: the new one must record every pending response, not only the ones that
 * change from then on */
STATIC bool pending_resync = false;

/* After a failed rewrite, the next one is not tried before this time: each one writes the whole list */
STATIC time_t pending_resync_after = 0;

/* A rewrite failed part way on a damaged database and set it aside: tried again at once, on a new one. Not
 * when the open set it aside, which already tried to create the new one. */
STATIC bool pending_was_set_aside = false;
#define PENDING_RESYNC_INTERVAL 60

/* Why the last rewrite of the whole list failed. A retry that fails for the same cause (disk full, read-only
 * folder) logs it at debug level: the first failure already was a warning. Other changes always warn. */
STATIC char pending_retry_reason[OS_SIZE_256];
STATIC bool pending_syncing = false;

/* Identifier of the current boot, "" if the system gives none */
STATIC char pending_boot[128];
STATIC bool pending_boot_read = false;

/* Time to wait for a lock held by another process (a Windows restart overlaps the two execd) */
#define PENDING_BUSY_TIMEOUT_MS 5000

#define PENDING_SCHEMA                                                                                     \
    "CREATE TABLE IF NOT EXISTS " EXECD_PENDING_TABLE " ("                                                 \
    "rkey TEXT PRIMARY KEY NOT NULL, "                                                                     \
    "command TEXT NOT NULL, "                                                                              \
    "parameters TEXT NOT NULL, "                                                                           \
    "added INTEGER NOT NULL, "                                                                             \
    "timeout INTEGER NOT NULL, "                                                                           \
    "boot TEXT NOT NULL DEFAULT '', "                                                                      \
    "failed INTEGER NOT NULL DEFAULT 0);"

static const char *pending_boot_id(void)
{
    if (pending_boot_read) {
        return pending_boot;
    }

    pending_boot_read = true;
    pending_boot[0] = '\0';

#if defined(__linux__)
    FILE *fp = wfopen("/proc/sys/kernel/random/boot_id", "r");
    if (fp) {
        if (fgets(pending_boot, sizeof(pending_boot), fp)) {
            pending_boot[strcspn(pending_boot, "\r\n")] = '\0';
        } else {
            pending_boot[0] = '\0';
        }
        fclose(fp);
    }

    /* A container restarted on the same host gets a new network namespace, without the firewall rules
     * applied in the previous one. Its number can be handed out again, so the start time of the
     * namespace's first process (the container's init) is added too. */
    char ns[64];
    ssize_t ns_length = readlink("/proc/self/ns/net", ns, sizeof(ns) - 1);
    if (ns_length > 0) {
        ns[ns_length] = '\0';
        size_t used = strlen(pending_boot);
        snprintf(pending_boot + used, sizeof(pending_boot) - used, "/%s", ns);
    }

    char stat_line[OS_SIZE_1024];
    FILE *init_fp = wfopen("/proc/1/stat", "r");
    if (init_fp) {
        if (fgets(stat_line, sizeof(stat_line), init_fp)) {
            // Field 22, counted after the command name, which may hold spaces and parentheses
            char *field = strrchr(stat_line, ')');
            for (int i = 0; field && i < 20; i++) {
                field = strchr(field + 1, ' ');
            }
            if (field) {
                size_t used = strlen(pending_boot);
                snprintf(pending_boot + used, sizeof(pending_boot) - used, "/%llu", strtoull(field + 1, NULL, 10));
            }
        }
        fclose(init_fp);
    }
#elif defined(__MACH__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#if defined(__MACH__)
    /* macOS moves the boot time when the clock is stepped (NTP, sleep and wake): the boot session UUID
     * does not change within a boot */
    size_t uuid_size = sizeof(pending_boot);
    if (sysctlbyname("kern.bootsessionuuid", pending_boot, &uuid_size, NULL, 0) == 0 && pending_boot[0]) {
        pending_boot[sizeof(pending_boot) - 1] = '\0';
        return pending_boot;
    }
    pending_boot[0] = '\0';
#endif
    int mib[2] = {CTL_KERN, KERN_BOOTTIME};
    struct timeval boottime;
    size_t size = sizeof(boottime);

    if (sysctl(mib, 2, &boottime, &size, NULL, 0) == 0) {
        snprintf(pending_boot, sizeof(pending_boot), "%lld.%06ld", (long long)boottime.tv_sec, (long)boottime.tv_usec);
    }
#endif
    // Elsewhere (Windows, whose firewall rules outlive a reboot) every entry counts as from this boot

    return pending_boot;
}

static void pending_unlink(const char *path)
{
    if (unlink(path) < 0 && errno != ENOENT) {
        mwarn("Could not remove '%s': %s (%d).", path, strerror(errno), errno);
    }
}

static void pending_save_warn(const char *path, const char *reason)
{
    if (pending_syncing && strcmp(reason, pending_retry_reason) == 0) {
        mdebug1(EXEC_PENDING_SAVE_ERROR, path, reason);
        return;
    }

    mwarn(EXEC_PENDING_SAVE_ERROR, path, reason);
    if (pending_syncing) {
        snprintf(pending_retry_reason, sizeof(pending_retry_reason), "%s", reason);
    }
}

/* Move an unusable database aside, with its WAL, for a person to look at, and log why. If it cannot be
 * moved it is removed: left in place, it would keep this run from recording anything. Returns whether the
 * file is gone from its place. */
static bool pending_set_aside(const char *reason)
{
    char invalid_path[PATH_MAX];
    char side_path[PATH_MAX];
    char side_target[PATH_MAX + 16];

    snprintf(invalid_path, sizeof(invalid_path), "%s.invalid", pending_path);
    snprintf(side_target, sizeof(side_target), "%s-wal", invalid_path);
    snprintf(side_path, sizeof(side_path), "%s-shm", pending_path);
    pending_unlink(side_path);
    snprintf(side_path, sizeof(side_path), "%s-wal", pending_path);

    if (rename_ex(pending_path, invalid_path) == 0) {
        // The WAL of an earlier set-aside file does not belong to this one
        pending_unlink(side_target);
        if (access(side_path, F_OK) == 0 && rename_ex(side_path, side_target) < 0) {
            pending_unlink(side_path);
        }
        mwarn(EXEC_PENDING_LOAD_ERROR, pending_path, reason, invalid_path);
        // A new database failing for the cause of the last failed rewrite is a new failure: a warning again
        pending_retry_reason[0] = '\0';
        pending_resync = true;
        pending_resync_after = 0;
        return true;
    }

    pending_unlink(side_path);

    if (unlink(pending_path) < 0 && errno != ENOENT) {
        mwarn(EXEC_PENDING_LOAD_STUCK, pending_path, reason, strerror(errno));
        pending_stuck = true;
        return false;
    }

    mwarn(EXEC_PENDING_LOAD_DROP, pending_path, reason);
    pending_retry_reason[0] = '\0';
    pending_resync = true;
    pending_resync_after = 0;
    return true;
}

/* Whether an error means the file is not a usable database of ours */
static bool pending_db_unusable(int rc)
{
    rc &= 0xff;
    return rc == SQLITE_NOTADB || rc == SQLITE_CORRUPT || rc == SQLITE_FORMAT || rc == SQLITE_SCHEMA;
}

/* Copy the connection's last error, before another call replaces it */
static void pending_reason(sqlite3 *db, char *reason, size_t size)
{
    snprintf(reason, size, "%s", sqlite3_errmsg(db));
}

/* Settings and schema of a connection just opened. Returns a SQLite result; reason says why it failed. */
static int pending_prepare(sqlite3 *db, char *reason, size_t reason_size)
{
    sqlite3_stmt *stmt = NULL;
    int version = -1;
    int rc;

    sqlite3_busy_timeout(db, PENDING_BUSY_TIMEOUT_MS);

    // fullfsync: on macOS a plain fsync does not reach the drive; elsewhere these two do nothing
    if (rc = sqlite3_exec(db,
                          "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA fullfsync = ON; "
                          "PRAGMA checkpoint_fullfsync = ON;",
                          NULL, NULL, NULL),
        rc != SQLITE_OK) {
        pending_reason(db, reason, reason_size);
        return rc;
    }

    if (rc = sqlite3_prepare_v2(db, "PRAGMA user_version;", -1, &stmt, NULL), rc == SQLITE_OK) {
        if (rc = sqlite3_step(stmt), rc == SQLITE_ROW) {
            version = sqlite3_column_int(stmt, 0);
            rc = SQLITE_OK;
        }
        sqlite3_finalize(stmt);
    }
    if (rc != SQLITE_OK) {
        pending_reason(db, reason, reason_size);
        return rc;
    }

    if (version != 0 && version != EXECD_PENDING_VERSION) {
        // Written by a later version, after a downgrade
        snprintf(reason, reason_size, "unknown version");
        return SQLITE_FORMAT;
    }

    // Also recreates a table that went missing
    rc = sqlite3_exec(db, "BEGIN IMMEDIATE; " PENDING_SCHEMA " PRAGMA user_version = " EXECD_PENDING_VERSION_STR
                          "; COMMIT;", NULL, NULL, NULL);
    if (rc != SQLITE_OK) {
        pending_reason(db, reason, reason_size);
        sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
    }
    return rc;
}

/* The open connection, opening the database first. Without create, an absent database gives NULL and
 * is not created. *set_aside tells whether an unusable file was moved aside. */
static sqlite3 *pending_get(bool create, bool *set_aside)
{
    struct stat st;
    sqlite3 *db = NULL;
    char reason[OS_SIZE_256];
    int rc;

    *set_aside = false;

    if (pending_db) {
        return pending_db;
    }

    if (pending_stuck) {
        return NULL;
    }

    for (int attempt = 0; attempt < 2; attempt++) {
        if (pending_lstat(pending_path, &st) < 0) {
            if (errno != ENOENT) {
                pending_save_warn(pending_path, strerror(errno));
                return NULL;
            }
            if (!create) {
                return NULL;
            }
#ifndef WIN32
            // Created 0640 by execd, never through a symbolic link; SQLite gives its WAL the same mode
            int fd = open(pending_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0640);
            if (fd < 0 && errno != EEXIST) {
                pending_save_warn(pending_path, strerror(errno));
                return NULL;
            }
            if (fd >= 0) {
                close(fd);
            }
#endif
        }
#ifndef WIN32
        else if (S_ISLNK(st.st_mode)) {
            pending_save_warn(pending_path, "it is a symbolic link");
            return NULL;
        }
#endif

        rc = sqlite3_open_v2(pending_path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
        if (rc == SQLITE_OK) {
            rc = pending_prepare(db, reason, sizeof(reason));
        } else if (db) {
            pending_reason(db, reason, sizeof(reason));
        } else {
            snprintf(reason, sizeof(reason), "%s", sqlite3_errstr(rc));
        }

        if (rc == SQLITE_OK) {
            pending_db = db;
            return db;
        }

        if (!pending_db_unusable(rc)) {
            pending_save_warn(pending_path, reason);
            sqlite3_close(db);
            return NULL;
        }

        sqlite3_close(db);
        db = NULL;
        *set_aside = true;

        // Still there: opening it again would fail the same way
        if (!pending_set_aside(reason) || !create) {
            return NULL;
        }
    }

    return NULL;
}

void ExecdPendingClose(void)
{
    if (pending_db) {
        sqlite3_close(pending_db);
        pending_db = NULL;
    }
}

/* Log a failed change. A database found damaged is closed and set aside, so that the next change starts
 * a new one. */
static int pending_fail(sqlite3 *db)
{
    char reason[OS_SIZE_256];
    int rc = sqlite3_errcode(db);

    pending_reason(db, reason, sizeof(reason));

    if (pending_db_unusable(rc)) {
        ExecdPendingClose();
        pending_set_aside(reason);
    } else {
        pending_save_warn(pending_path, reason);
    }
    return -1;
}

/* Undo an open transaction. If even that fails, the connection is closed: left inside the transaction,
 * it would take later changes without ever committing them. */
static void pending_rollback(sqlite3 *db)
{
    sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
    if (!sqlite3_get_autocommit(db)) {
        ExecdPendingClose();
    }
}

/* Returns 1 if stored, 0 if the entry cannot be stored (nothing to revert with), -1 on error */
static int pending_insert(sqlite3 *db, const timeout_data *entry)
{
    sqlite3_stmt *stmt = NULL;
    int rc;

    if (!entry || !entry->command || !entry->command[0] || !entry->parameters || !entry->rkey) {
        return 0;
    }

    rc = sqlite3_prepare_v2(db,
                            "INSERT OR REPLACE INTO " EXECD_PENDING_TABLE
                            " (rkey, command, parameters, added, timeout, boot, failed) VALUES (?, ?, ?, ?, ?, ?, ?);",
                            -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, entry->rkey, -1, SQLITE_STATIC);
        sqlite3_bind_text(stmt, 2, entry->command[0], -1, SQLITE_STATIC);
        sqlite3_bind_text(stmt, 3, entry->parameters, -1, SQLITE_STATIC);
        sqlite3_bind_int64(stmt, 4, (sqlite3_int64)entry->time_of_addition);
        sqlite3_bind_int(stmt, 5, entry->time_to_block);
        // A row from another boot keeps no boot until it is applied again
        sqlite3_bind_text(stmt, 6, entry->other_boot ? "" : pending_boot_id(), -1, SQLITE_STATIC);
        sqlite3_bind_int(stmt, 7, entry->failed_reversals);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? SQLITE_OK : sqlite3_errcode(db);
        sqlite3_finalize(stmt);
    }

    return rc == SQLITE_OK ? 1 : -1;
}

int ExecdPendingAdd(const timeout_data *entry)
{
    bool set_aside;
    sqlite3 *db = pending_get(true, &set_aside);

    if (!db) {
        return -1;
    }
    return pending_insert(db, entry) >= 0 ? 0 : pending_fail(db);
}

int ExecdPendingTouch(const timeout_data *entry)
{
    bool set_aside;
    sqlite3 *db = pending_get(true, &set_aside);

    if (!db) {
        return -1;
    }

    /* In WAL mode a commit without the sync is already in the file: lost only with the system, and the next
     * durable commit syncs it too */
    sqlite3_exec(db, "PRAGMA synchronous = NORMAL;", NULL, NULL, NULL);

    if (pending_insert(db, entry) < 0) {
        int rc = pending_fail(db);
        // A failure that set the database aside also closed it; a new connection starts with FULL
        if (pending_db == db) {
            sqlite3_exec(db, "PRAGMA synchronous = FULL;", NULL, NULL, NULL);
        }
        return rc;
    }

    sqlite3_exec(db, "PRAGMA synchronous = FULL;", NULL, NULL, NULL);
    return 0;
}

int ExecdPendingDelete(const char *rkey)
{
    bool set_aside;
    sqlite3 *db = pending_get(false, &set_aside);
    sqlite3_stmt *stmt = NULL;
    int rc;

    if (!db) {
        // Nothing was ever recorded
        return 0;
    }

    rc = sqlite3_prepare_v2(db, "DELETE FROM " EXECD_PENDING_TABLE " WHERE rkey = ?;", -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, rkey, -1, SQLITE_STATIC);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? SQLITE_OK : sqlite3_errcode(db);
        sqlite3_finalize(stmt);
    }

    return rc == SQLITE_OK ? 0 : pending_fail(db);
}

int ExecdPendingSave(const OSList *list)
{
    bool set_aside;
    sqlite3 *db = pending_get(list && list->first_node, &set_aside);

    if (!db) {
        if (!(list && list->first_node)) {
            // Absent and nothing to record: a rewrite that was due has nothing left to write
            pending_resync = false;
            return 0;
        }
        // It could not be opened (logged)
        return -1;
    }

    /* After a load that failed part way the rows it did not read are kept: the list only updates the
     * others, and their removals were recorded one by one */
    bool ok = sqlite3_exec(db,
                           pending_load_incomplete ? "BEGIN IMMEDIATE;"
                                                   : "BEGIN IMMEDIATE; DELETE FROM " EXECD_PENDING_TABLE ";",
                           NULL, NULL, NULL) == SQLITE_OK;
    int saved = 0;

    for (OSListNode *node = list ? list->first_node : NULL; ok && node; node = node->next) {
        int stored = pending_insert(db, (const timeout_data *)node->data);
        ok = stored >= 0;
        saved += stored > 0;
    }

    if (ok && sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK) {
        pending_resync = false;
        return saved;
    }

    // The error is logged before the rollback replaces it
    char reason[OS_SIZE_256];
    int rc = sqlite3_errcode(db);
    pending_reason(db, reason, sizeof(reason));
    pending_rollback(db);

    if (pending_db_unusable(rc)) {
        ExecdPendingClose();
        pending_was_set_aside = pending_set_aside(reason);
    } else {
        pending_save_warn(pending_path, reason);
    }
    return -1;
}

int ExecdPendingSync(const OSList *list)
{
    time_t now = time(NULL);

    // A clock set back does not hold the next attempt off for longer than the interval
    if (!pending_resync ||
        (now < pending_resync_after && pending_resync_after - now <= PENDING_RESYNC_INTERVAL)) {
        return 0;
    }

    pending_was_set_aside = false;
    pending_syncing = true;
    int saved = ExecdPendingSave(list);

    /* It found this database damaged too and set it aside: a new one would wait the interval with only the
     * rows of the changes since. Written at once instead, once. */
    if (saved < 0 && pending_was_set_aside) {
        saved = ExecdPendingSave(list);
    }
    pending_syncing = false;

    if (saved < 0) {
        pending_resync_after = now + PENDING_RESYNC_INTERVAL;
    } else {
        pending_retry_reason[0] = '\0';
    }
    return saved;
}

/* Whether the command of a stored entry is an executable execd may run */
static bool pending_command_valid(const char *command)
{
    static const char prefix[] = AR_BINDIR "/";

    if (strncmp(command, prefix, sizeof(prefix) - 1) != 0 || command[sizeof(prefix) - 1] == '\0') {
        return false;
    }

    return !w_ref_parent_folder(command + sizeof(prefix) - 1);
}

static timeout_data *pending_find(const OSList *list, const char *rkey, OSListNode **found)
{
    for (OSListNode *node = list->first_node; node; node = node->next) {
        timeout_data *entry = (timeout_data *)node->data;
        if (entry && strcmp(entry->rkey, rkey) == 0) {
            if (found) {
                *found = node;
            }
            return entry;
        }
    }
    return NULL;
}

/* Text of a column, or NULL if it is not text */
static const char *pending_column_text(sqlite3_stmt *stmt, int column)
{
    return sqlite3_column_type(stmt, column) == SQLITE_TEXT ? (const char *)sqlite3_column_text(stmt, column) : NULL;
}

/* An entry from a row, or NULL if the row is not valid */
static timeout_data *pending_row(sqlite3_stmt *stmt, time_t now)
{
    const char *rkey = pending_column_text(stmt, 0);
    const char *command = pending_column_text(stmt, 1);
    const char *parameters = pending_column_text(stmt, 2);
    const char *boot = pending_column_text(stmt, 5);
    timeout_data *entry;

    if (!rkey || !command || !parameters || !boot || sqlite3_column_type(stmt, 3) != SQLITE_INTEGER ||
        sqlite3_column_type(stmt, 4) != SQLITE_INTEGER || sqlite3_column_type(stmt, 6) != SQLITE_INTEGER ||
        !pending_command_valid(command)) {
        return NULL;
    }

    sqlite3_int64 added = sqlite3_column_int64(stmt, 3);
    sqlite3_int64 timeout = sqlite3_column_int64(stmt, 4);
    sqlite3_int64 failed = sqlite3_column_int64(stmt, 6);

    if (added < 0 || timeout < 1 || timeout > INT_MAX || failed < 0 || failed >= EXECD_REVERT_ATTEMPTS) {
        return NULL;
    }

    os_calloc(1, sizeof(timeout_data), entry);
    os_calloc(2, sizeof(char *), entry->command);
    os_strdup(command, entry->command[0]);
    os_strdup(parameters, entry->parameters);
    os_strdup(rkey, entry->rkey);
    entry->time_to_block = (int)timeout;
    entry->failed_reversals = (int)failed;

    // An addition time later than now, after the clock was set back, is taken as now: the response then
    // stays applied for its whole timeout from now, never longer
    entry->time_of_addition = added > (sqlite3_int64)now ? now : (time_t)added;

    entry->other_boot = strcmp(boot, pending_boot_id()) != 0;

    return entry;
}

/* A read at start failed: a damaged database is set aside, anything else is kept for the next start */
static void pending_load_failed(sqlite3 *db, int rc)
{
    char reason[OS_SIZE_256];

    pending_reason(db, reason, sizeof(reason));

    if (pending_db_unusable(rc)) {
        ExecdPendingClose();
        pending_set_aside(reason);
    } else {
        merror("Could not read the pending active responses database '%s': %s.", pending_path, reason);
    }
}

int ExecdPendingLoad(OSList *list, time_t now)
{
    bool set_aside;
    sqlite3_stmt *stmt = NULL;
    int loaded = 0;
    int rc;

    if (!list) {
        return 0;
    }

    pending_load_incomplete = false;

    sqlite3 *db = pending_get(false, &set_aside);
    if (!db) {
        // Absent: nothing pending. Unusable: set aside, its reversals are lost. Present but unreadable now:
        // kept for the next start.
        pending_load_incomplete = !set_aside && access(pending_path, F_OK) == 0;
        return set_aside || pending_load_incomplete ? -1 : 0;
    }

    rc = sqlite3_prepare_v2(db,
                            "SELECT rkey, command, parameters, added, timeout, boot, failed FROM " EXECD_PENDING_TABLE
                            ";",
                            -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        pending_load_incomplete = true;
        pending_load_failed(db, rc);
        return -1;
    }

    while (rc = sqlite3_step(stmt), rc == SQLITE_ROW) {
        timeout_data *entry = pending_row(stmt, now);

        if (!entry) {
            mwarn("Ignoring an invalid entry in the pending active responses database '%s'.", pending_path);
            continue;
        }

        struct stat exec_stat;
        if (stat(entry->command[0], &exec_stat) < 0 && (errno == ENOENT || errno == ENOTDIR)) {
            mwarn("Pending active response '%s' cannot be reverted: '%s' not found.", entry->rkey, entry->command[0]);
            FreeTimeoutEntry(entry);
            continue;
        }

        if (pending_find(list, entry->rkey, NULL)) {
            FreeTimeoutEntry(entry);
            continue;
        }

        if (!OSList_AddData(list, entry)) {
            merror(LIST_ADD_ERROR);
            FreeTimeoutEntry(entry);
            rc = SQLITE_NOMEM;
            break;
        }

        time_t left = entry->time_to_block - (now - entry->time_of_addition);
        mdebug1("Loaded pending active response '%s' (%ds left%s).", entry->rkey, left > 0 ? (int)left : 0,
                entry->other_boot ? ", from before a reboot" : "");
        loaded++;
    }

    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        pending_load_incomplete = true;
        if (rc != SQLITE_NOMEM) {
            pending_load_failed(db, sqlite3_errcode(db));
        }
        return -1;
    }

    sqlite3_finalize(stmt);
    return loaded;
}
