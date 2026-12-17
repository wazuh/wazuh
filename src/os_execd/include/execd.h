/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef EXECD_H
#define EXECD_H

#ifndef ARGV0
#define ARGV0 "wazuh-execd"
#endif

/* Arguments for the commands */
#define ENABLE_ENTRY       "enable"
#define DISABLE_ENTRY      "disable"
#define CONTINUE_ENTRY     "continue"
#define ABORT_ENTRY        "abort"

/* Maximum number of command arguments */
#define MAX_ARGS    32

/* Execd select timeout -- in seconds */
#define EXECD_TIMEOUT   1

/* Repeated offenders table: maximum entries, rows and purge interval (seconds) */
#define REPEATED_OFFENDERS_MAX      10000
#define REPEATED_OFFENDERS_ROWS     2048
#define REPEATED_OFFENDERS_PURGE    60

extern int repeated_offenders_timeout[];
extern time_t pending_upg;
extern int is_disabled;
extern int req_timeout;
extern int max_restart_lock;
extern os_ip **ar_allowlist;
extern char **ar_manager_hosts;

/** Function prototypes **/

cJSON *getARConfig(void);
cJSON *getExecdInternalOptions(void);
cJSON *getClusterConfig(void);
int ExecdConfig(const char *cfgfile) __attribute__((nonnull));

/**
 * @brief Tell whether an active response must not target this address.
 *
 * @param srcip The response's source.ip, in any numeric form getaddrinfo() accepts.
 * @return true if it is in ar_allowlist or is one of the manager's addresses.
 */
bool ar_source_allowlisted(const char *srcip);

/**
 * @brief Resolve ar_manager_hosts and add any new address to the known manager addresses.
 */
void ar_resolve_manager_hosts(void);

#ifdef WIN32
int WinExecdStart(void);
void ExecdRun(char *exec_msg);
void ExecdTimeoutRun();
#else
#ifdef WAZUH_UNIT_TESTING
void ExecdStart(int q);
#else
void ExecdStart(int q) __attribute__((noreturn));
#endif
void ExecdRun(char *exec_msg, int *childcount);
void ExecdTimeoutRun(int *childcount);

/**
 * @brief Revert the expired pending responses every second until ExecdStartupTimeoutsStop(), while the
 * main thread waits for the startup gate.
 */
void *ExecdStartupTimeouts(void *arg);
void ExecdStartupTimeoutsStop(void);

/**
 * @brief ExecdPendingRevertAll() in a thread of its own, so that the start does not wait for the
 * executables. A stop waits for the one running, as for the others.
 */
void *ExecdRevertAllThread(void *args);
#endif

/**
 * @brief Revert the pending responses, or keep them if revert_on_stop is disabled. Runs once; the
 * executables applying or reverting a response are waited for, up to EXECD_STOP_APPLY_WAIT seconds.
 */
void ExecdShutdown(void);

#ifdef WIN32
/**
 * @brief Run ExecdShutdown() from the agent service's stop, before it reports the service stopped. A
 * restart then never runs a new execd while this one still reverts or records.
 *
 * @param progress Called before each reversal, to tell the service manager that the stop goes on. May be
 * NULL.
 */
void ExecdServiceStop(void (*progress)(void));
#endif

size_t wcom_unmerge(const char *file_path, char **output);
size_t wcom_uncompress(const char * source, const char * target, char ** output);
size_t wcom_dispatch(char *command, char **output);
size_t lock_restart(int timeout);
size_t wcom_getconfig(const char * section, char ** output);

/**
 * @brief Build this daemon's entry for the agent's /config document.
 *
 * @param output Receives the allocated "ok <json>" reply.
 * @return Length of *output.
 */
size_t wcom_getallconfig(char ** output);

#ifndef WIN32
// Com request thread dispatcher
void * wcom_main(void * arg);
#endif

/* Timeout data structure */
typedef struct _timeout_data {
    time_t time_of_addition;
    int time_to_block;
    char **command;
    char *parameters;
    char *rkey;
    bool other_boot;    /* Resumed from a file written before the last reboot, which may have undone it */
    bool applying;      /* Its executable got `continue` and has not exited yet */
    bool reverting;     /* Timed out: its executable is reverting it, and the entry leaves the list once it exits */
    int failed_reversals; /* Reversals whose executable reported failure; tried again until EXECD_REVERT_ATTEMPTS */
} timeout_data;

/* Repeated offender entry */
typedef struct _repeated_offender {
    int count;
    time_t release_at;  // When the last block applied to this key ends
} repeated_offender;

void FreeTimeoutEntry(timeout_data *timeout_entry);
void FreeTimeoutList();

/* Pending stateful responses kept across restarts: execd's own database, relative to the installation
 * directory, with one table */
#define EXECD_PENDING_DB          "active-response/execd.db"
#define EXECD_PENDING_TABLE       "pending_responses"
#define EXECD_PENDING_VERSION     1
#define EXECD_PENDING_VERSION_STR "1"

#define EXEC_PENDING_SAVE_ERROR "Could not save the pending active responses to '%s': %s. They will not be reverted if the agent stops uncleanly."
#define EXEC_SHUTDOWN_KEEP      "Shutdown received. Keeping %d pending responses applied until their timeout (revert_on_stop is disabled)."
#define EXEC_PENDING_RESUMED    "Resuming %d pending responses from the previous run."
/* A reversal that fails is tried again after these delays (seconds), then given up */
#define EXECD_REVERT_ATTEMPTS 4
#define EXECD_REVERT_RETRY_DELAYS {60, 300, 900}
#define EXEC_REVERT_RETRY "Could not revert active response '%s' (attempt %d of %d): it will be tried again."
#define EXEC_REVERT_GIVE_UP                                                                                    \
    "Could not revert active response '%s' after %d attempts: giving up, it may still be applied (%s)."
#define EXEC_PENDING_REVERT_ALL "Reverting %d pending responses from the previous run, since active response is disabled."
#define EXEC_PENDING_LOAD_ERROR "The pending active responses database '%s' is unusable: %s. The reversals it held are lost; the file is kept as '%s'."
#define EXEC_PENDING_LOAD_DROP  "The pending active responses database '%s' is unusable: %s. The reversals it held are lost; the file could not be set aside, so it was removed."
#define EXEC_PENDING_LOAD_STUCK "The pending active responses database '%s' is unusable: %s. The reversals it held are lost; the file could not be set aside or removed (%s), so no pending response is recorded until the agent restarts."
#define EXEC_NO_SHUTDOWN_THREAD "Cannot handle a stop without the shutdown thread, which reverts or records the pending responses."
#define EXEC_SHUTDOWN_RUNNING   "Shutdown received. %d active response executables are still running after waiting for them; going on with the stop."

/* Seconds a stop waits for the executables applying or reverting a stateful response */
#define EXECD_STOP_APPLY_WAIT 10
/* Milliseconds the Windows service stop asks for each response it reverts (block-ip runs netsh) */
#define EXECD_STOP_STEP_HINT_MS 30000
#define EXEC_SHUTDOWN_KEEP_FAIL "Shutdown received. The pending responses could not be recorded to be resumed (revert_on_stop is disabled): reverting them."

/**
 * @brief Replace the rows of EXECD_PENDING_DB with the entries of the timeout list, in one
 * transaction. An absent database is not created for an empty list. After a load that failed part
 * way, the rows it did not read are kept.
 *
 * @param list Timeout list. The caller holds timeout_list_mutex.
 * @return Number of entries recorded (an entry without command, parameters or key is not), or -1 on
 * error (logged).
 */
int ExecdPendingSave(const OSList *list);

/**
 * @brief Record in EXECD_PENDING_DB an entry just added to the timeout list, or one whose
 * countdown was restarted. Creates the database if needed.
 *
 * @param entry The entry. The caller holds timeout_list_mutex.
 * @return 0 on success, -1 on error (logged).
 */
int ExecdPendingAdd(const timeout_data *entry);

/**
 * @brief Record in EXECD_PENDING_DB an entry whose countdown a repeated event restarted, without waiting
 * for the disk: it survives a crash of the agent, but a power loss may undo it (the response is then
 * reverted at its previous timeout).
 *
 * @param entry The entry. The caller holds timeout_list_mutex.
 * @return 0 on success, -1 on error (logged).
 */
int ExecdPendingTouch(const timeout_data *entry);

/**
 * @brief After the database was found damaged and set aside during the run, rewrite the new one with the
 * whole timeout list, so that the responses pending since before are recorded too. Does nothing otherwise.
 *
 * @param list The timeout list. The caller holds timeout_list_mutex.
 * @return As ExecdPendingSave(), or 0 when nothing had to be rewritten.
 */
int ExecdPendingSync(const OSList *list);

/**
 * @brief Remove from EXECD_PENDING_DB an entry that left the timeout list.
 *
 * @param rkey Key of the entry. The caller holds timeout_list_mutex.
 * @return 0 on success, -1 on error (logged).
 */
int ExecdPendingDelete(const char *rkey);

/**
 * @brief Add the entries of EXECD_PENDING_DB to a timeout list.
 *
 * Rows that are malformed, name an executable outside the active response folder or a missing
 * one, or whose key is already in the list are skipped. An addition time later than now becomes
 * now. A row written in another boot is marked other_boot. A file that is not a database of
 * this version is renamed with an ".invalid" suffix, or removed if it cannot be renamed.
 *
 * @param list Timeout list.
 * @param now Current time.
 * @return Number of entries added, or -1 if the database could not be used (then it must not be
 * rewritten).
 */
int ExecdPendingLoad(OSList *list, time_t now);

/**
 * @brief Close the connection to EXECD_PENDING_DB.
 */
void ExecdPendingClose(void);

/**
 * @brief Load the pending responses of a previous run into the timeout list and revert the
 * expired ones.
 */
void ExecdPendingResume(void);

/**
 * @brief Revert every response of EXECD_PENDING_DB, deleting each row as it goes. For a start with active
 * response disabled.
 */
void ExecdPendingRevertAll(void);

extern int ar_revert_on_stop;

#endif /* EXECD_H */
