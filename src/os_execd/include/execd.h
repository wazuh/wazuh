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
void ExecCmd(char *const *cmd) __attribute__((nonnull));
void ExecCmd_Win32(char *cmd);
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
#endif

/**
 * @brief Revert the pending responses, or keep them if revert_on_stop is disabled.
 */
void ExecdShutdown(void);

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
size_t wcom_check_manager_config(char **output);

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
} timeout_data;

/* Repeated offender entry */
typedef struct _repeated_offender {
    int count;
    time_t release_at;  // When the last block applied to this key ends
} repeated_offender;

void FreeTimeoutEntry(timeout_data *timeout_entry);
void FreeTimeoutList();

/* Pending stateful responses kept across restarts, relative to the installation directory */
#define EXECD_PENDING_FILE      "active-response/pending.json"
#define EXECD_PENDING_VERSION   1
#define EXECD_PENDING_HEADER    "{\"version\":1}"
#define EXECD_PENDING_MAX_LINE  (4 * 1024 * 1024)

#define EXEC_PENDING_SAVE_ERROR "Could not save the pending active responses to '%s': %s. They will not be reverted if the agent stops uncleanly."
#define EXEC_SHUTDOWN_KEEP      "Shutdown received. Keeping %d pending responses applied until their timeout (revert_on_stop is disabled)."
#define EXEC_PENDING_RESUMED    "Resuming %d pending responses from the previous run."
#define EXEC_PENDING_REVERT_ALL "Reverting %d pending responses from the previous run, since active response is disabled."
#define EXEC_PENDING_LOAD_ERROR "Could not load the pending active responses from '%s': %s. Their reversals are lost; the file is kept as '%s'."
#define EXEC_PENDING_LOAD_DROP  "Could not load the pending active responses from '%s': %s. Their reversals are lost; the file could not be set aside, so it was removed."
#define EXEC_SHUTDOWN_KEEP_FAIL "Shutdown received. The pending responses could not be recorded to be resumed (revert_on_stop is disabled): reverting them."

/**
 * @brief Rewrite EXECD_PENDING_FILE with the entries of the timeout list, atomically.
 *
 * An empty list removes the file. The list's cursor is not used.
 *
 * @param list Timeout list. On Windows the caller holds its mutex.
 * @return 0 on success, -1 on error (logged).
 */
int ExecdPendingSave(const OSList *list);

/**
 * @brief Record in EXECD_PENDING_FILE an entry just added to the timeout list, or one whose
 * countdown was restarted. Rewrites the file when it has grown well past the list.
 *
 * @param list Timeout list, already holding the entry. On Windows the caller holds its mutex.
 * @param entry The entry.
 * @return 0 on success, -1 on error (logged).
 */
int ExecdPendingAdd(const OSList *list, const timeout_data *entry);

/**
 * @brief Record in EXECD_PENDING_FILE that an entry left the timeout list. Removes the file
 * when the list is empty.
 *
 * @param list Timeout list, no longer holding the entry. On Windows the caller holds its mutex.
 * @param rkey Key of the entry.
 * @return 0 on success, -1 on error (logged).
 */
int ExecdPendingDelete(const OSList *list, const char *rkey);

/**
 * @brief Add the entries of EXECD_PENDING_FILE to a timeout list.
 *
 * Entries that are malformed, name an executable outside the active response folder or a
 * missing one, or whose key is already in the list are skipped. An addition time later than
 * now becomes now. An entry written in another boot is marked other_boot. A file that cannot
 * be read or has no valid header is renamed with an ".invalid" suffix.
 *
 * @param list Timeout list.
 * @param now Current time.
 * @return Number of entries added, or -1 if the file could not be used.
 */
int ExecdPendingLoad(OSList *list, time_t now);

/**
 * @brief Remove EXECD_PENDING_FILE and its temporary file.
 */
void ExecdPendingRemove(void);

/**
 * @brief Load the pending responses of a previous run into the timeout list and revert the
 * expired ones.
 */
void ExecdPendingResume(void);

/**
 * @brief Revert every response of EXECD_PENDING_FILE and remove it. For a start with active
 * response disabled.
 */
void ExecdPendingRevertAll(void);

extern int ar_revert_on_stop;

#endif /* EXECD_H */
