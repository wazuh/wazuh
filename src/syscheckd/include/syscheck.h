/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef SYSCHECK_H
#define SYSCHECK_H

#include "syscheck-config.h"
#include "agent_sync_protocol_c_interface_types.h"
#include "commonDefs.h"
#include "syscheck_op.h"
#include <cJSON.h>
#include <stdbool.h>

#define MAX_LINE PATH_MAX + 256

/* Notify list size */
#define NOTIFY_LIST_SIZE 32

/* Audit defs */
#define WDATA_DEFAULT_INTERVAL_SCAN 300
// Root-owned directory; only root creates this socket and connects to it.
#define AUDIT_SOCKET                "var/audit/socket"
#define MAX_CONN_RETRIES            5          // Max retries to reconnect to Audit socket
#define AUDIT_CONF_FILE             "tmp/af_wazuh.conf"
#define AUDIT_HEALTHCHECK_DIR       "tmp"
#define AUDIT_HEALTHCHECK_KEY       "wazuh_hc"
#define AUDIT_HEALTHCHECK_FILE      "tmp/audit_hc"

#define FIM_SYNC_PROTOCOL_DB_PATH   "queue/fim/db/fim_sync.db"
#define FIM_SYNC_RETRIES 3

/* How long fim_shutdown_waiter() waits for the inventory synchronization thread to exit before
 * giving up on the database teardown. */
#define FIM_SYNC_EXIT_TIMEOUT_MS 20000

#ifdef WIN32
/* Windows cannot afford the POSIX bound. The teardown runs inside the service control handler,
 * which has to return well within the 30 seconds the SCM allows for it, and wm_kill_children()
 * plus stop_wmodules() already ran by then. The whole teardown is therefore budgeted, and the
 * SCM wait hint is derived from that budget rather than guessed. */
#define FIM_SYNC_EXIT_TIMEOUT_WIN_MS 7000
#define FIM_SCAN_MUTEX_WAIT_MS       3000
#define FIM_SCAN_MUTEX_POLL_MS       100
#define FIM_TEARDOWN_BUDGET_MS       (FIM_SYNC_EXIT_TIMEOUT_WIN_MS + (2 * FIM_SCAN_MUTEX_WAIT_MS))
#endif

#define FIM_FILES_SYNC_INDEX         "wazuh-states-fim-files"
#ifdef WIN32
#define FIM_REGISTRY_KEYS_SYNC_INDEX   "wazuh-states-fim-registry-keys"
#define FIM_REGISTRY_VALUES_SYNC_INDEX "wazuh-states-fim-registry-values"
#endif

// The length of a SHA-1 hash in its hexadecimal string representation.
#define FILE_PATH_SHA1_SIZE (SHA_DIGEST_LENGTH * 2)

// The required buffer size to store a hexadecimal SHA-1 hash string, including its null terminator.
#define FILE_PATH_SHA1_BUFFER_SIZE (FILE_PATH_SHA1_SIZE + 1)

#ifdef WIN32
#define FIM_REGULAR   _S_IFREG
#define FIM_DIRECTORY _S_IFDIR
#else
#define FIM_REGULAR   S_IFREG
#define FIM_DIRECTORY S_IFDIR
#define FIM_LINK      S_IFLNK
#endif

/* Win32 does not have lstat */
#ifdef WIN32
#define w_stat(x, y) w_stat64(x, y)
#define w_lstat(x, y) w_stat64(x, y)
#define stat _stat64
#else
#define w_lstat(x, y) lstat(x, y)
#endif

/* Global config */
extern syscheck_config syscheck;
extern int notify_scan;
extern int sys_debug_level;
extern int audit_queue_full_reported;
extern int ebpf_kernel_queue_full_reported;

extern int synced_docs_files;
extern int synced_docs_registry_keys;
extern int synced_docs_registry_values;
extern pthread_mutex_t synced_docs_mutex;
extern volatile bool is_fim_shutdown;

typedef enum fim_event_type
{
    FIM_ADD,
    FIM_DELETE,
    FIM_MODIFICATION
} fim_event_type;

typedef enum fim_scan_event
{
    FIM_SCAN_START,
    FIM_SCAN_END
} fim_scan_event;

typedef enum fim_state_db
{
    FIM_STATE_DB_EMPTY,
    FIM_STATE_DB_NORMAL,
    FIM_STATE_DB_80_PERCENTAGE,
    FIM_STATE_DB_90_PERCENTAGE,
    FIM_STATE_DB_FULL
} fim_state_db;

typedef struct _event_data_s
{
    int report_event;
    fim_event_mode mode;
    fim_event_type type;
    struct stat statbuf;
    whodata_evt* w_evt;
} event_data_t;

typedef struct fim_tmp_file
{
    union
    {
        // type_storage
        FILE* fd;
        W_Vector* list;
    };
    char* path;
    int elements;
} fim_tmp_file;

typedef struct diff_data
{
    int file_size;
    int size_limit;
    unsigned int lock_slot;

    char* compress_folder;
    char* compress_file;

    char* tmp_folder;
    char* file_origin;
    char* new_file;
    char* uncompress_file;
    char* compress_tmp_file;
    char* diff_file;
} diff_data;

// Stores items that need their sync flag changed
typedef struct pending_sync_item
{
    cJSON* json; // Contains the fields of the table's primary key and the current version of the document
    int sync_value;
} pending_sync_item_t;

#ifdef WIN32
/* Flags to know if a directory/file's watcher has been removed */
#define FIM_RT_HANDLE_CLOSED 0
#define FIM_RT_HANDLE_OPEN   1

/* Default value type for cases where type is undefined.
   0x0000000C is the one after the last defined type, REG_QWORD (0x0000000B) */
#define REG_UNKNOWN 0x0000000C
#endif

/** Function Prototypes **/

/**
 * @brief Start the file integrity monitoring daemon
 *
 */
void start_daemon(void);

/**
 * @brief Read Syscheck configuration from the XML configuration file
 *
 * @param cfgfile Path of the XML configuration file
 * @return 1 if there are no configured directories or registries, 0 on success, -1 on error
 */
int Read_Syscheck_Config(const char* cfgfile) __attribute__((nonnull));

/**
 * @brief Get the Syscheck Config object
 *
 * @return JSON format configuration
 */
cJSON* getSyscheckConfig(void);

/**
 * @brief Get the Syscheck Internal Options object
 *
 * @return JSON format configuration
 */
cJSON* getSyscheckInternalOptions(void);

/**
 * @brief Read the syscheck internal options (to be deprecated)
 *
 * @param debug_level Debug level to be set in the syscheck daemon
 */
void read_internal(int debug_level);

/**
 * @brief Performs an integrity monitoring scan
 *
 * @return A timestamp taken as soons as the scan ends.
 */
time_t fim_scan();

/**
 * @brief Stop scanning files for one second if the max number of files scanned has been reached.
 *
 */
void check_max_fps();

/**
 * @brief Process FIM realtime event
 *
 * @param [in] file Path of the file to check
 */
void fim_realtime_event(char* file);

/**
 * @brief Process FIM whodata event
 *
 * @param w_evt Whodata event
 */
void fim_whodata_event(whodata_evt* w_evt);

/**
 * @brief Update directories configuration with the wildcard list, at runtime
 *
 */
void update_wildcards_config();

/**
 * @brief Prints the scan information
 *
 */
void fim_print_info(struct timespec start, struct timespec end, clock_t cputime_start);

/**
 * @brief Sleep during rt_delay milliseconds
 *
 */
void fim_rt_delay();

/**
 * @brief Start real time monitoring
 *
 * @return 0 on success, -1 on error
 */
int realtime_start(void);

/**
 * @brief Add a directory to real time monitoring
 *
 * @param dir Path to file or directory
 * @param configuration Configuration associated with the file or directory
 * @return 1 on success, -1 on realtime_start failure, -2 on set_winsacl failure, and 0 on other errors
 */
int realtime_adddir(const char* dir, directory_t* configuration);

#ifdef INOTIFY_ENABLED
/**
 * @brief Add an inotify watch to monitoring directory
 *
 * @param dir Path to file or directory
 * @param configuration Configuration associated with the file or directory
 * @return 1 on success, -1 on failure
 */
int fim_add_inotify_watch(const char* dir, const directory_t* configuration);
#endif

/**
 * @brief Remove an inotify watch
 *
 * @param configuration Configuration associated with the file or directory
 */
void fim_realtime_delete_watches(const directory_t* configuration);

/**
 * @brief Check whether the realtime event queue has overflown.
 *
 * @return 0 if the queue hasn't overflown, 1 otherwise.
 */
int fim_realtime_get_queue_overflow();

/**
 * @brief Set the value of the queue overflown flag.
 *
 * @param value The new value to set the queue overflow flag.
 */
void fim_realtime_set_queue_overflow(int value);

/**
 * @brief Log the number of realtime watches currently set.
 */
void fim_realtime_print_watches();

/**
 * @brief Process events in the real time queue
 *
 */
void realtime_process(void);

/**
 * @brief Deletes subdirectories watches when a folder changes its name
 *
 * @param dir Directory whose subdirectories need to delete their watches
 */

void delete_subdirectories_watches(char* dir);

/**
 * @brief Remove stale watches from the realtime hashmap
 */
void realtime_sanitize_watch_map();

/**
 * @brief Frees the memory of a Whodata event structure
 *
 * @param [out] w_evt
 */
void free_whodata_event(whodata_evt* w_evt);

/**
 * @brief Send a message related to syscheck change/addition/deletion
 *
 * @param msg The message to be sent
 */
void send_syscheck_msg(const cJSON* msg) __attribute__((nonnull));

/**
 * @brief Persist a message related to syscheck change/addition/deletion
 *
 * @param id The unique identifier for the event (e.g., hash of the file path).
 * @param operation The type of operation.
 * @param index The index for the event.
 * @param _msg The message to be persisted
 * @param version The document version (64-bit unsigned integer)
 */
void persist_syscheck_msg(const char* id, Operation_t operation, const char* index, const cJSON* _msg, uint64_t version) __attribute__((nonnull(1, 3, 4)));

/**
 * @brief Serializes syscheck.sync_handle use against the shutdown teardown (issue #37334).
 *
 * The sync protocol users that are not joined before the handle is destroyed (event
 * persistence, syscom's fim_sync responses, the DataClean paths and the scheduled-scan
 * asp_reset) take it for reading around each asp_* call, and the shutdown path destroys
 * the handle and resets it to NULL under the write lock.
 */
extern pthread_rwlock_t fim_sync_handle_rwlock;

/**
 * @brief Validate and persist a FIM event with schema validation
 *
 * Validates the event against the schema and persists it if valid.
 * Logs errors if validation fails. Can optionally mark items for deferred deletion.
 *
 * IMPORTANT - Memory management of failed_item_data:
 * - If returns FALSE (validation failed): failed_item_data was added to failed_list, DO NOT free it
 * - If returns TRUE (validation passed): caller MUST free failed_item_data if it was allocated
 *
 * @param stateful_event The cJSON event to validate and persist
 * @param id The unique identifier for the event
 * @param operation The type of operation (CREATE, MODIFY, DELETE)
 * @param index The index pattern for schema validation (e.g., FIM_FILES_SYNC_INDEX)
 * @param document_version The document version (64-bit unsigned integer)
 * @param item_description Description of the item for logging (e.g., "file /path/to/file")
 * @param mark_for_deletion If true and validation fails for INSERT/MODIFY, failed_item_data will be added to failed_list
 * @param failed_list Optional OSList to add failed items for deferred deletion (can be NULL if mark_for_deletion is false)
 * @param failed_item_data Optional data to add to failed_list if validation fails (can be NULL).
 *                          Caller must free this if function returns true and it was allocated.
 *
 * @return true if validation passed and event was persisted (or schema validation is disabled), false if validation failed
 */
bool validate_and_persist_fim_event(
    const cJSON* stateful_event,
    const char* id,
    Operation_t operation,
    const char* index,
    uint64_t document_version,
    const char* item_description,
    bool mark_for_deletion,
    OSList* failed_list,
    void* failed_item_data,
    int sync_flag
) __attribute__((nonnull(1, 2, 4, 6)));

/**
 * @brief Clean up files that failed schema validation by deleting them from DBSync
 *
 * @param failed_paths OSList containing file paths (char*) that failed validation. Can be NULL.
 */
void cleanup_failed_fim_files(OSList* failed_paths);

/**
 * @brief Clean up registry keys that failed schema validation by deleting them from DBSync
 *
 * @param failed_keys OSList containing failed_registry_key_t structures. Can be NULL.
 */
void cleanup_failed_registry_keys(OSList* failed_keys);

/**
 * @brief Clean up registry values that failed schema validation by deleting them from DBSync
 *
 * @param failed_values OSList containing failed_registry_value_t structures. Can be NULL.
 */
void cleanup_failed_registry_values(OSList* failed_values);

/**
 * @brief Add a pending sync item to the list.
 *
 * @param pending_items OSList to store pending sync items.
 * @param json The JSON object containing path and version.
 * @param sync_value The sync flag value to set (0 or 1).
 */
void add_pending_sync_item(OSList* pending_items, const cJSON* json, int sync_value);

/**
 * @brief Free function for pending_sync_item_t.
 *
 * @param data Pointer to a pending_sync_item_t structure.
 */
void free_pending_sync_item(void* data);

/**
 * @brief Process pending sync flag updates after transaction commit.
 *
 * Does not log a summary itself: a single realtime/whodata event can call this with a
 * one-item list, and logging per call there would flood debug=1 on a mass create/modify
 * (e.g. copying many files into a monitored directory). Callers that run once per scan or
 * per startup check (fim_file_scan(), fim_registry_scan(), and the document-limit
 * promote/demote paths in fim_initialize()) log their own summary from the returned count;
 * the realtime/whodata call site in fim_file() does not log at all.
 *
 * @param table_name Name of the table the pending items belong to.
 * @param pending_items OSList of pending_sync_item_t to update sync flags.
 * @return Number of items successfully updated (fim_db_set_sync_flag() failures aren't counted).
 */
int process_pending_sync_updates(char* table_name, OSList* pending_items);

/**
 * @brief Send a log message
 *
 * @param msg The message to be sent
 * @return 0 on success, -1 on error
 */
int send_log_msg(const char* msg);

#ifdef __linux__
#define READING_MODE     0
#define HEALTHCHECK_MODE 1

/**
 * @brief Initialize Audit events reader thread
 *
 * @return 1 on success, -1 on error
 */
int audit_init(void);

/**
 * @brief Retrieves the id of an audit event
 *
 * @param event An audit event
 * @return The string id of the event
 */
char* audit_get_id(const char* event);

/**
 * @brief Initialize regular expressions
 *
 * @return 0 on success, -1 on error
 */
int init_regex(void);

/**
 * @brief Adds audit rules to directories
 *
 * @param path Path of the configured rule
 */
void add_whodata_directory(const char* path);

/**
 * @brief Function the delete the audit rule for a specfic path
 *
 * @param path: Path of the configured rule.
 */
void remove_audit_rule_syscheck(const char* path);

/**
 * @brief Read an audit event from socket
 *
 * @param [out] audit_sock The audit socket to read the events from
 * @param [in] running atomic_int that holds the status of the running thread.
 */
void audit_read_events(int* audit_sock, atomic_int_t* running);

/**
 * @brief Thread in charge of pulling messages from the audit queue and parse them to generate events.
 */
void* audit_parse_thread();

/**
 * @brief Makes Audit thread to wait for audit healthcheck to be performed
 *
 */
void audit_set_db_consistency(void);

/**
 * @brief Function that gets the Audit version using auditctl command
 *
 * @param [out] out_code The variable where to store the version code
 * @return 0 on success, -1 on error
 */
int get_audit_version_code(unsigned* out_code);

/**
 * @brief Check if the Audit daemon is installed and running
 *
 * @return The PID of Auditd
 */
int check_auditd_enabled(void);

/**
 * @brief Create the necessary file to store the audit rules to be loaded by the immutable mode.
 *
 */
void audit_create_rules_file();

/**
 * @brief Set all directories that don't have audit rules and have whodata enabled to realtime.
 *
 */
void audit_rules_to_realtime();

/**
 * @brief Build the list of audisp plugin configurations to try, ordered by preference
 *
 * @param plugin_dir [out] Directory holding the audisp plugin configuration files
 * @param templates [out] Array to fill with the configuration templates, most preferred first
 * @param max Size of the templates array
 * @return Number of candidates written to templates, 0 if no known plugins directory was found
 */
int audisp_get_candidates(const char **plugin_dir, const char **templates, int max);

/**
 * @brief Whether the audisp plugin configuration on disk is one of the known templates
 *
 * @param plugin_dir Directory holding the audisp plugin configuration files
 * @param templates Known configuration templates
 * @param count Number of templates
 * @return 1 when the file on disk matches one of them, 0 otherwise
 */
int audisp_configuration_is_known(const char *plugin_dir, const char **templates, int count);

/**
 * @brief Configure the audisp plugin and connect to the who-data socket, probing the known
 *        configurations until one of them yields a socket that can be connected to
 *
 * @return File descriptor of the connected socket, -1 on error
 */
int configure_and_connect_audit_socket(void);

/**
 * @brief Write the given audisp plugin configuration and restart Auditd if it changed
 *
 * @param plugin_dir Directory holding the audisp plugin configuration files
 * @param audisp_config Configuration template to render
 * @return 0 when the configuration is in place, 1 when it was written but Auditd was not
 *         restarted because restart_audit is disabled, -1 on error (a failed Auditd restart
 *         included)
 */
int set_auditd_config_template(const char *plugin_dir, const char *audisp_config);

/**
 * @brief Removes the Audit plugin configuration file, if present.
 */
void audit_remove_plugin_config(void);

/**
 * @brief Initialize Audit evsents socket
 *
 * @return File descriptor of the socket, -1 on error
 */
int init_auditd_socket(void);

/**
 * @brief Reconnect to the Auditd socket, retrying up to MAX_CONN_RETRIES times
 *
 * @param audit_sock Output: file descriptor of the reconnected socket, -1 on failure
 * @return File descriptor of the socket, -1 on error
 */
int audit_reconnect_with_retries(int *audit_sock);

/**
 * @brief Reloads audit rules every RELOAD_RULES_INTERVAL seconds
 *
 */
void* audit_reload_thread();

/**
 * @brief Thread that performs a healthcheck on audit
 * It reads an event from audit socket to check if it's running
 *
 * @param [out] audit_sock The audit socket to read the events from
 */
void* audit_healthcheck_thread(int* audit_sock);

// TODO
/**
 * @brief
 *
 * @param cwd
 * @param path0
 * @param path1
 * @return A string with generated path
 */
char* gen_audit_path(char* cwd, char* path0, char* path1);

/**
 * @brief Add cwd and exe of parent process
 *
 * @param ppid ID of parent process
 * @param parent_name String where save the parent name (exe)
 * @param parent_cwd String where save the parent working directory (cwd)
 */
void get_parent_process_info(char* ppid, char** const parent_name, char** const parent_cwd);

/**
 * @brief Reloads audit rules to configured directories
 * This is necessary to include audit rules for hot added directories in the configuration
 *
 */
void fim_audit_reload_rules(void);

/**
 * @brief Parses an audit event and sends the corresponding alert message
 *
 * @param buffer The audit event to parse
 */
void audit_parse(char* buffer);

/**
 * @brief Generate the audit event that the healthcheck thread should read
 *
 * @param audit_socket The audit socket to read the events from. Updated if the healthcheck reconnects
 * @return 0 on success, -1 on error
 */
int audit_health_check(int *audit_socket);

/**
 * @brief Deletes all the existing audit rules added by FIM
 *
 */
void clean_rules(void);

#elif WIN32
/**
 * @brief Initializes the whodata scan mode
 *
 * @return 0 on success, 1 on error
 */
int run_whodata_scan(void);

/**
 * @brief
 *
 * @return 0 on success, 1 on error
 */
int whodata_audit_start();

/**
 * @brief Configure the SACL in a configured folder for Whodata auditing
 *
 * @param dir The name of the folder to configure
 * @param configuration The configuration associated with the folder.
 * @return 0 on success, 1 on error
 */
int set_winsacl(const char* dir, directory_t* configuration);

/**
 * @brief In case SACLs and policies have been set, restore them
 */
void audit_restore();

/**
 * @brief Thread that checks the status of the whodata configured folders
 * It checks if the folder has ben re-added, if its SACL has been changed or if it has been deleted.
 *
 */

long unsigned int WINAPI state_checker(__attribute__((unused)) void* _void);
#endif

/**
 * @brief Function that generates the diff file of a file monitored when the option report_changes is activated
 *
 * @param filename Path of file monitored
 * @param configuration Configuration associated with the given path.
 * @return String with the diff to add to the alert
 */

char* fim_file_diff(const char* filename, const directory_t* configuration);

/**
 * @brief Stores the report_changes snapshot of a file if it has none, without computing a diff
 *
 * @param filename Path of file monitored
 * @param configuration Configuration associated with the given path.
 */
void fim_file_diff_baseline(const char* filename, const directory_t* configuration);

/**
 * @brief Deletes the filename diff folder and modify diff_folder_size if disk_quota enabled
 *
 * @param filename Path of the file that has been deleted
 */
void fim_diff_process_delete_file(const char* filename);

#ifdef WIN32
/**
 * @brief Function that generates the diff file of a Windows registry when the option report_changes is activated
 * It creates a file with the content of the value, to compute differences
 *
 * @param key_name Path of the registry key monitored
 * @param value_name Name of the value that has generated the alert
 * @param value_data Content of the value to be checked
 * @param data_type The type of value we are checking
 * @param configuration Config of the registry key
 * @return String with the changes to add to the alert
 */

char* fim_registry_value_diff(const char* key_name,
                              const char* value_name,
                              const char* value_data,
                              DWORD data_type,
                              const registry_t* configuration);
#endif

/**
 * @brief Initializes the locks used by report_changes
 */
void fim_diff_init(void);

/**
 * @brief Result of running the diff/fc command
 */
typedef enum fim_diff_exec_rc {
    FIM_DIFF_EXEC_SAME,     ///< The files are the same
    FIM_DIFF_EXEC_DIFF,     ///< The output file holds the differences, possibly cut at the output limit
    FIM_DIFF_EXEC_TIMEOUT,  ///< The command exceeded its time limit and was killed
    FIM_DIFF_EXEC_MEMORY,   ///< The command exceeded its memory limit
    FIM_DIFF_EXEC_FAILED,   ///< The command ran and failed
    FIM_DIFF_EXEC_ERROR     ///< The command could not be run
} fim_diff_exec_rc;

/**
 * @brief Compares two files with diff (fc on Windows) with bounded time, memory and output, without a shell
 *
 * @param old_file Previous content
 * @param new_file Current content
 * @param out_file File to create with the differences; it must not exist
 *
 * @return Result of the comparison
 */
fim_diff_exec_rc fim_diff_exec(const char *old_file, const char *new_file, const char *out_file);

#ifdef WIN32
/**
 * @brief Deletes the value diff folder and modifies diff_folder_size if disk_quota enabled
 *
 * @param key_name Path of the registry that contains the deleted value
 * @param value_name Path of the value that has been deleted
 * @param arch Arch type of the registry
 */
void fim_diff_process_delete_value(const char* key_name, const char* value_name, int arch);
#endif

/**
 * @brief Initializes all syscheck data
 *
 */
void fim_initialize();

/**
 * @brief Initializes Windows whodata thread, or send signal to start audit threat in Linux
 *
 */
int fim_whodata_initialize();

#ifndef WIN32

/**
 * @brief Thread that creates a socket for communication with the API
 * Com request thread dispatcher
 *
 * @param Argument to be passed to the thread
 */
void* syscom_main(void* arg);
#endif

/**
 * @brief Dispatches messages from API directed to syscheck module
 *
 * @param [in] command The input command sent from the API
 * @param [in] command_len Length in bytes of the input command
 * @param [out] output The output buffer to be filled (answer for the API)
 * @return The size of the output buffer
 */
size_t syscom_dispatch(char* command, size_t command_len, char** output);

/**
 * @brief
 *
 * @param [in] section The specific section to be checked sent from the API
 * @param [out] output The output buffer to be filled (answer for the API)
 * @return The size of the output buffer
 */
size_t syscom_getconfig(const char* section, char** output);

/**
 * @brief Build this daemon's entry for the agent's /config document.
 *
 * @param output Receives the allocated "ok <json>" reply.
 * @return Length of *output.
 */
size_t syscom_getallconfig(char** output);

// Flush on-demand synchronization variables (thread-safe with atomic operations)
extern atomic_int_t fim_flush_in_progress;  // 0 = idle, 1 = flush active
extern atomic_int_t fim_flush_result;       // 0 = success, -1 = error (valid only when in_progress=0)

/**
 * @brief Pauses FIM scanning
 *
 * @return 0 on success, -1 on error
 */
int fim_execute_pause(void);

/**
 * @brief Checks if FIM pause is completed
 *
 * @return 1 if pause in progress, 0 if completed, -1 on error
 */
int fim_execute_is_pause_completed(void);

/**
 * @brief Cleans up and releases scan mutexes held by pause
 */
void fim_syscom_cleanup_pause(void);

/**
 * @brief Flushes FIM synchronization pending data (async)
 *
 * @return 0 on success (request accepted), -1 on error
 */
int fim_execute_flush(void);

/**
 * @brief Checks if FIM flush is completed
 *
 * @return 1 if flush is in progress, 0 if completed successfully, -1 if completed with error
 */
int fim_execute_is_flush_completed(void);

/**
 * @brief Gets the FIM maximum data version
 *
 * @return Version number, -1 on error
 */
int fim_execute_get_version(void);

/**
 * @brief Sets the FIM maximum data version
 *
 * @param version The version to set
 * @return 0 on success, -1 on error
 */
int fim_execute_set_version(int version);

/**
 * @brief Resumes FIM scanning
 *
 * @return 0 on success, -1 on error
 */
int fim_execute_resume(void);

#ifdef WIN_WHODATA
/**
 * @brief Updates the SACL of an specific file, unless it already has the whodata audit ACE
 *
 * @param obj_path The path of the file to update the SACL of
 * @param is_file 1 if the object is a file, 0 if it is a directory
 * @return 0 on success, -1 on error
 */
int w_update_sacl(const char *obj_path, int is_file);
#endif

#ifdef WIN32
/**
 * @brief Get the number of realtime watches opened by FIM.
 *
 * @return Number of realtime watches.
 */
unsigned int get_realtime_watches();
#endif

/**
 * @brief Checks the DB state, sends a message alert if necessary
 *
 */
void fim_check_db_state(int nodes_limit, int nodes_count, fim_state_db* db_state, const char* table_name);

/**
 * @brief Checks the size of the queue/diff/local folder
 *
 */
void fim_diff_folder_size();

/**
 * @brief Get shutdown process flag.
 *
 * @return Process shutdown flag.
 */
bool fim_shutdown_process_on();

#ifdef WIN32
/**
 * @brief Registers the FIM database teardown hook that closes the inventory synchronization
 *        database on the service stop path (issue #38212).
 *
 * Call it as soon as the synchronization handle exists, so a stop arriving before the
 * synchronization thread is launched still closes fim_sync.db.
 */
void fim_sync_register_teardown_hook(void);
#endif

#ifdef __linux__
#ifdef ENABLE_AUDIT
/**
 * @brief Initializes eBPF and does the healthcheck to check availability.
 */
void check_ebpf_availability();

/**
 * @brief Sends the whodata directories to the eBPF programs so they drop events for other paths.
 */
void fim_ebpf_update_dirs();
#endif /* ENABLE_AUDIT */
#endif
#endif /* SYSCHECK_H */
