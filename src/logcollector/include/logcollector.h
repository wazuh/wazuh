/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef LOGREADER_H
#define LOGREADER_H

#ifndef ARGV0
#define ARGV0 "wazuh-logcollector"
#endif

#define N_MIN_INPUT_THREADS   1
#define N_OUPUT_THREADS       1
#define OUTPUT_MIN_QUEUE_SIZE 128
#define WIN32_MAX_FILES       200

///< Size of hash table to save the status file
#define LOCALFILES_TABLE_SIZE 40

#define FILE_HEAD_SIZE 4096

///< JSON path wich contains the files position of last read
#ifdef WIN32
#define LOCALFILE_STATUS "queue\\logcollector\\file_status.json"
#else
#define LOCALFILE_STATUS "queue/logcollector/file_status.json"
#endif

///< JSON fields for file_status
#define OS_LOGCOLLECTOR_JSON_FILES  "files"
#define OS_LOGCOLLECTOR_JSON_PATH   "path"
#define OS_LOGCOLLECTOR_JSON_HASH   "hash"
#define OS_LOGCOLLECTOR_JSON_OFFSET "offset"
#define OS_LOGCOLLECTOR_JSON_DELAYED "delayed"

#include "config.h"
#include "localfile-config.h"
#include "macos_log.h"
#include "sha1_op.h"
#include "shared.h"

/*** Function prototypes ***/

/* Read logcollector config */
int LogCollectorConfig(const char* cfgfile);

#ifndef WIN32
/**
 * @brief Warn when logcollector.max_files does not fit under the file descriptor limit in force
 *
 * LogCollectorConfig() checks max_files against the configured logcollector.rlimit_nofile, before
 * the soft limit is raised. When the hard limit caps that raise, the limit in force can be lower.
 * @param effective Soft limit in force, as returned by w_raise_nofile_limit().
 */
void w_logcollector_check_max_files(long effective);
#endif

/* Parse read config into JSON format */
cJSON* getLocalfileConfig(void);
cJSON* getSocketConfig(void);
cJSON* getLogcollectorInternalOptions(void);

/* Start log collector daemon */
void LogCollectorStart(void) __attribute__((noreturn));

/* Handle files */
int handle_file(int i, int j, int do_fseek, int do_log);

/* Reload file: open after close, and restore position */
int reload_file(logreader* lf);

/* Close file and save position */
void close_file(logreader* lf);

/* Read syslog file */
void* read_syslog(logreader* lf, int* rc, int drop_it);

#ifdef WIN32
/* Read ucs2 LE file*/
void* read_ucs2_le(logreader* lf, int* rc, int drop_it);

/* Read ucs2 BE file */
void* read_ucs2_be(logreader* lf, int* rc, int drop_it);
#endif

/* Read snort full file */
void* read_snortfull(logreader* lf, int* rc, int drop_it);

/* Read wazuh alert file */
void* read_wazuhalert(logreader* lf, int* rc, int drop_it);

/* Read nmap grepable format */
void* read_nmapg(logreader* lf, int* rc, int drop_it);

/* Read mysql log format */
void* read_mysql_log(logreader* lf, int* rc, int drop_it);

/* Read mysql log format */
void* read_mssql_log(logreader* lf, int* rc, int drop_it);

/* Read postgresql log format */
void* read_postgresql_log(logreader* lf, int* rc, int drop_it);

/* Read multi line logs */
void* read_multiline(logreader* lf, int* rc, int drop_it);

/**
 * @brief Check if any logs should be ignored
 *
 * @param ignore_exp List of ignore regex expressions to be checked
 * @param restrict_exp List of restrict regex expressions to be checked
 * @param log_line Log where to search for a match
 * @return 0 if log should be processed, 1 if log should be ignored
 */
int check_ignore_and_restrict(OSList* ignore_exp, OSList* restrict_exp, const char* log_line);

/**
 * @brief Read multi line logs with variable lenght
 *
 * @param lf status and configuration of the log file
 * @param rc output parameter, returns zero
 * @param drop_it if drop_it is different from 0, the logs will be read and discarded
 * @return NULL
 */
void* read_multiline_regex(logreader* lf, int* rc, int drop_it);

#if defined(Darwin) || (defined(__linux__) && defined(WAZUH_UNIT_TESTING))
/**
 * @brief Read macOS log process output
 *
 * @param lf status and configuration of the macOS instance
 * @param rc output parameter, returns zero
 * @param drop_it if drop_it is different from 0, the logs will be read and discarded
 * @return NULL
 */
void* read_macos(logreader* lf, int* rc, int drop_it);
#endif

#ifdef __linux__
/**
 * @brief Read journald logs
 *
 * @param lf status and configuration of the log file
 * @param rc output parameter, returns zero
 * @param drop_it if drop_it is different from 0, the logs will be read and discarded
 * @return NULL
 */
void* read_journald(logreader* lf, int* rc, int drop_it);

/**
 * @brief Check if journald can be read for a specific id
 *
 * If the journal is not opened, the the function try to open it, returning false if it fails and true if it succeeds.
 * The function sets the id as the owner of the journal.
 * If the journal is opened, the function checks if the id is the owner of the journal,
 * returning true if it is, and false if it is not.
 * @param id the id to be checked
 * @return true if the id is the owner of the journal, false otherwise
 * @note This function is not thread-safe.
 */
bool w_journald_can_read(unsigned long id);

/**
 * @brief Set the only future events flag to the journal log context
 * @param ofe True if only future events should be read, false otherwise
 */
void w_journald_set_ofe(bool ofe);

/**
 * @brief Set the status of the journal log from a JSON object (timestamp to start reading)
 *
 * @param global_json JSON object containing the journal log status
 */
void w_journald_set_status_from_JSON(cJSON* global_json);

/**
 * @brief Get the status of the journal log as a JSON object
 *
 * @return JSON object containing the journal log status
 */
cJSON* w_journald_get_status_as_JSON();

#endif

/* Read DJB multilog format */
/* Initializes multilog */
int init_djbmultilog(logreader* lf);
void* read_djbmultilog(logreader* lf, int* rc, int drop_it);

/* Read events from output of command */
void* read_command(logreader* lf, int* rc, int drop_it);
void* read_fullcommand(logreader* lf, int* rc, int drop_it);

/* Read auditd events */
void* read_audit(logreader* lf, int* rc, int drop_it);

/* Read json events */
void* read_json(logreader* lf, int* rc, int drop_it);

#ifdef WIN32
void win_startel();
void win_readel();
void win_read_vista_sec();
int win_start_event_channel(char* evt_log, char future, char* query, int reconnect_time);
void win_format_event_string(char* string);
#endif

#ifndef WIN32
// Com request thread dispatcher
void* lccom_main(void* arg);
#endif
size_t lccom_dispatch(char* command, char** output);
size_t lccom_getconfig(const char* section, char** output);

/**
 * @brief Build this daemon's entry for the agent's /config document.
 *
 * @param output Receives the allocated "ok <json>" reply.
 * @return Length of *output.
 */
size_t lccom_getallconfig(char** output);

/**
 * @brief Build this daemon's entry for the agent's /stats document.
 *
 * @param output Receives the allocated "ok <json>" reply.
 * @return Length of *output.
 */
size_t lccom_getallstats(char** output);
size_t lccom_getstate(char** output, bool getNextPage);

/*** Global variables ***/
extern int loop_timeout;
extern int logr_queue;
extern int open_file_attempts;
extern logreader* logff;
extern logreader_glob* globs;
extern socket_forwarder* logsk;
extern int vcheck_files;
extern int maximum_lines;
extern socket_forwarder default_agent;
extern int force_reload;
extern int reload_interval;
extern int reload_delay;
extern int free_excluded_files_interval;
extern int state_interval;

typedef enum
{
    CONTINUE_IT,
    NEXT_IT,
    LEAVE_IT
} IT_control;

/* Message queue */
typedef struct w_msg_queue_t
{
    w_queue_t* msg_queue;
    pthread_mutex_t mutex;
    pthread_cond_t available;
    time_t last_warned;              ///< Last time a "queue is full" or "accepting lines again" warning fired for this target
    unsigned long dropped_since_warning; ///< Lines dropped for this target and not yet reported
    const char * target_name;        ///< Cached on push so pop can name the target in the recovery warning
    size_t reserved;                 ///< Slots held by file readers for a line they are about to read
    size_t file_limit;               ///< Most elements plus reservations file readers may reach; the rest is headroom for other producers
    bool readers_waiting;            ///< A reader was refused and waits for the sender to make room
    bool delay_reported;             ///< A "reading is delayed" warning fired and its "resumed" counterpart did not
    time_t delay_warned;             ///< Last time a "reading is delayed" warning fired
} w_msg_queue_t;

/* A file reader's claim on one slot of the agent queue, taken before it reads a line so the line can always be pushed */
typedef struct w_lc_slot_t
{
    w_msg_queue_t * queue;           ///< Agent queue of the reader's targets. NULL if the reader has no agent target: never gated
    bool held;                       ///< A slot is reserved and not pushed yet
    bool refused;                    ///< The reader was refused a slot during this pass
    bool * delayed;                  ///< Flag of the file, set on release if the pass was refused and never cleared here. NULL if the slot is not tied to a file
} w_lc_slot_t;

/* Hash table of queues */
extern OSHash* msg_queues_table;

/* Message structure */
typedef struct w_message_t
{
    char* file;
    char* buffer;
    char queue_mq;
    unsigned int size;
    logtarget* log_target;
} w_message_t;

/* Input thread range */
typedef struct w_input_range_t
{
    int start_i;
    int start_j;
    int end_i;
    int end_j;
} w_input_range_t;

///< Struct to save the position of last line read and the SHA1 hash content
typedef struct file_status
{
    int64_t offset;      ///< Position to read
    EVP_MD_CTX* context; ///< It stores the hashed data calculated so far
    os_sha1 hash;        ///< Content file SHA1 hash
    int64_t head_offset; ///< Bytes covered by head_hash, up to FILE_HEAD_SIZE
    os_sha1 head_hash;   ///< SHA1 hash of the first head_offset bytes
    bool delayed;        ///< Lines may be waiting in the file: a pass was refused a queue slot and none reached the end since
    bool from_last_run;  ///< Loaded from the last run, and the file not opened or resumed yet in this one
    int64_t startup_size; ///< Size of the file when the bookmark was loaded at startup, -1 if not loaded then
} os_file_status_t;

extern w_input_range_t* w_input_threads_range;

/* Init queue hash table */
void w_msg_hash_queues_init();

/* Add entry to queue hash table */
int w_msg_hash_queues_add_entry(const char* key);

/* Push message into the hash queue */
int w_msg_hash_queues_push(const char* str, char* file, unsigned long size, logtarget* targets, char queue_mq);

/**
 * @brief Prepare a file reader's slot for the agent queue of the targets of the given file
 */
void w_lc_slot_init(w_lc_slot_t * slot, logreader * lf);

/**
 * @brief Reserve a slot for the next line, unless the reader already holds one
 *
 * Call before reading a line. When it returns false the agent queue is full for file readers:
 * the reader must stop without reading, and the line stays in the file for a later pass.
 *
 * @return true if the reader may read and push a line.
 */
bool w_lc_slot_take(w_lc_slot_t * slot);

/**
 * @brief Give back the slot if the reader still holds it, and mark the file as delayed if this pass was refused.
 * The mark stays until a pass reaches the end of the file. Call once at the reader's exit
 */
void w_lc_slot_release(w_lc_slot_t * slot);

/**
 * @brief Same as w_msg_hash_queues_push, using the reserved slot for the agent target. The push to it cannot fail
 */
int w_msg_hash_queues_push_slot(const char * str, char * file, unsigned long size, logtarget * targets, char queue_mq,
                                w_lc_slot_t * slot);

/**
 * @brief Current wake-up generation of the input threads. Read it before a pass over the files
 */
unsigned long w_input_room_generation(void);

/**
 * @brief Wake the input threads: the sender made room in the agent queue
 */
void w_input_room_signal(void);

/**
 * @brief Wait up to the given seconds, or until the generation moves past the one given
 */
void w_input_wait(unsigned int seconds, unsigned long generation);

/* Why a file is left while its reader was delayed */
typedef enum w_lc_unread_reason_t
{
    W_LC_UNREAD_ROTATED,             ///< The path holds another file now
    W_LC_UNREAD_TRUNCATED,           ///< The file shrank
    W_LC_UNREAD_REMOVED,             ///< The file is gone or can no longer be opened
    W_LC_UNREAD_NEXT_DATE,           ///< The location carries a date and the day changed
    W_LC_UNREAD_READ_ERROR           ///< A read error sent the reader to the end of the file
} w_lc_unread_reason_t;

/**
 * @brief Warn that a file is left with lines of it not read
 *
 * Warns only if the reader of the file was delayed, that is refused a slot and not at the end of the file since: lines
 * left by a reader that was not held back are lost as they always were, and stay silent. Clears the delay of the file.
 *
 * With a rotation the size is the one of the file that was left: nothing is reported if it does not exceed the position.
 * With a truncation the size is the last one seen, which can be stale: the warning does not depend on it, and gives the
 * count, as a minimum, only if it exceeds the position. Other reasons give no count.
 *
 * @param lf File that was left.
 * @param reason Why it was left.
 * @param size Size of the file. Negative if unknown.
 * @param position Offset the reader reached. Negative if unknown.
 */
void w_lc_warn_unread(logreader * lf, w_lc_unread_reason_t reason, int64_t size, int64_t position);

/* Push message into the queue */
int w_msg_queue_push(
    w_msg_queue_t* msg, const char* buffer, char* file, unsigned long size, logtarget* log_target, char queue_mq);

/* Pop message from the queue */
w_message_t* w_msg_queue_pop(w_msg_queue_t* queue);

/* Output processing thread*/
#ifdef WIN32
DWORD WINAPI w_output_thread(void* args);
#else
void* w_output_thread(void* args);
#endif

/* Prepare pool of output threads */
void w_create_output_threads();

/* Input processing thread */
#ifdef WIN32
DWORD WINAPI w_input_thread(__attribute__((unused)) void* t_id);
#else
void* w_input_thread(__attribute__((unused)) void* t_id);
#endif

/* Prepare pool of input threads */
void w_create_input_threads();

/* Set mutexes for each file */
void w_set_file_mutexes();

/* Read stop signal from reader threads */
int can_read();

/**
 * @brief Update the read position in file status hash table
 * @param path the path is the hash key
 * @param pos new read position
 * @param context EVP_MD_CTX context.
 * @return 0 on succes, otherwise -1
 */
int w_update_file_status(const char* path, int64_t pos, EVP_MD_CTX* context);

/**
 * @brief Get EVP_MD_CTX context or initialize it
 * @param lf Structure that contains file information, with `fd` and `file` non-null.
 * @param context EVP_MD_CTX context.
 * @param position end file position.
 * @return true if returns a valid context, false in otherwise.
 */
bool w_get_hash_context(logreader* lf, EVP_MD_CTX** context, int64_t position);

/**
 * @brief Update the hash context with the line just read by fgets, NUL bytes included
 *
 * fgets does not report how many bytes it read, so the length is the distance between `*position`
 * and the current position of the stream. If the position cannot be read, the line is hashed up to
 * its first NUL, as before (w_ftell already logs the failure).
 * @param lf Structure that contains file information.
 * @param context EVP_MD_CTX context.
 * @param line Line read from `lf->fp`.
 * @param position Position of the stream before the line was read. It is moved to the end of the line.
 */
void w_hash_read_line(logreader *lf, EVP_MD_CTX *context, const char *line, int64_t *position);

extern int sample_log_length;
extern int lc_debug_level;
extern int accept_remote;
extern int N_INPUT_THREADS;
extern int OUTPUT_QUEUE_SIZE;
#ifndef WIN32
extern rlim_t nofile;
#endif

#if defined(Darwin) || (defined(__linux__) && defined(WAZUH_UNIT_TESTING))
extern volatile sig_atomic_t macos_log_shutdown;

/**
 * @brief This function is called to release macOS log's "show" and/or "stream" resources
 */
void w_macos_release_log_execution(void);

/**
 * @brief Same as w_macos_release_log_execution, registered with atexit()
 *
 * It waits at most about 200 ms for the release mutex, as exit() may be called by the thread that holds it.
 */
void w_macos_release_log_execution_atexit(void);

/**
 * @brief This function is called to release macOS log's "show" resources
 */
void w_macos_release_log_show(void);

/**
 * @brief This function is called to release macOS log's "stream" resources
 */
void w_macos_release_log_stream(void);

/**
 * @brief Reads the macOS `log` output every MACOS_LOG_READ_INTERVAL_MS until its process stops
 *
 * @param arg Unused
 * @return NULL
 */
void * w_macos_log_reader(void * arg);
#endif

#endif /* LOGREADER_H */
