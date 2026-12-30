/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "logcollector.h"
#include "state.h"
#include <math.h>
#include <pthread.h>
#include "sysinfo_utils.h"
#include <openssl/evp.h>

// Remove STATIC qualifier from tests
#ifdef WAZUH_UNIT_TESTING
#define STATIC
#else
#define STATIC static
#endif

#ifdef WIN32
#define localtime_r(x, y) localtime_s(y, x)
#endif

#define MAX_ASCII_LINES 10
#define MAX_UTF8_CHARS 1400
#define OFFSET_SIZE     21  ///< Maximum 64-bit integer is 20-char long, plus 1 because of the '\0'
#define RELOAD_EAGAIN_RETRIES 3     ///< Times a reload that hits a transient change is retried before the file is forgotten
#define RELOAD_EAGAIN_DELAY_MS 50   ///< Wait between those retries

/* Prototypes */
STATIC int update_fname(int i, int j);
static int update_current(logreader **current, int *i, int *j);
static void set_read(logreader *current, int i, int j);
static IT_control remove_duplicates(logreader *current, int i, int j);
static int find_duplicate_inode(logreader * lf);
static void set_sockets();
static void files_lock_init(void);
static void check_text_only();
STATIC int check_pattern_expand(int do_seek);
static void check_pattern_expand_excluded();
static void set_can_read(int value);
#ifndef WIN32
static int remove_expanded_file_if_gone(int i, int j);
STATIC void w_logcollector_reject_open_file(logreader * lf, int err);
#else
/**
 * @brief Checks if a file that could not be opened no longer exists
 * @param path Path of the file
 * @return true if its path was not found, false if the file is there or its path could not be checked
 */
STATIC bool w_file_is_gone(const char * path);
#endif
STATIC FILE * w_logcollector_fopen(const char * file, const char * mode);
STATIC void w_logcollector_warn_open(const char * file, int err);

/**
 * @brief Releases the data structure stored in the hash table 'files_status'.
 * @param data Structure of the data to be released
 */
STATIC void free_files_status_data(os_file_status_t *data);

/**
 * @brief Create files_status hash and load the previous estatus from JSON file
 */
STATIC void w_initialize_file_status();

/**
 * @brief Before stop logcollector save the files_status hash on JSON file
 */
STATIC void w_save_file_status();

/* Serializes the periodic status save of the main loop with the one of the shutdown thread: both write the same temporary file */
static pthread_mutex_t file_status_save_mutex = PTHREAD_MUTEX_INITIALIZER;

#ifndef WIN32
/**
 * @brief Run the atexit work (release the macOS log processes, save the files status) on a termination signal,
 * which skips the atexit handlers
 */
STATIC void w_logcollector_shutdown(void);
#endif

/**
 * @brief Load files_status data to hash
 * @param global_json json wich contains the previous files_status hash
 */
STATIC void w_load_files_status(cJSON *global_json);

/**
 * @brief Parse the hash files_status to JSON
 * @return json of all read status files in a string
 */
STATIC char * w_save_files_status_to_cJSON();

/**
 * @brief Set file on the last line read or on the end in case the status hasn't been saved.
 * @param lf logreader to set
 * @return position set on success, otherwise -1
 */
STATIC int64_t w_set_to_last_line_read(logreader *lf);

/**
 * @brief Set file on the end
 * @param lf logreader to set
 * @return 0 on success, otherwise -1
 */
STATIC int64_t w_set_to_pos(logreader *lf, int64_t pos, int mode);

/**
 * @brief Update or add (if it not exit) hash node
 * @param path Hash key
 * @param pos Offset of hash
 * @return 0 on success, otherwise -1
 */
STATIC int w_update_hash_node(char * path, int64_t pos);

/**
 * @brief Whether a file that was just opened starts from its bookmark instead of its end
 *
 * It does, unless only future events are wanted and startup is not over: then only if its last run left it delayed.
 * A bookmark found at startup is no longer treated as the last run's, so a later reopen resumes from it
 * @param lf logreader to check
 * @return true to start from the bookmark, false to start from the end
 */
STATIC bool w_start_from_bookmark(logreader * lf);

/**
 * @brief Record on the bookmark of a file whether lines are waiting in it
 * @param lf logreader of the file
 * @param reached_eof true if the last pass reached the end of the file, which leaves nothing waiting
 */
STATIC void w_update_delayed(logreader * lf, bool reached_eof);

/**
 * @brief Whether a reader that stopped has nothing complete left to read in its file
 *
 * True if its position reached the size of the file, or only a last line without its line feed is left, which readers
 * leave for the next pass. Leaves the position as it was
 * @param lf logreader of the file
 * @return true if no complete line is waiting
 */
STATIC bool w_file_at_end(logreader * lf);

/**
 * @brief Check whether any configured localfile uses $(host_ip) in its output format
 *
 * @retval true At least one localfile uses $(host_ip).
 * @retval false Otherwise.
 */
STATIC bool host_ip_in_formats();

static bool w_file_head_changed(const char * path, const os_file_status_t * data);

/* Global variables */
int loop_timeout;
int logr_queue;
int open_file_attempts;
logreader *logff;
logreader_glob *globs;
socket_forwarder *logsk;
int vcheck_files;
int maximum_lines;
int sample_log_length;
int force_reload;
int reload_interval;
int reload_delay;
int free_excluded_files_interval;
int state_interval;
OSHash * msg_queues_table;

///< To asociate the path, the position to read, and the hash key of lines read.
OSHash * files_status;
///< Use for log messages
char *files_status_name = "file_status";
static int _cday = 0;
int N_INPUT_THREADS = N_MIN_INPUT_THREADS;
int OUTPUT_QUEUE_SIZE = OUTPUT_MIN_QUEUE_SIZE;
socket_forwarder default_agent = { .name = "agent" };
logtarget default_target[2] = { { .log_socket = &default_agent } };

/* Output thread variables */
static pthread_mutex_t mutex;

/* Wakes the input threads when the sender makes room for file readers that were refused a slot */
STATIC pthread_mutex_t room_mutex = PTHREAD_MUTEX_INITIALIZER;
STATIC pthread_cond_t room_cond;
static pthread_once_t room_once = PTHREAD_ONCE_INIT;
static unsigned long room_generation = 0;

/* The wait of the input threads must not follow the wall clock, which NTP or a VM resume can step */
#if defined(__linux__) && defined(CLOCK_MONOTONIC)
#define W_INPUT_WAIT_MONOTONIC_COND
STATIC bool room_cond_monotonic = false; ///< room_cond runs on CLOCK_MONOTONIC. If not, the wait goes in slices of a second
#endif
#ifdef WIN32
static pthread_mutex_t win_el_mutex;
static pthread_mutexattr_t win_el_mutex_attr;
#endif

/* can read synchronization */
static int _can_read = 0;
static rwlock_t can_read_rwlock;

/* Multiple readers / one write mutex */
static rwlock_t files_update_rwlock;

static OSHash *excluded_files = NULL;
static OSHash *excluded_binaries = NULL;

STATIC atomic_int_t _startup_completed = ATOMIC_INT_INITIALIZER(0);

#if defined(Darwin) || (defined(__linux__) && defined(WAZUH_UNIT_TESTING))

STATIC w_macos_log_procceses_t * macos_processes = NULL;
volatile sig_atomic_t macos_log_shutdown = 0;
/* Held while `log` is started and while it is released, so a shutdown never misses a process being started */
STATIC pthread_mutex_t macos_release_mutex = PTHREAD_MUTEX_INITIALIZER;

#endif

int check_ignore_and_restrict(OSList * ignore_exp_list, OSList * restrict_exp_list, const char *log_line) {
    OSListNode *node_it;
    w_expression_t *exp_it;

    if (ignore_exp_list) {
        OSList_foreach(node_it, ignore_exp_list) {
            exp_it = node_it->data;
            /* Check ignore regex, if it matches, do not process the log */
            if (w_expression_match(exp_it, log_line, NULL, NULL)) {
                mdebug2(LF_MATCH_REGEX, log_line, "ignore", w_expression_get_regex_pattern(exp_it));
                return true;
            }
        }
    }

    if (restrict_exp_list) {
        OSList_foreach(node_it, restrict_exp_list) {
            exp_it = node_it->data;
            /* Check restrict regex, only if match every log is processed */
            if (!w_expression_match(exp_it, log_line, NULL, NULL)) {
                mdebug2(LF_MATCH_REGEX, log_line, "restrict", w_expression_get_regex_pattern(exp_it));
                return true;
            }
        }
    }

    return false;
}

/* Handle file management */
void LogCollectorStart()
{
    int i = 0, j = -1, tg;
    int f_check = 0;
    int f_reload = 0;
    int f_free_excluded = 0;
    IT_control f_control = 0;
    IT_control duplicates_removed = 0;
    logreader *current;

#if defined(Darwin) || (defined(__linux__) && defined(WAZUH_UNIT_TESTING))
    w_sysinfo_helpers_t * sysinfo = NULL;
    os_calloc(1, sizeof(w_sysinfo_helpers_t), sysinfo);
    if (!w_sysinfo_init(sysinfo)) {
        merror(SYSINFO_DYNAMIC_INIT_ERROR);
    }
#endif

    /* Create store data */
    excluded_files = OSHash_Create();
    if (!excluded_files) {
        merror_exit(LIST_ERROR);
    }

    /* Create store for binaries data */
    excluded_binaries = OSHash_Create();
    if (!excluded_binaries) {
        merror_exit(LIST_ERROR);
    }

    /* Initialize status file struct (files_status) and set w_save_file_status at the process exit */
    w_initialize_file_status();

    if (atexit(w_save_file_status)) {
        merror(ATEXIT_ERROR);
    }

#ifndef WIN32
    SetSIGShutdownFunc(w_logcollector_shutdown);
#endif

    /* Initialize state component */
    if (state_interval == 0) {
        w_logcollector_state_init(LC_STATE_GLOBAL, false);
    } else if (state_interval > 0) {
        w_logcollector_state_init(LC_STATE_GLOBAL | LC_STATE_INTERVAL, true);
    }


    /* Create the state thread */
#ifndef WIN32
    w_create_thread(w_logcollector_state_main, (void *) &state_interval);
#else
    w_create_thread(NULL,
                    0,
                    w_logcollector_state_main,
                    (void *) &state_interval,
                    0,
                    NULL);
#endif

    set_sockets();
    files_lock_init();

    // Check for expanded files
    check_pattern_expand(1);
    check_pattern_expand_excluded();

    w_mutex_init(&mutex, NULL);
#ifndef WIN32
    /* To check for inode changes */
    struct stat tmp_stat;

    /* Check for ASCII, UTF-8 */
    check_text_only();

    /* Set the files mutexes */
    w_set_file_mutexes();
#else
    BY_HANDLE_FILE_INFORMATION lpFileInformation;
    memset(&lpFileInformation, 0, sizeof(BY_HANDLE_FILE_INFORMATION));
    const char *m_uname;

    win_read_vista_sec();

    /* Check for ASCII, UTF-8 */
    check_text_only();

    w_mutexattr_init(&win_el_mutex_attr);
    w_mutexattr_settype(&win_el_mutex_attr, PTHREAD_MUTEX_ERRORCHECK);
#endif

    mdebug1("Entering LogCollectorStart().");

    /* Initialize each file and structure */
    for (i = 0;; i++) {
        if (f_control = update_current(&current, &i, &j), f_control) {
            if (f_control == NEXT_IT) {
                continue;
            } else {
                break;
            }
        }

        /* Remove duplicate entries */
        /* Returns NEXT_IT if duplicates were removed, LEAVE_IT if an error occurred
           or CONTINUE_IT to continue with the current iteration */
        duplicates_removed = remove_duplicates(current, i, j);
        if (duplicates_removed == NEXT_IT) {
            i--;
            continue;
        }

        if (!current->file) {
            /* Do nothing, duplicated entry */
        } else if (!strcmp(current->logformat, "eventlog")) {
#ifdef WIN32

            minfo(READING_EVTLOG, current->file);
            os_strdup(current->file, current->channel_str);
            win_startel(current->file);

            /* Mutexes are not previously initialized under Windows*/
            w_mutex_init(&current->mutex, &win_el_mutex_attr);
#else
            free(current->file);
#endif
            current->file = NULL;
            current->command = NULL;
            current->fp = NULL;
        } else if (!strcmp(current->logformat, "eventchannel")) {
#ifdef WIN32

#ifdef EVENTCHANNEL_SUPPORT
            minfo(READING_EVTLOG, current->file);
            os_strdup(current->file, current->channel_str);
            win_start_event_channel(current->file, current->future, current->query, current->reconnect_time);
#else
            mwarn("eventchannel not available on this version of Windows");
#endif

            /* Mutexes are not previously initialized under Windows*/
            w_mutex_init(&current->mutex, &win_el_mutex_attr);
#else
            free(current->file);
#endif
            current->file = NULL;
            current->command = NULL;
            current->fp = NULL;
        } else if (strcmp(current->logformat, "command") == 0) {
            current->file = NULL;
            current->fp = NULL;
            current->size = 0;

#ifdef WIN32
            /* Mutexes are not previously initialized under Windows*/
            w_mutex_init(&current->mutex, &win_el_mutex_attr);
#endif
            if (current->command) {
                current->read = read_command;

                mdebug1("Monitoring output of command(%d): %s", current->ign, current->command);
                tg = 0;
                if (current->target) {
                    while (current->target[tg]) {
                        mdebug1("Socket target for '%s' -> %s", current->command, current->target[tg]);
                        tg++;
                    }
                }

                if (!current->alias) {
                    os_strdup(current->command, current->alias);
                }
            } else {
                merror("Missing command argument. Ignoring it.");
            }
        } else if (strcmp(current->logformat, "full_command") == 0) {
            current->file = NULL;
            current->fp = NULL;
            current->size = 0;

#ifdef WIN32
            /* Mutexes are not previously initialized under Windows*/
            w_mutex_init(&current->mutex, &win_el_mutex_attr);
#endif

            if (current->command) {
                current->read = read_fullcommand;

                mdebug1("Monitoring full output of command(%d): %s", current->ign, current->command);
                tg = 0;
                if (current->target){
                    while (current->target[tg]) {
                        mdebug1("Socket target for '%s' -> %s", current->command, current->target[tg]);
                        tg++;
                    }
                }

                if (!current->alias) {
                    os_strdup(current->command, current->alias);
                }
            } else {
                merror("Missing command argument. Ignoring it.");
            }
        }

        else if (strcmp(current->logformat, MACOS) == 0) {
#if defined(Darwin) || (defined(__linux__) && defined(WAZUH_UNIT_TESTING))
            /* Get macOS version */
            w_macos_create_log_env(current, sysinfo);
            current->read = read_macos;
            if (current->macos_log->state != LOG_NOT_RUNNING) {
                if (atexit(w_macos_release_log_execution_atexit)) {
                    merror(ATEXIT_ERROR);
                }
                /* macOS log's resources need to be globally reachable to be released */
                macos_processes = &current->macos_log->processes;

                for (int tg_idx = 0; current->target[tg_idx]; tg_idx++) {
                    mdebug1("Socket target for '%s' -> %s", MACOS_LOG_NAME, current->target[tg_idx]);
                    w_logcollector_state_add_target(MACOS_LOG_NAME, current->target[tg_idx]);
                }
            }
#else
            minfo(LOGCOLLECTOR_ONLY_MACOS);
#endif
            os_free(current->file);
            current->command = NULL;
            os_free(current->fp);
        }

        else if (strcmp(current->logformat, JOURNALD_LOG) == 0) {
#ifdef __linux__
            current->read = read_journald;
            w_journald_set_ofe(current->future);

            if (current->target != NULL) {
                for (int tg_idx = 0; current->target[tg_idx]; tg_idx++) {
                    mdebug1(LOGCOLLECTOR_SOCKET_TARGET, JOURNALD_LOG, current->target[tg_idx]);
                    w_logcollector_state_add_target(JOURNALD_LOG, current->target[tg_idx]);
                }
            }
#else
            minfo(LOGCOLLECTOR_JOURNALD_ONLY_LINUX);
            w_journal_log_config_free(&(current->journal_log));
#endif
            os_free(current->file);
            current->command = NULL;
            os_free(current->fp);
        }

        else if (j < 0) {
            set_read(current, i, j);
            if (current->file) {
                mdebug1(READING_FILE, current->file);
            }
            /* More tweaks for Windows. For some reason IIS places
             * some weird characters at the end of the files and getc
             * always returns 0 (even after clearerr).
             */
#ifdef WIN32
            if (current->fp) {
                if (w_start_from_bookmark(current)) {
                    w_set_to_last_line_read(current);
                } else {
                    int64_t offset = w_set_to_pos(current, 0, SEEK_END);
                    w_update_hash_node(current->file, offset);
                }
            }

            /* Mutexes are not previously initialized under Windows*/
            w_mutex_init(&current->mutex, &win_el_mutex_attr);
#endif
        } else {
            if (current->file) {
                mdebug1(READING_FILE, current->file);
            }

        /* On Windows we need to forward the seek for wildcard files */
#ifdef WIN32
            if (current->fp) {
                if (w_start_from_bookmark(current)) {
                    w_set_to_last_line_read(current);
                } else {
                    int64_t offset = w_set_to_pos(current, 0, SEEK_END);
                    w_update_hash_node(current->file, offset);
                }
            }
#endif
        }
    }

    //Save status localfiles to disk
    w_save_file_status();

    // Initialize message queue's log builder
    mq_log_builder_init(host_ip_in_formats());

    /* Create the output threads */
    w_create_output_threads();

    /* Create the input threads */
    w_create_input_threads();

#if defined(Darwin) || (defined(__linux__) && defined(WAZUH_UNIT_TESTING))
    if (macos_processes != NULL) {
        w_create_thread(w_macos_log_reader, NULL);
    }
#endif

    /* Start up message */
    minfo(STARTUP_MSG, (int)getpid());
    mdebug1(CURRENT_FILES, current_files, maximum_files);

#ifndef WIN32
    // Start com request thread
    w_create_thread(lccom_main, NULL);
#endif
    set_can_read(1);
    atomic_int_set(&_startup_completed, 1);
    minfo("Startup completed. Runtime-discovered files with no bookmark will be read from beginning.");
    /* Daemon loop */
    while (1) {

        /* Free hash table content for excluded files */
        if (f_free_excluded >= free_excluded_files_interval) {
            set_can_read(0); // Stop reading threads
            rwlock_lock_write(&files_update_rwlock);
            set_can_read(1); // Clean signal once we have the lock
            mdebug1("Refreshing excluded files list.");

            OSHash_Free(excluded_files);
            excluded_files = OSHash_Create();

            if (!excluded_files) {
                merror_exit(LIST_ERROR);
            }

            OSHash_Free(excluded_binaries);
            excluded_binaries = OSHash_Create();

            if (!excluded_binaries) {
                merror_exit(LIST_ERROR);
            }

            f_free_excluded = 0;

            rwlock_unlock(&files_update_rwlock);
        }

        if (f_check >= vcheck_files) {
            set_can_read(0); // Stop reading threads
            rwlock_lock_write(&files_update_rwlock);
            set_can_read(1); // Clean signal once we have the lock
            int i;
            int j = -1;
            f_reload += f_check;

            mdebug1("Performing file check.");

            // Force reload, if enabled

            if (force_reload && f_reload >= reload_interval) {
                struct timespec delay = { reload_delay / 1000, (reload_delay % 1000) * 1000000 };

                // Close files

                for (i = 0, j = -1;; i++) {
                    if (f_control = update_current(&current, &i, &j), f_control) {
                        if (f_control == NEXT_IT) {
                            continue;
                        } else {
                            break;
                        }
                    }

                    if (current->file && current->fp) {
                        close_file(current);
                    }
                }

                // Delay: yield mutex

                rwlock_unlock(&files_update_rwlock);

                if (reload_delay) {
                    nanosleep(&delay, NULL);
                }

                set_can_read(0); // Stop reading threads
                rwlock_lock_write(&files_update_rwlock);
                set_can_read(1); // Clean signal once we have the lock

                // Open files again, and restore position

                for (i = 0, j = -1;; i++) {
                    if (f_control = update_current(&current, &i, &j), f_control) {
                        if (f_control == NEXT_IT) {
                            continue;
                        } else {
                            break;
                        }
                    }

                    if (current->file && current->exists) {
                        int reloaded = reload_file(current);
                        int retries;

                        // A transient change (e.g. a rotation in progress) is retried here: a file left unopened
                        // would not be reopened later, as only date-named entries are. The wait is short and only
                        // paid by a file that is changing at that moment.
                        for (retries = 0; reloaded == -1 && errno == EAGAIN && retries < RELOAD_EAGAIN_RETRIES; retries++) {
                            struct timespec retry_delay = { 0, RELOAD_EAGAIN_DELAY_MS * 1000000L };

                            mdebug1("File '%s' changed while being reopened. Trying again.", current->file);
                            nanosleep(&retry_delay, NULL);
                            reloaded = reload_file(current);
                        }

                        if (reloaded == -1) {
                            int rejected = 0;
#ifndef WIN32
                            // Rejected by the file-type or trust check: warn, and keep the entry so it is not re-added
                            rejected = (errno == EPERM || errno == EINVAL);

                            if (rejected) {
                                w_logcollector_warn_open(current->file, errno);
                            } else {
                                minfo(FORGET_FILE, current->file);
                            }
#else
                            minfo(FORGET_FILE, current->file);
#endif
                            w_lc_warn_unread(current, W_LC_UNREAD_REMOVED, -1, -1);
                            os_file_status_t * old_file_status = OSHash_Delete_ex(files_status, current->file);
                            free_files_status_data(old_file_status);
                            w_logcollector_state_delete_file(current->file);
                            current->exists = 0;
                            current->ign++;

                            // Only expanded files that have been deleted will be forgotten

                            if (j >= 0 && !rejected) {
                                if (Remove_Localfile(&(globs[j].gfiles), i, 1, 0,&globs[j])) {
                                    merror(REM_ERROR, current->file);
                                } else {
                                    mdebug1(CURRENT_FILES, current_files, maximum_files);
                                    i--;
                                    continue;
                                }
                            } else if (open_file_attempts) {
                                mdebug1(OPEN_ATTEMPT, current->file, open_file_attempts - current->ign);
                            } else {
                                mdebug1(OPEN_UNABLE, current->file);
                            }
                        }
                    }
                }
            }

            /* Check if any file has been renamed/removed */
            for (i = 0, j = -1;; i++) {
                if (f_control = update_current(&current, &i, &j), f_control) {
                    if (f_control == NEXT_IT) {
                        continue;
                    } else {
                        break;
                    }
                }

                /* These are the windows logs or ignored files */
                if (!current->file) {
                    continue;
                }

                /* Files with date -- check for day change */
                if (current->ffile) {
                    if (update_fname(i, j)) {
                        if (current->fp) {
                            fclose(current->fp);
                        }
                        current->fp = NULL;
                        current->exists = 1;

                        handle_file(i, j, 0, 1);
                        continue;
                    }

                    /* Variable file name */
                    else if (!current->fp && open_file_attempts - current->ign > 0) {
                        handle_file(i, j, 1, 1);
                        continue;
                    }
                }

                /* Check for file change -- if the file is open already */
                if (current->fp) {
#ifndef WIN32

                    /* To help detect a file rollover, temporarily open the file a second time.
                     * Previously the fstat would work on "cached" file data, but this should
                     * ensure it's fresh when hardlinks are used on rotated log files.
                     */
                    FILE *tf;
                    tf = w_logcollector_fopen(current->file, "r");
                    if(tf == NULL) {
                        if (errno == ENOENT) {
                            if(current->exists==1){
                                minfo(FORGET_FILE, current->file);
                                os_file_status_t * old_file_status = OSHash_Delete_ex(files_status, current->file);
                                free_files_status_data(old_file_status);
                                w_logcollector_state_delete_file(current->file);
                                current->exists = 0;
                            }
                            current->ign++;

                            // Only expanded files that have been deleted will be forgotten
                            if (j >= 0) {
                                w_lc_warn_unread(current, W_LC_UNREAD_REMOVED, -1, -1);

                                if (Remove_Localfile(&(globs[j].gfiles), i, 1, 0,&globs[j])) {
                                    merror(REM_ERROR, current->file);
                                } else {
                                    mdebug1(CURRENT_FILES, current_files, maximum_files);
                                    i--;
                                    continue;
                                }
                            } else if (open_file_attempts) {
                                mdebug1(OPEN_ATTEMPT, current->file, open_file_attempts - current->ign);
                            } else {
                                mdebug1(OPEN_UNABLE, current->file);
                            }
                        } else if (errno == EAGAIN) {
                            // Transient race, not a rejection: keep the open fp and re-check next pass.
                            mdebug1("File '%s' changed while being checked. Trying again later.", current->file);
                        } else if (errno == EPERM || errno == EINVAL) {
                            // Rejected by the file-type or trust check: stop reading the file previously opened.
                            w_logcollector_reject_open_file(current, errno);
                            continue;
                        } else {
                            merror(FOPEN_ERROR, current->file, errno, strerror(errno));
                        }
                    }

                    else if ((fstat(fileno(tf), &tmp_stat)) == -1) {
                        fclose(current->fp);
                        fclose(tf);
                        current->fp = NULL;

                        merror(FSTAT_ERROR, current->file, errno, strerror(errno));
                    }
                    else if (fclose(tf) == EOF) {
                        merror("Closing the temporary file %s did not work (%d): %s", current->file, errno, strerror(errno));
                    }
#else
                    HANDLE h1;

                    h1 = wCreateFile(current->file, GENERIC_READ,
                                    FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (h1 == INVALID_HANDLE_VALUE) {
                        fclose(current->fp);
                        current->fp = NULL;
                        minfo(LOGCOLLECTOR_INVALID_HANDLE_VALUE, current->file);
                    } else if (GetFileInformationByHandle(h1, &lpFileInformation) == 0) {
                        fclose(current->fp);
                        CloseHandle(h1);
                        current->fp = NULL;
                        minfo(LOGCOLLECTOR_INVALID_HANDLE_VALUE, current->file);
                    }

                    if (!current->fp) {
                        // A file that is still there keeps its position, to resume from it when it can be opened again
                        bool gone = w_file_is_gone(current->file);

                        if (gone) {
                            w_lc_warn_unread(current, W_LC_UNREAD_REMOVED, -1, -1);
                        }

                        if(current->exists==1){
                            if (gone) {
                                minfo(FORGET_FILE, current->file);
                                os_file_status_t * old_file_status = OSHash_Delete_ex(files_status, current->file);
                                free_files_status_data(old_file_status);
                            }
                            w_logcollector_state_delete_file(current->file);
                            current->exists = 0;
                        }
                        current->ign++;

                        // Only expanded files that have been deleted will be forgotten
                        if (j >= 0) {
                            if (Remove_Localfile(&(globs[j].gfiles), i, 1, 0,&globs[j])) {
                                merror(REM_ERROR, current->file);
                            } else {
                                mdebug2(CURRENT_FILES, current_files, maximum_files);
                                i--;
                                continue;
                            }
                        } else if (open_file_attempts) {
                            mdebug1(OPEN_ATTEMPT, current->file, open_file_attempts - current->ign);
                        } else {
                            mdebug1(OPEN_UNABLE, current->file);
                        }
                    }
#endif

#ifdef WIN32
                    else if (current->fd != (lpFileInformation.nFileIndexLow + lpFileInformation.nFileIndexHigh))
#else
                    else if (current->fd != tmp_stat.st_ino)
#endif
                    {
                        current->exists = 1;

                        char msg_alert[512 + 1];

                        snprintf(msg_alert, 512, "wazuh: File rotated (inode "
                                 "changed): '%s'.",
                                 current->file);

                        /* Send message about log rotated */
                        w_msg_hash_queues_push(msg_alert, "logcollector", strlen(msg_alert) + 1, default_target, LOCALFILE_MQ);

                        mdebug1("File inode changed. %s",
                               current->file);

#ifndef WIN32
                        struct stat old_stat;
                        int64_t old_size = fstat(fileno(current->fp), &old_stat) == 0 ? (int64_t) old_stat.st_size : -1;
#else
                        BY_HANDLE_FILE_INFORMATION old_info;
                        int64_t old_size = get_fp_file_information(current->fp, &old_info) ?
                                           (((int64_t) old_info.nFileSizeHigh << 32) | old_info.nFileSizeLow) : -1;
#endif

                        w_lc_warn_unread(current, W_LC_UNREAD_ROTATED, old_size, w_ftell(current->fp));

                        os_file_status_t * old_file_status = OSHash_Delete_ex(files_status, current->file);
                        free_files_status_data(old_file_status);
                        w_logcollector_state_delete_file(current->file);

                        fclose(current->fp);

#ifdef WIN32
                        CloseHandle(h1);
#endif

                        current->fp = NULL;
                        handle_file(i, j, 0, 1);
                        continue;
                    }
                    // A changed head is only seen here, so lines read since the truncation are sent again
#ifdef WIN32
                    else if (current->size > w_get_file_size_from_info(&lpFileInformation) || w_file_head_changed(current->file, OSHash_Get_ex(files_status, current->file)))
#else
                    else if (current->size > tmp_stat.st_size || w_ftell(current->fp) > tmp_stat.st_size || w_file_head_changed(current->file, OSHash_Get_ex(files_status, current->file)))
#endif
                    {
                        current->exists = 1;
                        char msg_alert[512 + 1];

                        snprintf(msg_alert, 512, "wazuh: File size reduced "
                                 "(inode remained): '%s'.",
                                 current->file);

                        /* Send message about log rotated */
                        w_msg_hash_queues_push(msg_alert, "logcollector", strlen(msg_alert) + 1, default_target, LOCALFILE_MQ);

                        mdebug1("File size reduced. %s",
                                current->file);

                        w_lc_warn_unread(current, W_LC_UNREAD_TRUNCATED, (int64_t) current->size, w_ftell(current->fp));

                        /* Get new file */
                        os_file_status_t * old_file_status = OSHash_Delete_ex(files_status, current->file);
                        free_files_status_data(old_file_status);
                        w_logcollector_state_delete_file(current->file);

                        fclose(current->fp);

#ifdef WIN32
                        CloseHandle(h1);
#endif
                        current->fp = NULL;
                        handle_file(i, j, 0, 1);
                    } else {
#ifdef WIN32
                        CloseHandle(h1);

                        /* Update file size */
                        current->size = w_get_file_size_from_info(&lpFileInformation);
#else
                        current->exists = 1;
                        current->size = tmp_stat.st_size;
#endif
                    }
                } else {
#ifdef WIN32
                    if (!current->command && strcmp(current->logformat,EVENTCHANNEL) && strcmp(current->logformat,EVENTLOG)) {

                        int file_exists = 1;
                        HANDLE h1;

                        h1 = wCreateFile(current->file, GENERIC_READ,
                                        FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                        if (h1 == INVALID_HANDLE_VALUE) {
                            mdebug1(LOGCOLLECTOR_INVALID_HANDLE_VALUE, current->file);
                            file_exists = 0;
                            w_logcollector_state_delete_file(current->file);
                        } else if (GetFileInformationByHandle(h1, &lpFileInformation) == 0) {
                            mdebug1(LOGCOLLECTOR_INVALID_HANDLE_VALUE, current->file);
                            file_exists = 0;
                            w_logcollector_state_delete_file(current->file);
                        }

                        CloseHandle(h1);

                        // A file that kept its position when it could not be opened may have been removed since then
                        if (!file_exists && w_file_is_gone(current->file)) {
                            os_file_status_t * old_file_status = OSHash_Delete_ex(files_status, current->file);

                            if (old_file_status) {
                                w_lc_warn_unread(current, W_LC_UNREAD_REMOVED, -1, -1);
                                minfo(FORGET_FILE, current->file);
                                free_files_status_data(old_file_status);
                            }
                        }

                        // Only expanded files that have been deleted will be forgotten
                        if (j >= 0) {
                            if (!file_exists) {
                                if (Remove_Localfile(&(globs[j].gfiles), i, 1, 0, &globs[j])) {
                                    merror(REM_ERROR, current->file);
                                } else {
                                    mdebug2(CURRENT_FILES, current_files, maximum_files);
                                    i--;
                                    continue;
                                }
                            }
                        } else if (open_file_attempts) {
                            mdebug1(OPEN_ATTEMPT, current->file, open_file_attempts - current->ign);
                        } else {
                            mdebug1(OPEN_UNABLE, current->file);
                        }
                    }
#endif
                }

                /* If open_file_attempts is at 0 the files aren't forgotted ever*/
                if(open_file_attempts == 0){
                    current->ign = -1;
                }
                /* Too many errors for the file */
                if (current->ign >= open_file_attempts) {
                    /* 999 Maximum ignore */
                    if (current->ign == 999) {
#ifndef WIN32
                        if (j >= 0 && remove_expanded_file_if_gone(i, j) > 0) {
                            i--;
                        }
#endif
                        continue;
                    }

                    if(!strcmp(current->logformat, "eventchannel")){
                        mdebug1(LOGC_FILE_ERROR, current->file);
                    } else {
                        minfo(LOGC_FILE_ERROR, current->file);
                    }

                    if (current->fp) {
                        w_lc_warn_unread(current, W_LC_UNREAD_REMOVED, -1, -1);
                        fclose(current->fp);
                    }

                    current->fp = NULL;
                    current->ign = 999;

                    if (j >= 0) {
#ifndef WIN32
                        int gone = remove_expanded_file_if_gone(i, j);

                        if (gone > 0) {
                            i--;
                        } else if (gone < 0) {
                            merror(FSTAT_ERROR, current->file, errno, strerror(errno));
                        }
#else
                        if (!PathFileExists(current->file)) {
                            os_file_status_t * old_file_status = OSHash_Delete_ex(files_status, current->file);
                            free_files_status_data(old_file_status);
                            w_logcollector_state_delete_file(current->file);

                            if (Remove_Localfile(&(globs[j].gfiles), i, 1, 0,&globs[j])) {
                                merror(REM_ERROR, current->file);
                            } else {
                                mdebug1(CURRENT_FILES, current_files, maximum_files);
                                i--;
                            }
                        }
#endif
                    }
                    continue;
                }

                /* File not open */
                if (!current->fp) {
                    if (current->ign >= 999) {
                        continue;
                    } else {
                        /* Try for a few times to open the file */
#ifndef WIN32
                        // Free the glob slot of an unopenable file whose path is gone; otherwise it holds the slot until restart.
                        if (handle_file(i, j, 1, 1) < 0 && j >= 0 && remove_expanded_file_if_gone(i, j) > 0) {
                            i--;
                        }
#else
                        handle_file(i, j, 1, 1);
#endif
                        continue;
                    }
                }
            }

            // Check for new files to be expanded
            if (check_pattern_expand(1)) {
                /* Remove duplicate entries */
                for (i = 0, j = -1;; i++) {
                    if (f_control = update_current(&current, &i, &j), f_control) {
                        if (f_control == NEXT_IT) {
                            continue;
                        } else {
                            break;
                        }
                    }

                    duplicates_removed = remove_duplicates(current, i, j);
                    if (duplicates_removed == NEXT_IT) {
                        i--;
                        continue;
                    }
                }
            }

            /* Check for excluded files */
            check_pattern_expand_excluded();

            /* Check for ASCII, UTF-8 */
            check_text_only();


            rwlock_unlock(&files_update_rwlock);

            if (f_reload >= reload_interval) {
                f_reload = 0;
            }

            //Save status localfiles to disk
            w_mutex_lock(&file_status_save_mutex);
            w_save_file_status();
            w_mutex_unlock(&file_status_save_mutex);

            f_check = 0;

            if (mq_log_builder_update() == -1) {
                mdebug1("Output log pattern data could not be updated.");
            }
        }

        sleep(1);

        f_check++;
        f_free_excluded++;
    }
}

int update_fname(int i, int j)
{
    time_t __ctime = time(0);
    char lfile[OS_FLSIZE + 1];
    size_t ret;
    logreader *lf;
    struct tm tm_result = { .tm_sec = 0 };

    if (j < 0) {
        lf = &logff[i];
    } else {
        lf = &globs[j].gfiles[i];
    }

    localtime_r(&__ctime, &tm_result);

    /* Handle file */
    if (tm_result.tm_mday == _cday) {
        return (0);
    }

    lfile[OS_FLSIZE] = '\0';
    ret = strftime(lfile, OS_FLSIZE, lf->ffile, &tm_result);
    if (ret == 0) {
        merror_exit(PARSE_ERROR, lf->ffile);
    }

    /* Update the filename */
    if (strcmp(lfile, lf->file)) {
        w_lc_warn_unread(lf, W_LC_UNREAD_NEXT_DATE, -1, -1);
        os_free(lf->file);
        os_strdup(lfile, lf->file);
        minfo(VAR_LOG_MON, lf->file);

        /* Setting cday to zero because other files may need
         * to be changed.
         */
        _cday = 0;
        return (1);
    }

    _cday = tm_result.tm_mday;
    return (0);
}

#ifndef WIN32
/**
 * Forgets expanded file i of glob j if its path no longer exists, freeing its slot for the next expansion.
 *
 * @return 1 if it was removed, 0 if it was kept, or -1 if its path could not be checked (sets errno).
 */
static int remove_expanded_file_if_gone(int i, int j) {
    logreader * lf = &globs[j].gfiles[i];
    struct stat stat_fd;

    if (w_stat(lf->file, &stat_fd) == 0) {
        return 0;
    }

    if (errno != ENOENT) {
        return -1;
    }

    os_file_status_t * old_file_status = OSHash_Delete_ex(files_status, lf->file);
    free_files_status_data(old_file_status);
    w_logcollector_state_delete_file(lf->file);

    if (Remove_Localfile(&(globs[j].gfiles), i, 1, 0, &globs[j])) {
        merror(REM_ERROR, lf->file);
        return 0;
    }

    mdebug1(CURRENT_FILES, current_files, maximum_files);
    return 1;
}
#else
STATIC bool w_file_is_gone(const char * path) {
    if (utf8_GetFileAttributes(path) != INVALID_FILE_ATTRIBUTES) {
        return false;
    }

    DWORD error = GetLastError();

    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}
#endif

/* Open a file to be read: only a regular file can be, since a FIFO or a device blocks reads and cannot be seeked */
STATIC FILE * w_logcollector_fopen(const char * file, const char * mode)
{
    FILE * fp;

#ifndef WIN32
    struct stat stat_file = { .st_mode = 0 };

    // Reject before opening: opening a FIFO or a device has side effects. If stat() fails, the open reports why.
    if (w_stat(file, &stat_file) == 0 && !S_ISREG(stat_file.st_mode)) {
        errno = EINVAL;
        return NULL;
    }
#endif

    fp = w_fopen_vetted_follow(file, mode);

#ifndef WIN32
    if (fp == NULL) {
        return NULL;
    }

    // The path may have changed since stat(). If fstat() fails, the stream is kept: handle_file() and the rollover check report it with their own fstat().
    if (fstat(fileno(fp), &stat_file) == 0 && !S_ISREG(stat_file.st_mode)) {
        fclose(fp);
        errno = EINVAL;
        return NULL;
    }
#endif

    return fp;
}

/* Warn that a file was rejected when opened by the file-type or trust check */
STATIC void w_logcollector_warn_open(const char * file, int err)
{
#ifndef WIN32
    // Windows returns EINVAL for open failures that are not about the file type
    if (err == EINVAL) {
        mwarn(NOT_REGULAR_FILE, file);
        return;
    }
#endif

    mwarn(FOPEN_ERROR, file, err, strerror(err));
}

#ifndef WIN32
/* Stop reading a file that was rejected when reopened to check for a rollover. Warn once and retry the path next time */
STATIC void w_logcollector_reject_open_file(logreader * lf, int err)
{
    if (lf->exists == 1) {
        w_logcollector_warn_open(lf->file, err);
        os_file_status_t * old_file_status = OSHash_Delete_ex(files_status, lf->file);
        free_files_status_data(old_file_status);
        w_logcollector_state_delete_file(lf->file);
        lf->exists = 0;
    }

    w_lc_warn_unread(lf, W_LC_UNREAD_REMOVED, -1, -1);
    fclose(lf->fp);
    lf->fp = NULL;
    lf->ign++;
}
#endif

/* Open, get the fileno, seek to the end and update mtime */
int handle_file(int i, int j, int do_fseek, int do_log)
{
    logreader *lf;

    if (j < 0) {
        lf = &logff[i];
    } else {
        lf = &globs[j].gfiles[i];
    }

    /* We must be able to open the file, fseek and get the
     * time of change from it.
     */

    /* TODO: Support text mode on Windows */
    lf->fp = w_logcollector_fopen(lf->file, "rb");
    if (!lf->fp) {
        if (errno == EAGAIN) {
            mdebug1("File '%s' changed while being checked. Trying again later.", lf->file);
        } else if (do_log == 1 && lf->exists == 1) {
            // Rejected by the file-type or trust check: a warning, as in the rollover check.
            if (errno == EPERM || errno == EINVAL) {
                w_logcollector_warn_open(lf->file, errno);
#ifndef WIN32
                os_file_status_t * old_file_status = OSHash_Delete_ex(files_status, lf->file);
                free_files_status_data(old_file_status);
                w_logcollector_state_delete_file(lf->file);
#endif
            } else {
                merror(FOPEN_ERROR, lf->file, errno, strerror(errno));
            }
            lf->exists = 0;
        }
        goto error;
    }

#ifndef WIN32
    struct stat stat_fd = { .st_mode = 0 };
    int fd;

    /* Get inode number for fp */
    fd = fileno(lf->fp);
    if (fstat(fd, &stat_fd) == -1) {
        merror(FSTAT_ERROR, lf->file, errno, strerror(errno));
        fclose(lf->fp);
        lf->fp = NULL;
        goto error;
    }

    lf->fd = stat_fd.st_ino;
    lf->size =  stat_fd.st_size;
    lf->dev =  stat_fd.st_dev;

#else
    BY_HANDLE_FILE_INFORMATION lpFileInformation;
    memset(&lpFileInformation, 0, sizeof(BY_HANDLE_FILE_INFORMATION));

    /* On windows, we also need the real inode, which is the combination
     * of the index low + index high numbers.
     */
    if (!get_fp_file_information(lf->fp, &lpFileInformation)) {
        merror("Unable to get file information by handle.");
        fclose(lf->fp);
        lf->fp = NULL;
        goto error;
    }

    lf->fd = (lpFileInformation.nFileIndexLow + lpFileInformation.nFileIndexHigh);
    lf->size = w_get_file_size_from_info(&lpFileInformation);

#endif

    if (find_duplicate_inode(lf)) {
        mdebug1(DUP_FILE_INODE, lf->file);
        close_file(lf);
        return 0;
    }

#ifndef WIN32
    if (do_fseek == 1 && S_ISREG(stat_fd.st_mode)) {
        if (w_start_from_bookmark(lf)) {
            if (w_set_to_last_line_read(lf) < 0) {
                goto error;
            }
        } else {
            int64_t offset;
            if (offset = w_set_to_pos(lf, 0, SEEK_END), offset < 0) {
                goto error;
            }
            w_update_hash_node(lf->file, offset);
        }
    }
#else
    /* The reader threads close a file older than age without reading it. While it stays that old, keep its position
     * without checking it, which reads the file up to there. */
    if (do_fseek == 1 && lf->age && atomic_int_get(&_startup_completed)) {
        os_file_status_t * data = OSHash_Get_ex(files_status, lf->file);

        if (data && !data->delayed &&
            get_windows_time_epoch() - lf->age >= get_windows_file_time_epoch(lpFileInformation.ftLastWriteTime)) {
            mdebug1("Ignoring file '%s' due to modification time", lf->file);
            fclose(lf->fp);
            lf->fp = NULL;
            lf->ign = 0;
            lf->exists = 1;
            return 0;
        }
    }

    /* The files opened at startup are positioned by LogCollectorStart */
    if (do_fseek == 1 && atomic_int_get(&_startup_completed) && w_set_to_last_line_read(lf) < 0) {
        /* Left open, it would be read from its start: close it and try again in the next check */
        if (lf->fp) {
            fclose(lf->fp);
            lf->fp = NULL;
        }
        goto error;
    }
#endif

    /* Set ignore to zero */
    lf->ign = 0;
    lf->exists = 1;
    return (0);

error:
    lf->ign++;

    if (open_file_attempts && j < 0) {
        mdebug1(OPEN_ATTEMPT, lf->file, open_file_attempts - lf->ign);
    } else {
        mdebug1(OPEN_UNABLE, lf->file);
    }

    return -1;
}

/* Reload file: open after close, and restore position */
int reload_file(logreader * lf) {

    /* TODO: Support text mode on Windows */
    lf->fp = w_logcollector_fopen(lf->file, "rb");

    if (!lf->fp) {
        return -1;
    }

    fsetpos(lf->fp, &lf->position);
    return 0;
}

/* Close file and save position */
void close_file(logreader * lf) {
    if (!(lf && lf->fp)) {
        // This should not occur.
        return;
    }

    fgetpos(lf->fp, &lf->position);
    fclose(lf->fp);
    lf->fp = NULL;
}

#ifdef WIN32

/* Remove newlines and replace tabs in the argument fields with spaces */
void win_format_event_string(char *string)
{
    if (string == NULL) {
        return;
    }

    while (*string != '\0') {
        if (*string == '\n' || *string == '\r' || *string == ':') {
            if (*string == '\n' || *string == '\r') {
                *string = ' ';
            }

            string++;

            while (*string == '\t') {
                *string = ' ';
                string++;
            }

            continue;
        }

        string++;
    }
}

#endif /* WIN32 */

int update_current(logreader **current, int *i, int *j)
{
    if (*j < 0) {
        /* Check for normal files */
        *current = &logff[*i];
        if(!(*current)->logformat) {
            if (globs && globs->gfiles) {
                *i = -1;
                *j = 0;
                return NEXT_IT;
            } else {
                return LEAVE_IT;
            }
        }
    } else {

        /* Check boundaries */
        if ( *i > globs[*j].num_files) {
            *i=-1;
            (*j)++;
             if(!globs[*j].gpath) {
                return LEAVE_IT;
            } else {
                return NEXT_IT;
            }
        }

        /* Check expanded files */
        *current = &globs[*j].gfiles[*i];
        if (!(*current)->file) {
            *i=-1;
            (*j)++;
            if(!globs[*j].gpath) {
                return LEAVE_IT;
            } else {
                return NEXT_IT;
            }
        }
    }
    return CONTINUE_IT;
}

void set_read(logreader *current, int i, int j) {
    int tg;
    current->command = NULL;
    current->ign = 0;
    w_logcollector_state_add_file(current->file);
    /* Initialize the files */
    if (current->ffile) {

        /* Day must be zero for all files to be initialized */
        _cday = 0;
        if (update_fname(i, j)) {
            handle_file(i, j, 1, 1);
        } else {
            merror_exit(PARSE_ERROR, current->ffile);
        }

    } else {
        handle_file(i, j, 1, 1);
    }

    tg = 0;
    if (current->target) {
        while (current->target[tg]) {
            mdebug1("Socket target for '%s' -> %s", current->file, current->target[tg]);
            w_logcollector_state_add_target(current->file, current->target[tg]);
            tg++;
        }
    }

    /* Get the log type */
    if (strcmp("snort-full", current->logformat) == 0) {
        current->read = read_snortfull;
    }
#ifndef WIN32
    else if (strcmp("wazuhalert", current->logformat) == 0) {
        current->read = read_wazuhalert;
    }
#endif
    else if (strcmp("nmapg", current->logformat) == 0) {
        current->read = read_nmapg;
    } else if (strcmp("json", current->logformat) == 0) {
        current->read = read_json;
    } else if (strcmp("mysql_log", current->logformat) == 0) {
        current->read = read_mysql_log;
    } else if (strcmp("mssql_log", current->logformat) == 0) {
        current->read = read_mssql_log;
    } else if (strcmp("postgresql_log", current->logformat) == 0) {
        current->read = read_postgresql_log;
    } else if (strcmp("djb-multilog", current->logformat) == 0) {
        if (!init_djbmultilog(current)) {
            merror(INV_MULTILOG, current->file);
            if (current->fp) {
                fclose(current->fp);
                current->fp = NULL;
            }
            current->file = NULL;
        }
        current->read = read_djbmultilog;
    } else if (strncmp(current->logformat, "multi-line:", 11) == 0) {
        current->read = read_multiline;
    } else if (strcmp("audit", current->logformat) == 0) {
        current->read = read_audit;
    } else if (strcmp(MULTI_LINE_REGEX, current->logformat) == 0) {
        current->read = read_multiline_regex;
    } else {
#ifdef WIN32
        if (current->filter_binary) {
            /* If the file is empty, set it to UCS-2 LE */
            if (FileSizeWin(current->file) == 0) {
                current->ucs2 = UCS2_LE;
                current->read = read_ucs2_le;
                mdebug2("File '%s' is empty. Setting encoding to UCS-2 LE.",current->file);
                return;
            }
        }

        if(current->ucs2 == UCS2_LE){
            mdebug1("File '%s' is UCS-2 LE",current->file);
            current->read = read_ucs2_le;
            return;
        }

        if(current->ucs2 == UCS2_BE){
            mdebug1("File '%s' is UCS-2 BE",current->file);
            current->read = read_ucs2_be;
            return;
        }
#endif
        current->read = read_syslog;
    }
}

/* A later wildcard block already reading this path keeps it after duplicate removal.
 * Skipping the match here stops the earlier pattern from adding it again on every check. */
static int file_tracked_by_later_glob(const char *file, int current_glob) {
    int gj;
    int gi;

    if (!file || !globs) {
        return 0;
    }

    for (gj = current_glob + 1; globs[gj].gpath; gj++) {
        if (!globs[gj].gfiles) {
            continue;
        }
        for (gi = 0; globs[gj].gfiles[gi].file; gi++) {
            if (!strcmp(globs[gj].gfiles[gi].file, file)) {
                return 1;
            }
        }
    }

    return 0;
}

#ifndef WIN32
STATIC int check_pattern_expand(int do_seek) {
    glob_t g;
    int err;
    int glob_offset;
    int found;
    int i, j;
    int retval = 0;

    pthread_mutexattr_t attr;
    w_mutexattr_init(&attr);
    w_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);

    if (globs) {
        for (j = 0; globs[j].gpath; j++) {
            if (current_files >= maximum_files) {
                break;
            }
            glob_offset = 0;
            if (err = glob(globs[j].gpath, 0, NULL, &g), err) {
                if (err == GLOB_NOMATCH) {
                    mdebug1(GLOB_NFOUND, globs[j].gpath);
                } else {
                    mdebug1(GLOB_ERROR, globs[j].gpath);
                }
                continue;
            }
            while (g.gl_pathv[glob_offset] != NULL) {
                if (current_files >= maximum_files) {
                    mwarn(FILE_LIMIT, maximum_files);
                    break;
                }

                struct stat statbuf;
                if (stat(g.gl_pathv[glob_offset], &statbuf) < 0) {
                    /* A match deleted (e.g. by log rotation) after glob() listed it, or a dangling symlink */
                    if (errno == ENOENT) {
                        mdebug1("File '%s' not found (deleted, or a symlink to a missing target). Skipping it.", g.gl_pathv[glob_offset]);
                    } else {
                        merror("Error on stat '%s' due to [(%d)-(%s)]", g.gl_pathv[glob_offset], errno, strerror(errno));
                    }
                    glob_offset++;
                    continue;
                }

                if ((statbuf.st_mode & S_IFMT) != S_IFREG) {
                    mdebug1("File %s is not a regular file. Skipping it.", g.gl_pathv[glob_offset]);
                    glob_offset++;
                    continue;
                }

                found = 0;
                for (i = 0; globs[j].gfiles[i].file; i++) {
                    if (!strcmp(globs[j].gfiles[i].file, g.gl_pathv[glob_offset])) {
                        found = 1;
                        break;
                    }
                }
                if (!found) {
                    if (file_tracked_by_later_glob(g.gl_pathv[glob_offset], j)) {
                        glob_offset++;
                        continue;
                    }

                    retval = 1;
                    char *ex_file = OSHash_Get(excluded_files,g.gl_pathv[glob_offset]);
                    int added = 0;

                    if(!ex_file) {
                        minfo(NEW_GLOB_FILE, globs[j].gpath, g.gl_pathv[glob_offset]);

                        os_realloc(globs[j].gfiles, (i +2)*sizeof(logreader), globs[j].gfiles);

                        /* Copy the current item to the end mark as it should be a pattern */
                        memcpy(globs[j].gfiles + i + 1, globs[j].gfiles + i, sizeof(logreader));
                        // Clone the multiline configuration if it exists
                        globs[j].gfiles[i + 1].multiline = w_multiline_log_config_clone(globs[j].gfiles[i].multiline);

                        os_strdup(g.gl_pathv[glob_offset], globs[j].gfiles[i].file);
                        w_mutex_init(&globs[j].gfiles[i].mutex, &attr);
                        globs[j].gfiles[i].fp = NULL;
                        globs[j].gfiles[i].exists = 1;
                        globs[j].gfiles[i + 1].file = NULL;
                        globs[j].gfiles[i + 1].target = NULL;
                        current_files++;
                        globs[j].num_files++;
                        mdebug2(CURRENT_FILES, current_files, maximum_files);
                        if  (!globs[j].gfiles[i].read) {
                            set_read(&globs[j].gfiles[i], i, j);
                        } else {
                            handle_file(i, j, do_seek, 1);
                        }

                        added = 1;
                    }

                    char *file_excluded_binary = OSHash_Get(excluded_binaries,g.gl_pathv[glob_offset]);

                    /* This file could have to non binary file */
                    if (file_excluded_binary && !added) {
                        os_realloc(globs[j].gfiles, (i +2)*sizeof(logreader), globs[j].gfiles);

                        /* Copy the current item to the end mark as it should be a pattern */
                        memcpy(globs[j].gfiles + i + 1, globs[j].gfiles + i, sizeof(logreader));
                        // Clone the multiline configuration if it exists
                        globs[j].gfiles[i + 1].multiline = w_multiline_log_config_clone(globs[j].gfiles[i].multiline);

                        os_strdup(g.gl_pathv[glob_offset], globs[j].gfiles[i].file);
                        w_mutex_init(&globs[j].gfiles[i].mutex, &attr);
                        globs[j].gfiles[i].fp = NULL;
                        globs[j].gfiles[i].exists = 1;
                        globs[j].gfiles[i + 1].file = NULL;
                        globs[j].gfiles[i + 1].target = NULL;
                        current_files++;
                        globs[j].num_files++;
                        mdebug2(CURRENT_FILES, current_files, maximum_files);
                        if  (!globs[j].gfiles[i].read) {
                            set_read(&globs[j].gfiles[i], i, j);
                        } else {
                            handle_file(i, j, do_seek, 1);
                        }
                    }
                }
                glob_offset++;
            }
            globfree(&g);
        }
    }

    w_mutexattr_destroy(&attr);

    return retval;
}

static void check_pattern_expand_excluded() {
    glob_t g;
    int err;
    int glob_offset;
    int found;
    int j;

    if (globs) {
        for (j = 0; globs[j].gpath; j++) {

            if (!globs[j].exclude_path) {
                continue;
            }

            /* Check for files to exclude */
            glob_offset = 0;
            if (err = glob(globs[j].exclude_path, 0, NULL, &g), err) {
                if (err == GLOB_NOMATCH) {
                    mdebug1(GLOB_NFOUND, globs[j].exclude_path);
                } else {
                    mdebug1(GLOB_ERROR, globs[j].exclude_path);
                }
                continue;
            }
            while (g.gl_pathv[glob_offset] != NULL) {
                found = 0;
                int k;
                for (k = 0; globs[j].gfiles[k].file; k++) {
                    if (!strcmp(globs[j].gfiles[k].file, g.gl_pathv[glob_offset])) {
                        found = 1;
                        break;
                    }
                }

                /* Excluded file found, remove it completely */
                if(found) {
                    int result;

                    result = Remove_Localfile(&(globs[j].gfiles), k, 1, 0,&globs[j]);

                    if (result) {
                        merror_exit(REM_ERROR,g.gl_pathv[glob_offset]);
                    } else {

                        /* Add the excluded file to the hash table */
                        char *file = OSHash_Get(excluded_files,g.gl_pathv[glob_offset]);

                        if(!file) {
                            OSHash_Add(excluded_files,g.gl_pathv[glob_offset],(void *)1);
                            minfo(EXCLUDE_FILE,g.gl_pathv[glob_offset]);
                        }

                        mdebug2(CURRENT_FILES, current_files, maximum_files);
                    }
                }
                glob_offset++;
            }
            globfree(&g);
        }
    }
}

#else
STATIC int check_pattern_expand(int do_seek) {
    int found;
    int i, j;
    int retval = 0;

    if (globs) {
        for (j = 0; globs[j].gpath; j++) {

            if (current_files >= maximum_files) {
                mwarn(FILE_LIMIT, maximum_files);
                break;
            }

            char** result = expand_win32_wildcards(globs[j].gpath);

            if (result) {

                int file;
                char *full_path = NULL;

                for (file = 0; result[file] != NULL; file++) {

                    if (current_files >= maximum_files) {
                        mwarn(FILE_LIMIT, maximum_files);
                        for (int f = file; result[f] != NULL; f++) {
                            os_free(result[f]);
                        }
                        break;
                    }

                    os_strdup(result[file], full_path);
                    os_free(result[file]);

                    found = 0;
                    for (i = 0; globs[j].gfiles[i].file; i++) {
                        if (!strcmp(globs[j].gfiles[i].file, full_path)) {
                            found = 1;
                            break;
                        }
                    }

                    if (!found) {
                        if (file_tracked_by_later_glob(full_path, j)) {
                            os_free(full_path);
                            continue;
                        }

                        retval = 1;
                        int added = 0;

                        char *ex_file = OSHash_Get(excluded_files, full_path);

                        if (!ex_file) {

                            /*  Because Windows cache's files, we need to check if the file
                                exists. Deleted files can still appear due to caching */
                            HANDLE h1;

                            h1 = wCreateFile(full_path, GENERIC_READ,
                                            FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

                            if (h1 == INVALID_HANDLE_VALUE) {
                                os_free(full_path);
                                continue;
                            }

                            CloseHandle(h1);

                            minfo(NEW_GLOB_FILE, globs[j].gpath, full_path);
                            os_realloc(globs[j].gfiles, (i + 2) * sizeof(logreader), globs[j].gfiles);
                            /* Copy the current item to the end mark as it should be a pattern */
                            memcpy(globs[j].gfiles + i + 1, globs[j].gfiles + i, sizeof(logreader));
                            // Clone the multiline configuration if it exists
                            globs[j].gfiles[i + 1].multiline = w_multiline_log_config_clone(globs[j].gfiles[i].multiline);

                            os_strdup(full_path, globs[j].gfiles[i].file);
                            w_mutex_init(&globs[j].gfiles[i].mutex, &win_el_mutex_attr);
                            globs[j].gfiles[i].fp = NULL;
                            globs[j].gfiles[i].exists = 1;
                            globs[j].gfiles[i + 1].file = NULL;
                            globs[j].gfiles[i + 1].target = NULL;
                            current_files++;
                            globs[j].num_files++;
                            mdebug2(CURRENT_FILES, current_files, maximum_files);

                            if (!globs[j].gfiles[i].read) {
                                set_read(&globs[j].gfiles[i], i, j);
                            } else {
                                handle_file(i, j, do_seek, 1);
                            }

                            added = 1;
                        }

                        char *file_excluded_binary = OSHash_Get(excluded_binaries, full_path);

                        /* This file could have to non binary file */
                        if (file_excluded_binary && !added) {
                            os_realloc(globs[j].gfiles, (i + 2) * sizeof(logreader), globs[j].gfiles);

                            /* Copy the current item to the end mark as it should be a pattern */
                            memcpy(globs[j].gfiles + i + 1, globs[j].gfiles + i, sizeof(logreader));
                            // Clone the multiline configuration if it exists
                            globs[j].gfiles[i + 1].multiline = w_multiline_log_config_clone(globs[j].gfiles[i].multiline);

                            os_strdup(full_path, globs[j].gfiles[i].file);
                            w_mutex_init(&globs[j].gfiles[i].mutex, &win_el_mutex_attr);
                            globs[j].gfiles[i].fp = NULL;
                            globs[j].gfiles[i].exists = 1;
                            globs[j].gfiles[i + 1].file = NULL;
                            globs[j].gfiles[i + 1].target = NULL;
                            current_files++;
                            globs[j].num_files++;
                            mdebug2(CURRENT_FILES, current_files, maximum_files);

                            if (!globs[j].gfiles[i].read) {
                                set_read(&globs[j].gfiles[i], i, j);
                            } else {
                                handle_file(i, j, do_seek, 1);
                            }
                        }
                    }
                    os_free(full_path);
                }
                os_free(result);
            }
        }
    }
    return retval;
}
#endif

static IT_control remove_duplicates(logreader *current, int i, int j) {
    IT_control d_control = CONTINUE_IT;
    IT_control f_control;
    int r, k;
    logreader *dup;

    if (current->file && !current->command) {
        for (r = 0, k = -1;; r++) {
            if (f_control = update_current(&dup, &r, &k), f_control) {
                if (f_control == NEXT_IT) {
                    continue;
                } else {
                    break;
                }
            }

            if (current != dup && dup->file && !strcmp(current->file, dup->file)) {
                mwarn(DUP_FILE, current->file);
                int result;

                if (j < 0) {
                    result = Remove_Localfile(&logff, i, 0, 1,NULL);
                } else {
                    result = Remove_Localfile(&(globs[j].gfiles), i, 1, 0,&globs[j]);
                }
                if (result) {
                    merror_exit(REM_ERROR, current->file);
                } else {
                    mdebug1(CURRENT_FILES, current_files, maximum_files);
                }
                d_control = NEXT_IT;
                break;
            }
        }
    }

    return d_control;
}

int find_duplicate_inode(logreader * lf) {
    if (lf->file == NULL && lf->command != NULL) {
        return 0;
    }

    int r;
    int k;
    logreader * dup;
    IT_control f_control;

    for (r = 0, k = -1;; r++) {
        if (f_control = update_current(&dup, &r, &k), f_control) {
            if (f_control == NEXT_IT) {
                continue;
            } else {
                break;
            }
        }

        /* If the entry is different, the file is open,
         * and both inode and device match,
         * then the link is a duplicate.
         */

        if (lf != dup && dup->fp != NULL && lf->fd == dup->fd && lf->dev == dup->dev) {
            return 1;
        }
    }

    return 0;
}

static void set_sockets() {
    int i, j, k, t;
    logreader *current;
    char *file;

    // List read sockets
    unsigned int sk;
    for (sk=0; logsk && logsk[sk].name; sk++) {
        mdebug1("Socket '%s' (%s) added. Location: %s", logsk[sk].name, logsk[sk].mode == IPPROTO_UDP ? "udp" : "tcp", logsk[sk].location);
    }

    for (i = 0, t = -1;; i++) {
        if (t == -1 && logff && logff[i].file) {
            current = &logff[i];
            file = logff[i].file;
        } else if (globs && globs[++t].gpath){
            current = globs[t].gfiles;
            file = globs[t].gpath;
        } else {
            break;
        }

        os_malloc(sizeof(logtarget), current->log_target);

        for (j = 0; current->target[j]; j++) {
            os_realloc(current->log_target, (j + 2) * sizeof(logtarget), current->log_target);
            memset(current->log_target + j, 0, 2 * sizeof(logtarget));

            if (strcmp(current->target[j], "agent") == 0) {
                current->log_target[j].log_socket = &default_agent;
                w_msg_hash_queues_add_entry("agent");
                continue;
            }
            int found = -1;
            for (k = 0; logsk && logsk[k].name; k++) {
                found = strcmp(logsk[k].name, current->target[j]);
                if (found == 0) {
                    break;
                }
            }
            if (found != 0) {
                merror_exit("Socket '%s' for '%s' is not defined.", current->target[j], file);
            } else {
                current->log_target[j].log_socket = &logsk[k];
                w_msg_hash_queues_add_entry(logsk[k].name);
            }
        }

        memset(current->log_target + j, 0, sizeof(logtarget));

        // Add output formats

        if (current->out_format) {
            for (j = 0; current->out_format[j]; ++j) {
                if (current->out_format[j]->target) {
                    // Fill the corresponding target

                    for (k = 0; current->target[k]; ++k) {
                        if (strcmp(current->target[k], current->out_format[j]->target) == 0) {
                            current->log_target[k].format = current->out_format[j]->format;
                            break;
                        }
                    }

                    if (!current->target[k]) {
                        mwarn("Log target '%s' not found for the output format of localfile '%s'.", current->out_format[j]->target, current->file);
                    }
                } else {
                    // Fill the targets that don't yet have a format

                    for (k = 0; current->target[k]; k++) {
                        if (!current->log_target[k].format) {
                            current->log_target[k].format = current->out_format[j]->format;
                        }
                    }
                }
            }
        }
    }
}

/**
 * @brief Check whether any output format of a localfile uses $(host_ip)
 *
 * @param out_format Null-terminated array of output formats. It may be NULL.
 * @retval true At least one format uses $(host_ip).
 * @retval false Otherwise.
 */
static bool out_format_uses_host_ip(outformat ** out_format) {
    for (int i = 0; out_format && out_format[i]; i++) {
        if (log_builder_uses_host_ip(out_format[i]->format)) {
            return true;
        }
    }

    return false;
}

// Check whether any configured localfile uses $(host_ip) in its output format
STATIC bool host_ip_in_formats() {
    // Command and event channel entries have no file at this point: the list ends at the first entry without format.
    for (int i = 0; logff && logff[i].logformat; i++) {
        if (out_format_uses_host_ip(logff[i].out_format)) {
            return true;
        }
    }

    for (int i = 0; globs && globs[i].gpath; i++) {
        if (globs[i].gfiles && out_format_uses_host_ip(globs[i].gfiles->out_format)) {
            return true;
        }
    }

    return false;
}

void w_set_file_mutexes(){
    logreader *current;
    IT_control f_control;
    int r,k;

    pthread_mutexattr_t attr;
    w_mutexattr_init(&attr);
    w_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);

    for (r = 0, k = -1;; r++) {
        if (f_control = update_current(&current, &r, &k), f_control) {
            if (f_control == NEXT_IT) {
                continue;
            } else {
                break;
            }
        }

        if (k < 0) {
            w_mutex_init(&current->mutex, &attr);
        }
    }

    w_mutexattr_destroy(&attr);
}

/* Share of the queue, as 1/N, that file readers leave to the producers that cannot wait: commands, journald, macOS
 * unified logging, the readers outside the delayed ones, and the logcollector's own messages. */
#define W_MSG_QUEUE_HEADROOM_DIVISOR 8

static int w_msg_queue_push_ex(w_msg_queue_t * msg, const char * buffer, char * file, unsigned long size,
                               logtarget * log_target, char queue_mq, bool reserved);

void free_msg_queue(w_msg_queue_t *msg) {
    if (msg->msg_queue) queue_free(msg->msg_queue);
    free(msg);
}

void w_msg_hash_queues_init(){

    OUTPUT_QUEUE_SIZE = getDefine_Int("logcollector", "queue_size", OUTPUT_MIN_QUEUE_SIZE, 220000);
    msg_queues_table = OSHash_Create();

    if(!msg_queues_table){
        merror_exit("Failed to create hash table for queue threads");
    }

    OSHash_SetFreeDataPointer(msg_queues_table, (void (*)(void *))free_msg_queue);
}

int w_msg_hash_queues_add_entry(const char *key){
    int result;
    w_msg_queue_t *msg;

    os_calloc(1,sizeof(w_msg_queue_t), msg);
    msg->msg_queue = queue_init(OUTPUT_QUEUE_SIZE);
    msg->file_limit = (size_t) OUTPUT_QUEUE_SIZE - 1 - (size_t) OUTPUT_QUEUE_SIZE / W_MSG_QUEUE_HEADROOM_DIVISOR;
    w_mutex_init(&msg->mutex, NULL);
    w_cond_init(&msg->available, NULL);

    if (result = OSHash_Add(msg_queues_table, key, msg), result != 2) {
        queue_free(msg->msg_queue);
        w_mutex_destroy(&msg->mutex);
        w_cond_destroy(&msg->available);
        free(msg);
    }

    return result;
}

static int w_msg_hash_queues_push_ex(const char * str, char * file, unsigned long size, logtarget * targets,
                                     char queue_mq, w_lc_slot_t * slot) {
    w_msg_queue_t *msg;
    int i;
    char *file_cpy;
    int result;
    bool reserved;

    w_logcollector_state_update_file(file, size);

    for (i = 0; targets[i].log_socket; i++)
    {
        w_mutex_lock(&mutex);

        msg = (w_msg_queue_t *)OSHash_Get(msg_queues_table, targets[i].log_socket->name);

        w_mutex_unlock(&mutex);

        if (msg) {
            reserved = slot != NULL && slot->held && msg == slot->queue;
            os_strdup(file, file_cpy);
            result = w_msg_queue_push_ex(msg, str, file_cpy, size, &targets[i], queue_mq, reserved);

            if (reserved) {
                slot->held = false;
            }

            if (result < 0) {
                w_logcollector_state_update_target(file,targets[i].log_socket->name, true);
            }
        }
    }

    return 0;
}

int w_msg_hash_queues_push(const char *str, char *file, unsigned long size, logtarget * targets, char queue_mq) {
    return w_msg_hash_queues_push_ex(str, file, size, targets, queue_mq, NULL);
}

int w_msg_hash_queues_push_slot(const char * str, char * file, unsigned long size, logtarget * targets, char queue_mq,
                                w_lc_slot_t * slot) {
    return w_msg_hash_queues_push_ex(str, file, size, targets, queue_mq, slot);
}

/* Minimum time between two warnings (queue full or recovered) for the same target, so a sustained
 * outage stays visible in the log without a flapping queue flooding it. */
#define W_MSG_QUEUE_WARN_INTERVAL 60

/* Requires msg->mutex held. */
static unsigned long w_msg_queue_take_drops(w_msg_queue_t * msg) {
    unsigned long lost;
    time_t now;

    if (msg->dropped_since_warning == 0) {
        return 0;
    }

    now = time(NULL);
    if (now - msg->last_warned < W_MSG_QUEUE_WARN_INTERVAL) {
        return 0;
    }

    lost = msg->dropped_since_warning;
    msg->dropped_since_warning = 0;
    msg->last_warned = now;

    return lost;
}

/* Slots held by file readers are not available to a push that holds none, so such a push never takes the room a
 * reader reserved. A reserved push uses its own slot and cannot fail. */
static int w_msg_queue_push_ex(w_msg_queue_t * msg, const char * buffer, char * file, unsigned long size,
                               logtarget * log_target, char queue_mq, bool reserved) {
    w_message_t *message;
    int result;
    unsigned long lost;
    size_t queue_size;
    bool full;

    w_mutex_lock(&msg->mutex);

    os_calloc(1,sizeof(w_message_t),message);
    os_calloc(size,sizeof(char),message->buffer);
    memcpy(message->buffer,buffer,size);
    message->size = size;
    message->file = file;
    message->log_target = log_target;
    message->queue_mq = queue_mq;

    msg->target_name = log_target->log_socket->name;
    queue_size = msg->msg_queue->size;

    if (reserved && msg->reserved > 0) {
        msg->reserved--;
        full = false;
    } else {
        full = msg->msg_queue->elements + msg->reserved >= queue_size - 1;
    }

    result = full ? -1 : queue_push(msg->msg_queue, message);

    if (result == 0) {
        w_cond_signal(&msg->available);
    } else {
        msg->dropped_since_warning++;
    }

    lost = w_msg_queue_take_drops(msg);

    w_mutex_unlock(&msg->mutex);

    if (lost > 0) {
        if (result < 0) {
            #ifndef WIN32
                mwarn("Target '%s' message queue is full (%zu). %lu log line(s) lost since the last warning.",
                      log_target->log_socket->name, queue_size, lost);
            #else
                mwarn("Target '%s' message queue is full (%u). %lu log line(s) lost since the last warning.",
                      log_target->log_socket->name, (unsigned int) queue_size, lost);
            #endif
        } else {
            mwarn("Target '%s' message queue accepting lines again. %lu log line(s) lost since the last warning.",
                  log_target->log_socket->name, lost);
        }
    }

    if (result < 0) {
        free(message->file);
        free(message->buffer);
        free(message);
        mdebug2("Discarding log line for target '%s'", log_target->log_socket->name);
    }

    return result;
}

int w_msg_queue_push(w_msg_queue_t * msg, const char * buffer, char *file, unsigned long size, logtarget * log_target, char queue_mq) {
    return w_msg_queue_push_ex(msg, buffer, file, size, log_target, queue_mq, false);
}

void w_lc_slot_init(w_lc_slot_t * slot, logreader * lf) {
    logtarget * targets = lf->log_target;
    int i;

    slot->queue = NULL;
    slot->held = false;
    slot->refused = false;
    slot->delayed = &lf->delayed;

    if (msg_queues_table == NULL) {
        return;
    }

    for (i = 0; targets[i].log_socket; i++) {
        if (strcmp(targets[i].log_socket->name, "agent") == 0) {
            w_mutex_lock(&mutex);
            slot->queue = (w_msg_queue_t *) OSHash_Get(msg_queues_table, "agent");
            w_mutex_unlock(&mutex);
            break;
        }
    }
}

bool w_lc_slot_take(w_lc_slot_t * slot) {
    w_msg_queue_t * msg = slot->queue;
    bool taken = true;
    bool warn = false;
    size_t queue_size = 0;

    if (slot->held || msg == NULL) {
        return true;
    }

    w_mutex_lock(&msg->mutex);

    if (msg->msg_queue->elements + msg->reserved < msg->file_limit) {
        msg->reserved++;
        slot->held = true;
    } else {
        taken = false;
        slot->refused = true;
        msg->readers_waiting = true;

        /* Repeated while readers are refused, so a sender that stays stuck does not go quiet in the log */
        time_t now = time(NULL);

        if (now - msg->delay_warned >= W_MSG_QUEUE_WARN_INTERVAL) {
            msg->delay_reported = true;
            msg->delay_warned = now;
            queue_size = msg->msg_queue->size;
            warn = true;
        }
    }

    w_mutex_unlock(&msg->mutex);

    if (warn) {
        mwarn("Reading log files for target 'agent' is delayed: its message queue (%lu) has no room left for file readers. "
              "The lines stay in the files until it has room.", (unsigned long) queue_size);
    }

    return taken;
}

/* With msg->mutex held: whether readers that were refused a slot may resume, which they do once the queue fell to half
 * of what they may use, not on every pop. Clears the wait and tells if its "delayed" warning needs the "resumed" one. */
static bool w_msg_queue_readers_may_resume(w_msg_queue_t * msg, bool * room_reported, const char ** name) {
    if (!msg->readers_waiting || msg->msg_queue->elements + msg->reserved > msg->file_limit / 2) {
        return false;
    }

    msg->readers_waiting = false;
    *room_reported = msg->delay_reported;
    msg->delay_reported = false;
    *name = msg->target_name ? msg->target_name : "agent";

    return true;
}

/* With no queue lock held: room_mutex is only taken after msg->mutex is released */
static void w_msg_queue_wake_readers(bool room_reported, const char * name) {
    w_input_room_signal();

    if (room_reported) {
        mwarn("Target '%s' message queue fell to half of what file readers may use. Delayed log files are read again.",
              name);
    }
}

void w_lc_slot_release(w_lc_slot_t * slot) {
    bool wake;
    bool room_reported = false;
    const char * name = NULL;

    /* Only an end of file clears it, see w_update_delayed() */
    if (slot->refused && slot->delayed) {
        *slot->delayed = true;
    }

    if (!slot->held) {
        return;
    }

    w_mutex_lock(&slot->queue->mutex);
    if (slot->queue->reserved > 0) {
        slot->queue->reserved--;
    }
    wake = w_msg_queue_readers_may_resume(slot->queue, &room_reported, &name);
    w_mutex_unlock(&slot->queue->mutex);

    slot->held = false;

    if (wake) {
        w_msg_queue_wake_readers(room_reported, name);
    }
}

STATIC void w_input_room_init(void) {
#ifdef W_INPUT_WAIT_MONOTONIC_COND
    pthread_condattr_t attr;
    int error = pthread_condattr_init(&attr);

    if (!error) {
        error = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    }
    if (!error) {
        error = pthread_cond_init(&room_cond, &attr);
    }

    pthread_condattr_destroy(&attr);

    if (!error) {
        room_cond_monotonic = true;
        return;
    }

    mwarn("Cannot set up a monotonic wake-up condition for the log readers (%s). Waiting in slices of one second.",
          strerror(error));
#endif
    w_cond_init(&room_cond, NULL);
}

unsigned long w_input_room_generation(void) {
    unsigned long generation;

    w_mutex_lock(&room_mutex);
    generation = room_generation;
    w_mutex_unlock(&room_mutex);

    return generation;
}

void w_input_room_signal(void) {
    pthread_once(&room_once, w_input_room_init);

    w_mutex_lock(&room_mutex);
    room_generation++;
    pthread_cond_broadcast(&room_cond);
    w_mutex_unlock(&room_mutex);
}

/* Monotonic now. Whole seconds where no monotonic clock with finer resolution is used */
static void w_input_monotonic_now(struct timespec * ts) {
#ifdef W_INPUT_WAIT_MONOTONIC_COND
    clock_gettime(CLOCK_MONOTONIC, ts);
#else
    ts->tv_sec = w_get_monotonic_time();
    ts->tv_nsec = 0;
#endif
}

#ifndef __MACH__
/* One slice of a second of the wait, for where room_cond cannot run on the monotonic clock. winpthreads turns the
 * absolute time into a relative timeout when the wait starts, so a clock step only matters between taking it and that
 * call: slices bound that to a second, while the total is kept on the monotonic clock by the caller. */
static int w_input_cond_wait_slice(void) {
    struct timespec ts;
    int error;

    gettime(&ts);
    ts.tv_sec += 1;
    error = pthread_cond_timedwait(&room_cond, &room_mutex, &ts);

    return error == ETIMEDOUT ? 0 : error;
}
#endif

/* One wait on room_cond, with room_mutex held, until the monotonic deadline at most. Returns ETIMEDOUT if the deadline
 * passed, 0 on a wake-up, a slice that ended or a spurious return, or another error. */
static int w_input_cond_wait(const struct timespec * deadline) {
#if defined(W_INPUT_WAIT_MONOTONIC_COND)
    if (room_cond_monotonic) {
        return pthread_cond_timedwait(&room_cond, &room_mutex, deadline);
    }

    return w_input_cond_wait_slice();
#elif defined(__MACH__)
    struct timespec now;
    struct timespec remaining;

    w_input_monotonic_now(&now);

    if (deadline->tv_sec <= now.tv_sec) {
        return ETIMEDOUT;
    }

    remaining.tv_sec = deadline->tv_sec - now.tv_sec;
    remaining.tv_nsec = 0;

    return pthread_cond_timedwait_relative_np(&room_cond, &room_mutex, &remaining);
#else
    (void) deadline;

    return w_input_cond_wait_slice();
#endif
}

static bool w_input_deadline_passed(const struct timespec * deadline) {
    struct timespec now;

    w_input_monotonic_now(&now);

    return now.tv_sec > deadline->tv_sec || (now.tv_sec == deadline->tv_sec && now.tv_nsec >= deadline->tv_nsec);
}

void w_input_wait(unsigned int seconds, unsigned long generation) {
    struct timespec deadline;

    w_input_monotonic_now(&deadline);
    deadline.tv_sec += seconds;

    pthread_once(&room_once, w_input_room_init);

    w_mutex_lock(&room_mutex);
    while (room_generation == generation) {
        int error = w_input_cond_wait(&deadline);

        if (error == ETIMEDOUT || (!error && w_input_deadline_passed(&deadline))) {
            break;
        }

        if (error) {
            /* Neither a deadline nor a wake-up: sleep out the rest instead of spinning */
            struct timespec now;

            w_mutex_unlock(&room_mutex);
            w_input_monotonic_now(&now);

            if (deadline.tv_sec > now.tv_sec) {
                sleep((unsigned int) (deadline.tv_sec - now.tv_sec));
            }

            return;
        }
    }
    w_mutex_unlock(&room_mutex);
}

void w_lc_warn_unread(logreader * lf, w_lc_unread_reason_t reason, int64_t size, int64_t position) {
    static const char * const left_as[] = {
        [W_LC_UNREAD_ROTATED] = "rotated",
        [W_LC_UNREAD_TRUNCATED] = "truncated",
        [W_LC_UNREAD_REMOVED] = "removed or can no longer be opened",
        [W_LC_UNREAD_NEXT_DATE] = "replaced by the file of the next date",
        [W_LC_UNREAD_READ_ERROR] = "skipped to its end after a read error",
    };
    bool delayed = lf->delayed;
    bool known = size >= 0 && position >= 0;
    bool counted = (reason == W_LC_UNREAD_ROTATED || reason == W_LC_UNREAD_TRUNCATED) && known && size > position;

    if (!delayed) {
        return;
    }

    /* The file is left: whatever was waiting in it is gone with it */
    w_update_delayed(lf, true);

    if (reason == W_LC_UNREAD_ROTATED && known && !counted) {
        return;
    }

    if (counted) {
        mwarn("File '%s' was %s before %s" FTELL_TT " byte(s) of it were read. They will not be collected.",
              lf->file, left_as[reason], reason == W_LC_UNREAD_TRUNCATED ? "at least " : "", FTELL_INT64 (size - position));
    } else {
        mwarn("File '%s' was %s with unread lines still in it. They will not be collected.", lf->file, left_as[reason]);
    }
}

w_message_t * w_msg_queue_pop(w_msg_queue_t * msg){
    w_message_t *message;
    unsigned long lost;
    bool wake;
    bool room_reported = false;
    const char * name = NULL;

    w_mutex_lock(&msg->mutex);

    while (message = (w_message_t *)queue_pop(msg->msg_queue), !message) {
        if (msg->dropped_since_warning == 0) {
            w_cond_wait(&msg->available, &msg->mutex);
        } else if (lost = w_msg_queue_take_drops(msg), lost > 0) {
            /* Report the tail of a burst once the source went quiet. */
            const char * name = msg->target_name;

            w_mutex_unlock(&msg->mutex);
            mwarn("Target '%s' message queue accepting lines again. %lu log line(s) lost since the last warning.",
                  name, lost);
            w_mutex_lock(&msg->mutex);
        } else {
            struct timespec deadline = { msg->last_warned + W_MSG_QUEUE_WARN_INTERVAL, 0 };

            pthread_cond_timedwait(&msg->available, &msg->mutex, &deadline);
        }
    }

    wake = w_msg_queue_readers_may_resume(msg, &room_reported, &name);

    w_mutex_unlock(&msg->mutex);

    if (wake) {
        w_msg_queue_wake_readers(room_reported, name);
    }

    return message;
}

#ifdef WIN32
DWORD WINAPI w_output_thread(void * args) {
#else
void * w_output_thread(void * args){
#endif
    char *queue_name = args;
    w_message_t *message;
    w_msg_queue_t *msg_queue;
    int result;

    if (msg_queue = OSHash_Get(msg_queues_table, queue_name), !msg_queue) {
        mwarn("Could not found the '%s'.", queue_name);
    #ifdef WIN32
        exit(1);
    #else
        return NULL;
    #endif
    }

    while(1)
    {
        int sleep_time = 5;
        /* Pop message from the queue */
        message = w_msg_queue_pop(msg_queue);

        if (strcmp(message->log_target->log_socket->name, "agent") == 0) {
            // When dealing with this type of messages we don't want any of them to be lost
            // Continuously attempt to reconnect to the queue and send the message.
            result = SendMSGtoSCK(logr_queue, message->buffer, message->file,
                                  message->queue_mq, message->log_target);
            if (result != 0) {
                if (result != 1) {
                    mdebug1("Unable to send message to '%s' (wazuh-agentd might be down). Attempting to reconnect.", DEFAULTQUEUE);
                }
                // Retry to connect infinitely.
                logr_queue = StartMQ(DEFAULTQUEUE, WRITE, INFINITE_OPENQ_ATTEMPTS);

                mdebug1("Successfully reconnected to '%s'", DEFAULTQUEUE);

                if (result = SendMSGtoSCK(logr_queue, message->buffer, message->file, message->queue_mq, message->log_target),
                    result != 0) {
                    // We reconnected but are still unable to send the message, notify it and go on.
                    if (result != 1) {
                        mdebug1("Unable to send message to '%s' after a successfull reconnection...", DEFAULTQUEUE);
                    }
                    result = 1;
                }
            }

            w_logcollector_state_update_target(message->file,
                                               message->log_target->log_socket->name,
                                               result == 1);

        } else {
            const int MAX_RETRIES = 3;
            int retries = 0;
            result = 1;
            while (retries < MAX_RETRIES) {
                result = SendMSGtoSCK(logr_queue, message->buffer, message->file,
                                      message->queue_mq, message->log_target);
                if (result < 0) {
                    mdebug1(QUEUE_SEND);

                    sleep(sleep_time);

                    // If we failed, we will wait longer before reattempting to connect
                    sleep_time += 5;
                    retries++;
                } else {
                    break;
                }
            }

            w_logcollector_state_update_target(message->file,
                                               message->log_target->log_socket->name,
                                               result == 1);

            if (retries == MAX_RETRIES) {
                merror(SEND_ERROR, message->log_target->log_socket->location, message->buffer);
            }
        }
        free(message->file);
        free(message->buffer);
        free(message);
    }

#ifndef WIN32
    return NULL;
#endif
}

void w_create_output_threads(){
    unsigned int i;
    const OSHashNode *curr_node;

    for(i = 0; i <= msg_queues_table->rows; i++){
        /* Targets whose names collide in the hash are chained in the same
         * bucket, so walk the whole chain: every target queue needs its own
         * sender thread, or nothing ever drains it. */
        for(curr_node = msg_queues_table->table[i]; curr_node; curr_node = curr_node->next){
            if(curr_node->key){
#ifndef WIN32
                w_create_thread(w_output_thread, curr_node->key);
#else
                w_create_thread(NULL,
                    0,
                    w_output_thread,
                    curr_node->key,
                    0,
                    NULL);
#endif
            }
        }
    }
}

#ifdef WIN32
DWORD WINAPI w_input_thread(__attribute__((unused)) void * t_id) {
#else
void * w_input_thread(__attribute__((unused)) void * t_id){
#endif
    logreader *current;
    int i = 0, r = 0, j = -1;
    IT_control f_control = 0;
    time_t curr_time = 0;
#ifdef __linux__
    unsigned long thread_id = (unsigned long) pthread_self();
#endif
#ifndef WIN32
    struct stat tmp_stat;
#else
    BY_HANDLE_FILE_INFORMATION lpFileInformation;
    memset(&lpFileInformation, 0, sizeof(BY_HANDLE_FILE_INFORMATION));
#endif

    unsigned long generation = w_input_room_generation();

    /* Daemon loop */
    while (1) {
        /* Sleeps loop_timeout, or less if the sender made room for readers that were refused a slot */
        w_input_wait(loop_timeout, generation);
        generation = w_input_room_generation();

#ifdef WIN32
        /* Check for messages in the event viewer */

        if (pthread_mutex_trylock(&win_el_mutex) == 0) {
            win_readel();
            w_mutex_unlock(&win_el_mutex);
        }
#endif

        /* Check which file is available */
        for (i = 0, j = -1;; i++) {

            rwlock_lock_read(&files_update_rwlock);
            if (f_control = update_current(&current, &i, &j), f_control) {
                rwlock_unlock(&files_update_rwlock);

                if (f_control == NEXT_IT) {
                    continue;
                } else {
                    break;
                }
            }

            if (pthread_mutex_trylock(&current->mutex) == 0){

                if (!current->fp) {
                    /* Run the command */
                    if (current->command) {
                        curr_time = time(0);
                        if ((curr_time - current->size) >= current->ign) {
                            current->size = curr_time;
                            current->read(current, &r, 0);
                        }
                    }
#ifdef __linux__
                    /* Read the journald logs */
                    else if (current->journal_log != NULL) {
                        if (w_journald_can_read(thread_id)) {
                            current->read(current, &r, 0);
                        } else {
                            mdebug2(LOGCOLLECTOR_JOURNAL_LOG_NOT_OWNER);
                        }
                    }
#endif
                    w_mutex_unlock(&current->mutex);
                    rwlock_unlock(&files_update_rwlock);
                    continue;
                }

                /* Windows with IIS logs is very strange.
                * For some reason it always returns 0 (not EOF)
                * the fgetc. To solve this problem, we always
                * pass it to the function pointer directly.
                */
    #ifndef WIN32

                /* A delayed file still has lines to read: it is not aged out until they are */
                if(current->age && !current->delayed) {
                    if ((fstat(fileno(current->fp), &tmp_stat)) == -1) {
                        merror(FSTAT_ERROR, current->file, errno, strerror(errno));

                    } else {
                        struct timespec c_currenttime;
                        gettime(&c_currenttime);

                        /* Ignore file */
                        if((c_currenttime.tv_sec - (int)current->age) >= tmp_stat.st_mtime) {
                            mdebug1("Ignoring file '%s' due to modification time",current->file);
                            fclose(current->fp);
                            current->fp = NULL;
                            w_mutex_unlock(&current->mutex);
                            rwlock_unlock(&files_update_rwlock);
                            continue;
                        }
                    }
                }

                /* We check for the end of file. If is returns EOF,
                * we don't attempt to read it.
                * Excluding multiline_regex log format which has its own handler.
                */
               if (current->multiline == NULL) {
                   if ((r = fgetc(current->fp)) == EOF) {
                       clearerr(current->fp);
                       if (current->delayed) {
                           w_update_delayed(current, true);
                       }
                       w_mutex_unlock(&current->mutex);
                       rwlock_unlock(&files_update_rwlock);
                       continue;
                   }

                   /* If it is not EOF, we need to return the read character */
                   ungetc(r, current->fp);
                }
    #endif

#ifdef WIN32
            if(current->age && !current->delayed) {
                if (current->fp == NULL || (get_fp_file_information(current->fp, &lpFileInformation) == 0)) {
                    merror("Unable to get file information.");
                    w_mutex_unlock(&current->mutex);
                    rwlock_unlock(&files_update_rwlock);
                    continue;
                } else {
                    FILETIME ft_handle = lpFileInformation.ftLastWriteTime;

                    /* Current machine EPOCH time */
                    long long int c_currenttime = get_windows_time_epoch();

                    /* Current file EPOCH time */
                    long long int file_currenttime = get_windows_file_time_epoch(ft_handle);

                    /* Ignore file */
                    if((c_currenttime - current->age) >= file_currenttime) {
                        mdebug1("Ignoring file '%s' due to modification time",current->file);
                        fclose(current->fp);
                        current->fp = NULL;
                        w_mutex_unlock(&current->mutex);
                        rwlock_unlock(&files_update_rwlock);
                        continue;
                    }
                }
            }

            int ucs2 = is_usc2(current->file);
            if (ucs2) {
                current->ucs2 = ucs2;
                if (current->filter_binary) {
                    /* If the file is empty, set it to UCS-2 LE */
                    if (FileSizeWin(current->file) == 0) {
                        current->ucs2 = UCS2_LE;
                        current->read = read_ucs2_le;
                        mdebug2("File '%s' is empty. Setting encoding to UCS-2 LE.",current->file);
                    } else {

                        if (current->ucs2 == UCS2_LE) {
                            mdebug1("File '%s' is UCS-2 LE",current->file);
                            current->read = read_ucs2_le;
                        }

                        if (current->ucs2 == UCS2_BE) {
                            mdebug1("File '%s' is UCS-2 BE",current->file);
                            current->read = read_ucs2_be;
                        }
                    }
                }
            }

            if (current->filter_binary) {
                /* If the file is empty, set it to UCS-2 LE */
                if (FileSizeWin(current->file) == 0) {
                    current->ucs2 = UCS2_LE;
                    current->read = read_ucs2_le;
                    mdebug2("File '%s' is empty. Setting encoding to UCS-2 LE.",current->file);
                } else {

                    if (!ucs2) {
                        if (!strcmp("syslog", current->logformat) || !strcmp("generic", current->logformat)) {
                            current->read = read_syslog;
                        } else if (strcmp("multi-line", current->logformat) == 0) {
                            current->read = read_multiline;
                        } else if (strcmp(MULTI_LINE_REGEX, current->logformat) == 0) {
                            current->read = read_multiline_regex;
                        }
                    }
                }
            }
#endif
                /* Finally, send to the function pointer to read it */
                current->read(current, &r, 0);
                /* Check for error */
                if (!ferror(current->fp)) {
                    /* A pass that reached the end of the file leaves no lines waiting in it */
                    if (current->delayed) {
                        w_update_delayed(current, w_file_at_end(current));
                    }

                    /* Clear EOF */
                    clearerr(current->fp);

                    /* Parsing error */
                    if (r != 0) {
                        current->ign++;

                        if (open_file_attempts && j < 0) {
                            mdebug1(OPEN_ATTEMPT, current->file, open_file_attempts - current->ign);
                        } else {
                            mdebug1(OPEN_UNABLE, current->file);
                        }

                    }
                    w_mutex_unlock(&current->mutex);
                }
                /* If ferror is set */
                else {
                    merror(FREAD_ERROR, current->file, errno, strerror(errno));
    #ifndef WIN32
                    if (fseek(current->fp, 0, SEEK_END) < 0)
    #else
                    if (1)
    #endif
                    {

    #ifndef WIN32
                        merror(FSEEK_ERROR, current->file, errno, strerror(errno));
    #endif

                        /* Close the file */
                        fclose(current->fp);
                        current->fp = NULL;

                        /* Try to open it again */
                        if (handle_file(i, j, 0, 1)) {
                            w_mutex_unlock(&current->mutex);
                            rwlock_unlock(&files_update_rwlock);
                            continue;
                        }
#ifdef WIN32
                        if (current->fp != NULL) {
                            if (w_start_from_bookmark(current)) {
                                w_set_to_last_line_read(current);
                            } else {
                                int64_t offset = w_set_to_pos(current, 0, SEEK_END);
                                w_update_hash_node(current->file, offset);
                            }
                        }
#endif
                    }
#ifndef WIN32
                    else {
                        /* The file was left at its end: whatever was waiting in it is skipped */
                        w_lc_warn_unread(current, W_LC_UNREAD_READ_ERROR, -1, -1);
                    }
#endif
                    /* Increase the error count  */
                    current->ign++;

                    if (open_file_attempts && j < 0) {
                        mdebug1(OPEN_ATTEMPT, current->file, open_file_attempts - current->ign);
                    } else {
                        mdebug1(OPEN_UNABLE, current->file);
                    }

                    if (current->fp) {
                        clearerr(current->fp);
                    }

                    w_mutex_unlock(&current->mutex);
                }
            }

            rwlock_unlock(&files_update_rwlock);
        }
    }

#ifndef WIN32
    return NULL;
#endif
}

void w_create_input_threads(){

    int i;

    N_INPUT_THREADS = getDefine_Int("logcollector", "input_threads", N_MIN_INPUT_THREADS, 128);

#ifdef WIN32
    w_mutex_init(&win_el_mutex, &win_el_mutex_attr);
    w_mutexattr_destroy(&win_el_mutex_attr);
#endif

    for(i = 0; i < N_INPUT_THREADS; i++) {
#ifndef WIN32
        w_create_thread(w_input_thread,NULL);
#else
        w_create_thread(NULL,
                     0,
                     w_input_thread,
                     NULL,
                     0,
                     NULL);
#endif
    }
}

void files_lock_init()
{
    rwlock_init(&files_update_rwlock);
    rwlock_init(&can_read_rwlock);
}

static void check_text_only() {

    int i, j;

    IT_control f_control = 0;
    logreader *current;
    char file_name[PATH_MAX];

    for (i = 0, j = -1;; i++) {
        if (f_control = update_current(&current, &i, &j), f_control) {
            if (f_control == NEXT_IT) {
                continue;
            } else {
                break;
            }
        }

        /* Check for files to exclude */
        if(current->file && !current->command && current->filter_binary) {
            snprintf(file_name, PATH_MAX, "%s", current->file);

#ifndef WIN32
            // Reading a FIFO or a device to detect the encoding could block
            struct stat stat_fd;
            if (w_stat(current->file, &stat_fd) == 0 && (S_ISFIFO(stat_fd.st_mode) || S_ISCHR(stat_fd.st_mode))) {
                continue;
            }
#endif

            char *file_excluded = OSHash_Get(excluded_files,file_name);

            if(is_ascii_utf8(current->file,MAX_ASCII_LINES,MAX_UTF8_CHARS)) {
                #ifdef WIN32

                    int ucs2 = is_usc2(current->file);
                    if(ucs2) {
                        current->ucs2 = ucs2;
                        continue;
                    }

                #endif
                int result = 0;
                if (j < 0) {
                    result = Remove_Localfile(&logff, i, 0, 1, NULL);
                } else {
                    result = Remove_Localfile(&(globs[j].gfiles), i, 1, 0, &globs[j]);
                }

                if (result) {
                    merror_exit(REM_ERROR, file_name);
                } else {
                    mdebug2(NON_TEXT_FILE, file_name);
                    mdebug2(CURRENT_FILES, current_files, maximum_files);

                    if(!file_excluded) {
                        OSHash_Add(excluded_files,file_name,(void *)1);
                    }

                    /* Add to binary hash table */
                    char *file_excluded_binary = OSHash_Get(excluded_binaries,file_name);

                    if (!file_excluded_binary) {
                        OSHash_Add(excluded_binaries,file_name,(void *)1);
                    }

                }
                i--;
            } else {

                if(file_excluded) {
                    OSHash_Delete(excluded_files,file_name);
                }
            }
        }
    }
}

#ifdef WIN32
static void check_pattern_expand_excluded() {

    int found;
    int j;

    if (globs) {
        for (j = 0; globs[j].gpath; j++) {

            if (!globs[j].exclude_path) {
                continue;
            }

            char *global_path = NULL;
            char *wildcard = NULL;
            os_strdup(globs[j].exclude_path,global_path);

            wildcard = strrchr(global_path,'\\');

            if (wildcard) {

                DIR *dir = NULL;
                struct dirent *dirent = NULL;

                *wildcard = '\0';
                wildcard++;

                if (dir = wopendir(global_path), !dir) {
                    merror("Couldn't open directory '%s' due to: %s", global_path, win_strerror(WSAGetLastError()));
                    os_free(global_path);
                    continue;
                }

                while (dirent = readdir(dir), dirent) {

                    // Skip "." and ".."
                    if (dirent->d_name[0] == '.' && (dirent->d_name[1] == '\0' || (dirent->d_name[1] == '.' && dirent->d_name[2] == '\0'))) {
                        continue;
                    }

                    char full_path[PATH_MAX] = {0};
                    snprintf(full_path,PATH_MAX,"%s\\%s",global_path,dirent->d_name);

                    /* Skip file if it is a directory */
                    DIR *is_dir = NULL;

                    if (is_dir = wopendir(full_path), is_dir) {
                        mdebug2("File %s is a directory. Skipping it.", full_path);
                        closedir(is_dir);
                        continue;
                    }

                    /* Match wildcard */
                    char *regex = NULL;
                    regex = wstr_replace(wildcard,".","\\p");
                    os_free(regex);
                    regex = wstr_replace(wildcard,"*","\\.*");

                    /* Add the starting ^ regex */
                    {
                        char p[PATH_MAX] = {0};
                        snprintf(p,PATH_MAX,"^%s",regex);
                        os_free(regex);
                        os_strdup(p,regex);
                    }

                    /* If wildcard is only ^\.* add another \.* */
                    if (strlen(regex) == 4) {
                        char *rgx = NULL;
                        rgx = wstr_replace(regex,"\\.*","\\.*\\.*");
                        os_free(regex);
                        regex = rgx;
                    }

                    /* Add $ at the end of the regex */
                    wm_strcat(&regex, "$", 0);

                    if(!OS_Regex(regex,dirent->d_name)) {
                        mdebug2("Regex %s doesn't match with file '%s'",regex,dirent->d_name);
                        os_free(regex);
                        continue;
                    }

                    os_free(regex);

                    found = 0;
                    int k;
                    for (k = 0; globs[j].gfiles[k].file; k++) {
                        if (!strcmp(globs[j].gfiles[k].file, full_path)) {
                            found = 1;
                            break;
                        }
                    }

                    /* Excluded file found, remove it completely */
                    if(found) {
                        int result;

                        if (j < 0) {
                            result = Remove_Localfile(&logff, k, 0, 1, NULL);
                        } else {
                            result = Remove_Localfile(&(globs[j].gfiles), k, 1, 0, &globs[j]);
                        }

                        if (result) {
                            merror_exit(REM_ERROR,full_path);
                        } else {

                            /* Add the excluded file to the hash table */
                            char *file = OSHash_Get(excluded_files,full_path);

                            if(!file) {
                                OSHash_Add(excluded_files,full_path,(void *)1);
                                minfo(EXCLUDE_FILE,full_path);
                            }

                            mdebug2(EXCLUDE_FILE,full_path);
                            mdebug2(CURRENT_FILES, current_files, maximum_files);
                        }
                    }
                }
                closedir(dir);
            }
            os_free(global_path);
        }
    }
}
#endif


static void set_can_read(int value){

    RWLOCK_LOCK_WRITE(&can_read_rwlock, {
        _can_read = value;
    });
}

int can_read() {

    int ret;
    RWLOCK_LOCK_READ(&can_read_rwlock, {
        ret = _can_read;
    });
    return ret;
}

static int w_hash_file_head(const char * path, int64_t nbytes, os_sha1 output) {
    EVP_MD_CTX * context = EVP_MD_CTX_new();
    int ret = OS_SHA1_File_Nbytes(path, &context, output, OS_BINARY, nbytes);
    EVP_MD_CTX_free(context);
    return ret;
}

static bool w_file_head_changed(const char * path, const os_file_status_t * data) {
    static const char zeros[FILE_HEAD_SIZE];
    os_sha1 output;
    os_sha1 hole;

    if (!data || !data->head_offset || w_hash_file_head(path, data->head_offset, output) != 0
        || !strcmp(output, data->head_hash)) {
        return false;
    }

    // A writer without O_APPEND keeps its offset after copytruncate, leaving a NUL hole where the head was
    OS_SHA1_Str(zeros, data->head_offset, hole);
    return strcmp(output, hole) != 0;
}

// disk_hash: SHA1 of the first data->offset bytes on disk, if the caller already computed it
static void w_set_file_head(const char * path, os_file_status_t * data, const os_file_status_t * old, const char * disk_hash) {
    int64_t len = data->offset < FILE_HEAD_SIZE ? data->offset : FILE_HEAD_SIZE;

    // A head the file no longer matches is kept, so the next file check reports the truncation
    if (old && (old->head_offset == len || w_file_head_changed(path, old))) {
        data->head_offset = old->head_offset;
        memcpy(data->head_hash, old->head_hash, sizeof(os_sha1));
    } else if (disk_hash && len == data->offset) {
        data->head_offset = len;
        memcpy(data->head_hash, disk_hash, sizeof(os_sha1));
    } else {
        data->head_offset = len && w_hash_file_head(path, len, data->head_hash) == 0 ? len : 0;
    }
}

int w_update_file_status(const char * path, int64_t pos, EVP_MD_CTX * context) {

    os_file_status_t * data;
    const os_file_status_t * old;
    os_malloc(sizeof(os_file_status_t), data);

    data->context = context;

    os_sha1 output;
    OS_SHA1_Stream(context, output, NULL);
    memcpy(data->hash, output, sizeof(os_sha1));

    data->offset = pos;
    old = OSHash_Get_ex(files_status, path);
    data->delayed = old ? old->delayed : false;
    data->from_last_run = false;
    data->startup_size = -1;
    w_set_file_head(path, data, old, NULL);

    if (OSHash_Update_ex(files_status, path, data) != 1) {
        if (OSHash_Add_ex(files_status, path, data) != 2) {
            EVP_MD_CTX_free(context);
            os_free(data);
            return -1;
        }
    }

    return 0;
}

void free_files_status_data(os_file_status_t *data) {
    if (!data) return;
    EVP_MD_CTX_free(data->context);
    os_free(data);
}

STATIC void w_initialize_file_status() {

    /* Initialize hash table to associate paths and read position */
    if (files_status = OSHash_Create(), files_status == NULL) {
        merror_exit(HCREATE_ERROR, files_status_name);
    }

    if (OSHash_setSize(files_status, LOCALFILES_TABLE_SIZE) == 0) {
        merror_exit(HSETSIZE_ERROR, files_status_name);
    }

    OSHash_SetFreeDataPointer(files_status, (void (*)(void *))free_files_status_data);

    /* Read json file to load last read positions, whole: it can be larger than OS_MAXSTR */
    FILE * fd = NULL;

    if (fd = wfopen(LOCALFILE_STATUS, "r"), fd == NULL) {
        if (errno != ENOENT) {
            merror(FOPEN_ERROR, LOCALFILE_STATUS, errno, strerror(errno));
        }
        return;
    }

    struct stat stat_fd;

    if (fstat(fileno(fd), &stat_fd) == -1) {
        merror(FSTAT_ERROR, LOCALFILE_STATUS, errno, strerror(errno));
        fclose(fd);
        return;
    }

    size_t size = (size_t) stat_fd.st_size;
    char * str = NULL;
    os_calloc(size + 1, sizeof(char), str);

    if (fread(str, 1, size, fd) < 1) {
        merror(FREAD_ERROR, LOCALFILE_STATUS, errno, strerror(errno));
        clearerr(fd);
    } else {
        cJSON * global_json = cJSON_Parse(str);

        if (global_json == NULL) {
            mwarn(LOGCOLLECTOR_STATUS_PARSE_FAIL, LOCALFILE_STATUS);
        } else {
            w_load_files_status(global_json);
            cJSON_Delete(global_json);
        }
    }

    os_free(str);
    fclose(fd);
}

#ifndef WIN32
STATIC void w_logcollector_shutdown(void) {
#if defined(Darwin) || (defined(__linux__) && defined(WAZUH_UNIT_TESTING))
    w_macos_release_log_execution();
#endif
    w_mutex_lock(&file_status_save_mutex);
    w_save_file_status();
    w_mutex_unlock(&file_status_save_mutex);
}
#endif

STATIC void w_save_file_status() {
    static pthread_mutex_t save_status_mutex = PTHREAD_MUTEX_INITIALIZER;

    if (pthread_mutex_trylock(&save_status_mutex) != 0) {
        return;
    }

    char * str = w_save_files_status_to_cJSON();

    if (str == NULL) {
        w_mutex_unlock(&save_status_mutex);
        return;
    }

    FILE * fd = NULL;
    size_t size_str = strlen(str);
    const char * const tmp_path = LOCALFILE_STATUS ".tmp";

    if (fd = wfopen(tmp_path, "w"), fd != NULL) {
        if (fwrite(str, 1, size_str, fd) != size_str) {
            merror(FWRITE_ERROR, tmp_path, errno, strerror(errno));
            clearerr(fd);
            fclose(fd);
            unlink(tmp_path);
        } else if (fclose(fd) != 0) {
            merror("Could not close file '%s': %s", tmp_path, strerror(errno));
            unlink(tmp_path);
        } else {
#ifdef WIN32
            if (!MoveFileExA(tmp_path, LOCALFILE_STATUS, MOVEFILE_REPLACE_EXISTING)) {
                merror("Could not rename '%s' to '%s' (error %lu)", tmp_path, LOCALFILE_STATUS, GetLastError());
                unlink(tmp_path);
            }
#else
            if (rename(tmp_path, LOCALFILE_STATUS) != 0) {
                merror("Could not rename '%s' to '%s': %s", tmp_path, LOCALFILE_STATUS, strerror(errno));
                unlink(tmp_path);
            }
#endif
        }
    } else {
        w_mutex_unlock(&save_status_mutex);
        merror_exit(FOPEN_ERROR, tmp_path, errno, strerror(errno));
    }

    w_mutex_unlock(&save_status_mutex);

    os_free(str);
}

STATIC void w_load_files_status(cJSON * global_json) {

    cJSON * localfiles_array = cJSON_GetObjectItem(global_json, OS_LOGCOLLECTOR_JSON_FILES);
    int array_size = cJSON_GetArraySize(localfiles_array);

    for (int i = 0; i < array_size; i++) {
        cJSON * localfile_item = cJSON_GetArrayItem(localfiles_array, i);

        cJSON * path = cJSON_GetObjectItem(localfile_item, OS_LOGCOLLECTOR_JSON_PATH);
        if (path == NULL) {
            continue;
        }

        char * path_str = cJSON_GetStringValue(path);
        if (path_str == NULL) {
            continue;
        }

        struct stat stat_fd;

        if (w_stat(path_str, &stat_fd) == -1) {
            continue;
        }

#ifndef WIN32
        // Hashing a FIFO or a device would block, and it is not read as a file
        if (!S_ISREG(stat_fd.st_mode)) {
            mdebug1("Skipping the saved status of '%s': it is not a regular file.", path_str);
            continue;
        }
#endif

        cJSON * hash = cJSON_GetObjectItem(localfile_item, OS_LOGCOLLECTOR_JSON_HASH);
        if (hash == NULL) {
            continue;
        }

        char * hash_str = cJSON_GetStringValue(hash);
        if (hash_str == NULL) {
            continue;
        }

        cJSON * offset = cJSON_GetObjectItem(localfile_item, OS_LOGCOLLECTOR_JSON_OFFSET);
        if (offset == NULL) {
            continue;
        }

        char * offset_str = cJSON_GetStringValue(offset);
        if (offset_str == NULL) {
            continue;
        }

        char * end;

#ifdef WIN32
        int64_t value_offset = strtoll(offset_str, &end, 10);
#else
        int64_t value_offset = strtol(offset_str, &end, 10);
#endif

        if (value_offset < 0 || *end != '\0') {
            continue;
        }

        os_file_status_t * data;

        os_malloc(sizeof(os_file_status_t), data);
        memcpy(data->hash, hash_str, sizeof(os_sha1));
        data->offset = value_offset;
        data->delayed = cJSON_IsTrue(cJSON_GetObjectItem(localfile_item, OS_LOGCOLLECTOR_JSON_DELAYED));
        data->from_last_run = true;
        data->startup_size = stat_fd.st_size;

        EVP_MD_CTX *context = EVP_MD_CTX_new();
        os_sha1 output;

        if (OS_SHA1_File_Nbytes(path_str, &context, output, OS_BINARY, value_offset) < 0) {
            mdebug1(LOGCOLLECTOR_FILE_NOT_EXIST, path_str);

            if (data->delayed) {
                mwarn("File '%s' could not be read up to the position saved by the last run (it was truncated or replaced "
                      "while the agent was stopped), and lines were still waiting in it. They will not be collected.", path_str);
            }

            EVP_MD_CTX_free(context);
            os_free(data);
            continue;
        }
        data->context = context;
        w_set_file_head(path_str, data, NULL, output);

        if (OSHash_Update_ex(files_status, path_str, data) != 1) {
            if (OSHash_Add_ex(files_status, path_str, data) != 2) {
                merror(HADD_ERROR, path_str, files_status_name);
                EVP_MD_CTX_free(context);
                os_free(data);
            }
        }
    }
#if defined(Darwin) || (defined(__linux__) && defined(WAZUH_UNIT_TESTING))

   w_macos_set_status_from_JSON(global_json);

#endif

#ifdef __linux__
    w_journald_set_status_from_JSON(global_json);
#endif

}

STATIC char * w_save_files_status_to_cJSON() {

    unsigned int index = 0;
    cJSON * global_json = NULL;
    char * global_json_str = NULL;
    OSHashNode * hash_node = NULL;

    w_rwlock_rdlock(&files_status->mutex);
    if (hash_node = OSHash_Begin(files_status, &index), hash_node != NULL) {
        os_file_status_t * data = NULL;
        cJSON * array = NULL;
        cJSON * item = NULL;
        char * path = NULL;
        char offset[OFFSET_SIZE] = {0};

        global_json = cJSON_CreateObject();
        array = cJSON_AddArrayToObject(global_json, OS_LOGCOLLECTOR_JSON_FILES);

        while (hash_node != NULL) {
            data = hash_node->data;
            path = hash_node->key;
            memset(offset, 0, OFFSET_SIZE);

            snprintf(offset, OFFSET_SIZE, "%" PRIi64, data->offset);

            item = cJSON_CreateObject();

            cJSON_AddStringToObject(item, OS_LOGCOLLECTOR_JSON_PATH, path);
            cJSON_AddStringToObject(item, OS_LOGCOLLECTOR_JSON_HASH, data->hash);
            cJSON_AddStringToObject(item, OS_LOGCOLLECTOR_JSON_OFFSET, offset);

            if (data->delayed) {
                cJSON_AddBoolToObject(item, OS_LOGCOLLECTOR_JSON_DELAYED, true);
            }

            cJSON_AddItemToArray(array, item);

            hash_node = OSHash_Next(files_status, &index, hash_node);
        }
    }
    w_rwlock_unlock(&files_status->mutex);

#if defined(Darwin) || (defined(__linux__) && defined(WAZUH_UNIT_TESTING))

    cJSON * macos_status = w_macos_get_status_as_JSON();
    if (macos_status != NULL && macos_processes != NULL) {
        if (global_json == NULL) {
            global_json = cJSON_CreateObject();
        }
        cJSON_AddItemToObject(global_json, OS_LOGCOLLECTOR_JSON_MACOS, macos_status);
    }

#endif

#ifdef __linux__
    cJSON * journald_status = w_journald_get_status_as_JSON();
    if (journald_status != NULL) {
        if (global_json == NULL) {
            global_json = cJSON_CreateObject();
        }
        cJSON_AddItemToObject(global_json, JOURNALD_LOG, journald_status);
    }
#endif

    if (global_json != NULL) {
        global_json_str = cJSON_PrintUnformatted(global_json);
        cJSON_Delete(global_json);
    }

    return global_json_str;
}

STATIC int64_t w_set_to_last_line_read(logreader * lf) {

    os_file_status_t * data;

    if (lf->file == NULL) {
        return 0;
    }

    lf->delayed = false;

    if (data = (os_file_status_t *)OSHash_Get_ex(files_status, lf->file), data == NULL) {
        if (atomic_int_get(&_startup_completed)) {
            mdebug1("New file '%s' discovered at runtime with no bookmark. Reading from beginning.", lf->file);
            if (w_set_to_pos(lf, 0, SEEK_SET) < 0) {
                return -1;
            }
            if (w_update_hash_node(lf->file, 0) == -1) {
                merror(HUPDATE_ERROR, lf->file, files_status_name);
            }
        } else {
            int64_t end_pos = w_set_to_pos(lf, 0, SEEK_END);
            if (end_pos < 0) {
                return -1;
            }
            if (w_update_hash_node(lf->file, end_pos) == -1) {
                merror(HUPDATE_ERROR, lf->file, files_status_name);
            }
        }
        return 0;
    }

    int64_t size;
#ifndef WIN32
    struct stat stat_fd;

    if (fstat(fileno(lf->fp), &stat_fd) == -1) {
        merror(FSTAT_ERROR, lf->file, errno, strerror(errno));
        return -1;
    }

    size = stat_fd.st_size;
#else
    /* The size in struct stat has 32 bits on Windows */
    BY_HANDLE_FILE_INFORMATION info;

    if (!get_fp_file_information(lf->fp, &info)) {
        merror("Unable to get file information by handle.");
        return -1;
    }

    size = ((int64_t) info.nFileSizeHigh << 32) | info.nFileSizeLow;
#endif

    int64_t result = 0;
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    os_sha1 output;

    if (OS_SHA1_File_Nbytes(lf->file, &context, output, OS_BINARY, data->offset) < 0) {
        merror(FAIL_SHA1_GEN, lf->file);
        EVP_MD_CTX_free(context);
        return -1;
    }

    if (strcmp(output, data->hash)) {
        if (data->delayed) {
            mwarn("File '%s' was replaced while the agent was stopped, with lines from the last run still waiting in it. "
                  "They will not be collected.", lf->file);
        }

        result = w_set_to_pos(lf, 0, SEEK_SET);
    } else {
        int64_t start = data->offset;

        if (lf->future && data->from_last_run && !data->delayed) {
            /* With only future events, what was written while the agent was stopped is skipped, as at startup */
            start = data->startup_size < 0 ? size : data->startup_size;
            start = start < data->offset ? data->offset : start > size ? size : start;

            if (start > data->offset) {
                mwarn("File '%s' was first opened after startup: " FTELL_TT " byte(s) written to it while the agent "
                      "was stopped will not be collected.", lf->file, FTELL_INT64 (start - data->offset));
            }
        }

        if (size - start > lf->diff_max_size) {
            const char * limit = lf->diff_max_size == DIFF_DEFAULT_SIZE ? "default limit" : "only-future-events max-size";

            if (data->delayed) {
                mwarn("File '%s' still had " FTELL_TT " byte(s) waiting from the last run, more than the %s "
                      "(" FTELL_TT " byte(s)). They will not be collected.",
                      lf->file, FTELL_INT64 (size - start), limit, FTELL_INT64 lf->diff_max_size);
            } else {
                mwarn("File '%s' grew " FTELL_TT " byte(s) since it was last read, more than the %s "
                      "(" FTELL_TT " byte(s)). They will not be collected.",
                      lf->file, FTELL_INT64 (size - start), limit, FTELL_INT64 lf->diff_max_size);
            }

            result = w_set_to_pos(lf, 0, SEEK_END);
        } else if (start == data->offset) {
            EVP_MD_CTX_free(context);
            /* The lines the last run left waiting are still after the bookmark */
            lf->delayed = data->delayed;
            data->from_last_run = false;
            return w_set_to_pos(lf, data->offset, SEEK_SET);
        } else {
            /* The hash context covers only up to the bookmark: the new position needs a new one */
            result = w_set_to_pos(lf, start, SEEK_SET);
        }
    }

    if (result >= 0) {
        /* Positioned in this run: if the new bookmark cannot be written, a reopen must not skip again */
        data->from_last_run = false;

        if (w_update_hash_node(lf->file, result) == -1) {
            merror(HUPDATE_ERROR, lf->file, files_status_name);
        }
    }

    EVP_MD_CTX_free(context);
    return result;
}

STATIC int w_update_hash_node(char * path, int64_t pos) {

    os_file_status_t * data;

    if (path == NULL) {
        return -1;
    }

    os_malloc(sizeof(os_file_status_t), data);

    data->offset = pos;
    data->delayed = false;
    data->from_last_run = false;
    data->startup_size = -1;

    EVP_MD_CTX *context = EVP_MD_CTX_new();
    os_sha1 output;

    if (OS_SHA1_File_Nbytes(path, &context, output, OS_BINARY, pos) < 0) {
        merror(FAIL_SHA1_GEN, path);
        EVP_MD_CTX_free(context);
        os_free(data);
        return -1;
    }
    memcpy(data->hash, output, sizeof(os_sha1));
    data->context = context;
    w_set_file_head(path, data, NULL, output);

    if (OSHash_Update_ex(files_status, path, data) != 1) {
        if (OSHash_Add_ex(files_status, path, data) != 2) {
            EVP_MD_CTX_free(context);
            os_free(data);
            return -1;
        }
    }

    return 0;
}

STATIC bool w_start_from_bookmark(logreader * lf) {
    os_file_status_t * data;

    if (lf->future == 0 || atomic_int_get(&_startup_completed)) {
        return true;
    }

    if (lf->file == NULL) {
        return false;
    }

    if (data = OSHash_Get_ex(files_status, lf->file), data == NULL) {
        return false;
    }

    /* The file is opened in this run: a later reopen resumes from its bookmark */
    data->from_last_run = false;

    return data->delayed;
}

STATIC void w_update_delayed(logreader * lf, bool reached_eof) {
    os_file_status_t * data;

    if (reached_eof) {
        lf->delayed = false;
    }

    if (lf->file == NULL) {
        return;
    }

    if (data = (os_file_status_t *) OSHash_Get_ex(files_status, lf->file), data != NULL) {
        data->delayed = lf->delayed;
    }
}

STATIC bool w_file_at_end(logreader * lf) {
    int64_t size;
    int64_t position = w_ftell(lf->fp);
    int c = 0;
    int scanned = 0;
    bool failed;
#ifndef WIN32
    struct stat stat_fd;

    if (position < 0 || fstat(fileno(lf->fp), &stat_fd) == -1) {
        return false;
    }

    size = stat_fd.st_size;
#else
    BY_HANDLE_FILE_INFORMATION info;

    if (position < 0 || !get_fp_file_information(lf->fp, &info)) {
        return false;
    }

    size = ((int64_t) info.nFileSizeHigh << 32) | info.nFileSizeLow;
#endif

    if (position >= size) {
        return true;
    }

    /* The readers stop before a last line that has no line feed yet and wait for the rest of it */
    while (scanned < OS_MAXSTR && (c = fgetc(lf->fp)) != EOF && c != '\n') {
        scanned++;
    }

    /* A read error or a position that cannot be restored says nothing about the end of the file: it stays delayed */
    failed = c == EOF && ferror(lf->fp);

    if (w_fseek(lf->fp, position, SEEK_SET) < 0 || failed) {
        return false;
    }

    clearerr(lf->fp);

    return c == EOF;
}

STATIC int64_t w_set_to_pos(logreader * lf, int64_t pos, int mode) {

    if (lf == NULL || lf->file == NULL) {
        return -1;
    }

    if (w_fseek(lf->fp, pos, mode) < 0) {
        merror(FSEEK_ERROR, lf->file, errno, strerror(errno));
        fclose(lf->fp);
        lf->fp = NULL;
        return -1;
    }

    return w_ftell(lf->fp);
}

bool w_get_hash_context(logreader *lf, EVP_MD_CTX ** context, int64_t position) {

    os_file_status_t * data = (os_file_status_t *) OSHash_Get_ex(files_status, lf->file);

    if (data == NULL) {
        os_sha1 output;
        if (OS_SHA1_File_Nbytes_with_fp_check(lf->file, context, output, OS_BINARY, position, lf->fd) < 0) {
            return false;
        }
    } else {
        EVP_DigestInit(*context, EVP_sha1());
        EVP_MD_CTX_copy(*context, data->context);
    }
    return true;
}

void w_hash_read_line(logreader *lf, EVP_MD_CTX *context, const char *line, int64_t *position) {

    int64_t line_end = w_ftell(lf->fp);
    size_t line_len = strlen(line);

    if (*position >= 0 && line_end > *position) {
        line_len = (size_t) (line_end - *position);
    }

    OS_SHA1_Stream_Bytes(context, line, line_len);
    *position = line_end;
}

#if defined(Darwin) || (defined(__linux__) && defined(WAZUH_UNIT_TESTING))
/* The caller must hold macos_release_mutex */
STATIC void w_macos_release_log_show_locked(void) {

    if (macos_processes != NULL && macos_processes->show.wfd != NULL) {
        mdebug1("macOS ULS: Releasing macOS `log show` resources.");
        if (macos_processes->show.wfd->pid > 0) {
            kill(macos_processes->show.wfd->pid, SIGTERM);
        }
        if (macos_processes->show.child > 0) {
            kill(macos_processes->show.child, SIGTERM);
        }
        wpclose(macos_processes->show.wfd);
        macos_processes->show.wfd = NULL;
        macos_processes->show.child = 0;
    }
}

/* The caller must hold macos_release_mutex */
STATIC void w_macos_release_log_stream_locked(void) {

    if (macos_processes != NULL && macos_processes->stream.wfd != NULL) {
        mdebug1("macOS ULS: Releasing macOS `log stream` resources.");
        if (macos_processes->stream.wfd->pid > 0) {
            kill(macos_processes->stream.wfd->pid, SIGTERM);
        }
        if (macos_processes->stream.child > 0) {
            kill(macos_processes->stream.child, SIGTERM);
        }
        wpclose(macos_processes->stream.wfd);
        macos_processes->stream.wfd = NULL;
        macos_processes->stream.child = 0;
    }
}

void w_macos_release_log_show(void) {

    w_mutex_lock(&macos_release_mutex);
    w_macos_release_log_show_locked();
    w_mutex_unlock(&macos_release_mutex);
}

void w_macos_release_log_stream(void) {

    w_mutex_lock(&macos_release_mutex);
    w_macos_release_log_stream_locked();
    w_mutex_unlock(&macos_release_mutex);
}

void w_macos_release_log_execution(void) {

    w_mutex_lock(&macos_release_mutex);
    macos_log_shutdown = 1;
    w_macos_release_log_show_locked();
    w_macos_release_log_stream_locked();
    w_mutex_unlock(&macos_release_mutex);
}

void w_macos_release_log_execution_atexit(void) {

    /* exit() may be called by the thread that holds the mutex, so it is never waited for without a limit. The other
     * holders keep it for one exec or one release, so a short wait is enough. If it is still busy, only the flag is
     * set: the holder releases what it started if it gets there before the process ends, otherwise a leftover `log`
     * ends on its own at its next write, as its pipe is closed. */
    int attempts = MACOS_ATEXIT_LOCK_ATTEMPTS;

    while (pthread_mutex_trylock(&macos_release_mutex) != 0) {
        if (--attempts <= 0) {
            macos_log_shutdown = 1;
            return;
        }
        w_time_delay(MACOS_ATEXIT_LOCK_WAIT_MS);
    }

    macos_log_shutdown = 1;
    w_macos_release_log_show_locked();
    w_macos_release_log_stream_locked();
    w_mutex_unlock(&macos_release_mutex);
}

/**
 * @brief Schedules, and when its time comes performs, the restart of a dead macOS `log`
 *
 * The wait doubles up to MACOS_LOG_RESTART_MAX_DELAY_S while `log` keeps dying shortly after it starts,
 * and goes back to MACOS_LOG_RESTART_MIN_DELAY_S after a run of MACOS_LOG_HEALTHY_RUN_S or more.
 * The caller must hold files_update_rwlock (read) and lf->mutex.
 *
 * @param lf macOS localfile whose `log` is not running
 */
STATIC void w_macos_log_try_restart(logreader * lf) {

    w_macos_log_config_t * macos_log = lf->macos_log;
    time_t now = w_get_monotonic_time();

    if (macos_log->next_restart == 0) {
        /* A `log` that dies soon after a `log:` error is restarted once, as the error may be transient. If the
         * restarted `log` dies the same way, `log` rejects its arguments and would fail again every time */
        bool error_death = macos_log->log_error && now - macos_log->started_at < MACOS_LOG_HEALTHY_RUN_S;

        macos_log->log_error = false;
        if (error_death && macos_log->error_restarted) {
            macos_log->restartable = false;
            mwarn(LOGCOLLECTOR_MACOS_LOG_NO_RESTART);
            return;
        }
        macos_log->error_restarted = error_death;

        if (macos_log->restart_delay == 0 || now - macos_log->started_at >= MACOS_LOG_HEALTHY_RUN_S) {
            macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
        } else {
            macos_log->restart_delay = (macos_log->restart_delay * 2 > MACOS_LOG_RESTART_MAX_DELAY_S) ?
                                       MACOS_LOG_RESTART_MAX_DELAY_S : macos_log->restart_delay * 2;
        }
        macos_log->next_restart = now + macos_log->restart_delay;
        macos_log->restart_streak = (macos_log->restart_delay > MACOS_LOG_RESTART_MIN_DELAY_S);
        /* Only the first restart of a failure streak is informed, so a `log` that keeps dying does not flood the log */
        if (macos_log->restart_delay == MACOS_LOG_RESTART_MIN_DELAY_S) {
            minfo(LOGCOLLECTOR_MACOS_LOG_RESTART, macos_log->restart_delay);
        } else {
            mdebug1(LOGCOLLECTOR_MACOS_LOG_RESTART, macos_log->restart_delay);
        }
        return;
    }

    if (now < macos_log->next_restart) {
        return;
    }

    /* The shutdown flag is checked, and `log` started, with the release mutex held, so the shutdown
     * either sees the new processes and releases them, or finds the flag set here and nothing is started */
    w_mutex_lock(&macos_release_mutex);
    if (!macos_log_shutdown) {
        macos_log->next_restart = 0;
        macos_log->started_at = now;
        w_macos_restart_log_env(lf);

        if (macos_log_shutdown) {
            w_macos_release_log_show_locked();
            w_macos_release_log_stream_locked();
        }
    }
    w_mutex_unlock(&macos_release_mutex);
}

/**
 * @brief Ends the failure streak of a running `log` once it has run for MACOS_LOG_HEALTHY_RUN_S
 *
 * Informs once that collection resumed, and lets the next death be logged at its normal level.
 * The caller must hold files_update_rwlock (read) and lf->mutex.
 *
 * @param lf macOS localfile whose `log` is running
 */
STATIC void w_macos_log_check_resumed(logreader * lf) {

    w_macos_log_config_t * macos_log = lf->macos_log;

    if (macos_log->restart_streak && w_get_monotonic_time() - macos_log->started_at >= MACOS_LOG_HEALTHY_RUN_S) {
        macos_log->restart_streak = false;
        minfo(LOGCOLLECTOR_MACOS_LOG_RESUMED);
    }
}

void * w_macos_log_reader(__attribute__((unused)) void * arg) {

    bool running = true;
    int r = 0;

    while (running && FOREVER()) {
        rwlock_lock_read(&files_update_rwlock);

        /* logff may be shifted or reallocated while the files lock is released */
        logreader * reader = NULL;
        bool recoverable = false;

        for (logreader * lf = logff; lf->logformat; lf++) {
            if (lf->macos_log == NULL) {
                continue;
            }

            if (lf->macos_log->state == LOG_NOT_RUNNING && lf->macos_log->restartable && !macos_log_shutdown) {
                w_mutex_lock(&lf->mutex);
                w_macos_log_try_restart(lf);
                w_mutex_unlock(&lf->mutex);
                recoverable = recoverable || lf->macos_log->restartable;
            }

            if (reader == NULL && lf->macos_log->state != LOG_NOT_RUNNING) {
                reader = lf;
            }
        }

        running = !macos_log_shutdown && (reader != NULL || recoverable);
        if (running && reader != NULL) {
            w_mutex_lock(&reader->mutex);
            reader->read(reader, &r, 0);
            if (reader->macos_log->state != LOG_NOT_RUNNING) {
                w_macos_log_check_resumed(reader);
            }
            w_mutex_unlock(&reader->mutex);
        }

        rwlock_unlock(&files_update_rwlock);

        if (running) {
            w_time_delay(MACOS_LOG_READ_INTERVAL_MS);
        }
    }

    return NULL;
}

#endif
