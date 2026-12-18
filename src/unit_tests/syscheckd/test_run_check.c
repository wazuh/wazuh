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

#include "../wrappers/common.h"
#include "../wrappers/posix/pthread_wrappers.h"
#include "../wrappers/posix/stat_wrappers.h"
#include "../wrappers/linux/inotify_wrappers.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/wazuh/shared/hash_op_wrappers.h"
#include "../wrappers/wazuh/shared/mq_op_wrappers.h"
#include "../wrappers/wazuh/shared/randombytes_wrappers.h"
#include "../wrappers/wazuh/shared_modules/agent_sync_protocol_wrappers.h"
#include "../wrappers/wazuh/syscheckd/create_db_wrappers.h"
#include "../wrappers/wazuh/syscheckd/fim_db_wrappers.h"
#include "../wrappers/wazuh/syscheckd/fim_recovery_wrappers.h"
#include "../wrappers/wazuh/syscheckd/run_realtime_wrappers.h"
#include "../wrappers/wazuh/syscheckd/win_whodata_wrappers.h"

#include "syscheck.h"
#include "../syscheckd/src/db/include/db.h"
#include "syscheck-config.h"
#ifndef TEST_WINAGENT
#include "rootcheck.h"
#endif

#ifdef TEST_WINAGENT
#include "../wrappers/windows/processthreadsapi_wrappers.h"

void set_priority_windows_thread();
void set_whodata_mode_changes();
#endif

/* External 'static' functions prototypes */
void fim_send_msg(char mq, const char * location, const char * msg);
extern volatile int fim_sync_module_running;
#ifdef WIN32
DWORD WINAPI fim_run_integrity(__attribute__((unused)) void * args);
DWORD WINAPI __real_fim_run_integrity(__attribute__((unused)) void * args);
#else
void * fim_run_integrity(__attribute__((unused)) void * args);
void * __real_fim_run_integrity(__attribute__((unused)) void * args);
#endif

/* DataClean helper function prototypes */
bool fim_has_configured_directories(void);
bool fim_has_configured_paths(void);
bool fim_has_data_in_database(void);
bool handle_all_paths_removed(void);

/* First-sync flag priming (start_daemon helper) */
void prime_fim_first_sync_from_marker(void);
bool prime_fim_first_scan_from_marker(void);
void persist_fim_first_scan_marker(time_t scan_end);
#ifdef WIN32
bool fim_has_configured_registries(void);
DWORD WINAPI fim_run_realtime(__attribute__((unused)) void * args);

extern void free_win32rtfim_data(win32rtfim *data);

#else
void * fim_run_realtime(__attribute__((unused)) void * args);
#endif

#ifndef TEST_WINAGENT
void fim_link_update(const char *new_path, directory_t *configuration);
void fim_link_check_delete(directory_t *configuration);
void fim_link_delete_range(const directory_t *configuration);
void fim_link_silent_scan(char *path, directory_t *configuration);
void fim_link_reload_broken_link(char *path, directory_t *configuration);
void fim_realtime_delete_watches(const directory_t *configuration);
#endif

extern time_t last_time;
extern unsigned int files_read;

static bool stop_fim_integrity_on_sync = false;
static bool stop_fim_integrity_on_sleep = false;
static bool request_pause_after_sync = false;

#define TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY "first_sync_completed"
#define TEST_FIM_FIRST_SCAN_COMPLETED_METADATA_KEY "first_scan_completed"

static void call_real_fim_run_integrity(void) {
#ifdef TEST_WINAGENT
    fim_run_integrity(NULL);
#else
    __real_fim_run_integrity(NULL);
#endif
}

/* Unlocks of the watched mutex (mutex_unlock_watched_ptr) counted when each asp_sync_module call
 * ran, in call order, for the cases that check a send happens after a release. */
#define MAX_RECORDED_SYNCS 4
static unsigned int unlocks_at_sync[MAX_RECORDED_SYNCS];
static size_t recorded_syncs = 0;

void __wrap_asp_sync_module_hook(void) {
    if (recorded_syncs < MAX_RECORDED_SYNCS) {
        unlocks_at_sync[recorded_syncs] = mutex_unlock_call_count;
    }
    recorded_syncs++;

    if (stop_fim_integrity_on_sync) {
        fim_sync_module_running = 0;
    }

    if (request_pause_after_sync) {
        syscheck.fim_pause_requested.data = 1;
        request_pause_after_sync = false;
    }
}

void __wrap_sleep_hook(__attribute__((unused)) unsigned int seconds) {
    if (stop_fim_integrity_on_sleep) {
        syscheck.fim_pause_requested.data = 0;
        fim_sync_module_running = 0;
    }
}

#ifdef TEST_WINAGENT
void wrap_Sleep_hook(__attribute__((unused)) DWORD dwMilliseconds) {
    if (stop_fim_integrity_on_sleep) {
        syscheck.fim_pause_requested.data = 0;
        fim_sync_module_running = 0;
    }
}
#endif

int64_t __wrap_fim_db_get_last_sync_time(const char* table_name) {
    check_expected(table_name);
    return mock_type(int64_t);
}

void __wrap_fim_db_update_last_sync_time_value(const char* table_name, int64_t timestamp) {
    check_expected(table_name);
    check_expected(timestamp);
}

/* redefinitons/wrapping */

#ifdef TEST_WINAGENT
int __wrap_audit_restore(void) {
    return mock();
}
#endif

time_t __wrap_time(time_t *timer) {
    return mock_type(time_t);
}


extern bool fim_shutdown_process_on();
/* Setup/Teardown */

static int setup_group(void ** state) {
    stop_fim_integrity_on_sync = false;
    stop_fim_integrity_on_sleep = false;
    request_pause_after_sync = false;
    fim_sync_module_running = 0;
    fim_flush_in_progress.data = 0;
    fim_flush_result.data = 0;
    syscheck.fim_pause_requested = (atomic_int_t)ATOMIC_INT_INITIALIZER(0);
    syscheck.fim_pausing_is_allowed = (atomic_int_t)ATOMIC_INT_INITIALIZER(0);
    syscheck.fim_first_sync_completed = (atomic_int_t)ATOMIC_INT_INITIALIZER(0);

#ifdef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    expect_string(__wrap__mdebug1, formatted_msg, "(6287): Reading configuration file: 'test_syscheck.conf'");
    expect_string(__wrap__mdebug1, formatted_msg, "Found ignore regex node .log$|.htm$|.jpg$|.png$|.chm$|.pnf$|.evtx$|.swp$");
    expect_string(__wrap__mdebug1, formatted_msg, "Found ignore regex node .log$|.htm$|.jpg$|.png$|.chm$|.pnf$|.evtx$|.swp$ OK?");
    expect_string(__wrap__mdebug1, formatted_msg, "Found ignore regex size 0");
    expect_string(__wrap__mdebug1, formatted_msg, "Found nodiff regex node ^file");
    expect_string(__wrap__mdebug1, formatted_msg, "Found nodiff regex node ^file OK?");
    expect_string(__wrap__mdebug1, formatted_msg, "Found nodiff regex size 0");
    expect_string(__wrap__mdebug1, formatted_msg, "Found nodiff regex node test_$");
    expect_string(__wrap__mdebug1, formatted_msg, "Found nodiff regex node test_$ OK?");
    expect_string(__wrap__mdebug1, formatted_msg, "Found nodiff regex size 1");
#else // !TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_string(__wrap__mdebug1, formatted_msg, "(6287): Reading configuration file: 'test_syscheck.conf'");
    expect_string(__wrap__mdebug1, formatted_msg, "Found ignore regex node .log$|.swp$");
    expect_string(__wrap__mdebug1, formatted_msg, "Found ignore regex node .log$|.swp$ OK?");
    expect_string(__wrap__mdebug1, formatted_msg, "Found ignore regex size 0");
    expect_string(__wrap__mdebug1, formatted_msg, "Found nodiff regex node ^file");
    expect_string(__wrap__mdebug1, formatted_msg, "Found nodiff regex node ^file OK?");
    expect_string(__wrap__mdebug1, formatted_msg, "Found nodiff regex size 0");

#endif // TEST_WINAGENT

    expect_string(__wrap__mdebug1, formatted_msg, "(6208): Reading Client Configuration [test_syscheck.conf]");

    will_return_always(__wrap_os_random, 12345);

    if(Read_Syscheck_Config("test_syscheck.conf"))
        fail();

    syscheck.realtime = (rtfim *) calloc(1, sizeof(rtfim));
    if(syscheck.realtime == NULL) {
        return -1;
    }
#ifndef TEST_WINAGENT
    will_return(__wrap_time, 1);
#endif
    syscheck.realtime->dirtb = OSHash_Create();
    if (syscheck.realtime->dirtb == NULL) {
        return -1;
    }


#ifdef TEST_WINAGENT
    time_mock_value = 1;
#else
    OSHash_Add_ex(syscheck.realtime->dirtb, "key", strdup("data"));
#endif
    return 0;
}

#ifndef TEST_WINAGENT

static int setup_symbolic_links(void **state) {
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    directory_t *config = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1);

    if (config->path != NULL) {
        free(config->path);
        config->path = NULL;
    }

    config->path = strdup("/link");
    config->symbolic_links = strdup("/folder");
    config->options |= REALTIME_ACTIVE;

    if (config->path == NULL || config->symbolic_links == NULL) {
        return -1;
    }

    return 0;
}

static int teardown_symbolic_links(void **state) {
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    directory_t *config = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1);
    if (config->path != NULL) {
        free(config->path);
        config->path = NULL;
    }

    if (config->symbolic_links != NULL) {
        free(config->symbolic_links);
        config->symbolic_links = NULL;
    }

    config->path = strdup("/etc");
    config->options &= ~REALTIME_ACTIVE;

    if (config->path == NULL) {
        return -1;
    }

    return 0;
}

static int setup_tmp_file(void **state) {
    fim_tmp_file *tmp_file = calloc(1, sizeof(fim_tmp_file));
    tmp_file->elements = 1;

    if (setup_symbolic_links(NULL) < 0) {
        return -1;
    }

    *state = tmp_file;

    return 0;
}

static int teardown_tmp_file(void **state) {
    fim_tmp_file *tmp_file = *state;
    free(tmp_file);

    if (teardown_symbolic_links(NULL) < 0) {
        return -1;
    }

    return 0;
}

#endif

static int teardown_group(void **state) {
    stop_fim_integrity_on_sync = false;
    stop_fim_integrity_on_sleep = false;
    request_pause_after_sync = false;
    fim_sync_module_running = 0;
    fim_flush_in_progress.data = 0;
    fim_flush_result.data = 0;
    syscheck.fim_pause_requested.data = 0;
    syscheck.fim_pausing_is_allowed.data = 0;
    syscheck.fim_first_sync_completed.data = 0;

#ifdef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

    if (syscheck.realtime) {
        if (syscheck.realtime->dirtb) {
            OSHash_Free(syscheck.realtime->dirtb);
        }
        free(syscheck.realtime);
        syscheck.realtime = NULL;
    }
#else
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    Free_Syscheck(&syscheck);

    return 0;
}

/**
 * @brief This function loads expect and will_return calls for the function send_sync_msg
*/
static void expect_w_send_sync_msg(const char *msg, const char *locmsg, char location,  bool (*fn_ptr)(), int ret) {
    expect_SendMSGPredicated_call(msg, locmsg, location, fn_ptr, ret);
}

static int setup_max_fps(void **state) {
    syscheck.max_files_per_second = 1;
    return 0;
}

static int teardown_max_fps(void **state) {
    syscheck.max_files_per_second = 0;
    return 0;
}

// Unconditional counterpart to __wrap_asp_sync_module_use_full_result(true): a cmocka
// expectation failure inside call_real_fim_run_integrity() longjmps out of the test body via
// fail(), skipping any manual reset placed after that call. Without this teardown the toggle
// would stay true, and the next test using the plain will_return(__wrap_asp_sync_module, <bool>)
// API would have that bool reinterpreted as a SyncModuleResult_t* and dereferenced.
static int teardown_asp_sync_module_full_result(void **state) {
    __wrap_asp_sync_module_use_full_result(false);
    // Same reason: a case that fails before its own reset would leave the next integrity pass
    // marking a table as recovered, and the watched mutex would narrow every later unlock count.
    __wrap_fim_recovery_run_integrity_checks_recover_first_table(false);
    mutex_unlock_watched_ptr = NULL;
    return 0;
}

#ifdef TEST_WINAGENT

static int setup_hash(void **state) {
    directory_t *dir_it;
    OSListNode *node_it;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    win32rtfim *rtlocald;
    rtlocald = calloc(1, sizeof(win32rtfim));
    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        if (dir_it->options & REALTIME_ACTIVE) {
            OSHash_Add_ex(syscheck.realtime->dirtb, dir_it->path, rtlocald);
        }
    }
    syscheck.realtime->evt = (HANDLE)234;
    return 0;
}

static int teardown_hash(void **state) {
    directory_t *dir_it;
    OSListNode *node_it;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        if (dir_it->options & REALTIME_ACTIVE) {
            free_win32rtfim_data(OSHash_Delete_ex(syscheck.realtime->dirtb, dir_it->path));
        }
    }
    return 0;
}
#endif

static int teardown_dbsync_msg(void **state) {
    char *ret_msg = *state;
    free(ret_msg);
    return 0;
}

static void expect_fim_startup_log(bool first_sync_completed) {
    expect_string(__wrap__mdebug1,
                  formatted_msg,
                  first_sync_completed
                      ? "FIM first synchronization already completed in a previous run. Keeping startup synchronization delay."
                      : "Initial FIM scan data is ready. Triggering first synchronization without startup delay.");
}

static void expect_fim_run_integrity_sync_body(AgentSyncProtocolHandle* handle, uint32_t sync_interval, bool persist_first_sync_marker, bool expect_recovery_pass) {
    static SyncModuleResult_t sync_result;

    expect_string(__wrap__minfo, formatted_msg, "Starting FIM synchronization.");

    expect_value(__wrap_asp_sync_module, handle, handle);
    expect_value(__wrap_asp_sync_module, mode, MODE_DELTA);

    if (persist_first_sync_marker) {
        /* #38899: the marker may only be persisted once a sync has proven it actually reached
         * the manager, so this case must mock a cycle that did -- an empty-queue "success" with
         * sent_anything left false must never be enough (that's exactly the bug being tested
         * against elsewhere; see the sent_anything doc comment in agent_sync_protocol_types.hpp). */
        sync_result = (SyncModuleResult_t){0};
        sync_result.success = true;
        sync_result.sent_anything = true;
        __wrap_asp_sync_module_use_full_result(true);
        will_return(__wrap_asp_sync_module, &sync_result);
        expect_string(__wrap__minfo, formatted_msg, "FIM synchronization finished successfully.");
    } else {
        /* The shared asp_sync_module wrapper zero-fills its result, so sent_anything is false and
         * run_check reports the empty-cycle wording. That distinction is the point of the field:
         * "successfully" would claim the manager took data it never received. */
        will_return(__wrap_asp_sync_module, true);
        expect_string(__wrap__minfo, formatted_msg, "FIM synchronization finished: nothing to send.");
    }

    if (persist_first_sync_marker) {
#ifndef TEST_WINAGENT
        will_return(__wrap_time, 123456);
#endif
        expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
        expect_any(__wrap_fim_db_update_last_sync_time_value, timestamp);
    }

    // The recovery/integrity pass is skipped when the module was stopped during the
    // synchronization (fim_sync_module_running already cleared), so tests that stop the
    // loop through the sync wrapper must not expect it.
    if (expect_recovery_pass) {
        /* #38601: the identity check runs before the per-table loop. Zero means the metadata
         * provider has published nothing, which is the "unknown id, do nothing" path -- these
         * cases are about the integrity loop, not about a re-enrollment. */
        will_return(__wrap_asp_get_agent_id, 0);

        /* The per-table pass itself is covered by test_recovery. */
        expect_function_call(__wrap_fim_recovery_run_integrity_checks);
    }

    expect_string(__wrap__mdebug1,
                  formatted_msg,
                  sync_interval == 1
                      ? "FIM synchronization finished, waiting for 1 seconds before next run."
                      : "FIM synchronization finished, waiting for 0 seconds before next run.");
}

static void expect_fim_flush_sync_body(AgentSyncProtocolHandle* handle, bool persist_first_sync_marker) {
    static SyncModuleResult_t sync_result;

    expect_string(__wrap__minfo, formatted_msg, "Starting FIM synchronization requested by agent-info.");

    expect_value(__wrap_asp_sync_module, handle, handle);
    expect_value(__wrap_asp_sync_module, mode, MODE_DELTA);

    if (persist_first_sync_marker) {
        // #38899: same reasoning as expect_fim_run_integrity_sync_body -- the marker may only be
        // persisted once a sync has proven it actually reached the manager, so this case must
        // mock a cycle that did.
        sync_result = (SyncModuleResult_t){0};
        sync_result.success = true;
        sync_result.sent_anything = true;
        __wrap_asp_sync_module_use_full_result(true);
        will_return(__wrap_asp_sync_module, &sync_result);
        expect_string(__wrap__minfo, formatted_msg, "FIM synchronization requested by agent-info finished successfully.");

#ifndef TEST_WINAGENT
        will_return(__wrap_time, 123456);
#endif
        expect_string(__wrap_fim_db_update_last_sync_time_value, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
        expect_any(__wrap_fim_db_update_last_sync_time_value, timestamp);
    } else {
        will_return(__wrap_asp_sync_module, true);

        // The shared __wrap_asp_sync_module zero-fills its result, so sent_anything is false and
        // this is the empty-cycle wording.
        expect_string(__wrap__minfo, formatted_msg, "FIM synchronization requested by agent-info finished: nothing to send.");
    }
}

// Drives asp_sync_module() through __wrap_asp_sync_module_use_full_result(true) so the failure can
// carry local_transport_unavailable and consecutive_failures, then expects the INFO/WARNING log the
// classification logic in run_check.c should produce for that failure streak.
static void expect_fim_run_integrity_sync_body_local_transport_unavailable(AgentSyncProtocolHandle* handle,
                                                                            uint32_t sync_interval,
                                                                            unsigned int consecutive_failures) {
    static SyncModuleResult_t sync_result;
    // expect_string() stores the pointer, not a copy, so this must outlive the function
    // (the comparison happens later, when __wrap__minfo/__wrap__mwarn are actually invoked).
    static char expected_msg[SYNC_FAILURE_REASON_MAX_LEN + 64];

    sync_result = (SyncModuleResult_t){0};
    sync_result.local_transport_unavailable = true;
    sync_result.consecutive_failures = consecutive_failures;
    snprintf(sync_result.failure_reason, sizeof(sync_result.failure_reason), "Local sync intake is unreachable.");

    expect_string(__wrap__minfo, formatted_msg, "Starting FIM synchronization.");

    __wrap_asp_sync_module_use_full_result(true);
    expect_value(__wrap_asp_sync_module, handle, handle);
    expect_value(__wrap_asp_sync_module, mode, MODE_DELTA);
    will_return(__wrap_asp_sync_module, &sync_result);

    if (consecutive_failures <= SYNC_MANAGER_NOT_READY_TOLERANCE) {
        snprintf(expected_msg, sizeof(expected_msg), "FIM synchronization deferred: %s Will retry next cycle.",
                 sync_result.failure_reason);
        expect_string(__wrap__minfo, formatted_msg, expected_msg);
    } else {
        snprintf(expected_msg, sizeof(expected_msg), "FIM synchronization failed %u times in a row: %s",
                 consecutive_failures, sync_result.failure_reason);
        expect_string(__wrap__mwarn, formatted_msg, expected_msg);
    }

    expect_string(__wrap__mdebug1,
                  formatted_msg,
                  sync_interval == 1
                      ? "FIM synchronization finished, waiting for 1 seconds before next run."
                      : "FIM synchronization finished, waiting for 0 seconds before next run.");
}
/* tests */

void test_fim_whodata_initialize(void **state)
{
    int ret;
#ifdef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    int i;
    char *dirs[] = {
        "%WINDIR%\\System32\\WindowsPowerShell\\v1.0",
        NULL
    };
    char expanded_dirs[1][OS_SIZE_1024];

    // Expand directories
    for(i = 0; dirs[i]; i++) {
        if(!ExpandEnvironmentStrings(dirs[i], expanded_dirs[i], OS_SIZE_1024))
            fail();

        str_lowercase(expanded_dirs[i]);
        expect_realtime_adddir_call(expanded_dirs[i], 0);
    }
    will_return(__wrap_run_whodata_scan, 0);
    will_return(wrap_CreateThread, (HANDLE)123456);
#endif

    ret = fim_whodata_initialize();

    assert_int_equal(ret, 0);
}

void test_log_realtime_status(void **state)
{
    (void) state;

    log_realtime_status(2);

    expect_string(__wrap__minfo, formatted_msg, FIM_REALTIME_STARTED);
    log_realtime_status(1);
    log_realtime_status(1);

    expect_string(__wrap__minfo, formatted_msg, FIM_REALTIME_PAUSED);
    log_realtime_status(2);
    log_realtime_status(2);

    expect_string(__wrap__minfo, formatted_msg, FIM_REALTIME_RESUMED);
    log_realtime_status(1);
}

#ifndef TEST_WINAGENT

void test_fim_run_realtime_first_error(void **state) {
    char debug_msg[OS_SIZE_128] = {0};
    syscheck.realtime->fd = 4;

    expect_function_call(__wrap_pthread_mutex_lock);
    snprintf(debug_msg, OS_SIZE_128, FIM_NUM_WATCHES, 1);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
    expect_function_call(__wrap_pthread_mutex_unlock);

    will_return(__wrap_FOREVER, 1);
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    will_return(__wrap_select, -1);
    expect_string(__wrap__merror, formatted_msg, FIM_ERROR_SELECT);

    will_return(__wrap_FOREVER, 0);

    fim_run_realtime(NULL);
}

void test_fim_run_realtime_first_timeout(void **state) {
    syscheck.realtime->fd = 4;
    char debug_msg[OS_SIZE_128] = {0};

    expect_function_call(__wrap_pthread_mutex_lock);
    snprintf(debug_msg, OS_SIZE_128, FIM_NUM_WATCHES, 1);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
    expect_function_call(__wrap_pthread_mutex_unlock);

    will_return(__wrap_FOREVER, 1);
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);


    will_return(__wrap_select, 0);

    will_return(__wrap_FOREVER, 0);

    fim_run_realtime(NULL);
}

void test_fim_run_realtime_first_sleep(void **state) {

    syscheck.realtime->fd = -1;
    char debug_msg[OS_SIZE_128] = {0};
    expect_function_call(__wrap_pthread_mutex_lock);
    snprintf(debug_msg, OS_SIZE_128, FIM_NUM_WATCHES, 1);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
    expect_function_call(__wrap_pthread_mutex_unlock);

    will_return(__wrap_FOREVER, 1);
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_value(__wrap_sleep, seconds, SYSCHECK_WAIT);

    will_return(__wrap_FOREVER, 0);

    fim_run_realtime(NULL);
}

void test_fim_run_realtime_first_process(void **state) {
    syscheck.realtime->fd = 4;
    char debug_msg[OS_SIZE_128] = {0};

    expect_function_call(__wrap_pthread_mutex_lock);
    snprintf(debug_msg, OS_SIZE_128, FIM_NUM_WATCHES, 1);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
    expect_function_call(__wrap_pthread_mutex_unlock);

    will_return(__wrap_FOREVER, 1);
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    will_return(__wrap_select, 4);
    expect_function_call(__wrap_realtime_process);
    will_return(__wrap_FOREVER, 0);

    fim_run_realtime(NULL);
}

void test_fim_run_realtime_process_after_timeout(void **state) {
    syscheck.realtime->fd = 4;
    char debug_msg[OS_SIZE_128] = {0};

    expect_function_call(__wrap_pthread_mutex_lock);
    snprintf(debug_msg, OS_SIZE_128, FIM_NUM_WATCHES, 1);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
    expect_function_call(__wrap_pthread_mutex_unlock);

    will_return(__wrap_FOREVER, 1);
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    will_return(__wrap_select, 0);

    will_return(__wrap_FOREVER, 1);
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    will_return(__wrap_select, 4);
    expect_function_call(__wrap_realtime_process);
    will_return(__wrap_FOREVER, 0);

    fim_run_realtime(NULL);
}
#else

void test_fim_run_realtime_w_first_timeout(void **state) {
    char debug_msg[OS_SIZE_128] = {0};
    directory_t *dir_it;
    OSListNode *node_it;
    int added_dirs = 0;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    // set_priority_windows_thread
    expect_string(__wrap__mdebug1, formatted_msg, "(6320): Setting process priority to: '10'");
    will_return(wrap_GetCurrentThread, (HANDLE)123456);
    expect_SetThreadPriority_call((HANDLE)123456, THREAD_PRIORITY_LOWEST, true);


    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        if (dir_it->options & REALTIME_ACTIVE) {
            expect_string(__wrap_realtime_adddir, dir, dir_it->path);
            will_return(__wrap_realtime_adddir, 0);
            added_dirs++;
        }
    }
    will_return(__wrap_FOREVER, 1);

    snprintf(debug_msg, OS_SIZE_128, FIM_NUM_WATCHES, added_dirs);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);

    expect_value(wrap_WaitForSingleObjectEx, hHandle, (DWORD)234);
    expect_value(wrap_WaitForSingleObjectEx, dwMilliseconds, SYSCHECK_WAIT * 1000);
    expect_value(wrap_WaitForSingleObjectEx, bAlertable, TRUE);
    will_return(wrap_WaitForSingleObjectEx, WAIT_FAILED);

    expect_string(__wrap__merror, formatted_msg, FIM_ERROR_REALTIME_WAITSINGLE_OBJECT);
    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        if (dir_it->options & REALTIME_ACTIVE) {
            expect_string(__wrap_realtime_adddir, dir, dir_it->path);
            will_return(__wrap_realtime_adddir, 0);
            added_dirs++;
        }
    }
    will_return(__wrap_FOREVER, 0);

    fim_run_realtime(NULL);
}

void test_fim_run_realtime_w_wait_success(void **state) {
    char debug_msg[OS_SIZE_128] = {0};
    directory_t *dir_it;
    OSListNode *node_it;
    int added_dirs = 0;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    // set_priority_windows_thread
    expect_string(__wrap__mdebug1, formatted_msg, "(6320): Setting process priority to: '10'");
    will_return(wrap_GetCurrentThread, (HANDLE)123456);
    expect_SetThreadPriority_call((HANDLE)123456, THREAD_PRIORITY_LOWEST, true);


    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        if (dir_it->options & REALTIME_ACTIVE) {
            expect_string(__wrap_realtime_adddir, dir, dir_it->path);
            will_return(__wrap_realtime_adddir, 0);
            added_dirs++;
        }
    }

    will_return(__wrap_FOREVER, 1);

    snprintf(debug_msg, OS_SIZE_128, FIM_NUM_WATCHES, added_dirs);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);

    expect_value(wrap_WaitForSingleObjectEx, hHandle, (DWORD)234);
    expect_value(wrap_WaitForSingleObjectEx, dwMilliseconds, SYSCHECK_WAIT * 1000);
    expect_value(wrap_WaitForSingleObjectEx, bAlertable, TRUE);
    will_return(wrap_WaitForSingleObjectEx, WAIT_IO_COMPLETION);

    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        if (dir_it->options & REALTIME_ACTIVE) {
            expect_string(__wrap_realtime_adddir, dir, dir_it->path);
            will_return(__wrap_realtime_adddir, 0);
            added_dirs++;
        }
    }

    will_return(__wrap_FOREVER, 0);

    fim_run_realtime(NULL);
}

void test_fim_run_realtime_w_sleep(void **state) {
    char debug_msg[OS_SIZE_128] = {0};
    directory_t *dir_it;
    OSListNode *node_it;
    int added_dirs = 0;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    // set_priority_windows_thread
    expect_string(__wrap__mdebug1, formatted_msg, "(6320): Setting process priority to: '10'");
    will_return(wrap_GetCurrentThread, (HANDLE)123456);
    expect_SetThreadPriority_call((HANDLE)123456, THREAD_PRIORITY_LOWEST, true);


    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        if (dir_it->options & REALTIME_ACTIVE) {
            expect_string(__wrap_realtime_adddir, dir, dir_it->path);
            will_return(__wrap_realtime_adddir, 0);
        }
    }
    will_return(__wrap_FOREVER, 1);

    expect_value(wrap_Sleep, dwMilliseconds, SYSCHECK_WAIT * 1000);

    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        if (dir_it->options & REALTIME_ACTIVE) {
            expect_string(__wrap_realtime_adddir, dir, dir_it->path);
            will_return(__wrap_realtime_adddir, 0);
            added_dirs++;
        }
    }

    will_return(__wrap_FOREVER, 0);

    fim_run_realtime(NULL);
}

void test_fim_whodata_initialize_fail_set_policies(void **state)
{
    int ret;
    int i;
    char *dirs[] = {
        "%WINDIR%\\System32\\WindowsPowerShell\\v1.0",
        NULL
    };
    char expanded_dirs[1][OS_SIZE_1024];

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    // Expand directories
    for(i = 0; dirs[i]; i++) {
        if(!ExpandEnvironmentStrings(dirs[i], expanded_dirs[i], OS_SIZE_1024))
            fail();

        str_lowercase(expanded_dirs[i]);
        expect_realtime_adddir_call(expanded_dirs[i], 0);
    }

    will_return(__wrap_run_whodata_scan, 1);
    expect_string(__wrap__merror, formatted_msg,
      "(6710): Failed to start the Whodata engine. Directories/files will be monitored in Realtime mode");

    will_return(__wrap_audit_restore, NULL);

    ret = fim_whodata_initialize();

    assert_int_equal(ret, -1);
}

void test_set_priority_windows_thread_highest(void **state) {
    syscheck.process_priority = -10;

    expect_string(__wrap__mdebug1, formatted_msg, "(6320): Setting process priority to: '-10'");

    will_return(wrap_GetCurrentThread, (HANDLE)123456);

    expect_SetThreadPriority_call((HANDLE)123456, THREAD_PRIORITY_HIGHEST, true);

    set_priority_windows_thread();
}

void test_set_priority_windows_thread_above_normal(void **state) {
    syscheck.process_priority = -8;

    expect_string(__wrap__mdebug1, formatted_msg, "(6320): Setting process priority to: '-8'");

    will_return(wrap_GetCurrentThread, (HANDLE)123456);
    expect_SetThreadPriority_call((HANDLE)123456, THREAD_PRIORITY_ABOVE_NORMAL, true);

    set_priority_windows_thread();
}

void test_set_priority_windows_thread_normal(void **state) {
    syscheck.process_priority = 0;

    expect_string(__wrap__mdebug1, formatted_msg, "(6320): Setting process priority to: '0'");

    will_return(wrap_GetCurrentThread, (HANDLE)123456);
    expect_SetThreadPriority_call((HANDLE)123456, THREAD_PRIORITY_NORMAL, true);

    set_priority_windows_thread();
}

void test_set_priority_windows_thread_below_normal(void **state) {
    syscheck.process_priority = 2;

    expect_string(__wrap__mdebug1, formatted_msg, "(6320): Setting process priority to: '2'");

    will_return(wrap_GetCurrentThread, (HANDLE)123456);
    expect_SetThreadPriority_call((HANDLE)123456, THREAD_PRIORITY_BELOW_NORMAL, true);

    set_priority_windows_thread();
}

void test_set_priority_windows_thread_lowest(void **state) {
    syscheck.process_priority = 7;

    expect_string(__wrap__mdebug1, formatted_msg, "(6320): Setting process priority to: '7'");

    will_return(wrap_GetCurrentThread, (HANDLE)123456);
    expect_SetThreadPriority_call((HANDLE)123456, THREAD_PRIORITY_LOWEST, true);

    set_priority_windows_thread();
}

void test_set_priority_windows_thread_idle(void **state) {
    syscheck.process_priority = 20;

    expect_string(__wrap__mdebug1, formatted_msg, "(6320): Setting process priority to: '20'");

    will_return(wrap_GetCurrentThread, (HANDLE)123456);
    expect_SetThreadPriority_call((HANDLE)123456, THREAD_PRIORITY_IDLE, true);

    set_priority_windows_thread();
}

void test_set_priority_windows_thread_error(void **state) {
    syscheck.process_priority = 10;

    expect_string(__wrap__mdebug1, formatted_msg, "(6320): Setting process priority to: '10'");

    will_return(wrap_GetCurrentThread, (HANDLE)123456);
    expect_SetThreadPriority_call((HANDLE)123456, THREAD_PRIORITY_LOWEST, false);

    will_return(wrap_GetLastError, 2345);

    expect_string(__wrap__merror, formatted_msg, "Can't set thread priority: 2345");

    set_priority_windows_thread();
}

#ifdef WIN_WHODATA
void test_set_whodata_mode_changes(void **state) {
    int i;
    char *dirs[] = {
        "%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        "%WINDIR%\\System32\\wbem",
        "%WINDIR%\\System32\\Windowspowershell\\v1.0",
        NULL
    };
    char expanded_dirs[3][OS_SIZE_1024];

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    // Mark directories to be added in realtime
    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 0))->dirs_status.status |= WD_CHECK_REALTIME;
    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 0))->dirs_status.status &= ~WD_CHECK_WHODATA;
    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 4))->dirs_status.status |= WD_CHECK_REALTIME;
    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 4))->dirs_status.status &= ~WD_CHECK_WHODATA;
    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 5))->dirs_status.status |= WD_CHECK_REALTIME;
    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 5))->dirs_status.status &= ~WD_CHECK_WHODATA;

    // Expand directories
    for(i = 0; dirs[i]; i++) {
        if(!ExpandEnvironmentStrings(dirs[i], expanded_dirs[i], OS_SIZE_1024))
            fail();

        str_lowercase(expanded_dirs[i]);
        expect_realtime_adddir_call(expanded_dirs[i], i % 2 == 0);
    }

    expect_string(__wrap__mdebug1, formatted_msg, "(6225): The 'c:\\programdata\\microsoft\\windows\\start menu\\programs\\startup' directory starts to be monitored in real-time mode.");
    expect_string(__wrap__merror, formatted_msg, "(6611): 'realtime_adddir' failed, the directory 'c:\\windows\\system32\\wbem' couldn't be added to real time mode.");
    expect_string(__wrap__mdebug1, formatted_msg, "(6225): The 'c:\\windows\\system32\\windowspowershell\\v1.0' directory starts to be monitored in real-time mode.");

    set_whodata_mode_changes();
}

void test_fim_whodata_initialize_eventchannel(void **state) {
    int ret;
    int i;
    char *dirs[] = {
        "%WINDIR%\\System32\\WindowsPowerShell\\v1.0",
        NULL
    };
    char expanded_dirs[1][OS_SIZE_1024];

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    // Expand directories
    for(i = 0; dirs[i]; i++) {
        if(!ExpandEnvironmentStrings(dirs[i], expanded_dirs[i], OS_SIZE_1024))
            fail();

        str_lowercase(expanded_dirs[i]);
        expect_realtime_adddir_call(expanded_dirs[i], 0);
    }

    will_return(__wrap_run_whodata_scan, 0);

    will_return(wrap_CreateThread, (HANDLE)123456);

    ret = fim_whodata_initialize();

    assert_int_equal(ret, 0);
}
#endif  // WIN_WHODATA
#endif

#ifndef TEST_WINAGENT
void test_fim_link_update(void **state) {
    char *new_path = "/new_path";
    char pattern[PATH_MAX] = {0};

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    directory_t *affected_config = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1);

    expect_string(__wrap_remove_audit_rule_syscheck, path, affected_config->symbolic_links);

    snprintf(pattern, PATH_MAX, "%s%c%%", affected_config->symbolic_links, PATH_SEP);
    expect_fim_db_file_pattern_search(pattern, 0);

    expect_fim_checker_call(new_path, affected_config);
    expect_realtime_adddir_call(new_path, 0);
    expect_string(__wrap_remove_audit_rule_syscheck, path, affected_config->path);

    fim_link_update(new_path, affected_config);

    assert_string_equal(affected_config->path, "/link");
    assert_string_equal(affected_config->symbolic_links, new_path);
}

void test_fim_link_update_already_added(void **state) {
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    char *link_path = "/home";
    char error_msg[OS_SIZE_128];
    directory_t *affected_config = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1);

    free(affected_config->symbolic_links);
    affected_config->symbolic_links = strdup("/home");

    snprintf(error_msg, OS_SIZE_128, FIM_LINK_ALREADY_ADDED, link_path);

    expect_string(__wrap__mdebug2, formatted_msg, error_msg);

    fim_link_update(link_path, affected_config);

    assert_string_equal(affected_config->path, "/link");
    assert_null(affected_config->symbolic_links);
}

void test_fim_link_check_delete(void **state) {
    char *link_path = "/link";
    char *pointed_folder = "/folder";
    char pattern[PATH_MAX] = {0};

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    directory_t *affected_config = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1);

    expect_string(__wrap_lstat, filename, affected_config->symbolic_links);
    will_return(__wrap_lstat, 0);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_remove_audit_rule_syscheck, path, affected_config->symbolic_links);

    snprintf(pattern, PATH_MAX, "%s%c%%", affected_config->symbolic_links, PATH_SEP);
    expect_fim_db_file_pattern_search(pattern, 0);

    expect_fim_configuration_directory_call("data", NULL);
    fim_link_check_delete(affected_config);

    assert_string_equal(affected_config->path, link_path);
    assert_null(affected_config->symbolic_links);
}

void test_fim_link_check_delete_lstat_error(void **state) {
    char *link_path = "/link";
    char *pointed_folder = "/folder";
    char error_msg[OS_SIZE_128];

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    directory_t *affected_config = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1);

    expect_string(__wrap_lstat, filename, pointed_folder);
    will_return(__wrap_lstat, 0);
    will_return(__wrap_lstat, -1);
    errno = 0;

    snprintf(error_msg, OS_SIZE_128, FIM_STAT_FAILED, pointed_folder, 0, "Success");

    expect_string(__wrap__mdebug1, formatted_msg, error_msg);

    fim_link_check_delete(affected_config);

    assert_string_equal(affected_config->path, link_path);
    assert_string_equal(affected_config->symbolic_links, pointed_folder);
}

void test_fim_link_check_delete_noentry_error(void **state) {
    char *link_path = "/link";
    char *pointed_folder = "/folder";

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    directory_t *affected_config = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1);

    expect_string(__wrap_lstat, filename, pointed_folder);
    will_return(__wrap_lstat, 0);
    will_return(__wrap_lstat, -1);
    expect_string(__wrap_remove_audit_rule_syscheck, path, affected_config->symbolic_links);

    errno = ENOENT;

    fim_link_check_delete(affected_config);

    errno = 0;

    assert_string_equal(affected_config->path, link_path);
    assert_null(affected_config->symbolic_links);
}

void test_fim_delete_realtime_watches(void **state) {
    unsigned int pos;
    char *link_path = "/link";
    char *pointed_folder = "/folder";

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_fim_configuration_directory_call("data", ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1)));

    will_return(__wrap_inotify_rm_watch, 1);

    fim_realtime_delete_watches(((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1)));

    assert_null(OSHash_Begin(syscheck.realtime->dirtb, &pos));
}

void test_fim_link_delete_range(void **state) {
    fim_tmp_file *tmp_file = *state;
    char pattern[PATH_MAX] = {0};

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    snprintf(pattern, PATH_MAX, "%s%c%%", "/folder", PATH_SEP);
    expect_fim_db_file_pattern_search(pattern, 0);

    fim_link_delete_range(((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1)));
}

void test_fim_link_silent_scan(void **state) {
    char *link_path = "/link";

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    directory_t *affected_config = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3);

    expect_realtime_adddir_call(link_path, 0);
    expect_fim_checker_call(link_path, affected_config);

    fim_link_silent_scan(link_path, affected_config);
}

void test_fim_link_reload_broken_link_already_monitored(void **state) {
    char *link_path = "/link";
    char *pointed_folder = "/folder";
    char error_msg[OS_SIZE_128];

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    directory_t *affected_config = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1);

    snprintf(error_msg, OS_SIZE_128, FIM_LINK_ALREADY_ADDED, link_path);

    expect_string(__wrap__mdebug2, formatted_msg, error_msg);

    fim_link_reload_broken_link(link_path, affected_config);

    assert_string_equal(affected_config->path, link_path);
    assert_string_equal(affected_config->symbolic_links, pointed_folder);
}

void test_fim_link_reload_broken_link_reload_broken(void **state) {
    char *link_path = "/link";
    char *pointed_folder = "/new_path";

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    directory_t *affected_config = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1);

    expect_fim_checker_call(pointed_folder, affected_config);

    expect_string(__wrap_realtime_adddir, dir, pointed_folder);
    will_return(__wrap_realtime_adddir, 0);

    expect_string(__wrap_remove_audit_rule_syscheck, path, link_path);

    fim_link_reload_broken_link(pointed_folder, affected_config);

    assert_string_equal(affected_config->path, link_path);
    assert_string_equal(affected_config->symbolic_links, pointed_folder);
}
#endif

void test_check_max_fps_no_sleep(void **state) {
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    will_return(__wrap_gettime, last_time + 1);

    check_max_fps();
}

void test_check_max_fps_sleep(void **state) {
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    last_time = 10;
    files_read = syscheck.max_files_per_second;

    will_return(__wrap_gettime, last_time);
    expect_string(__wrap__mdebug2, formatted_msg, FIM_REACHED_MAX_FPS);
    check_max_fps();
}

void test_fim_run_integrity_skips_initial_wait_for_pending_first_sync(void **state) {
    AgentSyncProtocolHandle* original_handle = syscheck.sync_handle;
    uint32_t original_sync_interval = syscheck.sync_interval;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;

    (void)state;

    syscheck.sync_handle = handle;
    syscheck.sync_interval = 1;
    fim_sync_module_running = 1;
    stop_fim_integrity_on_sync = true;
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
#ifdef TEST_WINAGENT
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
#endif

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 0);
    expect_fim_startup_log(false);
    // The sync wrapper stops the module, so the recovery pass is skipped.
    expect_fim_run_integrity_sync_body(handle, syscheck.sync_interval, true, false);

    call_real_fim_run_integrity();

    stop_fim_integrity_on_sync = false;
    syscheck.sync_handle = original_handle;
    syscheck.sync_interval = original_sync_interval;
}

void test_fim_run_integrity_keeps_initial_wait_after_first_sync(void **state) {
    AgentSyncProtocolHandle* original_handle = syscheck.sync_handle;
    uint32_t original_sync_interval = syscheck.sync_interval;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;

    (void)state;

    syscheck.sync_handle = handle;
    syscheck.sync_interval = 1;
    fim_sync_module_running = 1;
    stop_fim_integrity_on_sync = true;
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
#ifdef TEST_WINAGENT
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
#endif

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 123456);
    expect_fim_startup_log(true);

#ifdef TEST_WINAGENT
    expect_value(wrap_Sleep, dwMilliseconds, 1000);
#else
    expect_value(__wrap_sleep, seconds, 1);
#endif

    // The sync wrapper stops the module, so the recovery pass is skipped.
    expect_fim_run_integrity_sync_body(handle, syscheck.sync_interval, false, false);

    call_real_fim_run_integrity();

    stop_fim_integrity_on_sync = false;
    syscheck.sync_handle = original_handle;
    syscheck.sync_interval = original_sync_interval;
}

void test_fim_run_integrity_pause_still_waits_after_skip_is_consumed(void **state) {
    AgentSyncProtocolHandle* original_handle = syscheck.sync_handle;
    uint32_t original_sync_interval = syscheck.sync_interval;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;

    (void)state;

    syscheck.sync_handle = handle;
    syscheck.sync_interval = 1;
    fim_sync_module_running = 1;
    stop_fim_integrity_on_sleep = true;
    request_pause_after_sync = true;
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
#ifdef TEST_WINAGENT
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
#endif

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 0);
    expect_fim_startup_log(false);
    // The module keeps running after the sync (it stops on the sleep), so the
    // recovery pass still runs.
    expect_fim_run_integrity_sync_body(handle, syscheck.sync_interval, true, true);
#ifdef TEST_WINAGENT
    expect_value(wrap_Sleep, dwMilliseconds, 1000);
#else
    expect_value(__wrap_sleep, seconds, 1);
#endif

    call_real_fim_run_integrity();

    stop_fim_integrity_on_sleep = false;
    request_pause_after_sync = false;
    syscheck.sync_handle = original_handle;
    syscheck.sync_interval = original_sync_interval;
    syscheck.fim_pause_requested.data = 0;
}

/* A recovery queued in the integrity pass is sent after the scan and realtime mutexes are released,
 * in one regular cycle, and a cycle that stops at its block limit says entries are still queued. */
void test_fim_run_integrity_sends_recovered_tables_after_unlock(void **state) {
    AgentSyncProtocolHandle* original_handle = syscheck.sync_handle;
    uint32_t original_sync_interval = syscheck.sync_interval;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;
    static SyncModuleResult_t regular_result;
    static SyncModuleResult_t recovery_result;

    (void)state;

    syscheck.sync_handle = handle;
    syscheck.sync_interval = 1;
    syscheck.fim_pause_requested.data = 0;
    fim_flush_in_progress.data = 0;
    fim_sync_module_running = 1;
    /* fim_sync_lock_scan_mutex() takes these with the real pthread_mutex_trylock(), while the
     * unlocks go through the ignored wrapper, so an earlier case that ran the recovery pass leaves
     * them held. Start from released mutexes so this case reaches the pass. */
    pthread_mutex_init(&syscheck.fim_scan_mutex, NULL);
    pthread_mutex_init(&syscheck.fim_realtime_mutex, NULL);
#ifdef TEST_WINAGENT
    pthread_mutex_init(&syscheck.fim_registry_scan_mutex, NULL);
#endif
    stop_fim_integrity_on_sleep = true;
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
#ifdef TEST_WINAGENT
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
#endif

    // No first sync yet, so the cycle runs without the initial wait; the regular sync sends
    // nothing, so no marker is written. The loop stops on the wait that follows the cycle.
    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 0);
    expect_fim_startup_log(false);
#ifdef TEST_WINAGENT
    expect_value(wrap_Sleep, dwMilliseconds, 1000);
#else
    expect_value(__wrap_sleep, seconds, 1);
#endif

    __wrap_asp_sync_module_use_full_result(true);

    // The regular sync of the cycle: nothing queued.
    regular_result = (SyncModuleResult_t){0};
    regular_result.success = true;
    expect_string(__wrap__minfo, formatted_msg, "Starting FIM synchronization.");
    expect_value(__wrap_asp_sync_module, handle, handle);
    expect_value(__wrap_asp_sync_module, mode, MODE_DELTA);
    will_return(__wrap_asp_sync_module, &regular_result);
    expect_string(__wrap__minfo, formatted_msg, "FIM synchronization finished: nothing to send.");

    // Identity unchanged; the integrity pass queues a recovery of the file table.
    will_return(__wrap_asp_get_agent_id, 0);
    expect_function_call(__wrap_fim_recovery_run_integrity_checks);
    __wrap_fim_recovery_run_integrity_checks_recover_first_table(true);

    // After the unlock: one regular cycle, stopped at its block limit.
    recovery_result = (SyncModuleResult_t){0};
    recovery_result.success = true;
    recovery_result.sent_anything = true;
    recovery_result.reached_block_limit = true;
    expect_string(__wrap__mdebug1, formatted_msg, "Starting recovery synchronization...");
    expect_value(__wrap_asp_sync_module, handle, handle);
    expect_value(__wrap_asp_sync_module, mode, MODE_DELTA);
    will_return(__wrap_asp_sync_module, &recovery_result);
    expect_string(__wrap__minfo, formatted_msg,
                  "Recovery of index '" FIM_FILES_SYNC_INDEX "' completed; some entries are still queued and will be "
                  "sent in the next synchronization.");

    expect_string(__wrap__mdebug1, formatted_msg, "FIM synchronization finished, waiting for 1 seconds before next run.");

    // fim_scan_mutex is the last of the pass's mutexes to be released, so a send that runs after
    // its unlock runs after all of them.
    mutex_unlock_watched_ptr = &syscheck.fim_scan_mutex;
    mutex_unlock_call_count = 0;
    recorded_syncs = 0;

    call_real_fim_run_integrity();

    // The regular sync runs before the pass takes the mutexes, and the recovery send after it
    // releases them.
    assert_int_equal(recorded_syncs, 2);
    assert_int_equal(unlocks_at_sync[0], 0);
    assert_int_equal(unlocks_at_sync[1], 1);

    mutex_unlock_watched_ptr = NULL;
    __wrap_fim_recovery_run_integrity_checks_recover_first_table(false);
    stop_fim_integrity_on_sleep = false;
    syscheck.sync_handle = original_handle;
    syscheck.sync_interval = original_sync_interval;
    syscheck.fim_pause_requested.data = 0;
}

void test_fim_run_integrity_pause_and_flush_syncs_without_wait_and_marks_completion(void **state) {
    AgentSyncProtocolHandle* original_handle = syscheck.sync_handle;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;

    (void)state;

    syscheck.sync_handle = handle;
    fim_sync_module_running = 1;
    stop_fim_integrity_on_sync = true;
    syscheck.fim_pause_requested.data = 1;
    fim_flush_in_progress.data = 1;
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 0);
    expect_fim_startup_log(false);
    expect_fim_flush_sync_body(handle, true);

    call_real_fim_run_integrity();

    assert_int_equal(fim_flush_in_progress.data, 0);
    assert_int_equal(fim_flush_result.data, 0);
    stop_fim_integrity_on_sync = false;
    syscheck.sync_handle = original_handle;
    syscheck.fim_pause_requested.data = 0;
    fim_flush_in_progress.data = 0;
    fim_flush_result.data = 0;
}

void test_fim_run_integrity_local_transport_unavailable_without_streak_is_not_reported_as_hard_failure(void **state) {
    AgentSyncProtocolHandle* original_handle = syscheck.sync_handle;
    uint32_t original_sync_interval = syscheck.sync_interval;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;

    (void)state;

    syscheck.sync_handle = handle;
    syscheck.sync_interval = 1;
    fim_sync_module_running = 1;
    stop_fim_integrity_on_sync = true;
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
#ifdef TEST_WINAGENT
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
#endif

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 0);
    expect_fim_startup_log(false);
    // Reproduces the pre-fix bug: a lone local-transport-unavailable failure must stay at INFO,
    // not escalate to WARNING immediately.
    expect_fim_run_integrity_sync_body_local_transport_unavailable(handle, syscheck.sync_interval, 1);

    call_real_fim_run_integrity();

    stop_fim_integrity_on_sync = false;
    syscheck.sync_handle = original_handle;
    syscheck.sync_interval = original_sync_interval;
}

void test_fim_run_integrity_local_transport_unavailable_within_tolerance_stays_deferred(void **state) {
    AgentSyncProtocolHandle* original_handle = syscheck.sync_handle;
    uint32_t original_sync_interval = syscheck.sync_interval;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;

    (void)state;

    syscheck.sync_handle = handle;
    syscheck.sync_interval = 1;
    fim_sync_module_running = 1;
    stop_fim_integrity_on_sync = true;
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
#ifdef TEST_WINAGENT
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
#endif

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 0);
    expect_fim_startup_log(false);
    // SYNC_MANAGER_NOT_READY_TOLERANCE is 3: right at the limit, still deferred at INFO.
    expect_fim_run_integrity_sync_body_local_transport_unavailable(handle, syscheck.sync_interval,
                                                                    SYNC_MANAGER_NOT_READY_TOLERANCE);

    call_real_fim_run_integrity();

    stop_fim_integrity_on_sync = false;
    syscheck.sync_handle = original_handle;
    syscheck.sync_interval = original_sync_interval;
}

void test_fim_run_integrity_local_transport_unavailable_past_tolerance_escalates_to_warning(void **state) {
    AgentSyncProtocolHandle* original_handle = syscheck.sync_handle;
    uint32_t original_sync_interval = syscheck.sync_interval;
    AgentSyncProtocolHandle* handle = (AgentSyncProtocolHandle*)0x1234;

    (void)state;

    syscheck.sync_handle = handle;
    syscheck.sync_interval = 1;
    fim_sync_module_running = 1;
    stop_fim_integrity_on_sync = true;
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
#ifdef TEST_WINAGENT
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
#endif

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 0);
    expect_fim_startup_log(false);
    // One past the tolerance: the streak is no longer a restart hiccup, so it must escalate.
    expect_fim_run_integrity_sync_body_local_transport_unavailable(handle, syscheck.sync_interval,
                                                                    SYNC_MANAGER_NOT_READY_TOLERANCE + 1);

    call_real_fim_run_integrity();

    stop_fim_integrity_on_sync = false;
    syscheck.sync_handle = original_handle;
    syscheck.sync_interval = original_sync_interval;
}

/* ---------------------------------- DataClean Tests ---------------------------------- */

void test_fim_has_configured_directories_null_list(void **state) {
    OSList *original = syscheck.directories;
    syscheck.directories = NULL;

    bool result = fim_has_configured_directories();

    assert_false(result);

    syscheck.directories = original;
}

void test_fim_has_configured_directories_with_directories(void **state) {
#ifdef TEST_WINAGENT
    // On WINAGENT, pthread_rwlock functions are wrapped - need to set expectations
    // OSList_foreach uses OSList_GetFirstNode (wrlock) and OSList_GetNext (rdlock)
    // Note: pthread_mutex is NOT wrapped in test_run_check linker flags
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
#endif

    bool result = fim_has_configured_directories();

    assert_true(result);
}

void test_fim_has_configured_paths_with_directories(void **state) {
#ifdef TEST_WINAGENT
    // On WINAGENT, pthread_rwlock functions are wrapped - need to set expectations
    // OSList_foreach uses OSList_GetFirstNode (wrlock) and OSList_GetNext (rdlock)
    // Note: pthread_mutex is NOT wrapped in test_run_check linker flags
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
#endif

    bool result = fim_has_configured_paths();

    assert_true(result);
}

#ifdef TEST_WINAGENT
void test_fim_has_configured_registries_only_wildcards(void **state) {
    registry_t *original_registry = syscheck.registry;
    registry_t *original_wildcards = syscheck.registry_wildcards;
    registry_t empty_registry[] = { { .entry = NULL } };
    registry_t wildcards[] = { { .entry = "HKEY_LOCAL_MACHINE\\Software\\test-w?ld\\*" }, { .entry = NULL } };

    // A pattern that matches no key yet still counts: the scans expand it
    syscheck.registry = empty_registry;
    syscheck.registry_wildcards = wildcards;

    assert_true(fim_has_configured_registries());

    syscheck.registry = original_registry;
    syscheck.registry_wildcards = original_wildcards;
}

void test_fim_has_configured_registries_none(void **state) {
    registry_t *original_registry = syscheck.registry;
    registry_t *original_wildcards = syscheck.registry_wildcards;
    registry_t empty_registry[] = { { .entry = NULL } };

    syscheck.registry = empty_registry;
    syscheck.registry_wildcards = NULL;

    assert_false(fim_has_configured_registries());

    syscheck.registry = NULL;

    assert_false(fim_has_configured_registries());

    syscheck.registry = original_registry;
    syscheck.registry_wildcards = original_wildcards;
}
#endif

// When the persisted marker indicates the first sync already completed in a previous run,
// start_daemon must prime fim_first_sync_completed to 1 before fim_scan() so agent-info does
// not defer coordination during the startup baseline-scan window.
void test_prime_fim_first_sync_from_marker_sets_flag_when_present(void **state) {
    (void)state;

    syscheck.fim_first_sync_completed = (atomic_int_t)ATOMIC_INT_INITIALIZER(0);

    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 123456);

    prime_fim_first_sync_from_marker();

    assert_int_equal(syscheck.fim_first_sync_completed.data, 1);
}

// On a genuine first-ever run there is no marker, so the flag stays 0 and coordination is
// correctly deferred until the first sync actually completes.
void test_prime_fim_first_sync_from_marker_keeps_flag_clear_when_absent(void **state) {
    (void)state;

    syscheck.fim_first_sync_completed = (atomic_int_t)ATOMIC_INT_INITIALIZER(0);

    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);

    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SYNC_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 0);

    prime_fim_first_sync_from_marker();

    assert_int_equal(syscheck.fim_first_sync_completed.data, 0);
}

void test_prime_fim_first_scan_from_marker_enables_restart_notifications(void **state) {
    (void)state;
    const int original_notify_scan = notify_scan;
    notify_scan = 0;
    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SCAN_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 123456);
    assert_true(prime_fim_first_scan_from_marker());
    assert_int_equal(notify_scan, 1);
    notify_scan = original_notify_scan;
}

void test_prime_fim_first_scan_from_marker_keeps_fresh_baseline_quiet(void **state) {
    (void)state;
    const int original_notify_scan = notify_scan;
    notify_scan = 0;
    expect_string(__wrap_fim_db_get_last_sync_time, table_name, TEST_FIM_FIRST_SCAN_COMPLETED_METADATA_KEY);
    will_return(__wrap_fim_db_get_last_sync_time, 0);
    assert_false(prime_fim_first_scan_from_marker());
    assert_int_equal(notify_scan, 0);
    notify_scan = original_notify_scan;
}

void test_persist_fim_first_scan_marker_uses_scan_end_time(void **state) {
    (void)state;
    expect_string(__wrap_fim_db_update_last_sync_time_value, table_name,
                  TEST_FIM_FIRST_SCAN_COMPLETED_METADATA_KEY);
    expect_value(__wrap_fim_db_update_last_sync_time_value, timestamp, 123456);
    persist_fim_first_scan_marker(123456);
}

void test_fim_has_data_in_database_no_entries(void **state) {
    will_return(__wrap_fim_db_get_count_file_entry, 0);
#ifdef WIN32
    will_return(__wrap_fim_db_get_count_registry_key, 0);
    will_return(__wrap_fim_db_get_count_registry_data, 0);
#endif

    bool result = fim_has_data_in_database();

    assert_false(result);
}

void test_fim_has_data_in_database_with_file_entries(void **state) {
    will_return(__wrap_fim_db_get_count_file_entry, 10);

    bool result = fim_has_data_in_database();

    assert_true(result);
}

void test_handle_all_paths_removed_no_data_in_db(void **state) {
    will_return(__wrap_fim_db_get_count_file_entry, 0);
#ifdef WIN32
    will_return(__wrap_fim_db_get_count_registry_key, 0);
    will_return(__wrap_fim_db_get_count_registry_data, 0);
#endif

    expect_string(__wrap__mdebug1, formatted_msg, "No monitored paths configured and no data in database. Nothing to clean.");

    bool result = handle_all_paths_removed();

    assert_true(result);
}

void test_handle_all_paths_removed_no_sync_handle(void **state) {
    AgentSyncProtocolHandle *original_handle = syscheck.sync_handle;
    syscheck.sync_handle = NULL;

    // First call checks if DB has data
    will_return(__wrap_fim_db_get_count_file_entry, 10);

    expect_string(__wrap__mdebug1, formatted_msg, "All monitored paths removed from configuration but database has data. Initiating DataClean process.");
    expect_string(__wrap__minfo, formatted_msg, "Sync protocol not initialized, cannot send DataClean notification.");

    bool result = handle_all_paths_removed();

    assert_false(result);

    syscheck.sync_handle = original_handle;
}

/* ---------------------------------- End DataClean Tests ---------------------------------- */

void test_persist_syscheck_msg_destroyed_sync_handle(void **state) {
    (void) state;
    AgentSyncProtocolHandle *original_handle = syscheck.sync_handle;
    unsigned int original_enable_synchronization = syscheck.enable_synchronization;

    // The shutdown teardown destroyed the handle: the event must be dropped without
    // touching the sync protocol (asp_persist_diff is not called).
    syscheck.enable_synchronization = 1;
    syscheck.sync_handle = NULL;

    cJSON *msg = cJSON_CreateObject();
    cJSON_AddStringToObject(msg, "test", "data");

    expect_string(__wrap__mdebug2, formatted_msg, "(6339): Persisting FIM event: {\"test\":\"data\"}");

    // The fim_sync_handle_rwlock guard is taken around the handle check even when the
    // handle is NULL. Only the winagent build wraps these locks.
#ifdef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
#endif

    persist_syscheck_msg("test-id", OPERATION_CREATE, "wazuh-states-fim-files", msg, 1);

    cJSON_Delete(msg);
    syscheck.sync_handle = original_handle;
    syscheck.enable_synchronization = original_enable_synchronization;
}

#ifndef TEST_WINAGENT
/* notify_rk: a queue lost because the agent is stopping is not a fatal error (1211) */

static int setup_notify_rk(void **state) {
    (void) state;
    rootcheck.notify = QUEUE;
    rootcheck.queue = 3;
    return 0;
}

static int teardown_notify_rk(void **state) {
    (void) state;
    is_fim_shutdown = false;
    return 0;
}

void test_notify_rk_reconnect_aborted_on_shutdown(void **state) {
    (void) state;
    is_fim_shutdown = true;

    expect_SendMSG_call("rootkit found", ROOTCHECK, ROOTCHECK_MQ, -1);
    expect_string(__wrap__mtdebug1, tag, "wazuh-rootcheck");
    expect_string(__wrap__mtdebug1, formatted_msg, QUEUE_SEND);
    expect_StartMQPredicated_call(DEFAULTQUEUE, WRITE, fim_shutdown_process_on, -1);
    expect_string(__wrap__mtdebug1, tag, "wazuh-rootcheck");
    expect_string(__wrap__mtdebug1, formatted_msg, "Rootcheck queue unavailable during shutdown. Skipping notification.");

    assert_int_equal(notify_rk(ALERT_ROOTKIT_FOUND, "rootkit found"), 0);
}

void test_notify_rk_resend_fails_on_shutdown(void **state) {
    (void) state;
    is_fim_shutdown = true;

    expect_SendMSG_call("rootkit found", ROOTCHECK, ROOTCHECK_MQ, -1);
    expect_string(__wrap__mtdebug1, tag, "wazuh-rootcheck");
    expect_string(__wrap__mtdebug1, formatted_msg, QUEUE_SEND);
    expect_StartMQPredicated_call(DEFAULTQUEUE, WRITE, fim_shutdown_process_on, 4);
    expect_SendMSG_call("rootkit found", ROOTCHECK, ROOTCHECK_MQ, -1);
    expect_string(__wrap__mtdebug1, tag, "wazuh-rootcheck");
    expect_string(__wrap__mtdebug1, formatted_msg, "Rootcheck queue unavailable during shutdown. Skipping notification.");

    assert_int_equal(notify_rk(ALERT_ROOTKIT_FOUND, "rootkit found"), 0);
    /* The failed send closed the descriptor: it must not be reused */
    assert_int_equal(rootcheck.queue, -1);
}
#endif

int main(void) {
#ifndef WIN_WHODATA
    const struct CMUnitTest tests[] = {
#ifdef TEST_WINAGENT
        cmocka_unit_test(test_set_priority_windows_thread_highest),
        cmocka_unit_test(test_set_priority_windows_thread_above_normal),
        cmocka_unit_test(test_set_priority_windows_thread_normal),
        cmocka_unit_test(test_set_priority_windows_thread_below_normal),
        cmocka_unit_test(test_set_priority_windows_thread_lowest),
        cmocka_unit_test(test_set_priority_windows_thread_idle),
        cmocka_unit_test(test_set_priority_windows_thread_error),
#endif

        cmocka_unit_test(test_log_realtime_status),
        cmocka_unit_test_setup_teardown(test_check_max_fps_no_sleep, setup_max_fps, teardown_max_fps),
        cmocka_unit_test_setup_teardown(test_check_max_fps_sleep, setup_max_fps, teardown_max_fps),
        cmocka_unit_test_teardown(test_fim_run_integrity_skips_initial_wait_for_pending_first_sync,
                                   teardown_asp_sync_module_full_result),
        cmocka_unit_test(test_fim_run_integrity_keeps_initial_wait_after_first_sync),
        cmocka_unit_test_teardown(test_fim_run_integrity_pause_still_waits_after_skip_is_consumed,
                                   teardown_asp_sync_module_full_result),
        cmocka_unit_test_teardown(test_fim_run_integrity_sends_recovered_tables_after_unlock,
                                   teardown_asp_sync_module_full_result),
        cmocka_unit_test_teardown(test_fim_run_integrity_pause_and_flush_syncs_without_wait_and_marks_completion,
                                   teardown_asp_sync_module_full_result),
        cmocka_unit_test_setup_teardown(test_fim_run_integrity_local_transport_unavailable_without_streak_is_not_reported_as_hard_failure,
                                        NULL, teardown_asp_sync_module_full_result),
        cmocka_unit_test_setup_teardown(test_fim_run_integrity_local_transport_unavailable_within_tolerance_stays_deferred,
                                        NULL, teardown_asp_sync_module_full_result),
        cmocka_unit_test_setup_teardown(test_fim_run_integrity_local_transport_unavailable_past_tolerance_escalates_to_warning,
                                        NULL, teardown_asp_sync_module_full_result),
        /* DataClean tests */
        cmocka_unit_test(test_fim_has_configured_directories_null_list),
        cmocka_unit_test(test_fim_has_configured_directories_with_directories),
        cmocka_unit_test(test_fim_has_configured_paths_with_directories),
#ifdef TEST_WINAGENT
        cmocka_unit_test(test_fim_has_configured_registries_only_wildcards),
        cmocka_unit_test(test_fim_has_configured_registries_none),
#endif
        cmocka_unit_test(test_prime_fim_first_sync_from_marker_sets_flag_when_present),
        cmocka_unit_test(test_prime_fim_first_sync_from_marker_keeps_flag_clear_when_absent),
        cmocka_unit_test(test_prime_fim_first_scan_from_marker_enables_restart_notifications),
        cmocka_unit_test(test_prime_fim_first_scan_from_marker_keeps_fresh_baseline_quiet),
        cmocka_unit_test(test_persist_fim_first_scan_marker_uses_scan_end_time),
        cmocka_unit_test(test_fim_has_data_in_database_no_entries),
        cmocka_unit_test(test_fim_has_data_in_database_with_file_entries),
        cmocka_unit_test(test_handle_all_paths_removed_no_data_in_db),
        cmocka_unit_test(test_handle_all_paths_removed_no_sync_handle),
        cmocka_unit_test(test_persist_syscheck_msg_destroyed_sync_handle),
#ifndef TEST_WINAGENT
        cmocka_unit_test(test_fim_run_realtime_first_error),
        cmocka_unit_test(test_fim_run_realtime_first_timeout),
        cmocka_unit_test(test_fim_run_realtime_first_sleep),
        cmocka_unit_test(test_fim_run_realtime_first_process),
        cmocka_unit_test(test_fim_run_realtime_process_after_timeout),
        cmocka_unit_test_setup_teardown(test_fim_link_update, setup_symbolic_links, teardown_symbolic_links),
        cmocka_unit_test_setup_teardown(test_fim_link_update_already_added, setup_symbolic_links, teardown_symbolic_links),
        cmocka_unit_test_setup_teardown(test_fim_link_check_delete, setup_symbolic_links, teardown_symbolic_links),
        cmocka_unit_test_setup_teardown(test_fim_link_check_delete_lstat_error, setup_symbolic_links, teardown_symbolic_links),
        cmocka_unit_test_setup_teardown(test_fim_link_check_delete_noentry_error, setup_symbolic_links, teardown_symbolic_links),
        cmocka_unit_test_setup_teardown(test_fim_delete_realtime_watches, setup_symbolic_links, teardown_symbolic_links),
        cmocka_unit_test_setup_teardown(test_fim_link_delete_range, setup_tmp_file, teardown_tmp_file),
        cmocka_unit_test_setup_teardown(test_fim_link_silent_scan, setup_symbolic_links, teardown_symbolic_links),
        cmocka_unit_test_setup_teardown(test_fim_link_reload_broken_link_already_monitored, setup_symbolic_links, teardown_symbolic_links),
        cmocka_unit_test_setup_teardown(test_fim_link_reload_broken_link_reload_broken, setup_symbolic_links, teardown_symbolic_links),
        cmocka_unit_test_setup_teardown(test_notify_rk_reconnect_aborted_on_shutdown, setup_notify_rk, teardown_notify_rk),
        cmocka_unit_test_setup_teardown(test_notify_rk_resend_fails_on_shutdown, setup_notify_rk, teardown_notify_rk),
#else
        cmocka_unit_test_setup_teardown(test_fim_run_realtime_w_first_timeout, setup_hash, teardown_hash),
        cmocka_unit_test_setup_teardown(test_fim_run_realtime_w_wait_success, setup_hash, teardown_hash),
        cmocka_unit_test(test_fim_run_realtime_w_sleep),
#endif
    };

    return cmocka_run_group_tests(tests, setup_group, teardown_group);
#else  // WIN_WHODATA
    const struct CMUnitTest eventchannel_tests[] = {
        cmocka_unit_test(test_fim_whodata_initialize),
        cmocka_unit_test(test_set_whodata_mode_changes),
        cmocka_unit_test(test_fim_whodata_initialize_eventchannel),
        cmocka_unit_test(test_fim_whodata_initialize_fail_set_policies),
    };
    return cmocka_run_group_tests(eventchannel_tests, setup_group, teardown_group);
#endif
}
