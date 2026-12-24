/*
 * Copyright (C) 2015, Wazuh Inc.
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

#include "wrappers/common.h"
#include "../../../syscheckd/include/syscheck.h"
#include "../../../syscheckd/src/whodata/syscheck_audit.h"

#include "wrappers/externals/procpc/readproc_wrappers.h"
#include "wrappers/libc/stdio_wrappers.h"
#include "wrappers/libc/stdlib_wrappers.h"
#include "wrappers/posix/unistd_wrappers.h"
#include "wrappers/wazuh/shared/debug_op_wrappers.h"
#include "wrappers/wazuh/shared/file_op_wrappers.h"
#include "wrappers/wazuh/shared/mq_op_wrappers.h"
#include "wrappers/wazuh/os_net/os_net_wrappers.h"
#include "wrappers/wazuh/os_crypto/sha1_op_wrappers.h"
#include "wrappers/wazuh/syscheckd/audit_parse_wrappers.h"
#include "wrappers/wazuh/syscheckd/audit_rule_handling_wrappers.h"

#include "../../../external/procps/readproc.h"

extern atomic_int_t audit_health_check_creation;
extern atomic_int_t hc_thread_active;
extern atomic_int_t audit_thread_active;
extern atomic_int_t audit_parse_thread_active;
extern w_queue_t * audit_queue;

#define AUDIT_RULES_FILE            "etc/audit_rules_wazuh.rules"
#define AUDIT_RULES_LINK            "/etc/audit/rules.d/audit_rules_wazuh.rules"

int hc_success = 0;

int __wrap_recv(int __fd, void *__buf, size_t __n, int __flags) {
    int ret;
    int n;
    check_expected(__fd);
    n = mock();
    if(n < __n)
        ret = n;
    else
        ret = __n;
    if(ret > 0)
        memcpy(__buf, mock_type(void*), ret);

    return ret;
}

int __wrap_close(int fd) {
    check_expected(fd);
    return 0;
}

FILE * tmpfile_with_content(const char *payload) {
    FILE *fp = tmpfile();
    assert_non_null(fp);
    assert_int_equal(__real_fwrite(payload, 1, strlen(payload), fp), strlen(payload));
    rewind(fp);

    return fp;
}

/* setup/teardown */
static int setup_group(void **state) {
    (void) state;
    test_mode = 1;
    w_mutex_init(&(audit_health_check_creation.mutex), NULL);
    w_mutex_init(&(hc_thread_active.mutex), NULL);
    w_mutex_init(&(audit_thread_active.mutex), NULL);
    w_mutex_init(&(audit_parse_thread_active.mutex), NULL);
    audit_queue = queue_init(2);

    return 0;
}

static int teardown_group(void **state) {
    (void) state;
    memset(&syscheck, 0, sizeof(syscheck_config));
    Free_Syscheck(&syscheck);
    test_mode = 0;
    return 0;
}

static int free_string(void **state) {
    char * string = *state;
    free(string);
    return 0;
}

static char *CUSTOM_KEY[] = { [0] = "custom_key", [1] = NULL };

static int setup_syscheck_dir_links(void **state) {
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

    syscheck.audit_key = CUSTOM_KEY;

    directory_t *directory0 = fim_create_directory("/test0", WHODATA_ACTIVE, NULL, 512,
                                                NULL, -1, 0);

    directory_t *directory1 = fim_create_directory("/test1", WHODATA_ACTIVE, NULL, 512,
                                                NULL, -1, 0);

    syscheck.directories = OSList_Create();
    if (syscheck.directories == NULL) {
        return (1);
    }

    OSList_InsertData(syscheck.directories, NULL, directory0);
    OSList_InsertData(syscheck.directories, NULL, directory1);

    return 0;
}

static int teardown_syscheck_dir_links(void **state) {
    OSListNode *node_it;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    if (syscheck.directories) {
        OSList_foreach(node_it, syscheck.directories) {
            free_directory(node_it->data);
            node_it->data = NULL;
        }
        OSList_Destroy(syscheck.directories);
        syscheck.directories = NULL;
    }

    return 0;
}

static int teardown_rules_to_realtime(void **state) {
    OSHash_Free(syscheck.realtime->dirtb);
    free(syscheck.realtime);
    syscheck.realtime = NULL;
    teardown_syscheck_dir_links(state);
    return 0;
}

void test_get_audit_version_code(void **state) {
    int ret;
    unsigned out_code = 0;
    const char *payload = "auditctl version 3.1.2\n";
    FILE * fp = tmpfile_with_content(payload);

    expect_popen("auditctl -v 2>/dev/null", "r", fp);

    ret = get_audit_version_code(&out_code);

    assert_int_equal(ret, 0);
    assert_int_equal((int)out_code, (int)VERCODE(3, 1, 2));
}

void test_get_audit_version_code_out_code_null(void **state) {
    int ret;

    ret = get_audit_version_code(NULL);
    assert_int_equal(ret, -1);
}

void test_get_audit_version_code_popen_fail(void **state) {
    int ret;
    unsigned out_code = 1;

    expect_popen("auditctl -v 2>/dev/null", "r", NULL);

    ret = get_audit_version_code(&out_code);
    assert_int_equal(ret, -1);
    assert_int_equal((int)out_code, 1);
}

void test_get_audit_version_code_fscanf_fail(void **state) {
    int ret;
    unsigned out_code = 1;

    const char *payload = "version 3.1.2\n";
    FILE * fp = tmpfile_with_content(payload);

    expect_popen("auditctl -v 2>/dev/null", "r", fp);

    ret = get_audit_version_code(&out_code);
    assert_int_equal(ret, -1);
    assert_int_equal((int)out_code, 1);
}

void test_get_audit_version_code_wrong_version(void **state) {
    int ret;
    unsigned out_code = 1;

    const char *payload = "auditctl version 3.9999.2\n";
    FILE * fp = tmpfile_with_content(payload);

    expect_popen("auditctl -v 2>/dev/null", "r", fp);

    ret = get_audit_version_code(&out_code);
    assert_int_equal(ret, -1);
    assert_int_equal((int)out_code, 1);
}

void test_get_audit_version_code_short_version(void **state) {
    int ret;
    unsigned out_code = 1;

    const char *payload = "auditctl version 4.0\n";
    FILE * fp = tmpfile_with_content(payload);

    expect_popen("auditctl -v 2>/dev/null", "r", fp);

    ret = get_audit_version_code(&out_code);
    assert_int_equal(ret, 0);
    assert_int_equal((int)out_code, (int)VERCODE(4, 0, 0));
}

void test_check_auditd_enabled_success(void **state) {
    (void) state;
    int ret;

    proc_t *mock_proc;

    mock_proc = calloc(3, sizeof(proc_t));

    snprintf(mock_proc[0].cmd, 16, "not-auditd");
    mock_proc[0].tid = 20;

    snprintf(mock_proc[1].cmd, 16, "something");
    mock_proc[1].tid = 25;

    snprintf(mock_proc[2].cmd, 16, "auditd");
    mock_proc[2].tid = 15;

    expect_value(__wrap_openproc, flags, PROC_FILLSTAT | PROC_FILLSTATUS | PROC_FILLCOM);
    will_return(__wrap_openproc, 1234);

    expect_value_count(__wrap_readproc, PT, 1234, 3);
    expect_value_count(__wrap_readproc, p, NULL, 3);
    will_return(__wrap_readproc, &mock_proc[0]);
    will_return(__wrap_readproc, &mock_proc[1]);
    will_return(__wrap_readproc, &mock_proc[2]);

    expect_value(__wrap_freeproc, p, &mock_proc[0]);
    expect_value(__wrap_freeproc, p, &mock_proc[1]);
    expect_value(__wrap_freeproc, p, &mock_proc[2]);

    expect_value(__wrap_closeproc, PT, 1234);

    ret = check_auditd_enabled();
    assert_return_code(ret, 0);
    free(mock_proc);
}

void test_check_auditd_enabled_openproc_error(void **state) {
    (void) state;
    int ret;

    expect_value(__wrap_openproc, flags, PROC_FILLSTAT | PROC_FILLSTATUS | PROC_FILLCOM);
    will_return(__wrap_openproc, NULL);

    ret = check_auditd_enabled();
    assert_int_equal(ret, -1);
}

void test_check_auditd_enabled_readproc_error(void **state) {
    (void) state;
    int ret;

    expect_value(__wrap_openproc, flags, PROC_FILLSTAT | PROC_FILLSTATUS | PROC_FILLCOM);
    will_return(__wrap_openproc, 1234);

    expect_value(__wrap_readproc, PT, 1234);
    expect_value(__wrap_readproc, p, NULL);
    will_return(__wrap_readproc, NULL);

    expect_value(__wrap_closeproc, PT, 1234);

    ret = check_auditd_enabled();
    assert_int_equal(ret, 0);
}

static int test_audit_read_events_setup(void **state) {
    int *audit_sock;
    audit_sock = calloc(1, sizeof(int));
    *state = audit_sock;
    return 0;
}

static int test_audit_read_events_teardown(void **state) {
    int *audit_sock = *state;
    free(audit_sock);
    return 0;
}


static void expect_audit_socket_probe_errno(int sfd, int err) {
    // The errno is read when the probe runs, so a later successful probe must not reset it
    if (sfd < 0) {
        test_os_connect_unix_errno = err;
    }

    expect_string(__wrap_OS_ConnectUnixDomain, path, AUDIT_SOCKET);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, sfd);
}

static int teardown_audit_wrappers(void **state) {
    (void) state;
    test_os_connect_unix_errno = 0;
    test_unlink_errno = 0;
    test_unlink_record_call = 0;
    test_w_fopen_nofollow_record_call = 0;
    return 0;
}

// cmocka keeps only the pointer given to expect_string, so expected messages must outlive the helper that builds them.
static const char *test_msg(const char *fmt, ...) {
    static char pool[8][OS_SIZE_256];
    static int next = 0;
    char *msg = pool[next++ % 8];
    va_list args;

    va_start(args, fmt);
    vsnprintf(msg, OS_SIZE_256, fmt, args);
    va_end(args);

    return msg;
}

static void expect_audit_socket_unlink(int ret, int err) {
    test_unlink_record_call = 1;
    test_unlink_errno = err;
    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    expect_function_call(__wrap_unlink);
    will_return(__wrap_unlink, ret);
}

static void expect_audit_socket_probe(int sfd) {
    expect_audit_socket_probe_errno(sfd, sfd < 0 ? ECONNREFUSED : 0);
}

static void expect_auditd_process_check(int running) {
    static proc_t auditd_proc = { .tid = 15, .cmd = "auditd" };

    expect_value(__wrap_openproc, flags, PROC_FILLSTAT | PROC_FILLSTATUS | PROC_FILLCOM);
    will_return(__wrap_openproc, 1234);
    expect_value(__wrap_readproc, PT, 1234);
    expect_value(__wrap_readproc, p, NULL);

    if (running) {
        will_return(__wrap_readproc, &auditd_proc);
        expect_value(__wrap_freeproc, p, &auditd_proc);
    } else {
        will_return(__wrap_readproc, NULL);
    }

    expect_value(__wrap_closeproc, PT, 1234);
}

static void expect_live_audit_socket_probe(void) {
    expect_audit_socket_probe(77);
    expect_value(__wrap_close, fd, 77);
}

/* tests */

void test_init_auditd_socket_success(void **state) {
    (void) state;
    int ret;

    expect_any(__wrap_OS_ConnectUnixDomain, path);
    expect_any(__wrap_OS_ConnectUnixDomain, type);
    expect_any(__wrap_OS_ConnectUnixDomain, max_msg_size);
    will_return(__wrap_OS_ConnectUnixDomain, 124);

    ret = init_auditd_socket();
    assert_int_equal(ret, 124);
}


void test_init_auditd_socket_failure(void **state) {
    (void) state;
    int ret;
    char buffer[OS_SIZE_128] = {0};

    expect_any(__wrap_OS_ConnectUnixDomain, path);
    expect_any(__wrap_OS_ConnectUnixDomain, type);
    expect_any(__wrap_OS_ConnectUnixDomain, max_msg_size);
    will_return(__wrap_OS_ConnectUnixDomain, -5);

    snprintf(buffer, OS_SIZE_128, FIM_ERROR_WHODATA_SOCKET_CONNECT, AUDIT_SOCKET);
    expect_string(__wrap__merror, formatted_msg, buffer);

    ret = init_auditd_socket();
    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit3_plugin_created(void **state) {
    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 3.1.0\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 3.1.0");

    expect_abspath(AUDIT_SOCKET, 0);

    // Plugin already created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);
    expect_live_audit_socket_probe();

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_wrong_audit_version(void **state) {
    (void) state;

    // Not Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 1);
    // Not Audit 2
    expect_string(__wrap_IsDir, file, "/etc/audisp/plugins.d");
    will_return(__wrap_IsDir, 1);

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit2_plugin_created(void **state) {
    // Not Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 1);
    // Audit 2
    expect_string(__wrap_IsDir, file, "/etc/audisp/plugins.d");
    will_return(__wrap_IsDir, 0);

    expect_abspath(AUDIT_SOCKET, 0);

    // Plugin already created
    const char *audit2_socket = "/etc/audisp/plugins.d/af_wazuh.conf";

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit2_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);
    expect_live_audit_socket_probe();

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit_socket_not_created(void **state) {
    char buffer[OS_SIZE_128] = {0};
    syscheck.restart_audit = 0;

    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 3.1.2\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 3.1.2");

    expect_abspath(AUDIT_SOCKET, 0);

    // Plugin already created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    will_return(__wrap_OS_SHA1_File, 0);

    snprintf(buffer, OS_SIZE_128, FIM_WARN_AUDIT_SOCKET_NOEXIST, AUDIT_SOCKET);
    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);

    will_return(__wrap_IsSocket, 1);

    expect_string(__wrap__mwarn, formatted_msg, buffer);

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 1);
}


void test_set_auditd_config_audit_socket_not_created_restart(void **state) {
    char buffer[OS_SIZE_128] = {0};
    syscheck.restart_audit = 1;

    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 3.1.3\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 3.1.3");

    expect_abspath(AUDIT_SOCKET, 0);

    // Plugin already created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    will_return(__wrap_OS_SHA1_File, 0);

    snprintf(buffer, OS_SIZE_128, FIM_AUDIT_NOSOCKET, AUDIT_SOCKET);
    expect_string(__wrap__minfo, formatted_msg, buffer);
    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 1);

    will_return(__wrap_audit_restart, 99);

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 99);
}


// A NULL version makes the version detection fail.
static void expect_audit_socket_file_prologue(const char *version) {
    char payload[64];
    const char *msg;

    if (version) {
        snprintf(payload, sizeof(payload), "auditctl version %s\n", version);
        msg = test_msg("Audit version detected: %s", version);
    } else {
        snprintf(payload, sizeof(payload), "unexpected output\n");
        msg = "Could not get audit version code. Using default configuration.";
    }

    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, msg);

    expect_abspath(AUDIT_SOCKET, 0);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, "/etc/audit/plugins.d/af_wazuh.conf");
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);
}

static void expect_stale_audit_socket_prologue(const char *version) {
    expect_audit_socket_file_prologue(version);
    expect_audit_socket_probe(-1);
}


void test_set_auditd_config_audit_socket_stale_restart(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(0, 0);

    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, 0);
    expect_live_audit_socket_probe();

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit_socket_stale_restart_already_removed(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(-1, ENOENT);

    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, 0);
    expect_live_audit_socket_probe();

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit_socket_stale_restart_wait_listener(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(0, 0);

    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, 0);

    expect_audit_socket_probe(-1);
    expect_function_call(__wrap_usleep);
    expect_live_audit_socket_probe();

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit_socket_stale_restart_no_listener(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(0, 0);

    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, 0);

    for (int i = 0; i < AUDIT_WAIT_STEPS; i++) {
        expect_audit_socket_probe(-1);
        expect_function_call(__wrap_usleep);
    }

    expect_string(__wrap__mwarn, formatted_msg, test_msg(FIM_WARN_AUDIT_SOCKET_NOLISTENER, AUDIT_SOCKET));

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit_socket_stale_restart_stop_error(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, -1);

    expect_string(__wrap__mwarn, formatted_msg, test_msg(FIM_WARN_AUDIT_STOP_FAILED, AUDIT_SOCKET));

    will_return(__wrap_audit_restart, 0);

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit_socket_stale_restart_auditd_keeps_running(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);

    for (int i = 0; i < AUDIT_WAIT_STEPS; i++) {
        expect_auditd_process_check(1);
        expect_function_call(__wrap_usleep);
    }

    expect_string(__wrap__mwarn, formatted_msg, test_msg(FIM_WARN_AUDIT_STOP_FAILED, AUDIT_SOCKET));

    will_return(__wrap_audit_restart, 0);

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}

void test_set_auditd_config_audit_socket_stale_restart_stop_error_restart_error(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, -1);

    expect_string(__wrap__mwarn, formatted_msg, test_msg(FIM_WARN_AUDIT_STOP_FAILED, AUDIT_SOCKET));

    will_return(__wrap_audit_restart, -1);
    expect_auditd_process_check(0);

    expect_string(__wrap__merror, formatted_msg, test_msg(FIM_ERROR_AUDIT_LEFT_STOPPED, AUDIT_SOCKET));

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}

void test_set_auditd_config_audit_socket_stale_restart_stop_error_restart_error_running(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");
    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, -1);

    expect_string(__wrap__mwarn, formatted_msg, test_msg(FIM_WARN_AUDIT_STOP_FAILED, AUDIT_SOCKET));

    // Auditd was never stopped, so it is not reported as stopped
    will_return(__wrap_audit_restart, -1);
    expect_auditd_process_check(1);

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit403_socket_stale_restart(void **state) {
    syscheck.restart_audit = 1;

    // A distro build of an older version can carry the 4.0.4 plugin change, so the socket is checked on every version
    expect_stale_audit_socket_prologue("4.0.3");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(0, 0);

    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, 0);
    expect_live_audit_socket_probe();

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit404_socket_probed(void **state) {
    syscheck.restart_audit = 1;

    expect_audit_socket_file_prologue("4.0.4");
    expect_live_audit_socket_probe();

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit_socket_stale_restart_proc_read_error(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);

    // An unreadable process list is not taken as "Auditd exited"
    expect_value(__wrap_openproc, flags, PROC_FILLSTAT | PROC_FILLSTATUS | PROC_FILLCOM);
    will_return(__wrap_openproc, NULL);
    expect_function_call(__wrap_usleep);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(0, 0);

    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, 0);

    expect_live_audit_socket_probe();

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit_socket_stale_unknown_version(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue(NULL);

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(0, 0);

    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, 0);

    expect_live_audit_socket_probe();

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit_socket_probe_error(void **state) {
    syscheck.restart_audit = 1;

    expect_audit_socket_file_prologue("4.1.2");

    // Not a refused connection: the socket is not treated as stale and Auditd is left alone
    expect_audit_socket_probe_errno(-1, EMFILE);
    expect_string(__wrap__mdebug1, formatted_msg, test_msg("Could not check the Audit socket '%s': %s (%d).", AUDIT_SOCKET, strerror(EMFILE), EMFILE));

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit_socket_stale_restart_unlink_error(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(-1, EACCES);

    expect_string(__wrap__merror, formatted_msg, test_msg(UNLINK_ERROR, AUDIT_SOCKET, EACCES, strerror(EACCES)));

    // Auditd must not be left stopped
    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, 0);

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit_socket_stale_restart_start_error(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(0, 0);

    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, -1);
    expect_auditd_process_check(0);

    expect_string(__wrap__merror, formatted_msg, test_msg(FIM_ERROR_AUDIT_LEFT_STOPPED, AUDIT_SOCKET));

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit_socket_stale_restart_start_error_running(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(0, 0);

    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, -1);

    // The start reported an error but Auditd is running, so it is not reported as stopped
    expect_auditd_process_check(1);

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit_socket_stale_restart_unlink_error_start_error(void **state) {
    syscheck.restart_audit = 1;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__minfo, formatted_msg, test_msg(FIM_AUDIT_STALE_SOCKET, AUDIT_SOCKET));

    expect_function_call(__wrap_audit_stop);
    will_return(__wrap_audit_stop, 0);
    expect_auditd_process_check(0);

    expect_audit_socket_unlink(-1, EROFS);

    expect_string(__wrap__merror, formatted_msg, test_msg(UNLINK_ERROR, AUDIT_SOCKET, EROFS, strerror(EROFS)));

    expect_function_call(__wrap_audit_start);
    will_return(__wrap_audit_start, -1);
    expect_auditd_process_check(0);

    expect_string(__wrap__merror, formatted_msg, test_msg(FIM_ERROR_AUDIT_LEFT_STOPPED, AUDIT_SOCKET));

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit4_socket_live(void **state) {
    syscheck.restart_audit = 1;

    expect_audit_socket_file_prologue("4.1.2");
    expect_live_audit_socket_probe();

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_audit_socket_stale_no_restart(void **state) {
    syscheck.restart_audit = 0;

    expect_stale_audit_socket_prologue("4.1.2");

    expect_string(__wrap__mwarn, formatted_msg, test_msg(FIM_WARN_AUDIT_SOCKET_STALE, AUDIT_SOCKET));

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 1);
}


void test_set_auditd_config_audit_plugin_tampered_configuration(void **state) {
    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 3.1.2\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 3.1.2");

    expect_string(__wrap__minfo, formatted_msg, "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    // Plugin not created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_string(__wrap_unlink, file, audit3_socket);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "0123456789abcdef0123456789abcdef01234567");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_abspath(AUDIT_SOCKET, 1);
    expect_abspath(AUDIT_CONF_FILE, 1);

    expect_string(__wrap_unlink, file, "tmp/af_wazuh.conf");
    will_return(__wrap_unlink, 0);
    expect_w_fopen_nofollow(AUDIT_CONF_DIR, AUDIT_CONF_NAME, "wx", (FILE *)1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Move plugin
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, 0);

    expect_string(__wrap__minfo, formatted_msg, "(6025): Audit plugin configuration (/etc/audit/plugins.d/af_wazuh.conf) was modified. Restarting Auditd service.");

    // Restart
    syscheck.restart_audit = 1;
    will_return(__wrap_audit_restart, 99);

    int ret;
    ret = set_auditd_config();

    errno = 0;
    assert_int_equal(ret, 99);
}


void test_set_auditd_config_audit_plugin_not_created(void **state) {
    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 3.1.5\n";
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";
    FILE * fp = tmpfile_with_content(payload);

    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 3.1.5");

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    will_return(__wrap_OS_SHA1_File, -1);

    expect_string(__wrap__minfo, formatted_msg, "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    // Plugin not created
    test_unlink_record_call = 1;
    test_w_fopen_nofollow_record_call = 1;
    expect_string(__wrap_unlink, file, audit3_socket);
    expect_function_call(__wrap_unlink);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    expect_function_call(__wrap_unlink);
    will_return(__wrap_unlink, 0);

    expect_abspath(AUDIT_SOCKET, 1);
    expect_abspath(AUDIT_CONF_FILE, 1);

    // No staging file left from an earlier run. The name is removed before the exclusive open.
    test_unlink_errno = ENOENT;
    expect_string(__wrap_unlink, file, "tmp/af_wazuh.conf");
    expect_function_call(__wrap_unlink);
    will_return(__wrap_unlink, -1);
    expect_function_call(__wrap_w_fopen_nofollow);
    expect_w_fopen_nofollow(AUDIT_CONF_DIR, AUDIT_CONF_NAME, "wx", (FILE *)1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Create plugin
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, 0);

    expect_string(__wrap__minfo, formatted_msg, "(6025): Audit plugin configuration (/etc/audit/plugins.d/af_wazuh.conf) was modified. Restarting Auditd service.");

    // Restart
    syscheck.restart_audit = 1;
    will_return(__wrap_audit_restart, 99);

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 99);
}


void test_set_auditd_config_audit_plugin_not_created_fopen_error(void **state) {
    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 4.0.0\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 4.0.0");

    expect_string(__wrap__minfo, formatted_msg, "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    // Plugin not created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_string(__wrap_unlink, file, audit3_socket);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    expect_abspath(AUDIT_SOCKET, 1);
    expect_abspath(AUDIT_CONF_FILE, 1);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "0123456789abcdef0123456789abcdef01234567");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_string(__wrap_unlink, file, "tmp/af_wazuh.conf");
    will_return(__wrap_unlink, 0);
    expect_w_fopen_nofollow_errno(AUDIT_CONF_DIR, AUDIT_CONF_NAME, "wx", NULL, EEXIST);

    expect_string(__wrap__merror, formatted_msg, "(1103): Could not open file 'tmp/af_wazuh.conf' due to [(17)-(File exists)].");

    errno = 0;

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit_plugin_not_created_staging_unlink_error(void **state) {
    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 4.0.0\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 4.0.0");

    expect_string(__wrap__minfo, formatted_msg, "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    // Plugin not created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_string(__wrap_unlink, file, audit3_socket);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    expect_abspath(AUDIT_SOCKET, 1);
    expect_abspath(AUDIT_CONF_FILE, 1);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "0123456789abcdef0123456789abcdef01234567");
    will_return(__wrap_OS_SHA1_File, 0);

    test_unlink_errno = EACCES;
    expect_string(__wrap_unlink, file, "tmp/af_wazuh.conf");
    will_return(__wrap_unlink, -1);

    expect_string(__wrap__merror, formatted_msg, "(1123): Unable to delete file: 'tmp/af_wazuh.conf' due to [(13)-(Permission denied)].");

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit_plugin_not_created_fclose_error(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    // Plugin not created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_string(__wrap_unlink, file, audit3_socket);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 4.0.1\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 4.0.1");

    expect_abspath(AUDIT_SOCKET, 1);
    expect_abspath(AUDIT_CONF_FILE, 1);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "0123456789abcdef0123456789abcdef01234567");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_string(__wrap_unlink, file, "tmp/af_wazuh.conf");
    will_return(__wrap_unlink, 0);
    expect_w_fopen_nofollow(AUDIT_CONF_DIR, AUDIT_CONF_NAME, "wx", (FILE *)1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, -1);

    expect_string(__wrap__merror, formatted_msg, "(1140): Could not close file 'tmp/af_wazuh.conf' due to [(0)-(Success)].");

    errno = 0;

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit_plugin_not_created_recreate_hardlink(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    // Plugin not created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_string(__wrap_unlink, file, audit3_socket);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 4.0.2\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 4.0.2");

    expect_abspath(AUDIT_SOCKET, 1);
    expect_abspath(AUDIT_CONF_FILE, 1);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "0123456789abcdef0123456789abcdef01234567");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_string(__wrap_unlink, file, "tmp/af_wazuh.conf");
    will_return(__wrap_unlink, 0);
    expect_w_fopen_nofollow(AUDIT_CONF_DIR, AUDIT_CONF_NAME, "wx", (FILE *)1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Move plugin
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, 0);

    // Do not restart
    syscheck.restart_audit = 0;

    expect_string(__wrap__mwarn, formatted_msg, "(6910): Audit plugin configuration was modified. You need to restart Auditd. Who-data will be disabled.");

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 1);
}


void test_set_auditd_config_audit_plugin_not_created_recreate_hardlink_restart(void **state) {
    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 4.0.3\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 4.0.3");

    expect_string(__wrap__minfo, formatted_msg, "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    // Plugin not created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_string(__wrap_unlink, file, audit3_socket);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    expect_abspath(AUDIT_SOCKET, 1);
    expect_abspath(AUDIT_CONF_FILE, 1);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "0123456789abcdef0123456789abcdef01234567");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_string(__wrap_unlink, file, "tmp/af_wazuh.conf");
    will_return(__wrap_unlink, 0);
    expect_w_fopen_nofollow(AUDIT_CONF_DIR, AUDIT_CONF_NAME, "wx", (FILE *)1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Move plugin
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, 0);

    expect_string(__wrap__minfo, formatted_msg, "(6025): Audit plugin configuration (/etc/audit/plugins.d/af_wazuh.conf) was modified. Restarting Auditd service.");

    // Restart
    syscheck.restart_audit = 1;
    will_return(__wrap_audit_restart, 99);

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, 99);
}


void test_set_auditd_config_audit_plugin_not_created_recreate_hardlink_error(void **state) {
    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 4.0.4\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 4.0.4");

    expect_string(__wrap__minfo, formatted_msg, "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    // Plugin not created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_string(__wrap_unlink, file, audit3_socket);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    expect_abspath(AUDIT_SOCKET, 1);
    expect_abspath(AUDIT_CONF_FILE, 1);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "0123456789abcdef0123456789abcdef01234567");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_string(__wrap_unlink, file, "tmp/af_wazuh.conf");
    will_return(__wrap_unlink, 0);
    expect_w_fopen_nofollow(AUDIT_CONF_DIR, AUDIT_CONF_NAME, "wx", (FILE *)1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Move plugin (fails)
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, -1);

    expect_string(__wrap__merror, formatted_msg, "Failed to move 'tmp/af_wazuh.conf' to '/etc/audit/plugins.d/af_wazuh.conf'");

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_audit_plugin_not_created_recreate_hardlink_unlink_error(void **state) {
    // Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);

    // get_audit_version_code
    const char *payload = "auditctl version 4.0.5\n";
    FILE * fp = tmpfile_with_content(payload);
    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, "Audit version detected: 4.0.5");

    expect_string(__wrap__minfo, formatted_msg, "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    // Plugin not created
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_string(__wrap_unlink, file, audit3_socket);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    expect_abspath(AUDIT_SOCKET, 1);
    expect_abspath(AUDIT_CONF_FILE, 1);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "0123456789abcdef0123456789abcdef01234567");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_string(__wrap_unlink, file, "tmp/af_wazuh.conf");
    will_return(__wrap_unlink, 0);
    expect_w_fopen_nofollow(AUDIT_CONF_DIR, AUDIT_CONF_NAME, "wx", (FILE *)1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Move plugin (fails)
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, -1);

    expect_string(__wrap__merror, formatted_msg, "Failed to move 'tmp/af_wazuh.conf' to '/etc/audit/plugins.d/af_wazuh.conf'");

    int ret;
    ret = set_auditd_config();

    assert_int_equal(ret, -1);
}


void test_audit_get_id(void **state) {
    (void) state;

    const char* event = "type=LOGIN msg=audit(1571145421.379:659): pid=16455 uid=0 old-auid=4294967295 auid=0 tty=(none) old-ses=4294967295 ses=57 res=1";

    char *ret;
    ret = audit_get_id(event);
    *state = ret;

    assert_string_equal(ret, "1571145421.379:659");
}


void test_audit_get_id_begin_error(void **state) {
    (void) state;

    const char* event = "audit1571145421.379:659): pid=16455 uid=0 old-auid=4294967295 auid=0 tty=(none) old-ses=4294967295 ses=57 res=1";

    char *ret;
    ret = audit_get_id(event);

    assert_null(ret);
}


void test_audit_get_id_end_error(void **state) {
    (void) state;

    const char* event = "type=LOGIN msg=audit(1571145421.379:659";

    char *ret;
    ret = audit_get_id(event);

    assert_null(ret);

}


void test_init_regex(void **state) {
    (void) state;
    int ret;

    ret = init_regex();

    assert_int_equal(ret, 0);
}


void test_audit_read_events_select_error(void **state) {
    (void) state;
    int *audit_sock = *state;

    audit_thread_active.data = 1;
    errno = EEXIST;


    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 1);

    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 0);

    // Switch
    will_return(__wrap_select, -1);
    expect_string(__wrap__merror, formatted_msg, "(1114): Error during select()-call due to [(17)-(File exists)].");
    expect_value(__wrap_sleep, seconds, 1);

    audit_read_events(audit_sock, &audit_thread_active);
}

void test_audit_read_events_select_case_0(void **state) {
    (void) state;
    int *audit_sock = *state;
    errno = EEXIST;
    char * buffer = " \
        type=SYSCALL msg=audit(1571914029.306:3004254): arch=c000003e syscall=263 success=yes exit=0 a0=ffffff9c a1=55c5f8170490 a2=0 a3=7ff365c5eca0 items=2 ppid=3211 pid=44082 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts3 ses=5 comm=\"test\" exe=\"74657374C3B1\" key=\"wazuh_fim\"\n\
        type=CWD msg=audit(1571914029.306:3004254): cwd=\"/root/test\"\n\
        type=PATH msg=audit(1571914029.306:3004254): item=0 name=\"/root/test\" inode=110 dev=08:02 mode=040755 ouid=0 ogid=0 rdev=00:00 nametype=PARENT cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0\n\
        type=PATH msg=audit(1571914029.306:3004254): item=1 name=\"test\" inode=19 dev=08:02 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=DELETE cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0\n\
        type=PROCTITLE msg=audit(1571914029.306:3004254): proctitle=726D0074657374\n";

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 2);
    will_return_count(__wrap_atomic_int_get, 1, 2);

    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 1);

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 0);

    // Switch
    will_return(__wrap_select, 1);
    will_return(__wrap_select, 0);

    // If (!byteRead)
    expect_value(__wrap_recv, __fd, *audit_sock);
    will_return(__wrap_recv, strlen(buffer));
    will_return(__wrap_recv, buffer);

    audit_read_events(audit_sock, &audit_thread_active);
}

void test_audit_read_events_select_success_recv_error_audit_connection_closed(void **state) {
    (void) state;
    int *audit_sock = *state;
    audit_thread_active.data = 1;
    errno = EEXIST;
    int counter = 0;
    int max_retries = 5;
    char buffer[OS_SIZE_128] = {0};

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 2);
    will_return_count(__wrap_atomic_int_get, 1, 2);



    // Switch
    will_return(__wrap_select, 1);

    // If (!byteRead)
    expect_value(__wrap_recv, __fd, *audit_sock);
    will_return(__wrap_recv, 0);
    expect_string(__wrap__mwarn, formatted_msg, "(6912): Audit: connection closed.");
    expect_value(__wrap_close, fd, *audit_sock);
    expect_value(__wrap_sleep, seconds, 1);
    expect_string(__wrap__minfo, formatted_msg, "(6029): Audit: reconnecting... (1)");

    // init_auditd_socket failure
    expect_any(__wrap_OS_ConnectUnixDomain, path);
    expect_any(__wrap_OS_ConnectUnixDomain, type);
    expect_any(__wrap_OS_ConnectUnixDomain, max_msg_size);
    will_return(__wrap_OS_ConnectUnixDomain, -5);
    snprintf(buffer, OS_SIZE_128, FIM_ERROR_WHODATA_SOCKET_CONNECT, AUDIT_SOCKET);
    expect_string(__wrap__merror, formatted_msg, buffer);

    while (++counter < max_retries){
        expect_any(__wrap__minfo, formatted_msg);
        expect_value(__wrap_sleep, seconds, 1);
        // init_auditd_socket failure
        expect_any(__wrap_OS_ConnectUnixDomain, path);
        expect_any(__wrap_OS_ConnectUnixDomain, type);
        expect_any(__wrap_OS_ConnectUnixDomain, max_msg_size);
        will_return(__wrap_OS_ConnectUnixDomain, -5);
        expect_string(__wrap__merror, formatted_msg, buffer);
    }
    expect_string(__wrap_SendMSG, message, "ossec: Audit: Connection closed");
    expect_string(__wrap_SendMSG, locmsg, SYSCHECK);
    expect_value(__wrap_SendMSG, loc, LOCALFILE_MQ);
    will_return(__wrap_SendMSG, 1);

    audit_read_events(audit_sock, &audit_thread_active);
}

void test_audit_read_events_select_success_recv_error_audit_reconnect(void **state) {
    (void) state;
    int *audit_sock = *state;
    audit_thread_active.data = 1;
    char buffer[OS_SIZE_128] = {0};
    errno = EEXIST;

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 2);
    will_return_count(__wrap_atomic_int_get, 1, 2);

    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 0);

    // Switch
    will_return(__wrap_select, 1);

    // If (!byteRead)
    expect_value(__wrap_recv, __fd, *audit_sock);
    will_return(__wrap_recv, 0);
    expect_string(__wrap__mwarn, formatted_msg, "(6912): Audit: connection closed.");
    expect_value(__wrap_close, fd, *audit_sock);
    expect_value(__wrap_sleep, seconds, 1);
    expect_string(__wrap__minfo, formatted_msg, "(6029): Audit: reconnecting... (1)");

    // init_auditd_socket failure
    expect_any(__wrap_OS_ConnectUnixDomain, path);
    expect_any(__wrap_OS_ConnectUnixDomain, type);
    expect_any(__wrap_OS_ConnectUnixDomain, max_msg_size);
    will_return(__wrap_OS_ConnectUnixDomain, -5);
    snprintf(buffer, OS_SIZE_128, FIM_ERROR_WHODATA_SOCKET_CONNECT, AUDIT_SOCKET);
    expect_string(__wrap__merror, formatted_msg, buffer);

    // While (*audit_sock < 0)
    // init_auditd_socket succes
    expect_any(__wrap__minfo, formatted_msg);
    expect_value(__wrap_sleep, seconds, 1);
    expect_any(__wrap_OS_ConnectUnixDomain, path);
    expect_any(__wrap_OS_ConnectUnixDomain, type);
    expect_any(__wrap_OS_ConnectUnixDomain, max_msg_size);
    will_return(__wrap_OS_ConnectUnixDomain, 124);

    expect_string(__wrap__minfo, formatted_msg, "(6030): Audit: connected.");

    // In audit_reload_rules()
    expect_function_call(__wrap_fim_audit_reload_rules);
    audit_read_events(audit_sock, &audit_thread_active);
}

void test_audit_reconnect_with_retries_success(void **state) {
    (void) state;
    int audit_sock = -1;
    char merror_msg[OS_SIZE_128] = {0};
    snprintf(merror_msg, OS_SIZE_128, FIM_ERROR_WHODATA_SOCKET_CONNECT, AUDIT_SOCKET);

    // First init_auditd_socket() attempt fails
    expect_any(__wrap_OS_ConnectUnixDomain, path);
    expect_any(__wrap_OS_ConnectUnixDomain, type);
    expect_any(__wrap_OS_ConnectUnixDomain, max_msg_size);
    will_return(__wrap_OS_ConnectUnixDomain, -1);
    expect_string(__wrap__merror, formatted_msg, merror_msg);

    // Retry sleeps, logs the reconnect and succeeds
    expect_value(__wrap_sleep, seconds, 1);
    expect_any(__wrap__minfo, formatted_msg);
    expect_any(__wrap_OS_ConnectUnixDomain, path);
    expect_any(__wrap_OS_ConnectUnixDomain, type);
    expect_any(__wrap_OS_ConnectUnixDomain, max_msg_size);
    will_return(__wrap_OS_ConnectUnixDomain, 124);

    assert_int_equal(audit_reconnect_with_retries(&audit_sock), 124);
    assert_int_equal(audit_sock, 124);
}

void test_audit_reconnect_with_retries_exhausted(void **state) {
    (void) state;
    int audit_sock = -1;
    char merror_msg[OS_SIZE_128] = {0};
    snprintf(merror_msg, OS_SIZE_128, FIM_ERROR_WHODATA_SOCKET_CONNECT, AUDIT_SOCKET);

    // 1 initial attempt + MAX_CONN_RETRIES retries, all failing -> returns -1
    for (int i = 0; i <= MAX_CONN_RETRIES; i++) {
        if (i > 0) {
            expect_value(__wrap_sleep, seconds, 1);
            expect_any(__wrap__minfo, formatted_msg);
        }
        expect_any(__wrap_OS_ConnectUnixDomain, path);
        expect_any(__wrap_OS_ConnectUnixDomain, type);
        expect_any(__wrap_OS_ConnectUnixDomain, max_msg_size);
        will_return(__wrap_OS_ConnectUnixDomain, -1);
        expect_string(__wrap__merror, formatted_msg, merror_msg);
    }

    assert_int_equal(audit_reconnect_with_retries(&audit_sock), -1);
    assert_int_equal(audit_sock, -1);
}

void test_audit_read_events_select_success_recv_success(void **state) {
    (void) state;
    int *audit_sock = *state;
    audit_thread_active.data = 1;
    errno = EEXIST;
    char * buffer = " \
        type=SYSCALL msg=audit(1571914029.306:3004254): arch=c000003e syscall=263 success=yes exit=0 a0=ffffff9c a1=55c5f8170490 a2=0 a3=7ff365c5eca0 items=2 ppid=3211 pid=44082 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts3 ses=5 comm=\"test\" exe=\"74657374C3B1\" key=\"wazuh_fim\"\n\
        type=CWD msg=audit(1571914029.306:3004254): cwd=\"/root/test\"\n\
        type=PATH msg=audit(1571914029.306:3004254): item=0 name=\"/root/test\" inode=110 dev=08:02 mode=040755 ouid=0 ogid=0 rdev=00:00 nametype=PARENT cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0\n\
        type=PATH msg=audit(1571914029.306:3004254): item=1 name=\"test\" inode=19 dev=08:02 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=DELETE cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0\n\
        type=PROCTITLE msg=audit(1571914029.306:3004254): proctitle=726D0074657374\n\
        type=EOE msg=audit(1571914029.306:3004254):\n\
        type=SYSCALL msg=audit(1571914029.306:3004255): arch=c000003e syscall=263 success=yes exit=0 a0=ffffff9c a1=55c5f8170490 a2=0 a3=7ff365c5eca0 items=2 ppid=3211 pid=44082 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts3 ses=5 comm=\"test\" exe=\"74657374C3B1\" key=\"wazuh_fim\"\n\
        type=CWD msg=audit(1571914029.306:3004255): cwd=\"/root/test\"\n\
        type=PATH msg=audit(1571914029.306:3004255): item=0 name=\"/root/test\" inode=110 dev=08:02 mode=040755 ouid=0 ogid=0 rdev=00:00 nametype=PARENT cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0\n\
        type=PATH msg=audit(1571914029.306:3004255): item=1 name=\"test\" inode=19 dev=08:02 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=DELETE cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0\n\
        type=PROCTITLE msg=audit(1571914029.306:3004255): proctitle=726D0074657374\n\
        type=EOE msg=audit(1571914029.306:3004255):\n";

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 2);
    will_return_count(__wrap_atomic_int_get, 1, 2);

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__mwarn, formatted_msg, FIM_FULL_AUDIT_QUEUE);

    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 0);
    // Switch
    will_return(__wrap_select, 1);

    // If (!byteRead)
    expect_value(__wrap_recv, __fd, *audit_sock);
    will_return(__wrap_recv, strlen(buffer));
    will_return(__wrap_recv, buffer);

    audit_read_events(audit_sock, &audit_thread_active);
}

void test_audit_read_events_select_success_recv_success_no_endline(void **state) {
    (void) state;
    int *audit_sock = *state;
    audit_thread_active.data = 1;
    errno = EEXIST;
    char * buffer = " \
        type=SYSCALL msg=audit(1571914029.306:3004254): arch=c000003e syscall=263 success=yes exit\
    ";

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 2);
    will_return_count(__wrap_atomic_int_get, 1, 2);

    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 0);

    // Switch
    will_return(__wrap_select, 1);

    // If (!byteRead)
    expect_value(__wrap_recv, __fd, *audit_sock);
    will_return(__wrap_recv, strlen(buffer));
    will_return(__wrap_recv, buffer);

    audit_read_events(audit_sock, &audit_thread_active);
}

void test_audit_read_events_select_success_recv_success_no_id(void **state) {
    (void) state;
    int *audit_sock = *state;
    audit_thread_active.data = 1;
    errno = EEXIST;
    char * buffer = " \
        type=SYSC arch=c000003e syscall=263 success=yes exit\n\
    ";

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 2);
    will_return_count(__wrap_atomic_int_get, 1, 2);

    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 0);

    // Switch
    will_return(__wrap_select, 1);

    // If (!byteRead)
    expect_value(__wrap_recv, __fd, *audit_sock);
    will_return(__wrap_recv, strlen(buffer));
    will_return(__wrap_recv, buffer);

    expect_string(__wrap__mwarn, formatted_msg, "(6928): Couldn't get event ID from Audit message. Line: '         type=SYSC arch=c000003e syscall=263 success=yes exit'.");

    audit_read_events(audit_sock, &audit_thread_active);
}

void test_audit_read_events_select_success_recv_success_too_long(void **state) {
    (void) state;
    int *audit_sock = *state;
    audit_thread_active.data = 1;
    errno = EEXIST;

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 2);
    will_return_count(__wrap_atomic_int_get, 1, 2);

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 2);
    will_return_count(__wrap_atomic_int_get, 1, 2);

    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 0);
    // Event too long, 65535 char
    char * buffer = malloc(65530 * sizeof(char));
    char * extra_buffer = "aaaaaaaaaa";
    strcpy (buffer,"type=SYSCALLmsg=audit(1571914029.306:3004254):");
    for (int i = 0; i < 6548; i++) {
        strcat (buffer, extra_buffer);
    }
    strcat (buffer,"\n");

    // Switch
    will_return(__wrap_select, 1);

    // If (!byteRead)
    expect_value(__wrap_recv, __fd, *audit_sock);
    will_return(__wrap_recv, strlen(buffer));
    will_return(__wrap_recv, buffer);


    char * buffer2 = "type=SYSCALLmsg=audit(1571914029.306:3004254):aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";

    will_return(__wrap_select, 1);

    // If (!byteRead)
    expect_value(__wrap_recv, __fd, *audit_sock);
    will_return(__wrap_recv, strlen(buffer2));
    will_return(__wrap_recv, buffer2);

    expect_string(__wrap__mwarn, formatted_msg, "(6929): Caching Audit message: event too long. Event with ID: '1571914029.306:3004254' will be discarded.");

    audit_read_events(audit_sock, &audit_thread_active);

    os_free(buffer);
}

void test_audit_read_events_select_success_recv_success_cache_boundary(void **state) {
    int *audit_sock = *state;
    audit_thread_active.data = 1;

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 4);
    will_return_count(__wrap_atomic_int_get, 1, 4);

    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 0);

    char *line1 = "type=SYSCALL msg=audit(1571914029.306:3004254): a\n";

    // Second line fills the cache up to its last byte, leaving no room for the terminator
    size_t len2 = OS_MAXSTR - 1 - strlen(line1);
    char *line2 = malloc(len2 + 2);
    memset(line2, 'a', len2);
    const char *hdr2 = "type=CWD msg=audit(1571914029.306:3004254): ";
    memcpy(line2, hdr2, strlen(hdr2));
    line2[len2] = '\n';
    line2[len2 + 1] = '\0';

    will_return(__wrap_select, 1);
    expect_value(__wrap_recv, __fd, *audit_sock);
    will_return(__wrap_recv, strlen(line1));
    will_return(__wrap_recv, line1);

    will_return(__wrap_select, 1);
    expect_value(__wrap_recv, __fd, *audit_sock);
    will_return(__wrap_recv, strlen(line2));
    will_return(__wrap_recv, line2);

    expect_string(__wrap__mwarn, formatted_msg, "(6929): Caching Audit message: event too long. Event with ID: '1571914029.306:3004254' will be discarded.");

    audit_read_events(audit_sock, &audit_thread_active);

    os_free(line2);
}

static char *audit_line(const char *header, size_t len) {
    char *line;
    os_malloc(len + 1, line);
    memset(line, 'a', len - 1);
    memcpy(line, header, strlen(header));
    line[len - 1] = '\n';
    line[len] = '\0';
    return line;
}

static void expect_audit_batch(int audit_sock, const char *batch) {
    will_return(__wrap_select, 1);
    expect_value(__wrap_recv, __fd, audit_sock);
    will_return(__wrap_recv, strlen(batch));
    will_return(__wrap_recv, batch);
}

#define AUDIT_EVENT_B "type=SYSCALL msg=audit(1571914029.306:3004255): a\ntype=EOE msg=audit(1571914029.306:3004255):\n"

void test_audit_read_events_too_long_keeps_next_event(void **state) {
    int *audit_sock = *state;
    w_queue_t *old_queue = audit_queue;
    audit_queue = queue_init(8);

    // A fills most of the cache, the next A line overflows it, then B arrives with more A lines and C
    char *a1 = audit_line("type=SYSCALL msg=audit(1571914029.306:3004254): ", 60000);
    char *a2 = audit_line("type=EXECVE msg=audit(1571914029.306:3004254): ", 8000);
    char *batch3;
    os_malloc(16000, batch3);
    snprintf(batch3, 16000, "%s%stype=SYSCALL msg=audit(1571914029.306:3004256): c\n", a2, AUDIT_EVENT_B);

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 6);
    will_return_count(__wrap_atomic_int_get, 1, 6);
    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 0);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_audit_batch(*audit_sock, a1);
    expect_audit_batch(*audit_sock, a2);
    expect_audit_batch(*audit_sock, batch3);

    expect_string(__wrap__mwarn, formatted_msg, "(6929): Caching Audit message: event too long. Event with ID: '1571914029.306:3004254' will be discarded.");

    audit_read_events(audit_sock, &audit_thread_active);

    char *event = queue_pop(audit_queue);
    assert_string_equal(event, AUDIT_EVENT_B);
    assert_null(queue_pop(audit_queue));

    os_free(event);
    os_free(a1);
    os_free(a2);
    os_free(batch3);
    queue_free(audit_queue);
    audit_queue = old_queue;
}

void test_audit_read_events_too_long_not_pushed(void **state) {
    int *audit_sock = *state;
    w_queue_t *old_queue = audit_queue;
    audit_queue = queue_init(8);

    // The part of A that fit must not be pushed when B starts, and B must not be pushed twice
    char *a1 = audit_line("type=SYSCALL msg=audit(1571914029.306:3004254): ", 60000);
    char *a2 = audit_line("type=EXECVE msg=audit(1571914029.306:3004254): ", 8000);

    expect_value_count(__wrap_atomic_int_get, atomic, &audit_thread_active, 8);
    will_return_count(__wrap_atomic_int_get, 1, 8);
    expect_value(__wrap_atomic_int_get, atomic, &audit_thread_active);
    will_return(__wrap_atomic_int_get, 0);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_audit_batch(*audit_sock, a1);
    expect_audit_batch(*audit_sock, a2);
    expect_audit_batch(*audit_sock, AUDIT_EVENT_B);
    expect_audit_batch(*audit_sock, "no id\n");

    expect_string(__wrap__mwarn, formatted_msg, "(6929): Caching Audit message: event too long. Event with ID: '1571914029.306:3004254' will be discarded.");
    expect_string(__wrap__mwarn, formatted_msg, "(6928): Couldn't get event ID from Audit message. Line: 'no id'.");

    audit_read_events(audit_sock, &audit_thread_active);

    char *event = queue_pop(audit_queue);
    assert_string_equal(event, AUDIT_EVENT_B);
    assert_null(queue_pop(audit_queue));

    os_free(event);
    os_free(a1);
    os_free(a2);
    queue_free(audit_queue);
    audit_queue = old_queue;
}

void test_audit_parse_thread(void **state) {
    audit_parse_thread_active.data = 1;

    expect_value(__wrap_atomic_int_get, atomic, &audit_parse_thread_active);
    will_return(__wrap_atomic_int_get, 1);

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_function_call(__wrap_audit_parse);

    expect_value(__wrap_atomic_int_get, atomic, &audit_parse_thread_active);
    will_return(__wrap_atomic_int_get, 0);

    expect_function_call(__wrap_clean_regex);

    audit_parse_thread();
}

void test_audit_rules_to_realtime(void **state) {
    char error_msg[OS_SIZE_128];
    char error_msg2[OS_SIZE_128];

    // Mutex
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    will_return(__wrap_audit_open, 1);
    will_return(__wrap_audit_get_rule_list, 1);
    will_return(__wrap_audit_close, 1);

    will_return_count(__wrap_search_audit_rule, 0, 4);

    snprintf(error_msg, OS_SIZE_128, FIM_ERROR_WHODATA_ADD_DIRECTORY, "/test0");
    expect_string(__wrap__mwarn, formatted_msg, error_msg);
    snprintf(error_msg2, OS_SIZE_128, FIM_ERROR_WHODATA_ADD_DIRECTORY, "/test1");
    expect_string(__wrap__mwarn, formatted_msg, error_msg2);

    audit_rules_to_realtime();

    // Check that the options have been correctly changed
    if (((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 0))->options & WHODATA_ACTIVE) {
        fail();
    }

    if (((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1))->options & WHODATA_ACTIVE) {
        fail();
    }
}

void test_audit_rules_to_realtime_first_search_audit_rule_fail(void **state) {
    char error_msg[OS_SIZE_128];

    // Mutex inside get_real_path
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    will_return(__wrap_audit_open, 1);
    will_return(__wrap_audit_get_rule_list, 1);
    will_return(__wrap_audit_close, 1);

    will_return(__wrap_search_audit_rule, 1);
    will_return_count(__wrap_search_audit_rule, 0, 2);

    snprintf(error_msg, OS_SIZE_128, FIM_ERROR_WHODATA_ADD_DIRECTORY, "/test1");
    expect_string(__wrap__mwarn, formatted_msg, error_msg);

    audit_rules_to_realtime();

    // Verify that Whodata has been disabled and Realtime enabled for directory 1.
    if (((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1))->options & WHODATA_ACTIVE){
	// Whodata is active; it should have been switched to Realtime.
	fail();
    }else{
	// Whodata is inactive; verify that Realtime was activated.
	if (!(((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1))->options & REALTIME_ACTIVE)){
                // Realtime was not activated.
		fail();
	}
    }

    // Verify that Whodata remains active for directory 0.
    if (!(((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 0))->options & WHODATA_ACTIVE)){
        fail();
    }

}

void test_audit_rules_to_realtime_second_search_audit_rule_fail(void **state) {
    char error_msg[OS_SIZE_128];

    // Mutex inside get_real_path
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    will_return(__wrap_audit_open, 1);
    will_return(__wrap_audit_get_rule_list, 1);
    will_return(__wrap_audit_close, 1);

    will_return_count(__wrap_search_audit_rule, 0, 2);
    will_return(__wrap_search_audit_rule, 1);

    snprintf(error_msg, OS_SIZE_128, FIM_ERROR_WHODATA_ADD_DIRECTORY, "/test0");
    expect_string(__wrap__mwarn, formatted_msg, error_msg);

    audit_rules_to_realtime();

    // Verify that Whodata has been disabled and Realtime enabled for directory 0.
    if (((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 0))->options & WHODATA_ACTIVE){
	// Whodata is active; it should have been switched to Realtime.
	fail();
    }else{
	// Whodata is inactive; verify that Realtime was activated.
	if (!(((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 0))->options & REALTIME_ACTIVE)){
                // Realtime was not activated.
		fail();
	}
    }

   // Verify that Whodata remains active for directory 1.
    if (!(((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1))->options & WHODATA_ACTIVE)){
        fail();
    }
}

void test_audit_create_rules_file(void **state) {
    expect_string(__wrap_wfopen, path, AUDIT_RULES_FILE);
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    // Mutex inside get_real_path
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__mdebug2, formatted_msg, "(6365): Added directory '/test0' to audit rules file.");

    expect_any(__wrap_fprintf, __stream);
    expect_string(__wrap_fprintf, formatted_msg, "-w /test0 -p wa -k wazuh_fim\n");
    will_return(__wrap_fprintf, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6365): Added directory '/test1' to audit rules file.");

    expect_any(__wrap_fprintf, __stream);
    expect_string(__wrap_fprintf, formatted_msg, "-w /test1 -p wa -k wazuh_fim\n");
    will_return(__wrap_fprintf, 0);

    expect_any(__wrap_fclose, _File);
    will_return(__wrap_fclose, 0);

    expect_abspath(AUDIT_RULES_FILE, 0);

    expect_string(__wrap_symlink, path1, AUDIT_RULES_FILE);
    expect_string(__wrap_symlink, path2, AUDIT_RULES_LINK);
    will_return(__wrap_symlink, 1);

    expect_string(__wrap__minfo, formatted_msg, "(6045): Created audit rules file, due to audit immutable mode rules will be loaded in the next reboot.");

    audit_create_rules_file();
}

void test_audit_create_rules_file_fopen_fail(void **state) {
    char error_msg[OS_SIZE_128];

    expect_string(__wrap_wfopen, path, AUDIT_RULES_FILE);
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 0);

    snprintf(error_msg, OS_SIZE_128, FOPEN_ERROR, AUDIT_RULES_FILE, errno, strerror(errno));
    expect_string(__wrap__merror, formatted_msg, error_msg);

    audit_create_rules_file();
}

void test_audit_create_rules_file_fclose_fail(void **state) {
    char error_msg[OS_SIZE_128];

    expect_string(__wrap_wfopen, path, AUDIT_RULES_FILE);
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    // Mutex inside get_real_path
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__mdebug2, formatted_msg, "(6365): Added directory '/test0' to audit rules file.");

    expect_any(__wrap_fprintf, __stream);
    expect_string(__wrap_fprintf, formatted_msg, "-w /test0 -p wa -k wazuh_fim\n");
    will_return(__wrap_fprintf, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6365): Added directory '/test1' to audit rules file.");

    expect_any(__wrap_fprintf, __stream);
    expect_string(__wrap_fprintf, formatted_msg, "-w /test1 -p wa -k wazuh_fim\n");
    will_return(__wrap_fprintf, 0);

    expect_any(__wrap_fclose, _File);
    will_return(__wrap_fclose, 1);

    snprintf(error_msg, OS_SIZE_128, FCLOSE_ERROR, AUDIT_RULES_FILE, errno, strerror(errno));
    expect_string(__wrap__merror, formatted_msg, error_msg);

    audit_create_rules_file();
}

void test_audit_create_rules_file_symlink_exist(void **state) {
    expect_string(__wrap_wfopen, path, AUDIT_RULES_FILE);
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    // Mutex inside get_real_path
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__mdebug2, formatted_msg, "(6365): Added directory '/test0' to audit rules file.");

    expect_any(__wrap_fprintf, __stream);
    expect_string(__wrap_fprintf, formatted_msg, "-w /test0 -p wa -k wazuh_fim\n");
    will_return(__wrap_fprintf, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6365): Added directory '/test1' to audit rules file.");

    expect_any(__wrap_fprintf, __stream);
    expect_string(__wrap_fprintf, formatted_msg, "-w /test1 -p wa -k wazuh_fim\n");
    will_return(__wrap_fprintf, 0);

    expect_any(__wrap_fclose, _File);
    will_return(__wrap_fclose, 0);

    expect_abspath(AUDIT_RULES_FILE, 0);

    expect_string(__wrap_symlink, path1, AUDIT_RULES_FILE);
    expect_string(__wrap_symlink, path2, AUDIT_RULES_LINK);
    will_return(__wrap_symlink, -1);

    errno = EEXIST;

    expect_string(__wrap_unlink, file, AUDIT_RULES_LINK);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_symlink, path1, AUDIT_RULES_FILE);
    expect_string(__wrap_symlink, path2, AUDIT_RULES_LINK);
    will_return(__wrap_symlink, 0);

    expect_string(__wrap__minfo, formatted_msg, "(6045): Created audit rules file, due to audit immutable mode rules will be loaded in the next reboot.");

    audit_create_rules_file();
}

void test_audit_create_rules_file_unlink_fail(void **state) {
    char error_msg[OS_SIZE_128];

    expect_string(__wrap_wfopen, path, AUDIT_RULES_FILE);
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    // Mutex inside get_real_path
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__mdebug2, formatted_msg, "(6365): Added directory '/test0' to audit rules file.");

    expect_any(__wrap_fprintf, __stream);
    expect_string(__wrap_fprintf, formatted_msg, "-w /test0 -p wa -k wazuh_fim\n");
    will_return(__wrap_fprintf, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6365): Added directory '/test1' to audit rules file.");

    expect_any(__wrap_fprintf, __stream);
    expect_string(__wrap_fprintf, formatted_msg, "-w /test1 -p wa -k wazuh_fim\n");
    will_return(__wrap_fprintf, 0);

    expect_any(__wrap_fclose, _File);
    will_return(__wrap_fclose, 0);

    expect_abspath(AUDIT_RULES_FILE, 0);

    expect_string(__wrap_symlink, path1, AUDIT_RULES_FILE);
    expect_string(__wrap_symlink, path2, AUDIT_RULES_LINK);
    will_return(__wrap_symlink, -1);

    errno = EEXIST;

    expect_string(__wrap_unlink, file, AUDIT_RULES_LINK);
    will_return(__wrap_unlink, -1);

    snprintf(error_msg, OS_SIZE_128, UNLINK_ERROR, AUDIT_RULES_LINK, errno, strerror(errno));
    expect_string(__wrap__merror, formatted_msg, error_msg);

    audit_create_rules_file();
}

void test_audit_create_rules_file_symlink_fail(void **state) {
    char error_msg[OS_SIZE_256];

    expect_string(__wrap_wfopen, path, AUDIT_RULES_FILE);
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    // Mutex inside get_real_path
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__mdebug2, formatted_msg, "(6365): Added directory '/test0' to audit rules file.");

    expect_any(__wrap_fprintf, __stream);
    expect_string(__wrap_fprintf, formatted_msg, "-w /test0 -p wa -k wazuh_fim\n");
    will_return(__wrap_fprintf, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6365): Added directory '/test1' to audit rules file.");

    expect_any(__wrap_fprintf, __stream);
    expect_string(__wrap_fprintf, formatted_msg, "-w /test1 -p wa -k wazuh_fim\n");
    will_return(__wrap_fprintf, 0);

    expect_any(__wrap_fclose, _File);
    will_return(__wrap_fclose, 0);

    expect_abspath(AUDIT_RULES_FILE, 0);

    expect_string(__wrap_symlink, path1, AUDIT_RULES_FILE);
    expect_string(__wrap_symlink, path2, AUDIT_RULES_LINK);
    will_return(__wrap_symlink, -1);

    errno = 1;

    snprintf(error_msg, OS_SIZE_256, LINK_ERROR, AUDIT_RULES_LINK, AUDIT_RULES_FILE, errno, strerror(errno));
    expect_string(__wrap__merror, formatted_msg, error_msg);

    audit_create_rules_file();
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_get_audit_version_code),
        cmocka_unit_test(test_get_audit_version_code_out_code_null),
        cmocka_unit_test(test_get_audit_version_code_popen_fail),
        cmocka_unit_test(test_get_audit_version_code_fscanf_fail),
        cmocka_unit_test(test_get_audit_version_code_wrong_version),
        cmocka_unit_test(test_get_audit_version_code_short_version),
        cmocka_unit_test(test_check_auditd_enabled_success),
        cmocka_unit_test(test_check_auditd_enabled_openproc_error),
        cmocka_unit_test(test_check_auditd_enabled_readproc_error),
        cmocka_unit_test(test_init_auditd_socket_success),
        cmocka_unit_test(test_init_auditd_socket_failure),
        cmocka_unit_test(test_set_auditd_config_wrong_audit_version),
        cmocka_unit_test_teardown(test_set_auditd_config_audit2_plugin_created, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit3_plugin_created, teardown_audit_wrappers),
        cmocka_unit_test(test_set_auditd_config_audit_socket_not_created),
        cmocka_unit_test(test_set_auditd_config_audit_socket_not_created_restart),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_already_removed, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_wait_listener, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_no_listener, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_stop_error, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_stop_error_restart_error, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_stop_error_restart_error_running, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit403_socket_stale_restart, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit404_socket_probed, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_proc_read_error, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_unknown_version, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_auditd_keeps_running, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_probe_error, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_unlink_error, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_start_error, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_start_error_running, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_restart_unlink_error_start_error, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit4_socket_live, teardown_audit_wrappers),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_socket_stale_no_restart, teardown_audit_wrappers),
        cmocka_unit_test(test_set_auditd_config_audit_plugin_tampered_configuration),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_plugin_not_created, teardown_audit_wrappers),
        cmocka_unit_test(test_set_auditd_config_audit_plugin_not_created_fopen_error),
        cmocka_unit_test_teardown(test_set_auditd_config_audit_plugin_not_created_staging_unlink_error, teardown_audit_wrappers),
        cmocka_unit_test(test_set_auditd_config_audit_plugin_not_created_fclose_error),
        cmocka_unit_test(test_set_auditd_config_audit_plugin_not_created_recreate_hardlink),
        cmocka_unit_test(test_set_auditd_config_audit_plugin_not_created_recreate_hardlink_restart),
        cmocka_unit_test(test_set_auditd_config_audit_plugin_not_created_recreate_hardlink_error),
        cmocka_unit_test(test_set_auditd_config_audit_plugin_not_created_recreate_hardlink_unlink_error),
        cmocka_unit_test_teardown(test_audit_get_id, free_string),
        cmocka_unit_test(test_audit_get_id_begin_error),
        cmocka_unit_test(test_audit_get_id_end_error),
        cmocka_unit_test(test_init_regex),
        cmocka_unit_test_setup_teardown(test_audit_read_events_select_error, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test_setup_teardown(test_audit_read_events_select_case_0, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test_setup_teardown(test_audit_read_events_select_success_recv_error_audit_connection_closed, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test_setup_teardown(test_audit_read_events_select_success_recv_error_audit_reconnect, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test(test_audit_reconnect_with_retries_success),
        cmocka_unit_test(test_audit_reconnect_with_retries_exhausted),
        cmocka_unit_test_setup_teardown(test_audit_read_events_select_success_recv_success, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test_setup_teardown(test_audit_read_events_select_success_recv_success_no_endline, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test_setup_teardown(test_audit_read_events_select_success_recv_success_no_id, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test_setup_teardown(test_audit_read_events_select_success_recv_success_too_long, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test_setup_teardown(test_audit_read_events_select_success_recv_success_cache_boundary, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test_setup_teardown(test_audit_read_events_too_long_keeps_next_event, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test_setup_teardown(test_audit_read_events_too_long_not_pushed, test_audit_read_events_setup, test_audit_read_events_teardown),
        cmocka_unit_test(test_audit_parse_thread),
        cmocka_unit_test_setup_teardown(test_audit_rules_to_realtime, setup_syscheck_dir_links, teardown_rules_to_realtime),
        cmocka_unit_test_setup_teardown(test_audit_rules_to_realtime_first_search_audit_rule_fail, setup_syscheck_dir_links, teardown_rules_to_realtime),
        cmocka_unit_test_setup_teardown(test_audit_rules_to_realtime_second_search_audit_rule_fail, setup_syscheck_dir_links, teardown_rules_to_realtime),
        cmocka_unit_test_setup_teardown(test_audit_create_rules_file, setup_syscheck_dir_links, teardown_syscheck_dir_links),
        cmocka_unit_test_setup_teardown(test_audit_create_rules_file_fopen_fail, setup_syscheck_dir_links, teardown_syscheck_dir_links),
        cmocka_unit_test_setup_teardown(test_audit_create_rules_file_fclose_fail, setup_syscheck_dir_links, teardown_syscheck_dir_links),
        cmocka_unit_test_setup_teardown(test_audit_create_rules_file_symlink_exist, setup_syscheck_dir_links, teardown_syscheck_dir_links),
        cmocka_unit_test_setup_teardown(test_audit_create_rules_file_unlink_fail, setup_syscheck_dir_links, teardown_syscheck_dir_links),
        cmocka_unit_test_setup_teardown(test_audit_create_rules_file_symlink_fail, setup_syscheck_dir_links, teardown_syscheck_dir_links),
        };

    return cmocka_run_group_tests(tests, setup_group, teardown_group);
}
