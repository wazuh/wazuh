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

#include "wrappers/common.h"
#include "syscheck.h"
#include "../../../syscheckd/src/whodata/syscheck_audit.h"

#include "wrappers/externals/procpc/readproc_wrappers.h"
#include "wrappers/libc/stdio_wrappers.h"
#include "wrappers/libc/stdlib_wrappers.h"
#include "wrappers/posix/stat_wrappers.h"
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
#define PLUGINS_OLD_DIR_AUDISP      "/etc/audisp/plugins.d"
#define PLUGINS_DIR_AUDIT           "/etc/audit/plugins.d"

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

/* On failure these set the errno the test queued, so the logged message does not depend on what
   ran before. open() is also called for real by code other tests exercise (realtime), so only the
   audit plugin directories are mocked. */
extern int __real_open(const char *path, int flags, ...);

int __wrap_open(const char *path, int flags, ...) {
    int ret;

    if (strncmp(path, "/etc/audit/", 11) != 0 && strncmp(path, "/etc/audisp/", 12) != 0) {
        va_list args;
        va_start(args, flags);
        const mode_t mode = (flags & O_CREAT) ? va_arg(args, mode_t) : 0;
        va_end(args);
        return __real_open(path, flags, mode);
    }

    check_expected(path);
    check_expected(flags);
    ret = mock();
    if (ret < 0) {
        errno = mock();
    }
    return ret;
}

int __wrap_fchown(int fd, uid_t owner, gid_t group) {
    int ret;

    check_expected(fd);
    check_expected(owner);
    check_expected(group);
    ret = mock();
    if (ret < 0) {
        errno = mock();
    }
    return ret;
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
    assert_int_equal(ret, -1);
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


/* Copies of the audisp plugin configuration templates defined in syscheck_audit.c, so the tests can
   pass a concrete one to set_auditd_config_template(). */
#define AUDISP_CONFIGURATION_0_TPL "active = yes\ndirection = out\npath = builtin_af_unix\n" \
                                   "type = builtin\nargs = 0640 %s\nformat = string\n"
#define AUDISP_CONFIGURATION_1_TPL "active = yes\ndirection = out\npath = /sbin/audisp-af_unix\n" \
                                   "type = always\nargs = 0640 %s\nformat = string\n"
#define AUDISP_CONFIGURATION_2_TPL "active = yes\ndirection = out\npath = /sbin/audisp-af_unix\n" \
                                   "type = always\nargs = 0640 %s string\nformat = binary\n"


static void expect_audit_version(const char *version_output, const char *debug_msg) {
    FILE *fp = tmpfile_with_content(version_output);

    expect_popen("auditctl -v 2>/dev/null", "r", fp);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
}

static void expect_audit_plugins_dir(void) {
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);
}

void test_audisp_get_candidates_audit_3_1_5_prefers_format_propagation(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {NULL};
    const char *plugin_dir = NULL;
    int count;

    expect_audit_plugins_dir();
    expect_audit_version("auditctl version 3.1.5\n", "Audit version detected: 3.1.5");

    count = audisp_get_candidates(&plugin_dir, templates, MAX_AUDISP_CANDIDATES);

    assert_int_equal(count, 2);
    assert_string_equal(plugin_dir, "/etc/audit/plugins.d");
    assert_string_equal(templates[0], AUDISP_CONFIGURATION_2_TPL);
    // Vendor rebuilds of 3.1.5 without the format propagation need the two argument form
    assert_string_equal(templates[1], AUDISP_CONFIGURATION_1_TPL);
}

void test_audisp_get_candidates_audit_3_1_2_prefers_two_arguments(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {NULL};
    const char *plugin_dir = NULL;
    int count;

    expect_audit_plugins_dir();
    expect_audit_version("auditctl version 3.1.2\n", "Audit version detected: 3.1.2");

    count = audisp_get_candidates(&plugin_dir, templates, MAX_AUDISP_CANDIDATES);

    assert_int_equal(count, 2);
    assert_string_equal(templates[0], AUDISP_CONFIGURATION_1_TPL);
    assert_string_equal(templates[1], AUDISP_CONFIGURATION_2_TPL);
}

void test_audisp_get_candidates_audit_3_0_6_prefers_builtin(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {NULL};
    const char *plugin_dir = NULL;
    int count;

    expect_audit_plugins_dir();
    expect_audit_version("auditctl version 3.0.6\n", "Audit version detected: 3.0.6");

    count = audisp_get_candidates(&plugin_dir, templates, MAX_AUDISP_CANDIDATES);

    // /sbin/audisp-af_unix does not exist before 3.1.1, so there is no fallback worth probing
    assert_int_equal(count, 1);
    assert_string_equal(templates[0], AUDISP_CONFIGURATION_0_TPL);
    assert_null(templates[1]);
}

void test_audisp_get_candidates_audit_4_0_0_prefers_two_arguments(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {NULL};
    const char *plugin_dir = NULL;
    int count;

    expect_audit_plugins_dir();
    expect_audit_version("auditctl version 4.0.0\n", "Audit version detected: 4.0.0");

    count = audisp_get_candidates(&plugin_dir, templates, MAX_AUDISP_CANDIDATES);

    assert_int_equal(count, 2);
    assert_string_equal(templates[0], AUDISP_CONFIGURATION_1_TPL);
    assert_string_equal(templates[1], AUDISP_CONFIGURATION_2_TPL);
}

void test_audisp_get_candidates_audit_4_0_3_prefers_format_propagation(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {NULL};
    const char *plugin_dir = NULL;
    int count;

    expect_audit_plugins_dir();
    expect_audit_version("auditctl version 4.0.3\n", "Audit version detected: 4.0.3");

    count = audisp_get_candidates(&plugin_dir, templates, MAX_AUDISP_CANDIDATES);

    assert_int_equal(count, 2);
    assert_string_equal(templates[0], AUDISP_CONFIGURATION_2_TPL);
    assert_string_equal(templates[1], AUDISP_CONFIGURATION_1_TPL);
}

void test_audisp_get_candidates_unknown_version(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {NULL};
    const char *plugin_dir = NULL;
    int count;

    expect_audit_plugins_dir();
    expect_popen("auditctl -v 2>/dev/null", "r", NULL);
    expect_string(__wrap__mdebug2, formatted_msg, "Could not get audit version code. Using default configuration.");

    count = audisp_get_candidates(&plugin_dir, templates, MAX_AUDISP_CANDIDATES);

    assert_int_equal(count, 2);
    assert_string_equal(templates[0], AUDISP_CONFIGURATION_2_TPL);
    assert_string_equal(templates[1], AUDISP_CONFIGURATION_1_TPL);
}

void test_audisp_get_candidates_audit2_dir(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {NULL};
    const char *plugin_dir = NULL;
    int count;

    // Not Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 1);
    // Audit 2
    expect_string(__wrap_IsDir, file, "/etc/audisp/plugins.d");
    will_return(__wrap_IsDir, 0);

    count = audisp_get_candidates(&plugin_dir, templates, MAX_AUDISP_CANDIDATES);

    assert_int_equal(count, 1);
    assert_string_equal(plugin_dir, "/etc/audisp/plugins.d");
    assert_string_equal(templates[0], AUDISP_CONFIGURATION_0_TPL);
}

void test_audisp_get_candidates_no_plugins_dir(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {NULL};
    const char *plugin_dir = NULL;
    int count;

    // Not Audit 3
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 1);
    // Not Audit 2
    expect_string(__wrap_IsDir, file, "/etc/audisp/plugins.d");
    will_return(__wrap_IsDir, 1);

    count = audisp_get_candidates(&plugin_dir, templates, MAX_AUDISP_CANDIDATES);

    assert_int_equal(count, 0);
    assert_null(plugin_dir);
}

void test_audisp_get_candidates_honours_max(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {NULL};
    const char *plugin_dir = NULL;
    int count;

    expect_audit_plugins_dir();
    expect_audit_version("auditctl version 3.1.5\n", "Audit version detected: 3.1.5");

    // The version would yield two candidates, but only one fits
    count = audisp_get_candidates(&plugin_dir, templates, 1);

    assert_int_equal(count, 1);
    assert_string_equal(templates[0], AUDISP_CONFIGURATION_2_TPL);
    assert_null(templates[1]);
}

/* Helpers for the probe tests: the mock queues below mirror what configure_and_connect_audit_socket()
   walks through for each candidate it tries. */

static void expect_audit_socket_connect(int ret) {
    expect_any(__wrap_OS_ConnectUnixDomain, path);
    expect_any(__wrap_OS_ConnectUnixDomain, type);
    expect_any(__wrap_OS_ConnectUnixDomain, max_msg_size);
    will_return(__wrap_OS_ConnectUnixDomain, ret);
}

/* Derived from the real constants in syscheck_audit.h: a timeout is a full sweep of the polling
   window. The usleep() calls in between are ignored, since how often it polls is an
   implementation detail. */
#define AUDIT_SOCKET_POLL_ATTEMPTS (AUDIT_SOCKET_WAIT_MS / AUDIT_SOCKET_POLL_MS)

static void expect_wait_for_audit_socket(int found) {
    int i;

    if (found) {
        expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
        will_return(__wrap_IsSocket, 0);
        return;
    }

    for (i = 0; i < AUDIT_SOCKET_POLL_ATTEMPTS; i++) {
        expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
        will_return(__wrap_IsSocket, 1);
    }

}

/* audisp_restrict_permissions(): the plugin file is opened without following links and fixed
   through that descriptor. */
#define AUDISP_FD 7
#define AUDISP_OPEN_FLAGS (O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)

static void expect_audisp_open(const char *audisp_path, int ret, int error) {
    expect_string(__wrap_open, path, audisp_path);
    expect_value(__wrap_open, flags, AUDISP_OPEN_FLAGS);
    will_return(__wrap_open, ret);
    if (ret < 0) {
        will_return(__wrap_open, error);
    }
}

/* expect_fstat_stat() needs its struct alive until the call, which comes after the helper that
   queued it returns: a few rotating slots cover every call a test queues. */
static struct stat audisp_fstat_slots[8];
static unsigned audisp_fstat_next;

static void expect_audisp_fstat(mode_t mode, uid_t uid, gid_t gid, int ret) {
    struct stat *st = &audisp_fstat_slots[audisp_fstat_next++ % 8];

    memset(st, 0, sizeof(*st));
    st->st_mode = mode;
    st->st_uid = uid;
    st->st_gid = gid;
    st->st_nlink = 1;
    expect_fstat_stat(AUDISP_FD, st, ret);
}

/* Logged for each change that succeeded. expect_string() keeps the pointer, so the message lives in a
   rotating slot too. */
static char audisp_changed_slots[4][OS_SIZE_1024];
static unsigned audisp_changed_next;

/* At info level for a file found on disk, at debug level right after the agent wrote it */
static void expect_audisp_change_logged(const char *msg, bool written) {
    if (written) {
        expect_string(__wrap__mdebug1, formatted_msg, msg);
    } else {
        expect_string(__wrap__minfo, formatted_msg, msg);
    }
}

static void expect_audisp_owner_changed(const char *audisp_path, uid_t uid, gid_t gid, bool written) {
    char *msg = audisp_changed_slots[audisp_changed_next++ % 4];

    snprintf(msg, OS_SIZE_1024, FIM_AUDIT_PLUGIN_OWNER, audisp_path, (unsigned)uid, (unsigned)gid);
    expect_audisp_change_logged(msg, written);
}

static void expect_audisp_mode_changed(const char *audisp_path, mode_t found, mode_t expected, bool written) {
    char *msg = audisp_changed_slots[audisp_changed_next++ % 4];

    snprintf(msg, OS_SIZE_1024, FIM_AUDIT_PLUGIN_MODE, audisp_path, (unsigned)(found & 07777), (unsigned)expected);
    expect_audisp_change_logged(msg, written);
}

/* Matches a logged message by its start, for one whose end depends on errno */
static int check_starts_with(const LargestIntegralType value, const LargestIntegralType prefix) {
    return strncmp((const char *)value, (const char *)prefix, strlen((const char *)prefix)) == 0;
}

static void expect_audisp_fchown(int ret, int error) {
    expect_value(__wrap_fchown, fd, AUDISP_FD);
    expect_value(__wrap_fchown, owner, 0);
    expect_value(__wrap_fchown, group, 0);
    will_return(__wrap_fchown, ret);
    if (ret < 0) {
        will_return(__wrap_fchown, error);
    }
}

static void expect_audisp_fchmod(mode_t mode, int ret) {
    expect_value(__wrap_fchmod, fd, AUDISP_FD);
    expect_value(__wrap_fchmod, mode, mode);
    will_return(__wrap_fchmod, ret);
}

/* A regular file found with the given mode and group (owner root): chowned only when the group is not
   root, chmodded only when the mode goes beyond 0640 (to the given expected mode). */
static void expect_audisp_permissions_logged(const char *audisp_path, mode_t found, gid_t gid, mode_t expected,
                                            bool written) {
    expect_audisp_open(audisp_path, AUDISP_FD, 0);
    expect_audisp_fstat(found, 0, gid, 0);
    if (gid != 0) {
        expect_audisp_fchown(0, 0);
        expect_audisp_owner_changed(audisp_path, 0, gid, written);
    }
    if ((found & 07777) != expected) {
        expect_audisp_fchmod(expected, 0);
        expect_audisp_mode_changed(audisp_path, found, expected, written);
    }
    expect_value(__wrap_close, fd, AUDISP_FD);
}

/* A file found on disk: changes logged at info level */
static void expect_audisp_permissions(const char *audisp_path, mode_t found, gid_t gid, mode_t expected) {
    expect_audisp_permissions_logged(audisp_path, found, gid, expected, false);
}

/* Already compliant: neither fchown() nor fchmod() */
static void expect_audisp_permissions_checked(const char *audisp_path) {
    expect_audisp_permissions(audisp_path, S_IFREG | 0640, 0, 0640);
}

/* A candidate that is not on disk yet: it gets written, its permissions fixed (found_mode is
   what the write left) and Auditd restarted. */
static void expect_candidate_written_as(int restart_ret, mode_t found_mode, gid_t found_gid, mode_t expected_mode) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";

    expect_abspath(AUDIT_SOCKET, 1);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audisp_path);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "0000000000000000000000000000000000000000");
    will_return(__wrap_OS_SHA1_File, -1);

    expect_string(__wrap__minfo, formatted_msg,
                  "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    expect_string(__wrap_unlink, file, audisp_path);
    will_return(__wrap_unlink, 0);
    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    expect_abspath(AUDIT_CONF_FILE, 1);

    expect_string(__wrap_wfopen, path, "tmp/af_wazuh.conf");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audisp_path);
    will_return(__wrap_OS_MoveFile, 0);
    expect_audisp_permissions_logged(audisp_path, found_mode, found_gid, expected_mode, true);

    expect_string(__wrap__minfo, formatted_msg,
                  "(6025): Audit plugin configuration (/etc/audit/plugins.d/af_wazuh.conf) was modified. "
                  "Restarting Auditd service.");

    will_return(__wrap_audit_restart, restart_ret);
}

static void expect_candidate_written(int restart_ret) {
    expect_candidate_written_as(restart_ret, S_IFREG | 0640, 0, 0640);
}

void test_audisp_configuration_is_known_matches_a_template(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {AUDISP_CONFIGURATION_2_TPL, AUDISP_CONFIGURATION_1_TPL};
    int ret;

    expect_string(__wrap_OS_SHA1_File, fname, "/etc/audit/plugins.d/af_wazuh.conf");
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "1111111111111111111111111111111111111111");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_abspath(AUDIT_SOCKET, 1);

    // The first template does not match what is on disk, the second one does
    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "2222222222222222222222222222222222222222");
    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "1111111111111111111111111111111111111111");

    ret = audisp_configuration_is_known(PLUGINS_DIR_AUDIT, templates, 2);

    assert_int_equal(ret, 1);
}

void test_audisp_configuration_is_known_rejects_unknown_file(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {AUDISP_CONFIGURATION_2_TPL, AUDISP_CONFIGURATION_1_TPL};
    int ret;

    // A tampered or outdated file matches no known template and must be rewritten
    expect_string(__wrap_OS_SHA1_File, fname, "/etc/audit/plugins.d/af_wazuh.conf");
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "9999999999999999999999999999999999999999");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_abspath(AUDIT_SOCKET, 1);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "2222222222222222222222222222222222222222");
    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "1111111111111111111111111111111111111111");

    ret = audisp_configuration_is_known(PLUGINS_DIR_AUDIT, templates, 2);

    assert_int_equal(ret, 0);
}

void test_audisp_configuration_is_known_no_file(void **state) {
    const char *templates[MAX_AUDISP_CANDIDATES] = {AUDISP_CONFIGURATION_2_TPL, AUDISP_CONFIGURATION_1_TPL};
    int ret;

    expect_string(__wrap_OS_SHA1_File, fname, "/etc/audit/plugins.d/af_wazuh.conf");
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "0000000000000000000000000000000000000000");
    will_return(__wrap_OS_SHA1_File, -1);

    ret = audisp_configuration_is_known(PLUGINS_DIR_AUDIT, templates, 2);

    assert_int_equal(ret, 0);
}

void test_configure_and_connect_audit_socket_no_plugins_dir(void **state) {
    int ret;

    // Neither plugins directory exists: nothing to configure, just try the socket
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 1);
    expect_string(__wrap_IsDir, file, "/etc/audisp/plugins.d");
    will_return(__wrap_IsDir, 1);

    expect_audit_socket_connect(124);

    ret = configure_and_connect_audit_socket();

    assert_int_equal(ret, 124);
}

void test_configure_and_connect_audit_socket_removes_stale_socket(void **state) {
    int ret;

    syscheck.restart_audit = 1;

    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);
    expect_audit_version("auditctl version 3.1.2\n", "Audit version detected: 3.1.2");

    // The socket is there but nobody is listening: it must be removed, otherwise the probe would
    // believe the candidate took effect without ever applying it
    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);

    // A single refusal is not enough: the connection is retried before deeming the socket stale
    expect_audit_socket_connect(-1);
    expect_audit_socket_connect(-1);
    expect_audit_socket_connect(-1);
    expect_function_calls(__wrap_usleep, AUDIT_SOCKET_CONNECT_RETRIES - 1);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    expect_candidate_written(0);
    expect_wait_for_audit_socket(1);
    expect_audit_socket_connect(77);

    ret = configure_and_connect_audit_socket();

    assert_int_equal(ret, 77);
}

void test_configure_and_connect_audit_socket_keeps_socket_when_restart_disabled(void **state) {
    int ret;

    // Auditd cannot be restarted, so a socket removed here could never be recreated. Any call to
    // __wrap_unlink in this test is unexpected and makes cmocka fail, which is the point.
    syscheck.restart_audit = 0;

    // A version with a single candidate keeps the probe short
    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);
    expect_audit_version("auditctl version 3.0.6\n", "Audit version detected: 3.0.6");

    // The socket is there but refuses every attempt
    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);
    expect_audit_socket_connect(-1);
    expect_audit_socket_connect(-1);
    expect_audit_socket_connect(-1);

    // The configuration on disk already matches, so nothing is written
    expect_abspath(AUDIT_SOCKET, 1);
    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    expect_string(__wrap_OS_SHA1_File, fname, "/etc/audit/plugins.d/af_wazuh.conf");
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    will_return(__wrap_OS_SHA1_File, 0);
    expect_audisp_permissions_checked("/etc/audit/plugins.d/af_wazuh.conf");
    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);

    // wait_for_audit_socket() sees the socket that was never removed
    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);

    expect_audit_socket_connect(-1);
    expect_audit_socket_connect(-1);
    expect_audit_socket_connect(-1);

    ignore_function_calls(__wrap_usleep);

    expect_string(__wrap__merror, formatted_msg, "(6636): Cannot connect to socket 'var/audit/socket'.");

    ret = configure_and_connect_audit_socket();

    assert_int_equal(ret, -1);

    syscheck.restart_audit = 1;
}

void test_configure_and_connect_audit_socket_probes_fallback(void **state) {
    int ret;

    syscheck.restart_audit = 1;
    ignore_function_calls(__wrap_usleep);

    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);
    expect_audit_version("auditctl version 3.1.5\n", "Audit version detected: 3.1.5");

    // No socket in place
    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 1);

    // The configuration expected for this version does not bring the socket up
    expect_candidate_written(0);
    expect_wait_for_audit_socket(0);

    // The fallback does
    expect_string(__wrap__mdebug1, formatted_msg,
                  "Could not establish the who-data socket 'var/audit/socket' with the current "
                  "audisp plugin configuration. Trying an alternative one.");
    expect_candidate_written(0);
    expect_wait_for_audit_socket(1);
    expect_audit_socket_connect(88);

    expect_string(__wrap__minfo, formatted_msg,
                  "(6054): The audisp plugin configuration expected for the installed audit version "
                  "did not create the socket 'var/audit/socket'. Who-data started with an "
                  "alternative plugin configuration.");

    ret = configure_and_connect_audit_socket();

    assert_int_equal(ret, 88);
}

void test_configure_and_connect_audit_socket_all_candidates_fail(void **state) {
    int ret;

    syscheck.restart_audit = 1;
    ignore_function_calls(__wrap_usleep);

    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);
    expect_audit_version("auditctl version 3.1.5\n", "Audit version detected: 3.1.5");

    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 1);

    expect_candidate_written(0);
    expect_wait_for_audit_socket(0);

    expect_string(__wrap__mdebug1, formatted_msg,
                  "Could not establish the who-data socket 'var/audit/socket' with the current "
                  "audisp plugin configuration. Trying an alternative one.");
    expect_candidate_written(0);
    expect_wait_for_audit_socket(0);

    expect_string(__wrap__merror, formatted_msg,
                  "(6636): Cannot connect to socket 'var/audit/socket'.");

    ret = configure_and_connect_audit_socket();

    assert_int_equal(ret, -1);
}

void test_configure_and_connect_audit_socket_keeps_probing_after_write_error(void **state) {
    int ret;

    syscheck.restart_audit = 1;

    expect_string(__wrap_IsDir, file, "/etc/audit/plugins.d");
    will_return(__wrap_IsDir, 0);
    expect_audit_version("auditctl version 3.1.5\n", "Audit version detected: 3.1.5");

    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 1);

    // Auditd fails to restart with the first candidate: the next one must still be tried
    expect_candidate_written(-1);
    expect_string(__wrap__mdebug1, formatted_msg, "(6273): Cannot apply Audit config.");

    // The candidate was never applied, so the message must not claim it produced no socket
    expect_string(__wrap__mdebug1, formatted_msg,
                  "The current audisp plugin configuration could not be applied. Trying an "
                  "alternative one.");
    expect_candidate_written(0);
    expect_wait_for_audit_socket(1);
    expect_audit_socket_connect(99);

    expect_string(__wrap__minfo, formatted_msg,
                  "(6054): The audisp plugin configuration expected for the installed audit version "
                  "did not create the socket 'var/audit/socket'. Who-data started with an "
                  "alternative plugin configuration.");

    ret = configure_and_connect_audit_socket();

    assert_int_equal(ret, 99);
}

void test_set_auditd_config_template_writes_the_given_configuration(void **state) {
    const char *audisp_config = "active = yes\ndirection = out\npath = /sbin/audisp-af_unix\n"
                                "type = always\nargs = 0640 %s\nformat = string\n";
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    expect_abspath(AUDIT_SOCKET, 0);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audisp_path);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    will_return(__wrap_OS_SHA1_File, 0);
    expect_audisp_permissions_checked(audisp_path);

    // Configuration already in place and socket present: nothing to do
    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);

    ret = set_auditd_config_template("/etc/audit/plugins.d", audisp_config);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_audit3_plugin_created(void **state) {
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
    expect_audisp_permissions_checked(audit3_socket);

    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_0_TPL);

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_template_audit2_plugin_created(void **state) {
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
    expect_audisp_permissions_checked(audit2_socket);

    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);

    int ret;
    ret = set_auditd_config_template(PLUGINS_OLD_DIR_AUDISP, AUDISP_CONFIGURATION_0_TPL);

    assert_int_equal(ret, 0);
}


void test_set_auditd_config_template_audit_socket_not_created(void **state) {
    char buffer[OS_SIZE_128] = {0};
    syscheck.restart_audit = 0;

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
    expect_audisp_permissions_checked(audit3_socket);

    snprintf(buffer, OS_SIZE_128, FIM_WARN_AUDIT_SOCKET_NOEXIST, AUDIT_SOCKET);
    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);

    will_return(__wrap_IsSocket, 1);

    expect_string(__wrap__mwarn, formatted_msg, buffer);

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 1);
}


void test_set_auditd_config_template_audit_socket_not_created_restart(void **state) {
    char buffer[OS_SIZE_128] = {0};
    syscheck.restart_audit = 1;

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
    expect_audisp_permissions_checked(audit3_socket);

    snprintf(buffer, OS_SIZE_128, FIM_AUDIT_NOSOCKET, AUDIT_SOCKET);
    expect_string(__wrap__minfo, formatted_msg, buffer);
    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 1);

    will_return(__wrap_audit_restart, 99);

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 99);
}


void test_set_auditd_config_template_audit_plugin_tampered_configuration(void **state) {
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

    expect_string(__wrap_wfopen, path, "tmp/af_wazuh.conf");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Move plugin
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, 0);
    expect_audisp_permissions_checked(audit3_socket);

    expect_string(__wrap__minfo, formatted_msg, "(6025): Audit plugin configuration (/etc/audit/plugins.d/af_wazuh.conf) was modified. Restarting Auditd service.");

    // Restart
    syscheck.restart_audit = 1;
    will_return(__wrap_audit_restart, 99);

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    errno = 0;
    assert_int_equal(ret, 99);
}


void test_set_auditd_config_template_audit_plugin_not_created(void **state) {
    const char *audit3_socket = "/etc/audit/plugins.d/af_wazuh.conf";
    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audit3_socket);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    will_return(__wrap_OS_SHA1_File, -1);

    expect_string(__wrap__minfo, formatted_msg, "(6024): Generating Auditd socket configuration file: 'tmp/af_wazuh.conf'");

    // Plugin not created
    expect_string(__wrap_unlink, file, audit3_socket);
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_unlink, file, AUDIT_SOCKET);
    will_return(__wrap_unlink, 0);

    expect_abspath(AUDIT_SOCKET, 1);
    expect_abspath(AUDIT_CONF_FILE, 1);

    expect_string(__wrap_wfopen, path, "tmp/af_wazuh.conf");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Create plugin
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, 0);
    expect_audisp_permissions_checked(audit3_socket);

    expect_string(__wrap__minfo, formatted_msg, "(6025): Audit plugin configuration (/etc/audit/plugins.d/af_wazuh.conf) was modified. Restarting Auditd service.");

    // Restart
    syscheck.restart_audit = 1;
    will_return(__wrap_audit_restart, 99);

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_2_TPL);

    assert_int_equal(ret, 99);
}


void test_set_auditd_config_template_audit_plugin_not_created_fopen_error(void **state) {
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

    expect_string(__wrap_wfopen, path, "tmp/af_wazuh.conf");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 0);

    expect_string(__wrap__merror, formatted_msg, "(1103): Could not open file 'tmp/af_wazuh.conf' due to [(0)-(Success)].");

    errno = 0;

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_template_audit_plugin_not_created_fclose_error(void **state) {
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

    expect_string(__wrap_wfopen, path, "tmp/af_wazuh.conf");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, -1);

    expect_string(__wrap__merror, formatted_msg, "(1140): Could not close file 'tmp/af_wazuh.conf' due to [(0)-(Success)].");

    errno = 0;

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_template_audit_plugin_not_created_recreate_hardlink(void **state) {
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

    expect_string(__wrap_wfopen, path, "tmp/af_wazuh.conf");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Move plugin
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, 0);
    expect_audisp_permissions_checked(audit3_socket);

    // Do not restart
    syscheck.restart_audit = 0;

    expect_string(__wrap__mwarn, formatted_msg, "(6910): Audit plugin configuration was modified. You need to restart Auditd. Who-data will be disabled.");

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 1);
}


void test_set_auditd_config_template_audit_plugin_not_created_recreate_hardlink_restart(void **state) {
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

    expect_string(__wrap_wfopen, path, "tmp/af_wazuh.conf");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Move plugin
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, 0);
    expect_audisp_permissions_checked(audit3_socket);

    expect_string(__wrap__minfo, formatted_msg, "(6025): Audit plugin configuration (/etc/audit/plugins.d/af_wazuh.conf) was modified. Restarting Auditd service.");

    // Restart
    syscheck.restart_audit = 1;
    will_return(__wrap_audit_restart, 99);

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_2_TPL);

    assert_int_equal(ret, 99);
}


void test_set_auditd_config_template_audit_plugin_not_created_recreate_hardlink_error(void **state) {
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

    expect_string(__wrap_wfopen, path, "tmp/af_wazuh.conf");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Move plugin (fails)
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, -1);

    expect_string(__wrap__merror, formatted_msg, "Failed to move 'tmp/af_wazuh.conf' to '/etc/audit/plugins.d/af_wazuh.conf'");
    // The copy fallback created the file before failing: it is still restricted
    expect_audisp_permissions_logged(audit3_socket, S_IFREG | 0644, 999, 0640, true);

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_2_TPL);

    assert_int_equal(ret, -1);
}


void test_set_auditd_config_template_audit_plugin_not_created_recreate_hardlink_unlink_error(void **state) {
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

    expect_string(__wrap_wfopen, path, "tmp/af_wazuh.conf");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 1);

    will_return(__wrap_fwrite, 256);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    // Move plugin (fails)
    expect_string(__wrap_OS_MoveFile, src, "tmp/af_wazuh.conf");
    expect_string(__wrap_OS_MoveFile, dst, audit3_socket);
    will_return(__wrap_OS_MoveFile, -1);

    expect_string(__wrap__merror, formatted_msg, "Failed to move 'tmp/af_wazuh.conf' to '/etc/audit/plugins.d/af_wazuh.conf'");
    // Nothing was left behind
    expect_audisp_open(audit3_socket, -1, ENOENT);

    int ret;
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_2_TPL);

    assert_int_equal(ret, -1);
}

/* The plugin configuration on disk already matches the template, so set_auditd_config_template()
   only fixes its permissions and checks the socket. */
static void expect_audisp_config_unchanged(const char *audisp_path) {
    expect_abspath(AUDIT_SOCKET, 0);

    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "6e3a100fc85241f04ed9686d37738e7d08086fb4");

    expect_string(__wrap_OS_SHA1_File, fname, audisp_path);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "6e3a100fc85241f04ed9686d37738e7d08086fb4");
    will_return(__wrap_OS_SHA1_File, 0);

    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);
}

void test_set_auditd_config_template_restricts_new_plugin_file(void **state) {
    int ret;

    syscheck.restart_audit = 1;

    // What the agent's umask and group leave on a freshly written file
    expect_candidate_written_as(0, S_IFREG | 0644, 999, 0640);

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_restricts_existing_plugin_file(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // Left by an earlier agent: same content, looser permissions
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_permissions(audisp_path, S_IFREG | 0644, 999, 0640);

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_restricts_audit2_plugin_file(void **state) {
    const char *audisp_path = "/etc/audisp/plugins.d/af_wazuh.conf";
    int ret;

    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_permissions(audisp_path, S_IFREG | 0666, 999, 0640);

    ret = set_auditd_config_template(PLUGINS_OLD_DIR_AUDISP, AUDISP_CONFIGURATION_0_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_keeps_stricter_plugin_file_mode(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // 0600 is within 0640: only the group is fixed
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_permissions(audisp_path, S_IFREG | 0600, 999, 0600);

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_drops_only_extra_plugin_file_bits(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // World-readable but not group-readable: only the bits beyond 0640 go
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_permissions(audisp_path, S_IFREG | 0604, 0, 0600);

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_skips_non_regular_plugin_file(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // Any call to __wrap_fchown or __wrap_fchmod here makes cmocka fail
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_open(audisp_path, AUDISP_FD, 0);
    expect_audisp_fstat(S_IFIFO | 0644, 0, 999, 0);
    expect_value(__wrap_close, fd, AUDISP_FD);

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_skips_plugin_file_symlink(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // O_NOFOLLOW refuses the link: its target is never changed
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_open(audisp_path, -1, ELOOP);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "(6382): The Audit plugin configuration file '/etc/audit/plugins.d/af_wazuh.conf' is a "
                  "symbolic link, its permissions are left as they are.");

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_plugin_file_fstat_error(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_open(audisp_path, AUDISP_FD, 0);
    expect_audisp_fstat(0, 0, 0, -1);
    expect_any(__wrap__mwarn, formatted_msg);
    expect_value(__wrap_close, fd, AUDISP_FD);

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_plugin_file_chown_error(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // Mode already compliant, the owner cannot be changed (immutable file, SELinux denial...)
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_open(audisp_path, AUDISP_FD, 0);
    expect_audisp_fstat(S_IFREG | 0640, 0, 999, 0);
    expect_audisp_fchown(-1, EPERM);
    expect_value(__wrap_close, fd, AUDISP_FD);
    expect_string(__wrap__mwarn, formatted_msg,
                  "(6992): Could not set the owner of the Audit plugin configuration file "
                  "'/etc/audit/plugins.d/af_wazuh.conf' to root:root: Operation not permitted (1). "
                  "Who-data is not affected.");

    // Who-data keeps going: Auditd can still read the file
    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_plugin_file_chmod_error(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // Owner already root, the mode cannot be changed. The shared fchmod() wrapper sets no errno, so
    // only the part of the message that does not depend on it is checked.
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_open(audisp_path, AUDISP_FD, 0);
    expect_audisp_fstat(S_IFREG | 0644, 0, 0, 0);
    expect_audisp_fchmod(0640, -1);
    expect_value(__wrap_close, fd, AUDISP_FD);
    expect_check(__wrap__mwarn, formatted_msg, check_starts_with,
                 cast_to_largest_integral_type("(6993): Could not set the mode of the Audit plugin configuration "
                                               "file '/etc/audit/plugins.d/af_wazuh.conf' to 0640: "));

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_plugin_file_chown_ok_chmod_error(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // The owner is fixed but the mode is not: the owner change and the mode failure are both logged
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_open(audisp_path, AUDISP_FD, 0);
    expect_audisp_fstat(S_IFREG | 0644, 0, 999, 0);
    expect_audisp_fchown(0, 0);
    expect_audisp_owner_changed(audisp_path, 0, 999, false);
    expect_audisp_fchmod(0640, -1);
    expect_value(__wrap_close, fd, AUDISP_FD);
    expect_check(__wrap__mwarn, formatted_msg, check_starts_with,
                 cast_to_largest_integral_type("(6993): Could not set the mode of the Audit plugin configuration "
                                               "file '/etc/audit/plugins.d/af_wazuh.conf' to 0640: "));

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_plugin_file_chown_error_chmod_ok(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // The owner cannot be changed but the mode can: the owner failure and the mode change are both logged
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_open(audisp_path, AUDISP_FD, 0);
    expect_audisp_fstat(S_IFREG | 0644, 0, 999, 0);
    expect_audisp_fchown(-1, EPERM);
    expect_string(__wrap__mwarn, formatted_msg,
                  "(6992): Could not set the owner of the Audit plugin configuration file "
                  "'/etc/audit/plugins.d/af_wazuh.conf' to root:root: Operation not permitted (1). "
                  "Who-data is not affected.");
    expect_audisp_fchmod(0640, 0);
    expect_audisp_mode_changed(audisp_path, 0644, 0640, false);
    expect_value(__wrap_close, fd, AUDISP_FD);

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_configure_and_connect_audit_socket_restricts_known_plugin_file(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    syscheck.restart_audit = 1;

    // Agent upgraded with Auditd running: the socket answers and the file on disk is a known one,
    // so nothing is rewritten, but its permissions are still fixed
    expect_audit_plugins_dir();
    expect_audit_version("auditctl version 3.0.6\n", "Audit version detected: 3.0.6");

    expect_string(__wrap_IsSocket, sock, AUDIT_SOCKET);
    will_return(__wrap_IsSocket, 0);
    expect_audit_socket_connect(55);

    expect_string(__wrap_OS_SHA1_File, fname, audisp_path);
    expect_value(__wrap_OS_SHA1_File, mode, OS_TEXT);
    will_return(__wrap_OS_SHA1_File, "1111111111111111111111111111111111111111");
    will_return(__wrap_OS_SHA1_File, 0);
    expect_abspath(AUDIT_SOCKET, 1);
    expect_any(__wrap_OS_SHA1_Str, str);
    expect_any(__wrap_OS_SHA1_Str, length);
    will_return(__wrap_OS_SHA1_Str, "1111111111111111111111111111111111111111");

    expect_audisp_permissions(audisp_path, S_IFREG | 0644, 999, 0640);

    ret = configure_and_connect_audit_socket();

    assert_int_equal(ret, 55);
}

void test_set_auditd_config_template_restricts_plugin_file_owner(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // Right group and mode, wrong owner
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_open(audisp_path, AUDISP_FD, 0);
    expect_audisp_fstat(S_IFREG | 0640, 1000, 0, 0);
    expect_audisp_fchown(0, 0);
    expect_audisp_owner_changed(audisp_path, 1000, 0, false);
    expect_value(__wrap_close, fd, AUDISP_FD);

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
}

void test_set_auditd_config_template_plugin_file_gone(void **state) {
    const char *audisp_path = "/etc/audit/plugins.d/af_wazuh.conf";
    int ret;

    // Removed between the hash and the check: nothing to restrict, nothing to report
    expect_audisp_config_unchanged(audisp_path);
    expect_audisp_open(audisp_path, -1, ENOENT);

    ret = set_auditd_config_template(PLUGINS_DIR_AUDIT, AUDISP_CONFIGURATION_1_TPL);

    assert_int_equal(ret, 0);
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
    expect_string(__wrap_SendMSG, message, "wazuh: Audit: Connection closed");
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
        cmocka_unit_test(test_audisp_get_candidates_audit_3_1_5_prefers_format_propagation),
        cmocka_unit_test(test_audisp_get_candidates_audit_3_1_2_prefers_two_arguments),
        cmocka_unit_test(test_audisp_get_candidates_audit_3_0_6_prefers_builtin),
        cmocka_unit_test(test_audisp_get_candidates_audit_4_0_0_prefers_two_arguments),
        cmocka_unit_test(test_audisp_get_candidates_audit_4_0_3_prefers_format_propagation),
        cmocka_unit_test(test_audisp_get_candidates_unknown_version),
        cmocka_unit_test(test_audisp_get_candidates_audit2_dir),
        cmocka_unit_test(test_audisp_get_candidates_no_plugins_dir),
        cmocka_unit_test(test_audisp_get_candidates_honours_max),
        cmocka_unit_test(test_set_auditd_config_template_writes_the_given_configuration),
        cmocka_unit_test(test_audisp_configuration_is_known_matches_a_template),
        cmocka_unit_test(test_audisp_configuration_is_known_rejects_unknown_file),
        cmocka_unit_test(test_audisp_configuration_is_known_no_file),
        cmocka_unit_test(test_configure_and_connect_audit_socket_no_plugins_dir),
        cmocka_unit_test(test_configure_and_connect_audit_socket_removes_stale_socket),
        cmocka_unit_test(test_configure_and_connect_audit_socket_keeps_socket_when_restart_disabled),
        cmocka_unit_test(test_configure_and_connect_audit_socket_probes_fallback),
        cmocka_unit_test(test_configure_and_connect_audit_socket_all_candidates_fail),
        cmocka_unit_test(test_configure_and_connect_audit_socket_keeps_probing_after_write_error),
        cmocka_unit_test(test_set_auditd_config_template_audit2_plugin_created),
        cmocka_unit_test(test_set_auditd_config_template_audit3_plugin_created),
        cmocka_unit_test(test_set_auditd_config_template_audit_socket_not_created),
        cmocka_unit_test(test_set_auditd_config_template_audit_socket_not_created_restart),
        cmocka_unit_test(test_set_auditd_config_template_audit_plugin_tampered_configuration),
        cmocka_unit_test(test_set_auditd_config_template_audit_plugin_not_created),
        cmocka_unit_test(test_set_auditd_config_template_audit_plugin_not_created_fopen_error),
        cmocka_unit_test(test_set_auditd_config_template_audit_plugin_not_created_fclose_error),
        cmocka_unit_test(test_set_auditd_config_template_audit_plugin_not_created_recreate_hardlink),
        cmocka_unit_test(test_set_auditd_config_template_audit_plugin_not_created_recreate_hardlink_restart),
        cmocka_unit_test(test_set_auditd_config_template_audit_plugin_not_created_recreate_hardlink_error),
        cmocka_unit_test(test_set_auditd_config_template_audit_plugin_not_created_recreate_hardlink_unlink_error),
        cmocka_unit_test(test_set_auditd_config_template_restricts_new_plugin_file),
        cmocka_unit_test(test_set_auditd_config_template_restricts_existing_plugin_file),
        cmocka_unit_test(test_set_auditd_config_template_restricts_audit2_plugin_file),
        cmocka_unit_test(test_set_auditd_config_template_keeps_stricter_plugin_file_mode),
        cmocka_unit_test(test_set_auditd_config_template_drops_only_extra_plugin_file_bits),
        cmocka_unit_test(test_set_auditd_config_template_skips_non_regular_plugin_file),
        cmocka_unit_test(test_set_auditd_config_template_skips_plugin_file_symlink),
        cmocka_unit_test(test_set_auditd_config_template_plugin_file_fstat_error),
        cmocka_unit_test(test_set_auditd_config_template_plugin_file_chown_error),
        cmocka_unit_test(test_set_auditd_config_template_plugin_file_chmod_error),
        cmocka_unit_test(test_set_auditd_config_template_plugin_file_chown_ok_chmod_error),
        cmocka_unit_test(test_set_auditd_config_template_plugin_file_chown_error_chmod_ok),
        cmocka_unit_test(test_configure_and_connect_audit_socket_restricts_known_plugin_file),
        cmocka_unit_test(test_set_auditd_config_template_restricts_plugin_file_owner),
        cmocka_unit_test(test_set_auditd_config_template_plugin_file_gone),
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
