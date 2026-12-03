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
#include <unistd.h>
#include <sys/stat.h>

#include "shared.h"
#include "agentd.h"
#include "token_bootstrap.h"
#include "enrollment.h"
#include "enrollment_token.h"
#include "https_client.h"
#include "reenroll_secret.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/validate_op_wrappers.h"

/* w_agent_token_bootstrap() runs end to end against real files relative to this binary's
 * working directory (same convention as test_client_conf_ssl_resolution.c): AGENT_ANCHOR_CA,
 * KEYS_FILE and AGENT_ENROLLMENT_TOKEN_FILE are all relative paths, so a real mkdir/fopen here
 * exercises the exact latch/read/write logic production code runs, with nothing to fake at
 * that layer. Only the https_client module boundary
 * (hc_fetch_cacerts/hc_enroll/hc_spki_pinned_certificate) is mocked, mirroring
 * test_https_client_bridge.c's own convention for that same boundary. */

/* Deliberately unlike the fetched body below: the anchor must end up holding the pinned
 * certificate alone, so the two have to be distinguishable. */
#define PINNED_CERT "PINNED-CERT-ONLY"

static hc_config_t g_fetch_config;
static int g_fetch_call_count = 0;
/* libcurl's error text for the next failed request; empty unless a test sets it. */
static const char *g_fetch_transport_error = NULL;
static const char *g_enroll_transport_error = NULL;
static bool g_enroll_request_sent = false;
/* What agent.https_enroll_timeout resolves to for the next bootstrap; 0 leaves the default. */
static uint32_t g_enroll_timeout_override = 0;

uint32_t __wrap_w_enrollment_timeout_ms(void) {
    return g_enroll_timeout_override > 0 ? g_enroll_timeout_override : HC_DEFAULT_ENROLL_TIMEOUT_MS;
}

bool __wrap_hc_fetch_cacerts(const hc_config_t *config, const hc_cacerts_request_t *request,
                             hc_cacerts_result_t *result) {
    (void) request;
    g_fetch_call_count++;

    if (config) {
        g_fetch_config = *config;
    }

    if (result) {
        memset(result, 0, sizeof(*result));
        result->http_code = mock_type(long);
        const char *body = (const char *) mock();

        if (body != NULL) {
            strncpy(result->body, body, sizeof(result->body) - 1);
        }
        if (g_fetch_transport_error != NULL) {
            strncpy(result->transport_error, g_fetch_transport_error, sizeof(result->transport_error) - 1);
        }
    }

    return (bool) mock();
}

static hc_config_t g_enroll_config;
static hc_enroll_request_t g_enroll_request;
static int g_enroll_call_count = 0;

bool __wrap_hc_enroll(const hc_config_t *config, const hc_enroll_request_t *request,
                      hc_enroll_result_t *result) {
    g_enroll_call_count++;

    if (config) {
        g_enroll_config = *config;
    }

    if (request) {
        g_enroll_request = *request;
    }

    if (result) {
        memset(result, 0, sizeof(*result));
        result->http_code = mock_type(long);
        const char *body = (const char *) mock();

        if (body != NULL) {
            strncpy(result->body, body, sizeof(result->body) - 1);
        }
        if (g_enroll_transport_error != NULL) {
            strncpy(result->transport_error, g_enroll_transport_error, sizeof(result->transport_error) - 1);
        }
        result->request_sent = g_enroll_request_sent;
    }

    return (bool) mock();
}

static int g_spki_call_count = 0;

/* Returns the pinned certificate itself, not a verdict: what the bootstrap installs as the
 * anchor must be this certificate alone and never the bundle it was found in, so the tests
 * feed a value here that is deliberately different from the fetched body and then assert on
 * which of the two reached the anchor. A NULL means no certificate matched. */
bool __wrap_hc_spki_pinned_certificate(const char *cacerts_body, size_t body_len,
                                       const char *pin_b64url, char *matched_pem,
                                       size_t matched_pem_size) {
    (void) cacerts_body;
    (void) body_len;
    (void) pin_b64url;
    g_spki_call_count++;

    const char *pem = (const char *) mock();

    if (pem == NULL) {
        return false;
    }

    snprintf(matched_pem, matched_pem_size, "%s", pem);
    return true;
}

/* The bootstrap asks for an anchor owned by root, which an unprivileged process cannot do:
 * running these for real would pass under sudo and fail for everyone else. Wrapped so the
 * outcome is the same either way, and so the ownership the bootstrap asks for can be asserted
 * rather than assumed. The last call of each is recorded for that. */
static uid_t g_anchor_chown_uid = (uid_t) -1;
static gid_t g_anchor_chown_gid = (gid_t) -1;
static uid_t g_dir_chown_uid = (uid_t) -1;
static gid_t g_dir_chown_gid = (gid_t) -1;
static uid_t g_secret_chown_uid = (uid_t) -1;
static gid_t g_secret_chown_gid = (gid_t) -1;
static uid_t g_keys_chown_uid = (uid_t) -1;
static gid_t g_keys_chown_gid = (gid_t) -1;

/* Which entry point the repair actually used. The values above are recorded from BOTH the
 * path-based and the descriptor-based wrappers, so that a regression back to chown(path, ...) /
 * chmod(path, ...) still lands in them and the value assertions keep passing -- which is exactly
 * why they cannot also prove the hardening is in place. These do: the repair runs as root over a
 * directory the runtime user can write, so resolving the anchor or its directory by path is the
 * symlink-follow this hardening exists to remove. */
static bool g_anchor_chown_via_fd = false;
static bool g_dir_chown_via_fd = false;
static bool g_dir_chmod_via_fd = false;
/* Set only by __wrap_fchmod(): __wrap_chmod() records the anchor's mode in the same variable */
static bool g_anchor_chmod_via_fd = false;

/* The anchor's chown() target is the TempFile()-created temporary file
 * ("etc/certs/root-ca.pem.XXXXXX", a random mkstemp() suffix appended to the destination name --
 * see file_op.c), not the final AGENT_ANCHOR_CA path itself: the chown happens before the
 * rename, not after. A suffix match on "root-ca.pem" would miss that entirely, so this matches
 * on the basename *starting with* "root-ca.pem" instead, which catches both the temporary name
 * and the final one. */
static bool is_anchor_path(const char *path) {
    const char *prefix = "root-ca.pem";
    const char *base;

    if (!path) {
        return false;
    }

    base = strrchr(path, '/');
    base = base ? base + 1 : path;

    return strncmp(base, prefix, strlen(prefix)) == 0;
}

/* The anchor's parent directory (etc/certs), chowned separately from the anchor file itself --
 * see w_token_bootstrap_ensure_parent_dir() in token_bootstrap.c.
 *
 * Matched relative OR absolute: the path-based wrappers see the relative name the code passes,
 * but w_token_bootstrap_repair_anchor_ownership() now acts on a directory DESCRIPTOR, and the
 * fd-based wrappers below recover its name through /proc/self/fd, which always answers with an
 * absolute path. A plain strcmp() against "etc/certs" would silently never match there, and the
 * repair's assertions would pass on an unset sentinel instead of on what it did. */
static bool is_anchor_dir_path(const char *path) {
    static const char suffix[] = "/etc/certs";
    size_t path_len = path ? strlen(path) : 0;

    if (!path) {
        return false;
    }

    return strcmp(path, "etc/certs") == 0 ||
           (path_len >= sizeof(suffix) - 1 &&
            strcmp(path + path_len - (sizeof(suffix) - 1), suffix) == 0);
}

/* The re-enrollment secret. Prefix-matched on the basename for the same reason as the anchor:
 * w_reenroll_secret_store() chmod()s TempFile()'s name, which appends to it, before renaming. */
static bool is_secret_path(const char *path) {
    const char *prefix = "reenroll.secret";
    const char *base;

    if (!path) {
        return false;
    }

    base = strrchr(path, '/');
    base = base ? base + 1 : path;

    return strncmp(base, prefix, strlen(prefix)) == 0;
}

/* The re-enrollment secret's own exact match, for the same reason as is_keys_file_path(): the
 * store is written through TempFile() too, so a prefix match would also accept
 * "etc/keys/reenroll.secret.XXXXXX" and pass even if a refactor chowned the temp file instead of the
 * installed path. Distinct from is_secret_path() above, which is deliberately a prefix match
 * because the chmod it guards DOES land on the temp name. */
static bool is_secret_file_path(const char *path) {
    static const char suffix[] = "/reenroll.secret";
    size_t path_len = path ? strlen(path) : 0;

    return path_len >= sizeof(suffix) - 1 &&
           strcmp(path + path_len - (sizeof(suffix) - 1), suffix) == 0;
}

int __wrap_chown(const char *path, uid_t owner, gid_t group) {
    if (is_secret_file_path(path)) {
        /* Recorded on the PATH-based entry point as well as the fd-based one below, deliberately:
         * this is the call the hardening exists to remove, so a regression that goes back to
         * chown(path, ...) has to show up here rather than leave the fd recorder untouched and
         * the "was not chowned" assertion passing for the wrong reason. */
        g_secret_chown_uid = owner;
        g_secret_chown_gid = group;
    } else if (is_anchor_path(path)) {
        g_anchor_chown_uid = owner;
        g_anchor_chown_gid = group;
    } else if (is_anchor_dir_path(path)) {
        g_dir_chown_uid = owner;
        g_dir_chown_gid = group;
    }

    return 0;
}

/* client.keys is chowned via w_token_bootstrap_chown_keys_file() (token_bootstrap.c), which
 * opens it with O_NOFOLLOW and fchown()s the descriptor instead of calling chown() on the path
 * -- a symlink planted in etc/keys (0770 root:wazuh, like the anchor's own 01770 root:gid
 * directory) must not make a root-privileged chown() follow it to an arbitrary target. The fd
 * is resolved back to a path via /proc/self/fd to keep matching this suite's existing
 * by-path convention. */
static bool g_keys_fchown_should_fail = false;

/* Exact match, not a substring one: a loose match (e.g. strstr() on "/client.keys") would also
 * match a hypothetical "etc/keys/client.keys.XXXXXX" temp variant, silently passing even if a future
 * refactor mistakenly chowned the temp file instead of the installed path -- exactly the mistake
 * the sibling anchor guard (is_anchor_path() vs is_anchor_dir_path()) exists to catch. */
/* The keys directory itself, set up by w_agent_keys_dir_prepare() through a descriptor. */
static uid_t g_keys_dir_chown_uid = (uid_t) -1;
static gid_t g_keys_dir_chown_gid = (gid_t) -1;
static mode_t g_keys_dir_chmod_mode = (mode_t) -1;

static bool is_keys_dir_path(const char *path) {
    static const char suffix[] = "/" AGENT_KEYS_DIR;
    size_t path_len = path ? strlen(path) : 0;

    return path_len >= sizeof(suffix) - 1 &&
           strcmp(path + path_len - (sizeof(suffix) - 1), suffix) == 0;
}

static bool is_keys_file_path(const char *path) {
    static const char suffix[] = "/client.keys";
    size_t path_len = path ? strlen(path) : 0;

    return path_len >= sizeof(suffix) - 1 &&
           strcmp(path + path_len - (sizeof(suffix) - 1), suffix) == 0;
}

int __wrap_fchown(int fd, uid_t owner, gid_t group) {
    char link[64];
    char path[PATH_MAX];
    ssize_t len;

    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    len = readlink(link, path, sizeof(path) - 1);

    if (len > 0) {
        path[len] = '\0';

        if (is_secret_file_path(path)) {
            g_secret_chown_uid = owner;
            g_secret_chown_gid = group;
        } else if (is_anchor_path(path)) {
            g_anchor_chown_uid = owner;
            g_anchor_chown_gid = group;
            g_anchor_chown_via_fd = true;
        } else if (is_anchor_dir_path(path)) {
            g_dir_chown_uid = owner;
            g_dir_chown_gid = group;
            g_dir_chown_via_fd = true;
        } else if (is_keys_dir_path(path)) {
            g_keys_dir_chown_uid = owner;
            g_keys_dir_chown_gid = group;
        } else if (is_keys_file_path(path)) {
            if (g_keys_fchown_should_fail) {
                errno = EACCES;
                return -1;
            }

            g_keys_chown_uid = owner;
            g_keys_chown_gid = group;
        }
    }

    return 0;
}

/* Recorded now (rather than discarded): the mode is set on the anchor's temporary file and on
 * its parent directory, both before the rename gives the anchor its final name, so tests assert
 * against the last chmod() call recorded for each target rather than the final AGENT_ANCHOR_CA
 * path. Wrapped so an unprivileged run behaves like a privileged one either way. */
static mode_t g_dir_chmod_mode = (mode_t) -1;
static mode_t g_anchor_chmod_mode = (mode_t) -1;
static mode_t g_secret_chmod_mode = (mode_t) -1;

int __wrap_chmod(const char *path, mode_t mode) {
    if (is_anchor_dir_path(path)) {
        g_dir_chmod_mode = mode;
    } else if (is_anchor_path(path)) {
        g_anchor_chmod_mode = mode;
    } else if (is_secret_path(path)) {
        g_secret_chmod_mode = mode;
    }

    return 0;
}

/* The descriptor-based half of the pair above, for the same reason __wrap_fchown() exists:
 * w_token_bootstrap_repair_anchor_ownership() sets the sticky group-writable mode on a directory
 * descriptor it opened with O_NOFOLLOW, never on the path, and w_reenroll_secret_store() sets the
 * secret's mode on its staged copy's descriptor. Wrapped rather than left real so an unprivileged
 * run behaves like a privileged one, exactly as __wrap_chmod() does. */
int __wrap_fchmod(int fd, mode_t mode) {
    char link[64];
    char path[PATH_MAX];
    ssize_t len;

    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    len = readlink(link, path, sizeof(path) - 1);

    if (len > 0) {
        path[len] = '\0';

        if (is_anchor_dir_path(path)) {
            g_dir_chmod_mode = mode;
            g_dir_chmod_via_fd = true;
        } else if (is_anchor_path(path)) {
            g_anchor_chmod_mode = mode;
            g_anchor_chmod_via_fd = true;
        } else if (is_secret_path(path)) {
            g_secret_chmod_mode = mode;
        } else if (is_keys_dir_path(path)) {
            g_keys_dir_chmod_mode = mode;
        }
    }

    return 0;
}

/* Regression guard: the anchor's chown() must land on the temporary file before
 * w_move_file_nofollow() moves it into place, never after. __real_w_move_file_nofollow()
 * (resolved by the linker's --wrap because this test binary is not itself the true entry point)
 * preserves the real move so the rest of the suite keeps exercising a real file on disk. */
extern int __real_w_move_file_nofollow(const char *src, const char *dst);
extern bool g_token_none_warned;
extern bool g_token_refused_before;
extern int g_token_pending_cause;
void w_token_bootstrap_mark_anchor_committed(int gid);
bool w_token_bootstrap_marker_trusted(const struct stat *statbuf);
static bool g_anchor_chown_recorded_before_move = false;

/* Set by the rollback tests: the anchor's rename is the last step of the commit, and making it
 * fail is the only way to reach the path where an enrollment has already replaced client.keys. */
static bool g_fail_anchor_move = false;

/* Set by the rollback test whose backup is no longer the copy taken: by the time the anchor's
 * rename fails, the backup's name holds a link to SWAP_TARGET instead. */
#define SWAP_TARGET "etc/swap-target"
#define SWAP_TARGET_CONTENT "not a key\n"

static bool g_replace_keys_backup = false;

static void replace_keys_backup_with_a_link(void) {
    char **entries = wreaddir(AGENT_KEYS_DIR);
    char path[PATH_MAX];
    int replaced = 0;

    assert_non_null(entries);

    for (int i = 0; entries[i] != NULL; i++) {
        if (strncmp(entries[i], "client.keys.", 12) == 0) {
            snprintf(path, sizeof(path), AGENT_KEYS_DIR "/%s", entries[i]);
            assert_int_equal(unlink(path), 0);
#ifdef AGENT_KEYS_SUBDIR
            assert_int_equal(symlink("../swap-target", path), 0);
#else
            assert_int_equal(symlink("swap-target", path), 0);
#endif
            replaced++;
        }
    }

    free_strarray(entries);
    assert_int_equal(replaced, 1);
}

/* Whether OPENSSL_cleanse() was handed a buffer that starts with g_cleanse_watch, the token a test
 * expects a reader to wipe. The real one runs either way. */
static const char *g_cleanse_watch = NULL;
static bool g_cleansed_watch = false;

void __real_OPENSSL_cleanse(void *ptr, size_t len);

void __wrap_OPENSSL_cleanse(void *ptr, size_t len) {
    size_t watched = g_cleanse_watch ? strlen(g_cleanse_watch) : 0;

    if (watched > 0 && len >= watched && memcmp(ptr, g_cleanse_watch, watched) == 0) {
        g_cleansed_watch = true;
    }

    __real_OPENSSL_cleanse(ptr, len);
}

/* rename() refusing client.keys with EBUSY, as when it is a single-file bind mount */
static bool g_busy_keys_rename = false;

int __real_rename(const char *oldpath, const char *newpath);

int __wrap_rename(const char *oldpath, const char *newpath) {
    if (g_busy_keys_rename && strcmp(newpath, KEYS_FILE) == 0) {
        errno = EBUSY;
        return -1;
    }

    return __real_rename(oldpath, newpath);
}

int __wrap_w_move_file_nofollow(const char *src, const char *dst) {
    if (is_anchor_path(src) && g_anchor_chown_uid != (uid_t) -1) {
        g_anchor_chown_recorded_before_move = true;
    }

    if (g_fail_anchor_move && is_anchor_path(src)) {
        if (g_replace_keys_backup) {
            replace_keys_backup_with_a_link();
        }

        return -1;
    }

    return __real_w_move_file_nofollow(src, dst);
}

/* Set by the test of a backup that can't be written: TempFile()'s copy of client.keys is pointed
 * at /dev/full before it is flushed, so writing it out fails as on a full disk. */
static bool g_backup_disk_full = false;

int __real_TempFile(File *file, const char *source, int copy);

int __wrap_TempFile(File *file, const char *source, int copy) {
    int result = __real_TempFile(file, source, copy);

    if (result == 0 && copy && g_backup_disk_full && strcmp(source, KEYS_FILE) == 0) {
        int full = open("/dev/full", O_WRONLY);

        assert_true(full >= 0);
        assert_int_equal(dup2(full, fileno(file->fp)), fileno(file->fp));
        close(full);
    }

    return result;
}

/* Stands in for an operator's terminal on stdin, which a test can't open. Everything else reaches
 * the real one. */
static bool g_stream_is_a_tty = false;

int __real_isatty(int fd);

int __wrap_isatty(int fd) {
    return g_stream_is_a_tty ? 1 : __real_isatty(fd);
}

/* ---- fixtures ---- */

/* Removes every "<name>.XXXXXX" TempFile() staged beside @p path. A failed commit leaves one
 * behind by design in some paths, and without this they accumulate across runs of this binary
 * and make any "nothing was left behind" assertion count the previous run's litter. */
static void remove_staged_siblings(const char *dir, const char *prefix) {
    char **entries = wreaddir(dir);

    if (entries == NULL) {
        return;
    }

    for (int i = 0; entries[i] != NULL; i++) {
        char path[PATH_MAX];

        if (strncmp(entries[i], prefix, strlen(prefix)) == 0 &&
                strlen(entries[i]) > strlen(prefix)) {
            snprintf(path, sizeof(path), "%s/%s", dir, entries[i]);
            unlink(path);
        }
    }

    free_strarray(entries);
}

static void remove_test_paths(void) {
    unlink("etc/enrollment_token");
    unlink("etc/certs/root-ca.pem");
    /* Must be cleared with the anchor: w_token_bootstrap_mark_anchor_committed() is a no-op when
     * one already exists, so a marker left behind by an earlier test would make every later
     * assertion about it pass without anything having written one. */
    unlink("etc/certs/.anchor-committed");
    unlink(KEYS_FILE);
    unlink("etc/other-file");
    unlink("etc/certs/agent.pem");
    unlink("etc/certs/agent-key.pem");
    unlink(AGENT_REENROLL_SECRET);
    unlink(AGENT_DELIVERED_CA);
    unlink(SWAP_TARGET);
    remove_staged_siblings("etc/certs", "root-ca.pem.");
    remove_staged_siblings(AGENT_KEYS_DIR, "client.keys.");
    rmdir(AGENT_ANCHOR_MARKER);
#ifdef AGENT_KEYS_SUBDIR
    unlink(AGENT_LEGACY_KEYS_FILE);
    unlink(AGENT_LEGACY_REENROLL_SECRET);
    /* A test may leave a symlink where the keys directory belongs. */
    unlink(AGENT_KEYS_DIR);
    mkdir(AGENT_KEYS_DIR, 0755);
#endif
}

static int group_setup(void **state) {
    (void) state;
    mkdir("etc", 0755);
    mkdir("etc/certs", 0755);
    mkdir(AGENT_KEYS_DIR, 0755);
    mkdir("var", 0755);
    mkdir("var/incoming", 0755);
    remove_test_paths();
    return 0;
}

static int group_teardown(void **state) {
    (void) state;
    remove_test_paths();
    rmdir("var/incoming");
    return 0;
}

static int setup_test(void **state) {
    (void) state;
    remove_test_paths();

    agt = (agent *) calloc(1, sizeof(agent));
    os_strdup("test-agent", agt->enrollment.agent_name);
    memset(&keys, 0, sizeof(keys));
    w_enrollment_clear_outcome_unknown();
    g_token_none_warned = false;
    g_token_refused_before = false;
    g_token_pending_cause = 0;

    memset(&g_fetch_config, 0, sizeof(g_fetch_config));
    memset(&g_enroll_config, 0, sizeof(g_enroll_config));
    memset(&g_enroll_request, 0, sizeof(g_enroll_request));
    g_fetch_call_count = 0;
    g_enroll_call_count = 0;
    g_fetch_transport_error = NULL;
    g_enroll_transport_error = NULL;
    g_enroll_request_sent = false;
    g_enroll_timeout_override = 0;
    g_fail_anchor_move = false;
    g_busy_keys_rename = false;
    g_cleanse_watch = NULL;
    g_cleansed_watch = false;
    g_replace_keys_backup = false;
    g_backup_disk_full = false;
    g_spki_call_count = 0;
    g_anchor_chown_uid = (uid_t) -1;
    g_anchor_chown_gid = (gid_t) -1;
    g_dir_chown_uid = (uid_t) -1;
    g_dir_chown_gid = (gid_t) -1;
    g_secret_chown_uid = (uid_t) -1;
    g_secret_chown_gid = (gid_t) -1;
    g_keys_chown_uid = (uid_t) -1;
    g_keys_dir_chown_uid = (uid_t) -1;
    g_keys_dir_chown_gid = (gid_t) -1;
    g_keys_dir_chmod_mode = (mode_t) -1;
    g_keys_chown_gid = (gid_t) -1;
    g_keys_fchown_should_fail = false;
    g_dir_chmod_mode = (mode_t) -1;
    g_anchor_chmod_mode = (mode_t) -1;
    g_secret_chmod_mode = (mode_t) -1;
    g_anchor_chown_recorded_before_move = false;
    g_anchor_chown_via_fd = false;
    g_dir_chown_via_fd = false;
    g_dir_chmod_via_fd = false;
    g_anchor_chmod_via_fd = false;

    return 0;
}

static int teardown_test(void **state) {
    (void) state;

    if (agt) {
        os_free(agt->enrollment.agent_name);
        os_free(agt->enrollment.groups);
        os_free(agt->enrollment.agent_address);
        os_free(agt->enrollment.authorization_pass_path);
        free(agt);
        agt = NULL;
    }

    if (keys.keyentries) {
        if (keys.keyentries[0]) {
            os_free(keys.keyentries[0]->id);
            os_free(keys.keyentries[0]->name);
            os_free(keys.keyentries[0]->raw_key);
            os_free(keys.keyentries[0]);
        }

        os_free(keys.keyentries);
    }

    remove_test_paths();
    return 0;
}

static void write_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    assert_non_null(fp);
    fputs(content, fp);
    fclose(fp);
}

static char *read_file(const char *path) {
    static char buf[256];
    memset(buf, 0, sizeof(buf));
    FILE *fp = fopen(path, "r");
    assert_non_null(fp);
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    (void) n;
    fclose(fp);
    return buf;
}

/* Builds and writes a real token, through the production encoder, so the decoder this module
 * runs against is exercised with exactly the wire format authd itself mints -- no hand-crafted
 * base64/JSON in this file. */
/* The encoded token, for tests that call w_agent_token_enroll() directly rather than going
 * through the latched wrapper. Caller frees. */
static char *make_token(bool has_pin, bool has_key, const char *ca_pem) {
    w_etoken_t token;
    memset(&token, 0, sizeof(token));
    token.ver = 1;
    token.adr = "127.0.0.1:1517/wazuh-manager";

    if (has_pin) {
        token.has_pin = 1;
        memset(token.pin, 0xAB, sizeof(token.pin));
    } else {
        token.ca_pem = (char *) ca_pem;
    }

    if (has_key) {
        token.has_key = 1;
        memset(token.id, 0x01, sizeof(token.id));
        memset(token.secret, 0x02, sizeof(token.secret));
    }

    char *encoded = w_etoken_encode(&token);
    assert_non_null(encoded);
    return encoded;
}

static void write_token_file(bool has_pin, bool has_key, const char *ca_pem) {
    w_etoken_t token;
    memset(&token, 0, sizeof(token));
    token.ver = 1;
    token.adr = "127.0.0.1:1517/wazuh-manager";

    if (has_pin) {
        token.has_pin = 1;
        memset(token.pin, 0xAB, sizeof(token.pin));
    } else {
        token.ca_pem = (char *) ca_pem;
    }

    if (has_key) {
        token.has_key = 1;
        memset(token.id, 0x01, sizeof(token.id));
        memset(token.secret, 0x02, sizeof(token.secret));
    }

    char *encoded = w_etoken_encode(&token);
    assert_non_null(encoded);
    write_file("etc/enrollment_token", encoded);
    free(encoded);
}

/* w_enrollment_process_response()'s own OS_IsValidIP(ip, NULL) call must be mocked here (same
 * convention test_enrollment.c already follows): real PCRE2 matching is not safe/deterministic
 * to run unmocked under this test's ASan build. */
static void expect_valid_ip(const char *ip) {
    expect_string(__wrap_OS_IsValidIP, ip_address, ip);
    expect_value(__wrap_OS_IsValidIP, final_ip, NULL);
    will_return(__wrap_OS_IsValidIP, 1);
}

#define VALID_ENROLL_BODY \
    "{\"id\":\"001\",\"name\":\"test-agent\",\"ip\":\"10.0.0.5\"," \
    "\"key\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"

/* The same 200, with the fifth field a 5.0 manager actually sends (#39064). */
#define REENROLL_SECRET "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define VALID_ENROLL_BODY_WITH_SECRET \
    "{\"id\":\"001\",\"name\":\"test-agent\",\"ip\":\"10.0.0.5\"," \
    "\"key\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"," \
    "\"reenroll_secret\":\"" REENROLL_SECRET "\"}"

/* ---- tests ---- */

/* w_enrollment_build_request() announces the identity it is about to present before it picks a
 * credential (#38678, merged from 5.0.0), so it is the first minfo() any test that reaches it sees.
 * Declared once here rather than repeated literally: what these tests assert is the credential
 * choice that follows, and this line is only in the way of it. */
#define expect_enrolling_as_line() \
    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.")

static void test_no_token_file_is_noop(void **state) {
    (void) state;

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

static void test_anchor_already_present_skips_and_discards_the_token(void **state) {
    (void) state;
    write_file("etc/certs/root-ca.pem", "EXISTING-ANCHOR");
    write_file(KEYS_FILE, "001 test-agent 10.0.0.5 aaaa\n");
    write_token_file(true, true, NULL);

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);
    /* Nothing is fetched or enrolled, and the anchor already in place is untouched -- but the
     * token is removed all the same. It is one-shot, this agent is past the point of using it,
     * and leaving it would keep a credential on disk that nothing will ever consume. */
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);
    assert_string_equal(read_file("etc/certs/root-ca.pem"), "EXISTING-ANCHOR");

    /* Regression guard: this is the only latch a crash between the anchor's rename and
     * client.keys's own chown (see w_agent_token_bootstrap()'s final chown) can ever reach
     * again -- once the anchor exists, every later boot returns here, never falling through to
     * the "already enrolled" branch below. It must repair client.keys's group every time it
     * fires, not just skip out, or that crash leaves client.keys root:root permanently. */
    assert_int_equal(g_keys_chown_uid, 0);
    assert_int_equal(g_keys_chown_gid, getgid());
}

static void test_already_enrolled_without_a_token_is_noop(void **state) {
    (void) state;
    write_file(KEYS_FILE, "001 test-agent 10.0.0.5 aaaa\n");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_string_equal(read_file(KEYS_FILE), "001 test-agent 10.0.0.5 aaaa\n");

    /* Regression guard: this latch must still repair client.keys's group every time it fires,
     * not just skip out -- a prior boot's enrollment call can replace client.keys (via
     * TempFile()+w_move_file_nofollow() in enrollment.c) and die before the chown below ever runs,
     * leaving it root:root until a later boot passes through here again. */
    assert_int_equal(g_keys_chown_uid, 0);
    assert_int_equal(g_keys_chown_gid, getgid());
}

/* An agent enrolled before 5.0 and upgraded in place holds a key but no anchor. A token left by
 * the package installs the anchor only, as --certs-only does: re-enrolling would give it a new id. */
static void test_already_enrolled_with_a_token_installs_the_anchor_only(void **state) {
    (void) state;
    write_file(KEYS_FILE, "001 test-agent 10.0.0.5 aaaa\n");
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: this agent is already enrolled; installing the manager's CA "
                  "without re-enrolling.");
    expect_string(__wrap__minfo, formatted_msg, "The manager's CA is now the agent's trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_spki_call_count, 1);
    assert_int_equal(g_enroll_call_count, 0);

    assert_string_equal(read_file("etc/certs/root-ca.pem"), PINNED_CERT);
    assert_int_equal(IsFile("etc/certs/.anchor-committed"), 0);
    /* The registration is untouched and the one-shot token is spent. */
    assert_string_equal(read_file(KEYS_FILE), "001 test-agent 10.0.0.5 aaaa\n");
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);

    assert_int_equal(g_anchor_chown_uid, getuid());
    assert_int_equal(g_anchor_chown_gid, getgid());
    assert_int_equal(g_keys_chown_uid, 0);
    assert_int_equal(g_keys_chown_gid, getgid());
}

/* An enrolled agent has no enrollment to protect, so a CA that fails the token's pin is refused
 * without stopping the agent: it starts as before, with its key and no anchor, and the token,
 * which can never succeed against this manager, is discarded. */
static void test_already_enrolled_pin_mismatch_starts_without_an_anchor(void **state) {
    (void) state;
    write_file(KEYS_FILE, "001 test-agent 10.0.0.5 aaaa\n");
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, NULL);

    expect_any(__wrap__minfo, formatted_msg);
    expect_string(__wrap__merror, formatted_msg,
                  "pin_mismatch -- fetched CA does not match the enrollment "
                  "token's pin, refusing to trust it.");
    expect_string(__wrap__merror, formatted_msg,
                  "Token bootstrap: the manager's CA could not be installed; the agent keeps its "
                  "registration and runs without a trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_DONE);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_string_equal(read_file(KEYS_FILE), "001 test-agent 10.0.0.5 aaaa\n");
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);
}

/* A manager that cannot be reached does not hold the agent's start either, but the token is kept
 * so the next start tries again. */
static void test_already_enrolled_unreachable_manager_keeps_the_token(void **state) {
    (void) state;
    write_file(KEYS_FILE, "001 test-agent 10.0.0.5 aaaa\n");
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 0L);
    will_return(__wrap_hc_fetch_cacerts, NULL);
    will_return(__wrap_hc_fetch_cacerts, 0);

    expect_any(__wrap__minfo, formatted_msg);
    expect_string(__wrap__merror, formatted_msg,
                  "/cacerts adr_unreachable -- could not reach the manager to "
                  "fetch the certificate authority.");
    expect_string(__wrap__merror, formatted_msg,
                  "Token bootstrap: the manager's CA could not be installed; the agent keeps its "
                  "registration and runs without a trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_DONE);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_string_equal(read_file(KEYS_FILE), "001 test-agent 10.0.0.5 aaaa\n");
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* An empty token file (a store that hit a full disk, say) can never be read into a token, so an
 * enrolled agent discards it and starts as before instead of exiting on every start. */
static void test_already_enrolled_empty_token_is_discarded(void **state) {
    (void) state;
    write_file(KEYS_FILE, "001 test-agent 10.0.0.5 aaaa\n");
    write_file("etc/enrollment_token", "");

    expect_any(__wrap__minfo, formatted_msg);
    expect_string(__wrap__merror, formatted_msg,
                  "Could not read the enrollment token file 'etc/enrollment_token'.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_DONE);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);
    assert_string_equal(read_file(KEYS_FILE), "001 test-agent 10.0.0.5 aaaa\n");
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);
}

/* Regression test: a hard link is a regular file by every other measure -- O_NOFOLLOW does not
 * stop it, only its link count gives it away. etc/ is 0770 root:wazuh, so the runtime user could
 * otherwise hard-link some other root-owned file to client.keys's path and have this
 * root-privileged repair fchown() it to root:wazuh instead. */
static void test_client_keys_hard_link_is_not_chowned(void **state) {
    (void) state;
    write_file("etc/other-file", "not-client-keys\n");
    assert_int_equal(link("etc/other-file", KEYS_FILE), 0);

    /* This repair runs on every boot for as long as no anchor exists, so its failure is logged
     * at debug level rather than merror() -- see w_token_bootstrap_chown_keys_file()'s own
     * comment. */
    expect_any(__wrap__mdebug1, formatted_msg);

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_equal(g_keys_chown_uid, (uid_t) -1);
    assert_int_equal(g_keys_chown_gid, (gid_t) -1);
}

/* Regression test: a failing fchown() on client.keys must be logged, not silently swallowed --
 * neither of the new ownership-repair branches this PR adds was previously exercised with a
 * failing chown, so a broken log call site there would have gone unnoticed. */
static void test_keys_chown_failure_is_logged(void **state) {
    (void) state;
    write_file(KEYS_FILE, "001 test-agent 10.0.0.5 aaaa\n");
    g_keys_fchown_should_fail = true;

    /* This repair runs on every boot for as long as no anchor exists, so its failure is logged
     * at debug level rather than merror() -- see w_token_bootstrap_chown_keys_file()'s own
     * comment. */
    expect_any(__wrap__mdebug1, formatted_msg);

    /* The failure is logged, but does not fail the bootstrap itself: this agent is already
     * enrolled, so there is nothing left to retry here besides the chown -- and that keeps
     * getting retried on every later boot regardless. */
    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_equal(g_keys_chown_uid, (uid_t) -1);
    assert_int_equal(g_keys_chown_gid, (gid_t) -1);
}

/* Regression test: the anchor-latch branch runs on every single boot for as long as no anchor
 * has ever been removed, so a persistent chown failure there (e.g. a namespaced container
 * without CAP_CHOWN) must not re-log at merror() level on every boot -- that would flood the
 * log forever for a condition that will not self-resolve. */
static void test_anchor_latch_keys_chown_failure_is_quiet(void **state) {
    (void) state;
    write_file("etc/certs/root-ca.pem", "EXISTING-ANCHOR");
    write_file(KEYS_FILE, "001 test-agent 10.0.0.5 aaaa\n");
    write_token_file(true, true, NULL);
    g_keys_fchown_should_fail = true;

    expect_any(__wrap__mdebug1, formatted_msg);

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_keys_chown_uid, (uid_t) -1);
    assert_int_equal(g_keys_chown_gid, (gid_t) -1);
}

/* An agent that bootstrapped before #39321 holds a root-owned anchor under a 0750 directory, so
 * it could never adopt a published CA bundle: the refresh runs unprivileged and would fail at
 * mkstemp() every time, which reads as a manager problem rather than a local one. The latch --
 * the only branch an already-bootstrapped agent reaches -- repairs it on the next boot, while
 * still root, so an upgrade fixes itself with no operator action. */
static void test_anchor_latch_repairs_pre_39321_ownership(void **state) {
    (void) state;
    write_file("etc/certs/root-ca.pem", "EXISTING-ANCHOR");
    write_file(KEYS_FILE, "001 test-agent 10.0.0.5 aaaa\n");
    write_token_file(true, true, NULL);

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);

    /* The latch still holds: repairing permissions is not an excuse to re-fetch anything. */
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);

    /* The anchor moves to the runtime user, because the sticky bit below lets only the owner
     * rename over it. */
    assert_int_equal(g_anchor_chown_uid, getuid());
    assert_int_equal(g_anchor_chown_gid, getgid());

    /* The directory stays root-owned and gains group write plus the sticky bit. */
    assert_int_equal(g_dir_chown_uid, 0);
    assert_int_equal(g_dir_chown_gid, getgid());
    assert_int_equal(g_dir_chmod_mode, 01770);

    /* ... and all three landed on a descriptor, not on a path. This runs as root over a
     * directory the runtime user can write, so by-path resolution would let that user unlink the
     * anchor it owns, leave a symlink to (say) /etc/shadow behind, and have root hand it the
     * target -- or swap `certs` itself and redirect the directory calls. The assertions above
     * cannot catch a regression to chown()/chmod() on the path, because the path wrappers record
     * into the very same variables; these are what fail if the hardening is undone. */
    assert_true(g_anchor_chown_via_fd);
    assert_true(g_dir_chown_via_fd);
    assert_true(g_dir_chmod_via_fd);

    /* The marker is minted here too: an install from before #39321 has an anchor but no marker,
     * and without one the deletion guard could never fire for it. */
    assert_int_equal(IsFile("etc/certs/.anchor-committed"), 0);
}

/* Regression test: client.keys can exist as an empty 0-byte placeholder (the package's own
 * conffile default) that no prior test here modeled -- every existing test either unlinked
 * the file or wrote a real, non-empty entry. */
static void test_empty_placeholder_keys_file_is_not_already_enrolled(void **state) {
    (void) state;
    write_file(KEYS_FILE, "");
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    /* Only AGENT_ANCHOR_CA hits TempFile()'s benign FSTAT_ERROR mdebug1 here -- KEYS_FILE
     * already exists (the placeholder), so fstat() on it succeeds and that debug line
     * doesn't fire twice. */
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_spki_call_count, 1);
    assert_int_equal(g_enroll_call_count, 1);
    assert_int_equal(IsFile("etc/certs/root-ca.pem"), 0);
}

/* An enrollment that commits an anchor also supersedes a CA a WPK upgrade left staged. */
static void test_enrollment_removes_a_ca_staged_by_an_upgrade(void **state) {
    (void) state;
    write_file(KEYS_FILE, "");
    write_file(AGENT_DELIVERED_CA, "STALE-CA");
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    /* Only AGENT_ANCHOR_CA hits TempFile()'s benign FSTAT_ERROR mdebug1 here -- KEYS_FILE
     * already exists (the placeholder), so fstat() on it succeeds and that debug line
     * doesn't fire twice. */
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Removed the CA a remote upgrade left at '" AGENT_DELIVERED_CA "': the trust "
                  "anchor supersedes it.");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_spki_call_count, 1);
    assert_int_equal(g_enroll_call_count, 1);
    assert_int_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(AGENT_DELIVERED_CA), 0);
}

static void test_malformed_token_logs_named_error_and_writes_nothing(void **state) {
    (void) state;
    write_file("etc/enrollment_token", "not-a-valid-token!!!");

    expect_string(__wrap__merror, formatted_msg,
                  "Could not decode the enrollment token: malformed token.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

static void test_fetch_adr_unreachable_logs_named_error_and_writes_nothing(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 0L);
    will_return(__wrap_hc_fetch_cacerts, NULL);
    will_return(__wrap_hc_fetch_cacerts, 0);

    expect_string(__wrap__merror, formatted_msg,
                  "/cacerts adr_unreachable -- could not reach the manager to "
                  "fetch the certificate authority.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

static void test_fetch_not_found_logs_named_error_and_writes_nothing(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 404L);
    will_return(__wrap_hc_fetch_cacerts, NULL);
    will_return(__wrap_hc_fetch_cacerts, 1);

    expect_string(__wrap__merror, formatted_msg,
                  "/cacerts not_found -- the manager has no certificate "
                  "authority configured (it may predate this feature).");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

#define FETCH_FORBIDDEN_DETAIL                                                                     \
    "/cacerts forbidden -- the manager refused this connection (HTTP 403). Under remote.https "    \
    "verification_mode 'full', the <agent><ssl> client certificate must list the address the "     \
    "manager sees this agent connect from (behind a proxy, the proxy's)."

/* Without an embedded CA the first request is /cacerts, and verification_mode=full refuses it
 * before the route runs. The flat body is not echoed -- nothing is verified yet -- but the cause is
 * named, and it is permanent: the same certificate gets the same answer. */
static void test_fetch_forbidden_names_the_client_certificate(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 403L);
    will_return(__wrap_hc_fetch_cacerts,
                "{\"error\":\"Client certificate does not match the peer address\",\"code\":403}");
    will_return(__wrap_hc_fetch_cacerts, 1);

    expect_string(__wrap__merror, formatted_msg, FETCH_FORBIDDEN_DETAIL);

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* wazuh-agent-auth prints report.detail, not the log line: the cause must reach it whole, not
 * cut at the field's size. */
static void test_fetch_forbidden_detail_reaches_the_report_whole(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(true, true, NULL);

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;

    will_return(__wrap_hc_fetch_cacerts, 403L);
    will_return(__wrap_hc_fetch_cacerts,
                "{\"error\":\"Client certificate does not match the peer address\",\"code\":403}");
    will_return(__wrap_hc_fetch_cacerts, 1);
    expect_string(__wrap__merror, formatted_msg, FETCH_FORBIDDEN_DETAIL);

    assert_true(sizeof(FETCH_FORBIDDEN_DETAIL) <= sizeof(report.detail));
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ANCHOR);
    assert_string_equal(report.detail, FETCH_FORBIDDEN_DETAIL);
    assert_false(report.transient);

    os_free(token);
}

static void test_fetch_rate_limited_is_transient_and_writes_nothing(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 429L);
    will_return(__wrap_hc_fetch_cacerts, NULL);
    will_return(__wrap_hc_fetch_cacerts, 1);

    expect_string(__wrap__merror, formatted_msg,
                  "/cacerts rate_limited -- the manager is serving the certificate authority at "
                  "its configured rate; retrying later.");

    /* TRANSIENT, not PERMANENT: a PERMANENT result makes agentd exit at startup, and the
     * route's bucket is the node's -- anyone can empty it for a few seconds. */
    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

static void test_fetch_ca_mismatch_logs_named_error_and_writes_nothing(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 503L);
    will_return(__wrap_hc_fetch_cacerts, NULL);
    will_return(__wrap_hc_fetch_cacerts, 1);

    expect_string(__wrap__merror, formatted_msg,
                  "/cacerts ca_mismatch -- the manager's configured certificate "
                  "authority does not sign its own listener certificate (misprovisioned, not "
                  "necessarily hostile).");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

static void test_pin_mismatch_logs_named_error_and_writes_nothing(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, NULL);

    expect_string(__wrap__merror, formatted_msg,
                  "pin_mismatch -- fetched CA does not match the enrollment "
                  "token's pin, refusing to trust it.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_spki_call_count, 1);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

/* #39064: a 403 carrying 9022/9023/9024 is authd's verdict on a token whose signature the manager
 * already verified -- unknown, revoked, or out of uses. Nothing else on this path clears the token:
 * the anchor is never installed and client.keys is never written, so neither latch trips next boot,
 * and the caller turns the -1 into merror_exit(). Keeping it would hand the same dead credential to
 * the same refusal on every restart -- the retry loop this issue exists to end, measured in process
 * lifetimes instead of HTTP attempts. */
static void test_fatal_token_refusal_discards_the_dead_token(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 403L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9022,\"message\":\"revoked\"}}");
    will_return(__wrap_hc_enroll, 1);

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_any(__wrap__merror, formatted_msg);

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(g_enroll_call_count, 1);

    /* The point of the test. */
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);

    /* Nothing was committed: the next boot takes the "no token provided" path, not this one. */
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

/* The other 403: enrollment administratively disabled, which carries authd code 0 and is
 * W_ENROLL_ERR_DISABLED rather than fatal. An operator can re-enable it, so the one-shot token must
 * survive -- discarding it here would need a newly minted token to undo a condition that clears
 * itself -- and the bootstrap retries, as the regular enrollment loop does. This is the case that
 * makes the fix a check on the STATUS and not on the 403. */
static void test_disabled_enrollment_keeps_the_token(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 403L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":0,\"message\":\"Enrollment is disabled on this manager\"}}");
    will_return(__wrap_hc_enroll, 1);

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_any(__wrap__minfo, formatted_msg);

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_REFUSED);
    assert_int_equal(g_enroll_call_count, 1);

    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* The 403 the HTTPS server sends, before /enroll runs, when the client certificate's SAN does not
 * list the peer address (verification_mode=full; behind a stream proxy the peer is the proxy). It
 * must be logged with that reason, not as "disabled". Repeating the request cannot change it, so it
 * is final with the manager's reason, but the token is kept -- it was never judged, so a fixed
 * certificate and a restart can still use it. */
static void test_certificate_mismatch_403_is_permanent_and_keeps_the_token(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 403L);
    will_return(__wrap_hc_enroll,
                "{\"error\":\"Client certificate does not match the peer address\",\"code\":403}");
    will_return(__wrap_hc_enroll, 1);

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager (HTTP 403): Client certificate does not "
                  "match the peer address.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(g_enroll_call_count, 1);
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "the manager refused the enrollment (HTTP 403): Client certificate does not match "
                        "the peer address; refusing to enroll unverified.");

    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* Mocks a verified /enroll that answers 401 with the given class, and the log lines it produces. */
static void expect_enroll_401(const char *auth_class) {
    static char body[128];
    static char line[200];
    const bool final_class = (strcmp(auth_class, "token_revoked") == 0 || strcmp(auth_class, "token_expired") == 0);

    snprintf(body, sizeof(body),
             "{\"error\":{\"code\":\"%s\",\"message\":\"Invalid client authentication\"}}", auth_class);
    if (final_class) {
        /* The token write_token_file() mints has an id of sixteen 0x01 bytes. */
        snprintf(line, sizeof(line), "Enrollment token AQEBAQEBAQEBAQEBAQEBAQ %s (%s). A new enrollment token is needed.",
                 strcmp(auth_class, "token_expired") == 0 ? "has expired" : "was revoked", auth_class);
    } else {
        snprintf(line, sizeof(line), "Enrollment rejected by the manager: %s: Invalid client authentication. Retrying.",
                 auth_class);
    }

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 401L);
    will_return(__wrap_hc_enroll, body);
    will_return(__wrap_hc_enroll, 1);

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");

    if (final_class) {
        expect_string(__wrap__merror, formatted_msg, line);
    } else {
        expect_string(__wrap__minfo, formatted_msg, line);
    }
}

/* A worker whose copy of the token store has not caught up answers token_unknown: retried, and the
 * token is kept for the next attempt. */
static void test_token_unknown_is_pending_and_keeps_the_token(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    expect_enroll_401("token_unknown");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PENDING);
    assert_int_equal(g_enroll_call_count, 1);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

static void test_stale_token_is_pending(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    expect_enroll_401("stale_token");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PENDING);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* remoted refuses an expired or revoked token itself, with a 401: that is final, so the dead token
 * is discarded exactly as on authd's 403. */
static void test_token_revoked_401_is_permanent_and_deletes_the_token(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    expect_enroll_401("token_revoked");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);
}

static void test_token_expired_401_is_permanent_and_deletes_the_token(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    expect_enroll_401("token_expired");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);
    /* The line agentd exits with names the token and what happened to it, not a trust failure. */
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "enrollment token AQEBAQEBAQEBAQEBAQEBAQ has expired. Create a new enrollment "
                        "token on the manager.");
}

/* A group named at install time that does not exist on the manager yet: authd refuses with 9014,
 * which /enroll answers as a 400. The manager's reason is logged, the token is kept, and the
 * bootstrap retries -- the agent enrolls once the group is created, without a restart. */
static void test_missing_group_is_retried_and_keeps_the_token(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 400L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9014,\"message\":\"Invalid Group(s) Name(s)\"}}");
    will_return(__wrap_hc_enroll, 1);

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: invalid request. Invalid Group(s) Name(s)");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_REFUSED);
    assert_int_equal(g_enroll_call_count, 1);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

/* Mocks a verified /enroll that answers `code` with `body`; every log line is ignored, and a level
 * the answer never logs at is not required. */
static void expect_enroll_answer(long code, const char *body) {
    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, code);
    will_return(__wrap_hc_enroll, body);
    will_return(__wrap_hc_enroll, 1);

    expect_any_count(__wrap__mdebug1, formatted_msg, WILL_RETURN_ONCE);
    expect_any_count(__wrap__minfo, formatted_msg, WILL_RETURN_ONCE);
    expect_any_count(__wrap__merror, formatted_msg, WILL_RETURN_ONCE);
}

/* Any 400 but the missing group is a malformed request: repeating it cannot succeed, so the
 * bootstrap ends with the manager's reason. The token is kept for a fixed configuration. */
static void test_other_400_is_permanent_with_the_manager_reason(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    expect_enroll_answer(400, "{\"error\":{\"code\":9003,\"message\":\"Invalid request body\"}}");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "the manager refused the enrollment (HTTP 400): Invalid request body; refusing to "
                        "enroll unverified.");
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* A credential-bearing token's own key failing: a damaged token never succeeds, so retrying it for
 * ever is wrong. */
static void test_invalid_signature_401_is_permanent_and_keeps_the_token(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    expect_enroll_answer(401, "{\"error\":{\"code\":\"invalid_signature\",\"message\":\"Invalid client authentication\"}}");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "the manager refused the enrollment (HTTP 401): Invalid client authentication; "
                        "refusing to enroll unverified.");
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* The manager could not judge the credential right now: its state changes, the token is fine. */
static void test_enrollment_key_unavailable_is_retried_without_a_limit(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    expect_enroll_answer(401, "{\"error\":{\"code\":\"enrollment_key_unavailable\",\"message\":\"Invalid client authentication\"}}");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_REFUSED);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* A 403 with nothing readable in it still names the status in the reason. */
static void test_unreadable_403_is_permanent_with_the_status(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    expect_enroll_answer(403, "");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "the manager refused the enrollment (HTTP 403) without a reason the agent could "
                        "read; refusing to enroll unverified.");
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* A 401 with no class, or one this agent does not know, is bounded like a pending token. */
static void test_unclassified_401_is_pending(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    expect_enroll_answer(401, "<html>Unauthorized</html>");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PENDING);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

static void test_unknown_401_class_is_pending_and_gives_up_naming_no_reason(void **state) {
    (void) state;
    time_t since = 1000;
    write_token_file(true, true, NULL);
    expect_enroll_answer(401, "{\"error\":{\"code\":\"some_new_class\",\"message\":\"Invalid client authentication\"}}");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PENDING);

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 1075),
                     W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "the manager refused the enrollment (HTTP 401) without a reason for 75 seconds.");
}

/* A stale_token that never clears ends pointing at the clock, not at the token. */
static void test_stale_token_gives_up_naming_the_clock(void **state) {
    (void) state;
    time_t since = 1000;
    write_token_file(true, false, NULL);
    expect_enroll_answer(401, "{\"error\":{\"code\":\"stale_token\",\"message\":\"Invalid client authentication\"}}");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PENDING);

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 1075),
                     W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "the manager refused the request's timestamp for 75 seconds (the clocks disagree).");
}

/* A credential-less token signs with authd.pass, so the manager's invalid_signature means a wrong
 * password: retried for the pending window, not final at once. */
static void test_invalid_signature_401_on_a_credential_less_token_is_pending_on_the_password(void **state) {
    (void) state;
    write_token_file(true, false, NULL);
    expect_enroll_answer(401, "{\"error\":{\"code\":\"invalid_signature\",\"message\":\"Invalid client authentication\"}}");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PENDING_PASSWORD);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* A re-enrollment secret left by an earlier install stops w_enrollment_build_request() before it
 * reads authd.pass; a credential-less token still presents authd.pass, never that secret. */
static void test_credential_less_token_presents_authd_pass_despite_a_leftover_secret(void **state) {
    (void) state;
    write_token_file(true, false, NULL);
    os_strdup("etc/authd.pass", agt->enrollment.authorization_pass_path);
    write_file("etc/authd.pass", "fleet-secret\n");
    write_file(AGENT_REENROLL_SECRET, "001 " REENROLL_SECRET "\n");
    expect_enroll_answer(400, "{\"error\":{\"code\":9003,\"message\":\"Invalid request body\"}}");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_string_equal(g_enroll_request.password, "fleet-secret");
    assert_string_equal(g_enroll_request.enroll_kid, "");
    assert_string_equal(g_enroll_request.enroll_key_hex, "");

    unlink("etc/authd.pass");
}

/* A missing authd.pass is retried for the pending window, not for ever. */
static void test_invalid_request_401_is_pending_on_the_password(void **state) {
    (void) state;
    write_token_file(true, false, NULL);
    expect_enroll_answer(401, "{\"error\":{\"code\":\"invalid_request\",\"message\":\"Invalid client authentication\"}}");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PENDING_PASSWORD);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

/* A credential-bearing token never presents authd.pass, so a missing credential cannot be the
 * password: the refusal is final with the manager's reason. */
static void test_invalid_request_401_on_a_credential_bearing_token_is_permanent(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    expect_enroll_answer(401, "{\"error\":{\"code\":\"invalid_request\",\"message\":\"Invalid client authentication\"}}");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "the manager refused the enrollment (HTTP 401): Invalid client authentication; "
                        "refusing to enroll unverified.");
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* A password that never gets accepted ends with a reason that names it. */
static void test_bound_pending_password_gives_up_naming_the_password(void **state) {
    (void) state;
    time_t since = 0;

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING_PASSWORD, &since, 1000),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(since, 1000);

    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING_PASSWORD, &since, 1075),
                     W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "the manager did not accept the agent's password (authd.pass is missing or wrong) "
                        "within 75 seconds.");
}

/* A pending token that never becomes accepted ends with a reason of its own. */
static void test_bound_pending_give_up_sets_the_failure(void **state) {
    (void) state;
    time_t since = 1000;

    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 1075),
                     W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "the manager did not accept the enrollment token within 75 seconds.");
}

static void test_bound_pending_passes_other_results_through(void **state) {
    (void) state;
    time_t since = 0;

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_DONE, &since, 1000), W_TOKEN_BOOTSTRAP_DONE);
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PERMANENT, &since, 1000),
                     W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_TRANSIENT, &since, 1000),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(since, 0);
}

static void test_bound_pending_retries_within_the_window(void **state) {
    (void) state;
    time_t since = 0;

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 1000),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(since, 1000);

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since,
                                                     1000 + W_TOKEN_BOOTSTRAP_PENDING_WINDOW_S - 1),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(since, 1000);
}

/* The window is checked after each attempt, so the one that crosses it (here +75 s, the default
 * ramp's) gives up, and the error reports the time that actually passed. */
static void test_bound_pending_gives_up_after_the_window(void **state) {
    (void) state;
    time_t since = 1000;

    expect_string(__wrap__merror, formatted_msg,
                  "The manager still does not accept the enrollment token after 75 seconds. It may "
                  "not have reached this node, or it was deleted: mint a new token, or restart the "
                  "agent to try again.");

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 1075),
                     W_TOKEN_BOOTSTRAP_PERMANENT);
}

/* Both pending kinds share one window: answers that alternate between them still run out. */
static void test_bound_pending_window_is_shared_by_both_pending_kinds(void **state) {
    (void) state;
    time_t since = 0;

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 1000),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING_PASSWORD, &since, 1030),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(since, 1000);

    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since,
                                                     1000 + W_TOKEN_BOOTSTRAP_PENDING_WINDOW_S),
                     W_TOKEN_BOOTSTRAP_PERMANENT);
}

/* A manager refusal ends the pending episode: a long one must not use up a later window. */
static void test_bound_pending_resets_on_a_manager_refusal(void **state) {
    (void) state;
    time_t since = 0;

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 1000),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);

    expect_any(__wrap__minfo, formatted_msg);
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_REFUSED, &since, 1030),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(since, 0);

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 4600),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(since, 4600);
}

/* A run of refusals logs at info once, then at debug, and a new run logs at info again. */
static void test_bound_pending_logs_a_run_of_refusals_once(void **state) {
    (void) state;
    time_t since = 0;

    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: the manager refused the enrollment; retrying with the same "
                  "enrollment token.");
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_REFUSED, &since, 1000),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);

    expect_string(__wrap__mdebug1, formatted_msg,
                  "Token bootstrap: the manager still refuses the enrollment; retrying.");
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_REFUSED, &since, 1005),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_TRANSIENT, &since, 1010),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);

    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: the manager refused the enrollment; retrying with the same "
                  "enrollment token.");
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_REFUSED, &since, 1020),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
}

/* A 5xx or a timeout between two pending answers does not restart the window. */
static void test_bound_pending_window_survives_transient_results(void **state) {
    (void) state;
    time_t since = 0;

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 1000),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_TRANSIENT, &since, 1020),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(since, 1000);

    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since,
                                                     1000 + W_TOKEN_BOOTSTRAP_PENDING_WINDOW_S),
                     W_TOKEN_BOOTSTRAP_PERMANENT);
}

/* DONE or PERMANENT ends the episode: an earlier one must not exhaust a later window. */
static void test_bound_pending_resets_on_a_final_result(void **state) {
    (void) state;
    time_t since = 0;

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 1000),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_DONE, &since, 1200),
                     W_TOKEN_BOOTSTRAP_DONE);
    assert_int_equal(since, 0);

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PENDING, &since, 1300),
                     W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(since, 1300);

    assert_int_equal(w_token_bootstrap_bound_pending(W_TOKEN_BOOTSTRAP_PERMANENT, &since, 1310),
                     W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(since, 0);
}

static void test_full_happy_path_via_pin(void **state) {
    (void) state;
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    /* TempFile() logs a benign FSTAT_ERROR mdebug1 when the file it's about to replace doesn't
     * already exist (true for both AGENT_ANCHOR_CA and KEYS_FILE here); not asserted on exact
     * wording since errno text is platform-specific. */
    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_spki_call_count, 1);
    assert_int_equal(g_enroll_call_count, 1);

    assert_int_equal(IsFile("etc/certs/root-ca.pem"), 0);
    /* The pinned certificate alone, not the bundle it arrived in: anything else in that body
     * was chosen by whoever answered an unverified fetch, and installing it would hand them a
     * trust anchor beside the genuine one. */
    assert_string_equal(read_file("etc/certs/root-ca.pem"), PINNED_CERT);
    assert_int_equal(IsFile(KEYS_FILE), 0);
    /* The one-shot token is discarded on success. */
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);

    /* And the marker is laid down beside the anchor, so a later boot can tell "this agent has
     * never held an anchor" from "this agent has lost the one it had". */
    assert_int_equal(IsFile("etc/certs/.anchor-committed"), 0);

    assert_int_equal(g_enroll_config.verify_mode, HC_VERIFY_FULL);
    assert_true(strlen(g_enroll_config.ca_path) > 0);
    /* No <agent><ssl> identity configured: neither request presents one. */
    assert_string_equal(g_fetch_config.client_cert, "");
    assert_string_equal(g_fetch_config.client_key, "");
    assert_string_equal(g_enroll_config.client_cert, "");
    assert_string_equal(g_enroll_config.client_key, "");
    assert_string_equal(g_enroll_request.password, "");
    assert_int_equal((int) strlen(g_enroll_request.enroll_kid), 22);
    assert_int_equal((int) strlen(g_enroll_request.enroll_key_hex), 64);
    /* Content, not just length: the manager verifies the bearer against a key it derives itself, so
     * an encoder that emitted the right number of wrong characters -- uppercase, most plausibly --
     * would fail authentication in the field while passing a length check here. */
    assert_int_equal((int) strspn(g_enroll_request.enroll_key_hex, "0123456789abcdef"), 64);

    /* The anchor is handed to the runtime user, not to root: under the sticky etc/certs only the
     * owner may rename over a file, so a root-owned anchor is one the agent could never replace
     * when the manager publishes a new CA bundle (#39321). The mode below is still 0640. */
    assert_int_equal(g_anchor_chown_uid, getuid());
    assert_int_equal(g_anchor_chown_gid, getgid());

    /* Regression guard: the anchor's chown() must land before w_move_file_nofollow() moves the temp
     * file into place, closing the window where a crash between the two left a wrong-group
     * AGENT_ANCHOR_CA permanently latching the bootstrap off. */
    assert_true(g_anchor_chown_recorded_before_move);

    /* Both the anchor and its parent directory get their mode fixed up while still root. The
     * directory is 01770, not 0750: group write is what rename(2) needs to replace the anchor
     * (it never consults the target file's own mode), and the sticky bit keeps that from
     * reaching anything root-owned that shares the directory. */
    assert_int_equal(g_anchor_chmod_mode, 0640);
    assert_int_equal(g_dir_chmod_mode, 01770);

    /* The staged anchor's mode and owner go through its descriptor, never its name */
    assert_true(g_anchor_chmod_via_fd);
    assert_true(g_anchor_chown_via_fd);

    /* The parent directory itself stays root-owned: only its group gains write. */
    assert_int_equal(g_dir_chown_uid, 0);
    assert_int_equal(g_dir_chown_gid, getgid());

    /* client.keys is handed to root:gid too -- not uid:gid -- restoring the group that
     * enrollment.c's own TempFile()+w_move_file_nofollow() replace just dropped, without handing
     * ownership to the runtime user. */
    assert_int_equal(g_keys_chown_uid, 0);
    assert_int_equal(g_keys_chown_gid, getgid());
}

/* An explicit 'none' does not reach the token's enrollment, which stays fully verified -- and the
 * operator is told so before it runs. */
static void test_explicit_none_warns_and_still_enrolls_verified(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    agt->ssl.verification_mode = AGENT_VERIFY_NONE;
    agt->ssl.verification_mode_explicit = true;

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    expect_string(__wrap__mwarn, formatted_msg, AG_SSL_NONE_TOKEN_ENROLL_VERIFIED);

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_enroll_call_count, 1);
    assert_int_equal(g_enroll_config.verify_mode, HC_VERIFY_FULL);
}

/* A 'none' the agent resolved to on its own, because it had no anchor yet, is what every
 * first-boot token install has: it must not warn. No mwarn is expected, so one fails the test. */
static void test_inferred_none_does_not_warn(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    agt->ssl.verification_mode = AGENT_VERIFY_NONE;
    agt->ssl.verification_mode_explicit = false;

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
}

/* Regression test: unlike the two repair call sites (quiet_on_failure=true, covered above), the
 * fresh-enrollment call site (quiet_on_failure=false) must log at merror() level -- it runs once
 * per enrollment, not once per boot, so a failure there is a new, one-time event worth surfacing
 * loudly rather than folded into debug output. */
static void test_fresh_enrollment_keys_chown_failure_logs_merror(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    g_keys_fchown_should_fail = true;

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    /* Same benign TempFile() FSTAT_ERROR mdebug1 as the happy-path tests, once for
     * AGENT_ANCHOR_CA and once for KEYS_FILE. */
    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");
    expect_any(__wrap__merror, formatted_msg);

    /* The chown failure is logged but does not fail the bootstrap: enrollment itself already
     * succeeded, and the anchor-latch branch will keep retrying this same chown on every later
     * boot regardless. */
    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_keys_chown_uid, (uid_t) -1);
    assert_int_equal(g_keys_chown_gid, (gid_t) -1);
}

/* Mocks the credential-less token's successful verified enrollment. */
static void expect_credential_less_enrollment(const char *password_line) {
    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, password_line);
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");
}

/* A credential-less token (--no-credential) enrolls through the token path like any other: verified
 * against the pin-checked CA, with the anchor committed and the token removed only afterwards. It
 * presents the configured authd.pass as its credential, and does not depend on <enrollment><enabled>:
 * an agent with it disabled never reaches the regular loop, so a route that left the enrollment to
 * that loop left the agent without keys. */
static void test_credential_less_token_enrolls_with_authd_pass_when_enrollment_is_disabled(void **state) {
    (void) state;
    write_token_file(true, false, NULL);
    agt->enrollment.enabled = false;
    os_strdup("etc/authd.pass", agt->enrollment.authorization_pass_path);
    write_file("etc/authd.pass", "fleet-secret\n");

    expect_credential_less_enrollment("Using password specified on file: etc/authd.pass");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_DONE);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_enroll_call_count, 1);
    assert_int_equal(g_enroll_config.verify_mode, HC_VERIFY_FULL);
    assert_string_equal(g_enroll_request.password, "fleet-secret");
    assert_string_equal(g_enroll_request.enroll_kid, "");
    assert_string_equal(g_enroll_request.enroll_key_hex, "");

    assert_string_equal(read_file("etc/certs/root-ca.pem"), PINNED_CERT);
    assert_int_equal(IsFile("etc/certs/.anchor-committed"), 0);
    assert_int_equal(IsFile(KEYS_FILE), 0);
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);

    unlink("etc/authd.pass");
}

/* Without an authd.pass the request carries no credential. */
static void test_credential_less_token_without_authd_pass_presents_no_credential(void **state) {
    (void) state;
    write_token_file(true, false, NULL);

    expect_credential_less_enrollment("No authentication password provided");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_DONE);
    assert_string_equal(g_enroll_request.password, "");
    assert_string_equal(g_enroll_request.enroll_kid, "");
    assert_int_equal(IsFile(KEYS_FILE), 0);
}

/* An explicit 'none' does not weaken it either: the enrollment is still verified against the anchor. */
static void test_credential_less_token_with_explicit_none_still_verifies_full(void **state) {
    (void) state;
    write_token_file(true, false, NULL);
    agt->ssl.verification_mode = AGENT_VERIFY_NONE;
    agt->ssl.verification_mode_explicit = true;

    expect_string(__wrap__mwarn, formatted_msg, AG_SSL_NONE_TOKEN_ENROLL_VERIFIED);
    expect_credential_less_enrollment("No authentication password provided");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_DONE);
    assert_int_equal(g_enroll_config.verify_mode, HC_VERIFY_FULL);
    assert_true(strlen(g_enroll_config.ca_path) > 0);
}

/* A credential-bearing token never presents authd.pass, whatever is configured. */
static void test_credential_bearing_token_does_not_present_authd_pass(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    os_strdup("etc/authd.pass", agt->enrollment.authorization_pass_path);
    write_file("etc/authd.pass", "fleet-secret\n");

    expect_credential_less_enrollment("Using password specified on file: etc/authd.pass");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_DONE);
    assert_string_equal(g_enroll_request.password, "");
    assert_int_equal((int) strlen(g_enroll_request.enroll_kid), 22);

    unlink("etc/authd.pass");
}

/* The same with the CA embedded in the token: nothing is fetched, the CA becomes the anchor once the
 * enrollment succeeded. */
static void test_credential_less_embedded_ca_token_enrolls_and_installs_the_anchor(void **state) {
    (void) state;
    write_token_file(false, false, "FAKE-EMBEDDED-CA");

    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_DONE);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 1);
    assert_string_equal(read_file("etc/certs/root-ca.pem"), "FAKE-EMBEDDED-CA");
    assert_int_equal(IsFile(KEYS_FILE), 0);
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);
}

/* The trust checks are those of every token: a CA that fails the pin is never installed, and an
 * agent with nothing else to trust refuses to start, saying why. */
static void test_credential_less_token_pin_mismatch_is_permanent(void **state) {
    (void) state;
    write_token_file(true, false, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, NULL);

    expect_string(__wrap__merror, formatted_msg,
                  "pin_mismatch -- fetched CA does not match the enrollment "
                  "token's pin, refusing to trust it.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_string_equal(w_agent_token_bootstrap_failure(),
                        "the manager's certificate authority could not be established; refusing to "
                        "enroll unverified.");
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* Unreachable: retried, never DONE, since the agent would otherwise enroll with no anchor. */
static void test_credential_less_token_unreachable_manager_is_transient(void **state) {
    (void) state;
    write_token_file(true, false, NULL);

    will_return(__wrap_hc_fetch_cacerts, 0L);
    will_return(__wrap_hc_fetch_cacerts, NULL);
    will_return(__wrap_hc_fetch_cacerts, 0);

    expect_string(__wrap__merror, formatted_msg,
                  "/cacerts adr_unreachable -- could not reach the manager to "
                  "fetch the certificate authority.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* The bound has to clear what authd is willing to mint, not what a pin-only token happens to
 * need. A six-certificate bundle -- the largest #39321 lets a manager publish -- embeds to
 * roughly 9 KB of token, so at the old 8192 it minted cleanly and was then refused at the
 * agent's first boot, with nothing at install time having warned about it. */
static void test_embedded_ca_token_larger_than_the_old_cap_is_read(void **state) {
    (void) state;

    /* ~12 KB of body: past the old 8192 once base64url'd, far inside the new bound. */
    char big_ca[12288];
    memset(big_ca, 'A', sizeof(big_ca) - 1);
    big_ca[sizeof(big_ca) - 1] = '\0';

    write_token_file(false, true, big_ca);
    /* The guard this test exists for: the encoded token really is past the old limit. */
    assert_true(FileSize("etc/enrollment_token") > 8192);

    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_enroll_call_count, 1);

    /* The whole embedded bundle reached disk, not a truncated prefix of it. */
    assert_int_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_equal(FileSize("etc/certs/root-ca.pem"), (long) strlen(big_ca));
}

static void test_full_happy_path_via_ca_pem(void **state) {
    (void) state;
    write_token_file(false, true, "FAKE-EMBEDDED-CA");

    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    /* Same benign TempFile() FSTAT_ERROR mdebug1 as the pin-path test above, once for
     * AGENT_ANCHOR_CA and once for KEYS_FILE. */
    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    /* No network fetch, no pin-compare: the CA was already embedded in the token. */
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_spki_call_count, 0);
    assert_int_equal(g_enroll_call_count, 1);

    assert_int_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_string_equal(read_file("etc/certs/root-ca.pem"), "FAKE-EMBEDDED-CA");
    assert_int_equal(IsFile(KEYS_FILE), 0);
    assert_int_not_equal(IsFile("etc/enrollment_token"), 0);

    /* Same regression guards as the pin-path happy test: the anchor's chown() must land before
     * the rename that installs it, and client.keys goes to root:gid. */
    assert_true(g_anchor_chown_recorded_before_move);
    assert_true(g_anchor_chmod_via_fd);
    assert_true(g_anchor_chown_via_fd);
    assert_int_equal(g_keys_chown_uid, 0);
    assert_int_equal(g_keys_chown_gid, getgid());
}

/* A manager with remote.https verification_mode 'certificate' or 'full' refuses any handshake
 * without a client certificate, /cacerts included. The bootstrap must present the <agent><ssl>
 * identity on both requests, while the manager is still verified the way the token says (the
 * unverified pin fetch, then FULL against the pinned anchor) and never against the configured CA. */
static void test_pin_path_presents_the_client_certificate(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    write_file("etc/certs/agent.pem", "FAKE-AGENT-CERT");
    write_file("etc/certs/agent-key.pem", "FAKE-AGENT-KEY");
    agt->ssl.certificate = (char *) "etc/certs/agent.pem";
    agt->ssl.key = (char *) "etc/certs/agent-key.pem";
    agt->ssl.ciphers = (char *) "TLS_AES_256_GCM_SHA384";
    agt->ssl.certificate_authorities = (char *) "etc/certs/configured-ca.pem";

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 1);
    assert_int_equal(g_enroll_call_count, 1);

    assert_string_equal(g_fetch_config.client_cert, "etc/certs/agent.pem");
    assert_string_equal(g_fetch_config.client_key, "etc/certs/agent-key.pem");
    assert_string_equal(g_fetch_config.ciphers, "TLS_AES_256_GCM_SHA384");
    assert_string_equal(g_fetch_config.ca_path, "");

    assert_string_equal(g_enroll_config.client_cert, "etc/certs/agent.pem");
    assert_string_equal(g_enroll_config.client_key, "etc/certs/agent-key.pem");
    assert_string_equal(g_enroll_config.ciphers, "TLS_AES_256_GCM_SHA384");
    assert_int_equal(g_enroll_config.verify_mode, HC_VERIFY_FULL);
    /* The staged anchor, never the configured CA, and no fallback the module could prefer. */
    assert_int_equal(strncmp(g_enroll_config.ca_path, "etc/certs/root-ca.pem.", strlen("etc/certs/root-ca.pem.")), 0);
    assert_string_equal(g_enroll_config.system_fallback_ca_path, "");
}

/* Same for a token that carries its CA: there is no /cacerts request, but /enroll still has to
 * present the client certificate. */
static void test_embedded_ca_path_presents_the_client_certificate(void **state) {
    (void) state;
    write_token_file(false, true, "FAKE-EMBEDDED-CA");
    write_file("etc/certs/agent.pem", "FAKE-AGENT-CERT");
    write_file("etc/certs/agent-key.pem", "FAKE-AGENT-KEY");
    agt->ssl.certificate = (char *) "etc/certs/agent.pem";
    agt->ssl.key = (char *) "etc/certs/agent-key.pem";

    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 1);

    assert_string_equal(g_enroll_config.client_cert, "etc/certs/agent.pem");
    assert_string_equal(g_enroll_config.client_key, "etc/certs/agent-key.pem");
    assert_string_equal(g_enroll_config.ciphers, "");
}

/* The certificate is already on the /cacerts request when it fails, and a failed fetch keeps its
 * existing taxonomy and writes nothing. */
static void test_fetch_failure_with_client_certificate_writes_nothing(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    write_file("etc/certs/agent.pem", "FAKE-AGENT-CERT");
    write_file("etc/certs/agent-key.pem", "FAKE-AGENT-KEY");
    agt->ssl.certificate = (char *) "etc/certs/agent.pem";
    agt->ssl.key = (char *) "etc/certs/agent-key.pem";

    will_return(__wrap_hc_fetch_cacerts, 0L);
    will_return(__wrap_hc_fetch_cacerts, NULL);
    will_return(__wrap_hc_fetch_cacerts, 0);
    expect_string(__wrap__merror, formatted_msg,
                  "/cacerts adr_unreachable -- could not reach the manager to fetch the "
                  "certificate authority.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_TRANSIENT);
    assert_int_equal(g_enroll_call_count, 0);
    assert_string_equal(g_fetch_config.client_cert, "etc/certs/agent.pem");
    assert_string_equal(g_fetch_config.client_key, "etc/certs/agent-key.pem");
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
}

/* A half-configured or dangling client identity is a local configuration error: it is named and
 * reported as permanent before any request, instead of surfacing as an unreachable manager that
 * the agent would retry forever. */
static void test_client_certificate_without_key_is_refused_before_any_request(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    write_file("etc/certs/agent.pem", "FAKE-AGENT-CERT");
    agt->ssl.certificate = (char *) "etc/certs/agent.pem";

    expect_string(__wrap__merror, formatted_msg,
                  "The <agent><ssl> client certificate and key must be set together and name "
                  "existing files (certificate: 'etc/certs/agent.pem', key: '').");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);
    /* Not the manager's verdict on the token: it stays for the next attempt. */
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

static void test_missing_client_certificate_file_is_refused_before_any_request(void **state) {
    (void) state;
    write_token_file(false, true, "FAKE-EMBEDDED-CA");
    write_file("etc/certs/agent-key.pem", "FAKE-AGENT-KEY");
    agt->ssl.certificate = (char *) "etc/certs/agent.pem";
    agt->ssl.key = (char *) "etc/certs/agent-key.pem";

    /* TempFile()'s benign FSTAT_ERROR for the anchor it stages before the check. */
    expect_any(__wrap__mdebug1, formatted_msg);
    expect_string(__wrap__merror, formatted_msg,
                  "The <agent><ssl> client certificate and key must be set together and name "
                  "existing files (certificate: 'etc/certs/agent.pem', key: "
                  "'etc/certs/agent-key.pem').");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
    /* The staged anchor is removed, not left beside the real path. */
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
}

/* The same local error must read the same whichever token carries the manager's CA: a pinned
 * token used to report it as an anchor failure, which wazuh-agent-auth turns into the "manager's
 * CA could not be established" exit code and so blames the manager. */
static void test_broken_client_identity_is_a_request_error_for_both_token_kinds(void **state) {
    (void) state;
    const bool pins[] = {true, false};

    agt->ssl.certificate = (char *) "etc/certs/agent.pem";
    write_file("etc/certs/agent.pem", "FAKE-AGENT-CERT");

    for (size_t i = 0; i < sizeof(pins) / sizeof(pins[0]); i++) {
        w_token_enroll_opts_t opts = {0};
        w_token_enroll_report_t report;
        char *token = make_token(pins[i], true, pins[i] ? NULL : "FAKE-EMBEDDED-CA");

        opts.token_text = token;
        opts.uid = -1;
        opts.gid = -1;

        if (!pins[i]) {
            expect_any(__wrap__mdebug1, formatted_msg);
        }
        expect_any(__wrap__merror, formatted_msg);

        assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_REQUEST);
        assert_false(report.transient);
        assert_int_equal(g_fetch_call_count, 0);
        assert_int_equal(g_enroll_call_count, 0);

        os_free(token);
    }
}

#define CERT_REQUIRED_ERROR "(56) Failure when receiving data from the peer: OpenSSL SSL_read: " \
    "OpenSSL/3.6.2: error:0A00045C:SSL routines::tlsv13 alert certificate required, errno 0"

/* A manager that requires a client certificate refuses the handshake with a TLS alert and no HTTP
 * status. That is the manager answering, not an unreachable one, and retrying cannot fix the
 * agent's identity: named for what it is and reported as permanent. */
static void test_fetch_tls_rejection_is_named_and_permanent(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    g_fetch_transport_error = CERT_REQUIRED_ERROR;

    will_return(__wrap_hc_fetch_cacerts, 0L);
    will_return(__wrap_hc_fetch_cacerts, NULL);
    will_return(__wrap_hc_fetch_cacerts, 1);
    expect_string(__wrap__merror, formatted_msg,
                  "/cacerts tls_rejected -- the manager refused the TLS handshake (tlsv13 alert "
                  "certificate required): check the <agent><ssl> certificate and key against its "
                  "remote.https verification_mode.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_PERMANENT);
    assert_int_equal(g_enroll_call_count, 0);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);
    /* Not the manager's verdict on the token: kept for the next attempt. */
    assert_int_equal(IsFile("etc/enrollment_token"), 0);
}

/* A network failure with no alert keeps its transient adr_unreachable class. */
static void test_fetch_without_tls_alert_stays_adr_unreachable(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    g_fetch_transport_error = "(7) Couldn't connect to server";

    will_return(__wrap_hc_fetch_cacerts, 0L);
    will_return(__wrap_hc_fetch_cacerts, NULL);
    will_return(__wrap_hc_fetch_cacerts, 0);
    expect_string(__wrap__merror, formatted_msg,
                  "/cacerts adr_unreachable -- could not reach the manager to fetch the certificate "
                  "authority: (7) Couldn't connect to server.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), W_TOKEN_BOOTSTRAP_TRANSIENT);
}

/* Same for /enroll, which a token with an embedded CA reaches without any /cacerts. The cause
 * reaches the report too, so wazuh-agent-auth can show it. */
static void test_enroll_tls_rejection_is_named_permanent_and_reported(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");
    const char *expected = "/enroll tls_rejected -- the manager refused the TLS handshake (tlsv1 alert "
                           "unknown ca): check the <agent><ssl> certificate and key against its "
                           "remote.https verification_mode.";

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    g_enroll_transport_error = "(56) Failure when receiving data from the peer: OpenSSL SSL_read: "
                               "OpenSSL/3.6.2: error:0A000418:SSL routines::tlsv1 alert unknown ca, errno 0";

    will_return(__wrap_hc_enroll, 0L);
    will_return(__wrap_hc_enroll, NULL);
    will_return(__wrap_hc_enroll, 1);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_string(__wrap__merror, formatted_msg, expected);

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_false(report.transient);
    assert_string_equal(report.detail, expected);
    assert_int_not_equal(IsFile("etc/certs/root-ca.pem"), 0);

    os_free(token);
}

/* The reason wazuh-agent-auth prints ("The manager said: ...") comes from the report, and the
 * Windows enrollment dialog reads it from there. A flat 403 must fill it like a nested one. */
static void test_enroll_flat_403_reason_reaches_the_report(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;

    will_return(__wrap_hc_enroll, 403L);
    will_return(__wrap_hc_enroll,
                "{\"error\":\"Client certificate does not match the peer address\",\"code\":403}");
    will_return(__wrap_hc_enroll, 1);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager (HTTP 403): Client certificate does not "
                  "match the peer address.");

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_int_equal(report.http_code, 403);
    assert_string_equal(report.manager_message, "Client certificate does not match the peer address");
    assert_false(report.transient);
    assert_false(report.token_rejected);
    assert_false(report.pending);
    assert_false(report.refused);
    assert_false(report.credential_pending);

    os_free(token);
}

/* A transport failure on /enroll with no alert stays transient, and now also reaches the report. */
static void test_enroll_transport_failure_stays_transient_and_is_reported(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");
    const char *expected = "The verified enrollment request could not be sent: (28) Operation timed out.";

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    g_enroll_transport_error = "(28) Operation timed out";

    will_return(__wrap_hc_enroll, 0L);
    will_return(__wrap_hc_enroll, NULL);
    will_return(__wrap_hc_enroll, 0);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_string(__wrap__merror, formatted_msg, expected);

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_true(report.transient);
    assert_string_equal(report.detail, expected);

    os_free(token);
}

/* The retry after a timed-out /enroll that the manager applied anyway: the duplicate is a refusal
 * the bootstrap retries, and the log names the probable cause instead of a bare "duplicate agent". */
static void test_enroll_duplicate_after_a_timeout_names_the_cause_and_is_retried(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    g_enroll_transport_error = "(28) Operation timed out";
    g_enroll_request_sent = true;

    will_return(__wrap_hc_enroll, 0L);
    will_return(__wrap_hc_enroll, NULL);
    will_return(__wrap_hc_enroll, 0);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_true(report.transient);

    will_return(__wrap_hc_enroll, 409L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9008,\"message\":\"Duplicate name\"}}");
    will_return(__wrap_hc_enroll, 1);
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment was refused as a duplicate after an earlier attempt in this start timed out "
                  "or got no answer. The manager most likely registered this agent from that attempt. "
                  "The agent keeps retrying with the same enrollment token; delete the agent on the "
                  "manager so a retry can succeed.");
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_int_equal(report.http_code, 409);
    assert_false(report.transient);
    assert_false(report.pending);
    assert_true(report.refused);

    os_free(token);
}

#define KEYLESS_LOST_REGISTRATION_MSG \
    "Enrollment was refused as a duplicate after an earlier attempt in this start timed out or got no " \
    "answer. The manager most likely registered this agent from that attempt, unless another agent " \
    "already uses this name or address. The agent keeps retrying; if the agent the manager lists under " \
    "this name has never connected, delete it so a retry can succeed."

/* A timed-out attempt with a token without a key, then a duplicate. */
static void token_enroll_keyless_timeout_then_duplicate(const char *retry_name, const char *expected) {
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, false, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    g_enroll_transport_error = "(28) Operation timed out";
    g_enroll_request_sent = true;

    will_return(__wrap_hc_enroll, 0L);
    will_return(__wrap_hc_enroll, NULL);
    will_return(__wrap_hc_enroll, 0);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_true(report.transient);
    assert_string_equal(g_enroll_request.enroll_kid, "");

    os_free(agt->enrollment.agent_name);
    os_strdup(retry_name, agt->enrollment.agent_name);

    will_return(__wrap_hc_enroll, 409L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9008,\"message\":\"Duplicate name\"}}");
    will_return(__wrap_hc_enroll, 1);
    expect_string(__wrap__merror, formatted_msg, expected);
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_int_equal(report.http_code, 409);
    assert_false(report.transient);
    assert_true(report.refused);
    assert_string_equal(g_enroll_request.enroll_kid, "");

    os_free(token);
}

/* Without a key the request carries no kid, so the attempt is tied to the name it requested. */
static void test_enroll_credential_less_duplicate_after_a_timeout_names_the_cause(void **state) {
    (void) state;
    token_enroll_keyless_timeout_then_duplicate("test-agent", KEYLESS_LOST_REGISTRATION_MSG);
}

static void test_enroll_credential_less_duplicate_for_another_name_stays_generic(void **state) {
    (void) state;
    token_enroll_keyless_timeout_then_duplicate("other-agent",
                                                "Enrollment rejected by the manager: duplicate agent. Duplicate name");
}

static void test_enroll_credential_less_duplicate_without_a_timeout_stays_generic(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, false, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;

    will_return(__wrap_hc_enroll, 409L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9008,\"message\":\"Duplicate name\"}}");
    will_return(__wrap_hc_enroll, 1);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: duplicate agent. Duplicate name");
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_true(report.refused);

    os_free(token);
}

/* The manager applied the attempt but its answer could not be read: the explanation says so. */
static void test_enroll_unusable_200_then_duplicate_names_the_unreadable_answer(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;

    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, "not json");
    will_return(__wrap_hc_enroll, 1);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_string(__wrap__merror, formatted_msg, "Enrollment response is not valid JSON.");
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_STORE);

    will_return(__wrap_hc_enroll, 409L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9008,\"message\":\"Duplicate name\"}}");
    will_return(__wrap_hc_enroll, 1);
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment was refused as a duplicate after an earlier attempt in this start got an "
                  "answer from the manager that could not be read. The manager most likely registered "
                  "this agent from that attempt. The agent keeps retrying with the same enrollment token; "
                  "delete the agent on the manager so a retry can succeed.");
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_true(report.refused);

    os_free(token);
}

/* No ambiguous predecessor: a duplicate is not tied to this agent's own request, so nothing about
 * it is said beyond what the manager answered. */
static void test_enroll_duplicate_without_a_timeout_stays_generic(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;

    will_return(__wrap_hc_enroll, 409L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9008,\"message\":\"Duplicate name\"}}");
    will_return(__wrap_hc_enroll, 1);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: duplicate agent. Duplicate name");
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_false(report.transient);
    assert_true(report.refused);

    os_free(token);
}

/* Decides whether agentd publishes its PID files before the first attempt: only a bootstrap that
 * will enroll can outlast wazuh-control's start deadline. */
static void test_will_enroll_only_with_a_token_and_neither_anchor_nor_key(void **state) {
    (void) state;

    assert_false(w_agent_token_bootstrap_will_enroll());

    write_file(AGENT_ENROLLMENT_TOKEN_FILE, "token");
    assert_true(w_agent_token_bootstrap_will_enroll());

    write_file(KEYS_FILE, "");
    assert_true(w_agent_token_bootstrap_will_enroll());

    write_file(KEYS_FILE, "007 old-agent any 11111111111111111111111111111111\n");
    assert_false(w_agent_token_bootstrap_will_enroll());

    unlink(KEYS_FILE);
    write_file(AGENT_ANCHOR_CA, "OLD-CA");
    assert_false(w_agent_token_bootstrap_will_enroll());

    unlink(AGENT_ENROLLMENT_TOKEN_FILE);
    assert_false(w_agent_token_bootstrap_will_enroll());
}

/* The manager was down (connection refused) and then answered with a genuine duplicate: the first
 * attempt never reached it, so the duplicate has nothing to do with a lost answer. */
static void test_enroll_duplicate_after_a_connection_failure_stays_generic(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    g_enroll_transport_error = "(7) Failed to connect to 192.168.1.10 port 1515: Connection refused";

    will_return(__wrap_hc_enroll, 0L);
    will_return(__wrap_hc_enroll, NULL);
    will_return(__wrap_hc_enroll, 0);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_true(report.transient);

    g_enroll_transport_error = NULL;
    will_return(__wrap_hc_enroll, 409L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9008,\"message\":\"Duplicate name\"}}");
    will_return(__wrap_hc_enroll, 1);
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: duplicate agent. Duplicate name");
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_false(report.transient);

    os_free(token);
}

/* A TLS 1.3 client-certificate refusal arrives after the request went out, yet it is a verdict on
 * the certificate and says nothing about whether the manager applied the enrollment. */
static void test_enroll_tls_rejection_is_not_recorded_as_a_lost_answer(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    g_enroll_transport_error = CERT_REQUIRED_ERROR;
    g_enroll_request_sent = true;

    will_return(__wrap_hc_enroll, 0L);
    will_return(__wrap_hc_enroll, NULL);
    will_return(__wrap_hc_enroll, 0);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_false(report.transient);

    g_enroll_transport_error = NULL;
    will_return(__wrap_hc_enroll, 409L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9008,\"message\":\"Duplicate name\"}}");
    will_return(__wrap_hc_enroll, 1);
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: duplicate agent. Duplicate name");
    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);

    os_free(token);
}

/* The bootstrap, and with it wazuh-agent-auth, takes the budget from the getter agentd's
 * re-enrollment uses (its name, range and default are pinned in test_https_client_bridge). */
static void test_enroll_passes_the_configured_timeout(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    g_enroll_timeout_override = 45000;

    will_return(__wrap_hc_enroll, 409L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9008,\"message\":\"Duplicate name\"}}");
    will_return(__wrap_hc_enroll, 1);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any(__wrap__merror, formatted_msg);
    w_agent_token_enroll(&opts, &report);

    assert_int_equal(g_enroll_config.enroll_timeout_ms, 45000);

    os_free(token);
}

/* A load balancer's own error page carries nothing the agent can read. The status is then the
 * only fact left that tells "the manager said no" from "something in front of it failed", and
 * wazuh-agent-auth only prints the report, so it has to be there. */
static void test_enroll_unreadable_5xx_body_reports_the_status(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");
    const char *expected = "/enroll answered HTTP 502 with no message the agent could read; it may not "
                           "have come from the manager itself (for example, a load balancer or proxy).";

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;

    will_return(__wrap_hc_enroll, 502L);
    will_return(__wrap_hc_enroll, "<html><head><title>502 Bad Gateway</title></head></html>");
    will_return(__wrap_hc_enroll, 1);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_string(__wrap__merror, formatted_msg, "Enrollment failed with unexpected HTTP status 502.");

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_int_equal(report.http_code, 502);
    assert_string_equal(report.manager_message, "");
    assert_true(sizeof("/enroll answered HTTP 502 with no message the agent could read; it may not "
                       "have come from the manager itself (for example, a load balancer or proxy).")
                <= sizeof(report.detail));
    assert_string_equal(report.detail, expected);
    assert_true(report.transient);
    assert_false(report.pending);

    os_free(token);
}

/* The manager's router answers a route it does not serve with a bare {"error":"not_found"}, whose
 * message is dropped on purpose. That 404 is a path that does not match the manager's prefix, so
 * the detail names the path the request used rather than a load balancer. */
static void test_enroll_404_not_found_reports_the_path(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;

    will_return(__wrap_hc_enroll, 404L);
    will_return(__wrap_hc_enroll, "{\"error\":\"not_found\"}");
    will_return(__wrap_hc_enroll, 1);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any(__wrap__merror, formatted_msg);

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_int_equal(report.http_code, 404);
    assert_string_equal(report.manager_message, "");
    assert_string_equal(report.detail,
                        "/enroll answered HTTP 404: nothing serves /enroll under the path '/wazuh-manager'. That path must "
                        "match the prefix the manager serves.");
    /* The longest path the text can carry still leaves room for the terminator. */
    assert_true(sizeof("/enroll answered HTTP 404: nothing serves /enroll under the path '/'. That path must "
                       "match the prefix the manager serves.") + 100
                <= sizeof(report.detail));
    assert_false(report.pending);

    os_free(token);
}

/* When the manager did say something, that is the cause: the status line is not added. */
static void test_enroll_5xx_with_a_manager_message_adds_no_detail(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;

    will_return(__wrap_hc_enroll, 503L);
    will_return(__wrap_hc_enroll,
                "{\"error\":{\"code\":9010,\"message\":\"Enrollment service temporarily unavailable\"}}");
    will_return(__wrap_hc_enroll, 1);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any(__wrap__merror, formatted_msg);

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_string_equal(report.manager_message, "Enrollment service temporarily unavailable");
    assert_string_equal(report.detail, "");
    assert_true(report.transient);

    os_free(token);
}

/* A refused token whose answer carries a code but no message: the code came from the manager, so
 * the detail must not suggest the answer came from something in front of it. The refusal line is
 * what tells the operator what to do. */
static void test_token_refusal_without_a_message_adds_no_detail(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;

    will_return(__wrap_hc_enroll, 403L);
    will_return(__wrap_hc_enroll, "{\"error\":{\"code\":9024}}");
    will_return(__wrap_hc_enroll, 1);
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any(__wrap__merror, formatted_msg);

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ENROLL);
    assert_true(report.token_rejected);
    assert_non_null(strstr(report.token_refusal, "has no uses left"));
    assert_string_equal(report.manager_message, "");
    assert_string_equal(report.detail, "");

    os_free(token);
}

/* The classifier itself: every certificate alert is named with its protocol prefix, an unrelated
 * alert or plain network error is not, and the reason never overruns its buffer. */
static void test_tls_rejection_classifier(void **state) {
    (void) state;
    char reason[96];
    char tiny[8];

    assert_true(w_enrollment_tls_rejection(CERT_REQUIRED_ERROR, reason, sizeof(reason)));
    assert_string_equal(reason, "tlsv13 alert certificate required");
    assert_true(w_enrollment_tls_rejection("error:0A000412:SSL routines::sslv3 alert bad certificate",
                                           reason, sizeof(reason)));
    assert_string_equal(reason, "sslv3 alert bad certificate");
    assert_true(w_enrollment_tls_rejection("error:0A00042E:SSL routines::tlsv1 alert access denied, errno 0",
                                           reason, sizeof(reason)));
    assert_string_equal(reason, "tlsv1 alert access denied");

    assert_false(w_enrollment_tls_rejection("error:0A000438:SSL routines::tlsv1 alert internal error",
                                            reason, sizeof(reason)));
    assert_false(w_enrollment_tls_rejection("(7) Couldn't connect to server", reason, sizeof(reason)));
    assert_false(w_enrollment_tls_rejection("", reason, sizeof(reason)));
    assert_false(w_enrollment_tls_rejection(NULL, reason, sizeof(reason)));

    assert_true(w_enrollment_tls_rejection(CERT_REQUIRED_ERROR, tiny, sizeof(tiny)));
    assert_string_equal(tiny, "tlsv13 ");
}

/* An empty <certificate/> and <key/> are parsed as "", which the module reads as "not configured";
 * the bootstrap must agree instead of refusing to start over a path that is not there. */
static void test_empty_client_identity_counts_as_not_configured(void **state) {
    (void) state;
    write_token_file(true, true, NULL);
    agt->ssl.certificate = (char *) "";
    agt->ssl.key = (char *) "";

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_string_equal(g_fetch_config.client_cert, "");
    assert_string_equal(g_enroll_config.client_cert, "");
}

/* --certs-only with an embedded CA sends no request at all, so an identity it would never present
 * must not stop it from installing the anchor. */
static void test_certs_only_embedded_ca_ignores_a_broken_client_identity(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(false, true, "FAKE-EMBEDDED-CA");

    agt->ssl.certificate = (char *) "etc/certs/agent.pem";

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    opts.anchor_only = true;

    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_OK);
    assert_int_equal(g_fetch_call_count, 0);
    assert_int_equal(g_enroll_call_count, 0);
    assert_string_equal(read_file("etc/certs/root-ca.pem"), "FAKE-EMBEDDED-CA");

    os_free(token);
}

/* #39064: the bootstrap runs as ROOT, before the privilege drop, and w_enrollment_process_response()
 * writes the re-enrollment secret from here. So the secret is created by a root-owned process and
 * then has to be handed to the unprivileged user like the anchor and client.keys are -- and unlike
 * those two it must end up WRITABLE by that user, because every later rotation happens in the
 * running daemon. A root-owned secret would survive exactly one enrollment and then fail every
 * rotation silently, which is the same shape of defect 65215f70bf had to fix for client.keys.
 *
 * chown() to the caller's own uid/gid is a no-op here (the suite does not run as root), so what
 * this pins is that the store is written on the root path, with client.keys's mode, and that no
 * ownership error is logged along the way -- an unexpected merror() would fail the test on the
 * strict cmocka log expectations. */
static void test_bootstrap_stores_the_reenroll_secret_from_the_root_path(void **state) {
    (void) state;
    char id[W_REENROLL_ID_SIZE];
    char secret[W_REENROLL_SECRET_SIZE];
    struct stat info;

    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY_WITH_SECRET);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    /* One more TempFile() FSTAT_ERROR debug line than the happy path above (the secret is written
     * through one too), plus w_reenroll_secret_store()'s own confirmation. Declared uninteresting
     * rather than counted: the count is not what this test is about. */
    expect_any_always(__wrap__mdebug1, formatted_msg);

    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);

    assert_int_equal(w_reenroll_secret_load(id, sizeof(id), secret, sizeof(secret)), 1);
    assert_string_equal(id, "001");
    assert_string_equal(secret, REENROLL_SECRET);

    /* client.keys's mode, so the daemon can rewrite it after the drop. Read off the wrapper
     * rather than stat(): __wrap_fchmod() records the mode instead of applying it, so the file on
     * disk keeps mkstemp()'s 0600 and only the recorded value shows what the code asked for. */
    assert_int_equal(stat(AGENT_REENROLL_SECRET, &info), 0);
    assert_int_equal(g_secret_chmod_mode, 0640);

    /* And handed to the runtime user, not left root-owned: unlike client.keys (root:gid) the
     * daemon has to WRITE this one after the privilege drop. Recorded off __wrap_fchown(), which
     * also proves the chown went through the vetted descriptor rather than the path. */
    assert_int_equal(g_secret_chown_uid, getuid());
    assert_int_equal(g_secret_chown_gid, getgid());
}

/* The re-enrollment secret shares client.keys's 0770 root:wazuh directory, so the same link swap
 * applies -- and lands harder, because this chown names the unprivileged user as the OWNER rather
 * than only its group: following a planted link would hand that user outright ownership of
 * whatever it points at. A linked path must be refused, not followed.
 *
 * Driven with a manager response that carries no secret, so the link planted below is still in
 * place when the chown runs: a response WITH a secret would have TempFile() and
 * w_move_file_nofollow() replace the link with a real file first, which is the very thing that
 * makes the real-world window a race rather than a standing hole. */
static void test_reenroll_secret_link_is_not_chowned(void **state) {
    (void) state;
    /* A *valid* store ("<id> <secret>\n", see w_reenroll_secret_store()), not arbitrary bytes:
     * the bootstrap reads the existing store on its way through, and junk here would log a
     * "malformed" merror of its own and blur what this test is actually pinning. */
    write_file("etc/other-file", "001 " REENROLL_SECRET "\n");
    assert_int_equal(link("etc/other-file", AGENT_REENROLL_SECRET), 0);
    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    expect_any_always(__wrap__mdebug1, formatted_msg);

    /* A valid store on disk means w_enrollment_build_request() prefers it over every other
     * credential (#39064), so this is the re-enrollment path, not the password one. */
    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg,
                  "Re-enrolling with this agent's own re-enrollment secret.");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");
    /* The refusal is reported and the bootstrap still succeeds -- enrollment already happened,
     * same disposition as client.keys's own chown failure. EMLINK is what w_openat_nofollow_vetted()
     * returns for a hard-linked path. */
    expect_string(__wrap__merror, formatted_msg,
                  "Could not change ownership of '" AGENT_REENROLL_SECRET "': "
                  "Too many links (31).");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);

    /* Nothing was chowned: the vetted open refused the link before fchown() was reached. */
    assert_int_equal(g_secret_chown_uid, (uid_t) -1);
    assert_int_equal(g_secret_chown_gid, (gid_t) -1);
}

/* A manager that sends no secret must still complete the bootstrap: the token path predates this
 * field and an older manager is not an error. */
static void test_bootstrap_without_a_secret_leaves_no_store(void **state) {
    (void) state;

    write_token_file(true, true, NULL);

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_any(__wrap__mdebug1, formatted_msg);

    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");
    expect_string(__wrap__minfo, formatted_msg,
                  "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's "
                  "trust anchor.");

    assert_int_equal(w_agent_token_bootstrap(getuid(), getgid()), 0);
    assert_int_equal(IsFile(KEYS_FILE), 0);
    assert_int_not_equal(IsFile(AGENT_REENROLL_SECRET), 0);
}


/* --- the transaction ------------------------------------------------------------------
 *
 * These drive w_agent_token_enroll() directly: the latched wrapper always passes
 * transactional=false, because a first boot has nothing to roll back to, so nothing that goes
 * through w_agent_token_bootstrap() can reach this code at all. It is the mechanism the PR's
 * evidence cites for "commit fails -> previous identity restored byte for byte", and until now
 * no test touched it. */

#define PREVIOUS_KEY_LINE "007 old-agent any 1111111111111111111111111111111111111111111111111111111111111111\n"

/* The enrollment reaches the manager and client.keys is replaced; then the anchor's rename --
 * the last step of the commit -- fails. Without the rollback the agent is left holding the new
 * manager's key against the old manager's anchor, able to verify neither. */
static void test_failed_commit_restores_the_previous_key(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(true, true, NULL);

    write_file(KEYS_FILE, PREVIOUS_KEY_LINE);
    write_file(AGENT_ANCHOR_CA, "OLD-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    opts.transactional = true;

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");
    /* The messages themselves are asserted by the tests above; here the subject is the on-disk
     * outcome, so any logging is allowed rather than restated. No mdebug1: both files already
     * exist here, so TempFile() never emits its FSTAT_ERROR line, and cmocka counts an
     * always-expectation that is never consumed as a leftover. */
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__merror, formatted_msg);

    g_fail_anchor_move = true;

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_COMMIT);

    /* The whole point: byte for byte, not merely present. */
    assert_string_equal(read_file(KEYS_FILE), PREVIOUS_KEY_LINE);
    assert_true(report.rolled_back);
    /* Empty means the backup was consumed by a successful restore; a path here would mean the
     * operator has to put it back by hand. */
    assert_string_equal(report.keys_backup, "");

    free(token);
}

/* The same, with a client.keys that rename() can't replace, as when it is a single-file bind mount:
 * the new key goes into it by copy, and the rollback has to put the previous one back into that
 * same file. */
static void test_failed_commit_restores_the_previous_key_into_a_bind_mounted_client_keys(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(true, true, NULL);
    char content[256] = {0};
    int held;

    write_file(KEYS_FILE, PREVIOUS_KEY_LINE);
    write_file(AGENT_ANCHOR_CA, "OLD-CA");
    /* The file a bind mount pins */
    held = open(KEYS_FILE, O_RDONLY);
    assert_int_not_equal(held, -1);

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    opts.transactional = true;

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__merror, formatted_msg);
    /* Each move onto client.keys logs that it is copying instead of renaming */
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_count(__wrap__mferror, formatted_msg, -2);

    g_fail_anchor_move = true;
    g_busy_keys_rename = true;

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_COMMIT);

    assert_true(report.rolled_back);
    assert_true(pread(held, content, sizeof(content) - 1, 0) > 0);
    close(held);
    assert_string_equal(content, PREVIOUS_KEY_LINE);
    assert_string_equal(report.keys_backup, "");

    free(token);
}

/* No backup is taken when there was nothing to save, and the report says so rather than claiming
 * a rollback that never happened. */
static void test_failed_commit_without_a_previous_key_reports_no_rollback(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(true, true, NULL);

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    opts.transactional = true;   /* asked for, but there is no key and no anchor to snapshot */

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");
    /* The messages themselves are asserted by the tests above; here the subject is the
     * on-disk outcome, so any logging is allowed rather than restated. */
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__merror, formatted_msg);

    g_fail_anchor_move = true;

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_COMMIT);
    assert_false(report.rolled_back);

    free(token);
}

/* The staged anchor holds the new CA. Every other failure branch removes it; this one used to
 * free the name and leave the file, so a repeatedly failing commit littered the certs directory. */
static void test_failed_commit_leaves_no_staged_anchor(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(true, true, NULL);
    char **leftovers;
    int staged = 0;

    write_file(KEYS_FILE, PREVIOUS_KEY_LINE);

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    opts.transactional = true;

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");
    /* The messages themselves are asserted by the tests above; here the subject is the
     * on-disk outcome, so any logging is allowed rather than restated. */
    expect_any_always(__wrap__mdebug1, formatted_msg);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__merror, formatted_msg);

    g_fail_anchor_move = true;


    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_COMMIT);

    leftovers = wreaddir("etc/certs");

    if (leftovers != NULL) {
        for (int i = 0; leftovers[i] != NULL; i++) {
            if (strncmp(leftovers[i], "root-ca.pem.", 12) == 0) {
                staged++;
            }
        }
        free_strarray(leftovers);
    }

    assert_int_equal(staged, 0);

    free(token);
}

/* The backup sits beside client.keys for the whole enrollment. When its name no longer holds the
 * copy that was taken, nothing is put back from it, and it is not reported as the backup either. */
static void test_failed_commit_never_restores_a_replaced_backup(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(true, true, NULL);

    write_file(KEYS_FILE, PREVIOUS_KEY_LINE);
    write_file(AGENT_ANCHOR_CA, "OLD-CA");
    write_file(SWAP_TARGET, SWAP_TARGET_CONTENT);

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    opts.transactional = true;

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, VALID_ENROLL_BODY);
    will_return(__wrap_hc_enroll, 1);
    expect_valid_ip("10.0.0.5");
    /* The subject is the on-disk outcome, as in the tests above. */
    expect_any_count(__wrap__mdebug1, formatted_msg, -2);
    expect_any_always(__wrap__minfo, formatted_msg);
    expect_any_always(__wrap__merror, formatted_msg);

    g_fail_anchor_move = true;
    g_replace_keys_backup = true;

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_COMMIT);

    assert_false(report.rolled_back);
    assert_string_equal(report.keys_backup, "");
    assert_string_not_equal(read_file(KEYS_FILE), SWAP_TARGET_CONTENT);
    assert_string_equal(read_file(SWAP_TARGET), SWAP_TARGET_CONTENT);

    free(token);
}

#ifdef __linux__
/* For expect_check() on a log line: whether it carries @p check_data, the part a test pins */
static int log_line_contains(const LargestIntegralType value, const LargestIntegralType check_data) {
    return strstr((const char *) value, (const char *) check_data) != NULL;
}

/* A copy of client.keys that could not be written in full is no backup. The enrollment is not
 * attempted -- no request is queued for hc_enroll() here -- and client.keys stays as it was. */
static void test_a_key_backup_that_cannot_be_written_stops_the_enrollment(void **state) {
    (void) state;
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report;
    char *token = make_token(true, true, NULL);

    write_file(KEYS_FILE, PREVIOUS_KEY_LINE);
    write_file(AGENT_ANCHOR_CA, "OLD-CA");

    opts.token_text = token;
    opts.uid = -1;
    opts.gid = -1;
    opts.transactional = true;

    will_return(__wrap_hc_fetch_cacerts, 200L);
    will_return(__wrap_hc_fetch_cacerts, "FAKE-CA-BODY");
    will_return(__wrap_hc_fetch_cacerts, 1);
    will_return(__wrap_hc_spki_pinned_certificate, PINNED_CERT);
    expect_any_count(__wrap__mdebug1, formatted_msg, -2);
    expect_any_always(__wrap__minfo, formatted_msg);
    /* The first error is the backup's, with the errno of the flush that failed */
    expect_check(__wrap__merror, formatted_msg, log_line_contains,
                 (LargestIntegralType)(uintptr_t)"aside: No space left on device (28).");
    expect_any_always(__wrap__merror, formatted_msg);

    g_backup_disk_full = true;

    assert_int_equal(w_agent_token_enroll(&opts, &report), W_TOKEN_ENROLL_ERR_ANCHOR);

    assert_string_equal(read_file(KEYS_FILE), PREVIOUS_KEY_LINE);
    assert_false(report.rolled_back);

    free(token);
}
#endif

/* A token longer than the reader's buffer used to come back silently cut short, and the caller
 * then refused it as malformed -- which points whoever reads that message at the token's contents
 * instead of its size. Refusing it outright is what lets both callers say so. */
static void test_a_token_too_long_to_fit_is_refused_rather_than_truncated(void **state) {
    (void) state;

    char *oversized;
    os_calloc(W_ETOKEN_MAX_FILE_BYTES + 64, sizeof(char), oversized);
    memset(oversized, 'A', W_ETOKEN_MAX_FILE_BYTES + 32);
    write_file("etc/enrollment_token", oversized);
    os_free(oversized);

    char *token = w_agent_token_read_file("etc/enrollment_token");

    assert_null(token);
}

/* The boundary the guard above is measured against: a line that fills the buffer exactly, with
 * nothing after it, is not truncated and must be returned whole. The reader used to hand back
 * W_ETOKEN_MAX_FILE_BYTES - 2 characters here, quietly dropping the last one. */
static void test_a_token_that_fills_the_buffer_exactly_is_read_whole(void **state) {
    (void) state;

    const size_t longest = W_ETOKEN_MAX_FILE_BYTES - 1;
    char *exact;

    os_calloc(longest + 1, sizeof(char), exact);
    memset(exact, 'A', longest);
    write_file("etc/enrollment_token", exact);

    char *token = w_agent_token_read_file("etc/enrollment_token");

    assert_non_null(token);
    assert_int_equal(strlen(token), longest);
    assert_string_equal(token, exact);

    os_free(exact);
    os_free(token);
}

/* The reader's scratch buffer holds the credential too: it is wiped before it is freed, so the
 * copy handed back is the only one left. */
static void test_the_token_file_reader_wipes_its_buffer(void **state) {
    (void) state;

    write_file("etc/enrollment_token", "TOKEN-TO-WIPE\n");
    g_cleanse_watch = "TOKEN-TO-WIPE";

    char *token = w_agent_token_read_file("etc/enrollment_token");

    assert_string_equal(token, "TOKEN-TO-WIPE");
    assert_true(g_cleansed_watch);
    os_free(token);
}

/* The stream form does the same. */
static void test_the_token_stream_reader_wipes_its_buffer(void **state) {
    (void) state;
    char input[] = "TOKEN-TO-WIPE\n";
    FILE *in = fmemopen(input, strlen(input), "r");
    char *token = NULL;

    g_cleanse_watch = "TOKEN-TO-WIPE";

    assert_int_equal(w_agent_token_read_stream(in, &token), W_TOKEN_READ_OK);
    fclose(in);

    assert_string_equal(token, "TOKEN-TO-WIPE");
    assert_true(g_cleansed_watch);
    os_free(token);
}

/* The stream form, shared by --show-token and wazuh-agent-auth. A shell pipe appends a newline and
 * an editor may leave trailing blanks; both go, and nothing inside the token is touched. */
static void test_a_streamed_token_comes_back_trimmed(void **state) {
    (void) state;
    char input[] = "TOKEN with inner space \t\r\n";
    FILE *in = fmemopen(input, strlen(input), "r");
    char *token = NULL;

    assert_int_equal(w_agent_token_read_stream(in, &token), W_TOKEN_READ_OK);
    fclose(in);

    assert_string_equal(token, "TOKEN with inner space");
    os_free(token);
}

/* Empty is not this reader's to refuse: --show-token hands it to the decoder, which says what is
 * wrong with it, and wazuh-agent-auth refuses it with its own message. */
static void test_an_empty_stream_reads_as_an_empty_token(void **state) {
    (void) state;
    char input[] = "\n";
    FILE *in = fmemopen(input, strlen(input), "r");
    char *token = NULL;

    assert_int_equal(w_agent_token_read_stream(in, &token), W_TOKEN_READ_OK);
    fclose(in);

    assert_string_equal(token, "");
    os_free(token);
}

/* fread() never terminates what it reads. The longest token that fits comes back whole, at its
 * own length and terminated. */
static void test_a_streamed_token_that_fills_the_buffer_exactly_is_read_whole(void **state) {
    (void) state;
    const size_t longest = W_ETOKEN_MAX_FILE_BYTES - 1;
    char *input;
    char *token = NULL;

    os_calloc(longest + 1, sizeof(char), input);
    memset(input, 'A', longest);
    FILE *in = fmemopen(input, longest, "r");

    assert_int_equal(w_agent_token_read_stream(in, &token), W_TOKEN_READ_OK);
    fclose(in);

    assert_int_equal(strlen(token), longest);
    assert_string_equal(token, input);
    os_free(input);
    os_free(token);
}

static void test_a_streamed_token_too_long_to_fit_is_refused(void **state) {
    (void) state;
    char *input;
    char *token = NULL;

    os_calloc(W_ETOKEN_MAX_FILE_BYTES + 1, sizeof(char), input);
    memset(input, 'A', W_ETOKEN_MAX_FILE_BYTES);
    FILE *in = fmemopen(input, W_ETOKEN_MAX_FILE_BYTES, "r");

    assert_int_equal(w_agent_token_read_stream(in, &token), W_TOKEN_READ_TOO_BIG);
    fclose(in);

    assert_null(token);
    os_free(input);
}

/* A stream that cannot be read is told apart from one that held nothing. */
static void test_an_unreadable_stream_is_reported_as_such(void **state) {
    (void) state;
    char backing[16] = {0};
    FILE *in = fmemopen(backing, sizeof(backing), "w");
    char *token = NULL;

    assert_int_equal(w_agent_token_read_stream(in, &token), W_TOKEN_READ_IO);
    fclose(in);

    assert_null(token);
}

/* A terminal never produces a token, and blocking on one reads as a hang. Refused before anything
 * is read from it. */
static void test_a_terminal_is_refused_before_it_is_read(void **state) {
    (void) state;
    char input[] = "TOKEN\n";
    FILE *in = fmemopen(input, strlen(input), "r");
    char *token = NULL;
    w_token_read_status_t status;

    g_stream_is_a_tty = true;
    status = w_agent_token_read_stream(in, &token);
    g_stream_is_a_tty = false;

    assert_int_equal(status, W_TOKEN_READ_TTY);
    assert_int_equal(ftell(in), 0);
    fclose(in);

    assert_null(token);
}

#ifdef AGENT_KEYS_SUBDIR
/* ---- w_agent_keys_dir_prepare() ---- */

static void empty_keys_dir(void) {
    unlink(KEYS_FILE);
    unlink(AGENT_REENROLL_SECRET);
    remove_staged_siblings(AGENT_KEYS_DIR, "client.keys.");
}

/* A missing etc/keys is created, root-owned and group-writable, through a descriptor. */
static void test_keys_dir_prepare_creates_the_directory(void **state) {
    struct stat st;
    (void) state;
    empty_keys_dir();
    assert_int_equal(rmdir(AGENT_KEYS_DIR), 0);

    w_agent_keys_dir_prepare(getgid());

    assert_int_equal(lstat(AGENT_KEYS_DIR, &st), 0);
    assert_true(S_ISDIR(st.st_mode));
    assert_int_equal(g_keys_dir_chown_uid, 0);
    assert_int_equal(g_keys_dir_chown_gid, getgid());
    /* Not sticky: the agent must rename over a client.keys the boot repair handed to root. */
    assert_int_equal(g_keys_dir_chmod_mode, 0770);
}

/* A symlink where the directory belongs is replaced, not followed. */
static void test_keys_dir_prepare_replaces_a_symlink(void **state) {
    struct stat st;
    (void) state;
    empty_keys_dir();
    assert_int_equal(rmdir(AGENT_KEYS_DIR), 0);
    assert_int_equal(symlink("certs", AGENT_KEYS_DIR), 0);

    w_agent_keys_dir_prepare(getgid());

    assert_int_equal(lstat(AGENT_KEYS_DIR, &st), 0);
    assert_true(S_ISDIR(st.st_mode));
    /* etc/certs, the link's target, was left alone. */
    assert_int_equal(g_dir_chmod_mode, (mode_t) -1);
    assert_int_equal(g_keys_dir_chmod_mode, 0770);
}

static void test_keys_dir_prepare_moves_a_legacy_key(void **state) {
    (void) state;
    empty_keys_dir();
    write_file(AGENT_LEGACY_KEYS_FILE, "001 test-agent any aaaa\n");
    expect_string(__wrap__minfo, formatted_msg, "Moved '" AGENT_LEGACY_KEYS_FILE "' to '" KEYS_FILE "'.");

    w_agent_keys_dir_prepare(getgid());

    assert_string_equal(read_file(KEYS_FILE), "001 test-agent any aaaa\n");
    assert_int_not_equal(IsFile(AGENT_LEGACY_KEYS_FILE), 0);
}

/* The package's empty placeholder at the new path does not block the move. */
static void test_keys_dir_prepare_moves_a_legacy_key_over_an_empty_one(void **state) {
    (void) state;
    write_file(KEYS_FILE, "");
    write_file(AGENT_LEGACY_KEYS_FILE, "001 test-agent any aaaa\n");
    expect_string(__wrap__minfo, formatted_msg, "Moved '" AGENT_LEGACY_KEYS_FILE "' to '" KEYS_FILE "'.");

    w_agent_keys_dir_prepare(getgid());

    assert_string_equal(read_file(KEYS_FILE), "001 test-agent any aaaa\n");
    assert_int_not_equal(IsFile(AGENT_LEGACY_KEYS_FILE), 0);
}

static void test_keys_dir_prepare_drops_an_empty_legacy_key(void **state) {
    (void) state;
    write_file(KEYS_FILE, "001 test-agent any aaaa\n");
    write_file(AGENT_LEGACY_KEYS_FILE, "");

    w_agent_keys_dir_prepare(getgid());

    assert_string_equal(read_file(KEYS_FILE), "001 test-agent any aaaa\n");
    assert_int_not_equal(IsFile(AGENT_LEGACY_KEYS_FILE), 0);
}

/* Two different keys: the agent keeps using the new one and nothing is deleted. */
static void test_keys_dir_prepare_keeps_both_keys_when_both_hold_one(void **state) {
    (void) state;
    write_file(KEYS_FILE, "002 new-agent any bbbb\n");
    write_file(AGENT_LEGACY_KEYS_FILE, "001 test-agent any aaaa\n");
    expect_string(__wrap__mwarn, formatted_msg,
                  "Both '" AGENT_LEGACY_KEYS_FILE "' and '" KEYS_FILE "' exist; using '" KEYS_FILE
                  "'. Remove '" AGENT_LEGACY_KEYS_FILE "' once checked.");

    w_agent_keys_dir_prepare(getgid());

    assert_string_equal(read_file(KEYS_FILE), "002 new-agent any bbbb\n");
    assert_string_equal(read_file(AGENT_LEGACY_KEYS_FILE), "001 test-agent any aaaa\n");
}

static void test_keys_dir_prepare_refuses_a_hard_linked_legacy_key(void **state) {
    (void) state;
    empty_keys_dir();
    write_file("etc/other-file", "001 test-agent any aaaa\n");
    assert_int_equal(link("etc/other-file", AGENT_LEGACY_KEYS_FILE), 0);
    expect_string(__wrap__mwarn, formatted_msg,
                  "'" AGENT_LEGACY_KEYS_FILE "' is not a regular file with a single link; not moving it to '"
                  KEYS_FILE "'.");

    w_agent_keys_dir_prepare(getgid());

    assert_int_not_equal(IsFile(KEYS_FILE), 0);
    assert_int_equal(IsFile(AGENT_LEGACY_KEYS_FILE), 0);
}

static void test_keys_dir_prepare_moves_a_legacy_secret(void **state) {
    (void) state;
    empty_keys_dir();
    write_file(AGENT_LEGACY_REENROLL_SECRET, "001 " REENROLL_SECRET "\n");
    expect_string(__wrap__minfo, formatted_msg,
                  "Moved '" AGENT_LEGACY_REENROLL_SECRET "' to '" AGENT_REENROLL_SECRET "'.");

    w_agent_keys_dir_prepare(getgid());

    assert_string_equal(read_file(AGENT_REENROLL_SECRET), "001 " REENROLL_SECRET "\n");
    assert_int_not_equal(IsFile(AGENT_LEGACY_REENROLL_SECRET), 0);
}

/* A secret older than the current one is useless, so it is destroyed rather than kept. */
static void test_keys_dir_prepare_discards_a_stale_legacy_secret(void **state) {
    (void) state;
    write_file(AGENT_REENROLL_SECRET, "001 " REENROLL_SECRET "\n");
    write_file(AGENT_LEGACY_REENROLL_SECRET, "001 stale\n");

    w_agent_keys_dir_prepare(getgid());

    assert_string_equal(read_file(AGENT_REENROLL_SECRET), "001 " REENROLL_SECRET "\n");
    assert_int_not_equal(IsFile(AGENT_LEGACY_REENROLL_SECRET), 0);
}

/* A link at the old path is removed, never followed, as the packages do. */
static void test_keys_dir_prepare_removes_a_legacy_key_link(void **state) {
    struct stat st;
    (void) state;
    empty_keys_dir();
    write_file("etc/other-file", "001 test-agent any aaaa\n");
    assert_int_equal(symlink("other-file", AGENT_LEGACY_KEYS_FILE), 0);
    expect_string(__wrap__mwarn, formatted_msg, "'" AGENT_LEGACY_KEYS_FILE "' was a link; removed it.");

    w_agent_keys_dir_prepare(getgid());

    assert_int_not_equal(lstat(AGENT_LEGACY_KEYS_FILE, &st), 0);
    assert_int_not_equal(IsFile(KEYS_FILE), 0);
    assert_string_equal(read_file("etc/other-file"), "001 test-agent any aaaa\n");
}

/* The secret goes with the key it was issued for. */
static void test_keys_dir_prepare_moved_key_brings_its_secret(void **state) {
    (void) state;
    write_file(KEYS_FILE, "");
    write_file(AGENT_REENROLL_SECRET, "002 other\n");
    write_file(AGENT_LEGACY_KEYS_FILE, "001 test-agent any aaaa\n");
    write_file(AGENT_LEGACY_REENROLL_SECRET, "001 " REENROLL_SECRET "\n");
    expect_string(__wrap__minfo, formatted_msg, "Moved '" AGENT_LEGACY_KEYS_FILE "' to '" KEYS_FILE "'.");
    expect_string(__wrap__minfo, formatted_msg,
                  "Moved '" AGENT_LEGACY_REENROLL_SECRET "' to '" AGENT_REENROLL_SECRET "'.");

    w_agent_keys_dir_prepare(getgid());

    assert_string_equal(read_file(KEYS_FILE), "001 test-agent any aaaa\n");
    assert_string_equal(read_file(AGENT_REENROLL_SECRET), "001 " REENROLL_SECRET "\n");
}

static void test_keys_dir_prepare_moved_key_drops_another_secret(void **state) {
    (void) state;
    write_file(KEYS_FILE, "");
    write_file(AGENT_REENROLL_SECRET, "002 other\n");
    write_file(AGENT_LEGACY_KEYS_FILE, "001 test-agent any aaaa\n");
    expect_string(__wrap__minfo, formatted_msg, "Moved '" AGENT_LEGACY_KEYS_FILE "' to '" KEYS_FILE "'.");
    expect_string(__wrap__mwarn, formatted_msg,
                  "Removed '" AGENT_REENROLL_SECRET "': the key from '" AGENT_LEGACY_KEYS_FILE
                  "' replaced the one it was issued for.");

    w_agent_keys_dir_prepare(getgid());

    assert_string_equal(read_file(KEYS_FILE), "001 test-agent any aaaa\n");
    assert_int_not_equal(IsFile(AGENT_REENROLL_SECRET), 0);
}

static void test_keys_dir_prepare_kept_key_keeps_its_secret(void **state) {
    (void) state;
    write_file(KEYS_FILE, "002 new-agent any bbbb\n");
    write_file(AGENT_LEGACY_KEYS_FILE, "001 test-agent any aaaa\n");
    write_file(AGENT_LEGACY_REENROLL_SECRET, "001 " REENROLL_SECRET "\n");
    expect_string(__wrap__mwarn, formatted_msg,
                  "Both '" AGENT_LEGACY_KEYS_FILE "' and '" KEYS_FILE "' exist; using '" KEYS_FILE
                  "'. Remove '" AGENT_LEGACY_KEYS_FILE "' once checked.");

    w_agent_keys_dir_prepare(getgid());

    assert_string_equal(read_file(AGENT_LEGACY_REENROLL_SECRET), "001 " REENROLL_SECRET "\n");
    assert_int_not_equal(IsFile(AGENT_REENROLL_SECRET), 0);
}

#endif /* AGENT_KEYS_SUBDIR */

/* ---- anchor marker ownership ---- */

static void test_marker_trusted_only_as_a_plain_file_of_this_user(void **state) {
    struct stat st = {0};
    (void) state;

    st.st_mode = S_IFREG | 0640;
    st.st_uid = geteuid();
    assert_true(w_token_bootstrap_marker_trusted(&st));

    st.st_uid = geteuid() + 1;
    assert_false(w_token_bootstrap_marker_trusted(&st));

    st.st_uid = geteuid();
    st.st_mode = S_IFDIR | 0750;
    assert_false(w_token_bootstrap_marker_trusted(&st));

    st.st_mode = S_IFLNK | 0777;
    assert_false(w_token_bootstrap_marker_trusted(&st));
}

/* A directory under the marker's name would make the create fail with EEXIST and leave no marker. */
static void test_planted_marker_directory_is_replaced(void **state) {
    struct stat st;
    (void) state;
    assert_int_equal(mkdir(AGENT_ANCHOR_MARKER, 0755), 0);

    w_token_bootstrap_mark_anchor_committed(getgid());

    assert_int_equal(lstat(AGENT_ANCHOR_MARKER, &st), 0);
    assert_true(S_ISREG(st.st_mode));
}

static void test_planted_marker_symlink_is_replaced(void **state) {
    struct stat st;
    (void) state;
    write_file("etc/other-file", "");
    assert_int_equal(symlink("../other-file", AGENT_ANCHOR_MARKER), 0);

    w_token_bootstrap_mark_anchor_committed(getgid());

    assert_int_equal(lstat(AGENT_ANCHOR_MARKER, &st), 0);
    assert_true(S_ISREG(st.st_mode));
}

/* A marker this user already wrote is kept as it is. */
static void test_own_marker_is_kept(void **state) {
    struct stat before;
    struct stat after;
    (void) state;
    write_file(AGENT_ANCHOR_MARKER, "");
    assert_int_equal(stat(AGENT_ANCHOR_MARKER, &before), 0);

    w_token_bootstrap_mark_anchor_committed(getgid());

    assert_int_equal(stat(AGENT_ANCHOR_MARKER, &after), 0);
    assert_int_equal(before.st_ino, after.st_ino);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_no_token_file_is_noop, setup_test, teardown_test),
#ifdef AGENT_KEYS_SUBDIR
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_creates_the_directory, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_replaces_a_symlink, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_moves_a_legacy_key, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_moves_a_legacy_key_over_an_empty_one, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_drops_an_empty_legacy_key, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_keeps_both_keys_when_both_hold_one, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_refuses_a_hard_linked_legacy_key, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_moves_a_legacy_secret, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_discards_a_stale_legacy_secret, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_removes_a_legacy_key_link, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_moved_key_brings_its_secret, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_moved_key_drops_another_secret, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_dir_prepare_kept_key_keeps_its_secret, setup_test, teardown_test),
#endif
        cmocka_unit_test_setup_teardown(test_marker_trusted_only_as_a_plain_file_of_this_user, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_planted_marker_directory_is_replaced, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_planted_marker_symlink_is_replaced, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_own_marker_is_kept, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_anchor_already_present_skips_and_discards_the_token, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_already_enrolled_without_a_token_is_noop, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_already_enrolled_with_a_token_installs_the_anchor_only, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_already_enrolled_pin_mismatch_starts_without_an_anchor, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_already_enrolled_unreachable_manager_keeps_the_token, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_already_enrolled_empty_token_is_discarded, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_client_keys_hard_link_is_not_chowned, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_keys_chown_failure_is_logged, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_anchor_latch_keys_chown_failure_is_quiet, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_anchor_latch_repairs_pre_39321_ownership, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_empty_placeholder_keys_file_is_not_already_enrolled, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enrollment_removes_a_ca_staged_by_an_upgrade, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_malformed_token_logs_named_error_and_writes_nothing, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_fetch_adr_unreachable_logs_named_error_and_writes_nothing, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_fetch_not_found_logs_named_error_and_writes_nothing, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_fetch_forbidden_names_the_client_certificate, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_fetch_forbidden_detail_reaches_the_report_whole, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_fetch_rate_limited_is_transient_and_writes_nothing, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_fetch_ca_mismatch_logs_named_error_and_writes_nothing, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_pin_mismatch_logs_named_error_and_writes_nothing, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_fatal_token_refusal_discards_the_dead_token, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_disabled_enrollment_keeps_the_token, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_certificate_mismatch_403_is_permanent_and_keeps_the_token, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_other_400_is_permanent_with_the_manager_reason, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_invalid_signature_401_is_permanent_and_keeps_the_token, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enrollment_key_unavailable_is_retried_without_a_limit, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_unreadable_403_is_permanent_with_the_status, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_unclassified_401_is_pending, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_unknown_401_class_is_pending_and_gives_up_naming_no_reason, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_stale_token_gives_up_naming_the_clock, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_invalid_signature_401_on_a_credential_less_token_is_pending_on_the_password, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_credential_less_token_presents_authd_pass_despite_a_leftover_secret, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_invalid_request_401_is_pending_on_the_password, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_invalid_request_401_on_a_credential_bearing_token_is_permanent, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_token_unknown_is_pending_and_keeps_the_token, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_stale_token_is_pending, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_token_revoked_401_is_permanent_and_deletes_the_token, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_token_expired_401_is_permanent_and_deletes_the_token, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_missing_group_is_retried_and_keeps_the_token, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bound_pending_passes_other_results_through, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bound_pending_retries_within_the_window, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bound_pending_gives_up_after_the_window, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bound_pending_give_up_sets_the_failure, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bound_pending_window_survives_transient_results, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bound_pending_resets_on_a_final_result, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bound_pending_password_gives_up_naming_the_password, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bound_pending_window_is_shared_by_both_pending_kinds, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bound_pending_resets_on_a_manager_refusal, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bound_pending_logs_a_run_of_refusals_once, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_full_happy_path_via_pin, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_explicit_none_warns_and_still_enrolls_verified, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_inferred_none_does_not_warn, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_failed_commit_restores_the_previous_key, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_failed_commit_restores_the_previous_key_into_a_bind_mounted_client_keys,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_failed_commit_without_a_previous_key_reports_no_rollback, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_failed_commit_leaves_no_staged_anchor, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_failed_commit_never_restores_a_replaced_backup, setup_test, teardown_test),
#ifdef __linux__
        cmocka_unit_test_setup_teardown(test_a_key_backup_that_cannot_be_written_stops_the_enrollment, setup_test,
                                        teardown_test),
#endif
        cmocka_unit_test_setup_teardown(test_fresh_enrollment_keys_chown_failure_logs_merror, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_credential_less_token_enrolls_with_authd_pass_when_enrollment_is_disabled, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_credential_less_token_without_authd_pass_presents_no_credential, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_credential_less_token_with_explicit_none_still_verifies_full, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_credential_bearing_token_does_not_present_authd_pass, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_credential_less_embedded_ca_token_enrolls_and_installs_the_anchor, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_credential_less_token_pin_mismatch_is_permanent, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_credential_less_token_unreachable_manager_is_transient, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_full_happy_path_via_ca_pem, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_pin_path_presents_the_client_certificate, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_embedded_ca_path_presents_the_client_certificate, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_fetch_failure_with_client_certificate_writes_nothing, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_client_certificate_without_key_is_refused_before_any_request,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_missing_client_certificate_file_is_refused_before_any_request,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_broken_client_identity_is_a_request_error_for_both_token_kinds,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_empty_client_identity_counts_as_not_configured, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_fetch_tls_rejection_is_named_and_permanent, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_fetch_without_tls_alert_stays_adr_unreachable, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_tls_rejection_is_named_permanent_and_reported, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_flat_403_reason_reaches_the_report, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_transport_failure_stays_transient_and_is_reported,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_duplicate_after_a_timeout_names_the_cause_and_is_retried,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_credential_less_duplicate_after_a_timeout_names_the_cause,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_credential_less_duplicate_for_another_name_stays_generic,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_credential_less_duplicate_without_a_timeout_stays_generic,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_unusable_200_then_duplicate_names_the_unreadable_answer,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_duplicate_without_a_timeout_stays_generic,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_will_enroll_only_with_a_token_and_neither_anchor_nor_key,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_duplicate_after_a_connection_failure_stays_generic,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_tls_rejection_is_not_recorded_as_a_lost_answer,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_passes_the_configured_timeout,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_unreadable_5xx_body_reports_the_status,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_5xx_with_a_manager_message_adds_no_detail,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_token_refusal_without_a_message_adds_no_detail,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_404_not_found_reports_the_path,
                                        setup_test, teardown_test),
        cmocka_unit_test(test_tls_rejection_classifier),
        cmocka_unit_test_setup_teardown(test_certs_only_embedded_ca_ignores_a_broken_client_identity,
                                        setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bootstrap_stores_the_reenroll_secret_from_the_root_path, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_bootstrap_without_a_secret_leaves_no_store, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reenroll_secret_link_is_not_chowned, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_token_too_long_to_fit_is_refused_rather_than_truncated, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_a_token_that_fills_the_buffer_exactly_is_read_whole, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_the_token_file_reader_wipes_its_buffer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_the_token_stream_reader_wipes_its_buffer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_embedded_ca_token_larger_than_the_old_cap_is_read, setup_test, teardown_test),
        cmocka_unit_test(test_a_streamed_token_comes_back_trimmed),
        cmocka_unit_test(test_an_empty_stream_reads_as_an_empty_token),
        cmocka_unit_test(test_a_streamed_token_that_fills_the_buffer_exactly_is_read_whole),
        cmocka_unit_test(test_a_streamed_token_too_long_to_fit_is_refused),
        cmocka_unit_test(test_an_unreadable_stream_is_reported_as_such),
        cmocka_unit_test(test_a_terminal_is_refused_before_it_is_read),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
