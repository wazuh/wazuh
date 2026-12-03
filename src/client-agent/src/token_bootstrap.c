/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "agentd.h"
#include "token_bootstrap.h"
#include "enrollment.h"
#include "enrollment_token.h"
#include "reenroll_secret.h"
#include "shred_file.h"

#include <openssl/crypto.h>

#ifdef WAZUH_UNIT_TESTING
    // Remove static qualifier when unit testing
    #define STATIC
#else
    #define STATIC static
#endif

STATIC int w_token_bootstrap_split_dir_filename(const char *path, char *buf, size_t buf_size,
                                                 const char **filename);
STATIC void w_token_bootstrap_ensure_parent_dir(const char *path, int gid);
STATIC void w_token_bootstrap_mark_anchor_committed(int gid);
#ifndef WIN32
STATIC int w_token_bootstrap_open_parent_nofollow(const char *path, char *dir, size_t dir_size,
                                                  const char **filename);
STATIC int w_token_bootstrap_open_and_chown(const char *path, uid_t owner, gid_t group);
STATIC int w_token_bootstrap_open_and_chown_keys(int gid);
STATIC void w_token_bootstrap_repair_anchor_ownership(int uid, int gid);
STATIC bool w_token_bootstrap_marker_trusted(const struct stat *statbuf);
#ifdef AGENT_KEYS_SUBDIR
typedef enum {
    W_LEGACY_KEY_NONE,  /* No key in etc/ took the place of the one in AGENT_KEYS_DIR. */
    W_LEGACY_KEY_MOVED, /* A non-empty key from etc/ replaced it. */
    W_LEGACY_KEY_KEPT   /* A non-empty key stays in etc/. */
} w_legacy_key_t;
STATIC bool w_agent_keys_legacy_file(int etcfd, const char *legacy, const char *current, struct stat *statbuf);
STATIC w_legacy_key_t w_agent_keys_migrate_key(int etcfd, int keysfd);
STATIC void w_agent_keys_migrate_secret(int etcfd, int keysfd, w_legacy_key_t key);
#endif
#endif
STATIC void w_token_bootstrap_chown_keys_file(int gid, bool quiet_on_failure);

/* Whether the explicit-'none' warning was already issued; a variable of its own so unit tests can reset it. */
STATIC bool g_token_none_warned = false;

/* Whether the previous result was a manager refusal, so a run of them logs at info only once. */
STATIC bool g_token_refused_before = false;
/* Why the last W_TOKEN_BOOTSTRAP_PENDING was returned, for the message when its window runs out.
 * An int so unit tests can reset it without the enum. */
enum {
    TOKEN_PENDING_UNKNOWN_TOKEN = 0,
    TOKEN_PENDING_CLOCK,
    TOKEN_PENDING_UNEXPLAINED
};
STATIC int g_token_pending_cause = TOKEN_PENDING_UNKNOWN_TOKEN;

/**
 * @brief Reads the one-shot enrollment token file, mirroring
 *        w_enrollment_load_password()'s fopen/fgets read style (enrollment.c), sized for a
 *        token instead of a short password.
 * @return A newly allocated, trimmed copy of the file's first line, or NULL when the file is
 *         missing, empty, unreadable, or holds a first line too long to fit.
 */
char *w_agent_token_read_file(const char *path) {
    FILE *fp = wfopen(path, "r");

    if (!fp) {
        return NULL;
    }

    /* Heap, not stack: since #39321 this bound is sized for an embedded-CA token (see its own
     * comment) and 96 KB is far too much to put on a frame. Capacity is the bound itself, as it
     * was when this was an array of that size, so the longest line fgets() will return whole is
     * still W_ETOKEN_MAX_FILE_BYTES - 1 characters. */
    char *buf;
    os_calloc(W_ETOKEN_MAX_FILE_BYTES, sizeof(char), buf);

    char *read_ok = fgets(buf, W_ETOKEN_MAX_FILE_BYTES, fp);

    /* fgets() stops at a newline, at end of file, or because the buffer filled, and reports all
     * three the same way. Only the last is a problem: the token arrives quietly cut short and is
     * then refused as malformed, which sends whoever reads that message off to inspect a token
     * that is merely too big. Asking whether anything is left to read is what separates the
     * buffer filling from the line simply ending. */
    bool truncated = (read_ok != NULL && strchr(buf, '\n') == NULL && fgetc(fp) != EOF);

    fclose(fp);

    char *token = NULL;

    if (read_ok && !truncated) {
        size_t len = strlen(buf);

        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
            buf[--len] = '\0';
        }

        if (len > 0) {
            os_strdup(buf, token);
        }
    }

    /* The token carries the credential; the copy handed back is the only one left */
    OPENSSL_cleanse(buf, W_ETOKEN_MAX_FILE_BYTES);
    os_free(buf);
    return token;
}

/* Drops trailing newlines, carriage returns, spaces and tabs from the first `length` bytes */
static void w_agent_token_trim(char *text, size_t length) {
    while (length > 0 && (text[length - 1] == '\n' || text[length - 1] == '\r' ||
                          text[length - 1] == ' ' || text[length - 1] == '\t')) {
        text[--length] = '\0';
    }
}

w_token_read_status_t w_agent_token_read_stream(FILE *in, char **text) {
    w_token_read_status_t status = W_TOKEN_READ_OK;
    char *buf;
    size_t length;

    *text = NULL;

    /* A terminal will never produce a token, so blocking on it reads as a hang. Checked before
     * the buffer exists, so the common mistake costs nothing. */
    if (isatty(fileno(in))) {
        return W_TOKEN_READ_TTY;
    }

    /* Heap, not stack: the bound is sized for a token that embeds a CA, and 96 KB is far too much
     * to put on a frame. */
    os_calloc(W_ETOKEN_MAX_FILE_BYTES + 1, sizeof(char), buf);
    length = fread(buf, 1, W_ETOKEN_MAX_FILE_BYTES, in);
    /* fread() never terminates what it reads */
    buf[length] = '\0';

    if (ferror(in)) {
        status = W_TOKEN_READ_IO;
    } else if (length == W_ETOKEN_MAX_FILE_BYTES) {
        status = W_TOKEN_READ_TOO_BIG;
    } else {
        w_agent_token_trim(buf, length);
        /* Handed back at its real size: a token is a few hundred bytes */
        os_strdup(buf, *text);
    }

    /* The token carries the credential; the copy handed back is the only one left */
    OPENSSL_cleanse(buf, length);
    os_free(buf);

    return status;
}

/**
 * @brief Splits @p path into its directory and filename components, using @p buf as backing
 *        storage for the directory (the last '/' is replaced with '\0' in place). Shared by
 *        w_token_bootstrap_ensure_parent_dir() and w_token_bootstrap_open_and_chown_keys() so
 *        this split only has to be kept correct in one place.
 * @param buf Backing storage for the directory component; must be at least @p buf_size bytes
 *        and outlives the string @p filename points into.
 * @param filename When non-NULL, set to the filename component (a pointer into @p buf).
 * @return 0 on success, -1 if @p path has no '/' (errno set to EINVAL).
 */
STATIC int w_token_bootstrap_split_dir_filename(const char *path, char *buf, size_t buf_size,
                                                 const char **filename) {
    char *slash;

    strncpy(buf, path, buf_size - 1);
    buf[buf_size - 1] = '\0';

    if ((slash = strrchr(buf, '/')) == NULL) {
        errno = EINVAL;
        return -1;
    }

    *slash = '\0';

    if (filename != NULL) {
        *filename = slash + 1;
    }

    return 0;
}

/**
 * @brief Ensures the directory holding @p path exists, creating it (and any of its own missing
 *        ancestors) if not -- mkdir_ex() creates @a path itself as a directory too, not just its
 *        ancestors, so this trims the final ('/'-separated) component off first. Needed because
 *        AGENT_ANCHOR_CA's directory (etc/certs) is created only by the manager's own installer,
 *        never the agent's (see its own doc comment in defs.h): a stock agent install has no
 *        such directory yet, and TempFile()'s mkstemp() needs it to already exist.
 *
 *        Left 01770 root:@p gid. mkdir_ex() creates it 0770 owned by whoever is running, which
 *        here is root -- and a root:root directory cannot be searched by the unprivileged user
 *        after the privilege drop, so the anchor inside becomes unopenable however permissive
 *        its own mode is, and the agent refuses to start on the next boot over a CA file that
 *        is sitting right there.
 *
 *        This was 0750 until #39321, on the reasoning that nothing running as the runtime user
 *        has any business replacing the CA it verifies its manager against. That is no longer
 *        true of the agent itself: a CA rotation is published by the manager and adopted by the
 *        agent, which is unprivileged by the time it adopts anything, so it must be able to
 *        replace this file. Group write is what rename(2) needs -- it never consults the target
 *        file's own mode, only the directory's -- and it is the same permission that already
 *        lets the runtime user replace a root-owned client.keys in etc/keys, the more sensitive of the
 *        two files by some distance.
 *
 *        The sticky bit is what keeps the grant no wider than that. It restricts unlink and
 *        rename-over to the owner of the file, so the agent can replace the anchor it owns and
 *        still cannot touch anything root-owned in the same directory. Plain 0770 would hand it
 *        the whole directory.
 *
 *        Windows has neither half of that reasoning: no privilege drop for the ownership to
 *        survive, and no uid/gid to express it with. The directory is left with what it
 *        inherits from the installation directory, which the installer has already narrowed to
 *        read-and-execute for everyone who is not an administrator -- enough here, since the
 *        anchor is a public certificate and what has to be prevented is replacing it, not
 *        reading it. Only mkdir_ex() runs there, and it still has to: the MSI does not ship a
 *        certs directory either, so TempFile()'s mkstemp() would have nowhere to land.
 */
STATIC void w_token_bootstrap_ensure_parent_dir(const char *path, int gid) {
    char dir[OS_FLSIZE + 1];

#ifdef WIN32
    (void)gid;
#endif

    if (w_token_bootstrap_split_dir_filename(path, dir, sizeof(dir), NULL) != 0) {
        return;
    }

    mkdir_ex(dir);

#ifndef WIN32
    if (chown(dir, 0, gid) != 0) {
        merror("Could not set ownership of '%s': %s (%d).", dir,
               strerror(errno), errno);
    }

    /* 01770, not 0750: the agent replaces this anchor at runtime when the manager publishes a new
     * CA bundle (#39321), and it is the unprivileged `wazuh` user by then. rename(2) never
     * consults the target file's own mode -- replacing a file is an operation on the directory
     * entry -- so group write here is the whole permission that refresh needs, exactly as it is
     * what already lets the runtime user replace a root-owned client.keys in etc/keys.
     *
     * The sticky bit is what keeps that from being a wider grant than intended: it restricts
     * unlink and rename-over to the owner of the file, so the agent can replace its own anchor
     * and still cannot touch anything root-owned that shares this directory -- the marker this
     * bootstrap writes beside the anchor among them. */
    if (chmod(dir, 01770) == -1) {
        merror("Could not set permissions on '%s': %s (%d).", dir,
               strerror(errno), errno);
    }
#endif /* !WIN32 */
}

#ifndef WIN32

/**
 * @brief Opens the directory holding @p path, refusing to follow a symlink standing in its place.
 *
 * w_openat_nofollow_vetted() protects the FINAL component only -- it opens its basedir with a
 * plain open(O_DIRECTORY) (file_op.c) -- which is right for the directories under INSTALLDIR/etc,
 * now 0750 root:wazuh and therefore not somewhere the runtime user can rename anything. Kept for
 * etc/certs as defence in depth: on older layouts etc was group-writable by that user, who could
 * replace `certs` itself with a symlink and redirect anything this process resolved through it.
 *
 * @param path      File whose parent directory is wanted.
 * @param dir       Buffer receiving that directory's path.
 * @param dir_size  Size of @p dir.
 * @param filename  Receives @p path's last component, pointing into @p dir's source; may be NULL.
 * @return A directory descriptor the caller must close, or -1 (errno set; ELOOP or ENOTDIR when
 *         a symlink was found where the directory should be).
 */
STATIC int w_token_bootstrap_open_parent_nofollow(const char *path, char *dir, size_t dir_size,
                                                  const char **filename) {
    if (w_token_bootstrap_split_dir_filename(path, dir, dir_size, filename) != 0) {
        return -1;
    }

    return open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

/**
 * @brief chown()s @p path to @p owner:@p group without following a symlink planted in its parent
 *        directory. Both files this is used for live in AGENT_KEYS_DIR, which is 0770 root:wazuh
 *        -- the runtime user can create entries there, and since #39321 the same is true of
 *        AGENT_ANCHOR_CA's own directory (01770 root:gid), so the reasoning below covers both.
 *        That user can replace the target with a symlink to an arbitrary root-owned
 *        file (e.g. /etc/shadow) and have this root-privileged call chown() the link's target
 *        instead, handing its own group -- or, where @p owner is that user, itself outright --
 *        access to whatever that target is. The open and vetting (O_NOFOLLOW, regular-file and
 *        hard-link checks) is delegated to w_openat_nofollow_vetted() (file_op.c), the same
 *        helper w_fopen_nofollow() and w_gzopen_nofollow() use, so this hardening logic only has
 *        to be kept correct in one place.
 * @return 0 on success, -1 on error (errno set: from open()/openat(), EINVAL when the resolved
 *         path is not a regular file, or EMLINK when it is a hard-linked one).
 */
STATIC int w_token_bootstrap_open_and_chown(const char *path, uid_t owner, gid_t group) {
    char dir[OS_FLSIZE + 1];
    const char *filename;
    int fd;
    int saved_errno;

    if (w_token_bootstrap_split_dir_filename(path, dir, sizeof(dir), &filename) != 0) {
        return -1;
    }

    if ((fd = w_openat_nofollow_vetted(dir, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0)) < 0) {
        return -1;
    }

    if (fchown(fd, owner, group) != 0) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    close(fd);
    return 0;
}

/**
 * @brief w_token_bootstrap_open_and_chown() for KEYS_FILE, to root:@p gid. Named so the three
 *        client.keys call sites read as one operation rather than repeating the owner pair.
 * @return 0 on success, -1 on error (errno set as w_token_bootstrap_open_and_chown()).
 */
STATIC int w_token_bootstrap_open_and_chown_keys(int gid) {
    return w_token_bootstrap_open_and_chown(KEYS_FILE, 0, (gid_t) gid);
}

/**
 * @brief w_token_bootstrap_open_and_chown_keys() plus the error log every one of its three call
 *        sites in this file would otherwise have to repeat identically.
 * @param quiet_on_failure When true, a failure is logged at debug level instead of merror(). Set
 *        by the two repair call sites that run on every single boot for as long as the failure's
 *        cause (e.g. a namespaced container without CAP_CHOWN) persists -- an unqualified
 *        merror() there would flood the log forever for a condition that will not self-resolve.
 *        The fresh-enrollment call site passes false: that chown runs once per enrollment, not
 *        once per boot, so a failure there stays a one-time, visible error.
 */
STATIC void w_token_bootstrap_chown_keys_file(int gid, bool quiet_on_failure) {
    if (w_token_bootstrap_open_and_chown_keys(gid) != 0) {
        if (quiet_on_failure) {
            mdebug1("Could not change ownership of '%s' (will retry on a later "
                    "boot): %s (%d).", KEYS_FILE, strerror(errno), errno);
        } else {
            merror("Could not change ownership of '%s': %s (%d).", KEYS_FILE,
                   strerror(errno), errno);
        }
    }
}

#else /* WIN32 */

/* Nothing to restore: the Windows agent runs as one service account from start to finish, so
 * client.keys is never written by a user the process later stops being. The symlink hardening
 * above has no Windows counterpart either -- w_openat_nofollow_vetted() is itself POSIX-only
 * (file_op.h). Kept as a real function rather than a macro so the three call sites below read
 * identically on both platforms. */
STATIC void w_token_bootstrap_chown_keys_file(int gid, bool quiet_on_failure) {
    (void)gid;
    (void)quiet_on_failure;
}

#endif /* WIN32 */

/* Retries what the manager's state can change; the rest is final. The list is on
 * w_token_enroll_report_t (token_bootstrap.h). A credential-less token signs with authd.pass, so
 * for it a 401 `invalid_request` (no password) or `invalid_signature` (a wrong one) is about the
 * password, not the token. */
static void token_enroll_classify_refusal(w_enroll_status_t status, bool has_key,
                                          w_token_enroll_report_t *report) {
    switch (status) {
        case W_ENROLL_ERR_DUPLICATE:
        case W_ENROLL_ERR_DISABLED:
            report->refused = true;
            break;
        case W_ENROLL_ERR_INVALID_REQUEST:
            report->refused = (report->authd_code == 9014);
            break;
        case W_ENROLL_ERR_AUTH_RETRY:
            if (strcmp(report->auth_class, "enrollment_key_unavailable") == 0) {
                report->refused = true;
            } else if (strcmp(report->auth_class, "invalid_request") == 0 ||
                       strcmp(report->auth_class, "invalid_signature") == 0) {
                report->credential_pending = !has_key;
            } else {
                report->unexplained = true;
            }
            break;
        default:
            break;
    }
}

/** One short, operator-facing sentence per failing step. Never NULL. */
const char *w_agent_token_enroll_strerror(w_token_enroll_status_t status) {
    switch (status) {
        case W_TOKEN_ENROLL_OK:
            return "enrolled";
        case W_TOKEN_ENROLL_ERR_TOKEN:
            return "the enrollment token was rejected";
        case W_TOKEN_ENROLL_ERR_ANCHOR:
            return "the manager's certificate authority could not be established";
        case W_TOKEN_ENROLL_ERR_CREDENTIAL:
            return "the token's credential could not be prepared";
        case W_TOKEN_ENROLL_ERR_REQUEST:
            return "the enrollment request could not be built";
        case W_TOKEN_ENROLL_ERR_ENROLL:
            return "the manager refused the enrollment";
        case W_TOKEN_ENROLL_ERR_STORE:
            return "the manager accepted the enrollment, but its answer could not be stored";
        case W_TOKEN_ENROLL_ERR_COMMIT:
            return "enrolled, but the result could not be committed to disk";
        default:
            return "unknown error";
    }
}

#ifndef WIN32
/**
 * @brief Whether an existing anchor marker was written by this process's user (root, in
 *        production) and is a plain file, rather than something the runtime user left there.
 */
STATIC bool w_token_bootstrap_marker_trusted(const struct stat *statbuf) {
    return S_ISREG(statbuf->st_mode) && statbuf->st_uid == geteuid();
}
#endif

/* Appended to every marker-write failure: what the operator loses, in the terms they can act on. */
#define AG_ANCHOR_MARKER_RISK "Without it, losing the trust anchor later would turn TLS verification off " \
                              "instead of stopping the agent."

/**
 * @brief Records that this install has committed a trust anchor, by creating AGENT_ANCHOR_MARKER
 *        if it is not already there.
 *
 * Root-owned 0640 in a sticky etc/certs, so the runtime user cannot remove it even though it
 * owns the anchor beside it. Only existence matters, so the file is left empty. An existing one
 * is kept only if this process's user owns it; anything else is replaced.
 *
 * Best effort: a marker that could not be written costs the deletion guard in
 * w_agent_validate_ssl_ca(), not the bootstrap, so a failure is swallowed -- but logged as a
 * warning, because without the marker a later loss of the anchor is indistinguishable from an
 * install that never had one, and the agent would come up unverified instead of refusing. Called
 * both after a fresh commit and from the latch, so an install that predates #39321 -- or one
 * whose marker write failed once -- picks one up on a later boot.
 */
STATIC void w_token_bootstrap_mark_anchor_committed(int gid) {
    int fd;

    /* O_NOFOLLOW deliberately has no Windows fallback (defs.h): stubbing it to 0 tree-wide would
     * silently disable a security check everywhere it is used, so the flag is left out of this
     * build instead. Nothing is lost by its absence here -- Windows has no privilege drop, and
     * the installation directory's own ACL already keeps non-administrators out of certs\. */
#ifdef WIN32
    if (IsFile(AGENT_ANCHOR_MARKER) == 0) {
        return;
    }

    fd = open(AGENT_ANCHOR_MARKER, O_WRONLY | O_CREAT | O_EXCL, 0640);
#else
    char dir[OS_FLSIZE + 1];
    const char *filename;
    struct stat statbuf;
    int dirfd;
    int saved_errno;

    /* Opened relative to a directory descriptor that cannot be a symlink, for the reason
     * w_token_bootstrap_open_parent_nofollow() gives: O_EXCL|O_NOFOLLOW stops this root-owned
     * create landing on an existing file or a link, but on its own it would still let the
     * runtime user choose the DIRECTORY it lands in by swapping `certs`. */
    if (dirfd = w_token_bootstrap_open_parent_nofollow(AGENT_ANCHOR_MARKER, dir, sizeof(dir),
                                                       &filename), dirfd < 0) {
        mwarn("Token bootstrap: could not open '%s' to write the anchor marker: %s (%d). "
              AG_ANCHOR_MARKER_RISK, dir, strerror(errno), errno);
        return;
    }

    /* etc/certs is writable by the runtime user, so a marker this process did not write could
     * have been planted there to be deleted later. Only one it owns is kept. */
    if (fstatat(dirfd, filename, &statbuf, AT_SYMLINK_NOFOLLOW) == 0) {
        if (w_token_bootstrap_marker_trusted(&statbuf)) {
            close(dirfd);
            return;
        }

        if (unlinkat(dirfd, filename, S_ISDIR(statbuf.st_mode) ? AT_REMOVEDIR : 0) != 0) {
            mwarn("Token bootstrap: could not replace '%s', which this agent did not write: %s (%d). "
                  AG_ANCHOR_MARKER_RISK, AGENT_ANCHOR_MARKER, strerror(errno), errno);
            close(dirfd);
            return;
        }
    }

    fd = openat(dirfd, filename, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
    saved_errno = errno;
    close(dirfd);
    errno = saved_errno;
#endif

    if (fd < 0) {
        /* EEXIST is the benign race of two starts at once, not a problem worth a line. */
        if (errno != EEXIST) {
            mwarn("Token bootstrap: could not write '%s': %s (%d). " AG_ANCHOR_MARKER_RISK,
                  AGENT_ANCHOR_MARKER, strerror(errno), errno);
        }

        return;
    }

#ifndef WIN32
    if (fchown(fd, 0, gid) != 0) {
        mwarn("Token bootstrap: could not set ownership of '%s': %s (%d). " AG_ANCHOR_MARKER_RISK,
              AGENT_ANCHOR_MARKER, strerror(errno), errno);
    }
#else
    /* No second user to hand it to: the installation directory's own ACL already keeps
     * non-administrators out of certs\\, which is the whole protection the marker needs. */
    (void)gid;
#endif

    close(fd);
}

#ifndef WIN32

/**
 * @brief Brings an anchor committed before #39321 up to the permissions the runtime refresh
 *        needs: etc/certs 01770 root:@p gid and the anchor itself @p uid:@p gid.
 *
 * An agent that bootstrapped under the old scheme has a 0750 directory and a root-owned anchor,
 * and would silently never be able to adopt a published CA bundle -- the refresh would fail at
 * mkstemp() on every attempt, which reads as a manager problem rather than a local one. Runs on
 * every boot that trips the anchor latch, while still root, so an upgrade fixes itself.
 *
 * The mode is left alone; only ownership and the directory bits move. Idempotent, and quiet
 * about a chown that fails in a namespaced container without CAP_CHOWN -- the agent still works,
 * it just cannot refresh, and the refresh path logs that for itself when it tries.
 */
STATIC void w_token_bootstrap_repair_anchor_ownership(int uid, int gid) {
    char dir[OS_FLSIZE + 1];
    const char *filename;
    struct stat statbuf;
    int dirfd;
    int fd;

    /* Every operation below goes through a descriptor, never a path. This runs as root, on every
     * boot, over a directory the runtime user can write -- and chown(2)/chmod(2) follow symlinks.
     * Resolved by path, `wazuh` could unlink the anchor it owns (the sticky bit permits removing
     * your own file), leave a symlink to /etc/shadow in its place, and have this hand itself the
     * target; or replace `certs` with a symlink to /etc and have the directory calls retarget
     * that. Opening each object once, with O_NOFOLLOW, and acting on the descriptor closes both:
     * a descriptor cannot be re-pointed after the fact, so there is no window between the check
     * and the change. */
    if (dirfd = w_token_bootstrap_open_parent_nofollow(AGENT_ANCHOR_CA, dir, sizeof(dir), &filename),
            dirfd < 0) {
        mdebug1("Token bootstrap: could not open '%s' to repair it: %s (%d).", dir,
                strerror(errno), errno);
        return;
    }

    if (fchown(dirfd, 0, (gid_t) gid) != 0) {
        mdebug1("Token bootstrap: could not repair ownership of '%s': %s (%d).", dir,
                strerror(errno), errno);
    }

    if (fchmod(dirfd, 01770) != 0) {
        mdebug1("Token bootstrap: could not repair permissions on '%s': %s (%d).", dir,
                strerror(errno), errno);
    }

    /* Not w_token_bootstrap_open_and_chown(): it opens its basedir by path, which is the half of
     * this attack the directory descriptor above exists to remove. Opened relative to that
     * descriptor instead, and vetted the same way it vets -- O_NOFOLLOW rules out a symlink,
     * S_ISREG the devices and FIFOs it does not, and a link count of one a hard link to a file
     * this agent has no business owning. */
    if (fd = openat(dirfd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK), fd < 0) {
        mdebug1("Token bootstrap: could not open '%s' to repair its ownership: %s (%d).",
                AGENT_ANCHOR_CA, strerror(errno), errno);
        close(dirfd);
        return;
    }

    if (fstat(fd, &statbuf) != 0) {
        mdebug1("Token bootstrap: could not stat '%s' to repair its ownership: %s (%d).",
                AGENT_ANCHOR_CA, strerror(errno), errno);
    } else if (!S_ISREG(statbuf.st_mode) || statbuf.st_nlink != 1) {
        /* Loud, unlike the failures around it: the anchor being something other than a plain,
         * singly-linked file is not an environment quirk, it is someone having put something
         * else there. */
        mwarn("Token bootstrap: '%s' is not a regular file with a single link; refusing to change "
              "its ownership.", AGENT_ANCHOR_CA);
    } else if (fchown(fd, (uid_t) uid, (gid_t) gid) != 0) {
        mdebug1("Token bootstrap: could not repair ownership of '%s': %s (%d).", AGENT_ANCHOR_CA,
                strerror(errno), errno);
    }

    close(fd);
    close(dirfd);

    /* Last, so the marker only appears once the directory can actually hold it root-owned. */
    w_token_bootstrap_mark_anchor_committed(gid);
}

#ifdef AGENT_KEYS_SUBDIR

/**
 * @brief Whether @p legacy, the old path in etc/ of @p current, is a regular file with a single link.
 *
 * Only root can create entries in etc/, so such a file was put there by root (an older package, a
 * restore, a container entrypoint) and can be adopted. A link there is removed, as the packages do.
 */
STATIC bool w_agent_keys_legacy_file(int etcfd, const char *legacy, const char *current, struct stat *statbuf) {
    const char *name = strrchr(legacy, '/') + 1;

    if (fstatat(etcfd, name, statbuf, AT_SYMLINK_NOFOLLOW) != 0) {
        return false;
    }

    if (S_ISLNK(statbuf->st_mode)) {
        if (unlinkat(etcfd, name, 0) == 0) {
            mwarn("'%s' was a link; removed it.", legacy);
        } else {
            mwarn(UNLINK_ERROR, legacy, errno, strerror(errno));
        }
        return false;
    }

    if (!S_ISREG(statbuf->st_mode) || statbuf->st_nlink != 1) {
        mwarn("'%s' is not a regular file with a single link; not moving it to '%s'.", legacy, current);
        return false;
    }

    return true;
}

/**
 * @brief Moves a client.keys left in etc/ into AGENT_KEYS_DIR, unless a non-empty one is already
 *        there: then an empty old one is removed, and a non-empty one is kept and reported.
 */
STATIC w_legacy_key_t w_agent_keys_migrate_key(int etcfd, int keysfd) {
    const char *name = strrchr(KEYS_FILE, '/') + 1;
    struct stat old_st;
    struct stat new_st;

    if (!w_agent_keys_legacy_file(etcfd, AGENT_LEGACY_KEYS_FILE, KEYS_FILE, &old_st)) {
        return W_LEGACY_KEY_NONE;
    }

    if (fstatat(keysfd, name, &new_st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(new_st.st_mode) ||
            new_st.st_size == 0) {
        if (w_move_file_nofollow(AGENT_LEGACY_KEYS_FILE, KEYS_FILE) != 0) {
            return old_st.st_size > 0 ? W_LEGACY_KEY_KEPT : W_LEGACY_KEY_NONE;
        }
        minfo("Moved '%s' to '%s'.", AGENT_LEGACY_KEYS_FILE, KEYS_FILE);
        return old_st.st_size > 0 ? W_LEGACY_KEY_MOVED : W_LEGACY_KEY_NONE;
    }

    if (old_st.st_size > 0) {
        mwarn("Both '%s' and '%s' exist; using '%s'. Remove '%s' once checked.", AGENT_LEGACY_KEYS_FILE,
              KEYS_FILE, KEYS_FILE, AGENT_LEGACY_KEYS_FILE);
        return W_LEGACY_KEY_KEPT;
    }

    if (unlinkat(etcfd, name, 0) != 0) {
        mwarn(UNLINK_ERROR, AGENT_LEGACY_KEYS_FILE, errno, strerror(errno));
    }
    return W_LEGACY_KEY_NONE;
}

/**
 * @brief Moves a reenroll.secret left in etc/ into AGENT_KEYS_DIR. The secret goes with the key it
 *        was issued for: it stays beside a key kept in etc/, and replaces the one in AGENT_KEYS_DIR
 *        when its key did. A key moved without a secret drops the one in AGENT_KEYS_DIR. Otherwise
 *        a non-empty secret already in AGENT_KEYS_DIR wins and the old one is destroyed.
 */
STATIC void w_agent_keys_migrate_secret(int etcfd, int keysfd, w_legacy_key_t key) {
    const char *name = strrchr(AGENT_REENROLL_SECRET, '/') + 1;
    struct stat old_st;
    struct stat new_st;

    if (!w_agent_keys_legacy_file(etcfd, AGENT_LEGACY_REENROLL_SECRET, AGENT_REENROLL_SECRET, &old_st)) {
        /* Never followed: unlinkat() removes whatever entry the runtime user left there. */
        if (key == W_LEGACY_KEY_MOVED && unlinkat(keysfd, name, 0) == 0) {
            mwarn("Removed '%s': the key from '%s' replaced the one it was issued for.",
                  AGENT_REENROLL_SECRET, AGENT_LEGACY_KEYS_FILE);
        }
        return;
    }

    if (key == W_LEGACY_KEY_KEPT) {
        return;
    }

    if (key == W_LEGACY_KEY_MOVED || fstatat(keysfd, name, &new_st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(new_st.st_mode) || new_st.st_size == 0) {
        if (w_move_file_nofollow(AGENT_LEGACY_REENROLL_SECRET, AGENT_REENROLL_SECRET) == 0) {
            minfo("Moved '%s' to '%s'.", AGENT_LEGACY_REENROLL_SECRET, AGENT_REENROLL_SECRET);
        }
        return;
    }

    if (old_st.st_size > 0) {
        (void)w_shred_file_in_place(AGENT_LEGACY_REENROLL_SECRET);
    }

    if (unlinkat(etcfd, name, 0) != 0) {
        mwarn(UNLINK_ERROR, AGENT_LEGACY_REENROLL_SECRET, errno, strerror(errno));
    }
}

void w_agent_keys_dir_prepare(int gid) {
    char etc[OS_FLSIZE + 1];
    const char *keys;
    struct stat statbuf;
    int etcfd;
    int keysfd;

    if (w_token_bootstrap_split_dir_filename(AGENT_KEYS_DIR, etc, sizeof(etc), &keys) != 0) {
        return;
    }

    if (etcfd = open(etc, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), etcfd < 0) {
        mwarn("Could not open '%s' to prepare '%s': %s (%d).", etc, AGENT_KEYS_DIR, strerror(errno), errno);
        return;
    }

    /* Anything but a directory here is a leftover from when the runtime user could write etc/. */
    if (fstatat(etcfd, keys, &statbuf, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISDIR(statbuf.st_mode) &&
            unlinkat(etcfd, keys, 0) != 0) {
        mwarn(UNLINK_ERROR, AGENT_KEYS_DIR, errno, strerror(errno));
    }

    if (mkdirat(etcfd, keys, 0770) != 0 && errno != EEXIST) {
        mwarn("Could not create '%s': %s (%d).", AGENT_KEYS_DIR, strerror(errno), errno);
    }

    if (keysfd = openat(etcfd, keys, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), keysfd < 0) {
        mwarn("Could not open '%s': %s (%d).", AGENT_KEYS_DIR, strerror(errno), errno);
        close(etcfd);
        return;
    }

    /* Not sticky: the boot repair hands client.keys to root, and the runtime user still has to
     * rename over it on the next rotation. Quiet like the other repairs: a container without
     * CAP_CHOWN fails this on every boot. */
    if (fchown(keysfd, 0, (gid_t)gid) != 0) {
        mdebug1("Could not set ownership of '%s': %s (%d).", AGENT_KEYS_DIR, strerror(errno), errno);
    }

    if (fchmod(keysfd, 0770) != 0) {
        mdebug1("Could not set permissions on '%s': %s (%d).", AGENT_KEYS_DIR, strerror(errno), errno);
    }

    w_agent_keys_migrate_secret(etcfd, keysfd, w_agent_keys_migrate_key(etcfd, keysfd));

    close(keysfd);
    close(etcfd);
}

#else /* !AGENT_KEYS_SUBDIR */

/* macOS keeps both files directly in etc/. */
void w_agent_keys_dir_prepare(int gid) {
    (void)gid;
}

#endif /* AGENT_KEYS_SUBDIR */

#else /* WIN32 */

/* Windows keeps both files in the installation directory, protected by its ACL. */
void w_agent_keys_dir_prepare(int gid) {
    (void)gid;
}

#endif /* !WIN32 */

/* The anchor now in place supersedes a CA a WPK upgrade staged but could not validate; left
 * behind, a later upgrade would install that one over it. */
static void token_discard_delivered_ca(void) {
#ifndef WIN32
    if (unlink(AGENT_DELIVERED_CA) == 0) {
        minfo("Removed the CA a remote upgrade left at '%s': the trust anchor supersedes it.",
              AGENT_DELIVERED_CA);
    } else if (errno != ENOENT) {
        mwarn("Could not remove the CA a remote upgrade left at '%s': %s (%d). Remove it, or a "
              "later upgrade may install it over the trust anchor.", AGENT_DELIVERED_CA,
              strerror(errno), errno);
    }
#endif
}

/**
 * @brief Whether the anchor already on disk is byte-for-byte what this token would install.
 *
 * Lets the caller say "unchanged" instead of silently rewriting identical bytes, and lets
 * --certs-only return without touching anything at all. Compares content rather than a pin,
 * because a pin only says the certificate is the right one -- not that the file holding it is.
 */
static bool token_anchor_matches(const char *candidate, size_t candidate_len) {
    FILE *fp = wfopen(AGENT_ANCHOR_CA, "r");
    bool same = false;

    if (fp == NULL) {
        return false;
    }

    char *installed = NULL;
    os_calloc(candidate_len + 2, sizeof(char), installed);
    size_t read = fread(installed, 1, candidate_len + 1, fp);
    fclose(fp);

    same = (read == candidate_len) && (memcmp(installed, candidate, candidate_len) == 0);
    os_free(installed);

    return same;
}

/**
 * @brief The one file a transactional enrollment can need to put back.
 *
 * Only client.keys: the anchor is installed by the rename that is the last thing to happen, so a
 * failure there leaves the previous anchor already in place with nothing to restore. An earlier
 * version snapshotted the anchor too and never restored it -- dead weight, and a second copy of
 * the trust anchor at rest for no benefit.
 */
typedef struct {
    char *keys_backup;      /**< mkstemp()-chosen path, or NULL when nothing was copied aside */
    FILE *keys_backup_fp;   /**< Its stream, held open until the restore or the discard */
} token_snapshot_t;

/**
 * @brief Copies client.keys aside so a failed commit can put it back.
 *
 * Uses TempFile() rather than a name this function chooses: AGENT_KEYS_DIR is 0770 root:<group>
 * (inst-functions.sh), i.e. writable by the very account the agent runs as, and this runs as
 * root. A predictable name there -- `client.keys.bak-<pid>` was the first attempt -- lets that
 * account pre-plant a symlink and have root truncate, write and chmod whatever it points at.
 * mkstemp() closes that: the name is unpredictable and the file is created O_EXCL at 0600, so
 * there is no window in which the secret sits at the umask's mode either.
 *
 * The copy is flushed and checked here: one cut short, by a full disk say, would otherwise only
 * show once it had been restored as the only key left. Its stream stays open until the restore or
 * the discard, so the restore can tell this copy from anything else put at its name since.
 *
 * @return 0 on success, -1 when a backup was needed but could not be taken.
 */
static int token_snapshot(const w_token_enroll_opts_t *opts, token_snapshot_t *snapshot) {
    File backup = {NULL, NULL};
    int saved_errno;

    snapshot->keys_backup = NULL;
    snapshot->keys_backup_fp = NULL;

    if (!opts->transactional || FileSize(KEYS_FILE) <= 0) {
        return 0;
    }

    if (TempFile(&backup, KEYS_FILE, 1) < 0) {
        merror("Could not copy the current agent key aside: %s (%d).",
               strerror(errno), errno);
        return -1;
    }

    /* fflush() sets errno. A write stdio lost before it leaves only the stream's error flag, with
     * no errno of its own, so that one is reported as EIO rather than with whatever errno held. */
    if (fflush(backup.fp) != 0) {
        saved_errno = (errno != 0) ? errno : EIO;
    } else {
        saved_errno = ferror(backup.fp) ? EIO : 0;
    }

    if (saved_errno != 0) {
        merror("Could not copy the current agent key aside: %s (%d).",
               strerror(saved_errno), saved_errno);
        fclose(backup.fp);
        unlink(backup.name);
        os_free(backup.name);
        errno = saved_errno;
        return -1;
    }

    snapshot->keys_backup = backup.name;
    snapshot->keys_backup_fp = backup.fp;

    return 0;
}

/**
 * @brief Whether the backup's name still holds the copy token_snapshot() took.
 *
 * Compared against the stream token_snapshot() kept open, so the inode can't have been reused in
 * the meantime. Always true on Windows, which has no inode to compare and whose staged files carry
 * an explicit Administrators/SYSTEM DACL instead (mkstemp_ex()).
 */
static bool token_backup_is_ours(const token_snapshot_t *snapshot) {
#ifdef WIN32
    (void)snapshot;
    return true;
#else
    return w_path_names_fd(snapshot->keys_backup, fileno(snapshot->keys_backup_fp));
#endif
}

/** Closes the backup's stream, which only token_backup_is_ours() needed. */
static void token_snapshot_close(token_snapshot_t *snapshot) {
    if (snapshot->keys_backup_fp != NULL) {
        fclose(snapshot->keys_backup_fp);
        snapshot->keys_backup_fp = NULL;
    }
}

/** Closes the staged anchor's stream before its move: Windows will not move a file that still
 *  has a handle open on it. */
static void token_anchor_close(File *anchor) {
    fclose(anchor->fp);
    anchor->fp = NULL;
}

/** Drops the staged anchor: closes its stream if it is still open, removes it, frees its name. */
static void token_anchor_discard(File *anchor) {
    if (anchor->fp != NULL) {
        token_anchor_close(anchor);
    }

    unlink(anchor->name);
    os_free(anchor->name);
}

/**
 * @brief Puts client.keys back after a commit that failed with the new key already written.
 *
 * Moves the backup back into place with w_move_file_nofollow(): a rename, or, into a client.keys
 * that can't be renamed over (a single-file bind mount), a copy that follows no link at either
 * name. A restore that fails leaves the backup for the operator. On Windows that is MoveFileEx(),
 * so client.keys gets the backup's own explicit Administrators/SYSTEM DACL (mkstemp_ex()), not
 * the one of the file it replaces. The backup's name is checked first: whatever else stands there
 * is neither restored nor reported as the backup.
 */
static void token_rollback(const w_token_enroll_opts_t *opts, token_snapshot_t *snapshot,
                           w_token_enroll_report_t *report) {
    bool ours;

    if (snapshot->keys_backup == NULL) {
        /* Nothing was copied aside, so there is nothing to put back. The caller reports this as
         * the unrecoverable case it is. */
        return;
    }

    ours = token_backup_is_ours(snapshot);
    /* Closed before the move: Windows will not move a file that still has a handle open on it. */
    token_snapshot_close(snapshot);

    if (ours && w_move_file_nofollow(snapshot->keys_backup, KEYS_FILE) == 0) {
        if (opts->gid != -1) {
            w_token_bootstrap_chown_keys_file(opts->gid, true);
        }

        if (report != NULL) {
            report->rolled_back = true;
        }
    } else {
        merror("Could not restore the previous agent key. The agent now holds a "
               "key the configured manager does not know.");

        /* The backup outlives this process on purpose: it is the only remaining copy of a working
         * credential, and the caller prints its path so an operator can put it back by hand --
         * as long as that path still holds it. */
        if (ours && report != NULL) {
            strncpy(report->keys_backup, snapshot->keys_backup, sizeof(report->keys_backup) - 1);
        }
    }

    os_free(snapshot->keys_backup);
}

/** Removes the backup once the enrollment has committed and it can no longer be needed. */
static void token_snapshot_discard(token_snapshot_t *snapshot) {
    if (snapshot->keys_backup == NULL) {
        return;
    }

    token_snapshot_close(snapshot);
    unlink(snapshot->keys_backup);
    os_free(snapshot->keys_backup);
}

/**
 * @brief Lifts the agent id and name out of the enrollment response, for a caller that has to
 *        tell an operator which registration they just got. Re-parses the body rather than
 *        widening w_enrollment_process_response()'s signature: a second parse of a small
 *        response costs less than the blast radius on enrollment.h and its tests.
 */
static void token_report_identity(const hc_enroll_result_t *result,
                                  w_token_enroll_report_t *report) {
    if (report == NULL) {
        return;
    }

    cJSON *response = cJSON_Parse(result->body);

    if (response == NULL) {
        return;
    }

    const char *id = cJSON_GetStringValue(cJSON_GetObjectItem(response, "id"));
    const char *name = cJSON_GetStringValue(cJSON_GetObjectItem(response, "name"));

    if (id != NULL) {
        strncpy(report->agent_id, id, sizeof(report->agent_id) - 1);
    }

    if (name != NULL) {
        strncpy(report->agent_name, name, sizeof(report->agent_name) - 1);
    }

    cJSON_Delete(response);
}

/**
 * @brief merror() the message and keep a copy in @p report for the caller to show an operator.
 *
 * One call per failure rather than a merror() beside a strncpy(), so the line the operator reads
 * and the line in the log cannot drift apart. NULL-safe in @p report: agentd passes none.
 */
STATIC void token_report_fail(w_token_enroll_report_t *report, const char *fmt, ...) {
    /* Sized for the log line, which carries libcurl's whole error text; the report's copy is
     * truncated to its own field. */
    char text[OS_SIZE_1024];
    va_list args;

    va_start(args, fmt);
    vsnprintf(text, sizeof(text), fmt, args);
    va_end(args);

    merror("%s", text);

    if (report != NULL) {
        strncpy(report->detail, text, sizeof(report->detail) - 1);
    }
}

/**
 * @brief Refuses a client identity the module would reject before any request leaves.
 *
 * The module checks the pair itself, but that refusal comes back as a transport failure with no
 * HTTP status, which the bootstrap reports as an unreachable manager and retries forever. A local
 * configuration error cannot heal by retrying, so it is named here and reported as permanent.
 * Only a missing half or a path that is not a file is caught: a file that exists but does not
 * hold a usable certificate or key still fails at the handshake.
 *
 * An empty element counts as not configured, as it does for the module (ModuleConfig).
 */
static bool token_client_identity_usable(w_token_enroll_report_t *report) {
    const char *cert = (agt != NULL) ? agt->ssl.certificate : NULL;
    const char *key = (agt != NULL) ? agt->ssl.key : NULL;

    if (cert != NULL && cert[0] == '\0') {
        cert = NULL;
    }
    if (key != NULL && key[0] == '\0') {
        key = NULL;
    }

    if (cert == NULL && key == NULL) {
        return true;
    }

    if (cert == NULL || key == NULL || IsFile(cert) != 0 || IsFile(key) != 0) {
        token_report_fail(report, "The <agent><ssl> client certificate and key must be set together "
                          "and name existing files (certificate: '%s', key: '%s').",
                          cert != NULL ? cert : "", key != NULL ? key : "");
        return false;
    }

    return true;
}

/**
 * @brief Copies the agent's own TLS identity (<agent><ssl> certificate, key and ciphers) into a
 *        bootstrap request's configuration.
 *
 * Only the identity: how the manager is verified stays the token's call (pin or embedded CA),
 * never the configured mode. A manager with remote.https verification_mode 'certificate' or
 * 'full' rejects any handshake without a client certificate, /cacerts and /enroll included,
 * exactly like it does for the regular transport (bridge_build_transport_config()).
 */
static void token_apply_client_identity(hc_config_t *config) {
    if (agt == NULL) {
        return;
    }
    if (agt->ssl.certificate) {
        strncpy(config->client_cert, agt->ssl.certificate, sizeof(config->client_cert) - 1);
    }
    if (agt->ssl.key) {
        strncpy(config->client_key, agt->ssl.key, sizeof(config->client_key) - 1);
    }
    if (agt->ssl.ciphers) {
        strncpy(config->ciphers, agt->ssl.ciphers, sizeof(config->ciphers) - 1);
    }
}

w_token_enroll_status_t w_agent_token_enroll(const w_token_enroll_opts_t *opts,
                                             w_token_enroll_report_t *report) {
    w_etoken_t token;
    w_etoken_error_t decode_err;
    char host[HC_MAX_HOST] = {0};
    char endpoint[HC_MAX_ENDPOINT] = {0};
    int port = 0;
    bool port_present = false;
    uint32_t scope_id = 0;
    const char *candidate_pem = NULL;
    size_t candidate_len = 0;
    hc_cacerts_result_t fetch_result;
    /* The pin-matched certificate on its own, extracted from the fetched bundle. Sized like the
     * body it comes out of, which one certificate can never exceed. */
    char pinned_pem[HC_MAX_CACERTS_BODY] = {0};
    File anchor_file = {NULL, NULL};
    w_enroll_request_t built_request = {NULL, NULL};
    hc_config_t enroll_config;
    hc_enroll_request_t enroll_request;
    hc_enroll_result_t enroll_result;
    token_snapshot_t snapshot = {NULL};
    bool anchor_changed = false;
    uint32_t enroll_timeout_ms;

    assert(opts != NULL);
    assert(opts->token_text != NULL);

    /* Read before anything is fetched or staged: an invalid value ends the process, and must not
     * leave a staged anchor behind. */
    enroll_timeout_ms = opts->anchor_only ? 0 : w_enrollment_timeout_ms();

    if (report != NULL) {
        memset(report, 0, sizeof(*report));
        report->had_anchor = (IsFile(AGENT_ANCHOR_CA) == 0);
        report->had_keys = (FileSize(KEYS_FILE) > 0);
    }

    decode_err = w_etoken_decode(opts->token_text, &token);

    if (decode_err != ETOKEN_OK) {
        merror("Could not decode the enrollment token: %s.",
               w_etoken_strerror(decode_err));
        return W_TOKEN_ENROLL_ERR_TOKEN;
    }

    if (w_parse_agent_endpoint(token.adr, host, sizeof(host), &port, &port_present, endpoint,
                               sizeof(endpoint), &scope_id) != 0) {
        token_report_fail(report, "The enrollment token's address is invalid.");
        w_etoken_free(&token);
        return W_TOKEN_ENROLL_ERR_TOKEN;
    }

    if (report != NULL) {
        strncpy(report->host, host, sizeof(report->host) - 1);
        strncpy(report->endpoint, endpoint, sizeof(report->endpoint) - 1);
        report->port = port;
        report->used_pin = token.has_pin;
    }

    /* The configured mode is not consulted: the token decides how its own enrollment is
     * verified. Said before the CA is fetched and checked, so a pin or certificate failure does
     * not read as 'none' being ignored. Only an explicit 'none' -- an inferred one just means
     * there was no anchor yet. */
    if (!opts->anchor_only && agt->ssl.verification_mode_explicit
            && agt->ssl.verification_mode == AGENT_VERIFY_NONE) {
        /* The bootstrap retries, and the configuration cannot change between attempts. */
        if (!g_token_none_warned) {
            mwarn(AG_SSL_NONE_TOKEN_ENROLL_VERIFIED);
            g_token_none_warned = true;
        } else {
            mdebug1(AG_SSL_NONE_TOKEN_ENROLL_VERIFIED);
        }
    }

    memset(&fetch_result, 0, sizeof(fetch_result));

    if (token.has_pin) {
        hc_config_t fetch_config;
        hc_cacerts_request_t fetch_request;
        char *pin_b64 = NULL;
        bool fetched;

        /* Checked per request rather than once up front: --certs-only with an embedded CA sends
         * nothing, so an identity it never presents must not stop it. */
        if (!token_client_identity_usable(report)) {
            w_etoken_free(&token);
            return W_TOKEN_ENROLL_ERR_REQUEST;
        }

        memset(&fetch_config, 0, sizeof(fetch_config));
        strncpy(fetch_config.server_host, host, sizeof(fetch_config.server_host) - 1);
        fetch_config.server_port = (uint16_t)port;
        fetch_config.server_scope_id = scope_id;
        strncpy(fetch_config.server_endpoint, endpoint, sizeof(fetch_config.server_endpoint) - 1);
        token_apply_client_identity(&fetch_config);

        memset(&fetch_request, 0, sizeof(fetch_request));
        fetch_request.log = mtLoggingFunctionsWrapper;

        fetched = hc_fetch_cacerts(&fetch_config, &fetch_request, &fetch_result);

        if (!fetched || fetch_result.http_code != 200) {
            /* The four-way /cacerts taxonomy: each cause gets its own greppable name, so a
             * misprovisioned manager (ca_mismatch) is never read as the one abort that actually
             * is hostile (a pin mismatch, logged separately below once a body is in hand to
             * compare). adr_unreachable, ca_mismatch and rate_limited may clear on their own (no
             * response at all, a 5xx, or a 429 -- the manager pacing a node-wide bucket, which a
             * single caller cannot drain on its own); not_found is the manager's settled answer --
             * it has no CA to serve, provisioned or not, and repeating the request cannot change
             * that. forbidden is settled too: the connection itself was refused, for a certificate
             * that will not change between attempts. */
            bool fetch_transient;
            char tls_alert[96];

            if (fetch_result.http_code == 0
                    && w_enrollment_tls_rejection(fetch_result.transport_error, tls_alert, sizeof(tls_alert))) {
                fetch_transient = false;
                token_report_fail(report, "/cacerts tls_rejected -- the manager refused the TLS handshake "
                       "(%s): check the <agent><ssl> certificate and key against its "
                       "remote.https verification_mode.", tls_alert);
            } else if (fetch_result.http_code == 0) {
                fetch_transient = true;
                token_report_fail(report, "/cacerts adr_unreachable -- could not reach the "
                       "manager to fetch the certificate authority%s%s.",
                       fetch_result.transport_error[0] != '\0' ? ": " : "",
                       fetch_result.transport_error[0] != '\0' ? fetch_result.transport_error : "");
            } else if (fetch_result.http_code == 404) {
                fetch_transient = false;
                token_report_fail(report, "/cacerts not_found -- the manager has no certificate "
                       "authority configured (it may predate this feature).");
            } else if (fetch_result.http_code == 429) {
                /* Not a verdict on this agent: the route's rate limit is the whole node's, so a
                 * mass bootstrap -- or anyone else asking fast enough -- can exhaust it. Reading
                 * it as permanent would make agentd exit at startup over a condition that clears
                 * within seconds. */
                fetch_transient = true;
                token_report_fail(report, "/cacerts rate_limited -- the manager is serving the "
                       "certificate authority at its configured rate; retrying later.");
            } else if (fetch_result.http_code == 403) {
                /* /cacerts itself never answers 403; the HTTPS server does, under
                 * verification_mode=full, to a connection whose client certificate does not list
                 * the peer address (a proxy in between can too). Named here because the body that
                 * says so arrives before anything is verified -- this is the trust bootstrap -- so
                 * it is not echoed into the log. Retrying with the same certificate cannot help. */
                fetch_transient = false;
                /* Kept under report->detail's size: that copy, not the log line, is what
                 * wazuh-agent-auth prints. */
                token_report_fail(report, "/cacerts forbidden -- the manager refused this "
                       "connection (HTTP 403). Under remote.https verification_mode 'full', the "
                       "<agent><ssl> client certificate must list the address the manager sees this "
                       "agent connect from (behind a proxy, the proxy's).");
            } else if (fetch_result.http_code == 503) {
                fetch_transient = true;
                token_report_fail(report, "/cacerts ca_mismatch -- the manager's configured "
                       "certificate authority does not sign its own listener certificate "
                       "(misprovisioned, not necessarily hostile).");
            } else {
                fetch_transient = (fetch_result.http_code >= 500);
                token_report_fail(report, "Fetching /cacerts from the manager failed: manager "
                       "returned HTTP %ld instead of 200%s%s.", fetch_result.http_code,
                       fetch_result.transport_error[0] != '\0' ? ": " : "",
                       fetch_result.transport_error[0] != '\0' ? fetch_result.transport_error : "");
            }

            if (report != NULL) {
                report->transient = fetch_transient;
            }

            w_etoken_free(&token);
            return W_TOKEN_ENROLL_ERR_ANCHOR;
        }

        /* Checked before the pin compare, which cannot tell the two apart: a certificate cut
         * off by this buffer hashes to nothing the token names, and would be reported as a
         * mismatch -- the message that says an attacker may be answering. A body this end
         * could not hold is our limit, not the manager's identity. */
        if (fetch_result.body_truncated) {
            token_report_fail(report, "The manager's /cacerts response is larger than the %d bytes "
                   "this agent can read, so it cannot be checked against the enrollment token's "
                   "pin.", HC_MAX_CACERTS_BODY);
            w_etoken_free(&token);
            return W_TOKEN_ENROLL_ERR_ANCHOR;
        }

        if ((pin_b64 = w_b64url_encode(token.pin, W_ETOKEN_PIN_BYTES)) == NULL) {
            merror("Could not encode the enrollment token's pin.");
            w_etoken_free(&token);
            return W_TOKEN_ENROLL_ERR_ANCHOR;
        }

        candidate_len = strnlen(fetch_result.body, sizeof(fetch_result.body));

        /* Only the certificate the pin actually named becomes the anchor -- never the body it
         * arrived in. That body came over a connection nothing had verified yet, so anything
         * else in it was chosen by whoever answered: a bundle of [attacker CA, genuine CA]
         * satisfies the pin on its genuine half, and installing the whole thing would make the
         * attacker's half a trust anchor too, which the verified reconnect would then happily
         * accept a chain against. */
        if (!hc_spki_pinned_certificate(fetch_result.body, candidate_len, pin_b64, pinned_pem,
                                        sizeof(pinned_pem))) {
            token_report_fail(report, "pin_mismatch -- fetched CA does not match the "
                   "enrollment token's pin, refusing to trust it.");
            os_free(pin_b64);
            w_etoken_free(&token);
            return W_TOKEN_ENROLL_ERR_ANCHOR;
        }

        os_free(pin_b64);
        candidate_pem = pinned_pem;
        candidate_len = strlen(pinned_pem);
    } else {
        candidate_pem = token.ca_pem;
        candidate_len = strlen(token.ca_pem);
    }

    anchor_changed = !token_anchor_matches(candidate_pem, candidate_len);

    if (report != NULL) {
        report->anchor_changed = anchor_changed;
    }

    /* Nothing to install and nothing to enroll: the anchor already holds exactly this
     * certificate. Returning here is what makes the command idempotent in a configuration
     * management loop rather than rewriting the same bytes on every run. */
    if (opts->anchor_only && !anchor_changed) {
        w_etoken_free(&token);
        token_discard_delivered_ca();
        return W_TOKEN_ENROLL_OK;
    }

    /* etc/certs doesn't exist on a stock install; see w_token_bootstrap_ensure_parent_dir(). */
    w_token_bootstrap_ensure_parent_dir(AGENT_ANCHOR_CA, opts->gid);

    /* An unpredictable name, not a fixed sibling: the directory this writes into is readable by
     * the account the agent runs as, and a predictable name there is a symlink waiting to be
     * planted. The anchor is committed by the rename below, and only once the enrollment has
     * succeeded, so a failed run leaves the installed anchor untouched. */
    if (TempFile(&anchor_file, AGENT_ANCHOR_CA, 0) < 0) {
        merror("Could not create a temporary file for the trust anchor: %s (%d).",
               strerror(errno), errno);
        w_etoken_free(&token);
        return W_TOKEN_ENROLL_ERR_ANCHOR;
    }

    /* 0640, not 0644: the anchor is world-readable in neither sense that matters, and the
     * group bit is the whole access the runtime user gets -- read, never write. TempFile()
     * leaves 0600 behind its own umask, so this widens it exactly as far as the drop below
     * needs and no further.
     *
     * Skipped on Windows: there is no drop to widen for, and the file's protection there is
     * the inherited ACL of the directory w_token_bootstrap_ensure_parent_dir() created (see
     * its own comment), not a mode. */
#ifndef WIN32
    if (fchmod(fileno(anchor_file.fp), 0640) == -1) {
        merror("Could not set permissions on '%s': %s (%d).", anchor_file.name,
               strerror(errno), errno);
        token_anchor_discard(&anchor_file);
        w_etoken_free(&token);
        return W_TOKEN_ENROLL_ERR_ANCHOR;
    }
#endif /* !WIN32 */

    /* Flushed now, because the enrollment below reads the anchor by name. The stream stays open:
     * the owner is set through its descriptor, and only once the enrollment has gone through. */
    if (fwrite(candidate_pem, 1, candidate_len, anchor_file.fp) != candidate_len ||
            fflush(anchor_file.fp) != 0) {
        merror("Could not write the trust anchor to '%s'.", anchor_file.name);
        token_anchor_discard(&anchor_file);
        w_etoken_free(&token);
        return W_TOKEN_ENROLL_ERR_ANCHOR;
    }

    /* --certs-only stops here. The anchor is committed straight away rather than after an
     * enrollment, because there is no enrollment to wait for: the whole point of this mode is to
     * refresh what the agent verifies against while leaving its registration alone. Ownership is
     * fixed before the rename for the same reason it is on the enrolling path -- a crash between
     * them would leave the anchor on disk with the wrong group. */
    if (opts->anchor_only) {
#ifndef WIN32
        /* uid, not root: under the sticky etc/certs only the file's owner may rename over it,
         * so an anchor this path installs root-owned is one the runtime refresh (#39321) could
         * never replace. fchown() reads -1 as "leave this one alone", which is exactly what the
         * opts contract already means by it. */
        if ((opts->uid != -1 || opts->gid != -1) &&
                fchown(fileno(anchor_file.fp), opts->uid, opts->gid) != 0) {
            merror("Could not change ownership of '%s': %s (%d).",
                   anchor_file.name, strerror(errno), errno);
        }
#endif

        token_anchor_close(&anchor_file);

        if (w_move_file_nofollow(anchor_file.name, AGENT_ANCHOR_CA) < 0) {
            merror("Could not install the trust anchor at '%s'.",
                   AGENT_ANCHOR_CA);
            token_anchor_discard(&anchor_file);
            w_etoken_free(&token);
            return W_TOKEN_ENROLL_ERR_ANCHOR;
        }

        os_free(anchor_file.name);
        w_etoken_free(&token);

        /* Only now: the marker says an anchor has been committed, so it must not appear before
         * one has. */
        w_token_bootstrap_mark_anchor_committed(opts->gid);
        token_discard_delivered_ca();

        minfo("The manager's CA is now the agent's trust anchor.");

        return W_TOKEN_ENROLL_OK;
    }

    if (!token_client_identity_usable(report)) {
        token_anchor_discard(&anchor_file);
        w_etoken_free(&token);
        return W_TOKEN_ENROLL_ERR_REQUEST;
    }

    if (w_enrollment_build_request(&built_request) != 0) {
        /* w_enrollment_build_request() already logged the specific reason. */
        token_anchor_discard(&anchor_file);
        w_etoken_free(&token);
        return W_TOKEN_ENROLL_ERR_REQUEST;
    }

    memset(&enroll_config, 0, sizeof(enroll_config));
    strncpy(enroll_config.server_host, host, sizeof(enroll_config.server_host) - 1);
    enroll_config.server_port = (uint16_t)port;
    enroll_config.server_scope_id = scope_id;
    strncpy(enroll_config.server_endpoint, endpoint, sizeof(enroll_config.server_endpoint) - 1);
    enroll_config.verify_mode = HC_VERIFY_FULL;
    strncpy(enroll_config.ca_path, anchor_file.name, sizeof(enroll_config.ca_path) - 1);
    token_apply_client_identity(&enroll_config);
    enroll_config.enroll_timeout_ms = enroll_timeout_ms;

    memset(&enroll_request, 0, sizeof(enroll_request));
    strncpy(enroll_request.body_json, built_request.body_json, sizeof(enroll_request.body_json) - 1);
    enroll_request.log = mtLoggingFunctionsWrapper;
    /* A credential-bearing token never signs with the configured authd.pass, nor with the
     * re-enrollment credential w_enrollment_build_request() may have loaded: only body_json is
     * taken from it, and the token is the one credential the operator handed to this endpoint.
     * A credential-less token carries nothing to sign with, so it presents the configured
     * authd.pass, if any, as a regular enrollment would; the request is still verified against
     * the pin-checked anchor. */

    if (token.has_key) {
        uint8_t derived_key[W_ETOKEN_KEY_BYTES];
        char *kid = NULL;
        bool credential_ready = false;

        /* A credential the token carries but the agent cannot prepare aborts the bootstrap. It
         * used to log and carry on, which left enroll_kid and enroll_key_hex empty and enrolled
         * anonymously instead -- and against a manager that does not require a password that
         * succeeds, so the agent would be enrolled without the credential the operator issued
         * it, with only a log line to say so. */
        if (w_etoken_derive_key(token.secret, derived_key) != 0) {
            merror("Could not derive the enrollment token's signing key.");
        } else if ((kid = w_b64url_encode(token.id, W_ETOKEN_ID_BYTES)) == NULL) {
            merror("Could not encode the enrollment token's identifier.");
        } else {
            strncpy(enroll_request.enroll_kid, kid, sizeof(enroll_request.enroll_kid) - 1);
            os_free(kid);
            print_hex_string((const char *) derived_key, (unsigned int) sizeof(derived_key),
                             enroll_request.enroll_key_hex, (unsigned int) sizeof(enroll_request.enroll_key_hex));
            credential_ready = true;
        }

        memset(derived_key, 0, sizeof(derived_key));

        if (!credential_ready) {
            w_enroll_request_destroy(&built_request);
            token_anchor_discard(&anchor_file);
            w_etoken_free(&token);
            return W_TOKEN_ENROLL_ERR_CREDENTIAL;
        }
    } else {
        /* Read here rather than taken from built_request: w_enrollment_build_request() stops at a
         * re-enrollment secret left by an earlier install and never reads authd.pass, and that
         * secret is not this request's credential. */
        char *password = w_enrollment_load_password(agt->enrollment.authorization_pass_path);

        if (password != NULL) {
            strncpy(enroll_request.password, password, sizeof(enroll_request.password) - 1);
            memset(password, 0, strlen(password));
            os_free(password);
        }
    }

    memset(&enroll_result, 0, sizeof(enroll_result));

    /* Last point before anything on disk can change: w_enrollment_process_response() below
     * replaces client.keys outright, and the anchor rename follows it. Every failure up to here
     * has left both untouched, so there was nothing worth copying until now. Refuses rather than
     * enrolling blind -- without a backup a failed commit strands the agent with no way back. */
    if (token_snapshot(opts, &snapshot) != 0) {
        /* Local, and nothing to do with the manager: the CA was fetched and pin-checked long
         * before this. The class stays ERR_ANCHOR because the anchor is what was not installed
         * and the exit codes are a published contract, but without naming the cause the operator
         * is sent to investigate a manager that is behaving perfectly. */
        token_report_fail(report, "Could not copy the current agent key aside before enrolling, "
                          "so the enrollment was not attempted: %s (%d).", strerror(errno), errno);
        OPENSSL_cleanse(enroll_request.password, sizeof(enroll_request.password));
        OPENSSL_cleanse(enroll_request.enroll_key_hex, sizeof(enroll_request.enroll_key_hex));
        w_enroll_request_destroy(&built_request);
        token_anchor_discard(&anchor_file);
        w_etoken_free(&token);
        return W_TOKEN_ENROLL_ERR_ANCHOR;
    }

    const bool enroll_sent = hc_enroll(&enroll_config, &enroll_request, &enroll_result);

    /* Used only to sign the request, so wiped on every exit. The kid stays, for the logs. */
    OPENSSL_cleanse(enroll_request.password, sizeof(enroll_request.password));
    OPENSSL_cleanse(enroll_request.enroll_key_hex, sizeof(enroll_request.enroll_key_hex));

    if (!enroll_sent || enroll_result.http_code == 0) {
        char tls_alert[96];
        const bool tls_rejected = (enroll_result.http_code == 0
                && w_enrollment_tls_rejection(enroll_result.transport_error, tls_alert, sizeof(tls_alert)));

        /* Reported, not only logged: wazuh-agent-auth silences the log's stderr echo, so the
         * operator would otherwise see the class and no cause. */
        if (tls_rejected) {
            token_report_fail(report, "/enroll tls_rejected -- the manager refused the TLS handshake "
                              "(%s): check the <agent><ssl> certificate and key against its "
                              "remote.https verification_mode.", tls_alert);
        } else {
            token_report_fail(report, "The verified enrollment request could not be sent%s%s.",
                              enroll_result.transport_error[0] != '\0' ? ": " : "",
                              enroll_result.transport_error[0] != '\0' ? enroll_result.transport_error : "");
        }

        /* No answer: the manager may still have registered the agent, which explains a later duplicate refusal. */
        if (enroll_result.http_code == 0) {
            w_enrollment_note_outcome_unknown(&enroll_result, enroll_request.enroll_kid, built_request.agent_name);
        }

        if (report != NULL) {
            /* Nothing answered, or the manager answered with its own trouble. Either may clear.
             * A refused client certificate does not. */
            report->transient = !tls_rejected
                                && (enroll_result.http_code == 0 || enroll_result.http_code >= 500);
        }

        w_enroll_request_destroy(&built_request);
        token_anchor_discard(&anchor_file);
        token_snapshot_discard(&snapshot);
        w_etoken_free(&token);
        return (enroll_result.http_code == 200) ? W_TOKEN_ENROLL_ERR_STORE
                                                : W_TOKEN_ENROLL_ERR_ENROLL;
    }

    if (report != NULL) {
        report->http_code = enroll_result.http_code;

        if (enroll_result.http_code != 200) {
            /* The same reading w_enrollment_process_response() logs from, so the reason
             * wazuh-agent-auth prints is the one in ossec.log, whichever envelope carried it. */
            w_enroll_error_t error;
            const char *refusal;

            w_enrollment_parse_error(&enroll_result, &error);

            snprintf(report->manager_message, sizeof(report->manager_message), "%s", error.message);
            snprintf(report->auth_class, sizeof(report->auth_class), "%s", error.auth_class);
            report->authd_code = error.authd_code;

            /* The manager refusing the token itself: the one verdict on which the caller discards
             * the token, so the same call decides both that and the line telling the operator. Not
             * keyed on the status: a malformed request, a disabled enrollment or a duplicate agent
             * is just as final for this attempt, yet may succeed later with the same token. */
            refusal = w_enrollment_token_refusal(enroll_result.http_code, &error, NULL, 0);
            report->token_rejected = (refusal != NULL);

            /* The manager's own message cannot name the token, and for an expired or revoked one
             * it does not even say which of the two. The class or code stays in the log, for the
             * operator; the person reading this line only needs what happened and what to do. */
            if (refusal != NULL) {
                snprintf(report->token_refusal, sizeof(report->token_refusal),
                         "enrollment token %s %s. Create a new enrollment token on the manager.",
                         w_enrollment_token_id_or_unknown(enroll_request.enroll_kid), refusal);
            }

            /* Nothing readable in the body -- a load balancer's or proxy's own error page, or an
             * empty answer -- leaves wazuh-agent-auth with the failure class alone, since the
             * status is only logged and the command silences the log's echo. The status is the one
             * fact left that tells "the manager said no" from "something in front of it failed".
             * A refused token is not that case even without a message: its class or code came
             * from the manager, and the refusal line already says what to do. */
            if (error.message[0] == '\0' && report->detail[0] == '\0' && enroll_result.http_code == 404) {
                /* Except a 404, which points at the path, not at what sits in front of the manager:
                 * the manager always serves /enroll, and its router answers a route it does not
                 * serve with a bare {"error":"not_found"}, which carries no reason. With an
                 * embedded-CA token /cacerts is skipped, so a wrong prefix is first met here. The
                 * path is capped so the text always fits the field. */
                snprintf(report->detail, sizeof(report->detail),
                         "/enroll answered HTTP 404: nothing serves /enroll under the path '/%.*s'. That path must "
                         "match the prefix the manager serves.",
                         100, report->endpoint);
            } else if (refusal == NULL && error.message[0] == '\0' && report->detail[0] == '\0') {
                snprintf(report->detail, sizeof(report->detail),
                         "/enroll answered HTTP %ld with no message the agent could read; it may not "
                         "have come from the manager itself (for example, a load balancer or proxy).",
                         enroll_result.http_code);
            }

            report->clock_skew = (enroll_result.http_code == 401 &&
                                  strcmp(error.auth_class, "stale_token") == 0);
            report->pending = report->clock_skew ||
                              (enroll_result.http_code == 401 &&
                               strcmp(error.auth_class, "token_unknown") == 0);
        }
    }

    /* The kid this request actually signed with is the one on enroll_request: the enrollment
     * token's, derived and set above. built_request.enroll_kid is the RE-ENROLLMENT secret's, which
     * w_enrollment_build_request() leaves NULL whenever there is no secret on disk. Passing it
     * named "unknown" in the one refusal an operator most needs to act on: the one telling them
     * which enrollment token to re-mint. A token without a key leaves it empty, and the requested
     * name then identifies the attempt. */
    w_enroll_status_t enroll_status = w_enrollment_process_response(&enroll_result,
                                                                   enroll_request.enroll_kid,
                                                                   built_request.agent_name);

    if (enroll_status != W_ENROLL_OK) {
        /* w_enrollment_process_response() already logged the specific reason. TRANSPORT/SERVER
         * clear on their own; a refusal about the token is token_rejected or pending. Of the rest,
         * token_enroll_classify_refusal() says which the manager's state can change. */
        if (report != NULL) {
            report->transient = (enroll_status == W_ENROLL_ERR_TRANSPORT ||
                                 enroll_status == W_ENROLL_ERR_SERVER);

            if (!report->transient && !report->pending && !report->token_rejected &&
                    enroll_status != W_ENROLL_ERR_AUTH_FATAL && enroll_result.http_code != 200) {
                token_enroll_classify_refusal(enroll_status, token.has_key, report);
            }
        }

        w_enroll_request_destroy(&built_request);
        token_anchor_discard(&anchor_file);

        /* A 200 means the manager accepted and it is the LOCAL store that failed -- and by then
         * client.keys may already be gone: enrollment.c's Windows branch opens it "w" outright.
         * Discarding the backup there deletes the last copy of a working key and then reports
         * that none was ever taken. Anything else is the manager refusing, which writes nothing
         * locally, so the backup is genuinely surplus. */
        if (enroll_result.http_code == 200) {
            token_rollback(opts, &snapshot, report);
        } else {
            token_snapshot_discard(&snapshot);
        }

        w_etoken_free(&token);
        return (enroll_result.http_code == 200) ? W_TOKEN_ENROLL_ERR_STORE
                                                : W_TOKEN_ENROLL_ERR_ENROLL;
    }

    w_enroll_request_destroy(&built_request);

    /* Written while still root; without fixing the ownership, the unprivileged `wazuh` user can't
     * read it after AgentdStart()'s privilege drop, breaking the first restart. Fixed up on the
     * temp file, through its descriptor, before the rename below: a crash between them would
     * leave AGENT_ANCHOR_CA on disk with the wrong owner, and IsFile(AGENT_ANCHOR_CA) == 0
     * unconditionally latches the bootstrap off on every later boot, so it must land before the
     * rename, never after.
     *
     * uid:gid rather than root:gid since #39321. The mode stays 0640; what changes is who owns
     * it, and it changes because etc/certs is sticky (see w_token_bootstrap_ensure_parent_dir):
     * under the sticky bit only the file's owner may rename over it, so a root-owned anchor is
     * one the agent could never refresh. client.keys keeps root:gid deliberately -- the runtime
     * user has no business owning the credential, and nothing needs to replace it here.
     *
     * Skipped on Windows for the same reason as the mode above: one service account throughout,
     * nothing to hand the file over to. */
#ifndef WIN32
    if (fchown(fileno(anchor_file.fp), opts->uid, opts->gid) != 0) {
        merror("Could not change ownership of '%s': %s (%d).", anchor_file.name,
               strerror(errno), errno);
    }
#endif

    token_anchor_close(&anchor_file);

    if (w_move_file_nofollow(anchor_file.name, AGENT_ANCHOR_CA) < 0) {
        merror("Could not install the trust anchor at '%s'.", AGENT_ANCHOR_CA);
        token_rollback(opts, &snapshot, report);
        /* The rename is what failed, so the staged anchor is still on disk holding the new CA.
         * Every other failure branch in this function removes it; this one did not, leaving one
         * behind in the certs directory on each attempt. */
        token_anchor_discard(&anchor_file);
        w_etoken_free(&token);
        return W_TOKEN_ENROLL_ERR_COMMIT;
    }

    os_free(anchor_file.name);

    /* Only now: the marker says an anchor has been committed, so it must not appear before one
     * has. */
    w_token_bootstrap_mark_anchor_committed(opts->gid);
    token_discard_delivered_ca();

    /* enrollment.c's TempFile()+rename_ex() replace only sets a fixed 0640 mode on the temp
     * file, never its group, so client.keys inherits this root process's group instead of
     * root:wazuh -- chown to root:gid (not uid:gid, mirroring the anchor's ownership model)
     * restores read access without handing the credential to the runtime user. If this fails
     * (e.g. a namespaced container without CAP_CHOWN), the anchor above is already committed, so
     * client.keys stays root:root here -- but the anchor-latch branch above retries this same
     * chown on every later boot, so this is not a one-shot chance to fix it. A no-op on
     * Windows, where there is no second user to restore access for. */
    w_token_bootstrap_chown_keys_file(opts->gid, false);

    /* The re-enrollment secret is written here too, as root, by w_enrollment_process_response()
     * on the way through. Unlike the anchor it also has to be WRITABLE by the unprivileged user
     * afterwards, since every rotation happens in the running daemon after the privilege drop --
     * a root-owned secret would survive exactly one enrollment and then fail every rotation.
     * This is the one file the core chowns to the runtime user rather than to root, which is why
     * opts carries a uid at all. FileSize() rather than IsFile(): only a non-empty file is a
     * real store.
     *
     * Through the same vetted open as client.keys, and for a sharper version of the same reason.
     * This file shares client.keys's 0770 root:wazuh directory, so the runtime user can plant a
     * symlink here too -- and where client.keys's chown hands that user's GROUP access to the
     * link's target, this one names the user itself as the owner, so following a link would hand
     * it outright ownership of whatever the link points at.
     *
     * Skipped when the caller passed no uid: wazuh-agent-auth runs long after the install and has
     * no privilege drop of its own to prepare for, so it leaves the ownership the daemon already
     * established alone rather than guessing at it. */
#ifndef WIN32
    if (opts->uid != -1 && FileSize(AGENT_REENROLL_SECRET) > 0 &&
            w_token_bootstrap_open_and_chown(AGENT_REENROLL_SECRET, (uid_t) opts->uid,
                                             (gid_t) opts->gid) != 0) {
        merror("Could not change ownership of '%s': %s (%d).", AGENT_REENROLL_SECRET,
               strerror(errno), errno);
    }
#endif

    token_report_identity(&enroll_result, report);
    token_snapshot_discard(&snapshot);
    w_etoken_free(&token);
    /* The "Token bootstrap: " prefix is not decoration. The end-to-end check in
     * tools/devContainer/e2e/agents/verify_agents.sh greps ossec.log for this exact
     * phrase to decide whether an agent enrolled over POST /enroll. */
    minfo(anchor_changed
              ? "Token bootstrap: enrollment succeeded; the manager's CA is now the agent's trust anchor."
              : "Token bootstrap: enrollment succeeded; the agent's trust anchor is unchanged.");

    return W_TOKEN_ENROLL_OK;
}

/* Why the last bootstrap gave up, for the line its caller exits with. */
static char g_token_bootstrap_failure[512];

static void token_bootstrap_set_failure(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void token_bootstrap_set_failure(const char *fmt, ...) {
    va_list args;

    va_start(args, fmt);
    vsnprintf(g_token_bootstrap_failure, sizeof(g_token_bootstrap_failure), fmt, args);
    va_end(args);
}

const char *w_agent_token_bootstrap_failure(void) {
    return g_token_bootstrap_failure[0] != '\0' ? g_token_bootstrap_failure : "refusing to enroll unverified.";
}

bool w_agent_token_bootstrap_will_enroll(void) {
    return IsFile(AGENT_ANCHOR_CA) != 0 && FileSize(KEYS_FILE) <= 0 && IsFile(AGENT_ENROLLMENT_TOKEN_FILE) == 0;
}

w_token_bootstrap_result_t w_agent_token_bootstrap(int uid, int gid) {
    w_token_enroll_opts_t opts = {0};
    w_token_enroll_report_t report = {0};
    w_token_enroll_status_t enroll_status;
    char *token_text = NULL;
    /* An enrolled agent keeps running if the anchor can't be installed; an unenrolled one does not. */
    bool already_enrolled = false;

    g_token_bootstrap_failure[0] = '\0';

#ifdef WIN32
    /* On Windows nothing is chowned at all, so the gid is unused too -- local_start() passes
     * 0/0 because there is no privilege drop for either file to survive. */
    (void)gid;
#endif

    /* The anchor latch below discards the token on its way out. It is a one-shot credential, and
     * once an anchor is committed it can never be used again -- but it was only ever deleted
     * on the success path, so a reinstall over an enrolled agent left it sitting at rest
     * indefinitely with nothing left that would consume it. Removing it is not conditional on
     * having used it; it is conditional on it no longer being usable. */
    if (IsFile(AGENT_ANCHOR_CA) == 0) {
        /* Latch: an anchor already on disk means a previous boot already completed the
         * bootstrap. Never re-fetch once one is committed.
         *
         * Also repairs client.keys's group here, not just in the "already enrolled" branch
         * below: enrollment writes client.keys, the anchor is renamed into place, and only then
         * is client.keys chowned (see the final chown's own comment) -- so a crash between the
         * rename and that chown leaves the anchor committed with client.keys still root:root.
         * Every later boot trips this latch and returns before ever reaching the branch below,
         * so this is the only place left that can retry the fix. */
        if (FileSize(KEYS_FILE) > 0) {
            w_token_bootstrap_chown_keys_file(gid, true);
        }

#ifndef WIN32
        /* Same idea for the anchor itself: an agent that bootstrapped before #39321 holds a
         * root-owned anchor under a 0750 directory and could never adopt a published CA bundle.
         * Repaired here rather than at the write below, because an existing install never
         * reaches the write again. */
        w_token_bootstrap_repair_anchor_ownership(uid, gid);
#endif

        unlink(AGENT_ENROLLMENT_TOKEN_FILE);
        return W_TOKEN_BOOTSTRAP_DONE;
    }

    if (FileSize(KEYS_FILE) > 0) {
        /* Reached when client.keys already has content but no anchor was ever installed -- most
         * often because the agent was enrolled by some means other than this token bootstrap
         * (classic authd, manual registration), but also reachable from a crash inside this very
         * flow: if this function dies after enrollment writes client.keys but before the anchor
         * is renamed into place further down, the next boot lands here too. Either way, repairs
         * client.keys's group defensively, since enrollment.c's own replace has the same
         * group-loss gap (see the final chown's own comment); done unconditionally since it's
         * cheap and idempotent. */
        w_token_bootstrap_chown_keys_file(gid, true);

        if (IsFile(AGENT_ENROLLMENT_TOKEN_FILE) != 0) {
            return W_TOKEN_BOOTSTRAP_DONE;
        }

        /* A token left here (typically by an in-place upgrade of an agent enrolled before 5.0)
         * installs the anchor only, as --certs-only does: re-enrolling would change the agent id. */
        minfo("Token bootstrap: this agent is already enrolled; installing the manager's CA "
              "without re-enrolling.");
        opts.anchor_only = true;
        already_enrolled = true;
    } else if (IsFile(AGENT_ENROLLMENT_TOKEN_FILE) != 0) {
        /* Legacy install, no token provided: not an error. */
        return W_TOKEN_BOOTSTRAP_DONE;
    }

    if ((token_text = w_agent_token_read_file(AGENT_ENROLLMENT_TOKEN_FILE)) == NULL) {
        merror("Could not read the enrollment token file '%s'.",
               AGENT_ENROLLMENT_TOKEN_FILE);

        /* Rereading it cannot change the answer, and an enrolled agent has nothing to protect
         * here: it starts as it did before the token arrived. */
        if (already_enrolled) {
            unlink(AGENT_ENROLLMENT_TOKEN_FILE);
            return W_TOKEN_BOOTSTRAP_DONE;
        }

        token_bootstrap_set_failure("the enrollment token file '%s' could not be read; refusing to "
                                    "enroll unverified.", AGENT_ENROLLMENT_TOKEN_FILE);
        return W_TOKEN_BOOTSTRAP_PERMANENT;
    }

    opts.token_text = token_text;
    opts.uid = uid;
    opts.gid = gid;
    /* Nothing to roll back to: there is no anchor, and only an anchor-only run reaches here with a
     * key, which it never touches. */
    opts.transactional = false;

    if ((enroll_status = w_agent_token_enroll(&opts, &report)) != W_TOKEN_ENROLL_OK) {
        os_free(token_text);

        /* An enrolled agent has no enrollment here to protect: it keeps its registration and runs
         * as it did before the token arrived. Only a transient failure keeps the token, so the
         * next start tries again. */
        if (already_enrolled) {
            merror("Token bootstrap: the manager's CA could not be installed; the agent keeps its "
                   "registration and runs without a trust anchor.");

            if (!report.transient) {
                unlink(AGENT_ENROLLMENT_TOKEN_FILE);
            }

            return W_TOKEN_BOOTSTRAP_DONE;
        }

        /* The token file is kept, so a retry within this boot -- or a later one -- still has
         * something to enroll with. The one exception is a token the manager has finally refused:
         * expired, revoked, out of uses, or unknown to the master. Nothing on this path clears it
         * (the anchor is never installed and client.keys never written, so neither latch above
         * trips next boot), so keeping it would hand the same dead credential to the same refusal
         * on every restart. Every other refusal keeps it: a final one (refused certificate,
         * malformed request) may be fixed in the configuration, and a restart then reuses it.
         * Disposal is the caller's business, which is why the core only reports the verdict. */
        if (report.token_rejected) {
            unlink(AGENT_ENROLLMENT_TOKEN_FILE);
        }

        if (report.pending || report.unexplained) {
            if (report.clock_skew) {
                g_token_pending_cause = TOKEN_PENDING_CLOCK;
            } else if (report.unexplained) {
                g_token_pending_cause = TOKEN_PENDING_UNEXPLAINED;
            } else {
                g_token_pending_cause = TOKEN_PENDING_UNKNOWN_TOKEN;
            }
            return W_TOKEN_BOOTSTRAP_PENDING;
        }

        /* A refusal the manager's state can change -- a group that does not exist yet, a duplicate
         * agent, enrollment disabled. w_enrollment_process_response() already logged the manager's
         * reason; the token is kept and the request repeated, verified as before. */
        if (report.refused) {
            return W_TOKEN_BOOTSTRAP_REFUSED;
        }

        /* Bounded like a pending token (w_token_bootstrap_bound_pending()): a missing or wrong
         * authd.pass is fixed on the manager or in the agent's file, and neither is instant. */
        if (report.credential_pending) {
            minfo("Token bootstrap: the manager did not accept the agent's password; retrying.");
            return W_TOKEN_BOOTSTRAP_PENDING_PASSWORD;
        }

        if (report.transient) {
            return W_TOKEN_BOOTSTRAP_TRANSIENT;
        }

        /* Unchanged either way: this boot still refuses to enroll unverified. What changes is
         * that the next one starts with no token and takes the "legacy install" path. */
        if (report.token_rejected && report.token_refusal[0] != '\0') {
            token_bootstrap_set_failure("%s", report.token_refusal);
        } else if (enroll_status == W_TOKEN_ENROLL_ERR_ENROLL && report.http_code != 0 &&
                   report.manager_message[0] != '\0') {
            size_t reason_len = strlen(report.manager_message);

            while (reason_len > 0 && report.manager_message[reason_len - 1] == '.') {
                reason_len--;
            }

            token_bootstrap_set_failure("the manager refused the enrollment (HTTP %ld): %.*s; refusing to "
                                        "enroll unverified.", report.http_code, (int)reason_len,
                                        report.manager_message);
        } else if (enroll_status == W_TOKEN_ENROLL_ERR_ENROLL && report.http_code != 0) {
            token_bootstrap_set_failure("the manager refused the enrollment (HTTP %ld) without a reason "
                                        "the agent could read; refusing to enroll unverified.",
                                        report.http_code);
        } else {
            token_bootstrap_set_failure("%s; refusing to enroll unverified.",
                                        w_agent_token_enroll_strerror(enroll_status));
        }

        return W_TOKEN_BOOTSTRAP_PERMANENT;
    }

    os_free(token_text);
    unlink(AGENT_ENROLLMENT_TOKEN_FILE);

    return W_TOKEN_BOOTSTRAP_DONE;
}

w_token_bootstrap_result_t w_token_bootstrap_bound_pending(w_token_bootstrap_result_t result,
                                                           time_t *pending_since, time_t now) {
    const bool password = (result == W_TOKEN_BOOTSTRAP_PENDING_PASSWORD);
    const bool refused_before = g_token_refused_before;

    g_token_refused_before = (result == W_TOKEN_BOOTSTRAP_REFUSED);

    /* TRANSIENT does not end an episode: a 5xx or a timeout between two pending answers would
     * otherwise restart the window for ever. */
    if (result == W_TOKEN_BOOTSTRAP_TRANSIENT) {
        return result;
    }

    /* A manager refusal does: the manager judged the request, and an hour of disabled enrollment
     * must not use up the window a later pending answer gets. Unbounded, so logged once per run. */
    if (result == W_TOKEN_BOOTSTRAP_REFUSED) {
        *pending_since = 0;

        if (refused_before) {
            mdebug1("Token bootstrap: the manager still refuses the enrollment; retrying.");
        } else {
            minfo("Token bootstrap: the manager refused the enrollment; retrying with the same "
                  "enrollment token.");
        }

        return W_TOKEN_BOOTSTRAP_TRANSIENT;
    }

    if (result != W_TOKEN_BOOTSTRAP_PENDING && !password) {
        *pending_since = 0;
        return result;
    }

    /* One window for both kinds: answers that alternate between them must still run out. */
    if (*pending_since == 0) {
        *pending_since = now;
    }

    if (now - *pending_since < W_TOKEN_BOOTSTRAP_PENDING_WINDOW_S) {
        return W_TOKEN_BOOTSTRAP_TRANSIENT;
    }

    if (password) {
        merror("The manager still refuses the agent's password after %ld seconds: authd.pass is "
               "missing or does not match the manager's. Fix it and restart the agent.",
               (long)(now - *pending_since));
        token_bootstrap_set_failure("the manager did not accept the agent's password (authd.pass is "
                                    "missing or wrong) within %ld seconds.", (long)(now - *pending_since));
        return W_TOKEN_BOOTSTRAP_PERMANENT;
    }

    if (g_token_pending_cause == TOKEN_PENDING_CLOCK) {
        merror("The manager still refuses the request's timestamp after %ld seconds: this host's clock "
               "and the manager's disagree. Correct the clock and restart the agent.",
               (long)(now - *pending_since));
        token_bootstrap_set_failure("the manager refused the request's timestamp for %ld seconds (the "
                                    "clocks disagree).", (long)(now - *pending_since));
    } else if (g_token_pending_cause == TOKEN_PENDING_UNEXPLAINED) {
        merror("The manager still refuses the enrollment after %ld seconds without naming a reason. "
               "Something in front of it (a proxy or load balancer) may be answering instead; check "
               "the path to the manager and restart the agent.", (long)(now - *pending_since));
        token_bootstrap_set_failure("the manager refused the enrollment (HTTP 401) without a reason for "
                                    "%ld seconds.", (long)(now - *pending_since));
    } else {
        merror("The manager still does not accept the enrollment token after %ld seconds. It may not "
               "have reached this node, or it was deleted: mint a new token, or restart the agent to "
               "try again.", (long)(now - *pending_since));
        token_bootstrap_set_failure("the manager did not accept the enrollment token within %ld seconds.",
                                    (long)(now - *pending_since));
    }

    return W_TOKEN_BOOTSTRAP_PERMANENT;
}
