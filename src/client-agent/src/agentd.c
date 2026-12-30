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
#include "agentd.h"
#include "https_client_bridge.h"
#include "os_net.h"
#include "state.h"
#include "token_bootstrap.h"

bool needs_config_reload = false;
void reload_handler(int signum) {
    if (signum == SIGUSR1) {
        mdebug1("SIGNAL [(%d)-(%s)] Received. Reload agentd.", signum, strsignal(signum));
        needs_config_reload = true;
    }
}

/* A signalled stop is not a failure: systemd tracks this process through PIDFile=.
 * Not HandleSIG(), whose exit(1) is shared with the manager daemons. */
void agentd_shutdown(int sig)
{
    minfo(SIGNAL_RECV, sig, strsignal(sig));

    exit(0);
}

#define SYSTEMD_PIDFILE_NAME "wazuh-agentd.pid"

/* Replaces @p path with a 0640 file holding this process's PID, owned by @p uid:@p gid. When the
 * bootstrap retries this runs as root, in a directory the agent's group can write: the old file is
 * unlinked and the new one created exclusively, so a symlink planted there cannot redirect the
 * write, and a stale file from a killed run is replaced whoever owns it. */
static int write_pid_file(const char *path, uid_t uid, gid_t gid)
{
    char pid[32];
    int len = snprintf(pid, sizeof(pid), "%d\n", (int)getpid());
    int fd;

    unlink(path);

    if ((fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0640)) < 0) {
        merror("Could not write PID file '%s': %s (%d)", path, strerror(errno), errno);
        return -1;
    }

    if ((geteuid() == 0 && fchown(fd, uid, gid) != 0) || fchmod(fd, 0640) != 0 ||
            write(fd, pid, len) != len) {
        merror("Could not write PID file '%s': %s (%d)", path, strerror(errno), errno);
        close(fd);
        unlink(path);
        return -1;
    }

    return close(fd);
}

/* CreatePID()'s file embeds the PID in its name, so it can't back a static PIDFile=;
 * write one with a fixed name so systemd tracks this daemon instead of the whole cgroup. */
static void write_systemd_pidfile(uid_t uid, gid_t gid)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/%s", OS_PIDFILE, SYSTEMD_PIDFILE_NAME);
    write_pid_file(path, uid, gid);
}

/* Covers exit()-driven shutdown (normal SIGTERM/SIGINT via HandleSIG, and any merror_exit()
 * path, this one included) -- same reach atexit(w_https_client_stop) below already has.
 * Like any pidfile, a SIGKILL or a crash leaves it stale until the next start overwrites it. */
static void remove_systemd_pidfile(void)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/%s", OS_PIDFILE, SYSTEMD_PIDFILE_NAME);
    unlink(path);
}

static pthread_mutex_t pid_publish_lock = PTHREAD_MUTEX_INITIALIZER;
static bool pid_files_published = false;
static bool token_bootstrap_finished = false;

/* Published once an enrolling token bootstrap outlasts PID_PUBLISH_DELAY_S, because /enroll can run
 * past wazuh-control's start deadline and a start that gives up would kill agentd mid-request;
 * otherwise only after the startup checks, so an earlier exit still reads as "did not start". */
/* Caller holds pid_publish_lock; returns -1 instead of exiting so the lock is never held across an
 * exit. */
static int publish_pid_files_locked(uid_t uid, gid_t gid)
{
    char path[256];

    if (pid_files_published) {
        return 0;
    }

    /* The name CreatePID() would give it, which is what wazuh-control looks for. */
    snprintf(path, sizeof(path), "%s/%s-%d.pid", OS_PIDFILE, ARGV0, (int)getpid());

    if (write_pid_file(path, uid, gid) < 0) {
        return -1;
    }
    write_systemd_pidfile(uid, gid);
    atexit(remove_systemd_pidfile);
    pid_files_published = true;

    return 0;
}

static void publish_pid_files(uid_t uid, gid_t gid)
{
    w_mutex_lock(&pid_publish_lock);
    const int rc = publish_pid_files_locked(uid, gid);
    w_mutex_unlock(&pid_publish_lock);

    if (rc < 0) {
        merror_exit(PID_ERROR);
    }
}

static void stop_started_daemons(void)
{
    if (!pid_files_published) {
        return;
    }

    signal(SIGTERM, SIG_IGN);
    setenv("WAZUH_CONTROL_SKIP_SYSTEMD", "1", 1);

    if (!wpopenl("bin/wazuh-control", 0, "bin/wazuh-control", "stop", NULL)) {
        merror("Could not stop the agent daemons already started: %s (%d)", strerror(errno), errno);
    }
}

/* Well under wazuh-control's 40 s start budget (MAX_ITERATION), which also covers wazuh-execd,
 * started first, and its one-second polling. */
#define PID_PUBLISH_DELAY_S 25

static uid_t pid_publish_uid;
static gid_t pid_publish_gid;

/* Publishes the PID files unless the bootstrap finishes first. The flag is read under the lock
 * that publishing takes, so a result the main thread has already acted on is never overtaken. */
static void *pid_publish_timer(__attribute__((unused)) void *arg)
{
    int rc = 0;

    for (int waited = 0; waited < PID_PUBLISH_DELAY_S; waited++) {
        bool done;

        w_mutex_lock(&pid_publish_lock);
        done = token_bootstrap_finished || pid_files_published;
        w_mutex_unlock(&pid_publish_lock);

        if (done) {
            return NULL;
        }
        sleep(1);
    }

    w_mutex_lock(&pid_publish_lock);
    if (!token_bootstrap_finished) {
        rc = publish_pid_files_locked(pid_publish_uid, pid_publish_gid);
    }
    w_mutex_unlock(&pid_publish_lock);

    /* Not merror_exit(): the main thread is mid-bootstrap, and its own publish retries the write. */
    if (rc < 0) {
        merror(PID_ERROR);
    }

    return NULL;
}

/* Start the agent daemon */
void AgentdStart(int uid, int gid, const char *user, const char *group)
{
    int rc = 0;
    int maxfd = 0;
    fd_set fdset;
    struct timeval fdtimeout;

    /* Initialize module limits with default values */
    module_limits_init(&agent_module_limits);

    /* Initial random numbers must happen before chroot */
    srandom_init();

    /* Going Daemon */
    if (!run_foreground) {
        nowDaemon();
        goDaemon();
    }

    /* Once the PID file is out, which can be while the bootstrap is still running, wazuh-control
     * reload can SIGUSR1 this process before the reload handler is installed below, and the
     * default action would kill it. Ignored rather than handled: there is nothing to reload yet,
     * and a flag left pending would release the startup gate ahead of the first configuration
     * download. */
    signal(SIGUSR1, SIG_IGN);

    /* Enrollment-token bootstrap: must run while still root, since it writes AGENT_ANCHOR_CA
     * and (on success) client.keys and needs to fix their ownership before the privilege drop
     * just below.
     *
     * A permanent failure ends the start, deliberately: carrying on would reach
     * start_agent_prepare(), which enrolls over whatever posture is left -- 'none', because no
     * anchor was written -- so a CA the agent had just refused would be followed by an
     * unverified enrollment against that same manager. Failing here is what #38940 means by
     * attempting no enrollment.
     *
     * A transient failure (the manager unreachable, a 5xx from /cacerts or /enroll, or the
     * verified enroll's own transport failing) is retried in place, using the same backoff ramp
     * the legacy enrollment loop below uses (agt->enrollment.retry_delta/retry_max, see
     * w_agentd_keys_init()) -- rather than falling through to that loop, which enrolls
     * unverified and would defeat the whole point of the token path. A token the manager does
     * not accept yet (W_TOKEN_BOOTSTRAP_PENDING) is retried the same way, but only for
     * W_TOKEN_BOOTSTRAP_PENDING_WINDOW_S, as is a refused password. Refusals the manager's
     * state can change come back TRANSIENT and retry here too.
     *
     * Only a token that was present and (after any transient retries) still failed does this.
     * An install with no token at all returns W_TOKEN_BOOTSTRAP_DONE from the gate, so the
     * legacy password/mTLS enrollment loop still gets its normal chance -- as does an agent
     * already holding an anchor. An agent already enrolled only tries to install the anchor, and
     * gets DONE whatever the outcome: it has no enrollment for this gate to protect. */
    const bool anchor_before = (IsFile(AGENT_ANCHOR_CA) == 0);
    int token_bootstrap_delay = 0;
    time_t token_pending_since = 0;
    time_t token_window_seen = 0;
    w_token_bootstrap_result_t token_bootstrap_result;

    if (w_agent_token_bootstrap_will_enroll()) {
        pid_publish_uid = (uid_t)uid;
        pid_publish_gid = (gid_t)gid;
        w_create_thread(pid_publish_timer, NULL);
    }

    while ((token_bootstrap_result =
                w_token_bootstrap_bound_pending(w_agent_token_bootstrap(uid, gid), &token_pending_since,
                                                w_get_monotonic_time())) == W_TOKEN_BOOTSTRAP_TRANSIENT) {
        /* Restart the ramp for each pending window, so one opened at retry_max still gets several tries. */
        if (token_pending_since != 0 && token_pending_since != token_window_seen) {
            token_window_seen = token_pending_since;
            token_bootstrap_delay = 0;
        }

        if (token_bootstrap_delay < agt->enrollment.retry_max) {
            token_bootstrap_delay += agt->enrollment.retry_delta;
        }
        mdebug1("Token bootstrap: not finished, retrying in %d seconds.", token_bootstrap_delay);
        publish_pid_files((uid_t)uid, (gid_t)gid);
        sleep(token_bootstrap_delay);
    }

    w_mutex_lock(&pid_publish_lock);
    token_bootstrap_finished = true;
    w_mutex_unlock(&pid_publish_lock);

    if (token_bootstrap_result == W_TOKEN_BOOTSTRAP_PERMANENT) {
        stop_started_daemons();
        merror_exit("Enrollment-token bootstrap failed: %s", w_agent_token_bootstrap_failure());
    }

    /* Only when this boot is the one that created the anchor. ClientConf() resolved the TLS
     * posture back in main(), before the bootstrap ran and so before the anchor existed,
     * settling on 'none'; the bootstrap's own enrollment is unaffected, since it builds a
     * verified configuration of its own, but everything sent afterwards reads agt->ssl through
     * bridge_build_transport_config() and would spend the rest of the boot unverified against
     * an anchor already on disk. Resolving again closes that window. Conditional rather than
     * unconditional so a boot that had nothing to bootstrap does not re-run a resolution that
     * can only reach the same answer -- and, when the operator has asked for 'none' outright,
     * log its warning about that a second time. */
    if (!anchor_before && IsFile(AGENT_ANCHOR_CA) == 0) {
        w_agent_resolve_ssl_posture(agt);
    }

    /* main() may have deferred the CA check to this point: a verifying mode with no CA yet, and a
     * token about to install the anchor. Checked again now that the bootstrap has run, so a token
     * that did not deliver one still ends the start with (4118) instead of an agent that can never
     * connect. */
    if (!anchor_before && !w_agent_validate_ssl_ca(agt)) {
        stop_started_daemons();
        mlerror_exit(LOGLEVEL_ERROR, CLIENT_ERROR);
    }

    w_agent_warn_unverified_without_anchor(agt);

    /* Set group ID */
    if (Privsep_SetGroup(gid) < 0) {
        merror_exit(SETGID_ERROR, group, errno, strerror(errno));
    }

    if (Privsep_SetUser(uid) < 0) {
        merror_exit(SETUID_ERROR, user, errno, strerror(errno));
    }

    if (agt->enrollment.enabled) {
        // If autoenrollment is enabled, we will avoid exit if there is no valid key
        OS_PassEmptyKeyfile();
    } else {
        /* Check auth keys */
        if (!OS_CheckKeys()) {
            merror_exit(AG_NOKEYS_EXIT);
        }
    }

    /* Read private keys */
    mdebug1(ENC_READ);
    OS_ReadKeys(&keys, W_DUAL_KEY, 0);

    mdebug1("Using notify time: %d", agt->notify_time);

    if (!getuname()) {
        merror(MEM_ERROR, errno, strerror(errno));
    } else {
        mdebug1("Version detected -> %s", getuname());
    }

    /* Producer lock. Driving it from the HTTPS connection state is #38010. */
    os_setwait();

    /* Create the queue and read from it. Exit if fails. */
    if ((agt->m_queue = StartMQ(DEFAULTQUEUE, READ, 0)) < 0) {
        merror_exit(QUEUE_ERROR, DEFAULTQUEUE, strerror(errno));
    }

    maxfd = agt->m_queue + 1;

    publish_pid_files((uid_t)uid, (gid_t)gid);

    /* Start up message */
    minfo(STARTUP_MSG, (int)getpid());

    os_random();

    /* Ignore SIGPIPE, it will be detected on recv */
    signal(SIGPIPE, SIG_IGN);

    /* Config SIGUSR1 as reload signal */
    struct sigaction action = { .sa_handler = reload_handler, .sa_flags = SA_RESTART };
    sigaction(SIGUSR1, &action, NULL);

    /* Launch rotation thread */
    rotate_log = getDefine_Int("monitord", "rotate_log", 0, 1);
    if (rotate_log) {
        w_create_thread(w_rotate_log_thread, (void *)NULL);
    }

    /* Configure and start statistics */
    w_agentd_state_init();
    w_create_thread(state_main, NULL);

    /* Enrollment (blocking until a valid key exists) and the startup gate
     * must both be ready before the HTTPS client is ever started: it reads
     * client.keys exactly once, at creation, with no retry on failure. */
    start_agent_prepare();

    /* HTTPS client: the agent's only transport. It owns the connection
     * lifecycle, the keepalives, the buffering and the shutdown notification.
     * Its own failure paths already logged the reason via merror; exit here
     * rather than run on with no way to ever reach the manager. */
    if (!w_https_client_start()) {
        merror_exit("https_client: startup failed. Exiting.");
    }

    /* Note: Whatever the drain touches must outlive this: exit() unwinds atexit LIFO, so
     * a C++ static lazily initialized on a module thread registers after this line
     * and dies before the drain runs. */
    atexit(w_https_client_stop);

    start_agent(1);

    // Ignore SIGPIPE signal to prevent the process from crashing
    struct sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &act, NULL);

    // Start local socket listener for agcom requests (Unix only)
    w_create_thread(agcom_main, NULL);

    /* Monitor loop. The local event queue is the only descriptor left, so the
     * per-iteration work runs before the wait: an idle agent still handles a
     * pending SIGUSR1 reload. */
    while (1) {

        /* Check the flag for pending configuration reload */
        if (needs_config_reload) {
            needs_config_reload = false;

            close(agt->execdq);
            agt->execdq = -1;

            // wazuh-control reload sends SIGUSR1 once the new processes are up:
            // bridge_on_config_downloaded() defers the gate release to here so a
            // module does not start a moment before the reload restarts it.
            startup_gate_release_from_https_apply();

            // /control tasks held while the daemons restarted can run once
            // they have had a moment to open their sockets again.
            startup_gate_note_reload_completed();

            // Same reasoning: the config is only actually running from here on.
            // Linux/macOS only -- agentd.c is excluded from the Windows build.
            w_https_client_notify_config_reload_completed();
        }

        /* Connect to the execd queue */
        if (agt->execdq <= 0) {
            if ((agt->execdq = StartMQ(EXECQUEUE, WRITE, 1)) < 0) {
                mdebug1("Unable to connect to the active response queue (disabled).");
                agt->execdq = -1;
            }
        }

        FD_ZERO(&fdset);
        FD_SET(agt->m_queue, &fdset);

        fdtimeout.tv_sec = 1;
        fdtimeout.tv_usec = 0;

        /* Wait with a timeout for the event queue */
        do {
            rc = select(maxfd, &fdset, NULL, NULL, &fdtimeout);
        } while (rc < 0 && errno == EINTR);

        if (rc == -1) {
            merror_exit(SELECT_ERROR, errno, strerror(errno));
        }

        /* For the forwarder */
        if (rc > 0 && FD_ISSET(agt->m_queue, &fdset)) {
            EventForward();
        }
    }
}

bool check_uninstall_permission(const char *token, const char *host, bool ssl_verify) {
    char url[OS_SIZE_8192];
    snprintf(url, sizeof(url), "https://%s/agents/uninstall", host);

    char header[OS_SIZE_8192] = { '\0' };
    snprintf(header, sizeof(header), "Authorization: Bearer %s", token);

    char* headers[] = { NULL, NULL };
    os_strdup(header, headers[0]);

    curl_response *response = wurl_http_request(WURL_GET_METHOD, headers, url, NULL, OS_SIZE_8192, 30, NULL, ssl_verify);

    if (response) {
        if (response->status_code == 200) {
            mdebug1(AG_UNINSTALL_VALIDATION_GRANTED);
            wurl_free_response(response);
            os_free(headers[0]);
            return false;
        } else if (response->status_code == 403) {
            mdebug1(AG_UNINSTALL_VALIDATION_DENIED);
        } else {
            merror(AG_API_ERROR_CODE, response->status_code);
        }
        wurl_free_response(response);
    } else {
        merror(AG_REQUEST_FAIL);
    }

    os_free(headers[0]);
    return true;
}

char* authenticate_and_get_token(const char *userpass, const char *host, bool ssl_verify) {
    char url[OS_SIZE_8192];
    char *token = NULL;
    char* headers[] = { NULL };

    snprintf(url, sizeof(url), "https://%s/security/user/authenticate?raw=true", host);
    curl_response *response = wurl_http_request(WURL_POST_METHOD, headers, url, NULL, OS_SIZE_8192, 30, userpass, ssl_verify);

    if (response) {
        if (response->status_code == 200) {
            os_strdup(response->body, token);
        } else {
            merror(AG_API_ERROR_CODE, response->status_code);
        }
        wurl_free_response(response);
    } else {
        merror(AG_REQUEST_FAIL);
    }

    return token;
}

bool package_uninstall_validation(const char *uninstall_auth_token, const char *uninstall_auth_login, const char *uninstall_auth_host, bool ssl_verify) {
    bool validate_result = true;

    mdebug1(AG_UNINSTALL_VALIDATION_START);
    if (uninstall_auth_token) {
        validate_result = check_uninstall_permission(uninstall_auth_token, uninstall_auth_host, ssl_verify);
        if (validate_result) {
            return validate_result;
        }
    }
    if (uninstall_auth_login) {
        char *new_token = authenticate_and_get_token(uninstall_auth_login, uninstall_auth_host, ssl_verify);
        if (new_token) {
            validate_result = check_uninstall_permission(new_token, uninstall_auth_host, ssl_verify);
            os_free(new_token);
        } else {
            merror(AG_TOKEN_FAIL);
        }
    }
    return validate_result;
}
