/*
 * Wazuh Module for Agent control
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#if defined(__linux__) || defined(__MACH__) || defined(FreeBSD) || defined(OpenBSD)

#include "wm_control.h"
#include <cJSON.h>
#include "file_op.h"
#include "os_net.h"
#include <poll.h>
#include <stdint.h>
#include <sys/wait.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#define MANAGER_SERVICE_CONTROL_BIN "bin/wazuh-manager-service-control"
#define MANAGER_SERVICE_CONTROL_STATUS_FD 3
#define MANAGER_SERVICE_CONTROL_TIMEOUT_MS 5000
#define MANAGER_SERVICE_CONTROL_REQUEST "var/service-control/"
#define MANAGER_SERVICE_CONTROL_PATH_UNIT "wazuh-manager-service-control-%s.path"
/* The control socket serves one client at a time: a client that connects and sends nothing must not
 * hold it (and every restart or reload behind it) for longer than this. */
#define WM_CONTROL_RECV_TIMEOUT_S 3

/* Client input is logged at most this many bytes long, escaped (see wm_control_log_input). */
#define WM_CONTROL_LOG_INPUT_MAX 128
#define WM_CONTROL_LOG_TRUNCATED "...[truncated]"
/* Worst case: every byte becomes "\xHH", plus the truncation mark and the terminator. */
#define WM_CONTROL_LOG_INPUT_SIZE (WM_CONTROL_LOG_INPUT_MAX * 4 + sizeof(WM_CONTROL_LOG_TRUNCATED))

#ifdef CLIENT
/* The daemons whose configuration test (-t) the agent's start runs, in the order wazuh-control runs them.
 * Keep in sync with DAEMONS in src/init/wazuh-client.sh: a daemon missing here can have a broken
 * configuration that this check lets through to a start that refuses it. */
static const char *const WM_CONTROL_AGENT_DAEMONS[] = {
    "wazuh-execd", "wazuh-agentd", "wazuh-syscheckd", "wazuh-logcollector", "wazuh-modulesd", NULL
};
/* Seconds each daemon's configuration test may take. They take milliseconds; this only bounds a hung one. */
#define WM_CONTROL_CONFIG_TEST_TIMEOUT_S 60
#endif

static void *wm_control_main();
static void wm_control_destroy();
static void wm_control_stop();
cJSON *wm_control_dump();
static void *process_control();

#if !defined(CLIENT) && defined(__linux__)
static void *wm_control_reap_service_control(void *data) {
    const pid_t pid = (pid_t)(intptr_t)data;

    int status;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }

    return NULL;
}
#endif

const wm_context WM_CONTROL_CONTEXT = {
    .name = "control",
    .start = (wm_routine)wm_control_main,
    .destroy = (void(*)(void *))wm_control_destroy,
    .dump = (cJSON * (*)(const void *))wm_control_dump,
    .sync = NULL,
    .stop = (void(*)(void *))wm_control_stop,
    .query = NULL,
};

static void *wm_control_main() {
    mtinfo(WM_CONTROL_LOGTAG, "Starting control thread.");
#ifdef CLIENT
    w_create_thread(process_control, NULL);
#else
    process_control();
#endif
    return NULL;
}

static void wm_control_destroy() {
}

static void wm_control_stop() {
    wm_shutdown_requested = 1;
}

wmodule *wm_control_read() {
    wmodule *module;

    os_calloc(1, sizeof(wmodule), module);
    module->context = &WM_CONTROL_CONTEXT;
    module->tag = strdup(module->context->name);

    return module;
}

cJSON *wm_control_dump() {
    cJSON *root = cJSON_CreateObject();
    cJSON *wm_wd = cJSON_CreateObject();
    cJSON_AddStringToObject(wm_wd, "enabled", "yes");
    cJSON_AddItemToObject(root, "wazuh_control", wm_wd);
    return root;
}

bool wm_control_check_systemd() {
    if (access("/run/systemd/system", F_OK) != 0) {
        return false;
    }

    FILE *fp = fopen("/proc/1/comm", "r");
    if (fp) {
        char init_name[256];
        if (fgets(init_name, sizeof(init_name), fp)) {
            init_name[strcspn(init_name, "\n")] = 0;
            if (strcmp(init_name, "systemd") == 0) {
                fclose(fp);
                return true;
            }
        }
        fclose(fp);
    }

    return false;
}

bool wm_control_wait_for_service_active(const char *service) {
    const int timeout = 60;
    int elapsed = 0;
    char cmd[256];

    snprintf(cmd, sizeof(cmd), "systemctl is-active %s 2>/dev/null", service);

    while (elapsed < timeout) {
        FILE *fp = popen(cmd, "r");
        if (fp) {
            char state[256];
            if (fgets(state, sizeof(state), fp)) {
                state[strcspn(state, "\n")] = 0;

                if (strcmp(state, "inactive") == 0 || strcmp(state, "failed") == 0) {
                    pclose(fp);
                    mtwarn(WM_CONTROL_LOGTAG, "Service %s is in state '%s', systemctl cannot reload", service, state);
                    return false;
                }

                if (strcmp(state, "active") == 0) {
                    pclose(fp);
                    return true;
                }
            }
            pclose(fp);
        }

        sleep(1);
        elapsed++;
    }

    mterror(WM_CONTROL_LOGTAG, "Service %s is not active after waiting %d seconds", service, timeout);
    return false;
}

const char *wm_control_get_bin(void) {
    /* 5.0 rename: manager ships wazuh-manager-control, agent ships wazuh-control. */
#ifdef CLIENT
    return "bin/wazuh-control";
#else
    return "bin/wazuh-manager-control";
#endif
}

#ifdef CLIENT
/* Runs one daemon's configuration test. The daemon logs a configuration error itself; a test that
 * could not run or did not finish is logged here, since nothing else says why. */
static bool wm_control_config_test_passes(const char *daemon) {
    char command[PATH_MAX];
    char *output = NULL; // Collected only so wm_exec() waits on the pipe instead of polling every second
    int status = 0;

    snprintf(command, sizeof(command), "bin/%s -t", daemon);
    const int result = wm_exec(command, &output, &status, WM_CONTROL_CONFIG_TEST_TIMEOUT_S, NULL);
    os_free(output);

    if (result == WM_ERROR_TIMEOUT) {
        mterror(WM_CONTROL_LOGTAG, "Configuration test for %s did not finish within %d seconds.", daemon,
                WM_CONTROL_CONFIG_TEST_TIMEOUT_S);
    } else if (result != 0) {
        mterror(WM_CONTROL_LOGTAG, "Could not run the configuration test for %s.", daemon);
    }

    return result == 0 && status == 0;
}

const char *wm_control_find_config_failure(void) {
    for (int i = 0; WM_CONTROL_AGENT_DAEMONS[i]; i++) {
        if (!wm_control_config_test_passes(WM_CONTROL_AGENT_DAEMONS[i])) {
            return WM_CONTROL_AGENT_DAEMONS[i];
        }
    }

    return NULL;
}
#endif

#if !defined(CLIENT) && defined(__linux__)
/* The path units are enabled on their own and watch whether wazuh-manager.service is active or not, but one may
 * have been stopped or disabled: a request nobody watches would be answered as accepted and never run. */
static bool wm_control_request_watched(const char *action) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "systemctl is-active " MANAGER_SERVICE_CONTROL_PATH_UNIT " 2>/dev/null", action);

    FILE *fp = popen(cmd, "r");
    if (!fp) {
        return false;
    }
    char state[32];
    const bool active = fgets(state, sizeof(state), fp) && strcmp(state, "active\n") == 0;
    pclose(fp);

    return active;
}
#endif

size_t wm_control_execute_action(const char *action, const char *service, char **output) {
#ifdef __APPLE__
    /* On macOS, do not run wazuh-control directly from here. Forking it from
     * wazuh-modulesd makes modulesd the TCC "responsible process" of the
     * respawned daemons, so wazuh-syscheckd's Full Disk Access entry gets filed
     * under wazuh-modulesd and syscheckd never appears in the FDA list. Instead
     * we drop a request flag that Wazuh-launcher (the launchd job anchor, a
     * shell) polls; it runs `wazuh-control <action>` in the same launchd-clean
     * lineage as boot, so tccd files the FDA entry under wazuh-syscheckd itself.
     * See src/init/darwin-init.sh (Wazuh-launcher loop). */
    (void)service;
    {
        /* Path is relative to the install dir, matching the "bin/wazuh-control"
         * convention used in the non-Apple branch below. We write a temp file
         * and rename() it onto the final flag so the launcher (the reader)
         * never observes a partially written request: rename(2) is atomic
         * within the same directory. */
        const char *flag = "var/run/wazuh-control.request";
        const char *flag_tmp = "var/run/wazuh-control.request.tmp";

        FILE *fp = fopen(flag_tmp, "w");
        if (fp == NULL) {
            mterror(WM_CONTROL_LOGTAG, "Cannot create control request flag '%s': %s (%d)", flag_tmp, strerror(errno), errno);
            os_strdup("err Cannot write control flag", *output);
            return strlen(*output);
        }
        if (fprintf(fp, "%s\n", action) < 0) {
            mterror(WM_CONTROL_LOGTAG, "Cannot write control request flag '%s': %s (%d)", flag_tmp, strerror(errno), errno);
            fclose(fp);
            unlink(flag_tmp);
            os_strdup("err Cannot write control flag", *output);
            return strlen(*output);
        }

        if (fclose(fp) != 0) {
            mterror(WM_CONTROL_LOGTAG, "Cannot flush control request flag '%s': %s (%d)", flag_tmp, strerror(errno), errno);
            unlink(flag_tmp);
            os_strdup("err Cannot write control flag", *output);
            return strlen(*output);
        }

        if (rename(flag_tmp, flag) != 0) {
            mterror(WM_CONTROL_LOGTAG, "Cannot commit control request flag '%s': %s (%d)", flag, strerror(errno), errno);
            unlink(flag_tmp);
            os_strdup("err Cannot write control flag", *output);
            return strlen(*output);
        }

        mtinfo(WM_CONTROL_LOGTAG, "Requested '%s' via Wazuh-launcher (flag '%s')", action, flag);
        os_strdup("ok ", *output);
        return strlen(*output);
    }
#else
#if !defined(CLIENT) && defined(__linux__)
    (void)service;
    /* Under NoNewPrivileges (wazuh-manager.service) the set-user-ID helper cannot gain root, and wherever the
     * path units are installed it has no set-user-ID bit: a path unit runs it as root once the request exists.
     * That holds for a daemon started by hand outside the unit too: the helper brings such daemons into it. */
    struct stat helper;
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 ||
        (stat(MANAGER_SERVICE_CONTROL_BIN, &helper) == 0 && !(helper.st_mode & S_ISUID))) {
        char request[sizeof(MANAGER_SERVICE_CONTROL_REQUEST) + 16];
        snprintf(request, sizeof(request), MANAGER_SERVICE_CONTROL_REQUEST "%s", action);

        if (!wm_control_request_watched(action)) {
            mterror(WM_CONTROL_LOGTAG, "Cannot request '%s' from systemd: unit '" MANAGER_SERVICE_CONTROL_PATH_UNIT
                    "' is not active (start it with systemctl)", action, action);
            os_strdup("err Service control request unit not active", *output);
            return strlen(*output);
        }

        /* O_NONBLOCK: a FIFO in its place fails (ENXIO) instead of blocking this thread. */
        const int fd = open(request, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0660);
        if (fd < 0) {
            mterror(WM_CONTROL_LOGTAG, "Cannot create service control request '%s': %s (%d)", request, strerror(errno), errno);
            os_strdup("err Cannot write service control request", *output);
            return strlen(*output);
        }
        struct stat info;
        const bool regular = fstat(fd, &info) == 0 && S_ISREG(info.st_mode);
        close(fd);
        if (!regular) {
            mterror(WM_CONTROL_LOGTAG, "Service control request '%s' is not a regular file", request);
            os_strdup("err Cannot write service control request", *output);
            return strlen(*output);
        }

        mtinfo(WM_CONTROL_LOGTAG, "Requested '%s' from systemd (request '%s')", action, request);
        os_strdup("ok accepted", *output);
        return strlen(*output);
    }

    int status_pipe[2];
    if (pipe(status_pipe) < 0) {
        mterror(WM_CONTROL_LOGTAG, "Cannot create service control status pipe for %s: %s (%d)", action, strerror(errno), errno);
        os_strdup("err Cannot create service control pipe", *output);
        return strlen(*output);
    }

    const pid_t pid = fork();
    if (pid < 0) {
        close(status_pipe[0]);
        close(status_pipe[1]);
        mterror(WM_CONTROL_LOGTAG, "Cannot fork service control for %s: %s (%d)", action, strerror(errno), errno);
        os_strdup("err Cannot fork", *output);
        return strlen(*output);
    }

    if (pid == 0) {
        close(status_pipe[0]);
        if (status_pipe[1] != MANAGER_SERVICE_CONTROL_STATUS_FD) {
            if (dup2(status_pipe[1], MANAGER_SERVICE_CONTROL_STATUS_FD) < 0) {
                _exit(EXIT_FAILURE);
            }
            close(status_pipe[1]);
        }

        execl(MANAGER_SERVICE_CONTROL_BIN, MANAGER_SERVICE_CONTROL_BIN, action, NULL);
        _exit(EXIT_FAILURE);
    }

    close(status_pipe[1]);
    struct pollfd service_control_status = {.fd = status_pipe[0], .events = POLLIN | POLLHUP};
    const int poll_result = poll(&service_control_status, 1, MANAGER_SERVICE_CONTROL_TIMEOUT_MS);
    char accepted = '\0';
    const ssize_t length = poll_result > 0 ? read(status_pipe[0], &accepted, sizeof(accepted)) : -1;
    close(status_pipe[0]);

    if (length == 1 && accepted == '1') {
        os_strdup("ok accepted", *output);
        if (!CreateThread(wm_control_reap_service_control, (void *)(intptr_t)pid)) {
            mtwarn(WM_CONTROL_LOGTAG, "Cannot create service control reaper thread for PID '%d'", pid);
            int status;
            waitpid(pid, &status, WNOHANG);
        }
    } else {
        int status;
        if (poll_result <= 0) {
            kill(pid, SIGKILL);
        }
        waitpid(pid, &status, 0);
        mterror(WM_CONTROL_LOGTAG, "Privileged service control rejected or could not execute '%s'", action);
        os_strdup("err Service control rejected action", *output);
    }

    return strlen(*output);
#else
    bool use_systemd = wm_control_check_systemd();
    const char *control_bin = wm_control_get_bin();
    char *exec_cmd[4] = {NULL};

#ifdef CLIENT
    /* systemctl restart stops every daemon before the unit's start tests the configuration, so a broken
     * one would leave the agent stopped. wazuh-control (the fallback) and systemctl reload, which runs
     * wazuh-control reload, already test it before stopping anything. */
    if (use_systemd && strcmp(action, "restart") == 0) {
        const char *failing_daemon = wm_control_find_config_failure();

        if (failing_daemon) {
            mterror(WM_CONTROL_LOGTAG, "Configuration test failed for %s; the agent was not restarted.", failing_daemon);
            os_strdup("err Configuration test failed", *output);
            return strlen(*output);
        }
    }
#endif

    if (use_systemd) {
        exec_cmd[0] = "systemctl";
        exec_cmd[1] = (char *)action;
        exec_cmd[2] = (char *)service;
        mtinfo(WM_CONTROL_LOGTAG, "Executing '%s' on %s using systemctl", action, service);
    } else {
        exec_cmd[0] = (char *)control_bin;
        exec_cmd[1] = (char *)action;
        mtinfo(WM_CONTROL_LOGTAG, "Executing '%s' on %s using %s", action, service, control_bin);
    }

    switch (fork()) {
        case -1:
            mterror(WM_CONTROL_LOGTAG, "Cannot fork for %s", action);
            os_strdup("err Cannot fork", *output);
            return strlen(*output);
        case 0:
            if (use_systemd && strcmp(action, "reload") == 0) {
                if (!wm_control_wait_for_service_active(service)) {
                    mtwarn(WM_CONTROL_LOGTAG, "Service %s not active for systemctl, falling back to %s", service, control_bin);
                    char *fallback_cmd[] = {(char *)control_bin, (char *)action, NULL};
                    if (execvp(fallback_cmd[0], fallback_cmd) < 0) {
                        mterror(WM_CONTROL_LOGTAG, "Error executing %s command via %s: %s (%d)", action, control_bin, strerror(errno), errno);
                    }
                    _exit(1);
                }
            }
            if (execvp(exec_cmd[0], exec_cmd) < 0) {
                mterror(WM_CONTROL_LOGTAG, "Error executing %s command (%s): %s (%d)", action, exec_cmd[0], strerror(errno), errno);
            }
            _exit(1);
        default:
            os_strdup("ok ", *output);
            return strlen(*output);
    }
#endif
#endif
}

const char *wm_control_log_input(const char *input, char *dst, size_t dst_size) {
    static const char hex[] = "0123456789abcdef";
    size_t in = 0;
    size_t out = 0;

    if (dst == NULL || dst_size == 0) {
        return "";
    }

    for (; input != NULL && input[in] != '\0' && in < WM_CONTROL_LOG_INPUT_MAX; in++) {
        const unsigned char c = (unsigned char)input[in];
        char esc[5] = {0};

        switch (c) {
        case '\n': esc[0] = '\\'; esc[1] = 'n'; break;
        case '\r': esc[0] = '\\'; esc[1] = 'r'; break;
        case '\t': esc[0] = '\\'; esc[1] = 't'; break;
        case '\\': esc[0] = '\\'; esc[1] = '\\'; break;
        default:
            if (c < 0x20 || c >= 0x7f) {
                esc[0] = '\\';
                esc[1] = 'x';
                esc[2] = hex[c >> 4];
                esc[3] = hex[c & 0x0f];
            } else {
                esc[0] = (char)c;
            }
        }

        const size_t esc_len = strlen(esc);
        if (out + esc_len >= dst_size) {
            break;
        }
        memcpy(dst + out, esc, esc_len);
        out += esc_len;
    }

    dst[out] = '\0';

    if (input != NULL && input[in] != '\0' && out + sizeof(WM_CONTROL_LOG_TRUNCATED) <= dst_size) {
        memcpy(dst + out, WM_CONTROL_LOG_TRUNCATED, sizeof(WM_CONTROL_LOG_TRUNCATED));
    }

    return dst;
}

size_t wm_control_dispatch(char *command, char **output) {
    char safe_command[WM_CONTROL_LOG_INPUT_SIZE];
    char *args = strchr(command, ' ');
    /* A message that starts with a space has no command for the rest to be the arguments of: it is an
     * unknown command, logged whole. */
    if (args && args != command) {
        *args = '\0';
#ifndef CLIENT
        mtwarn(WM_CONTROL_LOGTAG, "Unexpected arguments for command: '%s'",
               wm_control_log_input(command, safe_command, sizeof(safe_command)));
        os_strdup("err Unexpected arguments", *output);
        return strlen(*output);
#else
        args++;
#endif
    }

    mtdebug2(WM_CONTROL_LOGTAG, "Dispatching command: '%s'",
             wm_control_log_input(command, safe_command, sizeof(safe_command)));

#ifdef CLIENT
    const char *service = "wazuh-agent";
#else
    const char *service = "wazuh-manager";
#endif

    if (strcmp(command, "restart") == 0) {
        return wm_control_execute_action("restart", service, output);

    } else if (strcmp(command, "reload") == 0) {
        return wm_control_execute_action("reload", service, output);

    } else {
        mterror(WM_CONTROL_LOGTAG, "Unknown command: '%s'",
                wm_control_log_input(command, safe_command, sizeof(safe_command)));
        os_strdup("Err", *output);
        return strlen(*output);
    }
}

static void *process_control() {
    int sock;
    int peer;
    char *buffer = NULL;
    char *response = NULL;
    ssize_t length;
    fd_set fdset;

    if (sock = OS_BindUnixDomainWithPerms(CONTROL_SOCK, SOCK_STREAM, OS_MAXSTR, getuid(), wm_getGroupID(), 0660), sock < 0) {
        mterror(WM_CONTROL_LOGTAG, "Unable to bind to socket '%s': (%d) %s.", CONTROL_SOCK, errno, strerror(errno));
        return NULL;
    }

    while (!wm_shutdown_requested) {

        switch (wm_select_interruptible(sock, &fdset)) {
        case -1:
            mterror_exit(WM_CONTROL_LOGTAG, "At process_control(): select(): %s", strerror(errno));
            break;
        case 0:
            continue;
        default:
            break;
        }

        if (peer = accept(sock, NULL, NULL), peer < 0) {
            if (errno != EINTR) {
                mterror(WM_CONTROL_LOGTAG, "At process_control(): accept(): %s", strerror(errno));
            }
            continue;
        }

#if !defined(CLIENT) && defined(SO_PEERCRED)
        struct ucred credentials;
        socklen_t credentials_size = sizeof(credentials);
        if (getsockopt(peer, SOL_SOCKET, SO_PEERCRED, &credentials, &credentials_size) < 0 ||
            (credentials.uid != 0 && credentials.uid != getuid())) {
            mtwarn(WM_CONTROL_LOGTAG, "Rejected unauthorized control socket peer.");
            close(peer);
            continue;
        }
#endif

#ifndef CLIENT
        /* The agent's only client is agentd, which sends its command and closes at once. */
        if (OS_SetRecvTimeout(peer, WM_CONTROL_RECV_TIMEOUT_S, 0) < 0) {
            mtwarn(WM_CONTROL_LOGTAG, "Cannot set a receive timeout on a control socket client: %s", strerror(errno));
        }
#endif

        os_calloc(OS_MAXSTR + 1, sizeof(char), buffer);

#ifdef CLIENT
        switch (length = OS_RecvSecureTCP(peer, buffer, OS_MAXSTR), length) {
        case -1:
            mterror(WM_CONTROL_LOGTAG, "At process_control(): OS_RecvSecureTCP(): %s", strerror(errno));
            break;
        case 0:
            mtinfo(WM_CONTROL_LOGTAG, "Empty message from local client.");
            break;
        case OS_SOCKTERR:
            mterror(WM_CONTROL_LOGTAG, "Received message > %i", MAX_DYN_STR);
            break;
        default:
            buffer[length] = '\0';
            wm_control_dispatch(buffer, &response);
            if (response) {
                OS_SendSecureTCP(peer, strlen(response), response);
                free(response);
            } else {
                OS_SendSecureTCP(peer, 3, "Err");
            }
        }
#else
        errno = 0;
        switch (length = OS_RecvUnix(peer, OS_MAXSTR, buffer), length) {
        case -1:
            mterror(WM_CONTROL_LOGTAG, "At process_control(): OS_RecvUnix(): %s", strerror(errno));
            break;
        case 0:
            /* OS_RecvUnix() returns 0 for a receive error too; a timeout leaves EAGAIN. */
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                mtwarn(WM_CONTROL_LOGTAG, "A local client sent no command within %d seconds; connection closed.",
                       WM_CONTROL_RECV_TIMEOUT_S);
            } else {
                mtinfo(WM_CONTROL_LOGTAG, "Empty message from local client.");
            }
            break;
        case OS_MAXLEN:
            mterror(WM_CONTROL_LOGTAG, "Received message > %i", MAX_DYN_STR);
            break;
        default:
            /* The command is the whole message. A NUL byte inside it would end the comparison there, and
             * "restart\0<anything>" would run as "restart". */
            if (memchr(buffer, '\0', (size_t)length) != NULL) {
                char safe_command[WM_CONTROL_LOG_INPUT_SIZE];
                mterror(WM_CONTROL_LOGTAG, "Unknown command: '%s' followed by a NUL byte",
                        wm_control_log_input(buffer, safe_command, sizeof(safe_command)));
                OS_SendUnix(peer, "Err", 0);
                break;
            }
            wm_control_dispatch(buffer, &response);
            if (response) {
                OS_SendUnix(peer, response, 0);
                free(response);
            } else {
                OS_SendUnix(peer, "Err", 4);
            }
        }
#endif

        /* Every outcome above, including a receive error, ends with the peer. */
        close(peer);

        free(buffer);
        buffer = NULL;
    }

    /* Intentional cleanup code: the while(1) loop above currently exits only via
     * merror_exit(). This block ensures proper resource release if a graceful
     * exit path is added in the future. */
    // coverity[unreachable]
    close(sock);
    return NULL;
}

#endif
