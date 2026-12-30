/* Copyright (C) 2015, Wazuh Inc.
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
#include "os_net/os_net.h"

bool needs_config_reload = false;
void reload_handler(int signum) {
    if (signum == SIGUSR1) {
        minfo("SIGNAL [(%d)-(%s)] Received. Reload agentd.", signum, strsignal(signum));
        needs_config_reload = true;
    }
}

/* Start the agent daemon */
void AgentdStart(int uid, int gid, const char *user, const char *group)
{
    int rc = 0;
    int maxfd = 0;
    fd_set fdset;
    struct timeval fdtimeout;

    available_server = 0;

    /* Initial random numbers must happen before chroot */
    srandom_init();

    /* Initialize sender */
    sender_init();

    /* Going Daemon */
    if (!run_foreground) {
        nowDaemon();
        goDaemon();
    }

    /* After goDaemon(): threads don't survive its fork */
    StartSIGShutdownThread();

    /* Set group ID */
    if (Privsep_SetGroup(gid) < 0) {
        merror_exit(SETGID_ERROR, group, errno, strerror(errno));
    }

    /* The service account replaces client.keys by rename, which the sticky etc/ allows only to its owner */
    FILE *keys_file = w_fopen_nofollow("etc", "client.keys", "a");
    if (!keys_file || fchown(fileno(keys_file), uid, -1) < 0) {
        mdebug1("Could not change the owner of '%s': %s (%d)", KEYS_FILE, strerror(errno), errno);
    }
    if (keys_file) {
        fclose(keys_file);
    }

    if (Privsep_SetUser(uid) < 0) {
        merror_exit(SETUID_ERROR, user, errno, strerror(errno));
    }

    if (agt->enrollment_cfg && agt->enrollment_cfg->enabled) {
        // If autoenrollment is enabled, we will avoid exit if there is no valid key
        OS_PassEmptyKeyfile();
    } else {
        /* Check auth keys */
        if (!OS_CheckKeys()) {
            merror_exit(AG_NOKEYS_EXIT);
        }
    }

    /* Read private keys */
    minfo(ENC_READ);
    OS_ReadKeys(&keys, W_DUAL_KEY, 0);

    minfo("Using notify time: %d and max time to reconnect: %d", agt->notify_time, agt->max_time_reconnect_try);
    if (agt->force_reconnect_interval) {
        minfo("Using force reconnect interval, Wazuh Agent will reconnect every %ld %s", w_seconds_to_time_value(agt->force_reconnect_interval), w_seconds_to_time_unit(agt->force_reconnect_interval, TRUE));
    }

    if (!getuname()) {
        merror(MEM_ERROR, errno, strerror(errno));
    } else {
        minfo("Version detected -> %s", getuname());
    }

    /* Try to connect to server */
    os_setwait();

    /* Create the queue and read from it. Exit if fails. */
    if ((agt->m_queue = StartMQ(DEFAULTQUEUE, READ, 0)) < 0) {
        merror_exit(QUEUE_ERROR, DEFAULTQUEUE, strerror(errno));
    }

#ifdef HPUX
    {
        int flags;
        flags = fcntl(agt->m_queue, F_GETFL, 0);
        fcntl(agt->m_queue, F_SETFL, flags | O_NONBLOCK);
    }
#endif

    maxfd = agt->m_queue;
    atomic_int_set(&agt->sock, -1);

    /* Create PID file */
    if (CreatePID(ARGV0, getpid()) < 0) {
        merror_exit(PID_ERROR);
    }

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

    /* Launch dispatch thread */
    if (agt->buffer){

        buffer_init();

        w_create_thread(dispatch_buffer, (void *)NULL);
    } else {
        minfo(DISABLED_BUFFER);
    }

    /* Configure and start statistics */
    w_agentd_state_init();
    w_create_thread(state_main, NULL);

    /* Set max fd for select */
    int initial_sock = atomic_int_get(&agt->sock);
    if (initial_sock > maxfd) {
        maxfd = initial_sock;
    }

    start_agent(1);

    os_delwait();
    w_agentd_state_update(UPDATE_STATUS, (void *) GA_STATUS_ACTIVE);

    // Ignore SIGPIPE signal to prevent the process from crashing
    struct sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &act, NULL);

    // Start request module
    req_init();
    w_create_thread(req_receiver, NULL);

    /* Send agent stopped message at exit, and on a termination signal, which skips the atexit handlers.
     * The signal path also waits for the manager to read the message. */
    atexit(send_agent_stopped_message);
    SetSIGShutdownTimeLimit(AGENT_STOP_TIME_LIMIT_S);
    SetSIGShutdownFunc(notify_server_of_agent_stop);

    /* Send first notification */
    run_notify();

    /* Maxfd must be higher socket +1 */
    maxfd++;

    /* Monitor loop */
    while (1) {
        /* Once stopping, this thread leaves the connection to the shutdown thread */
        wait_for_stop_to_exit();

#ifndef ONEWAY_ENABLED
        /* A sender thread (send_msg(), possibly on a blocked TCP send that hit
         * SO_SNDTIMEO) may have invalidated agt->sock. Reconnect right away
         * instead of waiting for run_notify()'s own staleness watchdog, which
         * depends on receive_msg() having run recently on this same socket.
         * Skipped under ONEWAY_ENABLED: start_agent() never actually connects
         * in that build (a pre-existing, separate gap), so agt->sock never
         * leaves -1 and this would otherwise spin at 100% CPU instead of
         * being paced by select()'s timeout below, as it was before this fix. */
        if (atomic_int_get(&agt->sock) < 0) {
            merror(LOST_ERROR);
            reconnect_to_server();
            minfo(SERVER_UP);
            continue;
        }
#endif

        /* Continuously send notifications */
        run_notify();

#ifndef ONEWAY_ENABLED
        /* run_notify() may also invalidate the socket (it calls send_msg()
         * for the keep-alive); restart the loop before FD_SET() needs it. */
        const int sock = atomic_int_get(&agt->sock);
        if (sock < 0) {
            continue;
        }
#else
        const int sock = atomic_int_get(&agt->sock);
#endif

        if (sock > maxfd - 1) {
            maxfd = sock + 1;
        }

        /* Monitor all available sockets from here */
        FD_ZERO(&fdset);
        FD_SET(sock, &fdset);
        FD_SET(agt->m_queue, &fdset);

        fdtimeout.tv_sec = 1;
        fdtimeout.tv_usec = 0;

        /* Wait with a timeout for any descriptor */
        do {
            rc = select(maxfd, &fdset, NULL, NULL, &fdtimeout);
        } while (rc < 0 && errno == EINTR);

        if (rc == -1) {
            /* select() reports EBADF for ANY invalid descriptor in the set,
             * not necessarily agt->sock -- it could be agt->m_queue. A sender
             * thread only ever closes agt->sock under send_mutex, so if this
             * really was our socket being invalidated, agt->sock is already
             * -1 by the time we get here; checking under the same lock tells
             * the two cases apart instead of blindly assuming (and leaking
             * the real, still-open descriptor by overwriting agt->sock without
             * closing it first). */
            if (errno == EBADF) {
                send_mutex_lock();
                const bool sock_lost = atomic_int_get(&agt->sock) < 0;
                send_mutex_unlock();

                if (sock_lost) {
                    continue;
                }
            }
            merror_exit(SELECT_ERROR, errno, strerror(errno));
        } else if (rc == 0) {
            continue;
        }

        /* Check the flag for pending configuration reload */
        if (needs_config_reload) {
            needs_config_reload = false;

            close(agt->execdq);
            agt->execdq=-1;

            // Update buffer configuration
            const char *cfg = OSSECCONF;
            unsigned int current_capacity = agt->buflength;
            int current_buffer_flag = agt->buffer;

            mdebug2("Buffer pre-update, enable: %i size: %i ", agt->buffer, current_capacity);

            // Reload labels with a new pointer to force update detection
            wlabel_t *new_labels = NULL;
            os_calloc(1, sizeof(wlabel_t), new_labels);

            if (ReadConfig(CLABELS | CBUFFER, cfg, &new_labels, agt) < 0) {
                mlerror_exit(LOGLEVEL_ERROR, CLIENT_ERROR);
            }

            #ifdef CLIENT
            if (agt->flags.remote_conf) {
                ReadConfig(CLABELS | CBUFFER | CAGENT_CONFIG, AGENTCONFIG, &new_labels, agt);
                minfo("Buffer agent.conf updated, enable: %i size: %i ", agt->buffer, agt->buflength);
                w_agentd_reload_force_reconnect_interval(AGENTCONFIG);
            }
            AntiTamperingConf(cfg);
            #endif

            // Swap labels and free old ones
            wlabel_t *old_labels = agt->labels;
            agt->labels = new_labels;
            labels_free(old_labels);

            //  Buffer was enabled, needs to be disabled
            if (agt->buffer == 0 && current_buffer_flag != 0) {
                w_agentd_buffer_free(current_capacity);
            } else if (current_buffer_flag == 0 && agt->buffer != 0) {
                // Buffer was disabled, needs to be enabled
                buffer_init();
                w_create_thread(dispatch_buffer, (void *)NULL);
            } else if (agt->buffer != 0) {
                // Buffer was enabled, stays enabled (potential resize)
                w_agentd_buffer_resize(current_capacity, agt->buflength);
            }

            mdebug2("Buffer updated, enable: %i size: %i ", agt->buffer, agt->buflength);
        }

        /* Connect to the execd queue */
        if (agt->execdq <= 0) {
            if ((agt->execdq = StartMQ(EXECQUEUE, WRITE, 1)) < 0) {
                mdebug1("Unable to connect to the active response queue (disabled).");
                agt->execdq = -1;
            }
        }

        /* For the receiver */
        if (FD_ISSET(sock, &fdset)) {
            /* Once stopping, the shutdown thread reads the socket to wait for the manager to close it */
            wait_for_stop_to_exit();
            if (receive_msg() < 0) {
                /* The termination signal interrupts the read: that is not a lost connection */
                wait_for_stop_to_exit();
                merror(LOST_ERROR);
                reconnect_to_server();
                minfo(SERVER_UP);
            }
        }

        /* For the forwarder */
        if (FD_ISSET(agt->m_queue, &fdset)) {
            EventForward();
        }
    }
}

#if !defined(HPUX) && !defined(AIX) && !defined(SOLARIS)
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
            minfo(AG_UNINSTALL_VALIDATION_GRANTED);
            wurl_free_response(response);
            os_free(headers[0]);
            return false;
        } else if (response->status_code == 403) {
            minfo(AG_UNINSTALL_VALIDATION_DENIED);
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

    minfo(AG_UNINSTALL_VALIDATION_START);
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
            merror(AG_TOKEN_FAIL, uninstall_auth_login);
        }
    }
    return validate_result;
}
#endif
