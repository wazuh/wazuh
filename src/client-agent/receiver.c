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
#ifdef WIN32
#include "os_execd/execd.h"
#endif
#include "os_crypto/md5/md5_op.h"
#include "os_net/os_net.h"
#include "wazuh_modules/wmodules.h"
#include "wazuh_modules/wm_sca.h"
#include "syscheck_op.h"
#include "agentd.h"

/* Global variables */
static FILE *fp = NULL;
static char file_sum[34] = "";
static char file[OS_SIZE_1024 + 1] = "";
static int receiving_merged = 0;
#ifdef WIN32
w_queue_t * winexec_queue;
#endif

/* Reports that the shared files could not be completely updated */
static void report_unmerge_error(void)
{
    char msg_output[OS_MAXSTR];

    snprintf(msg_output, OS_MAXSTR, "%c:%s:%s", LOCALFILE_MQ, "wazuh-agent", AG_IN_UNMERGE);
    send_msg(msg_output, -1);
}

/* Reloads the agent or reports the new shared configuration, according to the agent settings */
static void apply_shared_configuration(void)
{
    clear_merged_hash_cache();
    if (agt->flags.remote_conf && !verifyRemoteConf()) {
        if (agt->flags.auto_restart) {
            minfo("Agent is reloading due to shared configuration changes.");
            reloadAgent();
        } else {
            minfo("Shared agent configuration has been updated.");
        }
    }
}

/* Drops the received bundle and the accepted one, since the shared directory may now match neither. Without an
 * accepted bundle the agent reports no hash, so the manager sends whatever the group holds again. */
static void discard_shared_bundles(const char *bundle)
{
    unlink(bundle);
    unlink(SHAREDCFG_FILE);
    clear_merged_hash_cache();
    report_unmerge_error();
}

/* Files kept in the shared directory besides the extracted entries */
static char **shared_bundle_files(void)
{
    char **list;

    os_calloc(3, sizeof(char *), list);
    os_strdup(SHAREDCFG_FILENAME, list[0]);
    os_strdup(SHAREDCFG_TMPFILENAME, list[1]);
    return list;
}

/* Extracts a bundle into the shared directory and removes the files it no longer has. A file that cannot be
 * removed does not fail the update, since sending the bundle again would not remove it either. */
static int extract_shared_bundle(const char *bundle)
{
    char **kept = shared_bundle_files();
    int result = UnmergeFiles(bundle, SHAREDCFG_DIR, OS_TEXT, &kept);

    if (result != UNMERGE_FAILED && cldir_ex_ignore(SHAREDCFG_DIR, (const char **)kept)) {
        mwarn("Could not clean up shared directory.");
    }
    free_strarray(kept);
    return result;
}

/* Publishes a received bundle as the accepted one once its entries are extracted. Entries with invalid names are
 * skipped, since the manager would send them unchanged again; other failures leave the update pending. */
static void update_shared_files(const char *bundle)
{
    int result = extract_shared_bundle(bundle);

    if (result == UNMERGE_FAILED || rename_ex(bundle, SHAREDCFG_FILE) != 0) {
        discard_shared_bundles(bundle);
        return;
    }
    if (result == UNMERGE_NAMES_SKIPPED) {
        report_unmerge_error();
    }
    apply_shared_configuration();
}

/* Receive events from the server */
int receive_msg()
{
    ssize_t recv_b;
    size_t msg_length;
    int reads = 0;
    static int undefined_msg_logged = 0;
    char buffer[OS_MAXSTR + 1];
    char cleartext[OS_MAXSTR + 1];
    char *tmp_msg;
    const int sock = atomic_int_get(&agt->sock);

    memset(cleartext, '\0', OS_MAXSTR + 1);
    memset(buffer, '\0', OS_MAXSTR + 1);

    /* Read until no more messages are available */
    while (1) {
        if (agt->server[agt->rip_id].protocol == IPPROTO_TCP) {
            /* Only one read per call */
            if (reads++) {
                break;
            }

            /* poll() bound for sockets where SO_RCVTIMEO is unsupported */
            recv_b = OS_RecvSecureTCPTimeout(sock, buffer, OS_MAXSTR, atomic_int_get(&recv_poll_timeout));

            // Manager disconnected or error

            if (recv_b <= 0) {
                switch (recv_b) {
                case OS_SOCKTERR:
#ifndef WIN32
                    if (SIGShutdownRequested()) {
                        /* The shutdown thread drains the same socket, so this read can start mid-message */
                        mdebug1("Corrupt payload (exceeding size) received, the agent is stopping.");
                        break;
                    }
#endif
                    merror("Corrupt payload (exceeding size) received.");
                    break;

                case -1:
#ifndef WIN32
                    if (errno == ENOTCONN) {
                        mdebug1("Manager disconnected (ENOTCONN).");
                    } else if (SIGShutdownRequested() && (errno == ECONNRESET || errno == EPIPE)) {
                        /* The shutdown thread waits on the same socket and may not see this reset */
                        mwarn("Connection socket: %s (%d), the agent stop message may not reach the server.",
                              strerror(errno), errno);
                    } else if (SIGShutdownRequested()) {
                        /* The termination signal interrupts this read, and the stop then makes the socket
                         * non-blocking to wait for the manager to close it */
                        mdebug1("Connection socket: %s (%d), the agent is stopping.", strerror(errno), errno);
                    } else {
                        merror("Connection socket: %s (%d)", strerror(errno), errno);
                    }
#else
                    merror("Connection socket: %s (%d)", win_strerror(WSAGetLastError()), WSAGetLastError());
#endif
                    break;

                case 0:
                    mdebug1("Manager disconnected.");
                }

                // -1 means that the agent must reconnect
                return -1;
            }

#ifndef WIN32
            if (SIGShutdownRequested()) {
                /* The shutdown thread drains the same socket, so this read may hold only part of a message */
                return 0;
            }
#endif
        } else {
            recv_b = recv(sock, buffer, OS_MAXSTR, MSG_DONTWAIT);

            if (recv_b <= 0) {
                break;
            }
        }

        buffer[recv_b] = '\0';

        if (ReadSecMSG(&keys, buffer, cleartext, 0, recv_b - 1, &msg_length, agt->server[agt->rip_id].rip, &tmp_msg) != KS_VALID || tmp_msg == NULL) {
            mwarn(MSG_ERROR, agt->server[agt->rip_id].rip);
            continue;
        }

        mdebug2("Received message: '%s'", tmp_msg);

        /* Check for commands */
        if (IsValidHeader(tmp_msg)) {
            undefined_msg_logged = 0;

            available_server = (int)time(NULL);
            w_agentd_state_update(UPDATE_ACK, (void *) &available_server);

            /* If it is an active response message */
            if (strncmp(tmp_msg, EXECD_HEADER, strlen(EXECD_HEADER)) == 0) {
                tmp_msg += strlen(EXECD_HEADER);
#ifndef WIN32
                if (agt->execdq >= 0) {
                    if (OS_SendUnix(agt->execdq, tmp_msg, 0) < 0) {
                        mdebug1("Error communicating with execd");
                    }
                }
#else
                if (agt->execdq >= 0) {
                    queue_push_ex(winexec_queue, strdup(tmp_msg));
                }
#endif
                continue;
            }

            /* Force reconnect agent to the manager */
            else if (strncmp(tmp_msg, HC_FORCE_RECONNECT, strlen(HC_FORCE_RECONNECT)) == 0) {
                /* Set lock and wait for it */
                minfo("Wazuh Agent will be reconnected because a reconnect message was received");
                reconnect_to_server();
                continue;
            }

            /* Syscheck */
            else if (strncmp(tmp_msg, HC_SK, strlen(HC_SK)) == 0
                    || strncmp(tmp_msg, HC_FIM_FILE, strlen(HC_FIM_FILE)) == 0
                    || strncmp(tmp_msg, HC_FIM_REGISTRY, strlen(HC_FIM_REGISTRY)) == 0
                    || strncmp(tmp_msg, HC_FIM_REGISTRY_KEY, strlen(HC_FIM_REGISTRY_KEY)) == 0
                    || strncmp(tmp_msg, HC_FIM_REGISTRY_VALUE, strlen(HC_FIM_REGISTRY_VALUE)) == 0) {
                ag_send_syscheck(tmp_msg);
                continue;
            }

            /* Syscollector */
            else if (strncmp(tmp_msg, HC_SYSCOLLECTOR, strlen(HC_SYSCOLLECTOR)) == 0) {
                wmcom_send(tmp_msg);
                continue;
            }

            /* Ack from server */
            else if (strcmp(tmp_msg, HC_ACK) == 0) {
                continue;
            }

            // Request from manager (or request ack)
            else if (IS_REQ(tmp_msg)) {
                req_push(tmp_msg + strlen(HC_REQUEST), msg_length - strlen(HC_REQUEST) - 3);
                continue;
            }

            /* Security configuration assessment DB request */
            else if (strncmp(tmp_msg, CFGA_DB_DUMP, strlen(CFGA_DB_DUMP)) == 0) {
#ifndef WIN32
                /* Connect to the Security configuration assessment queue */
                if (agt->cfgadq >= 0) {
                    if (OS_SendUnix(agt->cfgadq, tmp_msg, 0) < 0) {
                        mdebug1("Error communicating with Security configuration assessment");
                        close(agt->cfgadq);

                        if ((agt->cfgadq = StartMQ(CFGAQUEUE, WRITE, 1)) < 0) {
                            mdebug1("Unable to connect to the Security configuration assessment "
                                    "queue (disabled).");
                            agt->cfgadq = -1;
                        } else if (OS_SendUnix(agt->cfgadq, tmp_msg, 0) < 0) {
                            mdebug1("Error communicating with Security configuration assessment");
                            close(agt->cfgadq);
                            agt->cfgadq = -1;
                        }
                    }
                } else {
                    if ((agt->cfgadq = StartMQ(CFGAQUEUE, WRITE, 1)) < 0) {
                        mdebug1("Unable to connect to the Security configuration assessment "
                            "queue (disabled).");
                        agt->cfgadq = -1;
                    } else {
                         if (OS_SendUnix(agt->cfgadq, tmp_msg, 0) < 0) {
                            mdebug1("Error communicating with Security configuration assessment");
                            close(agt->cfgadq);
                            agt->cfgadq = -1;
                        }
                    }
                }
#else
                wm_sca_push_request_win(tmp_msg);
#endif
                continue;
            }

            /* Close any open file pointer if it was being written to */
            if (fp) {
                fclose(fp);
                fp = NULL;
            }

            /* File update message */
            if (strncmp(tmp_msg, FILE_UPDATE_HEADER,
                        strlen(FILE_UPDATE_HEADER)) == 0) {
                char *validate_file;

                tmp_msg += strlen(FILE_UPDATE_HEADER);

                /* Going to after the file sum */
                validate_file = strchr(tmp_msg, ' ');
                if (!validate_file) {
                    continue;
                }

                if (w_ref_parent_folder(validate_file)) {
                    mwarn("Invalid file '%s', vulnerable to directory traversal attack. Ignoring.", validate_file);
                    continue;
                }

                *validate_file = '\0';

                /* Copy the file sum */
                strncpy(file_sum, tmp_msg, 33);

                /* Set tmp_msg to the beginning of the file name */
                validate_file++;
                tmp_msg = validate_file;

                if ((validate_file = strchr(tmp_msg, '\n')) != NULL) {
                    *validate_file = '\0';
                }

                while ((validate_file = strchr(tmp_msg, '/')) != NULL) {
                    *validate_file = '-';
                }

                if (tmp_msg[0] == '.') {
                    tmp_msg[0] = '-';
                }

                receiving_merged = strcmp(tmp_msg, SHAREDCFG_FILENAME) == 0;
                snprintf(file, OS_SIZE_1024, "%s/%s", SHAREDCFG_DIR,
                         receiving_merged ? SHAREDCFG_TMPFILENAME : tmp_msg);

                fp = wfopen(file, "w");
                if (!fp) {
                    merror(FOPEN_ERROR, file, errno, strerror(errno));
                    file[0] = '\0';
                }
            }

            else if (strncmp(tmp_msg, FILE_CLOSE_HEADER,
                             strlen(FILE_CLOSE_HEADER)) == 0) {
                /* No error */
                os_md5 currently_md5;

                if (file[0] == '\0') {
                    /* Nothing to be done */
                }

                else if (OS_MD5_File(file, currently_md5, OS_TEXT) < 0) {
                    /* Remove file */
                    unlink(file);
                    file[0] = '\0';
                } else {
                    if (strcmp(currently_md5, file_sum) != 0) {
                        mdebug1("Failed md5 for: %s -- deleting.",
                               file);
                        unlink(file);
                    } else {
                        char *final_file;

                        /* Rename the file to its original name */
                        final_file = strrchr(file, '/');
                        if (final_file) {
                            if (receiving_merged) {
                                update_shared_files(file);
                            }
                        } else {
                            /* Remove file */
                            unlink(file);
                        }
                    }

                    file[0] = '\0';
                }
            }

            else {
                mwarn("Unknown message received from server.");
            }
        }

        else if (fp) {
            available_server = (int)time(NULL);
            w_agentd_state_update(UPDATE_ACK, (void *) &available_server);
            fprintf(fp, "%s", tmp_msg);
        }

        else if (!undefined_msg_logged) {
            mwarn("Unknown message received. No action defined.");
            undefined_msg_logged = 1;
        }
    }

    return 0;
}

#ifdef WIN32
/* Receive events from the server */
int receiver_messages()
{
    int rc = 0;

    fd_set fdset;
    struct timeval selecttime;

    while (1) {
        /* Run timeout commands */
        if (agt->execdq >= 0) {
            ExecdTimeoutRun();
        }

#ifndef ONEWAY_ENABLED
        /* sock must be set */
        int sock = atomic_int_get(&agt->sock);
        if (sock == -1) {
            merror(LOST_ERROR);
            reconnect_to_server();
            minfo(SERVER_UP);
            continue;
        }
#else
        /* start_agent() never actually connects under ONEWAY_ENABLED (see
         * start_agent.c), so agt->sock never leaves -1 -- checking it here
         * would spin this loop at 100% CPU instead of being paced by
         * select()'s timeout below, same reasoning as the Linux monitor
         * loop in agentd.c. */
        int sock = atomic_int_get(&agt->sock);
#endif

        run_notify();

#ifndef ONEWAY_ENABLED
        /* run_notify() may also invalidate the socket (it calls send_msg()
         * for the keep-alive); re-check before FD_SET() needs it, same as
         * the Linux monitor loop in agentd.c. */
        sock = atomic_int_get(&agt->sock);
        if (sock < 0) {
            continue;
        }
#else
        sock = atomic_int_get(&agt->sock);
#endif

        FD_ZERO(&fdset);
        FD_SET(sock, &fdset);

        /* Wait for 1 second */
        selecttime.tv_sec = 1;
        selecttime.tv_usec = 0;

        /* Wait with a timeout for any descriptor */
        rc = select(sock + 1, &fdset, NULL, NULL, &selecttime);
        if (rc == -1) {
            merror(SELECT_ERROR, WSAGetLastError(), win_strerror(WSAGetLastError()));
            sleep(30);
            continue;
        } else if (rc == 0) {
            continue;
        }

        if (receive_msg() < 0) {
            merror(LOST_ERROR);
            reconnect_to_server();
            minfo(SERVER_UP);
        }
    }

    return 0;
}
#endif
