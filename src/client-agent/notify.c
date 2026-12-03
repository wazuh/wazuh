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
#include "os_crypto/md5/md5_op.h"
#include "os_net/os_net.h"
#include "agentd.h"

/* Keeps hash in memory until a change is identified */
static char *g_shared_mg_file_hash = NULL;
/* Keeps the timestamp of the last notification. */
static time_t g_saved_time = 0;
/* True until this process first attempts a keep-alive. The attempt uses up
 * the slot even if it fails, as any later attempt does. g_saved_time holds
 * monotonic time, which counts from boot, so no value of it can stand for
 * "never attempted": right after a reboot the uptime itself is below
 * notify_time. */
static bool g_first_notification = true;
/* True until the agent IP has been read once; same reason as above. It is a
 * separate flag because run_notify() can return after clearing
 * g_first_notification and before reading the IP. */
static bool g_first_ip_update = true;

/* Return the names of the files in a directory */
char *getsharedfiles()
{
    unsigned int m_size = 64;
    char *ret;
    os_md5 md5sum;

    if (OS_MD5_File(SHAREDCFG_FILE, md5sum, OS_TEXT) != 0) {
        md5sum[0] = 'x';
        md5sum[1] = '\0';
    }

    /* We control these files, max size is m_size */
    ret = (char *)calloc(m_size + 1, sizeof(char));
    if (ret) {
        snprintf(ret, m_size, "%s merged.mg\n", md5sum);
    }

    return (ret);
}


char *get_agent_ip()
{
    char agent_ip[IPSIZE + 1] = { '\0' };
    struct sockaddr_storage sas;
    socklen_t len = sizeof(sas);
    int err;

    /* Under send_mutex so a sender thread can't invalidate agt->sock between
     * reading it and using it here (the same reasoning as every other socket
     * access this fix already guards this way). Worst case without this is a
     * getsockname(-1, ...) failure and a blank agent IP for one keep-alive
     * cycle, self-recovering the next one -- still worth closing since the
     * fix is a two-line change and the pattern should be consistent. */
    send_mutex_lock();
    err = getsockname(atomic_int_get(&agt->sock), (struct sockaddr *)&sas, &len);
    send_mutex_unlock();

    if (!err) {
        switch (sas.ss_family) {
            case AF_INET:
                get_ipv4_string(((struct sockaddr_in *)&sas)->sin_addr, agent_ip, IPSIZE);
                break;
            case AF_INET6:
                get_ipv6_string(((struct sockaddr_in6 *)&sas)->sin6_addr, agent_ip, IPSIZE);
                break;
            default:
                mdebug2("Unknown address family: %d", sas.ss_family);
                break;
        }
    } else {
        #ifdef WIN32
            mdebug2("getsockname() failed: %s", win_strerror(WSAGetLastError()));
        #else
            mdebug2("getsockname() failed: %s", strerror(errno));
        #endif
    }

    return strdup(agent_ip);
}

/* Clear merged hash cache, to be updated in the next iteration.*/
void clear_merged_hash_cache() {
    os_free(g_shared_mg_file_hash);
}

#ifdef WAZUH_UNIT_TESTING
void notify_reset_state(void) {
    g_saved_time = 0;
    g_first_notification = true;
    g_first_ip_update = true;
}
#endif

/* Periodically send notification to server */
void run_notify()
{
    char tmp_msg[OS_MAXSTR - OS_HEADER_SIZE + 2];
    static char tmp_labels[OS_MAXSTR - OS_SIZE_2048] = { '\0' };
    static wlabel_t *last_labels_ptr = NULL;
    os_md5 md5sum;
    time_t curr_time;
    static char agent_ip[IPSIZE + 1] = { '\0' };
    static time_t last_update = 0;
    static const char no_hash_value[] = "x merged.mg\n";

    tmp_msg[OS_MAXSTR - OS_HEADER_SIZE + 1] = '\0';
    time_t mono_now = w_get_monotonic_time();
    curr_time = time(0);

#ifndef ONEWAY_ENABLED
    /* Check if the server has responded */
    if ((curr_time - available_server) > agt->max_time_reconnect_try) {
        /* If response is not available, set lock and wait for it */
        mwarn(SERVER_UNAV);
        reconnect_to_server();
        minfo(SERVER_UP);
    }
#endif

    /* Check if the agent has to be reconnected */
    if (agt->force_reconnect_interval && (curr_time - last_connection_time) >= agt->force_reconnect_interval) {
        /* Set lock and wait for it */
        minfo("Wazuh Agent will be reconnected because of force reconnect interval");
        reconnect_to_server();
    }

    /* Send the first keep-alive as soon as the agent starts, so the manager
     * gets its labels, IP and version and marks it active right away. After
     * that, wait notify_time between keep-alives, measured with the monotonic
     * clock so that changes to the system clock don't affect it. */
    if (!g_first_notification && (mono_now - g_saved_time) < agt->notify_time) {
        return;
    }
    g_first_notification = false;
    g_saved_time = mono_now;

    mdebug1("Sending agent notification.");

    /* Send the message
     * Message is going to be the uname\n checksum file\n checksum file\n
     */

    /* Get uname */
    if (!getuname()) {
        merror(MEM_ERROR, errno, strerror(errno));
    }

    /* Format labeled data
     * Limit maximum size of the labels to avoid truncation of the keep-alive message
     */
    if (agt->labels != last_labels_ptr) {
        tmp_labels[0] = '\0';
        if (labels_format(agt->labels, tmp_labels, OS_MAXSTR - OS_SIZE_2048) < 0) {
            mwarn("Too large labeled data. Not all labels will be shown in the keep-alive messages.");
        }
        last_labels_ptr = agt->labels;
    }

    /* Get shared files */
    struct stat stat_fd;
    if (!g_shared_mg_file_hash) {
        g_shared_mg_file_hash = getsharedfiles();
        if (!g_shared_mg_file_hash) {
            merror(MEM_ERROR, errno, strerror(errno));
            return;
        }
    } else if(w_stat(SHAREDCFG_FILE, &stat_fd) == -1 && ENOENT == errno) {
        clear_merged_hash_cache();
    }

    /* Read the IP for the first keep-alive too: comparing against the initial
     * last_update of 0 would skip it while the uptime is below
     * main_ip_update_interval. */
    if (g_first_ip_update || (mono_now - last_update) >= agt->main_ip_update_interval) {
        g_first_ip_update = false;
        last_update = mono_now;
        char *tmp_agent_ip = get_agent_ip();

        if (tmp_agent_ip) {
            strncpy(agent_ip, tmp_agent_ip, IPSIZE);
            os_free(tmp_agent_ip);
        } else {
           mdebug1("Cannot update host IP.");
           *agent_ip = '\0';
        }
    }
    /* Create message */
    if (*agent_ip != '\0') {
        char label_ip[60];
        snprintf(label_ip, sizeof label_ip, "#\"_agent_ip\":%s", agent_ip);
        if ((File_DateofChange(AGENTCONFIG) > 0 ) &&
                (OS_MD5_File(AGENTCONFIG, md5sum, OS_TEXT) == 0)) {
            snprintf(tmp_msg, OS_MAXSTR - OS_HEADER_SIZE, "%s%s / %s\n%s%s%s\n", CONTROL_HEADER,
                    getuname(), md5sum, tmp_labels, g_shared_mg_file_hash ? g_shared_mg_file_hash : no_hash_value, label_ip);
        } else {
            snprintf(tmp_msg, OS_MAXSTR - OS_HEADER_SIZE, "%s%s\n%s%s%s\n", CONTROL_HEADER,
                    getuname(), tmp_labels, g_shared_mg_file_hash ? g_shared_mg_file_hash : no_hash_value, label_ip);
        }
    }
    else {
        if ((File_DateofChange(AGENTCONFIG) > 0 ) &&
                (OS_MD5_File(AGENTCONFIG, md5sum, OS_TEXT) == 0)) {
            snprintf(tmp_msg, OS_MAXSTR - OS_HEADER_SIZE, "%s%s / %s\n%s%s\n", CONTROL_HEADER,
                    getuname(), md5sum, tmp_labels, g_shared_mg_file_hash ? g_shared_mg_file_hash : no_hash_value);
        } else {
            snprintf(tmp_msg, OS_MAXSTR - OS_HEADER_SIZE, "%s%s\n%s%s\n", CONTROL_HEADER,
                    getuname(), tmp_labels, g_shared_mg_file_hash ? g_shared_mg_file_hash : no_hash_value);
        }
    }

    /* Send status message */
    mdebug2("Sending keep alive: %s", tmp_msg);
    send_msg(tmp_msg, -1);

    w_agentd_state_update(UPDATE_KEEPALIVE, (void *) &curr_time);
    return;
}
