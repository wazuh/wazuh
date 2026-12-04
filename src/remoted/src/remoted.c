/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* remote daemon
 * Listen to remote packets and forward them to the analysis system
 */

#include "shared.h"
#include "os_net.h"
#include "remoted.h"
#include "remoted_module.h"

/* Global variables */
keystore keys;
remoted logr;
char* node_name;
char* cluster_name;

/* Handle remote connections */
void HandleRemote(int uid)
{
    // Raise the soft file descriptor limit; the hard limit belongs to whoever started the manager

    // nofile keeps the configured value, which is what getconfig reports as remoted.rlimit_nofile
    {
        const long effective = w_raise_nofile_limit((long)nofile, "remoted.rlimit_nofile");

        if (effective >= 0) {
            nofile_effective = (rlim_t)effective;
        }

        // Only the legacy listener has connections and counter files to keep out of the reserve
        if (logr.proto != 0) {
            rem_set_descriptor_reserve(effective);
        }
    }

    /* The classic TCP/UDP listener only serves 4.x agents. proto is 0 when remote.legacy
     * is absent or disabled. */

    /* If TCP is enabled then bind the TCP socket */
    if (logr.proto & REMOTED_NET_PROTOCOL_TCP) {

        // Against the effective limit, now that it is known
        rem_check_unauthenticated_cap();

        logr.tcp_sock = OS_Bindporttcp(logr.port, logr.lip, logr.ipv6);

        if (logr.tcp_sock < 0) {
            merror_exit(BIND_ERROR, logr.port, errno, strerror(errno));
        }
        else {

            if (OS_SetKeepalive(logr.tcp_sock) < 0) {
                merror("OS_SetKeepalive failed with error '%s'", strerror(errno));
            }
            else {
                OS_SetKeepalive_Options(logr.tcp_sock, tcp_keepidle, tcp_keepintvl, tcp_keepcnt);
            }
            if (OS_SetRecvTimeout(logr.tcp_sock, recv_timeout, 0) < 0) {
                merror("OS_SetRecvTimeout failed with error '%s'", strerror(errno));
            }
        }
    }
    /* If UDP is enabled then bind the UDP socket */
    if (logr.proto & REMOTED_NET_PROTOCOL_UDP) {
        /* Using UDP. Fast, unreliable... perfect */
        logr.udp_sock = OS_Bindportudp(logr.port, logr.lip, logr.ipv6);

        if (logr.udp_sock < 0) {
            merror_exit(BIND_ERROR, logr.port, errno, strerror(errno));
        }
    }


    /* Load the OpenSSL configuration of the HTTPS listener (OPENSSL_CONF) while still root: OpenSSL reads it
     * once, at its first use, and the listener's first TLS context comes after the drop below, where a file
     * the service account cannot read would be skipped without a word. */
    if (remoted_module_init_tls_library() != 0) {
        merror("Could not initialise the TLS library of the HTTPS listener.");
    }

    /* Revoke privileges */
    if (Privsep_SetUser(uid) < 0) {
        merror_exit(SETUID_ERROR, USER, errno, strerror(errno));
    }

    /* Probe the HTTPS listener's TLS files as the service user before the PID file exists: a remoted
     * that is going to exit must never look running to `wazuh-manager-control status`. */
    w_remoted_preflight_tls_files();

    /* Create PID */
    if (CreatePID(ARGV0, getpid()) < 0) {
        merror_exit(PID_ERROR);
    }

    HandleSecure();
}
