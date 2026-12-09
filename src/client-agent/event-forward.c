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
#include "sec.h"


/* Receive a message locally on the agent and forward it to the manager */
void *EventForward()
{

    ssize_t recv_b;
    char msg[OS_MAXSTR + 1];

    /* Initialize variables */
    msg[0] = '\0';
    msg[OS_MAXSTR] = '\0';

    /* Without the client buffer this thread sends each event itself. Once stopping, it leaves the connection to the
     * shutdown thread, which waits for the send mutex to send the agent stopped message: under load the queue never
     * empties and this loop would keep taking the mutex first. With the buffer, events are only appended to it,
     * which does not take the send mutex, so they keep being read. */
    while ((agt->buffer || !SIGShutdownRequested()) && (recv_b = recv(agt->m_queue, msg, OS_MAXSTR, MSG_DONTWAIT)) > 0) {
        msg[recv_b] = '\0';
        if (agt->buffer){
            if (buffer_append(msg) < 0) {
                break;
            }
        }else{
            w_agentd_state_update(INCREMENT_MSG_COUNT, NULL);

            if (send_msg(msg, -1) < 0) {
                break;
            }
        }

    }

    return (NULL);
}
