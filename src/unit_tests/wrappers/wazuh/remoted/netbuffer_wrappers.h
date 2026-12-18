/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef WIN32

#ifndef NETBUFFER_WRAPPERS_H
#define NETBUFFER_WRAPPERS_H

#include "../../../../remoted/remoted.h"

int __wrap_nb_close_socket(__attribute__((unused)) netbuffer_t * recv,
                           __attribute__((unused)) netbuffer_t * send,
                           int sock,
                           int * was_unassociated);

int __wrap_nb_claim_close(__attribute__((unused)) netbuffer_t * recv, int sock, size_t counter);

int __wrap_nb_mark_associated(__attribute__((unused)) netbuffer_t * buffer, int sock, size_t counter);

int __wrap_nb_queue_nowait(__attribute__((unused)) netbuffer_t * buffer, int socket, const char * msg, size_t msg_size);

void __wrap_nb_open(__attribute__((unused)) netbuffer_t * buffer, int sock, const struct sockaddr_storage * peer_info);

int __wrap_nb_queue(__attribute__((unused)) netbuffer_t * buffer, int socket, char * crypt_msg, ssize_t msg_size, char * agent_id);

int __wrap_nb_recv(__attribute__((unused)) netbuffer_t * buffer, int sock);

int __wrap_nb_send(__attribute__((unused)) netbuffer_t * buffer, int sock);

#endif

#endif
