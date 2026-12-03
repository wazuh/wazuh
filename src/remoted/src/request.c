/* Remote request listener
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <pthread.h>
#include <shared.h>
#include "os_net.h"
#include <request_op.h>
#include "remoted.h"
#include "wmodules.h"

#define COUNTER_LENGTH 64

// Dispatcher theads entry point
static void * req_dispatch(req_node_t * node);

// Increment request pool
static void req_pool_post();

// Wait for available pool. Returns 1 on success or 0 on error
static int req_pool_wait();

static const char * WR_INTERNAL_ERROR = "err Internal error";
static const char * WR_SEND_ERROR = "err Cannot send request";
static const char * WR_ATTEMPT_ERROR = "err Maximum attempts exceeded";
static const char * WR_TIMEOUT_ERROR = "err Response timeout";
static const char * WR_NO_AGENT_ID_ERROR = "err Request has no agent id";
static const char * WR_NO_AGENT_ERROR = "err Agent not found";

static OSHash * req_table;
static pthread_mutex_t mutex_table = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t mutex_pool = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pool_available = PTHREAD_COND_INITIALIZER;

// Initialize request module
void req_init() {
    // Create hash table
    if (req_table = OSHash_Create(), !req_table) {
        merror_exit("At OSHash_Create()");
    }
    OSHash_SetFreeDataPointer(req_table, (void (*)(void *))req_free);
}

// Request sender
void req_sender(int peer, char *buffer, ssize_t length) {
    int error;
    unsigned int counter = (unsigned int)os_random();
    char counter_s[COUNTER_LENGTH];
    req_node_t * node;
    const char* target = "";

    // Set counter, create node and insert into hash table
    snprintf(counter_s, COUNTER_LENGTH, "%x", counter++);
    node = req_create(peer, counter_s, target, buffer, length);

    w_mutex_lock(&mutex_table);
    error = OSHash_Add(req_table, counter_s, node);
    w_mutex_unlock(&mutex_table);

    switch (error) {
    case 0:
        merror("At OSHash_Add()");
        req_free(node);
        break;

    case 1:
        merror("At OSHash_Add(): Duplicated counter.");
        req_free(node);
        break;

    case 2:
        // Wait for thread pool
        if (!req_pool_wait()) {
            break;
        }

        // Run thread
        w_create_thread(req_dispatch, node);

        // Do not close peer
        return;
    }

    // If we reached here, there was an error
    OS_SendSecureTCP(peer, strlen(WR_INTERNAL_ERROR), WR_INTERNAL_ERROR);
    close(peer);

    return;
}

// Dispatcher theads entry point
void * req_dispatch(req_node_t * node) {
    int attempts;
    int ploff;
    long nsec;
    size_t ldata;
    char * agentid = NULL;
    char * payload = NULL;
    char * _payload;
    char response[REQ_RESPONSE_LENGTH];
    struct timespec timeout;
    struct timeval now = { 0, 0 };
    int protocol = -1;

    mdebug2("Running request dispatcher thread. Counter=%s", node->counter);

    w_mutex_lock(&node->mutex);

    // Get agent ID and payload
    // Debug, not error: the caller is answered with the reason, and the caller's mistake is not a
    // manager failure.
    if (_payload = strchr(node->buffer, ' '), !_payload) {
        mdebug1("Request has no agent id.");
        OS_SendSecureTCP(node->sock, strlen(WR_NO_AGENT_ID_ERROR), WR_NO_AGENT_ID_ERROR);
        goto cleanup;
    }

    *_payload = '\0';
    _payload++;

    os_strdup(node->buffer, agentid);
    os_strdup(agentid, node->agent_id);
    ldata = strlen(CONTROL_HEADER) + strlen(HC_REQUEST) + strlen(node->counter) + 1 + node->length - (_payload - node->buffer);
    os_malloc(ldata + 1, payload);
    ploff = snprintf(payload, ldata, CONTROL_HEADER HC_REQUEST "%s ", node->counter);
    memcpy(payload + ploff, _payload, ldata - ploff);
    payload[ldata] = '\0';

    // Drain payload
    os_free(node->buffer);
    node->length = 0;

    mdebug2("Sending request: '%s'", payload);

    // The following code is used to get the protocol that the client is using in order to answer accordingly
    key_lock_read();
    protocol = w_get_agent_net_protocol_from_keystore(&keys, agentid);
    key_unlock();
    if (protocol < 0) {
        mdebug1(AR_NOAGENT_ERROR, agentid);
        OS_SendSecureTCP(node->sock, strlen(WR_NO_AGENT_ERROR), WR_NO_AGENT_ERROR);
        goto cleanup;
    }

    for (attempts = 0; attempts < max_attempts; attempts++) {
        // Try to send message
        if (send_msg(agentid, payload, ldata) < 0) {
            merror("Cannot send request to agent '%s'", agentid);
            OS_SendSecureTCP(node->sock, strlen(WR_SEND_ERROR), WR_SEND_ERROR);
            goto cleanup;
        }

        // Wait for ACK or response, only in UDP mode
        if (protocol == REMOTED_NET_PROTOCOL_UDP) {
            gettimeofday(&now, NULL);
            nsec = now.tv_usec * 1000 + rto_msec * 1000000;
            timeout.tv_sec = now.tv_sec + rto_sec + nsec / 1000000000;
            timeout.tv_nsec = nsec % 1000000000;

            if (pthread_cond_timedwait(&node->available, &node->mutex, &timeout) == 0 && node->buffer) {
                break;
            }
        } else {
            // TCP handles ACK by itself
            break;
        }

        mdebug2("Timeout for waiting ACK from agent '%s', resending.", agentid);
    }

    if (attempts == max_attempts) {
        merror("Couldn't send request to agent '%s': number of attempts exceeded.", agentid);
        OS_SendSecureTCP(node->sock, strlen(WR_ATTEMPT_ERROR), WR_ATTEMPT_ERROR);
        goto cleanup;
    }

    // If buffer is ACK, wait for response
    for (attempts = 0; attempts < max_attempts && (!node->buffer || IS_ACK(node->buffer)); attempts++) {
        gettimeofday(&now, NULL);
        timeout.tv_sec = now.tv_sec + response_timeout;
        timeout.tv_nsec = now.tv_usec * 1000;

        if (pthread_cond_timedwait(&node->available, &node->mutex, &timeout) == 0) {
            continue;
        } else {
            merror("Response timeout for request counter '%s'", node->counter);
            OS_SendSecureTCP(node->sock, strlen(WR_TIMEOUT_ERROR), WR_TIMEOUT_ERROR);
            goto cleanup;
        }
    }

    if (attempts == max_attempts) {
        merror("Couldn't get response from agent '%s': number of attempts exceeded.", agentid);
        OS_SendSecureTCP(node->sock, strlen(WR_ATTEMPT_ERROR), WR_ATTEMPT_ERROR);
        goto cleanup;
    }

    // Send ACK, only in UDP mode
    if (protocol == REMOTED_NET_PROTOCOL_UDP) {
        // Example: #!-req 16 ack
        mdebug2("Sending ack (%s).", node->counter);
        snprintf(response, REQ_RESPONSE_LENGTH, CONTROL_HEADER HC_REQUEST "%s ack", node->counter);
        send_msg(agentid, response, -1);
    }

    // Send response to local peer
    if (node->buffer) {
        mdebug2("Sending response: '%s'", node->buffer);
    }

    if (OS_SendSecureTCP(node->sock, node->length, node->buffer) != 0) {
        mwarn("At OS_SendSecureTCP(): %s", strerror(errno));
    }

cleanup:
    w_mutex_unlock(&node->mutex);

    w_mutex_lock(&mutex_table);

    if (!OSHash_Delete(req_table, node->counter)) {
        merror("At OSHash_Delete(): no such key.");
    }

    w_mutex_unlock(&mutex_table);

    req_free(node);
    os_free(agentid);
    os_free(payload);
    req_pool_post();

    return NULL;
}

// Send a request to an agent and synchronously wait for its ack/response. See remoted.h.
int req_send_and_wait(const char * agent_id, const char * payload, size_t length, char ** response, int timeout_sec) {
    unsigned int counter = (unsigned int)os_random();
    char counter_s[COUNTER_LENGTH];
    req_node_t * node;
    char * full_payload;
    size_t ploff;
    int add_result;
    int retval = -1;
    struct timespec timeout;
    struct timeval now = { 0, 0 };

    if (!agent_id || !payload || !response) {
        return -1;
    }

    *response = NULL;

    snprintf(counter_s, COUNTER_LENGTH, "%x", counter);

    // No local peer to reply to: sock = -1, req_free() won't try to close it.
    node = req_create(-1, counter_s, "legacy_task_delivery", payload, length);
    os_strdup(agent_id, node->agent_id);

    // The outgoing payload has already been handed to send_msg() below; drop it so the buffer
    // field is free to receive the agent's asynchronous response, exactly like req_dispatch()
    // does after building its own outgoing frame.
    os_free(node->buffer);
    node->buffer = NULL;
    node->length = 0;

    w_mutex_lock(&mutex_table);
    add_result = OSHash_Add(req_table, counter_s, node);
    w_mutex_unlock(&mutex_table);

    if (add_result != 2) {
        merror("req_send_and_wait(): OSHash_Add() failed for counter '%s'.", counter_s);
        req_free(node);
        return -1;
    }

    ploff = strlen(CONTROL_HEADER) + strlen(HC_REQUEST) + strlen(counter_s) + 1;
    os_malloc(ploff + length + 1, full_payload);
    snprintf(full_payload, ploff + 1, CONTROL_HEADER HC_REQUEST "%s ", counter_s);
    memcpy(full_payload + ploff, payload, length);
    full_payload[ploff + length] = '\0';

    w_mutex_lock(&node->mutex);

    if (send_msg(agent_id, full_payload, ploff + length) < 0) {
        merror("req_send_and_wait(): cannot send request to agent '%s'.", agent_id);
    } else {
        gettimeofday(&now, NULL);
        timeout.tv_sec = now.tv_sec + timeout_sec;
        timeout.tv_nsec = now.tv_usec * 1000;

        if (pthread_cond_timedwait(&node->available, &node->mutex, &timeout) == 0 && node->buffer) {
            os_strdup(node->buffer, *response);
            retval = 0;
        } else {
            mdebug1("req_send_and_wait(): timeout waiting for response from agent '%s' (counter '%s').", agent_id, counter_s);
        }
    }

    w_mutex_unlock(&node->mutex);

    w_mutex_lock(&mutex_table);
    if (!OSHash_Delete(req_table, counter_s)) {
        merror("req_send_and_wait(): OSHash_Delete(): no such key.");
    }
    w_mutex_unlock(&mutex_table);

    req_free(node);
    os_free(full_payload);

    return retval;
}

// Save request data (ack or response) sent by an agent. Return 0 on success or -1 on error.
int req_save(const char * agent_id, const char * counter, const char * buffer, size_t length) {
    req_node_t * node;
    int retval = 0;

    mdebug2("Saving '%s:%s'", counter, buffer);

    w_mutex_lock(&mutex_table);

    if (node = OSHash_Get(req_table, counter), node) {
        // A request is answered by the agent it was sent to. The counter alone names the request,
        // and every agent can send any counter.
        w_mutex_lock(&node->mutex);
        const bool from_target = node->agent_id && agent_id && strcmp(node->agent_id, agent_id) == 0;
        w_mutex_unlock(&node->mutex);

        if (from_target) {
            req_update(node, buffer, length);
        } else {
            mdebug1("Request counter (%s) was not sent to agent '%s'. Ignoring its answer.", counter, agent_id ? agent_id : "");
            retval = -1;
        }
    } else {
        mdebug1("Request counter (%s) not found. Duplicated message?", counter);
        retval = -1;
    }

    w_mutex_unlock(&mutex_table);

    return retval;
}

// Increment request pool
void req_pool_post() {
    w_mutex_lock(&mutex_pool);
    request_pool++;
    w_cond_signal(&pool_available);
    w_mutex_unlock(&mutex_pool);
}

// Wait for available pool. Returns 1 on success or 0 on error
int req_pool_wait() {
    struct timespec timeout;
    struct timeval now = { 0, 0 };
    int wait_ok = 1;

    w_mutex_lock(&mutex_pool);

    while (!request_pool && wait_ok) {
        gettimeofday(&now, NULL);
        timeout.tv_sec = now.tv_sec + request_timeout;
        timeout.tv_nsec = now.tv_usec * 1000;

        switch (pthread_cond_timedwait(&pool_available, &mutex_pool, &timeout)) {
        case 0:
            break;

        case ETIMEDOUT:
            merror("Request pool is full. Rejecting request.");
            wait_ok = 0;
            break;

        default:
            merror("At w_cond_timedwait(): %s", strerror(errno));
            wait_ok = 0;
            break;
        }
    }

    if (request_pool) {
        request_pool--;
    }

    w_mutex_unlock(&mutex_pool);

    return wait_ok;
}
