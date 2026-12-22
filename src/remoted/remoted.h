/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef LOGREMOTE_H
#define LOGREMOTE_H

#ifndef ARGV0
#define ARGV0 "wazuh-remoted"
#endif

#include "../config/config.h"
#include "../config/remote-config.h"
#include "../config/global-config.h"
#include "../os_crypto/md5/md5_op.h"
#include "sec.h"
#include "indexed_queue_op.h"

#define FD_LIST_INIT_VALUE 1024
#define REMOTED_MSG_HEADER "1:" ARGV0 ":"
#define AG_STOP_MSG REMOTED_MSG_HEADER OS_AG_STOPPED
#define MAX_SHARED_PATH 224

/* Hash table for agent data */
extern OSHash *agent_data_hash;

/* Pending data structure */

typedef struct pending_data_t {
    char *message;
    char *group;
    os_md5 merged_sum;
    os_md5 last_reported_merged_sum;
    int changed;
} pending_data_t;

typedef struct message_t {
    char * buffer;
    unsigned int size;
    struct sockaddr_storage addr;
    int sock;
    size_t counter;
} message_t;

/* Network buffer structure */

typedef struct sockbuffer_t {
    struct sockaddr_storage peer_info;
    char * data;
    unsigned long data_size;
    unsigned long data_len;
    bqueue_t * bqueue;
    int associated; // Set once a control message ties the socket to an agent
    int closing;    // Set by the one closer that claimed this connection
} sockbuffer_t;

// Message counter that lets a close claim the connection regardless of the fd fence
#define NB_CLOSE_ANY SIZE_MAX

// nb_recv()/nb_send() result when the socket has no open slot
#define NB_NOT_OPEN (-3)

typedef struct netbuffer_t {
    int max_fd;
    sockbuffer_t * buffers;
} netbuffer_t;

/** Function prototypes **/

/* Read remoted config */
int RemotedConfig(const char *cfgfile, remoted *cfg);

/* Handle Remote connections */
void HandleRemote(int uid) __attribute__((noreturn));

/* Handle Syslog */
void HandleSyslog(void) __attribute__((noreturn));

/* Handle Syslog TCP */
void HandleSyslogTCP(void) __attribute__((noreturn));

/* Handle Secure connections */
void HandleSecure() __attribute__((noreturn));

/**
 * @brief Send a message from an agent to the analysis queue, reconnecting to the queue if it is not available
 *
 * Each message handler thread has its own connection to the queue, opened on its first message. SendMSG() closes
 * it when the message cannot be sent, so no other thread may use that descriptor.
 *
 * @param message Message to send.
 * @param srcmsg Location of the message: "[<agent id>] (<agent name>) <agent IP>".
 * @return 0 if the message was sent, -1 otherwise.
 */
int rem_send_to_queue(const char * message, const char * srcmsg);

/* Forward active response events */
void *AR_Forward(void *arg) __attribute__((noreturn));

/* Forward Security configuration assessment events */
void *SCFGA_Forward(void *arg) __attribute__((noreturn));

/* Initialize the manager */
void manager_init();

/* Free the manager */
void manager_free();

/* Wait for messages from the agent to analyze */
void *wait_for_msgs(void *none);

/* Update shared files */
void *update_shared_files(void *none);

/* Save control messages */
void save_controlmsg(const keyentry * key, char *msg, int *wdb_sock, bool *post_startup, int is_startup, int is_shutdown);

/* Pre process control message and return whether it should be queued for wdb processing */
int validate_control_msg(const keyentry * key, char *r_msg, size_t msg_length, char **cleaned_msg, int *is_startup, int *is_shutdown);

/* Assign a group to an agent without group */
cJSON *assign_group_to_agent(const char *agent_id, const char *md5);

// Initialize request module
void req_init();

// Request sender
void req_sender(int peer, char *buffer, ssize_t length);

// Save request data (ack or response). Return 0 on success or -1 on error.
int req_save(const char * counter, const char * buffer, size_t length);

/* Send message to agent */
/* Must not call key_lock() before this */
int send_msg(const char *agent_id, const char *msg, ssize_t msg_length);
int send_msg_with_key_control(const char* agent_id, const char* msg, ssize_t msg_length, bool skip_key_lock);

int check_keyupdate(void);

void key_lock_init(void);

void key_lock_read(void);

void key_lock_write(void);

void key_unlock(void);

// Init message queue
void rem_msginit(size_t size);

// Push message into queue
int rem_msgpush(const char * buffer, unsigned long size, struct sockaddr_storage * addr, int sock);

// Pop message from queue
message_t * rem_msgpop();

// Get queue size
size_t rem_get_qsize();

// Get total queue size
size_t rem_get_tsize();

// Free message
void rem_msgfree(message_t * message);

// Read config
cJSON *getRemoteConfig(void);
cJSON *getRemoteInternalConfig(void);
cJSON *getRemoteGlobalConfig(void);

/* Network buffer */

void nb_open(netbuffer_t * buffer, int sock, const struct sockaddr_storage * peer_info);

/**
 * @brief Close a socket and release its receive and send slots in one critical section.
 *
 * The socket's message counter fence is set to the current global counter before closing, so a message
 * queued earlier from this connection cannot be taken for one of a later connection reusing the descriptor.
 *
 * @param recv Receive network buffer.
 * @param send Send network buffer.
 * @param sock Socket to close.
 * @param was_unassociated Set on success: 1 if the receive slot was open and never associated, 0 otherwise.
 * @return close() result. On failure nothing is released, the close claim is given back and was_unassociated
 *         is not set.
 */
int nb_close_socket(netbuffer_t * recv, netbuffer_t * send, int sock, int * was_unassociated);

/**
 * @brief Claim the right to close the connection that currently owns a socket.
 *
 * Only the first claim of a live slot succeeds; it sets the slot's message counter fence to the current
 * global counter so queued messages of this connection cannot act on the next connection reusing the fd.
 *
 * @param recv Receive network buffer.
 * @param sock Socket to close.
 * @param counter Counter of the message that triggers the close, or NB_CLOSE_ANY when there is none. It must
 *                be newer than the fence set by the last close of the descriptor.
 * @return 1 if the caller owns the close, 0 if the slot is not open, is already being closed, or the counter is stale.
 */
int nb_claim_close(netbuffer_t * recv, int sock, size_t counter);

/**
 * @brief Mark an open socket buffer slot as associated with an agent.
 *
 * @param buffer Network buffer.
 * @param sock Socket to mark.
 * @param counter Counter of the message that associates the socket. It must be newer than the fence set by
 *                the last close of the descriptor, otherwise the message belongs to a previous connection.
 * @return 1 if the slot was open and this call associated it, 0 otherwise.
 */
int nb_mark_associated(netbuffer_t * buffer, int sock, size_t counter);

/**
 * @brief Receive available data from a TCP socket and queue every complete message.
 *
 * @param buffer Receive network buffer.
 * @param sock Socket to read from.
 *
 * @return NB_NOT_OPEN if the socket has no open slot.
 * @return -2 on data corruption at application layer (header).
 * @return -1 on system call error: recv().
 * @return 0 if no data was available in the socket.
 * @return number of bytes received on success.
 */
int nb_recv(netbuffer_t * buffer, int sock);

/**
 * @brief Send message through TCP protocol.
 *
 * @param buffer buffer where messages are stored.
 * @param socket socket id where send message.
 *
 * @return NB_NOT_OPEN if the socket has no open slot.
 * @return -1 on system call error: send().
 * @return number of bytes sent on success.
 */
int nb_send(netbuffer_t * buffer, int socket);

/**
 * @brief Queue message through TCP protocol.
 *
 * @param buffer buffer where messages will be stored.
 * @param socket socket id where send message.
 * @param crypt_msg msg to send.
 * @param msg_size message size.
 * @param agent_id message agent id.
 *
 * @return -1 on error.
 * @return 0 on success.
 */
int nb_queue(netbuffer_t * buffer, int socket, char * crypt_msg, ssize_t msg_size, char * agent_id);

/**
 * @brief Queue a message through TCP protocol without ever waiting for buffer space.
 *
 * For best-effort replies: the message is queued only if the socket's send buffer is empty, so a
 * connection holds at most one pending reply. Unlike nb_queue(), it never sleeps the calling worker
 * or retries, and nothing is counted or logged.
 *
 * @param buffer buffer where messages will be stored.
 * @param socket socket id where send message.
 * @param msg msg to send.
 * @param msg_size message size.
 *
 * @return 0 on success.
 * @return -1 if the socket's send buffer is not empty, or the message does not fit.
 * @return NB_NOT_OPEN if the socket has no open slot.
 */
int nb_queue_nowait(netbuffer_t * buffer, int socket, const char * msg, size_t msg_size);

/* Network counter */

void rem_initList(int initial_size);
void rem_setCounter(int fd, size_t counter);
size_t rem_getCounter(int fd);

/** Global variables **/

extern keystore keys;
extern remoted logr;
extern w_indexed_queue_t *control_msg_queue;
extern char* node_name;
extern int pass_empty_keyfile;
extern int sender_pool;
extern int rto_sec;
extern int rto_msec;
extern int max_attempts;
extern int request_pool;
extern int request_timeout;
extern int response_timeout;
extern int disk_storage;
extern rlim_t nofile;
extern int guess_agent_group;
extern unsigned receive_chunk;
extern unsigned send_chunk;
extern int buffer_relax;
extern unsigned send_buffer_size;
extern int send_timeout_to_retry;
extern int tcp_keepidle;
extern int tcp_keepintvl;
extern int tcp_keepcnt;
extern int recv_timeout;
extern int worker_pool;
extern int merge_shared;
extern size_t ctrl_msg_queue_size;
extern int keyupdate_interval;
extern int router_forwarding_disabled;
extern int state_interval;
extern int shared_reload_interval;
extern size_t global_counter;

#endif /* LOGREMOTE_H */
