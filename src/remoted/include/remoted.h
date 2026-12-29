/* Copyright (C) Wazuh Inc.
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

#include "config.h"
#include "global-config.h"
#include "indexed_queue_op.h"
#include "md5_op.h"
#include "module_limits.h"
#include "remote-config.h"
#include "sec.h"

#define FD_LIST_INIT_VALUE 1024
#define MAX_SHARED_PATH    224

/* Preflight of the HTTPS agent listener's TLS files (w_remoted_check_tls_files() in secure.c, run before
 * remoted writes its PID file): exactly one of the five messages is logged, with its hint appended, and
 * remoted exits. The texts are pinned by src/unit_tests/remoted/test_secure.c; the test_https_cert_missing
 * integration test matches the key one. */
#define REMOTED_TLS_FILES_HINT " The pair is issued at installation and is never reissued at start: " \
    "if the files are present, check that they are root:wazuh-manager and mode 0640, since " \
    "remoted opens them after dropping privileges; otherwise provision remoted.pem, remoted-key.pem " \
    "and root-ca.pem under /etc/wazuh-manager/certs (see 'Credentials' in the installation guide)."
#define REMOTED_TLS_FILES_MISSING_BOTH "Cannot start the HTTPS agent listener: the TLS certificate '%s' and " \
    "private key '%s' are missing or unreadable by the service user." REMOTED_TLS_FILES_HINT
#define REMOTED_TLS_FILES_MISSING_CERT "Cannot start the HTTPS agent listener: the TLS certificate '%s' is " \
    "missing or unreadable by the service user." REMOTED_TLS_FILES_HINT
#define REMOTED_TLS_FILES_MISSING_KEY "Cannot start the HTTPS agent listener: the TLS private key '%s' is " \
    "missing or unreadable by the service user." REMOTED_TLS_FILES_HINT
#define REMOTED_TLS_FILES_CA_HINT " remote.https.verification_mode requires it: if the file is present, check " \
    "that it is readable by the service user, since remoted opens it after dropping privileges; otherwise " \
    "point remote.https.ca at the CA that signs the agents' client certificates."
#define REMOTED_TLS_FILES_MISSING_CA "Cannot start the HTTPS agent listener: the CA certificate '%s', which " \
    "verifies agent client certificates, is missing or unreadable by the service user." REMOTED_TLS_FILES_CA_HINT
#define REMOTED_TLS_FILES_CA_CERTIFICATE_HINT " If the file is present, check that it is readable by the " \
    "service user, since remoted opens it after dropping privileges; otherwise provision it, or point " \
    "remote.https.ca_certificate at the CA certificate 5.x agents must trust (see 'Credentials' in the " \
    "installation guide)."
#define REMOTED_TLS_FILES_MISSING_CA_CERTIFICATE "Cannot start the HTTPS agent listener: the CA certificate '%s' " \
    "that remoted publishes on /cacerts for agent enrollment is missing or unreadable by the service user." \
    REMOTED_TLS_FILES_CA_CERTIFICATE_HINT
/* remoted -t and the start preflight: a TLS file that exists but does not load (a private key given as the
 * CA, a text file, a key that does not belong to the certificate). */
#define REMOTED_TLS_FILES_INVALID "Cannot start the HTTPS agent listener: %s."

/* Pending data structure */

typedef struct pending_data_t
{
    char* message;
    char* group;
    os_md5 merged_sum;
    os_md5 legacy_merged_sum;  ///< merged_sum in the 4.x layout, accepted from 4.x agents
    os_md5 last_reported_merged_sum;
    int changed;
} pending_data_t;

typedef struct message_t
{
    char* buffer;
    unsigned int size;
    struct sockaddr_storage addr;
    int sock;
    size_t counter;
    bool unproven; ///< Pushed by a TCP connection that had not authenticated: counts against their share of the queue
} message_t;

/* Network buffer structure */

typedef struct sockbuffer_t
{
    struct sockaddr_storage peer_info;
    char* data;
    unsigned long data_size;
    unsigned long data_len;
    bqueue_t* bqueue;
    time_t opened_at;   ///< When the connection was accepted
    bool authenticated; ///< A message from this connection decrypted with a registered agent key
    bool closing;       ///< A worker shut the connection down: the listener thread closes it on its next event
} sockbuffer_t;

typedef struct netbuffer_t
{
    int max_fd;
    sockbuffer_t* buffers;
    bool tracks_authentication; ///< Whether this buffer keeps the unauthenticated count below
    size_t unauthenticated;     ///< Open slots whose connection has not authenticated yet
} netbuffer_t;

/** Function prototypes **/

/* Read remoted config */
int RemotedConfig(const char* cfgfile, remoted* cfg);

/* Handle Remote connections */
void HandleRemote(int uid) __attribute__((noreturn));

/* Handle Secure connections */
void HandleSecure() __attribute__((noreturn));

/* Warn when remoted.unauthenticated_max is above half the file descriptor limit in force (nofile_effective) */
void rem_check_unauthenticated_cap(void);

/* Keep a descriptor reserve below effective_limit: legacy TCP connections and message counter files
 * are not kept open from the resulting ceiling on. A negative limit (unknown) keeps no reserve. */
void rem_set_descriptor_reserve(long effective_limit);

/* Exit with one deterministic message when a TLS file of the HTTPS agent listener is unreadable by the
 * service user. Called from HandleRemote() after the privilege drop and before CreatePID(), so
 * `wazuh-manager-control status` never reports as running a remoted that is about to exit. */
void w_remoted_preflight_tls_files(void);

/* Resolve every internal option the C++ module config owns, so 'remoted -t' refuses the same
 * values the daemon would. RemotedConfig() only reaches the options resolved in config.c. It also
 * loads the HTTPS listener's certificate, key and (when verification_mode uses it) client CA through
 * the module, so a file the start cannot load fails the test run instead of the next restart. */
void w_remoted_validate_module_config(void);

/* Poll connected legacy (< v5.0.0) agents and deliver their pending remote_upgrade tasks */
void* legacy_upgrade_task_delivery(void* arg);

/* Initialize the manager */
void manager_init();

/* Free the manager */
void manager_free();

/* Wait for messages from the agent to analyze */
void* wait_for_msgs(void* none);

/* Update shared files */
void* update_shared_files(void* none);

/* Save control messages */
void save_controlmsg(
    const keyentry* key, char* msg, int* wdb_sock, bool* post_startup, int is_startup, int is_shutdown);

/* Pre process control message and return whether it should be queued for wdb processing. Sets
 * *send_ack when the agent is owed an ACK, which the caller sends once it holds no lock. */
int validate_control_msg(const keyentry* key,
                         char* r_msg,
                         size_t msg_length,
                         char** cleaned_msg,
                         int* is_startup,
                         int* is_shutdown,
                         bool* send_ack);

/* Assign a group to an agent without group */
cJSON* assign_group_to_agent(const char* agent_id, const char* md5);

/* Why a legacy frame was refused, or what was wrong with what it carried. Each reason has its own
 * throttle in rem_log_rejected_frame(). */
typedef enum {
    REM_REJECT_FORMAT,     /* "!<id>!" header not terminated */
    REM_REJECT_ID,         /* the claimed ID is not registered for the source address */
    REM_REJECT_SOURCE,     /* no ID in the frame, and the source address is no agent's */
    REM_REJECT_EMPTY,      /* nothing after the header */
    REM_REJECT_DECRYPT,    /* did not decrypt with the key it claims */
    REM_REJECT_SIZE,       /* TCP length prefix above the maximum message size */
    REM_REJECT_KEY_IN_USE, /* authenticated, but the agent already has a live session elsewhere */
    REM_REJECT_STALE,      /* authenticated, not ahead of the stored counters, on a connection that is not the session's */
    REM_REJECT_LENGTH,     /* authenticated, decrypted to more than the maximum message size */
    REM_REJECT_CONTROL,    /* authenticated control frame that did not validate */
    REM_REJECT_REQUEST,    /* authenticated request answer with no payload separator */
    REM_REJECT_KEEPALIVE,  /* authenticated keep-alive with no line break */
    REM_REJECT_GROUP,      /* not a frame: an agent's group whose name cannot name a directory */
    REM_REJECT_MULTIGROUP, /* not a frame: a multigroup with a group name or a hash that cannot name a directory */
    REM_REJECT_REASONS
} rem_reject_reason_t;

/**
 * @brief Log why a legacy frame was refused, at most one WARNING per reason every 90 seconds.
 *
 * The first occurrence of a reason is a WARNING at once. The others in the window go to debug level and
 * are counted into the next WARNING of that reason.
 *
 * @param reason Which throttle the line belongs to.
 * @param format printf-style format of the line.
 */
void rem_log_rejected_frame(rem_reject_reason_t reason, const char *format, ...) __attribute__((format(printf, 2, 3)));

// Initialize request module
void req_init();

// Request sender
void req_sender(int peer, char* buffer, ssize_t length);

// Save request data (ack or response) sent by an agent. Return 0 on success, or -1 if no request with
// that counter is waiting for an answer from that agent.
int req_save(const char* agent_id, const char* counter, const char* buffer, size_t length);

/**
 * @brief Send a request to an agent and synchronously wait for its ack/response.
 *
 * Reuses req_dispatch()'s req_table/condvar machinery for an in-process caller with no local peer
 * socket (e.g. the legacy task delivery poller); the response still arrives via the normal
 * control-message path and req_save()/req_update(), same as any other requester.
 *
 * @param agent_id Target agent ID.
 * @param payload Request payload, formatted as "<target> <rest>" (no agent ID prefix).
 * @param length Length of payload.
 * @param response On success, set to a newly allocated response buffer (caller must os_free it).
 * @param timeout_sec How long to wait for the response, in seconds.
 * @return 0 on success, -1 on send failure or timeout.
 */
int req_send_and_wait(const char* agent_id, const char* payload, size_t length, char** response, int timeout_sec);

/* Send message to agent */
/* Must not call key_lock() before this */
int send_msg(const char* agent_id, const char* msg, ssize_t msg_length);

/* send_msg_nowait() result when the agent's TCP send queue is full */
#define SEND_MSG_QUEUE_FULL -2

/**
 * @brief Send a message to an agent without ever waiting.
 *
 * For replies an agent triggers with its own messages: unlike send_msg(), a full send queue is
 * reported at once instead of waited on, so an agent that does not read cannot hold the caller.
 * Must not call key_lock() before this.
 *
 * @param agent_id Target agent ID.
 * @param msg Message to encrypt and send.
 * @param msg_length Length of msg, or -1 to use strlen().
 * @param full_sock On SEND_MSG_QUEUE_FULL, set to the agent's TCP connection, which the caller closes
 *                  with _close_sock() (the message is dropped either way).
 * @return OS_SUCCESS, SEND_MSG_QUEUE_FULL, or OS_INVALID on any other failure.
 */
int send_msg_nowait(const char* agent_id, const char* msg, ssize_t msg_length, int* full_sock);

int check_keyupdate(void);

void key_lock_init(void);

void key_lock_read(void);

void key_lock_write(void);

void key_unlock(void);

// Init message queue
void rem_msginit(size_t size);

// Free the message queue (unit tests only)
void rem_msgdestroy(void);

/* Push message into queue. A frame pushed with `authenticated` false (a TCP connection no message of
 * which has decrypted yet) is also held to a quarter of the queue, in items and in bytes. */
int rem_msgpush(const char* buffer, unsigned long size, struct sockaddr_storage* addr, int sock, bool authenticated);

// Pop message from queue
message_t* rem_msgpop();

// Get queue size
size_t rem_get_qsize();

// Get total queue size
size_t rem_get_tsize();

// Free message
void rem_msgfree(message_t* message);

// Set the maximum total bytes for the input message queue (0 = unlimited)
void rem_set_input_queue_max_bytes(size_t max_bytes);

// Get current bytes used in the input queue
size_t rem_get_input_bytes_used();

// Get configured byte limit for the input queue (0 = unlimited)
size_t rem_get_input_max_bytes();

// Read config
cJSON* getRemoteConfig(void);
cJSON* getRemoteInternalConfig(void);
cJSON* getRemoteGlobalConfig(void);

/* Network buffer */

void nb_open(netbuffer_t* buffer, int sock, const struct sockaddr_storage* peer_info);

/**
 * @brief Close a socket and release its receive and send slots in one critical section.
 *
 * The socket's message counter fence is set to the current global counter before closing, so a message
 * queued earlier from this connection cannot be taken for one of a later connection reusing the descriptor.
 * Closing under the netbuffer mutex makes an accept() that reuses the descriptor wait in nb_open() until
 * both slots are released.
 *
 * @param recv Receive network buffer.
 * @param send Send network buffer.
 * @param sock Socket to close.
 * @return true if the slots were released: close() succeeded, or failed with anything but EBADF (Linux
 *         frees the descriptor even then).
 * @return false on EBADF: the descriptor was not open, so another call already closed it and released its
 *         slots, and its number may belong to a newly accepted connection whose slots are left alone.
 */
bool nb_close_socket(netbuffer_t* recv, netbuffer_t* send, int sock);

/**
 * @brief Shut a connection down from a thread that does not own its descriptor.
 *
 * Only the listener thread closes descriptors: it is the one that reads them and holds their pending events,
 * so a close() from any other thread lets it use a number that was freed, or handed to something else, in
 * between. A worker shuts the connection down instead, which wakes the listener thread up, and that thread
 * closes it with nb_close_socket() on the next event: nb_recv() reports a slot marked here as closed by the peer.
 *
 * The fence is raised as nb_close_socket() does, so the frames this connection left queued are dropped.
 * Nothing is done for the frame a worker is handling when its connection was closed already, nor for a
 * descriptor that is not an open connection.
 *
 * @param recv Receive network buffer.
 * @param sock Socket to shut down.
 * @return true if the connection was shut down by this call.
 */
bool nb_shutdown_socket(netbuffer_t* recv, int sock);
int nb_recv(netbuffer_t* buffer, int sock);

/**
 * @brief Send message through TCP protocol.
 *
 * @param buffer buffer where messages are stored.
 * @param socket socket id where send message.
 *
 * @return -1 on system call error: send().
 * @return number of bytes sent on success.
 */
int nb_send(netbuffer_t* buffer, int socket);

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
int nb_queue(netbuffer_t* buffer, int socket, char* crypt_msg, ssize_t msg_size, char* agent_id);

/**
 * @brief Queue a message through TCP protocol without ever waiting for buffer space.
 *
 * For replies that an unauthenticated peer can trigger: unlike nb_queue(), a full buffer is
 * reported at once instead of sleeping the calling worker and retrying.
 *
 * @param buffer buffer where messages will be stored.
 * @param socket socket id where send message.
 * @param msg msg to send.
 * @param msg_size message size.
 *
 * @return 0 on success.
 * @return -1 if the socket's send buffer is full (the peer is not reading).
 * @return -2 if the socket is no longer open.
 */
int nb_queue_nowait(netbuffer_t* buffer, int socket, const char* msg, size_t msg_size);

/**
 * @brief Mark a connection as authenticated, exempting it from the unauthenticated timeout and cap.
 *
 * @param buffer buffer holding the connection.
 * @param sock socket of the connection.
 * @param counter counter of the message that authenticates the connection. It must be newer than the fence
 *                set by the last close of the descriptor, otherwise the message belongs to a previous
 *                connection and the slot is left as it is.
 */
void nb_set_authenticated(netbuffer_t* buffer, int sock, size_t counter);

/**
 * @brief Number of open connections that have not authenticated yet.
 *
 * @param buffer buffer holding the connections.
 * @return Number of unauthenticated connections.
 */
size_t nb_unauthenticated_count(netbuffer_t* buffer);

/**
 * @brief Collect the unauthenticated connections opened at or before a deadline.
 *
 * The caller closes each one with _close_sock(), which releases its slot even when close() fails
 * (on EBADF, the _close_sock() that did close it releases it), so a socket is never collected twice.
 *
 * @param buffer buffer holding the connections.
 * @param deadline connections opened at or before this time are collected.
 * @param count set to the number of collected sockets.
 * @return Allocated array of sockets (caller frees), or NULL when none expired.
 */
int* nb_collect_unauthenticated(netbuffer_t* buffer, time_t deadline, size_t* count);

/* Network counter */

void rem_initList(int initial_size);
void rem_setCounter(int fd, size_t counter);

/**
 * @brief Whether the frame the calling worker is handling arrived on a connection that has been closed since.
 *
 * A frame carries the number of the descriptor it was read from. Once that connection is closed the number
 * can be handed to a new one, so closing "the frame's socket" again would close somebody else's connection.
 * False outside a worker's handling of a frame, and for any other socket than that frame's.
 *
 * @param sock Descriptor about to be closed.
 * @return true if it is the handled frame's and that frame is older than the descriptor's last close.
 */
bool rem_handled_frame_outlived_its_connection(int sock);
size_t rem_getCounter(int fd);

/**
 * @brief Infers OS family type given a certain OS platform
 *
 * @param os_platform Platform of the machine where wazuh is being executed.
 * @return const char* OS family type associated with the given platform
 */
const char* infer_os_type(const char *os_platform);

/** Global variables **/

extern keystore keys;
extern remoted logr;
extern w_indexed_queue_t* control_msg_queue;
extern char* node_name;
extern char* cluster_name;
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
extern rlim_t nofile_effective;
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
extern int shared_reload_interval;
extern size_t global_counter;
extern size_t batch_events_capacity;
extern size_t batch_events_per_agent_capacity;
extern size_t queue_max_bytes;
extern size_t batch_events_max_bytes;
extern size_t batch_events_per_agent_max_bytes;
extern int enrich_cache_expire_time;
extern int legacy_task_polling_interval;
extern int unauthenticated_timeout;
extern int unauthenticated_max;

extern module_limits_t manager_module_limits;
extern bool manager_module_limits_enabled;

#endif /* LOGREMOTE_H */
