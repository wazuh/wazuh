/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "bulk.h"
#include "agent_metadata_db.h"
#include "os_net.h"
#include "remoted.h"
#include "remoted_op.h"
#include "state.h"
#include "wazuhdb_queries_op.h"
#include "sym_load.h"
#include "remoted_module.h"
#include "indexed_queue_op.h"
#include "batch_queue_op.h"
#include "http_op.h"
#include "legacy_task_delivery.h"
#include "config.h"
#include "mconf-config.h"
#include "authd-config.h"

// REMOTED_HTTPS_VERIFY_* (remote-config.h, via remoted.h) and REMOTED_MODULE_HTTPS_VERIFY_*
// (remoted_module.h) are two independently-maintained mirrors of the same values, since
// the config parser and the C++ module don't share a header. rm_config.verification_mode
// below copies one directly into the other with no translation, so a silent reorder of
// either enum would misconfigure TLS client-certificate verification without any build
// failure to catch it -- this is the only place both headers are already included together.
_Static_assert(REMOTED_HTTPS_VERIFY_UNSET == REMOTED_MODULE_HTTPS_VERIFY_UNSET,
               "REMOTED_HTTPS_VERIFY_UNSET must match REMOTED_MODULE_HTTPS_VERIFY_UNSET");
_Static_assert(REMOTED_HTTPS_VERIFY_NONE == REMOTED_MODULE_HTTPS_VERIFY_NONE,
               "REMOTED_HTTPS_VERIFY_NONE must match REMOTED_MODULE_HTTPS_VERIFY_NONE");
_Static_assert(REMOTED_HTTPS_VERIFY_CERTIFICATE == REMOTED_MODULE_HTTPS_VERIFY_CERTIFICATE,
               "REMOTED_HTTPS_VERIFY_CERTIFICATE must match REMOTED_MODULE_HTTPS_VERIFY_CERTIFICATE");
_Static_assert(REMOTED_HTTPS_VERIFY_FULL == REMOTED_MODULE_HTTPS_VERIFY_FULL,
               "REMOTED_HTTPS_VERIFY_FULL must match REMOTED_MODULE_HTTPS_VERIFY_FULL");

// Same reasoning as above, for REMOTED_HTTPS_DUAL_STACK_* / REMOTED_MODULE_HTTPS_DUAL_STACK_*:
// rm_config.dual_stack copies one directly into the other with no translation, so a silent
// reorder of either enum would misconfigure the IPV6_V6ONLY socket option without any build
// failure to catch it.
_Static_assert(REMOTED_HTTPS_DUAL_STACK_UNSET == REMOTED_MODULE_HTTPS_DUAL_STACK_UNSET,
               "REMOTED_HTTPS_DUAL_STACK_UNSET must match REMOTED_MODULE_HTTPS_DUAL_STACK_UNSET");
_Static_assert(REMOTED_HTTPS_DUAL_STACK_YES == REMOTED_MODULE_HTTPS_DUAL_STACK_YES,
               "REMOTED_HTTPS_DUAL_STACK_YES must match REMOTED_MODULE_HTTPS_DUAL_STACK_YES");
_Static_assert(REMOTED_HTTPS_DUAL_STACK_NO == REMOTED_MODULE_HTTPS_DUAL_STACK_NO,
               "REMOTED_HTTPS_DUAL_STACK_NO must match REMOTED_MODULE_HTTPS_DUAL_STACK_NO");

// Same reasoning again, for the rate-limit "not configured" sentinel: w_remoted_build_module_config()
// copies the two rate fields across with no translation, and a mismatch would turn "the operator
// never configured this" into a negative rate the module would have to guess about.
_Static_assert(REMOTED_HTTPS_RATE_LIMIT_UNSET == REMOTED_MODULE_RATE_LIMIT_UNSET,
               "REMOTED_HTTPS_RATE_LIMIT_UNSET must match REMOTED_MODULE_RATE_LIMIT_UNSET");


#ifdef WAZUH_UNIT_TESTING
// Remove static qualifier when unit testing
#define STATIC
#else
#define STATIC static
#endif

static _Atomic time_t s_last_invalid_id_warn = 0;
static _Atomic time_t s_last_identity_header_warn = 0;

/**
 * @brief Whether a throttled warning may be printed now: at most one per 90-second window per slot,
 *        decided with a CAS so concurrent dispatchers print it once.
 */
static bool throttled_warning_allowed(_Atomic time_t *slot) {
    time_t now = time(NULL);
    time_t last = atomic_load_explicit(slot, memory_order_relaxed);
    return (last == 0 || now - last >= 90) &&
           atomic_compare_exchange_strong_explicit(slot, &last, now, memory_order_relaxed, memory_order_relaxed);
}

/* Dropped events, counted per cause and reported in at most one warning per 90-second window. */
typedef struct {
    _Atomic time_t last;    /* when the last warning was emitted; 0: none yet */
    _Atomic size_t pending; /* drops not yet reported in a warning */
    _Atomic time_t since;   /* when the first of the pending drops happened; 0: none pending */
} rem_events_drop_log_t;

static rem_events_drop_log_t s_events_queue_drop_log = {.last = 0, .pending = 0, .since = 0};
static rem_events_drop_log_t s_engine_drop_log = {.last = 0, .pending = 0, .since = 0};

/**
 * @brief Take the period the pending drops of a cause span, in seconds, and start a new one.
 *
 * The count and the start of the period are two atomics, taken one after the other: a drop landing
 * between the two can leave a count with no start, or a start slightly older than its count. The
 * period is then the shortest one a line can state, 1 second, or a few seconds long; it never
 * reaches back over drops a previous line reported.
 *
 * @param drops The cause's counters.
 * @param now Current time.
 * @return Seconds since the first pending drop, at least 1.
 */
static long rem_events_dropped_span(rem_events_drop_log_t *drops, time_t now) {
    time_t since = atomic_exchange_explicit(&drops->since, 0, memory_order_relaxed);
    return (since > 0 && now > since) ? (long)(now - since) : 1;
}

/**
 * @brief Count one dropped event and emit a rate-limited warning.
 *
 * At most one warning per 90-second window is printed per cause. The CAS on
 * the cause's last field ensures exactly one thread wins the print slot when
 * multiple threads drop events simultaneously.
 *
 * @param drops The cause's counters.
 * @param what Start of the warning, before the count ("Events queue discarded").
 * @param why End of the warning, after the period, without the full stop ("" or ": <reason>").
 */
static void rem_log_events_dropped(rem_events_drop_log_t *drops, const char *what, const char *why) {
    atomic_fetch_add_explicit(&drops->pending, 1, memory_order_relaxed);

    time_t now  = time(NULL);
    time_t none = 0;
    atomic_compare_exchange_strong_explicit(&drops->since, &none, now, memory_order_relaxed, memory_order_relaxed);

    time_t last = atomic_load_explicit(&drops->last, memory_order_relaxed);
    if (now - last >= 90 &&
        atomic_compare_exchange_strong_explicit(&drops->last, &last, now,
                                                memory_order_relaxed, memory_order_relaxed)) {
        size_t count = atomic_exchange_explicit(&drops->pending, 0, memory_order_relaxed);
        /* The first warning covers everything since the start; a later one names the period its
         * own drops span, which starts at the first of them, not at the previous line: the drops
         * in between may have been reported already by rem_flush_events_dropped(). */
        if (last == 0) {
            atomic_store_explicit(&drops->since, 0, memory_order_relaxed);
            mwarn("%s %zu event(s) so far%s.", what, count, why);
        } else {
            mwarn("%s %zu event(s) in the last %ld s%s.", what, count, rem_events_dropped_span(drops, now), why);
        }
    }
}

/**
 * @brief Report the drops a cause still holds unreported, without waiting for another drop.
 *
 * Called when the cause is over (the engine accepted a batch again): the warning above is only
 * emitted by a later drop, so without this the last drops of an outage would never reach the log.
 * The period it prints starts at the first drop it counts, not at the previous warning, and it leaves
 * the 90-second window alone: a report of what is over must not delay the warning of a new outage.
 * One relaxed atomic load while there is nothing to report.
 */
static void rem_flush_events_dropped(rem_events_drop_log_t *drops, const char *what, const char *why) {
    /* Runs after every delivered batch: only read the counter while there is nothing to report. */
    if (atomic_load_explicit(&drops->pending, memory_order_relaxed) == 0) {
        return;
    }

    size_t count = atomic_exchange_explicit(&drops->pending, 0, memory_order_relaxed);
    if (count > 0) {
        time_t now = time(NULL);
        mwarn("%s %zu event(s) in the last %ld s%s.", what, count, rem_events_dropped_span(drops, now), why);
    }
}

/* An event the events queue refused on the way in. */
static void maybe_log_events_queue_drop(void) {
    rem_log_events_dropped(&s_events_queue_drop_log, "Events queue discarded", "");
}

/* Global variables */
w_indexed_queue_t *control_msg_queue = NULL;
w_rr_queue_t *events_queue = NULL;

/* Authentication is only ever marked on the receive side, so only that buffer counts it. */
netbuffer_t netbuffer_recv = {.tracks_authentication = true};
netbuffer_t netbuffer_send;

wnotify_t * notify = NULL;

size_t global_counter;

_Atomic (time_t) current_ts;

/* Rejections of legacy frames that have not authenticated (decrypted with a registered key). Any
 * peer can produce them at line rate, so each reason has its own throttle: the first occurrence is
 * a WARNING at once, the others in the next REM_REJECT_LOG_WINDOW seconds go to debug level and are
 * counted into the following WARNING. One throttle per reason, so a noisy cause cannot hide another.
 * The lines name the source address only: before the frame decrypts, the agent ID it carries is a
 * claim anyone can make. current_ts (refreshed every second) is the clock, so no time() call is
 * added to the receive path. REM_REJECT_KEY_IN_USE and REM_REJECT_STALE are the reasons raised after a
 * frame authenticated (two hosts sharing one key keep producing the first at their send rate, a replay
 * the second at the attacker's), so their lines may name the agent; so may the ones about what an
 * authenticated frame carries (REM_REJECT_LENGTH and the control ones), which an agent repeats at its own
 * send rate. The reasons are declared in remoted.h. */
#define REM_REJECT_LOG_WINDOW 90
#define REM_REJECT_LOG_NEVER ((time_t)-1)

typedef struct {
    _Atomic time_t last;    /* when the last WARNING was emitted; REM_REJECT_LOG_NEVER: none yet */
    _Atomic size_t pending; /* occurrences not yet reported in a WARNING */
} rem_reject_log_t;

static rem_reject_log_t rem_reject_log[REM_REJECT_REASONS] = {
    [0 ... REM_REJECT_REASONS - 1] = {.last = REM_REJECT_LOG_NEVER, .pending = 0}};

#ifdef WAZUH_UNIT_TESTING
/* Forget every reason's history, so each test starts from a quiet log. */
void rem_reject_log_reset(void) {
    for (int i = 0; i < REM_REJECT_REASONS; i++) {
        atomic_store_explicit(&rem_reject_log[i].last, REM_REJECT_LOG_NEVER, memory_order_relaxed);
        atomic_store_explicit(&rem_reject_log[i].pending, 0, memory_order_relaxed);
    }
}
#endif

void rem_log_rejected_frame(rem_reject_reason_t reason, const char *format, ...) {
    char message[OS_SIZE_1024];
    rem_reject_log_t *slot = &rem_reject_log[reason];
    va_list args;

    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);

    atomic_fetch_add_explicit(&slot->pending, 1, memory_order_relaxed);

    time_t now = current_ts;
    time_t last = atomic_load_explicit(&slot->last, memory_order_relaxed);

    /* A clock stepped backwards opens the window instead of holding it shut. Exactly one thread
     * wins the CAS; the others stay counted and are folded into a WARNING. */
    if ((last != REM_REJECT_LOG_NEVER && now >= last && now - last < REM_REJECT_LOG_WINDOW) ||
        !atomic_compare_exchange_strong_explicit(&slot->last, &last, now, memory_order_relaxed, memory_order_relaxed)) {
        mdebug1("%s", message);
        return;
    }

    size_t count = atomic_exchange_explicit(&slot->pending, 0, memory_order_relaxed);

    /* The count goes before the sentence's own full stop, not after it ("socket 39. (and ...") */
    if (count > 1) {
        size_t len = strlen(message);
        if (len > 0 && message[len - 1] == '.') {
            message[len - 1] = '\0';
        }
    }

    if (count <= 1) {
        mwarn("%s", message);
    } else if (last == REM_REJECT_LOG_NEVER || now < last) {
        mwarn("%s (and %zu more like it so far)", message, count - 1);
    } else {
        mwarn("%s (and %zu more like it in the last %ld s)", message, count - 1, (long)(now - last));
    }
}

/* The textual address of a legacy peer, for the rejection lines above; "unknown" for a family the
 * receive path does not serve. */
STATIC void rem_peer_address(const struct sockaddr_storage *addr, char *out, size_t size) {
    switch (addr->ss_family) {
    case AF_INET:
        get_ipv4_string(((const struct sockaddr_in *)addr)->sin_addr, out, size);
        break;
    case AF_INET6:
        get_ipv6_string(((const struct sockaddr_in6 *)addr)->sin6_addr, out, size);
        break;
    default:
        snprintf(out, size, "unknown");
        break;
    }
}

extern remoted_state_t remoted_state;
STATIC void handle_outgoing_data_to_tcp_socket(int sock_client);
STATIC void handle_incoming_data_from_tcp_socket(int sock_client);
STATIC void handle_incoming_data_from_udp_socket(struct sockaddr_storage * peer_info);
STATIC void handle_new_tcp_connection(wnotify_t * notify, struct sockaddr_storage * peer_info);
STATIC void reap_unauthenticated_connections(time_t now);
STATIC void report_refused_connections(time_t now);
STATIC void report_ceiling_refusals(time_t now);
STATIC void report_accept_failures(time_t now);
STATIC void report_listener_recovery(time_t now);

/* Connections refused at remoted.unauthenticated_max since the last warning, and when that was. */
static size_t unauthenticated_refused = 0;
static time_t unauthenticated_refused_warned = 0;

/* Descriptor reserve (set by rem_set_descriptor_reserve() before the event loop starts): a legacy TCP
 * connection whose descriptor is at or above tcp_descriptor_ceiling is closed at accept. */
STATIC int tcp_descriptor_ceiling = INT_MAX;
STATIC long descriptor_limit, descriptor_reserve;

/* Connections closed at the ceiling since the last warning, and when that was. */
STATIC size_t ceiling_refused;
STATIC time_t ceiling_refused_warned;

/* accept() failures for lack of descriptors since the last report, the last errno, and when the last
 * report was emitted. */
STATIC size_t accept_failures;
STATIC int accept_failure_errno;
STATIC time_t accept_failures_warned;

/* The current pause of the listener: failed attempts, first and last failure, and when the last
 * recovery summary was emitted. */
STATIC size_t pause_failures;
STATIC time_t pause_started, pause_last_failure, recovery_warned;

/* The listener is out of the event set until the next sweep adds it back. Event-loop thread only. */
STATIC bool tcp_listener_paused;

/* Upper bound on how long the event loop waits, so the unauthenticated-connection sweep runs on an
 * otherwise idle listener too. */
#define SECURE_EVENT_WAIT_MILLIS 1000

// Read the remoted.http_* internal options into the C++ module's config struct
STATIC void remoted_module_https_config(remoted_module_config_t *rm_config);

// Build limits JSON from manager_module_limits (only the limits object, not cluster/groups)
STATIC char* build_limits_json(const module_limits_t *limits);

// Read control endpoint internal options into the C++ module's config struct
STATIC void remoted_module_control_config(remoted_module_config_t *rm_config);

// Fail closed when the HTTPS listener's certificate or private key is missing or unreadable
STATIC void w_remoted_check_tls_files(const remoted_module_config_t *rm_config);

// Headers for messages
#define UPGRADE_ACK_HEADER "u:upgrade_module:"
#define UPGRADE_ACK_HEADER_SIZE 17

// Headers for inventory sync messages
#define INVENTORY_SYNC_HEADER "s:"
#define INVENTORY_SYNC_HEADER_SIZE 2

// Headers for DBSYNC messages (4.x agents - not supported in 5.0)
#define DBSYNC_HEADER "5:"
#define DBSYNC_HEADER_SIZE 2

// Detects (and logs) legacy agent messages the 5.x manager no longer processes.
STATIC bool discard_legacy_agent_message(const char* msg, const char* agent_id);

// Message handler thread
static void * rem_handler_main(void * args);

// The frame the calling worker is handling, for rem_handled_frame_outlived_its_connection()
static __thread const message_t * handled_message = NULL;

// Key reloader thread
void * rem_keyupdate_main(__attribute__((unused)) void * args);

/* Handle each message received */
STATIC void HandleSecureMessage(const message_t *message, w_indexed_queue_t * control_msg_queue, w_rr_queue_t * batch_queue);

/**
 * @brief maps logr's remote.https config, the `remoted.http_*` internal options,
 *        and the memory-management constants onto the C-ABI struct handed to the C++
 *        remoted_module
 *
 * @param logr remoted configuration structure (source)
 * @param rm_config destination struct; fully zeroed and populated on return
 */
STATIC void w_remoted_build_module_config(const remoted *logr, remoted_module_config_t *rm_config);

// Close and remove socket from keystore
int _close_sock(keystore * keys, int sock);

/* ACK a control message. Call with no lock held: closes the connection of an agent that does not read. */
STATIC void send_control_ack(const char * agent_id);

/**
 * @brief Disconnect a TCP connection of an agent, from a worker, by a socket number read earlier.
 *
 * The number came from the agent's entry (the session a frame took over, or the one a reply could not
 * be queued on) and the key lock was released since, so it may have been closed and handed to another
 * connection. It is shut down only while the keystore still binds it to that agent.
 *
 * @param agent_id ID of the agent the socket belonged to when it was read.
 * @param sock Socket number.
 */
STATIC void close_agent_sock(const char * agent_id, int sock);

/* Get current timestamp */
STATIC void *current_timestamp(void *none);

STATIC void * close_fp_main(void * args);

/* Start every subsystem that only serves 4.x agents (queues, caches, the legacy AES keystore,
 * and every thread that only reads/writes them). No-op when remote.legacy is disabled or
 * disabled. */
static void start_legacy_subsystems(void);

/* Log remoted's startup line: the classic listener's port/protocol when legacy is enabled,
 * or a one-line notice that it's disabled. */
static void log_secure_startup_message(void);

/* Family address reference */
#define FAMILY_ADDRESS_SIZE 46
char *str_family_address[FAMILY_ADDRESS_SIZE] = {
    "AF_UNSPEC", "AF_LOCAL/AF_UNIX/AF_FILE", "AF_INET", "AF_AX25", "AF_IPX",
    "AF_APPLETALK","AF_NETROM", "AF_BRIDGE", "AF_ATMPVC", "AF_X25", "AF_INET6",
    "AF_ROSE", "AF_DECnet", "AF_NETBEUI", "AF_SECURITY", "AF_KEY",
    "AF_NETLINK/AF_ROUTE", "AF_PACKET", "AF_ASH", "AF_ECONET", "AF_ATMSVC",
    "AF_RDS", "AF_SNA", "AF_IRDA", "AF_PPPOX", "AF_WANPIPE", "AF_LLC", "AF_IB",
    "AF_MPLS", "AF_CAN", "AF_TIPC", "AF_BLUETOOTH", "AF_IUCV", "AF_RXRPC",
    "AF_ISDN", "AF_PHONET", "AF_IEEE802154", "AF_CAIF", "AF_ALG", "AF_NFC",
    "AF_VSOCK", "AF_KCM", "AF_QIPCRTR", "AF_SMC", "AF_XDP", "AF_MCTP"
};

/**
 * @brief Structure to hold control message data
 *
 */
typedef struct {
    keyentry * key; ///< Pointer to the key entry of agent to which the message belongs
    char * message; ///< Raw message received
    int is_startup; ///< Validation result: is startup message
    int is_shutdown; ///< Validation result: is shutdown message
    bool post_startup; ///< Keystore flag: pending full sync after startup
} w_ctrl_msg_data_t;

/**
 * @brief Free control message data
 *
 * @param ptr_ctrl_msg_data Pointer to the control message data to be freed
 * @warning The ctrl_msg_data pointer will be invalid after this function call.
 */
static void w_free_ctrl_msg_data(w_ctrl_msg_data_t * ctrl_msg_data) {

    if (ctrl_msg_data == NULL) {
        return;
    }

    if (ctrl_msg_data->key) {
        OS_FreeKey(ctrl_msg_data->key);
    }
    os_free(ctrl_msg_data->message);
    os_free(ctrl_msg_data);
}

/**
 * @brief Get key from control message data for indexed queue
 *
 * @param data Pointer to w_ctrl_msg_data_t structure
 * @return Pointer to agent_id string (must not be freed by caller)
 */
static char *w_ctrl_msg_get_key(void *data) {
    w_ctrl_msg_data_t *ctrl_msg_data = (w_ctrl_msg_data_t *)data;
    if (ctrl_msg_data && ctrl_msg_data->key) {
        return ctrl_msg_data->key->id;
    }
    return NULL;
}

/**
 * @brief Thread function to save control messages
 *
 * This function is executed by the control message thread pool. It waits for messages to be pushed into the queue and processes them.
 * Updates the agent's status in wazuhdb and sends the message to the appropriate handler.
 * @param queue Pointer to the control message queue, which is used to store messages to be processed.
 * @return void* Null
 */
void * save_control_thread(void * queue);

typedef struct {
    char  *raw;
    size_t len;
} evt_item_t;

typedef struct {
    const char *agent_id;
    int   header_added;
    int   drop;              // 1 when the batch cannot be built or identified: never send it
    char  canonical_id[16];  // canonical spelling of agent_id ("001"), set by append_header()
    size_t events;           // events appended to the bulk, counted as failed if the batch is dropped
    bulk_t bulk;             // body to send (header + events)
    uhttp_client_t *cli;     // client used to send a full batch in the middle of a turn; NULL: never split
    size_t max_events;       // events one batch may carry (the engine's cap); 0: no limit
    size_t batches_sent;     // batches of this turn already sent by the split
    int    split_rc;         // result of the POST that failed in the middle of the turn; 0: none failed
    uhttp_result_t split_res; // its HTTP and transport result
} dispatch_ctx_t;

static void dispose_evt_item(void *p) {
    evt_item_t *e = (evt_item_t*)p;
    if (!e) return;
    os_free(e->raw);
    os_free(e);
}

static size_t evt_item_get_bytes(const void *p) {
    const evt_item_t *e = (const evt_item_t *)p;
    return e ? e->len : 0;
}

void * dispach_events_thread(void * queue);

typedef struct {
    w_indexed_queue_t *control_msg_queue; // the indexed control queue
    w_rr_queue_t      *events_queue;      // round robbin event ring
} rem_handler_args_t;

/**
 * @brief Read the C++ module's tunable settings (`remoted.*` internal options: HTTP
 *        transport, memory-management, downstream client, and auth middleware) into
 *        the config struct passed to remoted_module_start().
 */
STATIC void remoted_module_https_config(remoted_module_config_t *rm_config) {
    // io_threads/http_worker_threads: min+default 0 (not 1) so an unset option flows through as a
    // real 0 -- the C++ side resolves 0 via cpp_get_nproc() instead of a fixed constant.
    rm_config->io_threads = getDefine_Int_default("remoted", "http_io_threads", 0, 64, 0);
    rm_config->http_worker_threads = getDefine_Int_default("remoted", "http_worker_threads", 0, 256, 0);
    rm_config->http_read_timeout = getDefine_Int_default("remoted", "http_read_timeout", 1, 300, 10);
    rm_config->http_write_timeout = getDefine_Int_default("remoted", "http_write_timeout", 1, 300, 10);
    rm_config->http_request_timeout = getDefine_Int_default("remoted", "http_request_timeout", 1, 600, 30);
    rm_config->http_max_url_size = getDefine_Int_default("remoted", "http_max_url_size", 1, 65536, 2048);
    rm_config->http_max_header_name_size = getDefine_Int_default("remoted", "http_max_header_name_size", 1, 8192, 256);
    rm_config->http_max_header_value_size = getDefine_Int_default("remoted", "http_max_header_value_size", 1, 65536, 8192);
    rm_config->http_max_header_count = getDefine_Int_default("remoted", "http_max_header_count", 1, 1024, 64);
    rm_config->http_max_pipelined_requests = getDefine_Int_default("remoted", "http_max_pipelined_requests", 1, 64, 4);
    // Same reasoning as io_threads/http_worker_threads above: min+default 0 so an unset option
    // resolves via cpp_get_nproc() on the C++ side instead of a fixed constant.
    rm_config->http_concurrent_accepts = getDefine_Int_default("remoted", "http_concurrent_accepts", 0, 64, 0);
    rm_config->http_buffer_size = getDefine_Int_default("remoted", "http_buffer_size", 1, 1048576, 8192);
    // Bytes per chunk when streaming a response body (POST /download). Bounded at 1 MiB because
    // this is per IN-FLIGHT TRANSFER: the worst case is roughly this times the number of
    // simultaneous downloads, so a large value trades memory for fewer read/write round trips.
    rm_config->http_stream_chunk_size = getDefine_Int_default("remoted", "http_stream_chunk_size", 4096, 1048576, 65536);
    rm_config->http_content_encoding_enabled =
        getDefine_Int_default("remoted", "http_content_encoding_enabled", 0, 1, 1);
    rm_config->http_response_content_encoding_enabled =
        getDefine_Int_default("remoted", "http_response_content_encoding_enabled", 0, 1, 1);

    // Memory-management (backpressure) tunables. These bound in-memory resource usage rather
    // than tune the transport itself; the C++ side still clamps max_inflight_bytes up to at
    // least one max-size request at start(), so a too-small value can't reject everything.
    // max_inflight_bytes caps the HTTPS server's in-flight (unprocessed) request payload
    // before it sheds load with 503. NOT logr->queue_size (that is an event COUNT, not bytes).
    rm_config->max_inflight_bytes =
        getDefine_Int_default("remoted", "max_inflight_bytes", 1048576, 1073741824, 268435456);
    // max_parallel_connections caps simultaneous HTTPS connections, bounding the read-phase
    // memory peak (~ max_parallel_connections * max body size). It is also the ONLY bound on
    // concurrent streamed responses (POST /download): chunked output rearms http_write_timeout
    // per chunk, so a client that keeps reading slowly can hold a transfer open indefinitely.
    // A mass upgrade (the whole fleet fetching a WPK at once, many over slow links) is therefore
    // bounded only by this value, which is why it is settable rather than fixed. Connections that
    // have not authenticated may hold half of it; past that, or with every slot taken, the oldest
    // of them that has been open for over a second is closed to make room.
    rm_config->max_parallel_connections = getDefine_Int_default("remoted", "max_parallel_connections", 1, 65536, 256);
    // max_handshakes_per_source caps the connections ONE address may have in the TLS handshake at
    // once; one more is closed at accept, unless the address's oldest handshake has been in progress
    // for over a second, in which case that one is closed instead. A connection takes its max_parallel_connections slot before
    // the handshake, so without it one host could hold every slot by connecting and never speaking
    // TLS. Established connections are not counted, so a fleet behind one NAT or load-balancer
    // address is not limited by it. 0 disables the cap.
    rm_config->max_handshakes_per_source = getDefine_Int_default("remoted", "max_handshakes_per_source", 0, 65536, 32);
    rm_config->max_handshakes_per_source_set = 1;
    // max_deferred_requests caps requests parked awaiting a downstream service (503 over it).
    // No Retry-After is sent: the agent runs its own retry/backoff on a 503.
    rm_config->max_deferred_requests = getDefine_Int_default("remoted", "max_deferred_requests", 1, 65536, 128);
    // max_requests_per_agent caps the requests ONE authenticated agent may have open, so a single
    // agent cannot hold every slot of the fleet-wide limits above (503 over it). An honest agent
    // peaks at 5 (four client threads plus a WPK download), hence the default of 6.
    rm_config->max_requests_per_agent = getDefine_Int_default("remoted", "max_requests_per_agent", 1, 65536, 6);
    // max_inflight_bytes_per_agent caps the decoded-body bytes ONE agent may hold across its open
    // requests. 0 (the default) lets the module use half of max_inflight_bytes: room for a whole
    // vulnerability-detection first sync, which the agent cannot split, with the other half left to
    // the rest of the fleet.
    rm_config->max_inflight_bytes_per_agent =
        getDefine_Int_default("remoted", "max_inflight_bytes_per_agent", 0, 1073741824, 0);

    // Downstream (async UDS client to the engine's event ingress) tunables.
    rm_config->downstream_connect_timeout = getDefine_Int_default("remoted", "downstream_connect_timeout", 1, 60, 2);
    rm_config->downstream_write_timeout = getDefine_Int_default("remoted", "downstream_write_timeout", 1, 300, 5);
    rm_config->downstream_response_timeout = getDefine_Int_default("remoted", "downstream_response_timeout", 1, 300, 5);
    // /stateful gets its own (longer) response deadline: a sync session is indexed and flushed
    // within the request. The default (2+5+20 s) deliberately stays inside http_request_timeout's
    // default (30 s); raising this past that also requires raising remoted.http_request_timeout
    // (the module warns at startup otherwise).
    rm_config->downstream_stateful_response_timeout =
        getDefine_Int_default("remoted", "downstream_stateful_response_timeout", 1, 3600, 20);
    // The sync server keeps applying the session after that deadline; the header keeps the
    // agent's re-send from overlapping it. 0 disables the header.
    rm_config->downstream_stateful_retry_after =
        getDefine_Int_default("remoted", "downstream_stateful_retry_after", 0, 3600, 20);
    rm_config->downstream_io_threads = getDefine_Int_default("remoted", "downstream_io_threads", 0, 256, 0);
    rm_config->downstream_post_process_threads = getDefine_Int_default("remoted", "downstream_post_process_threads", 0, 256, 0);
    rm_config->downstream_max_response_body_size =
        getDefine_Int_default("remoted", "downstream_max_response_body_size", 1048576, 67108864, 10485760);

    // Auth middleware (wazuh-agent+jwt bearer verification) tunables.
    // The wazuh-agent+jwt profile's ceiling (12h, jwt_profile::v1::kMaxAgeSec/kMaxClockSkewSec) is the
    // upper bound: a value above it is a configuration error and keeps remoted from starting, never
    // silently widens the window. Defaults stay at the profile's original 60 s / 30 s; the ceiling only
    // exists so a deployment can tolerate manager/agent clock drift larger than that combined 90 s.
    // A zero skew is a valid setting ("no tolerance"), which a zeroed struct could not express -- hence the
    // explicit jwt_clock_skew_set flag that tells the module the value is configured, not absent.
    rm_config->jwt_max_age = getDefine_Int_default("remoted", "jwt_max_age", 1, 43200, 60);
    rm_config->jwt_clock_skew = getDefine_Int_default("remoted", "jwt_clock_skew", 0, 43200, 30);
    rm_config->jwt_clock_skew_set = 1;
    rm_config->auth_max_body_size = getDefine_Int_default("remoted", "auth_max_body_size", 1048576, 67108864, 5242880);
    // The cap on a zstd body once decoded. Larger than the wire cap on purpose: the agent sizes its
    // batches BEFORE compressing them, and a VD-first session carries a whole package list.
    rm_config->auth_max_decoded_body_size =
        getDefine_Int_default("remoted", "auth_max_decoded_body_size", 1048576, 1073741824, 33554432);
    // Below the wire cap, a body legal on the wire would be refused once decoded.
    if (rm_config->auth_max_decoded_body_size < rm_config->auth_max_body_size) {
        mwarn("'remoted.auth_max_decoded_body_size' (%lld) is below 'remoted.auth_max_body_size' (%lld); "
              "using %lld.",
              rm_config->auth_max_decoded_body_size,
              rm_config->auth_max_body_size,
              rm_config->auth_max_body_size);
        rm_config->auth_max_decoded_body_size = rm_config->auth_max_body_size;
    }

    // The engine refuses a /stateless batch over its ingest cap from the declared length, and remoted
    // forwards the body exactly as decoded. A decoded cap above the engine's turns a batch the agent could
    // split (413) into a refused write here and a 503 it retries unchanged. The key is the engine's, which
    // refuses to start on a bad value: remoted only compares against it, so a value it cannot use skips the
    // check with a warning instead of stopping remoted, and is never replaced by the engine's default.
    int engine_max_body_read = 67108864; // The engine's default, used when its key is absent.
    if (getDefine_Int_nonfatal(
            "analysisd", "server_enriched_events_max_body_bytes", 33554432, 1073741824, &engine_max_body_read) < 0) {
        mwarn("'analysisd.server_enriched_events_max_body_bytes' is not an integer between 33554432 and 1073741824; "
              "remoted's body caps are not checked against the engine's ingest cap.");
    } else {
        const long long engine_max_body = engine_max_body_read;
        if (rm_config->auth_max_decoded_body_size > engine_max_body) {
            // Never below the wire cap: a body accepted on the wire must still be accepted once decoded.
            const long long capped =
                engine_max_body > rm_config->auth_max_body_size ? engine_max_body : rm_config->auth_max_body_size;
            mwarn("'remoted.auth_max_decoded_body_size' (%lld) is above "
                  "'analysisd.server_enriched_events_max_body_bytes' (%lld), the largest batch the engine accepts; "
                  "using %lld.",
                  rm_config->auth_max_decoded_body_size,
                  engine_max_body,
                  capped);
            rm_config->auth_max_decoded_body_size = capped;
        }
        // Not lowered: the wire cap applies to every authenticated route, not only to the batches the
        // engine receives.
        if (rm_config->auth_max_body_size > engine_max_body) {
            mwarn("'remoted.auth_max_body_size' (%lld) is above 'analysisd.server_enriched_events_max_body_bytes' "
                  "(%lld): the engine refuses an uncompressed batch larger than that. Lower the first or raise the "
                  "second.",
                  rm_config->auth_max_body_size,
                  engine_max_body);
        }
    }
}

/**
 * @brief Read authd's own <auth> config block (NOT logr's <remote> settings) into the
 *        enrollment fields of the C-ABI struct, plus the `remoted.enroll_*`/`remoted.authd_*`
 *        internal options for the bridge's operational knobs.
 *
 *        Deliberately sources the behavioral flags from authd's config rather than remoted's
 *        own, so POST /enroll and legacy port 1515 can never disagree on whether password
 *        auth is required or which agent versions are acceptable.
 */
STATIC void remoted_enrollment_config(remoted_module_config_t *rm_config) {
    authd_config_t authd_cfg;
    memset(&authd_cfg, 0, sizeof(authd_cfg));

    // authd's section of the effective document RemotedConfig() already loaded: same file as
    // remoted's own settings, so a `-c` override reaches the enrollment policy too.
    cJSON *auth_section = w_mconf_section("auth");

    if (auth_section != NULL && Read_Authd_JSON(auth_section, &authd_cfg) == 0) {
        // authd_cfg.flags.disabled behaves as a plain boolean in current authd builds: 0
        // (enabled) unless auth.disabled: true is explicit -- see the Agent
        // enrollment chapter of remoted_module/README.md for the verified analysis.
        rm_config->enrollment_enabled = !authd_cfg.flags.disabled && authd_cfg.flags.remote_enrollment;
        rm_config->enroll_use_password = authd_cfg.flags.use_password;
        rm_config->enroll_use_source_ip = authd_cfg.flags.use_source_ip;
        // NOT logr->allow_higher_versions: that is a separate, independently configured
        // `remote` setting used by /control. /enroll reads authd's own `agents` setting so
        // it agrees with legacy port 1515 on which agent versions are acceptable.
        rm_config->enroll_allow_higher_versions = authd_cfg.allow_higher_versions;
    } else {
        // authd's `auth` section could not be read at all -- fail closed rather than
        // silently enabling enrollment with unknown password/version requirements.
        rm_config->enrollment_enabled = false;
    }

    cJSON_Delete(auth_section);
    os_free(authd_cfg.ciphers);
    os_free(authd_cfg.agent_ca);
    os_free(authd_cfg.manager_cert);
    os_free(authd_cfg.manager_key);

    rm_config->enroll_password_refresh_interval =
        getDefine_Int_default("remoted", "enroll_password_refresh_interval", 1, 3600, 10);
    rm_config->authd_connect_timeout = getDefine_Int_default("remoted", "authd_connect_timeout", 1, 60, 2);
    // authd_response_timeout: <=0 here means "worker-aware default", resolved on the C++ side
    // (short on the master, long enough to outlast authd's own internal worker-to-master
    // cluster retry budget on a worker) -- not a fixed constant, since the right default
    // depends on rm_config->worker_node.
    rm_config->authd_response_timeout = getDefine_Int_default("remoted", "authd_response_timeout", 0, 120, 0);
    rm_config->authd_max_queue_size = getDefine_Int_default("remoted", "authd_max_queue_size", 1, 65536, 256);
    // Capped well under authd's own local-socket listen backlog (128, OS_BindUnixDomainWithPerms)
    // -- a pool larger than the backlog can hold gains nothing and just leaves surplus workers
    // unable to even connect.
    rm_config->authd_worker_threads = getDefine_Int_default("remoted", "authd_worker_threads", 1, 32, 8);
}

/**
 * @brief Build the config struct passed to remoted_module_start(), combining the
 *        `remoted.http_*` internal options (see remoted_module_https_config()) with
 *        the `remote.https` settings parsed into `logr`, plus the memory-management
 *        constants that are deliberately not internal options. Extracted out of
 *        HandleSecure() so it's unit-testable without starting the module.
 */
/**
 * @brief Warn when remote.https.max_body_size is not above remoted.auth_max_body_size.
 *
 * The transport cap must stay above the authenticated-body cap: a request over the latter gets a 413, on
 * which an agent splits its batch, while one over the former is cut off with no answer at all, which the
 * agent cannot tell from a network failure, so it resends the same batch forever. Not fatal: both values
 * are legal on their own. 0 is the module's default transport cap (10 MiB).
 */
STATIC void w_remoted_check_body_caps(const remoted_module_config_t *rm_config) {
    if (rm_config->http_max_body_size > 0 && (long long)rm_config->http_max_body_size <= rm_config->auth_max_body_size) {
        mwarn("'remote.https.max_body_size' (%ld bytes) is not above 'remoted.auth_max_body_size' (%lld bytes): "
              "an agent request between the two is closed with no answer instead of being refused with 413, and the "
              "agent keeps resending it. Set 'remote.https.max_body_size' above %lld bytes.",
              rm_config->http_max_body_size,
              rm_config->auth_max_body_size,
              rm_config->auth_max_body_size);
    }
}

STATIC void w_remoted_build_module_config(const remoted *logr, remoted_module_config_t *rm_config) {
    memset(rm_config, 0, sizeof(*rm_config));

    // rm_config->port is the HTTPS listening port -- unrelated to logr->port (remoted's
    // own classic TCP/UDP port, already bound by the time we get here). Populated
    // from remote.https when configured; otherwise left at 0 so the module falls
    // back to its own default.
    rm_config->port = logr->https.port;
    remoted_module_https_config(rm_config);
    remoted_enrollment_config(rm_config);
    rm_config->keystore_refresh_interval = keyupdate_interval;
    rm_config->worker_node = logr->worker_node;
    rm_config->verification_mode = logr->https.verification_mode;
    rm_config->http_max_body_size = logr->https.max_body_size;
    rm_config->dual_stack = logr->https.dual_stack;

    // Copied verbatim, sentinel included: RemotedConfig() starts them at
    // REMOTED_HTTPS_RATE_LIMIT_UNSET and Read_Remote_JSON() only overwrites what the document
    // carries, so "the operator set 0" and "nobody configured this" stay distinguishable all the
    // way into the module. The flag says the two carry real values at all, which is what keeps a
    // zeroed struct (or remoted_module_start(NULL)) meaning "module defaults" rather than
    // "unlimited". The bucket depth is not configurable: the module derives it from the rate.
    rm_config->rate_limit_set = 1;
    rm_config->enroll_rate_limit = logr->https.enroll_rate_limit;
    rm_config->cacerts_rate_limit = logr->https.cacerts_rate_limit;

    if (logr->https.bind_addr) {
        snprintf(rm_config->bind_address, sizeof(rm_config->bind_address), "%s", logr->https.bind_addr);
    }

    if (logr->https.global_prefix) {
        snprintf(rm_config->global_prefix, sizeof(rm_config->global_prefix), "%s", logr->https.global_prefix);
    }

    if (logr->https.certificate) {
        snprintf(rm_config->certificate_path, sizeof(rm_config->certificate_path), "%s", logr->https.certificate);
    }

    if (logr->https.key) {
        snprintf(rm_config->private_key_path, sizeof(rm_config->private_key_path), "%s", logr->https.key);
    }

    if (logr->https.ca) {
        snprintf(rm_config->ca_path, sizeof(rm_config->ca_path), "%s", logr->https.ca);
    }

    if (logr->https.ca_certificate) {
        snprintf(rm_config->ca_certificate_path, sizeof(rm_config->ca_certificate_path), "%s", logr->https.ca_certificate);
    }

    if (logr->https.ciphers) {
        snprintf(rm_config->ciphers, sizeof(rm_config->ciphers), "%s", logr->https.ciphers);
    }

    if (logr->https.groups) {
        snprintf(rm_config->groups, sizeof(rm_config->groups), "%s", logr->https.groups);
    }

    /* Built for '-t' and for the start alike, so both report it */
    w_remoted_check_body_caps(rm_config);
}

STATIC char* build_limits_json(const module_limits_t *limits) {
    if (!limits) {
        return NULL;
    }

    cJSON *limits_obj = cJSON_CreateObject();
    if (!limits_obj) {
        return NULL;
    }

    /* FIM limits */
    cJSON *fim = cJSON_CreateObject();
    if (fim) {
        cJSON_AddNumberToObject(fim, "file", limits->fim.file);
        cJSON_AddNumberToObject(fim, "registry_key", limits->fim.registry_key);
        cJSON_AddNumberToObject(fim, "registry_value", limits->fim.registry_value);
        cJSON_AddItemToObject(limits_obj, "fim", fim);
    }

    /* Container FIM cap (#37532 / O10). Its own object rather than another key
     * under "fim": container rows and host rows share the FIM sync index but
     * not a budget, so syscheckd fetches the two separately. */
    cJSON *fim_containers = cJSON_CreateObject();
    if (fim_containers) {
        cJSON_AddNumberToObject(fim_containers, "file", limits->fim_containers.file);
        cJSON_AddItemToObject(limits_obj, "fim_containers", fim_containers);
    }

    /* Syscollector limits */
    cJSON *syscollector = cJSON_CreateObject();
    if (syscollector) {
        cJSON_AddNumberToObject(syscollector, "hotfixes", limits->syscollector.hotfixes);
        cJSON_AddNumberToObject(syscollector, "packages", limits->syscollector.packages);
        cJSON_AddNumberToObject(syscollector, "processes", limits->syscollector.processes);
        cJSON_AddNumberToObject(syscollector, "ports", limits->syscollector.ports);
        cJSON_AddNumberToObject(syscollector, "network_iface", limits->syscollector.network_iface);
        cJSON_AddNumberToObject(syscollector, "network_protocol", limits->syscollector.network_protocol);
        cJSON_AddNumberToObject(syscollector, "network_address", limits->syscollector.network_address);
        cJSON_AddNumberToObject(syscollector, "hardware", limits->syscollector.hardware);
        cJSON_AddNumberToObject(syscollector, "os_info", limits->syscollector.os_info);
        cJSON_AddNumberToObject(syscollector, "users", limits->syscollector.users);
        cJSON_AddNumberToObject(syscollector, "groups", limits->syscollector.groups);
        cJSON_AddNumberToObject(syscollector, "services", limits->syscollector.services);
        cJSON_AddNumberToObject(syscollector, "browser_extensions", limits->syscollector.browser_extensions);
        cJSON_AddItemToObject(limits_obj, "syscollector", syscollector);
    }

    /* Syscollector container-inventory limits (#37532 / #37534). A separate
     * object rather than more keys in "syscollector": container rows and host
     * rows share a sync index but must not share a budget, and an agent that
     * does not understand this object simply ignores it. */
    cJSON *syscollector_containers = cJSON_CreateObject();
    if (syscollector_containers) {
        cJSON_AddNumberToObject(syscollector_containers, "processes", limits->syscollector_containers.processes);
        cJSON_AddNumberToObject(syscollector_containers, "ports", limits->syscollector_containers.ports);
        cJSON_AddNumberToObject(syscollector_containers, "packages", limits->syscollector_containers.packages);
        cJSON_AddNumberToObject(syscollector_containers, "users", limits->syscollector_containers.users);
        cJSON_AddNumberToObject(syscollector_containers, "groups", limits->syscollector_containers.groups);
        cJSON_AddNumberToObject(syscollector_containers, "os_info", limits->syscollector_containers.os_info);
        cJSON_AddNumberToObject(syscollector_containers, "network_iface", limits->syscollector_containers.network_iface);
        cJSON_AddNumberToObject(syscollector_containers, "network_protocol", limits->syscollector_containers.network_protocol);
        cJSON_AddNumberToObject(syscollector_containers, "network_address", limits->syscollector_containers.network_address);
        cJSON_AddNumberToObject(syscollector_containers, "hardware", limits->syscollector_containers.hardware);
        cJSON_AddItemToObject(limits_obj, "syscollector_containers", syscollector_containers);
    }

    /* SCA limits */
    cJSON *sca = cJSON_CreateObject();
    if (sca) {
        cJSON_AddNumberToObject(sca, "checks", limits->sca.checks);
        cJSON_AddItemToObject(limits_obj, "sca", sca);
    }

    char *json_str = cJSON_PrintUnformatted(limits_obj);
    cJSON_Delete(limits_obj);

    return json_str;
}

STATIC void remoted_module_control_config(remoted_module_config_t *rm_config) {
    snprintf(rm_config->manager_version, sizeof(rm_config->manager_version), "%s", __wazuh_version);
    rm_config->allow_higher_versions = logr.allow_higher_versions;

    rm_config->groups_refresh_interval_sec = getDefine_Int_default("remoted", "control_groups_refresh_interval", 1, 3600, 1);
    rm_config->wdb_request_connections = getDefine_Int_default("remoted", "control_wdb_request_connections", 1, 64, 4);
    rm_config->wdb_roundtrip_deadline_ms = getDefine_Int_default("remoted", "control_wdb_roundtrip_deadline", 100, 30000, 5000);
    rm_config->wdb_request_deadline_ms = getDefine_Int_default("remoted", "control_wdb_request_deadline", 100, 30000, 5000);
    rm_config->wdb_max_queue_size = getDefine_Int_default("remoted", "control_wdb_max_queue_size", 100, 1000000, 10000);
    rm_config->tm_concurrency = getDefine_Int_default("remoted", "control_tm_concurrency", 1, 64, 4);
    rm_config->tm_deadline_ms = getDefine_Int_default("remoted", "control_tm_deadline", 100, 30000, 2000);
    rm_config->tm_max_queue_size = getDefine_Int_default("remoted", "control_tm_max_queue_size", 100, 1000000, 10000);

    // Keepalive write throttle: the manager half of the agent/manager timing contract. It bounds
    // how often a notify reaches wazuh-db, so the wazuh-db write load it produces scales with the
    // fleet -- it has to be settable before any notify cadence is agreed with the agent, and it
    // must stay above whatever cadence the agent ships.
    rm_config->keepalive_throttle_sec = getDefine_Int_default("remoted", "control_keepalive_throttle", 1, 3600, 60);

    // The throttle suppresses the update-keepalive write for its whole window, and the disconnection
    // sweep marks any agent whose last_keepalive is older than <agents_disconnection_time>. The
    // staleness the threshold sees is the throttle PLUS the agent's notify interval, which remoted
    // does not know, so the guard fires from half: anything at or above it can cross once the
    // agent's cadence is added. The sweep itself runs every quarter of the threshold, bounded to
    // [60, 300] s and never longer than the threshold (task_manager's sweepPeriod()), so detection
    // lands within one such period after the threshold is crossed.
    if (rm_config->keepalive_throttle_sec >= logr.global.agents_disconnection_time / 2) {
        mwarn("'remoted.control_keepalive_throttle' (%d s) is at or above half of <agents_disconnection_time> "
              "(%ld s): once the throttle plus the agent's notify interval crosses the threshold, agents that "
              "are answering normally are marked disconnected. Keep it below half.",
              rm_config->keepalive_throttle_sec,
              logr.global.agents_disconnection_time);
    }

    // /scan/vd's relay to VD is answered at admission into its dispatch queue: a local-socket
    // round trip measured in milliseconds.
    rm_config->vd_scan_read_timeout_sec = getDefine_Int_default("remoted", "vd_scan_read_timeout", 1, 300, 5);
    rm_config->vd_scan_write_timeout_sec = getDefine_Int_default("remoted", "vd_scan_write_timeout", 1, 300, 5);

    extern module_limits_t manager_module_limits;
    extern bool manager_module_limits_enabled;

    if (manager_module_limits_enabled) {
        char *limits_json = build_limits_json(&manager_module_limits);
        if (limits_json) {
            snprintf(rm_config->limits_json, sizeof(rm_config->limits_json), "%s", limits_json);
            os_free(limits_json);
        } else {
            snprintf(rm_config->limits_json, sizeof(rm_config->limits_json), "{}");
        }
    } else {
        snprintf(rm_config->limits_json, sizeof(rm_config->limits_json), "{}");
    }
}

/**
 * @brief Refuse to start when a TLS file the HTTPS agent listener will open cannot be read: its
 *        certificate and private key always, the CA bundle that verifies agent client certificates
 *        when verification is enabled, and the CA certificate it publishes on GET /cacerts always
 *        (5.x agents bootstrap their trust in the manager from it at enrollment; without it the
 *        listener would run and answer 404). The manager does not generate these files: the
 *        operator provisions them. The configuration validator wazuh-manager-control runs first
 *        (wazuh-manager-conf validate) only checks that they exist, as root; this runs after remoted
 *        has dropped privileges and before the PID file is written, so `wazuh-manager-control status`
 *        never reports as running a remoted that is about to exit (w_remoted_preflight_tls_files(), called from
 *        HandleRemote() in remoted.c), with the installation directory as its working directory, so
 *        access(R_OK) answers the question the C++ module would otherwise die on: can the service
 *        user open them? Exactly one deterministic message is logged (the paths as configured:
 *        relative to the installation directory, or absolute) and the daemon exits;
 *        the module's own exception (RestinioHttpServer) stays as the last resort for files that
 *        exist but fail to load. certificate_path/private_key_path are always populated: the schema
 *        gives both options a non-empty default and w_remoted_build_module_config() copies them
 *        verbatim. The CA is probed only in the modes where the module loads it (UNSET and NONE both
 *        mean no verification, httpServerConfig.cpp), and an empty ca_path stands for the module's
 *        default, REMOTED_MODULE_DEFAULT_CA_PATH (remoted_module.h), so access("") is never asked;
 *        likewise, an empty ca_certificate_path stands for REMOTED_MODULE_DEFAULT_CA_CERTIFICATE_PATH.
 */
STATIC void w_remoted_check_tls_files(const remoted_module_config_t *rm_config) {
    const char *certificate = rm_config->certificate_path;
    const char *key = rm_config->private_key_path;
    const bool certificate_ok = access(certificate, R_OK) == 0;
    const bool key_ok = access(key, R_OK) == 0;

    if (!certificate_ok && !key_ok) {
        merror_exit(REMOTED_TLS_FILES_MISSING_BOTH, certificate, key);
    } else if (!certificate_ok) {
        merror_exit(REMOTED_TLS_FILES_MISSING_CERT, certificate);
    } else if (!key_ok) {
        merror_exit(REMOTED_TLS_FILES_MISSING_KEY, key);
    }

    if (rm_config->verification_mode != REMOTED_HTTPS_VERIFY_UNSET &&
        rm_config->verification_mode != REMOTED_HTTPS_VERIFY_NONE) {
        const char *ca = rm_config->ca_path[0] != '\0' ? rm_config->ca_path : REMOTED_MODULE_DEFAULT_CA_PATH;

        if (access(ca, R_OK) != 0) {
            merror_exit(REMOTED_TLS_FILES_MISSING_CA, ca);
        }
    }

    const char *ca_certificate = rm_config->ca_certificate_path[0] != '\0' ? rm_config->ca_certificate_path
                                                                           : REMOTED_MODULE_DEFAULT_CA_CERTIFICATE_PATH;

    if (access(ca_certificate, R_OK) != 0) {
        merror_exit(REMOTED_TLS_FILES_MISSING_CA_CERTIFICATE, ca_certificate);
    }
}

/* The module config the preflight built, reused by HandleSecure(): building it again would repeat the
 * builder's warnings (remoted_module_https_config()) at every start. Everything the builder reads (logr,
 * the internal options, keyupdate_interval) is already final when the preflight runs. */
static remoted_module_config_t preflight_module_config;
static bool preflight_module_config_built = false;

void w_remoted_preflight_tls_files(void) {
    w_remoted_build_module_config(&logr, &preflight_module_config);
    preflight_module_config_built = true;
    w_remoted_check_tls_files(&preflight_module_config);
}

void w_remoted_validate_module_config(void) {
    remoted_module_config_t rm_config;
    char tls_error[OS_SIZE_1024] = {0};

    w_remoted_build_module_config(&logr, &rm_config);
    remoted_module_control_config(&rm_config);

    /* The files themselves, loaded with the listener's own code: the validation that runs before
     * this only checks that they exist, so a private key given as remote.https.ca, or a text file
     * as the certificate, would otherwise pass and stop the next start. */
    if (remoted_module_validate_tls(&rm_config, tls_error, sizeof(tls_error)) != 0) {
        merror_exit(REMOTED_TLS_FILES_INVALID, tls_error);
    }
}

/* Handle secure connections */
void HandleSecure()
{
    const int protocol = logr.proto;
    int n_events = 0;

    struct sockaddr_storage peer_info;
    memset(&peer_info, 0, sizeof(struct sockaddr_storage));

    /* Global stats uptime */
    remoted_state.uptime = time(NULL);

    /* The threads started below log through rem_log_rejected_frame(), whose clock is current_ts:
     * it must hold a real time before the thread that refreshes it gets to run. */
    current_ts = remoted_state.uptime;

    /* Initialize manager */
    manager_init();

    /* Initialize the agent key table mutex */
    key_lock_init();

    /* Create shared file updating thread. Always on: the HTTPS /download endpoint reads
     * merged.mg/group files from disk regardless of the legacy flag. */
    w_create_thread(update_shared_files, NULL);

    // Initialize request module
    req_init();

    // Create com request thread
    w_create_thread(remcom_main, NULL);

    // Disconnect the agents that have been silent past <agents_disconnection_time>, as the disconnection
    // sweep would, so a manager that was down for longer does not report them active until the sweep's
    // next run. Only those: on a master, global.db holds every agent of the cluster, and one served by a
    // worker that stayed up keeps its keepalive current through the worker's agent-info sync. Resetting
    // every agent here, as this did, reported the whole fleet disconnected after a master restart -- and
    // indexed it so in the first metrics snapshot -- until each agent's next keepalive reached the master.
    // An agent this node served comes back with its next notify; one that does not is the sweep's, like
    // any other agent that goes silent. The local database only: each node runs this for itself, so no
    // synchronization is required.
    {
        int *disconnected = wdb_disconnect_agents((int)(time(NULL) - logr.global.agents_disconnection_time),
                                                  "synced", NULL);
        if (disconnected == NULL) {
            mwarn("Unable to disconnect the agents silent for longer than the disconnection time. Their status "
                  "may stay 'active' until the next disconnection sweep.");
        }
        os_free(disconnected);
    }

    // Launch the remoted C++ module in its own thread, seeded with a config struct.
    {
        // Built, and its TLS files probed, by w_remoted_preflight_tls_files(), which HandleRemote() calls
        // before CreatePID(). Should HandleSecure() ever be reached without it, run it here: the module
        // must never start without that check.
        if (!preflight_module_config_built) {
            w_remoted_preflight_tls_files();
        }
        remoted_module_config_t rm_config = preflight_module_config;
        remoted_module_control_config(&rm_config);

        char *rm_cluster_name = get_cluster_name();
        if (rm_cluster_name) {
            snprintf(rm_config.cluster_name, sizeof(rm_config.cluster_name), "%s", rm_cluster_name);
            os_free(rm_cluster_name);
        }

        remoted_module_start(mtLoggingFunctionsWrapper, &rm_config);
        atexit(remoted_module_stop);
    }

    log_secure_startup_message();

    start_legacy_subsystems();

    /* Set up peer size */
    logr.peer_size = sizeof(peer_info);

    /* Events watcher is started (is used to monitor sockets events) */
    if (notify = wnotify_init(MAX_EVENTS), !notify) {
        merror_exit("wnotify_init(): %s (%d)", strerror(errno), errno);
    }

    /* protocol is 0 when remote.legacy is disabled -- Read_Remote_JSON() resets proto
     * to 0 in that case even if protocol was explicitly set, so neither branch below
     * adds a socket and the event loop just idles -- no separate legacy_enabled check
     * needed here. */

    /* If TCP is set on the config, then the corresponding sockets is added to the watching list  */
    if (protocol & REMOTED_NET_PROTOCOL_TCP) {
        if (wnotify_add(notify, logr.tcp_sock, WO_READ) < 0) {
            merror_exit("wnotify_add(%d): %s (%d)", logr.tcp_sock, strerror(errno), errno);
        }
    }

    /* If UDP is set on the config, then the corresponding sockets is added to the watching list  */
    if (protocol & REMOTED_NET_PROTOCOL_UDP) {
        if (wnotify_add(notify, logr.udp_sock, WO_READ) < 0) {
            merror_exit("wnotify_add(%d): %s (%d)", logr.udp_sock, strerror(errno), errno);
        }
    }

    while (1) {

        /* It waits for a socket event */
        n_events = wnotify_wait(notify, (protocol & REMOTED_NET_PROTOCOL_TCP) ? SECURE_EVENT_WAIT_MILLIS : EPOLL_MILLIS);

        if (n_events < 0) {
            if (errno != EINTR) {
                merror("Waiting for connection: %s (%d)", strerror(errno), errno);
                sleep(1);
            }

            // No event is pending, so the sweep can run here too
            if (protocol & REMOTED_NET_PROTOCOL_TCP) {
                reap_unauthenticated_connections(time(NULL));
            }

            continue;
        }

        for (int i = 0u; i < n_events; i++) {
            // Returns the fd of the socket that recived a message
            wevent_t event;
            int fd = wnotify_get(notify, i, &event);

            // In case of failure or unexpected file descriptor
            if (fd <= 0) {
                merror("Unexpected file descriptor: %d, %s (%d)", fd, strerror(errno), errno);
                continue;
            }
            // If a new TCP connection was received and TCP is enabled
            else if ((fd == logr.tcp_sock) && (protocol & REMOTED_NET_PROTOCOL_TCP)) {
                handle_new_tcp_connection(notify, &peer_info);
            }
            // If a new UDP connection was received and UDP is enabled
            else if ((fd == logr.udp_sock) && (protocol & REMOTED_NET_PROTOCOL_UDP)) {
                handle_incoming_data_from_udp_socket(&peer_info);
            }
            // If a message was received through a TCP client and tcp is enabled
            else if ((protocol & REMOTED_NET_PROTOCOL_TCP) && (event & WE_READ)) {
                handle_incoming_data_from_tcp_socket(fd);
            }
            // If a TCP client socket is ready for sending and tcp is enabled
            else if ((protocol & REMOTED_NET_PROTOCOL_TCP) && (event & WE_WRITE)) {
                handle_outgoing_data_to_tcp_socket(fd);
            }
        }

        // The sweep closes descriptors, so it runs once every event of this wait has been handled:
        // an event still pending for a descriptor it closed would be handled on a number that no
        // longer names that connection.
        if (protocol & REMOTED_NET_PROTOCOL_TCP) {
            reap_unauthenticated_connections(time(NULL));
        }
    }

    manager_free();
}

static void start_legacy_subsystems(void) {
    if (!logr.legacy_enabled) {
        return;
    }

    agent_metadata_init();
    legacy_task_delivery_init();

    control_msg_queue = indexed_queue_init(ctrl_msg_queue_size);
    indexed_queue_set_dispose(control_msg_queue, (void (*)(void *))w_free_ctrl_msg_data);
    indexed_queue_set_get_key(control_msg_queue, w_ctrl_msg_get_key);

    events_queue = batch_queue_init(batch_events_capacity);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);
    batch_queue_set_get_item_bytes(events_queue, evt_item_get_bytes);
    batch_queue_set_agent_max(events_queue, batch_events_per_agent_capacity);
    batch_queue_set_bytes_limit(events_queue, batch_events_max_bytes);
    batch_queue_set_agent_bytes_limit(events_queue, batch_events_per_agent_max_bytes);

    uhttp_global_init();

    // Initialize message queue
    rem_msginit(logr.queue_size);
    rem_set_input_queue_max_bytes(queue_max_bytes);

    /* Create current timestamp getter thread (only used by the legacy
     * connection-overtake logic) */
    w_create_thread(current_timestamp, NULL);

    // Create legacy (< v5.0.0) remote_upgrade task delivery poller thread
    w_create_thread(legacy_upgrade_task_delivery, NULL);

    /* Create wait_for_msgs threads: legacy push-only merged.mg delivery. 5.x agents
     * pull it themselves via POST /download. */
    mdebug2("Creating %d sender threads.", sender_pool);

    for (int i = 0; i < sender_pool; i++) {
        w_create_thread(wait_for_msgs, NULL);
    }

    // Create upsert control message thread: control_msg_queue is only ever fed by
    // legacy text keepalive parsing.
    w_create_thread(save_control_thread, (void *) control_msg_queue);

    // Create dispatch events thread: events_queue is only fed by the legacy socket
    // path; 5.x events go straight to downstream via POST /stateless.
    w_create_thread(dispach_events_thread, (void *) events_queue);

    /* Create agent metadata cache cleanup thread (after events_queue is initialized).
     * Its cache's only writer is the legacy keepalive parser. */
    w_create_thread(agent_meta_cleanup_thread, events_queue);

    // Initialize FD list and counter.
    global_counter = 0;
    rem_initList(FD_LIST_INIT_VALUE);

    // Create message handler thread pool: processes messages read off the legacy socket.
    // worker_args is only allocated when it will actually be handed to a thread -- worker_pool
    // is clamped to >= 1 by config, but nothing here should rely on that to avoid a leak.
    if (worker_pool > 0) {
        rem_handler_args_t *worker_args;
        os_malloc(sizeof(*worker_args), worker_args);
        worker_args->control_msg_queue = control_msg_queue;
        worker_args->events_queue      = events_queue;

        for (int i = 0; i < worker_pool; i++) {
            w_create_thread(rem_handler_main, worker_args);
        }
    }

    mdebug1(ENC_READ);

    key_lock_write();
    OS_ReadKeys(&keys, W_ENCRYPTION_KEY, 0);
    key_unlock();

    OS_StartCounter(&keys);

    w_create_thread(rem_keyupdate_main, NULL);

    // fp closer thread: manages fds for legacy TCP connections only. 'keys' is already
    // loaded by the time this runs.
    w_create_thread(close_fp_main, &keys);
}

static void log_secure_startup_message(void) {
    if (!logr.legacy_enabled) {
        minfo(STARTUP_MSG " Legacy listener disabled (remote.legacy.enabled is false).",
            (int)getpid());
        return;
    }

    char *_protocol = NULL;
    if (logr.proto & REMOTED_NET_PROTOCOL_TCP) {
        wm_strcat(&_protocol, REMOTED_NET_PROTOCOL_TCP_STR, 0);
    }
    if (logr.proto & REMOTED_NET_PROTOCOL_UDP) {
        wm_strcat(&_protocol, REMOTED_NET_PROTOCOL_UDP_STR, _protocol ? ',' : 0);
    }
    minfo(STARTUP_MSG " Listening on port %d/%s (secure).",
        (int)getpid(),
        logr.port,
        _protocol ? _protocol : "unknown");
    os_free(_protocol);
}

STATIC void handle_new_tcp_connection(wnotify_t * notify, struct sockaddr_storage * peer_info)
{
    int sock_client = accept(logr.tcp_sock, (struct sockaddr *) peer_info, &logr.peer_size);

    if (sock_client >= 0) {
        // The listener accepts again: summarize the failed attempts of the pause, if any.
        if (pause_failures > 0) {
            report_listener_recovery(time(NULL));
        }

        // A descriptor inside the reserve is kept for the HTTPS listener and the files remoted needs.
        if (sock_client >= tcp_descriptor_ceiling) {
            close(sock_client);
            ceiling_refused++;
            report_ceiling_refusals(time(NULL));
            return;
        }

        // Connections that have not authenticated yet are capped, so peers without a key cannot
        // take the descriptors the registered agents need. Refused before nb_open(): nothing to undo.
        if (nb_unauthenticated_count(&netbuffer_recv) >= (size_t)unauthenticated_max) {
            close(sock_client);
            unauthenticated_refused++;
            report_refused_connections(time(NULL));
            return;
        }

        nb_open(&netbuffer_recv, sock_client, peer_info);
        nb_open(&netbuffer_send, sock_client, peer_info);

        rem_inc_tcp();

        mdebug1("New TCP connection [%d]", sock_client);

        if (wnotify_add(notify, sock_client, WO_READ) < 0) {
            merror("wnotify_add(%d, %d): %s (%d)", notify->fd, sock_client, strerror(errno), errno);
            _close_sock(&keys, sock_client);
        }
    } else {
        switch (errno) {
        case ECONNABORTED:
            mdebug1(ACCEPT_ERROR, strerror(errno), errno);
            break;
        case EMFILE:
        case ENFILE: {
            // Out of descriptors: the pending connection stays queued and the listener would be
            // reported ready again at once, so it leaves the event set until the next sweep.
            const int accept_errno = errno;
            const time_t now = time(NULL);

            if (pause_failures == 0) {
                pause_started = now;
            }

            pause_last_failure = now;
            accept_failures++;
            pause_failures++;
            accept_failure_errno = accept_errno;
            report_accept_failures(now);

            if (wnotify_delete(notify, logr.tcp_sock, WO_READ) == 0) {
                tcp_listener_paused = true;
            }
            break;
        }
        default:
            merror(ACCEPT_ERROR, strerror(errno), errno);
        }
    }
}

void rem_check_unauthenticated_cap(void)
{
    if ((rlim_t)unauthenticated_max > nofile_effective / 2) {
        mwarn("remoted.unauthenticated_max (%d) is above half the file descriptor limit (%lu): connections "
              "that never authenticate could take the descriptors registered agents need.",
              unauthenticated_max,
              (unsigned long)nofile_effective);
    }
}

/* Warn about the connections refused at remoted.unauthenticated_max, at most once a minute. Called on
 * every refusal and by the once-per-second sweep, so refusals that stop after a warning are still
 * reported once the minute is up. Event-loop thread only. */
STATIC void report_refused_connections(time_t now)
{
    if (unauthenticated_refused == 0 || now - unauthenticated_refused_warned < 60) {
        return;
    }

    mwarn("Refused %zu legacy TCP connection(s): %d connections are already waiting to "
          "authenticate (remoted.unauthenticated_max).",
          unauthenticated_refused,
          unauthenticated_max);
    unauthenticated_refused = 0;
    unauthenticated_refused_warned = now;
}

void rem_set_descriptor_reserve(long effective_limit)
{
    if (effective_limit < 0) {
        tcp_descriptor_ceiling = INT_MAX;
        mwarn("The file descriptor limit could not be determined: no descriptor reserve is kept.");
        return;
    }

    long reserve = 2L * getDefine_Int_default("remoted", "max_parallel_connections", 1, 65536, 256) + 256;

    if (reserve > effective_limit / 2) {
        reserve = effective_limit / 2;
    }

    long ceiling = effective_limit - reserve;

    if (ceiling > INT_MAX - 1) {
        ceiling = INT_MAX - 1;
    }

    descriptor_limit = effective_limit;
    descriptor_reserve = reserve;
    tcp_descriptor_ceiling = (int)ceiling;

    OS_SetCounterFdCeiling(tcp_descriptor_ceiling);

    minfo("File descriptor limit: %ld. Reserve: %ld. Legacy TCP connections and message counter files are "
          "not kept open from descriptor %d on.",
          descriptor_limit,
          descriptor_reserve,
          tcp_descriptor_ceiling);
}

/* Warn about the connections closed at the descriptor ceiling, at most once a minute (a clock stepped
 * backwards reports at once). Event-loop thread only. */
STATIC void report_ceiling_refusals(time_t now)
{
    if (ceiling_refused == 0 || (now >= ceiling_refused_warned && now - ceiling_refused_warned < 60)) {
        return;
    }

    mwarn("Closed %zu legacy TCP connection(s) at accept: the descriptor reserve was reached (limit %ld, "
          "reserve %ld).",
          ceiling_refused,
          descriptor_limit,
          descriptor_reserve);
    ceiling_refused = 0;
    ceiling_refused_warned = now;
}

/* Report the listener's failed accept() calls, at most once a minute (a clock stepped backwards
 * reports at once). Event-loop thread only. */
STATIC void report_accept_failures(time_t now)
{
    if (accept_failures == 0 || (now >= accept_failures_warned && now - accept_failures_warned < 60)) {
        return;
    }

    merror("Legacy TCP listener: %zu failed attempt(s) to accept connections since the last report; last "
           "error: %s (%d). The listener is retried once a second.",
           accept_failures,
           strerror(accept_failure_errno),
           accept_failure_errno);
    accept_failures = 0;
    accept_failures_warned = now;
}

/* Summarize a pause of the listener once it accepts again, at most once a minute; within the minute
 * the failures keep adding up to the next summary. Event-loop thread only. */
STATIC void report_listener_recovery(time_t now)
{
    if (now >= recovery_warned && now - recovery_warned < 60) {
        return;
    }

    long duration = (long)(pause_last_failure - pause_started);

    if (duration < 0) {
        duration = 0;
    }

    mwarn("Legacy TCP listener: accepting connections again; %zu attempt(s) failed over %ld s; last error: "
          "%s (%d).",
          pause_failures,
          duration,
          strerror(accept_failure_errno),
          accept_failure_errno);
    pause_failures = 0;
    accept_failures = 0;
    accept_failures_warned = now;
    recovery_warned = now;
}

/* Close the legacy TCP connections that have not sent a message decrypting with a registered key
 * within remoted.unauthenticated_timeout. Runs on the event-loop thread, at most once per second. */
STATIC void reap_unauthenticated_connections(time_t now)
{
    static time_t last_sweep = 0;
    size_t count = 0;

    if (now == last_sweep) {
        return;
    }

    last_sweep = now;

    report_refused_connections(now);
    report_ceiling_refusals(now);
    report_accept_failures(now);

    // A paused listener goes back into the event set; a failure keeps it paused until the next sweep.
    if (tcp_listener_paused) {
        if (wnotify_add(notify, logr.tcp_sock, WO_READ) == 0) {
            tcp_listener_paused = false;
        } else {
            const int add_errno = errno;

            if (add_errno == EEXIST) {
                tcp_listener_paused = false;
            } else {
                if (pause_failures == 0) {
                    pause_started = now;
                }

                accept_failures++;
                pause_failures++;
                pause_last_failure = now;
                accept_failure_errno = add_errno;
            }
        }
    }

    // Collected under the netbuffer mutex and closed after it is released: _close_sock() takes the
    // key lock, which is ordered before that mutex (send_msg() holds it around nb_queue()).
    int * socks = nb_collect_unauthenticated(&netbuffer_recv, now - unauthenticated_timeout, &count);

    for (size_t i = 0; i < count; i++) {
        mdebug1("TCP peer [%d] sent no authenticated message within %d seconds. Closing.",
                socks[i],
                unauthenticated_timeout);
        _close_sock(&keys, socks[i]);
    }

    os_free(socks);
}

STATIC void handle_incoming_data_from_udp_socket(struct sockaddr_storage * peer_info)
{
    char buffer[OS_MAXSTR + 1];
    memset(buffer, '\0', OS_MAXSTR + 1);

    int recv_b = recvfrom(logr.udp_sock, buffer, OS_MAXSTR, 0, (struct sockaddr *) peer_info, &logr.peer_size);

    if (recv_b > 0) {
        /* A datagram has no connection to authenticate: UDP is outside the unauthenticated share. */
        rem_msgpush(buffer, recv_b, peer_info, USING_UDP_NO_CLIENT_SOCKET, true);
        rem_add_recv((unsigned long) recv_b);
    }
}

STATIC void handle_incoming_data_from_tcp_socket(int sock_client)
{
    int recv_b = nb_recv(&netbuffer_recv, sock_client);

    switch (recv_b) {
    case -3:
        // The connection this event was for is already closed: nothing to read and nothing to close.
        mdebug2("TCP peer [%d] was closed before its pending event was handled.", sock_client);
        return;

    case -2: {
        /* The length prefix comes before any authentication: a throttled line naming the peer. */
        char srcip[IPSIZE + 1] = {0};

        rem_peer_address(&netbuffer_recv.buffers[sock_client].peer_info, srcip, sizeof(srcip));
        rem_log_rejected_frame(REM_REJECT_SIZE, "Too big message size from '%s', socket %d.", srcip, sock_client);
        _close_sock(&keys, sock_client);
        return;
    }

    case -1:
        switch (errno) {
        case ECONNRESET:
        case ENOTCONN:
        case EAGAIN:
#if EAGAIN != EWOULDBLOCK
        case EWOULDBLOCK:
#endif
        case ETIMEDOUT:
            mdebug1("TCP peer [%d]: %s (%d)", sock_client, strerror(errno), errno);
            break;
        default:
            merror("TCP peer [%d]: %s (%d)", sock_client, strerror(errno), errno);
        }
        WFALLTHROUGH;
    case 0:
        mdebug1("handle incoming close socket [%d].", sock_client);
        _close_sock(&keys, sock_client);
        return;

    default:
        rem_add_recv((unsigned long) recv_b);
    }
}

STATIC void handle_outgoing_data_to_tcp_socket(int sock_client)
{
    int sent_b = nb_send(&netbuffer_send, sock_client);

    switch (sent_b) {
    case -1:
        mdebug1("TCP peer [%d]: %s (%d)", sock_client, strerror(errno), errno);

        switch (errno) {
        case EAGAIN:
#if EAGAIN != EWOULDBLOCK
        case EWOULDBLOCK:
#endif
            break;
        case EPIPE:
        case EBADF:
        case ECONNRESET:
        default:
            mdebug1("handle outgoing close socket [%d].", sock_client);
            _close_sock(&keys, sock_client);
        }
        return;

    default:
        rem_add_send((unsigned long) sent_b);
    }
}

// Message handler thread
void * rem_handler_main(void * args) {
    message_t * message;
    rem_handler_args_t *queues = (rem_handler_args_t*)args;
    w_indexed_queue_t *control_msg_queue = queues->control_msg_queue;
    w_rr_queue_t      *events_queue      = queues->events_queue;

    mdebug1("Message handler thread started.");

    while (1) {
        message = rem_msgpop();
        handled_message = message;
        HandleSecureMessage(message, control_msg_queue, events_queue);
        handled_message = NULL;
        rem_msgfree(message);
    }

    return NULL;
}

// Key reloader thread
void * rem_keyupdate_main(__attribute__((unused)) void * args) {
    mdebug1("Key reloader thread started.");

    while (1) {
        mdebug2("Checking for keys file changes.");
        if (check_keyupdate() == 1) {
            rem_inc_keys_reload();
        }
        sleep(keyupdate_interval);
    }
}

// Closer rids thread
STATIC void * close_fp_main(void * args) {
    keystore * keys = (keystore *)args;
    int seconds;
    int flag;

    mdebug1("Rids closer thread started.");
    seconds = logr.rids_closing_time;

    while (1) {
        sleep(seconds);
        key_lock_write();
        flag = 1;
        while (flag) {
            w_linked_queue_node_t * first_node = keys->opened_fp_queue->first;
            mdebug2("Opened rids queue size: %d", keys->opened_fp_queue->elements);
            if (first_node) {
                int now = time(0);
                keyentry * first_node_key = (keyentry *)first_node->data;
                mdebug2("Checking rids_node of agent %s.", first_node_key->id);
                if ((now - seconds) > first_node_key->updating_time) {
                    first_node_key = (keyentry *)linked_queue_pop_ex(keys->opened_fp_queue);
                    w_mutex_lock(&first_node_key->mutex);
                    mdebug2("Pop rids_node of agent %s.", first_node_key->id);
                    if (first_node_key->fp != NULL) {
                        mdebug2("Closing rids for agent %s.", first_node_key->id);
                        fclose(first_node_key->fp);
                        first_node_key->fp = NULL;
                    }
                    first_node_key->updating_time = 0;
                    first_node_key->rids_node = NULL;
                    w_mutex_unlock(&first_node_key->mutex);
                } else {
                    flag = 0;
                }
            } else {
                flag = 0;
            }
        }
        key_unlock();
    #ifdef WAZUH_UNIT_TESTING
        break;
    #endif
    }
    return NULL;
}

/**
 * @brief Decide what a frame arriving on a connection other than the agent's current one does to that session.
 *
 * Call it only once the frame has decrypted with the agent's key, holding the key lock for reading and not
 * the entry mutex (taken and released here). A frame that never authenticated proves nothing about who sent
 * it, so it must never get this far: it would let anyone who knows an agent ID close that agent's session.
 *
 * - The frame is stale (its counters are not ahead of the agent's stored ones, see KS_STALE): it is
 *   refused without touching the session, whatever the overtake window. A captured frame replayed on a new
 *   connection proves only that someone once saw it, so it must never displace the agent.
 * - The current session is itself unproven (session_stale: a stale frame opened it while the agent had
 *   none, and no frame ahead of the counters has arrived on it): a frame ahead of the counters takes over
 *   at once, whatever the overtake window. Such a session is either a replay or an agent whose counter was
 *   reset, and it must not keep out the holder of the newer counters.
 * - The current connection has been quiet longer than connection_overtake_time: the new one takes over.
 *   The old socket is returned in sock_idle for the caller to close once it releases the key lock.
 * - Otherwise the frame is refused. The warning is held back until the conflict outlives the overtake
 *   window: an agent that reconnects before its old session is closed self-heals, a shared key does not.
 *
 * @param agentid Index of the agent in the keystore.
 * @param message Frame being handled.
 * @param srcip Source address of the frame.
 * @param stale Whether ReadSecMSG() reported the frame as stale (KS_STALE).
 * @param sock_idle Output: the agent's previous socket when it is taken over, unchanged otherwise.
 * @return true to go on handling the frame, false to refuse it.
 */
static bool rem_resolve_session_conflict(int agentid, const message_t *message, const char *srcip, bool stale, int *sock_idle) {
    keyentry *entry = keys.keyentries[agentid];
    bool accept = true;

    w_mutex_lock(&entry->mutex);

    if ((entry->sock >= 0) && (entry->sock != message->sock)) {
        if (stale) {
            rem_log_rejected_frame(REM_REJECT_STALE,
                                   "Frame for agent ID '%s' from '%s' is not newer than the last one accepted from "
                                   "that agent: it cannot take over the agent's current connection.",
                                   entry->id, srcip);
            accept = false;
        } else if (entry->session_stale ||
                   ((logr.connection_overtake_time > 0) && (current_ts - entry->rcvd) > logr.connection_overtake_time)) {
            *sock_idle = entry->sock;

            mdebug2("%s socket [%d] from agent ID '%s' will be closed.", entry->session_stale ? "Unproven" : "Idle",
                    *sock_idle, entry->id);

            entry->rcvd = current_ts;
            entry->conflict_ts = 0;
            entry->session_stale = false;
        } else {
            if (entry->conflict_ts == 0) {
                entry->conflict_ts = current_ts;
            }

            if ((logr.connection_overtake_time <= 0) || (current_ts - entry->conflict_ts) > logr.connection_overtake_time) {
                rem_log_rejected_frame(REM_REJECT_KEY_IN_USE, "Agent key already in use: agent ID '%s' (source IP: %s)",
                                       entry->id, srcip);
            } else {
                mdebug2("Agent ID '%s' reconnected from '%s' before its previous session was closed.", entry->id, srcip);
            }

            accept = false;
        }
    } else if (!stale) {
        /* A frame ahead of the counters on the agent's own connection proves the session. */
        entry->session_stale = false;
    }

    w_mutex_unlock(&entry->mutex);

    return accept;
}

/**
 * @brief Make the connection of an authenticated TCP frame the agent's session.
 *
 * Called with the key lock held for reading, once rem_resolve_session_conflict() accepted the frame.
 * A frame queued by a previous connection on the same descriptor number (its counter is not past the
 * fence the close left) binds nothing, unless it has just taken the agent's session over.
 *
 * @param agentid Index of the agent in the keystore.
 * @param message Frame being handled.
 * @param stale Whether ReadSecMSG() reported the frame as stale (KS_STALE).
 * @param taken_over Whether the frame took over the agent's previous connection.
 * @param control Whether it is a control frame: those refresh the binding even when it has not changed.
 */
static void rem_bind_session(int agentid, const message_t *message, bool stale, bool taken_over, bool control) {
    keyentry *entry = keys.keyentries[agentid];
    bool bound = false;

    w_mutex_lock(&entry->mutex);

    // Every later event frame of a bound session ends here, without a look at the fence
    if ((control || entry->sock != message->sock) &&
        (taken_over || message->counter > rem_getCounter(message->sock))) {
        /* A stale frame may open a session while the agent has none (an agent whose counter was
         * reset must still connect), but a replay looks the same: the session stays unproven, and
         * the first frame ahead of the counters from another connection takes it over at once. */
        if (stale && entry->sock != message->sock) {
            entry->session_stale = true;
        }

        entry->sock = message->sock;
        entry->net_protocol = REMOTED_NET_PROTOCOL_TCP;
        bound = true;
    }

    w_mutex_unlock(&entry->mutex);

    // After the entry's mutex: the socket map's one is taken before it. A shutdown frame is bound like
    // any other, so that the close that follows it finds the socket and clears the entry.
    if (bound) {
        switch (OS_AddSocket(&keys, agentid, message->sock)) {
        case OS_ADDSOCKET_ERROR:
            merror("Couldn't add TCP socket to keystore.");
            break;
        case OS_ADDSOCKET_KEY_UPDATED:
            mdebug2("TCP socket %d already in keystore. Updating...", message->sock);
            break;
        case OS_ADDSOCKET_KEY_ADDED:
            mdebug2("TCP socket %d added to keystore.", message->sock);
            break;
        default:
            ;
        }
    }
}

// The agent's connection is still the one behind this number: shut it down, the listener thread closes it
static void shutdown_agent_sock(int sock) {
    if (nb_shutdown_socket(&netbuffer_recv, sock)) {
        mdebug1("TCP peer [%d] is being disconnected.", sock);
    }
}

STATIC void close_agent_sock(const char * agent_id, int sock) {
    key_lock_read();
    const int owned = OS_DeleteSocketOwnedBy(&keys, sock, agent_id, shutdown_agent_sock);
    key_unlock();

    if (owned < 0) {
        mdebug2("TCP peer [%d] is no longer the connection of agent ID '%s'. Leaving it.", sock, agent_id);
    }
}

STATIC void HandleSecureMessage(const message_t *message, w_indexed_queue_t * control_msg_queue, w_rr_queue_t * batch_queue) {
    int agentid;
    const int protocol = (message->sock == USING_UDP_NO_CLIENT_SOCKET) ? REMOTED_NET_PROTOCOL_UDP : REMOTED_NET_PROTOCOL_TCP;
    char cleartext_msg[OS_MAXSTR + 1];
    char srcmsg[OS_FLSIZE + 1];
    char srcip[IPSIZE + 1] = {0};
    char *agentid_str = NULL;
    char buffer[OS_MAXSTR + 1] = "";
    char *tmp_msg;
    size_t msg_length;
    int r;
    int recv_b = message->size;
    int sock_idle = -1;

    /* Set the source IP */
    switch (message->addr.ss_family) {
    case AF_INET:
        get_ipv4_string(((struct sockaddr_in *)&message->addr)->sin_addr, srcip, IPSIZE);
        break;
    case AF_INET6:
        get_ipv6_string(((struct sockaddr_in6 *)&message->addr)->sin6_addr, srcip, IPSIZE);
        break;
    default:
        if (message->addr.ss_family < sizeof(str_family_address)/sizeof(str_family_address[0])) {
            merror("IP address family '%d':'%s' not supported.", message->addr.ss_family, str_family_address[message->addr.ss_family]);
        }
        else {
            merror("IP address family '%d' not found.", message->addr.ss_family);
        }

        rem_inc_recv_unknown();
        return;
    }

    /* Initialize some variables */
    memset(cleartext_msg, '\0', OS_MAXSTR + 1);
    memset(srcmsg, '\0', OS_FLSIZE + 1);
    tmp_msg = NULL;
    memcpy(buffer, message->buffer, recv_b);

    /* Get a valid agent id */
    if (buffer[0] == '!') {
        tmp_msg = buffer;
        tmp_msg++;

        /* We need to make sure that we have a valid id
         * and that we reduce the recv buffer size
         */
        while (isdigit((int)*tmp_msg)) {
            tmp_msg++;
            recv_b--;
        }

        if (*tmp_msg != '!') {
            rem_log_rejected_frame(REM_REJECT_FORMAT, "Incorrectly formatted message from '%s'.", srcip);

            if (message->sock >= 0) {
                _close_sock(&keys, message->sock);
            }

            rem_inc_recv_unknown();
            return;
        }

        *tmp_msg = '\0';
        tmp_msg++;
        recv_b -= 2;

        key_lock_read();
        agentid = OS_IsAllowedDynamicID(&keys, buffer + 1, srcip);

        if (agentid == -1) {
            key_unlock();

            /* The ID is only what the frame claims: no agent is named until a frame decrypts. */
            rem_log_rejected_frame(REM_REJECT_ID,
                                   "Message from '%s' claims agent ID '%.16s', which is not registered for that "
                                   "source address.",
                                   srcip,
                                   buffer + 1);

            /* Like every other rejection before the frame decrypts: nothing a peer sends after an
             * unknown ID can authenticate, so do not hold its connection until the unauthenticated timeout. */
            if (message->sock >= 0) {
                _close_sock(&keys, message->sock);
            }

            rem_inc_recv_unknown();
            return;
        }
    } else if (strncmp(buffer, "#ping", 5) == 0) {
            const char *msg = "#pong";
            ssize_t msg_size = strlen(msg);

            // Any peer can ping, before authenticating: the reply must never block this worker, and
            // its failures are logged at debug level only, since the peer controls how many occur.
            if (protocol == REMOTED_NET_PROTOCOL_UDP) {
                if (sendto(logr.udp_sock, msg, msg_size, MSG_DONTWAIT, (struct sockaddr *)&message->addr, logr.peer_size) != msg_size) {
                    mdebug1("Ping reply to '%s' could not be sent: %s (%d)", srcip, strerror(errno), errno);
                }
            } else {
                switch (nb_queue_nowait(&netbuffer_send, message->sock, msg, (size_t)msg_size)) {
                case 0:
                    break;
                case -1:
                    // The send buffer only fills when the peer does not read its replies.
                    mdebug1("TCP peer [%d] from '%s' is not reading its ping replies. Closing.", message->sock, srcip);
                    _close_sock(&keys, message->sock);
                    break;
                default:
                    // The connection was already closed.
                    break;
                }
            }

            rem_inc_recv_ping();
            return;

    } else {
        key_lock_read();

        agentid = OS_IsAllowedIP(&keys, srcip);

        if (agentid < 0) {
            key_unlock();

            rem_log_rejected_frame(REM_REJECT_SOURCE, DENYIP_WARN " Source agent ID is unknown.", srcip);

            if (message->sock >= 0) {
                _close_sock(&keys, message->sock);
            }

            rem_inc_recv_unknown();
            return;
        }

        tmp_msg = buffer;
    }

    /* Until the frame decrypts, the agent it names is only a claim: nothing below may touch that agent's
     * session (its current socket, rcvd or conflict_ts) before ReadSecMSG succeeds. */
    if (recv_b <= 0) {
        rem_log_rejected_frame(REM_REJECT_EMPTY, "Received message is empty from '%s'", srcip);
        key_unlock();
        if (message->sock >= 0) {
            _close_sock(&keys, message->sock);
        }

        rem_inc_recv_unknown();
        return;
    }

    /* Decrypt the message */
    if (r = ReadSecMSG(&keys, tmp_msg, cleartext_msg, agentid, recv_b - 1, &msg_length, srcip, &tmp_msg),
        r != KS_VALID && r != KS_STALE) {
        /* If duplicated, a warning was already generated */
        key_unlock();

        if (message->sock >= 0) {
            rem_log_rejected_frame(REM_REJECT_DECRYPT, "Decrypt the message fail from '%s', socket %d", srcip, message->sock);
            _close_sock(&keys, message->sock);
        } else {
            rem_log_rejected_frame(REM_REJECT_DECRYPT, "Decrypt the message fail from '%s'", srcip);
        }

        rem_inc_recv_unknown();
        return;
    }

    /* Authenticated: only now may this connection take over the agent's session, or be refused as a conflict. */
    if (!rem_resolve_session_conflict(agentid, message, srcip, r == KS_STALE, &sock_idle)) {
        key_unlock();

        if (message->sock >= 0) {
            _close_sock(&keys, message->sock);
        }

        rem_inc_recv_unknown();
        return;
    }

    if (msg_length > OS_MAXSTR)
    {
        rem_log_rejected_frame(REM_REJECT_LENGTH,
                               "Message length (%zu) exceeds maximum allowed size (%d) from agent '%s'",
                               msg_length,
                               OS_MAXSTR,
                               keys.keyentries[agentid]->id);
        os_strdup(keys.keyentries[agentid]->id, agentid_str);
        key_unlock();

        if (message->sock >= 0)
        {
            _close_sock(&keys, message->sock);
        }

        if (sock_idle >= 0)
        {
            close_agent_sock(agentid_str, sock_idle);
        }

        os_free(agentid_str);

        rem_inc_recv_unknown();
        return;
    }

    /* The connection proved it holds a registered key: exempt it from the unauthenticated timeout and cap. */
    if (message->sock >= 0) {
        nb_set_authenticated(&netbuffer_recv, message->sock, message->counter);
    }

    /* Recieved valid message timestamp updated. */
    keys.keyentries[agentid]->rcvd = current_ts;

    /* The agent's session is this connection from its first authenticated frame, whatever the frame
     * carries: an agent that has only sent events is bound like one that sent a keep-alive, so a second
     * connection with its key meets the conflict rule, and what is sent to the agent has where to go. */
    /* IsValidHeader() moves tmp_msg past the header it finds: evaluate it once. */
    const bool control = IsValidHeader(tmp_msg);

    if (protocol == REMOTED_NET_PROTOCOL_TCP) {
        rem_bind_session(agentid, message, r == KS_STALE, sock_idle >= 0, control);
    }

    /* Check if it is a control message */
    if (control) {

        /* let through new and shutdown messages */
        if (message->sock == USING_UDP_NO_CLIENT_SOCKET || message->counter > rem_getCounter(message->sock) || (strncmp(tmp_msg, HC_SHUTDOWN, strlen(HC_SHUTDOWN)) == 0)) {
            /* We need to save the peerinfo if it is a control msg */

            w_mutex_lock(&keys.keyentries[agentid]->mutex);
            keys.keyentries[agentid]->net_protocol = protocol;
            memcpy(&keys.keyentries[agentid]->peer_info, &message->addr, logr.peer_size);

            if (protocol != REMOTED_NET_PROTOCOL_TCP) {
                keys.keyentries[agentid]->sock = USING_UDP_NO_CLIENT_SOCKET;
            }

            keyentry * key = OS_DupKeyEntry(keys.keyentries[agentid]);

            w_mutex_unlock(&keys.keyentries[agentid]->mutex);

            // Validate control message before unlocking to update startup status safely
            char *cleaned_msg = NULL;
            int is_startup = 0, is_shutdown = 0;
            bool send_ack = false;
            size_t tmp_msg_length = msg_length - 3; // Exclude the header length (3 characters)
            int validation_result = validate_control_msg(key, tmp_msg, tmp_msg_length, &cleaned_msg, &is_startup, &is_shutdown, &send_ack);

            // Update keystore startup status immediately after validation
            if (is_startup) {
                keys.keyentries[agentid]->post_startup = true;
            }

            // Read post_startup state before unlocking
            bool post_startup = keys.keyentries[agentid]->post_startup;

            key_unlock();

            if (send_ack) {
                send_control_ack(key->id);
            }

            if (sock_idle >= 0) {
                close_agent_sock(key->id, sock_idle);
            }

            rem_inc_recv_ctrl();

            if (validation_result == 1) {
                // Message should be queued for database processing
                w_ctrl_msg_data_t * ctrl_msg_data;
                os_calloc(1, sizeof(w_ctrl_msg_data_t), ctrl_msg_data);

                /* Parsing msg */
                {
                    agent_info_data *agent_data;
                    os_calloc(1, sizeof(agent_info_data), agent_data);

                    // Text keepalive from 4.x agent
                    int result = parse_agent_update_msg(tmp_msg, agent_data);

                    if (OS_SUCCESS == result) {
                        // Build metadata from parsed agent_info_data and upsert in the global map
                        agent_meta_t *fresh = agent_meta_from_agent_info(key->id, key->name, agent_data);
                        if (fresh) {
                            if (agent_meta_upsert_locked(key->id, fresh) != 0) {
                                mwarn("Failed to update metadata cache for agent ID '%s'", key->id);
                                agent_meta_free(fresh);
                            }
                        }
                    }

                    wdb_free_agent_info_data(agent_data);
                }

                ctrl_msg_data->key = key;

                os_calloc(tmp_msg_length + 1, sizeof(char), ctrl_msg_data->message);
                // Use cleaned message from validation if available, otherwise use original
                const char * src_msg = cleaned_msg ? cleaned_msg : tmp_msg;
                memcpy(ctrl_msg_data->message, src_msg, strnlen(src_msg, tmp_msg_length));

                // Store validation results in the control message data structure
                ctrl_msg_data->is_startup = is_startup;
                ctrl_msg_data->is_shutdown = is_shutdown;
                ctrl_msg_data->post_startup = post_startup;

                // Mark metadata for cleanup on shutdown (will be deleted when queue drains)
                if (is_shutdown) {
                    agent_meta_mark_shutdown(key->id);
                }

                // Use upsert to allow updating existing control messages for the same agent
                int res = indexed_queue_upsert_ex(control_msg_queue, key->id, ctrl_msg_data);
                key = NULL;

                switch (res) {
                case 0:
                    rem_inc_ctrl_queue_inserted();
                    break;
                case 1:
                    rem_inc_ctrl_queue_replaced();
                    break;
                default:
                    w_free_ctrl_msg_data(ctrl_msg_data);
                }
            } else if (validation_result == 0) {
                // Message was handled directly (HC_REQUEST), don't queue it
                mdebug2("Control message processed directly, not queued.");
                OS_FreeKey(key);
            } else {
                // Error in validation
                rem_log_rejected_frame(REM_REJECT_CONTROL, "Error validating control message from agent ID '%s'.", key->id);
                OS_FreeKey(key);
            }

            // Free cleaned message if allocated
            if (cleaned_msg) {
                os_free(cleaned_msg);
            }

        } else {
            key_unlock();
            rem_inc_recv_dequeued();
        }
        return;
    }

    os_strdup(keys.keyentries[agentid]->id, agentid_str);

    key_unlock();

    if (sock_idle >= 0) {
        close_agent_sock(agentid_str, sock_idle);
    }

    // Discard DBSYNC messages from 4.x agents (not supported in 5.0)
    if (strncmp(tmp_msg, DBSYNC_HEADER, DBSYNC_HEADER_SIZE) == 0) {
        mdebug2("Discarding DBSYNC message from 4.x agent '%s' (not supported in 5.0)", agentid_str);
        os_free(agentid_str);
        return;
    }

    // Legacy message types the 5.x manager no longer processes are discarded here, BEFORE the
    // analysisd enqueue: letting them fall through would inject binary payloads as events.
    if (discard_legacy_agent_message(tmp_msg, agentid_str)) {
        os_free(agentid_str);
        return;
    }

    /* Trim trailing nulls from analysisd-bound events. */
    size_t stripped_nulls = 0;
    while (msg_length > 0 && tmp_msg[msg_length - 1] == '\0') {
        msg_length--;
        stripped_nulls++;
    }
    if (stripped_nulls > 0) {
        mdebug1("Stripped %zu trailing null byte(s) from event payload of agent '%s'",
                stripped_nulls, agentid_str);
    }

    evt_item_t *e; os_calloc(1, sizeof(*e), e);
    os_calloc(msg_length + 1, sizeof(char), e->raw);
    memcpy(e->raw, tmp_msg, msg_length);
    e->len = msg_length;

    int rc = batch_queue_enqueue_ex(batch_queue, agentid_str, e);
    if (rc < 0) {
        dispose_evt_item(e);
        rem_inc_recv_events_failed();
        maybe_log_events_queue_drop();
    } else {
        rem_inc_recv_events();
    }

    os_free(agentid_str);
}

STATIC bool discard_legacy_agent_message(const char* msg, const char* agent_id) {

    if (strncmp(msg, INVENTORY_SYNC_HEADER, INVENTORY_SYNC_HEADER_SIZE) == 0) {
        // Since 5.x, stateful synchronization only enters through remoted's authenticated
        // POST /stateful route as a whole FullSession, so the old chunked wire protocol has
        // nowhere to go. Discarded, not an error: it is a not-yet-updated agent, not an attack.
        mdebug2("Discarding legacy stateful-sync message from agent '%s' (since 5.x the manager only accepts "
                "whole sessions over POST /stateful)", agent_id);
        return true;
    }

    if (strncmp(msg, UPGRADE_ACK_HEADER, UPGRADE_ACK_HEADER_SIZE) == 0) {
        // Parse just enough of the ack to confirm it's a valid upgrade_update_status message and
        // reply with clear_upgrade_result, which is what stops the agent's own retry loop (see
        // legacy_task_delivery.c). NOT discarded: the ack still falls through to the normal
        // analysisd/Engine event path (batch_queue_enqueue_ex) like any other agent message, so it
        // is also counted as a received event, or as a failed one when the enqueue drops it.
        if (legacy_task_process_upgrade_ack(agent_id, msg + UPGRADE_ACK_HEADER_SIZE)) {
            rem_inc_recv_upgrade_ack();
        }
        mdebug2("Upgrade acknowledgment from agent '%s' routed to the normal event path", agent_id);
        return false;
    }

    return false;
}

STATIC void send_control_ack(const char * agent_id) {
    int full_sock = -1;

    // The agent sets the pace of these ACKs with its own messages, so they never wait for buffer space:
    // a worker waiting on an agent that does not read would delay every other agent's messages.
    switch (send_msg_nowait(agent_id, CONTROL_HEADER HC_ACK, -1, &full_sock)) {
    case OS_SUCCESS:
        rem_inc_send_ack();
        break;
    case SEND_MSG_QUEUE_FULL:
        rem_inc_send_discarded();
        mdebug1("Agent '%s' is not reading the messages sent to it on TCP peer [%d]. Closing.", agent_id, full_sock);
        close_agent_sock(agent_id, full_sock);
        break;
    default:
        // send_msg_nowait() already logged why
        break;
    }
}

bool rem_handled_frame_outlived_its_connection(int sock) {
    return handled_message && handled_message->sock == sock && handled_message->counter <= rem_getCounter(sock);
}

// Close and remove socket from keystore
int _close_sock(keystore * keys, int sock) {
    int retval = 0;

    // One read can queue hundreds of frames of a connection, and the first one that is refused closes
    // it: by the time the others are refused the descriptor is closed, and its number may belong to an
    // agent that connected since. Nothing of theirs is closed for it, and its counter is left alone.
    // The check of rem_handled_frame_outlived_its_connection(), with the fence read once.
    const size_t fence = handled_message && handled_message->sock == sock ? rem_getCounter(sock) : 0;

    if (handled_message && handled_message->sock == sock && handled_message->counter <= fence) {
        // Once per closed connection and worker thread, not once per frame it left queued: each frame has
        // a counter of its own, the fence the close left on the descriptor is what they share.
        static __thread int logged_sock = -1;
        static __thread size_t logged_fence = 0;

        if (logged_sock != sock || logged_fence != fence) {
            logged_sock = sock;
            logged_fence = fence;
            mdebug2("TCP peer [%d] was already disconnected.", sock);
        }
        return retval;
    }

    // A worker never closes a descriptor: the listener thread reads them and holds their pending events,
    // and would go on to use a number that was freed, or handed to something else, in between. The worker
    // shuts the connection down, which wakes that thread up, and it closes here on its next event. This
    // covers the frame's own connection and any other one the frame made the worker drop. The key is
    // detached from the socket at once, as a close would: the next frame of an agent whose previous
    // connection was just taken over must not find it still holding the key.
    if (handled_message) {
        key_lock_read();
        retval = OS_DeleteSocket(keys, sock);
        key_unlock();

        if (nb_shutdown_socket(&netbuffer_recv, sock)) {
            mdebug1("TCP peer [%d] is being disconnected.", sock);
        }
        return retval;
    }

    key_lock_read();
    retval = OS_DeleteSocket(keys, sock);
    key_unlock();

    // Closes the descriptor and releases both slots in one critical section. They are released even when
    // close() fails (Linux frees the descriptor anyway), except on EBADF: another _close_sock() already
    // closed it, and its number may already belong to a newly accepted connection.
    if (nb_close_socket(&netbuffer_recv, &netbuffer_send, sock)) {
        rem_dec_tcp();
    }

    mdebug1("TCP peer disconnected [%d]", sock);

    return retval;
}

/* Get current timestamp */
void *current_timestamp(__attribute__((unused)) void *none)
{
    while (1) {
        current_ts = time(NULL);
        sleep(1);
    }

    return NULL;
}

// Save control message thread
void * save_control_thread(void * control_msg_queue)
{
    assert(control_msg_queue != NULL);
    w_indexed_queue_t * queue = (w_indexed_queue_t *)control_msg_queue;
    w_ctrl_msg_data_t * ctrl_msg_data = NULL;
    int wdb_sock = -1;

    while (FOREVER()) {
        if ((ctrl_msg_data = (w_ctrl_msg_data_t *)indexed_queue_pop_ex(queue))) {
            rem_inc_ctrl_queue_processed();

            bool post_startup = ctrl_msg_data->post_startup;

            // Process the control message with the validation results
            save_controlmsg(ctrl_msg_data->key, ctrl_msg_data->message,
                          &wdb_sock, &post_startup, ctrl_msg_data->is_startup, ctrl_msg_data->is_shutdown);

            // Update startup flag after processing the first keepalive post-startup
            if (ctrl_msg_data->post_startup != post_startup) {
                key_lock_read();

                // Use efficient tree lookup to find the key index
                int key_index = OS_IsAllowedID(&keys, ctrl_msg_data->key->id);
                if (key_index >= 0 && key_index < (int)keys.keysize) {
                    keys.keyentries[key_index]->post_startup = post_startup;
                }

                key_unlock();
            }

            w_free_ctrl_msg_data(ctrl_msg_data);
        }
    }

    return NULL;
}

const char* infer_os_type(const char *os_platform) {
    if (!os_platform) return NULL;

    if (strcmp(os_platform, "windows") == 0) {
        return "windows";
    } else if (strcmp(os_platform, "darwin") == 0) {
        return "macos";
    } else if (strcmp(os_platform, "bsd") == 0) {
        return "unix";
    } else if (strcmp(os_platform, "unix") == 0 || strcmp(os_platform, "Unix") == 0) {
        return "unix";
    }

    return "linux";
}

/**
 * @brief Write the canonical spelling of an agent id: its value zero-padded to at least three digits.
 *
 * The same rule the manager applies to every agent id it issues or verifies: 1 to 10 ASCII digits
 * whose value fits in 32 bits, so "1", "01" and "0001" are all "001", and "1000" stays "1000".
 *
 * @param id   Agent id as stored (client.keys).
 * @param out  Destination buffer.
 * @param size Size of @p out.
 * @return 0 on success; -1 if @p id is not a valid agent id or @p out is too small.
 */
STATIC int canonical_agent_id(const char *id, char *out, size_t size) {
    if (!id || !out || size == 0) return -1;

    const size_t len = strlen(id);
    if (len == 0 || len > 10) return -1;

    unsigned long long value = 0;
    for (size_t i = 0; i < len; i++) {
        if (id[i] < '0' || id[i] > '9') return -1;
        value = value * 10 + (unsigned long long)(id[i] - '0');
    }
    if (value > UINT32_MAX) return -1;

    const int written = snprintf(out, size, "%03llu", value);
    return (written > 0 && (size_t)written < size) ? 0 : -1;
}

/**
 * @brief Name the batch's agent to the engine: the client's headers are reset to the ones it was
 *        built with, then X-Wazuh-Agent-Id is added.
 *
 * The client is reused for every agent, so without the reset the previous agent's header would
 * also be sent.
 *
 * @return 0 on success; -1 if the headers could not be set (the batch must not be sent).
 */
STATIC int set_batch_identity(uhttp_client_t *cli, const char *canonical_id) {
    char line[64];

    if (!cli || !canonical_id || !canonical_id[0]) return -1;
    if (uhttp_client_reset_headers(cli) != 0) return -1;

    const int written = snprintf(line, sizeof(line), "X-Wazuh-Agent-Id: %s", canonical_id);
    if (written <= 0 || (size_t)written >= sizeof(line)) return -1;

    return uhttp_client_add_header(cli, line) == 0 ? 0 : -1;
}

// Encode the header ONLY once above the body. The agent id written into it is the canonical one, the
// same string set_batch_identity() sends as X-Wazuh-Agent-Id, so both name the agent identically.
STATIC int append_header(dispatch_ctx_t *ctx) {
    if (!ctx || !ctx->agent_id) return -1;
    if (ctx->header_added) return 0;

    if (canonical_agent_id(ctx->agent_id, ctx->canonical_id, sizeof(ctx->canonical_id)) != 0) {
        if (throttled_warning_allowed(&s_last_invalid_id_warn)) {
            mwarn("Discarding events of agent '%s': its id is not a valid agent id.", ctx->agent_id);
        }
        ctx->drop = 1;
        return -1;
    }

    // Snapshot metadata for this agent (copies strings into 'snap')
    agent_meta_t snap = {0};
    int have_meta = (agent_meta_snapshot_str(ctx->agent_id, &snap) == 0);

    // --- Build nested JSON: { "agent": { "id", "name", "version", "host": { "architecture", "os": {...} } } } ---
    cJSON *root = cJSON_CreateObject();
    if (!root) goto fail;

    cJSON *wazuh = cJSON_CreateObject();
    cJSON *agent = cJSON_CreateObject();
    cJSON *host  = cJSON_CreateObject();
    cJSON *os    = cJSON_CreateObject();
    if (!agent || !host || !os) { cJSON_Delete(root); goto fail; }

    cJSON_AddItemToObject(root, "wazuh", wazuh);
    cJSON_AddItemToObject(wazuh, "agent", agent);
    cJSON_AddItemToObject(agent, "host", host);
    cJSON_AddItemToObject(host, "os",    os);

    // agent.*
    cJSON_AddStringToObject(agent, "id", ctx->canonical_id);
    if (have_meta && snap.agent_name) {
        cJSON_AddStringToObject(agent, "name", snap.agent_name);
    }
    if (have_meta && snap.agent_version) {
        cJSON_AddStringToObject(agent, "version", snap.agent_version);
    }

    // agent.groups (array)
    if (have_meta && snap.groups && snap.groups_count > 0) {
        cJSON *groups_array = cJSON_CreateArray();
        if (groups_array) {
            for (size_t i = 0; i < snap.groups_count; i++) {
                if (snap.groups[i]) {
                    cJSON_AddItemToArray(groups_array, cJSON_CreateString(snap.groups[i]));
                }
            }
            cJSON_AddItemToObject(agent, "groups", groups_array);
        }
    }

    // agent.host.os.*
    if (have_meta && snap.os_name)     cJSON_AddStringToObject(os, "name",     snap.os_name);
    if (have_meta && snap.os_version)  cJSON_AddStringToObject(os, "version",  snap.os_version);
    if (have_meta && snap.os_platform) cJSON_AddStringToObject(os, "platform", snap.os_platform);

    // agent.host.os.type (ECS-compliant)
    if (have_meta && snap.os_type) {
        cJSON_AddStringToObject(os, "type", snap.os_type);
    } else if (have_meta && snap.os_platform) {
        const char *os_type = infer_os_type(snap.os_platform);
        if (os_type) cJSON_AddStringToObject(os, "type", os_type);
    }

    // agent.host.architecture
    if (have_meta && snap.arch) cJSON_AddStringToObject(host, "architecture", snap.arch);

    // agent.host.hostname (only for Linux/macOS, empty for Windows)
    if (have_meta && snap.hostname) cJSON_AddStringToObject(host, "hostname", snap.hostname);

    // Add wazuh.cluster.name and wazuh.cluster.node
    bool has_cluster_info = false;
    cJSON *cluster = cJSON_CreateObject();
    if (wazuh && cluster) {
        if (have_meta && snap.cluster_name && snap.cluster_name[0]) {
            cJSON_AddStringToObject(cluster, "name", snap.cluster_name);
            has_cluster_info = true;
        } else if (cluster_name && strcmp(cluster_name, "undefined") != 0) {
            cJSON_AddStringToObject(cluster, "name", cluster_name);
            has_cluster_info = true;
        }

        if (node_name && strcmp(node_name, "undefined") != 0) {
            cJSON_AddStringToObject(cluster, "node", node_name);
            has_cluster_info = true;
        }

        if (has_cluster_info) {
            cJSON_AddItemToObject(wazuh, "cluster", cluster);
        } else {
            cJSON_Delete(cluster);
        }
    }

    // Emit header line
    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json) goto fail;

    if (bulk_append_fmt(&ctx->bulk, "H %s\n", json) < 0) {
        free(json);
        goto fail;
    }
    free(json);

    ctx->header_added = 1;

    agent_meta_clear(&snap);
    return 0;

fail:
    agent_meta_clear(&snap);
    return -1;
}

// --- helper: monotonic ms ---
static uint64_t mono_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + ts.tv_nsec / 1000000ull;
}

// Drop-only consumer: free each queued item without building a bulk. The warning is throttled like
// the events queue's own: while the engine is down every queued event comes through here.
static void drop_consumer(void *data, void *user) {
    (void)user;
    rem_log_events_dropped(&s_engine_drop_log, "Dropped", ": unable to connect with analysisd");
    rem_inc_recv_events_failed();
    dispose_evt_item((evt_item_t *)data);
}

/**
 * @brief Append event payload with continuation-line indentation.
 *
 * Multi-line payloads contain embedded '\n' characters.  The framing protocol
 * uses "\nE " to delimit events.  To avoid ambiguity when a continuation line
 * begins with "E ", we indent every continuation line with a single space.
 * The receiver strips exactly one leading space from each continuation line to
 * recover the original payload.
 */
static int bulk_append_indented(bulk_t *b, const char *raw, size_t len) {
    const char *p = raw;
    const char *end = raw + len;

    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        if (!nl) {
            // No more newlines: append the remaining chunk
            return bulk_append(b, p, (size_t)(end - p));
        }
        // Append everything up to and including the '\n'
        size_t chunk = (size_t)(nl - p) + 1;
        if (bulk_append(b, p, chunk) < 0) return -1;
        // Prefix the continuation line with a space
        if (nl + 1 < end) {
            if (bulk_append(b, " ", 1) < 0) return -1;
        }
        p = nl + 1;
    }
    return 0;
}

STATIC int flush_batch(uhttp_client_t *cli, dispatch_ctx_t *ctx, uhttp_result_t *res);

/**
 * @brief Send the batch built so far when it already holds as many events as the engine accepts in one.
 *
 * A turn drains every event an agent has queued, which can be more than the engine's cap on the events of
 * a batch: the engine would refuse the whole turn. The turn is sent as several batches instead, each with
 * its own header. If one of them cannot be sent, the rest of the turn is dropped and the failure is left
 * in the context for the dispatcher, which handles it like the failure of the last batch.
 */
static void split_full_batch(dispatch_ctx_t *ctx) {
    if (!ctx->cli || ctx->max_events == 0 || ctx->drop || ctx->events < ctx->max_events) {
        return;
    }

    uhttp_result_t res = {0};
    const int rc = flush_batch(ctx->cli, ctx, &res);
    if (rc != 0) {
        ctx->split_rc = rc;
        ctx->split_res = res;
        ctx->drop = 1;
        return;
    }
    if (ctx->drop) {
        // flush_batch() discarded it (no identity header) and already counted its events.
        return;
    }

    ctx->batches_sent++;
    ctx->bulk.len = 0;
    ctx->header_added = 0;
    ctx->events = 0;
}

// Consumer: Only accumulates in ctx->bulk. Releases each item individually.
static void rr_collect_one(void *data, void *user) {
    evt_item_t *e = (evt_item_t*)data;
    dispatch_ctx_t *ctx = (dispatch_ctx_t*)user;

    split_full_batch(ctx);

    // Ensure header at the top of the body
    if (!ctx->header_added && !ctx->drop) {
        if (append_header(ctx) < 0) {
            if (!ctx->drop) {
                mwarn("Unable to append header for agent '%s'", ctx->agent_id ?: "?");
            }
            ctx->drop = 1;
        }
    }

    if (ctx->drop) {
        // What follows a batch the engine did not take is lost for the same reason as that batch: it goes
        // to the same report, or the warning would name only the events of the batch that failed.
        if (ctx->split_rc != 0) {
            rem_log_events_dropped(&s_engine_drop_log, "Dropped", ": unable to connect with analysisd");
        }
        rem_inc_recv_events_failed();
        dispose_evt_item(e);
        return;
    }

    // Event Framing: "E <indented_payload>\n"
    // Continuation lines within multi-line payloads are space-indented to
    // prevent false "\nE " delimiter matches inside event content.
    if (bulk_append_fmt(&ctx->bulk, "E ") < 0 ||
        bulk_append_indented(&ctx->bulk, e->raw, e->len) < 0 ||
        bulk_append(&ctx->bulk, "\n", 1) < 0) {
        mwarn("Unable to append event for agent '%s'", ctx->agent_id ?: "?");
    } else {
        ctx->events++;
    }

    dispose_evt_item(e);
}

/**
 * @brief Send one agent's batch, named to the engine by its identity header.
 *
 * Nothing is sent for an empty or dropped batch. If the identity header cannot be set, the batch is
 * discarded rather than sent without it: its events are counted as failed and a throttled warning is
 * printed.
 *
 * @return 0 when nothing had to be sent (or it was discarded); otherwise uhttp_post()'s return value.
 */
STATIC int flush_batch(uhttp_client_t *cli, dispatch_ctx_t *ctx, uhttp_result_t *res) {
    if (!ctx || ctx->bulk.len == 0 || ctx->drop) return 0;

    if (set_batch_identity(cli, ctx->canonical_id) != 0) {
        for (size_t i = 0; i < ctx->events; i++) {
            rem_inc_recv_events_failed();
        }
        if (throttled_warning_allowed(&s_last_identity_header_warn)) {
            mwarn("Discarding a batch of agent '%s': unable to set its identity header.", ctx->agent_id ?: "?");
        }
        ctx->drop = 1;
        return 0;
    }

    return uhttp_post(cli, ctx->bulk.buf, ctx->bulk.len, res);
}

/**
 * @brief Tell whether flush_batch() actually sent the batch.
 *
 * Evaluated after flush_batch(): true only if the batch reached uhttp_post(), i.e. it was neither
 * empty nor dropped (flush_batch() drops it when the identity header cannot be set).
 */
STATIC bool batch_was_sent(const dispatch_ctx_t *ctx) {
    return ctx && ((ctx->bulk.len > 0 && !ctx->drop) || ctx->batches_sent > 0);
}

/**
 * @brief Note that the engine answered a POST that did not fail.
 *
 * Evaluated after flush_batch() returned 0. The engine answered only if the batch was actually sent:
 * then the engine is back online and the drops the throttled warning still owes are reported.
 *
 * @param ctx The batch just flushed.
 * @param engine_offline The dispatcher's outage flag, cleared when the batch was sent.
 */
STATIC void note_engine_answer(const dispatch_ctx_t *ctx, bool *engine_offline) {
    // The engine answered: report the drops the throttled warning still owes. A client
    // handle alone proves nothing, it is created without connecting, and neither does a
    // batch that was not sent (empty or discarded).
    if (!batch_was_sent(ctx)) {
        return;
    }

    *engine_offline = false;
    rem_flush_events_dropped(&s_engine_drop_log, "Dropped", ": unable to connect with analysisd");
}

/**
 * @brief Count the events of a batch the engine did not take.
 *
 * The events of a batch are freed as they are appended, so a batch whose POST fails is lost: its events are
 * counted as failed and reported by the same throttled warning as the ones dropped while the engine is down.
 */
STATIC void count_failed_batch(const dispatch_ctx_t *ctx) {
    for (size_t i = 0; ctx && i < ctx->events; i++) {
        rem_log_events_dropped(&s_engine_drop_log, "Dropped", ": unable to connect with analysisd");
        rem_inc_recv_events_failed();
    }
}

// Thread that dispatches each ring turn as a single POST
void *dispach_events_thread(void *arg) {
    w_rr_queue_t *q = (w_rr_queue_t*)arg;

    uhttp_options_t opt = {
        .unix_socket_path   = ANLSYS_ENRICH_SOCK,           // analysisd unix socket
        .url                = "http://localhost/events/enriched",
        .content_type       = "application/x-wev1",
        .user_agent         = "wazuh-manager-remoted/1.0",
        .timeout_ms         = 5000,
        .connect_timeout_ms = 2000,
        .keepalive          = false                         // the ingest server closes after each response
    };

    // The engine refuses a batch with more events than its cap, so a turn above it is sent in several. The
    // key is the engine's: a value remoted cannot use keeps the engine's default.
    int engine_max_events_read = 65536;
    if (getDefine_Int_nonfatal(
            "analysisd", "server_enriched_events_max_events_per_batch", 1, 1048576, &engine_max_events_read) < 0) {
        mwarn("'analysisd.server_enriched_events_max_events_per_batch' is not an integer between 1 and 1048576; "
              "remoted sends at most 65536 events in a batch.");
        engine_max_events_read = 65536;
    }
    const size_t engine_max_events_per_batch = (size_t)engine_max_events_read;

    uhttp_client_t *cli = NULL;
    int    fail_streak = 0;
    uint64_t reopen_at = 0; // circuit breaker reopen time (ms monotonic)
    bool engine_offline = false; // a POST failed and none has succeeded since

    for (;;) {
        uint64_t now = mono_ms();

        // Try to (re)open client if breaker is closed or backoff elapsed
        if (!cli && now >= reopen_at) {
            cli = uhttp_client_new(&opt);
            if (!cli) {
                // Still offline: increase backoff (cap ~30s) and drain+drop one turn
                fail_streak++;
                uint64_t backoff = 500u << (fail_streak > 6 ? 6 : fail_streak); // 0.5s .. 32s
                if (backoff > 30000u) backoff = 30000u;
                reopen_at = now + backoff;

                // Drain one agent turn and DROP items (do not build a bulk)
                size_t dropped = batch_queue_drain_next_ex(q, /*abstime=*/NULL,
                                                           drop_consumer, /*user=*/NULL,
                                                           /*out_agent_key=*/NULL);
                if (dropped == 0) {
                    // Nothing to drain: small nap to avoid busy loop while offline
                    struct timespec ts = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
                    nanosleep(&ts, NULL);
                }
                continue;
            } else {
                // Back online
                fail_streak = 0;
                reopen_at = 0;
            }
        }

        // If still offline, keep draining and dropping
        if (!cli) {
            (void)batch_queue_drain_next_ex(q, /*abstime=*/NULL,
                                            drop_consumer, /*user=*/NULL,
                                            /*out_agent_key=*/NULL);
            continue;
        }

        // Online path: build one agent batch and POST it
        dispatch_ctx_t ctx = {
            .agent_id     = NULL,
            .header_added = 0,
            .drop         = 0,
            .events       = 0,
            .cli          = cli,
            .max_events   = engine_max_events_per_batch
        };
        bulk_init(&ctx.bulk, 8192);

        size_t drained = batch_queue_drain_next_ex(q, /*abstime=*/NULL,
                                                   rr_collect_one, &ctx, &ctx.agent_id);

        if (drained > 0) {
            uhttp_result_t res = {0};
            int rc = flush_batch(cli, &ctx, &res);
            if (ctx.split_rc != 0) {
                // A batch in the middle of the turn failed: the rest was dropped, nothing was left to send.
                rc = ctx.split_rc;
                res = ctx.split_res;
            }
            if (rc != 0) {
                // POST failed: discard this batch (already in ctx.bulk) and go offline
                count_failed_batch(&ctx);
                // Warn once per outage: every retry fails the same way until the engine is back,
                // and the dropped events are reported by the throttled warning.
                if (!engine_offline) {
                    mwarn("analysisd offline? POST failed (rc=%d, http=%ld, curl=%d). "
                          "Dropping events until recovery.",
                          rc, res.http_status, res.curl_code);
                    engine_offline = true;
                } else {
                    mdebug1("analysisd still offline: POST failed (rc=%d, http=%ld, curl=%d).",
                            rc, res.http_status, res.curl_code);
                }

                uhttp_client_free(cli);
                cli = NULL;

                fail_streak++;
                uint64_t backoff = 500u << (fail_streak > 6 ? 6 : fail_streak);
                if (backoff > 30000u) backoff = 30000u;
                reopen_at = mono_ms() + backoff;

                // From now on (until reopened), the loop will drain with drop_consumer.
            } else {
                note_engine_answer(&ctx, &engine_offline);
            }
        }

        bulk_free(&ctx.bulk);
    }

    if (cli) uhttp_client_free(cli);
    return NULL;
}
