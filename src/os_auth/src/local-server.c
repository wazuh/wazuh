/*
 * Local Authd server
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <cJSON.h>
#include <pthread.h>
#include <sys/wait.h>
#include "auth.h"
#include <openssl/crypto.h>
#include "os_err.h"
#include "authd-config.h"
#include "enrollment_token_store.h"
#include "enrollment_token_mint.h"
#include "reenroll_verify.h"
#include "time_op.h"
#include "wazuhdb_queries_op.h"
#include <time.h>

#ifdef WAZUH_UNIT_TESTING
// Remove STATIC qualifier from tests
#define STATIC
#else
#define STATIC static
#endif

// Longest `reenroll.bearer` accepted on this socket (#38993): a wazuh-enroll+jwt is ~230 bytes, and the
// verifier has its own, tighter cap; this only keeps an absurd payload from reaching it.
#define REENROLL_BEARER_MAX_CHARS 4096

typedef enum auth_local_err {
    EINTERNAL = 0,
    EJSON,
    ENOFUNCTION,
    ENOARGUMENT,
    ENONAME,
    ENOIP,
    EDUPIP,
    EDUPNAME,
    EKEY,
    ENOID,
    ENOAGENT,
    EDUPID,
    EAGLIM,
    EINVGROUP,
    ENOMASTER,
    ENOMASTERCOMM,
    EINVALIDNAME,
    EPENDINGPURGE,
    EINVALIDKEY,
    EINVALIDID,
    EDELETEBACKLOG, // Append only: ERRORS[] below is indexed directly by these values.
    ETOKENNOTFOUND,
    ETOKENEXPIRED,
    ETOKENEXHAUSTED,
    EMINTREFUSED,
    EREENROLLUNKNOWN,
    EREENROLLINVALID,
    EREENROLLSTALE,
    ETOKENSTOREFAILED,
    EREENROLLINPROGRESS,
    EIDENTITYUNRECORDED,
    EREENROLLLATE,
    EIDEXHAUSTED
} auth_local_err;


static const struct {
    int code;
    char *message;
} ERRORS[] = {
    { 9001, "Internal error" },
    { 9002, "Parsing JSON input" },
    { 9003, "No such function" },
    { 9004, "No such argument" },
    { 9005, "No such name" },
    { 9006, "No such IP" },
    { 9007, "Duplicate IP" },
    { 9008, "Duplicate name" },
    { 9009, "Issue generating key" },
    { 9010, "No such agent ID" },
    { 9011, "Agent ID not found" },
    { 9012, "Duplicate ID" },
    { 9013, "Maximum number of agents reached" },
    { 9014, "Invalid Group(s) Name(s)" },
    { 9015, "Cannot execute this request on a worker node" },
    { 9016, "Cannot communicate with master node" },
    // A name that IS present but not storable in client.keys (see is_storable_agent_name()), as
    // opposed to 9005 "No such name", which means the argument was missing.
    { 9017, "Invalid agent name" },
    { 9018, "Agent ID has a pending deletion" },
    // A caller-supplied key that is not 64 lowercase hex chars (the 32-byte key remoted's bearer
    // profile requires). Distinct from 9009, which is the manager failing to GENERATE a key.
    { 9019, "Invalid agent key" },
    // A caller-supplied id outside [1, AGENT_INSERT_ID_MAX] -- seven digits, one below AGENT_ID_MAX --
    // or "0", which is reserved for the manager itself. See OS_IsValidAgentInsertID().
    { 9020, "Invalid agent ID" },
    // Too many deletions are already waiting to reach the indexer. Distinct from 9018, which is
    // about ONE id being unusable: this one refuses the DELETION rather than an insertion, and the
    // remedy is to wait rather than to pick a different id. 9021 rather than 9020: both features
    // appended their code independently, and 9020 was already taken by the id check above -- the
    // framework maps the two to different API errors.
    { 9021, "Too many agent deletions are pending" },
    // Enrollment tokens (#38993). One code for "unknown" and "revoked" on purpose: ids are 128 random
    // bits, so nothing is protected by telling them apart, and one answer keeps the callers' mapping
    // simple. remoted's /enroll checks these too before opening this socket; authd is the side that
    // counts uses, which is why 9024 only exists here.
    { 9022, "Enrollment token not found or revoked" },
    { 9023, "Enrollment token expired" },
    { 9024, "Enrollment token uses exhausted" },
    // A mint the running listener cannot honour. The response message carries the reason after
    // this prefix -- "Enrollment token refused: address not in certificate SAN" -- see
    // local_token_create(): the operator needs the reason, the code alone is not actionable.
    { 9025, "Enrollment token refused" },
    // Re-enrollment (#38993): the agent's own bearer, verified here on the master against the secret in its
    // global.db row. 9026 folds "no such agent" and "no valid secret on record" (never a failed read: 9001)
    // as the agent's remedy is one: its stored secret is unusable and only a fresh enrollment recovers it. Not an
    // anti-probing measure -- 9026 vs 9027 still tells an existing id from a missing one, by design, since
    // the agent must learn which it is without proving anything (remoted README, "401 classes"). remoted
    // answers all three with its uniform 401.
    { 9026, "Unknown agent or no re-enrollment credential" },
    { 9027, "Invalid re-enrollment credential" },
    { 9028, "Re-enrollment credential outside the accepted time window" },
    // A storage failure, told apart from 9022 on purpose (#39078): the id exists and the operator's
    // intent stands -- this authd already refuses the token -- but the file could not be written, so
    // the answer is "retry", not "no such token". Every later verb retries the write on its own.
    { 9029, "Enrollment token store write failed" },
    // A rotation for that agent is accepted and not yet persisted (#39078, H02). Not an
    // authentication failure -- the bearer verified, or never got the chance -- so remoted answers
    // 409 rather than the uniform 401 of 9026-9028: the caller has to wait, not re-sign.
    { 9030, "Re-enrollment already in progress" },
    // The credential could not be journaled, so it is not handed out (#39078, H03). The operation
    // is not wrong and the caller is not at fault: this manager cannot record it right now --
    // no room in queue/authd, or the file is unwritable -- so remoted answers 503 and the agent
    // retries. Performing it anyway is what left agents holding credentials nothing else knew.
    { 9031, "Identity transition could not be recorded" },
    /* The caller's deadline had already passed when this manager got to apply the request.
     * Nothing was mutated: the agent keeps the credentials it holds and may try again. A
     * transient outcome, not a verdict on the credential -- remoted maps it accordingly. */
    { 9032, "Enrollment deadline expired" },
    // No automatic id is left: the counter reached AGENT_ID_MAX. Distinct from 9013, which is the
    // operator's max_agents: ids are never reused, so this one does not clear by removing agents.
    { 9033, "No agent ID left" }
};

// Dispatch local request. STATIC: the unit tests drive the token verbs and `add` through it.
STATIC char* local_dispatch(const char *input);

// local_add(), and whether to issue a re-enrollment secret: false for an enrollment a worker forwarded
// from port 1515, whose protocol cannot deliver one (see the `legacy` argument in local_dispatch()).
STATIC cJSON* local_add_ex(const char *id,
                           const char *name,
                           const char *ip,
                           const char *groups,
                           const char *key,
                           const char *key_hash,
                           authd_force_options_t *force_options,
                           const char *source,
                           bool issue_secret,
                           int64_t deadline_ms);

/* Log a request the dispatcher refused, at the level of whose fault it is. ERROR only for this daemon
 * failing (internal error, key generation, the master unreachable, a store or journal write); WARNING for
 * a capacity limit the operator acts on; debug level for the re-enrollment verdicts, which anyone who can
 * reach remoted's /enroll fires at will; INFO for every other refusal, which is the caller's (a bad
 * request, a duplicate, an exhausted or revoked token, a write sent to a worker). */
static void local_log_refusal(auth_local_err ierror) {
    const int code = ERRORS[ierror].code;
    const char *message = ERRORS[ierror].message;

    switch (ierror) {
    case EINTERNAL:
    case EKEY:
    case ENOMASTERCOMM:
    case ETOKENSTOREFAILED:
    case EIDENTITYUNRECORDED:
        merror("Local request failed with error %d: %s.", code, message);
        break;
    case EAGLIM:
    case EDELETEBACKLOG:
        mwarn("Local request refused with error %d: %s.", code, message);
        break;
    case EREENROLLUNKNOWN:
    case EREENROLLINVALID:
    case EREENROLLSTALE:
    case EREENROLLINPROGRESS:
        mdebug1("Local request refused with error %d: %s.", code, message);
        break;
    default:
        minfo("Local request refused with error %d: %s.", code, message);
        break;
    }
}

// Per-connection thread body: recv, dispatch, send, close. See run_local_server()'s comment on
// why this now runs on its own detached thread instead of inline on the accept loop.
static void* handle_local_client(void *arg);

struct local_client_ctx {
    int peer;
};

// Ceiling on concurrent client threads, so a burst of connections can't spawn them without bound.
// 128 matches AUTH_LOCAL_SOCK's own listen backlog (OS_BindUnixDomainWithPerms, os_net.c): no point
// servicing more at once than could ever be queued.
#define MAX_LOCAL_CLIENT_THREADS 128

// Shutdown drain budget. Only has to cover a dispatch already in progress -- at worst a worker's
// cluster-forwarded "add" -- since the accept loop has exited by then.
#define LOCAL_CLIENT_DRAIN_TIMEOUT_MS 5000
#define LOCAL_CLIENT_DRAIN_POLL_MS 50

static int local_client_thread_count = 0;
static pthread_mutex_t mutex_local_client_count = PTHREAD_MUTEX_INITIALIZER;

// Returns 1 and reserves a slot if under the cap, 0 (no slot reserved) if at it.
static int try_reserve_local_client_slot(void) {
    int reserved;
    w_mutex_lock(&mutex_local_client_count);
    if (reserved = (local_client_thread_count < MAX_LOCAL_CLIENT_THREADS), reserved) {
        local_client_thread_count++;
    }
    w_mutex_unlock(&mutex_local_client_count);
    return reserved;
}

static void release_local_client_slot(void) {
    w_mutex_lock(&mutex_local_client_count);
    local_client_thread_count--;
    w_mutex_unlock(&mutex_local_client_count);
}

// Longest storable agent name. Matches both OS_IsValidName()'s own bound and the API's
// `agent_name` maxLength, so this adds no new limit of its own.
#define MAX_STORABLE_AGENT_NAME_LEN 128

// Rejects only what client.keys' `<id> <name> <ip> <key>` line cannot represent: whitespace/control
// bytes (the record is whitespace-delimited, so they shift every later column) and a leading
// '#'/'!' (the removed-entry marker, which makes readers skip the line).
//
// Deliberately NOT OS_IsValidName()'s stricter charset, which the API's own `^[\w\-.%]+$` contract
// (api/api/validator.py) has always allowed callers to violate harmlessly. The enrollment paths
// (auth.c, enrollmentEndpoint.cpp) do apply it to the names they mint.
STATIC int is_storable_agent_name(const char *name) {
    if (!name || !*name || strlen(name) > MAX_STORABLE_AGENT_NAME_LEN) {
        return 0;
    }

    if (name[0] == '#' || name[0] == '!') {
        return 0;
    }

    for (const char *c = name; *c; c++) {
        // Covers every control byte (0x00-0x1F) and the space itself in one comparison, plus DEL.
        if ((unsigned char)*c <= ' ' || (unsigned char)*c == 0x7F) {
            return 0;
        }
    }

    return 1;
}

// `source` only ever reaches a log line, so it only has to be safe to print: the characters of a
// textual IPv4/IPv6 address (a zone id included), within IPSIZE. Anything else could forge a line.
STATIC int is_loggable_source(const char *source) {
    if (!source || !*source || strlen(source) > IPSIZE) {
        return 0;
    }

    for (const char *c = source; *c; c++) {
        if (!isalnum((unsigned char)*c) && *c != '.' && *c != ':' && *c != '%' && *c != '-' && *c != '_') {
            return 0;
        }
    }

    return 1;
}

// Reads an optional string argument. cJSON_GetObjectItem() returning non-NULL only means the KEY is
// present; valuestring is NULL for a number, bool, null or object.
//
// Absent or explicit null -> not supplied (*out stays NULL), how a client spells an unset field.
// Any other non-string type -> -1 rather than silently treated as absent: these fields select a
// specific agent identity, so dropping a malformed one would act on a different one.
STATIC int get_optional_string_arg(cJSON *arguments, const char *key, char **out) {
    cJSON *item = cJSON_GetObjectItem(arguments, key);

    *out = NULL;

    if (!item || cJSON_IsNull(item)) {
        return 0;
    }

    if (!cJSON_IsString(item)) {
        return -1;
    }

    *out = item->valuestring;
    return 0;
}

// local_add_clustered() is declared in auth.h (like local_add()) since it's genuinely
// externally linked -- see the definition below for details.

// Remove an agent
static cJSON* local_remove(const char *id, int purge);

// Get agent data
static cJSON* local_get(const char *id);

// Re-enrollment (#38993, master only): verifies `bearer` against the re-enrollment secret of the agent
// `kid` and rotates that agent's key and secret in place -- same id, no removal, no purge, same groups.
static cJSON* local_reenroll(const char *kid, const char *bearer, const char *name, const char *ip, int64_t deadline_ms);

// Generates an agent info json response
// reenroll_secret may be NULL: the field is then absent (local_get(), and an add that issues no secret,
// i.e. a legacy port-1515 enrollment). Only `add` ever carries it.
static cJSON* local_create_agent_response(const char *id, const char *name, const char *ip, const char *key, const char *reenroll_secret);

// Generates an agent deleted response
static cJSON* local_create_agent_delete_response(void);

// Generates an error json response
static cJSON* local_create_error_response(int code, const char *message);
// Enrollment token verbs (#38993). On failure they return NULL and set *ierror to the ERRORS[] index,
// except the 9025 refusal, which is a complete response because its message carries the detail.
static cJSON* local_token_create(cJSON *arguments, int *ierror);
static cJSON* local_token_list(void);
static cJSON* local_token_revoke(cJSON *arguments, int *ierror);
static cJSON* local_token_purge(cJSON *arguments, int *ierror);
// Whether `text` has the shape of a token id: exactly ETOKEN_ID_CHARS canonical base64url chars.
static int is_token_id(const char *text);
// Optional boolean argument. 0 = absent, 1 = present (*out set), -1 = wrong type.
static int get_optional_bool_arg(cJSON *arguments, const char *key, int *out);
// Optional deadline. Fail-safe by contract: absent, wrong type, negative or out of
// range all mean "no deadline" -- it RETURNS 0 and never signals an error, because a deadline this
// manager cannot read must not cost an agent its enrollment (RNF-1).
static int64_t get_optional_deadline_ms(cJSON *arguments, const char *key);
// Whether the caller that sent a request has already stopped waiting for its answer.
static bool deadline_has_passed(int64_t deadline_ms);
static void log_discarded_late(const char *name, const char *kid);

// Services one already-accepted connection: set the recv timeout, read one request, dispatch, send
// the reply, close. Shared by the threaded path and run_local_server()'s at-the-cap inline
// fallback; only where it runs differs.
static void service_local_client(int peer) {
    char *buffer = NULL;
    char *response;
    ssize_t length;

    if (config.timeout_sec || config.timeout_usec) {
        if (OS_SetRecvTimeout(peer, config.timeout_sec, config.timeout_usec) < 0) {
            // Log-once latch, mutex-guarded because this now runs on concurrent client threads.
            static int reported = 0;
            static pthread_mutex_t mutex_reported = PTHREAD_MUTEX_INITIALIZER;
            int error = errno;
            int should_report = 0;

            w_mutex_lock(&mutex_reported);
            if (!reported) {
                reported = 1;
                should_report = 1;
            }
            w_mutex_unlock(&mutex_reported);

            if (should_report) {
                merror("Could not set timeout to internal socket: %s (%d)", strerror(error), error);
            }
        }
    }

    // One byte more than the limit, so a request of exactly OS_MAXSTR bytes stays terminated.
    os_calloc(OS_MAXSTR + 1, sizeof(char), buffer);
    switch (length = OS_RecvSecureTCP(peer, buffer,OS_MAXSTR), length) {
    case OS_SOCKTERR:
        mwarn("Request on the local socket discarded: it is larger than the limit (%d bytes).", OS_MAXSTR);
        break;

    case -1:
        merror("OS_RecvSecureTCP(): %s", strerror(errno));
        break;

    case 0:
        mdebug2("Empty message from local client.");
        break;

    case OS_MAXLEN:
        merror("Received message > %i", MAX_DYN_STR);
        break;

    default:
        if (response = local_dispatch(buffer), response) {
            OS_SendSecureTCP(peer, strlen(response), response);
            free(response);
        }
    }

    // Closed exactly once, here, on every arm -- the "empty message" and OS_MAXLEN arms must NOT
    // close it themselves and fall through. Harmless when dispatch ran inline, but now that each
    // connection has its own thread, another thread can be handed the same descriptor number
    // between the two closes and the second would silently destroy its connection.
    close(peer);
    free(buffer);
}

// Runs on its own detached thread so one slow dispatch -- typically a worker's cluster-forwarded
// "add", which can take seconds -- never blocks other callers (the server API, another
// /enroll request) behind it. Safe concurrently: local_add()/local_remove()/local_get() already
// serialize the `keys` keystore and write_pending/cond_pending through mutex_keys.
static void* handle_local_client(void *arg) {
    struct local_client_ctx *ctx = (struct local_client_ctx *)arg;
    int peer = ctx->peer;
    os_free(ctx);

    authd_sigblock();
    service_local_client(peer);
    release_local_client_slot();
    return NULL;
}

// Thread for internal server
void* run_local_server(__attribute__((unused)) void *arg) {
    int sock;
    int peer;
    fd_set fdset;
    struct timeval timeout;

    authd_sigblock();

    mdebug1("Local server thread ready.");

    if (sock = OS_BindUnixDomain(AUTH_LOCAL_SOCK, SOCK_STREAM, OS_MAXSTR), sock < 0) {
        merror("Unable to bind to socket '%s': '%s'. Closing local server.", AUTH_LOCAL_SOCK, strerror(errno));
        return NULL;
    }

    while (running) {

        // Wait for socket
        FD_ZERO(&fdset);
        FD_SET(sock, &fdset);
        timeout.tv_sec = 1;
        timeout.tv_usec = 0;

        switch (select(sock + 1, &fdset, NULL, NULL, &timeout)) {
        case -1:
            if (errno != EINTR) {
                merror_exit("at run_local_server(): select(): %s", strerror(errno));
            }
            continue;
        case 0:
            continue;
        }

        if (peer = accept(sock, NULL, NULL), peer < 0) {
            if ((errno == EBADF && running) || (errno != EBADF && errno != EINTR)) {
                merror("at run_local_server(): accept(): %s", strerror(errno));
            }
            continue;
        }

        if (!try_reserve_local_client_slot()) {
            // At the cap: service this one inline, before accepting the next, rather than spawning
            // past the ceiling or dropping the client. Self-limiting, as this loop always was.
            service_local_client(peer);
            continue;
        }

        struct local_client_ctx *ctx;
        os_malloc(sizeof(struct local_client_ctx), ctx);
        ctx->peer = peer;

        pthread_t tid;
        if (pthread_create(&tid, NULL, handle_local_client, ctx) != 0) {
            merror("at run_local_server(): could not create a client thread: %s", strerror(errno));
            release_local_client_slot();
            close(peer);
            os_free(ctx);
            continue;
        }
        pthread_detach(tid);
    }

    // Drain in-flight client threads: they are detached and main-server.c joins only this thread,
    // so returning while one is inside local_add() lets teardown race an OS_WriteKeys() and
    // truncate client.keys. Bounded, since a client that never sent can hold its thread
    // indefinitely (auth.timeout_seconds=0).
    for (int waited_ms = 0; waited_ms < LOCAL_CLIENT_DRAIN_TIMEOUT_MS; waited_ms += LOCAL_CLIENT_DRAIN_POLL_MS) {
        int in_flight;

        w_mutex_lock(&mutex_local_client_count);
        in_flight = local_client_thread_count;
        w_mutex_unlock(&mutex_local_client_count);

        if (in_flight == 0) {
            break;
        }

        if (waited_ms == 0) {
            mdebug1("Waiting for %d in-flight local client thread(s) to finish.", in_flight);
        }

        usleep(LOCAL_CLIENT_DRAIN_POLL_MS * 1000);
    }

    w_mutex_lock(&mutex_local_client_count);
    if (local_client_thread_count > 0) {
        mwarn("%d local client thread(s) still in flight after %d ms; proceeding with shutdown.",
              local_client_thread_count, LOCAL_CLIENT_DRAIN_TIMEOUT_MS);
    }
    w_mutex_unlock(&mutex_local_client_count);

    mdebug1("Local server thread finished");

    close(sock);
    return NULL;
}

// Dispatch local request
char* local_dispatch(const char *input) {
    cJSON *request = NULL;
    cJSON *function;
    cJSON *arguments;
    cJSON *response = NULL;
    char *output = NULL;
    int ierror = EINTERNAL; // every `goto fail` sets its own code; the default only closes the analyzer's path
    char *groups = NULL;

    if (input[0] == '{') {
        const char *jsonErrPtr;
        if (request = cJSON_ParseWithOpts(input, &jsonErrPtr, 0), !request) {
            ierror = EJSON;
            goto fail;
        }

        // cJSON_IsString(), not just presence: every branch below strcmp()s valuestring, so
        // {"function": 5} would segfault authd.
        if (function = cJSON_GetObjectItem(request, "function"), !cJSON_IsString(function)) {
            ierror = ENOFUNCTION;
            goto fail;
        }

        if (!strcmp(function->valuestring, "add")) {
            cJSON *item = NULL;
            cJSON *force = NULL;
            cJSON *disconnected_time = NULL;
            char *id = NULL;
            char *name = NULL;
            char *ip = NULL;
            char *key_hash = NULL;
            char *key = NULL;
            char *token_id = NULL;
            char *reenroll_kid = NULL;
            char *reenroll_bearer = NULL;
            char *source = NULL;
            // Borrowed from the parsed JSON. Kept separate from the enclosing `groups`, which owns
            // wstr_delete_repeated_groups()'s allocation and is what the fail path frees.
            char *groups_arg = NULL;
            authd_force_options_t force_options = {0};

            if (arguments = cJSON_GetObjectItem(request, "arguments"), !arguments) {
                ierror = ENOARGUMENT;
                goto fail;
            }

            if (get_optional_string_arg(arguments, "id", &id) < 0) {
                ierror = EJSON;
                goto fail;
            }

            if (item = cJSON_GetObjectItem(arguments, "name"), !item) {
                ierror = ENONAME;
                goto fail;
            }
            // Left untyped on purpose: a non-string value leaves this NULL, which the check below
            // reports as 9017 -- a better answer for {"name": 5} than 9005 "No such name".
            name = item->valuestring;

            // Checked for every caller, before local_add()/local_add_clustered(): this socket used
            // to trust callers to have validated the name, which was never true for /enroll, and an
            // unstorable name silently corrupts client.keys once written.
            if (!is_storable_agent_name(name)) {
                ierror = EINVALIDNAME;
                goto fail;
            }

            // cJSON_IsString(): local_add() strcmp()s this against "any", so a NULL crashes it.
            if (item = cJSON_GetObjectItem(arguments, "ip"), !cJSON_IsString(item)) {
                ierror = ENOIP;
                goto fail;
            }
            ip = item->valuestring;

            if (get_optional_string_arg(arguments, "groups", &groups_arg) < 0) {
                ierror = EINVGROUP;
                goto fail;
            }

            if (groups_arg) {
                groups = wstr_delete_repeated_groups(groups_arg);
                if (!groups) {
                    ierror = EINVGROUP;
                    goto fail;
                }
                // A list naming no group ("", ",") is no list: the agent goes to `default`, which is
                // what remoted tells it. Passed on, it registered the agent with no group at all
                // (and wiped the groups of an agent re-enrolling).
                if (groups[strspn(groups, ",")] == '\0') {
                    os_free(groups);
                }
            }

            // `legacy`: a worker forwarding a port-1515 enrollment. That protocol has no field for the
            // re-enrollment secret, so the worker drops it: issuing one here would only store a secret
            // nobody holds. A direct port-1515 enrollment stores none either.
            int legacy = 0;
            /* The instant after which remoted can no longer deliver the answer.
             * Read on BOTH nodes -- the worker needs it to check and to extend it before
             * forwarding. 0 means "no deadline"; the reader never fails (see its contract). */
            const int64_t deadline_ms = get_optional_deadline_ms(arguments, "deadline_ms");

            if (get_optional_string_arg(arguments, "key_hash", &key_hash) < 0 ||
                get_optional_string_arg(arguments, "key", &key) < 0 ||
                get_optional_string_arg(arguments, "token_id", &token_id) < 0 ||
                get_optional_string_arg(arguments, "source", &source) < 0 ||
                get_optional_bool_arg(arguments, "legacy", &legacy) < 0) {
                ierror = EJSON;
                goto fail;
            }

            // Where the request came from (remoted's /enroll, or a worker forwarding one): the agent's
            // peer address, which `ip` cannot carry since it is the address to register. Only logged,
            // so an unprintable one is dropped rather than costing the agent its enrollment.
            if (source && !is_loggable_source(source)) {
                mdebug1("Ignoring an unprintable enrollment source for agent '%s'.", name);
                source = NULL;
            }

            // A token id of the wrong shape is "not found" (9022), not a JSON error: the caller
            // presented a credential and the answer is that no such credential exists. Checked on
            // both roles so a worker never forwards garbage to the master.
            if (token_id && !is_token_id(token_id)) {
                ierror = ETOKENNOTFOUND;
                goto fail;
            }

            // Re-enrollment (#38993): `reenroll` = {"kid": <the agent's id>, "bearer": <its wazuh-enroll+jwt>}.
            // remoted forwards the bearer unverified -- the secret that signs it lives in the master's
            // global.db and nowhere else -- so the master judges it (local_reenroll()). Malformed, or combined
            // with another credential or a caller-chosen identity, it is 9027: the caller presented a
            // credential and that credential is not acceptable. Checked on both roles, so a worker never
            // forwards garbage to the master.
            if (item = cJSON_GetObjectItem(arguments, "reenroll"), item && !cJSON_IsNull(item)) {
                if (!cJSON_IsObject(item) || token_id || id || key ||
                    get_optional_string_arg(item, "kid", &reenroll_kid) < 0 || !reenroll_kid || !*reenroll_kid ||
                    !OS_IsValidID(reenroll_kid) ||
                    get_optional_string_arg(item, "bearer", &reenroll_bearer) < 0 || !reenroll_bearer || !*reenroll_bearer ||
                    strlen(reenroll_bearer) > REENROLL_BEARER_MAX_CHARS) {
                    ierror = EREENROLLINVALID;
                    goto fail;
                }
            }

            if (force = cJSON_GetObjectItem(arguments, "force"), force) {
                if (item = cJSON_GetObjectItem(force, "enabled"), !item) {
                    ierror = EJSON;
                    goto fail;
                }
                force_options.enabled = (bool)item->valueint;

                if (item = cJSON_GetObjectItem(force, "key_mismatch"), !item) {
                    ierror = EJSON;
                    goto fail;
                }
                force_options.key_mismatch = (bool)item->valueint;

                if (disconnected_time = cJSON_GetObjectItem(force, "disconnected_time"), !disconnected_time) {
                    ierror = EJSON;
                    goto fail;
                }

                if (item = cJSON_GetObjectItem(disconnected_time, "enabled"), !item) {
                    ierror = EJSON;
                    goto fail;
                }
                force_options.disconnected_time_enabled = (bool)item->valueint;

                item = cJSON_GetObjectItem(disconnected_time, "value");
                if(cJSON_IsNumber(item)) {
                    force_options.disconnected_time = item->valueint;
                }
                else if (!cJSON_IsString(item) || get_time_interval(item->valuestring, &force_options.disconnected_time)) {
                    ierror = EJSON;
                    goto fail;
                }

                item = cJSON_GetObjectItem(force, "after_registration_time");
                if(cJSON_IsNumber(item)) {
                    force_options.after_registration_time = item->valueint;
                }
                else if (!cJSON_IsString(item) || get_time_interval(item->valuestring, &force_options.after_registration_time)) {
                    ierror = EJSON;
                    goto fail;
                }
            }

            if (config.worker_node) {
                if (id || key) {
                    // An admin/restore-style add (the server API; self-enrollment never
                    // sends these). No cluster RPC can honor a caller-chosen id/key on a worker,
                    // and local_add_clustered() has no parameters for them -- forwarding anyway
                    // would report success having created a DIFFERENT agent than was asked for.
                    ierror = ENOMASTER;
                    goto fail;
                }
                // Self-enrollment shape. force is ignored for workers, as on port 1515: the master
                // assigns the ID, generates the key, and decides force-replace itself. The address
                // travels in its registered form, which is also what this node answers with.
                char registered_ip[IPSIZE + 1] = {0};
                if (strcmp(ip, "any")) {
                    if (w_auth_registered_ip(ip, registered_ip, sizeof(registered_ip)) != 0) {
                        mwarn("Not valid IP '%s'", ip);
                        ierror = ENOIP;
                        goto fail;
                    }
                    ip = registered_ip;
                }
                response = local_add_clustered(name, ip, groups, key_hash, token_id, reenroll_kid, reenroll_bearer, source, deadline_ms);
            } else if (reenroll_kid) {
                // force is irrelevant here: nothing is replaced, the agent's own entry is rotated in place,
                // and the secret already proved the caller IS that agent. `groups` is not passed: a
                // re-enrollment keeps the groups of the existing record.
                response = local_reenroll(reenroll_kid, reenroll_bearer, name, ip, deadline_ms);
            } else {
                if (token_id) {
                    // Reserve the use BEFORE the agent exists: adding first and finding the token
                    // exhausted would leave an agent to roll back. The reservation is undone below
                    // when local_add() refuses, so a duplicate name never burns a use.
                    etoken_store_reload_if_changed();
                    switch (etoken_store_consume(token_id, time(NULL))) {
                    case ETOKEN_USE_OK:
                        break;
                    case ETOKEN_USE_EXPIRED:
                        ierror = ETOKENEXPIRED;
                        goto fail;
                    case ETOKEN_USE_EXHAUSTED:
                        ierror = ETOKENEXHAUSTED;
                        goto fail;
                    case ETOKEN_USE_NOT_FOUND:
                    default:
                        ierror = ETOKENNOTFOUND;
                        goto fail;
                    }
                }
                response = local_add_ex(id, name, ip, groups, key, key_hash, force ? &force_options : &config.force_options,
                                        source, !legacy, deadline_ms);
                if (token_id) {
                    cJSON *err = response ? cJSON_GetObjectItem(response, "error") : NULL;
                    // Every path closes the reservation: committed when the agent was created, given
                    // back otherwise -- including the one where local_add() produces no response at
                    // all, which used to burn the use and leave the caller nothing to retry with.
                    // The NULL check is redundant with cJSON_IsNumber(), which refuses NULL: it is
                    // there because the static analyzer does not model that (same as `j_secret` below).
                    if (err != NULL && cJSON_IsNumber(err) && err->valueint == 0) {
                        unsigned int uses = 0;
                        unsigned int max_uses = 0;

                        if (etoken_store_commit(token_id, &uses, &max_uses) == 0) {
                            // Not "consumed": a token allows unlimited uses unless minted with max_uses
                            if (max_uses == 0) {
                                minfo("Enrollment token '%s' used by agent '%s' (%u/unlimited).", token_id, name, uses);
                            } else {
                                minfo("Enrollment token '%s' used by agent '%s' (%u/%u).", token_id, name, uses, max_uses);
                            }
                        } else {
                            // Revoked and purged while the enrollment was in flight: the use still happened
                            minfo("Enrollment token '%s' used by agent '%s'.", token_id, name);
                        }
                    } else {
                        etoken_store_release(token_id);
                    }
                }
            }

            os_free(groups);
        } else if (!strcmp(function->valuestring, "remove")) {
            cJSON *item;
            int purge;

            if (config.worker_node) {
                ierror = ENOMASTER;
                goto fail;
            }

            if (arguments = cJSON_GetObjectItem(request, "arguments"), !arguments) {
                ierror = ENOARGUMENT;
                goto fail;
            }

            // cJSON_IsString(): local_remove() passes this straight to OS_IsAllowedID().
            if (item = cJSON_GetObjectItem(arguments, "id"), !cJSON_IsString(item)) {
                ierror = ENOID;
                goto fail;
            }

            purge = cJSON_IsTrue(cJSON_GetObjectItem(arguments, "purge"));

            response = local_remove(item->valuestring, purge);
        } else if (!strcmp(function->valuestring, "get")) {
            cJSON *item;

            if (config.worker_node) {
                ierror = ENOMASTER;
                goto fail;
            }

            if (arguments = cJSON_GetObjectItem(request, "arguments"), !arguments) {
                ierror = ENOARGUMENT;
                goto fail;
            }

            // cJSON_IsString(): local_get() passes this straight to OS_IsAllowedID().
            if (item = cJSON_GetObjectItem(arguments, "id"), !cJSON_IsString(item)) {
                ierror = ENOID;
                goto fail;
            }

            response = local_get(item->valuestring);
        } else if (!strcmp(function->valuestring, "token_create")) {
            // Minting writes the store, and only the master writes it (T8): a worker answers the
            // same 9015 as every other write it cannot perform. Checked before parsing the
            // arguments so a worker never reads the listener certificate for nothing.
            if (config.worker_node) {
                ierror = ENOMASTER;
                goto fail;
            }
            if (arguments = cJSON_GetObjectItem(request, "arguments"), !arguments) {
                ierror = ENOARGUMENT;
                goto fail;
            }
            etoken_store_reload_if_changed();
            if (response = local_token_create(arguments, &ierror), !response) {
                goto fail;
            }
        } else if (!strcmp(function->valuestring, "token_list")) {
            // Read-only, so any node answers from its replica (a worker sees what the cluster synced).
            etoken_store_reload_if_changed();
            response = local_token_list();
        } else if (!strcmp(function->valuestring, "token_revoke")) {
            if (config.worker_node) {
                ierror = ENOMASTER;
                goto fail;
            }
            if (arguments = cJSON_GetObjectItem(request, "arguments"), !arguments) {
                ierror = ENOARGUMENT;
                goto fail;
            }
            etoken_store_reload_if_changed();
            if (response = local_token_revoke(arguments, &ierror), !response) {
                goto fail;
            }
        } else if (!strcmp(function->valuestring, "token_purge")) {
            // Writes the store like the other two, so the same 9015 on a worker; the workers get
            // the pruned file from the cluster sync. `arguments` is optional here: without it the
            // purge is the harmless one (dead tokens), and emptying the store always takes an
            // explicit scope.
            if (config.worker_node) {
                ierror = ENOMASTER;
                goto fail;
            }
            arguments = cJSON_GetObjectItem(request, "arguments");
            etoken_store_reload_if_changed();
            if (response = local_token_purge(arguments, &ierror), !response) {
                goto fail;
            }
        } else {
            // A valid string, but none of the verbs above. Without this branch no handler ran and
            // the !response check below reported 9001 "Internal error" -- blaming the manager for
            // the caller's typo.
            ierror = ENOFUNCTION;
            goto fail;
        }

        if (!response) {
            merror("at local_dispatch(): response is null.");
            ierror = EINTERNAL;
            goto fail;
        }
        else {
            output = cJSON_PrintUnformatted(response);
            cJSON_Delete(response);
        }

        cJSON_Delete(request);
    } else {
        // Read configuration commands
        authcom_dispatch(input,&output);
    }

    return output;

fail:
    // No "ERROR" in the text: the logger already prints the level, and "ERROR: ERROR 9022: ..." read
    // as a stutter. The level follows whose fault the refusal is, not the fact that it is one.
    local_log_refusal(ierror);
    response = local_create_error_response(ERRORS[ierror].code, ERRORS[ierror].message);
    output = cJSON_PrintUnformatted(response);
    cJSON_Delete(response);
    cJSON_Delete(request);
    os_free(groups);
    return output;
}

cJSON* local_add(const char *id,
                 const char *name,
                 const char *ip,
                 const char *groups,
                 const char *key,
                 const char *key_hash,
                 authd_force_options_t *force_options,
                 const char *source) {
    /* No deadline: port 1515 has no caller budget behind it. */
    return local_add_ex(id, name, ip, groups, key, key_hash, force_options, source, true, 0);
}

STATIC cJSON* local_add_ex(const char *id,
                           const char *name,
                           const char *ip,
                           const char *groups,
                           const char *key,
                           const char *key_hash,
                           authd_force_options_t *force_options,
                           const char *source,
                           bool issue_secret,
                           int64_t deadline_ms) {
    int index;
    cJSON *response = NULL;
    int ierror;
    char *ip_result = NULL;
    char *name_result = NULL;
    keyentry *ip_holder = NULL;
    keyentry *name_holder = NULL;
    w_auth_holders_t holders;
    char _ip[IPSIZE + 1] = {0};
    char peer_ip[IPSIZE + 1] = {0};
    char reenroll_secret[AGENT_REENROLL_SECRET_HEX_CHARS + 1] = {0};
    char canonical_id[12] = {0}; /* fits any int, AGENT_INSERT_ID_MAX included */
    long long journal_seq = 0;
    bool warn = false;

    mdebug2("add(%s)", name);

    memset(&holders, 0, sizeof(holders));
    /* Set by remoted (POST /enroll) and by a worker's authd (port 1515) to the address the request comes
     * from; absent on a request the API or the CLI makes. It identifies the agent only where agents are
     * registered by their source address: without use_source_ip it may be a balancer's, and says nothing. */
    holders.peer_ip = w_auth_peer_ip(source, peer_ip, sizeof(peer_ip));

    /* FIRST, ahead of the purge check below and of mutex_keys: a caller-supplied id must be within
     * [1, AGENT_INSERT_ID_MAX], and rejecting one outside it costs nothing. Reaching
     * purge_is_pending() with it would spend a wazuh-db round trip -- on the request thread -- to
     * ask whether an id that cannot be inserted owes a deletion. The cap keeps an inserted id from
     * pushing the id counter, which never goes back, past the eight-digit ids agents accept.
     *
     * Returns rather than `goto fail`, like the purge check: fail: unlocks mutex_keys, which is not
     * held yet. */
    if (id && !OS_IsValidAgentInsertID(id)) {
        return local_create_error_response(ERRORS[EINVALIDID].code, ERRORS[EINVALIDID].message);
    }

    /* An agent id is a string, and "0001" and "001" would be two identities for one number: remoted's
     * keystore resolves both to the same agent, but the agent claims (and the indexer stores) the
     * canonical "001", and every check below matches by string. So a caller-supplied id is stored in
     * its canonical spelling, before the purge and duplicate checks look at it. */
    if (id) {
        if (OS_CanonicalAgentInsertID(id, canonical_id, sizeof(canonical_id)) != 0) {
            return local_create_error_response(ERRORS[EINVALIDID].code, ERRORS[EINVALIDID].message);
        }
        id = canonical_id;
    }

    /* An explicitly chosen id is the one case where the caller can land on an id whose previous
     * owner is still being cleaned up. Both this check and the duplicate-ID one below refuse
     * instead of reassigning it, because the pending purge matches by agent id and would delete the
     * NEW agent's documents -- and nothing in a state document lets the purge tell the two owners
     * apart.
     *
     * Refusing rather than cancelling the purge is deliberate: a queued purge always runs. The
     * caller is told to come back, which for a migration script is a retry, not a data loss.
     *
     * BEFORE mutex_keys, and that placement is the point: once authd has handed a deletion off, the
     * only authority on it is the manager-task row, so this can block for up to authd.wdb_timeout.
     * mutex_keys is the lock the writer thread and every enrollment take, so holding it across that
     * query would let a slow wazuh-db stall enrollment -- the exact wedge the deletion redesign
     * exists to remove. Nothing here reads the keystore, so there is nothing to serialise.
     *
     * A request that has to read the row of the agent it collides with comes back HERE, not to the lock:
     * that read happens with mutex_keys released, for as long as wazuh-db takes, and what the two checks
     * below established before it may no longer hold after it. */
again:
    if (id && purge_is_pending(id)) {
        mwarn("Agent ID '%s' still has a pending deletion, rejecting the insertion.", id);
        return local_create_error_response(ERRORS[EPENDINGPURGE].code, ERRORS[EPENDINGPURGE].message);
    }

    /* Phase 0 of the identity journal, and it has to be HERE, before anything is mutated: a
     * duplicate name or IP resolved by <force> deletes the previous agent once the checks below have
     * admitted the request (w_auth_remove_replaced_agent() -> add_remove() + OS_DeleteKey()), so a
     * refusal discovered after that point would answer 9031 with that agent already destroyed and
     * queued for the indexer purge.
     * The deletion path already reasons this way one line into the same function -- see
     * purge_backlog_full() -- and this is its twin for credentials. */
    if (identity_journal_full()) {
        return local_create_error_response(ERRORS[EIDENTITYUNRECORDED].code, ERRORS[EIDENTITYUNRECORDED].message);
    }

    w_mutex_lock(&mutex_keys);

    /* Same reason as the rotation path: the duplicate and force checks above can wait on wazuh-db,
     * and then on this lock. A first enrollment applied past its caller's deadline registers an
     * agent the caller never learns about, whose retry is then refused as a duplicate and whose
     * single-use token is spent. Refusing here mutates nothing, and the caller gives the token use
     * back because the response carries an error. */
    if (deadline_has_passed(deadline_ms)) {
        log_discarded_late(name, NULL);
        ierror = EREENROLLLATE;
        goto fail;
    }

    /* The same question again, from memory only, now that the keystore is locked: a deletion of
     * this very id could have been admitted between the check above and this lock, and add_remove()
     * reserves the id under mutex_keys. The expensive half is not repeated -- a row that reached a
     * terminal status a moment ago cannot have become outstanding again. */
    if (id && purge_is_pending_locally(id)) {
        mwarn("Agent ID '%s' was deleted while the insertion was being validated, rejecting it.", id);
        ierror = EPENDINGPURGE;
        goto fail;
    }

    /* Check if groups are valid to be aggregated */
    if (groups) {
        if (OS_SUCCESS != w_auth_validate_groups(groups, NULL)) {
            ierror = EINVGROUP;
            goto fail;
        }
    }

    /* A caller-supplied key must already have the shape remoted will accept (64 lowercase hex chars
     * -> the agent's 32-byte HS256 key). Anything else would be stored fine and then rejected on
     * every request as an unusable key, which is far harder to diagnose than refusing it here. */
    if (key && !OS_IsValidAgentKey(key)) {
        ierror = EINVALIDKEY;
        goto fail;
    }

    /* Every refusal below is decided BEFORE anything is removed. A replacement is a deletion, so
     * judging the IP holder and removing it before the name check ran let a request carrying one
     * agent's IP and another agent's name delete the first and then be refused for the second: an
     * agent gone, and nothing added in its place. The duplicate IP and name checks only judge their
     * holders; both are removed together once the request is admitted, right before the new agent is
     * added. The pointers stay valid in between: mutex_keys is held throughout, and OS_DeleteKey()
     * moves entry pointers, never the entries they point to. */

    // Check for duplicate ID
    if (id && (index = OS_IsAllowedID(&keys, id), index >= 0)) {
        /* NOT replaced, even when force would allow it: replacing by the SAME id queues a purge for
         * an id that gets a new owner in this very operation. The agent has to be deleted first,
         * and its purge has to finish, before the id can be reused.
         *
         * This branch does not call w_auth_check_replace_agent(): it refuses, it never replaces. */
        mwarn("Duplicate ID '%s', rejecting the insertion: delete the agent and let its deletion "
              "finish before reusing the ID.", id);
        ierror = EDUPID;
        goto fail;
    }

    /* Nor the id of an agent whose client.keys line was left out for its address: that agent is still
     * registered, and its state would be purged as the new owner's. */
    if (id && OS_IsSkippedKey(&keys, id, NULL)) {
        mwarn("Duplicate ID '%s', rejecting the insertion: it belongs to an agent registered with an address "
              "that is not valid. Fix or remove its line in the keys file first.", id);
        ierror = EDUPID;
        goto fail;
    }

    /* The address in the form it is registered in: the IP tree is keyed by the bare address, so a host
     * written "/32", "/128" or "/255.255.255.255" has to be looked up (and stored, and answered) without
     * its mask, or it would land next to the agent already there. */
    if (strcmp(ip, "any")) {
        if (w_auth_registered_ip(ip, _ip, sizeof(_ip)) != 0) {
            mwarn("Not valid IP '%s'", ip);
            ierror = ENOIP;
            goto fail;
        }
    } else {
        strncpy(_ip, ip, IPSIZE);
    }

    /* Check for a duplicate IP and a duplicate name. The force rules need the row of the agent that holds
     * them, which lives in wazuh-db and is NOT read here: this is under mutex_keys, the lock the writer
     * and every enrollment take, and wazuh-db answers when it can. The holders are judged with the rows
     * this request has already read; when one is missing, the lock is released, the row is read and the
     * request starts over, looking the holders up again since they may have changed meanwhile. */
    switch (w_auth_judge_holders(_ip, name, key_hash, force_options, &holders, &ip_holder, &name_holder,
                                 &ip_result, &name_result, &warn)) {
    case W_AUTH_ADMIT:
        break;

    case W_AUTH_REFUSE_IP:
        // Throttled, like the port-1515 refusal: a retrying agent repeats it at its own rate.
        w_auth_log_client_rejection(!warn, "Duplicate IP '%s', rejecting enrollment. %s", _ip, ip_result);
        ierror = EDUPIP;
        goto fail;

    case W_AUTH_REFUSE_NAME:
        w_auth_log_client_rejection(!warn, "Duplicate name '%s', rejecting enrollment. %s", name, name_result);
        ierror = EDUPNAME;
        goto fail;

    case W_AUTH_NEED_ROW:
        /* Decided while the lock is still held, so the refusal leaves through `fail:` like any other. */
        if (w_auth_holders_exhausted(&holders)) {
            if (holders.wanted_role == W_AUTH_HOLDER_IP) {
                w_auth_log_client_rejection(true, "Duplicate IP '%s', rejecting enrollment. "
                                            "The agent holding it could not be confirmed while it was being checked.", _ip);
                ierror = EDUPIP;
            } else {
                w_auth_log_client_rejection(true, "Duplicate name '%s', rejecting enrollment. "
                                            "The agent holding it could not be confirmed while it was being checked.", name);
                ierror = EDUPNAME;
            }
            goto fail;
        }

        w_mutex_unlock(&mutex_keys);
        os_free(ip_result);
        os_free(name_result);
        w_auth_holders_read(&holders);
        goto again;
    }

    /* The per-agent re-enrollment secret (#38993), generated BEFORE the key so a CSPRNG failure leaves
     * nothing to undo: it never goes to client.keys -- the writer persists it in global.db and this one
     * answer hands it to the agent -- and an agent without one could never re-enroll, so the enrollment
     * is refused the same way a failed key generation is (no weaker generator to fall back to). */
    if (issue_secret && OS_NewReenrollSecret(reenroll_secret, sizeof(reenroll_secret)) != 0) {
        ierror = EKEY;
        goto fail;
    }

    /* The journal's room, asked again now that nothing can take it: entries are only appended under
     * mutex_keys. The check ahead of the lock may be as old as a wazuh-db round trip by now, and finding
     * the journal full after the agents below are removed would refuse the request with them gone. */
    if (issue_secret && (ip_holder || name_holder) && identity_journal_full()) {
        ierror = EIDENTITYUNRECORDED;
        goto fail;
    }

    /* A replacement that needs an automatic ID is refused while the agents it replaces are still
     * there: removing them does not give an ID back. */
    if (!id && (ip_holder || name_holder) && OS_AUTOMATIC_ID_EXHAUSTED(&keys)) {
        merror("Unable to add agent: %s. No automatic agent ID is left (the last one is %d).", name, AGENT_ID_MAX);
        ierror = EIDEXHAUSTED;
        goto fail;
    }

    /* Admitted: only now are the replaced agents removed. Removing them first also keeps the agent
     * limit below from counting the entries this request replaces. */
    if (ip_holder) {
        minfo("Duplicate IP '%s'. %s", _ip, ip_result);
        w_auth_remove_replaced_agent(ip_holder);
    }
    if (name_holder) {
        minfo("Duplicate name. %s", name_result);
        w_auth_remove_replaced_agent(name_holder);
    }

    index = OS_AddNewAgent(&keys, id, name, _ip, key, config.max_agents);
    if (index == OS_ADDAGENT_LIMIT_REACHED) {
        merror("Unable to add agent: %s. Agent limit (%u) reached.", name, config.max_agents);
        ierror = EAGLIM;
        goto fail;
    }
    if (index == OS_ADDAGENT_ID_EXHAUSTED) {
        merror("Unable to add agent: %s. No automatic agent ID is left (the last one is %d).", name, AGENT_ID_MAX);
        ierror = EIDEXHAUSTED;
        goto fail;
    }
    if (index < 0) {
        ierror = EKEY;
        goto fail;
    }

    /* An id chosen by the caller may have belonged to another agent: the rows other requests have read
     * for it no longer describe its holder. */
    if (id) {
        w_auth_id_reuse_note();
    }

    /* The credential goes on the record BEFORE it is handed out (issue #39078, H03). The id is not
     * known any earlier -- OS_AddNewAgent() assigns it when the request brings none -- so this is
     * the first point at which the entry can be written. A failure undoes the addition in memory,
     * exactly as the 1515 path does when its answer never reaches the agent (main-server.c), and
     * the caller is told: an agent whose secret nothing durable holds could never re-enroll. */
    char assigned_id[16] = {0};
    strncpy(assigned_id, keys.keyentries[index]->id, sizeof(assigned_id) - 1);

    /* Without a secret there is nothing the agent could not get back by enrolling again, which is how
     * the port-1515 path has always worked: no journal entry, as there. */
    if (issue_secret && !identity_journal_append(assigned_id, name, _ip, keys.keyentries[index]->raw_key,
                                                 reenroll_secret, false, &journal_seq)) {
        // Its own copy of the id: OS_DeleteKey() frees the entry this would otherwise point into.
        OS_DeleteKey(&keys, assigned_id, 1);
        ierror = EIDENTITYUNRECORDED;
        goto fail;
    }

    /* Add pending key to write */
    add_insert(keys.keyentries[index], groups, issue_secret ? reenroll_secret : NULL, journal_seq);
    write_pending = 1;
    w_cond_signal(&cond_pending);

    response = local_create_agent_response(keys.keyentries[index]->id, name, _ip, keys.keyentries[index]->raw_key,
                                           issue_secret ? reenroll_secret : NULL);
    w_mutex_unlock(&mutex_keys);
    OPENSSL_cleanse(reenroll_secret, sizeof(reenroll_secret));

    if (source) {
        minfo("Agent key generated for agent '%s' (requested by %s)", name, source);
    } else {
        minfo("Agent key generated for agent '%s' (requested locally)", name);
    }
    os_free(ip_result);
    os_free(name_result);
    return response;

fail:
    w_mutex_unlock(&mutex_keys);
    OPENSSL_cleanse(reenroll_secret, sizeof(reenroll_secret));
    response = local_create_error_response(ERRORS[ierror].code, ERRORS[ierror].message);
    os_free(ip_result);
    os_free(name_result);
    return response;
}

/* Whether the caller that sent this request has already stopped waiting for the answer. remoted
 * stamps the instant it will give up; past it, applying the request rotates credentials nobody can
 * receive and locks the agent out of its own re-enrollment.
 *
 * `deadline_ms <= 0` means "no deadline" and is tested first on purpose: every path that carries
 * none -- an older remoted, port 1515, the local socket, the Server API's own `add` -- must behave
 * exactly as it did before deadlines existed. */
static bool deadline_has_passed(int64_t deadline_ms) {
    return deadline_ms > 0 && w_get_epoch_ms() > deadline_ms;
}

/* Reports a 9032 on the node that decided it -- a worker that cut the request before forwarding it,
 * or the master under mutex_keys. Neither site goes through the dispatcher's fail path, where
 * local_log_refusal() would have logged it, so without this line the discard would be reported
 * nowhere. INFO, not WARNING: nothing is wrong with the request, and a caller cannot forge a passed
 * deadline -- only this manager being slower than the budget its caller gave it produces one.
 * Throttled with the other client-caused rejections, one reason per shape, so a sick node cannot
 * flood the log with one line per agent retrying. `kid` set means a re-enrollment. */
static void log_discarded_late(const char *name, const char *kid) {
    if (kid != NULL) {
        w_auth_log_client_rejection(true,
                                    "Re-enrollment of agent '%s' discarded: the deadline the request "
                                    "carried had already passed, so nothing was rotated.",
                                    kid);
    } else {
        w_auth_log_client_rejection(true,
                                    "Enrollment of '%s' discarded: the deadline the request carried "
                                    "had already passed, so no agent was registered.",
                                    name ? name : "");
    }
}

// Re-enrollment (#38993), master only: the agent named by `kid` keeps its id and gets a fresh key and a fresh
// re-enrollment secret, both rotated in place -- no removal, no purge, its documents survive.
static cJSON* local_reenroll(const char *kid, const char *bearer, const char *name, const char *ip, int64_t deadline_ms) {
    int index;
    int other;
    int ierror;
    int verdict;
    cJSON *response = NULL;
    cJSON *agent_info = NULL;
    cJSON *j_secret = NULL;
    char _ip[IPSIZE + 1] = {0};
    char new_key[AGENT_KEY_HEX_CHARS + 1] = {0};
    char new_secret[AGENT_REENROLL_SECRET_HEX_CHARS + 1] = {0};
    unsigned int generation = 0;
    long long journal_seq = 0;

    mdebug2("reenroll(%s)", kid);

    /* Before the database is even asked (issue #39078, H02). The row keeps saying the old secret until the
     * writer replaces it, so two requests carrying the same bearer would both verify and both rotate: two
     * valid answers for one agent, the first invalidated by the second. Reserving here means the second
     * request never gets to read that row. From this point every exit must release the reservation. */
    if (!w_reenroll_reserve(kid, &generation)) {
        mdebug1("Re-enrollment of agent '%s' refused: another rotation is already in flight.", kid);
        return local_create_error_response(ERRORS[EREENROLLINPROGRESS].code, ERRORS[EREENROLLINPROGRESS].message);
    }

    /* The credential first, and BEFORE mutex_keys for the reason purge_is_pending() runs there: this is a
     * wazuh-db round trip on the request thread, and the keystore lock is the one every enrollment and the
     * writer take. The row's reenroll_secret is the only thing that can authorise the request; no row, or a
     * row without one (a worker's mirror of client.keys, an agent enrolled over 1515, a global.db rebuilt
     * from client.keys -- see wm_database), and there is nothing to verify against: 9026. */
    agent_info = wdb_get_agent_info(atoi(kid), NULL);

    /* NULL is the query failing (wazuh-db answered an error, could not be reached, or sent something
     * unparsable), not a missing row: a missing row comes back as an empty array and is judged below.
     * 9026 is a verdict on the agent's identity, and the agent discards its secret on it, so a failure of
     * this manager must not be answered with it: 9001 (500) leaves the credential untouched and the agent
     * retries. wdbc_fail() like the read itself: debug during a shutdown, when wazuh-db closing under
     * the request is expected, error otherwise. */
    if (agent_info == NULL) {
        w_reenroll_abandon(kid);
        wdbc_fail("Re-enrollment of agent '%s' failed: its record could not be read from wazuh-db. Nothing was "
                  "rotated; the agent keeps its credentials and may retry.", kid);
        return local_create_error_response(ERRORS[EINTERNAL].code, ERRORS[EINTERNAL].message);
    }

    j_secret = cJSON_GetObjectItem(agent_info->child, "reenroll_secret");
    if (j_secret == NULL || !cJSON_IsString(j_secret) || !OS_IsValidReenrollSecret(j_secret->valuestring)) {
        cJSON_Delete(agent_info);
        w_reenroll_abandon(kid);
        mdebug1("Re-enrollment of agent '%s' refused: unknown agent or no re-enrollment credential on record.", kid);
        return local_create_error_response(ERRORS[EREENROLLUNKNOWN].code, ERRORS[EREENROLLUNKNOWN].message);
    }

    verdict = w_reenroll_verify(bearer, kid, j_secret->valuestring, (long)time(NULL), config.jwt_max_age, config.jwt_clock_skew);
    OPENSSL_cleanse(j_secret->valuestring, strlen(j_secret->valuestring));
    cJSON_Delete(agent_info);

    if (verdict != W_REENROLL_OK) {
        /* Debug, not warn: remoted forwards these bearers unverified, so anyone who can reach /enroll can make
         * this line fire at will. remoted's remoted.enroll.reenroll.* counters are the operator's view. */
        w_reenroll_abandon(kid);
        mdebug1("Re-enrollment of agent '%s' refused: %s.", kid,
                verdict == W_REENROLL_STALE ? "credential outside the accepted time window" : "invalid credential");
        ierror = verdict == W_REENROLL_STALE ? EREENROLLSTALE : EREENROLLINVALID;
        return local_create_error_response(ERRORS[ierror].code, ERRORS[ierror].message);
    }

    w_mutex_lock(&mutex_keys);

    /* Checked here rather than when the request arrives: everything above can take arbitrarily
     * long -- the wazuh-db read, and the wait for this very lock, which is longest precisely when
     * this node is the busy one whose answers get lost. Still before the journal append and
     * OS_DeleteKey below, so a refusal mutates nothing and exits through `fail:`, which releases
     * both the lock and the reservation. */
    if (deadline_has_passed(deadline_ms)) {
        log_discarded_late(name, kid);
        ierror = EREENROLLLATE;
        goto fail;
    }

    /* Belt and braces for the case the reservation alone does not cover: another rotation that was
     * ALREADY accepted when this request started may have completed while this one was verifying, which
     * makes the secret it verified against the previous generation's. The reservation would have been
     * free by then, so only the counter tells (issue #39078, H02). */
    if (w_reenroll_generation(kid) != generation) {
        ierror = EREENROLLINPROGRESS;
        goto fail;
    }

    /* The row said yes; the keystore has the last word (the agent may have been deleted since, or the row
     * may be wazuh-db's alone). */
    if (index = OS_IsAllowedID(&keys, kid), index < 0) {
        ierror = EREENROLLUNKNOWN;
        goto fail;
    }

    /* A re-enrollment keeps the groups of the existing record: the request's `groups` are neither
     * applied nor checked here (the agent re-sends its configured ones, and an operator changes an
     * agent's groups through the API's group assignment). */

    /* The body's name/ip replace the record's, checked against every OTHER agent -- the entry being rotated
     * may keep its own. No force rules: nothing is replaced, and the secret already proved this caller IS
     * the agent. */
    if (strcmp(ip, "any")) {
        // The registered form, as local_add() checks it: a full-length mask is the bare address.
        if (w_auth_registered_ip(ip, _ip, sizeof(_ip)) != 0) {
            mwarn("Not valid IP '%s'", ip);
            ierror = ENOIP;
            goto fail;
        }

        if (other = OS_IsAllowedIP(&keys, _ip), other >= 0 && other != index) {
            mdebug1("Re-enrollment of agent '%s' refused: IP '%s' belongs to agent '%s'.", kid, _ip, keys.keyentries[other]->id);
            ierror = EDUPIP;
            goto fail;
        }
    } else {
        strncpy(_ip, ip, IPSIZE);
    }

    if (other = OS_IsAllowedName(&keys, name), other >= 0 && other != index) {
        mdebug1("Re-enrollment of agent '%s' refused: name '%s' belongs to agent '%s'.", kid, name, keys.keyentries[other]->id);
        ierror = EDUPNAME;
        goto fail;
    }

    /* Both credentials BEFORE the keystore is touched: a CSPRNG failure then leaves the agent exactly as it
     * was, instead of deleted and not re-added. */
    if (OS_NewAgentKey(new_key, sizeof(new_key)) != 0 || OS_NewReenrollSecret(new_secret, sizeof(new_secret)) != 0) {
        merror("Unable to rotate the credentials of agent '%s': the CSPRNG (RAND_bytes) failed.", kid);
        ierror = EKEY;
        goto fail;
    }

    /* On the record BEFORE the keystore is touched (issue #39078, H03), which is what makes a failure here a
     * plain rejection: nothing has been mutated and nothing has been answered, so the agent keeps the credentials
     * it already had and may try again. The entry carries the NEW credential -- the one the answer is about to
     * hand out -- because that is what the database will owe if the writer cannot reach it. */
    if (!identity_journal_append(kid, name, _ip, new_key, new_secret, true, &journal_seq)) {
        ierror = EIDENTITYUNRECORDED;
        goto fail;
    }

    /* The rotation itself: delete + add under the same lock, so no reader ever sees the id missing. purge = 1:
     * no `!id` removal marker is kept (the id is not being retired), and add_remove() is not called -- no
     * wdb_remove_agent(), no deletion task, no indexer purge. The writer persists this as an UPDATE of the
     * agent's row (add_rotate()), never as an insert. */
    if (OS_DeleteKey(&keys, kid, 1) < 0) {
        ierror = EINTERNAL;
        goto fail;
    }
    /* max_agents 0: the count did not grow, and the limit must not refuse an agent that already counted. */
    index = OS_AddNewAgent(&keys, kid, name, _ip, new_key, 0);
    if (index < 0) {
        /* Not reachable with a validated ip and an explicit key (OS_AddKey() only fails on the ip); logged as
         * loudly as it deserves, since the entry is gone from memory until the next client.keys reload. */
        merror("Unable to re-add agent '%s' to the keystore after rotating its credentials.", kid);
        ierror = EINTERNAL;
        goto fail;
    }

    /* The reservation stays taken from here on: it is the writer that releases it, and only when the
     * new credentials are in the database. Until then the agent's row still names the previous secret,
     * so anything that verified against it must not be allowed to rotate again */
    add_rotate(keys.keyentries[index], new_secret, journal_seq);
    write_pending = 1;
    w_cond_signal(&cond_pending);

    response = local_create_agent_response(kid, name, _ip, new_key, new_secret);
    w_mutex_unlock(&mutex_keys);
    OPENSSL_cleanse(new_key, sizeof(new_key));
    OPENSSL_cleanse(new_secret, sizeof(new_secret));

    minfo("Agent '%s' (id '%s') re-enrolled: key and re-enrollment secret rotated.", name, kid);
    return response;

fail:
    w_mutex_unlock(&mutex_keys);
    /* Only the two "not reachable" keystore failures can get here with the transition already journaled, and
     * leaving the entry would make the writer apply a credential the agent was never told. */
    if (journal_seq > 0) {
        identity_journal_drop(&journal_seq, 1);
    }
    /* Nothing was handed out on this path, so the agent is free to try again at once */
    w_reenroll_abandon(kid);
    OPENSSL_cleanse(new_key, sizeof(new_key));
    OPENSSL_cleanse(new_secret, sizeof(new_secret));
    return local_create_error_response(ERRORS[ierror].code, ERRORS[ierror].message);
}

// Forward an "add" request to the master node over the cluster (worker nodes only)
cJSON* local_add_clustered(const char *name, const char *ip, const char *groups, const char *key_hash, const char *token_id,
                           const char *reenroll_kid, const char *reenroll_bearer, const char *source,
                           int64_t deadline_ms) {
    char *new_id = NULL;
    char *new_key = NULL;
    char *new_secret = NULL;
    char err_response[OS_SIZE_2048] = {0};
    int master_error_code = 0;
    int result;
    cJSON *response = NULL;

    mdebug2("add_clustered(%s)", name);

    /* A request whose deadline has already gone by is refused here, without spending a cluster
     * round trip on an answer nobody can receive -- a re-enrollment and a first enrollment alike. The
     * master would refuse either, and a first one applied late registers an agent its caller never
     * learns about. Checked with no tolerance: the deadline was stamped by this node's remoted, on
     * this node's clock, so the tolerance (which is for the master's clock) has nothing to absorb
     * here, and adding it to a request this node already knows is late would only widen the window
     * in which the master can still apply it. The caller's retry carries a fresh deadline. */
    if (deadline_has_passed(deadline_ms)) {
        log_discarded_late(name, reenroll_kid);
        return local_create_error_response(ERRORS[EREENROLLLATE].code, ERRORS[EREENROLLLATE].message);
    }

    /* Only if there is a deadline: adding the tolerance to a 0 would turn "no deadline" into an
     * instant after 1970, and the master would then refuse every enrollment that reaches it
     * without one -- among them the ones the Server API creates. */
    if (deadline_ms > 0) {
        deadline_ms += (int64_t)config.enroll_deadline_tolerance * 1000;
    }
    // Debug: anyone who can reach the worker's enrollment endpoints fires it at will, and what matters is
    // logged anyway: the master logs the agent it adds, and this node the master's refusal, below.
    mdebug1("Dispatching enrollment request to master node");

    result = w_request_agent_add_clustered(err_response, name, ip, groups, key_hash,
                                            &new_id, &new_key, &new_secret, NULL, NULL, token_id, reenroll_kid, reenroll_bearer,
                                            source, deadline_ms, &master_error_code);

    if (result == 0) {
        // The master's re-enrollment secret travels through untouched (#38993); a master that predates
        // it hands back none, and this node then answers without the field, as before.
        response = local_create_agent_response(new_id, name, ip, new_key, new_secret && *new_secret ? new_secret : NULL);
    } else if (master_error_code > 0) {
        // A well-formed business rejection: surface the master's exact code so the bridge can map
        // it precisely. Drop the "ERROR: " prefix w_parse_agent_add_response() always adds -- the
        // numeric code already says as much.
        const char *message = err_response;
        if (!strncmp(message, "ERROR: ", 7)) {
            message += 7;
        }

        // The master's own discard past the deadline is INFO there, throttled (log_discarded_late()); relayed
        // at warning here it would be one line per forwarded request -- every request, when the master's
        // clock runs ahead of this node's -- among them answers its remoted had already stopped waiting
        // for. Throttled in a shape of its own: apart from this node's own discards (log_discarded_late()),
        // which mean this node was the slow one, and from port 1515's "Error %d: %s." relay.
        // And the master's own verdict on a re-enrollment bearer is debug there (local_reenroll(): remoted
        // forwards it unverified, so anyone who can reach /enroll fires it at will), and so is "rotation in
        // flight"; relaying them at warning would make this node the one that can be made to fill its log.
        if (master_error_code == ERRORS[EREENROLLLATE].code) {
            if (reenroll_kid != NULL) {
                w_auth_log_client_rejection(true,
                                            "Re-enrollment of agent '%s' discarded by the master node: the deadline "
                                            "had already passed on its clock. If this repeats, check that the "
                                            "clocks of both nodes agree.",
                                            reenroll_kid);
            } else {
                w_auth_log_client_rejection(true,
                                            "Enrollment of '%s' discarded by the master node: the deadline had "
                                            "already passed on its clock. If this repeats, check that the clocks "
                                            "of both nodes agree.",
                                            name ? name : "");
            }
        } else if (master_error_code == ERRORS[EREENROLLUNKNOWN].code || master_error_code == ERRORS[EREENROLLINVALID].code ||
            master_error_code == ERRORS[EREENROLLSTALE].code || master_error_code == ERRORS[EREENROLLINPROGRESS].code) {
            mdebug1("Error %d: %s.", master_error_code, message);
        } else {
            // Throttled like the master's own line for it: the requester decides how often this happens.
            w_auth_log_client_rejection(false, "Error %d: %s.", master_error_code, message);
        }
        response = local_create_error_response(master_error_code, message);
    } else {
        // Transport failure, or an unparseable response: either way, no clean answer.
        merror("Error %d: %s.", ERRORS[ENOMASTERCOMM].code, ERRORS[ENOMASTERCOMM].message);
        response = local_create_error_response(ERRORS[ENOMASTERCOMM].code, ERRORS[ENOMASTERCOMM].message);
    }

    os_free(new_id);
    os_free(new_key);
    if (new_secret) {
        OPENSSL_cleanse(new_secret, strlen(new_secret));
    }
    os_free(new_secret);
    return response;
}

// Remove an agent
cJSON* local_remove(const char *id, int purge) {
    int index;
    cJSON *response = NULL;

    mdebug2("local_remove(id='%s', purge=%d)", id, purge);

    w_mutex_lock(&mutex_keys);

    if (index = OS_IsAllowedID(&keys, id), index < 0 && !OS_IsSkippedKey(&keys, id, NULL)) {
        mdebug1("Error %d: %s.", ERRORS[ENOAGENT].code, ERRORS[ENOAGENT].message);
        response = local_create_error_response(ERRORS[ENOAGENT].code, ERRORS[ENOAGENT].message);
    } else if (index < 0 && purge_backlog_full()) {
        mwarn("Error %d: %s.", ERRORS[EDELETEBACKLOG].code, ERRORS[EDELETEBACKLOG].message);
        response = local_create_error_response(ERRORS[EDELETEBACKLOG].code, ERRORS[EDELETEBACKLOG].message);
    } else if (index < 0) {
        /* An agent whose client.keys line was left out for its address: it is not in the key store, yet
         * it is registered, listed and holds state, so it is deleted like any other. Its line goes and
         * the same removal is queued, built from what the line says. */
        char name[OS_SIZE_512] = "";
        char ip[OS_SIZE_512] = "";
        os_ip skipped_ip = { .ip = ip };
        keyentry skipped = { .id = (char *)id, .name = name, .ip = &skipped_ip };

        OS_DeleteSkippedKey(&keys, id, purge, name, sizeof(name), ip, sizeof(ip));
        minfo("Agent '%s' (%s) deleted (requested locally)", id, name);
        add_remove(&skipped);
        write_pending = 1;
        w_cond_signal(&cond_pending);
        response = local_create_agent_delete_response();
    } else if (purge_backlog_full()) {
        /* PHASE 0, and it has to be here rather than anywhere later.
         *
         * One line below, add_remove() and OS_DeleteKey() have run: the agent is out of the
         * in-memory keystore and this function is about to answer "deleted". From that point there
         * is nothing left to refuse and nobody to tell, which is why the old code -- discovering
         * the overflow in the writer -- could only choose between dropping the purge silently and
         * logging it while the documents were orphaned. Refusing the REQUEST leaves the agent
         * exactly as it was, and the caller can retry. */
        mwarn("Error %d: %s.", ERRORS[EDELETEBACKLOG].code, ERRORS[EDELETEBACKLOG].message);
        response = local_create_error_response(ERRORS[EDELETEBACKLOG].code, ERRORS[EDELETEBACKLOG].message);
    } else {
        minfo("Agent '%s' (%s) deleted (requested locally)", id, keys.keyentries[index]->name);
        /* Add pending key to write */
        add_remove(keys.keyentries[index]);
        OS_DeleteKey(&keys, id, purge);
        write_pending = 1;
        w_cond_signal(&cond_pending);
        response = local_create_agent_delete_response();
    }

    w_mutex_unlock(&mutex_keys);
    return response;
}

// Get agent data
cJSON* local_get(const char *id) {
    int index;
    cJSON *response = NULL;

    mdebug2("local_get(%s)", id);
    w_mutex_lock(&mutex_keys);

    if (index = OS_IsAllowedID(&keys, id), index < 0) {
        mdebug1("Error %d: %s.", ERRORS[ENOAGENT].code, ERRORS[ENOAGENT].message);
        response = local_create_error_response(ERRORS[ENOAGENT].code, ERRORS[ENOAGENT].message);
    }
    else {
        // Never the re-enrollment secret: `get` serves the server API, and the secret is the
        // agent's alone (the writer only ever holds it until global.db has it).
        response = local_create_agent_response(id, keys.keyentries[index]->name, keys.keyentries[index]->ip->ip, keys.keyentries[index]->raw_key, NULL);
    }

    w_mutex_unlock(&mutex_keys);
    return response;
}

// ---------------------------------------------------------------- enrollment tokens (#38993)

static int is_token_id(const char *text) {
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    int ok;

    if (text == NULL || strlen(text) != ETOKEN_ID_CHARS) {
        return 0;
    }

    ok = (w_b64url_decode(text, &raw, &raw_len) == 0 && raw_len == W_ETOKEN_ID_BYTES);
    free(raw);

    return ok;
}

// Optional non-negative integer argument. 0 = absent, 1 = present (*out set), -1 = wrong type/negative.
static int get_optional_long_arg(cJSON *arguments, const char *key, long *out) {
    cJSON *item = cJSON_GetObjectItem(arguments, key);

    if (item == NULL || cJSON_IsNull(item)) {
        return 0;
    }

    if (!cJSON_IsNumber(item) || item->valuedouble < 0 || item->valuedouble > (double)LONG_MAX) {
        return -1;
    }

    *out = (long)item->valuedouble;

    return 1;
}

/* Fail-safe by contract: absent, wrong type, negative or out of range all mean "no deadline" -- it
 * RETURNS 0 and never signals an error, because a deadline this manager cannot read must not cost
 * an agent its enrollment (RNF-1). */
static int64_t get_optional_deadline_ms(cJSON *arguments, const char *key) {
    cJSON *item = cJSON_GetObjectItem(arguments, key);

    /* Every failure mode degrades to "no deadline", on purpose: remoted stamps this field, and a
     * bug there (or a peer that forges one) must leave the enrollment exactly as it was before the
     * field existed, never refuse it. Only a plainly usable value is honoured. */
    if (item == NULL || !cJSON_IsNumber(item)) {
        return 0;
    }

    /* A double holds an epoch in milliseconds exactly: 2^53 ms is year 287396. */
    if (!(item->valuedouble > 0) || item->valuedouble > 9007199254740992.0) {
        return 0;
    }

    return (int64_t)item->valuedouble;
}

// Optional boolean argument. 0 = absent, 1 = present (*out set), -1 = wrong type.
static int get_optional_bool_arg(cJSON *arguments, const char *key, int *out) {
    cJSON *item = cJSON_GetObjectItem(arguments, key);

    if (item == NULL || cJSON_IsNull(item)) {
        return 0;
    }

    if (!cJSON_IsBool(item)) {
        return -1;
    }

    *out = cJSON_IsTrue(item) ? 1 : 0;

    return 1;
}

static cJSON* local_token_create(cJSON *arguments, int *ierror) {
    etoken_mint_request_t req = {0};
    etoken_mint_t mint = {0};
    char detail[OS_SIZE_256] = {0};
    char *prefix = NULL;
    char *description = NULL;
    cJSON *item = NULL;
    cJSON *data = NULL;
    cJSON *response = NULL;
    long port = 0;
    long ttl = 0;
    long max_uses = 0;
    int embed_ca = 0;
    int no_credential = 0;
    int rc;

    // `address` is the one mandatory argument: the host the agents will connect to.
    if (item = cJSON_GetObjectItem(arguments, "address"), !cJSON_IsString(item) || item->valuestring[0] == '\0') {
        *ierror = ENOARGUMENT;
        return NULL;
    }
    req.address = item->valuestring;

    if (get_optional_string_arg(arguments, "prefix", &prefix) < 0 ||
        get_optional_string_arg(arguments, "description", &description) < 0 ||
        get_optional_long_arg(arguments, "port", &port) < 0 ||
        get_optional_long_arg(arguments, "ttl", &ttl) < 0 ||
        get_optional_long_arg(arguments, "max_uses", &max_uses) < 0 ||
        get_optional_bool_arg(arguments, "embed_ca", &embed_ca) < 0 ||
        get_optional_bool_arg(arguments, "no_credential", &no_credential) < 0) {
        *ierror = EJSON;
        return NULL;
    }

    if (max_uses > UINT_MAX) {
        *ierror = EJSON;
        return NULL;
    }

    req.port = port;
    req.prefix = prefix;
    req.ttl = ttl;
    req.max_uses = (unsigned int)max_uses;
    req.embed_ca = embed_ca;
    req.no_credential = no_credential;
    req.description = description;

    rc = etoken_mint_prepare(&req, &mint, detail, sizeof(detail));

    if (rc == -1) {
        // The one error whose message is built at runtime: the code says "refused", the detail
        // says why, and the operator fixes the address or the certificates accordingly.
        char message[OS_SIZE_512];

        snprintf(message, sizeof(message), "%s: %s", ERRORS[EMINTREFUSED].message, detail);

        // The address is echoed only when it cannot forge a line of its own: a newline in it is
        // one of the reasons for the refusal, and the refusal must not write it anyway.
        if (etoken_text_is_printable(req.address)) {
            mwarn("%s (address '%s').", message, req.address);
        } else {
            mwarn("%s.", message);
        }
        return local_create_error_response(ERRORS[EMINTREFUSED].code, message);
    }

    if (rc != 0) {
        merror("Cannot prepare an enrollment token: %s.", detail);
        *ierror = EINTERNAL;
        return NULL;
    }

    rc = etoken_store_create(&mint, time(NULL), &data);
    etoken_mint_free(&mint);

    // Both limits answer with the 9025 the operator already knows, and the detail says which one
    // was hit and what to do about it: the store is a file, and the fix is always a purge.
    if (rc == ETOKEN_CREATE_FULL || rc == ETOKEN_CREATE_TOOBIG) {
        char message[OS_SIZE_512];

        if (rc == ETOKEN_CREATE_FULL) {
            snprintf(message, sizeof(message), "%s: the enrollment token store is full (%d tokens in "
                     "use); purge it before minting again", ERRORS[EMINTREFUSED].message, ETOKEN_MAX_TOKENS);
        } else {
            snprintf(message, sizeof(message), "%s: the enrollment token store would grow past the size "
                     "the manager replicates; purge it before minting again", ERRORS[EMINTREFUSED].message);
        }

        mwarn("%s.", message);
        return local_create_error_response(ERRORS[EMINTREFUSED].code, message);
    }

    if (rc != 0) {
        *ierror = EINTERNAL;
        return NULL;
    }

    response = cJSON_CreateObject();
    cJSON_AddNumberToObject(response, "error", 0);
    cJSON_AddItemToObject(response, "data", data);

    return response;
}

static cJSON* local_token_list(void) {
    cJSON *response = cJSON_CreateObject();

    cJSON_AddNumberToObject(response, "error", 0);
    cJSON_AddItemToObject(response, "data", etoken_store_list());

    return response;
}

static cJSON* local_token_revoke(cJSON *arguments, int *ierror) {
    cJSON *item = NULL;
    cJSON *response = NULL;

    if (item = cJSON_GetObjectItem(arguments, "id"), !cJSON_IsString(item)) {
        *ierror = ENOARGUMENT;
        return NULL;
    }

    // Wrong shape or unknown: the same 9022, see ERRORS[].
    if (!is_token_id(item->valuestring)) {
        *ierror = ETOKENNOTFOUND;
        return NULL;
    }

    switch (etoken_store_revoke(item->valuestring)) {
    case 0:
        break;
    case ETOKEN_STORE_FAILED:
        // Revoked here and now, but not on disk: saying 9022 would send the operator looking for a
        // token that does exist, when what they have to do is try again (#39078, H04).
        *ierror = ETOKENSTOREFAILED;
        return NULL;
    default:
        *ierror = ETOKENNOTFOUND;
        return NULL;
    }

    response = cJSON_CreateObject();
    cJSON_AddNumberToObject(response, "error", 0);
    cJSON_AddItemToObject(response, "data", cJSON_CreateObject());

    return response;
}

// Removes tokens instead of marking them: `scope` "dead" (the default, and the only thing a caller
// that sends no arguments can ask for) drops what can no longer authorise an enrollment, "all"
// empties the store. Revoking and purging are deliberately different: a revoked token stays listed.
static cJSON* local_token_purge(cJSON *arguments, int *ierror) {
    cJSON *item = NULL;
    cJSON *ids = NULL;
    cJSON *data = NULL;
    cJSON *response = NULL;
    etoken_purge_t scope = ETOKEN_PURGE_DEAD;
    int removed;

    if (item = cJSON_GetObjectItem(arguments, "scope"), item != NULL) {
        if (!cJSON_IsString(item)) {
            *ierror = EJSON;
            return NULL;
        }

        if (!strcmp(item->valuestring, "all")) {
            scope = ETOKEN_PURGE_ALL;
        } else if (strcmp(item->valuestring, "dead")) {
            // Naming a scope authd does not know must never be read as the safe one: an operator
            // who typed "expired" expecting a purge deserves the error, not a silent partial run.
            *ierror = EJSON;
            return NULL;
        }
    }

    if (removed = etoken_store_purge(scope, time(NULL), &ids), removed < 0) {
        *ierror = EINTERNAL;
        return NULL;
    }

    data = cJSON_CreateObject();
    cJSON_AddNumberToObject(data, "removed", removed);
    cJSON_AddNumberToObject(data, "remaining", etoken_store_count());
    cJSON_AddItemToObject(data, "ids", ids);

    response = cJSON_CreateObject();
    cJSON_AddNumberToObject(response, "error", 0);
    cJSON_AddItemToObject(response, "data", data);

    return response;
}

// Generates an agent info json response
cJSON* local_create_agent_response(const char *id, const char *name, const char *ip, const char *key, const char *reenroll_secret) {
    cJSON *response = NULL;
    cJSON *data = NULL;

    response = cJSON_CreateObject();
    cJSON_AddNumberToObject(response, "error", 0);
    cJSON_AddItemToObject(response, "data", data = cJSON_CreateObject());
    cJSON_AddStringToObject(data, "id", id);
    cJSON_AddStringToObject(data, "name", name);
    cJSON_AddStringToObject(data, "ip", ip);
    cJSON_AddStringToObject(data, "key", key);
    if (reenroll_secret) {
        cJSON_AddStringToObject(data, "reenroll_secret", reenroll_secret);
    }

    return response;
}

// Generates an agent deleted response
static cJSON* local_create_agent_delete_response(void) {
    cJSON *response = NULL;

    response = cJSON_CreateObject();
    cJSON_AddNumberToObject(response, "error", 0);
    cJSON_AddStringToObject(response, "data", "Agent deleted successfully.");

    return response;
}

// Generates an error json response
static cJSON* local_create_error_response(int code, const char *message) {
    cJSON *response = NULL;

    response = cJSON_CreateObject();
    cJSON_AddNumberToObject(response, "error", code);
    cJSON_AddStringToObject(response, "message", message);

    return response;
}
