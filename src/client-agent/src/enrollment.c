/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "agentd.h"
#include "enrollment.h"
#include "reenroll_secret.h"
#include "sec.h"
#include "cJSON.h"
#include "enrollment_token.h"

#include <ctype.h>
#include <openssl/crypto.h>

#ifdef WAZUH_UNIT_TESTING
    // Remove static qualifier when unit testing
    #define STATIC

    // Redefine wazuh_version
    #undef __wazuh_version
    #define __wazuh_version "v5.0.0"
#else
    #define STATIC static
#endif

STATIC char *w_enrollment_extract_agent_name(void);
STATIC int w_enrollment_resolve_ip(const char **ip_value);
STATIC int w_enrollment_store_key_entry(const char *line);
STATIC int w_enrollment_load_reenroll_credential(w_enroll_request_t *out);
/* The credential an /enroll attempt presented, as far as the agent can tell after the fact. */
typedef enum {
    W_ENROLL_CREDENTIAL_NONE = 0, /* neither a password nor a token nor a re-enrollment secret */
    W_ENROLL_CREDENTIAL_PASSWORD, /* the enrollment password file */
    W_ENROLL_CREDENTIAL_TOKEN,    /* an enrollment token */
    W_ENROLL_CREDENTIAL_REENROLL, /* this agent's own re-enrollment secret */
} w_enroll_credential_t;

STATIC w_enroll_status_t w_enrollment_classify_auth_failure(const char *auth_class,
                                                            const char *manager_message,
                                                            w_enroll_credential_t credential);
STATIC int w_enrollment_fallback_credential_exists(void);

/* An hour between two ERRORs for the same refusal (w_enrollment_refusal_is_due()). */
#define W_ENROLL_REFUSAL_REMINDER_SECONDS 3600
/* Room for an authd code and the manager's message. */
#define W_ENROLL_REFUSAL_REASON_SIZE (sizeof(((w_enroll_error_t *)0)->message) + 16)

/* One slot per kind, so two refusals that alternate (cluster nodes that disagree behind a load
 * balancer) are each logged once an hour rather than each time the other one comes back. */
static struct {
    bool logged;
    time_t at;
    char reason[W_ENROLL_REFUSAL_REASON_SIZE];
} w_enroll_refusal_note[W_ENROLL_REFUSAL_COUNT];
static pthread_mutex_t w_enroll_refusal_lock = PTHREAD_MUTEX_INITIALIZER;

bool w_enrollment_refusal_is_due(w_enroll_refusal_t kind, const char *reason, time_t now) {
    bool due;

    if (kind <= W_ENROLL_REFUSAL_NONE || kind >= W_ENROLL_REFUSAL_COUNT) {
        return true;
    }

    w_mutex_lock(&w_enroll_refusal_lock);
    /* A clock that went back counts as an hour gone by rather than holding the reminder off. */
    due = !w_enroll_refusal_note[kind].logged || now < w_enroll_refusal_note[kind].at ||
          now - w_enroll_refusal_note[kind].at >= W_ENROLL_REFUSAL_REMINDER_SECONDS ||
          strcmp(w_enroll_refusal_note[kind].reason, reason ? reason : "") != 0;

    if (due) {
        w_enroll_refusal_note[kind].logged = true;
        w_enroll_refusal_note[kind].at = now;
        snprintf(w_enroll_refusal_note[kind].reason, sizeof(w_enroll_refusal_note[kind].reason), "%s",
                 reason ? reason : "");
    }
    w_mutex_unlock(&w_enroll_refusal_lock);

    return due;
}

void w_enrollment_refusal_reset(void) {
    w_mutex_lock(&w_enroll_refusal_lock);
    memset(w_enroll_refusal_note, 0, sizeof(w_enroll_refusal_note));
    w_mutex_unlock(&w_enroll_refusal_lock);
}

/* Whether the caller logs this refusal as an ERROR. When it is not due, logs the debug line instead. */
static bool w_enrollment_report_refusal(w_enroll_refusal_t kind, long http_code, const w_enroll_error_t *error) {
    char reason[W_ENROLL_REFUSAL_REASON_SIZE];

    snprintf(reason, sizeof(reason), "%d %s", error->authd_code, error->message);

    if (w_enrollment_refusal_is_due(kind, reason, time(NULL))) {
        return true;
    }

    mdebug1("Enrollment still rejected by the manager (HTTP %ld)%s%s; retrying.", http_code,
            error->message[0] != '\0' ? ": " : "", error->message);
    return false;
}

/* The password file an attempt read, for the log lines that name it. */
static const char *w_enrollment_password_path(void) {
    return agt->enrollment.authorization_pass_path ? agt->enrollment.authorization_pass_path : AUTHD_PASS;
}

/* Why the last ambiguous attempt may have been applied without the agent holding its result. */
typedef enum {
    W_ENROLL_LOST_NONE = 0,
    W_ENROLL_LOST_UNANSWERED, /* no answer, or authd/a proxy could not say */
    W_ENROLL_LOST_UNREADABLE, /* a 200 the agent could not parse */
    W_ENROLL_LOST_UNSTORED,   /* a 200 whose credential the agent could not store */
} w_enroll_lost_cause_t;

/* The last attempt whose outcome is unknown, keyed by its kid or, without one, by the agent name
 * it requested. A mutex rather than a C11 atomic, for the same mingw reason as g_https_client_lock
 * (https_client_bridge.c). */
static struct {
    bool by_name;
    char key[OS_SIZE_128 + 1];
    w_enroll_lost_cause_t cause;
} w_enroll_lost;
static pthread_mutex_t w_enroll_unknown_lock = PTHREAD_MUTEX_INITIALIZER;

/* The identity a request is matched by: its kid, else its name. NULL when it has neither. */
static const char *w_enrollment_lost_key(const char *kid, const char *name, bool *by_name) {
    *by_name = kid == NULL || kid[0] == '\0';

    if (!*by_name) {
        return kid;
    }

    return name != NULL && name[0] != '\0' ? name : NULL;
}

static void w_enrollment_lost_set(const char *kid, const char *name, w_enroll_lost_cause_t cause) {
    bool by_name;
    const char *key = w_enrollment_lost_key(kid, name, &by_name);

    w_mutex_lock(&w_enroll_unknown_lock);

    if (key == NULL || strlen(key) >= sizeof(w_enroll_lost.key)) {
        w_enroll_lost.key[0] = '\0';
        w_enroll_lost.cause = W_ENROLL_LOST_NONE;
    } else if (cause == W_ENROLL_LOST_UNANSWERED && w_enroll_lost.cause > W_ENROLL_LOST_UNANSWERED &&
               w_enroll_lost.by_name == by_name && strcmp(w_enroll_lost.key, key) == 0) {
        /* An answer the agent could not use is known to have been applied: a later retry that
         * goes unanswered does not change why a refusal follows. */
    } else {
        w_enroll_lost.by_name = by_name;
        snprintf(w_enroll_lost.key, sizeof(w_enroll_lost.key), "%s", key);
        w_enroll_lost.cause = cause;
    }

    w_mutex_unlock(&w_enroll_unknown_lock);
}

void w_enrollment_clear_outcome_unknown(void) {
    w_enrollment_lost_set(NULL, NULL, W_ENROLL_LOST_NONE);
}

/* The cause recorded for this same kid, or name when there is no kid; NONE for anything else. */
static w_enroll_lost_cause_t w_enrollment_lost_cause(const char *kid, const char *name) {
    bool by_name;
    const char *key = w_enrollment_lost_key(kid, name, &by_name);
    w_enroll_lost_cause_t cause = W_ENROLL_LOST_NONE;

    w_mutex_lock(&w_enroll_unknown_lock);

    if (key != NULL && w_enroll_lost.cause != W_ENROLL_LOST_NONE && w_enroll_lost.by_name == by_name &&
            strcmp(w_enroll_lost.key, key) == 0) {
        cause = w_enroll_lost.cause;
    }

    w_mutex_unlock(&w_enroll_unknown_lock);

    return cause;
}

/* Completes "an earlier attempt ..." with what happened to it. */
static const char *w_enrollment_lost_clause(w_enroll_lost_cause_t cause) {
    switch (cause) {
        case W_ENROLL_LOST_UNREADABLE:
            return "got an answer from the manager that could not be read";
        case W_ENROLL_LOST_UNSTORED:
            return "got a credential from the manager that the agent could not store (see the earlier "
                   "error in ossec.log)";
        default:
            return "timed out or got no answer";
    }
}

bool w_enrollment_note_outcome_unknown(const hc_enroll_result_t *result, const char *enroll_kid,
                                       const char *agent_name) {
    char alert[96];
    bool ambiguous = false;

    assert(result != NULL);

    if (result->http_code == 0) {
        ambiguous = result->request_sent
                    && !w_enrollment_tls_rejection(result->transport_error, alert, sizeof(alert));
    } else if (result->http_code == 503) {
        w_enroll_error_t error;

        w_enrollment_parse_error(result, &error);
        /* authd's code -2: the request reached authd but no answer came back in time. */
        ambiguous = error.has_numeric_code && error.authd_code == -2;
    } else if (result->http_code == 504) {
        /* An intermediary that may have forwarded the request before giving up. Remoted itself
         * never answers 504 on /enroll. */
        ambiguous = true;
    }

    if (ambiguous) {
        w_enrollment_lost_set(enroll_kid, agent_name, W_ENROLL_LOST_UNANSWERED);
    }

    return ambiguous;
}

/* A 200 the agent cannot use: the manager applied the enrollment and the result is lost. */
static void w_enrollment_unusable_answer(const char *enroll_kid, const char *agent_name,
                                         w_enroll_lost_cause_t cause, bool *keep_unknown) {
    w_enrollment_lost_set(enroll_kid, agent_name, cause);
    *keep_unknown = true;
}

int w_enrollment_build_request(w_enroll_request_t *out) {
    assert(out != NULL);
    out->body_json = NULL;
    out->password = NULL;
    out->enroll_kid = NULL;
    out->enroll_key_hex = NULL;
    out->agent_name = NULL;

    char *agent_name = w_enrollment_extract_agent_name();
    if (!agent_name) {
        return -1;
    }

    const char *ip_value = NULL;
    if (w_enrollment_resolve_ip(&ip_value) != 0) {
        if (agent_name != agt->enrollment.agent_name) {
            os_free(agent_name);
        }
        return -1;
    }

    cJSON *body = cJSON_CreateObject();
    cJSON_AddStringToObject(body, "name", agent_name);
    cJSON_AddStringToObject(body, "version", __wazuh_version);

    if (agt->enrollment.groups) {
        cJSON_AddStringToObject(body, "groups", agt->enrollment.groups);
    }

    /* Names the identity at the moment it is presented: an agent left without
     * <agent_name> registers under its hostname whenever something triggers a
     * re-enrollment, unattended and long after any startup warning. */
    minfo("Enrolling as '%s'%s. Groups: %s.", agent_name,
          agt->enrollment.agent_name ? "" : " (the local hostname, since <agent_name> is not configured)",
          agt->enrollment.groups ? agt->enrollment.groups : "none");

    if (ip_value) {
        cJSON_AddStringToObject(body, "ip", ip_value);
    }

    /* key_hash (#38465): present only when an entry already exists (a
     * re-enrollment, or an agent that lost the manager's copy but kept its
     * own) -- absent on a genuine first enrollment. Same SHA1(id,name,raw_key)
     * the legacy K:'<hash>' field carried; the manager's force-replace logic
     * (key_mismatch) reads it the same way regardless of wire format. */
    if (keys.keysize > 0 && keys.keyentries && keys.keyentries[0]) {
        os_sha1 hash;
        if (w_get_key_hash(keys.keyentries[0], hash) == OS_SUCCESS) {
            cJSON_AddStringToObject(body, "key_hash", hash);
        }
    }

    char *json_str = cJSON_PrintUnformatted(body);
    cJSON_Delete(body);

    if (!json_str) {
        if (agent_name != agt->enrollment.agent_name) {
            os_free(agent_name);
        }
        merror("Failed to build the enrollment request body.");
        return -1;
    }

    out->body_json = json_str;

    if (agent_name == agt->enrollment.agent_name) {
        os_strdup(agent_name, out->agent_name);
    } else {
        out->agent_name = agent_name;
    }

    /* This agent's own credential first (#39064). Re-read per attempt like the password below,
     * and for the same reason: a rotation replaces the file while the daemon is running. */
    if (w_enrollment_load_reenroll_credential(out) == 1) {
        minfo("Re-enrolling with this agent's own re-enrollment secret.");
        return 0;
    }

    /* Re-read on every attempt (#38465 D6), never cached: rotating
     * etc/authd.pass this way doesn't need an agent restart. */
    out->password = w_enrollment_load_password(agt->enrollment.authorization_pass_path);
    if (out->password) {
        minfo("Using password specified on file: %s", agt->enrollment.authorization_pass_path);
    } else {
        minfo("No authentication password provided");
    }

    return 0;
}

/**
 * @brief Loads the re-enrollment secret and turns it into the `kid` + derived key the transport
 *        mints the bearer from.
 *
 * The `kid` is the agent's own canonical id, taken from the SECRET STORE and not from
 * client.keys: the store is what the manager verifies against, and the case this credential
 * exists for is precisely the one where client.keys is gone. When both exist and disagree, the
 * store wins and the disagreement is logged -- presenting the other id would only ever be
 * refused as `unknown_agent`.
 *
 * Deriving here rather than in the module keeps the label with the credential that chose it: the
 * transport is handed a finished key and a `kid`, and has no notion of which of the two
 * `wazuh-enroll+jwt` credential kinds it is carrying.
 *
 * @param out Receives enroll_kid/enroll_key_hex on success.
 * @return 1 when a credential was loaded, 0 when this agent holds none (never an error: the
 *         normal state of a first enrollment, a legacy install, or a manager that issues none).
 */
STATIC int w_enrollment_load_reenroll_credential(w_enroll_request_t *out) {
    char id[W_REENROLL_ID_SIZE];
    char secret_hex[W_REENROLL_SECRET_SIZE];
    uint8_t secret[W_REENROLL_SECRET_BYTES];
    uint8_t key[W_ETOKEN_KEY_BYTES];
    char key_hex[W_ETOKEN_KEY_BYTES * 2 + 1];
    int result = 0;
    size_t i;

    if (!w_reenroll_secret_load(id, sizeof(id), secret_hex, sizeof(secret_hex))) {
        return 0;
    }

    if (keys.keysize > 0 && keys.keyentries && keys.keyentries[0] && keys.keyentries[0]->id &&
            strcmp(keys.keyentries[0]->id, id) != 0) {
        mwarn("The re-enrollment secret is stored for agent '%s' but client.keys holds '%s'; "
              "re-enrolling as '%s', which is the id the manager verifies the secret against.",
              id, keys.keyentries[0]->id, id);
    }

    /* The store validated the shape on the way out, so this only fails on a hex digit the
     * validator accepts and the decoder does not -- which cannot happen, but is not worth
     * assuming. */
    for (i = 0; i < sizeof(secret); i++) {
        unsigned int byte;

        if (sscanf(secret_hex + (i * 2), "%2x", &byte) != 1) {
            merror("Could not decode the stored re-enrollment secret.");
            goto end;
        }

        secret[i] = (uint8_t)byte;
    }

    if (w_reenroll_derive_key(secret, key) != 0) {
        merror("Could not derive the re-enrollment signing key.");
        goto end;
    }

    print_hex_string((const char *) key, (unsigned int) sizeof(key), key_hex, (unsigned int) sizeof(key_hex));

    os_strdup(id, out->enroll_kid);
    os_strdup(key_hex, out->enroll_key_hex);
    result = 1;

end:
    OPENSSL_cleanse(secret_hex, sizeof(secret_hex));
    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(key_hex, sizeof(key_hex));

    return result;
}

void w_enroll_request_destroy(w_enroll_request_t *request) {
    if (!request) {
        return;
    }
    os_free(request->body_json);
    os_free(request->password);

    /* Wiped before it is freed: unlike the password (which the agent keeps on disk anyway while
     * it is configured), this is a derived signing key that exists only for the length of one
     * attempt, and leaving it in a freed heap block would outlive the reason it was created. */
    if (request->enroll_key_hex) {
        OPENSSL_cleanse(request->enroll_key_hex, strlen(request->enroll_key_hex));
    }

    os_free(request->enroll_kid);
    os_free(request->enroll_key_hex);
    os_free(request->agent_name);
}

/*
 * Only a `kid` that IS a token id is printed. The parameter carries whichever credential the
 * request signed with, and the two keyed forms are disjoint by shape (jwtEnrollProfileV1.hpp): a
 * token id is 22 canonical base64url characters, a re-enrolling agent's is its canonical id, at
 * most ten digits. Against a real manager only the first can be refused as a token -- a
 * re-enrollment bearer's verdicts are 9026/9027/9028 -- but printing "Enrollment token 001" for
 * the other would name the wrong thing entirely, and an operator acting on it would go looking for
 * a token that does not exist.
 */
bool w_enrollment_is_token_kid(const char *enroll_kid) {
    static const size_t token_kid_chars = 22;
    size_t i;

    if (enroll_kid == NULL || strlen(enroll_kid) != token_kid_chars) {
        return false;
    }

    for (i = 0; i < token_kid_chars; i++) {
        const char c = enroll_kid[i];
        if (!isalnum((unsigned char)c) && c != '-' && c != '_') {
            return false;
        }
    }

    return true;
}

const char *w_enrollment_token_id_or_unknown(const char *enroll_kid) {
    return w_enrollment_is_token_kid(enroll_kid) ? enroll_kid : "(id unknown)";
}

/* The alert arrives as libcurl's error text (OpenSSL's reason string, the same on every platform
 * the agent bundles OpenSSL on), with no HTTP status, so without this it reads as an unreachable
 * manager. Only the certificate-related alerts count: they mean the manager was reached and
 * refused this agent's identity, which retrying cannot change. Any other alert, or no alert at
 * all, keeps its existing classification. */
bool w_enrollment_tls_rejection(const char *transport_error, char *reason, size_t size) {
    static const char *const alerts[] = {
        "alert certificate required", "alert unknown ca", "alert bad certificate",
        "alert certificate expired", "alert certificate revoked", "alert certificate unknown",
        "alert unsupported certificate", "alert access denied",
    };
    const char *match = NULL;
    const char *start;
    size_t len;

    if (transport_error == NULL || reason == NULL || size == 0) {
        return false;
    }

    for (size_t i = 0; i < sizeof(alerts) / sizeof(alerts[0]) && match == NULL; i++) {
        match = strstr(transport_error, alerts[i]);
    }

    if (match == NULL) {
        return false;
    }

    /* Back to the protocol prefix ("tlsv13 ", "sslv3 "), which OpenSSL puts after the last ':'. */
    start = match;
    while (start > transport_error && start[-1] != ':') {
        start--;
    }

    len = strcspn(start, ",");
    if (len >= size) {
        len = size - 1;
    }

    memcpy(reason, start, len);
    reason[len] = '\0';

    return true;
}

uint32_t w_enrollment_timeout_ms(void) {
    static bool warned = false;
    static pthread_mutex_t warned_lock = PTHREAD_MUTEX_INITIALIZER;
    const uint32_t timeout_ms = (uint32_t)getDefine_Int_default("agent", "https_enroll_timeout", 1000, 600000,
                                                                HC_DEFAULT_ENROLL_TIMEOUT_MS);

    w_mutex_lock(&warned_lock);
    if (timeout_ms < HC_MANAGER_REQUEST_TIMEOUT_MS && !warned) {
        warned = true;
        mwarn("agent.https_enroll_timeout (%u ms) is below the manager's default enrollment wait "
              "(%u ms): the agent may abandon an enrollment the manager still applies.",
              (unsigned)timeout_ms, HC_MANAGER_REQUEST_TIMEOUT_MS);
    }
    w_mutex_unlock(&warned_lock);

    return timeout_ms;
}

void w_enrollment_parse_error(const hc_enroll_result_t *result, w_enroll_error_t *out) {
    assert(result != NULL);
    assert(out != NULL);
    memset(out, 0, sizeof(*out));

    /* {"error":{"code":N,"message":"..."}} per the /enroll contract. /enroll nests its envelope,
     * unlike every other route -- those use endpoints/endpoint.cpp's flat
     * {"error":"<msg>","code":<status or class>} -- so `code` is read from inside the error object
     * here. The VALUE vocabulary is shared: on a 401 it is the authentication failure class as a
     * string, and on everything else authd's numeric code, or 0 when there is none.
     *
     * A request can still be answered in the flat shape before it reaches the /enroll handler: the
     * HTTPS server's own rejections (a client certificate that does not match the peer address, an
     * internal error, an exhausted in-flight budget) use it. Their message is kept so the operator
     * learns why. Their top-level `code` is not: none of them is a 401, so it only repeats the HTTP
     * status. A flat 401 would carry its failure class there, but /enroll never answers in that
     * shape, and leaving the class unread then falls back to the fail-safe answer for a 401 that
     * names none (w_enrollment_classify_auth_failure()): retry, keep the credential. */
    cJSON *response = cJSON_Parse(result->body);
    cJSON *error = response ? cJSON_GetObjectItem(response, "error") : NULL;
    const char *message = NULL;

    if (cJSON_IsObject(error)) {
        cJSON *code = cJSON_GetObjectItem(error, "code");

        message = cJSON_GetStringValue(cJSON_GetObjectItem(error, "message"));

        /* The NULL test is redundant against cJSON -- cJSON_IsString()/cJSON_IsNumber() both
         * return false for NULL -- but clang's analyser cannot see that: cJSON is a separate
         * translation unit, so it treats the predicate as opaque and reaches `code->valuestring`
         * on the path where the object had no code. Spelling the guard out keeps scan-build
         * clean. */
        if (code != NULL) {
            if (cJSON_IsString(code)) {
                snprintf(out->auth_class, sizeof(out->auth_class), "%s", code->valuestring);
            } else if (cJSON_IsNumber(code)) {
                out->authd_code = code->valueint;
                out->has_numeric_code = true;
            }
        }
    } else if (cJSON_IsString(error) && result->http_code != 404) {
        /* Except on a 404: the transport answers an unknown route with a flat
         * {"error":"not_found"}, a token rather than a reason, and the 404 message already says
         * what is wrong. */
        message = cJSON_GetStringValue(error);
    }

    if (message != NULL) {
        snprintf(out->message, sizeof(out->message), "%s", message);
    }

    cJSON_Delete(response);
}

const char *w_enrollment_token_refusal(long http_code, const w_enroll_error_t *error, char *reason,
                                       size_t reason_size) {
    assert(error != NULL);

    const char *words = NULL;

    /* A 401 is remoted's verdict from its replica of the token store, a 403 is authd's. A replica
     * can miss a revocation but never report one the master does not have, and expiry is fixed
     * when the token is minted -- though each node judges it by its own clock, so a node running
     * ahead calls it expired that much early. Both are final whichever daemon answered.
     * token_unknown is not: the replica may not have received the token yet. */
    if (http_code == 401) {
        if (strcmp(error->auth_class, "token_expired") == 0) {
            words = "has expired";
        } else if (strcmp(error->auth_class, "token_revoked") == 0) {
            words = "was revoked";
        }

        if (words != NULL && reason != NULL) {
            snprintf(reason, reason_size, "%s", error->auth_class);
        }
    } else if (http_code == 403 && error->has_numeric_code) {
        switch (error->authd_code) {
            case 9022:
                words = "is unknown to the manager or was revoked";
                break;
            case 9023:
                words = "has expired";
                break;
            case 9024:
                words = "has no uses left";
                break;
            default:
                break;
        }

        if (words != NULL && reason != NULL) {
            snprintf(reason, reason_size, "code %d", error->authd_code);
        }
    }

    return words;
}

/* @p keep_unknown is set when the refusal was explained by the earlier lost answer, or the answer
 * was itself lost, either of which keeps that record alive for the next one. */
STATIC w_enroll_status_t w_enrollment_handle_answer(const hc_enroll_result_t *result, const char *enroll_kid,
                                                    const char *agent_name, bool *keep_unknown) {
    if (result->http_code == 0) {
        /* Enrollment is the first thing an agent does, so a misconfigured CA or an
         * unreachable manager surfaces here before anything else. */
        merror("Enrollment request could not be sent: %s.",
               result->transport_error[0] != '\0' ? result->transport_error
                                                 : "transport or configuration error");
        return W_ENROLL_ERR_TRANSPORT;
    }

    if (result->http_code == 200) {
        cJSON *response = cJSON_Parse(result->body);
        if (!response) {
            merror("Enrollment response is not valid JSON.");
            w_enrollment_unusable_answer(enroll_kid, agent_name, W_ENROLL_LOST_UNREADABLE, keep_unknown);
            return W_ENROLL_ERR_SERVER;
        }

        cJSON *id = cJSON_GetObjectItem(response, "id");
        cJSON *name = cJSON_GetObjectItem(response, "name");
        cJSON *ip = cJSON_GetObjectItem(response, "ip");
        cJSON *key = cJSON_GetObjectItem(response, "key");
        /* Optional fifth field (#38993): omitted, not empty, when the manager issues none -- an
         * older manager, or a path that does not mint one. */
        cJSON *reenroll_secret = cJSON_GetObjectItem(response, "reenroll_secret");

        if (!cJSON_IsString(id) || !cJSON_IsString(name) || !cJSON_IsString(ip) || !cJSON_IsString(key) ||
                !OS_IsValidID(id->valuestring) || !OS_IsValidName(name->valuestring) ||
                !OS_IsValidIP(ip->valuestring, NULL) || !OS_IsValidName(key->valuestring)) {
            merror("Enrollment response has a missing or invalid field.");
            w_enrollment_unusable_answer(enroll_kid, agent_name, W_ENROLL_LOST_UNREADABLE, keep_unknown);
            cJSON_Delete(response);
            return W_ENROLL_ERR_SERVER;
        }

        /* A field that is present but unusable is refused outright, unlike an absent one:
         * accepting the key while dropping the secret is exactly how an agent ends up enrolled
         * but unrecoverable, and the manager has already rotated its own copy by the time it
         * answers, so a secret we cannot store is one nobody holds any more. */
        if (reenroll_secret != NULL &&
                (!cJSON_IsString(reenroll_secret) || !OS_IsValidReenrollSecret(reenroll_secret->valuestring))) {
            merror("Enrollment response carries a malformed re-enrollment secret.");
            w_enrollment_unusable_answer(enroll_kid, agent_name, W_ENROLL_LOST_UNREADABLE, keep_unknown);
            cJSON_Delete(response);
            return W_ENROLL_ERR_SERVER;
        }

        /* Before client.keys, never after (#39064). The manager rotated both when it answered, so
         * the only crash window that leaves the agent recoverable is one where the secret landed
         * and the key did not: it re-enrolls with the secret and gets a fresh key. The reverse
         * leaves a usable key and a dead secret, and the next recovery needs an operator. */
        if (reenroll_secret != NULL &&
                w_reenroll_secret_store(id->valuestring, reenroll_secret->valuestring) != 0) {
            /* w_reenroll_secret_store() logged the reason. */
            w_enrollment_unusable_answer(enroll_kid, agent_name, W_ENROLL_LOST_UNSTORED, keep_unknown);
            cJSON_Delete(response);
            return W_ENROLL_ERR_SERVER;
        }

        char line[OS_SIZE_65536 + OS_SIZE_4096];
        snprintf(line, sizeof(line) - 1, "%s %s %s %s", id->valuestring, name->valuestring,
                 ip->valuestring, key->valuestring);
        cJSON_Delete(response);

        if (w_enrollment_store_key_entry(line) != 0) {
            w_enrollment_unusable_answer(enroll_kid, agent_name, W_ENROLL_LOST_UNSTORED, keep_unknown);
            return W_ENROLL_ERR_SERVER;
        }

        minfo("Valid key received");
        w_enrollment_refusal_reset();
        return W_ENROLL_OK;
    }

    w_enroll_error_t error;
    w_enrollment_parse_error(result, &error);

    const char *manager_message = error.message[0] != '\0' ? error.message : NULL;
    const char *auth_class = error.auth_class[0] != '\0' ? error.auth_class : NULL;
    const int authd_code = error.authd_code;
    char token_reason[32];
    const char *token_refusal = w_enrollment_token_refusal(result->http_code, &error, token_reason,
                                                           sizeof(token_reason));
    const bool has_kid = enroll_kid != NULL && enroll_kid[0] != '\0';
    const bool token_kid = w_enrollment_is_token_kid(enroll_kid);
    const bool reenroll_kid = has_kid && !token_kid;
    const w_enroll_lost_cause_t lost = w_enrollment_lost_cause(enroll_kid, agent_name);
    const char *lost_clause = w_enrollment_lost_clause(lost);

    if (token_refusal != NULL) {
        /* Named with the token id: the operator has to replace this token, and a fleet
         * mid-rollout may be using several. The manager's message is left out: it only restates
         * the class or code. */
        merror("Enrollment token %s %s (%s). A new enrollment token is needed.",
               w_enrollment_token_id_or_unknown(enroll_kid), token_refusal, token_reason);

        if (result->http_code == 403 && authd_code == 9024 && token_kid && lost != W_ENROLL_LOST_NONE) {
            *keep_unknown = true;
            merror("An earlier attempt with this token %s. It most likely registered this agent and used "
                   "the token's last use. Delete the agent on the manager before enrolling again with a "
                   "new enrollment token.",
                   lost_clause);
        }

        return W_ENROLL_ERR_AUTH_FATAL;
    }

    w_enroll_status_t status;
    switch (result->http_code) {
        case 400:
            if (error.has_numeric_code && authd_code == 9014 && agt->enrollment.groups != NULL &&
                agt->enrollment.groups[0] != '\0') {
                /* authd answers 9014 both for a group the manager does not have and for a name it
                 * does not accept, and names neither, so the agent names the groups it asked for:
                 * they come from its own configuration. Still retried: creating the group on the
                 * manager is enough for the next attempt to succeed. A request that named no group
                 * has nothing to point at and keeps the generic line below. */
                const char *groups = agt->enrollment.groups;

                /* Says nothing about retrying: wazuh-agent-auth logs this same line and exits, while
                 * agentd retries and logs each retry at debug level. */
                if (w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_GROUP, NULL, time(NULL))) {
                    merror("Enrollment rejected by the manager: a group in <enrollment><groups> ('%s') "
                           "does not exist on the manager, or its name is not valid there (%s). Create "
                           "the group on the manager, or fix <groups> in this agent's configuration.",
                           groups, manager_message ? manager_message : "code 9014");
                } else {
                    mdebug1("Enrollment still rejected by the manager: a group in <enrollment><groups> "
                            "('%s') does not exist on the manager, or its name is not valid there; "
                            "retrying.", groups);
                }
            } else if (w_enrollment_report_refusal(W_ENROLL_REFUSAL_INVALID_REQUEST, result->http_code, &error)) {
                merror("Enrollment rejected by the manager: invalid request.%s%s",
                       manager_message ? " " : "", manager_message ? manager_message : "");
            }
            status = W_ENROLL_ERR_INVALID_REQUEST;
            break;
        case 401:
            if (reenroll_kid && auth_class != NULL && strcmp(auth_class, "invalid_signature") == 0 &&
                    lost != W_ENROLL_LOST_NONE) {
                *keep_unknown = true;
                merror("Re-enrollment was refused for this agent's own credential after an earlier "
                       "attempt %s. The manager most likely applied that attempt and rotated the "
                       "credential %s, so the stored one is stale. The agent keeps retrying, and every "
                       "retry will be refused until this agent is deleted on the manager and enrolled "
                       "again with a new enrollment token.",
                       lost_clause, lost == W_ENROLL_LOST_UNANSWERED ? "after the agent gave up" : "when it answered");
                status = W_ENROLL_ERR_AUTH_RETRY;
            } else {
                /* Which credential was refused decides what the log tells the operator to fix.
                 * Without a kid it was the password file, if one was there to read -- re-read
                 * now, as the request did. */
                w_enroll_credential_t credential = W_ENROLL_CREDENTIAL_NONE;

                if (reenroll_kid) {
                    credential = W_ENROLL_CREDENTIAL_REENROLL;
                } else if (token_kid) {
                    credential = W_ENROLL_CREDENTIAL_TOKEN;
                } else {
                    char *password = w_enrollment_load_password(agt->enrollment.authorization_pass_path);

                    if (password != NULL) {
                        credential = W_ENROLL_CREDENTIAL_PASSWORD;
                        os_free(password);
                    }
                }

                status = w_enrollment_classify_auth_failure(auth_class, manager_message, credential);
            }
            break;
        case 403:
            /* Besides a refused token, handled above, two 403s told apart by the envelope:
             *
             *   nested, code 0 -- enrollment is administratively disabled on this manager. Kept as
             *   its own status, as before: an operator can re-enable it, so this one is worth
             *   waiting on.
             *
             *   anything else  -- refused before the /enroll handler ran (a client certificate
             *   whose SAN does not list the peer address, a proxy in between), a code this agent
             *   does not know, or a body that could not be read. Saying "disabled" here would send
             *   the operator to the wrong setting, so the manager's own reason is logged instead.
             *   Its own status, handled like "disabled": the fix is on the manager or in the
             *   certificate, not in this request, and an operator can make it. */
            if (error.has_numeric_code && authd_code == 0) {
                /* Administratively disabled, not a transport hiccup. The manager's message only
                 * restates it, so it is not appended. */
                minfo("Enrollment is disabled on the manager.");
                status = W_ENROLL_ERR_DISABLED;
            } else if (authd_code != 0) {
                /* A code this agent does not know: still not "disabled", and the code is the one
                 * thing an operator can look up, so it is kept. */
                if (w_enrollment_report_refusal(W_ENROLL_REFUSAL_FORBIDDEN, result->http_code, &error)) {
                    merror("Enrollment rejected by the manager (HTTP 403, code %d): %s.", authd_code,
                           manager_message ? manager_message : "no reason given");
                }
                status = W_ENROLL_ERR_FORBIDDEN;
            } else {
                if (w_enrollment_report_refusal(W_ENROLL_REFUSAL_FORBIDDEN, result->http_code, &error)) {
                    merror("Enrollment rejected by the manager (HTTP 403): %s.",
                           manager_message ? manager_message : "no reason given");
                }
                status = W_ENROLL_ERR_FORBIDDEN;
            }
            break;
        case 409:
            if (reenroll_kid && authd_code == 9030 && lost != W_ENROLL_LOST_NONE) {
                *keep_unknown = true;
                if (w_enrollment_report_refusal(W_ENROLL_REFUSAL_REENROLL_PENDING, result->http_code, &error)) {
                    merror("A re-enrollment is already in progress on the manager after an earlier attempt of "
                           "this agent %s. That attempt most likely rotated the credential. The agent keeps "
                           "retrying; if the retries are then refused as an invalid signature, delete this "
                           "agent on the manager and enroll it again with a new enrollment token.",
                           lost_clause);
                }
            } else if ((token_kid || !has_kid) && (authd_code == 9007 || authd_code == 9008) &&
                       lost != W_ENROLL_LOST_NONE) {
                *keep_unknown = true;
                if (!w_enrollment_report_refusal(W_ENROLL_REFUSAL_LOST_REGISTRATION, result->http_code, &error)) {
                    /* Logged at debug level already. */
                } else if (token_kid) {
                    merror("Enrollment was refused as a duplicate after an earlier attempt in this start %s. "
                           "The manager most likely registered this agent from that attempt. The agent keeps "
                           "retrying with the same enrollment token; delete the agent on the manager so a "
                           "retry can succeed.",
                           lost_clause);
                } else {
                    /* Matched by the requested name, which a cloned host can share with a live agent: the
                     * refusal is the same, so only a registration that never connected is safe to delete. */
                    merror("Enrollment was refused as a duplicate after an earlier attempt in this start %s. "
                           "The manager most likely registered this agent from that attempt, unless another "
                           "agent already uses this name or address. The agent keeps retrying; if the agent "
                           "the manager lists under this name has never connected, delete it so a retry can "
                           "succeed.",
                           lost_clause);
                }
            } else if (w_enrollment_report_refusal(W_ENROLL_REFUSAL_DUPLICATE, result->http_code, &error)) {
                merror("Enrollment rejected by the manager: duplicate agent.%s%s",
                       manager_message ? " " : "", manager_message ? manager_message : "");
            }
            status = W_ENROLL_ERR_DUPLICATE;
            break;
        case 404:
            /* The first request an agent ever sends, so a path the manager does not
             * serve is reported here or nowhere: the /control stream that reports it
             * for every other endpoint only runs once a key exists. */
            merror("Enrollment rejected by the manager: it serves no /enroll route under the "
                   "configured path '/%s'. The path in <endpoint> must match the global prefix "
                   "the manager serves.%s%s",
                   (agt->server && agt->server_count > 0 && agt->server[0].endpoint)
                       ? agt->server[0].endpoint : "",
                   manager_message ? " " : "", manager_message ? manager_message : "");
            status = W_ENROLL_ERR_SERVER;
            break;
        case 429:
            /* The manager's enrollment rate limit ('remote.https.enroll_rate_limit'), not a fault
             * of this agent's request: retrying IS the right response, which W_ENROLL_ERR_SERVER
             * already produces (both enrollment loops ramp and retry). Named explicitly only so the
             * log says why -- the ceiling is the whole node's, so during a mass enrollment many
             * agents see this at once and it must not read as a failure of each. The manager's
             * Retry-After is deliberately not honoured: the agent keeps its own retry ramp
             * ('enrollment.retry_delta'/'retry_max'), as it does for every other retryable answer. */
            minfo("Enrollment is being rate-limited by the manager; retrying.%s%s",
                  manager_message ? " " : "", manager_message ? manager_message : "");
            status = W_ENROLL_ERR_SERVER;
            break;
        default:
            merror("Enrollment failed with unexpected HTTP status %ld.%s%s", result->http_code,
                   manager_message ? " " : "", manager_message ? manager_message : "");
            status = W_ENROLL_ERR_SERVER;
            break;
    }

    return status;
}

w_enroll_status_t w_enrollment_process_response(const hc_enroll_result_t *result, const char *enroll_kid,
                                                const char *agent_name) {
    bool keep_unknown = false;
    w_enroll_status_t status;

    assert(result != NULL);

    w_enrollment_note_outcome_unknown(result, enroll_kid, agent_name);

    status = w_enrollment_handle_answer(result, enroll_kid, agent_name, &keep_unknown);

    /* Only a stored key or a 4xx from authd settles the earlier attempt; 407, 408 and 429 come
     * from intermediaries or the transport. */
    const long code = result->http_code;
    const bool verdict = (code == 200 && status == W_ENROLL_OK) ||
                         (code >= 400 && code < 500 && code != 407 && code != 408 && code != 429);

    if (verdict && !keep_unknown) {
        w_enrollment_clear_outcome_unknown();
    }

    return status;
}

/**
 * @brief Maps a 401's failure class onto the three answers the agent has.
 *
 * The class strings are the manager's own (remoted's authMiddleware.cpp), and the mapping is the
 * one the design fixes in §2.9: only `unknown_agent` may cost an identity, only `invalid_signature`
 * is worth giving up on, and everything else -- including a class this agent does not recognise and
 * a 401 with no readable class at all -- retries without touching the credential.
 *
 * @param auth_class The body's `error.code` as a string, or NULL when it was absent or numeric.
 * @param manager_message The body's `error.message`, or NULL.
 * @param credential What the refused attempt presented. It only changes the words: which side the
 *        operator has to fix, and how loud a refusal that is part of a normal recovery is.
 */
STATIC w_enroll_status_t w_enrollment_classify_auth_failure(const char *auth_class,
                                                            const char *manager_message,
                                                            w_enroll_credential_t credential) {
    const char *detail_sep = manager_message ? ": " : "";
    const char *detail = manager_message ? manager_message : "";
    const char *paren_open = manager_message ? " (" : "";
    const char *paren_close = manager_message ? ")" : "";

    if (auth_class == NULL) {
        /* Fail-safe, never fail-closed (design §2.9 rule 3): an older manager, an intermediary that
         * replaced the body, or a class this build does not know. A manager that cannot say why it
         * refused us has not told us to throw away our credential. */
        merror("Enrollment rejected by the manager: invalid or missing authentication, with no "
               "failure class named%s%s. Retrying without changing the credential.", detail_sep, detail);
        return W_ENROLL_ERR_AUTH_RETRY;
    }

    if (strcmp(auth_class, "unknown_agent") == 0) {
        /* Only reachable from authd's 9026, and only a re-enrollment bearer can provoke it: a
         * password or token enrollment asserts no identity for the manager to fail to find. So the
         * secret this attempt signed with names an agent the manager no longer has.
         *
         * That is the first step of an ordinary recovery, not a failure: an agent removed on the
         * manager tries its own secret first, is told it is unknown, discards it and enrolls again
         * with its password or token right after (w_enrollment_apply_policy()). Only a failure of
         * that next attempt is an error, and it is logged as one. The same answer without a
         * re-enrollment secret behind it should not happen, and stays an error. */
        if (credential == W_ENROLL_CREDENTIAL_REENROLL) {
            /* authd answers this code both for an agent it does not have and for one whose row
             * holds no re-enrollment secret (rebuilt from client.keys, say), so the line does not
             * claim which. */
            mwarn("The manager does not recognize this agent's re-enrollment credential%s%s%s; "
                  "usually the agent was removed on the manager. The agent discards its stored "
                  "re-enrollment credential and enrolls again.",
                  paren_open, detail, paren_close);
        } else {
            merror("The manager does not know the agent this re-enrollment was signed for%s%s. The "
                   "stored re-enrollment secret is no longer usable.", detail_sep, detail);
        }
        return W_ENROLL_ERR_IDENTITY_GONE;
    }

    if (strcmp(auth_class, "invalid_signature") == 0) {
        /* The credential was judged and failed on something a fresh attempt cannot change by
         * itself: the signature, the token's shape, or the identity it claims. So this must never
         * trigger re-enrollment -- a new identity fixes none of them, and #39064 states the rule
         * as "preserves credentials and explicitly prevents re-enrollment".
         *
         * It does NOT stop the loop, though, unless an enrollment token signed the request (below).
         * A 401 here can still be fixed without the agent doing anything -- the manager's own
         * authd.pass corrected to match this endpoint's, or a re-enrollment secret restored on the
         * master -- and an agent that stopped would not notice. The retry is bounded by the
         * caller's backoff ramp.
         *
         * With a password the mismatch can be on either side, and the file the operator is most
         * likely to have got wrong is this agent's own, so the line names it. */
        if (credential == W_ENROLL_CREDENTIAL_PASSWORD) {
            const char *path = w_enrollment_password_path();

            if (w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_PASSWORD, NULL, time(NULL))) {
                merror("Enrollment rejected by the manager: the enrollment password in '%s' does not "
                       "match the manager's%s%s%s. Set the same enrollment password on this agent and "
                       "on the manager.",
                       path, paren_open, detail, paren_close);
            } else {
                mdebug1("Enrollment still rejected by the manager: the enrollment password in '%s' "
                        "does not match the manager's; retrying.", path);
            }
            return W_ENROLL_ERR_AUTH_RETRY;
        }

        /* Neither token caller retries this (token_enroll_classify_refusal()), so no retry is claimed. */
        if (credential == W_ENROLL_CREDENTIAL_TOKEN) {
            merror("Enrollment rejected by the manager: the enrollment token's signature was refused%s%s.",
                   detail_sep, detail);
            return W_ENROLL_ERR_AUTH_RETRY;
        }

        merror("Enrollment rejected by the manager: the credential's signature was refused%s%s. "
               "This will keep failing until the credential is corrected on the manager; the "
               "agent is keeping the one it has and retrying.", detail_sep, detail);
        return W_ENROLL_ERR_AUTH_RETRY;
    }

    /* stale_token, token_unknown, enrollment_key_unavailable, invalid_request, and anything this
     * build has not heard of. token_expired and token_revoked never get here: they refuse the
     * token itself, and w_enrollment_process_response() stops on them first.
     *
     * An invalid_request to an attempt that presented nothing at all is the manager saying it
     * requires a credential: retried, since an operator can still put the password in place, but
     * an error, since nothing will change until someone does. */
    if (strcmp(auth_class, "invalid_request") == 0 && credential == W_ENROLL_CREDENTIAL_NONE) {
        const char *path = w_enrollment_password_path();
        /* The attempt presented no password, but the file may still be there: one the agent
         * cannot read, or too short for w_enrollment_load_password() to take, is skipped as if
         * absent. Telling the operator to put the password in a file that already exists would
         * send them the wrong way. */
        const bool unusable_file = agt->enrollment.authorization_pass_path != NULL && IsFile(path) == 0;
        /* Its own kind: an operator who answers "no password" by writing a file the agent cannot
         * use must see the ERROR that says so at once, not an hour after the first one. */
        const w_enroll_refusal_t kind =
            unusable_file ? W_ENROLL_REFUSAL_UNUSABLE_PASSWORD_FILE : W_ENROLL_REFUSAL_NO_CREDENTIAL;

        if (w_enrollment_refusal_is_due(kind, NULL, time(NULL))) {
            if (unusable_file) {
                merror("Enrollment rejected by the manager: it requires an enrollment password or token, "
                       "and the agent could not use its password file '%s'%s%s%s. The file cannot be "
                       "read by the agent, or it is too short to hold a password. Fix its permissions "
                       "or its contents, or enroll with an enrollment token.",
                       path, paren_open, detail, paren_close);
            } else {
                merror("Enrollment rejected by the manager: it requires an enrollment password or token, "
                       "and this agent has neither%s%s%s. Put the manager's enrollment password in '%s', "
                       "or enroll with an enrollment token.",
                       paren_open, detail, paren_close, path);
            }
        } else {
            mdebug1("Enrollment still rejected by the manager: it requires an enrollment password or "
                    "token, and %s; retrying.",
                    unusable_file ? "the agent could not use its password file" : "this agent has neither");
        }
        return W_ENROLL_ERR_AUTH_RETRY;
    }

    minfo("Enrollment rejected by the manager: %s%s%s. Retrying.", auth_class, detail_sep, detail);
    return W_ENROLL_ERR_AUTH_RETRY;
}

w_enroll_action_t w_enrollment_apply_policy(w_enroll_status_t status) {
    switch (status) {
        case W_ENROLL_OK:
            return W_ENROLL_ACTION_STOP;

        case W_ENROLL_ERR_AUTH_FATAL:
            /* w_enrollment_process_response() already named the reason and said retrying will not
             * help; nothing to add here. */
            return W_ENROLL_ACTION_STOP;

        case W_ENROLL_ERR_IDENTITY_GONE:
            /* The secret is dead: it can only ever produce this same rejection, and while it is on
             * disk w_enrollment_build_request() keeps preferring it over anything that still works.
             * Shred it, then keep going.
             *
             * Shredding is what makes the next attempt a different request, and that is why
             * retrying here is not the loop #39064 set out to remove. With the dead secret gone the
             * agent is in exactly the state of one that has never enrolled, and an agent in that
             * state enrolls: it may have a token or a password to present, or it may have nothing
             * at all -- which, on a manager that accepts credential-less enrollment, is not a dead
             * end but the ordinary path, and is how most such agents got their first identity.
             *
             * Stopping instead would cost an open-enrollment fleet any way to recover from a
             * rebuilt or restored manager without an operator visiting every endpoint, on a manager
             * that would have taken them all straight back. The refusal the DoD wanted stopped --
             * the manager refusing the token itself -- is W_ENROLL_ERR_AUTH_FATAL's job; it still
             * stops. */
            w_reenroll_secret_clear();

            if (w_enrollment_fallback_credential_exists()) {
                minfo("Falling back to the configured enrollment credential.");
            } else {
                minfo("No enrollment credential is configured; retrying enrollment without one. "
                      "This succeeds only where the manager accepts credential-less enrollment.");
            }

            return W_ENROLL_ACTION_RETRY;

        case W_ENROLL_ERR_TRANSPORT:
        case W_ENROLL_ERR_INVALID_REQUEST:
        case W_ENROLL_ERR_AUTH_RETRY:
        case W_ENROLL_ERR_DISABLED:
        case W_ENROLL_ERR_FORBIDDEN:
        case W_ENROLL_ERR_DUPLICATE:
        case W_ENROLL_ERR_SERVER:
        default:
            /* Everything else is or may be transient: a manager that is down, one whose operator
             * has not enabled enrollment yet, a worker whose copy of the token store is catching
             * up. These are what the retry ramp exists for. */
            return W_ENROLL_ACTION_RETRY;
    }
}

/**
 * @brief Is there any credential left to enroll with, other than the re-enrollment secret?
 *
 * Presence only -- whether the manager will accept it is the manager's call, and an unreadable or
 * empty file is the same as none. The one-shot enrollment token counts: if it is still on disk the
 * bootstrap has not consumed it, so the next start can use it.
 *
 * This chooses a log line, not a decision: the agent retries after shredding a dead secret either
 * way. An operator reading "retrying without one" needs to know the fleet is open-enrolling; one
 * reading "falling back" needs to know which credential is now in play.
 */
STATIC int w_enrollment_fallback_credential_exists(void) {
    if (IsFile(AGENT_ENROLLMENT_TOKEN_FILE) == 0 && FileSize(AGENT_ENROLLMENT_TOKEN_FILE) > 0) {
        return 1;
    }

    if (agt->enrollment.authorization_pass_path != NULL) {
        char *password = w_enrollment_load_password(agt->enrollment.authorization_pass_path);

        if (password != NULL) {
            os_free(password);
            return 1;
        }
    }

    return 0;
}

/**
 * @brief Resolves the agent name for the enrollment request: the configured
 *        <agent_name>, or the local hostname when unset.
 * @return A pointer the caller must free UNLESS it equals agt->enrollment.agent_name
 *         (a borrowed, configured value) -- mirrors the legacy
 *         w_enrollment_extract_agent_name()'s ownership convention.
 */
STATIC char *w_enrollment_extract_agent_name(void) {
    char *agent_name = NULL;

    if (agt->enrollment.agent_name == NULL) {
        os_malloc(513, agent_name);
        agent_name[512] = '\0';
        if (gethostname(agent_name, 512 - 1) != 0) {
            merror("Unable to extract hostname. Custom agent name not set.");
            os_free(agent_name);
            return NULL;
        }
        OS_ConvertToValidAgentName(agent_name);
    } else {
        agent_name = agt->enrollment.agent_name;
    }

    if (!OS_IsValidName(agent_name)) {
        merror("Invalid agent name \"%s\". Please pick a valid name.", agent_name);
        if (agent_name != agt->enrollment.agent_name) {
            os_free(agent_name);
        }
        return NULL;
    }

    return agent_name;
}

/**
 * @brief Resolves the "ip" body field per #38465's 3-case mapping of the
 *        legacy IP:'...' field:
 *        - agent_address configured (and use_source_ip=no) -> the explicit IP.
 *        - use_source_ip=yes (no agent_address) -> the literal "src" (a plain
 *          string value, same sentinel the legacy wire protocol used -- no
 *          special contract support needed, confirmed with the server team).
 *        - neither configured (default) -> *ip_value left NULL: the field is
 *          omitted and the manager decides via its own config, same as today.
 * @return 0 on success; -1 on an invalid/incompatible configuration (nothing sent).
 */
STATIC int w_enrollment_resolve_ip(const char **ip_value) {
    *ip_value = NULL;

    if (agt->enrollment.agent_address && agt->enrollment.use_source_ip) {
        merror("Incompatible agent_address/use_source_ip options: forcing an IP "
               "while also requesting the connection's source IP.");
        return -1;
    }

    if (agt->enrollment.agent_address) {
        if (!OS_IsValidIP(agt->enrollment.agent_address, NULL)) {
            merror("Invalid IP address provided for agent_address.");
            return -1;
        }
        *ip_value = agt->enrollment.agent_address;
    } else if (agt->enrollment.use_source_ip) {
        *ip_value = "src";
    }

    return 0;
}

char *w_enrollment_load_password(const char *path) {
    if (!path) {
        return NULL;
    }

    FILE *fp = wfopen(path, "r");
    if (!fp) {
        return NULL;
    }

    char buf[4096];
    char *read_ok = fgets(buf, sizeof(buf) - 1, fp);
    fclose(fp);

    if (!read_ok || strlen(buf) <= 2) {
        return NULL;
    }

    if (buf[strlen(buf) - 1] == '\n') {
        buf[strlen(buf) - 1] = '\0';
    }

    char *password;
    os_strdup(buf, password);
    return password;
}

/**
 * @brief Stores one "ID NAME IP KEY" line to client.keys.
 *
 * Platform split preserved from the legacy
 * enrollment_op.c:w_enrollment_store_key_entry() (#38465 -- do not unify):
 * Linux writes atomically (temp file + fchmod 0640 + rename); Windows writes
 * the file directly, without atomicity.
 */
STATIC int w_enrollment_store_key_entry(const char *line) {
    assert(line != NULL);

#ifdef WIN32
    FILE *fp = wfopen(KEYS_FILE, "w");

    if (!fp) {
        merror(FOPEN_ERROR, KEYS_FILE, errno, strerror(errno));
        return -1;
    }
    fprintf(fp, "%s\n", line);
    fclose(fp);

#else /* !WIN32 */
    File file;

    if (TempFile(&file, KEYS_FILE, 0) < 0) {
        merror(FOPEN_ERROR, KEYS_FILE, errno, strerror(errno));
        return -1;
    }

    /* The mode and the key go through the descriptor TempFile() returned, and nothing is done to
     * the staged copy by name but the move: w_move_file_nofollow() renames it, or copies it into a
     * client.keys that can't be renamed over, such as a single-file bind mount, without following
     * a link at either name. */
    if (fchmod(fileno(file.fp), 0640) == -1) {
        merror(CHMOD_ERROR, file.name, errno, strerror(errno));
        fclose(file.fp);
        unlink(file.name);
        os_free(file.name);
        return -1;
    }

    /* A short write would install a cut-off key. errno is read right after the call that failed:
     * the fclose() that follows a failed fprintf() may change it. */
    bool failed = (fprintf(file.fp, "%s\n", line) < 0);
    int error = errno;

    if (fclose(file.fp) != 0 && !failed) {
        failed = true;
        error = errno;
    }

    if (failed) {
        merror(FWRITE_ERROR, file.name, error, strerror(error));
        unlink(file.name);
        os_free(file.name);
        return -1;
    }

    if (w_move_file_nofollow(file.name, KEYS_FILE) != 0) {
        unlink(file.name);
        os_free(file.name);
        return -1;
    }
    os_free(file.name);

#endif /* !WIN32 */

    return 0;
}
