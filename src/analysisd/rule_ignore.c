/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"
#include "rules.h"
#include "eventinfo.h"
#include "rule_ignore.h"
#include "os_crypto/sha256/sha256_op.h"

/* Initial number of rows of the per-key table. OSHash never grows by itself, so it is sized up
 * front for W_RULE_IGNORE_MAX_KEYS entries. */
#define W_RULE_IGNORE_HASH_SIZE 2048

/* Encoding of a component whose value is NULL. It can never be produced by a real value, which
 * always starts with its length. */
#define W_RULE_IGNORE_NULL_COMPONENT "~|"

bool w_rule_ignore_is_keyed(const RuleInfo *rule) {
    /* Same condition under which OS_CheckIfRuleMatch() runs the correlation search: only then do
     * the same_* options select which events are grouped together. */
    return rule->context == 1 && !(rule->context_opts & FIELD_DODIFF) && rule->event_search &&
           (rule->same_field & (ALL_FIELDS | FIELD_DYNAMICS));
}

/**
 * @brief Rule-wide ignore window, kept in rule->time_ignored.
 *
 * Same logic analysisd and wazuh-logtest have always applied to every rule with ignore_time.
 */
static bool w_rule_ignore_unkeyed(RuleInfo *rule, const Eventinfo *lf, w_ignore_expire_t mode) {

    if (rule->time_ignored == 0) {
        rule->time_ignored = lf->generate_time;
    } else if ((lf->generate_time - rule->time_ignored) < rule->ignore_time) {
        /* If the current time - the time the rule was ignored is less than the time it should be
         * ignored, the event is inside the window */
        return true;
    } else if (mode == W_IGNORE_EXPIRE_REARM) {
        rule->time_ignored = lf->generate_time;
    } else {
        rule->time_ignored = 0;
    }

    return false;
}

/* Length of the encoded form of a component: "<len>:<value>|" or "~|" */
static size_t w_rule_ignore_component_len(const char *value) {

    if (value == NULL) {
        return strlen(W_RULE_IGNORE_NULL_COMPONENT);
    }

    size_t len = strlen(value);
    int prefix = snprintf(NULL, 0, "%zu:", len);

    return (size_t)prefix + len + 1;
}

/* Append the encoded form of a component at pos; returns the number of characters written */
static size_t w_rule_ignore_component_write(char *pos, const char *value) {

    if (value == NULL) {
        memcpy(pos, W_RULE_IGNORE_NULL_COMPONENT, strlen(W_RULE_IGNORE_NULL_COMPONENT) + 1);
        return strlen(W_RULE_IGNORE_NULL_COMPONENT);
    }

    size_t len = strlen(value);
    int prefix = sprintf(pos, "%zu:", len);

    memcpy(pos + prefix, value, len);
    pos[prefix + len] = '|';
    pos[prefix + len + 1] = '\0';

    return (size_t)prefix + len + 1;
}

/**
 * @brief Walk the components of the correlation key of an event.
 *
 * The key mirrors what the correlation search compares: the agent (unless the rule correlates
 * across agents with global_frequency), every static same_* field in field_offset order, and every
 * dynamic same_field in declaration order. Each component is length-prefixed so that values
 * containing separators cannot make two different events share a key.
 *
 * @param rule Keyed rule.
 * @param lf Event.
 * @param buffer Where to write the key, or NULL to only measure it.
 * @return Length of the encoded key, without the terminating NUL.
 */
static size_t w_rule_ignore_compose(const RuleInfo *rule, const Eventinfo *lf, char *buffer) {

    size_t total = 0;

#define W_RULE_IGNORE_COMPONENT(value)                                                \
    do {                                                                              \
        const char *_v = (value);                                                     \
        total += buffer ? w_rule_ignore_component_write(buffer + total, _v)           \
                        : w_rule_ignore_component_len(_v);                            \
    } while (0)

    if (!(rule->context_opts & FIELD_GFREQUENCY)) {
        W_RULE_IGNORE_COMPONENT(lf->agent_id);
    }

    for (unsigned int i = 0; i < N_FIELDS; i++) {
        if (rule->same_field & ALL_FIELDS & (1U << i)) {
            W_RULE_IGNORE_COMPONENT(*(char *const *)((const char *)lf + field_offset[i]));
        }
    }

    if (rule->same_fields) {
        for (unsigned int i = 0; rule->same_fields[i]; i++) {
            W_RULE_IGNORE_COMPONENT(FindField(lf, rule->same_fields[i]));
        }
    }

#undef W_RULE_IGNORE_COMPONENT

    return total;
}

/**
 * @brief Remove the expired windows of a full per-key table.
 *
 * Runs at most once per second per rule, so that a flood of new keys on a full table does not
 * rescan it for every event.
 */
static void w_rule_ignore_sweep(RuleInfo *rule, time_t now) {

    if (now == rule->ignored_keys_swept) {
        return;
    }

    rule->ignored_keys_swept = now;

    unsigned int i = 0;
    OSHashNode *node = OSHash_Begin(rule->ignored_keys, &i);

    while (node) {
        /* Take the next node before the current one can be released */
        OSHashNode *next = OSHash_Next(rule->ignored_keys, &i, node);
        const time_t *opened = (const time_t *)node->data;

        if ((now - *opened) >= rule->ignore_time) {
            time_t *value = OSHash_Delete(rule->ignored_keys, node->key);
            os_free(value);
        }

        node = next;
    }
}

/* Create the per-key table on first use. Returns false if it cannot be created. */
static bool w_rule_ignore_init_table(RuleInfo *rule) {

    if (rule->ignored_keys) {
        return true;
    }

    OSHash *table = OSHash_Create();

    if (table == NULL) {
        return false;
    }

    if (!OSHash_setSize(table, W_RULE_IGNORE_HASH_SIZE)) {
        /* A failed resize may leave rows and table out of step, so OSHash_Free() could read past
         * the table. The table holds no nodes yet: release its parts directly. */
        os_free(table->table);
        pthread_rwlock_destroy(&table->mutex);
        os_free(table);
        return false;
    }

    OSHash_SetFreeDataPointer(table, free);
    rule->ignored_keys = table;

    return true;
}

/* Per-key window lookup and update. Must be called with rule->mutex held. */
static bool w_rule_ignore_keyed_locked(RuleInfo *rule, const Eventinfo *lf, const char *key,
                                       w_ignore_expire_t mode) {

    const time_t now = lf->generate_time;

    if (!w_rule_ignore_init_table(rule)) {
        mdebug2("Rule %d: cannot create the per-key ignore table; using the rule-wide ignore window.",
                rule->sigid);
        return w_rule_ignore_unkeyed(rule, lf, mode);
    }

    time_t *opened = OSHash_Get(rule->ignored_keys, key);

    if (opened) {
        if ((now - *opened) < rule->ignore_time) {
            return true;
        }

        if (mode == W_IGNORE_EXPIRE_REARM) {
            *opened = now;
        } else {
            time_t *value = OSHash_Delete(rule->ignored_keys, key);
            os_free(value);
        }

        return false;
    }

    if (rule->ignored_keys->elements >= W_RULE_IGNORE_MAX_KEYS) {
        w_rule_ignore_sweep(rule, now);
    }

    if (rule->ignored_keys->elements < W_RULE_IGNORE_MAX_KEYS) {
        time_t *value;

        os_malloc(sizeof(time_t), value);
        *value = now;

        if (OSHash_Add(rule->ignored_keys, key, value) == 2) {
            return false;
        }

        os_free(value);
        mdebug2("Rule %d: cannot store a per-key ignore window; using the rule-wide ignore window.",
                rule->sigid);
    } else {
        mdebug2("Rule %d: per-key ignore table is full (%d keys); using the rule-wide ignore window.",
                rule->sigid, W_RULE_IGNORE_MAX_KEYS);
    }

    /* Bounded memory over precision: once the table cannot take the key, the rule degrades to
     * the single rule-wide window it had before per-key windows existed. */
    return w_rule_ignore_unkeyed(rule, lf, mode);
}

bool w_rule_ignore_in_window(RuleInfo *rule, const Eventinfo *lf, w_ignore_expire_t mode) {

    if (!w_rule_ignore_is_keyed(rule)) {
        return w_rule_ignore_unkeyed(rule, lf, mode);
    }

    /* Build the key before taking the lock so that the critical section only touches the table */
    size_t len = w_rule_ignore_compose(rule, lf, NULL);
    char *encoded;
    char stored[1 + sizeof(os_sha256)];
    const char *key;

    os_malloc(len + 1, encoded);
    encoded[0] = '\0';
    w_rule_ignore_compose(rule, lf, encoded);

    if (len > W_RULE_IGNORE_MAX_KEY_LEN) {
        /* Long keys are stored by digest to bound the memory of each entry. A digest cannot
         * collide with a plain key: those start with a digit or '~'. */
        stored[0] = '#';
        OS_SHA256_String(encoded, stored + 1);
        key = stored;
    } else {
        key = encoded;
    }

    /* Several analysisd threads can match the same rule at once: the check and the update of a
     * window must be atomic, and the table itself is not thread-safe through this API. */
    w_mutex_lock(&rule->mutex);
    bool in_window = w_rule_ignore_keyed_locked(rule, lf, key, mode);
    w_mutex_unlock(&rule->mutex);

    os_free(encoded);

    return in_window;
}

void w_rule_ignore_free(RuleInfo *rule) {

    if (rule == NULL || rule->ignored_keys == NULL) {
        return;
    }

    /* The table owns its values through the free pointer set at creation */
    OSHash_Free(rule->ignored_keys);
    rule->ignored_keys = NULL;
}
