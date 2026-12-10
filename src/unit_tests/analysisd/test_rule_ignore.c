/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>
#include <pthread.h>

#include "../../headers/shared.h"
#include "../../analysisd/rules.h"
#include "../../analysisd/eventinfo.h"
#include "../../analysisd/rule_ignore.h"

#define T 60
#define T0 ((time_t) 1000)
#define N_THREADS 8

static void *dummy_search(void *a, void *b, void *c, void *d) {
    (void) a; (void) b; (void) c; (void) d;
    return NULL;
}

/* Helpers */

static RuleInfo *rule_new(u_int32_t same_field, u_int32_t context_opts) {
    RuleInfo *rule;
    os_calloc(1, sizeof(RuleInfo), rule);
    rule->context = 1;
    rule->event_search = (void *(*)(void *, void *, void *, void *)) dummy_search;
    rule->same_field = same_field;
    rule->context_opts = context_opts;
    rule->ignore_time = T;
    pthread_mutex_init(&rule->mutex, NULL);
    return rule;
}

static void rule_delete(RuleInfo *rule) {
    w_rule_ignore_free(rule);
    pthread_mutex_destroy(&rule->mutex);
    os_free(rule);
}

static Eventinfo *lf_new(time_t t, const char *agent) {
    Eventinfo *lf;
    os_calloc(1, sizeof(Eventinfo), lf);
    os_calloc(1, sizeof(OSDecoderInfo), lf->decoder_info);
    lf->generate_time = t;
    lf->agent_id = (char *) agent;
    return lf;
}

static void lf_delete(Eventinfo *lf) {
    os_free(lf->fields);
    os_free(lf->decoder_info);
    os_free(lf);
}

static void lf_set_field(Eventinfo *lf, const char *key, const char *value) {
    os_realloc(lf->fields, (lf->nfields + 1) * sizeof(DynamicField), lf->fields);
    lf->fields[lf->nfields].key = (char *) key;
    lf->fields[lf->nfields].value = (char *) value;
    lf->nfields++;
}

/* Event with only a source IP. */
static bool step_ip(RuleInfo *rule, w_ignore_expire_t mode, time_t t, const char *agent, const char *srcip) {
    Eventinfo *lf = lf_new(t, agent);
    bool ret;
    lf->srcip = (char *) srcip;
    ret = w_rule_ignore_in_window(rule, lf, mode);
    lf_delete(lf);
    return ret;
}

/* Fixture */

static int teardown_rule(void **state) {
    if (*state) {
        rule_delete(*state);
        *state = NULL;
    }
    return 0;
}

/* Keyed rules */

static void test_keyed_other_srcip_alerts(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    assert_true(w_rule_ignore_is_keyed(rule));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0, "001", "10.0.0.1"));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 10, "001", "10.0.0.2"));
}

static void test_keyed_same_srcip_in_window(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0, "001", "10.0.0.1"));
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 10, "001", "10.0.0.1"));
}

static void test_keyed_rearm_on_expiry(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0, "001", "10.0.0.1"));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 60, "001", "10.0.0.1"));
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 70, "001", "10.0.0.1"));
}

static void test_keyed_agent_scoped(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0, "001", "10.0.0.1"));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 10, "002", "10.0.0.1"));
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 20, "001", "10.0.0.1"));
}

static void test_keyed_global_frequency(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, FIELD_GFREQUENCY);
    *state = rule;
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0, "001", "10.0.0.1"));
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 10, "002", "10.0.0.1"));
}

static void test_keyed_same_id(void **state) {
    RuleInfo *rule = rule_new(FIELD_ID, 0);
    Eventinfo *a = lf_new(T0, "001");
    Eventinfo *b = lf_new(T0 + 10, "001");
    Eventinfo *c = lf_new(T0 + 20, "001");
    *state = rule;
    a->id = "100";
    b->id = "200";
    c->id = "100";
    assert_false(w_rule_ignore_in_window(rule, a, W_IGNORE_EXPIRE_REARM));
    assert_false(w_rule_ignore_in_window(rule, b, W_IGNORE_EXPIRE_REARM));
    assert_true(w_rule_ignore_in_window(rule, c, W_IGNORE_EXPIRE_REARM));
    lf_delete(a);
    lf_delete(b);
    lf_delete(c);
}

static void test_keyed_same_user_static(void **state) {
    RuleInfo *rule = rule_new(FIELD_USER, 0);
    Eventinfo *a = lf_new(T0, "001");
    Eventinfo *b = lf_new(T0 + 10, "001");
    Eventinfo *c = lf_new(T0 + 20, "001");
    *state = rule;
    a->dstuser = "root";
    b->dstuser = "admin";
    c->dstuser = "root";
    assert_false(w_rule_ignore_in_window(rule, a, W_IGNORE_EXPIRE_REARM));
    assert_false(w_rule_ignore_in_window(rule, b, W_IGNORE_EXPIRE_REARM));
    assert_true(w_rule_ignore_in_window(rule, c, W_IGNORE_EXPIRE_REARM));
    lf_delete(a);
    lf_delete(b);
    lf_delete(c);
}

static void test_keyed_same_field_dynamic(void **state) {
    RuleInfo *rule = rule_new(FIELD_DYNAMICS, 0);
    Eventinfo *a = lf_new(T0, "001");
    Eventinfo *b = lf_new(T0 + 10, "001");
    Eventinfo *c = lf_new(T0 + 20, "001");
    *state = rule;
    os_calloc(2, sizeof(char *), rule->same_fields);
    os_strdup("user.name", rule->same_fields[0]);
    lf_set_field(a, "user.name", "alice");
    lf_set_field(b, "user.name", "bob");
    lf_set_field(c, "user.name", "alice");
    assert_true(w_rule_ignore_is_keyed(rule));
    assert_false(w_rule_ignore_in_window(rule, a, W_IGNORE_EXPIRE_REARM));
    assert_false(w_rule_ignore_in_window(rule, b, W_IGNORE_EXPIRE_REARM));
    assert_true(w_rule_ignore_in_window(rule, c, W_IGNORE_EXPIRE_REARM));
    lf_delete(a);
    lf_delete(b);
    lf_delete(c);
    os_free(rule->same_fields[0]);
    os_free(rule->same_fields);
}

static void test_keyed_not_same_field_ignored(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    Eventinfo *a = lf_new(T0, "001");
    Eventinfo *b = lf_new(T0 + 10, "001");
    Eventinfo *c = lf_new(T0 + 20, "001");
    *state = rule;
    os_calloc(2, sizeof(char *), rule->not_same_fields);
    os_strdup("extra", rule->not_same_fields[0]);
    a->srcip = b->srcip = "10.0.0.1";
    c->srcip = "10.0.0.2";
    lf_set_field(a, "extra", "x");
    lf_set_field(b, "extra", "y");
    lf_set_field(c, "extra", "x");
    assert_false(w_rule_ignore_in_window(rule, a, W_IGNORE_EXPIRE_REARM));
    assert_true(w_rule_ignore_in_window(rule, b, W_IGNORE_EXPIRE_REARM));
    assert_false(w_rule_ignore_in_window(rule, c, W_IGNORE_EXPIRE_REARM));
    lf_delete(a);
    lf_delete(b);
    lf_delete(c);
    os_free(rule->not_same_fields[0]);
    os_free(rule->not_same_fields);
}

static void test_keyed_reset_mode(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0, "001", "10.0.0.1"));
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 10, "001", "10.0.0.1"));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 60, "001", "10.0.0.1"));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 61, "001", "10.0.0.1"));
    /* The window closed at T0 + 60 reopened at T0 + 61. */
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 70, "001", "10.0.0.1"));
}

static void test_keyed_reset_other_srcip(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0, "001", "10.0.0.1"));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 10, "001", "10.0.0.2"));
}

static void test_keyed_null_component(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0, "001", NULL));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 10, "001", "10.0.0.1"));
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 20, "001", NULL));
}

static void test_key_encoding_unambiguous(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP | FIELD_DSTIP, 0);
    Eventinfo *lf;
    *state = rule;

    /* Separator characters inside values must not merge distinct tuples. */
    lf = lf_new(T0, "001");
    lf->srcip = "a|";
    lf->dstip = "b";
    assert_false(w_rule_ignore_in_window(rule, lf, W_IGNORE_EXPIRE_REARM));
    lf_delete(lf);

    lf = lf_new(T0 + 10, "001");
    lf->srcip = "a";
    lf->dstip = "|b";
    assert_false(w_rule_ignore_in_window(rule, lf, W_IGNORE_EXPIRE_REARM));
    lf_delete(lf);

    lf = lf_new(T0 + 20, "001");
    lf->srcip = "1:a";
    lf->dstip = "b";
    assert_false(w_rule_ignore_in_window(rule, lf, W_IGNORE_EXPIRE_REARM));
    lf_delete(lf);

    /* NULL and the empty string are different components. */
    lf = lf_new(T0 + 30, "001");
    lf->srcip = NULL;
    lf->dstip = "";
    assert_false(w_rule_ignore_in_window(rule, lf, W_IGNORE_EXPIRE_REARM));
    lf_delete(lf);

    lf = lf_new(T0 + 40, "001");
    lf->srcip = "";
    lf->dstip = NULL;
    assert_false(w_rule_ignore_in_window(rule, lf, W_IGNORE_EXPIRE_REARM));
    lf_delete(lf);

    /* The same tuples again are inside their own windows. */
    lf = lf_new(T0 + 50, "001");
    lf->srcip = "a|";
    lf->dstip = "b";
    assert_true(w_rule_ignore_in_window(rule, lf, W_IGNORE_EXPIRE_REARM));
    lf_delete(lf);

    lf = lf_new(T0 + 50, "001");
    lf->srcip = "a";
    lf->dstip = "|b";
    assert_true(w_rule_ignore_in_window(rule, lf, W_IGNORE_EXPIRE_REARM));
    lf_delete(lf);
}

static void test_keyed_long_value_no_fallback(void **state) {
    RuleInfo *rule = rule_new(FIELD_DATA, 0);
    char va[301];
    char vb[301];
    Eventinfo *lf;
    OSHashNode *node;
    unsigned int i = 0;
    int count = 0;
    *state = rule;

    memset(va, 'a', 300);
    va[300] = '\0';
    memset(vb, 'b', 300);
    vb[300] = '\0';

    lf = lf_new(T0, "001");
    lf->data = va;
    assert_false(w_rule_ignore_in_window(rule, lf, W_IGNORE_EXPIRE_REARM));
    lf_delete(lf);

    lf = lf_new(T0 + 10, "001");
    lf->data = vb;
    assert_false(w_rule_ignore_in_window(rule, lf, W_IGNORE_EXPIRE_REARM));
    lf_delete(lf);

    lf = lf_new(T0 + 20, "001");
    lf->data = va;
    assert_true(w_rule_ignore_in_window(rule, lf, W_IGNORE_EXPIRE_REARM));
    lf_delete(lf);

    assert_non_null(rule->ignored_keys);
    assert_int_equal(rule->ignored_keys->elements, 2);
    for (node = OSHash_Begin(rule->ignored_keys, &i); node; node = OSHash_Next(rule->ignored_keys, &i, node)) {
        assert_int_equal(strlen(node->key), 65);
        assert_int_equal(node->key[0], '#');
        count++;
    }
    assert_int_equal(count, 2);
}

/* Cap */

static void fill_keys(RuleInfo *rule, int n, time_t t) {
    char ip[32];
    int i;
    for (i = 0; i < n; i++) {
        snprintf(ip, sizeof(ip), "10.1.%d.%d", i / 256, i % 256);
        assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, t, "001", ip));
    }
}

static void test_keyed_cap_fallback(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    fill_keys(rule, W_RULE_IGNORE_MAX_KEYS, T0);
    assert_int_equal(rule->ignored_keys->elements, W_RULE_IGNORE_MAX_KEYS);

    /* All 1024 are alive: new keys share the rule-wide window. */
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 10, "001", "192.168.0.1"));
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 10, "001", "192.168.0.2"));
    assert_int_equal(rule->ignored_keys->elements, W_RULE_IGNORE_MAX_KEYS);
}

static void test_keyed_cap_fallback_reset(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    fill_keys(rule, W_RULE_IGNORE_MAX_KEYS, T0);
    assert_int_equal(rule->ignored_keys->elements, W_RULE_IGNORE_MAX_KEYS);

    /* With the table full of live keys, new keys share the rule-wide window. */
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 10, "001", "192.168.0.1"));
    assert_int_equal(rule->time_ignored, T0 + 10);
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 20, "001", "192.168.0.2"));

    /* The 1024 keys expired at T0 + 60 and are swept: the new key is stored per key again. */
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 70, "001", "192.168.0.3"));
    assert_int_equal(rule->ignored_keys->elements, 1);
}

static void test_keyed_cap_fallback_reset_expiry(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    fill_keys(rule, W_RULE_IGNORE_MAX_KEYS, T0);

    /* The fallback window opens at T0 + 10 while the table is full. */
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 10, "001", "192.168.0.1"));
    assert_int_equal(rule->time_ignored, T0 + 10);

    /* The stored keys are renewed, so the table stays full of live windows... */
    fill_keys(rule, W_RULE_IGNORE_MAX_KEYS, T0 + 65);

    /* ...while the fallback window expires: RESET closes it instead of re-arming it. */
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 75, "001", "192.168.0.2"));
    assert_int_equal(rule->time_ignored, 0);
    assert_int_equal(rule->ignored_keys->elements, W_RULE_IGNORE_MAX_KEYS);
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 76, "001", "192.168.0.3"));
    assert_int_equal(rule->time_ignored, T0 + 76);
}

/* Key length boundary */

static char key_first_char(const RuleInfo *rule, size_t *key_len) {
    unsigned int i = 0;
    OSHashNode *node = OSHash_Begin(rule->ignored_keys, &i);
    assert_non_null(node);
    *key_len = strlen(node->key);
    return node->key[0];
}

static void test_keyed_key_len_boundary(void **state) {
    /* Agent "001" encodes as "3:001|" (6 bytes); a srcip of L bytes (100 <= L <= 999) as
     * "L:<value>|" (L + 5 bytes). L = 117 gives a 128-byte key, L = 118 a 129-byte one. */
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    char value[119];
    size_t key_len;
    *state = rule;

    memset(value, 'x', 117);
    value[117] = '\0';
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0, "001", value));
    assert_int_equal(rule->ignored_keys->elements, 1);
    assert_int_equal(key_first_char(rule, &key_len), '3');
    assert_int_equal(key_len, W_RULE_IGNORE_MAX_KEY_LEN);

    rule_delete(rule);
    rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;

    memset(value, 'x', 118);
    value[118] = '\0';
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0, "001", value));
    assert_int_equal(rule->ignored_keys->elements, 1);
    assert_int_equal(key_first_char(rule, &key_len), '#');
    assert_int_equal(key_len, 65);
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 10, "001", value));
}

static void test_keyed_cap_sweeps_expired(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    fill_keys(rule, W_RULE_IGNORE_MAX_KEYS, T0);
    assert_int_equal(rule->ignored_keys->elements, W_RULE_IGNORE_MAX_KEYS);

    /* All 1024 have expired: they are swept and the new key is stored. */
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 60, "001", "192.168.0.1"));
    assert_int_equal(rule->ignored_keys->elements, 1);
}

/* Unkeyed rules */

static void test_unkeyed_reset_mode(void **state) {
    RuleInfo *rule = rule_new(0, 0);
    *state = rule;
    assert_false(w_rule_ignore_is_keyed(rule));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0, "001", "10.0.0.1"));
    assert_int_equal(rule->time_ignored, T0);
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 10, "001", "10.0.0.1"));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 60, "001", "10.0.0.1"));
    assert_int_equal(rule->time_ignored, 0);
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_RESET, T0 + 61, "001", "10.0.0.1"));
    assert_int_equal(rule->time_ignored, T0 + 61);
}

static void test_unkeyed_rearm_on_expiry(void **state) {
    RuleInfo *rule = rule_new(0, 0);
    *state = rule;
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0, "001", "10.0.0.1"));
    assert_int_equal(rule->time_ignored, T0);
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 60, "001", "10.0.0.1"));
    assert_int_equal(rule->time_ignored, T0 + 60);
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 70, "001", "10.0.0.1"));
}

static void check_unkeyed_window(RuleInfo *rule) {
    assert_false(w_rule_ignore_is_keyed(rule));
    assert_false(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0, "001", "10.0.0.1"));
    assert_true(step_ip(rule, W_IGNORE_EXPIRE_REARM, T0 + 10, "001", "10.0.0.2"));
    assert_int_equal(rule->time_ignored, T0);
    assert_null(rule->ignored_keys);
}

static void test_unkeyed_per_rule_window(void **state) {
    RuleInfo *rule = rule_new(0, 0);
    *state = rule;
    check_unkeyed_window(rule);
}

static void test_noncontext_same_srcip_unkeyed(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    rule->context = 0;
    check_unkeyed_window(rule);
}

static void test_check_diff_same_unkeyed(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, FIELD_DODIFF);
    *state = rule;
    check_unkeyed_window(rule);
}

static void test_no_event_search_unkeyed(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    *state = rule;
    rule->event_search = NULL;
    check_unkeyed_window(rule);
}

/* Free */

static void test_free_populated_and_null(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    RuleInfo *empty = rule_new(FIELD_SRCIP, 0);
    (void) state;

    fill_keys(rule, 16, T0);
    assert_non_null(rule->ignored_keys);
    w_rule_ignore_free(rule);
    assert_null(rule->ignored_keys);
    w_rule_ignore_free(rule);

    /* A rule that never created a hash. */
    assert_null(empty->ignored_keys);
    w_rule_ignore_free(empty);
    assert_null(empty->ignored_keys);

    w_rule_ignore_free(NULL);

    rule_delete(rule);
    rule_delete(empty);
}

/* Concurrency */

typedef struct {
    RuleInfo *rule;
    Eventinfo *lf;
    pthread_barrier_t *barrier;
    bool result;
} thread_arg_t;

static void *thread_main(void *ptr) {
    thread_arg_t *arg = ptr;
    pthread_barrier_wait(arg->barrier);
    arg->result = w_rule_ignore_in_window(arg->rule, arg->lf, W_IGNORE_EXPIRE_REARM);
    return NULL;
}

static void test_keyed_concurrent_same_key(void **state) {
    RuleInfo *rule = rule_new(FIELD_SRCIP, 0);
    Eventinfo *lf = lf_new(T0, "001");
    pthread_t threads[N_THREADS];
    thread_arg_t args[N_THREADS];
    pthread_barrier_t barrier;
    int created = 0;
    int not_ignored = 0;
    int i;
    *state = rule;

    lf->srcip = "10.0.0.1";
    assert_int_equal(pthread_barrier_init(&barrier, NULL, N_THREADS), 0);

    for (i = 0; i < N_THREADS; i++) {
        args[i].rule = rule;
        args[i].lf = lf;
        args[i].barrier = &barrier;
        args[i].result = true;
        if (pthread_create(&threads[i], NULL, thread_main, &args[i]) != 0) {
            break;
        }
        created++;
    }

    /* Threads that could not be created would deadlock the barrier: release it. */
    assert_int_equal(created, N_THREADS);

    for (i = 0; i < created; i++) {
        pthread_join(threads[i], NULL);
        if (!args[i].result) {
            not_ignored++;
        }
    }

    pthread_barrier_destroy(&barrier);
    lf_delete(lf);
    assert_int_equal(not_ignored, 1);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_teardown(test_keyed_other_srcip_alerts, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_same_srcip_in_window, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_rearm_on_expiry, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_agent_scoped, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_global_frequency, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_same_id, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_same_user_static, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_same_field_dynamic, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_not_same_field_ignored, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_reset_mode, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_reset_other_srcip, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_null_component, teardown_rule),
        cmocka_unit_test_teardown(test_key_encoding_unambiguous, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_long_value_no_fallback, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_cap_fallback, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_cap_sweeps_expired, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_cap_fallback_reset, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_cap_fallback_reset_expiry, teardown_rule),
        cmocka_unit_test_teardown(test_keyed_key_len_boundary, teardown_rule),
        cmocka_unit_test_teardown(test_unkeyed_reset_mode, teardown_rule),
        cmocka_unit_test_teardown(test_unkeyed_rearm_on_expiry, teardown_rule),
        cmocka_unit_test_teardown(test_unkeyed_per_rule_window, teardown_rule),
        cmocka_unit_test_teardown(test_noncontext_same_srcip_unkeyed, teardown_rule),
        cmocka_unit_test_teardown(test_check_diff_same_unkeyed, teardown_rule),
        cmocka_unit_test_teardown(test_no_event_search_unkeyed, teardown_rule),
        cmocka_unit_test(test_free_populated_and_null),
        cmocka_unit_test_teardown(test_keyed_concurrent_same_key, teardown_rule),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
