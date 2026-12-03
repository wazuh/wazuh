/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef RULE_IGNORE_H
#define RULE_IGNORE_H

#include "eventinfo.h"

/** Maximum number of live per-key ignore windows kept for a single rule. */
#define W_RULE_IGNORE_MAX_KEYS 1024

/** Encoded keys longer than this are stored as "#" followed by their SHA-256 hex digest. */
#define W_RULE_IGNORE_MAX_KEY_LEN 128

/**
 * @brief What happens to an ignore window once it has expired.
 */
typedef enum {
    W_IGNORE_EXPIRE_REARM, ///< Open a new window at the current event time (analysisd)
    W_IGNORE_EXPIRE_RESET  ///< Close the window; the next match opens a new one (wazuh-logtest)
} w_ignore_expire_t;

/**
 * @brief Check whether the ignore window of a rule is tracked per correlation key.
 *
 * A rule is keyed when it actually correlates events (it is a context rule without check_diff and
 * with an event search) and it declares at least one same_* option. The key is the agent ID
 * (unless global_frequency is set) plus the values of every same_* field of the rule.
 *
 * @param rule Rule to check.
 * @return true if the rule keeps one ignore window per correlation key, false otherwise.
 */
bool w_rule_ignore_is_keyed(const RuleInfo *rule);

/**
 * @brief Check whether an event that matched a rule falls inside the rule's ignore window.
 *
 * Must be called only for rules with ignore_time set. When the event is outside the window, the
 * window is opened or renewed as if the rule alerted:
 * - Not in a window yet: the window opens at the event time; returns false.
 * - Inside the window (now - opened < ignore_time): returns true.
 * - Window expired: REARM opens a new window at the event time, RESET closes it; returns false.
 *
 * Keyed rules (see w_rule_ignore_is_keyed()) keep one window per correlation key, protected by the
 * rule mutex and bounded to W_RULE_IGNORE_MAX_KEYS entries. When the bound is reached, or the
 * per-key store cannot be used, the rule-wide window is used instead. Other rules use the
 * rule-wide window, without locking.
 *
 * @param rule Rule that matched the event.
 * @param lf Event that matched the rule.
 * @param mode What to do with an expired window.
 * @return true if the event is inside the ignore window and must not alert with this rule.
 */
bool w_rule_ignore_in_window(RuleInfo *rule, const Eventinfo *lf, w_ignore_expire_t mode);

/**
 * @brief Free the per-key ignore windows of a rule.
 *
 * @param rule Rule whose windows are released. NULL or a rule without windows is a no-op.
 */
void w_rule_ignore_free(RuleInfo *rule);

#endif /* RULE_IGNORE_H */
