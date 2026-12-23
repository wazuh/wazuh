/*
 * Warnings about a shared configuration the agent could not take from the manager
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared_config_warning.h"

#include "agentd.h" /* startup_gate_is_ready() */
#include "sha256_op.h"

static os_sha256 rejected_hash;
static time_t warned_at;

static void warn_rejected(time_t now)
{
    if (startup_gate_is_ready()) {
        mwarn("The shared configuration the manager provides (hash=%s) is invalid; the agent keeps "
              "its current configuration until the manager provides a valid one.",
              rejected_hash);
    } else {
        mwarn("The shared configuration the manager provides (hash=%s) is invalid; the modules stay "
              "on hold until the manager provides a valid one.",
              rejected_hash);
    }

    warned_at = now;
}

void shared_config_warning_reset(void)
{
    rejected_hash[0] = '\0';
    warned_at = 0;
}

void shared_config_warning_raise(const char *hash, time_t now)
{
    snprintf(rejected_hash, sizeof(rejected_hash), "%s", hash ? hash : "?");
    warn_rejected(now);
}

void shared_config_warning_on_manager_hash(const char *manager_hash, time_t now)
{
    if (!rejected_hash[0]) {
        return;
    }

    if (!manager_hash || strcmp(manager_hash, rejected_hash) != 0) {
        // The manager moved on; whatever it advertises now is downloaded
        // and validated on its own.
        rejected_hash[0] = '\0';
        return;
    }

    if (now - warned_at >= SHARED_CONFIG_WARN_INTERVAL) {
        warn_rejected(now);
    }
}
