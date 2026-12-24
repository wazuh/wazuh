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

#include <inttypes.h>
#include <stdbool.h>

#include "agentd.h" /* startup_gate_is_ready() */
#include "sha256_op.h"

static struct {
    shared_config_problem_t problem;
    os_sha256 hash; ///< Empty when there is nothing to report.
    char detail[OS_SIZE_1024];
    time_t warned_at;
} pending;

static uint64_t max_bytes;
static uint32_t timeout_ms;

static void warn_invalid(const char *effect)
{
    mwarn("The shared configuration the manager provides (hash=%s) is invalid; %s until the manager "
          "provides a valid one.", pending.hash, effect);
}

static void warn_too_large(const char *effect)
{
    mwarn("The shared configuration the manager provides (hash=%s) is larger than "
          "agent.https_config_max_download_bytes (%" PRIu64 " bytes); %s until the manager provides a "
          "smaller one, or the limit is raised and the agent restarted.", pending.hash, max_bytes, effect);
}

static void warn_timed_out(const char *effect)
{
    mwarn("The shared configuration the manager provides (hash=%s) could not be downloaded within "
          "agent.https_stateful_timeout (%" PRIu32 " ms); %s and the download will be tried again.",
          pending.hash, timeout_ms, effect);
}

static void warn_not_written(const char *effect)
{
    mwarn("The shared configuration the manager provides (hash=%s) could not be written to a temporary "
          "file (%s); %s and the download will be tried again.", pending.hash, pending.detail, effect);
}

static void warn_pending(time_t now)
{
    const char *effect = startup_gate_is_ready() ? "the agent keeps its current configuration"
                                                 : "the modules stay on hold";

    switch (pending.problem) {
        case SHARED_CONFIG_INVALID:
            warn_invalid(effect);
            break;
        case SHARED_CONFIG_TOO_LARGE:
            warn_too_large(effect);
            break;
        case SHARED_CONFIG_TIMED_OUT:
            warn_timed_out(effect);
            break;
        case SHARED_CONFIG_NOT_WRITTEN:
            warn_not_written(effect);
            break;
    }

    pending.warned_at = now;
}

static bool is_pending(const char *hash)
{
    return pending.hash[0] && hash && strcmp(hash, pending.hash) == 0;
}

/// Whether nothing but the manager's hash is left to repeat the warning.
static bool stays_until_changed(void)
{
    return pending.problem == SHARED_CONFIG_INVALID || pending.problem == SHARED_CONFIG_TOO_LARGE;
}

static bool interval_elapsed(time_t now)
{
    return now - pending.warned_at >= SHARED_CONFIG_WARN_INTERVAL;
}

void shared_config_warning_reset(uint64_t max_download_bytes, uint32_t download_timeout_ms)
{
    memset(&pending, 0, sizeof(pending));
    max_bytes = max_download_bytes;
    timeout_ms = download_timeout_ms;
}

void shared_config_warning_raise(shared_config_problem_t problem, const char *hash, const char *detail, time_t now)
{
    if (pending.problem == problem && is_pending(hash) && !interval_elapsed(now)) {
        return;
    }

    pending.problem = problem;
    snprintf(pending.hash, sizeof(pending.hash), "%s", hash ? hash : "?");
    snprintf(pending.detail, sizeof(pending.detail), "%s", detail ? detail : "");
    warn_pending(now);
}

void shared_config_warning_on_manager_hash(const char *manager_hash, time_t now)
{
    // The other problems are tried again within minutes, and report themselves if they fail.
    if (is_pending(manager_hash) && stays_until_changed() && interval_elapsed(now)) {
        warn_pending(now);
    }
}

void shared_config_warning_on_applied(const char *hash)
{
    if (is_pending(hash)) {
        pending.hash[0] = '\0';
    }
}
