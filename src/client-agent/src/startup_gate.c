/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/*
 * One feed: the manager-reported config_hash (SHA-256, #37733) against a
 * SHA-256 of the local merged.mg. The legacy handshake fed the same decision an
 * MD5 merged_sum -- two digests that could never agree -- and went with the TCP
 * data path (#38030). SHA-256 survives: it is what the manager advertises and
 * what /download already verifies with (configFetcher.cpp).
 */

#include "shared.h"
#include "agentd.h"
#include "sha256_op.h"

static pthread_mutex_t startup_gate_mutex = PTHREAD_MUTEX_INITIALIZER;
static bool startup_gate_enabled = false;
static bool startup_gate_ready = true;
static char startup_gate_reason[OS_SIZE_128] = "disabled";
static bool startup_gate_download_pending = false;

/* Every instant below comes from w_get_monotonic_time(): they are only ever
 * compared with each other, and a wall clock stepped back (NTP, an operator)
 * would otherwise hold the daemons' tasks for as long as the step.
 *
 * When this process's own gate opened. The other daemons each poll it (via
 * startup_gate_wait_for_ready()) on their own STARTUP_GATE_POLL_INTERVAL and
 * then still need a moment to open their own command socket, so "the gate is
 * open" is not the same instant as "every daemon is answering" -- see
 * startup_gate_is_settled(). */
static time_t startup_gate_ready_since = 0;

/* The last reload (or restart) this process asked for, and the last one it
 * saw complete (agentd's SIGUSR1 handler). Kept apart from
 * startup_gate_download_pending: that flag only tracks a configuration apply
 * and stays set when no reload follows it, while /control tasks need to know
 * whether the daemons they are handed to are being restarted right now,
 * whatever asked for it. */
static time_t startup_gate_reload_dispatched_at = 0;
static time_t startup_gate_reload_completed_at = 0;

static void startup_gate_set_locked(bool ready, const char *reason) {
    startup_gate_ready = ready;
    startup_gate_ready_since = ready ? w_get_monotonic_time() : 0;

    if (reason && reason[0]) {
        snprintf(startup_gate_reason, sizeof(startup_gate_reason), "%s", reason);
    } else {
        snprintf(startup_gate_reason, sizeof(startup_gate_reason), "unknown");
    }
}

void startup_gate_initialize(void) {
    const bool enabled = agt->flags.remote_conf;

    w_mutex_lock(&startup_gate_mutex);

    startup_gate_enabled = enabled;
    startup_gate_download_pending = false;
    startup_gate_reload_dispatched_at = 0;
    startup_gate_reload_completed_at = 0;

    if (enabled) {
        startup_gate_set_locked(false, "waiting_config_hash");
    } else {
        startup_gate_set_locked(true, "disabled");
    }

    w_mutex_unlock(&startup_gate_mutex);
}

void startup_gate_mark_download_pending(void) {
    w_mutex_lock(&startup_gate_mutex);
    startup_gate_download_pending = true;
    w_mutex_unlock(&startup_gate_mutex);
}

void startup_gate_clear_download_pending(void) {
    w_mutex_lock(&startup_gate_mutex);
    startup_gate_download_pending = false;
    w_mutex_unlock(&startup_gate_mutex);
}

void startup_gate_release_from_https_apply(void) {
    // /download already verified the bytes' SHA-256 against the manager's
    // config_hash before the callback fired, and bridge_on_config_downloaded()
    // has since validated, published and written those exact bytes. That is
    // the invariant the gate exists for, so it opens directly, with no second
    // comparison -- but only while that apply is pending. agentd's SIGUSR1
    // handler calls this on every reload, and a reload nobody's validated
    // download asked for (a manual "wazuh-control reload") proves nothing
    // about the configuration on disk.
    w_mutex_lock(&startup_gate_mutex);
    const bool pending = startup_gate_download_pending;
    startup_gate_download_pending = false;

    if (startup_gate_enabled && !startup_gate_ready && pending) {
        startup_gate_set_locked(true, "https_config_applied");
        w_mutex_unlock(&startup_gate_mutex);
        mdebug1("Startup hash gate released via HTTPS configuration apply (https_config_applied).");
        return;
    }

    w_mutex_unlock(&startup_gate_mutex);
}

bool startup_gate_release_for_tasks(const char *manager_sha256) {
    os_sha256 local_sha256;
    bool hash_match = false;

    w_mutex_lock(&startup_gate_mutex);
    const bool open = !startup_gate_enabled || startup_gate_ready;
    const bool pending = startup_gate_download_pending;
    w_mutex_unlock(&startup_gate_mutex);

    if (open) {
        return true;
    }

    if (pending) {
        // A downloaded configuration is being applied: its reload opens the
        // gate, and opening it now would start the modules a moment before
        // that reload restarts them.
        return false;
    }

    if (OS_SHA256_File(SHAREDCFG_FILE, local_sha256, OS_BINARY) != 0) {
        // Nothing the manager ever validated is on disk (a fresh install):
        // the modules have no configuration to start with but the one about
        // to be downloaded.
        return false;
    }

    hash_match = manager_sha256 && strcmp(local_sha256, manager_sha256) == 0;

    w_mutex_lock(&startup_gate_mutex);

    if (startup_gate_ready) {
        w_mutex_unlock(&startup_gate_mutex);
        return true;
    }

    if (startup_gate_download_pending) {
        // An apply started while the file was being hashed.
        w_mutex_unlock(&startup_gate_mutex);
        return false;
    }

    startup_gate_set_locked(true, hash_match ? "https_hash_match" : "pending_tasks");
    w_mutex_unlock(&startup_gate_mutex);

    if (hash_match) {
        mdebug1("Startup hash gate: manager config hash (SHA-256) matches local, gate released.");
    } else {
        minfo("Starting with the current configuration to run the pending tasks; the new shared "
              "configuration is applied once they are dispatched.");
    }

    return true;
}

void startup_gate_note_reload_dispatched(void) {
    w_mutex_lock(&startup_gate_mutex);
    startup_gate_reload_dispatched_at = w_get_monotonic_time();
    w_mutex_unlock(&startup_gate_mutex);
}

void startup_gate_note_reload_not_dispatched(void) {
    w_mutex_lock(&startup_gate_mutex);
    startup_gate_reload_dispatched_at = 0;
    w_mutex_unlock(&startup_gate_mutex);
}

void startup_gate_note_reload_completed(void) {
    w_mutex_lock(&startup_gate_mutex);
    startup_gate_reload_dispatched_at = 0;
    startup_gate_reload_completed_at = w_get_monotonic_time();
    w_mutex_unlock(&startup_gate_mutex);
}

bool startup_gate_reload_in_progress(void) {
    w_mutex_lock(&startup_gate_mutex);
    const time_t dispatched_at = startup_gate_reload_dispatched_at;
    w_mutex_unlock(&startup_gate_mutex);

    return dispatched_at != 0 && w_get_monotonic_time() - dispatched_at < STARTUP_GATE_RELOAD_MAX_WAIT;
}

bool startup_gate_tasks_ready(void) {
    w_mutex_lock(&startup_gate_mutex);
    const bool ready = startup_gate_ready;
    const time_t ready_since = startup_gate_ready_since;
    const time_t dispatched_at = startup_gate_reload_dispatched_at;
    const time_t completed_at = startup_gate_reload_completed_at;
    w_mutex_unlock(&startup_gate_mutex);

    const time_t now = w_get_monotonic_time();

    if (!ready) {
        return false;
    }

    // The daemons poll the gate on their own interval and then still have to
    // open their sockets (see startup_gate_is_settled()).
    if (now - ready_since < REPORT_STARTUP_SETTLE_SECONDS) {
        return false;
    }

    // The daemons are being restarted. A reload whose completion never
    // arrives (the reload chain failed after it was dispatched) stops
    // blocking after STARTUP_GATE_RELOAD_MAX_WAIT seconds.
    if (dispatched_at != 0 && now - dispatched_at < STARTUP_GATE_RELOAD_MAX_WAIT) {
        return false;
    }

    // Same grace as for the gate itself: the restarted daemons still have to
    // open their sockets.
    if (completed_at != 0 && now - completed_at < REPORT_STARTUP_SETTLE_SECONDS) {
        return false;
    }

    return true;
}

void startup_gate_check_manager_config_hash(const char *manager_sha256) {
    bool should_check = false;
    os_sha256 local_sha256;

    w_mutex_lock(&startup_gate_mutex);
    should_check = startup_gate_enabled && !startup_gate_ready && !startup_gate_download_pending;
    w_mutex_unlock(&startup_gate_mutex);

    if (!should_check) {
        return;
    }

    if (!manager_sha256 || !manager_sha256[0]) {
        // An empty config_hash is contract-legal ("Empty when the manager
        // reported none", hc_callbacks_t): the manager has no configuration for
        // this agent's groups, so nothing will be downloaded and there is
        // nothing to wait for. maybeDownloadConfig() also returns early on it,
        // so without this the gate would never open and every module would
        // block forever in startup_gate_wait_for_ready(). The legacy handshake
        // released the gate on an absent merged_sum for the same reason.
        w_mutex_lock(&startup_gate_mutex);
        startup_gate_set_locked(true, "no_manager_config");
        w_mutex_unlock(&startup_gate_mutex);
        mdebug1("Startup hash gate: the manager reported no configuration, gate released.");
        return;
    }

    if (OS_SHA256_File(SHAREDCFG_FILE, local_sha256, OS_BINARY) != 0) {
        return; // No local merged.mg yet (nothing downloaded so far): nothing to compare.
    }

    if (strcmp(local_sha256, manager_sha256) == 0) {
        w_mutex_lock(&startup_gate_mutex);
        startup_gate_set_locked(true, "https_hash_match");
        w_mutex_unlock(&startup_gate_mutex);
        mdebug1("Startup hash gate: manager config hash (SHA-256) matches local, gate released.");
    }
}

void startup_gate_get_status(bool *ready, char *reason, size_t reason_size) {
    w_mutex_lock(&startup_gate_mutex);

    if (ready) {
        *ready = startup_gate_ready;
    }

    if (reason && reason_size > 0) {
        snprintf(reason, reason_size, "%s", startup_gate_reason);
    }

    w_mutex_unlock(&startup_gate_mutex);
}

bool startup_gate_is_ready(void) {
    bool ready = false;

    startup_gate_get_status(&ready, NULL, 0);
    return ready;
}

/* Stricter than startup_gate_is_ready(): also demands margin_seconds have
 * elapsed since it opened, so the other daemons (each polling the same gate
 * on their own STARTUP_GATE_POLL_INTERVAL and then still opening their own
 * command socket) have very likely caught up too. Only report_query() should
 * use this -- everyone else that means "may I start now?" wants the gate the
 * instant it opens, not delayed by someone else's margin. */
bool startup_gate_is_settled(unsigned int margin_seconds)
{
    bool ready = false;
    time_t ready_since = 0;

    w_mutex_lock(&startup_gate_mutex);
    ready = startup_gate_ready;
    ready_since = startup_gate_ready_since;
    w_mutex_unlock(&startup_gate_mutex);

    return ready && ready_since != 0 && (w_get_monotonic_time() - ready_since) >= (time_t)margin_seconds;
}
