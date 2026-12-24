/*
 * Warnings about a shared configuration the agent could not take from the manager
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _SHARED_CONFIG_WARNING_H
#define _SHARED_CONFIG_WARNING_H

#include <stdint.h>
#include <time.h>

/* A configuration that failed validation, or is over the download limit, is not
 * downloaded again, or only hours later, while the manager keeps advertising the
 * same hash. That leaves the agent waiting on the manager, with the modules on
 * hold if the startup gate is still closed, so it is announced at WARNING level
 * when it happens and again every SHARED_CONFIG_WARN_INTERVAL seconds for as
 * long as the manager keeps advertising it. One that timed out or could not be
 * written is downloaded again within minutes, so it is announced by its own
 * failures, at the same pace.
 *
 * Times are monotonic seconds (w_get_monotonic_time()), so a clock change can't
 * silence a warning.
 *
 * No locking: every call comes from the https_client module's dispatcher thread,
 * or from before that thread starts. */
#define SHARED_CONFIG_WARN_INTERVAL 600

typedef enum {
    SHARED_CONFIG_INVALID,   ///< Failed validation.
    SHARED_CONFIG_TOO_LARGE, ///< Over agent.https_config_max_download_bytes.
    SHARED_CONFIG_TIMED_OUT, ///< Not downloaded within agent.https_stateful_timeout.
    SHARED_CONFIG_NOT_WRITTEN ///< The temporary file of the download could not be written.
} shared_config_problem_t;

/// Forget any problem and take the limits the warnings quote. For a client that starts over.
void shared_config_warning_reset(uint64_t max_download_bytes, uint32_t download_timeout_ms);

/// Warn about the configuration with this hash and remember it. Does nothing if the same problem
/// was announced less than SHARED_CONFIG_WARN_INTERVAL seconds ago. detail is the file and the reason
/// for SHARED_CONFIG_NOT_WRITTEN; the others don't use it.
void shared_config_warning_raise(shared_config_problem_t problem, const char *hash, const char *detail, time_t now);

/// Take the hash the manager advertises: warn again if it is the remembered one and the interval has
/// passed. Another hash doesn't forget it: two nodes of a cluster can advertise different ones in turn.
void shared_config_warning_on_manager_hash(const char *manager_hash, time_t now);

/// Forget the problem with this hash: the configuration is in place now.
void shared_config_warning_on_applied(const char *hash);

#endif /* _SHARED_CONFIG_WARNING_H */
