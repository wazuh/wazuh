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

#include <time.h>

/* A configuration that failed validation is not downloaded again while the
 * manager keeps advertising the same hash: the same bytes would fail the same
 * way. That leaves the agent waiting on the manager, with the modules on hold if
 * the startup gate is still closed, so it is announced at WARNING level when it
 * happens and again every SHARED_CONFIG_WARN_INTERVAL seconds for as long as the
 * manager keeps advertising it.
 *
 * No locking: every call comes from the https_client module's dispatcher thread,
 * or from before that thread starts. */
#define SHARED_CONFIG_WARN_INTERVAL 600

/// Forget any problem. For a client that starts over.
void shared_config_warning_reset(void);

/// Warn that the configuration with this hash is invalid, and remember it.
void shared_config_warning_raise(const char *hash, time_t now);

/// Take the hash the manager advertises: warn again if the interval has passed and it is still
/// the remembered one, or forget that one if the manager moved on.
void shared_config_warning_on_manager_hash(const char *manager_hash, time_t now);

#endif /* _SHARED_CONFIG_WARNING_H */
