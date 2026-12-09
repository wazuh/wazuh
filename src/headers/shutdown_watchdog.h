/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef SHUTDOWN_WATCHDOG_H
#define SHUTDOWN_WATCHDOG_H

#ifndef WIN32

#include <stdbool.h>

/* Starts a thread that calls on_expiry() once the given seconds have passed, for shutdown work that must not
 * outlast a time limit. on_expiry() is expected to end the process. One watchdog per process.
 * Returns false if the thread could not be started. */
bool w_start_shutdown_watchdog(unsigned int seconds, void (*on_expiry)(void));

#endif /* !WIN32 */

#endif /* SHUTDOWN_WATCHDOG_H */
