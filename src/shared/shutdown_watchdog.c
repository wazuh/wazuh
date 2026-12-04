/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef WIN32

#include "shared.h"
#include "shutdown_watchdog.h"

#ifdef WAZUH_UNIT_TESTING
#define STATIC
#else
#define STATIC static
#endif

static unsigned int watchdog_seconds = 0;
static void (*watchdog_on_expiry)(void) = NULL;

/* Work stuck on something that never returns then ends in the caller's own exit, and not in a SIGKILL from the
 * service manager or wazuh-control */
STATIC void *shutdown_watchdog(__attribute__((unused)) void *arg) {
    time_t deadline = w_get_monotonic_time() + watchdog_seconds;

    while (w_get_monotonic_time() < deadline) {
        sleep(1);
    }

    mwarn("The shutdown work did not finish within %u seconds. Exiting without waiting for it.", watchdog_seconds);
    watchdog_on_expiry();
    return NULL;
}

bool w_start_shutdown_watchdog(unsigned int seconds, void (*on_expiry)(void)) {
    watchdog_seconds = seconds;
    watchdog_on_expiry = on_expiry;
    return CreateThread(shutdown_watchdog, NULL) != 0;
}

#endif /* !WIN32 */
