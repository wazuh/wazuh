/*
 * Wazuh manager configuration — the address-family rule of remote.legacy.local_ip.
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#ifndef MANAGER_CONFIG_LEGACY_LOCAL_IP_H
#define MANAGER_CONFIG_LEGACY_LOCAL_IP_H

/*
 * One definition for the two places that judge it: the configuration validator (src/semantics.cpp)
 * and remoted's reader (Read_Remote_JSON() in src/config/src/remote-config.c). Header-only and plain
 * C, so both compile the same code and a configuration the validator accepts is one remoted binds.
 */

#include <stdbool.h>
#include <string.h>

/* The IPv4 address that asks for every interface. */
#define MCONF_LEGACY_LOCAL_IP_ANY "0.0.0.0"

typedef enum
{
    /* The address is of the listener's family. */
    MCONF_LEGACY_LOCAL_IP_MATCHES,
    /* 0.0.0.0 on an IPv6 listener: every interface, as no address does. */
    MCONF_LEGACY_LOCAL_IP_EVERY_INTERFACE,
    /* An IPv6 address on an IPv4 listener (ipv6 is "no"): refused. */
    MCONF_LEGACY_LOCAL_IP_IPV6_ON_IPV4_LISTENER,
    /* An IPv4 address other than 0.0.0.0 on an IPv6 listener (ipv6 is "yes"): refused. */
    MCONF_LEGACY_LOCAL_IP_IPV4_ON_IPV6_LISTENER
} mconf_legacy_local_ip_family_t;

/*
 * Whether `address` (a valid, non-empty remote.legacy.local_ip) can be bound by the legacy listener,
 * which is IPv6 when `ipv6` is set and IPv4 otherwise. Any colon makes the address IPv6. remoted cannot
 * bind an address of the other family, and a listener meant for one interface must not end up on all
 * of them.
 */
static inline mconf_legacy_local_ip_family_t mconf_legacy_local_ip_family(const char* address, bool ipv6)
{
    const bool address_is_ipv6 = strchr(address, ':') != NULL;

    if (!ipv6)
    {
        return address_is_ipv6 ? MCONF_LEGACY_LOCAL_IP_IPV6_ON_IPV4_LISTENER : MCONF_LEGACY_LOCAL_IP_MATCHES;
    }
    if (address_is_ipv6)
    {
        return MCONF_LEGACY_LOCAL_IP_MATCHES;
    }
    return strcmp(address, MCONF_LEGACY_LOCAL_IP_ANY) == 0 ? MCONF_LEGACY_LOCAL_IP_EVERY_INTERFACE
                                                          : MCONF_LEGACY_LOCAL_IP_IPV4_ON_IPV6_LISTENER;
}

#endif /* MANAGER_CONFIG_LEGACY_LOCAL_IP_H */
