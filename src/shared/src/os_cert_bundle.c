/*
 * OS CA bundle discovery
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* Deliberately dependency-free (plain POSIX stat(), no shared.h): the
 * https_client C++ module compiles this file directly rather than linking all
 * of libwazuh, so it must not pull in anything beyond libc. */
#include "os_cert_bundle.h"

#ifndef WIN32

#include <stddef.h>
#include <sys/stat.h>

/*
 * The operating system bundles probed, in order. Kept identical (same paths, same order) to
 * Utils::SYSTEM_CA_BUNDLE_PATHS in src/shared_modules/utils/systemCaBundle.hpp, which the indexer connector
 * and the configuration validator use: a host whose only bundle one list knows would otherwise pass the
 * validator and fail here, or the reverse. The manager_config unit suite compares the two lists.
 */
const char* os_ca_bundle_candidates[] = {
    "/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",                  // RHEL, CentOS, Fedora, Amazon Linux
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // RHEL family, where the above is a link to it
    "/etc/ssl/ca-bundle.pem",                            // SUSE
    "/var/lib/ca-certificates/ca-bundle.pem",            // SUSE, where the above is a link to it
    "/usr/share/ssl/certs/ca-bundle.crt",                // Old Red Hat
    "/usr/local/share/certs/ca-root-nss.crt",            // FreeBSD
    "/etc/ssl/cert.pem",                                 // OpenBSD, FreeBSD, macOS
    NULL
};

const char* os_find_ca_bundle(const char* const* candidates) {
    const char* const* list = candidates ? candidates : os_ca_bundle_candidates;
    struct stat st;

    for (size_t i = 0; list[i] != NULL; ++i) {
        if (stat(list[i], &st) == 0) {
            return list[i];
        }
    }

    return NULL;
}

#endif // !WIN32
