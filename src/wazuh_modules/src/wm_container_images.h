/*
 * Wazuh Module for Container Images
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef WM_CONTAINER_IMAGES_H
#define WM_CONTAINER_IMAGES_H

#include <stdbool.h>

#include "wmodules_def.h"
#include "os_xml.h"

extern const wm_context WM_CONTAINER_IMAGES_CONTEXT;     // Context

#define WM_CONTAINER_IMAGES_LOGTAG ARGV0 ":container_images" // Tag for log messages
#define WM_CONTAINER_IMAGES_DEFAULT_INTERVAL W_HOUR_SECONDS

// One configured image source: the reference entry type and the value it holds.
typedef struct wm_container_images_reference_t {
    char *type;                         // Entry type: "ref", "archive" or "local"
    char *value;                        // Path or image reference
} wm_container_images_reference_t;

// Credentials for one registry, named by keystore key rather than by value: no
// credential is ever written into ossec.conf.
//
// An Amazon ECR entry (aws set) names the AWS access key id and secret access key keys,
// which are held in user_key and passkey_key, and optionally a region.
typedef struct wm_container_images_registry_t {
    char *host;                         // Registry host, e.g. "ghcr.io"
    char *user_key;                     // Keystore key holding the user name, or the AWS access key id
    char *passkey_key;                  // Keystore key holding the access token, or the AWS secret access key
    char *region;                       // AWS region the credential belongs to; empty when not configured
    unsigned int aws:1;                 // Entry was written with the AWS tags
} wm_container_images_registry_t;

typedef struct wm_container_images_t {
    unsigned int enabled:1;             // Main switch
    unsigned int scan_on_start:1;       // Scan on module start
    unsigned int interval;              // Time interval between scans (seconds)
    wm_container_images_reference_t *references; // Configured image sources
    int references_count;               // Number of configured image sources
    wm_container_images_registry_t *registries;  // Per-registry credential key names
    int registries_count;               // Number of configured registries
    char *ca_bundle;                    // Certificate bundle path; detected when unset
    char *docker_socket;                // Socket `<local>docker` reads from, taken from the runtime engine block; NULL when none
} wm_container_images_t;

// Parse XML configuration
int wm_container_images_read(const OS_XML *xml, xml_node **nodes, wmodule *module);

// Bind the `<local>` entries a block of <images> added (from first_reference on) to the engine configured in
// the same <container_security>: `security_children` are the children of that element. `<local>docker` takes the
// socket of its Docker engine block, written as `<container_instances><type>docker</type>`, and any other name,
// an absent or disabled engine, or a platform without engines drops that entry with one warning.
void wm_container_images_bind_local(const OS_XML *xml, xml_node **security_children, wm_container_images_t *module, int first_reference);

// Handle a <container_security> child that is not <images>. A child runtime security reads (the names in
// RUNTIME_SECURITY_TAGS) is its own: it is stepped over silently where runtime security runs
// (runtime_supported) and reported as Linux only elsewhere. Any other child is reported as an unknown tag,
// since nothing else validates it, unless the runtime reader runs in the same daemon (runtime_reads) and
// reports it itself. The agent keeps running.
void wm_container_images_skip_security_tag(const char *element, bool runtime_supported, bool runtime_reads);

#endif // WM_CONTAINER_IMAGES_H
