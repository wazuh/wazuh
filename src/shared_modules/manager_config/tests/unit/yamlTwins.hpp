/*
 * Copyright (C) Wazuh Inc.
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#pragma once

#include <string>
#include <vector>

// Shared by the YAML reader and converter tests: the reader must load each twin to the same document as its XML
// vector, and the converter must write exactly the twin from that vector.
namespace yaml_twins
{

    /// The YAML twin of a valid XML vector: the same raw document, written in YAML.
    struct Twin
    {
        std::string name;
        std::string text;
    };

    inline std::vector<Twin> twins()
    {
        return {
            {"auth-port-without-legacy-enrollment", R"(
remote:
  legacy:
    port: 1514
auth:
  legacy_enrollment: false
  port: 1514
cluster:
  key: "0123456789abcdef0123456789abcdef"
indexer:
  hosts:
    - "https://127.0.0.1:9200"
)"},
            {"durations-as-integers", R"(
global:
  agents_disconnection_time: 900
wdb:
  backup:
    global:
      enabled: false
      interval: 3600
      max_files: 1
task-manager:
  task_ttl: 0
cluster:
  key: "0123456789abcdef0123456789abcdef"
indexer:
  hosts:
    - "https://127.0.0.1:9200"
)"},
            {"every-section", R"(
global:
  agents_disconnection_time: "20m"
logging:
  log_format:
    - "plain"
    - "json"
remote:
  legacy:
    enabled: true
    ca_delivery: false
    port: 1514
    protocol:
      - "tcp"
      - "udp"
    ipv6: true
    local_ip: "::"
    queue_size: 65536
    rids_closing_time: "10m"
    connection_overtake_time: 30
  https:
    port: 1517
    bind_addr: "0.0.0.0"
    global_prefix: "/wazuh-manager/"
    certificate: "/etc/wazuh-manager/certs/remoted.pem"
    key: "/etc/wazuh-manager/certs/remoted-key.pem"
    ca: "/etc/wazuh-manager/certs/agents-ca.pem"
    ca_certificate: "/etc/wazuh-manager/certs/root-ca.pem"
    verification_mode: "certificate"
    ciphers: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
    groups: "X25519:P-256"
    max_body_size: "20M"
    dual_stack: true
    enroll_rate_limit: 200
    cacerts_rate_limit: 25
  agents:
    allow_higher_versions: true
auth:
  disabled: false
  port: 1515
  ipv6: true
  use_source_ip: true
  force:
    enabled: true
    key_mismatch: false
    disconnected_time:
      enabled: true
      value: "2h"
    after_registration_time: "30m"
  purge: true
  use_password: false
  ciphers: "TLS_AES_256_GCM_SHA384"
  ssl_agent_ca: "/etc/wazuh-manager/certs/agents-ca.pem"
  ssl_verify_host: true
  ssl_manager_cert: "/etc/wazuh-manager/certs/remoted.pem"
  ssl_manager_key: "/etc/wazuh-manager/certs/remoted-key.pem"
  remote_enrollment: true
  legacy_enrollment: true
  agents:
    allow_higher_versions: false
wdb:
  backup:
    global:
      enabled: true
      interval: "12h"
      max_files: 5
vulnerability-detection:
  enabled: true
  feed-update-interval: "2h"
  pageSize: 200
  numSlices: 4
indexer:
  hosts:
    - "https://indexer-1.example.com:9200"
    - "https://[fd00::5]:9200"
  ssl:
    certificate_authorities:
      - "/etc/wazuh-manager/certs/indexer-ca.pem"
    certificate: "/etc/wazuh-manager/certs/indexer.pem"
    key: "/etc/wazuh-manager/certs/indexer-key.pem"
    verify_certificates: true
task-manager:
  task_ttl: 7200
  cleanup_interval: 600
  max_payload_bytes: 524288
  max_tasks_per_poll: 50
  upgrade_enabled: true
  wpk_repository: "packages.wazuh.com/5.x/wpk/"
cluster:
  name: "wazuh & \"co\""
  node_name: "master-01"
  node_type: "master"
  key: "0123456789abcdef0123456789abcdef"
  port: 1516
  bind_addr: "wazuh-master.example.com"
  nodes:
    - "wazuh-master.example.com"
  hidden: true
)"},
            {"generated-manager", R"(
global:
  agents_disconnection_time: "15m"
logging:
  log_format:
    - "plain"
remote:
  https:
    port: 1517
    bind_addr: "0.0.0.0"
    global_prefix: "/wazuh-manager/"
    certificate: "/etc/wazuh-manager/certs/remoted.pem"
    key: "/etc/wazuh-manager/certs/remoted-key.pem"
    ca_certificate: "/etc/wazuh-manager/certs/root-ca.pem"
  legacy:
    enabled: true
    port: 1514
    protocol:
      - "tcp"
    local_ip: "0.0.0.0"
    queue_size: 131072
  agents:
    allow_higher_versions: false
vulnerability-detection:
  enabled: true
  feed-update-interval: "60m"
indexer:
  hosts:
    - "https://127.0.0.1:9200"
  ssl:
    certificate_authorities:
      - "/etc/wazuh-manager/certs/indexer-ca.pem"
auth:
  disabled: false
  port: 1515
  use_source_ip: false
  purge: true
  use_password: true
  ciphers: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
  ssl_verify_host: false
  ssl_manager_cert: "/etc/wazuh-manager/certs/remoted.pem"
  ssl_manager_key: "/etc/wazuh-manager/certs/remoted-key.pem"
cluster:
  name: "wazuh"
  node_name: "node01"
  node_type: "master"
  key: "0123456789abcdef0123456789abcdef"
  port: 1516
  bind_addr: "127.0.0.1"
  nodes:
    - "127.0.0.1"
  hidden: false
)"},
            {"hosts-and-limits", R"(
global:
  agents_disconnection_time: "999w"
remote:
  legacy:
    rids_closing_time: 999999999
  https:
    max_body_size: "1G"
wdb:
  backup:
    global:
      interval: "0009999d"
vulnerability-detection:
  feed-update-interval: "9999999m"
cluster:
  key: "0123456789abcdef0123456789abcdef"
  bind_addr: "wazuh_master.example.com"
  nodes:
    - "wazuh_master"
indexer:
  hosts:
    - "https://indexer-1.example.com:9200"
    - "http://10.0.0.5:9200/"
    - "https://[fd00::5]:9200"
)"},
            {"https-optional-set", R"(
remote:
  https:
    ca: "etc/certs/root-ca.pem"
    verification_mode: "full"
    ciphers: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
    groups: "X25519:P-256:P-384:P-521"
    max_body_size: "2M"
    dual_stack: true
    enroll_rate_limit: 500
    cacerts_rate_limit: 0
  legacy:
    protocol:
      - "tcp"
      - "udp"
    rids_closing_time: "2h"
cluster:
  key: "0123456789abcdef0123456789abcdef"
indexer:
  hosts:
    - "https://127.0.0.1:9200"
  ssl:
    verify_certificates: false
)"},
            {"ip-addresses", R"(
remote:
  https:
    bind_addr: "::"
    global_prefix: "/wazuh-manager/"
  legacy:
    local_ip: "::ffff:10.0.0.1"
cluster:
  key: "0123456789abcdef0123456789abcdef"
  bind_addr: "localhost"
indexer:
  hosts:
    - "https://127.0.0.1:9200"
)"},
            {"minimal-valid", R"(
cluster:
  key: "0123456789abcdef0123456789abcdef"
indexer:
  hosts:
    - "https://127.0.0.1:9200"
)"},
            {"prolog-cdata-entities", R"(
cluster:
  name: "a&b"
  node_name: "node01"
  key: "0123456789abcdef0123456789abcdef"
indexer:
  hosts:
    - "https://127.0.0.1:9200"
)"},
        };
    }

} // namespace yaml_twins
