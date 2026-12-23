/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

constexpr auto OS_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_osinfo (
    hostname TEXT,
    architecture TEXT,
    os_name TEXT,
    os_version TEXT,
    os_codename TEXT,
    os_major TEXT,
    os_minor TEXT,
    os_patch TEXT,
    os_build TEXT,
    os_platform TEXT,
    os_type TEXT,
    os_kernel_name TEXT,
    os_kernel_release TEXT,
    os_kernel_version TEXT,
    os_display_version TEXT,
    os_full TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (os_name, os_version)) WITHOUT ROWID;)"
};

// The scan baseline of a table whose rows an upgrade rewrote: the next scan of that table is not
// reported, even with notify_first_scan, because the rows changed and not the host.
constexpr int64_t SCAN_BASELINE_REWRITTEN {-1};

// Upgrades of a persistent database created with an older schema, applied in order. Entry N moves
// a database from schema version N + 1 to N + 2 (a database with no entries is version 1). The
// create statements above always describe the latest schema.
static const std::vector<std::string> UPGRADE_SQL_STATEMENTS
{
    // host.os.distribution.release was replaced by host.os.display_version.
    "ALTER TABLE dbsync_osinfo RENAME COLUMN os_distribution_release TO os_display_version;",
    // Ports without an inode (Windows, macOS) are told apart by port_key, which is part of the
    // primary key. Copied rows get an empty port_key, which keeps their ID: the first scan reports
    // the ones it now keys differently as deleted under that ID and added under the new one.
    R"(CREATE TABLE dbsync_ports_new (
       network_transport TEXT,
       source_ip TEXT,
       source_port BIGINT,
       destination_ip TEXT,
       destination_port BIGINT,
       host_network_egress_queue BIGINT,
       host_network_ingress_queue BIGINT,
       file_inode BIGINT,
       interface_state TEXT,
       process_pid BIGINT,
       process_name TEXT,
       port_key TEXT NOT NULL DEFAULT '',
       sync INTEGER DEFAULT 0,
       checksum TEXT,
       version INTEGER NOT NULL DEFAULT 1,
       PRIMARY KEY (file_inode, network_transport, source_ip, source_port, port_key)) WITHOUT ROWID;)",
    "INSERT INTO dbsync_ports_new (network_transport, source_ip, source_port, destination_ip, destination_port, "
    "host_network_egress_queue, host_network_ingress_queue, file_inode, interface_state, process_pid, process_name, "
    "sync, checksum, version) SELECT network_transport, source_ip, source_port, destination_ip, destination_port, "
    "host_network_egress_queue, host_network_ingress_queue, file_inode, interface_state, process_pid, process_name, "
    "sync, checksum, version FROM dbsync_ports;",
    "DROP TABLE dbsync_ports;",
    "ALTER TABLE dbsync_ports_new RENAME TO dbsync_ports;",
    // The services row changed shape (file_path, executable, pid, null markers), so every service
    // changes once. Marking the scan baseline as rewritten updates the state on the next services
    // scan without reporting each service as modified, deleted or installed. A table without a
    // baseline keeps it unset: its next scan is still a first scan.
    "UPDATE table_metadata SET last_sync_time = " + std::to_string(SCAN_BASELINE_REWRITTEN) +
    " WHERE table_name = 'scan_baseline:dbsync_services' AND last_sync_time > 0;",
};

constexpr auto HW_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_hwinfo (
    serial_number TEXT,
    cpu_name TEXT,
    cpu_cores INTEGER,
    cpu_speed DOUBLE,
    memory_total INTEGER,
    memory_free INTEGER,
    memory_used INTEGER,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (serial_number)) WITHOUT ROWID;)"
};

constexpr auto HOTFIXES_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_hotfixes(
    hotfix_name TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (hotfix_name)) WITHOUT ROWID;)"
};

constexpr auto PACKAGES_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_packages(
    name TEXT,
    version_ TEXT,
    vendor TEXT,
    installed TEXT,
    path TEXT,
    architecture TEXT,
    category TEXT,
    description TEXT,
    size BIGINT,
    priority TEXT,
    multiarch TEXT,
    source TEXT,
    type TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (name,version_,architecture,type,path)) WITHOUT ROWID;)"
};

constexpr auto PROCESSES_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_processes (
    pid TEXT,
    name TEXT,
    state TEXT,
    parent_pid BIGINT,
    utime BIGINT,
    stime BIGINT,
    command_line TEXT,
    args TEXT,
    args_count BIGINT,
    start TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (pid)) WITHOUT ROWID;)"
};

constexpr auto PORTS_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_ports (
       network_transport TEXT,
       source_ip TEXT,
       source_port BIGINT,
       destination_ip TEXT,
       destination_port BIGINT,
       host_network_egress_queue BIGINT,
       host_network_ingress_queue BIGINT,
       file_inode BIGINT,
       interface_state TEXT,
       process_pid BIGINT,
       process_name TEXT,
       port_key TEXT NOT NULL DEFAULT '',
       sync INTEGER DEFAULT 0,
       checksum TEXT,
       version INTEGER NOT NULL DEFAULT 1,
       PRIMARY KEY (file_inode, network_transport, source_ip, source_port, port_key)) WITHOUT ROWID;)"
};

constexpr auto NETIFACE_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_network_iface (
       interface_name TEXT,
       interface_alias TEXT,
       interface_type TEXT,
       interface_state TEXT,
       interface_mtu INTEGER,
       host_mac TEXT,
       host_network_egress_packages INTEGER,
       host_network_ingress_packages INTEGER,
       host_network_egress_bytes INTEGER,
       host_network_ingress_bytes INTEGER,
       host_network_egress_errors INTEGER,
       host_network_ingress_errors INTEGER,
       host_network_egress_drops INTEGER,
       host_network_ingress_drops INTEGER,
       sync INTEGER DEFAULT 0,
       checksum TEXT,
       version INTEGER NOT NULL DEFAULT 1,
       PRIMARY KEY (interface_name,interface_alias,interface_type)) WITHOUT ROWID;)"
};

constexpr auto NETPROTO_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_network_protocol (
       interface_name TEXT,
       network_type TEXT,
       network_gateway TEXT,
       network_dhcp INTEGER,
       network_metric TEXT,
       sync INTEGER DEFAULT 0,
       checksum TEXT,
       version INTEGER NOT NULL DEFAULT 1,
       PRIMARY KEY (interface_name,network_type)) WITHOUT ROWID;)"
};

constexpr auto NETADDR_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_network_address (
       interface_name TEXT,
       network_type INTEGER,
       network_ip TEXT,
       network_netmask TEXT,
       network_broadcast TEXT,
       sync INTEGER DEFAULT 0,
       checksum TEXT,
       version INTEGER NOT NULL DEFAULT 1,
       PRIMARY KEY (interface_name,network_type,network_ip)) WITHOUT ROWID;)"
};

constexpr auto USERS_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_users (
        user_name TEXT,
        user_full_name TEXT,
        user_home TEXT,
        user_id BIGINT,
        user_uid_signed BIGINT,
        user_uuid TEXT,
        user_groups TEXT,
        user_group_id BIGINT,
        user_group_id_signed BIGINT,
        user_created TEXT,
        user_roles TEXT,
        user_shell TEXT,
        user_type TEXT,
        user_is_hidden INTEGER,
        user_is_remote INTEGER,
        user_last_login TEXT,
        user_auth_failed_count BIGINT,
        user_auth_failed_timestamp TEXT,
        user_password_last_change BIGINT,
        user_password_expiration_date TEXT,
        user_password_hash_algorithm TEXT,
        user_password_inactive_days INTEGER,
        user_password_max_days_between_changes INTEGER,
        user_password_min_days_between_changes INTEGER,
        user_password_status TEXT,
        user_password_warning_days_before_expiration INTEGER,
        process_pid BIGINT,
        host_ip TEXT,
        login_status INTEGER,
        login_tty TEXT,
        login_type TEXT,
        sync INTEGER DEFAULT 0,
        checksum TEXT,
        version INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (user_name)) WITHOUT ROWID;)"
};

constexpr auto GROUPS_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_groups (
    group_id BIGINT,
    group_name TEXT,
    group_description TEXT,
    group_id_signed BIGINT,
    group_uuid TEXT,
    group_is_hidden INTEGER,
    group_users TEXT,
    sync INTEGER DEFAULT 0,
    checksum TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (group_name)) WITHOUT ROWID;)"
};

constexpr auto SERVICES_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_services (
        service_id TEXT,
        service_name TEXT,
        service_description TEXT,
        service_type TEXT,
        service_state TEXT,
        service_sub_state TEXT,
        service_enabled TEXT,
        service_start_type TEXT,
		service_restart TEXT,
		service_frequency BIGINT,
		service_starts_on_mount INTEGER,
		service_starts_on_path_modified TEXT,
		service_starts_on_not_empty_directory TEXT,
		service_inetd_compatibility INTEGER,
        process_pid BIGINT,
        process_executable TEXT,
        process_args TEXT,
		process_user_name TEXT,
		process_group_name TEXT,
		process_working_dir TEXT,
		process_root_dir TEXT,
        file_path TEXT,
        service_address TEXT,
        log_file_path TEXT,
        error_log_file_path TEXT,
        service_exit_code INTEGER,
        service_win32_exit_code INTEGER,
        service_following TEXT,
        service_object_path TEXT,
        service_target_ephemeral_id BIGINT,
        service_target_type TEXT,
        service_target_address TEXT,
        sync INTEGER DEFAULT 0,
        checksum TEXT,
        version INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (service_id, file_path)) WITHOUT ROWID;)"
};

constexpr auto BROWSER_EXTENSIONS_SQL_STATEMENT
{
    R"(CREATE TABLE dbsync_browser_extensions (
        browser_name TEXT,
        user_id TEXT,
        package_name TEXT,
        package_id TEXT,
        package_version_ TEXT,
        package_description TEXT,
        package_vendor TEXT,
        package_build_version TEXT,
        package_path TEXT,
        browser_profile_name TEXT,
        browser_profile_path TEXT,
        package_reference TEXT,
        package_permissions TEXT,
        package_type TEXT,
        package_enabled INTEGER,
        package_visible INTEGER,
        package_autoupdate INTEGER,
        package_persistent INTEGER,
        package_from_webstore INTEGER,
        browser_profile_referenced INTEGER,
        package_installed TEXT,
        file_hash_sha256 TEXT,
        sync INTEGER DEFAULT 0,
        checksum TEXT,
        version INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (browser_name,user_id,browser_profile_path,package_name,package_version_)) WITHOUT ROWID;)"
};

constexpr auto TABLE_METADATA_SQL_STATEMENT
{
    R"(CREATE TABLE IF NOT EXISTS table_metadata (
    table_name TEXT PRIMARY KEY,
    last_sync_time INTEGER NOT NULL
    );)"
};

constexpr auto NET_IFACE_TABLE              { "dbsync_network_iface"        };
constexpr auto NET_PROTOCOL_TABLE           { "dbsync_network_protocol"     };
constexpr auto NET_ADDRESS_TABLE            { "dbsync_network_address"      };
constexpr auto PACKAGES_TABLE               { "dbsync_packages"             };
constexpr auto HOTFIXES_TABLE               { "dbsync_hotfixes"             };
constexpr auto PORTS_TABLE                  { "dbsync_ports"                };
constexpr auto PROCESSES_TABLE              { "dbsync_processes"            };
constexpr auto OS_TABLE                     { "dbsync_osinfo"               };
constexpr auto HW_TABLE                     { "dbsync_hwinfo"               };
constexpr auto USERS_TABLE                  { "dbsync_users"                };
constexpr auto GROUPS_TABLE                 { "dbsync_groups"               };
constexpr auto SERVICES_TABLE               { "dbsync_services"             };
constexpr auto BROWSER_EXTENSIONS_TABLE     { "dbsync_browser_extensions"   };

constexpr auto METADATA_TABLE               { "table_metadata"              };

// Primary key fields for each table (used for ORDER BY clauses)
// These must match the PRIMARY KEY definitions in the CREATE TABLE statements above
constexpr auto OS_PK_FIELDS                 { "os_name, os_version" };
constexpr auto HW_PK_FIELDS                 { "serial_number" };
constexpr auto HOTFIXES_PK_FIELDS           { "hotfix_name" };
constexpr auto PACKAGES_PK_FIELDS           { "name, version_, architecture, type, path" };
constexpr auto PROCESSES_PK_FIELDS          { "pid" };
constexpr auto PORTS_PK_FIELDS              { "file_inode, network_transport, source_ip, source_port, port_key" };
constexpr auto NET_IFACE_PK_FIELDS          { "interface_name, interface_alias, interface_type" };
constexpr auto NET_PROTOCOL_PK_FIELDS       { "interface_name, network_type" };
constexpr auto NET_ADDRESS_PK_FIELDS        { "interface_name, network_type, network_ip" };
constexpr auto USERS_PK_FIELDS              { "user_name" };
constexpr auto GROUPS_PK_FIELDS             { "group_name" };
constexpr auto SERVICES_PK_FIELDS           { "service_id, file_path" };
constexpr auto BROWSER_EXTENSIONS_PK_FIELDS { "browser_name, user_id, browser_profile_path, package_name, package_version_" };

// Simplified ordering fields for document limit management
// Most tables use first PK field only, but some use multiple for better stability
constexpr auto OS_ORDER_BY                  { "os_name" };
constexpr auto HW_ORDER_BY                  { "serial_number" };
constexpr auto HOTFIXES_ORDER_BY            { "hotfix_name" };
constexpr auto PACKAGES_ORDER_BY            { "name, type" };  // Use name+type for stability
constexpr auto PROCESSES_ORDER_BY           { "pid" };
constexpr auto PORTS_ORDER_BY               { "file_inode" };
constexpr auto NET_IFACE_ORDER_BY           { "interface_name" };
constexpr auto NET_PROTOCOL_ORDER_BY        { "interface_name" };
constexpr auto NET_ADDRESS_ORDER_BY         { "interface_name" };
constexpr auto USERS_ORDER_BY               { "user_name" };
constexpr auto GROUPS_ORDER_BY              { "group_name" };
constexpr auto SERVICES_ORDER_BY            { "service_id" };
constexpr auto BROWSER_EXTENSIONS_ORDER_BY  { "browser_name" };
