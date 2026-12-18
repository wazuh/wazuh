/*
 * Wazuh SyscollectorImp
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <vector>
#include <sqlite3.h>
#include <stdexcept>
#include <thread>
#include <cstring>
#if defined(__linux__)
// Only the lifecycle-notification test needs these, and it already skips itself
// everywhere else -- but an include is not covered by a skip inside the test
// body, and Windows has none of these headers. Same guard, same reason, as the
// notification include in syscollectorImp.cpp.
#include "container_baseline.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include "syscollectorImp_test.h"
#include "legacySchemaV1.hpp"
#include "syscollector.hpp"
#include "module_query_errors.h"
#include "syscollectorTablesDef.hpp"
#include "schemaValidator.hpp"

#include <mock_sysinfo.hpp>
#include "mock_agent_sync_protocol.hpp"

constexpr auto SYSCOLLECTOR_DB_PATH {":memory:"};
constexpr auto SYSCOLLECTOR_TEST_DB_PATH {"syscollector_test.db"};

#if defined(__linux__)
namespace
{
    std::function<int(cb_dbsync_row_sink_t, cb_container_status_sink_t, void*)> containerScanHook;
    std::function<int(cb_container_id_sink_t, void*)> containerListHook;

    // What the hooked listing claims about its own completeness. True is the
    // ordinary case and keeps every test that predates partial listings reading
    // the same; set it false to model a connector still resolving.
    bool containerListComplete {true};

    // Containers the hooked connector knows of but cannot key. Reported through
    // the id sink exactly as the real one does: the cap ranks them like any
    // other container, so each carries a verdict.
    std::set<std::string> containerUnkeyedIds;
    bool containerUnkeyedKnown {true};

    /// The connector has a verdict coming but has not reached it. The real
    /// server forces `complete` and `unkeyed_known` to 0 alongside it, which
    /// the wrap below reproduces -- a test that set them independently would
    /// model a reply the connector cannot send.
    bool containerAdmissionPending {false};
    bool containerSourcesPending {false};

    // Which of those the cap refused. Empty means it admitted them all, which is
    // the ordinary case and what every test that predates the cap expects.
    std::set<std::string> containerUnkeyedRefused;

    // What the lifecycle delta reports. Unset leaves the real call in place,
    // which on a host with no connector answers CB_DELTA_UNAVAILABLE -- the
    // answer every test that predates the delta path already got.
    std::function<int(cb_lifecycle_sink_t, void*)> containerLifecycleHook;

    // The containers each targeted walk was asked for. Unset leaves the real
    // call in place.
    std::function<int(const std::vector<std::string>&)> containerScanForHook;

    // Same, with the tables asked for each container and the sinks, so a test
    // can answer a targeted walk with rows. Takes precedence when set.
    std::function<int(const ContainerTables&, cb_dbsync_row_sink_t, cb_container_status_sink_t, void*)>
    containerScanForTablesHook;

    // What the module told the library about logging and about stopping, in order.
    std::mutex containerLifecycleMutex;
    cb_log_fn_t containerLogFunction {nullptr};
    std::vector<int> containerStoppingCalls;
} // namespace

extern "C" void __real_cbaseline_set_log_function(cb_log_fn_t);
extern "C" void __real_cbaseline_set_stopping(int);

extern "C" void __wrap_cbaseline_set_log_function(cb_log_fn_t log)
{
    {
        std::lock_guard<std::mutex> lock {containerLifecycleMutex};
        containerLogFunction = log;
    }
    __real_cbaseline_set_log_function(log);
}

extern "C" void __wrap_cbaseline_set_stopping(int stopping)
{
    {
        std::lock_guard<std::mutex> lock {containerLifecycleMutex};
        containerStoppingCalls.push_back(stopping);
    }
    __real_cbaseline_set_stopping(stopping);
}

extern "C" int __real_cbaseline_run_syscollector_dbsync(
    const char*, cb_dbsync_row_sink_t, cb_container_context_sink_t, cb_container_status_sink_t, void*);
extern "C" int __real_cbaseline_list_containers_ex(const char*, cb_container_id_sink_t, void*, cb_list_status_t*);
extern "C" int __real_cbaseline_lifecycle_since(
    const char*, unsigned long long*, unsigned long long*, cb_lifecycle_sink_t, void*);

extern "C" int __wrap_cbaseline_lifecycle_since(const char* socket,
                                                unsigned long long* epoch,
                                                unsigned long long* seq,
                                                cb_lifecycle_sink_t sink,
                                                void* ctx)
{
    return containerLifecycleHook ? containerLifecycleHook(sink, ctx)
           : __real_cbaseline_lifecycle_since(socket, epoch, seq, sink, ctx);
}

extern "C" int __wrap_cbaseline_run_syscollector_dbsync(const char* socket,
                                                        cb_dbsync_row_sink_t sink,
                                                        cb_container_context_sink_t context,
                                                        cb_container_status_sink_t status,
                                                        void* ctx)
{
    return containerScanHook ? containerScanHook(sink, status, ctx)
           : __real_cbaseline_run_syscollector_dbsync(socket, sink, context, status, ctx);
}

extern "C" int __real_cbaseline_run_syscollector_dbsync_for(const char*,
                                                            const char* const*,
                                                            const unsigned int*,
                                                            int,
                                                            cb_dbsync_row_sink_t,
                                                            cb_container_context_sink_t,
                                                            cb_container_status_sink_t,
                                                            void*);

extern "C" int __wrap_cbaseline_run_syscollector_dbsync_for(const char* socket,
                                                            const char* const* ids,
                                                            const unsigned int* classes,
                                                            int count,
                                                            cb_dbsync_row_sink_t sink,
                                                            cb_container_context_sink_t context,
                                                            cb_container_status_sink_t status,
                                                            void* ctx)
{
    if (containerScanForTablesHook)
    {
        ContainerTables targets;

        for (int i = 0; i < count; ++i)
        {
            targets[ids[i]] = classes ? classes[i] : CB_CLASS_ALL;
        }

        return containerScanForTablesHook(targets, sink, status, ctx);
    }

    if (!containerScanForHook)
    {
        return __real_cbaseline_run_syscollector_dbsync_for(socket, ids, classes, count, sink, context, status, ctx);
    }

    return containerScanForHook(std::vector<std::string>(ids, ids + count));
}

extern "C" int __wrap_cbaseline_list_containers_ex(const char* socket,
                                                   cb_container_id_sink_t sink,
                                                   void* ctx,
                                                   cb_list_status_t* outStatus)
{
    if (!containerListHook)
    {
        return __real_cbaseline_list_containers_ex(socket, sink, ctx, outStatus);
    }

    const int listed = containerListHook(sink, ctx);

    if (listed >= 0 && containerUnkeyedKnown && sink != nullptr)
    {
        for (const auto& id : containerUnkeyedIds)
        {
            sink(id.c_str(), containerUnkeyedRefused.count(id) == 0 ? 1 : 0, ctx);
        }
    }

    if (outStatus != nullptr)
    {
        // A listing that failed says nothing about its own coverage, matching
        // the real shim.
        //
        // And a connector that reports WHICH containers it could not key cannot
        // then disagree with itself about whether any exist: the real one
        // derives `withheld` from that very set. Deriving it here too keeps a
        // test from modelling a server that cannot exist -- "incomplete, and
        // the containers I could not identify are: none" -- which is a shape
        // the consumers are entitled to find contradictory.
        const bool complete = containerUnkeyedKnown ? containerUnkeyedIds.empty() : containerListComplete;
        const bool pending = listed >= 0 && containerAdmissionPending;
        const bool sourcesPending = listed >= 0 && containerSourcesPending;
        outStatus->complete = (listed >= 0 && complete && !pending && !sourcesPending) ? 1 : 0;
        outStatus->unkeyed_known = (listed >= 0 && containerUnkeyedKnown && !pending && !sourcesPending) ? 1 : 0;
        outStatus->admission_pending = pending ? 1 : 0;
        outStatus->sources_pending = sourcesPending ? 1 : 0;
    }

    return listed;
}
#endif

/// One more than the number of upgrade statements, which is how DBSync derives
/// the current version: the published steps in UPGRADE_SQL_STATEMENTS, the
/// container_context create, then one rebuild per table in
/// LEGACY_CONTAINER_JSON_TABLES below.
constexpr int CURRENT_SCHEMA_VERSION {16};

// Mock SchemaValidatorEngine for dependency injection in tests
class MockSchemaValidatorEngine : public SchemaValidator::ISchemaValidatorEngine
{
    public:
        MOCK_METHOD(SchemaValidator::ValidationResult, validate, (const std::string&), (override));
        MOCK_METHOD(SchemaValidator::ValidationResult, validate, (const nlohmann::json&), (override));
        MOCK_METHOD(std::string, getSchemaName, (), (const, override));
};

// Helper to populate test DB manually
void populateTestDb()
{
    std::string sql;
    sql += OS_SQL_STATEMENT;
    sql += HW_SQL_STATEMENT;
    sql += PACKAGES_SQL_STATEMENT;
    sql += HOTFIXES_SQL_STATEMENT;
    sql += PROCESSES_SQL_STATEMENT;
    sql += PORTS_SQL_STATEMENT;
    sql += NETIFACE_SQL_STATEMENT;
    sql += NETPROTO_SQL_STATEMENT;
    sql += NETADDR_SQL_STATEMENT;
    sql += USERS_SQL_STATEMENT;
    sql += GROUPS_SQL_STATEMENT;
    sql += SERVICES_SQL_STATEMENT;
    sql += BROWSER_EXTENSIONS_SQL_STATEMENT;
    sql += TABLE_METADATA_SQL_STATEMENT;

    // Use DBSync to create the database structure correctly (including metadata tables)
    {
        auto callbackErrorLogWrapper = [](const std::string& /*data*/) {};
        // Ensure DBSync is initialized with our dummy logger
        DBSync::initialize(callbackErrorLogWrapper);
        // With the upgrade statements, as Syscollector::init() does: the schema above is the
        // latest one, so the database must be stamped with the latest version too.
        DBSync dbSync(HostType::AGENT, DbEngineType::SQLITE3, SYSCOLLECTOR_TEST_DB_PATH, sql, DbManagement::PERSISTENT,
                      UPGRADE_SQL_STATEMENTS);
    }

    sqlite3* db = nullptr;
    // Open existing DB created by DBSync
    int rc = sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr);

    if (rc != SQLITE_OK)
    {
        if (db) sqlite3_close(db);

        throw std::runtime_error("Failed to open test DB");
    }

    // The create statements above are the CURRENT schema, so the database has
    // to say so. DBSync's 5-argument constructor stamps version 1, which would
    // send the next init() through every upgrade statement -- including the
    // DROP COLUMNs for a column this schema was never built with.
    {
        char* versionErr = nullptr;

        const std::string pragma {"PRAGMA user_version = " + std::to_string(CURRENT_SCHEMA_VERSION) + ";"};

        if (sqlite3_exec(db, pragma.c_str(), nullptr, nullptr, &versionErr) != SQLITE_OK)
        {
            const std::string message {versionErr ? versionErr : "unknown error"};
            sqlite3_free(versionErr);
            sqlite3_close(db);
            throw std::runtime_error("Failed to stamp the schema version: " + message);
        }
    }

    // Insert dummy data to trigger "disabled collector with data" detection
    const char* inserts[] =
    {
        "INSERT INTO dbsync_packages (name, version_, architecture, type, path, checksum) VALUES ('pkg1', '1.0', 'arch', 'type', 'path', 'sum');",
        "INSERT INTO dbsync_processes (pid, name, checksum) VALUES ('123', 'proc1', 'sum');",
        "INSERT INTO dbsync_hwinfo (serial_number, checksum) VALUES ('sn1', 'sum');",
        "INSERT INTO dbsync_osinfo (os_name, os_version, checksum) VALUES ('os1', 'version1', 'sum');",
        "INSERT INTO dbsync_ports (file_inode, network_transport, source_ip, source_port, checksum) VALUES (1, 'tcp', '127.0.0.1', 80, 'sum');",
        "INSERT INTO dbsync_network_iface (interface_name, interface_alias, interface_type, checksum) VALUES ('eth0', 'alias', 'ethernet', 'sum');",
        "INSERT INTO dbsync_network_protocol (interface_name, network_type, checksum) VALUES ('eth0', 'ipv4', 'sum');",
        "INSERT INTO dbsync_network_address (interface_name, network_type, network_ip, checksum) VALUES ('eth0', 0, '1.1.1.1', 'sum');"
    };

    char* errMsg = 0;

    for (const auto& insertSql : inserts)
    {
        rc = sqlite3_exec(db, insertSql, 0, 0, &errMsg);

        if (rc != SQLITE_OK)
        {
            std::string msg = errMsg;
            sqlite3_free(errMsg);
            sqlite3_close(db);
            throw std::runtime_error("Failed to insert data: " + msg);
        }
    }

    // Ensure all data is flushed to disk (important for WAL mode)
    sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL);", 0, 0, 0);

    sqlite3_close(db);
}

// Defines to replace inline JSON in EXPECT_CALLs
#define EXPECT_CALL_HARDWARE_JSON R"({"serial_number":"Intel Corporation", "cpu_speed":2904,"cpu_cores":2,"cpu_name":"Intel(R) Core(TM) i5-9400 CPU @ 2.90GHz", "memory_free":1000000,"memory_total":4000000,"memory_used":3000000})"
#define EXPECT_CALL_OS_JSON R"({"architecture":"x86_64", "hostname":"UBUNTU","os_build":"7601","os_major":"6","os_minor":"1","os_name":"Microsoft Windows 7","os_display_version":"sp1","os_full":"Microsoft Windows 7 sp1","os_version":"6.1.7601","os_kernel_release":"6.1.7601","os_type":"windows"})"
#define EXPECT_CALL_NETWORKS_JSON R"({"iface":[{"network_ip":"127.0.0.1", "host_mac":"d4:5d:64:51:07:5d", "network_gateway":"192.168.0.1|600", "network_gateway6":"fe80::1","network_broadcast":"127.255.255.255", "interface_mtu":1500, "interface_name":"enp4s0", "interface_alias":" ", "interface_type":"ethernet", "interface_state":"up", "network_dhcp":0,"network_metric":"75","network_netmask":"255.0.0.0","network_type":"IPv4","host_network_ingress_bytes":0,"host_network_ingress_drops":0,"host_network_ingress_errors":0,"host_network_ingress_packages":0,"host_network_egress_bytes":0,"host_network_egress_drops":0,"host_network_egress_errors":0,"host_network_egress_packages":0, "IPv4":[{"network_ip":"192.168.153.1","network_broadcast":"192.168.153.255","network_dhcp":0,"network_metric":" ","network_netmask":"255.255.255.0"}], "IPv6":[{"network_ip":"fe80::250:56ff:fec0:8","network_dhcp":0,"network_metric":" ","network_netmask":"ffff:ffff:ffff:ffff::"}]}]})"
#define EXPECT_CALL_PORTS_JSON R"([{"file_inode":0,"source_ip":"127.0.0.1", "source_port":631,"process_pid":0,"process_name":"System Idle Process","network_transport":"tcp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"listening","host_network_egress_queue":0}])"
#define EXPECT_CALL_PORTS_ALL_JSON R"([{"file_inode":0,"source_ip":"127.0.0.1", "source_port":631,"process_pid":0,"process_name":"System Idle Process","network_transport":"udp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"","host_network_egress_queue":0},{"file_inode":0,"source_ip":"127.0.0.1", "source_port":631,"process_pid":0,"process_name":"System Idle Process","network_transport":"tcp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"listening","host_network_egress_queue":0}])"
#define EXPECT_CALL_PACKAGES_JSON R"({"architecture":"amd64", "category":"x11","name":"xserver-xorg","priority":"optional","size":4111222333,"source":"xorg","version_":"1:7.7+19ubuntu14","type":"deb","path":" "})"
#define EXPECT_CALL_HOTFIXES_JSON R"([{"hotfix_name":"KB12345678"}])"
#define EXPECT_CALL_PROCESSES_JSON R"({"name":"kworker/u256:2-","pid":"431625","parent_pid":2,"start":9302261,"state":"I","stime":3,"utime":0})"
#define EXPECT_CALL_GROUPS_JSON R"([{"group_description": null, "group_id": 1, "group_id_signed": 1, "group_is_hidden": 0, "group_name": "daemon", "group_users": "daemon,pollinate,vboxadd", "group_uuid": null }])"
#define EXPECT_CALL_USERS_JSON R"([{"host_ip":"192.168.0.84","login_status":0,"login_tty":"pts/0","login_type":"user","process_pid":"129870","user_auth_failed_count":0,"user_auth_failed_timestamp":0,"user_created":0,"user_full_name":"root","user_group_id":0,"user_group_id_signed":0,"user_groups":"root,adm,sudo","user_home":"/root","user_id":0,"user_is_hidden":0,"user_is_remote":1,"user_last_login":"1749605216","user_name":"root","user_password_expiration_date":-1,"user_password_hash_algorithm":"y","user_password_inactive_days":-1,"user_password_last_change":1745971200.0,"user_password_max_days_between_changes":99999,"user_password_min_days_between_changes":0,"user_password_status":"active","user_password_warning_days_before_expiration":7,"user_roles":"sudo","user_shell":"/bin/bash","user_type":null,"user_uid_signed":0,"user_uuid":null}])"
#define EXPECT_CALL_SERVICES_JSON R"([{"service_id":"wazuh-agent","service_name":"Wazuh Agent","service_description":"Monitors system activity","service_state":"running","service_sub_state":"subState","service_start_type":"auto","service_type":"type","process_pid":1234,"service_exit_code":0,"service_win32_exit_code":0,"process_executable":"/usr/bin/wazuh-agent","service_address":"/lib/systemd/system/wazuh-agent.service","user_name":"root","service_enabled":"enabled","service_following":"following","service_object_path":"objectPath","service_target_ephemeral_id":0,"service_target_type":"jobType","service_target_address":"jobPath","file_path":"sourcePath"}])"
#define EXPECT_CALL_BROWSER_EXTENSIONS_JSON R"([{"browser_name":"chrome","user_id":"S-1-5-21-1234567890-987654321-1122334455-1001","package_name":"uBlock Origin","package_id":"cjpalhdlnbpafiamejdnhcphjbkeiagm","package_version_":"1.52.2","package_description":"Finally, an efficient wide-spectrum content blocker. Easy on CPU and memory.","package_vendor":"Raymond Hill","package_build_version":"","package_path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\cjpalhdlnbpafiamejdnhcphjbkeiagm\\1.52.2_0","browser_profile_name":"Default","browser_profile_path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default","package_reference":"https://clients2.google.com/service/update2/crx","package_permissions":"[\\\"activeTab\\\",\\\"storage\\\",\\\"tabs\\\",\\\"webNavigation\\\"]","package_type":"extension","package_enabled":1,"package_visible":0,"package_autoupdate":1,"package_persistent":0,"package_from_webstore":1,"browser_profile_referenced":1,"package_installed":"1710489821000","file_hash_sha256":"a1b2c3d4e5f6789012345678901234567890abcdef123456789012345678901234","scan_time":"2020/12/28 21:49:50"}])"

const auto expected_dbsync_hwinfo
{
    R"({"collector":"dbsync_hwinfo","data":{"event":{"changed_fields":[],"type":"created"},"host":{"cpu":{"cores":2,"name":"Intel(R) Core(TM) i5-9400 CPU @ 2.90GHz","speed":2904},"memory":{"free":1000000,"total":4000000,"usage":0.75,"used":3000000},"serial_number":"Intel Corporation"}},"module":"inventory"})"
};
const auto expected_dbsync_osinfo
{
    R"({"collector":"dbsync_osinfo","data":{"event":{"changed_fields":[],"type":"created"},"host":{"architecture":"x86_64","hostname":"UBUNTU","os":{"build":"7601","codename":null,"display_version":"sp1","full":"Microsoft Windows 7 sp1","kernel":"6.1.7601","major":"6","minor":"1","name":"Microsoft Windows 7","patch":null,"platform":null,"type":"windows","version":"6.1.7601"}}},"module":"inventory"})"
};
const auto expected_dbsync_network_iface
{
    R"({"collector":"dbsync_network_iface","data":{"event":{"changed_fields":[],"type":"created"},"host":{"mac":["d4:5d:64:51:07:5d"],"network":{"egress":{"bytes":0,"drops":0,"errors":0,"packets":0},"ingress":{"bytes":0,"drops":0,"errors":0,"packets":0}}},"interface":{"alias":null,"mtu":1500,"name":"enp4s0","state":"up","type":"ethernet"}},"module":"inventory"})"
};
const auto expected_dbsync_network_protocol_1
{
    R"({"collector":"dbsync_network_protocol","data":{"event":{"changed_fields":[],"type":"created"},"interface":{"name":"enp4s0"},"network":{"dhcp":false,"gateway":["192.168.0.1|600"],"metric":null,"type":"ipv4"}},"module":"inventory"})"
};
const auto expected_dbsync_network_protocol_2
{
    R"({"collector":"dbsync_network_protocol","data":{"event":{"changed_fields":[],"type":"created"},"interface":{"name":"enp4s0"},"network":{"dhcp":false,"gateway":["fe80::1"],"metric":null,"type":"ipv6"}},"module":"inventory"})"
};
const auto expected_dbsync_network_address_1
{
    R"({"collector":"dbsync_network_address","data":{"event":{"changed_fields":[],"type":"created"},"interface":{"name":"enp4s0"},"network":{"broadcast":null,"ip":["fe80::250:56ff:fec0:8"],"netmask":["ffff:ffff:ffff:ffff::"],"type":"1"}},"module":"inventory"})"
};
const auto expected_dbsync_network_address_2
{
    R"({"collector":"dbsync_network_address","data":{"event":{"changed_fields":[],"type":"created"},"interface":{"name":"enp4s0"},"network":{"broadcast":["192.168.153.255"],"ip":["192.168.153.1"],"netmask":["255.255.255.0"],"type":"0"}},"module":"inventory"})"
};
const auto expected_dbsync_ports
{
    R"({"collector":"dbsync_ports","data":{"destination":{"ip":["0.0.0.0"],"port":0},"event":{"changed_fields":[],"type":"created"},"file":{"inode":"0"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":"listening"},"network":{"transport":"tcp"},"process":{"name":"System Idle Process","pid":0},"source":{"ip":["127.0.0.1"],"port":631}},"module":"inventory"})"
};
const auto expected_dbsync_ports_udp
{
    R"({"collector":"dbsync_ports","data":{"destination":{"ip":["0.0.0.0"],"port":0},"event":{"changed_fields":[],"type":"created"},"file":{"inode":"0"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":null},"network":{"transport":"udp"},"process":{"name":"System Idle Process","pid":0},"source":{"ip":["127.0.0.1"],"port":631}},"module":"inventory"})"
};
const auto expected_dbsync_processes
{
    R"({"collector":"dbsync_processes","data":{"event":{"changed_fields":[],"type":"created"},"process":{"args":null,"args_count":null,"command_line":null,"name":"kworker/u256:2-","parent":{"pid":2},"pid":431625,"start":9302261,"state":"I","stime":3,"utime":0}},"module":"inventory"})"
};
const auto expected_dbsync_packages
{
    R"({"collector":"dbsync_packages","data":{"event":{"changed_fields":[],"type":"created"},"package":{"architecture":"amd64","category":"x11","description":null,"installed":null,"multiarch":null,"name":"xserver-xorg","path":null,"priority":"optional","size":4111222333,"source":"xorg","type":"deb","vendor":null,"version":"1:7.7+19ubuntu14"}},"module":"inventory"})"
};
const auto expected_dbsync_hotfixes
{
    R"({"collector":"dbsync_hotfixes","data":{"event":{"changed_fields":[],"type":"created"},"package":{"hotfix":{"name":"KB12345678"}}},"module":"inventory"})"
};
const auto expected_dbsync_groups
{
    R"({"collector":"dbsync_groups","data":{"event":{"changed_fields":[],"type":"created"},"group":{"description":null,"id":1,"id_signed":1,"is_hidden":false,"name":"daemon","users":["daemon","pollinate","vboxadd"],"uuid":null}},"module":"inventory"})"
};
const auto expected_dbsync_users
{
    R"({"collector":"dbsync_users","data":{"event":{"changed_fields":[],"type":"created"},"host":{"ip":["192.168.0.84"]},"login":{"status":false,"tty":"pts/0","type":"user"},"process":{"pid":"129870"},"user":{"auth_failures":{"count":0,"timestamp":0},"created":0,"full_name":"root","group":{"id":0,"id_signed":0},"groups":["root","adm","sudo"],"home":"/root","id":"0","is_hidden":false,"is_remote":true,"last_login":"1749605216","name":"root","password":{"expiration_date":-1,"hash_algorithm":"y","inactive_days":-1,"last_change":1745971200.0,"max_days_between_changes":99999,"min_days_between_changes":0,"status":"active","warning_days_before_expiration":7},"roles":["sudo"],"shell":"/bin/bash","type":null,"uid_signed":0,"uuid":null}},"module":"inventory"})"
};
const auto expected_dbsync_services
{
    R"({"collector":"dbsync_services","data":{"error":{"log":{"file":{"path":null}}},"event":{"changed_fields":[],"type":"created"},"file":{"path":"sourcePath"},"log":{"file":{"path":null}},"process":{"args":null,"executable":"/usr/bin/wazuh-agent","group":{"name":null},"pid":1234,"root_directory":null,"user":{"name":null},"working_directory":null},"service":{"address":"/lib/systemd/system/wazuh-agent.service","description":"Monitors system activity","enabled":"enabled","exit_code":0,"following":"following","frequency":null,"id":"wazuh-agent","inetd_compatibility":null,"name":"Wazuh Agent","object_path":"objectPath","restart":null,"start_type":"auto","starts":{"on_mount":null,"on_not_empty_directory":null,"on_path_modified":null},"state":"running","sub_state":"subState","target":{"address":"jobPath","ephemeral_id":"0","type":"jobType"},"type":"type","win32_exit_code":0}},"module":"inventory"})"
};
const auto expected_dbsync_browser_extensions
{
    R"({"collector":"dbsync_browser_extensions","data":{"browser":{"name":"chrome","profile":{"name":"Default","path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default","referenced":true}},"event":{"changed_fields":[],"type":"created"},"file":{"hash":{"sha256":"a1b2c3d4e5f6789012345678901234567890abcdef123456789012345678901234"}},"package":{"autoupdate":true,"build_version":null,"description":"Finally, an efficient wide-spectrum content blocker. Easy on CPU and memory.","enabled":true,"from_webstore":true,"id":"cjpalhdlnbpafiamejdnhcphjbkeiagm","installed":1710489821000,"name":"uBlock Origin","path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\cjpalhdlnbpafiamejdnhcphjbkeiagm\\1.52.2_0","permissions":["[\\\"activeTab\\\"","\\\"storage\\\"","\\\"tabs\\\"","\\\"webNavigation\\\"]"],"persistent":false,"reference":"https://clients2.google.com/service/update2/crx","type":"extension","vendor":"Raymond Hill","version":"1.52.2","visible":false},"user":{"id":"S-1-5-21-1234567890-987654321-1122334455-1001"}},"module":"inventory"})"
};

void SyscollectorImpTest::SetUp()
{
    std::remove(SYSCOLLECTOR_TEST_DB_PATH);

    // Initialize SchemaValidatorFactory with mocks to prevent issues in Wine/Windows tests
    // This ensures all tests use mock validators instead of loading real embedded schemas
    m_mockValidator = std::make_shared<MockSchemaValidatorEngine>();
    SchemaValidator::ValidationResult successResult;
    successResult.isValid = true;

    EXPECT_CALL(*m_mockValidator, validate(testing::An<const std::string&>()))
    .WillRepeatedly(testing::Return(successResult));
    EXPECT_CALL(*m_mockValidator, validate(testing::An<const nlohmann::json&>()))
    .WillRepeatedly(testing::Return(successResult));
    EXPECT_CALL(*m_mockValidator, getSchemaName())
    .WillRepeatedly(testing::Return("mock-validator"));

    // Inject mock validators for all indices
    std::map<std::string, std::shared_ptr<SchemaValidator::ISchemaValidatorEngine>> mockValidators;
    mockValidators["wazuh-states-inventory-hardware"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-system"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-interfaces"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-protocols"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-networks"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-ports"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-packages"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-processes"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-hotfixes"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-groups"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-users"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-services"] = m_mockValidator;
    mockValidators["wazuh-states-inventory-browser-extensions"] = m_mockValidator;

    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
    SchemaValidator::SchemaValidatorFactory::getInstance().initialize(mockValidators);
};

void SyscollectorImpTest::TearDown()
{
    std::remove(SYSCOLLECTOR_TEST_DB_PATH);

    // Ensure Syscollector singleton is destroyed after each test
    // This prevents stale function pointer issues between tests
    Syscollector::instance().destroy();

    // Clean up SchemaValidatorFactory after each test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
};

using ::testing::_;
using ::testing::Return;

class CallbackMock
{
    public:
        CallbackMock() = default;
        ~CallbackMock() = default;
        MOCK_METHOD(void, callbackMock, (const std::string&), ());
};

class CallbackMockPersist
{
    public:
        CallbackMockPersist() = default;
        ~CallbackMockPersist() = default;
        MOCK_METHOD(void, callbackMock, (const std::string&, Operation_t, const std::string&, const std::string&, uint64_t), ());
};

void reportFunction(const std::string& /*payload*/)
{
    //std::cout << payload << std::endl;
}

void persistFunction(const std::string&, Operation_t, const std::string&, const std::string& /*payload*/, uint64_t /*version*/)
{
    // std::cout << payload << std::endl;
}

void logFunction(const modules_log_level_t /*level*/, const std::string& /*log*/)
{
    //static const std::map<modules_log_level_t, std::string> s_logStringMap
    // {
    //     {LOG_ERROR, "ERROR"},
    //     {LOG_INFO, "INFO"},
    //     {LOG_DEBUG, "DEBUG"},
    //     {LOG_DEBUG_VERBOSE, "DEBUG2"}
    // };
    // std::cout << s_logStringMap.at(level) << ": " << log << std::endl;
}

// Log capturing structure for testing
struct LogEntry
{
    modules_log_level_t level;
    std::string message;
};

class LogCapture
{
    public:
        std::vector<LogEntry> logs;

        void clear()
        {
            logs.clear();
        }

        void capture(modules_log_level_t level, const std::string& message)
        {
            logs.push_back({level, message});
        }

        bool contains(modules_log_level_t level, const std::string& substring) const
        {
            for (const auto& entry : logs)
            {
                if (entry.level == level && entry.message.find(substring) != std::string::npos)
                {
                    return true;
                }
            }

            return false;
        }

        size_t count(modules_log_level_t level) const
        {
            size_t cnt = 0;

            for (const auto& entry : logs)
            {
                if (entry.level == level)
                {
                    cnt++;
                }
            }

            return cnt;
        }
};

static bool waitUntil(const std::function<bool()>& predicate,
                      const std::chrono::milliseconds timeout = std::chrono::milliseconds(1000))
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;

    while (std::chrono::steady_clock::now() < deadline)
    {
        if (predicate())
        {
            return true;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    return predicate();
}

// Expected results for persist callback - shared across all tests
static const auto expectedPersistHW
{
    R"({"checksum":{"hash":{"sha1":"05de049f5eaaf072b338a135039930089535cdc4"}},"host":{"cpu":{"cores":2,"name":"Intel(R) Core(TM) i5-9400 CPU @ 2.90GHz","speed":2904},"memory":{"free":1000000,"total":4000000,"usage":0.75,"used":3000000},"serial_number":"Intel Corporation"}})"
};
static const auto expectedPersistOS
{
    R"({"checksum":{"hash":{"sha1":"d320a2a019f99d06b7019020bdf710ba4d609088"}},"host":{"architecture":"x86_64","hostname":"UBUNTU","os":{"build":"7601","codename":null,"display_version":"sp1","full":"Microsoft Windows 7 sp1","kernel":"6.1.7601","major":"6","minor":"1","name":"Microsoft Windows 7","patch":null,"platform":null,"type":"windows","version":"6.1.7601"}}})"
};
static const auto expectedPersistNetIface
{
    R"({"checksum":{"hash":{"sha1":"81571a9a6ac1018501f851021ac837fd205bdc57"}},"host":{"mac":["d4:5d:64:51:07:5d"],"network":{"egress":{"bytes":0,"drops":0,"errors":0,"packets":0},"ingress":{"bytes":0,"drops":0,"errors":0,"packets":0}}},"interface":{"alias":null,"mtu":1500,"name":"enp4s0","state":"up","type":"ethernet"}})"
};
static const auto expectedPersistNetProtoIPv4
{
    R"({"checksum":{"hash":{"sha1":"50f3c227c2278cdf43b6107da8455901a09dfa49"}},"interface":{"name":"enp4s0"},"network":{"dhcp":false,"gateway":["192.168.0.1|600"],"metric":null,"type":"ipv4"}})"
};
static const auto expectedPersistNetAddrIPv4
{
    R"({"checksum":{"hash":{"sha1":"24ecdd6a316b2320c809085106812f6cf8a4cf67"}},"interface":{"name":"enp4s0"},"network":{"broadcast":["192.168.153.255"],"ip":["192.168.153.1"],"netmask":["255.255.255.0"],"type":"0"}})"
};
static const auto expectedPersistNetProtoIPv6
{
    R"({"checksum":{"hash":{"sha1":"6f792a94b75cbf6f34960104f6f0a9d582ef906c"}},"interface":{"name":"enp4s0"},"network":{"dhcp":false,"gateway":["fe80::1"],"metric":null,"type":"ipv6"}})"
};
static const auto expectedPersistNetAddrIPv6
{
    R"({"checksum":{"hash":{"sha1":"7271714e0616caea85422916dd6ab2fbdac2b5cd"}},"interface":{"name":"enp4s0"},"network":{"broadcast":null,"ip":["fe80::250:56ff:fec0:8"],"netmask":["ffff:ffff:ffff:ffff::"],"type":"1"}})"
};
static const auto expectedPersistPorts
{
    R"({"checksum":{"hash":{"sha1":"7223807075622557e855677b47f23f321091353c"}},"destination":{"ip":["0.0.0.0"],"port":0},"file":{"inode":"0"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":"listening"},"network":{"transport":"tcp"},"process":{"name":"System Idle Process","pid":0},"source":{"ip":["127.0.0.1"],"port":631}})"
};
static const auto expectedPersistPortsUdp
{
    R"({"checksum":{"hash":{"sha1":"dff9e7c5127ea90f4e9c38840683330b8c1351c9"}},"destination":{"ip":["0.0.0.0"],"port":0},"file":{"inode":"0"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":null},"network":{"transport":"udp"},"process":{"name":"System Idle Process","pid":0},"source":{"ip":["127.0.0.1"],"port":631}})"
};
static const auto expectedPersistProcess
{
    R"({"checksum":{"hash":{"sha1":"e4f22515111f6059c067d8602289786e90855a1e"}},"process":{"args":null,"args_count":null,"command_line":null,"name":"kworker/u256:2-","parent":{"pid":2},"pid":431625,"start":9302261,"state":"I","stime":3,"utime":0}})"
};
static const auto expectedPersistPackage
{
    R"({"checksum":{"hash":{"sha1":"ca4acded6b5f748d7b812b535877b56fc2f9365e"}},"package":{"architecture":"amd64","category":"x11","description":null,"installed":null,"multiarch":null,"name":"xserver-xorg","path":null,"priority":"optional","size":4111222333,"source":"xorg","type":"deb","vendor":null,"version":"1:7.7+19ubuntu14"}})"
};
static const auto expectedPersistHotfix
{
    R"({"checksum":{"hash":{"sha1":"759c555df92c606e73b435e5e768d692b9815e29"}},"package":{"hotfix":{"name":"KB12345678"}}})"
};
static const auto expectedPersistGroup
{
    R"({"checksum":{"hash":{"sha1":"3b38856f559a47b64607873afcd02add2c83b05f"}},"group":{"description":null,"id":1,"id_signed":1,"is_hidden":false,"name":"daemon","users":["daemon","pollinate","vboxadd"],"uuid":null}})"
};
static const auto expectedPersistUser
{
    R"({"checksum":{"hash":{"sha1":"953afad272bd71146fd17507337d5b9e891f215a"}},"host":{"ip":["192.168.0.84"]},"login":{"status":false,"tty":"pts/0","type":"user"},"process":{"pid":"129870"},"user":{"auth_failures":{"count":0,"timestamp":0},"created":0,"full_name":"root","group":{"id":0,"id_signed":0},"groups":["root","adm","sudo"],"home":"/root","id":"0","is_hidden":false,"is_remote":true,"last_login":"1749605216","name":"root","password":{"expiration_date":-1,"hash_algorithm":"y","inactive_days":-1,"last_change":1745971200.0,"max_days_between_changes":99999,"min_days_between_changes":0,"status":"active","warning_days_before_expiration":7},"roles":["sudo"],"shell":"/bin/bash","type":null,"uid_signed":0,"uuid":null}})"
};
static const auto expectedPersistService
{
    R"({"checksum":{"hash":{"sha1":"daa615e783788aec35ae17eeed912ace3910f209"}},"error":{"log":{"file":{"path":null}}},"file":{"path":"sourcePath"},"log":{"file":{"path":null}},"process":{"args":null,"executable":"/usr/bin/wazuh-agent","group":{"name":null},"pid":1234,"root_directory":null,"user":{"name":null},"working_directory":null},"service":{"address":"/lib/systemd/system/wazuh-agent.service","description":"Monitors system activity","enabled":"enabled","exit_code":0,"following":"following","frequency":null,"id":"wazuh-agent","inetd_compatibility":null,"name":"Wazuh Agent","object_path":"objectPath","restart":null,"start_type":"auto","starts":{"on_mount":null,"on_not_empty_directory":null,"on_path_modified":null},"state":"running","sub_state":"subState","target":{"address":"jobPath","ephemeral_id":"0","type":"jobType"},"type":"type","win32_exit_code":0}})"
};
static const auto expectedPersistBrowserExtension
{
    R"({"browser":{"name":"chrome","profile":{"name":"Default","path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default","referenced":true}},"checksum":{"hash":{"sha1":"5c01aa0a10c0347b5373039e38518a506515ba58"}},"file":{"hash":{"sha256":"a1b2c3d4e5f6789012345678901234567890abcdef123456789012345678901234"}},"package":{"autoupdate":true,"build_version":null,"description":"Finally, an efficient wide-spectrum content blocker. Easy on CPU and memory.","enabled":true,"from_webstore":true,"id":"cjpalhdlnbpafiamejdnhcphjbkeiagm","installed":1710489821000,"name":"uBlock Origin","path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\cjpalhdlnbpafiamejdnhcphjbkeiagm\\1.52.2_0","permissions":["[\\\"activeTab\\\"","\\\"storage\\\"","\\\"tabs\\\"","\\\"webNavigation\\\"]"],"persistent":false,"reference":"https://clients2.google.com/service/update2/crx","type":"extension","vendor":"Raymond Hill","version":"1.52.2","visible":false},"user":{"id":"S-1-5-21-1234567890-987654321-1122334455-1001"}})"
};

TEST_F(SyscollectorImpTest, defaultCtor)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules enabled in this test
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    // Note: Mock validators are automatically initialized in SetUp() to prevent Wine issues

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, true, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, intervalSeconds)
{
#ifdef WIN32
    GTEST_SKIP() << "Skipping intervalSeconds test on Windows due to sync protocol issues in Wine environment";
#endif
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(R"([{"hotfix":"KB12345678"},{"hotfix":"KB87654321"}])"_json));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(::testing::AtLeast(2)).WillRepeatedly(testing::InvokeArgument<0>(nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON)));

    EXPECT_CALL(*spInfoWrapper, packages(_))
    .Times(::testing::AtLeast(2))
    .WillRepeatedly(::testing::InvokeArgument<0>
                    (R"({"name":"TEXT", "version_":"TEXT", "vendor":"TEXT", "installed":"TEXT", "path":"TEXT", "architecture":"TEXT", "category":"TEXT", "description":"TEXT", "size":"TEXT", "priority":"TEXT", "multiarch":"TEXT", "source":"TEXT", "os_patch":"TEXT"})"_json));

    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    std::thread t
    {
        [&spInfoWrapper]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          reportFunction,
                                          persistFunction,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          1, true, true, true, true, true, true, true, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds{10});
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

/* --- which pass runs, and when ------------------------------------------
 *
 * Two things ask for a container pass and they must not be conflated. The
 * scheduled one is the reconciliation FLOOR: it walks every container, and it
 * is the only thing that re-establishes what is actually on the node, because
 * no delta can report a container the module itself never learned about. The
 * notification-driven one scans what changed and nothing more.
 *
 * The rule that is easy to lose in a refactor, and expensive to lose in
 * production, is that the second must never postpone the first.
 */

TEST(ContainerPassDecisionTest, ANotificationScansOnlyWhatChanged)
{
    const auto decision = decideContainerPass(/*scheduled=*/false, /*requested=*/true, /*refresh=*/false);

    EXPECT_TRUE(decision.run);
    EXPECT_TRUE(decision.delta_only);
    EXPECT_FALSE(decision.advance_deadline)
            << "a notification that moved the deadline would let container churn postpone the floor for ever";
}

TEST(ContainerPassDecisionTest, TheScheduledPassWalksEverything)
{
    const auto decision = decideContainerPass(/*scheduled=*/true, /*requested=*/false, /*refresh=*/false);

    EXPECT_TRUE(decision.run);
    EXPECT_FALSE(decision.delta_only);
    EXPECT_TRUE(decision.advance_deadline);
}

TEST(ContainerPassDecisionTest, AScheduledPassSubsumesAPendingNotification)
{
    // Both at once: doing the targeted pass as well would re-walk containers
    // the whole-node pass is about to visit anyway.
    const auto decision = decideContainerPass(/*scheduled=*/true, /*requested=*/true, /*refresh=*/false);

    EXPECT_TRUE(decision.run);
    EXPECT_FALSE(decision.delta_only) << "the thorough pass covers the targeted one";
    EXPECT_TRUE(decision.advance_deadline);
}

TEST(ContainerPassDecisionTest, NothingAskedSoNothingRuns)
{
    const auto decision = decideContainerPass(/*scheduled=*/false, /*requested=*/false, /*refresh=*/false);

    EXPECT_FALSE(decision.run);
    EXPECT_FALSE(decision.advance_deadline)
            << "moving the deadline without running would silently skip a floor pass";
}

TEST(ContainerPassDecisionTest, ARefreshScansOnlyTheContainersItNames)
{
    const auto decision = decideContainerPass(/*scheduled=*/false, /*requested=*/false, /*refresh=*/true);

    EXPECT_TRUE(decision.run);
    EXPECT_TRUE(decision.delta_only) << "a refresh is a targeted pass, never a whole-node one";
    EXPECT_TRUE(decision.refresh);
    EXPECT_FALSE(decision.advance_deadline) << "a refresh must not postpone the floor either";
}

TEST(ContainerPassDecisionTest, AScheduledPassSubsumesAPendingRefresh)
{
    const auto decision = decideContainerPass(/*scheduled=*/true, /*requested=*/false, /*refresh=*/true);

    EXPECT_TRUE(decision.run);
    EXPECT_FALSE(decision.delta_only);
    EXPECT_FALSE(decision.refresh) << "the whole-node pass walks the requested containers anyway";
    EXPECT_TRUE(decision.advance_deadline);
}

TEST(ContainerPassDecisionTest, ANotificationAndARefreshShareOnePass)
{
    const auto decision = decideContainerPass(/*scheduled=*/false, /*requested=*/true, /*refresh=*/true);

    EXPECT_TRUE(decision.run);
    EXPECT_TRUE(decision.delta_only);
    EXPECT_TRUE(decision.refresh);
    EXPECT_FALSE(decision.advance_deadline);
}

TEST_F(SyscollectorImpTest, aLifecycleNotificationBringsTheContainerPassForward)
{
#ifndef __linux__
    GTEST_SKIP() << "The container baseline pass is Linux-only";
#else
    // With the interval at 100 s and scan_on_start off, NOTHING schedules a
    // container pass inside this test's lifetime. So any pass observed here was
    // caused by the notification and nothing else — which is the point: a
    // container that starts and stops inside one interval would otherwise be
    // inventoried late or not at all.
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(R"([])"_json));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(testing::AnyNumber()).WillRepeatedly(testing::InvokeArgument<0>
                                                                                         (nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(testing::AnyNumber()).WillRepeatedly(testing::InvokeArgument<0>
                                                                                        (R"({"name":"TEXT", "version_":"TEXT", "vendor":"TEXT", "installed":"TEXT", "path":"TEXT", "architecture":"TEXT", "category":"TEXT", "description":"TEXT", "size":"TEXT", "priority":"TEXT", "multiarch":"TEXT", "source":"TEXT", "os_patch":"TEXT"})"_json));
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper,
                browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    // The watcher binds relative to the working directory, so the directory has
    // to exist before it starts or the bind fails and it gives up.
    ASSERT_EQ(0, ::system("mkdir -p queue/sockets"));

    LogCapture logCapture;
    std::mutex logMutex;
    auto captureLogFunction = [&logCapture, &logMutex](modules_log_level_t level, const std::string & log)
    {
        std::lock_guard<std::mutex> lock(logMutex);
        logCapture.capture(level, log);
    };

    std::thread t
    {
        [&spInfoWrapper, &captureLogFunction]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          reportFunction,
                                          persistFunction,
                                          captureLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          100,    // host interval
                                          false,  // scan_on_start: nothing runs by itself
                                          true, true, true, true, true, true, true, true, true, true, true, true,
                                          false,  // notify_on_first_scan
                                          true,   // container_baseline
                                          100);   // container interval, far beyond this test

            Syscollector::instance().start();
        }
    };

    // Let the watcher bind before anything is sent to it. A datagram to a
    // socket nobody has bound is silently discarded, which would make this test
    // pass or fail on timing rather than on behaviour.
    std::this_thread::sleep_for(std::chrono::seconds{3});

    const int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
    ASSERT_GE(fd, 0);

    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, "queue/sockets/syscollector-ci-notify", sizeof(address.sun_path) - 1);

    const std::string payload = R"({"epoch":"1","seq":"1"})";
    const auto sent = ::sendto(fd,
                               payload.data(),
                               payload.size(),
                               0,
                               reinterpret_cast<const sockaddr*>(&address),
                               sizeof(address));
    ::close(fd);
    ASSERT_GE(sent, 0) << "nothing bound the notification socket, so this test proved nothing";

    // Generous next to the ~4.5 s the first pass costs when no
    // container_instances socket exists, and still an order of magnitude below
    // the 100 s interval that is the only other way a pass could happen.
    std::this_thread::sleep_for(std::chrono::seconds{10});
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    size_t containerPasses = 0;
    {
        std::lock_guard<std::mutex> lock(logMutex);

        for (const auto& entry : logCapture.logs)
        {
            if (entry.message.find("Starting container baseline scan") != std::string::npos)
            {
                ++containerPasses;
            }
        }
    }

    EXPECT_GE(containerPasses, 1u)
            << "the interval is 100 s and scan_on_start is off, so a pass can only have come from the notification";
#endif
}

TEST_F(SyscollectorImpTest, aLifecycleNotificationIsHonouredOnTheDefaultCoupledCadence)
{
#ifndef __linux__
    GTEST_SKIP() << "The container baseline pass is Linux-only";
#else
    // The same proof as the test above, on <container_baseline_interval> = 0 --
    // the DEFAULT, and so the configuration nearly every deployment runs. That
    // path waited on a predicate naming only m_stopping, so the flag the
    // watcher set was never read and the notification bought nothing at all:
    // the container waited out the host interval exactly as before.
    //
    // With the host interval at 100 s and scan_on_start off, nothing else can
    // produce a pass inside this test's lifetime.
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(R"([])"_json));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(testing::AnyNumber()).WillRepeatedly(testing::InvokeArgument<0>
                                                                                         (nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(testing::AnyNumber()).WillRepeatedly(testing::InvokeArgument<0>
                                                                                        (R"({"name":"TEXT", "version_":"TEXT", "vendor":"TEXT", "installed":"TEXT", "path":"TEXT", "architecture":"TEXT", "category":"TEXT", "description":"TEXT", "size":"TEXT", "priority":"TEXT", "multiarch":"TEXT", "source":"TEXT", "os_patch":"TEXT"})"_json));
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper,
                browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    ASSERT_EQ(0, ::system("mkdir -p queue/sockets"));

    LogCapture logCapture;
    std::mutex logMutex;
    auto captureLogFunction = [&logCapture, &logMutex](modules_log_level_t level, const std::string & log)
    {
        std::lock_guard<std::mutex> lock(logMutex);
        logCapture.capture(level, log);
    };

    std::thread t
    {
        [&spInfoWrapper, &captureLogFunction]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          reportFunction,
                                          persistFunction,
                                          captureLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          100,    // host interval
                                          false,  // scan_on_start: nothing runs by itself
                                          true, true, true, true, true, true, true, true, true, true, true, true,
                                          false,  // notify_on_first_scan
                                          true,   // container_baseline
                                          0);     // container interval 0: the coupled cadence, the default

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds{3});

    const int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
    ASSERT_GE(fd, 0);

    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, "queue/sockets/syscollector-ci-notify", sizeof(address.sun_path) - 1);

    const std::string payload = R"({"epoch":"1","seq":"1"})";
    const auto sent = ::sendto(fd,
                               payload.data(),
                               payload.size(),
                               0,
                               reinterpret_cast<const sockaddr*>(&address),
                               sizeof(address));
    ::close(fd);
    ASSERT_GE(sent, 0) << "nothing bound the notification socket, so this test proved nothing";

    std::this_thread::sleep_for(std::chrono::seconds{10});
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    size_t containerPasses = 0;
    size_t hostScans = 0;
    {
        std::lock_guard<std::mutex> lock(logMutex);

        for (const auto& entry : logCapture.logs)
        {
            if (entry.message.find("Starting container baseline scan") != std::string::npos)
            {
                ++containerPasses;
            }

            if (entry.message.find("Starting evaluation") != std::string::npos)
            {
                ++hostScans;
            }
        }
    }

    EXPECT_GE(containerPasses, 1u)
            << "on the default cadence the notification must still bring the container pass forward; "
            "the host interval is 100 s and scan_on_start is off, so nothing else could have run one";

    // The other half of the fix: waking early serves the container without
    // dragging the host scan forward with it. A relative timeout would have
    // restarted the host interval on every notification instead.
    EXPECT_EQ(0u, hostScans)
            << "a notification must not trigger -- or reschedule -- the 100 s host scan";
#endif
}

TEST_F(SyscollectorImpTest, stoppingDoesNotDeadlockAgainstAnArrivingNotification)
{
#ifndef __linux__
    GTEST_SKIP() << "The container notification watcher is Linux-only";
#else
    // The watcher the two tests above rely on is joined by start(), and the join
    // used to happen with the scan mutex still held -- syncLoop() returns holding
    // it. The watcher takes that same mutex once poll() hands it a notification,
    // so a notification arriving around the stop left the watcher blocked on the
    // mutex and start() blocked on the watcher: modulesd stopped answering its
    // stop entirely, and only SIGKILL ended it.
    //
    // Reproduced by keeping notifications arriving THROUGHOUT the stop. A pass
    // holds the mutex for seconds at a time here, so a watcher waiting on it when
    // the loop exits is the ordinary case rather than a narrow race.
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(R"([])"_json));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(testing::AnyNumber()).WillRepeatedly(testing::InvokeArgument<0>
                                                                                         (nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(testing::AnyNumber()).WillRepeatedly(testing::InvokeArgument<0>
                                                                                        (R"({"name":"TEXT", "version_":"TEXT", "vendor":"TEXT", "installed":"TEXT", "path":"TEXT", "architecture":"TEXT", "category":"TEXT", "description":"TEXT", "size":"TEXT", "priority":"TEXT", "multiarch":"TEXT", "source":"TEXT", "os_patch":"TEXT"})"_json));
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper,
                browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    ASSERT_EQ(0, ::system("mkdir -p queue/sockets"));

    // Heap-allocated and joined through a watchdog, because the failure this
    // test is about is a HANG: a joinable std::thread going out of scope calls
    // std::terminate, which would take the whole suite down with no report of
    // which case failed. On the failure path it is deliberately leaked instead.
    auto* moduleThread = new std::thread
    {
        [&spInfoWrapper]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          reportFunction,
                                          persistFunction,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          100,    // host interval: nothing else wakes this loop
                                          false,  // scan_on_start
                                          true, true, true, true, true, true, true, true, true, true, true, true,
                                          false,  // notify_on_first_scan
                                          true,   // container_baseline: this is what starts the watcher
                                          0);     // coupled cadence, the default

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds{3});

    std::atomic<bool> senderStop{false};
    std::atomic<size_t> delivered{0};
    std::thread sender
    {
        [&senderStop, &delivered]()
        {
            const std::string payload = R"({"epoch":"1","seq":"1"})";

            sockaddr_un address {};
            address.sun_family = AF_UNIX;
            std::strncpy(address.sun_path, "queue/sockets/syscollector-ci-notify", sizeof(address.sun_path) - 1);

            while (!senderStop.load())
            {
                const int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);

                if (fd >= 0)
                {
                    if (::sendto(fd,
                                 payload.data(),
                                 payload.size(),
                                 0,
                                 reinterpret_cast<const sockaddr*>(&address),
                                 sizeof(address)) >= 0)
                    {
                        ++delivered;
                    }

                    ::close(fd);
                }

                std::this_thread::sleep_for(std::chrono::milliseconds{5});
            }
        }
    };

    // Long enough for the first notification to start a container pass, which is
    // what holds the scan mutex while the next notifications queue up behind it.
    std::this_thread::sleep_for(std::chrono::seconds{3});

    Syscollector::instance().destroy();

    std::promise<void> joined;
    auto joinedFuture = joined.get_future();
    std::thread waiter{[moduleThread, &joined]()
    {
        moduleThread->join();
        joined.set_value();
    }};

    const bool stopped = joinedFuture.wait_for(std::chrono::seconds{60}) == std::future_status::ready;

    senderStop = true;
    sender.join();

    if (!stopped)
    {
        // Both threads are stuck on each other and will never return. Detached
        // and leaked on purpose: there is nothing left to join.
        waiter.detach();
        FAIL() << "the module thread did not return 60 s after destroy(): start() joins the notification "
               "watcher while still holding the scan mutex, and the watcher was waiting for that mutex";
    }

    waiter.join();
    delete moduleThread;

    // Without this the case is vacuous: nothing bound the socket, no watcher
    // ever took the mutex, and a clean stop proves only that there was nothing
    // to deadlock against.
    EXPECT_LT(0u, delivered.load()) << "no notification was ever delivered, so this test proved nothing";

    // The first destroy() ran while a pass held the scan mutex, so it skipped the
    // teardown by design (it try_locks). Now that the loop is gone the mutex is
    // free, and this second call releases the resources the rest of the suite
    // expects to be released.
    Syscollector::instance().destroy();
#endif
}

TEST_F(SyscollectorImpTest, containerBaselineRunsOnItsOwnIntervalNotTheHostOne)
{
#ifndef __linux__
    GTEST_SKIP() << "The container baseline pass is Linux-only";
#else
    // The point of <container_baseline_interval>: a container's whole lifetime
    // can be shorter than a sensible host interval, so the container pass must
    // not be bounded by it. Host interval 100 s, container interval 1 s — if
    // the two were still coupled, the container pass would run exactly as
    // often as the host scan (once, from scan_on_start) and never again.
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(R"([])"_json));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(testing::AnyNumber()).WillRepeatedly(testing::InvokeArgument<0>
                                                                                         (nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(testing::AnyNumber()).WillRepeatedly(testing::InvokeArgument<0>
                                                                                        (R"({"name":"TEXT", "version_":"TEXT", "vendor":"TEXT", "installed":"TEXT", "path":"TEXT", "architecture":"TEXT", "category":"TEXT", "description":"TEXT", "size":"TEXT", "priority":"TEXT", "multiarch":"TEXT", "source":"TEXT", "os_patch":"TEXT"})"_json));
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper,
                browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    LogCapture logCapture;
    std::mutex logMutex;
    auto captureLogFunction = [&logCapture, &logMutex](modules_log_level_t level, const std::string & log)
    {
        std::lock_guard<std::mutex> lock(logMutex);
        logCapture.capture(level, log);
    };

    std::thread t
    {
        [&spInfoWrapper, &captureLogFunction]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          reportFunction,
                                          persistFunction,
                                          captureLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          100,    // host interval
                                          true,   // scan_on_start
                                          true, true, true, true, true, true, true, true, true, true, true, true,
                                          false,  // notify_on_first_scan
                                          true,   // container_baseline
                                          1);     // container_baseline_interval

            Syscollector::instance().start();
        }
    };

    // 12 s and not 5: measured on this suite, the FIRST container pass takes
    // ~4.5 s when no container_instances socket exists, because that is what
    // the connector client's cold-start retry costs before it gives up. Every
    // pass after it returns in ~1 ms. A shorter run therefore observes only
    // that first pass and cannot tell a working cadence from a broken one.
    std::this_thread::sleep_for(std::chrono::seconds{12});
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    size_t hostScans = 0;
    size_t containerPasses = 0;
    {
        std::lock_guard<std::mutex> lock(logMutex);

        for (const auto& entry : logCapture.logs)
        {
            if (entry.message.find("Starting evaluation.") != std::string::npos)
            {
                ++hostScans;
            }

            if (entry.message.find("Starting container baseline scan") != std::string::npos)
            {
                ++containerPasses;
            }
        }
    }

    // One host scan (scan_on_start); its 100 s interval cannot elapse here.
    EXPECT_EQ(1u, hostScans);
    // Observed 8 (one at start, then one per second from ~4.5 s on). Asserted
    // loosely on purpose: this test shares a CPU with the rest of the suite, so
    // the exact count is not the property under test — "more passes than the
    // host cadence could possibly have produced" is.
    EXPECT_GE(containerPasses, 3u);
#endif
}

TEST_F(SyscollectorImpTest, noScanOnStart)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, networks()).Times(0);
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).Times(0);
    EXPECT_CALL(*spInfoWrapper, users()).Times(0);

    std::thread t
    {
        [&spInfoWrapper]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          reportFunction,
                                          persistFunction,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, false);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds{2});
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

// releaseResources() must explicitly release the ISysInfo implementation's per-thread
// resources (on Windows: the hotfixes() COM context) on this thread, before m_spInfo is
// destroyed -- instead of relying on automatic thread_local teardown at thread exit,
// which used to fault with a null `this` inside sysinfo.dll every time the syscollector
// worker thread exited. This mirrors the exact call path wm_sys_main() takes: start() and
// releaseResources() run sequentially on the same worker thread, while quiesce() (the
// stop signal) is issued from a different, control thread -- so releaseThreadResources()
// must land on the thread that actually owns the per-thread resources, not the caller's.
TEST_F(SyscollectorImpTest, releaseResourcesReleasesSysInfoThreadResourcesOnStartThread)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, networks()).Times(0);
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).Times(0);
    EXPECT_CALL(*spInfoWrapper, users()).Times(0);
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(1);

    std::thread t
    {
        [&spInfoWrapper]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          reportFunction,
                                          persistFunction,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, false);

            Syscollector::instance().start();

            // Same-thread sequencing as wm_sys_main(): releaseResources() runs on the
            // worker thread right after start() returns, before the thread exits.
            Syscollector::instance().releaseResources();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds{2});

    // Issued from the test/control thread, like wm_sys_stop() does in production.
    Syscollector::instance().quiesce();

    if (t.joinable())
    {
        t.join();
    }
}

#if defined(__linux__)
// The container package scan reports through the module's log function, and is cancelled by the
// module's stop. Both are wired by calls the unit tests wrap, so a removed call fails here.
TEST_F(SyscollectorImpTest, initRegistersTheContainerPackageScanLogFunctionWithTheModuleLevels)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    std::vector<std::pair<modules_log_level_t, std::string>> logged;
    containerLogFunction = nullptr;

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  [&logged](const modules_log_level_t level, const std::string & message)
    {
        logged.emplace_back(level, message);
    },
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600, false);

    ASSERT_NE(containerLogFunction, nullptr) << "init() must register the package scan's log function";

    logged.clear();
    containerLogFunction(CB_LOG_WARNING, "a database could not be read");
    containerLogFunction(CB_LOG_DEBUG, "a detail");

    const std::vector<std::pair<modules_log_level_t, std::string>> expected
    {
        {LOG_WARNING, "a database could not be read"},
        {LOG_DEBUG, "a detail"}
    };
    EXPECT_EQ(logged, expected);
}

TEST_F(SyscollectorImpTest, theContainerPackageScanStopFlagFollowsTheModuleLifecycle)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    const auto lastStoppingCall = []
    {
        std::lock_guard<std::mutex> lock {containerLifecycleMutex};
        return containerStoppingCalls.empty() ? -1 : containerStoppingCalls.back();
    };

    // A stop left over from an earlier run: init() starts from a clean one.
    __real_cbaseline_set_stopping(1);
    {
        std::lock_guard<std::mutex> lock {containerLifecycleMutex};
        containerStoppingCalls.clear();
    }

    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600, false);
    EXPECT_EQ(lastStoppingCall(), 0) << "init() clears it, with m_stopping";

    Syscollector::instance().quiesce();
    EXPECT_EQ(lastStoppingCall(), 1) << "quiesce() sets it, so a package read in progress is cancelled";

    std::thread t
    {
        []()
        {
            Syscollector::instance().start();
            Syscollector::instance().releaseResources();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds{1});
    EXPECT_EQ(lastStoppingCall(), 0) << "start() clears it again";

    Syscollector::instance().quiesce();
    EXPECT_EQ(lastStoppingCall(), 1);

    if (t.joinable())
    {
        t.join();
    }
}
#endif

TEST_F(SyscollectorImpTest, noHardware)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except Hardware (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, true, true, true, true, true, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

}

TEST_F(SyscollectorImpTest, noOs)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except OS (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, false, true, true, true, true, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, noNetwork)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).Times(0);
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except Network (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, false, true, true, true, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, noPackages)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except Packages (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, false, true, true, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, noPorts)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except Ports (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, false, true, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, noPortsAll)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_ALL_JSON)));

    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports_udp)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except PortsAll
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPortsUdp, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, false, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, noProcesses)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except Processes (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, true, false, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, noHotfixes)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).Times(0);
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except Hotfixes (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, true, true, false, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, noUsers)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).Times(0);
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except Users (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, true, true, true, true, false, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, noGroups)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).Times(0);
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except Groups (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, true, true, true, false, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, noServices)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).Times(0);
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules except Services (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, true, true, true, true, true, false, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, noBrowserExtensions)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).Times(0);

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);

    // All modules except Browser Extensions (disabled in this test)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, true, true, true, true, true, true, false, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, portAllEnable)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(R"(
    [
        {
            "destination_ip":"0.0.0.0",
            "destination_port":0,
            "file_inode":43481,
            "host_network_egress_queue":0,
            "host_network_ingress_queue":0,
            "interface_state":"",
            "network_transport":"udp",
            "process_name":"",
            "process_pid":0,
            "source_ip":"0.0.0.0",
            "source_port":47748
        },
        {
            "destination_ip":"::",
            "destination_port":0,
            "file_inode":43482,
            "host_network_egress_queue":0,
            "host_network_ingress_queue":0,
            "interface_state":"",
            "network_transport":"udp6",
            "process_name":"",
            "process_pid":0,
            "source_ip":"::",
            "source_port":51087
        },
        {
            "destination_ip":"0.0.0.0",
            "destination_port":0,
            "file_inode":50324,
            "host_network_egress_queue":0,
            "host_network_ingress_queue":0,
            "interface_state":"listening",
            "network_transport":"tcp",
            "process_name":"",
            "process_pid":0,
            "source_ip":"127.0.0.1",
            "source_port":33060
        },
        {
            "destination_ip":"44.238.116.130",
            "destination_port":443,
            "file_inode":122575,
            "host_network_egress_queue":0,
            "host_network_ingress_queue":0,
            "interface_state":"established",
            "network_transport":"tcp",
            "process_name":"",
            "process_pid":0,
            "source_ip":"192.168.0.104",
            "source_port":39106
        },
        {
            "destination_ip":"44.238.116.130",
            "destination_port":443,
            "file_inode":122575,
            "host_network_egress_queue":0,
            "host_network_ingress_queue":0,
            "interface_state":"established",
            "network_transport":"tcp",
            "process_name":"",
            "process_pid":0,
            "source_ip":"192.168.0.104",
            "source_port":39106
        }
    ])")));

    CallbackMock wrapper;
    std::function<void(const std::string&)> callbackData
    {
        [&wrapper](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapper.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    const auto expectedResult1
    {
        R"({"collector":"dbsync_ports","data":{"destination":{"ip":["0.0.0.0"],"port":0},"event":{"changed_fields":[],"type":"created"},"file":{"inode":"43481"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":null},"network":{"transport":"udp"},"process":{"name":null,"pid":0},"source":{"ip":["0.0.0.0"],"port":47748}},"module":"inventory"})"
    };

    const auto expectedResult2
    {
        R"({"collector":"dbsync_ports","data":{"destination":{"ip":["::"],"port":0},"event":{"changed_fields":[],"type":"created"},"file":{"inode":"43482"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":null},"network":{"transport":"udp6"},"process":{"name":null,"pid":0},"source":{"ip":["::"],"port":51087}},"module":"inventory"})"
    };

    const auto expectedResult3
    {
        R"({"collector":"dbsync_ports","data":{"destination":{"ip":["0.0.0.0"],"port":0},"event":{"changed_fields":[],"type":"created"},"file":{"inode":"50324"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":"listening"},"network":{"transport":"tcp"},"process":{"name":null,"pid":0},"source":{"ip":["127.0.0.1"],"port":33060}},"module":"inventory"})"
    };

    const auto expectedResult4
    {
        R"({"collector":"dbsync_ports","data":{"destination":{"ip":["44.238.116.130"],"port":443},"event":{"changed_fields":[],"type":"created"},"file":{"inode":"122575"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":"established"},"network":{"transport":"tcp"},"process":{"name":null,"pid":0},"source":{"ip":["192.168.0.104"],"port":39106}},"module":"inventory"})"
    };

    EXPECT_CALL(wrapper, callbackMock(expectedResult1)).Times(1);
    EXPECT_CALL(wrapper, callbackMock(expectedResult2)).Times(1);
    EXPECT_CALL(wrapper, callbackMock(expectedResult3)).Times(1);
    EXPECT_CALL(wrapper, callbackMock(expectedResult4)).Times(1);

    const auto expectedPersistPorts1
    {
        R"({"checksum":{"hash":{"sha1":"88b40f1347d9ef9d381287b00c9e924e800a25f7"}},"destination":{"ip":["0.0.0.0"],"port":0},"file":{"inode":"43481"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":null},"network":{"transport":"udp"},"process":{"name":null,"pid":0},"source":{"ip":["0.0.0.0"],"port":47748}})"
    };

    const auto expectedPersistPorts2
    {
        R"({"checksum":{"hash":{"sha1":"62a2fc1c9277988df156c208c2a7897b1fb41236"}},"destination":{"ip":["::"],"port":0},"file":{"inode":"43482"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":null},"network":{"transport":"udp6"},"process":{"name":null,"pid":0},"source":{"ip":["::"],"port":51087}})"
    };

    const auto expectedPersistPorts3
    {
        R"({"checksum":{"hash":{"sha1":"e049eb5f4a3dbf71dc1e6bdd11a4d070459b36fe"}},"destination":{"ip":["0.0.0.0"],"port":0},"file":{"inode":"50324"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":"listening"},"network":{"transport":"tcp"},"process":{"name":null,"pid":0},"source":{"ip":["127.0.0.1"],"port":33060}})"
    };

    const auto expectedPersistPorts4
    {
        R"({"checksum":{"hash":{"sha1":"1fcee2154ec4ad7e68c2627a731760dd72fb45ae"}},"destination":{"ip":["44.238.116.130"],"port":443},"file":{"inode":"122575"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":"established"},"network":{"transport":"tcp"},"process":{"name":null,"pid":0},"source":{"ip":["192.168.0.104"],"port":39106}})"
    };

    // Only ports enabled in this test
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts1, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts2, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts3, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts4, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackData, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackData,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, false, false, true, true, false, false, false, false, false, false, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, portAllDisable)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(R"(
    [
        {
            "destination_ip":"0.0.0.0",
            "destination_port":0,
            "file_inode":43481,
            "host_network_egress_queue":0,
            "host_network_ingress_queue":0,
            "interface_state":"",
            "network_transport":"udp",
            "process_name":"",
            "process_pid":0,
            "source_ip":"0.0.0.0",
            "source_port":47748
        },
        {
            "destination_ip":"::",
            "destination_port":0,
            "file_inode":43482,
            "host_network_egress_queue":0,
            "host_network_ingress_queue":0,
            "interface_state":"",
            "network_transport":"udp6",
            "process_name":"",
            "process_pid":0,
            "source_ip":"::",
            "source_port":51087
        },
        {
            "destination_ip":"0.0.0.0",
            "destination_port":0,
            "file_inode":50324,
            "host_network_egress_queue":0,
            "host_network_ingress_queue":0,
            "interface_state":"listening",
            "network_transport":"tcp",
            "process_name":"",
            "process_pid":0,
            "source_ip":"127.0.0.1",
            "source_port":33060
        },
        {
            "destination_ip":"0.0.0.0",
            "destination_port":0,
            "file_inode":50324,
            "host_network_egress_queue":0,
            "host_network_ingress_queue":0,
            "interface_state":"listening",
            "network_transport":"tcp",
            "process_name":"",
            "process_pid":0,
            "source_ip":"127.0.0.1",
            "source_port":33060
        },
        {
            "destination_ip":"44.238.116.130",
            "destination_port":443,
            "file_inode":122575,
            "host_network_egress_queue":0,
            "host_network_ingress_queue":0,
            "interface_state":"established",
            "network_transport":"tcp",
            "process_name":"",
            "process_pid":0,
            "source_ip":"192.168.0.104",
            "source_port":39106
        }
    ])")));

    CallbackMock wrapper;
    std::function<void(const std::string&)> callbackData
    {
        [&wrapper](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapper.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    const auto expectedResult1
    {
        R"({"collector":"dbsync_ports","data":{"destination":{"ip":["0.0.0.0"],"port":0},"event":{"changed_fields":[],"type":"created"},"file":{"inode":"43481"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":null},"network":{"transport":"udp"},"process":{"name":null,"pid":0},"source":{"ip":["0.0.0.0"],"port":47748}},"module":"inventory"})"
    };

    const auto expectedResult2
    {
        R"({"collector":"dbsync_ports","data":{"destination":{"ip":["::"],"port":0},"event":{"changed_fields":[],"type":"created"},"file":{"inode":"43482"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":null},"network":{"transport":"udp6"},"process":{"name":null,"pid":0},"source":{"ip":["::"],"port":51087}},"module":"inventory"})"
    };

    const auto expectedResult3
    {
        R"({"collector":"dbsync_ports","data":{"destination":{"ip":["0.0.0.0"],"port":0},"event":{"changed_fields":[],"type":"created"},"file":{"inode":"50324"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":"listening"},"network":{"transport":"tcp"},"process":{"name":null,"pid":0},"source":{"ip":["127.0.0.1"],"port":33060}},"module":"inventory"})"
    };

    EXPECT_CALL(wrapper, callbackMock(expectedResult1)).Times(1);
    EXPECT_CALL(wrapper, callbackMock(expectedResult2)).Times(1);
    EXPECT_CALL(wrapper, callbackMock(expectedResult3)).Times(1);

    const auto expectedPersistPorts1
    {
        R"({"checksum":{"hash":{"sha1":"88b40f1347d9ef9d381287b00c9e924e800a25f7"}},"destination":{"ip":["0.0.0.0"],"port":0},"file":{"inode":"43481"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":null},"network":{"transport":"udp"},"process":{"name":null,"pid":0},"source":{"ip":["0.0.0.0"],"port":47748}})"
    };

    const auto expectedPersistPorts2
    {
        R"({"checksum":{"hash":{"sha1":"62a2fc1c9277988df156c208c2a7897b1fb41236"}},"destination":{"ip":["::"],"port":0},"file":{"inode":"43482"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":null},"network":{"transport":"udp6"},"process":{"name":null,"pid":0},"source":{"ip":["::"],"port":51087}})"
    };

    const auto expectedPersistPorts3
    {
        R"({"checksum":{"hash":{"sha1":"e049eb5f4a3dbf71dc1e6bdd11a4d070459b36fe"}},"destination":{"ip":["0.0.0.0"],"port":0},"file":{"inode":"50324"},"host":{"network":{"egress":{"queue":0},"ingress":{"queue":0}}},"interface":{"state":"listening"},"network":{"transport":"tcp"},"process":{"name":null,"pid":0},"source":{"ip":["127.0.0.1"],"port":33060}})"
    };

    // Only ports enabled in this test
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts1, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts2, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts3, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackData, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackData,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, false, false, true, false, false, false, false, false, false, false, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, PackagesDuplicated)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    EXPECT_CALL(*spInfoWrapper, packages(_))
    .Times(::testing::AtLeast(1))
    .WillOnce(::testing::DoAll(
                  ::testing::InvokeArgument<0>
                  (R"({"architecture":"amd64", "category":"x11","name":"xserver-xorg","priority":"optional","size":4111222333,"source":"xorg","version_":"1:7.7+19ubuntu14","type":"deb","path":" "})"_json),
                  ::testing::InvokeArgument<0>
                  (R"({"architecture":"amd64", "category":"x11","name":"xserver-xorg","priority":"optional","size":4111222333,"source":"xorg","version_":"1:7.7+19ubuntu14","type":"deb","path":" "})"_json)));

    CallbackMock wrapper;
    std::function<void(const std::string&)> callbackData
    {
        [&wrapper](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapper.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapper, callbackMock(expected_dbsync_packages)).Times(1);

    // Only packages enabled in this test
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackData, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackData,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, false, true, false, false, false, false, false, false, false, false, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

static void runPortsDuplicatedScan(const bool portsAll, const std::vector<std::string>& expectedPorts)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(
                                                                   R"([{"file_inode":10,"source_ip":"127.0.0.1","source_port":631,"process_pid":0,"process_name":"cupsd","network_transport":"tcp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"listening","host_network_egress_queue":0},
                                                                       {"file_inode":10,"source_ip":"127.0.0.1","source_port":631,"process_pid":0,"process_name":"cupsd-dup","network_transport":"tcp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"listening","host_network_egress_queue":0},
                                                                       {"file_inode":11,"source_ip":"10.0.0.1","source_port":22,"process_pid":0,"process_name":"sshd","network_transport":"tcp","destination_ip":"10.0.0.2","destination_port":5000,"host_network_ingress_queue":0,"interface_state":"established","host_network_egress_queue":0},
                                                                       {"file_inode":11,"source_ip":"10.0.0.1","source_port":22,"process_pid":0,"process_name":"sshd-dup","network_transport":"tcp","destination_ip":"10.0.0.2","destination_port":5000,"host_network_ingress_queue":0,"interface_state":"established","host_network_egress_queue":0},
                                                                       {"file_inode":20,"source_ip":"127.0.0.53","source_port":53,"process_pid":0,"process_name":"resolved","network_transport":"udp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"","host_network_egress_queue":0},
                                                                       {"file_inode":20,"source_ip":"127.0.0.53","source_port":53,"process_pid":0,"process_name":"resolved-dup","network_transport":"udp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"","host_network_egress_queue":0},
                                                                       {"file_inode":21,"source_ip":"0.0.0.0","source_port":5353,"process_pid":0,"process_name":"avahi","network_transport":"udp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"","host_network_egress_queue":0}])")));

    CallbackMock wrapper;
    std::function<void(const std::string&)> callbackData
    {
        [&wrapper](const std::string & data)
        {
            const auto delta = nlohmann::json::parse(data);

            if (delta.at("collector") == "dbsync_ports")
            {
                const auto& port = delta.at("data");
                wrapper.callbackMock(port.at("event").at("type").get<std::string>() + ":" +
                                     port.at("network").at("transport").get<std::string>() + ":" +
                                     std::to_string(port.at("source").at("port").get<int>()) + ":" +
                                     port.at("process").at("name").get<std::string>());
            }
        }
    };

    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {}
    };

    for (const auto& expected : expectedPorts)
    {
        EXPECT_CALL(wrapper, callbackMock(expected)).Times(1);
    }

    std::promise<void> portsScanned;
    std::once_flag portsScannedOnce;
    std::function<void(const modules_log_level_t, const std::string&)> logCallback
    {
        [&portsScanned, &portsScannedOnce](const modules_log_level_t /*level*/, const std::string & log)
        {
            if (log == "Ending ports scan")
            {
                std::call_once(portsScannedOnce, [&portsScanned]()
                {
                    portsScanned.set_value();
                });
            }
        }
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackData, &callbackDataPersist, &logCallback, portsAll]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackData,
                                          callbackDataPersist,
                                          logCallback,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, false, false, true, portsAll, false, false, false, false, false, false, true);

            Syscollector::instance().start();
        }
    };

    const auto scanResult {portsScanned.get_future().wait_for(std::chrono::seconds{30})};
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    ASSERT_EQ(std::future_status::ready, scanResult);
}

TEST_F(SyscollectorImpTest, PortsDuplicated)
{
    runPortsDuplicatedScan(false, {"created:tcp:631:cupsd", "created:udp:53:resolved", "created:udp:5353:avahi"});
}

TEST_F(SyscollectorImpTest, PortsAllDuplicated)
{
    runPortsDuplicatedScan(true, {"created:tcp:631:cupsd", "created:tcp:22:sshd", "created:udp:53:resolved", "created:udp:5353:avahi"});
}

TEST_F(SyscollectorImpTest, sanitizeJsonValues)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(
                                                                      R"({"serial_number":" Intel Corporation", "cpu_speed":2904,"cpu_cores":2,"cpu_name":" Intel(R) Core(TM) i5-9400 CPU @ 2.90GHz ", "memory_free":1000000,"memory_total":4000000,"memory_used":3000000})")));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(
                                                                R"({"architecture":" x86_64", "hostname":" UBUNTU ","os_build":"  7601","os_major":"6  ","os_minor":"  1  ","os_name":" Microsoft Windows 7 ","os_display_version":"   sp1","os_full":" Microsoft Windows 7 sp1  ","os_version":"6.1.7601   ","os_kernel_release":"  6.1.7601 ","os_kernel_name":" Windows_NT ","os_kernel_version":" 6.1 ","os_type":" windows "})")));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(
                                                                      R"({"iface":[{"network_ip":"127.0.0.1", "host_mac":"d4:5d:64:51:07:5d", "network_gateway":"192.168.0.1|600", "network_gateway6":"fe80::1","network_broadcast":"127.255.255.255", "interface_name":"enp4s0", "interface_alias":" ", "interface_type":"   ethernet", "interface_state":"up   ", "network_dhcp":0,"interface_mtu":1500,"host_network_ingress_bytes":0,"host_network_ingress_drops":0,"host_network_ingress_errors":0,"host_network_ingress_packages":0,"host_network_egress_bytes":0,"host_network_egress_drops":0,"host_network_egress_errors":0,"host_network_egress_packages":0, "IPv4":[{"network_ip":"192.168.153.1","network_broadcast":"192.168.153.255","network_dhcp":0,"network_metric":" ","network_netmask":"255.255.255.0"}], "IPv6":[{"network_ip":"fe80::250:56ff:fec0:8","network_dhcp":0,"network_metric":" ","network_netmask":"ffff:ffff:ffff:ffff::"}]}]})")));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(
                                                                   R"([{"file_inode":0,"source_ip":" 127.0.0.1 ", "source_port":631,"process_pid":0,"process_name":"System Idle Process","network_transport":"tcp   ","destination_ip":"   0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"listening","host_network_egress_queue":0}])")));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .Times(::testing::AtLeast(1))
    .WillOnce(::testing::InvokeArgument<0>
              (R"({"architecture":" amd64", "category":"  x11  ","name":" xserver-xorg","priority":"optional ","size":4111222333,"source":"xorg","version_":"1:7.7+19ubuntu14","type":"deb","path":" "})"_json));

    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(R"([{"hotfix_name":" KB12345678 "}])"_json));

    EXPECT_CALL(*spInfoWrapper, processes(_))
    .Times(testing::AtLeast(1))
    .WillOnce(::testing::InvokeArgument<0>
              (R"({"name":" kworker/u256:2-  ","pid":"431625","parent_pid":2,"start":9302261,"state":"I","stime":3,"utime":0})"_json));

    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(
                                                             R"([{"group_description": null, "group_id": 1, "group_id_signed": 1, "group_is_hidden": 0, "group_name": "daemon", "group_users": " daemon,pollinate,vboxadd ", "group_uuid": null }])"_json));

    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return
                                                        (R"([{"host_ip":"192.168.0.84","login_status":0,"login_tty":"pts/0","login_type":"user","process_pid":"129870","user_auth_failed_count":0,"user_auth_failed_timestamp":0,"user_created":0,"user_full_name":"root","user_group_id":0,"user_group_id_signed":0,"user_groups":" root,adm,sudo ","user_home":"/root","user_id":0,"user_is_hidden":0,"user_is_remote":1,"user_last_login":"1749605216","user_name":"root","user_password_expiration_date":-1,"user_password_hash_algorithm":"y","user_password_inactive_days":-1,"user_password_last_change":1745971200.0,"user_password_max_days_between_changes":99999,"user_password_min_days_between_changes":0,"user_password_status":"active","user_password_warning_days_before_expiration":7,"user_roles":"sudo","user_shell":"/bin/bash","user_type":null,"user_uid_signed":0,"user_uuid":null}])"_json));

    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            auto delta = nlohmann::json::parse(data);

            if (delta.contains("data") && delta["data"].contains("event") && delta["data"]["event"].contains("created"))
            {
                delta["data"]["event"].erase("created");
            }

            wrapperDelta.callbackMock(delta.dump());
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto persist = nlohmann::json::parse(data);

            // Validate that state object exists and contains document_version
            if (persist.contains("state"))
            {
                EXPECT_TRUE(persist["state"].contains("document_version"));
                EXPECT_TRUE(persist["state"].contains("modified_at"));
                // Validate document_version is a positive integer
                EXPECT_TRUE(persist["state"]["document_version"].is_number_integer());
                EXPECT_GT(persist["state"]["document_version"].get<int>(), 0);
                // Remove state before comparing with expected values (since modified_at is dynamic)
                persist.erase("state");
            }

            wrapperPersist.callbackMock(id, operation, index, persist.dump(), version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hwinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_osinfo)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_iface)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_protocol_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_1)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_network_address_2)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_ports)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_processes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_packages)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_hotfixes)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_groups)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_users)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_services)).Times(1);
    EXPECT_CALL(wrapperDelta, callbackMock(expected_dbsync_browser_extensions)).Times(1);

    // All modules enabled in this test
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHW, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistOS, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetIface, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv4, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetProtoIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistNetAddrIPv6, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPorts, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistProcess, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistPackage, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistHotfix, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistGroup, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistUser, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistService, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, expectedPersistBrowserExtension, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, true, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, sanitizeJsonValuesReplacesInvalidUtf8)
{
    // A process can set its name to arbitrary bytes, which then reach the ports inventory.
    auto ports = nlohmann::json::parse(
                     R"([{"file_inode":43481,"source_ip":"0.0.0.0","source_port":47748,"process_pid":1234,"network_transport":"udp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"","host_network_egress_queue":0}])");
    ports[0]["process_name"] = std::string {"evil\xFF"};

    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(ports));

    CallbackMock wrapper;
    std::function<void(const std::string&)> callbackData
    {
        [&wrapper](const std::string & data)
        {
            wrapper.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    const std::string expectedName {R"("name":"evil)" "\xEF\xBF\xBD" R"(")"};

    EXPECT_CALL(wrapper, callbackMock(testing::HasSubstr(expectedName))).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, testing::HasSubstr(expectedName), testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackData, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackData,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, false, false, true, true, false, false, false, false, false, false, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

// ========================================
// Tests for query method and coordination commands
// ========================================

TEST_F(SyscollectorImpTest, queryCommandPause)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Start the module in a thread
    std::thread t
    {
        []()
        {
            Syscollector::instance().start();
        }
    };

    // Give it time to start
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // Test pause command
    std::string queryJson = R"({"command":"pause"})";
    std::string response = Syscollector::instance().query(queryJson);

    // Parse response
    auto responseJson = nlohmann::json::parse(response);

    // Verify response structure
    EXPECT_TRUE(responseJson.contains("error"));
    EXPECT_TRUE(responseJson.contains("message"));
    EXPECT_TRUE(responseJson.contains("data"));

    // Verify success
    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["module"], "syscollector");
    EXPECT_EQ(responseJson["data"]["action"], "pause");

    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, queryCommandResume)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Start the module in a thread
    std::thread t
    {
        []()
        {
            Syscollector::instance().start();
        }
    };

    // Give it time to start
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // First pause
    std::string pauseJson = R"({"command":"pause"})";
    Syscollector::instance().query(pauseJson);

    // Then test resume command
    std::string queryJson = R"({"command":"resume"})";
    std::string response = Syscollector::instance().query(queryJson);

    // Parse response
    auto responseJson = nlohmann::json::parse(response);

    // Verify response structure
    EXPECT_TRUE(responseJson.contains("error"));
    EXPECT_TRUE(responseJson.contains("message"));
    EXPECT_TRUE(responseJson.contains("data"));

    // Verify success
    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["module"], "syscollector");
    EXPECT_EQ(responseJson["data"]["action"], "resume");

    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, queryCommandFlushNoSyncProtocol)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Test flush command without sync protocol initialized
    std::string queryJson = R"({"command":"flush"})";
    std::string response = Syscollector::instance().query(queryJson);

    // Parse response
    auto responseJson = nlohmann::json::parse(response);

    // Verify response structure
    EXPECT_TRUE(responseJson.contains("error"));
    EXPECT_TRUE(responseJson.contains("message"));
    EXPECT_TRUE(responseJson.contains("data"));

    // Verify success (flush returns 0 even if sync protocol not initialized)
    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["module"], "syscollector");
    EXPECT_EQ(responseJson["data"]["action"], "flush");

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, queryCommandFlushReportsCompletedError)
{
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false, false);

    Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 0);

    // No sync intake socket is available in the test environment, so the flush
    // synchronization fails and the query must report completed with error.
    auto flushResponse = nlohmann::json::parse(Syscollector::instance().query(R"({"command":"flush"})"));
    EXPECT_EQ(flushResponse["error"], MQ_SUCCESS);
    EXPECT_EQ(flushResponse["data"]["action"], "flush");

    EXPECT_TRUE(waitUntil([]()
    {
        auto completedResponse =
            nlohmann::json::parse(Syscollector::instance().query(R"({"command":"is_flush_completed"})"));
        return completedResponse["data"]["status"] == "completed";
    }));

    auto completedResponse = nlohmann::json::parse(Syscollector::instance().query(R"({"command":"is_flush_completed"})"));
    EXPECT_EQ(completedResponse["data"]["status"], "completed");
    EXPECT_EQ(completedResponse["data"]["result"], "error");

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, queryCommandGetVersion)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, true, true, true, true, true, true, true, true, true, true, true, true, true, false);

    std::thread t
    {
        [&spInfoWrapper]()
        {
            Syscollector::instance().start();
        }
    };

    // Wait for scan to complete
    std::this_thread::sleep_for(std::chrono::seconds(2));

    // Test get_version command
    std::string queryJson = R"({"command":"get_version"})";
    std::string response = Syscollector::instance().query(queryJson);

    auto responseJson = nlohmann::json::parse(response);

    // Verify response structure
    EXPECT_TRUE(responseJson.contains("error"));
    EXPECT_TRUE(responseJson.contains("message"));
    EXPECT_TRUE(responseJson.contains("data"));

    // Verify success
    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_TRUE(responseJson["data"].contains("version"));
    // Version should be > 0 since we did a scan
    EXPECT_GT(responseJson["data"]["version"].get<int>(), 0);

    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, queryCommandGetFirstSyncCompletedDefaultsToFalse)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    std::string response = Syscollector::instance().query(R"({"command":"get_first_sync_completed"})");
    auto responseJson = nlohmann::json::parse(response);

    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["first_sync_completed"], 0);

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, queryCommandGetFirstSyncCompletedReturnsTrueWhenMetadataExists)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    Syscollector::instance().destroy();

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);

    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db,
                           "INSERT OR REPLACE INTO table_metadata (table_name, last_sync_time) VALUES ('first_sync_completed', 123456);",
                           nullptr,
                           nullptr,
                           &errMsg),
              SQLITE_OK)
            << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    sqlite3_close(db);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    std::string response = Syscollector::instance().query(R"({"command":"get_first_sync_completed"})");
    auto responseJson = nlohmann::json::parse(response);

    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["first_sync_completed"], 1);

    Syscollector::instance().destroy();
}


// ── #38601: synced_agent_id marker and query ─────────────────────────────────
//
// An agent deleted on the manager re-enrolls under a new id while local.db -- the first-sync
// marker in it included -- survives untouched, so every later cycle sends a delta against a
// baseline the manager no longer has for this identity. This marker is what lets a cycle notice.

TEST_F(SyscollectorImpTest, queryCommandGetSyncedAgentIdDefaultsToZero)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Zero, not an error: a database that has never recorded one is the normal state of every
    // agent before its first cycle, and of every agent upgrading in place.
    std::string response = Syscollector::instance().query(R"({"command":"get_synced_agent_id"})");
    auto responseJson = nlohmann::json::parse(response);

    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["synced_agent_id"], 0);

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, queryCommandGetSyncedAgentIdReturnsStoredValue)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    Syscollector::instance().destroy();

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);

    char* errMsg = nullptr;
    // Stored as a plain number: OS_IsValidID() has already rejected anything but at most 8
    // digits by the time an id reaches client.keys, so it fits the INTEGER column.
    ASSERT_EQ(sqlite3_exec(db,
                           "INSERT OR REPLACE INTO table_metadata (table_name, last_sync_time) VALUES ('synced_agent_id', 42);",
                           nullptr,
                           nullptr,
                           &errMsg),
              SQLITE_OK)
            << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    sqlite3_close(db);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    std::string response = Syscollector::instance().query(R"({"command":"get_synced_agent_id"})");
    auto responseJson = nlohmann::json::parse(response);

    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["synced_agent_id"], 42);

    Syscollector::instance().destroy();
}

// ── first_scan_completed marker and query ────────────────────────────────────

TEST_F(SyscollectorImpTest, queryCommandGetFirstScanCompletedDefaultsToFalse)
{
    // No scan has run and no marker is present: expect first_scan_completed == 0.
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    std::string response = Syscollector::instance().query(R"({"command":"get_first_scan_completed"})");
    auto responseJson = nlohmann::json::parse(response);

    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["first_scan_completed"], 0);

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, queryCommandGetFirstScanCompletedReturnsTrueWhenMetadataExists)
{
    // Seed the marker directly into the DB, then verify the query reports it.
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    Syscollector::instance().destroy();

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);

    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db,
                           "INSERT OR REPLACE INTO table_metadata (table_name, last_sync_time) VALUES ('first_scan_completed', 123456);",
                           nullptr,
                           nullptr,
                           &errMsg),
              SQLITE_OK)
            << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    sqlite3_close(db);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    std::string response = Syscollector::instance().query(R"({"command":"get_first_scan_completed"})");
    auto responseJson = nlohmann::json::parse(response);

    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["first_scan_completed"], 1);

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, scanSetsFirstScanCompletedMarkerAfterFullScan)
{
    // After a complete scan() the first_scan_completed marker must be written
    // with a positive Unix timestamp.
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillRepeatedly([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillRepeatedly([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    std::thread t
    {
        [&spInfoWrapper]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          reportFunction,
                                          persistFunction,
                                          logFunction,
                                          SYSCOLLECTOR_TEST_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, true, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Verify the raw timestamp was written and is non-zero.
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READONLY, nullptr), SQLITE_OK);
    sqlite3_stmt* stmt = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(db,
                                 "SELECT last_sync_time FROM table_metadata WHERE table_name='first_scan_completed';",
                                 -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    int64_t ts = sqlite3_column_int64(stmt, 0);
    EXPECT_GT(ts, 0);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
}

TEST_F(SyscollectorImpTest, scanFirstScanCompletedMarkerIsIdempotent)
{
    // If the marker is already set, a subsequent scan must NOT overwrite the timestamp.
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillRepeatedly([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillRepeatedly([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    constexpr int64_t PRIOR_TIMESTAMP = 111111;

    // Seed the marker before the first scan.
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    Syscollector::instance().destroy();

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);
    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db,
                           "INSERT OR REPLACE INTO table_metadata (table_name, last_sync_time) VALUES ('first_scan_completed', 111111);",
                           nullptr, nullptr, &errMsg), SQLITE_OK)
            << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    sqlite3_close(db);

    // Now run a full scan — the marker must NOT be overwritten.
    std::thread t
    {
        [&spInfoWrapper]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          reportFunction,
                                          persistFunction,
                                          logFunction,
                                          SYSCOLLECTOR_TEST_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, true, true, true, true, true, true, true, true, true, true, true, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Verify the original timestamp was preserved.
    db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READONLY, nullptr), SQLITE_OK);
    sqlite3_stmt* stmt = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(db,
                                 "SELECT last_sync_time FROM table_metadata WHERE table_name='first_scan_completed';",
                                 -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    int64_t ts = sqlite3_column_int64(stmt, 0);
    EXPECT_EQ(ts, PRIOR_TIMESTAMP);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
}

TEST_F(SyscollectorImpTest, queryCommandSetVersion)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_PORTS_JSON)));
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PACKAGES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HOTFIXES_JSON)));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .WillOnce([](const std::function<void(nlohmann::json&)>& cb)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        cb(data);
    });
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON)));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_USERS_JSON)));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_SERVICES_JSON)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)));

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, true, true, true, true, true, true, true, true, true, true, true, true, true, false);

    std::thread t
    {
        [&spInfoWrapper]()
        {
            Syscollector::instance().start();
        }
    };

    // Wait for scan to complete
    std::this_thread::sleep_for(std::chrono::seconds(2));

    // Test set_version command
    int newVersion = 42;
    std::string queryJson = R"({"command":"set_version","parameters":{"version":)" + std::to_string(newVersion) + R"(}})";
    std::string response = Syscollector::instance().query(queryJson);

    // Parse response
    auto responseJson = nlohmann::json::parse(response);

    // Verify response structure
    EXPECT_TRUE(responseJson.contains("error"));
    EXPECT_TRUE(responseJson.contains("message"));
    EXPECT_TRUE(responseJson.contains("data"));

    // Verify success
    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_TRUE(responseJson["data"].contains("version"));
    EXPECT_EQ(responseJson["data"]["version"].get<int>(), newVersion);

    // Verify version was actually set
    std::string getVersionJson = R"({"command":"get_version"})";
    std::string getVersionResponse = Syscollector::instance().query(getVersionJson);
    auto getVersionResponseJson = nlohmann::json::parse(getVersionResponse);
    EXPECT_EQ(getVersionResponseJson["data"]["version"].get<int>(), newVersion);

    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }
}

TEST_F(SyscollectorImpTest, queryCommandUnknown)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Test unknown command
    std::string queryJson = R"({"command":"unknown_command"})";
    std::string response = Syscollector::instance().query(queryJson);

    // Parse response
    auto responseJson = nlohmann::json::parse(response);

    // Verify response structure
    EXPECT_TRUE(responseJson.contains("error"));
    EXPECT_TRUE(responseJson.contains("message"));
    EXPECT_TRUE(responseJson.contains("data"));

    // Verify error
    EXPECT_EQ(responseJson["error"], MQ_ERR_UNKNOWN_COMMAND);
    EXPECT_EQ(responseJson["data"]["command"], "unknown_command");

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, queryInvalidJson)
{
#ifdef WIN32
    GTEST_SKIP() << "Skipping queryInvalidJson test on Windows due to exception handling issues in Wine environment";
#endif
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Test invalid JSON
    std::string queryJson = "invalid json";
    std::string response = Syscollector::instance().query(queryJson);

    // Parse response
    auto responseJson = nlohmann::json::parse(response);

    // Verify response structure
    EXPECT_TRUE(responseJson.contains("error"));
    EXPECT_TRUE(responseJson.contains("message"));

    // Verify error
    EXPECT_EQ(responseJson["error"], MQ_ERR_INTERNAL);

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, queryMissingCommand)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Test missing command field
    std::string queryJson = R"({"parameters":{"version":1}})";
    std::string response = Syscollector::instance().query(queryJson);

    // Parse response
    auto responseJson = nlohmann::json::parse(response);

    // Verify response structure
    EXPECT_TRUE(responseJson.contains("error"));
    EXPECT_TRUE(responseJson.contains("message"));

    // Verify error
    EXPECT_EQ(responseJson["error"], MQ_ERR_INVALID_PARAMS);

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, querySetVersionMissingParameter)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Test set_version without version parameter
    std::string queryJson = R"({"command":"set_version","parameters":{}})";
    std::string response = Syscollector::instance().query(queryJson);

    // Parse response
    auto responseJson = nlohmann::json::parse(response);

    // Verify response structure
    EXPECT_TRUE(responseJson.contains("error"));
    EXPECT_TRUE(responseJson.contains("message"));

    // Verify error
    EXPECT_EQ(responseJson["error"], MQ_ERR_INVALID_PARAMS);

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, querySetVersionInvalidParameterType)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Test set_version with invalid parameter type (string instead of number)
    std::string queryJson = R"({"command":"set_version","parameters":{"version":"not_a_number"}})";
    std::string response = Syscollector::instance().query(queryJson);

    // Parse response
    auto responseJson = nlohmann::json::parse(response);

    // Verify response structure
    EXPECT_TRUE(responseJson.contains("error"));
    EXPECT_TRUE(responseJson.contains("message"));

    // Verify error
    EXPECT_EQ(responseJson["error"], MQ_ERR_INVALID_PARAMS);

    Syscollector::instance().destroy();
}

// ========================================
// Tests for initSyncProtocol()
// ========================================

TEST_F(SyscollectorImpTest, initSyncProtocol_AllModulesEnabled)
{
    /**
     * Test: Verify initSyncProtocol initializes both sync protocols correctly
     * when all VD-relevant modules (packages, OS, hotfixes) are enabled
     */

    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    // Initialize with all VD-relevant modules enabled
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  false,   // scanOnStart
                                  false,   // hardware
                                  true,    // os (enabled)
                                  false,   // network
                                  true,    // packages (enabled)
                                  false,   // ports
                                  false,   // portsAll
                                  false,   // processes
#ifdef _WIN32
                                  true,    // hotfixes (enabled on Windows)
#else
                                  false,   // hotfixes (not available on Linux)
#endif
                                  false,   // groups
                                  false,   // users
                                  false,   // services
                                  false,   // browserExtensions
                                  false,  // notifyOnFirstScan
                                  false);  // containerBaseline -- these tests drive the host lanes only

    // Test initSyncProtocol - should not throw
    EXPECT_NO_THROW(
    {
        Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                 );
    });

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, initSyncProtocol_PackagesDisabled)
{
    /**
     * Test: Verify initSyncProtocol handles packages being disabled
     * VD sync should still be enabled if OS or hotfixes are enabled
     */

    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    // Initialize with packages disabled but OS enabled
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  false,   // scanOnStart
                                  false,   // hardware
                                  true,    // os (enabled)
                                  false,   // network
                                  false,   // packages (disabled)
                                  false,   // ports
                                  false,   // portsAll
                                  false,   // processes
                                  false,   // hotfixes (disabled)
                                  false,   // groups
                                  false,   // users
                                  false,   // services
                                  false,   // browserExtensions
                                  false,  // notifyOnFirstScan
                                  false);  // containerBaseline -- these tests drive the host lanes only

    // Test initSyncProtocol - should not throw
    EXPECT_NO_THROW(
    {
        Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                 );
    });

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, initSyncProtocol_OsDisabled)
{
    /**
     * Test: Verify initSyncProtocol handles OS being disabled
     * VD sync should still be enabled if packages are enabled
     */

    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    // Initialize with OS disabled but packages enabled
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  false,   // scanOnStart
                                  false,   // hardware
                                  false,   // os (disabled)
                                  false,   // network
                                  true,    // packages (enabled)
                                  false,   // ports
                                  false,   // portsAll
                                  false,   // processes
                                  false,   // hotfixes (disabled)
                                  false,   // groups
                                  false,   // users
                                  false,   // services
                                  false,   // browserExtensions
                                  false,  // notifyOnFirstScan
                                  false);  // containerBaseline -- these tests drive the host lanes only

    // Test initSyncProtocol - should not throw
    EXPECT_NO_THROW(
    {
        Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                 );
    });

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, initSyncProtocol_DifferentParameters)
{
    /**
     * Test: Verify initSyncProtocol accepts and handles different parameter values
     * Tests various timeout and retry values
     */

    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    // Initialize with packages enabled
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  false,   // scanOnStart
                                  false,   // hardware
                                  true,    // os (enabled)
                                  false,   // network
                                  true,    // packages (enabled)
                                  false,   // ports
                                  false,   // portsAll
                                  false,   // processes
                                  false,   // hotfixes (disabled)
                                  false,   // groups
                                  false,   // users
                                  false,   // services
                                  false,   // browserExtensions
                                  false,  // notifyOnFirstScan
                                  false);  // containerBaseline -- these tests drive the host lanes only

    // Test with different parameter values
    EXPECT_NO_THROW(
    {
        Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", // Different retries
                                                  86400
                                                 );
    });

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, notifyDisableCollectorsDataCleanNoDisabledCollectors)
{
    // Test case: All collectors enabled, no data to clean
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Setup log capturing
    LogCapture logCapture;
    auto captureLogFunction = [&logCapture](modules_log_level_t level, const std::string & log)
    {
        logCapture.capture(level, log);
    };

    // Initialize with all collectors enabled
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  captureLogFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  true,
                                  true,   // hardware
                                  true,   // os
                                  true,   // network
                                  true,   // packages
                                  true,   // ports
                                  true,
                                  true,   // processes
                                  true,   // hotfixes
                                  true,   // groups
                                  true,   // users
                                  true,   // services
                                  true,   // browser_extensions
                                  false);

    // Verify no "Disabled collectors with data detected" log (all collectors enabled)
    EXPECT_FALSE(logCapture.contains(LOG_INFO, "Disabled collectors indices with data detected"));

    // Call notifyDisableCollectorsDataClean - should return true (no data to clean)
    EXPECT_TRUE(Syscollector::instance().notifyDisableCollectorsDataClean());

    // Verify log message for no disabled collectors
    EXPECT_TRUE(logCapture.contains(LOG_DEBUG, "No disabled collectors indices with data to notify for cleanup"));

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, notifyDisableCollectorsDataCleanWithDisabledCollectorsNoData)
{
    // Test case: Some collectors disabled but no data in database
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Setup log capturing
    LogCapture logCapture;
    auto captureLogFunction = [&logCapture](modules_log_level_t level, const std::string & log)
    {
        logCapture.capture(level, log);
    };

    // Initialize with packages and processes collectors disabled
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  captureLogFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  true,
                                  true,   // hardware
                                  true,   // os
                                  true,   // network
                                  false,  // packages - DISABLED
                                  true,   // ports
                                  true,
                                  false,  // processes - DISABLED
                                  true,   // hotfixes
                                  true,   // groups
                                  true,   // users
                                  true,   // services
                                  true,   // browser_extensions
                                  false);

    // Verify no "Disabled collectors with data detected" log (no data in tables)
    EXPECT_FALSE(logCapture.contains(LOG_INFO, "Disabled collectors indices with data detected"));

    // Call notifyDisableCollectorsDataClean - should return true (no data in tables)
    EXPECT_TRUE(Syscollector::instance().notifyDisableCollectorsDataClean());

    // Verify log message for no disabled collectors with data
    EXPECT_TRUE(logCapture.contains(LOG_DEBUG, "No disabled collectors indices with data to notify for cleanup"));

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, notifyDisableCollectorsDataCleanWithDisabledCollectorsAndData)
{
    // Test case: Disabled collectors with data in database
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Manually populate test DB
    populateTestDb();

    // Setup log capturing for initialization
    LogCapture logCapture;
    auto captureLogFunction = [&logCapture](modules_log_level_t level, const std::string & log)
    {
        logCapture.capture(level, log);
    };

    // Initialize with packages and processes disabled
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  captureLogFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  false,
                                  true,   // hardware
                                  true,   // os
                                  true,   // network
                                  false,  // packages - DISABLED
                                  true,   // ports
                                  true,
                                  false,  // processes - DISABLED
                                  true,   // hotfixes
                                  true,   // groups
                                  true,   // users
                                  true,   // services
                                  true,   // browser_extensions
                                  false);

    // Verify "Disabled collectors with data detected" log (packages and processes have data)
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "Disabled collectors indices with data detected"));
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "packages"));
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "processes"));

    // Note: notifyDisableCollectorsDataClean requires sync protocol to be initialized
    // Without sync protocol, it should return false
    // This tests the error handling path
    EXPECT_FALSE(Syscollector::instance().notifyDisableCollectorsDataClean());

    // Verify info log for missing sync protocol
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "Sync protocol not initialized, cannot notify data clean"));

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, deleteDisableCollectorsDataNoDisabledCollectors)
{
    // Test case: No disabled collectors, nothing to delete
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Setup log capturing
    LogCapture logCapture;
    auto captureLogFunction = [&logCapture](modules_log_level_t level, const std::string & log)
    {
        logCapture.capture(level, log);
    };

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  captureLogFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  true,
                                  true,   // hardware
                                  true,   // os
                                  true,   // network
                                  true,   // packages
                                  true,   // ports
                                  true,
                                  true,   // processes
                                  true,   // hotfixes
                                  true,   // groups
                                  true,   // users
                                  true,   // services
                                  true,   // browser_extensions
                                  false);

    // Call deleteDisableCollectorsData - should not throw and handle empty case gracefully
    EXPECT_NO_THROW(Syscollector::instance().deleteDisableCollectorsData());

    // Verify log message for no disabled collectors
    EXPECT_TRUE(logCapture.contains(LOG_DEBUG, "No disabled collectors indices with data to delete"));

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, deleteDisableCollectorsDataWithDisabledCollectorsAndData)
{
    // Test case: Delete data for disabled collectors
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Manually populate test DB
    populateTestDb();

    // Setup log capturing for initialization
    LogCapture logCapture;
    auto captureLogFunction = [&logCapture](modules_log_level_t level, const std::string & log)
    {
        logCapture.capture(level, log);
    };

    // Initialize with packages disabled
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  captureLogFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  false,
                                  true,   // hardware
                                  true,   // os
                                  true,   // network
                                  false,  // packages - DISABLED
                                  true,   // ports
                                  true,
                                  true,   // processes
                                  false,  // hotfixes
                                  false,  // groups
                                  false,  // users
                                  false,  // services
                                  false,  // browser_extensions
                                  false);

    // Verify "Disabled collectors with data detected" log (packages has data)
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "Disabled collectors indices with data detected"));
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "packages"));

    // Call deleteDisableCollectorsData - should clear tables for disabled collectors
    EXPECT_NO_THROW(Syscollector::instance().deleteDisableCollectorsData());

    // Verify log messages for deletion
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "Deleting data for disabled collectors indices"));
    EXPECT_TRUE(logCapture.contains(LOG_DEBUG, "Cleared table dbsync_packages"));

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, allCollectorsDisabledWithData)
{
    // Test case: All collectors disabled - should detect it during initialization
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Manually populate test DB
    populateTestDb();

    // Setup log capturing for initialization
    LogCapture logCapture;
    auto captureLogFunction = [&logCapture](modules_log_level_t level, const std::string & log)
    {
        logCapture.capture(level, log);
    };

    // Re-initialize with ALL collectors disabled
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  captureLogFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  false,
                                  false,  // hardware - DISABLED
                                  false,  // os - DISABLED
                                  false,  // network - DISABLED
                                  false,  // packages - DISABLED
                                  false,  // ports - DISABLED
                                  true,
                                  false,  // processes - DISABLED
                                  false,  // hotfixes - DISABLED
                                  false,  // groups - DISABLED
                                  false,  // users - DISABLED
                                  false,  // services - DISABLED
                                  false,  // browser_extensions - DISABLED
                                  false);

    // Verify "Disabled collectors with data detected" log mentions all collectors with data
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "Disabled collectors indices with data detected"));
    // Should contain hardware, os, network (3 indices), packages, ports and processes
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "hardware"));
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "system"));
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "interfaces") ||
                logCapture.contains(LOG_INFO, "protocols") ||
                logCapture.contains(LOG_INFO, "networks"));
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "packages"));
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "ports"));
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "processes"));

    // The populateDisabledCollectorsIndexes() should have detected all disabled collectors with data
    // We can verify this by calling notifyDisableCollectorsDataClean (will fail without sync protocol)
    EXPECT_FALSE(Syscollector::instance().notifyDisableCollectorsDataClean());

    // Verify info log for missing sync protocol
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "Sync protocol not initialized, cannot notify data clean"));

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, networkCollectorDisabledThreeIndices)
{
    // Test case: Network collector disabled - should detect 3 indices (interfaces, protocols, networks)
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Manually populate test DB
    populateTestDb();

    // Setup log capturing for initialization
    LogCapture logCapture;
    auto captureLogFunction = [&logCapture](modules_log_level_t level, const std::string & log)
    {
        logCapture.capture(level, log);
    };

    // Re-initialize with network disabled
    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  captureLogFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600,
                                  false,
                                  true,  // hardware
                                  true,  // os
                                  false,  // network - DISABLED (should trigger 3 indices cleanup)
                                  true,  // packages
                                  true,  // ports
                                  true,
                                  true,  // processes
                                  false,  // hotfixes
                                  false,  // groups
                                  false,  // users
                                  false,  // services
                                  false,  // browser_extensions
                                  false);

    // Verify "Disabled collectors with data detected" log contains network-related indices
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "Disabled collectors indices with data detected"));
    // Network collector produces 3 indices
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "interfaces") ||
                logCapture.contains(LOG_INFO, "protocols") ||
                logCapture.contains(LOG_INFO, "networks"));

    // Should have detected network collector disabled with 3 indices
    // Verify by attempting notification (will fail without sync protocol but tests the detection)
    EXPECT_FALSE(Syscollector::instance().notifyDisableCollectorsDataClean());

    // Verify info log for missing sync protocol
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "Sync protocol not initialized, cannot notify data clean"));

    // Cleanup should work even without sync protocol
    EXPECT_NO_THROW(Syscollector::instance().deleteDisableCollectorsData());

    // Verify log messages for deletion of 3 network tables
    EXPECT_TRUE(logCapture.contains(LOG_INFO, "Deleting data for disabled collectors indices"));
    EXPECT_TRUE(logCapture.contains(LOG_DEBUG, "Cleared table dbsync_network_iface"));
    EXPECT_TRUE(logCapture.contains(LOG_DEBUG, "Cleared table dbsync_network_protocol"));
    EXPECT_TRUE(logCapture.contains(LOG_DEBUG, "Cleared table dbsync_network_address"));

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, invalidUtf8DoesNotAbortScan)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    auto badProcess = R"({"name":"","pid":"1","parent_pid":0,"state":"S"})"_json;
    badProcess["name"] = std::string{"bad\xff"};
    const auto goodProcess = R"({"name":"good","pid":"2","parent_pid":0,"state":"S"})"_json;

    auto badPort =
        R"({"file_inode":1,"source_ip":"127.0.0.1","source_port":631,"process_pid":1,"process_name":"","network_transport":"tcp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"listening","host_network_egress_queue":0})"_json;
    badPort["process_name"] = std::string{"bad\xff"};
    const auto goodPort =
        R"({"file_inode":2,"source_ip":"127.0.0.1","source_port":632,"process_pid":2,"process_name":"good","network_transport":"tcp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"listening","host_network_egress_queue":0})"_json;

    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::array({badPort, goodPort})));
    EXPECT_CALL(*spInfoWrapper, processes(_))
    .Times(::testing::AtLeast(1))
    .WillOnce(::testing::DoAll(::testing::InvokeArgument<0>(badProcess),
                               ::testing::InvokeArgument<0>(goodProcess)));

    std::mutex insertedMutex;
    std::vector<std::string> inserted;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&inserted, &insertedMutex](const std::string & data)
        {
            const auto delta = nlohmann::json::parse(data);
            const auto namePointer = nlohmann::json::json_pointer("/data/process/name");

            if (delta.contains("collector") && delta.contains(namePointer))
            {
                std::lock_guard<std::mutex> lock(insertedMutex);
                inserted.push_back(delta.at("collector").get<std::string>() + ":" +
                                   delta.at(namePointer).get<std::string>());
            }
        }
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          persistFunction,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, false, false, true, false, true, false, false, false, false, false, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds{2});
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    std::sort(inserted.begin(), inserted.end());
    const std::vector<std::string> expected
    {
        "dbsync_ports:bad\xEF\xBF\xBD",
        "dbsync_ports:good",
        "dbsync_processes:bad\xEF\xBF\xBD",
        "dbsync_processes:good",
    };
    EXPECT_EQ(inserted, expected);
}

TEST_F(SyscollectorImpTest, incompleteInterfaceDoesNotAbortNetworkScan)
{
#ifdef WIN32
    GTEST_SKIP() << "Skipping incompleteInterfaceDoesNotAbortNetworkScan test on Windows due to exception handling issues in Wine environment";
#endif
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    auto networks = nlohmann::json::parse(EXPECT_CALL_NETWORKS_JSON);
    networks["iface"].insert(networks["iface"].begin(),
                             R"({"IPv4":[{"network_ip":"192.0.2.10","network_broadcast":"192.0.2.10","network_dhcp":0,"network_metric":"","network_netmask":"255.255.255.255"}]})"_json);
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(networks));

    std::mutex insertedMutex;
    std::vector<std::string> inserted;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&inserted, &insertedMutex](const std::string & data)
        {
            const auto delta = nlohmann::json::parse(data);

            if (!delta.contains("collector"))
            {
                return;
            }

            const auto& item {delta.at("data")};
            std::string detail;

            if (item.contains(nlohmann::json::json_pointer("/network/ip")))
            {
                detail = item.at(nlohmann::json::json_pointer("/network/ip")).at(0).get<std::string>();
            }
            else if (item.contains(nlohmann::json::json_pointer("/network/type")))
            {
                detail = item.at(nlohmann::json::json_pointer("/network/type")).get<std::string>();
            }
            else if (item.contains(nlohmann::json::json_pointer("/interface/type")))
            {
                detail = item.at(nlohmann::json::json_pointer("/interface/type")).get<std::string>();
            }

            std::lock_guard<std::mutex> lock(insertedMutex);
            inserted.push_back(delta.at("collector").get<std::string>() + ":" +
                               item.at(nlohmann::json::json_pointer("/interface/name")).get<std::string>() + ":" + detail);
        }
    };

    std::mutex warningsMutex;
    std::vector<std::string> warnings;
    std::function<void(const modules_log_level_t, const std::string&)> captureLog
    {
        [&warnings, &warningsMutex](const modules_log_level_t level, const std::string & log)
        {
            if (LOG_WARNING == level && log.find("Skipping network interface") != std::string::npos)
            {
                std::lock_guard<std::mutex> lock(warningsMutex);
                warnings.push_back(log);
            }
        }
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &captureLog]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          persistFunction,
                                          captureLog,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, true, false, false, false, false, false, false, false, false, false, true);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds{2});
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    std::sort(inserted.begin(), inserted.end());
    const std::vector<std::string> expected
    {
        "dbsync_network_address:enp4s0:192.168.153.1",
        "dbsync_network_address:enp4s0:fe80::250:56ff:fec0:8",
        "dbsync_network_iface:enp4s0:ethernet",
        "dbsync_network_protocol:enp4s0:ipv4",
        "dbsync_network_protocol:enp4s0:ipv6",
    };
    EXPECT_EQ(inserted, expected);
    ASSERT_EQ(1u, warnings.size());
    EXPECT_NE(std::string::npos, warnings[0].find("192.0.2.10"));
}

TEST_F(SyscollectorImpTest, destroyWaitsForSyncLoopCompletion)
{
    auto spInfoWrapper
    {
        std::make_shared<MockSysInfo>()
    };
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    CallbackMock wrapper;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapper](const std::string & data)
        {
            wrapper.callbackMock(data);
        }
    };

    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapper](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)
        {
            // Empty callback for this test
        }
    };

    // Allow any number of callback invocations
    EXPECT_CALL(wrapper, callbackMock(testing::_)).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));

    std::atomic<bool> syncLoopExited{false};
    std::atomic<bool> destroyReturned{false};

    std::thread t
    {
        [&]()
        {
            // Start syscollector with a long interval
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, // 1 hour interval to ensure we control the timing
                                          true, true, true, false, false, false, false, false, false, false, false, false, false, false);
            syncLoopExited = true;
        }
    };

    // Wait for init to start and complete first scan
    std::this_thread::sleep_for(std::chrono::milliseconds(1000));

    // Call destroy in separate thread to verify it blocks
    std::thread destroyThread{[&]()
    {
        Syscollector::instance().destroy();
        destroyReturned = true;
    }};

    // Give destroy time to be called
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // At this point, destroy should have been called and should be waiting
    // Now wait for syncLoop to actually exit
    destroyThread.join();

    // Verify the correct order: syncLoop must exit before destroy returns
    // If destroy returned, syncLoop must have exited
    EXPECT_TRUE(destroyReturned);
    EXPECT_TRUE(syncLoopExited);

    if (t.joinable())
    {
        t.join();
    }

}

TEST_F(SyscollectorImpTest, stoppingDuringScanSkipsRemainingTasks)
{
    auto spInfoWrapper
    {
        std::make_shared<MockSysInfo>()
    };
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    CallbackMock wrapper;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapper](const std::string & data)
        {
            wrapper.callbackMock(data);
        }
    };
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {}
    };
    EXPECT_CALL(wrapper, callbackMock(testing::_)).Times(testing::AnyNumber());

    std::promise<void> hardwareStarted;
    std::future<void> hardwareStartedFuture { hardwareStarted.get_future() };

    // hardware() backs scanHardware(), the FIRST task scan() runs. Block
    // inside it long enough to flip m_stopping (via quiesce()) from the
    // test thread while the scan is still in flight, then verify no LATER
    // task (os(), networks(), ...) runs afterward. This reproduces the
    // window that commit 3be02ea5a3 opened by removing the per-task
    // m_stopping check inside TRY_CATCH_TASK.
    EXPECT_CALL(*spInfoWrapper, hardware())
    .WillOnce(testing::Invoke([&]()
    {
        hardwareStarted.set_value();
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        return nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON);
    }));

    // If the per-task stop check works, none of these later tasks should run.
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);
    EXPECT_CALL(*spInfoWrapper, networks()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(testing::_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).Times(0);
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, processes(testing::_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).Times(0);
    EXPECT_CALL(*spInfoWrapper, users()).Times(0);
    EXPECT_CALL(*spInfoWrapper, services()).Times(0);
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).Times(0);

    std::thread initThread
    {
        [&]()
        {
            // init() only sets up state; start() is what actually runs the sync
            // loop (see e.g. noHardware above), so it must be started on its own
            // thread since it blocks until shutdown.
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, // 1 hour interval: only the scan-on-start run matters here
                                          true,  // scanOnStart
                                          true, true, true, true, true, true, true, true,
                                          true, true, true, true, false);
            Syscollector::instance().start();
        }
    };

    // Wait until scan() is inside hardware(), i.e. mid-scan.
    hardwareStartedFuture.wait();

    // Request shutdown WHILE the scan is still running.
    Syscollector::instance().quiesce();

    if (initThread.joinable())
    {
        initThread.join();
    }

    // TearDown() calls Syscollector::instance().destroy() for us.
}

// Recovery functions tests via public interface
TEST_F(SyscollectorImpTest, initSyncProtocolWithIntegrityInterval)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Initialize sync protocol with integrity interval
    EXPECT_NO_THROW(
        Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400  // 24 hours integrity interval
                                                 )
    );

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, runRecoveryProcessWithoutSyncProtocol)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    // Running recovery without sync protocol should not crash
    EXPECT_NO_THROW(Syscollector::instance().runRecoveryProcess());

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, runRecoveryProcessWithSyncProtocol)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, true, false, false, false, false, false, false, false, false, false, false, false, false);

    // Initialize sync protocol
    Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                             );

    // Run recovery process - should execute without throwing
    EXPECT_NO_THROW(Syscollector::instance().runRecoveryProcess());

    Syscollector::instance().destroy();
}

// Schema validation tests
TEST_F(SyscollectorImpTest, schemaValidationAcceptsValidDataAfterCorrections)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Return valid hardware data (cpu_speed as integer, which our correction handles)
    const std::string validHardwareJson =
        R"({"serial_number":"Intel Corporation", "cpu_speed":2904,"cpu_cores":2,"cpu_name":"Intel(R) Core(TM) i5-9400","memory_free":1000000,"memory_total":4000000,"memory_used":3000000})";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(validHardwareJson)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    // Expect persist callback for valid hardware data (will pass validation)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-hardware"), testing::_, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, false, false, false, false, false, false, false, false, false, false, false, false);

            // Initialize sync protocol to enable schema validation
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, schemaValidationWithCorrectedDataTypes)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Data that our corrections should handle:
    // - file_inode as number (will be converted to string)
    // - cpu_speed as float (will be converted to integer)
    const std::string hardwareJson = R"({"serial_number":"Intel", "cpu_speed":2688.0,"cpu_cores":2,"cpu_name":"Intel i5","memory_free":1000000,"memory_total":2000000,"memory_used":1000000})";
    const std::string portsJson =
        R"([{"file_inode":6822,"source_ip":"127.0.0.1","source_port":22,"process_pid":822,"process_name":"sshd","network_transport":"tcp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"listening","host_network_egress_queue":0}])";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(hardwareJson)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse(portsJson)));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            // Verify corrected data types in the actual data
            auto jsonData = nlohmann::json::parse(data);

            if (index == "wazuh-states-inventory-hardware")
            {
                // cpu_speed should be integer now
                EXPECT_TRUE(jsonData["host"]["cpu"]["speed"].is_number_integer());
                EXPECT_EQ(jsonData["host"]["cpu"]["speed"].get<int>(), 2688);
            }
            else if (index == "wazuh-states-inventory-ports")
            {
                // file.inode should be string now
                EXPECT_TRUE(jsonData["file"]["inode"].is_string());
                EXPECT_EQ(jsonData["file"]["inode"].get<std::string>(), "6822");
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    // Expect persist callbacks for valid data after corrections
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-hardware"), testing::_, testing::_)).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-ports"), testing::_, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, false, false, false, true, false, false, false, false, false, false, false, false);

            // Initialize sync protocol to enable schema validation
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, packageWithoutSizeKeepsTheStoredSizeInThePersistedDocument)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // First scan measures the package. Later scans fail to measure it and, in the same scan, the
    // vendor changes. The row is therefore modified, and the document sent to the inventory is
    // built only from what that scan carried. Without the stored size being put back, the document
    // would report no size while the database still holds 4558446240, and no later scan would
    // correct it because the measurement then matches what is stored.
    const std::string measured =
        R"({"architecture":"amd64","category":"x11","name":"xserver-xorg","priority":"optional","size":4558446240,"source":"xorg","vendor":"before","version_":"1:7.7+19ubuntu14","type":"deb","path":" "})";
    const std::string unmeasuredAndChanged =
        R"({"architecture":"amd64","category":"x11","name":"xserver-xorg","priority":"optional","source":"xorg","vendor":"after","version_":"1:7.7+19ubuntu14","type":"deb","path":" "})";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    std::atomic<int> scanCount{0};
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce(testing::Invoke([&measured, &scanCount](std::function<void(nlohmann::json&)> callback)
    {
        ++scanCount;
        auto item = nlohmann::json::parse(measured);
        callback(item);
    }))
    .WillRepeatedly(testing::Invoke([&unmeasuredAndChanged, &scanCount](std::function<void(nlohmann::json&)> callback)
    {
        ++scanCount;
        auto item = nlohmann::json::parse(unmeasuredAndChanged);
        callback(item);
    }));
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::mutex sizesMutex;
    std::vector<nlohmann::json> reportedSizes;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist, &sizesMutex, &reportedSizes](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            if (index == "wazuh-states-inventory-packages")
            {
                auto jsonData = nlohmann::json::parse(data);
                std::lock_guard<std::mutex> lock{sizesMutex};
                reportedSizes.push_back(jsonData["package"]["size"]);
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(testing::_)).Times(testing::AnyNumber());
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, testing::_, testing::_)).Times(testing::AnyNumber());

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          1, true, false, false, false, true, false, false, false, false, false, false, false, false, false);

            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    {
        std::lock_guard<std::mutex> lock{sizesMutex};
        // Without a second report the check would pass by never having exercised the case.
        ASSERT_GE(scanCount.load(), 2) << "only " << scanCount.load() << " scan(s) ran";
        ASSERT_GE(reportedSizes.size(), 2u)
                << "the package was reported " << reportedSizes.size()
                << " time(s); the scan that omits the size must still report the modified row";

        for (size_t i = 0; i < reportedSizes.size(); ++i)
        {
            EXPECT_FALSE(reportedSizes[i].is_null())
                    << "report " << i << " carries no size, although the stored one was 4558446240";
            EXPECT_EQ(reportedSizes[i], 4558446240)
                    << "report " << i << " carries " << reportedSizes[i].dump()
                    << " instead of the stored size";
        }
    }

    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, packageWithoutSizeRaisesNoChangeEvent)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // First scan measures the package. Every later scan fails to measure it and leaves the key
    // out, which is what a collector does when the walk cannot establish a size. Nothing about
    // the package changed, so no change event may be raised: the size takes no part in the
    // checksum, and an absent column is not compared.
    const std::string withSize =
        R"({"architecture":"amd64","category":"x11","name":"xserver-xorg","priority":"optional","size":4558446240,"source":"xorg","version_":"1:7.7+19ubuntu14","type":"deb","path":" "})";
    const std::string withoutSize =
        R"({"architecture":"amd64","category":"x11","name":"xserver-xorg","priority":"optional","source":"xorg","version_":"1:7.7+19ubuntu14","type":"deb","path":" "})";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    std::atomic<int> scanCount{0};
    EXPECT_CALL(*spInfoWrapper, packages(_))
    .WillOnce(testing::Invoke([&withSize, &scanCount](std::function<void(nlohmann::json&)> callback)
    {
        ++scanCount;
        auto item = nlohmann::json::parse(withSize);
        callback(item);
    }))
    .WillRepeatedly(testing::Invoke([&withoutSize, &scanCount](std::function<void(nlohmann::json&)> callback)
    {
        ++scanCount;
        auto item = nlohmann::json::parse(withoutSize);
        callback(item);
    }));
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::mutex versionsMutex;
    std::vector<uint64_t> packageVersions;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist, &versionsMutex, &packageVersions](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            if (index == "wazuh-states-inventory-packages")
            {
                std::lock_guard<std::mutex> lock{versionsMutex};
                packageVersions.push_back(version);
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperDelta, callbackMock(testing::_)).Times(testing::AnyNumber());
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, testing::_, testing::_)).Times(testing::AnyNumber());

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          1, true, false, false, false, true, false, false, false, false, false, false, false, false, false);

            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    {
        std::lock_guard<std::mutex> lock{versionsMutex};
        // Without several scans the check would pass by never having exercised the omission.
        ASSERT_GE(scanCount.load(), 2) << "only " << scanCount.load() << " scan(s) ran";
        // The package is reported once, when it is inserted. Every later scan omits the size and
        // changes nothing else, so it must not be reported again.
        EXPECT_EQ(packageVersions.size(), 1u)
                << "the package was reported " << packageVersions.size()
                << " times across " << scanCount.load() << " scans: omitting the size modified it";
    }

    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, packageSizeZeroIsReportedAsNull)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // A package never occupies 0 bytes: collectors store 0 when the size is unknown, and it
    // has to reach the document as null rather than as a misleading 0.
    const std::string packagesJson =
        R"([{"architecture":"amd64","category":"x11","name":"xserver-xorg","priority":"optional","size":0,"source":"xorg","version_":"1:7.7+19ubuntu14","type":"deb","path":" "}])";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).WillRepeatedly(testing::Invoke(
                                                                [&packagesJson](std::function<void(nlohmann::json&)> callback)
    {
        for (auto& item : nlohmann::json::parse(packagesJson))
        {
            callback(item);
        }
    }));
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            if (index == "wazuh-states-inventory-packages")
            {
                auto jsonData = nlohmann::json::parse(data);

                // A stored 0 must reach the document as null, not as a literal 0
                EXPECT_TRUE(jsonData["package"]["size"].is_null());
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-packages"), testing::_, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, false, true, false, false, false, false, false, false, false, false, false);

            // Initialize sync protocol to enable schema validation
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, serviceArrayFieldsDecodeJsonArrayStrings)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // launchd stores plist arrays as JSON array strings. Elements may contain spaces, commas and
    // quotes, and each one must reach the document as its own array entry. A value that is not a
    // JSON string array, such as one stored by an older agent, is kept as a single entry.
    const std::string servicesJson = R"([
        {"service_id":"com.example.encoded","service_name":"encoded","process_executable":"/Applications/My App.app/Contents/MacOS/My App",
         "process_args":"[\"/Applications/My App.app/Contents/MacOS/My App\",\"--x=a,b\",\"say \\\"hi\\\"\",\"\"]",
         "service_starts_on_path_modified":"[\"/Applications/\",\"/Applications/Utilities/\"]",
         "service_starts_on_not_empty_directory":"[\"/var/spool/my queue\"]","file_path":"/Library/LaunchDaemons/com.example.encoded.plist"},
        {"service_id":"com.example.legacy","service_name":"legacy","process_executable":"/usr/bin/tool",
         "process_args":"/usr/bin/tool --flag","service_starts_on_path_modified":"[1,2]",
         "service_starts_on_not_empty_directory":" ","file_path":"/Library/LaunchDaemons/com.example.legacy.plist"}
    ])";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse(servicesJson)));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    std::map<std::string, nlohmann::json> documents;
    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist, &documents](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            if (index == "wazuh-states-inventory-services")
            {
                auto jsonData = nlohmann::json::parse(data);
                documents[jsonData["service"]["id"].get<std::string>()] = jsonData;
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-services"), testing::_, testing::_)).Times(2);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, false, false, false, false, false, false, false, false, true, false, false);

            // Initialize sync protocol to enable schema validation
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    ASSERT_EQ(documents.count("com.example.encoded"), 1u);
    const auto& encoded = documents["com.example.encoded"];
    EXPECT_EQ(encoded["process"]["args"],
              nlohmann::json::parse(R"(["/Applications/My App.app/Contents/MacOS/My App","--x=a,b","say \"hi\"",""])"));
    EXPECT_EQ(encoded["service"]["starts"]["on_path_modified"], nlohmann::json::parse(R"(["/Applications/","/Applications/Utilities/"])"));
    EXPECT_EQ(encoded["service"]["starts"]["on_not_empty_directory"], nlohmann::json::parse(R"(["/var/spool/my queue"])"));

    ASSERT_EQ(documents.count("com.example.legacy"), 1u);
    const auto& legacy = documents["com.example.legacy"];
    EXPECT_EQ(legacy["process"]["args"], nlohmann::json::parse(R"(["/usr/bin/tool --flag"])"));
    EXPECT_EQ(legacy["service"]["starts"]["on_path_modified"], nlohmann::json::parse(R"(["[1,2]"])"));
    EXPECT_TRUE(legacy["service"]["starts"]["on_not_empty_directory"].is_null());

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, processArgsDecodeJsonArrayStringsAndDropNul)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // The providers store the arguments as a JSON array string, so an argument with a comma or a
    // space must reach the document as one element. A plain string (stored by an older agent) is
    // kept whole, and an empty one becomes null. A NUL in any string is stored as a space.
    const std::string processesJson = R"([
        {"pid":"101","name":"python3","state":"S","parent_pid":1,"utime":1,"stime":1,
         "command_line":"/usr/bin/python3 -c a,b c d","args":"[\"-c\",\"a,b\",\"c d\"]","args_count":3,"start":"2026-01-01T00:00:00.000Z"},
        {"pid":"102","name":"tool","state":"S","parent_pid":1,"utime":1,"stime":1,
         "command_line":"/usr/bin/tool -v","args":"-v","args_count":1,"start":"2026-01-01T00:00:00.000Z"},
        {"pid":"103","name":"sshd","state":"S","parent_pid":1,"utime":1,"stime":1,
         "command_line":"/usr/sbin/sshd","args":"","args_count":0,"start":"2026-01-01T00:00:00.000Z"}
    ])";

    auto processes = nlohmann::json::parse(processesJson);
    processes.push_back(nlohmann::json
    {
        {"pid", "104"}, {"name", "wmiprvse.exe"}, {"state", "S"}, {"parent_pid", 1}, {"utime", 1}, {"stime", 1},
        {"command_line", std::string {"wmiprvse.exe\0-Embedding", 23}}, {"args", R"(["-Embedding"])"}, {"args_count", 1},
        {"start", "2026-01-01T00:00:00.000Z"}
    });

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).WillRepeatedly(testing::Invoke(
                                                                 [&processes](std::function<void(nlohmann::json&)> callback)
    {
        for (auto item : processes)
        {
            callback(item);
        }
    }));
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    std::map<std::string, nlohmann::json> documents;
    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist, &documents](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            if (index == "wazuh-states-inventory-processes")
            {
                auto jsonData = nlohmann::json::parse(data);
                documents[std::to_string(jsonData["process"]["pid"].get<int64_t>())] = jsonData;
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    // One document per process: the second scan of the same rows (including the one whose
    // command line held a NUL) must not report them as modified.
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-processes"), testing::_, testing::_)).Times(4);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          1, true, false, false, false, false, false, false, true, false, false, false, false, false, false);

            // Initialize sync protocol to enable schema validation
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    ASSERT_EQ(documents.count("101"), 1u);
    EXPECT_EQ(documents["101"]["process"]["args"], nlohmann::json::parse(R"(["-c","a,b","c d"])"));
    EXPECT_EQ(documents["101"]["process"]["args_count"], 3);

    ASSERT_EQ(documents.count("102"), 1u);
    EXPECT_EQ(documents["102"]["process"]["args"], nlohmann::json::parse(R"(["-v"])"));

    ASSERT_EQ(documents.count("103"), 1u);
    EXPECT_TRUE(documents["103"]["process"]["args"].is_null());

    ASSERT_EQ(documents.count("104"), 1u);
    EXPECT_EQ(documents["104"]["process"]["command_line"], "wmiprvse.exe -Embedding");

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, hardwareCpuSpeedZeroIsReportedAsNull)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // cpu_speed as 0.0 represents an unavailable value (e.g. macOS ARM) and must be
    // reported as null instead of a misleading 0.
    const std::string hardwareJson = R"({"serial_number":"Apple Inc.", "cpu_speed":0.0,"cpu_cores":8,"cpu_name":"Apple M1","memory_free":1000000,"memory_total":2000000,"memory_used":1000000})";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(hardwareJson)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            if (index == "wazuh-states-inventory-hardware")
            {
                auto jsonData = nlohmann::json::parse(data);

                // cpu_speed 0.0 must be reported as null, not as a literal 0
                EXPECT_TRUE(jsonData["host"]["cpu"]["speed"].is_null());
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-hardware"), testing::_, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, false, false, false, false, false, false, false, false, false, false, false, false);

            // Initialize sync protocol to enable schema validation
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

// host.memory.usage is not collected: it is derived from memory_used over memory_total. The schema
// stores it as a fraction between 0 and 1, not as a 0-100 percentage.
TEST_F(SyscollectorImpTest, hardwareMemoryUsageIsComputedAsFraction)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    const std::string hardwareJson =
        R"({"serial_number":"Intel","cpu_speed":2688.0,"cpu_cores":2,"cpu_name":"Intel i5","memory_free":1000000,"memory_total":4000000,"memory_used":3000000})";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(hardwareJson)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            if (index == "wazuh-states-inventory-hardware")
            {
                auto jsonData = nlohmann::json::parse(data);

                EXPECT_TRUE(jsonData["host"]["memory"]["usage"].is_number());
                EXPECT_DOUBLE_EQ(jsonData["host"]["memory"]["usage"].get<double>(), 0.75);
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-hardware"), testing::_, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, false, false, false, false, false, false, false, false, false, false, false, false);

            // Initialize sync protocol to enable schema validation
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

// A zero memory_total (reported by collectors that cannot read the value) must not divide.
TEST_F(SyscollectorImpTest, hardwareMemoryUsageIsNullWhenTotalIsZero)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    const std::string hardwareJson =
        R"({"serial_number":"Intel","cpu_speed":2688.0,"cpu_cores":2,"cpu_name":"Intel i5","memory_free":0,"memory_total":0,"memory_used":0})";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(hardwareJson)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            if (index == "wazuh-states-inventory-hardware")
            {
                auto jsonData = nlohmann::json::parse(data);

                EXPECT_TRUE(jsonData["host"]["memory"]["usage"].is_null());
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-hardware"), testing::_, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, false, false, false, false, false, false, false, false, false, false, false, false);

            // Initialize sync protocol to enable schema validation
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

// End-to-end check that the volatile counters stay current without being reported as changes.
// Hardware memory, process CPU times and network byte/packet counters change on every scan below
// (as real monotonic counters do), while every other field stays constant: each collector must
// keep refreshing its state document on every cycle, and must report none of those cycles as a
// change on the stateless path.
TEST_F(SyscollectorImpTest, volatileCountersRefreshStateWithoutStatelessNoise)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    constexpr int64_t FIRST_MEMORY_FREE {1000000};

    int hwCallCount{0};
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(testing::Invoke(
                                                               [&hwCallCount]()
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON);
        data["memory_free"] = FIRST_MEMORY_FREE + (hwCallCount * 4096);
        data["memory_used"] = 3000000 + hwCallCount;
        // dbsync_hwinfo.cpu_speed is a DOUBLE column; the shared fixture's plain "2904"
        // literal parses as a JSON integer, which permanently mismatches the DB-stored
        // value on every diff comparison. Force it to the float type the column expects.
        data["cpu_speed"] = data["cpu_speed"].get<double>();
        ++hwCallCount;
        return data;
    }));

    int procCallCount{0};
    EXPECT_CALL(*spInfoWrapper, processes(_)).WillRepeatedly(testing::Invoke(
                                                                 [&procCallCount](std::function<void(nlohmann::json&)> callback)
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_PROCESSES_JSON);
        data["utime"] = procCallCount;
        data["stime"] = procCallCount + 1;
        // dbsync_processes.start is a TEXT column (real providers always report an ISO8601
        // string); the shared fixture's plain "9302261" literal parses as a JSON integer,
        // which permanently mismatches the DB-stored value on every diff comparison.
        data["start"] = std::to_string(data["start"].get<int64_t>());
        ++procCallCount;
        callback(data);
    }));

    int netCallCount{0};
    const auto networksJsonTemplate
    {
        R"({"iface":[{"host_mac":"d4:5d:64:51:07:5d", "interface_mtu":1500, "interface_name":"eth0", )"
        R"("interface_alias":" ", "interface_type":"ethernet", "interface_state":"up",)"
        R"("host_network_ingress_bytes":0,"host_network_ingress_drops":0,"host_network_ingress_errors":0,)"
        R"("host_network_ingress_packages":0,"host_network_egress_bytes":0,"host_network_egress_drops":0,)"
        R"("host_network_egress_errors":0,"host_network_egress_packages":0}]})"
    };
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(testing::Invoke(
                                                               [&netCallCount, networksJsonTemplate]()
    {
        auto data = nlohmann::json::parse(networksJsonTemplate);
        data["iface"][0]["host_network_ingress_bytes"]    = 100000 + (netCallCount * 1024);
        data["iface"][0]["host_network_egress_bytes"]     = 200000 + (netCallCount * 2048);
        data["iface"][0]["host_network_ingress_packages"] = 1000 + netCallCount;
        data["iface"][0]["host_network_egress_packages"]  = 2000 + netCallCount;
        ++netCallCount;
        return data;
    }));

    EXPECT_CALL(*spInfoWrapper, os()).Times(0);
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).Times(0);
    EXPECT_CALL(*spInfoWrapper, users()).Times(0);
    EXPECT_CALL(*spInfoWrapper, services()).Times(0);
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).Times(0);

    std::mutex countsMutex;
    std::map<std::string, int> statefulCount;
    std::map<std::string, int> statelessCount;
    std::map<std::string, nlohmann::json> lastStateful;

    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&countsMutex, &statefulCount, &lastStateful](const std::string&, Operation_t, const std::string & index,
                                                      const std::string & data, uint64_t)
        {
            std::lock_guard<std::mutex> lock{countsMutex};
            ++statefulCount[index];
            lastStateful[index] = nlohmann::json::parse(data);
        }
    };

    std::function<void(const std::string&)> callbackDataDelta
    {
        [&countsMutex, &statelessCount](const std::string & payload)
        {
            const auto parsed = nlohmann::json::parse(payload);
            std::lock_guard<std::mutex> lock{countsMutex};
            ++statelessCount[parsed.at("collector").get<std::string>()];
        }
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          1, true, true, false, true, false, false, false, true, false, false, false, false, false, true);

            Syscollector::instance().start();
        }
    };

    // interval=1s: initial scan at t=0, further counter-only scans roughly once per second.
    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Sanity check: more than one scan actually ran, otherwise the rest proves nothing.
    ASSERT_GT(hwCallCount, 1);
    ASSERT_GT(procCallCount, 1);
    ASSERT_GT(netCallCount, 1);

    // Every scan refreshes the state document, so the inventory keeps up with the host.
    EXPECT_GT(statefulCount["wazuh-states-inventory-hardware"], 1);
    EXPECT_GT(statefulCount["wazuh-states-inventory-processes"], 1);
    EXPECT_GT(statefulCount["wazuh-states-inventory-interfaces"], 1);

    // notifyOnFirstScan is enabled, so the initial insert is reported. Every scan after it only
    // moves the volatile counters, and none of those is reported.
    EXPECT_EQ(statelessCount["dbsync_hwinfo"], 1);
    EXPECT_EQ(statelessCount["dbsync_processes"], 1);
    EXPECT_EQ(statelessCount["dbsync_network_iface"], 1);

    // The last state document carries a later value than the first scan's, which is the whole
    // point: before this behavior the document stayed pinned to the first-scan snapshot.
    ASSERT_TRUE(lastStateful.count("wazuh-states-inventory-hardware"));
    EXPECT_GT(lastStateful["wazuh-states-inventory-hardware"]["host"]["memory"]["free"].get<int64_t>(),
              FIRST_MEMORY_FREE);
}

// Rows stored by an agent that joined members with ':' must be reported again, split into one
// element per member, on the first scan after the agent restarts on the upgraded version.
TEST_F(SyscollectorImpTest, colonJoinedMembersAreResentSplitAfterUpgrade)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Only read from the scan thread, and only switched while no instance is running.
    bool upgraded{false};

    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(testing::Invoke(
                                                             [&upgraded]()
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON);
        data[0]["group_users"] = upgraded ? "daemon,pollinate,vboxadd" : "daemon:pollinate:vboxadd";
        // The shared fixture's nulls never match the stored row, so every scan would report a
        // change. Providers send UNKNOWN_VALUE (" ") for missing values.
        data[0]["group_description"] = " ";
        data[0]["group_uuid"] = " ";
        return data;
    }));

    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(testing::Invoke(
                                                            [&upgraded]()
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_USERS_JSON);
        data[0]["user_groups"] = upgraded ? "root,adm,sudo" : "root:adm:sudo";
        // Same for the shared fixture's nulls and for values whose type differs from their column:
        // use what the providers send, so only user_groups differs between scans.
        data[0]["user_type"] = " ";
        data[0]["user_uuid"] = " ";
        data[0]["user_created"] = " ";
        data[0]["user_auth_failed_timestamp"] = " ";
        data[0]["user_password_expiration_date"] = " ";
        data[0]["process_pid"] = 129870;
        return data;
    }));

    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);
    EXPECT_CALL(*spInfoWrapper, networks()).Times(0);
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).Times(0);
    EXPECT_CALL(*spInfoWrapper, services()).Times(0);
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).Times(0);

    std::mutex eventsMutex;
    std::condition_variable eventsCv;
    std::map<std::string, std::vector<nlohmann::json>> stateful;
    std::map<std::string, std::vector<nlohmann::json>> stateless;

    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&eventsMutex, &eventsCv, &stateful](const std::string&, Operation_t, const std::string & index, const std::string & data, uint64_t)
        {
            {
                std::lock_guard<std::mutex> lock{eventsMutex};
                stateful[index].push_back(nlohmann::json::parse(data));
            }
            eventsCv.notify_all();
        }
    };

    std::function<void(const std::string&)> callbackDataDelta
    {
        [&eventsMutex, &stateless](const std::string & payload)
        {
            const auto parsed = nlohmann::json::parse(payload);
            std::lock_guard<std::mutex> lock{eventsMutex};
            stateless[parsed.at("collector").get<std::string>()].push_back(parsed);
        }
    };

    // One agent run on the on-disk database: a single scan (the interval is never reached), then
    // stop once both documents of that scan are persisted.
    const auto runAgent
    {
        [&](size_t expectedDocs)
        {
            std::thread t
            {
                [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
                {
                    Syscollector::instance().init(spInfoWrapper,
                                                  callbackDataDelta,
                                                  callbackDataPersist,
                                                  logFunction,
                                                  SYSCOLLECTOR_TEST_DB_PATH,
                                                  "",
                                                  "",
                                                  3600, true, false, false, false, false, false, false, false, false, true, true, false, false, false);

                    Syscollector::instance().start();
                }
            };

            {
                std::unique_lock<std::mutex> lock{eventsMutex};
                eventsCv.wait_for(lock, std::chrono::seconds(30), [&stateful, expectedDocs]()
                {
                    return stateful["wazuh-states-inventory-groups"].size() >= expectedDocs &&
                           stateful["wazuh-states-inventory-users"].size() >= expectedDocs;
                });
            }

            Syscollector::instance().destroy();

            if (t.joinable())
            {
                t.join();
            }
        }
    };

    runAgent(1);
    upgraded = true;
    runAgent(2);

    // One document from the run before the upgrade and one replacing it after the restart.
    const auto& groupDocs = stateful["wazuh-states-inventory-groups"];
    const auto& userDocs = stateful["wazuh-states-inventory-users"];
    ASSERT_EQ(groupDocs.size(), 2u);
    ASSERT_EQ(userDocs.size(), 2u);

    EXPECT_EQ(groupDocs[0]["group"]["users"], R"(["daemon:pollinate:vboxadd"])"_json);
    EXPECT_EQ(groupDocs[1]["group"]["users"], R"(["daemon","pollinate","vboxadd"])"_json);
    EXPECT_NE(groupDocs[0]["checksum"]["hash"]["sha1"], groupDocs[1]["checksum"]["hash"]["sha1"]);

    EXPECT_EQ(userDocs[0]["user"]["groups"], R"(["root:adm:sudo"])"_json);
    EXPECT_EQ(userDocs[1]["user"]["groups"], R"(["root","adm","sudo"])"_json);
    EXPECT_NE(userDocs[0]["checksum"]["hash"]["sha1"], userDocs[1]["checksum"]["hash"]["sha1"]);

    // notifyOnFirstScan is disabled, so the first run reports nothing, and the run after the restart
    // reports the change itself.
    const auto& groupEvents = stateless["dbsync_groups"];
    const auto& userEvents = stateless["dbsync_users"];
    ASSERT_EQ(groupEvents.size(), 1u);
    ASSERT_EQ(userEvents.size(), 1u);

    EXPECT_EQ(groupEvents[0]["data"]["event"]["type"], "modified");
    EXPECT_EQ(groupEvents[0]["data"]["event"]["changed_fields"], R"(["group.users"])"_json);
    EXPECT_EQ(groupEvents[0]["data"]["group"]["previous"]["users"], R"(["daemon:pollinate:vboxadd"])"_json);

    EXPECT_EQ(userEvents[0]["data"]["event"]["type"], "modified");
    EXPECT_EQ(userEvents[0]["data"]["event"]["changed_fields"], R"(["user.groups"])"_json);
    EXPECT_EQ(userEvents[0]["data"]["user"]["previous"]["groups"], R"(["root:adm:sudo"])"_json);
}

// Windows reports interface_mtu as 4294967295 (UINT32_MAX) when the MTU is not available;
// this correction must discard that placeholder and report interface.mtu as null.
TEST_F(SyscollectorImpTest, schemaValidationDiscardsInvalidMtuValueOnWindows)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // No "IPv4"/"IPv6" sub-arrays are included on purpose, so that only the
    // "dbsync_network_iface" table (and its "wazuh-states-inventory-interfaces" index)
    // is generated, keeping this test focused on the MTU normalization.
    const std::string networksJson =
        R"({"iface":[{"host_mac":"d4:5d:64:51:07:5d", "interface_mtu":4294967295, "interface_name":"enp4s0", "interface_alias":" ", "interface_type":"ethernet", "interface_state":"up","host_network_ingress_bytes":0,"host_network_ingress_drops":0,"host_network_ingress_errors":0,"host_network_ingress_packages":0,"host_network_egress_bytes":0,"host_network_egress_drops":0,"host_network_egress_errors":0,"host_network_egress_packages":0}]})";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(networksJson)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto jsonData = nlohmann::json::parse(data);

            if (index == "wazuh-states-inventory-interfaces")
            {
                // interface.mtu should be null instead of the raw 4294967295 placeholder
                EXPECT_TRUE(jsonData["interface"]["mtu"].is_null());
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-interfaces"), testing::_, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, true, false, false, false, false, false, false, false, false, false, false);

            // Initialize sync protocol to enable schema validation
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

// UNIX (Linux/BSD) reports interface_mtu as 0 when the MTU is not available;
// this correction must discard that placeholder and report interface.mtu as null.
TEST_F(SyscollectorImpTest, schemaValidationDiscardsInvalidMtuValueOnUnix)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // No "IPv4"/"IPv6" sub-arrays are included on purpose, so that only the
    // "dbsync_network_iface" table (and its "wazuh-states-inventory-interfaces" index)
    // is generated, keeping this test focused on the MTU normalization.
    const std::string networksJson =
        R"({"iface":[{"host_mac":"d4:5d:64:51:07:5d", "interface_mtu":0, "interface_name":"enp4s0", "interface_alias":" ", "interface_type":"ethernet", "interface_state":"up","host_network_ingress_bytes":0,"host_network_ingress_drops":0,"host_network_ingress_errors":0,"host_network_ingress_packages":0,"host_network_egress_bytes":0,"host_network_egress_drops":0,"host_network_egress_errors":0,"host_network_egress_packages":0}]})";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse(networksJson)));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            auto jsonData = nlohmann::json::parse(data);

            if (index == "wazuh-states-inventory-interfaces")
            {
                // interface.mtu should be null instead of the raw 0 placeholder
                EXPECT_TRUE(jsonData["interface"]["mtu"].is_null());
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-interfaces"), testing::_, testing::_)).Times(1);

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          logFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, false, false, true, false, false, false, false, false, false, false, false, false, false);

            // Initialize sync protocol to enable schema validation
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

// Schema validation test using mock to force rejection
TEST_F(SyscollectorImpTest, schemaValidationRejectsInvalidDataWithMock)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Return any hardware data (content doesn't matter, mock will force failure)
    const std::string hardwareJson =
        R"({"serial_number":"Intel Corporation", "cpu_speed":2688,"cpu_cores":2,"cpu_name":"Intel(R) Core(TM) i5-9400","memory_free":1000000,"memory_total":4000000,"memory_used":3000000})";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(hardwareJson)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    // Expect NO persist callback for invalid hardware data (will be rejected by mock validator)
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-hardware"), testing::_, testing::_)).Times(0);

    // Capture log messages to verify validation errors.
    // Keep data on heap because Syscollector may still invoke the logger during fixture TearDown.
    auto loggedMessages = std::make_shared<std::vector<std::string>>();
    auto customLogFunction = [loggedMessages](modules_log_level_t, const std::string & message)
    {
        loggedMessages->push_back(message);
    };

    // Create mock validator that will reject all validations
    auto mockValidator = std::make_shared<MockSchemaValidatorEngine>();

    SchemaValidator::ValidationResult failureResult;
    failureResult.isValid = false;
    failureResult.errors = {"Field 'host.memory.free' has invalid type: expected 'long', got 'string'"};

    EXPECT_CALL(*mockValidator, validate(testing::An<const std::string&>()))
    .WillRepeatedly(testing::Return(failureResult));

    EXPECT_CALL(*mockValidator, getSchemaName())
    .WillRepeatedly(testing::Return("wazuh-states-inventory-hardware"));

    // Inject mock validator into factory
    std::map<std::string, std::shared_ptr<SchemaValidator::ISchemaValidatorEngine>> mockValidators;
    mockValidators["wazuh-states-inventory-hardware"] = mockValidator;

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &customLogFunction, &mockValidators]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          customLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, false, false, false, false, false, false, false, false, false, false, false, false);

            // Reset and initialize factory with mock BEFORE initSyncProtocol
            SchemaValidator::SchemaValidatorFactory::getInstance().reset();
            SchemaValidator::SchemaValidatorFactory::getInstance().initialize(mockValidators);

            // Initialize sync protocol
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();

    // Verify that validation errors were logged
    ASSERT_FALSE(loggedMessages->empty());

    bool foundValidationError = false;
    bool foundDiscardMessage = false;
    bool foundDeferredDeletion = false;

    for (const auto& msg : *loggedMessages)
    {
        if (msg.find("Schema validation failed") != std::string::npos)
        {
            foundValidationError = true;
        }

        if (msg.find("Discarding invalid Syscollector message") != std::string::npos)
        {
            foundDiscardMessage = true;
        }

        if (msg.find("Marking entry from table") != std::string::npos &&
                msg.find("for deferred deletion") != std::string::npos)
        {
            foundDeferredDeletion = true;
        }
    }

    EXPECT_TRUE(foundValidationError) << "Expected validation error not found";
    EXPECT_TRUE(foundDiscardMessage) << "Expected discard message not found";
    EXPECT_TRUE(foundDeferredDeletion) << "Expected deferred deletion log not found";
}

// Test for missing validator: factory is initialized but no validator for the index.
// The message must be discarded (restrictive behaviour) and a warning logged.
TEST_F(SyscollectorImpTest, schemaValidationDiscardsWhenValidatorNotFound)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    const std::string hardwareJson =
        R"({"serial_number":"Intel Corporation", "cpu_speed":2688,"cpu_cores":2,"cpu_name":"Intel(R) Core(TM) i5-9400","memory_free":1000000,"memory_total":4000000,"memory_used":3000000})";

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(hardwareJson)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json{}));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string & data)
        {
            wrapperDelta.callbackMock(data);
        }
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string & id, Operation_t operation, const std::string & index, const std::string & data, uint64_t version)
        {
            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    // No persist callback expected: with no validator for the index the message is discarded
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-hardware"), testing::_, testing::_)).Times(0);

    // Capture log messages to verify warning is logged
    // Use shared_ptr to prevent dangling references after test completes
    auto loggedMessages = std::make_shared<std::vector<std::string>>();
    auto customLogFunction = [loggedMessages](modules_log_level_t, const std::string & message)
    {
        loggedMessages->push_back(message);
    };

    // Create mock validator for a DIFFERENT index (not for hardware)
    auto mockValidator = std::make_shared<MockSchemaValidatorEngine>();

    EXPECT_CALL(*mockValidator, getSchemaName())
    .WillRepeatedly(testing::Return("some-other-index"));

    // Inject mock validator for a different index (factory is initialized, but no validator for hardware)
    std::map<std::string, std::shared_ptr<SchemaValidator::ISchemaValidatorEngine>> mockValidators;
    mockValidators["some-other-index"] = mockValidator;

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &customLogFunction, &mockValidators]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          customLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          3600, true, true, false, false, false, false, false, false, false, false, false, false, false, false);

            // Reset and initialize factory with mock for DIFFERENT index
            SchemaValidator::SchemaValidatorFactory::getInstance().reset();
            SchemaValidator::SchemaValidatorFactory::getInstance().initialize(mockValidators);

            // Initialize sync protocol
            Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400
                                                     );

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Reset factory after test
    SchemaValidator::SchemaValidatorFactory::getInstance().reset();

    // Verify that warning was logged for missing validator
    EXPECT_FALSE(loggedMessages->empty());

    bool foundMissingValidatorWarning = false;

    for (const auto& msg : *loggedMessages)
    {
        if (msg.find("No schema validator found for index: wazuh-states-inventory-hardware") != std::string::npos)
        {
            foundMissingValidatorWarning = true;
            break;
        }
    }

    EXPECT_TRUE(foundMissingValidatorWarning) << "Expected warning for missing validator not found";
}

// Test setDocumentLimits with invalid input (not a JSON object)
// This tests the input validation path: if (!limits.is_object()) return false;
TEST_F(SyscollectorImpTest, DocumentLimits_InvalidInput_NotAnObject)
{
    // Capture log messages
    // Use shared_ptr to prevent dangling references after test completes
    auto logCapture = std::make_shared<LogCapture>();

    // Create log function that captures messages
    std::function<void(const modules_log_level_t, const std::string&)> captureLogFunction =
        [logCapture](const modules_log_level_t level, const std::string & message)
    {
        logCapture->capture(level, message);
    };

    // Set up mock agentd query to return an array instead of an object
    auto mockQuery = [](const char*, char* output, size_t size) -> bool
    {
        // Return invalid JSON - an array instead of an object
        std::string response = R"([1, 2, 3])";
        std::strncpy(output, response.c_str(), size - 1);
        output[size - 1] = '\0';
        return true;
    };

    Syscollector::instance().setAgentdQueryFunction(mockQuery);

    // Set up minimal mock sysinfo (no scan data needed for this test)
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, packages(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, processes(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse("[]")));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string&) {}
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {}
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &captureLogFunction]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          captureLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          5, false, true, false, false, false, false, false, false, false, false, false, false, false, false);

            Syscollector::instance().start();
        }
    };

    // Wait for syncLoop to attempt fetching and applying limits
    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Verify that an error was logged about failing to apply document limits
    // When setDocumentLimits receives a non-object (an array in this case),
    // it should return false, causing the error message to be logged
    EXPECT_TRUE(logCapture->contains(LOG_ERROR, "Failed to apply document limits"))
            << "Expected error log about failing to apply document limits";
}

// Test setDocumentLimits with valid input - limit value of 0 (unlimited)
// This tests the path where limits are valid and set to 0 (no limit)
TEST_F(SyscollectorImpTest, DocumentLimits_ValidInput_UnlimitedPackages)
{
    // Capture log messages
    // Use shared_ptr to prevent dangling references after test completes
    auto logCapture = std::make_shared<LogCapture>();

    // Create log function that captures messages
    std::function<void(const modules_log_level_t, const std::string&)> captureLogFunction =
        [logCapture](const modules_log_level_t level, const std::string & message)
    {
        logCapture->capture(level, message);
    };

    // Set up mock agentd query to return valid limits with packages=0 (unlimited)
    auto mockQuery = [](const char*, char* output, size_t size) -> bool
    {
        // Return valid JSON object with packages limit set to 0 (unlimited)
        std::string response = R"({"packages": 0})";
        std::strncpy(output, response.c_str(), size - 1);
        output[size - 1] = '\0';
        return true;
    };

    Syscollector::instance().setAgentdQueryFunction(mockQuery);

    // Set up minimal mock sysinfo
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, packages(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, processes(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse("[]")));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string&) {}
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {}
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &captureLogFunction]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          captureLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          5, false, true, false, false, false, false, false, false, false, false, false, false, false, false);

            Syscollector::instance().start();
        }
    };

    // Wait for syncLoop to fetch and apply limits
    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Verify that document limits were successfully configured
    // When limit is 0 (unlimited), should log info about unlimited
    EXPECT_TRUE(logCapture->contains(LOG_DEBUG, "Document limits successfully configured from agentd"))
            << "Expected success message about document limits";

    EXPECT_TRUE(logCapture->contains(LOG_DEBUG, "Document limit set to unlimited for index 'wazuh-states-inventory-packages'"))
            << "Expected info log about unlimited packages";
}

// Test setDocumentLimits with invalid limit value (not a number)
// This tests the validation path for limit values: if (!limit.is_number_unsigned())
TEST_F(SyscollectorImpTest, DocumentLimits_InvalidLimitValue_NotANumber)
{
    // Capture log messages
    // Use shared_ptr to prevent dangling references after test completes
    auto logCapture = std::make_shared<LogCapture>();

    // Create log function that captures messages
    std::function<void(const modules_log_level_t, const std::string&)> captureLogFunction =
        [logCapture](const modules_log_level_t level, const std::string & message)
    {
        logCapture->capture(level, message);
    };

    // Set up mock agentd query to return invalid limit value (string instead of number)
    auto mockQuery = [](const char*, char* output, size_t size) -> bool
    {
        // Return JSON object with invalid limit value (string instead of unsigned number)
        std::string response = R"({"packages": "invalid"})";
        std::strncpy(output, response.c_str(), size - 1);
        output[size - 1] = '\0';
        return true;
    };

    Syscollector::instance().setAgentdQueryFunction(mockQuery);

    // Set up minimal mock sysinfo
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, packages(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, processes(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse("[]")));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string&) {}
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {}
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &captureLogFunction]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          captureLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          5, false, true, false, false, false, false, false, false, false, false, false, false, false, false);

            Syscollector::instance().start();
        }
    };

    // Wait for syncLoop to fetch and attempt to apply limits
    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Verify that appropriate error messages were logged
    // Should have error about invalid limit value
    EXPECT_TRUE(logCapture->contains(LOG_ERROR, "Invalid limit value for index: packages"))
            << "Expected error log about invalid limit value";

    // Should have error about failing to apply document limits
    EXPECT_TRUE(logCapture->contains(LOG_ERROR, "Failed to apply document limits"))
            << "Expected error log about failing to apply document limits";
}

// Test setDocumentLimits with unknown index name
// This tests the validation path for index names: AGENTD_TO_INDEX_MAP.find()
TEST_F(SyscollectorImpTest, DocumentLimits_UnknownIndexName)
{
    // Capture log messages
    // Use shared_ptr to prevent dangling references after test completes
    auto logCapture = std::make_shared<LogCapture>();

    // Create log function that captures messages
    std::function<void(const modules_log_level_t, const std::string&)> captureLogFunction =
        [logCapture](const modules_log_level_t level, const std::string & message)
    {
        logCapture->capture(level, message);
    };

    // Set up mock agentd query to return unknown index name
    auto mockQuery = [](const char*, char* output, size_t size) -> bool
    {
        // Return JSON object with unknown index name
        std::string response = R"({"unknown_index": 100})";
        std::strncpy(output, response.c_str(), size - 1);
        output[size - 1] = '\0';
        return true;
    };

    Syscollector::instance().setAgentdQueryFunction(mockQuery);

    // Set up minimal mock sysinfo
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, packages(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, processes(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse("[]")));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string&) {}
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {}
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &captureLogFunction]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          captureLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          5, false, true, false, false, false, false, false, false, false, false, false, false, false, false);

            Syscollector::instance().start();
        }
    };

    // Wait for syncLoop to fetch and attempt to apply limits
    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Verify that appropriate error messages were logged
    // Should have error about unknown index
    EXPECT_TRUE(logCapture->contains(LOG_ERROR, "Unknown index from agentd: unknown_index"))
            << "Expected error log about unknown index";

    // Should have error about failing to apply document limits
    EXPECT_TRUE(logCapture->contains(LOG_ERROR, "Failed to apply document limits"))
            << "Expected error log about failing to apply document limits";
}

// Test setDocumentLimits with valid numeric limit (newLimit >= currentCount case)
// This tests the path where limit is set and no data exceeds it
// Lines covered: validation, counting, accept limit
TEST_F(SyscollectorImpTest, DocumentLimits_ValidInput_NumericLimit)
{
    // Capture log messages
    // Use shared_ptr to prevent dangling references after test completes
    auto logCapture = std::make_shared<LogCapture>();

    // Create log function that captures messages
    std::function<void(const modules_log_level_t, const std::string&)> captureLogFunction =
        [logCapture](const modules_log_level_t level, const std::string & message)
    {
        logCapture->capture(level, message);
    };

    // Set up mock agentd query to return valid numeric limit
    auto mockQuery = [](const char*, char* output, size_t size) -> bool
    {
        // Return valid JSON object with packages limit set to 100
        std::string response = R"({"packages": 100})";
        std::strncpy(output, response.c_str(), size - 1);
        output[size - 1] = '\0';
        return true;
    };

    Syscollector::instance().setAgentdQueryFunction(mockQuery);

    // Set up minimal mock sysinfo
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, packages(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, processes(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse("[]")));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string&) {}
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {}
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &captureLogFunction]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          captureLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          5, false, true, false, false, false, false, false, false, false, false, false, false, false, false);

            Syscollector::instance().start();
        }
    };

    // Wait for syncLoop to fetch and apply limits
    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Verify that document limits were successfully configured
    EXPECT_TRUE(logCapture->contains(LOG_DEBUG, "Document limits successfully configured from agentd"))
            << "Expected success message about document limits";

    // When currentCount (0) < newLimit (100), it attempts to promote unsynced items
    // Since there are no unsynced items, it logs a DEBUG message
    EXPECT_TRUE(logCapture->contains(LOG_DEBUG_VERBOSE, "Document limit increased from 0 to 100: No unsynced items available to promote"))
            << "Expected debug log about no unsynced items to promote";
}

// Summary test to verify the DocumentLimits feature works end-to-end
// This test verifies that:
// 1. Document limits are fetched from agentd
// 2. Limits are applied successfully
// 3. The system respects the limits during operation
// Lines covered: Validates the overall document limits functionality
TEST_F(SyscollectorImpTest, DocumentLimits_EndToEnd_Summary)
{
    // Capture log messages
    auto logCapture = std::make_shared<LogCapture>();

    // Create log function that captures messages
    std::function<void(const modules_log_level_t, const std::string&)> captureLogFunction =
        [logCapture](const modules_log_level_t level, const std::string & message)
    {
        logCapture->capture(level, message);
    };

    // Set up mock agentd query to return multiple valid limits
    auto mockQuery = [](const char*, char* output, size_t size) -> bool
    {
        // Return JSON object with multiple index limits
        std::string response = R"({"packages": 50, "processes": 0, "hotfixes": 10})";
        std::strncpy(output, response.c_str(), size - 1);
        output[size - 1] = '\0';
        return true;
    };

    Syscollector::instance().setAgentdQueryFunction(mockQuery);

    // Set up minimal mock sysinfo
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_HARDWARE_JSON)));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json::parse(EXPECT_CALL_OS_JSON)));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, packages(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, processes(_)).WillRepeatedly(Return());
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json::parse("[]")));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(nlohmann::json::parse("[]")));

    CallbackMock wrapperDelta;
    std::function<void(const std::string&)> callbackDataDelta
    {
        [&wrapperDelta](const std::string&) {}
    };

    CallbackMockPersist wrapperPersist;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&wrapperPersist](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {}
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &captureLogFunction]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          captureLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          5, false, true, false, false, false, false, false, false, false, false, false, false, false, false);

            Syscollector::instance().start();
        }
    };

    // Wait for syncLoop to fetch and apply limits
    std::this_thread::sleep_for(std::chrono::seconds(5));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // Verify that document limits were successfully configured
    EXPECT_TRUE(logCapture->contains(LOG_DEBUG, "Document limits successfully configured from agentd"))
            << "Expected success message about document limits";

    // Verify that limits were set for each index
    EXPECT_TRUE(logCapture->contains(LOG_DEBUG_VERBOSE, "Document limit increased from 0 to 50"))
            << "Expected packages limit to be set to 50";

    EXPECT_TRUE(logCapture->contains(LOG_DEBUG, "Document limit set to unlimited for index 'wazuh-states-inventory-processes'"))
            << "Expected processes to be unlimited (0)";

    EXPECT_TRUE(logCapture->contains(LOG_DEBUG_VERBOSE, "Document limit increased from 0 to 10"))
            << "Expected hotfixes limit to be set to 10";
}

#if defined(__linux__)

// Container admission is a Linux-only feature -- scanContainerBaseline() and
// pollContainerAdmission() are both compiled out elsewhere, so m_containerBaseline
// can never be set on another platform and these have nothing to observe
// there. One of them also stands up a second DBSync over the module's own
// database to make a flag write fail, and that aborted the whole suite under
// wine rather than failing a case.

TEST_F(SyscollectorImpTest, StartupLimitsLeaveWithheldRowsUntilAdmissionIsKnown)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_admissionKnown = false;
    module.m_admissionPending = false;
    module.m_admissionReconciled = false;
    module.m_globalReconcilePending = false;
    module.m_pendingRetractions.clear();
    module.m_admittedContainers.clear();
    module.m_containerAdmissionWithholding = false;
    module.m_containerBaseline = true;
    const std::string index = SYSCOLLECTOR_SYNC_INDEX_PROCESSES;
    const nlohmann::json row = {{"container_id", "a"}, {"pid", "123"}, {"name", "worker"},
        {"checksum", "sum"}, {"version", 1}, {"sync", 0}
    };

    // The previous process left a refusal in the database. Applying both a
    // finite budget and an unlimited one must preserve it until this process
    // has actually heard which containers may report.
    for (const size_t limit :
            {
                size_t {2}, size_t {0}
            })
    {
        module.m_admissionKnown = false;
        auto query = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
        module.m_spDBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
        module.updateSyncFlagInDB({{PROCESSES_TABLE, row}}, 0);
        events.clear();

        EXPECT_TRUE(module.setDocumentLimits({{"container_processes", limit}}));
        EXPECT_TRUE(events.empty());
        EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "a"), 1u);
        EXPECT_EQ(module.m_containerDocumentLimits.at(index), limit);

        module.setAdmittedContainers({{"a", true}});
        module.promoteItemsAfterScan();
        EXPECT_EQ(events, (std::vector<Operation_t> {OPERATION_CREATE}));
        EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "a"), 0u);
    }
    module.destroy();
    module.m_containerBaseline = false;
    module.m_admissionKnown = false;
    module.m_admissionPending = false;
    module.m_admissionReconciled = false;
    module.m_globalReconcilePending = false;
    module.m_pendingRetractions.clear();
    module.m_admittedContainers.clear();
    module.m_containerAdmissionWithholding = false;
    module.m_containerDocumentCounts.clear();
}

TEST_F(SyscollectorImpTest, AnUnheardContainerVerdictFiltersSyncAndContextRows)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_admissionKnown = false;
    module.m_admissionPending = false;
    module.m_admissionReconciled = false;
    module.m_globalReconcilePending = false;
    module.m_pendingRetractions.clear();
    module.m_admittedContainers.clear();
    module.m_containerAdmissionWithholding = false;
    const std::string index = SYSCOLLECTOR_SYNC_INDEX_PROCESSES;
    module.m_documentLimits[index] = 0;
    module.m_containerDocumentLimits[index] = 0;
    module.m_containerBaseline = true;
    const nlohmann::json row = {{"container_id", "a"}, {"pid", "123"}, {"name", "worker"},
        {"checksum", "sum"}, {"version", 1}, {"sync", 0}
    };
    auto query = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
    module.m_spDBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});

    EXPECT_TRUE(module.syncFilterRequired(index));
    EXPECT_TRUE(module.fetchAllFromTable(PROCESSES_TABLE, {}).empty())
            << "a host scan's VD context must not publish a previous run's withheld row";
    module.m_admissionPending = true;
    EXPECT_TRUE(module.syncFilterRequired(index));

    // A successful reply from an older connector still ends the unknown state.
    // Its lack of a container cap must not turn this startup hold into a ban.
    module.m_admissionPending = false;
    module.setAdmittedContainers({{"a", true}});
    EXPECT_FALSE(module.syncFilterRequired(index));
    module.m_admissionKnown = false;
    module.m_containerBaseline = false;
    EXPECT_FALSE(module.syncFilterRequired(index));
    module.destroy();
    module.m_containerBaseline = false;
    module.m_admissionKnown = false;
    module.m_admissionPending = false;
    module.m_admissionReconciled = false;
    module.m_globalReconcilePending = false;
    module.m_pendingRetractions.clear();
    module.m_admittedContainers.clear();
    module.m_containerAdmissionWithholding = false;
    module.m_containerDocumentCounts.clear();
}

// A MODIFY during admission's hold must reach the manager if it already
// holds the document. The database has moved on, and sync=1 excludes the row
// from promotion: there is no later pass that can replay a suppressed change.
TEST_F(SyscollectorImpTest, AdmissionHoldReportsChangesToSyncedRowsOnly)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_admittedContainers.clear();
    module.m_containerDocumentLimits[SYSCOLLECTOR_SYNC_INDEX_PROCESSES] = 0;
    std::vector<std::pair<std::string, nlohmann::json>> flagUpdates;
    module.m_itemsToUpdateSync = &flagUpdates;

    for (const bool known :
            {
                false, true
            })
    {
        module.m_admissionKnown = known;
        module.m_admissionPending = true;

        for (const int sync :
                {
                    0, 1
                })
        {
            const nlohmann::json row = {{"container_id", "b"}, {"pid", "123"}, {"name", "changed"},
                {"checksum", "sum"}, {"version", 1}, {"sync", sync}
            };
            events.clear();
            module.processEvent(MODIFIED, {{"new", row}}, PROCESSES_TABLE, false);
            EXPECT_EQ(events, sync == 1 ? std::vector<Operation_t> {OPERATION_MODIFY} : std::vector<Operation_t> {});
            EXPECT_TRUE(flagUpdates.empty()) << "a hold must leave both stored flags untouched";

            events.clear();
            module.processEvent(INSERTED, row, PROCESSES_TABLE, false);
            EXPECT_TRUE(events.empty()) << "the allowance is for an existing document's MODIFY only";
        }
    }

    // With no verdict and no pending hold, the ordinary admission gate fails
    // open and the already-synced path still reports this change.
    module.m_admissionKnown = false;
    module.m_admissionPending = false;
    const nlohmann::json row = {{"container_id", "b"}, {"pid", "123"}, {"name", "changed again"},
        {"checksum", "sum"}, {"version", 1}, {"sync", 1}
    };
    events.clear();
    module.processEvent(MODIFIED, {{"new", row}}, PROCESSES_TABLE, false);
    EXPECT_EQ(events, (std::vector<Operation_t> {OPERATION_MODIFY}));
    EXPECT_TRUE(flagUpdates.empty());

    // Once the connector decides, a refusal suppresses even sync=1 changes.
    module.m_admissionKnown = true;
    events.clear();
    module.processEvent(MODIFIED, {{"new", row}}, PROCESSES_TABLE, false);
    EXPECT_TRUE(events.empty());
    EXPECT_TRUE(flagUpdates.empty());
    module.m_itemsToUpdateSync = nullptr;
    module.m_admissionKnown = false;
    module.m_admissionPending = false;
    module.m_containerDocumentLimits.clear();
    module.destroy();
}

// The admission listing precedes the walk. A container can start between them,
// and either callback is evidence that it is still here, without being evidence
// that it may report. That evidence expires at the end of this pass.
TEST_F(SyscollectorImpTest, BaselineSweepKeepsContainersObservedAfterThePoll)
{
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerSourcesPending = false;
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_containerDocumentCounts.clear();
    module.m_containerDocumentLimits.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;

    auto store = [&](const std::string & id, int sync)
    {
        const nlohmann::json row = {{"container_id", id}, {"pid", "123"}, {"name", "worker"},
            {"checksum", "old"}, {"version", 1}, {"sync", sync}
        };
        auto query = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
        module.m_spDBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
    };
    store("a", 1); // Stopped, but named by the poll: its rows must survive too.
    store("departed", 0);
    int polls = 0;
    containerListHook = [&](cb_container_id_sink_t sink, void* ctx)
    {
        ++polls;
        sink("a", 1, ctx);
        return 1;
    };
    std::string rowId = "b";
    bool statusOnly = true;
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t status, void* ctx)
    {
        EXPECT_EQ(polls, 1) << "admission must still be polled once, before the walk";

        if (!rowId.empty())
        {
            // No status: the row callback alone must protect this newcomer.
            const nlohmann::json row = {{"container_id", rowId}, {"pid", "123"}, {"name", "worker"}};
            sink(rowId.c_str(), PROCESSES_TABLE, row.dump().c_str(), ctx);
        }

        if (statusOnly)
        {
            cb_container_status_t outcome {};
            outcome.container_id = "c";
            outcome.partial = 1;
            status(&outcome, ctx);
            // Seed after the status flush so this checks the global stale
            // sweep independently of per-table empty-scan handling. There
            // was no row callback for c: only its status can protect this id.
            store("c", 0);
        }

        return (rowId.empty() ? 0 : 1) + (statusOnly ? 1 : 0);
    };
    auto flags = [&]()
    {
        std::map<std::string, int> rows;
        auto query = SelectQuery::builder().table(PROCESSES_TABLE).columnList({"container_id", "sync"}).build();
        module.m_spDBSync->selectRows(query.query(),
                                      [&](ReturnTypeCallback, const nlohmann::json & row)
        {
            rows[row.at("container_id").get<std::string>()] = row.at("sync").get<int>();
        });
        return rows;
    };

    module.runContainerBaselinePass();
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}, {"c", 0}}))
            << "both callbacks protect observed ids, while a genuinely absent container is swept";
    EXPECT_EQ(module.m_admittedContainers, (std::set<std::string> {"a"}));
    EXPECT_EQ(module.countFor(Syscollector::LimitScope::container, SYSCOLLECTOR_SYNC_INDEX_PROCESSES, "b"), 0u)
            << "protecting a newcomer's rows grants no admission and spends no slot";
    EXPECT_TRUE(events.empty());

    // Neither b nor c is seen this time. A new observed id makes the union
    // nonempty, but cannot turn a partial listing into permission to sweep.
    polls = 0;
    rowId = "e";
    statusOnly = false;
    containerSourcesPending = true;
    module.runContainerBaselinePass();
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}, {"c", 0}, {"e", 0}}));
    EXPECT_EQ(module.m_admittedContainers, (std::set<std::string> {"a"}));
    EXPECT_TRUE(module.m_pendingRetractions.empty());
    EXPECT_TRUE(events.empty());

    // A later complete reply can clean them all up. The lifetime first-sync
    // bookkeeping must not keep any container that this pass did not observe.
    polls = 0;
    rowId.clear();
    containerSourcesPending = false;
    module.runContainerBaselinePass();
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}}));
    EXPECT_TRUE(events.empty());

    module.destroy();
    module.m_containerBaseline = false;
    module.m_containerDocumentCounts.clear();
    module.m_containerDocumentLimits.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;
    module.m_containerRowsPurged = false;
}

TEST_F(SyscollectorImpTest, APendingVerdictDefersOwedRetractions)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_admissionKnown = false;
    module.m_admissionPending = false;
    module.m_admissionReconciled = false;
    module.m_globalReconcilePending = false;
    module.m_pendingRetractions.clear();
    module.m_admittedContainers.clear();
    module.m_containerAdmissionWithholding = false;
    module.setAdmittedContainers({{"a", true}, {"b", true}});

    for (const std::string id :
            {"a", "b"
            })
    {
        const nlohmann::json row = {{"container_id", id}, {"pid", "123"}, {"name", "worker"},
            {"checksum", "sum"}, {"version", 1}, {"sync", 1}
        };
        auto query = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
        module.m_spDBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
    }
    module.setAdmittedContainers({{"a", true}, {"b", false}});
    module.m_admissionPending = true;
    module.retractDeAdmittedContainers();

    EXPECT_TRUE(events.empty());
    EXPECT_EQ(module.m_pendingRetractions, (std::set<std::string> {"b"}));
    EXPECT_TRUE(module.m_globalReconcilePending);
    EXPECT_FALSE(module.m_admissionReconciled);
    EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "a"), 0u);
    EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "b"), 0u);

    module.m_admissionPending = false;
    module.retractDeAdmittedContainers();
    EXPECT_EQ(events, (std::vector<Operation_t> {OPERATION_DELETE}));
    EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "a"), 0u);
    EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "b"), 1u);
    EXPECT_TRUE(module.m_pendingRetractions.empty());
    EXPECT_FALSE(module.m_globalReconcilePending);
    EXPECT_TRUE(module.m_admissionReconciled);
    module.destroy();
    module.m_containerBaseline = false;
    module.m_admissionKnown = false;
    module.m_admissionPending = false;
    module.m_admissionReconciled = false;
    module.m_globalReconcilePending = false;
    module.m_pendingRetractions.clear();
    module.m_admittedContainers.clear();
    module.m_containerAdmissionWithholding = false;
    module.m_containerDocumentCounts.clear();
}

TEST_F(SyscollectorImpTest, FailedRetractionsRemainOwedUntilTheirFlagsAreWritten)
{
    class FailingFlagDBSync : public DBSync
    {
        public:
            using DBSync::DBSync;
            bool rejectWrites {true};

            void deleteRows(const nlohmann::json& input) override
            {
                if (rejectWrites) throw std::runtime_error("reporting flag delete failed");

                DBSync::deleteRows(input);
            }

            void insertData(const nlohmann::json& input) override
            {
                if (rejectWrites) throw std::runtime_error("reporting flag insert failed");

                DBSync::insertData(input);
            }
    };
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_admissionKnown = false;
    module.m_admissionPending = false;
    module.m_admissionReconciled = false;
    module.m_globalReconcilePending = false;
    module.m_pendingRetractions.clear();
    module.m_admittedContainers.clear();
    module.m_containerAdmissionWithholding = false;
    auto db = std::make_unique<FailingFlagDBSync>(HostType::AGENT, DbEngineType::SQLITE3,
                                                  SYSCOLLECTOR_DB_PATH, module.getCreateStatement(),
                                                  DbManagement::PERSISTENT, UPGRADE_SQL_STATEMENTS);
    auto* failingDb = db.get();
    module.m_spDBSync = std::move(db);
    const nlohmann::json row = {{"container_id", "b"}, {"pid", "123"}, {"name", "worker"},
        {"checksum", "sum"}, {"version", 1}, {"sync", 1}
    };

    for (const bool globalPass :
            {
                false, true
            })
    {
        auto query = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
        module.m_spDBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
        failingDb->rejectWrites = false;
        module.updateSyncFlagInDB({{PROCESSES_TABLE, row}}, 1);
        failingDb->rejectWrites = true;
        module.m_admissionKnown = true;
        module.m_admissionReconciled = false;
        module.m_pendingRetractions = globalPass ? std::set<std::string> {} :
                                      std::set<std::string> {"b"};
        module.m_globalReconcilePending = globalPass;
        events.clear();

        module.retractDeAdmittedContainers();
        EXPECT_EQ(module.m_pendingRetractions, (std::set<std::string> {"b"}));
        EXPECT_EQ(module.m_globalReconcilePending, globalPass);
        EXPECT_FALSE(module.m_admissionReconciled);
        EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "b"), 0u);

        // No new admission transition arrives. Retrying the obligation alone
        // must finish demotion, and only a successful global pass closes the
        // restart reconciliation for the process.
        failingDb->rejectWrites = false;
        module.retractDeAdmittedContainers();
        EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "b"), 1u);
        EXPECT_TRUE(module.m_pendingRetractions.empty());
        EXPECT_FALSE(module.m_globalReconcilePending);
        EXPECT_EQ(module.m_admissionReconciled, globalPass);
    }
    module.destroy();
    module.m_containerBaseline = false;
    module.m_admissionKnown = false;
    module.m_admissionPending = false;
    module.m_admissionReconciled = false;
    module.m_globalReconcilePending = false;
    module.m_pendingRetractions.clear();
    module.m_admittedContainers.clear();
    module.m_containerAdmissionWithholding = false;
    module.m_containerDocumentCounts.clear();
}

TEST_F(SyscollectorImpTest, ForgettingContainerContextsRestoresFirstSync)
{
    auto& module = Syscollector::instance();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    EXPECT_TRUE(module.m_knownContainerIds.insert("seen").second);
    EXPECT_FALSE(module.m_knownContainerIds.insert("seen").second);

    module.forgetContainerContexts();

    // The baseline uses insertion's result to force a first sync quiet.
    EXPECT_TRUE(module.m_knownContainerIds.insert("seen").second);
    EXPECT_FALSE(module.m_knownContainerIds.insert("seen").second);
}

TEST_F(SyscollectorImpTest, FailedSweepsKeepContextAndBudgetUntilRetrySucceeds)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::string> persisted;
    std::vector<std::string> logs;
    const std::string index = "wazuh-states-inventory-processes";
    const std::string context = R"({"container":{"id":"gone","name":"web"}})";

    const auto start = [&]()
    {
        module.init(info, reportFunction,
                    [&persisted](const std::string&, Operation_t, const std::string&, const std::string & data, uint64_t)
        {
            persisted.push_back(data);
        },
        [&logs](modules_log_level_t, const std::string & message)
        {
            logs.push_back(message);
        },
        SYSCOLLECTOR_TEST_DB_PATH, "", "", 3600,
        false, false, false, false, false, false, false,
        false, false, false, false, false, false, false);
    };

    start();
    module.destroy();
    sqlite3* rawDb = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &rawDb, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(rawDb, sqlite3_close);
    // Fail the real DELETE in closeTransaction(), whose exception Pipeline swallows.
    // The name condition lets a normal DBSync write remove the fault without a restart.
    ASSERT_EQ(sqlite3_exec(db.get(),
                           "CREATE TRIGGER fail_container_delete BEFORE DELETE ON dbsync_processes "
                           "WHEN OLD.container_id='gone' AND OLD.name='fail-delete' "
                           "BEGIN SELECT RAISE(ABORT, 'container delete failed'); END;",
                           nullptr, nullptr, nullptr), SQLITE_OK);
    start();
    module.m_containerDocumentLimits[index] = 1;

    for (const bool wholeList :
            {
                false, true
            })
    {
        SCOPED_TRACE(wholeList ? "whole-list sweep" : "delta sweep");
        ASSERT_TRUE(module.storeContainerContext("gone", context));
        ASSERT_TRUE(module.storeContainerContext("alive", R"({"container":{"id":"alive"}})"));
        nlohmann::json row = {{"container_id", "gone"}, {"pid", "123"}, {"name", "fail-delete"},
            {"checksum", "fail"}, {"version", 1}, {"sync", 1}
        };
        auto query = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
        module.m_spDBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
        module.m_containerDocumentCounts["gone"][index] = 1;
        module.m_limitReported.insert({"gone", index});
        persisted.clear();
        logs.clear();

        const auto sweep = [&]()
        {
            return wholeList ? module.sweepContainerRowsNotIn({"alive"}) : module.sweepContainerRows({"gone"});
        };
        const auto storedRows = [&](const std::string & table)
        {
            std::vector<nlohmann::json> rows;
            auto select = SelectQuery::builder().table(table).columnList({"*"}).rowFilter("").build();
            module.m_spDBSync->selectRows(select.query(),
                                          [&rows](ReturnTypeCallback result, const nlohmann::json & data)
            {
                if (result == SELECTED) rows.push_back(data);
            });
            return rows;
        };

        EXPECT_EQ(sweep(), 0u);
        EXPECT_EQ(storedRows(PROCESSES_TABLE).size(), 1u);
        EXPECT_EQ(storedRows("container_context").size(), 2u);
        EXPECT_EQ(module.m_containerDocumentCounts.count("gone"), 1u);
        EXPECT_EQ(module.m_containerDocumentCounts.at("gone").at(index), 0u);
        EXPECT_EQ(module.m_limitReported.count({"gone", index}), 1u);
        EXPECT_TRUE(std::any_of(logs.begin(), logs.end(), [](const std::string & message)
        {
            return message.find("could not confirm the rows of removed container 'gone'") != std::string::npos;
        }));

        row["name"] = "retry";
        row["checksum"] = "retry";
        query = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
        module.m_spDBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
        persisted.clear();
        EXPECT_EQ(sweep(), 1u);
        EXPECT_TRUE(storedRows(PROCESSES_TABLE).empty());
        const auto contexts = storedRows("container_context");
        ASSERT_EQ(contexts.size(), 1u);
        EXPECT_EQ(contexts.front().at("container_id"), "alive");
        EXPECT_EQ(module.m_containerDocumentCounts.count("gone"), 0u);
        EXPECT_EQ(module.m_limitReported.count({"gone", index}), 0u);
        ASSERT_EQ(persisted.size(), 1u);

        // The guard is for cppcheck, not for the test: it sees persisted.clear()
        // above and cannot see the DBSync callback that refills it, so it reads
        // the front() below as an access into an empty vector. The ASSERT has
        // already ended the test if that were true.
        if (!persisted.empty())
        {
            EXPECT_EQ(nlohmann::json::parse(persisted.front()).at("container").at("name"), "web");
        }
    }

    module.m_containerDocumentLimits[index] = 0;
    module.destroy();
}

#endif

TEST_F(SyscollectorImpTest, AdmissionRetractsAndRestoresRetainedRows)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::pair<std::string, Operation_t>> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string & id, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.emplace_back(id, op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);

    const std::string index = "wazuh-states-inventory-processes";

    for (const size_t limit :
            {
                size_t {2}, size_t {0}
            })
    {
        module.m_containerDocumentLimits[index] = limit;
        module.setAdmittedContainers({{"a", true}, {"b", true}});

        for (const std::string id :
                {"", "a", "b"
                })
        {
            const nlohmann::json row = {{"container_id", id},
                {"pid", "123"},
                {"name", "test"},
                {"checksum", "checksum"},
                {"version", 1},
                {"sync", 1}
            };
            auto query = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
            module.m_spDBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
        }
        module.initializeDocumentCounts();
        events.clear();

        // Also model restart: the previous admission set need not contain b, and
        // the record of having reconciled the stored flags does not survive either.
        // Both have to go, or the second pass through this loop is a continuing
        // process rather than the fresh one it is standing in for.
        module.m_admittedContainers.erase("b");
        module.m_admissionReconciled = false;
        module.setAdmittedContainers({{"a", true}, {"b", false}});
        module.retractDeAdmittedContainers();
        ASSERT_EQ(events.size(), 1u);

        if (events.size() == 1u)
        {
            EXPECT_EQ(events[0].second, OPERATION_DELETE);
        }

        EXPECT_EQ(module.m_containerDocumentCounts.count("b"), 0u);

        auto flags = [&module]()
        {
            std::map<std::string, int> result;
            auto query = SelectQuery::builder().table(PROCESSES_TABLE).columnList({"container_id", "sync"}).build();
            module.m_spDBSync->selectRows(query.query(),
                                          [&result](ReturnTypeCallback, const nlohmann::json & row)
            {
                result[row.at("container_id").get<std::string>()] =
                    row.at("sync").get<int>();
            });
            return result;
        };
        EXPECT_EQ(flags(), (std::map<std::string, int> {{"", 1}, {"a", 1}, {"b", 0}}));
        EXPECT_TRUE(module.m_admissionReconciled);
        module.setAdmittedContainers({{"a", true}, {"b", false}});
        module.retractDeAdmittedContainers();
        EXPECT_EQ(events.size(), 1u) << "unchanged admission must not repeat DELETEs";
        EXPECT_TRUE(module.m_pendingRetractions.empty() && !module.m_globalReconcilePending)
                << "a cap that is merely still biting owes no second pass over every table";
        module.applyDocumentLimit(index, PROCESSES_TABLE, 0, Syscollector::LimitScope::container, "b");
        EXPECT_EQ(events.size(), 1u) << "an unlimited document budget must not bypass admission";
        module.m_containerDocumentLimits[index] = limit;

        module.setAdmittedContainers({{"a", true}, {"b", true}});
        module.promoteItemsAfterScan();
        ASSERT_EQ(events.size(), 2u);

        if (events.size() == 2u)
        {
            EXPECT_EQ(events[1].first, events[0].first);
            EXPECT_EQ(events[1].second, OPERATION_CREATE);
        }

        EXPECT_EQ(flags().at("b"), 1);
    }
}

TEST_F(SyscollectorImpTest, DocumentBudgetsShrinkPromoteAndReleasePerContainer)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    const std::string index = "wazuh-states-inventory-processes";

    for (const std::string id :
            {"", "a", "b"
            })
    {
        for (int pid = 1; pid <= 3; ++pid)
        {
            const nlohmann::json row = {{"container_id", id},
                {"pid", std::to_string(pid)},
                {"name", "test"},
                {"checksum", "sum"},
                {"version", 1},
                {"sync", 1}
            };
            auto query = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
            module.m_spDBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
        }
    }
    module.initializeDocumentCounts();
    module.setAdmittedContainers({{"a", true}, {"b", true}});
    EXPECT_TRUE(
    module.applyLimitsForScope(nlohmann::json {{"container_processes", 1u}}, Syscollector::LimitScope::container));
    EXPECT_EQ(events.size(), 4u);
    EXPECT_TRUE(std::all_of(events.begin(), events.end(), [](Operation_t op)
    {
        return op == OPERATION_DELETE;
    }));
    EXPECT_EQ(module.m_documentCounts[index], 3u);
    EXPECT_EQ(module.m_containerDocumentCounts["a"][index], 1u);
    EXPECT_EQ(module.m_containerDocumentCounts["b"][index], 1u);
    EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "a"), 2u);

    module.promoteItemsAfterScan();
    EXPECT_EQ(events.size(), 4u);
    EXPECT_EQ(module.m_limitReported.count({"a", index}), 1u);
    EXPECT_EQ(module.m_limitReported.count({"b", index}), 1u);
    EXPECT_EQ(module.scopeFilter(Syscollector::LimitScope::container, ""), " AND container_id<>''");
    EXPECT_EQ(module.scopeFilter(Syscollector::LimitScope::container, "'"), " AND container_id<>''");

    nlohmann::json row = {{"container_id", "a"}, {"sync", 1}};
    EXPECT_TRUE(module.checkDocumentLimit(PROCESSES_TABLE, row, MODIFIED));
    EXPECT_TRUE(module.checkDocumentLimit(PROCESSES_TABLE, row, DELETED));
    module.m_spDBSync->deleteRows(
    {
        {"table", PROCESSES_TABLE},
        {
            "query",
            {{"data", nlohmann::json::array({{{"container_id", "a"}, {"pid", "1"}}})}, {"where_filter_opt", ""}}
        }});
    EXPECT_EQ(module.m_containerDocumentCounts["a"][index], 0u);
    row["sync"] = 0;
    EXPECT_FALSE(module.checkDocumentLimit(PROCESSES_TABLE, row, DELETED));
    EXPECT_FALSE(module.checkDocumentLimit(PROCESSES_TABLE, row, INSERTED));
    module.promoteItemsAfterScan();
    EXPECT_EQ(module.m_containerDocumentCounts["a"][index], 1u);
    EXPECT_EQ(module.m_containerDocumentCounts["b"][index], 1u);

    events.clear();
    EXPECT_TRUE(
    module.applyLimitsForScope(nlohmann::json {{"container_processes", 3u}}, Syscollector::LimitScope::container));
    EXPECT_EQ(module.m_containerDocumentCounts["b"][index], 3u);
    EXPECT_FALSE(events.empty());
    EXPECT_TRUE(std::all_of(events.begin(), events.end(), [](Operation_t op)
    {
        return op == OPERATION_CREATE;
    }));
    module.applyDocumentLimit(index, PROCESSES_TABLE, 3, Syscollector::LimitScope::container, "b");
    module.releaseContainerCounts("b");
    EXPECT_EQ(module.m_containerDocumentCounts.count("b"), 0u);
    EXPECT_EQ(module.m_limitReported.count({"b", index}), 0u);
}

TEST_F(SyscollectorImpTest, PostScanPromotionVisitsOnlyContainersWithBacklog)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    std::vector<std::string> notices;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    [&notices](const modules_log_level_t level, const std::string & message)
    {
        if (level == LOG_INFO && message.find("Inventory limit reached") != std::string::npos)
        {
            notices.push_back(message);
        }
    },
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    const std::string index = "wazuh-states-inventory-processes";
    const auto store = [&module](const std::string & id, int pid, int sync)
    {
        const nlohmann::json row = {{"container_id", id},
            {"pid", std::to_string(pid)},
            {"name", "test"},
            {"checksum", "sum"},
            {"version", 1},
            {"sync", sync}
        };
        auto query = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
        module.m_spDBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
    };
    // a: saturated with one row held back. b: room and one row held back.
    // c: saturated with nothing held back.
    store("a", 1, 1);
    store("a", 2, 1);
    store("a", 3, 0);
    store("b", 1, 1);
    store("b", 2, 0);
    store("c", 1, 1);
    store("c", 2, 1);
    module.initializeDocumentCounts();
    module.setAdmittedContainers({{"a", true}, {"b", true}, {"c", true}});
    module.m_containerDocumentLimits[index] = 2;
    EXPECT_EQ(module.containersWithRowsIn(PROCESSES_TABLE, true), (std::set<std::string> {"a", "b"}));
    EXPECT_EQ(module.containersWithRowsIn(PROCESSES_TABLE), (std::set<std::string> {"a", "b", "c"}));

    // A stale notice for c, left from when it last withheld something.
    module.m_limitReported.insert({"c", index});
    module.promoteItemsAfterScan();

    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0], OPERATION_CREATE);
    EXPECT_EQ(module.m_containerDocumentCounts["b"][index], 2u);
    EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "b"), 0u);
    EXPECT_EQ(module.m_limitReported.count({"a", index}), 1u);
    EXPECT_EQ(module.m_limitReported.count({"c", index}), 0u) << "nothing held back, so the notice is re-armed";
    ASSERT_EQ(notices.size(), 1u);
    EXPECT_NE(notices[0].find("[container a]"), std::string::npos);
    EXPECT_NE(notices[0].find(" 1 collected row(s)"), std::string::npos);

    module.promoteItemsAfterScan();
    EXPECT_EQ(events.size(), 1u);
    EXPECT_EQ(notices.size(), 1u) << "a saturation notice fires once until it clears";

    store("c", 3, 0);
    module.promoteItemsAfterScan();
    EXPECT_EQ(events.size(), 1u) << "c is at its limit; its new row stays held back";
    ASSERT_EQ(notices.size(), 2u);
    EXPECT_NE(notices[1].find("[container c]"), std::string::npos);
    EXPECT_EQ(module.m_limitReported.count({"c", index}), 1u);
}

TEST_F(SyscollectorImpTest, ContainerBaselineAdmissionAndCleanup)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerListComplete = true;
            containerUnkeyedIds.clear();
            containerUnkeyedRefused.clear();
            containerUnkeyedKnown = true;
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_containerDocumentCounts.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
    module.m_containerDocumentLimits["wazuh-states-inventory-processes"] = 1;
    std::map<std::string, bool> admitted = {{"a", true}, {"b", false}};
    std::map<std::string, bool> scanned = {{"a", true}, {"b", true}};
    bool available = true;
    bool partial = false;
    containerListHook = [&](cb_container_id_sink_t sink, void* ctx)
    {
        if (!available)
            return -1;

        for (const auto& [id, allowed] : admitted) sink(id.c_str(), allowed, ctx);

        return static_cast<int>(admitted.size());
    };
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t status, void* ctx)
    {
        for (const auto& [id, hasRows] : scanned)
        {
            if (hasRows)
            {
                const nlohmann::json row = {{"container_id", id}, {"pid", "123"}, {"name", "worker"}};
                sink(id.c_str(), PROCESSES_TABLE, row.dump().c_str(), ctx);
            }

            cb_container_status_t outcome {};
            outcome.container_id = id.c_str();
            outcome.partial = partial;
            outcome.netns_host_scoped = partial;
            outcome.netns_unreadable = partial;
            status(&outcome, ctx);
        }

        return static_cast<int>(scanned.size());
    };
    auto flags = [&]()
    {
        std::map<std::string, int> rows;
        auto query = SelectQuery::builder().table(PROCESSES_TABLE).columnList({"container_id", "sync"}).build();
        module.m_spDBSync->selectRows(query.query(),
                                      [&](ReturnTypeCallback, const nlohmann::json & row)
        {
            rows[row.at("container_id").get<std::string>()] = row.at("sync").get<int>();
        });
        return rows;
    };
    module.runContainerBaselinePass();
    ASSERT_EQ(events, (std::vector<Operation_t> {OPERATION_CREATE}));
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}}));
    events.clear();
    admitted = {{"a", false}, {"b", true}};
    module.runContainerBaselinePass();
    EXPECT_EQ(events, (std::vector<Operation_t> {OPERATION_DELETE, OPERATION_CREATE}));
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 0}, {"b", 1}}));

    scanned.erase("a");
    module.runContainerBaselinePass();
    EXPECT_EQ(flags().count("a"), 1u) << "a stopped container is still known";
    admitted.erase("a");
    module.runContainerBaselinePass();
    EXPECT_EQ(flags().count("a"), 0u);
    EXPECT_EQ(flags().at("b"), 1);
    available = false;
    scanned.clear();
    module.runContainerBaselinePass();
    EXPECT_EQ(flags().at("b"), 1) << "connector failure cannot authorize cleanup";
    available = true;
    scanned["b"] = true;
    partial = true;
    module.runContainerBaselinePass();
    EXPECT_EQ(flags().at("b"), 1) << "a partial scan still processes the observed rows";
    module.m_paused = true;
    module.runContainerBaselinePass();
    module.m_paused = false;
    module.m_stopping = true;
    module.runContainerBaselinePass();
    module.m_stopping = false;
    auto persist = module.m_persistDiffFunction;
    module.m_persistDiffFunction = {};
    module.setAdmittedContainers({{"b", false}});
    module.retractDeAdmittedContainers();
    EXPECT_EQ(flags().at("b"), 1) << "failed retraction must retain the local reporting flag";
    module.m_persistDiffFunction = persist;
    module.setAdmittedContainers({{"b", false}});
    module.retractDeAdmittedContainers();
    EXPECT_EQ(flags().at("b"), 0);
    module.m_containerDocumentLimits["unknown-index"] = 1;
    module.promoteItemsAfterScan();
    module.m_containerBaseline = false;
    module.runContainerBaselinePass();
    EXPECT_TRUE(flags().empty());
    module.runContainerBaselinePass();
    module.destroy();
    EXPECT_EQ(module.unsyncedCountFor(PROCESSES_TABLE, Syscollector::LimitScope::container, "b"), 0u);
    module.initializeDocumentCounts();
    module.m_containerDocumentLimits.clear();
    module.m_containerDocumentCounts.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
    module.m_containerAdmissionWithholding = false;
    module.m_containerRowsPurged = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

TEST_F(SyscollectorImpTest, RetractionSeesRowsReportedInTheSamePass)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerListComplete = true;
            containerUnkeyedIds.clear();
            containerUnkeyedRefused.clear();
            containerUnkeyedKnown = true;
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_containerDocumentCounts.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;

    // Unlimited rows can report inside the walk, with their sync=1 queued
    // for the tail. Admission must be installed before that walk starts.
    module.m_containerDocumentLimits[SYSCOLLECTOR_SYNC_INDEX_PROCESSES] = 0;
    const nlohmann::json retained = {{"container_id", "b"}, {"pid", "123"}, {"name", "old worker"},
        {"checksum", "old"}, {"version", 1}, {"sync", 0}
    };
    auto seed = SyncRowQuery::builder().table(PROCESSES_TABLE).data(retained).build();
    module.m_spDBSync->syncRow(seed.query(), [](ReturnTypeCallback, const nlohmann::json&) {});

    // A previous process refused b. Its stored row changes on the first walk,
    // but this process must read the refusal before seeing that change.
    int polls = 0;
    bool changeAdmissionDuringWalk = false;
    std::map<std::string, bool> admitted = {{"a", true}, {"b", false}};
    containerListHook = [&](cb_container_id_sink_t sink, void* ctx)
    {
        ++polls;

        for (const auto& [id, allowed] : admitted) sink(id.c_str(), allowed, ctx);

        return static_cast<int>(admitted.size());
    };
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t status, void* ctx)
    {
        EXPECT_EQ(polls, 1) << "one admission poll must precede the walk";

        for (const auto& id :
                {
                    std::string {"a"}, std::string {"b"}
                })
        {
            const nlohmann::json row = {{"container_id", id}, {"pid", "123"}, {"name", "worker"}};
            sink(id.c_str(), PROCESSES_TABLE, row.dump().c_str(), ctx);
            cb_container_status_t outcome {};
            outcome.container_id = id.c_str();
            status(&outcome, ctx);
        }

        if (changeAdmissionDuringWalk)
        {
            // A verdict may still change after rows have reported. The tail
            // must write their flags before discharging this new obligation.
            module.setAdmittedContainers({{"a", true}, {"b", false}});
        }

        return 2;
    };
    auto flags = [&]()
    {
        std::map<std::string, int> rows;
        auto query = SelectQuery::builder().table(PROCESSES_TABLE).columnList({"container_id", "sync"}).build();
        module.m_spDBSync->selectRows(query.query(),
                                      [&](ReturnTypeCallback, const nlohmann::json & row)
        {
            rows[row.at("container_id").get<std::string>()] = row.at("sync").get<int>();
        });
        return rows;
    };

    module.runContainerBaselinePass();

    EXPECT_EQ(events, (std::vector<Operation_t> {OPERATION_CREATE}))
            << "only a may report; b must produce neither a MODIFY nor a compensating DELETE";
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}}));

    // Keep the post-pass retraction guarantee as well. b is admitted before
    // the next walk, reports its retained sync=0 row, then loses admission
    // after the callback but before the queued sync=1 has been written.
    admitted["b"] = true;
    changeAdmissionDuringWalk = true;
    polls = 0;
    events.clear();
    auto changed = retained;
    changed["name"] = "changed again";
    auto reseed = SyncRowQuery::builder().table(PROCESSES_TABLE).data(changed).build();
    module.m_spDBSync->syncRow(reseed.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
    module.runContainerBaselinePass();
    EXPECT_EQ(events, (std::vector<Operation_t> {OPERATION_MODIFY, OPERATION_DELETE}))
            << "a row reported before a mid-pass refusal must be retracted after its flag is written";
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}}));
    EXPECT_TRUE(module.m_pendingRetractions.empty() && !module.m_globalReconcilePending)
            << "the obligation was discharged, so nothing is owed";

    module.destroy();
    module.m_containerDocumentLimits.clear();
    module.m_containerDocumentCounts.clear();
    module.m_admittedContainers.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admissionKnown = false;
    module.m_containerAdmissionWithholding = false;
    module.m_containerRowsPurged = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

TEST_F(SyscollectorImpTest, RetractionIsScopedToTheContainersThatLostAdmission)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(
        info,
        reportFunction,
    [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {},
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);

    // A process past its restart reconcile: the stored flags have already been
    // checked once, so nothing here may re-arm the global pass.
    module.m_admissionKnown = true;
    module.m_admissionReconciled = true;
    module.m_globalReconcilePending = false;
    module.m_pendingRetractions.clear();
    module.m_admittedContainers = {"a", "b", "c"};

    module.setAdmittedContainers({{"a", true}, {"b", false}, {"c", true}});

    EXPECT_EQ(module.m_pendingRetractions, (std::set<std::string> {"b"}))
            << "only the container that lost admission is owed a retraction, so only its "
            "rows need reading -- a bool here meant scanning every reported container row "
            "of all thirteen tables to find it";
    EXPECT_FALSE(module.m_globalReconcilePending)
            << "the global pass is for the restart case alone";

    module.destroy();
    module.m_pendingRetractions.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;
}

TEST_F(SyscollectorImpTest, APartialListingNeitherSweepsNorDeAdmits)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerListComplete = true;
            containerUnkeyedIds.clear();
            containerUnkeyedRefused.clear();
            containerUnkeyedKnown = true;
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_containerDocumentCounts.clear();
    module.m_containerDocumentLimits.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;

    std::map<std::string, bool> admitted = {{"a", true}, {"b", true}};
    std::set<std::string> scanned = {"a", "b"};
    containerListHook = [&](cb_container_id_sink_t sink, void* ctx)
    {
        for (const auto& [id, allowed] : admitted) sink(id.c_str(), allowed, ctx);

        return static_cast<int>(admitted.size());
    };
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t status, void* ctx)
    {
        for (const auto& id : scanned)
        {
            const nlohmann::json row = {{"container_id", id}, {"pid", "123"}, {"name", "worker"}};
            sink(id.c_str(), PROCESSES_TABLE, row.dump().c_str(), ctx);
            cb_container_status_t outcome {};
            outcome.container_id = id.c_str();
            status(&outcome, ctx);
        }

        return static_cast<int>(scanned.size());
    };
    auto flags = [&]()
    {
        std::map<std::string, int> rows;
        auto query = SelectQuery::builder().table(PROCESSES_TABLE).columnList({"container_id", "sync"}).build();
        module.m_spDBSync->selectRows(query.query(),
                                      [&](ReturnTypeCallback, const nlohmann::json & row)
        {
            rows[row.at("container_id").get<std::string>()] = row.at("sync").get<int>();
        });
        return rows;
    };

    module.runContainerBaselinePass();
    ASSERT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 1}}));

    // b drops out of the listing -- but the connector says it is still resolving,
    // so the absence is "not keyed yet", not "removed". Deleting on it here is
    // the false-delete flood; so is retracting b for an admission it never lost.
    events.clear();
    admitted.erase("b");
    scanned.erase("b");
    containerUnkeyedIds = {"b"};
    module.runContainerBaselinePass();

    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 1}}))
            << "an incomplete listing may neither sweep a container's rows nor demote them";
    EXPECT_EQ(std::count(events.begin(), events.end(), OPERATION_DELETE), 0)
            << "nothing was removed, so nothing may be withdrawn from the manager";
    EXPECT_TRUE(module.m_pendingRetractions.empty())
            << "absence from a partial listing is not a loss of admission";
    EXPECT_EQ(module.m_admittedContainers.count("b"), 1u)
            << "b keeps the admission it held, so its rows keep reporting";

    // The same absence, now from a listing that claims to be the whole node.
    containerUnkeyedIds.clear();
    containerUnkeyedRefused.clear();
    module.runContainerBaselinePass();
    EXPECT_EQ(flags().count("b"), 0u) << "a complete listing is authoritative, so b really is gone";

    module.destroy();
    module.m_containerDocumentCounts.clear();
    module.m_containerDocumentLimits.clear();
    module.m_admittedContainers.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;
    module.m_containerRowsPurged = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// An admission shift journals no lifecycle event -- deliberately: a flag on the
// record would make every slot that moved read as a container change. So the
// delta stream cannot carry one, and a tick that finds nothing to re-walk used
// to return before reading the verdict at all. Lower the cap and the inventory
// of the containers it pushed out stayed on the manager until the next
// whole-node pass, which on a configured interval can be an hour away.
//
// Two ticks do no re-walking, and only one of them is "nothing happened": a
// delta carrying removals and no rescans skips scanContainerBaseline() too.
TEST_F(SyscollectorImpTest, LoweringTheCapRetractsOnADeltaTickThatRewalksNothing)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
            containerListComplete = true;
            containerUnkeyedIds.clear();
            containerUnkeyedRefused.clear();
            containerUnkeyedKnown = true;
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_containerDocumentCounts.clear();

    // Populated the way init() does, and NOT left to it: Syscollector is a
    // singleton and the neighbouring tests empty this map in their teardown, so
    // whether it survives here depends on run order. Promotion iterates it, so
    // an empty one silently means "nothing is ever promoted" -- which would make
    // the sync=1 assertion below pass or fail on the order of the suite.
    module.m_containerDocumentLimits[SYSCOLLECTOR_SYNC_INDEX_PROCESSES] = 0;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;

    std::map<std::string, bool> admitted = {{"a", true}, {"b", true}};
    const std::set<std::string> scanned = {"a", "b"};
    containerListHook = [&](cb_container_id_sink_t sink, void* ctx)
    {
        for (const auto& [id, allowed] : admitted) sink(id.c_str(), allowed, ctx);

        return static_cast<int>(admitted.size());
    };
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t status, void* ctx)
    {
        for (const auto& id : scanned)
        {
            const nlohmann::json row = {{"container_id", id}, {"pid", "123"}, {"name", "worker"}};
            sink(id.c_str(), PROCESSES_TABLE, row.dump().c_str(), ctx);
            cb_container_status_t outcome {};
            outcome.container_id = id.c_str();
            status(&outcome, ctx);
        }

        return static_cast<int>(scanned.size());
    };
    auto flags = [&]()
    {
        std::map<std::string, int> rows;
        auto query = SelectQuery::builder().table(PROCESSES_TABLE).columnList({"container_id", "sync"}).build();
        module.m_spDBSync->selectRows(query.query(),
                                      [&](ReturnTypeCallback, const nlohmann::json & row)
        {
            rows[row.at("container_id").get<std::string>()] = row.at("sync").get<int>();
        });
        return rows;
    };

    module.runContainerBaselinePass();
    ASSERT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 1}}));

    // Tick one: the delta is served and reports nothing at all. Meanwhile the
    // operator lowered containers.synced_limit and the connector now refuses b.
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };
    events.clear();
    admitted["b"] = false;

    module.runContainerBaselinePass(/*delta_only=*/true);

    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}}))
            << "a container the cap pushed out must stop reporting on the tick that learns it";
    EXPECT_GE(std::count(events.begin(), events.end(), OPERATION_DELETE), 1)
            << "and the manager must be told, or it keeps documents the agent has stopped admitting";
    EXPECT_EQ(module.m_admittedContainers.count("b"), 0u);

    // Tick two: the delta carries a removal and no rescan, which takes the
    // other branch that never reaches scanContainerBaseline(). The cap lets b
    // back in; nothing may be left reporting the old answer.
    containerLifecycleHook = [](cb_lifecycle_sink_t sink, void* ctx)
    {
        cb_lifecycle_event_t event {};
        event.container_id = "gone";
        event.kind = CB_LIFECYCLE_REMOVED;
        sink(&event, ctx);
        return 1;
    };
    admitted["b"] = true;

    module.runContainerBaselinePass(/*delta_only=*/true);

    EXPECT_EQ(module.m_admittedContainers.count("b"), 1u)
            << "a removal-only delta re-walks nothing either, so it has to read the verdict too";
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 1}}))
            << "readmission has to put the rows back on the wire, not just back in the set";

    module.destroy();
    module.m_containerDocumentCounts.clear();
    module.m_containerDocumentLimits.clear();
    module.m_admittedContainers.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;
    module.m_containerRowsPurged = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// A refresh is a list of containers to re-walk now. It rides on the delta pass,
// so a container both notified and refreshed is walked once, and a delta that
// cannot be served falls back to the whole-node pass, which covers it too.
TEST_F(SyscollectorImpTest, ARefreshIsWalkedOnceWithTheDeltaAndCoveredByAFullPass)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerScanForHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(info, reportFunction, persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
                false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        const char* const ids[] = {"a", "b", "c"};

        for (const auto* id : ids) sink(id, 1, ctx);

        return 3;
    };

    std::vector<std::vector<std::string>> targeted;
    int wholeNode = 0;
    containerScanForHook = [&](const std::vector<std::string>& ids)
    {
        targeted.push_back(ids);
        return static_cast<int>(ids.size());
    };
    containerScanHook = [&](cb_dbsync_row_sink_t, cb_container_status_sink_t, void*)
    {
        ++wholeNode;
        return 0;
    };

    // Nothing changed per container_instances: only the refresh is walked.
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };
    EXPECT_TRUE(module.runContainerBaselinePass(/*delta_only=*/true, {{"a", CB_CLASS_PACKAGES}, {"b", CB_CLASS_PACKAGES}}));
    EXPECT_EQ(targeted, (std::vector<std::vector<std::string>> {{"a", "b"}}));
    EXPECT_EQ(wholeNode, 0);

    // The delta names b and c: one walk, b once.
    targeted.clear();
    containerLifecycleHook = [](cb_lifecycle_sink_t sink, void* ctx)
    {
        const char* const ids[] = {"b", "c"};

        for (const auto* id : ids)
        {
            cb_lifecycle_event_t event {};
            event.container_id = id;
            event.kind = CB_LIFECYCLE_ADDED;
            sink(&event, ctx);
        }

        return 2;
    };
    EXPECT_TRUE(module.runContainerBaselinePass(/*delta_only=*/true, {{"a", CB_CLASS_PACKAGES}, {"b", CB_CLASS_PACKAGES}}));
    EXPECT_EQ(targeted, (std::vector<std::vector<std::string>> {{"a", "b", "c"}}));
    EXPECT_EQ(wholeNode, 0);

    // The delta cannot be served: the whole-node pass walks the refresh too.
    targeted.clear();
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return CB_DELTA_UNAVAILABLE;
    };
    EXPECT_TRUE(module.runContainerBaselinePass(/*delta_only=*/true, {{"a", CB_CLASS_PACKAGES}}));
    EXPECT_TRUE(targeted.empty());
    EXPECT_EQ(wholeNode, 1);

    // A pass that does not run says so, so its caller can keep the request.
    module.m_paused = true;
    EXPECT_FALSE(module.runContainerBaselinePass(/*delta_only=*/true, {{"a", CB_CLASS_PACKAGES}}));
    module.m_paused = false;
    EXPECT_EQ(wholeNode, 1);

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

TEST_F(SyscollectorImpTest, RefreshRequestsCoalesceAndSurviveAPassThatDidNotRun)
{
    auto& module = Syscollector::instance();
    module.m_stopping = false;
    static_cast<void>(module.takeRefreshPending());

    module.requestContainerRefresh({{"a", 1u}, {"b", 1u}});
    module.requestContainerRefresh({{"a", 2u}});
#if defined(__linux__)
    EXPECT_TRUE(module.m_refreshRequested.load());
    const auto taken = module.takeRefreshPending();
    EXPECT_EQ(taken, (ContainerTables {{"a", 3u}, {"b", 1u}})) << "the tables asked for one container add up";
    EXPECT_FALSE(module.m_refreshRequested.load());

    // An empty request is a no-op: it must not raise the flag.
    module.requestContainerRefresh({});
    EXPECT_FALSE(module.m_refreshRequested.load());

    module.restoreRefreshPending(taken);
    EXPECT_TRUE(module.m_refreshRequested.load());
    EXPECT_EQ(module.takeRefreshPending(), taken);

    // A request waits for the scan mutex, so it cannot land between the scan
    // thread's predicate check and its wait; it is recorded once released.
    module.lockScanMutex();
    std::thread requester {[&module] { module.requestContainerRefresh({{"x", 1u}}); }};
    std::this_thread::sleep_for(std::chrono::milliseconds{200});
    EXPECT_FALSE(module.m_refreshRequested.load()) << "blocked while the scan mutex is held";
    module.unlockScanMutex();
    requester.join();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"x", 1u}}));
#else
    EXPECT_TRUE(module.takeRefreshPending().empty()) << "refreshes are Linux-only";
#endif
}

// A refresh of some tables writes those only: the rows of a table it did not
// walk are not read as gone.
TEST_F(SyscollectorImpTest, ATableRefreshLeavesTheContainersOtherTablesAlone)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerScanForTablesHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::pair<Operation_t, std::string>> events;
    module.init(info, reportFunction,
                [&events](const std::string&, Operation_t op, const std::string & index, const std::string&, uint64_t)
    {
        events.emplace_back(op, index);
    },
    logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        sink("c2", 1, ctx);
        return 2;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };

    const auto package = [](const std::string & id, const std::string & name)
    {
        return nlohmann::json {{"container_id", id}, {"name", name}, {"version_", "1"}, {"architecture", "amd64"},
            {"type", "deb"}, {"path", " "}}.dump();
    };
    const auto status = [](cb_container_status_sink_t sink, const char* id, void* ctx)
    {
        cb_container_status_t outcome {};
        outcome.container_id = id;
        sink(&outcome, ctx);
    };

    // The first walk of c1 reads every table.
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t statusSink, void* ctx)
    {
        sink("c1", PROCESSES_TABLE, R"({"container_id":"c1","pid":"123","name":"worker"})", ctx);
        sink("c1", PACKAGES_TABLE, package("c1", "old").c_str(), ctx);
        sink("c1", USERS_TABLE, R"({"container_id":"c1","user_name":"root"})", ctx);
        status(statusSink, "c1", ctx);
        return 1;
    };
    module.runContainerBaselinePass();

    const auto stored = [&](const std::string & table, const std::string & column)
    {
        std::vector<std::string> values;
        auto query = SelectQuery::builder().table(table).columnList({column}).rowFilter("WHERE container_id='c1'").build();
        module.m_spDBSync->selectRows(query.query(), [&](ReturnTypeCallback result, const nlohmann::json & row)
        {
            if (result == SELECTED) values.push_back(row.at(column).get<std::string>());
        });
        return values;
    };
    ASSERT_EQ(stored(PACKAGES_TABLE, "name"), (std::vector<std::string> {"old"}));
    ASSERT_EQ(stored(PROCESSES_TABLE, "name").size(), 1u);
    ASSERT_EQ(stored(USERS_TABLE, "user_name").size(), 1u);

    // A package changed: only that table is asked for and written.
    ContainerTables asked;
    containerScanForTablesHook = [&](const ContainerTables & targets, cb_dbsync_row_sink_t sink,
                                     cb_container_status_sink_t statusSink, void* ctx)
    {
        asked = targets;
        sink("c1", PACKAGES_TABLE, package("c1", "new").c_str(), ctx);
        status(statusSink, "c1", ctx);
        // Rows for a container this walk did not ask for are dropped.
        sink("zzz", PACKAGES_TABLE, package("zzz", "stray").c_str(), ctx);
        status(statusSink, "zzz", ctx);
        return 1;
    };
    events.clear();
    EXPECT_TRUE(module.runContainerBaselinePass(/*delta_only=*/true, {{"c1", CB_CLASS_PACKAGES}}));

    EXPECT_EQ(asked, (ContainerTables {{"c1", CB_CLASS_PACKAGES}}));
    EXPECT_EQ(stored(PACKAGES_TABLE, "name"), (std::vector<std::string> {"new"}));
    EXPECT_EQ(stored(PROCESSES_TABLE, "name").size(), 1u) << "processes were not walked";
    EXPECT_EQ(stored(USERS_TABLE, "user_name").size(), 1u) << "users were not walked";

    for (const auto& event : events)
    {
        if (event.first == OPERATION_DELETE)
        {
            EXPECT_EQ(event.second, "wazuh-states-inventory-packages") << "only the replaced package is deleted";
        }
    }

    auto strays = SelectQuery::builder().table(PACKAGES_TABLE).columnList({"name"}).rowFilter("WHERE container_id='zzz'").build();
    bool strayStored = false;
    module.m_spDBSync->selectRows(strays.query(), [&](ReturnTypeCallback result, const nlohmann::json&)
    {
        strayStored = strayStored || result == SELECTED;
    });
    EXPECT_FALSE(strayStored);

    // A container never walked in full is: its other tables were never seeded.
    EXPECT_TRUE(module.runContainerBaselinePass(/*delta_only=*/true, {{"c2", CB_CLASS_PACKAGES}}));
    EXPECT_EQ(asked, (ContainerTables {{"c2", CB_CLASS_ALL}}));

    // A mask the scanner reads as every table is flushed as every table.
    EXPECT_TRUE(module.runContainerBaselinePass(/*delta_only=*/true, {{"c1", 0u}}));
    EXPECT_EQ(asked, (ContainerTables {{"c1", CB_CLASS_ALL}}));
    EXPECT_TRUE(stored(PROCESSES_TABLE, "name").empty()) << "processes were walked and found gone";
    EXPECT_TRUE(module.runContainerBaselinePass(/*delta_only=*/true, {{"c1", CB_CLASS_PACKAGES | (1u << 8)}}));
    EXPECT_EQ(asked, (ContainerTables {{"c1", CB_CLASS_ALL}}));

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// An incomplete walk reads only some of the rows of a container. The rows it did not read are not gone, and the
// scoped transaction that would find them gone also deletes them when it closes, reported or not.
TEST_F(SyscollectorImpTest, APartialWalkThatReadNothingLeavesEveryStoredRowAndDeletesNothing)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::pair<Operation_t, std::string>> events;
    module.init(info, reportFunction,
                [&events](const std::string&, Operation_t op, const std::string & index, const std::string&, uint64_t)
    {
        events.emplace_back(op, index);
    },
    logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };

    // The container's first walk reads every table.
    bool partial = false;
    bool rows = true;
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t statusSink, void* ctx)
    {
        if (rows)
        {
            sink("c1", PROCESSES_TABLE, R"({"container_id":"c1","pid":"123","name":"worker"})", ctx);
            sink("c1", PACKAGES_TABLE,
                 R"({"container_id":"c1","name":"bash","version_":"1","architecture":"amd64","type":"deb","path":" "})", ctx);
        }

        cb_container_status_t outcome {};
        outcome.container_id = "c1";
        outcome.partial = partial ? 1 : 0;
        statusSink(&outcome, ctx);
        return 1;
    };
    module.runContainerBaselinePass();
    const auto stored = [&](const std::string & table, const std::string & column)
    {
        std::vector<std::string> values;
        auto query = SelectQuery::builder().table(table).columnList({column}).rowFilter("WHERE container_id='c1'").build();
        module.m_spDBSync->selectRows(query.query(), [&](ReturnTypeCallback result, const nlohmann::json & row)
        {
            if (result == SELECTED) values.push_back(row.at(column).get<std::string>());
        });
        std::sort(values.begin(), values.end());
        return values;
    };
    const auto count = [&](Operation_t operation, const std::string & index)
    {
        return std::count(events.begin(), events.end(), std::make_pair(operation, index));
    };
    ASSERT_EQ(stored(PROCESSES_TABLE, "name"), (std::vector<std::string> {"worker"}));
    ASSERT_EQ(stored(PACKAGES_TABLE, "name"), (std::vector<std::string> {"bash"}));

    // A walk that could not look reads no row, and says so.
    rows = false;
    partial = true;
    events.clear();
    module.runContainerBaselinePass();

    EXPECT_EQ(stored(PROCESSES_TABLE, "name"), (std::vector<std::string> {"worker"}));
    EXPECT_EQ(stored(PACKAGES_TABLE, "name"), (std::vector<std::string> {"bash"}));
    EXPECT_EQ(count(OPERATION_DELETE, SYSCOLLECTOR_SYNC_INDEX_PROCESSES), 0);
    EXPECT_EQ(count(OPERATION_DELETE, SYSCOLLECTOR_SYNC_INDEX_PACKAGES), 0);

    // The same walk, complete: the rows are gone, and reported.
    partial = false;
    events.clear();
    module.runContainerBaselinePass();

    EXPECT_TRUE(stored(PROCESSES_TABLE, "name").empty());
    EXPECT_TRUE(stored(PACKAGES_TABLE, "name").empty());
    EXPECT_EQ(count(OPERATION_DELETE, SYSCOLLECTOR_SYNC_INDEX_PROCESSES), 1);
    EXPECT_EQ(count(OPERATION_DELETE, SYSCOLLECTOR_SYNC_INDEX_PACKAGES), 1);

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// A container that shares the host's network namespace has no network rows of its own to report: their absence is
// not a deletion, and the tables that do belong to the container are still swept.
TEST_F(SyscollectorImpTest, AHostScopedNetworkNamespaceKeepsTheStoredPortRows)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::pair<Operation_t, std::string>> events;
    module.init(info, reportFunction,
                [&events](const std::string&, Operation_t op, const std::string & index, const std::string&, uint64_t)
    {
        events.emplace_back(op, index);
    },
    logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };

    bool hostScoped = false;
    bool rows = true;
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t statusSink, void* ctx)
    {
        if (rows)
        {
            sink("c1", PROCESSES_TABLE, R"({"container_id":"c1","pid":"123","name":"worker"})", ctx);
            sink("c1", PORTS_TABLE,
                 R"({"container_id":"c1","file_inode":1,"network_transport":"tcp","source_ip":"0.0.0.0","source_port":80,"process_name":"web"})",
                 ctx);
        }

        cb_container_status_t outcome {};
        outcome.container_id = "c1";
        outcome.netns_host_scoped = hostScoped ? 1 : 0;
        statusSink(&outcome, ctx);
        return 1;
    };
    module.runContainerBaselinePass();
    const auto stored = [&](const std::string & table, const std::string & column)
    {
        std::vector<std::string> values;
        auto query = SelectQuery::builder().table(table).columnList({column}).rowFilter("WHERE container_id='c1'").build();
        module.m_spDBSync->selectRows(query.query(), [&](ReturnTypeCallback result, const nlohmann::json & row)
        {
            if (result == SELECTED) values.push_back(row.at(column).get<std::string>());
        });
        std::sort(values.begin(), values.end());
        return values;
    };
    const auto count = [&](Operation_t operation, const std::string & index)
    {
        return std::count(events.begin(), events.end(), std::make_pair(operation, index));
    };
    ASSERT_EQ(stored(PORTS_TABLE, "process_name"), (std::vector<std::string> {"web"}));
    ASSERT_EQ(stored(PROCESSES_TABLE, "name"), (std::vector<std::string> {"worker"}));

    rows = false;
    hostScoped = true;
    events.clear();
    module.runContainerBaselinePass();

    EXPECT_EQ(stored(PORTS_TABLE, "process_name"), (std::vector<std::string> {"web"})) << "the node's namespace is not read";
    EXPECT_EQ(count(OPERATION_DELETE, SYSCOLLECTOR_SYNC_INDEX_PORTS), 0);
    EXPECT_TRUE(stored(PROCESSES_TABLE, "name").empty()) << "the processes were read and are gone";
    EXPECT_EQ(count(OPERATION_DELETE, SYSCOLLECTOR_SYNC_INDEX_PROCESSES), 1);

    hostScoped = false;
    events.clear();
    module.runContainerBaselinePass();

    EXPECT_TRUE(stored(PORTS_TABLE, "process_name").empty());
    EXPECT_EQ(count(OPERATION_DELETE, SYSCOLLECTOR_SYNC_INDEX_PORTS), 1);

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// The pass keeps two pointers to its own locals for the document-limit bookkeeping. An exception out of the walk
// must not leave them pointing at what is destroyed.
TEST_F(SyscollectorImpTest, APassThatThrowsLeavesNoPointerToItsLocals)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(info, reportFunction, persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
                false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };
    containerScanHook = [](cb_dbsync_row_sink_t, cb_container_status_sink_t, void*) -> int
    {
        throw std::runtime_error("the walk failed");
    };

    ASSERT_EQ(module.m_failedItems, nullptr);
    ASSERT_EQ(module.m_itemsToUpdateSync, nullptr);
    EXPECT_THROW(module.runContainerBaselinePass(), std::runtime_error);
    const bool failedItemsReset = module.m_failedItems == nullptr;
    const bool itemsToUpdateSyncReset = module.m_itemsToUpdateSync == nullptr;
    // Whatever the outcome, later tests must not meet a dangling pointer.
    module.m_failedItems = nullptr;
    module.m_itemsToUpdateSync = nullptr;
    EXPECT_TRUE(failedItemsReset);
    EXPECT_TRUE(itemsToUpdateSyncReset);

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// The same for the full scan, which also keeps those two pointers while it runs.
TEST_F(SyscollectorImpTest, AScanThatThrowsLeavesNoPointerToItsLocals)
{
#ifdef _WIN32
    // An exception thrown from the log function through the scan ends the test process under wine.
    GTEST_SKIP() << "A scan that throws from its log function cannot be run under wine";
#endif
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    bool armed = false;
    module.init(info, reportFunction, persistFunction,
                [&armed](const modules_log_level_t, const std::string & message)
    {
        // Past the point where the scan has handed out the pointers.
        if (armed && message == "Starting evaluation.")
        {
            throw std::runtime_error("the scan failed");
        }
    },
    SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    ASSERT_EQ(module.m_failedItems, nullptr);
    ASSERT_EQ(module.m_itemsToUpdateSync, nullptr);
    armed = true;
    EXPECT_THROW(module.scan(), std::runtime_error);
    armed = false;
    const bool failedItemsReset = module.m_failedItems == nullptr;
    const bool itemsToUpdateSyncReset = module.m_itemsToUpdateSync == nullptr;
    // Whatever the outcome, later tests must not meet a dangling pointer.
    module.m_failedItems = nullptr;
    module.m_itemsToUpdateSync = nullptr;
    EXPECT_TRUE(failedItemsReset);
    EXPECT_TRUE(itemsToUpdateSyncReset);

    module.destroy();
}

// The packages a first, incomplete read left out are not installs when a later read finds them: the packages table is
// seeded quietly until they were read in full, while the container's other tables follow the usual rule from the walk
// that made the container known.
TEST_F(SyscollectorImpTest, APackageListThatWasIncompleteIsSeededQuietlyWhileOtherTablesAlert)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::string> reports;
    module.init(info, [&reports](const std::string & payload)
    {
        reports.push_back(payload);
    },
    persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
    module.m_notify = true;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };

    bool incomplete = true;
    std::vector<std::string> packages;
    std::vector<std::string> processes;
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t statusSink, void* ctx)
    {
        for (const auto& name : packages)
        {
            const auto row = nlohmann::json {{"container_id", "c1"}, {"name", name}, {"version_", "1"},
                {"architecture", "amd64"}, {"type", "deb"}, {"path", " "}}.dump();
            sink("c1", PACKAGES_TABLE, row.c_str(), ctx);
        }

        for (const auto& name : processes)
        {
            const auto row = nlohmann::json {{"container_id", "c1"}, {"pid", name}, {"name", name}}.dump();
            sink("c1", PROCESSES_TABLE, row.c_str(), ctx);
        }

        cb_container_status_t outcome {};
        outcome.container_id = "c1";
        outcome.packages_incomplete = incomplete ? 1 : 0;
        statusSink(&outcome, ctx);
        return 1;
    };
    const auto reported = [&](const std::string & name)
    {
        return std::any_of(reports.begin(), reports.end(), [&](const std::string & report)
        {
            return report.find(name) != std::string::npos;
        });
    };

    packages = {"pkg-first"};
    processes = {"proc-one"};
    module.runContainerBaselinePass();
    EXPECT_TRUE(reports.empty()) << "the container's first walk is quiet";

    // The packages are read in full now, and a package the first walk missed is found, next to a new process.
    incomplete = false;
    packages = {"pkg-first", "pkg-missed"};
    processes = {"proc-one", "proc-two"};
    module.runContainerBaselinePass();
    EXPECT_FALSE(reported("pkg-missed")) << "the package the first walk missed is part of the seed, not an install";
    EXPECT_TRUE(reported("proc-two")) << "the processes of a known container are reported as usual";

    packages = {"pkg-first", "pkg-missed", "pkg-installed-later"};
    module.runContainerBaselinePass();
    EXPECT_TRUE(reported("pkg-installed-later")) << "a package installed after the seed is reported";

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// A gap that is the image's own (a database over the size cap, a damaged one) is found by every walk, so waiting for a
// complete read would keep the container's packages quiet for good: the first walk seeds them, a package installed
// after that is reported, and the rows a gap left out are still never read as removals.
TEST_F(SyscollectorImpTest, APermanentPackageGapSeedsTheContainerSoLaterInstallsAlertAndNothingIsDeleted)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::string> reports;
    module.init(info, [&reports](const std::string & payload)
    {
        reports.push_back(payload);
    },
    persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
    module.m_notify = true;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };

    bool permanent = true;
    std::vector<std::string> packages;
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t statusSink, void* ctx)
    {
        for (const auto& name : packages)
        {
            const auto row = nlohmann::json {{"container_id", "c1"}, {"name", name}, {"version_", "1"},
                {"architecture", "amd64"}, {"type", "deb"}, {"path", " "}}.dump();
            sink("c1", PACKAGES_TABLE, row.c_str(), ctx);
        }

        cb_container_status_t outcome {};
        outcome.container_id = "c1";
        outcome.packages_incomplete = 1;
        outcome.packages_gap_permanent = permanent ? 1 : 0;
        statusSink(&outcome, ctx);
        return 1;
    };
    const auto reported = [&](const std::string & name)
    {
        return std::any_of(reports.begin(), reports.end(), [&](const std::string & report)
        {
            return report.find(name) != std::string::npos;
        });
    };
    const auto stored = [&]()
    {
        std::vector<std::string> values;
        auto query = SelectQuery::builder().table(PACKAGES_TABLE).columnList({"name"}).rowFilter("WHERE container_id='c1'").build();
        module.m_spDBSync->selectRows(query.query(), [&](ReturnTypeCallback result, const nlohmann::json & row)
        {
            if (result == SELECTED) values.push_back(row.at("name").get<std::string>());
        });
        std::sort(values.begin(), values.end());
        return values;
    };

    packages = {"pkg-first"};
    module.runContainerBaselinePass();
    EXPECT_TRUE(reports.empty()) << "the container's first walk is quiet";

    packages = {"pkg-first", "pkg-installed-later"};
    module.runContainerBaselinePass();
    EXPECT_TRUE(reported("pkg-installed-later")) << "the gap is permanent, so the first walk was the seed";

    // Deletions stay suppressed while the read is incomplete.
    packages = {"pkg-first"};
    module.runContainerBaselinePass();
    EXPECT_EQ(stored(), (std::vector<std::string> {"pkg-first", "pkg-installed-later"})) << "a gap deletes nothing";

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// The packages a permanent gap left out are not installs when a later read finds them: after a gap-seeded state the reads
// are quiet (a read with another transient gap included) until a complete one, and the walk after that alerts as usual.
TEST_F(SyscollectorImpTest, TheReadsAfterAPermanentPackageGapAreQuietUntilACompleteOne)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::string> reports;
    module.init(info, [&reports](const std::string & payload)
    {
        reports.push_back(payload);
    },
    persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
    module.m_notify = true;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };

    bool permanent = true;
    bool incomplete = true;
    std::vector<std::string> packages;
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t statusSink, void* ctx)
    {
        for (const auto& name : packages)
        {
            const auto row = nlohmann::json {{"container_id", "c1"}, {"name", name}, {"version_", "1"},
                {"architecture", "amd64"}, {"type", "deb"}, {"path", " "}}.dump();
            sink("c1", PACKAGES_TABLE, row.c_str(), ctx);
        }

        cb_container_status_t outcome {};
        outcome.container_id = "c1";
        outcome.packages_incomplete = incomplete ? 1 : 0;
        outcome.packages_gap_permanent = permanent ? 1 : 0;
        statusSink(&outcome, ctx);
        return 1;
    };
    const auto reported = [&](const std::string & name)
    {
        return std::any_of(reports.begin(), reports.end(), [&](const std::string & report)
        {
            return report.find(name) != std::string::npos;
        });
    };

    packages = {"pkg-first"};
    module.runContainerBaselinePass();
    EXPECT_TRUE(reports.empty()) << "the container's first walk is quiet";

    packages = {"pkg-first", "pkg-installed-later"};
    module.runContainerBaselinePass();
    EXPECT_TRUE(reported("pkg-installed-later")) << "with the gap still there, an install alerts";
    reports.clear();

    // A read with another gap, one that may pass, sees packages the seed lacked: still no installs.
    permanent = false;
    incomplete = true;
    packages = {"pkg-first", "pkg-installed-later", "pkg-left-out-0"};
    module.runContainerBaselinePass();
    EXPECT_FALSE(reported("pkg-left-out-0")) << "a read with a transient gap does not end the seed";

    // The gap is gone and the read is complete: it finds packages the gapped reads left out.
    incomplete = false;
    packages = {"pkg-first", "pkg-installed-later", "pkg-left-out-0", "pkg-left-out-1", "pkg-left-out-2", "pkg-left-out-3"};
    module.runContainerBaselinePass();
    EXPECT_FALSE(reported("pkg-left-out-1")) << "the first complete read after the gap is part of the seed";
    EXPECT_FALSE(reported("pkg-left-out-3"));

    packages.push_back("pkg-installed-after");
    module.runContainerBaselinePass();
    EXPECT_TRUE(reported("pkg-installed-after")) << "the walk after that alerts as usual";
    EXPECT_TRUE(module.m_packagesGapSeededContainerIds.empty());

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// A package database that never reads in full (a damaged one, an unreadable root) must not silence the rest of the
// container: its other tables alert from the second walk, as they did before packages were seeded apart.
TEST_F(SyscollectorImpTest, AContainerWhosePackagesNeverReadInFullStillAlertsOnItsOtherTables)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::string> reports;
    module.init(info, [&reports](const std::string & payload)
    {
        reports.push_back(payload);
    },
    persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
    module.m_notify = true;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };

    std::vector<std::string> processes;
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t statusSink, void* ctx)
    {
        for (const auto& name : processes)
        {
            const auto row = nlohmann::json {{"container_id", "c1"}, {"pid", name}, {"name", name}}.dump();
            sink("c1", PROCESSES_TABLE, row.c_str(), ctx);
        }

        cb_container_status_t outcome {};
        outcome.container_id = "c1";
        outcome.packages_incomplete = 1;
        statusSink(&outcome, ctx);
        return 1;
    };

    processes = {"proc-one"};
    module.runContainerBaselinePass();
    EXPECT_TRUE(reports.empty());

    processes = {"proc-one", "proc-two"};
    module.runContainerBaselinePass();
    EXPECT_FALSE(reports.empty()) << "a process of a container whose packages never read in full is still reported";

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// A row the database refuses on the path of an incomplete walk is an error of that row's table: it is logged, and
// the rest of the pass, other tables included, goes on.
TEST_F(SyscollectorImpTest, ARowTheDatabaseRefusesOnAnIncompleteWalkDoesNotStopThePass)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::pair<modules_log_level_t, std::string>> logs;
    module.init(info, reportFunction, persistFunction,
                [&logs](const modules_log_level_t level, const std::string & message)
    {
        logs.emplace_back(level, message);
    },
    SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };
    containerScanHook = [](cb_dbsync_row_sink_t sink, cb_container_status_sink_t statusSink, void* ctx)
    {
        // No primary key: the table cannot store it.
        sink("c1", PROCESSES_TABLE, R"({"container_id":"c1","name":"nameless"})", ctx);
        sink("c1", USERS_TABLE, R"({"container_id":"c1","user_name":"root"})", ctx);
        cb_container_status_t outcome {};
        outcome.container_id = "c1";
        outcome.partial = 1;
        statusSink(&outcome, ctx);
        return 1;
    };

    EXPECT_NO_THROW(module.runContainerBaselinePass());

    const auto stored = [&](const std::string & table, const std::string & column)
    {
        std::vector<std::string> values;
        auto query = SelectQuery::builder().table(table).columnList({column}).rowFilter("WHERE container_id='c1'").build();
        module.m_spDBSync->selectRows(query.query(), [&](ReturnTypeCallback result, const nlohmann::json & row)
        {
            if (result == SELECTED) values.push_back(row.at(column).get<std::string>());
        });
        return values;
    };
    EXPECT_EQ(stored(USERS_TABLE, "user_name"), (std::vector<std::string> {"root"})) << "the other table is still written";
    EXPECT_TRUE(stored(PROCESSES_TABLE, "name").empty());
    EXPECT_TRUE(std::any_of(logs.begin(), logs.end(), [](const auto & log)
    {
        return log.first == LOG_ERROR && log.second.find("Could not write the dbsync_processes rows") != std::string::npos;
    }));

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// A package database that could not be read in full yields no rows, which is
// not "the packages were removed". The flag suppresses the deletion for that
// table of that container alone.
TEST_F(SyscollectorImpTest, APackageDatabaseThatWasNotReadInFullDoesNotDeleteStoredPackages)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::pair<Operation_t, std::string>> events;
    module.init(info, reportFunction,
                [&events](const std::string&, Operation_t op, const std::string & index, const std::string&, uint64_t)
    {
        events.emplace_back(op, index);
    },
    logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };

    const auto package = [](const std::string & name)
    {
        return nlohmann::json {{"container_id", "c1"}, {"name", name}, {"version_", "1"}, {"architecture", "amd64"},
            {"type", "deb"}, {"path", " "}}.dump();
    };

    // The container's first walk reads every table.
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t statusSink, void* ctx)
    {
        sink("c1", PROCESSES_TABLE, R"({"container_id":"c1","pid":"123","name":"worker"})", ctx);
        sink("c1", PACKAGES_TABLE, package("bash").c_str(), ctx);
        cb_container_status_t outcome {};
        outcome.container_id = "c1";
        statusSink(&outcome, ctx);
        return 1;
    };
    module.runContainerBaselinePass();

    const auto stored = [&](const std::string & table, const std::string & column)
    {
        std::vector<std::string> values;
        auto query = SelectQuery::builder().table(table).columnList({column}).rowFilter("WHERE container_id='c1'").build();
        module.m_spDBSync->selectRows(query.query(), [&](ReturnTypeCallback result, const nlohmann::json & row)
        {
            if (result == SELECTED) values.push_back(row.at(column).get<std::string>());
        });
        return values;
    };
    const auto packageDeletes = [&]()
    {
        return std::count(events.begin(), events.end(),
                          std::make_pair(OPERATION_DELETE, std::string {"wazuh-states-inventory-packages"}));
    };
    ASSERT_EQ(stored(PACKAGES_TABLE, "name"), (std::vector<std::string> {"bash"}));
    ASSERT_EQ(stored(PROCESSES_TABLE, "name"), (std::vector<std::string> {"worker"}));

    // The next walk reads no package and no process. The package database was not read in full: its rows stay,
    // and the processes, which were read, are swept.
    bool packagesIncomplete = true;
    containerScanHook = [&](cb_dbsync_row_sink_t, cb_container_status_sink_t statusSink, void* ctx)
    {
        cb_container_status_t outcome {};
        outcome.container_id = "c1";
        outcome.packages_incomplete = packagesIncomplete ? 1 : 0;
        statusSink(&outcome, ctx);
        return 1;
    };
    events.clear();
    module.runContainerBaselinePass();

    EXPECT_EQ(stored(PACKAGES_TABLE, "name"), (std::vector<std::string> {"bash"})) << "the failed read deletes nothing";
    EXPECT_EQ(packageDeletes(), 0);
    EXPECT_TRUE(stored(PROCESSES_TABLE, "name").empty()) << "the flag is per table: processes are still swept";

    // The same walk with the database read in full and empty: the packages are gone.
    packagesIncomplete = false;
    events.clear();
    module.runContainerBaselinePass();

    EXPECT_TRUE(stored(PACKAGES_TABLE, "name").empty());
    EXPECT_EQ(packageDeletes(), 1);

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

// An incomplete walk still writes what it read: a new package is created, a changed one modified, an unchanged one
// reported by nothing, and a package it did not read stays.
TEST_F(SyscollectorImpTest, AnIncompleteWalkStillCreatesAndModifiesWhatItReadAndKeepsTheRest)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<std::pair<Operation_t, std::string>> events;
    module.init(info, reportFunction,
                [&events](const std::string&, Operation_t op, const std::string & index, const std::string&, uint64_t)
    {
        events.emplace_back(op, index);
    },
    logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;

    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("c1", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };

    const auto package = [](const std::string & name, const std::string & description)
    {
        return nlohmann::json {{"container_id", "c1"}, {"name", name}, {"version_", "1"}, {"architecture", "amd64"},
            {"type", "deb"}, {"path", " "}, {"description", description}}.dump();
    };

    bool incomplete = false;
    std::vector<std::pair<std::string, std::string>> walk;
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t statusSink, void* ctx)
    {
        for (const auto& entry : walk)
        {
            sink("c1", PACKAGES_TABLE, package(entry.first, entry.second).c_str(), ctx);
        }

        cb_container_status_t outcome {};
        outcome.container_id = "c1";
        outcome.packages_incomplete = incomplete ? 1 : 0;
        statusSink(&outcome, ctx);
        return 1;
    };
    const auto stored = [&](const std::string & table, const std::string & column)
    {
        std::vector<std::string> values;
        auto query = SelectQuery::builder().table(table).columnList({column}).rowFilter("WHERE container_id='c1'").build();
        module.m_spDBSync->selectRows(query.query(), [&](ReturnTypeCallback result, const nlohmann::json & row)
        {
            if (result == SELECTED) values.push_back(row.at(column).get<std::string>());
        });
        std::sort(values.begin(), values.end());
        return values;
    };
    const auto count = [&](Operation_t operation, const std::string & index)
    {
        return std::count(events.begin(), events.end(), std::make_pair(operation, index));
    };

    walk = {{"unchanged", "same"}, {"changed", "before"}, {"untouched", "same"}};
    module.runContainerBaselinePass();
    ASSERT_EQ(stored(PACKAGES_TABLE, "name"), (std::vector<std::string> {"changed", "unchanged", "untouched"}));

    // The package database could not be read in full: "untouched" is not in it, and is not gone.
    incomplete = true;
    walk = {{"unchanged", "same"}, {"changed", "after"}, {"new", "fresh"}};
    events.clear();
    module.runContainerBaselinePass();

    EXPECT_EQ(stored(PACKAGES_TABLE, "name"), (std::vector<std::string> {"changed", "new", "unchanged", "untouched"}));
    EXPECT_EQ(stored(PACKAGES_TABLE, "description"), (std::vector<std::string> {"after", "fresh", "same", "same"}));
    EXPECT_EQ(count(OPERATION_CREATE, SYSCOLLECTOR_SYNC_INDEX_PACKAGES), 1);
    EXPECT_EQ(count(OPERATION_MODIFY, SYSCOLLECTOR_SYNC_INDEX_PACKAGES), 1);
    EXPECT_EQ(count(OPERATION_DELETE, SYSCOLLECTOR_SYNC_INDEX_PACKAGES), 0);
    EXPECT_EQ(events.size(), 2u) << "the unchanged package reports nothing";

    module.destroy();
    module.m_containerRowsPurged = false;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

#if defined(__linux__)
namespace
{
    struct RefreshRun
    {
        std::vector<std::vector<std::string>> targeted;
        std::vector<std::vector<std::string>> targetedWhilePaused;
        int wholeNode {0};
    };

    // Starts the scan loop with nothing scheduled inside the test's lifetime
    // (100 s intervals, no scan on start), so any container pass observed was
    // caused by the request.
    RefreshRun RunRefreshScenario(unsigned int containerInterval, bool pauseFirst)
    {
        struct ResetHooks
        {
            ~ResetHooks()
            {
                containerScanHook = {};
                containerScanForHook = {};
                containerListHook = {};
                containerLifecycleHook = {};
            }
        } resetHooks;

        // Owned by the hooks too: they are globals, and must not point at this frame.
        struct Shared
        {
            std::mutex mutex;
            RefreshRun run;
        };
        const auto shared = std::make_shared<Shared>();

        containerListHook = [](cb_container_id_sink_t sink, void* ctx)
        {
            const char* const ids[] = {"abc", "def"};

            for (const auto* id : ids) sink(id, 1, ctx);

            return 2;
        };
        containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
        {
            return 0;
        };
        containerScanForHook = [shared](const std::vector<std::string>& ids)
        {
            std::lock_guard<std::mutex> lock(shared->mutex);
            shared->run.targeted.push_back(ids);
            return static_cast<int>(ids.size());
        };
        containerScanHook = [shared](cb_dbsync_row_sink_t, cb_container_status_sink_t, void*)
        {
            std::lock_guard<std::mutex> lock(shared->mutex);
            ++shared->run.wholeNode;
            return 0;
        };

        const auto info = std::make_shared<MockSysInfo>();
        EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());

        // init() here, start() on the worker: a request made before init()
        // would be cleared by it, and the test would prove nothing.
        Syscollector::instance().init(info, reportFunction, persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "",
                                      100, false, false, false, false, false, false, false, false, false, false, false,
                                      false, false, false, true, containerInterval);

        std::thread worker {[] { Syscollector::instance().start(); }};
        std::this_thread::sleep_for(std::chrono::seconds{2});

        if (pauseFirst)
        {
            static_cast<void>(Syscollector::instance().query(R"({"command":"pause"})"));
            Syscollector::instance().requestContainerRefresh({{"abc", CB_CLASS_PACKAGES}, {"def", CB_CLASS_PACKAGES}});
            std::this_thread::sleep_for(std::chrono::seconds{2});
            {
                std::lock_guard<std::mutex> lock(shared->mutex);
                shared->run.targetedWhilePaused = shared->run.targeted;
            }
            static_cast<void>(Syscollector::instance().query(R"({"command":"resume"})"));
        }
        else
        {
            Syscollector::instance().requestContainerRefresh({{"abc", CB_CLASS_PACKAGES}, {"def", CB_CLASS_PACKAGES}});
        }

        std::this_thread::sleep_for(std::chrono::seconds{3});
        Syscollector::instance().destroy();

        if (worker.joinable())
        {
            worker.join();
        }

        std::lock_guard<std::mutex> lock(shared->mutex);
        return shared->run;
    }
} // namespace
#endif

TEST_F(SyscollectorImpTest, aRefreshRequestIsServedOnTheCoupledCadence)
{
#ifndef __linux__
    GTEST_SKIP() << "The container baseline pass is Linux-only";
#else
    const auto run = RunRefreshScenario(/*containerInterval=*/0, /*pauseFirst=*/false);

    EXPECT_EQ(run.targeted, (std::vector<std::vector<std::string>> {{"abc", "def"}}));
    EXPECT_EQ(run.wholeNode, 0) << "a refresh must re-walk what it names, not the node";
#endif
}

TEST_F(SyscollectorImpTest, aRefreshRequestIsServedOnTheIndependentCadence)
{
#ifndef __linux__
    GTEST_SKIP() << "The container baseline pass is Linux-only";
#else
    const auto run = RunRefreshScenario(/*containerInterval=*/100, /*pauseFirst=*/false);

    EXPECT_EQ(run.targeted, (std::vector<std::vector<std::string>> {{"abc", "def"}}));
    EXPECT_EQ(run.wholeNode, 0);
#endif
}

TEST_F(SyscollectorImpTest, aRefreshRequestedWhilePausedRunsAfterResume)
{
#ifndef __linux__
    GTEST_SKIP() << "The container baseline pass is Linux-only";
#else
    const auto run = RunRefreshScenario(/*containerInterval=*/0, /*pauseFirst=*/true);

    EXPECT_TRUE(run.targetedWhilePaused.empty()) << "a paused module must not walk";
    EXPECT_EQ(run.targeted, (std::vector<std::vector<std::string>> {{"abc", "def"}}))
            << "the request has to survive the pause rather than wait out an interval";
#endif
}

namespace
{
    /// Processes the freshness code sees as running, by pid.
    struct FakeProcesses
    {
        std::mutex mutex;
        std::map<int, std::uint64_t> running;

        void set(int pid, std::uint64_t startTime)
        {
            std::lock_guard<std::mutex> lock(mutex);
            running[pid] = startTime;
        }

        void exit(int pid)
        {
            std::lock_guard<std::mutex> lock(mutex);
            running.erase(pid);
        }

        std::optional<std::uint64_t> startTime(int pid)
        {
            std::lock_guard<std::mutex> lock(mutex);
            const auto it = running.find(pid);
            return it == running.end() ? std::nullopt : std::optional<std::uint64_t> {it->second};
        }
    };

    // Far after any fake start time, so no event reads as a reused pid.
    constexpr std::uint64_t LATE_EVENT_NS {1000000000000000ULL};
} // namespace

// A lock event makes its process a holder; the container is requested when a
// holder exits, and no other file event counts.
TEST_F(SyscollectorImpTest, AFreshnessTickRequestsAContainerOnceItsLockHoldersExit)
{
#if defined(__linux__)
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(info, reportFunction, persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
                false, false, false, false, true, false, false, false, false, false, false, false, false, false,
                true, 0);
    static_cast<void>(module.takeRefreshPending());

    // What a package transaction can change.
    constexpr unsigned PKG = CB_CLASS_PACKAGES | CB_CLASS_SERVICES;

    auto processes = std::make_shared<FakeProcesses>();
    module.m_processStartTime = [processes](int pid)
    {
        return processes->startTime(pid);
    };

    processes->set(10, 1);
    module.noteContainerFileEvent("abc", "/var/lib/dpkg/lock-frontend", 10, LATE_EVENT_NS);
    module.noteContainerFileEvent("def", "/var/lib/dpkg/status", 11, LATE_EVENT_NS);
    module.noteContainerFileEvent("ghi", "/var/lib/rpm/.rpm.lock", 12, LATE_EVENT_NS);

    module.freshnessTick();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"ghi", PKG}}))
            << "ghi's process had already exited; abc's still runs; def's file is not a lock";

    processes->exit(10);
    module.freshnessTick();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"abc", PKG}}));

    // apt-get (40) runs dpkg (41), which opens only dpkg's lock, not a watched
    // one: only apt-get's exit counts. An install beside it (50) is reported
    // when it ends, apt-get still running.
    processes->set(40, 4);
    processes->set(41, 4);
    processes->set(50, 4);
    module.noteContainerFileEvent("mno", "/var/lib/dpkg/lock-frontend", 40, LATE_EVENT_NS);
    module.noteContainerFileEvent("mno", "/var/lib/dpkg/lock", 41, LATE_EVENT_NS);
    module.noteContainerFileEvent("mno", "/lib/apk/db/lock", 50, LATE_EVENT_NS);
    processes->exit(41);
    module.freshnessTick();
    EXPECT_TRUE(module.takeRefreshPending().empty()) << "a dpkg run inside apt-get";
    processes->exit(50);
    module.freshnessTick();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"mno", PKG}}));
    processes->exit(40);
    module.freshnessTick();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"mno", PKG}}));

    // A process younger than its event took a dead holder's pid.
    processes->set(20, 5);
    module.noteContainerFileEvent("abc", "/var/lib/dpkg/lock-frontend", 20, 0);
    module.freshnessTick();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"abc", PKG}}));

    // Changes we may have missed the lock of: every table, at once.
    module.noteContainerChanged("xyz");
    module.freshnessTick();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"xyz", CB_CLASS_ALL}}));
    module.freshnessTick();
    EXPECT_TRUE(module.takeRefreshPending().empty()) << "once";

    // Once admission is known, a refused container is dropped.
    module.setFreshnessAdmission({"abc"});
    module.noteContainerFileEvent("jkl", "/var/lib/dpkg/lock-frontend", 30, LATE_EVENT_NS);
    module.freshnessTick();
    EXPECT_TRUE(module.takeRefreshPending().empty());

    // Syscollector's own verdict is what reaches it.
    module.setAdmittedContainers({{"abc", true}, {"jkl", false}}, true);
    module.noteContainerFileEvent("jkl", "/var/lib/dpkg/lock-frontend", 31, LATE_EVENT_NS);
    module.freshnessTick();
    EXPECT_TRUE(module.takeRefreshPending().empty());

    module.destroy();
    module.m_processStartTime = processStartTime;
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_globalReconcilePending = false;
    module.m_containerAdmissionWithholding = false;
#else
    GTEST_SKIP() << "Container freshness is Linux-only";
#endif
}

TEST_F(SyscollectorImpTest, TheFreshnessThreadWalksAContainerOnceItsLockHolderExits)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerScanForHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;

    std::mutex walkedMutex;
    std::vector<std::vector<std::string>> walked;
    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("abc", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };
    containerScanForHook = [&](const std::vector<std::string>& ids)
    {
        std::lock_guard<std::mutex> lock(walkedMutex);
        walked.push_back(ids);
        return static_cast<int>(ids.size());
    };
    containerScanHook = [](cb_dbsync_row_sink_t, cb_container_status_sink_t, void*)
    {
        return 0;
    };

    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(info, reportFunction, persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 100,
                false, false, false, false, true, false, false, false, false, false, false, false, false, false,
                true, 100);
    auto processes = std::make_shared<FakeProcesses>();
    module.m_processStartTime = [processes](int pid)
    {
        return processes->startTime(pid);
    };
    // With no holders the thread sleeps: a lock event has to start the busy ticks itself.
    module.m_freshnessBusyTick = std::chrono::milliseconds{50};
    // No real eBPF engine in a unit test; the poller has tests of its own.
    module.m_freshnessPollerEnabled = false;

    std::thread worker {[] { Syscollector::instance().start(); }};
    std::this_thread::sleep_for(std::chrono::seconds{1});
    {
        std::lock_guard<std::mutex> lock(walkedMutex);
        walked.clear(); // the start-up pass
    }

    processes->set(10, 1);
    module.noteContainerFileEvent("abc", "/var/lib/dpkg/lock-frontend", 10, LATE_EVENT_NS);
    std::this_thread::sleep_for(std::chrono::milliseconds{500});
    {
        std::lock_guard<std::mutex> lock(walkedMutex);
        EXPECT_TRUE(walked.empty()) << "not while the holder runs";
    }

    processes->exit(10);
    std::this_thread::sleep_for(std::chrono::milliseconds{700});
    module.destroy();

    if (worker.joinable())
    {
        worker.join();
    }

    std::lock_guard<std::mutex> lock(walkedMutex);
    EXPECT_EQ(walked, (std::vector<std::vector<std::string>> {{"abc"}})) << "within a busy tick of the exit";
    module.m_freshnessPollerEnabled = true;
    module.m_freshnessBusyTick = std::chrono::milliseconds{250};
    module.m_processStartTime = processStartTime;
#else
    GTEST_SKIP() << "Container freshness is Linux-only";
#endif
}

// An account file event asks for the container's users and groups once its
// wait ends, also while a package install runs.
TEST_F(SyscollectorImpTest, AnAccountFileChangeIsRequestedOnceItsWaitEnds)
{
#if defined(__linux__)
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.m_freshnessFileWait = std::chrono::milliseconds{100};
    module.init(info, reportFunction, persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 3600,
                false, false, false, false, true, false, false, false, false, false, true, false, false, false,
                true, 0);
    static_cast<void>(module.takeRefreshPending());

    auto processes = std::make_shared<FakeProcesses>();
    module.m_processStartTime = [processes](int pid)
    {
        return processes->startTime(pid);
    };

    module.noteContainerFileEvent("abc", "/etc/passwd", 10, LATE_EVENT_NS);
    module.noteContainerFileEvent("def", "/home/x/passwd", 11, LATE_EVENT_NS);
    module.freshnessTick();
    EXPECT_TRUE(module.takeRefreshPending().empty()) << "the change may not be final yet";

    std::this_thread::sleep_for(std::chrono::milliseconds{150});
    module.freshnessTick();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"abc", CB_CLASS_ACCOUNTS}}))
            << "def's file is not /etc/passwd";
    module.freshnessTick();
    EXPECT_TRUE(module.takeRefreshPending().empty()) << "once";

    // A group added by a package's install script is read while apt runs; the
    // install's end reads the packages.
    processes->set(20, 2);
    module.noteContainerFileEvent("mno", "/var/lib/dpkg/lock-frontend", 20, LATE_EVENT_NS);
    module.noteContainerFileEvent("mno", "/etc/group", 21, LATE_EVENT_NS);
    std::this_thread::sleep_for(std::chrono::milliseconds{150});
    module.freshnessTick();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"mno", CB_CLASS_ACCOUNTS}}));
    processes->exit(20);
    module.freshnessTick();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"mno", CB_CLASS_PACKAGES | CB_CLASS_SERVICES}}));

    // The system record's file, through the link /etc/os-release usually is.
    module.noteContainerFileEvent("pqr", "/usr/lib/os-release", 30, LATE_EVENT_NS);
    std::this_thread::sleep_for(std::chrono::milliseconds{150});
    module.freshnessTick();
    EXPECT_EQ(module.takeRefreshPending(), (ContainerTables {{"pqr", CB_CLASS_OS}}));

    module.destroy();
    module.m_processStartTime = processStartTime;
    module.m_freshnessFileWait = std::chrono::seconds{2};
#else
    GTEST_SKIP() << "Container freshness is Linux-only";
#endif
}

TEST_F(SyscollectorImpTest, TheFreshnessThreadWalksAContainerOnceItsAccountWaitEnds)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerScanForHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
        }
    } resetHooks;

    std::mutex walkedMutex;
    std::vector<std::vector<std::string>> walked;
    containerListHook = [](cb_container_id_sink_t sink, void* ctx)
    {
        sink("abc", 1, ctx);
        return 1;
    };
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };
    containerScanForHook = [&](const std::vector<std::string>& ids)
    {
        std::lock_guard<std::mutex> lock(walkedMutex);
        walked.push_back(ids);
        return static_cast<int>(ids.size());
    };
    containerScanHook = [](cb_dbsync_row_sink_t, cb_container_status_sink_t, void*)
    {
        return 0;
    };

    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    // With no holders the thread sleeps until the wait ends.
    module.m_freshnessFileWait = std::chrono::milliseconds{300};
    module.init(info, reportFunction, persistFunction, logFunction, SYSCOLLECTOR_DB_PATH, "", "", 100,
                false, false, false, false, false, false, false, false, false, false, true, false, false, false,
                true, 100);
    // No real eBPF engine in a unit test; the poller has tests of its own.
    module.m_freshnessPollerEnabled = false;

    std::thread worker {[] { Syscollector::instance().start(); }};
    std::this_thread::sleep_for(std::chrono::seconds{1});
    {
        std::lock_guard<std::mutex> lock(walkedMutex);
        walked.clear(); // the start-up pass
    }

    module.noteContainerFileEvent("abc", "/etc/passwd", 10, LATE_EVENT_NS);
    std::this_thread::sleep_for(std::chrono::milliseconds{150});
    {
        std::lock_guard<std::mutex> lock(walkedMutex);
        EXPECT_TRUE(walked.empty()) << "not before the wait ends";
    }

    std::this_thread::sleep_for(std::chrono::milliseconds{550});
    module.destroy();

    if (worker.joinable())
    {
        worker.join();
    }

    std::lock_guard<std::mutex> lock(walkedMutex);
    EXPECT_EQ(walked, (std::vector<std::vector<std::string>> {{"abc"}}));
    module.m_freshnessPollerEnabled = true;
    module.m_freshnessFileWait = std::chrono::seconds{2};
#else
    GTEST_SKIP() << "Container freshness is Linux-only";
#endif
}

// The window after the connector restarts, in which it
// has a verdict coming but has not reached it.
//
// The reply then carries no per-container decision at all, and the `synced`
// flag the id sink receives is the default that stands in for one -- which is
// "admitted", deliberately, so a connector too old to decide keeps everything
// reporting. Recording that default set m_admissionKnown against a verdict
// nobody made: the containers the cap had pushed out were promoted, their
// documents created on the manager, and settlement retracted them seconds
// later.
TEST_F(SyscollectorImpTest, APendingVerdictLeavesTheStoredAdmissionAlone)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerLifecycleHook = {};
            containerListComplete = true;
            containerUnkeyedIds.clear();
            containerUnkeyedRefused.clear();
            containerUnkeyedKnown = true;
            containerAdmissionPending = false;
            containerSourcesPending = false;
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    std::vector<Operation_t> events;
    LogCapture logCapture;
    module.init(
        info,
        reportFunction,
        [&events](const std::string&, Operation_t op, const std::string&, const std::string&, uint64_t)
    {
        events.push_back(op);
    },
    [&logCapture](modules_log_level_t level, const std::string & log)
    {
        logCapture.capture(level, log);
    },
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_containerDocumentCounts.clear();

    // See LoweringTheCapRetractsOnADeltaTickThatRewalksNothing: the singleton's
    // neighbours empty this map in their teardown and promotion iterates it, so
    // leaving it to init() makes the sync assertions depend on run order.
    module.m_containerDocumentLimits[SYSCOLLECTOR_SYNC_INDEX_PROCESSES] = 0;
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerCleanupDeferralLogged = false;

    std::map<std::string, bool> admitted = {{"a", true}, {"b", true}};
    const std::set<std::string> scanned = {"a", "b"};
    containerListHook = [&](cb_container_id_sink_t sink, void* ctx)
    {
        for (const auto& [id, allowed] : admitted) sink(id.c_str(), allowed, ctx);

        return static_cast<int>(admitted.size());
    };
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t status, void* ctx)
    {
        for (const auto& id : scanned)
        {
            const nlohmann::json row = {{"container_id", id}, {"pid", "123"}, {"name", "worker"}};
            sink(id.c_str(), PROCESSES_TABLE, row.dump().c_str(), ctx);
            cb_container_status_t outcome {};
            outcome.container_id = id.c_str();
            status(&outcome, ctx);
        }

        return static_cast<int>(scanned.size());
    };
    auto flags = [&]()
    {
        std::map<std::string, int> rows;
        auto query = SelectQuery::builder().table(PROCESSES_TABLE).columnList({"container_id", "sync"}).build();
        module.m_spDBSync->selectRows(query.query(),
                                      [&](ReturnTypeCallback, const nlohmann::json & row)
        {
            rows[row.at("container_id").get<std::string>()] = row.at("sync").get<int>();
        });
        return rows;
    };

    module.runContainerBaselinePass();
    ASSERT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 1}}));

    // The operator lowers containers.synced_limit and b is pushed out.
    admitted["b"] = false;
    module.runContainerBaselinePass();
    ASSERT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}}));
    ASSERT_EQ(module.m_admittedContainers.count("b"), 0u);

    // Now the connector restarts. Its store has not settled, so it sends no
    // verdict -- and every container arrives carrying the default that stands
    // in for one. Without the pending flag this reads as "b is admitted again".
    containerAdmissionPending = true;
    admitted["b"] = true;
    events.clear();

    logCapture.clear();
    module.runContainerBaselinePass();

    // A settling connector forces `complete` and `unkeyed_known` to 0, which is
    // indistinguishable from a connector too old to report what it could not
    // key -- and that one deserves a warning while this one does not. Warning
    // on every agent restart is what taught operators to ignore it.
    EXPECT_FALSE(logCapture.contains(LOG_WARNING, "could not identify"))
            << "a connector that is merely settling is not a version mismatch";

    EXPECT_EQ(module.m_admittedContainers.count("b"), 0u)
            << "a default is not a decision; the stored refusal stands";
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}}))
            << "so b's documents are never re-created, and never retracted again a moment later";
    EXPECT_EQ(std::count(events.begin(), events.end(), OPERATION_CREATE), 0)
            << "nothing moves on the manager while the verdict is pending";

    // ...and when the connector settles, the real verdict is applied in full.
    // Freezing is for the window, not a new policy.
    containerAdmissionPending = false;
    module.runContainerBaselinePass();

    EXPECT_EQ(module.m_admittedContainers.count("b"), 1u);
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 1}}));

    // THE CASE THAT ACTUALLY HAPPENS. Everything above restarts the connector
    // while this module keeps running, which cannot occur: syscollector and
    // container_instances are both wmodules and share wazuh-modulesd, so the
    // restart that makes the connector settle restarts this module too.
    //
    // Model that: the latch and the admitted set go back to their fresh-process
    // values while the ROWS stay exactly as the previous run left them, which
    // is what the local database does across a restart. Push "b" out first so
    // there is a refusal worth preserving.
    admitted["b"] = false;
    module.runContainerBaselinePass();
    ASSERT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}}));

    module.m_admissionKnown = false;
    module.m_admittedContainers.clear();
    module.m_admissionPending = false;
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionReconciled = false;

    // The connector is settling, and says so. Every container arrives carrying
    // the default that stands in for a verdict, which is "admitted".
    containerAdmissionPending = true;
    admitted["b"] = true;
    events.clear();

    module.runContainerBaselinePass();

    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}}))
            << "b's refusal was recorded in the rows, and a fresh process must not undo it on a default";
    EXPECT_EQ(std::count(events.begin(), events.end(), OPERATION_CREATE), 0)
            << "nothing may be re-created on the manager only to be deleted again when the verdict lands";
    EXPECT_FALSE(module.m_admissionKnown) << "pending is not a verdict and must not set the latch";

    // And the settling connector reaching its verdict applies it normally.
    containerAdmissionPending = false;
    module.runContainerBaselinePass();
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 1}}));

    // The window BEFORE the first poll, which is wider than the pending one and
    // was open for the same reason. The host scan's tail promotes container
    // scope too, so a host scan landing before the first container pass used to
    // promote last run's refused rows while this module had heard nothing at
    // all. Nothing has been heard here: no latch, no pending flag.
    admitted["b"] = false;
    module.runContainerBaselinePass();
    ASSERT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}}));

    module.m_admissionKnown = false;
    module.m_admittedContainers.clear();
    module.m_admissionPending = false;
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionReconciled = false;
    events.clear();

    module.promoteItemsAfterScan();

    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"b", 0}}))
            << "a verdict is expected, so an unheard one is not a licence to promote";
    EXPECT_EQ(std::count(events.begin(), events.end(), OPERATION_CREATE), 0);

    // The hold has to be BOUNDED. A connector that said `pending` and then went
    // away has withdrawn the claim, and holding the node's rows on the strength
    // of it would silence container inventory for as long as the connector
    // stayed down -- the failure the fail-open above exists to prevent.
    containerAdmissionPending = true;
    module.runContainerBaselinePass();
    ASSERT_TRUE(module.m_admissionPending);

    containerListHook = [](cb_container_id_sink_t, void*)
    {
        return -1; // unreachable
    };
    module.runContainerBaselinePass();

    EXPECT_FALSE(module.m_admissionPending)
            << "an unreachable connector is not asserting anything, so the hold must not outlive it";

    // A fresh process has no admitted set to compare against. A named
    // refusal must still retract a previous run's sync=1 document, even when
    // a permanently silent source keeps the absence sweep deferred for ever.
    module.m_admittedContainers.clear();
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;

    for (const std::string id :
            {"b", "absent"
            })
    {
        const nlohmann::json row = {{"container_id", id}, {"pid", "123"}, {"name", "worker"},
            {"checksum", "sum"}, {"version", 1}, {"sync", 1}
        };
        auto seed = SyncRowQuery::builder().table(PROCESSES_TABLE).data(row).build();
        module.m_spDBSync->syncRow(seed.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
        ASSERT_TRUE(module.updateSyncFlagInDB({{PROCESSES_TABLE, row}}, 1));
    }
    containerAdmissionPending = false;
    containerSourcesPending = true;
    containerListHook = [&](cb_container_id_sink_t sink, void* ctx)
    {
        for (const auto& [id, allowed] : admitted) sink(id.c_str(), allowed, ctx);

        return static_cast<int>(admitted.size());
    };
    logCapture.clear();
    events.clear();
    module.runContainerBaselinePass();
    EXPECT_FALSE(logCapture.contains(LOG_WARNING, "could not identify"));
    EXPECT_TRUE(logCapture.contains(LOG_WARNING, "stale-container cleanup is not running"));
    EXPECT_EQ(logCapture.count(LOG_WARNING), 1u);
    EXPECT_EQ(events, (std::vector<Operation_t> {OPERATION_DELETE}));
    EXPECT_EQ(flags(), (std::map<std::string, int> {{"a", 1}, {"absent", 1}, {"b", 0}}))
            << "the named refusal is retracted; absence from an incomplete reply must leave sync=1 alone";
    EXPECT_FALSE(module.m_admissionReconciled) << "a scoped pass must leave the global restart reconcile owed";
    EXPECT_FALSE(module.m_globalReconcilePending);
    EXPECT_TRUE(module.m_pendingRetractions.empty());

    // The global reconcile remains incomplete while the source is silent, but
    // the first poll already handled the previous process's named refusals.
    // An unchanged verdict must not queue another thirteen scoped reads for b.
    module.setAdmittedContainers(admitted, /*listEnumerates=*/false);
    EXPECT_TRUE(module.m_pendingRetractions.empty())
            << "steady refusals must not re-arm scoped checks while global reconciliation is deferred";

    // An unchanged reply must neither repeat the warning nor send another
    // DELETE. Include the delta path with nothing to walk: it installs named
    // verdicts without reaching the absence sweep's logging branches at all.
    containerLifecycleHook = [](cb_lifecycle_sink_t, void*)
    {
        return 0;
    };
    logCapture.clear();
    events.clear();
    module.runContainerBaselinePass(/*delta_only=*/true);
    module.runContainerBaselinePass();
    EXPECT_EQ(logCapture.count(LOG_WARNING), 0u);
    EXPECT_TRUE(events.empty());
    EXPECT_EQ(flags().at("absent"), 1);

    // Match FIM's once-per-episode warning: enumeration ending the episode
    // lets a later source outage warn again, including on a delta-only tick.
    // The complete enumeration names absent too; otherwise that intervening
    // authoritative reply would legitimately retract it before the next outage.
    containerSourcesPending = false;
    admitted["absent"] = true;
    module.runContainerBaselinePass(/*delta_only=*/true);
    containerSourcesPending = true;
    admitted.erase("absent");
    logCapture.clear();
    module.runContainerBaselinePass(/*delta_only=*/true);
    EXPECT_EQ(logCapture.count(LOG_WARNING), 1u);
    EXPECT_TRUE(logCapture.contains(LOG_WARNING, "stale-container cleanup is not running"));
    EXPECT_EQ(flags().at("absent"), 1);

    containerSourcesPending = false;
    containerUnkeyedKnown = false;
    containerListComplete = false;
    logCapture.clear();
    module.runContainerBaselinePass();
    EXPECT_TRUE(logCapture.contains(LOG_WARNING, "could not identify"))
            << "a genuine compatibility failure must still warn";

    module.destroy();
    module.m_containerDocumentCounts.clear();
    module.m_containerDocumentLimits.clear();
    module.m_admittedContainers.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;
    module.m_containerRowsPurged = false;
    module.m_containerCleanupDeferralLogged = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

TEST_F(SyscollectorImpTest, APartialListingAtStartupDoesNotArmTheGlobalReconcile)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(
        info,
        reportFunction,
    [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {},
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);

    // A cold process: nothing admitted yet, the stored flags never reconciled.
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;

    // A first listing from a connector that cannot say what it left out, with
    // the cap biting on what it did manage to report. The global pass decides
    // by absence from the admitted set, so running it now would retract every
    // container still being resolved -- and the carry-forward cannot help,
    // because there is nothing yet to carry.
    module.setAdmittedContainers({{"a", true}, {"b", false}}, /*listEnumerates=*/false);
    EXPECT_FALSE(module.m_globalReconcilePending)
            << "a listing that cannot say what it omitted must not authorise the global reconcile";
    EXPECT_EQ(module.m_pendingRetractions, (std::set<std::string> {"b"}))
            << "an explicit refusal is actionable even without prior in-memory admission";

    // A listing that names what it could not key arms it, complete or not: the
    // pass needs to know which containers exist, not which ones are keyed.
    module.setAdmittedContainers({{"a", true}, {"b", false}, {"stuck", true}}, /*listEnumerates=*/true);
    EXPECT_TRUE(module.m_globalReconcilePending)
            << "the restart reconcile is owed, just not against a view that cannot say what it omitted";

    module.destroy();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;
}

// The restart reconcile is owed ONCE PER PROCESS, and only the global pass
// discharges it. An ordinary de-admission discharges a different obligation --
// one container's rows -- and used to clear the latch anyway, so the pass that
// checks the stored flags against admission never ran at all. Inventory for a
// container de-admitted while the agent was stopped then sat on the manager for
// the life of the installation.
TEST_F(SyscollectorImpTest, APerContainerRetractionDoesNotDisarmTheRestartReconcile)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(
        info,
        reportFunction,
    [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {},
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);

    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;

    // Two containers, both admitted: the cap is not biting, so nothing arms the
    // global pass.
    module.setAdmittedContainers({{"a", true}, {"b", true}});
    ASSERT_FALSE(module.m_globalReconcilePending);
    ASSERT_FALSE(module.m_admissionReconciled);

    // b STOPS. That is a loss of admission by departure, and it is the only way
    // to owe a per-container retraction without the cap biting -- a container
    // the cap turns down leaves m_containerAdmissionWithholding set, which arms
    // the global pass in the same call and makes the latch its business.
    module.setAdmittedContainers({{"a", true}});
    ASSERT_EQ(module.m_pendingRetractions.count("b"), 1u);
    ASSERT_FALSE(module.m_globalReconcilePending) << "a departure is not the cap biting";

    module.retractDeAdmittedContainers();

    EXPECT_TRUE(module.m_pendingRetractions.empty()) << "the per-container obligation is discharged";
    EXPECT_FALSE(module.m_admissionReconciled)
            << "one container's rows were checked, not every container's: the restart pass is still owed";

    // Now the cap starts biting on a container this process has never admitted,
    // whose rows a PREVIOUS process may have reported. Nothing but the global
    // pass can find those: the per-container path only knows containers it
    // watched lose admission, and it never saw this one hold any.
    module.setAdmittedContainers({{"a", true}, {"c", false}});
    EXPECT_TRUE(module.m_globalReconcilePending) << "the restart reconcile must still be reachable";

    // The global pass IS what discharges it, once.
    module.retractDeAdmittedContainers();
    EXPECT_TRUE(module.m_admissionReconciled);

    module.setAdmittedContainers({{"a", true}, {"c", false}});
    EXPECT_FALSE(module.m_globalReconcilePending) << "and once is all: a biting cap must not re-arm it";

    module.destroy();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;
}

// A container the connector cannot key is ranked by the cap like any other, and
// its verdict arrives here through the same sink. Two things follow, and they
// pull in opposite directions: a restart must not look like a departure, and
// being unkeyed must not be a way past containers.synced_limit. Only the
// connector's own answer gets both right.
TEST_F(SyscollectorImpTest, AnUnkeyableContainerIsRankedLikeAnyOther)
{
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(
        info,
        reportFunction,
    [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {},
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);

    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;

    module.setAdmittedContainers({{"a", true}, {"flap", true}});
    ASSERT_TRUE(module.isContainerAdmittedLocked("flap"));

    // flap restarts: its cgroup inode changes, so it leaves the KEYED list for a
    // moment and the connector names it among the ids it could not key. It is
    // still ranked -- the cap bounds container ids, not attribution keys -- so
    // it arrives here through the same sink, holding its slot.
    module.setAdmittedContainers({{"a", true}, {"flap", true}}, /*listEnumerates=*/true);

    EXPECT_TRUE(module.m_pendingRetractions.empty())
            << "a restart is not a departure: nothing refused it, so nothing is withdrawn";
    EXPECT_TRUE(module.isContainerAdmittedLocked("flap"));
    EXPECT_EQ(module.m_admittedContainers.count("flap"), 1u);

    // ...and when the cap DOES turn it down while it is still unkeyed, that is a
    // refusal like any other. This used to read as "never ranked" and admit it,
    // which let the node report one container past containers.synced_limit for
    // the length of every restart.
    module.setAdmittedContainers({{"a", true}, {"b", false}, {"flap", false}}, /*listEnumerates=*/true);
    EXPECT_FALSE(module.isContainerAdmittedLocked("b"));
    EXPECT_FALSE(module.isContainerAdmittedLocked("flap"))
            << "not being keyable is not a free pass past the cap";
    EXPECT_EQ(module.m_pendingRetractions.count("flap"), 1u)
            << "and its reported rows are owed a withdrawal, like any other de-admission";

    module.destroy();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;
}

// The restart reconcile catches rows a PREVIOUS process reported for a
// container this one refuses, which nothing else can: the per-container path
// only knows containers it watched lose admission, and it never watched this
// one hold any.
//
// It used to be armed only by a KEYED-complete listing. A container whose cgroup
// no process reports never resolves, so that flag stays false for as long as it
// runs and the pass never armed at all -- inventory for a container de-admitted
// while the agent was stopped stayed on the manager for the life of the
// installation. Knowing WHICH containers were left out is what makes absence
// readable, which is the same signal the stale sweep was given.
TEST_F(SyscollectorImpTest, AnIncompleteListingThatNamesItsUnkeyedIdsStillArmsTheRestartReconcile)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerListComplete = true;
            containerUnkeyedIds.clear();
            containerUnkeyedRefused.clear();
            containerUnkeyedKnown = true;
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(
        info,
        reportFunction,
    [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {},
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_containerDocumentCounts.clear();
    module.m_containerDocumentLimits.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;

    // The cap is biting -- "b" is refused -- and one container on the node can
    // never be keyed, so no listing is ever complete again.
    std::map<std::string, bool> admitted = {{"a", true}, {"b", false}};
    containerListHook = [&](cb_container_id_sink_t sink, void* ctx)
    {
        for (const auto& [id, allowed] : admitted) sink(id.c_str(), allowed, ctx);

        return static_cast<int>(admitted.size());
    };
    containerScanHook = [](cb_dbsync_row_sink_t, cb_container_status_sink_t, void*)
    {
        return 0;
    };
    containerUnkeyedIds = {"stuck"};
    containerUnkeyedKnown = true;

    module.runContainerBaselinePass();

    EXPECT_TRUE(module.m_admissionReconciled)
            << "the restart reconcile must arm and run against a listing that is not keyed-complete "
            "but does say which containers it could not key";

    module.destroy();
    module.m_containerDocumentCounts.clear();
    module.m_containerDocumentLimits.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;
    module.m_containerRowsPurged = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

TEST_F(SyscollectorImpTest, AnUnkeyableContainerKeepsItsRowsWithoutBlockingCleanup)
{
#if defined(__linux__)
    struct ResetHooks
    {
        ~ResetHooks()
        {
            containerScanHook = {};
            containerListHook = {};
            containerListComplete = true;
            containerUnkeyedIds.clear();
            containerUnkeyedRefused.clear();
            containerUnkeyedKnown = true;
        }
    } resetHooks;
    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(
        info,
        reportFunction,
    [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {},
    logFunction,
    SYSCOLLECTOR_DB_PATH,
    "",
    "",
    3600,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false,
    false);
    module.m_containerBaseline = true;
    module.m_containerRowsPurged = false;
    module.m_containerDocumentCounts.clear();
    module.m_containerDocumentLimits.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_admittedContainers.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;

    std::map<std::string, bool> admitted = {{"a", true}, {"ghost", true}, {"unkeyed", true}};
    std::set<std::string> scanned = {"a", "ghost", "unkeyed"};
    containerListHook = [&](cb_container_id_sink_t sink, void* ctx)
    {
        for (const auto& [id, allowed] : admitted) sink(id.c_str(), allowed, ctx);

        return static_cast<int>(admitted.size());
    };
    containerScanHook = [&](cb_dbsync_row_sink_t sink, cb_container_status_sink_t status, void* ctx)
    {
        for (const auto& id : scanned)
        {
            const nlohmann::json row = {{"container_id", id}, {"pid", "123"}, {"name", "worker"}};
            sink(id.c_str(), PROCESSES_TABLE, row.dump().c_str(), ctx);
            cb_container_status_t outcome {};
            outcome.container_id = id.c_str();
            status(&outcome, ctx);
        }

        return static_cast<int>(scanned.size());
    };
    auto rows = [&]()
    {
        std::set<std::string> ids;
        auto query = SelectQuery::builder().table(PROCESSES_TABLE).columnList({"container_id"}).build();
        module.m_spDBSync->selectRows(query.query(),
                                      [&](ReturnTypeCallback, const nlohmann::json & row)
        {
            ids.insert(row.at("container_id").get<std::string>());
        });
        return ids;
    };

    module.runContainerBaselinePass();
    ASSERT_EQ(rows(), (std::set<std::string> {"a", "ghost", "unkeyed"}));

    // "ghost" is gone for real. "unkeyed" is still running, but the resolver
    // cannot key it, so the connector reports it apart from the list instead of
    // in it. The sweep must delete the first and keep the second -- and it must
    // RUN, even though the list it was handed is not the whole node.
    admitted.erase("ghost");
    admitted.erase("unkeyed");
    scanned.erase("ghost");
    scanned.erase("unkeyed");
    containerUnkeyedIds = {"unkeyed"};
    containerUnkeyedKnown = true;

    module.runContainerBaselinePass();

    EXPECT_EQ(rows(), (std::set<std::string> {"a", "unkeyed"}))
            << "a container nobody can key must not block cleanup, nor be cleaned up itself";

    // A connector too old to name them leaves the sweep no choice but to wait.
    containerUnkeyedIds.clear();
    containerUnkeyedRefused.clear();
    containerUnkeyedKnown = false;
    containerListComplete = false;
    admitted.erase("unkeyed");
    module.runContainerBaselinePass();
    EXPECT_EQ(rows().count("unkeyed"), 1u) << "without the ids, absence is still unreadable";

    module.destroy();
    module.m_containerDocumentCounts.clear();
    module.m_admittedContainers.clear();
    module.m_knownContainerIds.clear();
    module.m_packagesSeededContainerIds.clear();
    module.m_packagesGapSeededContainerIds.clear();
    module.m_pendingRetractions.clear();
    module.m_globalReconcilePending = false;
    module.m_admissionKnown = false;
    module.m_admissionReconciled = false;
    module.m_containerAdmissionWithholding = false;
    module.m_containerRowsPurged = false;
#else
    GTEST_SKIP() << "Container baseline transport is Linux-only";
#endif
}

TEST_F(SyscollectorImpTest, queryCommandGetVDFirstSyncCompletedDefaultsToFalse)
{
    // No VD sync has run and no marker is present: expect vd_first_sync_completed == 0.
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    std::string response = Syscollector::instance().query(R"({"command":"get_vd_first_sync_completed"})");
    auto responseJson = nlohmann::json::parse(response);

    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["vd_first_sync_completed"], 0);

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, queryCommandGetVDFirstSyncCompletedReturnsTrueWhenMetadataExists)
{
    // Seed the marker directly into the DB, then verify the query reports it.
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    Syscollector::instance().destroy();

    {
        sqlite3* rawDb = nullptr;
        ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &rawDb, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);
        std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db {rawDb, &sqlite3_close};

        char* rawErrMsg = nullptr;
        const int execResult = sqlite3_exec(db.get(),
                                            "INSERT OR REPLACE INTO table_metadata (table_name, last_sync_time) VALUES ('vd_first_sync_completed', 123456);",
                                            nullptr,
                                            nullptr,
                                            &rawErrMsg);
        std::unique_ptr<char, decltype(&sqlite3_free)> errMsg {rawErrMsg, &sqlite3_free};
        ASSERT_EQ(execResult, SQLITE_OK) << (errMsg ? errMsg.get() : "");
    }

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    std::string response = Syscollector::instance().query(R"({"command":"get_vd_first_sync_completed"})");
    auto responseJson = nlohmann::json::parse(response);

    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["vd_first_sync_completed"], 1);

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, queryCommandGetVDFirstSyncCompletedIgnoresZeroTimestamp)
{
    // A row with last_sync_time=0 must NOT be reported as completed (boolean is "> 0").
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    Syscollector::instance().destroy();

    {
        sqlite3* rawDb = nullptr;
        ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &rawDb, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);
        std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db {rawDb, &sqlite3_close};

        char* rawErrMsg = nullptr;
        const int execResult = sqlite3_exec(db.get(),
                                            "INSERT OR REPLACE INTO table_metadata (table_name, last_sync_time) VALUES ('vd_first_sync_completed', 0);",
                                            nullptr,
                                            nullptr,
                                            &rawErrMsg);
        std::unique_ptr<char, decltype(&sqlite3_free)> errMsg {rawErrMsg, &sqlite3_free};
        ASSERT_EQ(execResult, SQLITE_OK) << (errMsg ? errMsg.get() : "");
    }

    Syscollector::instance().init(spInfoWrapper,
                                  reportFunction,
                                  persistFunction,
                                  logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH,
                                  "",
                                  "",
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false);

    std::string response = Syscollector::instance().query(R"({"command":"get_vd_first_sync_completed"})");
    auto responseJson = nlohmann::json::parse(response);

    EXPECT_EQ(responseJson["error"], MQ_SUCCESS);
    EXPECT_EQ(responseJson["data"]["vd_first_sync_completed"], 0);

    Syscollector::instance().destroy();
}

// Test-only access to Syscollector's private getMetadataValue()/updateMetadataValue(), without
// modifying Syscollector itself. Naming a private member as the non-type template argument of an
// explicit template instantiation is not access-checked at that point (a long-standing, widely
// used C++ idiom for reaching private members from test code with zero production-code changes).
namespace syscollector_test_access
{
    template <typename Tag, typename Tag::type Member>
    struct Rob
    {
        friend typename Tag::type stealAccess(Tag)
        {
            return Member;
        }
    };

    struct GetMetadataValueTag
    {
        using type = bool (Syscollector::*)(const std::string&, int64_t&);
        friend type stealAccess(GetMetadataValueTag);
    };

    struct UpdateMetadataValueTag
    {
        using type = bool (Syscollector::*)(const std::string&, int64_t);
        friend type stealAccess(UpdateMetadataValueTag);
    };

    template struct Rob<GetMetadataValueTag, &Syscollector::getMetadataValue>;
    template struct Rob<UpdateMetadataValueTag, &Syscollector::updateMetadataValue>;
}

// init() leaves m_spDBSync null if constructing DBSync fails (e.g. an unopenable db path,
// mirroring a locked database file in the field) -- its very first statement constructs DBSync,
// before any member is assigned, so a throw there leaves the object in exactly that state.
// Calling both metadata accessors directly here bypasses syncModule()/persistVDFirstSyncIfNeeded(),
// their only two production callers -- both currently skip this path via m_stopping, but that's an
// accidental side effect of init()'s statement order, not a deliberate safeguard.
TEST_F(SyscollectorImpTest, updateMetadataValueNullDBSyncAfterFailedInit)
{
#ifdef WIN32
    GTEST_SKIP() << "Skipping updateMetadataValueNullDBSyncAfterFailedInit test on Windows: opening "
                 "an unopenable db path crashes the process at a lower level than a catchable "
                 "std::exception under Wine, instead of the clean throw this test relies on";
#endif
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    bool initThrew = false;

    try
    {
        Syscollector::instance().init(spInfoWrapper,
                                      reportFunction,
                                      persistFunction,
                                      logFunction,
                                      "/nonexistent-dir/local.db",
                                      "",
                                      "",
                                      3600, false);
    }
    catch (const std::exception&)
    {
        initThrew = true;
    }

    ASSERT_TRUE(initThrew) << "Expected DBSync construction to throw for an unopenable db path";

    // Unqualified on purpose: stealAccess() is a hidden friend, only reachable via ADL on its
    // Tag argument's namespace -- explicit qualification (syscollector_test_access::stealAccess)
    // does not find it.
    const auto getMetadataValuePtr = stealAccess(syscollector_test_access::GetMetadataValueTag{});
    const auto updateMetadataValuePtr = stealAccess(syscollector_test_access::UpdateMetadataValueTag{});

    int64_t value = -1;
    // Guarded: returns false safely instead of dereferencing a null m_spDBSync.
    EXPECT_FALSE((Syscollector::instance().*getMetadataValuePtr)("test_key", value));

    // Unguarded: dereferences a null m_spDBSync -- crashes without the fix applied above.
    EXPECT_FALSE((Syscollector::instance().*updateMetadataValuePtr)("test_key", 1));
}

// --- Local-transport-unavailable log-level decision (issue #38621) ------------------------------
// These inject a MockAgentSyncProtocol via m_spSyncProtocol/m_spSyncProtocolVD (through the
// FRIEND_TEST grants in syscollector_defs.hpp) so the classification logic in syncModule() is
// exercised without a live transport.

namespace
{
    // VD sync isn't the subject of these tests; make it succeed trivially so it never adds noise
    // (a WARNING/INFO log or a failed overall result) to the assertions on the regular-sync path.
    void expectVDSyncSucceeds(MockAgentSyncProtocol& mockSyncProtocolVD)
    {
        EXPECT_CALL(mockSyncProtocolVD, synchronizeModule(testing::_, testing::_))
        .WillRepeatedly(testing::Return(SyncModuleResult{true}));
    }
}

/// Initializes Syscollector and injects fresh mocks for both the regular and VD sync protocols,
/// wiring the regular one to return `result` for a Mode::DELTA/Option::SYNC call. Declares
/// `logCapture` for the caller to assert against. Written as a macro, not a helper function, for
/// the same reason as INJECT_MOCK_PROTOCOLS() in syscollector_identity_tests.cpp: FRIEND_TEST
/// grants access to the test body, not to a function it calls.
#define INIT_SYSCOLLECTOR_WITH_MOCKED_SYNC(spInfoWrapper, ...)                                                        \
    auto logCapture = std::make_unique<LogCapture>();                                                                \
    auto captureLogFunction = [logCapturePtr = logCapture.get()](modules_log_level_t level, const std::string & log) \
    {                                                                                                                 \
        logCapturePtr->capture(level, log);                                                                          \
    };                                                                                                                \
    Syscollector::instance().init(spInfoWrapper,                                                                     \
                                  reportFunction,                                                                     \
                                  persistFunction,                                                                    \
                                  captureLogFunction,                                                                 \
                                  SYSCOLLECTOR_DB_PATH,                                                               \
                                  "",                                                                                 \
                                  "",                                                                                 \
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false); \
    Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400);                        \
    auto mockSyncProtocol = std::make_unique<MockAgentSyncProtocol>();                                               \
    EXPECT_CALL(*mockSyncProtocol, synchronizeModule(Mode::DELTA, Option::SYNC))                                     \
    .WillOnce(testing::Return(__VA_ARGS__));                                                                         \
    Syscollector::instance().m_spSyncProtocol = std::move(mockSyncProtocol);                                         \
    auto mockSyncProtocolVD = std::make_unique<MockAgentSyncProtocol>();                                             \
    expectVDSyncSucceeds(*mockSyncProtocolVD);                                                                       \
    Syscollector::instance().m_spSyncProtocolVD = std::move(mockSyncProtocolVD)

// While the local sync intake itself isn't reachable yet (streak within tolerance), the
// synchronization is reported at INFO as deferred, not as a WARNING.
TEST_F(SyscollectorImpTest, SyncModule_LocalTransportUnavailableWithinToleranceLogsDeferred)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    INIT_SYSCOLLECTOR_WITH_MOCKED_SYNC(
        spInfoWrapper,
        SyncModuleResult{.failureReason = "Local sync intake is unreachable.",
                         .consecutiveFailures = 1u,
                         .localTransportUnavailable = true});

    Syscollector::instance().syncModule(Mode::DELTA);

    EXPECT_TRUE(logCapture->contains(LOG_INFO,
                                     "Syscollector synchronization deferred: Local sync intake is unreachable. Will retry next cycle."));
    EXPECT_FALSE(logCapture->contains(LOG_WARNING, "Syscollector synchronization failed"));

    Syscollector::instance().destroy();
}

// Right at the tolerance boundary, still deferred at INFO.
TEST_F(SyscollectorImpTest, SyncModule_LocalTransportUnavailableAtToleranceLogsDeferred)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    INIT_SYSCOLLECTOR_WITH_MOCKED_SYNC(
        spInfoWrapper,
        SyncModuleResult{.failureReason = "Local sync intake is unreachable.",
                         .consecutiveFailures = SYNC_MANAGER_NOT_READY_TOLERANCE,
                         .localTransportUnavailable = true});

    Syscollector::instance().syncModule(Mode::DELTA);

    EXPECT_TRUE(logCapture->contains(LOG_INFO,
                                     "Syscollector synchronization deferred: Local sync intake is unreachable. Will retry next cycle."));
    EXPECT_FALSE(logCapture->contains(LOG_WARNING, "Syscollector synchronization failed"));

    Syscollector::instance().destroy();
}

// Past the tolerance, escalates to a WARNING that names the streak.
TEST_F(SyscollectorImpTest, SyncModule_LocalTransportUnavailablePastToleranceLogsWarning)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    const unsigned int streak = SYNC_MANAGER_NOT_READY_TOLERANCE + 1;
    INIT_SYSCOLLECTOR_WITH_MOCKED_SYNC(
        spInfoWrapper,
        SyncModuleResult{.failureReason = "Local sync intake is unreachable.",
                         .consecutiveFailures = streak,
                         .localTransportUnavailable = true});

    Syscollector::instance().syncModule(Mode::DELTA);

    EXPECT_TRUE(logCapture->contains(LOG_WARNING,
                                     "Syscollector synchronization failed " + std::to_string(streak) +
                                     " times in a row: Local sync intake is unreachable."));

    Syscollector::instance().destroy();
}

// --- Generic-failure (e.g. 409 checksum/version mismatch) log-level decision (issue #39543) ----
// A session rejection that isn't stopped/awaitingPrerequisite/managerNotReady/
// localTransportUnavailable -- most commonly a 409 on synchronizeModule() (CHECKSUM_ERROR,
// see determineSyncFailureReasonBasedOnSyncResult()) -- used to always log at WARNING, even on
// the very first occurrence. A fresh agent's first VD sync racing the manager's already-loaded
// feed hits exactly this path every time, which made a self-healing, one-cycle condition look
// like a persistent failure. Same grace as the managerNotReady/localTransportUnavailable tests
// above: INFO while within SYNC_MANAGER_NOT_READY_TOLERANCE, WARNING only once it persists.

namespace
{
    // Regular sync isn't the subject of the VD-focused tests below; make it succeed trivially,
    // mirroring expectVDSyncSucceeds() above.
    void expectRegularSyncSucceeds(MockAgentSyncProtocol& mockSyncProtocol)
    {
        EXPECT_CALL(mockSyncProtocol, synchronizeModule(testing::_, testing::_))
        .WillOnce(testing::Return(SyncModuleResult{true}));
    }
}

/// Same shape as INIT_SYSCOLLECTOR_WITH_MOCKED_SYNC, but wires the VD protocol to `result` and
/// lets the regular one succeed trivially -- for exercising the VD-sync branch of syncModule().
#define INIT_SYSCOLLECTOR_WITH_MOCKED_VD_SYNC(spInfoWrapper, ...)                                                    \
    auto logCapture = std::make_unique<LogCapture>();                                                               \
    auto captureLogFunction = [logCapturePtr = logCapture.get()](modules_log_level_t level, const std::string & log) \
    {                                                                                                                 \
        logCapturePtr->capture(level, log);                                                                          \
    };                                                                                                                \
    Syscollector::instance().init(spInfoWrapper,                                                                     \
                                  reportFunction,                                                                     \
                                  persistFunction,                                                                    \
                                  captureLogFunction,                                                                 \
                                  SYSCOLLECTOR_DB_PATH,                                                               \
                                  "",                                                                                 \
                                  "",                                                                                 \
                                  3600, false, false, false, false, false, false, false, false, false, false, false, false, false, false); \
    Syscollector::instance().initSyncProtocol("syscollector", ":memory:", ":memory:", 86400);                        \
    auto mockSyncProtocol = std::make_unique<MockAgentSyncProtocol>();                                               \
    expectRegularSyncSucceeds(*mockSyncProtocol);                                                                     \
    Syscollector::instance().m_spSyncProtocol = std::move(mockSyncProtocol);                                         \
    auto mockSyncProtocolVD = std::make_unique<MockAgentSyncProtocol>();                                             \
    EXPECT_CALL(*mockSyncProtocolVD, synchronizeModule(testing::_, testing::_))                                      \
    .WillOnce(testing::Return(__VA_ARGS__));                                                                         \
    Syscollector::instance().m_spSyncProtocolVD = std::move(mockSyncProtocolVD)

TEST_F(SyscollectorImpTest, SyncModule_GenericFailureWithinToleranceLogsDeferred)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    INIT_SYSCOLLECTOR_WITH_MOCKED_SYNC(
        spInfoWrapper,
        SyncModuleResult{.failureReason = "Manager reported a checksum/version mismatch (409).",
                         .consecutiveFailures = 1u});

    Syscollector::instance().syncModule(Mode::DELTA);

    EXPECT_TRUE(logCapture->contains(LOG_INFO,
                                     "Syscollector synchronization deferred: Manager reported a checksum/version "
                                     "mismatch (409). Will retry next cycle."));
    EXPECT_FALSE(logCapture->contains(LOG_WARNING, "Syscollector synchronization failed"));

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, SyncModule_GenericFailurePastToleranceLogsWarning)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    const unsigned int streak = SYNC_MANAGER_NOT_READY_TOLERANCE + 1;
    INIT_SYSCOLLECTOR_WITH_MOCKED_SYNC(
        spInfoWrapper,
        SyncModuleResult{.failureReason = "Manager reported a checksum/version mismatch (409).",
                         .consecutiveFailures = streak});

    Syscollector::instance().syncModule(Mode::DELTA);

    EXPECT_TRUE(logCapture->contains(LOG_WARNING,
                                     "Syscollector synchronization failed " + std::to_string(streak) +
                                     " times in a row: Manager reported a checksum/version mismatch (409)."));

    Syscollector::instance().destroy();
}

// The exact #39543 shape: a fresh agent's first VD sync, offset 0 racing the manager's
// already-loaded feed -- one 409, consecutiveFailures == 1, logged at INFO, not WARNING.
TEST_F(SyscollectorImpTest, SyncModule_VDGenericFailureWithinToleranceLogsDeferred)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    INIT_SYSCOLLECTOR_WITH_MOCKED_VD_SYNC(
        spInfoWrapper,
        SyncModuleResult{.failureReason =
                             "Manager reported a feed version mismatch (409) for this session; it will be "
                             "retried on the next sync cycle.",
                         .consecutiveFailures = 1u});

    Syscollector::instance().syncModule(Mode::DELTA);

    EXPECT_TRUE(logCapture->contains(
                    LOG_INFO,
                    "Syscollector VD synchronization deferred: Manager reported a feed version mismatch (409) for "
                    "this session; it will be retried on the next sync cycle. Will retry next cycle."));
    EXPECT_FALSE(logCapture->contains(LOG_WARNING, "Syscollector VD synchronization failed"));

    Syscollector::instance().destroy();
}

TEST_F(SyscollectorImpTest, SyncModule_VDGenericFailurePastToleranceLogsWarning)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    const unsigned int streak = SYNC_MANAGER_NOT_READY_TOLERANCE + 1;
    INIT_SYSCOLLECTOR_WITH_MOCKED_VD_SYNC(
        spInfoWrapper,
        SyncModuleResult{.failureReason = "Manager reported a feed version mismatch (409) for this session.",
                         .consecutiveFailures = streak});

    Syscollector::instance().syncModule(Mode::DELTA);

    EXPECT_TRUE(logCapture->contains(LOG_WARNING,
                                     "Syscollector VD synchronization failed " + std::to_string(streak) +
                                     " times in a row: Manager reported a feed version mismatch (409) for this session."));

    Syscollector::instance().destroy();
}

// --- Vulnerability feed not ready (issue #40683) ------------------------------------------------
// A new manager answers every VD session this way while it loads its CVE feed, which can take more
// than half an hour. It is expected, so it stays at INFO however long the streak gets: it must
// never reach the "failed N times in a row" WARNING that sends the operator to check the network.
TEST_F(SyscollectorImpTest, SyncModule_VDFeedNotReadyLogsDeferredEvenPastTolerance)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    INIT_SYSCOLLECTOR_WITH_MOCKED_VD_SYNC(
        spInfoWrapper,
        SyncModuleResult{.failureReason = "The manager's vulnerability feed is not ready yet; this "
                                          "synchronization will complete on a later cycle, once it is.",
                         .managerNotReady = true,
                         .consecutiveFailures = SYNC_MANAGER_NOT_READY_TOLERANCE + 1,
                         .feedNotReady = true});

    Syscollector::instance().syncModule(Mode::DELTA);

    EXPECT_TRUE(logCapture->contains(LOG_INFO,
                                     "Syscollector VD synchronization deferred: The manager's vulnerability feed "
                                     "is not ready yet; this synchronization will complete on a later cycle, once "
                                     "it is."));
    EXPECT_FALSE(logCapture->contains(LOG_WARNING, "Syscollector VD synchronization failed"));

    Syscollector::instance().destroy();
}

TEST(ScanErrorLogTest, LogsARepeatedErrorOnceUntilTheTaskSucceeds)
{
    ScanErrorLog scanErrors;

    EXPECT_EQ(scanErrors.failed("scanServices", "bus down"), LOG_ERROR);
    EXPECT_EQ(scanErrors.failed("scanServices", "bus down"), LOG_DEBUG);
    // Another task, or another message, is a new error.
    EXPECT_EQ(scanErrors.failed("scanPackages", "bus down"), LOG_ERROR);
    EXPECT_EQ(scanErrors.failed("scanServices", "other error"), LOG_ERROR);
    EXPECT_EQ(scanErrors.failed("scanServices", "other error"), LOG_DEBUG);

    // After a successful run the same error is logged as an error again.
    scanErrors.succeeded("scanServices");
    EXPECT_EQ(scanErrors.failed("scanServices", "other error"), LOG_ERROR);
}

// A failure that lasts is logged as an error again once per reminder interval.
TEST(ScanErrorLogTest, LogsALastingErrorAgainOncePerInterval)
{
    ScanErrorLog::Clock::time_point now {};
    ScanErrorLog scanErrors {[&now]()
    {
        return now;
    }};

    EXPECT_EQ(scanErrors.failed("scanServices", "bus down"), LOG_ERROR);
    now += ScanErrorLog::REMINDER_INTERVAL - std::chrono::seconds {1};
    EXPECT_EQ(scanErrors.failed("scanServices", "bus down"), LOG_DEBUG);
    now += std::chrono::seconds {1};
    EXPECT_EQ(scanErrors.failed("scanServices", "bus down"), LOG_ERROR);
    // The interval counts from the last error, not from the first failure.
    now += std::chrono::hours {1};
    EXPECT_EQ(scanErrors.failed("scanServices", "bus down"), LOG_DEBUG);
    now += ScanErrorLog::REMINDER_INTERVAL;
    EXPECT_EQ(scanErrors.failed("scanServices", "bus down"), LOG_ERROR);
}

// A restarted module logs a repeated error as an error again.
TEST(ScanErrorLogTest, ClearLogsRepeatedErrorsAgain)
{
    ScanErrorLog scanErrors;

    EXPECT_EQ(scanErrors.failed("scanServices", "bus down"), LOG_ERROR);
    EXPECT_EQ(scanErrors.failed("scanServices", "bus down"), LOG_DEBUG);
    scanErrors.clear();
    EXPECT_EQ(scanErrors.failed("scanServices", "bus down"), LOG_ERROR);
}

// A scan that fails the same way on every interval (for example the services scan while the
// system bus does not answer) logs one error, not one per scan.
TEST_F(SyscollectorImpTest, RepeatedScanFailureIsLoggedAsErrorOnce)
{
#ifdef WIN32
    GTEST_SKIP() << "Skipping RepeatedScanFailureIsLoggedAsErrorOnce on Windows: an exception thrown on the scan thread aborts the process under Wine";
#endif
    const std::string failure {"Unable to list the systemd units, services scan skipped"};
    std::mutex logMutex;
    std::vector<std::pair<modules_log_level_t, std::string>> logs;
    const std::function<void(const modules_log_level_t, const std::string&)> captureLogFunction
    {
        [&logMutex, &logs](modules_log_level_t level, const std::string & message)
        {
            std::lock_guard<std::mutex> lock {logMutex};
            logs.emplace_back(level, message);
        }
    };

    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    std::atomic<int> servicesCalls {0};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(testing::Invoke([&servicesCalls, &failure]() -> nlohmann::json
    {
        ++servicesCalls;
        throw std::runtime_error {failure};
    }));

    std::function<void(const std::string&)> callbackDataDelta {[](const std::string&) {}};
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {}
    };

    std::thread t
    {
        [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &captureLogFunction]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackDataDelta,
                                          callbackDataPersist,
                                          captureLogFunction,
                                          SYSCOLLECTOR_DB_PATH,
                                          "",
                                          "",
                                          1, true, false, false, false, false, false, false, false, false, false, false, true, false, false);

            Syscollector::instance().start();
        }
    };

    std::this_thread::sleep_for(std::chrono::milliseconds(3500));
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    std::lock_guard<std::mutex> lock {logMutex};
    const auto count = [&logs, &failure](modules_log_level_t level)
    {
        return std::count_if(logs.begin(), logs.end(), [&](const auto & entry)
        {
            return entry.first == level && entry.second == failure;
        });
    };

    ASSERT_GE(servicesCalls.load(), 2);
    EXPECT_EQ(count(LOG_ERROR), 1);
    EXPECT_EQ(count(LOG_DEBUG), servicesCalls.load() - 1);
}

/* --- container row sweeps, and the ordering helpers they share the module with
 *
 * Two ways to decide that a container's stored rows must go, and the difference
 * between them is the whole safety argument: sweepContainerRows() is TOLD which
 * containers went, while sweepContainerRowsNotIn() infers it from absence in a
 * whole-node list. Neither had any coverage, which is an uncomfortable place to
 * be for a pair of functions whose failure mode is deleting inventory that
 * should have been kept.
 */

TEST_F(SyscollectorImpTest, SweepContainerRowsCountsOnlyTheContainersItWasNamed)
{
#ifndef __linux__
    GTEST_SKIP() << "Container row sweeps are Linux-only";
#else
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);

    // An empty id names no container, and the scope it would produce is the
    // HOST's own rows -- container_id is "" for those. So it is skipped, and
    // not counted either: the return value is what the caller logs as the
    // number of containers removed.
    EXPECT_EQ(Syscollector::instance().sweepContainerRows({"", "gone-1", "gone-2"}), 2u);

    // Nothing named is not an error, and nothing stored is not either: a
    // container whose rows this agent never held sweeps cleanly.
    EXPECT_EQ(Syscollector::instance().sweepContainerRows({}), 0u);

    Syscollector::instance().destroy();
#endif
}

TEST_F(SyscollectorImpTest, SweepContainerRowsNotInKeepsEverythingWhenThereAreNoContainerRows)
{
#ifndef __linux__
    GTEST_SKIP() << "Container row sweeps are Linux-only";
#else
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);

    // No container has ever been inventoried here, so there is nothing absent
    // from the list to delete. The host's own rows carry container_id = "" and
    // the query excludes them explicitly -- without that, a node running no
    // containers at all would sweep its entire host inventory on every pass.
    EXPECT_EQ(Syscollector::instance().sweepContainerRowsNotIn({"still-here"}), 0u);

    // Same answer for an empty keep set, which is what a whole-node list
    // returns on a host whose last container just went.
    EXPECT_EQ(Syscollector::instance().sweepContainerRowsNotIn({}), 0u);

    Syscollector::instance().destroy();
#endif
}

TEST_F(SyscollectorImpTest, ADeletedContainerRowCarriesOneContainerBlockAndNoKubernetesSibling)
{
#ifndef __linux__
    GTEST_SKIP() << "Container row sweeps are Linux-only";
#else
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // First init only to create the schema on disk, so the row below can be
    // seeded into a table that exists.
    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);

    // The stored context carries BOTH shapes at once: the nested one the
    // producer emits today (D15), and the retired two-sibling one beside it.
    // Only the nested block may reach the document. A top-level "kubernetes"
    // is refused by every dynamic:strict wazuh-states-* template, so lifting
    // one could only ever have produced a document the indexer drops -- which
    // is why a reader that still handled it was worth deleting rather than
    // keeping as harmless. Reading only context["container"] makes the sibling
    // unreachable by construction; this pins that it stays so.
    EXPECT_TRUE(Syscollector::instance().storeContainerContext(
                    "c1",
                    R"({"container":{"id":"c1","name":"web","kubernetes":{"pod":{"name":"web-0"}}},)"
                    R"("kubernetes":{"pod":{"name":"retired-sibling"}}})"));
    Syscollector::instance().destroy();

    // sync = 1 because a DELETED row that was never synced is suppressed by the
    // document-limit accounting and would never reach the persist callback.
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);

    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db,
                           "INSERT INTO dbsync_processes "
                           "(container_id, pid, name, sync, checksum) "
                           "VALUES ('c1', '431625', 'nginx', 1, 'sum');",
                           nullptr,
                           nullptr,
                           &errMsg),
              SQLITE_OK)
            << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    sqlite3_close(db);

    std::vector<std::string> persisted;
    const auto capturePersist
    {
        [&persisted](const std::string&, Operation_t, const std::string&, const std::string & payload, uint64_t)
        {
            persisted.push_back(payload);
        }
    };

    Syscollector::instance().init(spInfoWrapper, reportFunction, capturePersist, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);

    // The container is gone, so its rows go -- and the DELETED event each one
    // produces is exactly the case the stored context exists to serve.
    EXPECT_EQ(Syscollector::instance().sweepContainerRows({"c1"}), 1u);

    ASSERT_EQ(persisted.size(), 1u) << "the swept row should have produced one stateful delete";

    const auto document = nlohmann::json::parse(persisted.front());

    EXPECT_FALSE(document.contains("kubernetes"))
            << "a top-level kubernetes sibling is the retired shape and is refused by the index template";

    ASSERT_TRUE(document.contains("container")) << "the delete must stay self-contained once the container is gone";
    EXPECT_EQ(document["container"]["id"], "c1");
    EXPECT_EQ(document["container"]["name"], "web");
    EXPECT_EQ(document["container"]["kubernetes"]["pod"]["name"], "web-0")
            << "the Kubernetes context belongs inside the container block, not beside it";

    Syscollector::instance().destroy();
#endif
}

TEST_F(SyscollectorImpTest, FailedContextLookupRetriesOnTheNextRow)
{
#ifndef __linux__
    GTEST_SKIP() << "Container contexts are Linux-only";
#else
    class FailingSelectDBSync : public DBSync
    {
        public:
            using DBSync::DBSync;
            int selects {0};

            void selectRows(const nlohmann::json& input, ResultCallbackData callback) override
            {
                if (++selects == 1)
                {
                    throw std::runtime_error("container context select failed");
                }

                DBSync::selectRows(input, callback);
            }
    };

    const auto info = std::make_shared<MockSysInfo>();
    EXPECT_CALL(*info, releaseThreadResources()).Times(testing::AnyNumber());
    auto& module = Syscollector::instance();
    module.init(info, reportFunction, persistFunction, logFunction,
                SYSCOLLECTOR_DB_PATH, "", "",
                3600, false, false, false, false, false, false, false,
                false, false, false, false, false, false, false);

    auto db = std::make_unique<FailingSelectDBSync>(HostType::AGENT, DbEngineType::SQLITE3,
                                                    SYSCOLLECTOR_DB_PATH, module.getCreateStatement(),
                                                    DbManagement::PERSISTENT, UPGRADE_SQL_STATEMENTS);
    auto* failingDb = db.get();
    module.m_spDBSync = std::move(db);
    ASSERT_TRUE(module.storeContainerContext("c1", R"({"container":{"id":"c1","name":"web"}})"));

    nlohmann::json row = {{"container_id", "c1"}, {"pid", "1"}, {"name", "worker"}};
    EXPECT_FALSE(module.ecsData(row, PROCESSES_TABLE).first.contains("container"));

    // A transient read failure must not strip the context from every later
    // row of the same container in this flush.
    row["pid"] = "2";
    const auto document = module.ecsData(row, PROCESSES_TABLE).first;
    EXPECT_EQ(failingDb->selects, 2);
    ASSERT_TRUE(document.contains("container"));
    EXPECT_EQ(document.at("container").at("id"), "c1");
    EXPECT_EQ(document.at("container").at("name"), "web");

    row["pid"] = "3";
    EXPECT_EQ(module.ecsData(row, PROCESSES_TABLE).first.at("container"), document.at("container"));
    EXPECT_EQ(failingDb->selects, 2) << "a successful lookup must still be memoized";
#endif
}

TEST_F(SyscollectorImpTest, EachContainersRowsCarryTheirOwnContextNotThePreviousContainers)
{
#ifndef __linux__
    GTEST_SKIP() << "Container row sweeps are Linux-only";
#else
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);

    EXPECT_TRUE(Syscollector::instance().storeContainerContext(
                    "a", R"({"container":{"id":"a","name":"alpha"}})"));
    EXPECT_TRUE(Syscollector::instance().storeContainerContext(
                    "b", R"({"container":{"id":"b","name":"bravo"}})"));
    Syscollector::instance().destroy();

    // ecsData() memoises the context it looked up so it reads and parses once
    // per container instead of once per row. The memo is keyed on the
    // container id, so the failure it has to be proved against is a stale hit:
    // container b being handed container a's context because the memo was
    // never refreshed.
    //
    // Two containers, two rows each -- and the rows are interleaved in the
    // table by primary key so a sweep cannot accidentally pass by visiting
    // them in a convenient order.
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);

    const char* seed =
        "INSERT INTO dbsync_processes (container_id, pid, name, sync, checksum) VALUES "
        "('a', '1', 'p1', 1, 's'),"
        "('a', '2', 'p2', 1, 's'),"
        "('b', '1', 'p1', 1, 's'),"
        "('b', '2', 'p2', 1, 's');";

    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db, seed, nullptr, nullptr, &errMsg), SQLITE_OK) << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    sqlite3_close(db);

    std::vector<std::string> persisted;
    const auto capturePersist
    {
        [&persisted](const std::string&, Operation_t, const std::string&, const std::string & payload, uint64_t)
        {
            persisted.push_back(payload);
        }
    };

    Syscollector::instance().init(spInfoWrapper, reportFunction, capturePersist, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);

    EXPECT_EQ(Syscollector::instance().sweepContainerRows({"a", "b"}), 2u);

    ASSERT_EQ(persisted.size(), 4u) << "four rows went, so four stateful deletes";

    std::map<std::string, int> namesById;

    for (const auto& payload : persisted)
    {
        const auto document = nlohmann::json::parse(payload);
        ASSERT_TRUE(document.contains("container"));
        namesById[document["container"]["id"].get<std::string>() + "/" +
                                                                 document["container"]["name"].get<std::string>()]++;
    }

    EXPECT_EQ(namesById["a/alpha"], 2) << "both of a's rows must carry a's own context";
    EXPECT_EQ(namesById["b/bravo"], 2) << "a memo that went stale would stamp alpha onto b's rows";
    EXPECT_EQ(namesById.size(), 2u) << "no row should carry a context belonging to neither container";

    Syscollector::instance().destroy();
#endif
}

/* --- schema migration
 *
 * DBSync only ever runs the create statement for a database it is creating
 * from nothing. An existing one reports PRAGMA user_version and is handed the
 * upgrade statements from that point on -- and until this branch, neither
 * consumer passed any, so an upgraded agent silently kept whatever schema it
 * already had and a newly added table was never created for it at all.
 *
 * These two tests are the pair that matters: the new database must come out
 * at the current version, and the old one must arrive at the same schema by
 * the other route, without losing what it was holding.
 */

/// Reads PRAGMA user_version from a closed database file.
static int readUserVersion(const char* path)
{
    sqlite3* db = nullptr;

    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK)
    {
        if (db)
        {
            sqlite3_close(db);
        }

        return -1;
    }

    sqlite3_stmt* stmt = nullptr;
    int version = -1;

    if (sqlite3_prepare_v2(db, "PRAGMA user_version;", -1, &stmt, nullptr) == SQLITE_OK &&
            sqlite3_step(stmt) == SQLITE_ROW)
    {
        version = sqlite3_column_int(stmt, 0);
    }

    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return version;
}

/// Whether a table exists in a closed database file.
static bool tableExists(const char* path, const char* table)
{
    sqlite3* db = nullptr;

    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK)
    {
        if (db)
        {
            sqlite3_close(db);
        }

        return false;
    }

    sqlite3_stmt* stmt = nullptr;
    bool found = false;

    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?;",
                           -1, &stmt, nullptr) == SQLITE_OK)
    {
        sqlite3_bind_text(stmt, 1, table, -1, SQLITE_STATIC);
        found = (sqlite3_step(stmt) == SQLITE_ROW);
    }

    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return found;
}

/// Whether `table` still has `column`, read from the table's own definition
/// rather than from a SELECT -- a dropped column has to be gone from the
/// schema, not merely absent from the rows.
static bool columnExists(const char* path, const std::string& table, const std::string& column)
{
    sqlite3* db = nullptr;

    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK)
    {
        if (db)
        {
            sqlite3_close(db);
        }

        return false;
    }

    sqlite3_stmt* stmt = nullptr;
    bool found = false;

    // PRAGMA takes no bindings, and `table` is a literal from this file.
    if (sqlite3_prepare_v2(db, ("PRAGMA table_info(" + table + ");").c_str(), -1, &stmt, nullptr) == SQLITE_OK)
    {
        while (sqlite3_step(stmt) == SQLITE_ROW)
        {
            const auto* name = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));

            if (name != nullptr && column == name)
            {
                found = true;
                break;
            }
        }
    }

    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return found;
}

/// Every table that carried the retired per-row context copy.
static const std::vector<std::string> LEGACY_CONTAINER_JSON_TABLES
{
    "dbsync_osinfo", "dbsync_hwinfo", "dbsync_hotfixes", "dbsync_packages",
    "dbsync_processes", "dbsync_ports", "dbsync_network_iface",
    "dbsync_network_protocol", "dbsync_network_address", "dbsync_users",
    "dbsync_groups", "dbsync_services", "dbsync_browser_extensions"
};

TEST_F(SyscollectorImpTest, AFreshDatabaseIsCreatedAtTheCurrentSchemaVersion)
{
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);
    Syscollector::instance().destroy();

    EXPECT_TRUE(tableExists(SYSCOLLECTOR_TEST_DB_PATH, "container_context"))
            << "a database created from nothing takes the create statement, which must carry every table";

    // A fresh database must land at the current version directly, or it would
    // be handed upgrades meant for older schemas on next start.
    EXPECT_EQ(readUserVersion(SYSCOLLECTOR_TEST_DB_PATH), CURRENT_SCHEMA_VERSION);

    // And it must arrive without the retired column, since it never replays
    // the DROP COLUMN upgrades that take it off an older database.
    for (const auto& table : LEGACY_CONTAINER_JSON_TABLES)
    {
        EXPECT_FALSE(columnExists(SYSCOLLECTOR_TEST_DB_PATH, table, "container_json"))
                << table << " was created carrying a column the create statement should no longer have";
    }
}

/// The schema as SQLite itself records it, with runs of whitespace collapsed so
/// that reindenting a DDL literal -- which is not a schema change -- does not
/// read as one. Identifier quoting is deliberately NOT normalised: if a table
/// ever comes back as CREATE TABLE "dbsync_groups", someone has rebuilt it by
/// creating under a temporary name and renaming, and ALTER TABLE ... RENAME
/// quotes the name it writes into sqlite_master.
static std::string schemaFingerprint(const char* path)
{
    sqlite3* db = nullptr;

    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK)
    {
        if (db)
        {
            sqlite3_close(db);
        }

        return "<unreadable>";
    }

    sqlite3_stmt* stmt = nullptr;
    std::string out;

    if (sqlite3_prepare_v2(db,
                           "SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master "
                           "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name;",
                           -1, &stmt, nullptr) == SQLITE_OK)
    {
        while (sqlite3_step(stmt) == SQLITE_ROW)
        {
            for (int col = 0; col < 4; ++col)
            {
                const auto* text = reinterpret_cast<const char*>(sqlite3_column_text(stmt, col));
                out += (text != nullptr ? text : "");
                out += '|';
            }

            out += '\n';
        }
    }

    sqlite3_finalize(stmt);
    sqlite3_close(db);

    // Collapse whitespace runs to a single space.
    std::string collapsed;
    bool inSpace = false;

    for (const auto character : out)
    {
        const bool isSpace = (character == ' ' || character == '\t' || character == '\r');

        if (isSpace)
        {
            inSpace = true;
            continue;
        }

        if (inSpace)
        {
            collapsed += ' ';
            inSpace = false;
        }

        collapsed += character;
    }

    return collapsed;
}

/// Lays down a database shaped exactly as released 5.0.0 left it: the frozen
/// v1 DDL, stamped version 1, with db_status_field_dm present on every table
/// except dbsync_hotfixes.
///
/// That unevenness is not incidental. SQLiteDBEngine adds the status column
/// lazily, the first time a table is named in a transaction, and
/// dbsync_hotfixes holds Windows-only data, so on a Linux agent it never gets
/// one. A rebuild that copied rows with SELECT * would pass against a tidy
/// fixture and fail on every real agent; leaving exactly one table without the
/// column is what makes that mistake visible here.
static void seedLegacyV1Database(const char* path)
{
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr), SQLITE_OK);

    std::string schema {LEGACY_V1_SCHEMA};

    for (const auto& table : LEGACY_CONTAINER_JSON_TABLES)
    {
        if (table != "dbsync_hotfixes")
        {
            schema += "ALTER TABLE " + table + " ADD COLUMN db_status_field_dm INTEGER DEFAULT 1;";
        }
    }

    schema += "PRAGMA user_version = 1;";

    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db, schema.c_str(), nullptr, nullptr, &errMsg), SQLITE_OK) << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    sqlite3_close(db);
}

TEST_F(SyscollectorImpTest, AnExistingDatabaseIsUpgradedWithoutLosingWhatItHeld)
{
    seedLegacyV1Database(SYSCOLLECTOR_TEST_DB_PATH);

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);

    // Three keys of different widths, and a row carrying NULLs in non-key
    // columns, because the rebuild names every column explicitly and a
    // mis-ordered list would land values in the wrong ones.
    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db,
                           "INSERT INTO dbsync_processes (pid, name, checksum, version) "
                           "VALUES ('1', 'host-proc', 'proc-sum', 7);"
                           "INSERT INTO dbsync_groups (group_id, group_name, checksum) "
                           "VALUES (0, 'root', 'group-sum');"
                           "INSERT INTO dbsync_packages (name, version_, architecture, type, path, checksum, vendor) "
                           "VALUES ('bash', '5.2', 'amd64', 'deb', '/', 'pkg-sum', NULL);",
                           nullptr, nullptr, &errMsg), SQLITE_OK) << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    sqlite3_close(db);

    ASSERT_EQ(readUserVersion(SYSCOLLECTOR_TEST_DB_PATH), 1) << "precondition: a version-1 database";
    ASSERT_FALSE(tableExists(SYSCOLLECTOR_TEST_DB_PATH, "container_context"));
    ASSERT_FALSE(columnExists(SYSCOLLECTOR_TEST_DB_PATH, "dbsync_groups", "container_id"))
            << "precondition: a released 5.0.0 database has no container_id anywhere";

    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);
    Syscollector::instance().destroy();

    EXPECT_EQ(readUserVersion(SYSCOLLECTOR_TEST_DB_PATH), CURRENT_SCHEMA_VERSION)
            << "the upgrade must advance the recorded version";
    EXPECT_TRUE(tableExists(SYSCOLLECTOR_TEST_DB_PATH, "container_context"))
            << "the upgrade statement is the only route by which an existing database gains the table";

    for (const auto& table : LEGACY_CONTAINER_JSON_TABLES)
    {
        EXPECT_TRUE(columnExists(SYSCOLLECTOR_TEST_DB_PATH, table, "container_id"))
                << table << " did not gain container_id, so container and host rows will collide in it";
        EXPECT_FALSE(columnExists(SYSCOLLECTOR_TEST_DB_PATH, table, "db_status_field_dm"))
                << table << " kept the status column through the rebuild; it is per-transaction state "
                << "and SQLiteDBEngine adds it back on first use";
        EXPECT_FALSE(tableExists(SYSCOLLECTOR_TEST_DB_PATH, (table + "_upgrade_v16_old").c_str()))
                << table << " left its rebuild scratch table behind";
    }

    // container_id has to lead the key, not merely exist: it is what separates
    // a container's row from the host's.
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READONLY, nullptr), SQLITE_OK);

    sqlite3_stmt* stmt = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(db, "PRAGMA table_info(dbsync_groups);", -1, &stmt, nullptr), SQLITE_OK);

    std::string leadingKeyColumn;

    while (sqlite3_step(stmt) == SQLITE_ROW)
    {
        if (sqlite3_column_int(stmt, 5) == 1)
        {
            leadingKeyColumn = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        }
    }

    sqlite3_finalize(stmt);
    EXPECT_EQ(leadingKeyColumn, "container_id");

    // The rows must survive with their checksums and versions untouched. A
    // checksum that changed here would resync that agent's whole inventory on
    // upgrade, which is the cost this approach exists to avoid paying; a
    // version that reset would make the indexer noop the document instead.
    ASSERT_EQ(sqlite3_prepare_v2(db,
                                 "SELECT container_id || '/' || name || '/' || checksum || '/' || version "
                                 "FROM dbsync_processes;", -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    EXPECT_STREQ(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0)), "/host-proc/proc-sum/7");
    sqlite3_finalize(stmt);

    ASSERT_EQ(sqlite3_prepare_v2(db,
                                 "SELECT container_id || '/' || group_name || '/' || checksum "
                                 "FROM dbsync_groups;", -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    EXPECT_STREQ(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0)), "/root/group-sum");
    sqlite3_finalize(stmt);

    // The NULL must still be a NULL, in the column it started in.
    ASSERT_EQ(sqlite3_prepare_v2(db,
                                 "SELECT name, checksum, vendor IS NULL FROM dbsync_packages;",
                                 -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    EXPECT_STREQ(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0)), "bash");
    EXPECT_STREQ(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1)), "pkg-sum");
    EXPECT_EQ(sqlite3_column_int(stmt, 2), 1) << "a NULL was filled in, so the copy shifted a column";
    sqlite3_finalize(stmt);

    ASSERT_EQ(sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    EXPECT_STREQ(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0)), "ok");
    sqlite3_finalize(stmt);

    sqlite3_close(db);
}

TEST_F(SyscollectorImpTest, AContainerRowNoLongerCollidesWithTheHostRow)
{
    // The defect this migration exists to fix: on a 5.0.0 schema the key is
    // (group_name), so a container's 'root' group is the host's row. Through
    // DBSync the two scopes then overwrite each other on alternating scans.
    seedLegacyV1Database(SYSCOLLECTOR_TEST_DB_PATH);

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);
    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db, "INSERT INTO dbsync_groups (group_id, group_name, checksum) "
                           "VALUES (0, 'root', 'host-sum');", nullptr, nullptr, &errMsg), SQLITE_OK)
            << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    // Before the migration a container's root group cannot coexist with it.
    ASSERT_NE(sqlite3_exec(db, "INSERT INTO dbsync_groups (group_id, group_name, checksum) "
                           "VALUES (0, 'root', 'ctr-sum');", nullptr, nullptr, nullptr), SQLITE_OK)
            << "precondition: the 5.0.0 key already rejects a second 'root'";
    sqlite3_close(db);

    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);
    Syscollector::instance().destroy();

    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);
    errMsg = nullptr;
    EXPECT_EQ(sqlite3_exec(db, "INSERT INTO dbsync_groups (container_id, group_id, group_name, checksum) "
                           "VALUES ('c1', 0, 'root', 'ctr-sum');", nullptr, nullptr, &errMsg), SQLITE_OK)
            << "a container's root group still collides with the host's: " << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    sqlite3_stmt* stmt = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(db, "SELECT count(*) FROM dbsync_groups WHERE group_name = 'root';",
                                 -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    EXPECT_EQ(sqlite3_column_int(stmt, 0), 2) << "the host and container rows must coexist";
    sqlite3_finalize(stmt);
    sqlite3_close(db);
}

TEST_F(SyscollectorImpTest, AMigratedDatabaseHasTheSchemaOfAFreshOne)
{
    // Nothing in the code keeps getCreateStatement() and getUpgradeStatements()
    // converging; this test is the only thing that does. An edit to a DDL
    // constant changes the created side and not the migrated one, and the only
    // way back to green is to append a migration entry that makes the same
    // change to a database that already exists -- which is the append-only
    // discipline the upgrade list documents, enforced rather than asked for.
    constexpr auto MIGRATED_DB_PATH {"syscollector_migrated_test.db"};
    std::remove(MIGRATED_DB_PATH);

    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Created from nothing: takes the create statement.
    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);
    Syscollector::instance().destroy();

    // Reached by the other route: a released 5.0.0 database, replayed forward.
    seedLegacyV1Database(MIGRATED_DB_PATH);
    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  MIGRATED_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);
    Syscollector::instance().destroy();

    EXPECT_EQ(readUserVersion(SYSCOLLECTOR_TEST_DB_PATH), readUserVersion(MIGRATED_DB_PATH));
    EXPECT_EQ(schemaFingerprint(SYSCOLLECTOR_TEST_DB_PATH), schemaFingerprint(MIGRATED_DB_PATH))
            << "a migrated database and a freshly created one must be the same database";

    std::remove(MIGRATED_DB_PATH);
}

/// Reads a container's stored context, or "" when it has none.
static std::string readStoredContext(const char* path, const char* containerId)
{
    sqlite3* db = nullptr;

    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK)
    {
        if (db)
        {
            sqlite3_close(db);
        }

        return {};
    }

    sqlite3_stmt* stmt = nullptr;
    std::string context;

    if (sqlite3_prepare_v2(db, "SELECT context FROM container_context WHERE container_id=?;",
                           -1, &stmt, nullptr) == SQLITE_OK)
    {
        sqlite3_bind_text(stmt, 1, containerId, -1, SQLITE_STATIC);

        if (sqlite3_step(stmt) == SQLITE_ROW)
        {
            const auto* text = sqlite3_column_text(stmt, 0);
            context = text ? reinterpret_cast<const char*>(text) : "";
        }
    }

    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return context;
}

TEST_F(SyscollectorImpTest, AContainersContextIsStoredOncePerContainerNotOncePerRow)
{
#ifndef __linux__
    GTEST_SKIP() << "The container baseline is Linux-only";
#else
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);

    const std::string context {R"({"container":{"id":"c1","name":"web"}})"};

    EXPECT_TRUE(Syscollector::instance().storeContainerContext("c1", context));

    // An empty id names no container. Refusing it matters because the return
    // value gates whether that container's rows are emitted at all, and rows
    // under an empty container_id are the HOST's.
    EXPECT_FALSE(Syscollector::instance().storeContainerContext("", context));

    // Repeating an unchanged context is accepted without a second write. The
    // assertion that it was not rewritten is the one below on the stored
    // value; what matters here is that an unchanged context still reports
    // success, because reporting failure would skip the container's rows.
    EXPECT_TRUE(Syscollector::instance().storeContainerContext("c1", context));

    // A changed context replaces the stored one rather than accumulating.
    const std::string edited {R"({"container":{"id":"c1","name":"web","labels":{"tier":"edge"}}})"};
    EXPECT_TRUE(Syscollector::instance().storeContainerContext("c1", edited));

    Syscollector::instance().destroy();

    EXPECT_EQ(readStoredContext(SYSCOLLECTOR_TEST_DB_PATH, "c1"), edited)
            << "one row per container, holding the latest context";
    EXPECT_EQ(readStoredContext(SYSCOLLECTOR_TEST_DB_PATH, ""), "")
            << "the host is not a container and must never acquire a context row";
#endif
}

TEST_F(SyscollectorImpTest, ADeleteIsDescribedByTheContextStoredOnceNotByTheRow)
{
#ifndef __linux__
    GTEST_SKIP() << "The container baseline is Linux-only";
#else
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);

    EXPECT_TRUE(Syscollector::instance().storeContainerContext(
                    "c1", R"({"container":{"id":"c1","name":"web","kubernetes":{"pod":{"name":"web-0"}}}})"));
    Syscollector::instance().destroy();

    // The row carries NO context of its own -- there is no longer a column it
    // could carry one in. Everything the delete says about the container
    // therefore has to come from the context stored once, which is the point.
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);

    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db,
                           "INSERT INTO dbsync_processes (container_id, pid, name, sync, checksum) "
                           "VALUES ('c1', '431625', 'nginx', 1, 'sum');",
                           nullptr, nullptr, &errMsg), SQLITE_OK) << (errMsg ? errMsg : "");

    if (errMsg)
    {
        sqlite3_free(errMsg);
    }

    sqlite3_close(db);

    std::vector<std::string> persisted;
    const auto capturePersist
    {
        [&persisted](const std::string&, Operation_t, const std::string&, const std::string & payload, uint64_t)
        {
            persisted.push_back(payload);
        }
    };

    Syscollector::instance().init(spInfoWrapper, reportFunction, capturePersist, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);

    EXPECT_EQ(Syscollector::instance().sweepContainerRows({"c1"}), 1u);

    ASSERT_EQ(persisted.size(), 1u);
    const auto document = nlohmann::json::parse(persisted.front());

    ASSERT_TRUE(document.contains("container"))
            << "the delete must still describe the container, with nothing on the row to describe it";
    EXPECT_EQ(document["container"]["name"], "web");
    EXPECT_EQ(document["container"]["kubernetes"]["pod"]["name"], "web-0");
    EXPECT_FALSE(document.contains("kubernetes"));

    Syscollector::instance().destroy();

    // And the context goes only after the delete that needed it.
    EXPECT_EQ(readStoredContext(SYSCOLLECTOR_TEST_DB_PATH, "c1"), "")
            << "a swept container keeps no context behind it";
#endif
}

TEST_F(SyscollectorImpTest, AContextOrphanedByACrashIsRecoveredByTheNextSweep)
{
#ifndef __linux__
    GTEST_SKIP() << "The container baseline is Linux-only";
#else
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                  SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                  3600, false, false, false, false, false, false, false,
                                  false, false, false, false, false, false, false);

    // "orphan" is the state left by a crash between deleting a container's
    // rows and deleting its context: a context with no rows anywhere. Walking
    // the inventory tables can never find it again, precisely because the rows
    // it would have been found by are gone -- only the live list can identify
    // it, which is what the prune uses.
    EXPECT_TRUE(Syscollector::instance().storeContainerContext("orphan", R"({"container":{"id":"orphan"}})"));
    EXPECT_TRUE(Syscollector::instance().storeContainerContext("alive", R"({"container":{"id":"alive"}})"));

    EXPECT_EQ(Syscollector::instance().pruneContainerContexts({"alive"}), 1u)
            << "exactly the one context whose container is not live";

    Syscollector::instance().destroy();

    EXPECT_EQ(readStoredContext(SYSCOLLECTOR_TEST_DB_PATH, "orphan"), "");
    EXPECT_EQ(readStoredContext(SYSCOLLECTOR_TEST_DB_PATH, "alive"), R"({"container":{"id":"alive"}})")
            << "a live container must keep its context, or its next delete cannot describe it";
#endif
}

TEST_F(SyscollectorImpTest, ARecreatedDatabaseGetsItsContextsWrittenAgain)
{
#ifndef __linux__
    GTEST_SKIP() << "The container baseline is Linux-only";
#else
    const auto spInfoWrapper {std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    const auto start = [&spInfoWrapper]()
    {
        Syscollector::instance().init(spInfoWrapper, reportFunction, persistFunction, logFunction,
                                      SYSCOLLECTOR_TEST_DB_PATH, "", "",
                                      3600, false, false, false, false, false, false, false,
                                      false, false, false, false, false, false, false);
    };

    const std::string context {R"({"container":{"id":"c1","name":"web"}})"};

    start();
    EXPECT_TRUE(Syscollector::instance().storeContainerContext("c1", context));

    // The unchanged-context shortcut remembers what it wrote. Once the database
    // holding those writes is gone, that memory describes nothing and must not
    // suppress the write into the new one.
    Syscollector::instance().deleteDatabase();
    Syscollector::instance().destroy();

    start();
    EXPECT_TRUE(Syscollector::instance().storeContainerContext("c1", context));
    Syscollector::instance().destroy();

    EXPECT_EQ(readStoredContext(SYSCOLLECTOR_TEST_DB_PATH, "c1"), context)
            << "rows stored under c1 in the new database need their context row";
#endif
}

TEST_F(SyscollectorImpTest, TheScanMutexCanBeHeldFromOutsideTheModule)
{
    // wm_sync_module takes this around a synchronization so a scan cannot start
    // half way through one. Nothing else covered the pair.
    Syscollector::instance().lockScanMutex();
    EXPECT_FALSE(Syscollector::instance().isScanning()) << "no scan is running, so holding the lock cannot report one";
    Syscollector::instance().unlockScanMutex();
}

TEST_F(SyscollectorImpTest, OrderingFieldsAreTableSpecificAndUnknownTablesHaveNone)
{
    EXPECT_EQ(Syscollector::instance().getFirstPrimaryKeyField(OS_TABLE), std::string {OS_ORDER_BY});

    // Packages order by more than one field: name alone is not stable enough to
    // page through, which is what the ordering exists for.
    EXPECT_EQ(Syscollector::instance().getFirstPrimaryKeyField(PACKAGES_TABLE), std::string {PACKAGES_ORDER_BY});

    // An unknown table yields no ordering rather than a guess, so the caller
    // builds no ORDER BY at all instead of one naming a column that is not there.
    EXPECT_TRUE(Syscollector::instance().getFirstPrimaryKeyField("dbsync_not_a_table").empty());
}

TEST_F(SyscollectorImpTest, AnOrderByClauseSplitsEveryFieldAndCarriesTheDirection)
{
    EXPECT_EQ(Syscollector::instance().buildOrderByClause(PACKAGES_ORDER_BY, true),
              "name COLLATE NOCASE ASC, type COLLATE NOCASE ASC");

    EXPECT_EQ(Syscollector::instance().buildOrderByClause(OS_ORDER_BY, false),
              "os_name COLLATE NOCASE DESC");

    // No fields means no clause -- not "ORDER BY", which would not parse.
    EXPECT_TRUE(Syscollector::instance().buildOrderByClause("", true).empty());
}
