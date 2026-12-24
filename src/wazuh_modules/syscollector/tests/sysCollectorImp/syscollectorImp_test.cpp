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
#include <set>
#include <sqlite3.h>
#include <thread>

#include "syscollectorImp_test.h"
#include "syscollector.hpp"
#include "module_query_errors.h"
#include "syscollectorTablesDef.hpp"
#include "schemaValidator.hpp"
#include "hashHelper.h"

#include <mock_sysinfo.hpp>
#include "mock_agent_sync_protocol.hpp"

constexpr auto SYSCOLLECTOR_DB_PATH {":memory:"};
constexpr auto SYSCOLLECTOR_TEST_DB_PATH {"syscollector_test.db"};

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
#define EXPECT_CALL_BROWSER_EXTENSIONS_JSON R"([{"browser_name":"chrome","user_id":"S-1-5-21-1234567890-987654321-1122334455-1001","package_name":"uBlock Origin","package_id":"cjpalhdlnbpafiamejdnhcphjbkeiagm","package_version_":"1.52.2","package_description":"Finally, an efficient wide-spectrum content blocker. Easy on CPU and memory.","package_vendor":"Raymond Hill","package_build_version":"","package_path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\cjpalhdlnbpafiamejdnhcphjbkeiagm\\1.52.2_0","browser_profile_name":"Default","browser_profile_path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default","package_reference":"https://clients2.google.com/service/update2/crx","package_permissions":"[\\\"activeTab\\\",\\\"storage\\\",\\\"tabs\\\",\\\"webNavigation\\\"]","package_type":"extension","package_enabled":1,"package_visible":0,"package_autoupdate":1,"package_persistent":0,"package_from_webstore":1,"browser_profile_referenced":1,"package_installed":"2024-03-15T08:03:41.000Z","file_hash_sha256":"a1b2c3d4e5f6789012345678901234567890abcdef123456789012345678901234","scan_time":"2020/12/28 21:49:50"}])"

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
    R"({"collector":"dbsync_users","data":{"event":{"changed_fields":[],"type":"created"},"host":{"ip":["192.168.0.84"]},"login":{"status":false,"tty":"pts/0","type":"user"},"process":{"pid":"129870"},"user":{"auth_failures":{"count":0,"timestamp":0},"created":0,"full_name":"root","group":{"id":0,"id_signed":0},"groups":["root","adm","sudo"],"home":"/root","id":"0","is_hidden":false,"is_remote":true,"last_login":"1749605216","name":"root","password":{"expiration_date":-1,"hash_algorithm":"y","inactive_days":null,"last_change":1745971200.0,"last_set_time":"2025-04-30T00:00:00.000Z","max_days_between_changes":99999,"min_days_between_changes":0,"status":"active","warning_days_before_expiration":7},"roles":["sudo"],"shell":"/bin/bash","type":null,"uid_signed":0,"uuid":null}},"module":"inventory"})"
};
const auto expected_dbsync_services
{
    R"({"collector":"dbsync_services","data":{"error":{"log":{"file":{"path":null}}},"event":{"changed_fields":[],"type":"created"},"file":{"path":"sourcePath"},"log":{"file":{"path":null}},"process":{"args":null,"executable":"/usr/bin/wazuh-agent","group":{"name":null},"pid":1234,"root_directory":null,"user":{"name":null},"working_directory":null},"service":{"address":"/lib/systemd/system/wazuh-agent.service","description":"Monitors system activity","enabled":"enabled","exit_code":0,"following":"following","frequency":null,"id":"wazuh-agent","inetd_compatibility":null,"name":"Wazuh Agent","object_path":"objectPath","restart":null,"start_type":"auto","starts":{"on_mount":null,"on_not_empty_directory":null,"on_path_modified":null},"state":"running","sub_state":"subState","target":{"address":"jobPath","ephemeral_id":"0","type":"jobType"},"type":"type","win32_exit_code":0}},"module":"inventory"})"
};
const auto expected_dbsync_browser_extensions
{
    R"({"collector":"dbsync_browser_extensions","data":{"browser":{"name":"chrome","profile":{"name":"Default","path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default","referenced":true}},"event":{"changed_fields":[],"type":"created"},"file":{"hash":{"sha256":"a1b2c3d4e5f6789012345678901234567890abcdef123456789012345678901234"}},"package":{"autoupdate":true,"build_version":null,"description":"Finally, an efficient wide-spectrum content blocker. Easy on CPU and memory.","enabled":true,"from_webstore":true,"id":"cjpalhdlnbpafiamejdnhcphjbkeiagm","installed":"2024-03-15T08:03:41.000Z","name":"uBlock Origin","path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\cjpalhdlnbpafiamejdnhcphjbkeiagm\\1.52.2_0","permissions":["[\\\"activeTab\\\"","\\\"storage\\\"","\\\"tabs\\\"","\\\"webNavigation\\\"]"],"persistent":false,"reference":"https://clients2.google.com/service/update2/crx","type":"extension","vendor":"Raymond Hill","version":"1.52.2","visible":false},"user":{"id":"S-1-5-21-1234567890-987654321-1122334455-1001"}},"module":"inventory"})"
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
using ::testing::Invoke;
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
    R"({"checksum":{"hash":{"sha1":"953afad272bd71146fd17507337d5b9e891f215a"}},"host":{"ip":["192.168.0.84"]},"login":{"status":false,"tty":"pts/0","type":"user"},"process":{"pid":"129870"},"user":{"auth_failures":{"count":0,"timestamp":0},"created":0,"full_name":"root","group":{"id":0,"id_signed":0},"groups":["root","adm","sudo"],"home":"/root","id":"0","is_hidden":false,"is_remote":true,"last_login":"1749605216","name":"root","password":{"expiration_date":-1,"hash_algorithm":"y","inactive_days":null,"last_change":1745971200.0,"last_set_time":"2025-04-30T00:00:00.000Z","max_days_between_changes":99999,"min_days_between_changes":0,"status":"active","warning_days_before_expiration":7},"roles":["sudo"],"shell":"/bin/bash","type":null,"uid_signed":0,"uuid":null}})"
};
static const auto expectedPersistService
{
    R"({"checksum":{"hash":{"sha1":"daa615e783788aec35ae17eeed912ace3910f209"}},"error":{"log":{"file":{"path":null}}},"file":{"path":"sourcePath"},"log":{"file":{"path":null}},"process":{"args":null,"executable":"/usr/bin/wazuh-agent","group":{"name":null},"pid":1234,"root_directory":null,"user":{"name":null},"working_directory":null},"service":{"address":"/lib/systemd/system/wazuh-agent.service","description":"Monitors system activity","enabled":"enabled","exit_code":0,"following":"following","frequency":null,"id":"wazuh-agent","inetd_compatibility":null,"name":"Wazuh Agent","object_path":"objectPath","restart":null,"start_type":"auto","starts":{"on_mount":null,"on_not_empty_directory":null,"on_path_modified":null},"state":"running","sub_state":"subState","target":{"address":"jobPath","ephemeral_id":"0","type":"jobType"},"type":"type","win32_exit_code":0}})"
};
static const auto expectedPersistBrowserExtension
{
    R"({"browser":{"name":"chrome","profile":{"name":"Default","path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default","referenced":true}},"checksum":{"hash":{"sha1":"b70caf57029c4baac73477f9210b15baf57d8112"}},"file":{"hash":{"sha256":"a1b2c3d4e5f6789012345678901234567890abcdef123456789012345678901234"}},"package":{"autoupdate":true,"build_version":null,"description":"Finally, an efficient wide-spectrum content blocker. Easy on CPU and memory.","enabled":true,"from_webstore":true,"id":"cjpalhdlnbpafiamejdnhcphjbkeiagm","installed":"2024-03-15T08:03:41.000Z","name":"uBlock Origin","path":"C:\\Users\\john.doe\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\cjpalhdlnbpafiamejdnhcphjbkeiagm\\1.52.2_0","permissions":["[\\\"activeTab\\\"","\\\"storage\\\"","\\\"tabs\\\"","\\\"webNavigation\\\"]"],"persistent":false,"reference":"https://clients2.google.com/service/update2/crx","type":"extension","vendor":"Raymond Hill","version":"1.52.2","visible":false},"user":{"id":"S-1-5-21-1234567890-987654321-1122334455-1001"}})"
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

static void runPortsScan(const bool portsAll,
                         const nlohmann::json& ports,
                         const std::vector<std::string>& expectedPorts,
                         const char* dbPath = SYSCOLLECTOR_DB_PATH)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(ports));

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

    EXPECT_CALL(wrapper, callbackMock(testing::_)).Times(0);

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
        [&spInfoWrapper, &callbackData, &callbackDataPersist, &logCallback, portsAll, dbPath]()
        {
            Syscollector::instance().init(spInfoWrapper,
                                          callbackData,
                                          callbackDataPersist,
                                          logCallback,
                                          dbPath,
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

static const auto DUPLICATED_PORTS = nlohmann::json::parse(
                                         R"([{"file_inode":10,"source_ip":"127.0.0.1","source_port":631,"process_pid":0,"process_name":"cupsd","network_transport":"tcp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"listening","host_network_egress_queue":0},
                                                                       {"file_inode":10,"source_ip":"127.0.0.1","source_port":631,"process_pid":0,"process_name":"cupsd-dup","network_transport":"tcp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"listening","host_network_egress_queue":0},
                                                                       {"file_inode":11,"source_ip":"10.0.0.1","source_port":22,"process_pid":0,"process_name":"sshd","network_transport":"tcp","destination_ip":"10.0.0.2","destination_port":5000,"host_network_ingress_queue":0,"interface_state":"established","host_network_egress_queue":0},
                                                                       {"file_inode":11,"source_ip":"10.0.0.1","source_port":22,"process_pid":0,"process_name":"sshd-dup","network_transport":"tcp","destination_ip":"10.0.0.2","destination_port":5000,"host_network_ingress_queue":0,"interface_state":"established","host_network_egress_queue":0},
                                                                       {"file_inode":20,"source_ip":"127.0.0.53","source_port":53,"process_pid":0,"process_name":"resolved","network_transport":"udp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"","host_network_egress_queue":0},
                                                                       {"file_inode":20,"source_ip":"127.0.0.53","source_port":53,"process_pid":0,"process_name":"resolved-dup","network_transport":"udp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"","host_network_egress_queue":0},
                                                                       {"file_inode":21,"source_ip":"0.0.0.0","source_port":5353,"process_pid":0,"process_name":"avahi","network_transport":"udp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"","host_network_egress_queue":0}])");

TEST_F(SyscollectorImpTest, PortsDuplicated)
{
    runPortsScan(false, DUPLICATED_PORTS, {"created:tcp:631:cupsd", "created:udp:53:resolved", "created:udp:5353:avahi"});
}

TEST_F(SyscollectorImpTest, PortsAllDuplicated)
{
    runPortsScan(true, DUPLICATED_PORTS, {"created:tcp:631:cupsd", "created:tcp:22:sshd", "created:udp:53:resolved", "created:udp:5353:avahi"});
}

static nlohmann::json tcpPortRow(const int64_t inode, const int port, const int remotePort, const std::string& state,
                                 const std::string& process)
{
    return nlohmann::json
    {
        {"file_inode", inode}, {"source_ip", "10.0.0.1"}, {"source_port", port}, {"process_pid", 0},
        {"process_name", process}, {"network_transport", "tcp"}, {"destination_ip", "10.0.0.2"},
        {"destination_port", remotePort}, {"host_network_ingress_queue", 0}, {"interface_state", state},
        {"host_network_egress_queue", 0}
    };
}

TEST_F(SyscollectorImpTest, PortsAllSkipsTimeWait)
{
    auto ports = nlohmann::json::array();
    ports.push_back(tcpPortRow(10, 80, 0, "listening", "nginx"));
    ports.push_back(tcpPortRow(11, 22, 5000, "established", "sshd"));
    ports.push_back(tcpPortRow(12, 40001, 443, "syn_sent", "curl"));
    ports.push_back(tcpPortRow(13, 40002, 443, "close_wait", "java"));
    ports.push_back(tcpPortRow(14, 40003, 443, "fin_wait2", "python"));
    ports.push_back(tcpPortRow(0, 40004, 443, "time_wait", "outbound"));
    ports.push_back(tcpPortRow(0, 80, 50000, "time_wait", "inbound"));
    // Windows reports inode 0: a TIME_WAIT row listed first must not hide the live session sharing its key.
    ports.push_back(tcpPortRow(0, 445, 50001, "time_wait", "smb-closed"));
    ports.push_back(tcpPortRow(0, 445, 50002, "established", "smb"));
    ports.push_back(nlohmann::json::parse(
                        R"({"file_inode":20,"source_ip":"127.0.0.53","source_port":53,"process_pid":0,"process_name":"resolved","network_transport":"udp","destination_ip":"0.0.0.0","destination_port":0,"host_network_ingress_queue":0,"interface_state":"","host_network_egress_queue":0})"));

    runPortsScan(true, ports,
    {
        "created:tcp:80:nginx", "created:tcp:22:sshd", "created:tcp:40001:curl", "created:tcp:40002:java",
        "created:tcp:40003:python", "created:tcp:445:smb", "created:udp:53:resolved"
    });
}

TEST_F(SyscollectorImpTest, PortsListeningOnlyReportsListenersOnly)
{
    auto ports = nlohmann::json::array();
    ports.push_back(tcpPortRow(10, 80, 0, "listening", "nginx"));
    ports.push_back(tcpPortRow(11, 22, 5000, "established", "sshd"));
    ports.push_back(tcpPortRow(0, 40004, 443, "time_wait", "outbound"));

    runPortsScan(false, ports, {"created:tcp:80:nginx"});
}

TEST_F(SyscollectorImpTest, PortsAllNewTimeWaitSetReportsNoChange)
{
    auto firstWalk = nlohmann::json::array();
    firstWalk.push_back(tcpPortRow(11, 22, 5000, "established", "sshd"));
    firstWalk.push_back(tcpPortRow(0, 40001, 443, "time_wait", "outbound"));
    firstWalk.push_back(tcpPortRow(0, 40002, 443, "time_wait", "outbound"));

    auto secondWalk = nlohmann::json::array();
    secondWalk.push_back(tcpPortRow(11, 22, 5000, "established", "sshd"));
    secondWalk.push_back(tcpPortRow(0, 40003, 443, "time_wait", "outbound"));
    secondWalk.push_back(tcpPortRow(0, 40004, 443, "time_wait", "outbound"));

    runPortsScan(true, firstWalk, {"created:tcp:22:sshd"}, SYSCOLLECTOR_TEST_DB_PATH);
    runPortsScan(true, secondWalk, {}, SYSCOLLECTOR_TEST_DB_PATH);
}

struct PersistedPort
{
    Operation_t operation;
    std::string id;
    nlohmann::json data;
};

// One agent run with only ports enabled: a single scan, then stop. Returns what was persisted.
static std::vector<PersistedPort> runPortsAgent(const nlohmann::json& ports, const bool portsAll)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, ports()).WillRepeatedly(Return(ports));

    std::mutex persistedMutex;
    std::vector<PersistedPort> persisted;
    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&persistedMutex, &persisted](const std::string & id, Operation_t operation, const std::string&, const std::string & data, uint64_t)
        {
            std::lock_guard<std::mutex> lock{persistedMutex};
            persisted.push_back({operation, id, nlohmann::json::parse(data)});
        }
    };

    std::function<void(const std::string&)> callbackData
    {
        [](const std::string&) {}
    };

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
            // A short interval: a stop notified while the scan thread is about to wait can be missed, and the
            // interval then bounds how long that thread sleeps before it sees the stop.
            Syscollector::instance().init(spInfoWrapper,
                                          callbackData,
                                          callbackDataPersist,
                                          logCallback,
                                          SYSCOLLECTOR_TEST_DB_PATH,
                                          "",
                                          "",
                                          1, true, false, false, false, false, true, portsAll, false, false, false, false, false, false, true);

            Syscollector::instance().start();
        }
    };

    const auto scanResult {portsScanned.get_future().wait_for(std::chrono::seconds{30})};
    Syscollector::instance().destroy();

    if (t.joinable())
    {
        t.join();
    }

    // The first destroy() can find the scan mutex still held and skip closing the database; t is
    // joined now, so no scan or callback runs any more, and this one closes it.
    Syscollector::instance().destroy();

    EXPECT_EQ(std::future_status::ready, scanResult);

    std::lock_guard<std::mutex> lock{persistedMutex};
    return persisted;
}

static nlohmann::json portRow(const int64_t inode,
                              const std::string& transport,
                              const std::string& sourceIp,
                              const int64_t sourcePort,
                              const std::string& destinationIp,
                              const int64_t destinationPort,
                              const int64_t pid,
                              const std::string& state,
                              const std::string& processName = "proc")
{
    return {{"file_inode", inode},
        {"network_transport", transport},
        {"source_ip", sourceIp},
        {"source_port", sourcePort},
        {"destination_ip", destinationIp},
        {"destination_port", destinationPort},
        {"host_network_egress_queue", 0},
        {"host_network_ingress_queue", 0},
        {"interface_state", state},
        {"process_pid", pid},
        {"process_name", processName}};
}

// transport:source:destination:pid of a persisted port document.
static std::string portSummary(const nlohmann::json& doc)
{
    return doc.at("network").at("transport").get<std::string>() + ":" +
           doc.at("source").at("ip").at(0).get<std::string>() + ":" +
           std::to_string(doc.at("source").at("port").get<int64_t>()) + ":" +
           (doc.at("destination").at("ip").is_null() ? std::string {} : doc.at("destination").at("ip").at(0).get<std::string>()) + ":" +
           std::to_string(doc.at("destination").at("port").get<int64_t>()) + ":" +
           std::to_string(doc.at("process").at("pid").get<int64_t>());
}

// Lowercase hex of the SHA-1, written here rather than with a library helper so the expected values
// do not depend on the helper the code under test uses.
static std::string sha1Hex(const std::string& content)
{
    Utils::HashData hash(Utils::HashType::Sha1);
    hash.update(content.c_str(), content.size());

    std::string hex;
    char byteHex[3];

    for (const auto byte : hash.hash())
    {
        std::snprintf(byteHex, sizeof(byteHex), "%02x", static_cast<unsigned int>(byte));
        hex += byteHex;
    }

    return hex;
}

static std::string portsHashId(const std::string& primaryKey)
{
    return sha1Hex(std::string {"dbsync_ports:"} + primaryKey);
}

TEST_F(SyscollectorImpTest, PortsWithoutInodeReportEverySessionAndProcess)
{
    nlohmann::json ports = nlohmann::json::array();
    ports.push_back(portRow(0, "tcp", "0.0.0.0", 445, "0.0.0.0", 0, 4, "listening"));
    // A server's sessions on one local address, one per client.
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 445, "10.0.0.20", 50001, 4, "established"));
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 445, "10.0.0.21", 50002, 4, "established"));
    // The same session read twice, or held by a second process, is still one row.
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 445, "10.0.0.20", 50001, 4, "established"));
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 445, "10.0.0.20", 50001, 5, "established"));
    // Several processes bound to one UDP address.
    ports.push_back(portRow(0, "udp", "0.0.0.0", 5353, "", 0, 100, ""));
    ports.push_back(portRow(0, "udp", "0.0.0.0", 5353, "", 0, 200, ""));
    // Addresses whose fields run together the same way are different sockets.
    ports.push_back(portRow(0, "tcp", "10.0.0.1", 22, "0.0.0.0", 0, 300, "listening"));
    ports.push_back(portRow(0, "tcp", "10.0.0.12", 2, "0.0.0.0", 0, 300, "listening"));

    const auto persisted {runPortsAgent(ports, true)};

    std::set<std::string> summaries;
    std::set<std::string> ids;

    for (const auto& doc : persisted)
    {
        EXPECT_EQ(OPERATION_CREATE, doc.operation);
        summaries.insert(portSummary(doc.data));
        ids.insert(doc.id);
    }

    EXPECT_EQ(persisted.size(), 7u);
    EXPECT_EQ(ids.size(), 7u);
    const std::set<std::string> expected
    {
        "tcp:0.0.0.0:445:0.0.0.0:0:4",
        "tcp:10.0.0.5:445:10.0.0.20:50001:4",
        "tcp:10.0.0.5:445:10.0.0.21:50002:4",
        "udp:0.0.0.0:5353::0:100",
        "udp:0.0.0.0:5353::0:200",
        "tcp:10.0.0.1:22:0.0.0.0:0:300",
        "tcp:10.0.0.12:2:0.0.0.0:0:300"
    };
    EXPECT_EQ(summaries, expected);
}

TEST_F(SyscollectorImpTest, PortsListeningOnlyWithoutInodeReportEveryListener)
{
    nlohmann::json ports = nlohmann::json::array();
    ports.push_back(portRow(0, "tcp", "0.0.0.0", 5355, "0.0.0.0", 0, 10, "listening"));
    ports.push_back(portRow(0, "tcp", "0.0.0.0", 5355, "0.0.0.0", 0, 20, "listening"));
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 5355, "10.0.0.20", 50001, 10, "established"));
    // UDP is reported whatever the setting.
    ports.push_back(portRow(0, "udp", "0.0.0.0", 5454, "0.0.0.0", 0, 30, ""));
    ports.push_back(portRow(0, "udp", "0.0.0.0", 5454, "0.0.0.0", 0, 40, ""));

    const auto persisted {runPortsAgent(ports, false)};

    std::set<std::string> summaries;

    for (const auto& doc : persisted)
    {
        summaries.insert(portSummary(doc.data));
    }

    const std::set<std::string> expected {"tcp:0.0.0.0:5355:0.0.0.0:0:10", "tcp:0.0.0.0:5355:0.0.0.0:0:20",
                                          "udp:0.0.0.0:5454:0.0.0.0:0:30", "udp:0.0.0.0:5454:0.0.0.0:0:40"};
    EXPECT_EQ(persisted.size(), 4u);
    EXPECT_EQ(summaries, expected);
}

TEST_F(SyscollectorImpTest, PortsWithInodeKeepTheirIdentity)
{
    nlohmann::json ports = nlohmann::json::array();
    ports.push_back(portRow(11, "tcp", "10.0.0.1", 22, "10.0.0.2", 5000, 100, "established", "sshd"));
    // A second process holding the same socket is still the same row.
    ports.push_back(portRow(11, "tcp", "10.0.0.1", 22, "10.0.0.2", 5000, 101, "established", "sshd"));

    auto persisted {runPortsAgent(ports, true)};

    ASSERT_EQ(persisted.size(), 1u);
    EXPECT_EQ(OPERATION_CREATE, persisted[0].operation);
    EXPECT_EQ(persisted[0].id, portsHashId("11:tcp:10.0.0.1:22"));
    EXPECT_EQ(persisted[0].data.at("process").at("pid"), 100);

    // The socket moving to another process is a change of that row, under the same ID.
    ports.erase(0);
    persisted = runPortsAgent(ports, true);

    ASSERT_EQ(persisted.size(), 1u);
    EXPECT_EQ(OPERATION_MODIFY, persisted[0].operation);
    EXPECT_EQ(persisted[0].id, portsHashId("11:tcp:10.0.0.1:22"));
    EXPECT_EQ(persisted[0].data.at("process").at("pid"), 101);
}

TEST_F(SyscollectorImpTest, PortsWithoutInodeKeepTheirIdAcrossScans)
{
    nlohmann::json ports = nlohmann::json::array();
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 3389, "10.0.0.20", 50001, 900, "established", "svchost"));

    auto persisted {runPortsAgent(ports, true)};

    ASSERT_EQ(persisted.size(), 1u);
    EXPECT_EQ(OPERATION_CREATE, persisted[0].operation);
    EXPECT_EQ(persisted[0].id, portsHashId("0:tcp:10.0.0.5:3389:10.0.0.20:50001"));

    // Nothing changed: no event.
    EXPECT_TRUE(runPortsAgent(ports, true).empty());

    ports[0]["host_network_egress_queue"] = 5;
    persisted = runPortsAgent(ports, true);

    ASSERT_EQ(persisted.size(), 1u);
    EXPECT_EQ(OPERATION_MODIFY, persisted[0].operation);
    EXPECT_EQ(persisted[0].id, portsHashId("0:tcp:10.0.0.5:3389:10.0.0.20:50001"));
}

static void execSql(sqlite3* db, const std::string& sql)
{
    char* errMsg {nullptr};

    if (SQLITE_OK != sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &errMsg))
    {
        const std::string msg {errMsg ? errMsg : "unknown error"};
        sqlite3_free(errMsg);
        FAIL() << sql << ": " << msg;
    }
}

using Rows = std::vector<std::vector<std::string>>;

static Rows selectSql(sqlite3* db, const std::string& sql)
{
    Rows rows;
    sqlite3_stmt* stmt {nullptr};

    if (SQLITE_OK != sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr))
    {
        ADD_FAILURE() << sql << ": " << sqlite3_errmsg(db);
        return rows;
    }

    while (SQLITE_ROW == sqlite3_step(stmt))
    {
        std::vector<std::string> row;

        for (int i = 0; i < sqlite3_column_count(stmt); ++i)
        {
            const auto text {sqlite3_column_text(stmt, i)};
            row.emplace_back(text ? reinterpret_cast<const char*>(text) : "NULL");
        }

        rows.push_back(std::move(row));
    }

    sqlite3_finalize(stmt);
    return rows;
}

// A database written by an agent from before port_key. Every row is kept with an empty port_key,
// which is its old ID: rows with an inode report nothing; a row now keyed by its remote address is
// reported deleted under the old ID and added under the new one.
TEST_F(SyscollectorImpTest, PortsUpgradeReplacesRowsKeyedAgainUnderTheirOldId)
{
    nlohmann::json ports = nlohmann::json::array();
    ports.push_back(portRow(11, "tcp", "10.0.0.1", 22, "0.0.0.0", 0, 100, "listening", "sshd"));
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 445, "10.0.0.20", 50001, 4, "established", "System"));

    ASSERT_EQ(runPortsAgent(ports, true).size(), 2u);

    sqlite3* db {nullptr};
    ASSERT_EQ(SQLITE_OK, sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr));

    // Back to the schema before port_key, as version 2 of the database.
    execSql(db, R"(CREATE TABLE dbsync_ports_old (
       network_transport TEXT, source_ip TEXT, source_port BIGINT, destination_ip TEXT, destination_port BIGINT,
       host_network_egress_queue BIGINT, host_network_ingress_queue BIGINT, file_inode BIGINT, interface_state TEXT,
       process_pid BIGINT, process_name TEXT, sync INTEGER DEFAULT 0, checksum TEXT, version INTEGER NOT NULL DEFAULT 1,
       PRIMARY KEY (file_inode, network_transport, source_ip, source_port)) WITHOUT ROWID;)");
    execSql(db, "INSERT INTO dbsync_ports_old SELECT network_transport, source_ip, source_port, destination_ip, destination_port, "
            "host_network_egress_queue, host_network_ingress_queue, file_inode, interface_state, process_pid, process_name, "
            "sync, checksum, version FROM dbsync_ports;");
    execSql(db, "DROP TABLE dbsync_ports;");
    execSql(db, "ALTER TABLE dbsync_ports_old RENAME TO dbsync_ports;");
    execSql(db, "UPDATE dbsync_ports SET version = 7;");
    execSql(db, "PRAGMA user_version = 2;");
    const auto checksumBefore {selectSql(db, "SELECT checksum FROM dbsync_ports WHERE source_port = 22;")};
    sqlite3_close(db);

    const auto persisted {runPortsAgent(ports, true)};

    std::set<std::pair<Operation_t, std::string>> events;

    for (const auto& doc : persisted)
    {
        events.emplace(doc.operation, doc.id);
    }

    const std::set<std::pair<Operation_t, std::string>> expected
    {
        {OPERATION_DELETE, portsHashId("0:tcp:10.0.0.5:445")},
        {OPERATION_CREATE, portsHashId("0:tcp:10.0.0.5:445:10.0.0.20:50001")}
    };
    EXPECT_EQ(persisted.size(), 2u);
    EXPECT_EQ(events, expected);

    ASSERT_EQ(SQLITE_OK, sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READONLY, nullptr));
    const Rows latestVersion {{std::to_string(UPGRADE_SQL_STATEMENTS.size() + 1)}};
    const Rows keys {{"0", "445", "10.0.0.20:50001"}, {"11", "22", ""}};
    EXPECT_EQ(selectSql(db, "PRAGMA user_version;"), latestVersion);
    EXPECT_EQ(selectSql(db, "SELECT file_inode, source_port, port_key FROM dbsync_ports ORDER BY file_inode, source_port DESC;"), keys);
    // A row that keeps its ID is copied as it was.
    const Rows keptVersion {{"7"}};
    EXPECT_EQ(selectSql(db, "SELECT checksum FROM dbsync_ports WHERE source_port = 22;"), checksumBefore);
    EXPECT_EQ(selectSql(db, "SELECT version FROM dbsync_ports WHERE source_port = 22;"), keptVersion);
    sqlite3_close(db);
}

// Linux lists half-open (syn_recv) and orphaned sockets with no inode: like Windows and macOS
// sessions, they are told apart by the remote address.
TEST_F(SyscollectorImpTest, PortsInOtherStatesWithoutInodeReportEverySession)
{
    nlohmann::json ports = nlohmann::json::array();
    ports.push_back(portRow(7, "tcp", "10.0.0.5", 443, "0.0.0.0", 0, 100, "listening"));
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 443, "10.0.0.20", 50001, 0, "syn_recv"));
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 443, "10.0.0.21", 50002, 0, "syn_recv"));
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 443, "10.0.0.22", 50003, 0, "fin_wait2"));

    const auto persisted {runPortsAgent(ports, true)};

    std::set<std::string> ids;

    for (const auto& doc : persisted)
    {
        ids.insert(doc.id);
    }

    const std::set<std::string> expected {portsHashId("7:tcp:10.0.0.5:443"),
                                          portsHashId("0:tcp:10.0.0.5:443:10.0.0.20:50001"),
                                          portsHashId("0:tcp:10.0.0.5:443:10.0.0.21:50002"),
                                          portsHashId("0:tcp:10.0.0.5:443:10.0.0.22:50003")};
    EXPECT_EQ(persisted.size(), 4u);
    EXPECT_EQ(ids, expected);
}

// TIME_WAIT sockets have no inode on any platform and are skipped before any key is built.
TEST_F(SyscollectorImpTest, PortsTimeWaitWithoutInodeAreNotReported)
{
    nlohmann::json ports = nlohmann::json::array();
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 443, "10.0.0.20", 50001, 0, "time_wait"));
    ports.push_back(portRow(0, "tcp", "10.0.0.5", 443, "10.0.0.21", 50002, 0, "time_wait"));

    EXPECT_TRUE(runPortsAgent(ports, true).empty());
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

TEST_F(SyscollectorImpTest, usersWindowsNotCollectedFlagsAreStoredAndReportedAsNull)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(
                                                            R"([{"host_ip":" ","login_status":0,"login_tty":" ","login_type":" ","process_pid":-1,"user_auth_failed_count":-1,"user_auth_failed_timestamp":" ","user_created":" ","user_full_name":"Administrator","user_group_id":513,"user_group_id_signed":513,"user_groups":"Administrators","user_home":"C:\\Users\\Administrator","user_id":500,"user_is_hidden":-1,"user_is_remote":-1,"user_last_login":" ","user_name":"Administrator","user_password_expiration_date":" ","user_password_hash_algorithm":" ","user_password_inactive_days":-1,"user_password_last_change":1745971200,"user_password_max_days_between_changes":-1,"user_password_min_days_between_changes":-1,"user_password_status":"active","user_password_warning_days_before_expiration":-1,"user_roles":" ","user_shell":" ","user_type":"local","user_uid_signed":500,"user_uuid":"S-1-5-21-1-2-3-500"}])"_json));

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

    const std::string expectedFlags {R"("is_hidden":null,"is_remote":null)"};

    EXPECT_CALL(wrapper, callbackMock(testing::HasSubstr(expectedFlags))).Times(1);
    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::_, testing::HasSubstr(expectedFlags), testing::_)).Times(1);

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
                                          3600, true, false, false, false, false, false, false, false, false, false, true, false, false, true);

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
                                  false);  // notifyOnFirstScan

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
                                  false);  // notifyOnFirstScan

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
                                  false);  // notifyOnFirstScan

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
                                  false);  // notifyOnFirstScan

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

TEST_F(SyscollectorImpTest, browserExtensionEpochInstallTimeIsReportedAsISO8601)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Older agents stored epoch seconds, which the index reads as milliseconds (a 1970 date).
    // A value that is neither epoch seconds nor ISO 8601 (including milliseconds) is sent as null.
    auto extensionsJson = nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON);
    extensionsJson.at(0)["package_installed"] = "1710489821";
    auto malformed = extensionsJson.at(0);
    // Each row needs its own primary key (browser, user, profile, name, version)
    malformed["package_name"] = "Malformed install time";
    malformed["package_id"] = "malformedinstalltime";
    malformed["package_path"] = "C:\\malformed";
    malformed["package_installed"] = "abc";
    extensionsJson.push_back(malformed);
    auto milliseconds = extensionsJson.at(0);
    milliseconds["package_name"] = "Milliseconds install time";
    milliseconds["package_id"] = "millisecondsinstalltime";
    milliseconds["package_path"] = "C:\\milliseconds";
    milliseconds["package_installed"] = "1710489821000";
    extensionsJson.push_back(milliseconds);

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, services()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(Return(extensionsJson));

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
            if (index == "wazuh-states-inventory-browser-extensions")
            {
                auto jsonData = nlohmann::json::parse(data);

                if (jsonData["package"]["id"] == "malformedinstalltime" || jsonData["package"]["id"] == "millisecondsinstalltime")
                {
                    EXPECT_TRUE(jsonData["package"]["installed"].is_null());
                }
                else
                {
                    EXPECT_EQ(jsonData["package"]["installed"], "2024-03-15T08:03:41.000Z");
                }
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-browser-extensions"), testing::_, testing::_)).Times(3);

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
                                          3600, true, false, false, false, false, false, false, false, false, false, false, false, true, false);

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

// An older agent stored the extension install time as epoch seconds. The same date collected now in
// ISO 8601 refreshes the state document without a stateless event; a real change is still reported.
TEST_F(SyscollectorImpTest, extensionInstallTimeStoredAsEpochRaisesNoChangeEventAfterUpgrade)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    // Only read from the scan thread, and only switched while no instance is running.
    bool upgraded{false};

    EXPECT_CALL(*spInfoWrapper, browserExtensions()).WillRepeatedly(testing::Invoke(
                                                                        [&upgraded]()
    {
        auto unchanged = nlohmann::json::parse(EXPECT_CALL_BROWSER_EXTENSIONS_JSON)[0];
        unchanged["package_installed"] = upgraded ? "2024-03-15T08:03:41.000Z" : "1710489821";

        // Also disabled while the agent was down.
        auto disabled = unchanged;
        disabled["package_name"] = "Disabled extension";
        disabled["package_enabled"] = upgraded ? 0 : 1;

        return nlohmann::json::array({unchanged, disabled});
    }));

    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);
    EXPECT_CALL(*spInfoWrapper, networks()).Times(0);
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).Times(0);
    EXPECT_CALL(*spInfoWrapper, users()).Times(0);
    EXPECT_CALL(*spInfoWrapper, services()).Times(0);

    std::mutex eventsMutex;
    std::map<std::string, std::vector<nlohmann::json>> stateful;
    std::map<std::string, std::vector<nlohmann::json>> stateless;

    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&eventsMutex, &stateful](const std::string&, Operation_t, const std::string & index, const std::string & data, uint64_t)
        {
            std::lock_guard<std::mutex> lock{eventsMutex};
            stateful[index].push_back(nlohmann::json::parse(data));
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

    // One agent run on the on-disk database: a single scan, then stop once it has ended.
    const auto runAgent
    {
        [&]()
        {
            std::mutex endedMutex;
            std::condition_variable endedCv;
            bool ended {false};
            std::function<void(const modules_log_level_t, const std::string&)> logCallback
            {
                [&endedMutex, &endedCv, &ended](const modules_log_level_t, const std::string & log)
                {
                    if (log == "Ending browser extensions scan")
                    {
                        {
                            std::lock_guard<std::mutex> lock{endedMutex};
                            ended = true;
                        }
                        endedCv.notify_all();
                    }
                }
            };

            std::thread t
            {
                [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &logCallback]()
                {
                    Syscollector::instance().init(spInfoWrapper,
                                                  callbackDataDelta,
                                                  callbackDataPersist,
                                                  logCallback,
                                                  SYSCOLLECTOR_TEST_DB_PATH,
                                                  "",
                                                  "",
                                                  3600, true, false, false, false, false, false, false, false, false, false, false, false, true, false);

                    Syscollector::instance().start();
                }
            };

            bool scanEnded {false};
            {
                std::unique_lock<std::mutex> lock{endedMutex};
                scanEnded = endedCv.wait_for(lock, std::chrono::seconds(30), [&ended]()
                {
                    return ended;
                });
            }

            // The scan thread keeps the scan mutex until it waits on the interval, so this stop cannot be missed.
            if (scanEnded)
            {
                Syscollector::instance().lockScanMutex();
                Syscollector::instance().unlockScanMutex();
            }

            Syscollector::instance().destroy();

            if (t.joinable())
            {
                t.join();
            }

            // The first destroy() can skip closing the database while a scan holds its mutex.
            Syscollector::instance().destroy();

            EXPECT_TRUE(scanEnded);
        }
    };

    runAgent();
    upgraded = true;
    runAgent();

    // Both rows are refreshed in the state document, now with the ISO 8601 value stored.
    const auto& docs = stateful["wazuh-states-inventory-browser-extensions"];
    ASSERT_EQ(docs.size(), 4u);

    for (const auto& doc : docs)
    {
        EXPECT_EQ(doc["package"]["installed"], "2024-03-15T08:03:41.000Z");
    }

    // notifyOnFirstScan is disabled, so the first run reports nothing. After the restart only the
    // disabled extension is reported, and its install time is not among the changes.
    const auto& events = stateless["dbsync_browser_extensions"];
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0]["data"]["package"]["name"], "Disabled extension");
    EXPECT_EQ(events[0]["data"]["event"]["type"], "modified");
    EXPECT_EQ(events[0]["data"]["event"]["changed_fields"], R"(["package.enabled"])"_json);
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

// A user value of -1 means the platform does not provide the number; it must be reported as null
// instead of as a real pid, count or number of days.
TEST_F(SyscollectorImpTest, usersNotCollectedNumbersAreReportedAsNull)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Invoke([]()
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_USERS_JSON);
        data[0]["process_pid"] = -1;
        data[0]["user_group_id"] = -1;
        data[0]["user_group_id_signed"] = -1;
        data[0]["user_auth_failed_count"] = -1;
        data[0]["user_password_inactive_days"] = -1;
        data[0]["user_password_max_days_between_changes"] = -1;
        data[0]["user_password_min_days_between_changes"] = -1;
        data[0]["user_password_warning_days_before_expiration"] = -1;
        data[0]["user_password_status"] = "locked";
        return data;
    }));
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

            if (index == "wazuh-states-inventory-users")
            {
                EXPECT_TRUE(jsonData["process"]["pid"].is_null());
                EXPECT_TRUE(jsonData["user"]["group"]["id"].is_null());
                EXPECT_TRUE(jsonData["user"]["group"]["id_signed"].is_null());
                EXPECT_TRUE(jsonData["user"]["auth_failures"]["count"].is_null());
                EXPECT_TRUE(jsonData["user"]["password"]["inactive_days"].is_null());
                EXPECT_TRUE(jsonData["user"]["password"]["max_days_between_changes"].is_null());
                EXPECT_TRUE(jsonData["user"]["password"]["min_days_between_changes"].is_null());
                EXPECT_TRUE(jsonData["user"]["password"]["warning_days_before_expiration"].is_null());
                EXPECT_EQ(jsonData["user"]["password"]["status"], "locked");
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-users"), testing::_, testing::_)).Times(1);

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
                                          3600, true, false, false, false, false, false, false, false, false, false, true, false, false, false);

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

    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

// Linux shadow 0 ("must change at next login") means no change date.
TEST_F(SyscollectorImpTest, usersWithoutPasswordChangeDateReportNullLastChangeAndLastSetTime)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Invoke([]()
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_USERS_JSON);
        data[0]["user_password_last_change"] = 0;
        return data;
    }));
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

            if (index == "wazuh-states-inventory-users")
            {
                EXPECT_TRUE(jsonData["user"]["password"]["last_change"].is_null());
                EXPECT_TRUE(jsonData["user"]["password"]["last_set_time"].is_null());
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-users"), testing::_, testing::_)).Times(1);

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
                                          3600, true, false, false, false, false, false, false, false, false, false, true, false, false, false);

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

    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, usersWithPasswordChangeAtInt32MaxKeepLastChange)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Invoke([]()
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_USERS_JSON);
        data[0]["user_password_last_change"] = 2147483647;
        return data;
    }));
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

            if (index == "wazuh-states-inventory-users")
            {
                EXPECT_EQ(jsonData["user"]["password"]["last_change"], 2147483647);
                EXPECT_EQ(jsonData["user"]["password"]["last_set_time"], "2038-01-19T03:14:07.000Z");
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-users"), testing::_, testing::_)).Times(1);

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
                                          3600, true, false, false, false, false, false, false, false, false, false, true, false, false, false);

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

    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, usersWithPasswordChangeAboveInt32MaxReportNullLastChange)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Invoke([]()
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_USERS_JSON);
        data[0]["user_password_last_change"] = 2147483648LL;
        return data;
    }));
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

            if (index == "wazuh-states-inventory-users")
            {
                EXPECT_TRUE(jsonData["user"]["password"]["last_change"].is_null());

                if (sizeof(std::time_t) == 4)
                {
                    // No date is representable with a 32-bit time_t.
                    EXPECT_TRUE(jsonData["user"]["password"]["last_set_time"].is_null());
                }
                else
                {
                    EXPECT_EQ(jsonData["user"]["password"]["last_set_time"], "2038-01-19T03:14:08.000Z");
                }
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-users"), testing::_, testing::_)).Times(1);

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
                                          3600, true, false, false, false, false, false, false, false, false, false, true, false, false, false);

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

    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, usersWithPasswordChangeAboveUint32MaxReportNullDates)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Invoke([]()
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_USERS_JSON);
        data[0]["user_password_last_change"] = 4294967296LL;
        return data;
    }));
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

            if (index == "wazuh-states-inventory-users")
            {
                EXPECT_TRUE(jsonData["user"]["password"]["last_change"].is_null());
                EXPECT_TRUE(jsonData["user"]["password"]["last_set_time"].is_null());
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-users"), testing::_, testing::_)).Times(1);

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
                                          3600, true, false, false, false, false, false, false, false, false, false, true, false, false, false);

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

    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

TEST_F(SyscollectorImpTest, usersDeltaReportsNotCollectedNumbersAsNull)
{
    const auto data = nlohmann::json::parse(R"({"process_pid":-1,"user_auth_failed_count":"-1","user_password_inactive_days":-1,"user_password_max_days_between_changes":30})");

    const auto ecs = Syscollector::instance().ecsUsersData(data, false);

    EXPECT_TRUE(ecs.at("process").at("pid").is_null());
    EXPECT_TRUE(ecs.at("user").at("auth_failures").at("count").is_null());
    EXPECT_TRUE(ecs.at("user").at("password").at("inactive_days").is_null());
    EXPECT_EQ(ecs.at("user").at("password").at("max_days_between_changes"), 30);
    EXPECT_FALSE(ecs.at("user").contains("name"));
    EXPECT_FALSE(ecs.at("user").at("password").contains("last_change"));
}

// An unknown account state (" ", e.g. Windows SYSTEM) must be reported as a null status.
TEST_F(SyscollectorImpTest, usersWithUnknownPasswordStatusReportNullStatus)
{
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    EXPECT_CALL(*spInfoWrapper, hardware()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, os()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, networks()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, packages(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json{}));
    EXPECT_CALL(*spInfoWrapper, users()).WillRepeatedly(Invoke([]()
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_USERS_JSON);
        data[0]["user_password_status"] = " ";
        return data;
    }));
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

            if (index == "wazuh-states-inventory-users")
            {
                EXPECT_TRUE(jsonData["user"]["password"]["status"].is_null());
            }

            wrapperPersist.callbackMock(id, operation, index, data, version);
        }
    };

    EXPECT_CALL(wrapperPersist, callbackMock(testing::_, testing::_, testing::Eq("wazuh-states-inventory-users"), testing::_, testing::_)).Times(1);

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
                                          3600, true, false, false, false, false, false, false, false, false, false, true, false, false, false);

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

    SchemaValidator::SchemaValidatorFactory::getInstance().reset();
}

// Lowercase hex SHA-1 of a row's dump, the checksum formula of 5.0.x agents (size included).
static std::string legacyRowChecksum(const nlohmann::json& row)
{
    return sha1Hex(row.dump());
}

// A row stored by an older agent whose checksum was computed another way, but whose columns are
// unchanged, must refresh its state document without a stateless event. So must an install time the
// older agent did not collect, but only on that first scan: later, a date lost and found again is
// reported both ways. A real change made while the agent was down must still be reported.
// Sets the install time version for one test, and restores the build's own when the test ends.
struct PackagesInstallTimeVersionGuard
{
    explicit PackagesInstallTimeVersionGuard(int64_t version)
    {
        Syscollector::instance().setPackagesInstallTimeVersion(version);
    }

    ~PackagesInstallTimeVersionGuard()
    {
        Syscollector::instance().setPackagesInstallTimeVersion(Syscollector::PACKAGES_INSTALL_TIME_VERSION);
    }
};

TEST_F(SyscollectorImpTest, rowsDifferingOnlyInChecksumAfterUpgradeRaiseNoChangeEvent)
{
    // A build that collects install times 5.0.x did not.
    const PackagesInstallTimeVersionGuard installTimeVersion {1};
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    const auto unchangedPackage = nlohmann::json::parse(
                                      R"({"architecture":"amd64","category":"x11","name":"xserver-xorg","priority":"optional","size":4558446240,"source":"xorg","version_":"1:7.7+19ubuntu14","type":"deb","path":" "})");
    const auto changedPackageBefore = nlohmann::json::parse(
                                          R"({"architecture":"amd64","category":"web","name":"curl","priority":"optional","size":520192,"source":"curl","version_":"8.5.0-2ubuntu10","type":"deb","path":" "})");
    auto changedPackageAfter = changedPackageBefore;
    changedPackageAfter["priority"] = "important";
    // Its size, a volatile column, also moved since the older agent's last scan.
    const auto resizedPackageBefore = nlohmann::json::parse(
                                          R"({"architecture":"amd64","category":"libs","name":"libc6","priority":"required","size":13592576,"source":"glibc","version_":"2.39-0ubuntu8","type":"deb","path":" "})");
    auto resizedPackageAfter = resizedPackageBefore;
    resizedPackageAfter["size"] = 13600768;
    // An install time the older agent did not collect (dpkg, Homebrew, npm, pypi).
    const auto untimedPackageBefore = nlohmann::json::parse(
                                          R"({"architecture":"amd64","category":"utils","name":"tree","priority":"optional","size":104448,"source":"tree","version_":"2.1.1-2ubuntu3","type":"deb","path":" ","installed":" "})");
    // Its install time as collected from the upgrade on; switched only while no instance is running.
    std::string treeInstalled {"2024-03-15T08:03:41.000Z"};

    // Only read from the scan thread, and only switched while no instance is running.
    bool upgraded{false};

    EXPECT_CALL(*spInfoWrapper, packages(_)).WillRepeatedly(testing::Invoke(
                                                                [&](std::function<void(nlohmann::json&)> callback)
    {
        auto first = unchangedPackage;
        callback(first);
        auto second = upgraded ? changedPackageAfter : changedPackageBefore;
        callback(second);
        auto third = upgraded ? resizedPackageAfter : resizedPackageBefore;
        callback(third);
        auto fourth = untimedPackageBefore;

        if (upgraded)
        {
            fourth["installed"] = treeInstalled;
        }

        callback(fourth);
    }));

    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(testing::Invoke(
                                                             []()
    {
        auto data = nlohmann::json::parse(EXPECT_CALL_GROUPS_JSON);
        // The fixture's nulls never match the stored row; providers send " " for missing values.
        data[0]["group_description"] = " ";
        data[0]["group_uuid"] = " ";
        return data;
    }));

    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);
    EXPECT_CALL(*spInfoWrapper, networks()).Times(0);
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).Times(0);
    EXPECT_CALL(*spInfoWrapper, users()).Times(0);
    EXPECT_CALL(*spInfoWrapper, services()).Times(0);
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).Times(0);

    std::mutex eventsMutex;
    std::map<std::string, std::vector<nlohmann::json>> stateful;
    std::map<std::string, std::vector<nlohmann::json>> stateless;

    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [&eventsMutex, &stateful](const std::string&, Operation_t, const std::string & index, const std::string & data, uint64_t)
        {
            std::lock_guard<std::mutex> lock{eventsMutex};
            stateful[index].push_back(nlohmann::json::parse(data));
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
    // stop once both scans have ended.
    const auto runAgent
    {
        [&]()
        {
            std::mutex endedMutex;
            std::condition_variable endedCv;
            std::set<std::string> ended;
            std::function<void(const modules_log_level_t, const std::string&)> logCallback
            {
                [&endedMutex, &endedCv, &ended](const modules_log_level_t, const std::string & log)
                {
                    if (log == "Ending packages scan" || log == "Ending groups scan")
                    {
                        {
                            std::lock_guard<std::mutex> lock{endedMutex};
                            ended.insert(log);
                        }
                        endedCv.notify_all();
                    }
                }
            };

            std::thread t
            {
                [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &logCallback]()
                {
                    Syscollector::instance().init(spInfoWrapper,
                                                  callbackDataDelta,
                                                  callbackDataPersist,
                                                  logCallback,
                                                  SYSCOLLECTOR_TEST_DB_PATH,
                                                  "",
                                                  "",
                                                  3600, true, false, false, false, true, false, false, false, false, true, false, false, false, false);

                    Syscollector::instance().start();
                }
            };

            bool bothEnded {false};
            {
                std::unique_lock<std::mutex> lock{endedMutex};
                bothEnded = endedCv.wait_for(lock, std::chrono::seconds(30), [&ended]()
                {
                    return ended.size() == 2;
                });
            }

            // The scan thread keeps the scan mutex until it waits on the interval, so this stop cannot be missed.
            if (bothEnded)
            {
                Syscollector::instance().lockScanMutex();
                Syscollector::instance().unlockScanMutex();
            }

            Syscollector::instance().destroy();

            if (t.joinable())
            {
                t.join();
            }

            // The first destroy() can skip closing the database while a scan holds its mutex.
            Syscollector::instance().destroy();

            EXPECT_TRUE(bothEnded);
        }
    };

    runAgent();

    // What a 5.0.x agent left on disk: the same columns under a checksum computed another way.
    const auto unchangedLegacyChecksum {legacyRowChecksum(unchangedPackage)};
    {
        sqlite3* db {nullptr};
        ASSERT_EQ(SQLITE_OK, sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READWRITE, nullptr));
        execSql(db, "UPDATE dbsync_packages SET checksum = '" + unchangedLegacyChecksum + "' WHERE name = 'xserver-xorg';");
        execSql(db, "UPDATE dbsync_packages SET checksum = '" + legacyRowChecksum(changedPackageBefore) + "' WHERE name = 'curl';");
        execSql(db, "UPDATE dbsync_packages SET checksum = '" + legacyRowChecksum(resizedPackageBefore) + "' WHERE name = 'libc6';");
        execSql(db, "UPDATE dbsync_packages SET checksum = '" + legacyRowChecksum(untimedPackageBefore) + "' WHERE name = 'tree';");
        // A 5.0.x agent never collected every install time.
        execSql(db, "DELETE FROM table_metadata WHERE table_name = 'packages_install_time_version';");
        execSql(db, "UPDATE dbsync_groups SET checksum = 'checksum-computed-by-an-older-agent';");
        sqlite3_close(db);
    }

    upgraded = true;
    runAgent();

    // Every row is refreshed in the state document, so it carries the checksum the agent now computes.
    const auto& packageDocs = stateful["wazuh-states-inventory-packages"];
    ASSERT_EQ(packageDocs.size(), 8u);
    const auto unchangedDoc {std::find_if(packageDocs.begin() + 4, packageDocs.end(), [](const nlohmann::json & doc)
    {
        return doc["package"]["name"] == "xserver-xorg";
    })};
    ASSERT_NE(unchangedDoc, packageDocs.end());
    EXPECT_NE((*unchangedDoc)["checksum"]["hash"]["sha1"], unchangedLegacyChecksum);
    ASSERT_EQ(stateful["wazuh-states-inventory-groups"].size(), 2u);

    // notifyOnFirstScan is disabled, so the first run reports nothing. After the restart only the
    // real change is reported; the rows whose checksum alone differs, and the newly collected install
    // time, are not.
    EXPECT_TRUE(stateless["dbsync_groups"].empty());
    const auto& packageEvents = stateless["dbsync_packages"];
    ASSERT_EQ(packageEvents.size(), 1u);
    EXPECT_EQ(packageEvents[0]["data"]["event"]["type"], "modified");
    EXPECT_EQ(packageEvents[0]["data"]["package"]["name"], "curl");
    EXPECT_EQ(packageEvents[0]["data"]["event"]["changed_fields"], R"(["package.priority"])"_json);
    EXPECT_EQ(packageEvents[0]["data"]["package"]["previous"]["priority"], "optional");

    // The stored checksums are now the current ones, so a further scan finds nothing to refresh or report.
    runAgent();
    EXPECT_EQ(stateful["wazuh-states-inventory-packages"].size(), 8u);
    EXPECT_EQ(stateful["wazuh-states-inventory-groups"].size(), 2u);
    EXPECT_EQ(stateless["dbsync_packages"].size(), 1u);
    EXPECT_TRUE(stateless["dbsync_groups"].empty());

    // From then on the install time is tracked like any column: lost in one scan and found again in
    // the next, both moves are reported.
    treeInstalled = " ";
    runAgent();
    treeInstalled = "2024-03-15T08:03:41.000Z";
    runAgent();
    EXPECT_EQ(stateful["wazuh-states-inventory-packages"].size(), 10u);
    ASSERT_EQ(packageEvents.size(), 3u);

    for (std::size_t index = 1; index < packageEvents.size(); ++index)
    {
        EXPECT_EQ(packageEvents[index]["data"]["package"]["name"], "tree");
        EXPECT_EQ(packageEvents[index]["data"]["event"]["changed_fields"], R"(["package.installed"])"_json);
    }

    EXPECT_TRUE(packageEvents[1]["data"]["package"]["installed"].is_null());
    EXPECT_EQ(packageEvents[2]["data"]["package"]["installed"], "2024-03-15T08:03:41.000Z");
}

// A packages scan that runs to the end ends the install time mute even when DBSync could not write
// one of its rows, or a row failing on every scan would keep later install time changes unreported.
TEST_F(SyscollectorImpTest, installTimeMuteEndsAfterPackagesScanWithRowError)
{
    // Starts as a build that collects no install time beyond 5.0.x.
    PackagesInstallTimeVersionGuard installTimeVersion {0};
    const auto spInfoWrapper{std::make_shared<MockSysInfo>()};
    EXPECT_CALL(*spInfoWrapper, releaseThreadResources()).Times(testing::AnyNumber());

    const auto untimedPackage = nlohmann::json::parse(
                                    R"({"architecture":"amd64","category":"utils","name":"tree","priority":"optional","size":104448,"source":"tree","version_":"2.1.1-2ubuntu3","type":"deb","path":" ","installed":" "})");
    // DBSync cannot bind a text where the table holds a number.
    const auto unwritablePackage = nlohmann::json::parse(
                                       R"({"architecture":"amd64","category":"utils","name":"broken","priority":"optional","size":"not-a-number","source":"broken","version_":"1.0","type":"deb","path":" "})");
    // Switched only while no instance is running.
    std::string treeInstalled {" "};
    bool withUnwritableRow {false};

    EXPECT_CALL(*spInfoWrapper, packages(_)).WillRepeatedly(testing::Invoke(
                                                                [&](std::function<void(nlohmann::json&)> callback)
    {
        auto tree = untimedPackage;
        tree["installed"] = treeInstalled;
        callback(tree);

        if (withUnwritableRow)
        {
            auto broken = unwritablePackage;
            callback(broken);
        }
    }));

    EXPECT_CALL(*spInfoWrapper, groups()).WillRepeatedly(Return(nlohmann::json::array()));
    EXPECT_CALL(*spInfoWrapper, hardware()).Times(0);
    EXPECT_CALL(*spInfoWrapper, os()).Times(0);
    EXPECT_CALL(*spInfoWrapper, networks()).Times(0);
    EXPECT_CALL(*spInfoWrapper, ports()).Times(0);
    EXPECT_CALL(*spInfoWrapper, processes(_)).Times(0);
    EXPECT_CALL(*spInfoWrapper, hotfixes()).Times(0);
    EXPECT_CALL(*spInfoWrapper, users()).Times(0);
    EXPECT_CALL(*spInfoWrapper, services()).Times(0);
    EXPECT_CALL(*spInfoWrapper, browserExtensions()).Times(0);

    std::mutex eventsMutex;
    std::vector<nlohmann::json> packageEvents;
    std::atomic<int> rowErrors {0};

    std::function<void(const std::string&, Operation_t, const std::string&, const std::string&, uint64_t)> callbackDataPersist
    {
        [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) {}
    };

    std::function<void(const std::string&)> callbackDataDelta
    {
        [&eventsMutex, &packageEvents](const std::string & payload)
        {
            const auto parsed = nlohmann::json::parse(payload);

            if (parsed.at("collector") == "dbsync_packages")
            {
                std::lock_guard<std::mutex> lock{eventsMutex};
                packageEvents.push_back(parsed);
            }
        }
    };

    const auto runAgent
    {
        [&]()
        {
            std::mutex endedMutex;
            std::condition_variable endedCv;
            std::set<std::string> ended;
            std::function<void(const modules_log_level_t, const std::string&)> logCallback
            {
                [&endedMutex, &endedCv, &ended, &rowErrors](const modules_log_level_t level, const std::string & log)
                {
                    if (LOG_ERROR == level && log.find("not-a-number") != std::string::npos)
                    {
                        ++rowErrors;
                    }

                    if (log == "Ending packages scan" || log == "Ending groups scan")
                    {
                        {
                            std::lock_guard<std::mutex> lock{endedMutex};
                            ended.insert(log);
                        }
                        endedCv.notify_all();
                    }
                }
            };

            std::thread t
            {
                [&spInfoWrapper, &callbackDataDelta, &callbackDataPersist, &logCallback]()
                {
                    Syscollector::instance().init(spInfoWrapper,
                                                  callbackDataDelta,
                                                  callbackDataPersist,
                                                  logCallback,
                                                  SYSCOLLECTOR_TEST_DB_PATH,
                                                  "",
                                                  "",
                                                  3600, true, false, false, false, true, false, false, false, false, true, false, false, false, false);

                    Syscollector::instance().start();
                }
            };

            bool bothEnded {false};
            {
                std::unique_lock<std::mutex> lock{endedMutex};
                bothEnded = endedCv.wait_for(lock, std::chrono::seconds(30), [&ended]()
                {
                    return ended.size() == 2;
                });
            }

            // The scan thread keeps the scan mutex until it waits on the interval, so this stop cannot be missed.
            if (bothEnded)
            {
                Syscollector::instance().lockScanMutex();
                Syscollector::instance().unlockScanMutex();
            }

            Syscollector::instance().destroy();

            if (t.joinable())
            {
                t.join();
            }

            // The first destroy() can skip closing the database while a scan holds its mutex.
            Syscollector::instance().destroy();

            EXPECT_TRUE(bothEnded);
        }
    };

    runAgent();

    // That build records no version, so a later build collecting more still mutes its first dates.
    {
        sqlite3* db {nullptr};
        ASSERT_EQ(SQLITE_OK, sqlite3_open_v2(SYSCOLLECTOR_TEST_DB_PATH, &db, SQLITE_OPEN_READONLY, nullptr));
        const auto versionRows {selectSql(db, "SELECT last_sync_time FROM table_metadata WHERE table_name = 'packages_install_time_version';")};
        sqlite3_close(db);
        EXPECT_TRUE(versionRows.empty());
    }

    // The upgraded agent collects the install time while one row fails on every scan.
    Syscollector::instance().setPackagesInstallTimeVersion(1);
    withUnwritableRow = true;
    treeInstalled = "2024-03-15T08:03:41.000Z";
    runAgent();
    EXPECT_GT(rowErrors.load(), 0);
    EXPECT_TRUE(packageEvents.empty());

    // From then on the install time is tracked: lost in one scan and found again in the next, both
    // moves are reported.
    treeInstalled = " ";
    runAgent();
    treeInstalled = "2024-03-15T08:03:41.000Z";
    runAgent();
    ASSERT_EQ(packageEvents.size(), 2u);

    for (const auto& event : packageEvents)
    {
        EXPECT_EQ(event["data"]["package"]["name"], "tree");
        EXPECT_EQ(event["data"]["event"]["changed_fields"], R"(["package.installed"])"_json);
    }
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
