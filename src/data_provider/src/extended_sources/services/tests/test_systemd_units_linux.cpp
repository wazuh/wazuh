/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fcntl.h>
#include <future>
#include <thread>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>
#include "idbus_wrapper.hpp"
#include "systemd_units_linux.hpp"

using ::testing::_;
using ::testing::Return;
using ::testing::DoAll;
using ::testing::Invoke;
using ::testing::SetArgReferee;

class MockDBusWrapper : public IDBusWrapper
{
    public:
        MockDBusWrapper()
        {
            // Like dbus_error_init: the provider reads err.name when the bus call fails.
            ON_CALL(*this, error_init(::testing::_)).WillByDefault([](DBusError * err)
            {
                *err = DBusError {};
            });
        }

        MOCK_METHOD(void, error_init, (DBusError*), (override));
        MOCK_METHOD(bool, error_is_set, (const DBusError*), (override));
        MOCK_METHOD(void, error_free, (DBusError*), (override));
        MOCK_METHOD(DBusConnection*, bus_get_private, (DBusBusType, DBusError*), (override));
        MOCK_METHOD(void, connection_close, (DBusConnection*), (override));
        MOCK_METHOD(void, connection_unref, (DBusConnection*), (override));
        MOCK_METHOD(DBusMessage*, message_new_method_call, (const std::string&, const std::string&, const std::string&, const std::string&), (override));
        MOCK_METHOD(DBusMessage*, connection_send_with_reply_and_block, (DBusConnection*, DBusMessage*, int, DBusError*), (override));
        MOCK_METHOD(void, message_unref, (DBusMessage*), (override));
        MOCK_METHOD(bool, message_iter_init, (DBusMessage*, DBusMessageIter*), (override));
        MOCK_METHOD(int, message_iter_get_arg_type, (DBusMessageIter*), (override));
        MOCK_METHOD(void, message_iter_recurse, (DBusMessageIter*, DBusMessageIter*), (override));
        MOCK_METHOD(void, message_iter_get_basic, (DBusMessageIter*, void*), (override));
        MOCK_METHOD(bool, message_iter_next, (DBusMessageIter*), (override));
        MOCK_METHOD(bool, getProperty, (DBusConnection*, const std::string&, const std::string&, const std::string&, const std::string&, std::string&), (override));
        MOCK_METHOD(bool, getExecCommand, (DBusConnection*, const std::string&, const std::string&, const std::string&, const std::string&, std::string&, std::vector<std::string>&), (override));
};

const char*     servicePath = "/org/freedesktop/systemd1/unit/test_service";
const char*     devicePath = "/org/freedesktop/systemd1/unit/test_device";
const char*     secondServicePath = "/org/freedesktop/systemd1/unit/second_test_service";

// Settings that do not depend on the host: no drop-in directories unless given, systemd
// running unless the runtime directory says otherwise, and a failure counter of its own.
SystemdUnitsSettings TestSettings(std::vector<std::string> unitSearchPaths = {}, std::string runtimeDirectory = "/")
{
    return {std::move(unitSearchPaths), std::move(runtimeDirectory), std::make_shared<std::atomic<unsigned int>>(0)};
}

// ListUnitFiles answers with an empty list: only the loaded units are reported.
void ExpectEmptyUnitFiles(std::shared_ptr<MockDBusWrapper>& mockDbusWrapper, DBusConnection* conn)
{
    DBusMessage* filesMsg   = reinterpret_cast<DBusMessage*>(0x4);
    DBusMessage* filesReply = reinterpret_cast<DBusMessage*>(0x5);

    EXPECT_CALL(*mockDbusWrapper, message_new_method_call(_, _, _, "ListUnitFiles")).WillOnce(Return(filesMsg));
    EXPECT_CALL(*mockDbusWrapper, connection_send_with_reply_and_block(conn, filesMsg, -1, _)).WillOnce(Return(filesReply));
    EXPECT_CALL(*mockDbusWrapper, message_iter_init(filesReply, _)).WillOnce(Return(true));
}

void SetUpTestMock(std::shared_ptr<MockDBusWrapper>& mockDbusWrapper)
{
    DBusConnection* conn  = reinterpret_cast<DBusConnection*>(0x1);
    DBusMessage*    msg   = reinterpret_cast<DBusMessage*>(0x2);
    DBusMessage*    reply = reinterpret_cast<DBusMessage*>(0x3);

    // Initialization, once for ListUnits and once for ListUnitFiles.
    EXPECT_CALL(*mockDbusWrapper, error_init(_)).Times(2);
    ExpectEmptyUnitFiles(mockDbusWrapper, conn);

    EXPECT_CALL(*mockDbusWrapper, bus_get_private(DBUS_BUS_SYSTEM, _))
    .WillOnce(DoAll(
                  Invoke([](DBusBusType, DBusError * err)
    {
        *err = {};
    }),
    Return(conn)
              ));

    // The connection is acquired privately, so the provider owns it and must close and
    // release it exactly once, on this path as on every other.
    EXPECT_CALL(*mockDbusWrapper, connection_close(conn)).Times(1);
    EXPECT_CALL(*mockDbusWrapper, connection_unref(conn)).Times(1);

    EXPECT_CALL(*mockDbusWrapper, error_is_set(_)).WillRepeatedly(Return(false));

    EXPECT_CALL(*mockDbusWrapper,
                message_new_method_call("org.freedesktop.systemd1",
                                        "/org/freedesktop/systemd1",
                                        "org.freedesktop.systemd1.Manager",
                                        "ListUnits"))
    .WillOnce(Return(msg));

    EXPECT_CALL(*mockDbusWrapper,
                connection_send_with_reply_and_block(conn, msg, -1, _))
    .WillOnce(DoAll(
                  Invoke([](DBusConnection*, DBusMessage*, int, DBusError * err)
    {
        *err = {};
    }),
    Return(reply)
              ));

    EXPECT_CALL(*mockDbusWrapper, message_iter_init(reply, _))
    .WillOnce(DoAll(
    Invoke([](DBusMessage*, DBusMessageIter*) {}),
    Return(true)
              ));

    EXPECT_CALL(*mockDbusWrapper, message_iter_get_arg_type(_))
    .WillOnce(Return(DBUS_TYPE_ARRAY)) // Called at initialization
    .WillOnce(Return(DBUS_TYPE_STRUCT)) // First unit
    .WillOnce(Return(DBUS_TYPE_STRUCT)) // Second unit
    .WillOnce(Return(DBUS_TYPE_STRUCT)) // Third unit
    .WillOnce(Return(DBUS_TYPE_INVALID)) // End of unit
    .WillOnce(Return(DBUS_TYPE_ARRAY))   // ListUnitFiles reply
    .WillOnce(Return(DBUS_TYPE_INVALID)); // No unit files

    EXPECT_CALL(*mockDbusWrapper, message_iter_recurse(_, _))
    .WillRepeatedly(DoAll(
    Invoke([](DBusMessageIter*, DBusMessageIter*) {}),
    Return()
                    ));

    EXPECT_CALL(*mockDbusWrapper, message_iter_get_basic(_, _))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "test_service.service";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "Test service description";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "loaded";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "active";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "running";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = servicePath;
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(uint32_t*)v = 0;
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "/";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "test_device.device";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "Test device description";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "loaded";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "active";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "running";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = devicePath;
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(uint32_t*)v = 1;
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "/";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "second.test.service.service";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "Another test service description";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "loaded";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "active";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "running";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = secondServicePath;
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(uint32_t*)v = 2;
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "";
    }))
    .WillOnce(Invoke([](DBusMessageIter*, void* v)
    {
        *(const char**)v = "/";
    }));

    EXPECT_CALL(*mockDbusWrapper,
                getProperty(conn,
                            "org.freedesktop.systemd1",
                            servicePath,
                            "org.freedesktop.systemd1.Unit",
                            "FragmentPath",
                            _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("/lib/systemd/system/test_service.service")), Return(true)));

    EXPECT_CALL(*mockDbusWrapper,
                getProperty(conn,
                            "org.freedesktop.systemd1",
                            servicePath,
                            "org.freedesktop.systemd1.Unit",
                            "SourcePath",
                            _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("/etc/systemd/system/test_service.service")), Return(true)));

    EXPECT_CALL(*mockDbusWrapper,
                getProperty(conn,
                            "org.freedesktop.systemd1",
                            servicePath,
                            "org.freedesktop.systemd1.Service",
                            "User",
                            _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("root")), Return(true)));

    EXPECT_CALL(*mockDbusWrapper,
                getProperty(conn,
                            "org.freedesktop.systemd1",
                            servicePath,
                            "org.freedesktop.systemd1.Unit",
                            "UnitFileState",
                            _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("enabled")), Return(true)));

    EXPECT_CALL(*mockDbusWrapper,
                getProperty(conn,
                            "org.freedesktop.systemd1",
                            servicePath,
                            "org.freedesktop.systemd1.Service",
                            "MainPID",
                            _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("1234")), Return(true)));

    EXPECT_CALL(*mockDbusWrapper,
                getExecCommand(conn,
                               "org.freedesktop.systemd1",
                               servicePath,
                               "org.freedesktop.systemd1.Service",
                               "ExecStart",
                               _,
                               _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("/usr/sbin/test-daemon")),
                    SetArgReferee<6>(std::vector<std::string> {"/usr/sbin/test-daemon", "-f", "--config=/etc/test.conf"}),
                    Return(true)));

    // Non-service units are discarded before their properties are queried.
    EXPECT_CALL(*mockDbusWrapper, getProperty(_, _, devicePath, _, _, _)).Times(0);
    EXPECT_CALL(*mockDbusWrapper, getExecCommand(_, _, devicePath, _, _, _, _)).Times(0);

    EXPECT_CALL(*mockDbusWrapper,
                getProperty(conn,
                            "org.freedesktop.systemd1",
                            secondServicePath,
                            "org.freedesktop.systemd1.Unit",
                            "FragmentPath",
                            _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("/lib/systemd/system/second.test.service.service")), Return(true)));

    EXPECT_CALL(*mockDbusWrapper,
                getProperty(conn,
                            "org.freedesktop.systemd1",
                            secondServicePath,
                            "org.freedesktop.systemd1.Unit",
                            "SourcePath",
                            _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("/etc/systemd/system/second.test.service.service")), Return(true)));

    EXPECT_CALL(*mockDbusWrapper,
                getProperty(conn,
                            "org.freedesktop.systemd1",
                            secondServicePath,
                            "org.freedesktop.systemd1.Service",
                            "User",
                            _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("root")), Return(true)));

    EXPECT_CALL(*mockDbusWrapper,
                getProperty(conn,
                            "org.freedesktop.systemd1",
                            secondServicePath,
                            "org.freedesktop.systemd1.Unit",
                            "UnitFileState",
                            _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("enabled")), Return(true)));

    // A stopped unit has no main process.
    EXPECT_CALL(*mockDbusWrapper,
                getProperty(conn,
                            "org.freedesktop.systemd1",
                            secondServicePath,
                            "org.freedesktop.systemd1.Service",
                            "MainPID",
                            _))
    .WillOnce(DoAll(SetArgReferee<5>(std::string("0")), Return(true)));

    // A unit without ExecStart, such as one with only ExecStop.
    EXPECT_CALL(*mockDbusWrapper,
                getExecCommand(conn,
                               "org.freedesktop.systemd1",
                               secondServicePath,
                               "org.freedesktop.systemd1.Service",
                               "ExecStart",
                               _,
                               _))
    .WillOnce(Return(false));

    EXPECT_CALL(*mockDbusWrapper, message_iter_next(_))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true)) // End of first unit
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true)) // End of second unit;
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(true))
    .WillOnce(Return(false)); // End of last unit;

    EXPECT_CALL(*mockDbusWrapper, message_unref(_))
    .WillRepeatedly(Invoke([](auto)
    {
        // do nothing
    }));

    EXPECT_CALL(*mockDbusWrapper, error_free(_))
    .WillRepeatedly(Invoke([](auto)
    {
        // do nothing
    }));
}

TEST(SystemdUnitsProviderTest, CollectsUnitsSuccessfully)
{
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();

    SetUpTestMock(mockDbusWrapper);

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());

    nlohmann::json unitsJson = provider.collect();
    ASSERT_EQ(unitsJson.size(), 2u);

    EXPECT_EQ(unitsJson[0]["id"],             "test_service");
    EXPECT_EQ(unitsJson[0]["description"],    "Test service description");
    EXPECT_EQ(unitsJson[0]["load_state"],     "loaded");
    EXPECT_EQ(unitsJson[0]["active_state"],   "active");
    EXPECT_EQ(unitsJson[0]["sub_state"],      "running");
    EXPECT_EQ(unitsJson[0]["following"],      "");
    EXPECT_EQ(unitsJson[0]["object_path"],    servicePath);
    EXPECT_EQ(unitsJson[0]["job_id"],         0u);
    EXPECT_EQ(unitsJson[0]["job_type"],       "");
    EXPECT_EQ(unitsJson[0]["job_path"],       "/");
    EXPECT_EQ(unitsJson[0]["fragment_path"],  "/lib/systemd/system/test_service.service");
    EXPECT_EQ(unitsJson[0]["source_path"],    "/etc/systemd/system/test_service.service");
    EXPECT_EQ(unitsJson[0]["user"],           "root");
    EXPECT_EQ(unitsJson[0]["unit_file_state"], "enabled");
    EXPECT_EQ(unitsJson[0]["main_pid"],       1234u);
    EXPECT_EQ(unitsJson[0]["exec_path"],      "/usr/sbin/test-daemon");
    EXPECT_EQ(unitsJson[0]["exec_args"],      nlohmann::json::array({"/usr/sbin/test-daemon", "-f", "--config=/etc/test.conf"}));

    EXPECT_EQ(unitsJson[1]["id"],             "second.test.service");
    EXPECT_EQ(unitsJson[1]["description"],    "Another test service description");
    EXPECT_EQ(unitsJson[1]["load_state"],     "loaded");
    EXPECT_EQ(unitsJson[1]["active_state"],   "active");
    EXPECT_EQ(unitsJson[1]["sub_state"],      "running");
    EXPECT_EQ(unitsJson[1]["following"],      "");
    EXPECT_EQ(unitsJson[1]["object_path"],    secondServicePath);
    EXPECT_EQ(unitsJson[1]["job_id"],         2u);
    EXPECT_EQ(unitsJson[1]["job_type"],       "");
    EXPECT_EQ(unitsJson[1]["job_path"],       "/");
    EXPECT_EQ(unitsJson[1]["fragment_path"],  "/lib/systemd/system/second.test.service.service");
    EXPECT_EQ(unitsJson[1]["source_path"],    "/etc/systemd/system/second.test.service.service");
    EXPECT_EQ(unitsJson[1]["user"],           "root");
    EXPECT_EQ(unitsJson[1]["unit_file_state"], "enabled");
    EXPECT_EQ(unitsJson[1]["main_pid"],       0u);
    EXPECT_EQ(unitsJson[1]["exec_path"],      "");
    EXPECT_EQ(unitsJson[1]["exec_args"],      nlohmann::json::array());
}

void SetUpSingleUnitMock(std::shared_ptr<MockDBusWrapper>& mockDbusWrapper,
                         const std::string& loadState,
                         const std::string& activeState,
                         const std::string& subState,
                         bool expectProperties)
{
    DBusConnection* conn  = reinterpret_cast<DBusConnection*>(0x1);
    DBusMessage*    msg   = reinterpret_cast<DBusMessage*>(0x2);
    DBusMessage*    reply = reinterpret_cast<DBusMessage*>(0x3);

    EXPECT_CALL(*mockDbusWrapper, error_init(_)).Times(2);
    ExpectEmptyUnitFiles(mockDbusWrapper, conn);
    EXPECT_CALL(*mockDbusWrapper, bus_get_private(DBUS_BUS_SYSTEM, _)).WillOnce(Return(conn));
    EXPECT_CALL(*mockDbusWrapper, connection_close(conn)).Times(1);
    EXPECT_CALL(*mockDbusWrapper, connection_unref(conn)).Times(1);
    EXPECT_CALL(*mockDbusWrapper, error_is_set(_)).WillRepeatedly(Return(false));
    EXPECT_CALL(*mockDbusWrapper, message_new_method_call(_, _, _, "ListUnits")).WillOnce(Return(msg));
    EXPECT_CALL(*mockDbusWrapper, connection_send_with_reply_and_block(conn, msg, -1, _)).WillOnce(Return(reply));
    EXPECT_CALL(*mockDbusWrapper, message_iter_init(reply, _)).WillOnce(Return(true));

    EXPECT_CALL(*mockDbusWrapper, message_iter_get_arg_type(_))
    .WillOnce(Return(DBUS_TYPE_ARRAY))
    .WillOnce(Return(DBUS_TYPE_STRUCT))
    .WillOnce(Return(DBUS_TYPE_INVALID))
    .WillOnce(Return(DBUS_TYPE_ARRAY))
    .WillOnce(Return(DBUS_TYPE_INVALID));

    EXPECT_CALL(*mockDbusWrapper, message_iter_recurse(_, _)).WillRepeatedly(Return());

    // ssssssouso: the job id (index 7) is the only non-string field.
    auto fields = std::make_shared<std::vector<std::string>>(std::vector<std::string>
    {
        "apt-daily.service", "apt-daily.service", loadState, activeState, subState, "", servicePath, "", "", "/"
    });
    auto index = std::make_shared<size_t>(0);

    EXPECT_CALL(*mockDbusWrapper, message_iter_get_basic(_, _))
    .Times(10)
    .WillRepeatedly(Invoke([fields, index](DBusMessageIter*, void* v)
    {
        const auto i = (*index)++;

        if (i == 7)
        {
            *(uint32_t*)v = 0;
        }
        else
        {
            *(const char**)v = (*fields)[i].c_str();
        }
    }));

    if (expectProperties)
    {
        const std::vector<std::tuple<std::string, std::string, std::string>> properties
        {
            {"org.freedesktop.systemd1.Unit", "FragmentPath", "/lib/systemd/system/apt-daily.service"},
            {"org.freedesktop.systemd1.Unit", "SourcePath", "/etc/systemd/system/apt-daily.service"},
            {"org.freedesktop.systemd1.Service", "User", "root"},
            {"org.freedesktop.systemd1.Unit", "UnitFileState", "enabled"},
            {"org.freedesktop.systemd1.Service", "MainPID", "42"}
        };

        for (const auto& [interface, name, value] : properties)
        {
            EXPECT_CALL(*mockDbusWrapper, getProperty(conn, "org.freedesktop.systemd1", servicePath, interface, name, _))
            .WillOnce(DoAll(SetArgReferee<5>(value), Return(true)));
        }

        EXPECT_CALL(*mockDbusWrapper, getExecCommand(conn, "org.freedesktop.systemd1", servicePath,
                                                     "org.freedesktop.systemd1.Service", "ExecStart", _, _))
        .WillOnce(DoAll(SetArgReferee<5>(std::string("/usr/lib/apt/apt.systemd.daily")),
                        SetArgReferee<6>(std::vector<std::string> {"/usr/lib/apt/apt.systemd.daily", "update"}),
                        Return(true)));
    }
    else
    {
        EXPECT_CALL(*mockDbusWrapper, getProperty(_, _, _, _, _, _)).Times(0);
        EXPECT_CALL(*mockDbusWrapper, getExecCommand(_, _, _, _, _, _, _)).Times(0);
    }

    EXPECT_CALL(*mockDbusWrapper, message_iter_next(_)).WillRepeatedly(Return(true));
    EXPECT_CALL(*mockDbusWrapper, message_unref(_)).WillRepeatedly(Return());
    EXPECT_CALL(*mockDbusWrapper, error_free(_)).WillRepeatedly(Return());
}

TEST(SystemdUnitsProviderTest, SkipsInactiveNotFoundUnits)
{
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();

    SetUpSingleUnitMock(mockDbusWrapper, "not-found", "inactive", "dead", false);

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());

    EXPECT_TRUE(provider.collect().empty());
}

// load_state, active_state, sub_state of units that must still be reported.
class SystemdUnitsKeptStatesTest : public ::testing::TestWithParam<std::tuple<std::string, std::string, std::string>>
{
};

TEST_P(SystemdUnitsKeptStatesTest, ReportsUnitWithItsProperties)
{
    const auto& [loadState, activeState, subState] = GetParam();
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();

    SetUpSingleUnitMock(mockDbusWrapper, loadState, activeState, subState, true);

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());

    nlohmann::json unitsJson = provider.collect();
    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["id"],              "apt-daily");
    EXPECT_EQ(unitsJson[0]["load_state"],      loadState);
    EXPECT_EQ(unitsJson[0]["active_state"],    activeState);
    EXPECT_EQ(unitsJson[0]["sub_state"],       subState);
    EXPECT_EQ(unitsJson[0]["fragment_path"],   "/lib/systemd/system/apt-daily.service");
    EXPECT_EQ(unitsJson[0]["source_path"],     "/etc/systemd/system/apt-daily.service");
    EXPECT_EQ(unitsJson[0]["user"],            "root");
    EXPECT_EQ(unitsJson[0]["unit_file_state"], "enabled");
    EXPECT_EQ(unitsJson[0]["main_pid"],        42u);
    EXPECT_EQ(unitsJson[0]["exec_path"],       "/usr/lib/apt/apt.systemd.daily");
    EXPECT_EQ(unitsJson[0]["exec_args"],       nlohmann::json::array({"/usr/lib/apt/apt.systemd.daily", "update"}));
}

INSTANTIATE_TEST_SUITE_P(
    SystemdUnitsProviderTest,
    SystemdUnitsKeptStatesTest,
    ::testing::Values(
        // Installed but stopped services.
        std::make_tuple("loaded", "inactive", "dead"),
        std::make_tuple("masked", "inactive", "dead"),
        // Unit file removed while the process is still around.
        std::make_tuple("not-found", "active", "running"),
        std::make_tuple("not-found", "failed", "failed"),
        std::make_tuple("not-found", "activating", "start"),
        std::make_tuple("not-found", "deactivating", "stop-sigterm")));

TEST(SystemdUnitsProviderTest, FailsWhenBusConnectionFails)
{
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());

    EXPECT_CALL(*mockDbusWrapper, error_init(_));
    EXPECT_CALL(*mockDbusWrapper, bus_get_private(DBUS_BUS_SYSTEM, _))
    .WillOnce(DoAll(
                  Invoke([](DBusBusType, DBusError * err)
    {
        *err = {};
    }),
    Return(nullptr)
              ));

    // Nothing was acquired, so nothing may be closed or released.
    EXPECT_CALL(*mockDbusWrapper, connection_close(_)).Times(0);
    EXPECT_CALL(*mockDbusWrapper, connection_unref(_)).Times(0);

    EXPECT_CALL(*mockDbusWrapper, error_free(_))
    .WillRepeatedly(Invoke([](auto)
    {
        // do nothing
    }));
    // Reporting no units would report every service as deleted.
    EXPECT_THROW(provider.collect(), std::runtime_error);
}

// libdbus reports a missing socket as FileNotFound and a socket nobody listens on as NoServer.
// Neither proves that the host has no bus, so both keep the last inventory.
class SystemdBusErrorTest : public ::testing::TestWithParam<std::tuple<const char*, std::string>> {};

TEST_P(SystemdBusErrorTest, KeepsTheInventoryWhenTheBusIsUnreachable)
{
    const auto [errorName, message] {GetParam()};
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());

    EXPECT_CALL(*mockDbusWrapper, error_init(_));
    EXPECT_CALL(*mockDbusWrapper, bus_get_private(DBUS_BUS_SYSTEM, _))
    .WillOnce(DoAll(Invoke([name = errorName](DBusBusType, DBusError * err)
    {
        *err = {};
        err->name = name;
    }),
    Return(nullptr)));
    EXPECT_CALL(*mockDbusWrapper, error_is_set(_)).WillRepeatedly(Return(true));
    EXPECT_CALL(*mockDbusWrapper, error_free(_)).WillRepeatedly(Invoke([](auto) {}));

    try
    {
        provider.collect();
        FAIL() << "Reporting no units would report every service as deleted";
    }
    catch (const std::runtime_error& ex)
    {
        EXPECT_EQ(std::string {ex.what()}, message);
    }
}

INSTANTIATE_TEST_SUITE_P(
    SystemdUnitsProviderTest,
    SystemdBusErrorTest,
    ::testing::Values(
        std::make_tuple(DBUS_ERROR_FILE_NOT_FOUND,
                        std::string {"The system bus socket was not found, services scan skipped; the last services inventory is kept until the bus is available"}),
        std::make_tuple(DBUS_ERROR_NO_SERVER,
                        std::string {"Unable to list the systemd units, services scan skipped; the last services inventory is kept until systemd answers"}),
        std::make_tuple(DBUS_ERROR_ACCESS_DENIED,
                        std::string {"Unable to list the systemd units, services scan skipped; the last services inventory is kept until systemd answers"})));

TEST(SystemdUnitsProviderTest, FailsWhenMessageCreationFails)
{
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());

    DBusConnection* conn = reinterpret_cast<DBusConnection*>(0x1);

    EXPECT_CALL(*mockDbusWrapper, error_init(_));
    EXPECT_CALL(*mockDbusWrapper, error_free(_))
    .WillRepeatedly(Invoke([](auto)
    {
        // do nothing
    }));
    EXPECT_CALL(*mockDbusWrapper, bus_get_private(DBUS_BUS_SYSTEM, _))
    .WillOnce(DoAll(
                  Invoke([](DBusBusType, DBusError * err)
    {
        *err = {};
    }),
    Return(conn)
              ));

    // The connection is acquired privately, so the provider owns it and must close and
    // release it exactly once, on this path as on every other.
    EXPECT_CALL(*mockDbusWrapper, connection_close(conn)).Times(1);
    EXPECT_CALL(*mockDbusWrapper, connection_unref(conn)).Times(1);
    EXPECT_CALL(*mockDbusWrapper, error_is_set(_)).WillOnce(Return(false));
    EXPECT_CALL(*mockDbusWrapper, message_new_method_call(_, _, _, _))
    .WillOnce(Return(nullptr));

    // Reporting no units would report every service as deleted.
    EXPECT_THROW(provider.collect(), std::runtime_error);
}

TEST(SystemdUnitsProviderTest, FailsWhenReplyHasNoArguments)
{
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());

    DBusConnection* conn = reinterpret_cast<DBusConnection*>(0x1);
    DBusMessage* msg = reinterpret_cast<DBusMessage*>(0x2);
    DBusMessage* reply = reinterpret_cast<DBusMessage*>(0x3);

    EXPECT_CALL(*mockDbusWrapper, error_init(_));
    EXPECT_CALL(*mockDbusWrapper, error_free(_));
    EXPECT_CALL(*mockDbusWrapper, bus_get_private(DBUS_BUS_SYSTEM, _))
    .WillOnce(Return(conn));

    // The connection is acquired privately, so the provider owns it and must close and
    // release it exactly once, on this path as on every other.
    EXPECT_CALL(*mockDbusWrapper, connection_close(conn)).Times(1);
    EXPECT_CALL(*mockDbusWrapper, connection_unref(conn)).Times(1);
    EXPECT_CALL(*mockDbusWrapper, error_is_set(_)).WillRepeatedly(Return(false));
    EXPECT_CALL(*mockDbusWrapper, message_new_method_call(_, _, _, _))
    .WillOnce(Return(msg));
    EXPECT_CALL(*mockDbusWrapper, connection_send_with_reply_and_block(_, _, _, _))
    .WillOnce(Return(reply));
    EXPECT_CALL(*mockDbusWrapper, message_unref(msg));
    EXPECT_CALL(*mockDbusWrapper, message_iter_init(reply, _))
    .WillOnce(Return(false));
    EXPECT_CALL(*mockDbusWrapper, message_unref(reply));

    // Reporting no units would report every service as deleted.
    EXPECT_THROW(provider.collect(), std::runtime_error);
}

TEST(SystemdUnitsProviderTest, FailsWhenReplyIsNotArray)
{
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());

    DBusConnection* conn = reinterpret_cast<DBusConnection*>(0x1);
    DBusMessage* msg = reinterpret_cast<DBusMessage*>(0x2);
    DBusMessage* reply = reinterpret_cast<DBusMessage*>(0x3);

    EXPECT_CALL(*mockDbusWrapper, error_init(_));
    EXPECT_CALL(*mockDbusWrapper, error_free(_));
    EXPECT_CALL(*mockDbusWrapper, bus_get_private(DBUS_BUS_SYSTEM, _))
    .WillOnce(Return(conn));

    // The connection is acquired privately, so the provider owns it and must close and
    // release it exactly once, on this path as on every other.
    EXPECT_CALL(*mockDbusWrapper, connection_close(conn)).Times(1);
    EXPECT_CALL(*mockDbusWrapper, connection_unref(conn)).Times(1);
    EXPECT_CALL(*mockDbusWrapper, error_is_set(_)).WillRepeatedly(Return(false));
    EXPECT_CALL(*mockDbusWrapper, message_new_method_call(_, _, _, _))
    .WillOnce(Return(msg));
    EXPECT_CALL(*mockDbusWrapper, connection_send_with_reply_and_block(_, _, _, _))
    .WillOnce(Return(reply));
    EXPECT_CALL(*mockDbusWrapper, message_unref(msg));
    EXPECT_CALL(*mockDbusWrapper, message_iter_init(reply, _))
    .WillOnce(Return(true));
    EXPECT_CALL(*mockDbusWrapper, message_iter_get_arg_type(_))
    .WillOnce(Return(DBUS_TYPE_STRING));
    EXPECT_CALL(*mockDbusWrapper, message_unref(reply));

    // Reporting no units would report every service as deleted.
    EXPECT_THROW(provider.collect(), std::runtime_error);
}

// One ListUnits row: a loaded, running service whose properties all resolve.
struct LoadedUnit
{
    std::string name;
    std::string description {"desc"};
    std::string loadState {"loaded"};
    std::string activeState {"active"};
    std::string subState {"running"};
    std::string fragmentPath {"loaded-value"};
    std::string sourcePath {"loaded-value"};
    std::string user {"loaded-value"};
    std::string unitFileState {"loaded-value"};
    std::string mainPid {"0"};
    std::string execPath {};
    std::vector<std::string> execArgv {};
};

// One ListUnitFiles row.
struct UnitFileEntry
{
    std::string path;
    std::string state;
};

enum class UnitFilesOutcome
{
    Reply,
    NoMessage,
    NoReply,
    ErrorReply,
    NotArray
};

void SetUpUnitFilesMock(std::shared_ptr<MockDBusWrapper>& mockDbusWrapper,
                        const std::vector<LoadedUnit>& loadedUnits,
                        const std::vector<UnitFileEntry>& unitFiles,
                        UnitFilesOutcome outcome = UnitFilesOutcome::Reply,
                        const std::string& systemdVersion = "255.4-1ubuntu8")
{
    DBusConnection* conn       = reinterpret_cast<DBusConnection*>(0x1);
    DBusMessage*    unitsMsg   = reinterpret_cast<DBusMessage*>(0x2);
    DBusMessage*    unitsReply = reinterpret_cast<DBusMessage*>(0x3);
    DBusMessage*    filesMsg   = reinterpret_cast<DBusMessage*>(0x4);
    DBusMessage*    filesReply = reinterpret_cast<DBusMessage*>(0x5);

    EXPECT_CALL(*mockDbusWrapper, error_init(_)).Times(2);
    EXPECT_CALL(*mockDbusWrapper, bus_get_private(DBUS_BUS_SYSTEM, _)).WillOnce(Return(conn));
    EXPECT_CALL(*mockDbusWrapper, connection_close(conn)).Times(1);
    EXPECT_CALL(*mockDbusWrapper, connection_unref(conn)).Times(1);
    // Checked after connecting and after each reply; only the ListUnitFiles reply can carry an error.
    EXPECT_CALL(*mockDbusWrapper, error_is_set(_))
    .WillOnce(Return(false))
    .WillOnce(Return(false))
    .WillRepeatedly(Return(outcome == UnitFilesOutcome::ErrorReply));

    EXPECT_CALL(*mockDbusWrapper, message_new_method_call(_, _, _, "ListUnits")).WillOnce(Return(unitsMsg));
    EXPECT_CALL(*mockDbusWrapper, connection_send_with_reply_and_block(conn, unitsMsg, -1, _)).WillOnce(Return(unitsReply));
    EXPECT_CALL(*mockDbusWrapper, message_iter_init(unitsReply, _)).WillOnce(Return(true));

    // Argument types, in call order: ListUnits array and rows, then ListUnitFiles.
    std::vector<int> argTypes {DBUS_TYPE_ARRAY};
    argTypes.insert(argTypes.end(), loadedUnits.size(), DBUS_TYPE_STRUCT);
    argTypes.push_back(DBUS_TYPE_INVALID);

    // Values returned by message_iter_get_basic, in call order; nullopt marks the job id.
    auto values = std::make_shared<std::vector<std::optional<std::string>>>();

    for (const auto& unit : loadedUnits)
    {
        values->insert(values->end(), {unit.name, unit.description, unit.loadState, unit.activeState, unit.subState, "",
                                       SystemdUnitsProvider::unitObjectPath(unit.name), std::nullopt, "", "/"
                                      });
    }

    if (outcome == UnitFilesOutcome::NoMessage)
    {
        EXPECT_CALL(*mockDbusWrapper, message_new_method_call(_, _, _, "ListUnitFiles")).WillOnce(Return(nullptr));
    }
    else
    {
        EXPECT_CALL(*mockDbusWrapper, message_new_method_call(_, _, _, "ListUnitFiles")).WillOnce(Return(filesMsg));
        EXPECT_CALL(*mockDbusWrapper, connection_send_with_reply_and_block(conn, filesMsg, -1, _))
        .WillOnce(Return(outcome == UnitFilesOutcome::NoReply ? nullptr : filesReply));

        if (outcome == UnitFilesOutcome::NoReply || outcome == UnitFilesOutcome::ErrorReply)
        {
            // The reply is not read.
        }
        else
        {
            EXPECT_CALL(*mockDbusWrapper, message_iter_init(filesReply, _)).WillOnce(Return(true));
        }

        if (outcome == UnitFilesOutcome::NotArray)
        {
            argTypes.push_back(DBUS_TYPE_STRING);
        }
        else if (outcome == UnitFilesOutcome::Reply)
        {
            argTypes.push_back(DBUS_TYPE_ARRAY);
            argTypes.insert(argTypes.end(), unitFiles.size(), DBUS_TYPE_STRUCT);
            argTypes.push_back(DBUS_TYPE_INVALID);

            for (const auto& file : unitFiles)
            {
                values->insert(values->end(), {file.path, file.state});
            }
        }
    }

    auto typeIndex = std::make_shared<size_t>(0);
    EXPECT_CALL(*mockDbusWrapper, message_iter_get_arg_type(_))
    .Times(static_cast<int>(argTypes.size()))
    .WillRepeatedly(Invoke([argTypes, typeIndex](DBusMessageIter*)
    {
        return argTypes[(*typeIndex)++];
    }));

    auto valueIndex = std::make_shared<size_t>(0);
    EXPECT_CALL(*mockDbusWrapper, message_iter_get_basic(_, _))
    .Times(static_cast<int>(values->size()))
    .WillRepeatedly(Invoke([values, valueIndex](DBusMessageIter*, void* v)
    {
        const auto& value = (*values)[(*valueIndex)++];

        if (value)
        {
            *(const char**)v = value->c_str();
        }
        else
        {
            *(uint32_t*)v = 0;
        }
    }));

    EXPECT_CALL(*mockDbusWrapper, getProperty(_, _, _, _, _, _))
    .WillRepeatedly(Invoke([loadedUnits, systemdVersion](DBusConnection*, const std::string&, const std::string & objectPath,
                                                         const std::string&, const std::string & propertyName, std::string & value)
    {
        if (objectPath == "/org/freedesktop/systemd1" && propertyName == "Version")
        {
            value = systemdVersion;
            return !value.empty();
        }

        for (const auto& unit : loadedUnits)
        {
            if (SystemdUnitsProvider::unitObjectPath(unit.name) == objectPath)
            {
                const std::map<std::string, std::string> properties
                {
                    {"FragmentPath", unit.fragmentPath},
                    {"SourcePath", unit.sourcePath},
                    {"User", unit.user},
                    {"UnitFileState", unit.unitFileState},
                    {"MainPID", unit.mainPid}
                };
                value = properties.at(propertyName);
                // As DBusWrapper::getProperty, which reports an empty value as not read.
                return !value.empty();
            }
        }

        return false;
    }));

    EXPECT_CALL(*mockDbusWrapper, getExecCommand(_, _, _, _, "ExecStart", _, _))
    .WillRepeatedly(Invoke([loadedUnits](DBusConnection*, const std::string&, const std::string & objectPath,
                                         const std::string&, const std::string&, std::string & path, std::vector<std::string>& argv)
    {
        for (const auto& unit : loadedUnits)
        {
            if (SystemdUnitsProvider::unitObjectPath(unit.name) == objectPath)
            {
                path = unit.execPath;
                argv = unit.execArgv;
                return !path.empty();
            }
        }

        return false;
    }));

    EXPECT_CALL(*mockDbusWrapper, message_iter_recurse(_, _)).WillRepeatedly(Return());
    EXPECT_CALL(*mockDbusWrapper, message_iter_next(_)).WillRepeatedly(Return(true));
    EXPECT_CALL(*mockDbusWrapper, message_unref(_)).WillRepeatedly(Return());
    EXPECT_CALL(*mockDbusWrapper, error_free(_)).WillRepeatedly(Return());
}

// Temporary directory removed at the end of the test.
class TempDir final
{
    public:
        TempDir()
            : m_path(std::filesystem::temp_directory_path() / ("systemd_units_test_" + std::to_string(::getpid()) + "_" + testName()))
        {
            std::filesystem::remove_all(m_path);
            std::filesystem::create_directories(m_path);
        }

        ~TempDir()
        {
            std::error_code ec;
            std::filesystem::remove_all(m_path, ec);
        }

        const std::filesystem::path& path() const
        {
            return m_path;
        }

    private:
        // A parameterized test's name ("Suite/Name/0") would make nested directories.
        static std::string testName()
        {
            std::string name {::testing::UnitTest::GetInstance()->current_test_info()->name()};
            std::replace(name.begin(), name.end(), '/', '_');
            return name;
        }

    public:

    private:
        std::filesystem::path m_path;
};

TEST(SystemdUnitsProviderTest, ReportsUnloadedUnitFileAsStoppedService)
{
    TempDir dir;
    const auto unitPath = dir.path() / "ith-test.service";
    std::ofstream(unitPath) << "[Service]\nExecStart=/usr/bin/sleep infinity\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "disabled"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["id"],              "ith-test");
    // systemd falls back to the unit name when the file has no Description=.
    EXPECT_EQ(unitsJson[0]["description"],     "ith-test.service");
    EXPECT_EQ(unitsJson[0]["load_state"],      "");
    EXPECT_EQ(unitsJson[0]["active_state"],    "inactive");
    EXPECT_EQ(unitsJson[0]["sub_state"],       "dead");
    EXPECT_EQ(unitsJson[0]["following"],       "");
    EXPECT_EQ(unitsJson[0]["object_path"],     "/org/freedesktop/systemd1/unit/ith_2dtest_2eservice");
    EXPECT_EQ(unitsJson[0]["job_id"],          0u);
    EXPECT_EQ(unitsJson[0]["job_type"],        "");
    EXPECT_EQ(unitsJson[0]["job_path"],        "/");
    EXPECT_EQ(unitsJson[0]["fragment_path"],   unitPath.string());
    EXPECT_EQ(unitsJson[0]["source_path"],     "");
    EXPECT_EQ(unitsJson[0]["user"],            "");
    EXPECT_EQ(unitsJson[0]["unit_file_state"], "disabled");
    EXPECT_EQ(unitsJson[0]["main_pid"],        0u);
    EXPECT_EQ(unitsJson[0]["exec_path"],       "/usr/bin/sleep");
    EXPECT_EQ(unitsJson[0]["exec_args"],       nlohmann::json::array({"/usr/bin/sleep", "infinity"}));
}

TEST(SystemdUnitsProviderTest, SkipsLoadedTemplateAliasAndNonServiceUnitFiles)
{
    TempDir dir;
    std::filesystem::create_directories(dir.path() / "etc");
    std::filesystem::create_directories(dir.path() / "lib");
    const auto etcUnit = dir.path() / "etc" / "packagekit.service";
    const auto libUnit = dir.path() / "lib" / "packagekit.service";
    std::ofstream(etcUnit) << "[Unit]\nDescription=PackageKit\n";
    std::ofstream(libUnit) << "[Unit]\nDescription=PackageKit\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper,
    {{"cron.service"}},
    {
        {"/nonexistent/lib/cron.service", "enabled"},
        {"/nonexistent/lib/getty@.service", "static"},
        {"/nonexistent/etc/dbus-org.freedesktop.timesync1.service", "alias"},
        {"/nonexistent/lib/ssh.socket", "enabled"},
        {etcUnit.string(), "static"},
        {libUnit.string(), "static"}
    });

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 2u);
    EXPECT_EQ(unitsJson[0]["id"],            "cron");
    EXPECT_EQ(unitsJson[0]["active_state"],  "active");
    // A loaded unit takes the listed path, not its FragmentPath.
    EXPECT_EQ(unitsJson[0]["fragment_path"], "/nonexistent/lib/cron.service");
    // systemd lists each name once; if one repeats, the first entry is kept.
    EXPECT_EQ(unitsJson[1]["id"],            "packagekit");
    EXPECT_EQ(unitsJson[1]["fragment_path"], etcUnit.string());
}

class SystemdUnitFilesFailureTest : public ::testing::TestWithParam<UnitFilesOutcome>
{
};

// Returning only the loaded units would report every unloaded unit as deleted, so the
// collection fails and the scan keeps the previous inventory.
TEST_P(SystemdUnitFilesFailureTest, ThrowsInsteadOfDroppingUnloadedUnits)
{
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {{"cron.service"}}, {}, GetParam());

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());

    EXPECT_THROW(provider.collect(), std::runtime_error);
}

INSTANTIATE_TEST_SUITE_P(
    SystemdUnitsProviderTest,
    SystemdUnitFilesFailureTest,
    ::testing::Values(UnitFilesOutcome::NoMessage,
                      UnitFilesOutcome::NoReply,
                      UnitFilesOutcome::ErrorReply,
                      UnitFilesOutcome::NotArray));

TEST(SystemdUnitsProviderTest, ReadsUnloadedUnitValuesFromUnitFile)
{
    TempDir dir;
    const auto unitPath = dir.path() / "legacy.service";
    std::ofstream(unitPath) << "[Unit]\nDescription=Legacy daemon\nSourcePath=/etc/init.d/legacy\n"
                            "[Service]\nUser=daemon\nExecStart=/bin/true\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "generated"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["id"],              "legacy");
    EXPECT_EQ(unitsJson[0]["description"],     "Legacy daemon");
    EXPECT_EQ(unitsJson[0]["source_path"],     "/etc/init.d/legacy");
    EXPECT_EQ(unitsJson[0]["user"],            "daemon");
    EXPECT_EQ(unitsJson[0]["unit_file_state"], "generated");
    EXPECT_EQ(unitsJson[0]["exec_path"],       "/bin/true");
    EXPECT_EQ(unitsJson[0]["exec_args"],       nlohmann::json::array({"/bin/true"}));
}

TEST(SystemdUnitsProviderTest, KeepsMaskedUnitAndSkipsAliasSymlink)
{
    TempDir dir;
    const auto realPath = dir.path() / "real.service";
    const auto aliasPath = dir.path() / "other-name.service";
    const auto maskedPath = dir.path() / "masked.service";
    std::ofstream(realPath) << "[Unit]\nDescription=Real\n";
    std::filesystem::create_symlink(realPath, aliasPath);
    std::filesystem::create_symlink("/dev/null", maskedPath);

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    // Older systemd lists aliases with their target's state instead of "alias".
    SetUpUnitFilesMock(mockDbusWrapper, {},
    {
        {aliasPath.string(), "enabled"},
        {maskedPath.string(), "masked"}
    });

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["id"],              "masked");
    EXPECT_EQ(unitsJson[0]["description"],     "masked.service");
    EXPECT_EQ(unitsJson[0]["unit_file_state"], "masked");
}

TEST(SystemdUnitsProviderTest, ParseUnitFileReadsOnlyExpectedKeys)
{
    std::istringstream input
    {
        "# comment\n"
        "; comment\n"
        "[Unit]\n"
        "  Description =  First  \n"
        "Description=Second description\n"
        "User=ignored-in-unit-section\n"
        "ExecStart=/ignored/in/unit/section\n"
        "\n"
        "[Service]\n"
        "Description=ignored-in-service-section\n"
        "User=first\n"
        "User=svc-user\r\n"
        "ExecStartPre=/ignored/pre\n"
        "ExecStart=/usr/bin/daemon --foreground\r\n"
        "ExecStartPost=/ignored/post\n"
        "NoSeparatorLine\n"
        "[Install]\n"
        "SourcePath=ignored-in-install-section\n"
    };

    const auto values = SystemdUnitsProvider::parseUnitFile(input);

    EXPECT_EQ(values.description, "Second description");
    EXPECT_EQ(values.user,        "svc-user");
    EXPECT_EQ(values.sourcePath,  "");
    EXPECT_EQ(values.execPath,    "/usr/bin/daemon");
    EXPECT_EQ(values.execArgv,    (std::vector<std::string> {"/usr/bin/daemon", "--foreground"}));
}

TEST(SystemdUnitsProviderTest, ParseUnitFileHandlesEmptyInput)
{
    std::istringstream input;
    const auto values = SystemdUnitsProvider::parseUnitFile(input);

    EXPECT_TRUE(values.description.empty());
    EXPECT_TRUE(values.user.empty());
    EXPECT_TRUE(values.sourcePath.empty());
}

TEST(SystemdUnitsProviderTest, UnitObjectPathMatchesSystemdEscaping)
{
    EXPECT_EQ(SystemdUnitsProvider::unitObjectPath("cron.service"), "/org/freedesktop/systemd1/unit/cron_2eservice");
    EXPECT_EQ(SystemdUnitsProvider::unitObjectPath("apt-news.service"), "/org/freedesktop/systemd1/unit/apt_2dnews_2eservice");
    EXPECT_EQ(SystemdUnitsProvider::unitObjectPath("user@1000.service"), "/org/freedesktop/systemd1/unit/user_401000_2eservice");
    EXPECT_EQ(SystemdUnitsProvider::unitObjectPath("b\\c.service"), "/org/freedesktop/systemd1/unit/b_5cc_2eservice");
    EXPECT_EQ(SystemdUnitsProvider::unitObjectPath("Ab_c.service"), "/org/freedesktop/systemd1/unit/Ab_5fc_2eservice");
    // A leading digit is escaped, later ones are not.
    EXPECT_EQ(SystemdUnitsProvider::unitObjectPath("1abc.service"), "/org/freedesktop/systemd1/unit/_31abc_2eservice");
    EXPECT_EQ(SystemdUnitsProvider::unitObjectPath("a1.service"), "/org/freedesktop/systemd1/unit/a1_2eservice");
    EXPECT_EQ(SystemdUnitsProvider::unitObjectPath(""), "/org/freedesktop/systemd1/unit/_");
}

TEST(SystemdUnitsProviderTest, ParseUnitFileJoinsContinuedLines)
{
    std::istringstream input
    {
        "[Unit]\n"
        "Description=First part \\\n"
        "# comment inside the value\n"
        "  second part\n"
        "[Service]\n"
        "User=svc\\\n"
    };

    const auto values = SystemdUnitsProvider::parseUnitFile(input);

    // The continued line keeps its indentation, as systemd 252 reports it.
    EXPECT_EQ(values.description, "First part    second part");
    EXPECT_EQ(values.user,        "svc");
}

// Checked against systemd 239, 252 and 257 (systemctl show -p ExecStart): the blanks of a
// continued line are part of a quoted argument, and an escaped backslash does not continue.
TEST(SystemdUnitsProviderTest, ParseUnitFileKeepsContinuedLinesInsideQuotes)
{
    std::istringstream input
    {
        "[Service]\n"
        "ExecStart=/bin/sh -c 'echo a; \\\n"
        "    echo b'\n"
        "User=a\\\\\n"
        "Description=not joined\n"
    };

    const auto values = SystemdUnitsProvider::parseUnitFile(input);

    EXPECT_EQ(values.execPath, "/bin/sh");
    EXPECT_EQ(values.execArgv, (std::vector<std::string> {"/bin/sh", "-c", "echo a;      echo b"}));
    EXPECT_EQ(values.user, "a\\\\");
}

TEST(SystemdUnitsProviderTest, ParseUnitFileKeepsPreviousValues)
{
    std::istringstream input {"[Service]\nUser=override\n"};
    const auto values = SystemdUnitsProvider::parseUnitFile(input, {"Base description", "base", "/etc/init.d/base"});

    EXPECT_EQ(values.description, "Base description");
    EXPECT_EQ(values.user,        "override");
    EXPECT_EQ(values.sourcePath,  "/etc/init.d/base");
}

// Same layout as a check against systemd 255 (systemctl show -p DropInPaths): the unit's own
// and prefix directories in every search path come first, then the alias's, then service.d.
TEST(SystemdUnitsProviderTest, AppliesDropInsInSystemdOrder)
{
    TempDir dir;
    const auto etc = dir.path() / "etc";
    const auto lib = dir.path() / "lib";

    for (const auto& subdir :
            {
                etc / "service.d", etc / "ith-al.service.d", etc / "ith-a-.service.d",
                lib / "ith-a-b.service.d", lib / "ith-a-.service.d"
            })
    {
        std::filesystem::create_directories(subdir);
    }

    const auto unitPath = lib / "ith-a-b.service";
    const auto aliasPath = etc / "ith-al.service";
    std::ofstream(unitPath) << "[Unit]\nDescription=frag\nSourcePath=/frag\n[Service]\nUser=frag\n";
    std::filesystem::create_symlink(unitPath, aliasPath);

    // The unit's own directory beats service.d, whatever their search paths.
    std::ofstream(lib / "ith-a-b.service.d" / "10-x.conf") << "[Unit]\nDescription=usr-own-dir\n";
    std::ofstream(etc / "service.d" / "10-x.conf") << "[Unit]\nDescription=etc-toplevel\n";
    // So does a prefix directory.
    std::ofstream(lib / "ith-a-.service.d" / "20-p.conf") << "[Service]\nUser=usr-prefix-dir\n";
    std::ofstream(etc / "service.d" / "20-p.conf") << "[Service]\nUser=etc-toplevel\n";
    // And the alias's directory.
    std::ofstream(etc / "ith-al.service.d" / "30-a.conf") << "[Unit]\nSourcePath=/alias-dir\n";
    std::ofstream(etc / "service.d" / "30-a.conf") << "[Unit]\nSourcePath=/etc-toplevel\n";
    // Own and prefix directories go path by path, so a higher-priority path wins between them.
    std::ofstream(etc / "ith-a-.service.d" / "40-y.conf") << "[Service]\nUser=etc-prefix-dir\n";
    std::ofstream(lib / "ith-a-b.service.d" / "40-y.conf") << "[Service]\nUser=usr-own-dir\n";
    // Not a .conf file.
    std::ofstream(etc / "ith-al.service.d" / "99-ignored.txt") << "[Service]\nUser=ignored\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{aliasPath.string(), "alias"}, {unitPath.string(), "disabled"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({etc.string(), lib.string()}));
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["id"],          "ith-a-b");
    EXPECT_EQ(unitsJson[0]["description"], "usr-own-dir");
    EXPECT_EQ(unitsJson[0]["source_path"], "/alias-dir");
    EXPECT_EQ(unitsJson[0]["user"],        "etc-prefix-dir");
}

// Prefix drop-ins exist since systemd 239 and service.d since 244.
class SystemdDropInVersionTest : public ::testing::TestWithParam<std::tuple<std::string, std::string, std::string>>
{
};

TEST_P(SystemdDropInVersionTest, ReadsOnlyTheDropInsThatVersionApplies)
{
    const auto& [version, description, user] = GetParam();
    TempDir dir;
    std::filesystem::create_directories(dir.path() / "app-.service.d");
    std::filesystem::create_directories(dir.path() / "service.d");
    const auto unitPath = dir.path() / "app-x.service";
    std::ofstream(unitPath) << "[Unit]\nDescription=base\n[Service]\nUser=base\n";
    std::ofstream(dir.path() / "app-.service.d" / "10-prefix.conf") << "[Service]\nUser=prefix\n";
    std::ofstream(dir.path() / "service.d" / "20-top.conf") << "[Unit]\nDescription=toplevel\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "static"}}, UnitFilesOutcome::Reply, version);

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({dir.path().string()}));
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["description"], description);
    EXPECT_EQ(unitsJson[0]["user"],        user);
}

INSTANTIATE_TEST_SUITE_P(
    SystemdUnitsProviderTest,
    SystemdDropInVersionTest,
    ::testing::Values(
        std::make_tuple("219", "base", "base"),
        std::make_tuple("239 (239-78.el8)", "base", "prefix"),
        std::make_tuple("244", "toplevel", "prefix"),
        std::make_tuple("259.1-1ubuntu1", "toplevel", "prefix"),
        // Unknown version: taken as a current one.
        std::make_tuple("", "toplevel", "prefix")));

// Checked with systemctl show -p ExecStart: systemd 239, 245 and 246 store the path found for a
// program name, and leave a unit whose program is not found without the command; 247 and later
// keep the name. "|" is rejected before 258.
class SystemdExecStartVersionTest : public ::testing::TestWithParam<std::tuple<std::string, std::string, std::string>>
{
};

TEST_P(SystemdExecStartVersionTest, ReadsExecStartAsThatVersionLoadsIt)
{
    const auto& [version, execStart, expectedPath] = GetParam();
    TempDir dir;
    const auto unitPath = dir.path() / "app.service";
    std::ofstream(unitPath) << "[Service]\nExecStart=" << execStart << "\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "static"}}, UnitFilesOutcome::Reply, version);

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({dir.path().string()}));
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["exec_path"], expectedPath);
}

INSTANTIATE_TEST_SUITE_P(
    SystemdUnitsProviderTest,
    SystemdExecStartVersionTest,
    ::testing::Values(
        std::make_tuple("239", "t41804-no-such-program x", ""),
        std::make_tuple("246", "t41804-no-such-program x", ""),
        std::make_tuple("247", "t41804-no-such-program x", "t41804-no-such-program"),
        std::make_tuple("257", "|/bin/true", ""),
        std::make_tuple("258", "|/bin/true", "/bin/true"),
        // Unknown version: taken as a current one.
        std::make_tuple("", "t41804-no-such-program x", "t41804-no-such-program"),
        std::make_tuple("", "|/bin/true", "/bin/true")));

TEST(SystemdUnitsProviderTest, OldSystemdResolvesAProgramNameInItsPath)
{
    TempDir dir;
    const auto unitPath = dir.path() / "app.service";
    std::ofstream(unitPath) << "[Service]\nExecStart=sh -c true\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "static"}}, UnitFilesOutcome::Reply, "239");

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({dir.path().string()}));
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    const auto path = unitsJson[0]["exec_path"].get<std::string>();
    EXPECT_TRUE(path == "/usr/bin/sh" || path == "/bin/sh" || path == "/usr/sbin/sh" ||
                path == "/usr/local/bin/sh" || path == "/usr/local/sbin/sh" || path == "/sbin/sh") << path;
    ASSERT_FALSE(unitsJson[0]["exec_args"].empty());
    EXPECT_EQ(unitsJson[0]["exec_args"][0], path);
}

TEST(SystemdUnitsProviderTest, DoesNotBlockOnFifoUnitFile)
{
    TempDir dir;
    const auto fifoPath = dir.path() / "fifo.service";
    ASSERT_EQ(::mkfifo(fifoPath.c_str(), 0600), 0);

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{fifoPath.string(), "static"}});

    // Run on a detached thread so a blocking open fails the test instead of hanging it.
    auto provider = std::make_shared<SystemdUnitsProvider>(mockDbusWrapper, TestSettings());
    auto done = std::make_shared<std::promise<nlohmann::json>>();
    auto result = done->get_future();
    std::thread([provider, done]()
    {
        try
        {
            done->set_value(provider->collect());
        }
        catch (...)
        {
            done->set_exception(std::current_exception());
        }
    }).detach();

    ASSERT_EQ(result.wait_for(std::chrono::seconds(10)), std::future_status::ready) << "collect() blocked on a FIFO";
    const auto unitsJson = result.get();
    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["description"], "fifo.service");
}

TEST(SystemdUnitsProviderTest, ReadsAtMostOneMebibyteOfUnitFile)
{
    TempDir dir;
    const auto unitPath = dir.path() / "big.service";
    {
        std::ofstream unitFile(unitPath);
        unitFile << "[Unit]\nDescription=Big\n";
        const std::string comment(1023, '#');

        for (int i = 0; i < 1100; ++i)
        {
            unitFile << comment << '\n';
        }

        unitFile << "[Service]\nUser=past-the-limit\n";
    }

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "static"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["description"], "Big");
    EXPECT_EQ(unitsJson[0]["user"],        "");
}

// A unit file removed between the listing and the read is no longer installed.
TEST(SystemdUnitsProviderTest, SkipsUnitFileRemovedAfterListing)
{
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{"/nonexistent/gone.service", "disabled"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());

    EXPECT_TRUE(provider.collect().empty());
}

// A masked unit reports no values, whatever its file holds, and ignores its drop-ins.
TEST(SystemdUnitsProviderTest, MaskedStateIgnoresUnitFileAndDropIns)
{
    TempDir dir;
    std::filesystem::create_directories(dir.path() / "runtime-masked.service.d");
    const auto unitPath = dir.path() / "runtime-masked.service";
    std::ofstream(unitPath) << "[Unit]\nDescription=Not applied\n";
    std::ofstream(dir.path() / "runtime-masked.service.d" / "override.conf") << "[Service]\nUser=not-applied\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "masked-runtime"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({dir.path().string()}));
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["description"],     "runtime-masked.service");
    EXPECT_EQ(unitsJson[0]["user"],            "");
    EXPECT_EQ(unitsJson[0]["unit_file_state"], "masked-runtime");
}

// A masked unit stays a masked unit whatever form its link to /dev/null takes.
TEST(SystemdUnitsProviderTest, KeepsMaskedUnitWithRelativeDevNullLink)
{
    TempDir dir;
    const auto maskedPath = dir.path() / "relative-mask.service";
    std::filesystem::create_symlink(std::filesystem::relative("/dev/null", dir.path()), maskedPath);

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{maskedPath.string(), "masked"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["id"],              "relative-mask");
    EXPECT_EQ(unitsJson[0]["unit_file_state"], "masked");
}

// Same layout as a check against systemd 259 (systemctl show on the loaded instance): an
// enabled instance is reported from its template, with the specifiers expanded and the
// instance's, template's and prefix drop-ins applied in systemd's order.
TEST(SystemdUnitsProviderTest, ReportsEnabledInstanceFromItsTemplate)
{
    TempDir dir;
    const auto etc = dir.path() / "etc";
    const auto lib = dir.path() / "lib";
    const std::string instance {"ith-tpl@a\\x2db-c.service"};

    for (const auto& subdir :
            {
                etc / "multi-user.target.wants", etc / "ith-tpl@.service.d", etc / (instance + ".d"),
                lib / "ith-.service.d", lib / "ith-@.service.d", lib / "ith-@a\\x2db-c.service.d"
            })
    {
        std::filesystem::create_directories(subdir);
    }

    const auto templatePath = lib / "ith-tpl@.service";
    std::ofstream(templatePath) << "[Unit]\nDescription=ITH n=%n N=%N p=%p P=%P i=%i I=%I j=%j J=%J f=%f pct=%% H=%H\n"
                                "[Service]\nUser=tpl-file\nExecStart=/usr/bin/ith-tpl --name %I\n";
    std::filesystem::create_symlink(templatePath, etc / "multi-user.target.wants" / instance);
    std::ofstream(etc / "ith-tpl@.service.d" / "10-a.conf") << "[Service]\nUser=from-template-dir\n";
    std::ofstream(etc / (instance + ".d") / "10-a.conf") << "[Service]\nUser=from-instance-dir\n";
    std::ofstream(lib / "ith-.service.d" / "20-b.conf") << "[Unit]\nSourcePath=/from-prefix-dir\n";
    std::ofstream(lib / "ith-@.service.d" / "20-b.conf") << "[Unit]\nSourcePath=/from-prefix-template-dir\n";
    std::ofstream(lib / "ith-@a\\x2db-c.service.d" / "20-b.conf") << "[Unit]\nSourcePath=/from-prefix-instance-dir\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{templatePath.string(), "indirect"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({etc.string(), lib.string()}));
    const auto unitsJson = provider.collect();

    char host[256] {};
    ASSERT_EQ(::gethostname(host, sizeof(host) - 1), 0);

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["id"], "ith-tpl@a\\x2db-c");
    EXPECT_EQ(unitsJson[0]["description"],
              "ITH n=ith-tpl@a\\x2db-c.service N=ith-tpl@a\\x2db-c p=ith-tpl P=ith/tpl i=a\\x2db-c I=a-b/c j=tpl J=tpl "
              "f=/a-b/c pct=% H=" + std::string(host));
    EXPECT_EQ(unitsJson[0]["user"],            "from-instance-dir");
    EXPECT_EQ(unitsJson[0]["source_path"],     "/from-prefix-dir");
    EXPECT_EQ(unitsJson[0]["fragment_path"],   templatePath.string());
    // The link is outside /etc and /run, like a vendor one (see InstanceLinkStateFollowsLinkLocation).
    EXPECT_EQ(unitsJson[0]["unit_file_state"], "static");
    EXPECT_EQ(unitsJson[0]["active_state"],    "inactive");
    EXPECT_EQ(unitsJson[0]["object_path"],     SystemdUnitsProvider::unitObjectPath(instance));
    EXPECT_EQ(unitsJson[0]["exec_path"],       "/usr/bin/ith-tpl");
    EXPECT_EQ(unitsJson[0]["exec_args"],       nlohmann::json::array({"/usr/bin/ith-tpl", "--name", "a-b/c"}));
}

// An enabled instance is skipped when it is loaded (ListUnits reports it), when its template is
// not installed, or when its template is masked.
TEST(SystemdUnitsProviderTest, SkipsLoadedOrOrphanedEnabledInstances)
{
    TempDir dir;
    std::filesystem::create_directories(dir.path() / "getty.target.wants");
    const auto getty = dir.path() / "getty@.service";
    const auto masked = dir.path() / "masked@.service";
    std::ofstream(getty) << "[Unit]\nDescription=Getty on %I\n";
    std::filesystem::create_symlink("/dev/null", masked);

    for (const auto& name :
            {"getty@tty1.service", "getty@tty2.service", "orphan@x.service", "masked@x.service"
            })
    {
        std::filesystem::create_symlink(getty, dir.path() / "getty.target.wants" / name);
    }

    LoadedUnit loadedTty1 {"getty@tty1.service"};
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {loadedTty1}, {{getty.string(), "static"}, {masked.string(), "masked"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({dir.path().string()}));
    const auto unitsJson = provider.collect();

    std::map<std::string, std::string> descriptions;

    for (const auto& unit : unitsJson)
    {
        descriptions[unit["id"]] = unit["description"];
    }

    EXPECT_EQ(descriptions, (std::map<std::string, std::string> {{"getty@tty1", "desc"}, {"getty@tty2", "Getty on tty2"}}));
}

// Measured on systemd 259: a link under /etc is "enabled", under /run "enabled-runtime", and a
// link shipped in a vendor directory "static".
TEST(SystemdUnitsProviderTest, InstanceLinkStateFollowsLinkLocation)
{
    EXPECT_EQ(SystemdUnitsProvider::instanceLinkState("/etc/systemd/system/getty.target.wants/getty@tty1.service"), "enabled");
    EXPECT_EQ(SystemdUnitsProvider::instanceLinkState("/run/systemd/system/multi-user.target.wants/a@b.service"), "enabled-runtime");
    EXPECT_EQ(SystemdUnitsProvider::instanceLinkState("/usr/lib/systemd/system/multi-user.target.wants/a@b.service"), "static");
}

// Links in .requires and .upholds directories enable an instance too, and the same instance
// linked from several places is reported once.
TEST(SystemdUnitsProviderTest, FindsEnabledInstancesInEveryLinkDirectory)
{
    TempDir dir;
    const auto etc = dir.path() / "etc";
    const auto lib = dir.path() / "lib";

    for (const auto& subdir :
            {
                etc / "a.target.requires", etc / "b.target.upholds", lib / "c.target.wants", lib / "not-a-link-dir"
            })
    {
        std::filesystem::create_directories(subdir);
    }

    const auto templatePath = lib / "app@.service";
    std::ofstream(templatePath) << "[Unit]\nDescription=App %i on %H\n";
    std::filesystem::create_symlink(templatePath, etc / "a.target.requires" / "app@one.service");
    std::filesystem::create_symlink(templatePath, etc / "b.target.upholds" / "app@two.service");
    std::filesystem::create_symlink(templatePath, lib / "c.target.wants" / "app@one.service");
    std::filesystem::create_symlink(templatePath, lib / "not-a-link-dir" / "app@three.service");
    std::filesystem::create_symlink(templatePath, lib / "c.target.wants" / "app@.socket");

    char host[256] {};
    ASSERT_EQ(::gethostname(host, sizeof(host) - 1), 0);
    const std::string one {"App one on " + std::string {host}};
    const std::string two {"App two on " + std::string {host}};

    // systemd reads .upholds directories since 254. No unit file but the template is listed, so
    // the version is first read for the .upholds directory, before any host fact.
    const std::map<std::string, std::map<std::string, std::string>> expected
    {
        {"255.4-1ubuntu8", {{"app@one", one}, {"app@two", two}}},
        {"253.5-1", {{"app@one", one}}}
    };

    for (const auto& [version, instances] : expected)
    {
        auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
        SetUpUnitFilesMock(mockDbusWrapper, {}, {{templatePath.string(), "indirect"}}, UnitFilesOutcome::Reply, version);

        SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({etc.string(), lib.string()}));
        std::map<std::string, std::string> descriptions;

        for (const auto& unit : provider.collect())
        {
            descriptions[unit["id"]] = unit["description"];
        }

        EXPECT_EQ(descriptions, instances) << "systemd " << version;
    }
}

// Measured on systemd 259: an assignment with a specifier systemd cannot resolve is ignored,
// keeping the previous value ("Failed to resolve unit specifiers ..., ignoring"). Before 236,
// unknown specifiers were kept literal.
class SystemdUnknownSpecifierTest : public ::testing::TestWithParam<std::tuple<std::string, std::string, std::string>>
{
};

TEST_P(SystemdUnknownSpecifierTest, FollowsTheVersionRule)
{
    const auto& [version, description, user] = GetParam();
    TempDir dir;
    const auto unitPath = dir.path() / "spec.service";
    std::ofstream(unitPath) << "[Unit]\nDescription=first\nDescription=bad %Z here\nDescription=j=%j\n"
                            "[Service]\nUser=nobody\nUser=%Z\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "static"}}, UnitFilesOutcome::Reply, version);

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["description"], description);
    EXPECT_EQ(unitsJson[0]["user"],        user);
}

INSTANTIATE_TEST_SUITE_P(
    SystemdUnitsProviderTest,
    SystemdUnknownSpecifierTest,
    ::testing::Values(
        // %j is unknown before 239: literal before 236, rejected from 236.
        std::make_tuple("219", "j=%j", "%Z"),
        std::make_tuple("237", "first", "nobody"),
        std::make_tuple("259.5-0ubuntu3.4", "j=spec", "nobody")));

// Values measured on systemd 259 for the system manager.
TEST(SystemdUnitsProviderTest, ExpandsSystemManagerSpecifiers)
{
    TempDir dir;
    const auto unitPath = dir.path() / "paths.service";
    std::ofstream(unitPath) << "[Unit]\nDescription=t=%t u=%u U=%U h=%h S=%S E=%E C=%C L=%L T=%T V=%V g=%g G=%G "
                            "D=%D d=%d y=%y Y=%Y\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "static"}}, UnitFilesOutcome::Reply, "259.5-0ubuntu3.4");

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());
    const auto unitsJson = provider.collect();
    const auto realPath = std::filesystem::canonical(unitPath);

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["description"],
              "t=/run u=root U=0 h=/root S=/var/lib E=/etc C=/var/cache L=/var/log T=/tmp V=/var/tmp g=root G=0 "
              "D=/usr/share d=/run/credentials/paths.service y=" + realPath.string() + " Y=" + realPath.parent_path().string());
}

// %f as systemd's unit_name_path_unescape(): repeated and trailing slashes removed, and a NUL
// byte rejects the assignment.
TEST(SystemdUnitsProviderTest, ExpandsPathSpecifierLikeSystemd)
{
    TempDir dir;
    std::filesystem::create_directories(dir.path() / "x.target.wants");
    const auto templatePath = dir.path() / "fs@.service";
    std::ofstream(templatePath) << "[Unit]\nDescription=f=%f\n";

    for (const auto& name :
            {"fs@a--b.service", "fs@a-.service", "fs@-.service", "fs@x\\x00y.service"
            })
    {
        std::filesystem::create_symlink(templatePath, dir.path() / "x.target.wants" / name);
    }

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{templatePath.string(), "indirect"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({dir.path().string()}));
    std::map<std::string, std::string> descriptions;

    for (const auto& unit : provider.collect())
    {
        descriptions[unit["id"]] = unit["description"];
    }

    EXPECT_EQ(descriptions, (std::map<std::string, std::string>
    {
        {"fs@a--b", "f=/a/b"}, {"fs@a-", "f=/a"}, {"fs@-", "f=/"}, {"fs@x\\x00y", "fs@x\\x00y.service"}
    }));
}

// Measured on systemd 259: ListUnitFiles gives the "alias" state both to an alias and to a
// linked unit file (a link to a file outside the unit directories). Only the alias belongs to
// another unit; the linked unit file is a unit of its own, reported under the link's name.
TEST(SystemdUnitsProviderTest, ReportsLinkedUnitFileAndSkipsAliases)
{
    TempDir dir;
    const auto etc = dir.path() / "etc";
    const auto lib = dir.path() / "lib";
    const auto opt = dir.path() / "opt";

    for (const auto& subdir :
            {
                etc, lib, opt
            })
    {
        std::filesystem::create_directories(subdir);
    }

    std::ofstream(opt / "app-v2.service") << "[Unit]\nDescription=App v2 %n\n";
    std::ofstream(lib / "real.service") << "[Unit]\nDescription=Real unit\n";
    std::filesystem::create_symlink(opt / "app-v2.service", etc / "app.service");
    std::filesystem::create_symlink(lib / "real.service", etc / "real-alias.service");
    std::filesystem::create_symlink("real.service", lib / "real-alias-rel.service");

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {},
    {
        {(etc / "app.service").string(), "alias"},
        {(etc / "real-alias.service").string(), "alias"},
        {(lib / "real-alias-rel.service").string(), "alias"},
        {(lib / "real.service").string(), "indirect"}
    });

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({etc.string(), lib.string()}));
    std::map<std::string, std::tuple<std::string, std::string, std::string>> rows;

    for (const auto& unit : provider.collect())
    {
        rows[unit["id"]] = {unit["description"], unit["fragment_path"], unit["unit_file_state"]};
    }

    EXPECT_EQ(rows, (std::map<std::string, std::tuple<std::string, std::string, std::string>>
    {
        {"app", {"App v2 app.service", (etc / "app.service").string(), "alias"}},
        {"real", {"Real unit", (lib / "real.service").string(), "indirect"}}
    }));
}

// The layout from a review: a relative link to the template, as "systemctl enable" may create.
TEST(SystemdUnitsProviderTest, ReportsInstanceEnabledThroughRelativeLink)
{
    TempDir dir;
    std::filesystem::create_directories(dir.path() / "multi-user.target.wants");
    const auto templatePath = dir.path() / "app@.service";
    std::ofstream(templatePath) << "[Unit]\nDescription=Service %n\n";
    std::filesystem::create_symlink("../app@.service", dir.path() / "multi-user.target.wants" / "app@one.service");

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{templatePath.string(), "indirect"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({dir.path().string()}));
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["id"],          "app@one");
    EXPECT_EQ(unitsJson[0]["description"], "Service app@one.service");
}

// A specifier is unknown before the systemd release that added it: kept literal before 236,
// and the assignment ignored from 236.
class SystemdSpecifierVersionTest : public ::testing::TestWithParam<std::tuple<std::string, std::string>>
{
};

TEST_P(SystemdSpecifierVersionTest, ExpandsOnlyTheSpecifiersOfThatVersion)
{
    const auto& [version, description] = GetParam();
    TempDir dir;
    const auto unitPath = dir.path() / "cache.service";
    std::ofstream(unitPath) << "[Unit]\nDescription=first\nDescription=cache=%C\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "static"}}, UnitFilesOutcome::Reply, version);

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["description"], description);
}

INSTANTIATE_TEST_SUITE_P(
    SystemdUnitsProviderTest,
    SystemdSpecifierVersionTest,
    ::testing::Values(
        std::make_tuple("219", "cache=%C"),
        std::make_tuple("236", "cache=/var/cache"),
        std::make_tuple("255", "cache=/var/cache")));

// Measured on systemd 259: chrony-wait.service has DynamicUser=yes and no User=, and systemctl
// show reports User=chrony-wait once loaded. The unloaded row must give the same user.
class SystemdDynamicUserTest : public ::testing::TestWithParam<std::tuple<std::string, std::string, std::string, std::string>> {};

TEST_P(SystemdDynamicUserTest, NamesTheDynamicUserLikeSystemd)
{
    const auto& [unitName, serviceSection, version, user] = GetParam();
    TempDir dir;
    const auto unitPath = dir.path() / unitName;
    std::ofstream(unitPath) << "[Unit]\nDescription=d\n[Service]\n" << serviceSection;

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{unitPath.string(), "disabled"}}, UnitFilesOutcome::Reply, version);

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings());
    const auto unitsJson = provider.collect();

    ASSERT_EQ(unitsJson.size(), 1u);
    EXPECT_EQ(unitsJson[0]["user"], user);
}

INSTANTIATE_TEST_SUITE_P(
    SystemdUnitsProviderTest,
    SystemdDynamicUserTest,
    ::testing::Values(
        std::make_tuple("chrony-wait.service", "DynamicUser=yes\n", "259.5-0ubuntu3.4", "chrony-wait"),
        std::make_tuple("chrony-wait.service", "DynamicUser=On\n", "259.5-0ubuntu3.4", "chrony-wait"),
        std::make_tuple("chrony-wait.service", "DynamicUser=yes\nUser=chrony\n", "259.5-0ubuntu3.4", "chrony"),
        std::make_tuple("chrony-wait.service", "DynamicUser=yes\nDynamicUser=no\n", "259.5-0ubuntu3.4", ""),
        std::make_tuple("chrony-wait.service", "DynamicUser=yes\nDynamicUser=maybe\n", "259.5-0ubuntu3.4", "chrony-wait"),
        std::make_tuple("chrony-wait.service", "DynamicUser=yes\n", "231", ""),
        // An invalid prefix is hashed by systemd ("_du..."), which is not reproduced.
        std::make_tuple("1app.service", "DynamicUser=yes\n", "259.5-0ubuntu3.4", "")));

// A regular file named like an instance in a .wants directory does not enable it.
TEST(SystemdUnitsProviderTest, IgnoresRegularFilesInLinkDirectories)
{
    TempDir dir;
    std::filesystem::create_directories(dir.path() / "multi-user.target.wants");
    const auto templatePath = dir.path() / "app@.service";
    std::ofstream(templatePath) << "[Unit]\nDescription=App %i\n";
    std::ofstream(dir.path() / "multi-user.target.wants" / "app@one.service") << "[Unit]\nDescription=not a link\n";

    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mockDbusWrapper, {}, {{templatePath.string(), "indirect"}});

    SystemdUnitsProvider provider(mockDbusWrapper, TestSettings({dir.path().string()}));

    EXPECT_TRUE(provider.collect().empty());
}

// Without systemd there are no units to report, so a missing bus is not an error.
TEST(SystemdUnitsProviderTest, ReturnsNoUnitsWithoutSystemd)
{
    auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
    EXPECT_CALL(*mockDbusWrapper, error_init(_));
    EXPECT_CALL(*mockDbusWrapper, bus_get_private(DBUS_BUS_SYSTEM, _)).WillOnce(Return(nullptr));
    EXPECT_CALL(*mockDbusWrapper, error_free(_)).WillRepeatedly(Return());

    const auto settings = TestSettings({}, "/nonexistent/run/systemd/system");
    SystemdUnitsProvider provider(mockDbusWrapper, settings);

    EXPECT_TRUE(provider.collect().empty());
    EXPECT_EQ(settings.consecutiveFailures->load(), 0u);
}

// A persistent failure must not freeze the inventory: after MAX_CONSECUTIVE_FAILURES failed
// collections in a row, what systemd still lists is reported.
TEST(SystemdUnitsProviderTest, ReportsLoadedUnitsWhenUnitFilesFailPersistently)
{
    const auto settings = TestSettings();

    for (unsigned int attempt = 1; attempt <= SystemdUnitsProvider::MAX_CONSECUTIVE_FAILURES; ++attempt)
    {
        auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
        SetUpUnitFilesMock(mockDbusWrapper, {{"cron.service"}}, {}, UnitFilesOutcome::NoReply);

        try
        {
            SystemdUnitsProvider(mockDbusWrapper, settings).collect();
            ADD_FAILURE() << "attempt " << attempt << " did not throw";
        }
        catch (const std::runtime_error& e)
        {
            // The last skipped scan says what the next ones will report.
            const bool announcesFallback = std::string(e.what()).find("only the loaded services") != std::string::npos;
            EXPECT_EQ(announcesFallback, attempt == SystemdUnitsProvider::MAX_CONSECUTIVE_FAILURES) << e.what();
        }
    }

    // Then the loaded units are reported, without further errors.
    for (int scan = 0; scan < 2; ++scan)
    {
        auto failingMock = std::make_shared<MockDBusWrapper>();
        SetUpUnitFilesMock(failingMock, {{"cron.service"}}, {}, UnitFilesOutcome::NoReply);
        const auto unitsJson = SystemdUnitsProvider(failingMock, settings).collect();
        ASSERT_EQ(unitsJson.size(), 1u);
        EXPECT_EQ(unitsJson[0]["id"], "cron");
    }

    // A complete collection starts the count again.
    auto workingMock = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(workingMock, {{"cron.service"}}, {});
    EXPECT_EQ(SystemdUnitsProvider(workingMock, settings).collect().size(), 1u);
    EXPECT_EQ(settings.consecutiveFailures->load(), 0u);

    auto failingAgainMock = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(failingAgainMock, {{"cron.service"}}, {}, UnitFilesOutcome::NoReply);
    EXPECT_THROW(SystemdUnitsProvider(failingAgainMock, settings).collect(), std::runtime_error);
}

// With nothing listed there is nothing to report: the scan is skipped however long it fails,
// so the last inventory is kept, with the same message every time so it is logged once.
TEST(SystemdUnitsProviderTest, KeepsThrowingWhenListUnitsFailsPersistently)
{
    const auto settings = TestSettings();
    std::set<std::string> messages;

    for (unsigned int attempt = 1; attempt <= SystemdUnitsProvider::MAX_CONSECUTIVE_FAILURES + 2; ++attempt)
    {
        auto mockDbusWrapper = std::make_shared<MockDBusWrapper>();
        DBusConnection* conn = reinterpret_cast<DBusConnection*>(0x1);
        EXPECT_CALL(*mockDbusWrapper, error_init(_));
        EXPECT_CALL(*mockDbusWrapper, bus_get_private(DBUS_BUS_SYSTEM, _)).WillOnce(Return(conn));
        EXPECT_CALL(*mockDbusWrapper, connection_close(conn));
        EXPECT_CALL(*mockDbusWrapper, connection_unref(conn));
        EXPECT_CALL(*mockDbusWrapper, error_is_set(_)).WillRepeatedly(Return(false));
        EXPECT_CALL(*mockDbusWrapper, message_new_method_call(_, _, _, "ListUnits")).WillOnce(Return(nullptr));
        EXPECT_CALL(*mockDbusWrapper, error_free(_)).WillRepeatedly(Return());

        try
        {
            SystemdUnitsProvider(mockDbusWrapper, settings).collect();
            ADD_FAILURE() << "attempt " << attempt << " did not throw";
        }
        catch (const std::runtime_error& e)
        {
            messages.insert(e.what());
        }
    }

    EXPECT_EQ(messages.size(), 1u);
}

// A stopped unit must produce the same row whether systemd has it loaded or not; any
// difference would be reported as a change each time systemd loads or unloads it.
TEST(SystemdUnitsProviderTest, LoadedStoppedAndUnloadedUnitGiveSameRow)
{
    TempDir dir;
    std::filesystem::create_directories(dir.path() / "app.service.d");
    const auto unitPath = dir.path() / "app.service";
    std::ofstream(unitPath) << "[Unit]\nDescription=App daemon\n[Service]\nUser=app\nExecStart=/bin/true\n";
    std::ofstream(dir.path() / "app.service.d" / "override.conf")
            << "[Service]\nUser=override\nExecStart=\nExecStart=@/usr/bin/app app-daemon --serve\n";

    LoadedUnit loaded {"app.service"};
    loaded.description = "App daemon";
    loaded.activeState = "inactive";
    loaded.subState = "dead";
    loaded.fragmentPath = unitPath.string();
    loaded.sourcePath = "";
    loaded.user = "override";
    loaded.unitFileState = "disabled";
    loaded.execPath = "/usr/bin/app";
    loaded.execArgv = {"app-daemon", "--serve"};

    auto loadedMock = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(loadedMock, {loaded}, {{unitPath.string(), "disabled"}});
    auto loadedRows = SystemdUnitsProvider(loadedMock, TestSettings({dir.path().string()})).collect();

    auto unloadedMock = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(unloadedMock, {}, {{unitPath.string(), "disabled"}});
    auto unloadedRows = SystemdUnitsProvider(unloadedMock, TestSettings({dir.path().string()})).collect();

    ASSERT_EQ(loadedRows.size(), 1u);
    ASSERT_EQ(unloadedRows.size(), 1u);

    // load_state is not part of the inventory row.
    loadedRows[0].erase("load_state");
    unloadedRows[0].erase("load_state");
    EXPECT_EQ(loadedRows[0], unloadedRows[0]);
}

// Where FragmentPath is not the listed path (systemd 239 reports the target of a linked unit
// and /dev/null for a masked one; every version reports the target of a link with the unit's
// name inside the unit directories), the row keeps the listed path loaded or not.
TEST(SystemdUnitsProviderTest, LinkedAndMaskedUnitsGiveSameRowLoadedOrNot)
{
    TempDir dir;
    std::filesystem::create_directories(dir.path() / "etc");
    std::filesystem::create_directories(dir.path() / "lib");
    std::filesystem::create_directories(dir.path() / "opt");

    const auto external = dir.path() / "opt" / "linked.service";
    std::ofstream(external) << "[Unit]\nDescription=Linked\n[Service]\nExecStart=/bin/true\n";
    const auto linkedPath = dir.path() / "etc" / "linked.service";
    std::filesystem::create_symlink(external, linkedPath);

    const auto vendor = dir.path() / "lib" / "same.service";
    std::ofstream(vendor) << "[Unit]\nDescription=Same\n[Service]\nExecStart=/bin/true\n";
    const auto samePath = dir.path() / "etc" / "same.service";
    std::filesystem::create_symlink(vendor, samePath);

    const auto maskedPath = dir.path() / "etc" / "masked.service";
    std::filesystem::create_symlink("/dev/null", maskedPath);

    struct Case
    {
        std::string name;
        std::string fragmentPath;
        std::string listedPath;
        std::string state;
        std::string description;
        std::string execPath;
    };

    const std::vector<Case> cases
    {
        {"linked.service", external.string(), linkedPath.string(), "linked", "Linked", "/bin/true"},
        {"same.service", vendor.string(), samePath.string(), "static", "Same", "/bin/true"},
        {"masked.service", "/dev/null", maskedPath.string(), "masked", "masked.service", ""}
    };

    for (const auto& unitCase : cases)
    {
        LoadedUnit loaded {unitCase.name};
        loaded.description = unitCase.description;
        loaded.loadState = unitCase.state == "masked" ? "masked" : "loaded";
        loaded.activeState = "inactive";
        loaded.subState = "dead";
        loaded.fragmentPath = unitCase.fragmentPath;
        loaded.sourcePath = "";
        loaded.user = "";
        loaded.unitFileState = unitCase.state;
        loaded.execPath = unitCase.execPath;

        if (!unitCase.execPath.empty())
        {
            loaded.execArgv = {unitCase.execPath};
        }

        const std::vector<UnitFileEntry> files {{unitCase.listedPath, unitCase.state}};

        auto loadedMock = std::make_shared<MockDBusWrapper>();
        SetUpUnitFilesMock(loadedMock, {loaded}, files);
        auto loadedRows = SystemdUnitsProvider(loadedMock, TestSettings({(dir.path() / "etc").string(), (dir.path() / "lib").string()})).collect();

        auto unloadedMock = std::make_shared<MockDBusWrapper>();
        SetUpUnitFilesMock(unloadedMock, {}, files);
        auto unloadedRows = SystemdUnitsProvider(unloadedMock, TestSettings({(dir.path() / "etc").string(), (dir.path() / "lib").string()})).collect();

        ASSERT_EQ(loadedRows.size(), 1u) << unitCase.name;
        ASSERT_EQ(unloadedRows.size(), 1u) << unitCase.name;
        EXPECT_EQ(loadedRows[0]["fragment_path"], unitCase.listedPath) << unitCase.name;

        loadedRows[0].erase("load_state");
        unloadedRows[0].erase("load_state");
        EXPECT_EQ(loadedRows[0], unloadedRows[0]) << unitCase.name;
    }
}

// A service still running after its unit file was removed is loaded, not-found, with an empty
// FragmentPath. It stays in the inventory, read from D-Bus, though no unit file lists it.
TEST(SystemdUnitsProviderTest, RunningUnitWithoutUnitFileIsStillReported)
{
    TempDir dir;
    LoadedUnit loaded {"gone.service"};
    loaded.loadState = "not-found";
    loaded.fragmentPath = "";
    loaded.sourcePath = "";
    loaded.mainPid = "4242";
    loaded.execPath = "/usr/bin/gone";
    loaded.execArgv = {"/usr/bin/gone", "--run"};

    auto mock = std::make_shared<MockDBusWrapper>();
    SetUpUnitFilesMock(mock, {loaded}, {});
    const auto rows = SystemdUnitsProvider(mock, TestSettings({dir.path().string()})).collect();

    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0]["id"], "gone");
    EXPECT_EQ(rows[0]["load_state"], "not-found");
    EXPECT_EQ(rows[0]["active_state"], "active");
    EXPECT_EQ(rows[0]["fragment_path"], "");
    EXPECT_EQ(rows[0]["main_pid"], 4242);
    EXPECT_EQ(rows[0]["exec_path"], "/usr/bin/gone");
}

TEST(SystemdUnitsProviderTest, ParseExecStartStripsPrefixes)
{
    const std::vector<std::tuple<std::string, std::string, std::vector<std::string>>> cases
    {
        {"-/usr/bin/a x", "/usr/bin/a", {"/usr/bin/a", "x"}},
        {"@/usr/bin/a argv0 x", "/usr/bin/a", {"argv0", "x"}},
        {"+@-/usr/bin/a argv0", "/usr/bin/a", {"argv0"}},
        {"!!/usr/bin/a", "/usr/bin/a", {"/usr/bin/a"}},
        {":/usr/bin/a $HOME ${PATH}", "/usr/bin/a", {"/usr/bin/a", "$HOME", "${PATH}"}},
        {"|/usr/bin/a", "/usr/bin/a", {"/usr/bin/a"}}
    };

    for (const auto& [value, expectedPath, expectedArgv] : cases)
    {
        std::string path;
        std::vector<std::string> argv;
        ASSERT_TRUE(SystemdUnitsProvider::parseExecStart(value, path, argv)) << value;
        EXPECT_EQ(path, expectedPath) << value;
        EXPECT_EQ(argv, expectedArgv) << value;
    }
}

TEST(SystemdUnitsProviderTest, ParseExecStartFollowsTheRulesOfTheRunningSystemd)
{
    std::string path;
    std::vector<std::string> argv;

    // Before systemd 258 "|" is not a prefix, and "|/usr/bin/a" is not a valid program.
    ExecStartRules noShell;
    noShell.shellPrefix = false;
    EXPECT_FALSE(SystemdUnitsProvider::parseExecStart("|/usr/bin/a", path, argv, {}, noShell));

    // Before 247 a program name is resolved, argv[0] included unless "@" sets it.
    std::vector<std::string> looked;
    ExecStartRules resolving;
    resolving.resolveName = [&looked](std::string & name)
    {
        looked.push_back(name);

        if (name != "sleep")
        {
            return false;
        }

        name = "/usr/bin/sleep";
        return true;
    };

    ASSERT_TRUE(SystemdUnitsProvider::parseExecStart("sleep infinity", path, argv, {}, resolving));
    EXPECT_EQ(path, "/usr/bin/sleep");
    EXPECT_EQ(argv, (std::vector<std::string> {"/usr/bin/sleep", "infinity"}));

    ASSERT_TRUE(SystemdUnitsProvider::parseExecStart("@sleep nap infinity", path, argv, {}, resolving));
    EXPECT_EQ(path, "/usr/bin/sleep");
    EXPECT_EQ(argv, (std::vector<std::string> {"nap", "infinity"}));

    EXPECT_FALSE(SystemdUnitsProvider::parseExecStart("missing x", path, argv, {}, resolving));

    // An absolute path is not looked up.
    ASSERT_TRUE(SystemdUnitsProvider::parseExecStart("/bin/true", path, argv, {}, resolving));
    EXPECT_EQ(looked, (std::vector<std::string> {"sleep", "sleep", "missing"}));
}

TEST(SystemdUnitsProviderTest, ParseExecStartUnquotesAndUnescapes)
{
    std::string path;
    std::vector<std::string> argv;

    ASSERT_TRUE(SystemdUnitsProvider::parseExecStart(R"(/bin/sh -c "echo 'a b'; exit 0")", path, argv));
    EXPECT_EQ(path, "/bin/sh");
    EXPECT_EQ(argv, (std::vector<std::string> {"/bin/sh", "-c", "echo 'a b'; exit 0"}));

    argv.clear();
    ASSERT_TRUE(SystemdUnitsProvider::parseExecStart(R"("/opt/my app/run" --opt="a b" 'c d' a\sb \x41 \101 \u00e9 "")",
                                                     path, argv));
    EXPECT_EQ(path, "/opt/my app/run");
    EXPECT_EQ(argv, (std::vector<std::string> {"/opt/my app/run", "--opt=a b", "c d", "a b", "A", "A", "\xc3\xa9", ""}));
}

TEST(SystemdUnitsProviderTest, ParseExecStartKeepsTheFirstCommand)
{
    const std::vector<std::tuple<std::string, std::string, std::vector<std::string>>> cases
    {
        {"/usr/bin/a 1 ; /usr/bin/b 2", "/usr/bin/a", {"/usr/bin/a", "1"}},
        {"/usr/bin/a 1 ;", "/usr/bin/a", {"/usr/bin/a", "1"}},
        // A ";" before the first command separates nothing.
        {"; ; /usr/bin/a", "/usr/bin/a", {"/usr/bin/a"}},
        // Only an unquoted, unescaped ";" on its own separates commands.
        {R"(/usr/bin/a \; ";" x;y ;z)", "/usr/bin/a", {"/usr/bin/a", ";", ";", "x;y", ";z"}},
        // Repeated slashes and "." are removed from the path, not from argv[0].
        {"//usr//bin/./a x", "/usr/bin/a", {"//usr//bin/./a", "x"}},
        // A file name alone is kept as written.
        {"sleep infinity", "sleep", {"sleep", "infinity"}}
    };

    for (const auto& [value, expectedPath, expectedArgv] : cases)
    {
        std::string path;
        std::vector<std::string> argv;
        ASSERT_TRUE(SystemdUnitsProvider::parseExecStart(value, path, argv)) << value;
        EXPECT_EQ(path, expectedPath) << value;
        EXPECT_EQ(argv, expectedArgv) << value;
    }
}

TEST(SystemdUnitsProviderTest, ParseExecStartRejectsWhatSystemdRejects)
{
    for (const std::string value :
            {
                "", "   ", ";", "-", "@", "-@", "@/usr/bin/a", R"(/usr/bin/a "unterminated)", R"(/usr/bin/a 'x)",
                R"(/usr/bin/a "x\)",
                // A prefix repeated, or "+" after "!", is left in a path that is then not absolute.
                "--/usr/bin/a", "!+/usr/bin/a", "bin/a", "/usr/bin/"
            })
    {
        std::string path {"unchanged"};
        std::vector<std::string> argv {"unchanged"};
        EXPECT_FALSE(SystemdUnitsProvider::parseExecStart(value, path, argv)) << value;
        EXPECT_EQ(path, "unchanged") << value;
        EXPECT_EQ(argv, std::vector<std::string> {"unchanged"}) << value;
    }
}

TEST(SystemdUnitsProviderTest, ParseExecStartKeepsUnknownEscapesAsWritten)
{
    const std::vector<std::pair<std::string, std::string>> cases
    {
        {R"(/usr/bin/a \q)", R"(\q)"},
        {R"(/usr/bin/a \x00)", R"(\x00)"},
        {R"(/usr/bin/a \x4)", R"(\x4)"},
        {R"(/usr/bin/a \000)", R"(\000)"},
        {R"(/usr/bin/a \u0000)", R"(\u0000)"},
        {R"(/usr/bin/a \ud800)", R"(\ud800)"},
        {R"(/usr/bin/a \)", R"(\)"},
        {R"(/usr/bin/a "grep -E '\d+\.\t'")", "grep -E '\\d+\\.\t'"},
        {R"(/usr/bin/a x\;y)", R"(x\;y)"},
    };

    for (const auto& [value, expected] : cases)
    {
        std::string path;
        std::vector<std::string> argv;
        ASSERT_TRUE(SystemdUnitsProvider::parseExecStart(value, path, argv)) << value;
        EXPECT_EQ(path, "/usr/bin/a") << value;
        EXPECT_EQ(argv, (std::vector<std::string> {"/usr/bin/a", expected})) << value;
    }
}

TEST(SystemdUnitsProviderTest, ParseExecStartExpandsEachWordAfterUnquoting)
{
    const std::function<bool(std::string&)> expand = [](std::string & value)
    {
        if (value.find("%z") != std::string::npos)
        {
            return false;
        }

        for (auto pos = value.find("%i"); pos != std::string::npos; pos = value.find("%i"))
        {
            value.replace(pos, 2, "a b");
        }

        return true;
    };

    std::string path;
    std::vector<std::string> argv;

    // An expanded value is not split again.
    ASSERT_TRUE(SystemdUnitsProvider::parseExecStart(R"(-/usr/lib/%i/run "--name=%i" %i)", path, argv, expand));
    EXPECT_EQ(path, "/usr/lib/a b/run");
    EXPECT_EQ(argv, (std::vector<std::string> {"/usr/lib/a b/run", "--name=a b", "a b"}));

    EXPECT_FALSE(SystemdUnitsProvider::parseExecStart("/usr/bin/a %z", path, argv, expand));
    EXPECT_FALSE(SystemdUnitsProvider::parseExecStart("/usr/%z/a", path, argv, expand));
}

TEST(SystemdUnitsProviderTest, ParseUnitFileKeepsTheFirstExecStartUntilReset)
{
    const auto parse = [](const std::string & content, UnitFileValues values = {})
    {
        std::istringstream input {content};
        return SystemdUnitsProvider::parseUnitFile(input, std::move(values));
    };

    auto values = parse("[Service]\nExecStart=/usr/bin/a 1\nExecStart=/usr/bin/b 2\n");
    EXPECT_EQ(values.execPath, "/usr/bin/a");
    EXPECT_EQ(values.execArgv, (std::vector<std::string> {"/usr/bin/a", "1"}));

    // A drop-in adds commands after the fragment's, unless it resets them first.
    values = parse("[Service]\nExecStart=/usr/bin/c\n", values);
    EXPECT_EQ(values.execPath, "/usr/bin/a");
    values = parse("[Service]\nExecStart=\nExecStart=/usr/bin/c 3\n", values);
    EXPECT_EQ(values.execPath, "/usr/bin/c");
    EXPECT_EQ(values.execArgv, (std::vector<std::string> {"/usr/bin/c", "3"}));

    // A reset with nothing after it leaves no command.
    values = parse("[Service]\nExecStart=\n", values);
    EXPECT_TRUE(values.execPath.empty());
    EXPECT_TRUE(values.execArgv.empty());

    // An assignment systemd rejects is ignored, and continued lines are joined.
    values = parse("[Service]\nExecStart=/usr/bin/d \"bad\nExecStart=/usr/bin/e \\\n  --flag\n");
    EXPECT_EQ(values.execPath, "/usr/bin/e");
    EXPECT_EQ(values.execArgv, (std::vector<std::string> {"/usr/bin/e", "--flag"}));
}
