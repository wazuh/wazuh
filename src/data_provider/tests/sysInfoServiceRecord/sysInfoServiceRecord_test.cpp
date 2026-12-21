/*
 * Wazuh SYSINFO
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <set>
#include <string>
#include "gtest/gtest.h"
#include "services/serviceRecord.h"

namespace
{
    // The columns of dbsync_services, without the ones syscollector adds.
    const std::set<std::string> SERVICE_COLUMNS
    {
        "service_id", "service_name", "service_description", "service_type", "service_state", "service_sub_state",
        "service_enabled", "service_start_type", "service_restart", "service_frequency", "service_starts_on_mount",
        "service_starts_on_path_modified", "service_starts_on_not_empty_directory", "service_inetd_compatibility",
        "process_pid", "process_executable", "process_args", "process_user_name", "process_group_name",
        "process_working_dir", "process_root_dir", "file_path", "service_address", "log_file_path",
        "error_log_file_path", "service_exit_code", "service_win32_exit_code", "service_following",
        "service_object_path", "service_target_ephemeral_id", "service_target_type", "service_target_address"
    };

    std::set<std::string> keys(const nlohmann::json& item)
    {
        std::set<std::string> result;

        for (const auto& [key, value] : item.items())
        {
            result.insert(key);
        }

        return result;
    }

    nlohmann::json systemdUnit()
    {
        return
        {
            {"id", "cron"}, {"description", "Regular background program processing daemon"},
            {"load_state", "loaded"}, {"active_state", "active"}, {"sub_state", "running"}, {"following", ""},
            {"object_path", "/org/freedesktop/systemd1/unit/cron_2eservice"}, {"job_id", 229564},
            {"job_type", "start"}, {"job_path", "/org/freedesktop/systemd1/job/229564"},
            {"fragment_path", "/usr/lib/systemd/system/cron.service"}, {"source_path", ""}, {"user", ""},
            {"unit_file_state", "enabled"}, {"main_pid", 241545}, {"exec_path", "/usr/sbin/cron"},
            {"exec_args", {"/usr/sbin/cron", "-f", "-P"}}
        };
    }

    nlohmann::json windowsService()
    {
        return
        {
            {"name", "icssvc"}, {"display_name", "Windows Mobile Hotspot Service"}, {"status", "STOPPED"},
            {"pid", 0}, {"win32_exit_code", 1077}, {"service_exit_code", 0}, {"start_type", "DEMAND_START"},
            {"executable", "C:\\Windows\\system32\\svchost.exe"},
            {"args", {"C:\\Windows\\system32\\svchost.exe", "-k", "LocalSystemNetworkRestricted", "-p"}},
            {"user_account", "LocalSystem"}, {"service_type", "SHARE_PROCESS"}, {"description", "Shares a connection"},
            {"module_path", "C:\\Windows\\System32\\tetheringservice.dll"}
        };
    }
}

TEST(ServiceRecordTest, SystemdUnitFillsEveryColumn)
{
    const auto item = ServiceRecord::fromSystemdUnit(systemdUnit());

    EXPECT_EQ(keys(item), SERVICE_COLUMNS);
    EXPECT_EQ(item["service_id"], "cron");
    EXPECT_EQ(item["service_name"], "cron");
    EXPECT_EQ(item["service_state"], "active");
    EXPECT_EQ(item["service_enabled"], "enabled");
    EXPECT_EQ(item["process_pid"], 241545);
    EXPECT_EQ(item["process_executable"], "/usr/sbin/cron");
    EXPECT_EQ(item["process_args"], R"(["/usr/sbin/cron","-f","-P"])");
    // Without SourcePath, the unit file.
    EXPECT_EQ(item["file_path"], "/usr/lib/systemd/system/cron.service");
    EXPECT_EQ(item["service_address"], UNKNOWN_VALUE);
}

TEST(ServiceRecordTest, SystemdUnitLeavesOutJobAndOtherPlatformsFields)
{
    const auto item = ServiceRecord::fromSystemdUnit(systemdUnit());

    EXPECT_EQ(item["service_target_ephemeral_id"], 0);
    EXPECT_EQ(item["service_target_type"], UNKNOWN_VALUE);
    EXPECT_EQ(item["service_target_address"], UNKNOWN_VALUE);
    EXPECT_EQ(item["service_frequency"], 0);
    EXPECT_EQ(item["service_starts_on_mount"], ServiceRecord::NOT_APPLICABLE);
    EXPECT_EQ(item["service_inetd_compatibility"], ServiceRecord::NOT_APPLICABLE);
    EXPECT_EQ(item["service_exit_code"], ServiceRecord::NOT_APPLICABLE_EXIT_CODE);
    EXPECT_EQ(item["service_win32_exit_code"], ServiceRecord::NOT_APPLICABLE_EXIT_CODE);
}

TEST(ServiceRecordTest, SystemdUnitPrefersTheFileItWasGeneratedFrom)
{
    auto unit = systemdUnit();
    unit["source_path"] = "/etc/init.d/cron";

    EXPECT_EQ(ServiceRecord::fromSystemdUnit(unit)["file_path"], "/etc/init.d/cron");

    unit["source_path"] = "";
    unit["fragment_path"] = "";
    EXPECT_EQ(ServiceRecord::fromSystemdUnit(unit)["file_path"], UNKNOWN_VALUE);
}

TEST(ServiceRecordTest, SystemdUnitWithoutExecStartOrProcess)
{
    auto unit = systemdUnit();
    unit["main_pid"] = 0;
    unit["exec_path"] = "";
    unit["exec_args"] = nlohmann::json::array();

    const auto item = ServiceRecord::fromSystemdUnit(unit);

    EXPECT_EQ(item["process_pid"], 0);
    EXPECT_EQ(item["process_executable"], UNKNOWN_VALUE);
    EXPECT_EQ(item["process_args"], UNKNOWN_VALUE);

    unit.erase("main_pid");
    unit.erase("exec_path");
    unit.erase("exec_args");
    EXPECT_EQ(ServiceRecord::fromSystemdUnit(unit)["process_args"], UNKNOWN_VALUE);
}

TEST(ServiceRecordTest, WindowsServiceFillsEveryColumn)
{
    const auto item = ServiceRecord::fromWindowsService(windowsService());

    EXPECT_EQ(keys(item), SERVICE_COLUMNS);
    EXPECT_EQ(item["service_id"], "icssvc");
    EXPECT_EQ(item["service_name"], "Windows Mobile Hotspot Service");
    EXPECT_EQ(item["process_executable"], "C:\\Windows\\system32\\svchost.exe");
    EXPECT_EQ(item["process_args"], R"(["C:\\Windows\\system32\\svchost.exe","-k","LocalSystemNetworkRestricted","-p"])");
    // The ServiceDll is the file of a shared service, not its address.
    EXPECT_EQ(item["file_path"], "C:\\Windows\\System32\\tetheringservice.dll");
    EXPECT_EQ(item["service_address"], UNKNOWN_VALUE);
    EXPECT_EQ(item["service_win32_exit_code"], 1077);
    EXPECT_EQ(item["service_exit_code"], 0);
    EXPECT_EQ(item["service_frequency"], 0);
    EXPECT_EQ(item["service_starts_on_mount"], ServiceRecord::NOT_APPLICABLE);
    EXPECT_EQ(item["service_inetd_compatibility"], ServiceRecord::NOT_APPLICABLE);
}

// A DWORD of 0x80000000 or more is kept as the 32-bit signed integer the index stores, not as a
// value only a 64-bit field could hold, nor as the marker of a platform without exit codes.
TEST(ServiceRecordTest, WindowsExitCodesKeepTheirHighBit)
{
    auto service = windowsService();
    service["service_exit_code"] = 0x80070005u;
    service["win32_exit_code"] = 0xFFFFFFFFu;

    const auto item = ServiceRecord::fromWindowsService(service);

    EXPECT_EQ(item["service_exit_code"], -2147024891);
    EXPECT_EQ(item["service_win32_exit_code"], -1);
    EXPECT_NE(item["service_win32_exit_code"], ServiceRecord::NOT_APPLICABLE_EXIT_CODE);
}

TEST(ServiceRecordTest, WindowsServiceWithoutServiceDllOrArguments)
{
    auto svc = windowsService();
    svc["module_path"] = "";
    svc["args"] = nlohmann::json::array();

    const auto item = ServiceRecord::fromWindowsService(svc);

    EXPECT_EQ(item["file_path"], UNKNOWN_VALUE);
    EXPECT_EQ(item["process_args"], UNKNOWN_VALUE);
}

TEST(ServiceRecordTest, LaunchdJobFillsEveryColumn)
{
    const nlohmann::json job
    {
        {"label", "com.example.agent"}, {"name", "com.example.agent.plist"}, {"path", "/Library/LaunchDaemons/com.example.agent.plist"},
        {"program", "/usr/local/bin/agent"}, {"program_arguments", R"(["/usr/local/bin/agent","--daemon"])"},
        {"working_directory", "/var/lib/agent"}, {"root_directory", "/"}, {"start_interval", "300"},
        {"start_on_mount", "true"}, {"inetd_compatibility", "0"}, {"disabled", ""}, {"username", "root"}
    };

    const auto item = ServiceRecord::fromLaunchdJob(job);

    EXPECT_EQ(keys(item), SERVICE_COLUMNS);
    EXPECT_EQ(item["process_working_dir"], "/var/lib/agent");
    EXPECT_EQ(item["process_root_dir"], "/");
    EXPECT_EQ(item["process_args"], R"(["/usr/local/bin/agent","--daemon"])");
    EXPECT_EQ(item["file_path"], "/Library/LaunchDaemons/com.example.agent.plist");
    EXPECT_EQ(item["service_frequency"], 300);
    EXPECT_EQ(item["service_starts_on_mount"], 1);
    EXPECT_EQ(item["service_inetd_compatibility"], 0);
    EXPECT_EQ(item["service_enabled"], "1");
    EXPECT_EQ(item["service_exit_code"], ServiceRecord::NOT_APPLICABLE_EXIT_CODE);
    EXPECT_EQ(item["service_win32_exit_code"], ServiceRecord::NOT_APPLICABLE_EXIT_CODE);
}

TEST(ServiceRecordTest, LaunchdJobWithUnreadableValues)
{
    const nlohmann::json job
    {
        {"label", "com.example.agent"}, {"start_interval", "not-a-number"}, {"disabled", "<feature flag>"}
    };

    const auto item = ServiceRecord::fromLaunchdJob(job);

    EXPECT_EQ(item["service_frequency"], 0);
    EXPECT_EQ(item["service_enabled"], UNKNOWN_VALUE);
    EXPECT_EQ(item["process_working_dir"], UNKNOWN_VALUE);
    EXPECT_EQ(item["file_path"], UNKNOWN_VALUE);
}
