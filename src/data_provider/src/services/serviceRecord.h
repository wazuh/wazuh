/*
 * Wazuh SYSINFO
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _SERVICE_RECORD_H
#define _SERVICE_RECORD_H

#include <optional>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>
#include "json.hpp"
#include "sharedDefs.h"

// Builds the services inventory row of each platform from what its provider collected.
namespace ServiceRecord
{
    // Integer value of a field the platform does not have. The table cannot hold NULL without
    // reporting false changes, so the document turns it into null.
    constexpr int NOT_APPLICABLE {-1};

    // Exit codes are Windows DWORDs kept as the 32-bit signed integers the index stores, so every
    // 32-bit value is a real code and the marker of a platform without them is outside that range.
    constexpr int64_t NOT_APPLICABLE_EXIT_CODE {static_cast<int64_t>(std::numeric_limits<int32_t>::min()) - 1};

    inline int32_t toExitCode(const nlohmann::json& item, const std::string& key)
    {
        return static_cast<int32_t>(item.value(key, static_cast<uint32_t>(0)));
    }

    inline nlohmann::json firstNonEmpty(const nlohmann::json& item, const std::vector<std::string>& keys)
    {
        for (const auto& key : keys)
        {
            const auto it {item.find(key)};

            if (it != item.end() && it->is_string() && !it->get<std::string>().empty())
            {
                return *it;
            }
        }

        return UNKNOWN_VALUE;
    }

    inline std::string encodeArgs(const nlohmann::json& item, const std::string& key)
    {
        std::vector<std::string> args;
        const auto it {item.find(key)};

        if (it != item.end() && it->is_array())
        {
            for (const auto& arg : *it)
            {
                if (arg.is_string())
                {
                    args.push_back(arg.get<std::string>());
                }
            }
        }

        // No arguments is an unknown value, like the row's other strings; ProcessArgs::encode() gives "".
        if (args.empty())
        {
            return UNKNOWN_VALUE;
        }

        // A list is encoded as ProcessArgs::encode() does; its header clashes with the macOS ProcessArgs struct.
        return nlohmann::json(args).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    }

    // A systemd unit, from SystemdUnitsProvider.
    inline nlohmann::json fromSystemdUnit(const nlohmann::json& svc)
    {
        nlohmann::json item;

        item["service_id"]                            = firstNonEmpty(svc, {"id"});
        item["service_name"]                          = item["service_id"];
        item["service_description"]                   = svc.value("description",     UNKNOWN_VALUE);
        item["service_type"]                          = UNKNOWN_VALUE;
        item["service_state"]                         = svc.value("active_state",    UNKNOWN_VALUE);
        item["service_sub_state"]                     = svc.value("sub_state",       UNKNOWN_VALUE);
        item["service_enabled"]                       = svc.value("unit_file_state", UNKNOWN_VALUE);
        item["service_start_type"]                    = UNKNOWN_VALUE;
        item["service_restart"]                       = UNKNOWN_VALUE;
        item["service_frequency"]                     = 0;
        item["service_starts_on_mount"]               = NOT_APPLICABLE;
        item["service_starts_on_path_modified"]       = UNKNOWN_VALUE;
        item["service_starts_on_not_empty_directory"] = UNKNOWN_VALUE;
        item["service_inetd_compatibility"]           = NOT_APPLICABLE;
        item["process_pid"]                           = svc.value("main_pid", 0);
        item["process_executable"]                    = firstNonEmpty(svc, {"exec_path"});
        item["process_args"]                          = encodeArgs(svc, "exec_args");
        item["process_user_name"]                     = svc.value("user",            UNKNOWN_VALUE);
        item["process_group_name"]                    = UNKNOWN_VALUE;
        item["process_working_dir"]                   = UNKNOWN_VALUE;
        item["process_root_dir"]                      = UNKNOWN_VALUE;
        // The file the unit comes from: the one it was generated from, else the unit file.
        item["file_path"]                             = firstNonEmpty(svc, {"source_path", "fragment_path"});
        item["service_address"]                       = UNKNOWN_VALUE;
        item["log_file_path"]                         = UNKNOWN_VALUE;
        item["error_log_file_path"]                   = UNKNOWN_VALUE;
        item["service_exit_code"]                     = NOT_APPLICABLE_EXIT_CODE;
        item["service_win32_exit_code"]               = NOT_APPLICABLE_EXIT_CODE;
        item["service_following"]                     = svc.value("following",       UNKNOWN_VALUE);
        item["service_object_path"]                   = svc.value("object_path",     UNKNOWN_VALUE);
        // The job systemd is running on the unit changes with every job; it is not inventory.
        item["service_target_ephemeral_id"]           = 0;
        item["service_target_type"]                   = UNKNOWN_VALUE;
        item["service_target_address"]                = UNKNOWN_VALUE;

        return item;
    }

    // A Windows service, from ServicesProvider.
    inline nlohmann::json fromWindowsService(const nlohmann::json& svc)
    {
        nlohmann::json item;

        item["service_id"]                            = firstNonEmpty(svc, {"name"});
        item["service_name"]                          = svc.value("display_name",      UNKNOWN_VALUE);
        item["service_description"]                   = svc.value("description",       UNKNOWN_VALUE);
        item["service_type"]                          = svc.value("service_type",      UNKNOWN_VALUE);
        item["service_state"]                         = svc.value("status",            UNKNOWN_VALUE);
        item["service_sub_state"]                     = UNKNOWN_VALUE;
        item["service_enabled"]                       = UNKNOWN_VALUE;
        item["service_start_type"]                    = svc.value("start_type",        UNKNOWN_VALUE);
        item["service_restart"]                       = UNKNOWN_VALUE;
        item["service_frequency"]                     = 0;
        item["service_starts_on_mount"]               = NOT_APPLICABLE;
        item["service_starts_on_path_modified"]       = UNKNOWN_VALUE;
        item["service_starts_on_not_empty_directory"] = UNKNOWN_VALUE;
        item["service_inetd_compatibility"]           = NOT_APPLICABLE;
        item["process_pid"]                           = svc.value("pid", 0);
        item["process_executable"]                    = firstNonEmpty(svc, {"executable"});
        item["process_args"]                          = encodeArgs(svc, "args");
        item["process_user_name"]                     = svc.value("user_account",      UNKNOWN_VALUE);
        item["process_group_name"]                    = UNKNOWN_VALUE;
        item["process_working_dir"]                   = UNKNOWN_VALUE;
        item["process_root_dir"]                      = UNKNOWN_VALUE;
        // The ServiceDll a shared service process (svchost) loads.
        item["file_path"]                             = firstNonEmpty(svc, {"module_path"});
        item["service_address"]                       = UNKNOWN_VALUE;
        item["log_file_path"]                         = UNKNOWN_VALUE;
        item["error_log_file_path"]                   = UNKNOWN_VALUE;
        item["service_exit_code"]                     = toExitCode(svc, "service_exit_code");
        item["service_win32_exit_code"]               = toExitCode(svc, "win32_exit_code");
        item["service_following"]                     = UNKNOWN_VALUE;
        item["service_object_path"]                   = UNKNOWN_VALUE;
        item["service_target_ephemeral_id"]           = 0;
        item["service_target_type"]                   = UNKNOWN_VALUE;
        item["service_target_address"]                = UNKNOWN_VALUE;

        return item;
    }

    // The provider renders plist booleans as the words "true"/"false", and as "0"/"1" when the
    // plist spells them as numbers. An unrecognised spelling has no boolean meaning, which
    // includes LAUNCHD_UNEVALUATED_VALUE.
    inline std::optional<bool> launchdBool(const std::string& value)
    {
        if (value == "true" || value == "1")
        {
            return true;
        }

        if (value == "false" || value == "0")
        {
            return false;
        }

        return std::nullopt;
    }

    // A launchd job, from LaunchdProvider.
    inline nlohmann::json fromLaunchdJob(const nlohmann::json& svc)
    {
        const auto field = [&svc](const std::string & fieldName)
        {
            return svc.value(fieldName, std::string {});
        };

        const auto toInt = [&field](const std::string & fieldName)
        {
            try
            {
                const auto value {field(fieldName)};
                return value.empty() ? 0 : std::stoi(value);
            }
            catch (const std::exception&)
            {
                return 0;
            }
        };

        nlohmann::json item;

        item["service_id"]           = firstNonEmpty(svc, {"label"});
        item["service_name"]         = svc.value("name",         UNKNOWN_VALUE);
        item["service_description"]  = UNKNOWN_VALUE;
        item["service_type"]         = svc.value("process_type", UNKNOWN_VALUE);
        item["service_state"]        = UNKNOWN_VALUE;
        item["service_sub_state"]    = UNKNOWN_VALUE;

        // An unset Disabled key means enabled, which is the launchd default. Anything that is not
        // a boolean, such as a feature flag conditional, cannot be evaluated and is not reported.
        const auto disabledValue {field("disabled")};
        const auto disabled {launchdBool(disabledValue)};

        if (disabled.has_value())
        {
            item["service_enabled"] = disabled.value() ? "0" : "1";
        }
        else if (disabledValue.empty())
        {
            item["service_enabled"] = "1";
        }
        else
        {
            item["service_enabled"] = UNKNOWN_VALUE;
        }

        item["service_start_type"]                    = svc.value("run_at_load",       UNKNOWN_VALUE);
        item["service_restart"]                       = svc.value("keep_alive",        UNKNOWN_VALUE);
        item["service_frequency"]                     = toInt("start_interval");
        item["service_starts_on_mount"]               = launchdBool(field("start_on_mount")).value_or(false) ? 1 : 0;
        item["service_starts_on_path_modified"]       = svc.value("watch_paths",       UNKNOWN_VALUE);
        item["service_starts_on_not_empty_directory"] = svc.value("queue_directories", UNKNOWN_VALUE);
        item["service_inetd_compatibility"]           = launchdBool(field("inetd_compatibility")).value_or(false) ? 1 : 0;
        item["process_pid"]                           = 0;
        item["process_executable"]                    = svc.value("program",           UNKNOWN_VALUE);
        item["process_args"]                          = svc.value("program_arguments", UNKNOWN_VALUE);
        item["process_user_name"]                     = svc.value("username",          UNKNOWN_VALUE);
        item["process_group_name"]                    = svc.value("groupname",         UNKNOWN_VALUE);
        item["process_working_dir"]                   = svc.value("working_directory", UNKNOWN_VALUE);
        item["process_root_dir"]                      = svc.value("root_directory",    UNKNOWN_VALUE);
        item["file_path"]                             = firstNonEmpty(svc, {"path"});
        item["service_address"]                       = UNKNOWN_VALUE;
        item["log_file_path"]                         = svc.value("stdout_path",       UNKNOWN_VALUE);
        item["error_log_file_path"]                   = svc.value("stderr_path",       UNKNOWN_VALUE);
        item["service_exit_code"]                     = NOT_APPLICABLE_EXIT_CODE;
        item["service_win32_exit_code"]               = NOT_APPLICABLE_EXIT_CODE;
        item["service_following"]                     = UNKNOWN_VALUE;
        item["service_object_path"]                   = UNKNOWN_VALUE;
        item["service_target_ephemeral_id"]           = 0;
        item["service_target_type"]                   = UNKNOWN_VALUE;
        item["service_target_address"]                = UNKNOWN_VALUE;

        return item;
    }
}

#endif // _SERVICE_RECORD_H
