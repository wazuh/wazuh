/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include "json.hpp"
#include <utility>

namespace browser_extensions
{
    // A malformed record must not abort mapping of the remaining extensions.
    // Strict serialization validates UTF-8 without changing any field value.
    template<typename Build>
    bool appendValidInventoryRecord(nlohmann::json& result, Build&& build)
    {
        try
        {
            auto record = std::forward<Build>(build)();
            (void)record.dump();
            result.push_back(std::move(record));
            return true;
        }
        catch (const nlohmann::json::exception&)
        {
            return false;
        }
    }
}
