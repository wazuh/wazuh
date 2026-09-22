/*
 * Wazuh shared modules utils
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#ifndef _JSONIO_HPP
#define _JSONIO_HPP

#include <filesystem>
#include <fstream>

/**
 * Class to read json files
 */
template<typename T>
class JsonIO
{
public:
    /**
     * Read a json file
     * @param filePath Path to the json file
     * @return Json object
     */
    static T readJson(const std::filesystem::path& filePath)
    {
        std::ifstream file(filePath);

        if (!file.is_open())
        {
            throw std::runtime_error("Could not open file");
        }

        T json;
        file >> json;
        return json;
    }
};

#endif
