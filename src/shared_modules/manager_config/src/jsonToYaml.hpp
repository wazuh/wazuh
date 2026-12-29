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

#include <rapidjson/document.h>

#include <optional>
#include <string>
#include <string_view>
#include <variant>

#include "manager_config/manager_config.hpp"

namespace manager_config::detail
{

    /**
     * Write a raw configuration document as YAML text that yamlToJson() reads back to the same document.
     *
     * The text starts with two comment lines naming `source` (any character that would end a comment line is
     * written as '?'), then the members in document order, in block style with two-space indentation: keys plain
     * when they cannot be read as anything but a string, quoted otherwise; strings always double-quoted, with an
     * escape for every character YAML would not keep as written; booleans `true`/`false`; integers plain; `""`,
     * `{}` and `[]` for the empty forms; sequence items `- <scalar>`.
     *
     * The configuration has nothing else, so a floating-point number, a null, a collection inside a sequence or a
     * root that is not an object is an error on the pointer of that value; the error never carries the value.
     */
    std::variant<std::string, Error> jsonToYaml(const rapidjson::Value& root, std::string_view source);

    /// The JSON pointer of the first place where `a` and `b` differ: member names or their order, the JSON type,
    /// a value, or the length of an object or array. `std::nullopt` when they are identical.
    std::optional<std::string> firstDifference(const rapidjson::Value& a, const rapidjson::Value& b);

} // namespace manager_config::detail
