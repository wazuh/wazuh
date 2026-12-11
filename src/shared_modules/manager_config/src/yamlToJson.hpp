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
#include <string_view>
#include <vector>

#include "manager_config/manager_config.hpp"

namespace manager_config::detail
{

    /// Limits applied before or while parsing, the same as the XML step's: the text size, and the number of
    /// collections open at once, the root mapping included (the XML step counts the root's children as 1).
    constexpr std::size_t MAX_YAML_BYTES = 1024 * 1024;
    constexpr int MAX_YAML_DEPTH = 16;
    /// Every value carries the JSON pointer of its keys, and every element-level problem a copy of it, so the key
    /// length and the number of problems kept are bounded too: the schema's names are far shorter than this, and a
    /// file with more problems than this is reported by its first ones and a count of the rest.
    constexpr std::size_t MAX_YAML_KEY_BYTES = 256;
    constexpr std::size_t MAX_YAML_PROBLEMS = 100;

    /**
     * Parse a YAML text into the canonical rapidjson document the schema validates. The step does not read the
     * schema: plain scalars are typed by the YAML 1.2 core schema alone (null, true/false, decimal, 0o octal and
     * 0x hexadecimal integers, floats; anything else is a string) and quoted or block scalars are always strings,
     * so `yes` is a string and `123` an integer wherever they are written. An empty or comment-only text is an
     * empty mapping; a root that is not a mapping is converted as is, for the schema to reject.
     *
     * Two kinds of failure, as in xmlToJson(): the returned error is document-level (size, malformed or
     * non-UTF-8 text, nesting deeper than MAX_YAML_DEPTH, a key longer than MAX_YAML_KEY_BYTES, a directive other
     * than `%YAML 1.2`, a tag, an anchor, an alias, a merge key, a second document), carries no JSON pointer and
     * starts with "invalid YAML: line L, column C:" (the size error excepted), and `out` must not be used;
     * element-level problems (a duplicate key, a key that is not a string, NUL in a quoted scalar) are appended to
     * `problems` in document order on the JSON pointer of the duplicate or of the mapping, and that key with its
     * value is left out of `out`, so the rest of the document is still converted and can be validated. At most
     * MAX_YAML_PROBLEMS are appended; past them one more entry, with no pointer, counts the problems left out.
     */
    std::optional<Error> yamlToJson(std::string_view text, rapidjson::Document& out, std::vector<Error>& problems);

} // namespace manager_config::detail
