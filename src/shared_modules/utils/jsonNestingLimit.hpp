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

#ifndef _JSON_NESTING_LIMIT_HPP
#define _JSON_NESTING_LIMIT_HPP

/**
 * @file jsonNestingLimit.hpp
 * @brief The nesting cap on JSON text received from outside the process, checked on the raw bytes.
 *
 * nlohmann's parser is iterative, but `dump()`, the copy constructor and `operator==` recurse once per
 * level. A few tens of thousands of nested `[` overflow an 8 MiB stack and take the whole process down,
 * and such a text is far below any byte cap (about 100 KB; a few dozen bytes once compressed). The
 * check therefore runs on the bytes, before a DOM exists: whatever nlohmann does later only ever sees a
 * shallow tree, independently of its version.
 */

#include <cstddef>
#include <string_view>

namespace Utils
{
    /**
     * @brief Deepest container nesting a JSON text may carry.
     *
     * Depth 1 is the root container: a text with MAX_JSON_NESTING_DEPTH nested containers is accepted,
     * one with MAX_JSON_NESTING_DEPTH + 1 is not. Same value and convention as the engine's
     * `Json::MAX_DEPTH`.
     */
    constexpr std::size_t MAX_JSON_NESTING_DEPTH {256};

    /**
     * @brief Whether @p text opens more than @p maxDepth nested objects/arrays at any point.
     *
     * A linear scan that tracks string state (quotes and backslash escapes) so brackets inside strings
     * are not counted, and stops at the first level over the cap. It does not validate: malformed text
     * that stays under the cap is left for the parser to reject, and stray closers never drive the
     * count below zero.
     *
     * @param text The raw JSON text.
     * @param maxDepth Deepest nesting allowed.
     * @return true when the text must be rejected without parsing it.
     */
    inline bool exceedsJsonNestingDepth(std::string_view text, std::size_t maxDepth = MAX_JSON_NESTING_DEPTH) noexcept
    {
        std::size_t depth {0};
        bool inString {false};
        bool escaped {false};

        for (const char c : text)
        {
            if (inString)
            {
                if (escaped)
                {
                    escaped = false;
                }
                else if (c == '\\')
                {
                    escaped = true;
                }
                else if (c == '"')
                {
                    inString = false;
                }
                continue;
            }

            switch (c)
            {
                case '"': inString = true; break;
                case '[':
                case '{':
                    if (++depth > maxDepth)
                    {
                        return true;
                    }
                    break;
                case ']':
                case '}':
                    if (depth > 0)
                    {
                        --depth;
                    }
                    break;
                default: break;
            }
        }

        return false;
    }
} // namespace Utils

#endif // _JSON_NESTING_LIMIT_HPP
