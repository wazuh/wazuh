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

#ifndef _PRINTABLE_FOR_LOG_HPP
#define _PRINTABLE_FOR_LOG_HPP

/**
 * @file printableForLog.hpp
 * @brief Text that did not come from this process, made safe to quote in one log line.
 */

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>

/// Longest part of a peer-supplied text (an event, an indexer error, an agent string) quoted in one
/// log line.
constexpr std::size_t LOGGED_TEXT_MAX {512};

/**
 * @brief Render peer-supplied text safe to quote in a single log line.
 *
 * Trailing newlines (the NDJSON entry terminator) are dropped, every other control byte is escaped
 * (`\n`, `\r`, `\t`, else `\xNN`) so the text cannot break the line or start a forged one, and only
 * the first @p maxBytes bytes are kept (cut on a UTF-8 boundary), followed by the original size.
 */
inline std::string printableForLog(std::string_view text, std::size_t maxBytes = LOGGED_TEXT_MAX)
{
    static constexpr char HEX[] = "0123456789abcdef";

    while (!text.empty() && (text.back() == '\n' || text.back() == '\r'))
    {
        text.remove_suffix(1);
    }

    auto kept = std::min(text.size(), maxBytes);
    while (kept > 0 && kept < text.size() && (static_cast<unsigned char>(text[kept]) & 0xC0) == 0x80)
    {
        --kept;
    }

    std::string out;
    out.reserve(kept + 32);
    for (std::size_t i = 0; i < kept; ++i)
    {
        const auto byte = static_cast<unsigned char>(text[i]);
        switch (byte)
        {
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (byte < 0x20 || byte == 0x7f)
                {
                    out += "\\x";
                    out += HEX[byte >> 4];
                    out += HEX[byte & 0x0f];
                }
                else
                {
                    out += static_cast<char>(byte);
                }
        }
    }
    if (kept < text.size())
    {
        out += "... (" + std::to_string(text.size()) + " bytes)";
    }
    return out;
}

#endif // _PRINTABLE_FOR_LOG_HPP
