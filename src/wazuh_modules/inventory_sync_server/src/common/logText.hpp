/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INVSYNC_COMMON_LOG_TEXT_HPP
#define _INVSYNC_COMMON_LOG_TEXT_HPP

#include <cstddef>
#include <string>
#include <string_view>

namespace invsync::common
{

    /// Longest prefix of a session-supplied string a log line carries.
    constexpr std::size_t MAX_LOGGED_NAME_BYTES {64};

    /**
     * @brief A session-supplied string made safe for a log line.
     *
     * The agent controls these strings, so they are never written raw: every byte outside printable
     * ASCII, and the backslash, is written as \xNN (no forged line through a newline, no terminal
     * escape, no invalid UTF-8 in the log), and the text is cut at MAX_LOGGED_NAME_BYTES.
     */
    inline std::string forLog(std::string_view text)
    {
        static constexpr char HEX[] {"0123456789abcdef"};

        std::string out;
        const auto shown = text.substr(0, MAX_LOGGED_NAME_BYTES);
        out.reserve(shown.size() + 3);
        for (const char raw : shown)
        {
            const auto c = static_cast<unsigned char>(raw);
            if (c >= 0x20 && c < 0x7f && c != '\\')
            {
                out.push_back(raw);
            }
            else
            {
                out.append("\\x");
                out.push_back(HEX[c >> 4]);
                out.push_back(HEX[c & 0x0f]);
            }
        }
        if (text.size() > shown.size())
        {
            out.append("...");
        }
        return out;
    }

} // namespace invsync::common

#endif // _INVSYNC_COMMON_LOG_TEXT_HPP
