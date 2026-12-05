/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INVSYNC_COMMON_UTF8_HPP
#define _INVSYNC_COMMON_UTF8_HPP

#include <cstddef>
#include <string_view>

namespace invsync::common
{

    /**
     * @brief Whether @p text is well-formed UTF-8 as RFC 3629 defines it.
     *
     * Strict on purpose, because the judge that matters is the indexer's JSON parser: overlong
     * encodings, the UTF-16 surrogates (U+D800..U+DFFF), code points above U+10FFFF and truncated
     * sequences are all refused. Works on a length, not a terminator, so a NUL inside the text is one
     * more code point and never an early end. Allocates nothing.
     */
    inline bool isValidUtf8(const std::string_view text) noexcept
    {
        const auto continuation = [&text](const std::size_t at, const unsigned char low, const unsigned char high)
        {
            if (at >= text.size())
            {
                return false;
            }
            const auto byte = static_cast<unsigned char>(text[at]);
            return byte >= low && byte <= high;
        };

        std::size_t i {0};
        while (i < text.size())
        {
            const auto lead = static_cast<unsigned char>(text[i]);
            if (lead < 0x80)
            {
                i += 1;
            }
            else if (lead >= 0xC2 && lead <= 0xDF)
            {
                if (!continuation(i + 1, 0x80, 0xBF))
                {
                    return false;
                }
                i += 2;
            }
            else if (lead >= 0xE0 && lead <= 0xEF)
            {
                // E0 excludes the overlong forms, ED the surrogates.
                const unsigned char low = lead == 0xE0 ? 0xA0 : 0x80;
                const unsigned char high = lead == 0xED ? 0x9F : 0xBF;
                if (!continuation(i + 1, low, high) || !continuation(i + 2, 0x80, 0xBF))
                {
                    return false;
                }
                i += 3;
            }
            else if (lead >= 0xF0 && lead <= 0xF4)
            {
                // F0 excludes the overlong forms, F4 everything above U+10FFFF.
                const unsigned char low = lead == 0xF0 ? 0x90 : 0x80;
                const unsigned char high = lead == 0xF4 ? 0x8F : 0xBF;
                if (!continuation(i + 1, low, high) || !continuation(i + 2, 0x80, 0xBF) ||
                    !continuation(i + 3, 0x80, 0xBF))
                {
                    return false;
                }
                i += 4;
            }
            else
            {
                // A stray continuation byte, C0/C1 (always overlong) or F5..FF (never valid).
                return false;
            }
        }
        return true;
    }

} // namespace invsync::common

#endif // _INVSYNC_COMMON_UTF8_HPP
