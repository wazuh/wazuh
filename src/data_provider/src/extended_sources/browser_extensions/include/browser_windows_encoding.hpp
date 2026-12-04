/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include <windows.h>
#include <climits>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace browser_extensions
{
    // Browser paths and registry identifiers are UTF-8 internally. Convert only
    // at a known Win32 boundary; never guess an ANSI code page from the bytes.
    inline std::optional<std::wstring> utf8ToWide(std::string_view input)
    {
        if (input.size() > static_cast<size_t>(INT_MAX) || input.find('\0') != std::string_view::npos)
        {
            return std::nullopt;
        }
        if (input.empty())
        {
            return std::wstring {};
        }

        const auto length = static_cast<int>(input.size());
        const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), length, nullptr, 0);
        if (count <= 0)
        {
            return std::nullopt;
        }

        std::wstring output(static_cast<size_t>(count), L'\0');
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), length, output.data(), count) != count)
        {
            return std::nullopt;
        }
        return output;
    }

    inline std::optional<std::string> wideToUtf8(std::wstring_view input)
    {
        if (input.size() > static_cast<size_t>(INT_MAX) || input.find(L'\0') != std::wstring_view::npos)
        {
            return std::nullopt;
        }
        if (input.empty())
        {
            return std::string {};
        }

        const auto length = static_cast<int>(input.size());
        const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(), length,
                                              nullptr, 0, nullptr, nullptr);
        if (count <= 0)
        {
            return std::nullopt;
        }

        std::string output(static_cast<size_t>(count), '\0');
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(), length,
                                output.data(), count, nullptr, nullptr) != count)
        {
            return std::nullopt;
        }
        return output;
    }

    // RegQueryValueExW reports bytes, and REG_SZ is not guaranteed to end in NUL.
    // The aligned caller buffer is never read beyond the returned byte count.
    inline std::optional<std::string> registryString(const wchar_t* buffer, size_t bytes, size_t capacityBytes)
    {
        if (!buffer || !bytes || bytes > capacityBytes || bytes % sizeof(wchar_t) != 0)
        {
            return std::nullopt;
        }
        auto count = bytes / sizeof(wchar_t);
        if (buffer[count - 1] == L'\0')
        {
            --count;
        }
        return wideToUtf8(std::wstring_view(buffer, count));
    }
}
