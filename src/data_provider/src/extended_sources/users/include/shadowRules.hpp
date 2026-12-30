/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string_view>

/// How the fields of a shadow entry are reported, for the host's file and for
/// a container's, which is untrusted.
namespace ShadowRules
{
    constexpr int64_t SECONDS_PER_DAY = 60 * 60 * 24;
    // Largest day count whose seconds still fit the int wire field; day 24856 is 2038-01-20.
    constexpr int64_t MAX_EXPIRE_DAYS = std::numeric_limits<int32_t>::max() / SECONDS_PER_DAY;
    // What glibc reports for an empty field 8, and what every consumer reads as "no expiry".
    constexpr int64_t NO_EXPIRATION = -1;

    inline const char* passwordStatus(std::string_view password)
    {
        if (password.empty())
        {
            return "empty";
        }

        if (password == "!!")
        {
            return "not_set";
        }

        return password[0] == '!' || password[0] == '*' || password[0] == 'x' ? "locked" : "active";
    }

    /// The id between the first two '$', or empty when there is no hash.
    /// Skips any lock marker so a locked account ("passwd -l" stores "!$6$...") still reports its
    /// algorithm. A field with no hash at all ("*", "!!", "x") has none, which is correct.
    /// Not a std::regex, which recurses for each character and overflows the stack on a long field.
    inline std::string_view hashAlgorithm(std::string_view password)
    {
        const std::size_t marker = password.find_first_not_of("!*");

        if (marker == std::string_view::npos || password[marker] != '$')
        {
            return {};
        }

        const std::string_view id = password.substr(marker + 1);
        const std::size_t end = id.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_");

        return end == std::string_view::npos || id[end] != '$' ? std::string_view {} :
               id.substr(0, end);
    }

    /// An expiration day as epoch seconds.
    /// Overflow past 2038-01-20 is reported as -1 (never expires) rather than a wrong date,
    /// since the manager's parser rejects an out-of-range int and would drop the whole message.
    inline int64_t expirationSeconds(int64_t days)
    {
        if (days > MAX_EXPIRE_DAYS)
        {
            return NO_EXPIRATION;
        }

        return days > 0 ? days * SECONDS_PER_DAY : days;
    }
}
