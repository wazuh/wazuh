/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <memory>

/// Default starting size for the buffer of a reentrant passwd/group call, and the largest start a
/// caller takes from sysconf(). NssBuffer grows past it.
constexpr size_t NSS_BUF_START_SIZE = 16 * 1024;

/// glibc reports 1024 for _SC_GETPW_R_SIZE_MAX and _SC_GETGR_R_SIZE_MAX, which a long GECOS
/// field or a long member list does not fit. The reentrant lookups answer ERANGE then, and
/// the buffer is grown up to this size instead of losing the entry.
constexpr size_t MAX_NSS_BUF_SIZE = 32 * 1024 * 1024;

/// @brief Buffer for the reentrant passwd/group functions (getpwent_r(), fgetgrent_r(), ...).
class NssBuffer
{
    public:
        explicit NssBuffer(size_t size)
            : m_size(size)
            , m_data(new char[size])
        {
        }

        /// @brief Calls a reentrant passwd/group function, doubling the buffer while it answers
        /// ERANGE. Most enumeration modules keep their position on ERANGE (glibc files before
        /// 2.22 and from 2.28, compat, sssd), and the file wrappers go back to the start of the
        /// line where glibc does not, so the retry reads the same entry. Some move past it: glibc
        /// files 2.22-2.27, nss-systemd, and compat for a +user line. There the retry returns the
        /// next entry and the long one is lost.
        /// @param lookup Called with the buffer and its size, returns 0 or an error number.
        /// @return What the last lookup returned: ERANGE only once the buffer is MAX_NSS_BUF_SIZE.
        template<typename Lookup>
        int call(Lookup&& lookup)
        {
            int ret = lookup(m_data.get(), m_size);

            while (ret == ERANGE && m_size < MAX_NSS_BUF_SIZE)
            {
                m_size = std::min(m_size * 2, MAX_NSS_BUF_SIZE);
                m_data.reset(new char[m_size]);
                ret = lookup(m_data.get(), m_size);
            }

            return ret;
        }

    private:
        size_t m_size;
        std::unique_ptr<char[]> m_data;
};
