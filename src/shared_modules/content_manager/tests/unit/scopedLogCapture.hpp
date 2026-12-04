/*
 * Wazuh content manager - Unit Tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _SCOPED_LOG_CAPTURE_HPP
#define _SCOPED_LOG_CAPTURE_HPP

#include "sharedDefs.hpp"
#include <cstdarg>
#include <cstdio>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace ContentManagerTestLog
{
    struct LogLine
    {
        int level;
        std::string text;
    };

    /// Captures the lines written through the module's global log function while alive.
    class ScopedLogCapture
    {
    public:
        ScopedLogCapture()
            : m_previous(Log::GLOBAL_LOG_FUNCTION)
        {
            Log::GLOBAL_LOG_FUNCTION =
                [this](
                    const int level, const char*, const char*, const int, const char*, const char* format, va_list args)
            {
                char buffer[2048];
                va_list copy;
                va_copy(copy, args);
                vsnprintf(buffer, sizeof(buffer), format, copy);
                va_end(copy);
                std::lock_guard<std::mutex> lock(m_mutex);
                m_lines.push_back({level, buffer});
            };
        }

        ~ScopedLogCapture()
        {
            Log::GLOBAL_LOG_FUNCTION = m_previous;
        }

        ScopedLogCapture(const ScopedLogCapture&) = delete;
        ScopedLogCapture& operator=(const ScopedLogCapture&) = delete;

        std::vector<LogLine> lines()
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            return m_lines;
        }

    private:
        std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>
            m_previous;
        std::mutex m_mutex;
        std::vector<LogLine> m_lines;
    };
} // namespace ContentManagerTestLog

#endif // _SCOPED_LOG_CAPTURE_HPP
