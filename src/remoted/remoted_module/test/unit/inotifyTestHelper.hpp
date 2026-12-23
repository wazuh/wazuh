/*
 * Wazuh remoted module - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_MODULE_TEST_INOTIFY_TEST_HELPER_HPP
#define _REMOTED_MODULE_TEST_INOTIFY_TEST_HELPER_HPP

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>

#include <gtest/gtest.h>

namespace remoted::test
{
    /// Every inotify watch this process holds, as /proc/self/fdinfo lists them. A re-armed watch
    /// gets a new descriptor (`wd`), so the text changes with every re-arm.
    inline std::string inotifyWatches()
    {
        std::string watches;
        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fdinfo", ec))
        {
            std::ifstream info(entry.path());
            std::string line;
            while (std::getline(info, line))
            {
                if (line.rfind("inotify ", 0) == 0)
                {
                    watches += line + '\n';
                }
            }
        }
        return watches;
    }

    /// Reports one IN_MOVE_SELF on the file at @p path, by renaming a second hard link to it so
    /// that @p path itself always exists, and checks that its watcher re-arms once and then rests.
    inline void expectSingleRearmAfterMoveSelf(const std::string& path)
    {
        const std::string link = path + ".link";
        const std::string moved = path + ".moved";
        const std::string before = inotifyWatches();
        ASSERT_FALSE(before.empty());

        ASSERT_EQ(::link(path.c_str(), link.c_str()), 0);
        const int renamed = std::rename(link.c_str(), moved.c_str());
        std::remove(link.c_str());
        std::remove(moved.c_str());
        ASSERT_EQ(renamed, 0);

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {5};
        while (inotifyWatches() == before && std::chrono::steady_clock::now() < deadline)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds {10});
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {100});

        const std::string rearmed = inotifyWatches();
        ASSERT_NE(rearmed, before) << "the watcher did not re-arm";
        std::this_thread::sleep_for(std::chrono::milliseconds {200});
        EXPECT_EQ(inotifyWatches(), rearmed) << "the watcher keeps re-arming on an untouched file";
    }
} // namespace remoted::test

#endif // _REMOTED_MODULE_TEST_INOTIFY_TEST_HELPER_HPP
