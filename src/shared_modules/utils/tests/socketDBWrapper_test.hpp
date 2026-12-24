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

#ifndef _SOCKET_DB_WRAPPER_TEST_HPP
#define _SOCKET_DB_WRAPPER_TEST_HPP

#include "socketDBWrapper.hpp"
#include "socketServer.hpp"
#include "gtest/gtest.h"
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/types.h>
#include <thread>
#include <unistd.h>

auto constexpr TEST_SOCKET {"queue/sockets/wdb.sock"};

class SocketDBWrapperTest : public ::testing::Test
{
protected:
    SocketDBWrapperTest()
        : m_sleepTime {0}
    {
        SocketDBWrapper::instance().init();
    };
    ~SocketDBWrapperTest() override = default;

    void SetUp() override
    {
        m_socketServer =
            std::make_shared<SocketServer<Socket<OSPrimitives, SizeHeaderProtocol>, EpollWrapper>>(TEST_SOCKET);

        m_socketServer->listen(
            [&](const int fd, const char* data, uint32_t size, const char* dataHeader, uint32_t sizeHeader)
            {
                std::ignore = dataHeader;
                std::ignore = sizeHeader;

                std::string receivedMsg(data, size);
                ASSERT_EQ(receivedMsg, m_query);

                // Taken before the sleep: a test may set up its next query while this answer is still due.
                const auto responses = m_responses;
                std::this_thread::sleep_for(std::chrono::milliseconds(m_sleepTime));

                for (const auto& response : responses)
                {
                    m_socketServer->send(fd, response.c_str(), response.size());
                }
            });
    };
    void TearDown() override
    {
        SocketDBWrapper::instance().teardown();
        m_socketServer->stop();
        m_socketServer.reset();
        m_query.clear();
        m_responses.clear();
        m_sleepTime = 0;
    };

    std::shared_ptr<SocketServer<Socket<OSPrimitives, SizeHeaderProtocol>, EpollWrapper>> m_socketServer;
    std::string m_query;
    std::vector<std::string> m_responses;
    int m_sleepTime;
};

class SocketDBWrapperTestNoSetUp : public ::testing::Test
{
protected:
    SocketDBWrapperTestNoSetUp() = default;
    ~SocketDBWrapperTestNoSetUp() override = default;

    void SetUp() override {};
    void TearDown() override {};
};

/**
 * @brief Fixture for concurrency tests that run their own raw UDS server on TEST_SOCKET.
 *
 * Unlike SocketDBWrapperTest it does not call init() in the constructor: the test must bind and listen first, so
 * that the wrapper connects to the test server. Helpers are used from the server thread and never call gtest.
 */
class SocketDBWrapperConcurrencyTest : public ::testing::Test
{
protected:
    SocketDBWrapperConcurrencyTest() = default;
    ~SocketDBWrapperConcurrencyTest() override = default;

    void SetUp() override {};
    void TearDown() override {};

    /**
     * @brief Wait until fd is readable or the stop flag is raised, polling in short slices.
     *
     * @return true if fd is readable (data, EOF or error), false if stop was requested or poll failed.
     */
    static bool waitReadable(int fd, const std::atomic<bool>& stop)
    {
        while (!stop.load())
        {
            pollfd pfd {fd, POLLIN, 0};
            const auto ret = ::poll(&pfd, 1, 100);
            if (ret > 0)
            {
                return true;
            }
            if (ret < 0 && errno != EINTR)
            {
                return false;
            }
        }
        return false;
    }

    /**
     * @brief Read exactly size bytes, tolerating partial reads.
     *
     * @return true on success, false on EOF, error or stop.
     */
    static bool readExact(int fd, char* buffer, size_t size, const std::atomic<bool>& stop)
    {
        size_t offset {0};
        while (offset < size)
        {
            if (!waitReadable(fd, stop))
            {
                return false;
            }
            const auto ret = ::recv(fd, buffer + offset, size - offset, 0);
            if (ret == 0)
            {
                return false;
            }
            if (ret < 0)
            {
                if (errno == EINTR || errno == EAGAIN)
                {
                    continue;
                }
                return false;
            }
            offset += static_cast<size_t>(ret);
        }
        return true;
    }

    /**
     * @brief Write the whole buffer, tolerating partial writes.
     *
     * @return true on success, false on error.
     */
    static bool writeAll(int fd, const char* buffer, size_t size)
    {
        size_t offset {0};
        while (offset < size)
        {
            const auto ret = ::send(fd, buffer + offset, size - offset, MSG_NOSIGNAL);
            if (ret < 0)
            {
                if (errno == EINTR || errno == EAGAIN)
                {
                    continue;
                }
                return false;
            }
            offset += static_cast<size_t>(ret);
        }
        return true;
    }

    /**
     * @brief Read one SizeHeaderProtocol frame: a host-order uint32_t body size followed by the body.
     */
    static bool readFrame(int fd, std::string& body, const std::atomic<bool>& stop)
    {
        uint32_t size {0};
        if (!readExact(fd, reinterpret_cast<char*>(&size), sizeof(size), stop))
        {
            return false;
        }
        body.assign(size, '\0');
        return size == 0 || readExact(fd, body.data(), size, stop);
    }

    /**
     * @brief Write one SizeHeaderProtocol frame.
     */
    static bool writeFrame(int fd, const std::string& body)
    {
        const auto size = static_cast<uint32_t>(body.size());
        return writeAll(fd, reinterpret_cast<const char*>(&size), sizeof(size)) &&
               writeAll(fd, body.data(), body.size());
    }
};

#endif // _SOCKET_DB_WRAPPER_TEST_HPP
