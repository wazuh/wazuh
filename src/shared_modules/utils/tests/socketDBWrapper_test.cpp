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

#include "socketDBWrapper_test.hpp"
#include "json.hpp"
#include "socketDBWrapper.hpp"

// temp header
#include <chrono>
#include <thread>

#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <sys/un.h>
#include <vector>

TEST_F(SocketDBWrapperTest, EmptyTest)
{
    m_query = "SELECT * FROM test_table;";
    m_responses = std::vector<std::string> {" "};

    nlohmann::json output;
    EXPECT_THROW(SocketDBWrapper::instance().query(m_query, output), std::exception);
}

TEST_F(SocketDBWrapperTest, ErrorTest)
{
    m_query = "SELECT * FROM test_table;";
    m_responses = std::vector<std::string> {R"(err Things happened)"};

    nlohmann::json output;
    EXPECT_THROW(SocketDBWrapper::instance().query(m_query, output), std::exception);
}

TEST_F(SocketDBWrapperTest, UnknownTest)
{
    m_query = "SELECT * FROM test_table;";
    m_responses = std::vector<std::string> {R"(unk Things happened)"};

    nlohmann::json output;
    EXPECT_THROW(SocketDBWrapper::instance().query(m_query, output), std::exception);
}

TEST_F(SocketDBWrapperTest, IgnoreTest)
{
    m_query = "SELECT * FROM test_table;";
    m_responses = std::vector<std::string> {R"(ign Things happened)"};

    nlohmann::json output;
    EXPECT_THROW(SocketDBWrapper::instance().query(m_query, output), std::exception);
}

TEST_F(SocketDBWrapperTest, DueTest)
{
    m_query = "SELECT * FROM test_table;";
    m_responses = std::vector<std::string> {R"(due {"field": "value1"})",
                                            R"(due {"field": "value2"})",
                                            R"(due {"field": "value3"})",
                                            R"(ok {"status":"SUCCESS"})"};

    nlohmann::json output;
    EXPECT_NO_THROW(SocketDBWrapper::instance().query(m_query, output));

    ASSERT_EQ(output[0].at("field"), "value1");
    ASSERT_EQ(output[1].at("field"), "value2");
    ASSERT_EQ(output[2].at("field"), "value3");
}

TEST_F(SocketDBWrapperTest, InvalidTest)
{
    m_query = "SELECT * FROM test_table;";
    m_responses = std::vector<std::string> {R"(Invalid)"};

    nlohmann::json output;
    EXPECT_THROW(SocketDBWrapper::instance().query(m_query, output), std::exception);
}

TEST_F(SocketDBWrapperTest, OkTest)
{
    m_query = "SELECT * FROM test_table;";
    m_responses = std::vector<std::string> {R"(ok [{"field": "value"}])"};

    nlohmann::json output;
    EXPECT_NO_THROW(SocketDBWrapper::instance().query(m_query, output));

    ASSERT_EQ(output[0].at("field"), "value");
}

TEST_F(SocketDBWrapperTest, TimeoutDropsTheLateAnswer)
{
    m_query = "SELECT 1;";
    m_responses = std::vector<std::string> {R"(ok [{"field": "late"}])"};
    m_sleepTime = 1000;

    nlohmann::json output;
    EXPECT_THROW(SocketDBWrapper::instance().query(m_query, output, std::chrono::milliseconds(200)),
                 std::runtime_error);

    // The late answer must not be taken for the next query's.
    m_query = "SELECT 2;";
    m_responses = std::vector<std::string> {R"(ok [{"field": "value"}])"};
    m_sleepTime = 0;
    EXPECT_NO_THROW(SocketDBWrapper::instance().query(m_query, output, std::chrono::seconds(10)));

    ASSERT_EQ(output[0].at("field"), "value");
}

TEST_F(SocketDBWrapperTest, TeardownDuringTheWaitLeavesTheResponseUntouched)
{
    // An earlier answer gives the stored response its array type; cleared, it would read as an empty table.
    m_query = "SELECT 1;";
    m_responses = std::vector<std::string> {R"(ok [{"field": "value"}])"};
    nlohmann::json first;
    EXPECT_NO_THROW(SocketDBWrapper::instance().query(m_query, first));
    ASSERT_TRUE(first.is_array());

    m_query = "SELECT 2;";
    m_responses = std::vector<std::string> {R"(ok [{"field": "late"}])"};
    m_sleepTime = 1000;
    nlohmann::json output;
    std::thread waiter(
        [&output, this]()
        { EXPECT_NO_THROW(SocketDBWrapper::instance().query(m_query, output, std::chrono::seconds(10))); });
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    SocketDBWrapper::instance().teardown();
    waiter.join();

    EXPECT_TRUE(output.is_null());
}

TEST_F(SocketDBWrapperTestNoSetUp, NoSocketTest)
{
    SocketDBWrapper::instance();
    std::this_thread::sleep_for(std::chrono::seconds(2));
    EXPECT_NO_THROW(SocketDBWrapper::instance().teardown());
}

TEST_F(SocketDBWrapperTestNoSetUp, NoSocketTestNoSleep)
{
    SocketDBWrapper::instance();
    EXPECT_NO_THROW(SocketDBWrapper::instance().teardown());
}

TEST_F(SocketDBWrapperTest, ImmediateResponseIsNotLost)
{
    constexpr auto QUERIES {500};

    m_query = "SELECT * FROM test_table;";
    m_responses = std::vector<std::string> {R"(ok [{"field": "value"}])"};
    m_sleepTime = 0;

    std::atomic<int> ok {0};
    std::atomic<int> errors {0};
    std::mutex doneMutex;
    std::condition_variable doneCv;
    bool done {false};

    // A dedicated thread (not std::async, whose future would block in its destructor) so that a lost wakeup is
    // bounded by the timeout below instead of hanging the whole suite. It only touches atomics, never gtest.
    std::thread client(
        [&]()
        {
            for (auto i = 0; i < QUERIES; ++i)
            {
                try
                {
                    nlohmann::json output;
                    SocketDBWrapper::instance().query(m_query, output);
                    if (output.is_array() && output.size() == 1 && output[0].value("field", "") == "value")
                    {
                        ++ok;
                    }
                }
                catch (...)
                {
                    ++errors;
                }
            }
            {
                std::scoped_lock lock {doneMutex};
                done = true;
            }
            doneCv.notify_one();
        });

    bool hung {false};
    {
        std::unique_lock lock {doneMutex};
        hung = !doneCv.wait_for(lock, std::chrono::seconds(60), [&]() { return done; });
    }
    if (hung)
    {
        // Wakes a query() stuck in its wait so that the thread can be joined.
        SocketDBWrapper::instance().teardown();
    }
    client.join();

    EXPECT_FALSE(hung);
    EXPECT_EQ(errors, 0);
    EXPECT_EQ(ok, QUERIES);
}

TEST_F(SocketDBWrapperConcurrencyTest, OneQueryInFlight)
{
    constexpr auto THREADS {8};
    constexpr auto QUERIES_PER_THREAD {10};

    // Setup on the main thread, before any thread exists: the only place where ASSERT_* is allowed.
    std::error_code ec;
    std::filesystem::create_directories("queue/sockets", ec);
    ASSERT_FALSE(ec) << ec.message();
    ::unlink(TEST_SOCKET);

    const auto lfd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT_GE(lfd, 0) << std::strerror(errno);

    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, TEST_SOCKET, sizeof(address.sun_path) - 1);
    ASSERT_EQ(::bind(lfd, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0) << std::strerror(errno);
    ASSERT_EQ(::listen(lfd, 1), 0) << std::strerror(errno);

    SocketDBWrapper::instance().init();

    std::atomic<bool> stop {false};
    std::atomic<int> overlaps {0};
    std::atomic<int> served {0};
    std::atomic<int> errors {0};
    std::atomic<int> bad {0};
    std::mutex doneMutex;
    std::condition_variable doneCv;
    int done {0};

    // Single-threaded raw server. After reading a query it polls the client for 20 ms before answering: readable data
    // at that point means a second query was sent before the first one got its response.
    std::thread server(
        [&]()
        {
            const auto cfd = ::accept(lfd, nullptr, nullptr);
            if (cfd < 0)
            {
                return;
            }
            std::string query;
            while (!stop.load() && readFrame(cfd, query, stop))
            {
                pollfd pfd {cfd, POLLIN, 0};
                if (::poll(&pfd, 1, 20) > 0)
                {
                    char byte {};
                    if (::recv(cfd, &byte, sizeof(byte), MSG_PEEK | MSG_DONTWAIT) > 0)
                    {
                        ++overlaps;
                    }
                }
                if (!writeFrame(cfd, R"(ok [{"id":")" + query + R"("}])"))
                {
                    break;
                }
                ++served;
            }
            ::close(cfd);
        });

    std::vector<std::thread> clients;
    clients.reserve(THREADS);
    for (auto h = 0; h < THREADS; ++h)
    {
        clients.emplace_back(
            [&, h]()
            {
                for (auto n = 0; n < QUERIES_PER_THREAD; ++n)
                {
                    const auto id = "q" + std::to_string(h) + "-" + std::to_string(n);
                    try
                    {
                        nlohmann::json output;
                        SocketDBWrapper::instance().query(id, output);
                        if (output != nlohmann::json::parse(R"([{"id":")" + id + R"("}])"))
                        {
                            ++bad;
                        }
                    }
                    catch (...)
                    {
                        ++errors;
                    }
                }
                {
                    std::scoped_lock lock {doneMutex};
                    ++done;
                }
                doneCv.notify_one();
            });
    }

    // Same shutdown order on the healthy and the timed-out path.
    bool hung {false};
    {
        std::unique_lock lock {doneMutex};
        hung = !doneCv.wait_for(lock, std::chrono::seconds(60), [&]() { return done == THREADS; });
    }
    SocketDBWrapper::instance().teardown();
    stop = true;
    ::shutdown(lfd, SHUT_RDWR);
    for (auto& client : clients)
    {
        client.join();
    }
    server.join();
    ::close(lfd);
    ::unlink(TEST_SOCKET);

    EXPECT_FALSE(hung);
    EXPECT_EQ(errors, 0);
    EXPECT_EQ(overlaps, 0);
    EXPECT_EQ(bad, 0);
    EXPECT_EQ(served, THREADS * QUERIES_PER_THREAD);
}
