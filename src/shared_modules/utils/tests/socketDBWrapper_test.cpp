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
