/*
 * Wazuh remoted module (C++ worker bridge) - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "fakeHttpServer.hpp"

#include <uds_http_server/inFlightBudget.hpp>

#include <gtest/gtest.h>

#include <type_traits>
#include <utility>

// remoted names the library's budget through an alias: a reservation taken through the remoted
// server interface is the library's own token and keeps its accounting.
TEST(InFlightBudgetAliasTest, RemotedUsesTheLibraryClass)
{
    static_assert(std::is_same_v<remoted::http::InFlightBudget, wazuh::uds_http::InFlightBudget>,
                  "remoted::http::InFlightBudget must be the library class, not a second copy");

    constexpr std::size_t capacity {1000};
    remoted::testutil::FakeHttpServer server {capacity};

    {
        auto r = server.tryReserveInFlightBytes(16);
        ASSERT_TRUE(r.has_value());
        wazuh::uds_http::InFlightBudget::Reservation lib = std::move(*r);

        EXPECT_EQ(capacity - 16, server.m_budget.availableBytes());
        EXPECT_EQ(0U, server.m_budget.inFlightCount());

        EXPECT_TRUE(lib.grow(8));
        EXPECT_EQ(24U, lib.bytes());
        EXPECT_EQ(capacity - 24, server.m_budget.availableBytes());

        lib.promoteToRequest();
        EXPECT_EQ(1U, server.m_budget.inFlightCount());
    }

    EXPECT_EQ(capacity, server.m_budget.availableBytes());
    EXPECT_EQ(0U, server.m_budget.inFlightCount());
}
