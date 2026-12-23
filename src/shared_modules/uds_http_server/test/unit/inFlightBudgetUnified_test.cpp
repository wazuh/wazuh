/*
 * Wazuh shared UDS HTTP server library - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <uds_http_server/inFlightBudget.hpp>

#include <gtest/gtest.h>

#include <optional>
#include <utility>

using wazuh::uds_http::InFlightBudget;

// A request's reservation travels by move assignment from the session to the handler context. The
// assignment must release what the target held and carry the "counts as a request" flag with it,
// or the live request counter would drift (or wrap below zero) across the hand-over.
TEST(InFlightBudgetUnifiedTest, MoveAssignmentCarriesTheRequestCount)
{
    {
        InFlightBudget budget {100};
        auto aux = budget.tryReserveUncounted(10);
        auto req = budget.tryReserve(20);
        ASSERT_TRUE(aux.has_value());
        ASSERT_TRUE(req.has_value());
        EXPECT_EQ(1U, budget.inFlightCount());
        EXPECT_EQ(70U, budget.availableBytes());

        *aux = std::move(*req);
        EXPECT_EQ(1U, budget.inFlightCount());
        EXPECT_EQ(80U, budget.availableBytes());
        EXPECT_EQ(20U, aux->bytes());

        aux.reset();
        EXPECT_EQ(0U, budget.inFlightCount());
        EXPECT_EQ(100U, budget.availableBytes());
    }

    {
        InFlightBudget budget {100};
        auto req = budget.tryReserve(20);
        auto aux = budget.tryReserveUncounted(10);
        ASSERT_TRUE(req.has_value());
        ASSERT_TRUE(aux.has_value());

        *req = std::move(*aux);
        EXPECT_EQ(0U, budget.inFlightCount());
        EXPECT_EQ(90U, budget.availableBytes());
        EXPECT_EQ(10U, req->bytes());

        req.reset();
        EXPECT_EQ(0U, budget.inFlightCount());
        EXPECT_EQ(100U, budget.availableBytes());
    }
}
