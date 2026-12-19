/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// The exact order between delivering a reply and giving back the agent's slot, which the wire cannot
// observe: AdmittedResponder hands the reply to the inner responder FIRST and releases the slot only
// once that call has returned. On the wire only the interval is visible (the wire matrix pins the
// exclusion and the recovery); the order itself is pinned here, from inside the inner send().
//
// The streaming release (the slot rides in the stream source until the transport drops it) is
// AdmittedResponder.AStreamHoldsTheSlotUntilTheTransportDropsTheSource in
// agentRequestLimiter_test.cpp; not repeated here.

#include "endpoints/agentRequestLimiter.hpp"

#include <gtest/gtest.h>

#include <memory>

using remoted::endpoints::AdmittedResponder;
using remoted::endpoints::AgentRequestLimiter;

namespace
{
    /// An inner responder that, from inside send(), records that it was entered and looks at the
    /// agent's slot, then returns. The delivery is synchronous: once the outer send() has returned,
    /// what was seen inside is final.
    class RecordingResponder final : public remoted::http::IHttpResponder
    {
    public:
        explicit RecordingResponder(std::shared_ptr<AgentRequestLimiter> limiter)
            : m_limiter {std::move(limiter)}
        {
        }

        void send(remoted::http::HttpResponse) override
        {
            entered = true;
            openInside = m_limiter->openRequests("001");
            // Taking the agent's slot from inside the delivery: refused while the decorator still holds it.
            auto attempt = m_limiter->tryAcquire("001");
            acquiredInside = attempt.has_value();
            attempt.reset();
        }

        bool entered {false};
        std::size_t openInside {0};
        bool acquiredInside {true};

    private:
        std::shared_ptr<AgentRequestLimiter> m_limiter;
    };
} // namespace

TEST(AgentSlotReleaseTest, TheSlotIsStillHeldInsideTheInnerSend)
{
    const auto limiter = std::make_shared<AgentRequestLimiter>(1);
    const auto inner = std::make_shared<RecordingResponder>(limiter);
    auto slot = limiter->tryAcquire("001");
    ASSERT_TRUE(slot.has_value());
    const auto responder = std::make_shared<AdmittedResponder>(inner, std::move(*slot));

    responder->send(remoted::http::HttpResponse::json(200, "{}"));

    // While the inner delivery was inside the call, the agent's cap was still taken.
    EXPECT_TRUE(inner->entered) << "the inner send() was never entered";
    EXPECT_EQ(inner->openInside, 1U) << "the slot was given back before the reply was delivered";
    EXPECT_FALSE(inner->acquiredInside) << "the agent's slot could be taken while its reply was being delivered";

    // Once it has returned, the slot is free.
    EXPECT_EQ(limiter->openRequests("001"), 0U);
    EXPECT_TRUE(limiter->tryAcquire("001").has_value());
}
