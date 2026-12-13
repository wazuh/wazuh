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

#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>

using remoted::endpoints::AdmittedResponder;
using remoted::endpoints::AgentRequestLimiter;

namespace
{
    /// An inner responder whose send() reports that it was entered, looks at the agent's slot from
    /// inside the call, and then blocks until the test lets it return.
    class BlockingResponder final : public remoted::http::IHttpResponder
    {
    public:
        explicit BlockingResponder(std::shared_ptr<AgentRequestLimiter> limiter)
            : m_limiter {std::move(limiter)}
        {
        }

        void send(remoted::http::HttpResponse) override
        {
            std::unique_lock<std::mutex> lock {m_mutex};
            m_openInside = m_limiter->openRequests("001");
            // Taking the agent's slot from inside the delivery: refused while the decorator still holds it.
            auto attempt = m_limiter->tryAcquire("001");
            m_acquiredInside = attempt.has_value();
            attempt.reset();
            m_inside = true;
            m_cv.notify_all();
            m_cv.wait_for(lock, std::chrono::seconds {10}, [this] { return m_mayReturn; });
        }

        bool awaitInside()
        {
            std::unique_lock<std::mutex> lock {m_mutex};
            return m_cv.wait_for(lock, std::chrono::seconds {10}, [this] { return m_inside; });
        }

        void letReturn()
        {
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                m_mayReturn = true;
            }
            m_cv.notify_all();
        }

        std::size_t openInside()
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            return m_openInside;
        }

        bool acquiredInside()
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            return m_acquiredInside;
        }

    private:
        std::shared_ptr<AgentRequestLimiter> m_limiter;
        std::mutex m_mutex;
        std::condition_variable m_cv;
        bool m_inside {false};
        bool m_mayReturn {false};
        std::size_t m_openInside {0};
        bool m_acquiredInside {true};
    };
} // namespace

TEST(AgentSlotReleaseTest, TheSlotIsStillHeldInsideTheInnerSend)
{
    const auto limiter = std::make_shared<AgentRequestLimiter>(1);
    const auto inner = std::make_shared<BlockingResponder>(limiter);
    auto slot = limiter->tryAcquire("001");
    ASSERT_TRUE(slot.has_value());
    const auto responder = std::make_shared<AdmittedResponder>(inner, std::move(*slot));

    std::thread delivery {[responder] { responder->send(remoted::http::HttpResponse::json(200, "{}")); }};
    const bool entered = inner->awaitInside();

    // While the inner delivery is inside the call, the agent's cap is still taken.
    EXPECT_TRUE(entered) << "the inner send() was never entered";
    EXPECT_EQ(inner->openInside(), 1U) << "the slot was given back before the reply was delivered";
    EXPECT_FALSE(inner->acquiredInside()) << "the agent's slot could be taken while its reply was being delivered";
    EXPECT_EQ(limiter->openRequests("001"), 1U);

    inner->letReturn();
    delivery.join();

    // Once it has returned, the slot is free.
    EXPECT_EQ(limiter->openRequests("001"), 0U);
    EXPECT_TRUE(limiter->tryAcquire("001").has_value());
}
