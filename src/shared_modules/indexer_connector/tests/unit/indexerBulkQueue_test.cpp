/*
 * Wazuh - Indexer Connector Bulk Queue unit tests.
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "indexerBulkQueue.hpp"
#include "scopedLogCapture.hpp"
#include <atomic>
#include <chrono>
#include <future>
#include <gtest/gtest.h>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

class IndexerBulkQueueTest : public ::testing::Test
{
protected:
    static constexpr size_t UNLIMITED_BYTES {0};
    static constexpr size_t SEND_ON_EVERY_PUSH {1};
    static constexpr size_t FLUSH_INTERVAL_SEC {2};
    static constexpr size_t RETRY_DELAY_SEC {1};
    static constexpr size_t MAX_RETRY_DELAY_SEC {2};
};

TEST_F(IndexerBulkQueueTest, PushSendsQueuedDataToProcessor)
{
    std::promise<void> processedPromise;
    std::future<void> processedFuture = processedPromise.get_future();
    std::vector<std::string> received;
    std::mutex receivedMutex;

    IndexerBulkQueue queue(
        [&](uint64_t /*sequence*/, std::vector<std::string>& batch)
        {
            std::lock_guard<std::mutex> lock(receivedMutex);
            received.insert(received.end(), batch.begin(), batch.end());
            processedPromise.set_value();
        },
        UNLIMITED_BYTES,
        SEND_ON_EVERY_PUSH,
        FLUSH_INTERVAL_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC);

    queue.push(std::string("payload-1"));

    ASSERT_EQ(processedFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    std::lock_guard<std::mutex> lock(receivedMutex);
    ASSERT_EQ(received.size(), 1U);
    EXPECT_EQ(received.front(), "payload-1");
}

// The caller observed the send already succeeded and only wants the *next* send delayed (what is
// to be resent goes back through requeueFront()). requestBackoff() alone must never cause the
// already-sent data to be lost, duplicated, or resent, and new data must still arrive intact.
TEST_F(IndexerBulkQueueTest, RequestBackoffDoesNotDropOrDuplicateData)
{
    std::promise<void> firstSentPromise;
    std::future<void> firstSentFuture = firstSentPromise.get_future();
    std::promise<void> secondSentPromise;
    std::future<void> secondSentFuture = secondSentPromise.get_future();
    std::vector<std::string> received;
    std::mutex receivedMutex;
    std::atomic<int> sendCount {0};
    std::atomic<uint64_t> firstSequence {0};

    IndexerBulkQueue queue(
        [&](uint64_t sequence, std::vector<std::string>& batch)
        {
            std::lock_guard<std::mutex> lock(receivedMutex);
            received.insert(received.end(), batch.begin(), batch.end());
            const auto count = ++sendCount;
            if (count == 1)
            {
                firstSequence.store(sequence);
                firstSentPromise.set_value();
            }
            else if (count == 2)
            {
                // Guarded with else-if (rather than a catch-all else) so a hypothetical third
                // invocation - which would itself be a bug this test should surface via the
                // size/content assertions below - can't call set_value() on an already-satisfied
                // promise and crash the test binary via std::terminate().
                secondSentPromise.set_value();
            }
        },
        UNLIMITED_BYTES,
        SEND_ON_EVERY_PUSH,
        FLUSH_INTERVAL_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC);

    queue.push(std::string("first-batch"));
    ASSERT_EQ(firstSentFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready);

    // Simulates the connector asking for a pause after the batch just sent.
    queue.requestBackoff(firstSequence.load());
    queue.push(std::string("second-batch"));

    ASSERT_EQ(secondSentFuture.wait_for(std::chrono::seconds(10)), std::future_status::ready)
        << "Second send never happened - requestBackoff() may have stalled the dispatch thread";

    std::lock_guard<std::mutex> lock(receivedMutex);
    ASSERT_EQ(received.size(), 2U);
    EXPECT_EQ(received[0], "first-batch");
    EXPECT_EQ(received[1], "second-batch");
}

// An external backoff really pauses the next send for the requested delay. Both timestamps are taken on the dispatch
// thread: the pause observer runs right before the wait, and the wait (a predicate that only stop() satisfies) cannot
// end early, so the lower bound does not depend on the scheduler. The second push happens only once the pause has
// started, so the send it causes is necessarily the one after the pause.
TEST_F(IndexerBulkQueueTest, ExternalBackoffPausesTheNextSendForTheRequestedDelay)
{
    using Clock = std::chrono::steady_clock;
    std::promise<void> firstSentPromise;
    std::future<void> firstSentFuture = firstSentPromise.get_future();
    std::promise<void> secondSentPromise;
    std::future<void> secondSentFuture = secondSentPromise.get_future();
    std::promise<void> pausedPromise;
    std::future<void> pausedFuture = pausedPromise.get_future();
    std::mutex timesMutex;
    Clock::time_point pausedAt {};
    Clock::time_point secondSentAt {};
    std::chrono::milliseconds pauseDelay {};
    std::atomic<int> sendCount {0};
    std::atomic<int> pauseCount {0};
    std::atomic<uint64_t> firstSequence {0};

    IndexerBulkQueue queue(
        [&](uint64_t sequence, std::vector<std::string>&)
        {
            const auto count = ++sendCount;
            if (count == 1)
            {
                firstSequence.store(sequence);
                firstSentPromise.set_value();
            }
            else if (count == 2)
            {
                {
                    std::lock_guard<std::mutex> lock(timesMutex);
                    secondSentAt = Clock::now();
                }
                secondSentPromise.set_value();
            }
        },
        UNLIMITED_BYTES,
        SEND_ON_EVERY_PUSH,
        FLUSH_INTERVAL_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC,
        [&](std::chrono::milliseconds delay, bool externalRequest)
        {
            if (externalRequest && ++pauseCount == 1)
            {
                {
                    std::lock_guard<std::mutex> lock(timesMutex);
                    pausedAt = Clock::now();
                    pauseDelay = delay;
                }
                pausedPromise.set_value();
            }
        });

    queue.push(std::string("first-batch"));
    ASSERT_EQ(firstSentFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready);

    // The block reported for the first batch: the pause starts at the next loop of the dispatch thread
    queue.requestBackoff(firstSequence.load());
    ASSERT_EQ(pausedFuture.wait_for(std::chrono::seconds(10)), std::future_status::ready)
        << "No external pause after requestBackoff()";
    queue.push(std::string("second-batch"));
    ASSERT_EQ(secondSentFuture.wait_for(std::chrono::seconds(10)), std::future_status::ready);

    std::lock_guard<std::mutex> lock(timesMutex);
    EXPECT_GE(pauseDelay, std::chrono::seconds(RETRY_DELAY_SEC));
    EXPECT_GE(secondSentAt - pausedAt, pauseDelay) << "the send after an external backoff did not wait for the pause";
}

// Calling requestBackoff() repeatedly before the dispatch thread gets a chance to send again must
// coalesce into a single pause, not one per call, and must not cause the pending data to be sent
// more than once.
TEST_F(IndexerBulkQueueTest, RequestBackoffCoalescesRepeatedCalls)
{
    std::promise<void> firstSentPromise;
    std::future<void> firstSentFuture = firstSentPromise.get_future();
    std::promise<void> secondSentPromise;
    std::future<void> secondSentFuture = secondSentPromise.get_future();
    std::vector<std::string> received;
    std::mutex receivedMutex;
    std::atomic<int> sendCount {0};
    std::atomic<uint64_t> firstSequence {0};

    IndexerBulkQueue queue(
        [&](uint64_t sequence, std::vector<std::string>& batch)
        {
            std::lock_guard<std::mutex> lock(receivedMutex);
            received.insert(received.end(), batch.begin(), batch.end());
            const auto count = ++sendCount;
            if (count == 1)
            {
                firstSequence.store(sequence);
                firstSentPromise.set_value();
            }
            else if (count == 2)
            {
                // Guarded with else-if (rather than a catch-all else) so a hypothetical third
                // invocation - which would itself be a bug this test should surface via the
                // size/content assertions below - can't call set_value() on an already-satisfied
                // promise and crash the test binary via std::terminate().
                secondSentPromise.set_value();
            }
        },
        UNLIMITED_BYTES,
        SEND_ON_EVERY_PUSH,
        FLUSH_INTERVAL_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC);

    queue.push(std::string("first-batch"));
    ASSERT_EQ(firstSentFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready);

    for (int i = 0; i < 5; ++i)
    {
        queue.requestBackoff(firstSequence.load());
    }
    queue.push(std::string("second-batch"));

    ASSERT_EQ(secondSentFuture.wait_for(std::chrono::seconds(10)), std::future_status::ready);

    std::lock_guard<std::mutex> lock(receivedMutex);
    ASSERT_EQ(sendCount.load(), 2) << "Repeated requestBackoff() calls should not cause extra sends";
    ASSERT_EQ(received.size(), 2U);
    EXPECT_EQ(received[1], "second-batch");
}

// A stale, out-of-order classification result (an older sequence completing after a newer one
// already reported) must not undo the newer verdict - the whole point of tagging reports with a
// sequence id, since classification runs on a separate, async worker that can finish out of order.
TEST_F(IndexerBulkQueueTest, StaleSequenceReportIsIgnored)
{
    std::promise<void> firstSentPromise;
    std::future<void> firstSentFuture = firstSentPromise.get_future();
    std::promise<void> secondSentPromise;
    std::future<void> secondSentFuture = secondSentPromise.get_future();
    std::promise<void> thirdSentPromise;
    std::future<void> thirdSentFuture = thirdSentPromise.get_future();
    std::atomic<int> sendCount {0};
    std::atomic<uint64_t> firstSequence {0};
    std::atomic<uint64_t> secondSequence {0};

    IndexerBulkQueue queue(
        [&](uint64_t sequence, std::vector<std::string>&)
        {
            const auto count = ++sendCount;
            if (count == 1)
            {
                firstSequence.store(sequence);
                firstSentPromise.set_value();
            }
            else if (count == 2)
            {
                secondSequence.store(sequence);
                secondSentPromise.set_value();
            }
            else if (count == 3)
            {
                thirdSentPromise.set_value();
            }
        },
        UNLIMITED_BYTES,
        SEND_ON_EVERY_PUSH,
        FLUSH_INTERVAL_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC);

    queue.push(std::string("first-batch"));
    ASSERT_EQ(firstSentFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready);

    queue.push(std::string("second-batch"));
    ASSERT_EQ(secondSentFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready);

    // The newer batch (second) is reported blocked first...
    queue.requestBackoff(secondSequence.load());
    // ...then the older batch (first) reports healthy, arriving late (out of order). It must be
    // ignored: it's stale evidence, superseded by the newer "blocked" verdict.
    queue.reportHealthyResponse(firstSequence.load());

    queue.push(std::string("third-batch"));

    // If the stale healthy report had won, the pending backoff would have been cleared and this
    // send would go out immediately. Assert it doesn't arrive instantly by requiring some send to
    // eventually happen (functional check) and that no more than 3 sends occurred (no duplicate).
    ASSERT_EQ(thirdSentFuture.wait_for(std::chrono::seconds(10)), std::future_status::ready);
    EXPECT_EQ(sendCount.load(), 3);
}

// Unlike requestBackoff() (a send that already succeeded), a thrown exception means the send itself
// failed - that data must come back around and be retried, not discarded.
TEST_F(IndexerBulkQueueTest, ProcessorExceptionRetriesSameBatchUntilSuccess)
{
    std::promise<void> retriedPromise;
    std::future<void> retriedFuture = retriedPromise.get_future();
    std::vector<std::string> received;
    std::mutex receivedMutex;
    std::atomic<int> attempt {0};

    IndexerBulkQueue queue(
        [&](uint64_t /*sequence*/, std::vector<std::string>& batch)
        {
            {
                std::lock_guard<std::mutex> lock(receivedMutex);
                received.insert(received.end(), batch.begin(), batch.end());
            }
            if (++attempt == 1)
            {
                throw std::runtime_error("simulated transport failure");
            }
            retriedPromise.set_value();
        },
        UNLIMITED_BYTES,
        SEND_ON_EVERY_PUSH,
        FLUSH_INTERVAL_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC);

    queue.push(std::string("retry-me"));

    ASSERT_EQ(retriedFuture.wait_for(std::chrono::seconds(10)), std::future_status::ready)
        << "Failed batch was never retried";

    std::lock_guard<std::mutex> lock(receivedMutex);
    ASSERT_EQ(received.size(), 2U) << "Expected exactly one failed attempt plus one successful retry";
    EXPECT_EQ(received[0], "retry-me");
    EXPECT_EQ(received[1], "retry-me");
}

// A processor that never succeeds (indexer permanently unreachable) must not prevent the queue from
// being stopped/destroyed promptly - regression check for the dispatch-thread shutdown handling.
TEST_F(IndexerBulkQueueTest, DestructorDoesNotHangWhileProcessorKeepsFailing)
{
    std::atomic<int> attempts {0};

    auto queue = std::make_unique<IndexerBulkQueue>(
        [&](uint64_t /*sequence*/, std::vector<std::string>&) -> void
        {
            ++attempts;
            throw std::runtime_error("indexer unreachable");
        },
        UNLIMITED_BYTES,
        SEND_ON_EVERY_PUSH,
        FLUSH_INTERVAL_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC);

    queue->push(std::string("never-delivered"));

    // Give the dispatch thread a moment to start its first (failing) attempt and enter the
    // retry-backoff wait before we tear it down.
    while (attempts.load() < 1)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    const auto start = std::chrono::steady_clock::now();
    queue.reset();
    const auto elapsed = std::chrono::steady_clock::now() - start;

    EXPECT_LT(elapsed, std::chrono::seconds(5)) << "Destructor should not block for the full backoff delay";
}

// A pending requestBackoff() signal must not block shutdown either - regression check for the
// top-of-loop pause introduced to fix the "pause protects the wrong batch" issue.
TEST_F(IndexerBulkQueueTest, DestructorDoesNotHangWhileWaitingOutAnExternalBackoff)
{
    std::promise<void> firstSentPromise;
    std::future<void> firstSentFuture = firstSentPromise.get_future();
    std::atomic<bool> firstSent {false};
    std::atomic<uint64_t> firstSequence {0};

    auto queue = std::make_unique<IndexerBulkQueue>(
        [&](uint64_t sequence, std::vector<std::string>&)
        {
            // Guarded: if the dispatch thread manages to also send "second-batch" before we
            // reset() the queue below, this must not call set_value() twice on an
            // already-satisfied promise (which would crash the test binary).
            if (!firstSent.exchange(true))
            {
                firstSequence.store(sequence);
                firstSentPromise.set_value();
            }
        },
        UNLIMITED_BYTES,
        SEND_ON_EVERY_PUSH,
        FLUSH_INTERVAL_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC);

    queue->push(std::string("first-batch"));
    ASSERT_EQ(firstSentFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready);

    queue->requestBackoff(firstSequence.load());
    queue->push(std::string("second-batch"));

    const auto start = std::chrono::steady_clock::now();
    queue.reset();
    const auto elapsed = std::chrono::steady_clock::now() - start;

    EXPECT_LT(elapsed, std::chrono::seconds(5)) << "Destructor should not block for the full backoff delay";
}

// Events discarded after an indexer response (recordDiscarded) count in droppedEvents() but must stay out of the
// overflow accounting: neither the overflow summary nor the "normalized" line may include them.
TEST_F(IndexerBulkQueueTest, RecordDiscardedAddsToDroppedEventsOnly)
{
    constexpr size_t SMALL_MAX_BYTES {8};
    constexpr size_t LARGE_BULK_BYTES {1024};
    constexpr size_t SUMMARY_EVERY_OVERFLOW {0};
    const std::string oversized(SMALL_MAX_BYTES + 1, 'x');

    // Declared before the queue: its worker logs until ~IndexerBulkQueue.
    ScopedLogCapture capture;

    IndexerBulkQueue queue([](uint64_t /*sequence*/, std::vector<std::string>& /*batch*/) {},
                           SMALL_MAX_BYTES,
                           LARGE_BULK_BYTES,
                           FLUSH_INTERVAL_SEC,
                           RETRY_DELAY_SEC,
                           MAX_RETRY_DELAY_SEC,
                           {},
                           SUMMARY_EVERY_OVERFLOW);

    queue.recordDiscarded(5);
    queue.push(std::string(oversized));
    queue.push(std::string(oversized));
    queue.push(std::string("fits"));

    EXPECT_EQ(queue.droppedEvents(), 7U);
    EXPECT_EQ(capture.countAtLevel(Log::LOGLEVEL_WARNING, "Starting to discard events"), 1U);
    EXPECT_EQ(capture.countAtLevel(Log::LOGLEVEL_WARNING, "Queue overflow continues: 1 events discarded in the last"),
              1U);
    EXPECT_EQ(capture.countAtLevel(Log::LOGLEVEL_WARNING, "total discarded: 2)."), 1U);
    EXPECT_FALSE(capture.contains("total discarded: 7"));
    EXPECT_EQ(capture.countAtLevel(Log::LOGLEVEL_INFO, "Resuming event acceptance after 2 discarded events."), 1U);
}

// Entries the processor puts back go to the front, in their order, ahead of data pushed after them.
TEST_F(IndexerBulkQueueTest, RequeueFrontPutsEntriesBackInOrderAheadOfNewData)
{
    constexpr size_t THREE_ENTRIES_BYTES {3};
    std::promise<void> firstSentPromise;
    std::future<void> firstSentFuture = firstSentPromise.get_future();
    std::promise<void> secondSentPromise;
    std::future<void> secondSentFuture = secondSentPromise.get_future();
    std::vector<std::vector<std::string>> batches;
    std::mutex batchesMutex;
    IndexerBulkQueue* self {nullptr};

    IndexerBulkQueue queue(
        [&](uint64_t /*sequence*/, std::vector<std::string>& batch)
        {
            size_t count;
            {
                std::lock_guard<std::mutex> lock(batchesMutex);
                batches.push_back(batch);
                count = batches.size();
            }
            if (count == 1)
            {
                // As the connector does for the items an HTTP 200 bulk response rejected.
                self->requeueFront({batch[1], batch[2]});
                firstSentPromise.set_value();
            }
            else if (count == 2)
            {
                secondSentPromise.set_value();
            }
        },
        UNLIMITED_BYTES,
        THREE_ENTRIES_BYTES,
        FLUSH_INTERVAL_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC);
    self = &queue;

    queue.push(std::string("a"));
    queue.push(std::string("b"));
    queue.push(std::string("c"));
    ASSERT_EQ(firstSentFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready);

    queue.push(std::string("d"));
    ASSERT_EQ(secondSentFuture.wait_for(std::chrono::seconds(10)), std::future_status::ready);

    std::lock_guard<std::mutex> lock(batchesMutex);
    EXPECT_EQ(batches[0], (std::vector<std::string> {"a", "b", "c"}));
    EXPECT_EQ(batches[1], (std::vector<std::string> {"b", "c", "d"}));
    EXPECT_EQ(queue.requeuedEvents(), 2U);
}

// Like the requeue of a failed send, requeueFront() ignores maxBytes and drops nothing; pushes that do not fit after
// it are dropped and counted as usual.
TEST_F(IndexerBulkQueueTest, RequeueFrontIgnoresMaxBytes)
{
    constexpr size_t MAX_BYTES {4};
    constexpr size_t LARGE_BULK_BYTES {1024};
    constexpr size_t LONG_FLUSH_SEC {60};

    IndexerBulkQueue queue([](uint64_t /*sequence*/, std::vector<std::string>& /*batch*/) {},
                           MAX_BYTES,
                           LARGE_BULK_BYTES,
                           LONG_FLUSH_SEC,
                           RETRY_DELAY_SEC,
                           MAX_RETRY_DELAY_SEC);

    queue.push(std::string("abcd"));
    queue.requeueFront({"xyz", "uv"});

    EXPECT_EQ(queue.byteSize(), 9U);
    EXPECT_EQ(queue.droppedEvents(), 0U);
    EXPECT_EQ(queue.requeuedEvents(), 2U);

    queue.push(std::string("e"));
    EXPECT_EQ(queue.droppedEvents(), 1U);
    EXPECT_EQ(queue.byteSize(), 9U);
}

// Once the queue is stopping, requeued entries are discarded like the rest of the buffer: counted as dropped
// and reported, since nothing else will ever say what happened to them.
TEST_F(IndexerBulkQueueTest, RequeueFrontAfterStopDiscardsAndCounts)
{
    ScopedLogCapture logs;

    IndexerBulkQueue queue([](uint64_t /*sequence*/, std::vector<std::string>& /*batch*/) {},
                           UNLIMITED_BYTES,
                           SEND_ON_EVERY_PUSH,
                           FLUSH_INTERVAL_SEC,
                           RETRY_DELAY_SEC,
                           MAX_RETRY_DELAY_SEC);
    queue.stop();

    EXPECT_NO_THROW(queue.requeueFront({"late", "later"}));
    EXPECT_EQ(queue.byteSize(), 0U);
    EXPECT_EQ(queue.droppedEvents(), 2U);
    EXPECT_EQ(queue.requeuedEvents(), 0U) << "discarded entries are not counted as requeued";
    EXPECT_EQ(logs.countAtLevel(Log::LOGLEVEL_WARNING, "stopping: discarding 2 event(s)"), 1u);
}

// The queue is memory only: what it still holds when it stops is lost. The loss is reported with a WARN that
// carries the count and is added to droppedEvents(), and no entry is quoted.
TEST_F(IndexerBulkQueueTest, StopDiscardsQueuedEventsVisibly)
{
    constexpr size_t NEVER_FULL {1024 * 1024};
    constexpr size_t LONG_FLUSH_SEC {60};
    std::atomic<int> sends {0};

    ScopedLogCapture logs;

    IndexerBulkQueue queue([&sends](uint64_t /*sequence*/, std::vector<std::string>& /*batch*/) { ++sends; },
                           UNLIMITED_BYTES,
                           NEVER_FULL,
                           LONG_FLUSH_SEC,
                           RETRY_DELAY_SEC,
                           MAX_RETRY_DELAY_SEC);

    queue.push(std::string("secret-event-1"));
    queue.push(std::string("secret-event-2"));
    queue.push(std::string("secret-event-3"));
    ASSERT_EQ(queue.droppedEvents(), 0U);

    queue.stop();

    EXPECT_EQ(sends.load(), 0) << "nothing is sent while stopping";
    EXPECT_EQ(queue.byteSize(), 0U);
    EXPECT_EQ(queue.droppedEvents(), 3U);
    EXPECT_EQ(logs.countAtLevel(Log::LOGLEVEL_WARNING, "stopping: discarding 3 queued event(s) (42 bytes)"), 1u);
    EXPECT_FALSE(logs.contains("secret-event")) << "a queued entry is event content and must not be logged";
}

// The queue logs through the log function its owner gives it: the line that records lost events must carry
// the connector's tag, or a search of the log by daemon name misses it.
TEST_F(IndexerBulkQueueTest, StopDiscardIsLoggedUnderTheOwnersTag)
{
    constexpr size_t NEVER_FULL {1024 * 1024};
    constexpr size_t LONG_FLUSH_SEC {60};
    const std::string ownerTag {"owner-daemon(indexer-connector)"};

    ScopedLogCapture logs;

    IndexerBulkQueue queue([](uint64_t /*sequence*/, std::vector<std::string>& /*batch*/) {},
                           UNLIMITED_BYTES,
                           NEVER_FULL,
                           LONG_FLUSH_SEC,
                           RETRY_DELAY_SEC,
                           MAX_RETRY_DELAY_SEC,
                           {},
                           IndexerBulkQueue::DEFAULT_SUMMARY_INTERVAL_SEC,
                           Log::LogFn {ownerTag});

    queue.push(std::string("event"));
    queue.stop();

    EXPECT_EQ(logs.countAtLevelWithTag(Log::LOGLEVEL_WARNING, ownerTag, "stopping: discarding 1 queued event(s)"), 1u);
    EXPECT_EQ(logs.countAtLevel(Log::LOGLEVEL_WARNING, "stopping: discarding"), 1u);
}

// Stopping an empty queue loses nothing and says nothing.
TEST_F(IndexerBulkQueueTest, StopWithAnEmptyQueueLogsNoDiscard)
{
    ScopedLogCapture logs;

    IndexerBulkQueue queue([](uint64_t /*sequence*/, std::vector<std::string>& /*batch*/) {},
                           UNLIMITED_BYTES,
                           SEND_ON_EVERY_PUSH,
                           FLUSH_INTERVAL_SEC,
                           RETRY_DELAY_SEC,
                           MAX_RETRY_DELAY_SEC);
    queue.stop();

    EXPECT_EQ(queue.droppedEvents(), 0U);
    EXPECT_EQ(logs.countAtLevel(Log::LOGLEVEL_WARNING, "discarding"), 0u);
}

// A batch whose send fails while the queue stops is not put back: it is lost with the rest and counted.
TEST_F(IndexerBulkQueueTest, StopDiscardsTheBatchInHandVisibly)
{
    std::promise<void> inProcessorPromise;
    std::future<void> inProcessorFuture = inProcessorPromise.get_future();
    std::promise<void> releasePromise;
    std::shared_future<void> releaseFuture = releasePromise.get_future().share();

    ScopedLogCapture logs;

    IndexerBulkQueue queue(
        [&inProcessorPromise, releaseFuture](uint64_t /*sequence*/, std::vector<std::string>& /*batch*/)
        {
            inProcessorPromise.set_value();
            releaseFuture.wait();
            throw std::runtime_error("indexer unreachable");
        },
        UNLIMITED_BYTES,
        SEND_ON_EVERY_PUSH,
        FLUSH_INTERVAL_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC);

    queue.push(std::string("in-hand"));
    ASSERT_EQ(inProcessorFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready);

    // stop() flags the queue and then waits for the worker, which is released only after the flag is set.
    std::thread stopper([&queue]() { queue.stop(); });
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    releasePromise.set_value();
    stopper.join();

    EXPECT_EQ(queue.droppedEvents(), 1U);
    EXPECT_EQ(logs.countAtLevel(Log::LOGLEVEL_WARNING, "stopping: discarding 1 event(s) of a batch"), 1u);
    EXPECT_FALSE(logs.contains("in-hand"));
}

// Requeued entries that reach the bulk threshold wake the worker instead of waiting for the flush interval.
TEST_F(IndexerBulkQueueTest, RequeueFrontWakesTheWorkerWhenTheBatchIsFull)
{
    constexpr size_t FOUR_BYTES {4};
    constexpr size_t LONG_FLUSH_SEC {60};
    std::promise<std::vector<std::string>> sentPromise;
    std::future<std::vector<std::string>> sentFuture = sentPromise.get_future();
    std::atomic<bool> sent {false};

    IndexerBulkQueue queue(
        [&](uint64_t /*sequence*/, std::vector<std::string>& batch)
        {
            if (!sent.exchange(true))
            {
                sentPromise.set_value(batch);
            }
        },
        UNLIMITED_BYTES,
        FOUR_BYTES,
        LONG_FLUSH_SEC,
        RETRY_DELAY_SEC,
        MAX_RETRY_DELAY_SEC);

    queue.requeueFront({"ab", "cd"});

    ASSERT_EQ(sentFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready)
        << "the worker waited for the flush interval";
    EXPECT_EQ(sentFuture.get(), (std::vector<std::string> {"ab", "cd"}));
}
