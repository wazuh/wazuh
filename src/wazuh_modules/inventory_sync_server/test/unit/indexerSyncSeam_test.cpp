/*
 * Wazuh inventory sync server module - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "indexer/IIndexerConnectorSync.hpp"
#include "testIndexerConnectorFakes.hpp"

#include <json.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

/*
 * Pins the expanded IIndexerConnectorSync seam: every method the sync pipeline will use (F2) is
 * callable through the interface and observable on the fake's shared event record. The production
 * adapter over indexer_client is covered by indexerClientSyncAdapter_test.cpp on a real runtime; what needs
 * pinning here is the seam's shape -- which no longer carries any bulk-statistics accessor (the bucket's own
 * counters are read by pull) -- and the fake's bookkeeping, because the pipeline tests are built on top of both.
 */

using invsync::indexer::IIndexerConnectorSync;
using invsync::test::ConnectorEvents;
using invsync::test::FakeIndexerConnectorSync;

TEST(IndexerSyncSeamTest, EverySeamMethodIsObservableThroughTheInterface)
{
    auto events = std::make_shared<ConnectorEvents>();
    events->m_searchResponse = nlohmann::json {{"hits", {{"total", {{"value", 1}}}}}};
    FakeIndexerConnectorSync fake {events, "sync"};
    IIndexerConnectorSync& seam = fake;

    seam.bulkIndex("id-1", "idx-a", R"({"k":1})");
    seam.bulkIndex("id-2", "idx-a", "{}", "7", invsync::indexer::UnchangedDocument::Skip);
    seam.bulkDelete("id-3", "idx-b");
    seam.deleteByQuery("idx-b", "001", "cluster01");
    seam.executeUpdateByQuery({"idx-a", "idx-b"}, nlohmann::json {{"query", "q"}});
    const auto response = seam.executeSearchQuery("idx-a", nlohmann::json {{"size", 0}});
    seam.flush();

    EXPECT_EQ(events->searchResponse(), response);
    EXPECT_EQ(1, events->m_syncFlushes.load());

    const auto ops = events->syncOps();
    ASSERT_EQ(6U, ops.size());
    EXPECT_EQ(std::make_tuple(std::string {"bulkIndex"},
                              std::string {"id-1"},
                              std::string {"idx-a"},
                              std::string {R"({"k":1})"},
                              std::string {}),
              ops[0]);
    // The versioned overload lands with its version in the last column.
    EXPECT_EQ(std::make_tuple(std::string {"bulkIndex"},
                              std::string {"id-2"},
                              std::string {"idx-a"},
                              std::string {"{}"},
                              std::string {"7"}),
              ops[1]);
    EXPECT_EQ("bulkDelete", std::get<0>(ops[2]));
    EXPECT_EQ("id-3", std::get<1>(ops[2]));
    EXPECT_EQ("idx-b", std::get<2>(ops[2]));
    EXPECT_EQ(std::make_tuple(std::string {"deleteByQuery"},
                              std::string {"001"},
                              std::string {"idx-b"},
                              std::string {"cluster01"},
                              std::string {}),
              ops[3]);
    EXPECT_EQ("executeUpdateByQuery", std::get<0>(ops[4]));
    EXPECT_EQ("idx-a,idx-b", std::get<2>(ops[4]));
    EXPECT_EQ("executeSearchQuery", std::get<0>(ops[5]));
    EXPECT_EQ("idx-a", std::get<2>(ops[5]));
}

/// The clean's two calls through the interface: the capture is recorded apart from the operations, with the tag of
/// the connector it reached; the deadline delete keeps the by-query tuple of today and records its `until`.
TEST(IndexerSyncSeamTest, CaptureAndDeadlineDeleteThroughTheInterface)
{
    using End = invsync::indexer::CaptureResult::End;
    auto events = std::make_shared<ConnectorEvents>();
    events->scriptCapture("idx-a", {End::Cut, {{"d1", R"({"s":1})"}, {"d2", "\"x\""}}, {}, {}});
    FakeIndexerConnectorSync fake {events, "sync", "w3"};
    IIndexerConnectorSync& seam = fake;

    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds {7};
    std::vector<std::pair<std::string, std::string>> sunk;
    const auto result = seam.captureAnnotations("idx-a",
                                                "001",
                                                "cluster01",
                                                "wazuh.case",
                                                until,
                                                [&sunk](std::string_view id, std::string value)
                                                {
                                                    sunk.emplace_back(std::string {id}, std::move(value));
                                                    return true;
                                                });
    seam.deleteByQueryUntil("idx-b", "001", "cluster01", until);

    EXPECT_EQ(End::Cut, result.end);
    const std::vector<std::pair<std::string, std::string>> expectedSunk {{"d1", R"({"s":1})"}, {"d2", "\"x\""}};
    EXPECT_EQ(expectedSunk, sunk);

    const auto captures = events->captures();
    ASSERT_EQ(1U, captures.size());
    EXPECT_EQ("idx-a", captures[0].index);
    EXPECT_EQ("001", captures[0].agentId);
    EXPECT_EQ("cluster01", captures[0].clusterName);
    EXPECT_EQ("wazuh.case", captures[0].path);
    EXPECT_EQ(until, captures[0].until);
    EXPECT_EQ("w3", captures[0].tag);

    const auto ops = events->syncOps();
    ASSERT_EQ(1U, ops.size()) << "the capture is not an operation";
    EXPECT_EQ(std::make_tuple(std::string {"deleteByQuery"},
                              std::string {"001"},
                              std::string {"idx-b"},
                              std::string {"cluster01"},
                              std::string {}),
              ops[0]);
    const auto attempts = events->deleteAttempts();
    ASSERT_EQ(1U, attempts.size());
    ASSERT_TRUE(attempts[0].until.has_value());
    EXPECT_EQ(until, *attempts[0].until);

    // The sink stops the scripted feed whatever end was scripted.
    const auto stopped = seam.captureAnnotations(
        "idx-a", "001", "cluster01", "wazuh.case", until, [](std::string_view, std::string) { return false; });
    EXPECT_EQ(End::Stopped, stopped.end);
    // An unscripted index answers Complete with no hits.
    bool called = false;
    const auto unscripted = seam.captureAnnotations("idx-z",
                                                    "001",
                                                    "",
                                                    "wazuh.case",
                                                    until,
                                                    [&called](std::string_view, std::string)
                                                    {
                                                        called = true;
                                                        return true;
                                                    });
    EXPECT_EQ(End::Complete, unscripted.end);
    EXPECT_FALSE(called);
}

TEST(IndexerSyncSeamTest, AvailabilityFollowsTheSharedFlag)
{
    auto events = std::make_shared<ConnectorEvents>();
    FakeIndexerConnectorSync fake {events, "sync"};
    const IIndexerConnectorSync& seam = fake;

    EXPECT_TRUE(seam.isAvailable());
    events->m_syncAvailable.store(false);
    EXPECT_FALSE(seam.isAvailable());
}

TEST(IndexerSyncSeamTest, DestructionIsRecordedForTeardownOrdering)
{
    auto events = std::make_shared<ConnectorEvents>();
    {
        FakeIndexerConnectorSync fake {events, "sync"};
    }
    EXPECT_EQ(std::vector<std::string> {"sync"}, events->destroyed());
}
