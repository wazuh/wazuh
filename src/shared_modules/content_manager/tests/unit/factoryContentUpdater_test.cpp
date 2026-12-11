/*
 * Wazuh content manager - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "components/factoryContentUpdater.hpp"
#include "fakes/fakeIndexerQueryPort.hpp"
#include "gtest/gtest.h"
#include <memory>

using fakes::FakeIndexerQueryPort;
using fakes::MemoryTokenStore;
using fakes::RecordingSink;

namespace
{

    /// Drive one cycle and hand back the sort array the fetch actually sent.
    nlohmann::json capturedSort(const content_manager::TopicSpec& spec)
    {
        auto port = std::make_shared<FakeIndexerQueryPort>();
        port->state()->onSearchIndex = [](std::string_view, const nlohmann::json&)
        {
            return nlohmann::json {{"hits",
                                    {{"hits",
                                      nlohmann::json::array({nlohmann::json {{"_id", "consumer:1"},
                                                                             {"_source", {{"status", "ready"}}}}})}}}};
        };
        port->state()->onSearch = [](const auto&, std::size_t ordinal) -> nlohmann::json
        {
            if (ordinal == 0)
            {
                return nlohmann::json {{"hits",
                                        nlohmann::json::array({nlohmann::json {{"_id", "consumer:1"},
                                                                               {"_source", {{"status", "ready"}}}}})}};
            }
            return FakeIndexerQueryPort::emptyHits();
        };

        ConsumerGate::resetCache();

        auto cycle = FactoryContentUpdater::create(spec,
                                                   "topic",
                                                   std::make_shared<RecordingSink>(),
                                                   std::make_shared<MemoryTokenStore>(),
                                                   fakes::NEVER_STOP,
                                                   port);
        cycle->run({});

        // The data fetch is the LAST search, not a fixed index. How many precede it depends on the
        // configuration: with a consumer index there is an in-PIT readiness probe first, and without
        // one there is not — `PitSession::validateConsumerReady` returns Ready without querying
        // anything when validation is disabled. Indexing [1] therefore read past the end of the
        // very case this helper exists to cover.
        EXPECT_FALSE(port->state()->searches.empty());
        return port->state()->searches.empty() ? nlohmann::json {} : port->state()->searches.back().sort;
    }

    content_manager::TopicSpec cursorSpec()
    {
        content_manager::TopicSpec spec;
        spec.source.indices = {"data-index"};
        spec.readiness = content_manager::Readiness {".consumers", "consumer:1"};
        spec.detection = content_manager::CursorDetection {};
        return spec;
    }

} // namespace

TEST(FactoryContentUpdaterTest, InjectsUnmappedTypeOnNonMetafieldSortKeys)
{
    const auto sort = capturedSort(cursorSpec());

    // The whole reason this exists: with the consumer index inside the PIT, sorting on a field that
    // index does not map makes OpenSearch reject the SEARCH, not just skip the document. VD sorts
    // on `offset`; `.wazuh-cti-consumers` has `local_offset`.
    ASSERT_TRUE(sort.is_array());
    ASSERT_FALSE(sort.empty());
    EXPECT_EQ(sort[0].at("offset").at("order"), "asc");
    EXPECT_EQ(sort[0].at("offset").at("unmapped_type"), "long");

    // Metafields are mapped everywhere and are left exactly as configured.
    ASSERT_EQ(sort.size(), 2U);
    EXPECT_EQ(sort[1], (nlohmann::json {{"_id", "asc"}}));
}

TEST(FactoryContentUpdaterTest, InjectsUnmappedTypeWithoutAConsumerIndexToo)
{
    // A cold start leaves the cursor field unmapped in the data index itself, so the injection is
    // needed whether or not a consumer index joins the PIT.
    auto spec = cursorSpec();
    spec.readiness.reset();

    const auto sort = capturedSort(spec);

    ASSERT_TRUE(sort.is_array());
    // Documents without the cursor first: a resumed download (a range over the cursor) never returns them.
    EXPECT_EQ(sort[0],
              (nlohmann::json {{"offset", {{"order", "asc"}, {"unmapped_type", "long"}, {"missing", "_first"}}}}));
}

TEST(FactoryContentUpdaterTest, HonoursAConfiguredUnmappedType)
{
    auto spec = cursorSpec();
    spec.detection = content_manager::CursorDetection {"offset", "keyword"};

    const auto sort = capturedSort(spec);
    EXPECT_EQ(sort[0].at("offset").at("unmapped_type"), "keyword");
}

namespace
{

    content_manager::TopicSpec hashSpec(const std::string& tiebreakField = "document.id")
    {
        content_manager::TopicSpec spec;
        spec.source.indices = {"data-index"};
        content_manager::HashDetection hash;
        hash.probe = content_manager::QueryProbe {nlohmann::json {{"term", {{"space.name", "standard"}}}}};
        hash.tokenPointers = {"/space/hash/sha256"};
        hash.tiebreakField = tiebreakField;
        spec.detection = hash;
        return spec;
    }

    /// Drive one cycle of `spec` against a fake that answers the readiness check and finds a hash, so the cycle
    /// goes on to a full fetch. Returns every search the cycle sent.
    std::vector<FakeIndexerQueryPort::SearchCall> runCycle(const content_manager::TopicSpec& spec)
    {
        auto port = std::make_shared<FakeIndexerQueryPort>();
        port->state()->onSearchIndex = [](std::string_view, const nlohmann::json&)
        {
            return nlohmann::json {{"hits",
                                    {{"hits",
                                      nlohmann::json::array({nlohmann::json {{"_id", "consumer:1"},
                                                                             {"_source", {{"status", "ready"}}}}})}}}};
        };
        port->state()->onSearch = [](const auto& call, std::size_t) -> nlohmann::json
        {
            if (call.query.contains("ids"))
            {
                return nlohmann::json {{"hits",
                                        nlohmann::json::array({nlohmann::json {{"_id", "consumer:1"},
                                                                               {"_source", {{"status", "ready"}}}}})}};
            }
            if (call.query.dump().find("space.name") != std::string::npos)
            {
                return FakeIndexerQueryPort::hitsOf(nlohmann::json::array(
                    {nlohmann::json {{"_id", "policy"}, {"_source", {{"space", {{"hash", {{"sha256", "h1"}}}}}}}}}));
            }
            return FakeIndexerQueryPort::emptyHits();
        };

        ConsumerGate::resetCache();
        auto cycle = FactoryContentUpdater::create(spec,
                                                   "topic",
                                                   std::make_shared<RecordingSink>(),
                                                   std::make_shared<MemoryTokenStore>(),
                                                   fakes::NEVER_STOP,
                                                   port);
        cycle->run({});
        return port->state()->searches;
    }

} // namespace

TEST(FactoryContentUpdaterTest, HashDetectionSortsOnShardDocThenTiebreakField)
{
    // The sort is implied by the strategy (D2): `_shard_doc` identifies a document inside its index and the
    // tiebreak field tells apart the documents of different indices of the PIT, with no `_id` fielddata.
    const auto searches = runCycle(hashSpec());

    ASSERT_GE(searches.size(), 2U);
    const auto expected =
        nlohmann::json::parse(R"([{"_shard_doc":"asc"},{"document.id":{"order":"asc","unmapped_type":"keyword"}}])");
    EXPECT_EQ(searches.back().sort, expected);
}

TEST(FactoryContentUpdaterTest, HashDetectionHonoursAConfiguredTiebreakField)
{
    const auto searches = runCycle(hashSpec("x.id"));

    ASSERT_GE(searches.size(), 2U);
    const auto expected =
        nlohmann::json::parse(R"([{"_shard_doc":"asc"},{"x.id":{"order":"asc","unmapped_type":"keyword"}}])");
    // The probe is the search that carries the spec's probe query; the fetch is the last search.
    EXPECT_EQ(searches.back().sort, expected);
    bool probed = false;
    for (const auto& call : searches)
    {
        if (call.query.dump().find("space.name") != std::string::npos)
        {
            probed = true;
            EXPECT_EQ(call.sort, expected);
        }
    }
    EXPECT_TRUE(probed);
}

TEST(FactoryContentUpdaterTest, ConsumerCheckSortsOnDocOnly)
{
    const auto docOnly = nlohmann::json::parse(R"([{"_doc":"asc"}])");

    // A hash topic with readiness and a cursor topic with readiness: the check is an `ids` search of one
    // document, the first search of the cycle, and sorting it on `_id` would load the `_id` fielddata of every
    // index of the PIT.
    for (const auto& spec : {[]
                             {
                                 auto hash = hashSpec();
                                 hash.readiness = content_manager::Readiness {".consumers", "consumer:1"};
                                 return hash;
                             }(),
                             cursorSpec()})
    {
        const auto searches = runCycle(spec);
        ASSERT_FALSE(searches.empty());
        EXPECT_EQ(searches.front().query.at("ids").at("values").front(), "consumer:1");
        EXPECT_EQ(searches.front().sort, docOnly);
    }
}

TEST(FactoryContentUpdaterTest, ScopesTheDataQueryAwayFromTheConsumerIndex)
{
    auto port = std::make_shared<FakeIndexerQueryPort>();
    port->state()->onSearchIndex = [](std::string_view, const nlohmann::json&)
    {
        return nlohmann::json {
            {"hits",
             {{"hits",
               nlohmann::json::array({nlohmann::json {{"_id", "consumer:1"}, {"_source", {{"status", "ready"}}}}})}}}};
    };
    port->state()->onSearch = [](const auto&, std::size_t ordinal) -> nlohmann::json
    {
        if (ordinal == 0)
        {
            return nlohmann::json {
                {"hits",
                 nlohmann::json::array({nlohmann::json {{"_id", "consumer:1"}, {"_source", {{"status", "ready"}}}}})}};
        }
        return FakeIndexerQueryPort::emptyHits();
    };

    ConsumerGate::resetCache();
    auto cycle = FactoryContentUpdater::create(cursorSpec(),
                                               "topic",
                                               std::make_shared<RecordingSink>(),
                                               std::make_shared<MemoryTokenStore>(),
                                               fakes::NEVER_STOP,
                                               port);
    cycle->run({});

    // Last, not [1], for the same reason capturedSort() uses back(): how many searches precede the
    // data fetch is a property of the configuration, not a constant.
    ASSERT_FALSE(port->state()->searches.empty());
    const auto& query = port->state()->searches.back().query;
    EXPECT_EQ(query.at("bool").at("must").front(), (nlohmann::json {{"match_all", nlohmann::json::object()}}));
    EXPECT_EQ(query.at("bool").at("must_not").front().at("terms").at("_index"), nlohmann::json::array({".consumers"}));
}

TEST(FactoryContentUpdaterTest, ATopicWithoutReadinessSnapshotsTheDataIndicesOnly)
{
    // No readiness block means no gate (D2): the PIT must not pull the consumer index in, and no
    // pre-flight probe may run.
    auto spec = cursorSpec();
    spec.readiness.reset();

    auto port = std::make_shared<FakeIndexerQueryPort>();
    ConsumerGate::resetCache();
    auto cycle = FactoryContentUpdater::create(spec,
                                               "topic",
                                               std::make_shared<RecordingSink>(),
                                               std::make_shared<MemoryTokenStore>(),
                                               fakes::NEVER_STOP,
                                               port);
    cycle->run({});

    ASSERT_FALSE(port->state()->openedIndices.empty());
    EXPECT_EQ(port->state()->openedIndices.front(), (std::vector<std::string> {"data-index"}));
    EXPECT_TRUE(port->state()->indexSearches.empty());
}
