/*
 * Wazuh inventory sync server module - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "sync/sessionProcessor.hpp"

#include "common/jsonNestingDepth.hpp"
#include "common/metricNames.hpp"
#include "common/utf8.hpp"
#include "indexer/connectorFailure.hpp"
#include "inventory_sync_server.h"
#include "sync/caseStash.hpp"
#include "sync/fullSessionValidator.hpp"
#include "sync/stateIndexAllowlist.hpp"
#include "testIndexerConnectorFakes.hpp"
#include "testLogRecorder.hpp"
#include "testSessionBuilder.hpp"

#include "hashHelper.h"
#include "wazuhCommon.hpp"

#include <json.hpp>
#include <wazuh_metrics/manager.hpp>

#include <gtest/gtest.h>

#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <variant>
#include <vector>

using invsync::sync::ProcessOutcome;
using invsync::sync::SessionProcessor;
using invsync::sync::ValidatedSession;
using invsync::test::ConnectorEvents;
using invsync::test::FakeIndexerConnectorSync;
using invsync::test::SessionSpec;
using invsync::test::ValueSpec;

namespace
{
    constexpr auto CLUSTER {"test-cluster"};

    /// Owns the wire bytes the ValidatedSession points into, so both travel together.
    struct Prepared
    {
        std::string body;
        ValidatedSession session;
    };

    Prepared prepare(std::string body)
    {
        Prepared prepared {std::move(body), {}};
        auto result = invsync::sync::validateFullSession(prepared.body, "001", CLUSTER);
        auto* session = std::get_if<ValidatedSession>(&result);
        if (session == nullptr)
        {
            throw std::runtime_error {"test session failed validation: " +
                                      std::get<invsync::sync::ValidationFailure>(result).reason};
        }
        prepared.session = std::move(*session);
        return prepared;
    }

    std::string expectedSha1Hex(const std::string& concatenated)
    {
        Utils::HashData hash(Utils::HashType::Sha1);
        hash.update(concatenated.c_str(), concatenated.length());
        const auto digest {hash.hash()};
        return wazuh::hex_encode(digest.data(), digest.size());
    }

    nlohmann::json searchPage(const std::vector<std::string>& checksums)
    {
        nlohmann::json hits = nlohmann::json::array();
        for (const auto& checksum : checksums)
        {
            nlohmann::json hit;
            hit["_source"]["checksum"]["hash"]["sha1"] = checksum;
            hit["sort"] = nlohmann::json::array({checksum});
            hits.push_back(hit);
        }
        nlohmann::json page;
        page["hits"]["hits"] = hits;
        return page;
    }
} // namespace

class SessionProcessorTest : public ::testing::Test
{
protected:
    std::shared_ptr<ConnectorEvents> events {std::make_shared<ConnectorEvents>()};
    FakeIndexerConnectorSync connector {events, "sync"};
    SessionProcessor processor {CLUSTER};
};

TEST_F(SessionProcessorTest, StagesUpsertsAndDeletesWithTheHistoricalIdAndOverlay)
{
    ValueSpec versioned;
    versioned.id = "doc-1";
    versioned.version = 7;
    // The agent tries to impersonate: the overlay must clobber every wazuh.* field it sent.
    versioned.data = R"({"package":{"name":"vim"},"wazuh":{"agent":{"id":"999"},"cluster":{"name":"evil"}}})";

    ValueSpec unversioned;
    unversioned.id = "doc-2";
    unversioned.version = 0;

    ValueSpec deletion;
    deletion.operation = invsync::test::fb::Operation_Delete;
    deletion.id = "doc-3";

    const auto prepared =
        prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {versioned, unversioned, deletion}));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_TRUE(outcome.staged);

    const auto ops = events->syncOps();
    ASSERT_EQ(3U, ops.size());

    // Versioned upsert: 4-arg bulkIndex with the version in the last column.
    EXPECT_EQ("bulkIndex", std::get<0>(ops[0]));
    EXPECT_EQ("test-cluster_001_doc-1", std::get<1>(ops[0]));
    EXPECT_EQ("wazuh-states-inventory-packages", std::get<2>(ops[0]));
    EXPECT_EQ("7", std::get<4>(ops[0]));
    {
        const auto document = nlohmann::json::parse(std::get<3>(ops[0]));
        EXPECT_EQ("001", document["wazuh"]["agent"]["id"]) << "the overlay must defeat impersonation";
        EXPECT_EQ(CLUSTER, document["wazuh"]["cluster"]["name"]);
        EXPECT_EQ("agent-one", document["wazuh"]["agent"]["name"]);
        EXPECT_EQ("host-one", document["wazuh"]["agent"]["host"]["hostname"]);
        EXPECT_EQ("vim", document["package"]["name"]) << "the agent's own payload must survive";
    }

    // Unversioned upsert: 3-arg form (empty version column).
    EXPECT_EQ("bulkIndex", std::get<0>(ops[1]));
    EXPECT_EQ("test-cluster_001_doc-2", std::get<1>(ops[1]));
    EXPECT_EQ("", std::get<4>(ops[1]));

    EXPECT_EQ("bulkDelete", std::get<0>(ops[2]));
    EXPECT_EQ("test-cluster_001_doc-3", std::get<1>(ops[2]));

    // Without an explicit choice, the versioned write stores identical documents again.
    EXPECT_EQ(std::vector<invsync::indexer::UnchangedDocument> {invsync::indexer::UnchangedDocument::Write},
              events->unchangedModes());

    EXPECT_EQ(0, events->m_syncFlushes.load()) << "staging must not flush; the batch owns the flush";
}

TEST_F(SessionProcessorTest, TheUnchangedDocumentChoiceReachesEveryVersionedWrite)
{
    ValueSpec first;
    first.id = "doc-1";
    first.version = 3;
    ValueSpec second = first;
    second.id = "doc-2";
    ValueSpec unversioned;
    unversioned.id = "doc-3";

    const auto prepared = prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {first, second, unversioned}));
    const auto outcome = processor.stageBulk(prepared.session, connector, invsync::indexer::UnchangedDocument::Skip);

    EXPECT_EQ(200, outcome.status);
    ASSERT_EQ(3U, events->syncOps().size());
    // The unversioned value is a plain index operation, which has no choice to make.
    EXPECT_EQ((std::vector<invsync::indexer::UnchangedDocument> {invsync::indexer::UnchangedDocument::Skip,
                                                                 invsync::indexer::UnchangedDocument::Skip}),
              events->unchangedModes());
}

/**
 * The annotation belongs to the user and is written on the indexer side only: a body that carries `wazuh.case` reaches
 * the connector without it, so an agent cannot create a value that later upserts would keep. Nothing else of the
 * document changes: its other `wazuh` members get the overlay as usual, its own version survives and a null it carries
 * elsewhere stays. A value of any JSON type is removed (an object, a scalar, a null, an array), and a document
 * without the member is unchanged.
 */
TEST_F(SessionProcessorTest, AgentSuppliedCaseIsDropped)
{
    ValueSpec annotated;
    annotated.id = "doc-case";
    annotated.version = 3;
    annotated.data = R"({"package":{"name":"vim"},"state":{"document_version":3},)"
                     R"("wazuh":{"case":{"q7x":"open","n0de":{"k":[1,2]}},"agent":{"id":"999"}}})";

    ValueSpec scalar;
    scalar.id = "doc-scalar";
    scalar.data = R"({"package":{"name":"nano"},"wazuh":{"case":"open"}})";

    ValueSpec null;
    null.id = "doc-null";
    null.data = R"({"package":{"name":"sed","note":null},"wazuh":{"case":null}})";

    ValueSpec array;
    array.id = "doc-array";
    array.data = R"({"package":{"name":"awk"},"wazuh":{"case":[{"status":"open"}]}})";

    ValueSpec plain;
    plain.id = "doc-plain";
    plain.data = R"({"package":{"name":"less"}})";

    const auto prepared =
        prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {annotated, scalar, null, array, plain}));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_TRUE(outcome.staged);
    const auto ops = events->syncOps();
    ASSERT_EQ(5U, ops.size());
    EXPECT_EQ("3", std::get<4>(ops[0]));
    for (const auto& op : ops)
    {
        const auto document = nlohmann::json::parse(std::get<3>(op));
        EXPECT_FALSE(document["wazuh"].contains("case")) << "an agent's wazuh.case reached the connector: " << document;
        EXPECT_EQ("001", document["wazuh"]["agent"]["id"]) << "the overlay still applies";
        EXPECT_EQ(CLUSTER, document["wazuh"]["cluster"]["name"]);
    }
    const auto first = nlohmann::json::parse(std::get<3>(ops[0]));
    EXPECT_EQ(3, first["state"]["document_version"]);
    EXPECT_EQ("vim", first["package"]["name"]);
    const auto third = nlohmann::json::parse(std::get<3>(ops[2]));
    ASSERT_TRUE(third["package"].contains("note")) << "a null the agent sent elsewhere stays";
    EXPECT_TRUE(third["package"]["note"].is_null());
}

/**
 * `sync.docs.indexed` counts what was staged -- upserts and deletes alike -- when it is staged, before any indexer
 * result.
 */
TEST_F(SessionProcessorTest, SyncDocsIndexedCountsStaged)
{
    auto metrics = std::make_shared<wazuh::metrics::Manager>();
    const SessionProcessor counting {CLUSTER, metrics};
    ValueSpec first;
    first.id = "doc-1";
    ValueSpec second;
    second.id = "doc-2";
    second.version = 5;
    ValueSpec deletion;
    deletion.operation = invsync::test::fb::Operation_Delete;
    deletion.id = "doc-3";

    const auto prepared = prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {first, second, deletion}));
    const auto outcome = counting.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_TRUE(outcome.staged);
    EXPECT_EQ(3U, events->syncOps().size());
    EXPECT_EQ(0, events->m_syncFlushes.load()) << "counted at staging, with nothing flushed";
    EXPECT_EQ(3U, metrics->getOrCreateCounter(invsync::metrics::DOCS_INDEXED, "", "count")->get());
}

TEST_F(SessionProcessorTest, PerDocumentProblemsAreSkippedNotFailed)
{
    ValueSpec outsideAllowlist;
    outsideAllowlist.index = "alerts";
    ValueSpec vulnerabilitiesWrite;
    vulnerabilitiesWrite.index = "wazuh-states-vulnerabilities";
    ValueSpec emptyId;
    emptyId.id = "";
    ValueSpec badJson;
    badJson.id = "doc-bad";
    badJson.data = "{not json";
    ValueSpec nonObject;
    nonObject.id = "doc-arr";
    nonObject.data = "[1,2]";
    ValueSpec smuggling;
    smuggling.id = "doc-smuggle";
    smuggling.data = "{\"a\":1}\n{\"index\":{\"_index\":\"evil\"}}";
    // An Upsert with no 'data' field at all: nothing to index, and a null deref if unguarded.
    ValueSpec missingData;
    missingData.id = "doc-nodata";
    missingData.data = "";
    ValueSpec good;
    good.id = "doc-good";

    const auto prepared = prepare(invsync::test::buildSyncDataSession(
        SessionSpec {},
        {outsideAllowlist, vulnerabilitiesWrite, emptyId, badJson, nonObject, smuggling, missingData, good}));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_TRUE(outcome.staged);
    const auto ops = events->syncOps();
    ASSERT_EQ(1U, ops.size()) << "only the good document may reach the bulk";
    EXPECT_EQ("test-cluster_001_doc-good", std::get<1>(ops[0]));
}

/**
 * D29: a non-object value on the overlay's path made operator[] throw out of stageBulk(), and the
 * pipeline fails the worker's whole open batch on a throw -- the co-batched sessions of other agents
 * with it. The overlay now replaces such a value; the agent's other fields under wazuh.* survive.
 */
TEST_F(SessionProcessorTest, NonObjectValuesOnTheOverlayPathAreReplacedNotThrown)
{
    const std::vector<std::string> shapes {
        R"({"wazuh":"x"})",
        R"({"wazuh":[1]})",
        R"({"wazuh":{"agent":"x"}})",
        R"({"wazuh":{"agent":{"host":3}}})",
        R"({"wazuh":{"agent":{"host":{"os":true}}}})",
        R"({"wazuh":{"cluster":null}})",
    };
    std::vector<ValueSpec> values;
    for (std::size_t i = 0; i < shapes.size(); ++i)
    {
        ValueSpec value;
        value.id = "doc-" + std::to_string(i);
        value.data = shapes[i];
        values.push_back(value);
    }
    ValueSpec siblings;
    siblings.id = "doc-siblings";
    siblings.data = R"({"package":{"name":"vim"},"wazuh":{"schema":{"version":"1.0"},"agent":{"type":"endpoint"}}})";
    values.push_back(siblings);

    const auto prepared = prepare(invsync::test::buildSyncDataSession(SessionSpec {}, values));
    ProcessOutcome outcome;
    ASSERT_NO_THROW(outcome = processor.stageBulk(prepared.session, connector));

    EXPECT_EQ(200, outcome.status);
    EXPECT_TRUE(outcome.staged);
    const auto ops = events->syncOps();
    ASSERT_EQ(values.size(), ops.size()) << "every document must be staged, none skipped";
    for (const auto& op : ops)
    {
        const auto document = nlohmann::json::parse(std::get<3>(op));
        EXPECT_EQ("001", document["wazuh"]["agent"]["id"]) << std::get<1>(op);
        EXPECT_EQ("x86_64", document["wazuh"]["agent"]["host"]["architecture"]) << std::get<1>(op);
        EXPECT_EQ("Ubuntu", document["wazuh"]["agent"]["host"]["os"]["name"]) << std::get<1>(op);
        EXPECT_EQ(CLUSTER, document["wazuh"]["cluster"]["name"]) << std::get<1>(op);
    }

    const auto document = nlohmann::json::parse(std::get<3>(ops.back()));
    EXPECT_EQ("1.0", document["wazuh"]["schema"]["version"]) << "fields outside the overlay must survive";
    EXPECT_EQ("endpoint", document["wazuh"]["agent"]["type"]);
    EXPECT_EQ("vim", document["package"]["name"]);
}

/**
 * The indexer refuses an _id over 512 bytes, and one refused item fails the whole group commit -- the
 * co-batched sessions of other agents with it (D27). The limit applies to the BUILT _id, cluster and
 * padded agent included, and to deletes as much as to upserts.
 */
TEST_F(SessionProcessorTest, DocumentIdsOverTheIndexerLimitAreSkipped)
{
    const std::string prefix {"test-cluster_001_"};
    const std::size_t idAtTheLimit {512 - prefix.size()};

    ValueSpec atTheLimit;
    atTheLimit.id = std::string(idAtTheLimit, 'a');
    ValueSpec overTheLimit;
    overTheLimit.id = std::string(idAtTheLimit + 1, 'b');
    ValueSpec deleteOverTheLimit;
    deleteOverTheLimit.operation = invsync::schema::fb::Operation_Delete;
    deleteOverTheLimit.id = std::string(idAtTheLimit + 1, 'c');

    const auto prepared =
        prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {atTheLimit, overTheLimit, deleteOverTheLimit}));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_TRUE(outcome.staged);
    const auto ops = events->syncOps();
    ASSERT_EQ(1U, ops.size()) << "only the _id that fits may reach the bulk";
    EXPECT_EQ(prefix + atTheLimit.id, std::get<1>(ops[0]));
    EXPECT_EQ(512U, std::get<1>(ops[0]).size());
}

/**
 * D36: the id reaches the bulk action line escaped but not validated, and the indexer refuses a
 * request that is not UTF-8. Skipped like any other bad document, upsert or delete, so it never
 * reaches the group commit it would fail.
 */
TEST_F(SessionProcessorTest, DocumentIdsThatAreNotUtf8AreSkipped)
{
    ValueSpec valid;
    valid.id = "pkg-\xC3\xB1-1"; // U+00F1, two bytes
    ValueSpec stray;
    stray.id = "pkg-\xFF-2";
    ValueSpec deleteTruncated;
    deleteTruncated.operation = invsync::schema::fb::Operation_Delete;
    deleteTruncated.id = "pkg-\xE2\x82"; // a three-byte sequence cut short

    const auto prepared = prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {valid, stray, deleteTruncated}));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_TRUE(outcome.staged);
    const auto ops = events->syncOps();
    ASSERT_EQ(1U, ops.size()) << "only the id the indexer can parse may reach the bulk";
    EXPECT_EQ("test-cluster_001_" + valid.id, std::get<1>(ops[0]));
}

/// D36: the predicate is RFC 3629, the rule the indexer's parser applies.
TEST(Utf8Test, AcceptsWellFormedTextAndNothingElse)
{
    using invsync::common::isValidUtf8;
    using namespace std::string_view_literals;

    EXPECT_TRUE(isValidUtf8(""sv));
    EXPECT_TRUE(isValidUtf8("plain ascii"sv));
    EXPECT_TRUE(isValidUtf8("a\0b"sv)) << "a NUL is a code point, not an end";
    EXPECT_TRUE(isValidUtf8("\xC2\x80"sv)) << "U+0080, the first two-byte code point";
    EXPECT_TRUE(isValidUtf8("\xE0\xA0\x80"sv)) << "U+0800, the first three-byte code point";
    EXPECT_TRUE(isValidUtf8("\xED\x9F\xBF"sv)) << "U+D7FF, the last before the surrogates";
    EXPECT_TRUE(isValidUtf8("\xEE\x80\x80"sv)) << "U+E000, the first after them";
    EXPECT_TRUE(isValidUtf8("\xF0\x90\x80\x80"sv)) << "U+10000, the first four-byte code point";
    EXPECT_TRUE(isValidUtf8("\xF4\x8F\xBF\xBF"sv)) << "U+10FFFF, the last code point";

    EXPECT_FALSE(isValidUtf8("\x80"sv)) << "a continuation byte with no lead";
    EXPECT_FALSE(isValidUtf8("\xC0\xAF"sv)) << "overlong '/'";
    EXPECT_FALSE(isValidUtf8("\xC1\xBF"sv)) << "overlong";
    EXPECT_FALSE(isValidUtf8("\xE0\x9F\xBF"sv)) << "overlong three-byte form";
    EXPECT_FALSE(isValidUtf8("\xED\xA0\x80"sv)) << "U+D800, a surrogate";
    EXPECT_FALSE(isValidUtf8("\xF0\x8F\xBF\xBF"sv)) << "overlong four-byte form";
    EXPECT_FALSE(isValidUtf8("\xF4\x90\x80\x80"sv)) << "above U+10FFFF";
    EXPECT_FALSE(isValidUtf8("\xF5\x80\x80\x80"sv)) << "a lead byte that never occurs";
    EXPECT_FALSE(isValidUtf8("ab\xE2\x82"sv)) << "a sequence cut short at the end";
    EXPECT_FALSE(isValidUtf8("\xE2\x28\xA1"sv)) << "a lead followed by ASCII";
}

/**
 * dump() recurses once per level: a deep enough document would overflow the worker's stack and crash
 * the whole of modulesd (D24). The cap is checked on the raw bytes, so the deepest legal document is
 * still staged and one level more is skipped like any other bad document. The attack-sized one would
 * crash this test binary without the cap.
 */
TEST_F(SessionProcessorTest, DocumentsNestedPastTheLimitAreSkippedBeforeParsing)
{
    // The root object is one level; the rest is arrays under one field.
    const auto nested = [](std::size_t depth)
    {
        const std::size_t arrays = depth - 1;
        return R"({"a":)" + std::string(arrays, '[') + std::string(arrays, ']') + "}";
    };

    ValueSpec atTheLimit;
    atTheLimit.id = "doc-deepest";
    atTheLimit.data = nested(invsync::common::MAX_JSON_NESTING_DEPTH);
    ValueSpec overTheLimit;
    overTheLimit.id = "doc-over";
    overTheLimit.data = nested(invsync::common::MAX_JSON_NESTING_DEPTH + 1);
    ValueSpec attack;
    attack.id = "doc-attack";
    attack.data = nested(1'000'000);

    const auto prepared =
        prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {atTheLimit, overTheLimit, attack}));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_TRUE(outcome.staged);
    const auto ops = events->syncOps();
    ASSERT_EQ(1U, ops.size()) << "only the document within the limit may reach the bulk";
    EXPECT_EQ("test-cluster_001_doc-deepest", std::get<1>(ops[0]));
}

/**
 * The overlay binds the nested identity only. A dotted member name is a different key to nlohmann, so
 * it survives the merge, and the indexer expands it into a second value of the field the overlay just
 * bound. Documents whose dotted names reach wazuh.* are skipped; dotted names elsewhere and dots in
 * VALUES cannot reach it, and those documents are staged.
 */
TEST_F(SessionProcessorTest, DocumentsWithDottedNamesReachingWazuhAreSkipped)
{
    const std::vector<std::string> dotted {
        R"({"package":{"name":"vim"},"wazuh.agent.id":"002"})",
        R"({"package":{"name":"vim"},"wazuh":{"agent.id":"002"}})",
        R"({"package":{"name":"vim"},"wazuh.agent":{"id":"002"}})",
        R"({"package":{"name":"vim"},"wazuh.cluster.name":"other"})",
        R"({"package":{"name":"vim"},"wazuh":{"agent":{"host":{"x.y":1}}}})",
        "{\"package\":{\"name\":\"vim\"},\"wazuh\\u002eagent\\u002eid\":\"002\"}",
    };
    std::vector<ValueSpec> values;
    for (std::size_t i = 0; i < dotted.size(); ++i)
    {
        ValueSpec value;
        value.id = "doc-dotted-" + std::to_string(i);
        value.data = dotted[i];
        values.push_back(value);
    }
    ValueSpec dotsInValues;
    dotsInValues.id = "doc-good";
    dotsInValues.data = R"({"package":{"name":"libc6","version":"2.35-0ubuntu3.1"},"file":{"path":"/etc/a.conf"}})";
    values.push_back(dotsInValues);
    ValueSpec dottedOutsideWazuh;
    dottedOutsideWazuh.id = "doc-dotted-outside";
    // "wazuh\u0000x" is a 7-character root name, not `wazuh`: compared by length, it is not walked.
    dottedOutsideWazuh.data =
        "{\"package\":{\"name\":\"vim\",\"x.y\":1,\"list\":[{\"a.b\":1}]},\"wazuh\\u0000x\":{\"c.d\":1}}";
    values.push_back(dottedOutsideWazuh);

    const auto prepared = prepare(invsync::test::buildSyncDataSession(SessionSpec {}, values));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_TRUE(outcome.staged);
    const auto ops = events->syncOps();
    ASSERT_EQ(2U, ops.size()) << "only the documents whose dotted names cannot reach wazuh.* may reach the bulk";
    EXPECT_EQ("test-cluster_001_doc-good", std::get<1>(ops[0]));
    EXPECT_EQ("test-cluster_001_doc-dotted-outside", std::get<1>(ops[1]));
    for (const auto& op : ops)
    {
        const auto document = nlohmann::json::parse(std::get<3>(op));
        EXPECT_EQ("001", document["wazuh"]["agent"]["id"]) << std::get<1>(op);
    }
    // The allowed dotted names reach the bulk exactly as the agent sent them.
    const auto outside = nlohmann::json::parse(std::get<3>(ops[1]));
    EXPECT_EQ(1, outside["package"]["x.y"]);
    EXPECT_EQ(1, outside["package"]["list"][0]["a.b"]);
    EXPECT_EQ(1, outside[std::string("wazuh\0x", 7)]["c.d"]);
}

TEST_F(SessionProcessorTest, ASessionOfOnlyDottedDocumentsIsANoOp)
{
    ValueSpec forged;
    forged.id = "doc-forged";
    forged.data = R"({"package":{"name":"vim"},"wazuh.agent.id":"002"})";

    const auto prepared = prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {forged}));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_FALSE(outcome.staged);
    EXPECT_TRUE(events->syncOps().empty());
}

TEST_F(SessionProcessorTest, AnOutOfEnumOperationIs400WithNothingStaged)
{
    ValueSpec good;
    ValueSpec forged;
    forged.rawOperation = 7;

    // The good value comes FIRST: the pre-scan must reject before staging anything.
    const auto prepared = prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {good, forged}));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(400, outcome.status);
    EXPECT_FALSE(outcome.staged);
    EXPECT_TRUE(events->syncOps().empty()) << "a protocol error must not leave half a session staged";
}

TEST_F(SessionProcessorTest, AnAllSkippedSessionIsANoOp)
{
    ValueSpec skipped;
    skipped.index = "alerts";

    const auto prepared = prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {skipped}));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_FALSE(outcome.staged);
    EXPECT_NE(std::string::npos, outcome.body.find("noop"));
}

TEST_F(SessionProcessorTest, CleansDedupsFiltersAndFlushes)
{
    const auto prepared = prepare(invsync::test::buildCleansSession(
        SessionSpec {},
        {"wazuh-states-fim-files", "wazuh-states-fim-files", "alerts", "wazuh-states-vulnerabilities"}));
    const auto outcome = processor.executeImmediate(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_FALSE(outcome.staged);

    const auto ops = events->syncOps();
    ASSERT_EQ(2U, ops.size()) << "duplicates collapse, out-of-family indices are ignored";
    // std::set orders alphabetically: fim-files before vulnerabilities.
    EXPECT_EQ("deleteByQuery", std::get<0>(ops[0]));
    EXPECT_EQ("wazuh-states-fim-files", std::get<2>(ops[0]));
    EXPECT_EQ("001", std::get<1>(ops[0]));
    EXPECT_EQ(CLUSTER, std::get<3>(ops[0]));
    EXPECT_EQ("wazuh-states-vulnerabilities", std::get<2>(ops[1]))
        << "vulnerabilities is CLEANABLE (only writes are refused)";
    EXPECT_EQ(1, events->m_syncFlushes.load()) << "cleans flush before answering";
}

TEST_F(SessionProcessorTest, AllFilteredCleansIsANoOpWithoutTouchingTheIndexer)
{
    const auto prepared = prepare(invsync::test::buildCleansSession(SessionSpec {}, {"alerts", "whatever"}));
    const auto outcome = processor.executeImmediate(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_NE(std::string::npos, outcome.body.find("noop"));
    EXPECT_TRUE(events->syncOps().empty());
    EXPECT_EQ(0, events->m_syncFlushes.load());
}

TEST_F(SessionProcessorTest, ChecksumMatchIs200AndMismatchIs409)
{
    SessionSpec spec;
    spec.mode = invsync::test::fb::Mode_ModuleCheck;

    events->m_searchResponse = searchPage({"aaa", "bbb"});
    const auto expected = expectedSha1Hex("aaabbb");

    {
        const auto prepared =
            prepare(invsync::test::buildChecksumSession(spec, "wazuh-states-inventory-packages", expected));
        const auto outcome = processor.executeImmediate(prepared.session, connector);
        EXPECT_EQ(200, outcome.status) << outcome.body;
    }
    {
        const auto prepared =
            prepare(invsync::test::buildChecksumSession(spec, "wazuh-states-inventory-packages", "deadbeef"));
        const auto outcome = processor.executeImmediate(prepared.session, connector);
        EXPECT_EQ(409, outcome.status);
        EXPECT_NE(std::string::npos, outcome.body.find("checksum_mismatch"));
    }
}

TEST_F(SessionProcessorTest, ChecksumPaginatesWithSearchAfter)
{
    SessionSpec spec;
    spec.mode = invsync::test::fb::Mode_ModuleCheck;

    // A full first page (1000 hits) forces a second query; the second page closes the loop.
    std::vector<std::string> firstPage;
    std::string concatenated;
    for (int i = 0; i < 1000; ++i)
    {
        auto checksum = "c" + std::to_string(10000 + i);
        concatenated += checksum;
        firstPage.push_back(std::move(checksum));
    }
    concatenated += "zz";
    events->m_searchResponses.push_back(searchPage(firstPage));
    events->m_searchResponses.push_back(searchPage({"zz"}));

    const auto prepared = prepare(
        invsync::test::buildChecksumSession(spec, "wazuh-states-inventory-packages", expectedSha1Hex(concatenated)));
    const auto outcome = processor.executeImmediate(prepared.session, connector);

    EXPECT_EQ(200, outcome.status) << outcome.body;

    const auto ops = events->syncOps();
    ASSERT_EQ(2U, ops.size());
    EXPECT_EQ("executeSearchQuery", std::get<0>(ops[0]));
    {
        const auto firstQuery = nlohmann::json::parse(std::get<3>(ops[0]));
        EXPECT_FALSE(firstQuery.contains("search_after"));
        EXPECT_EQ("001", firstQuery["query"]["bool"]["must"][0]["term"]["wazuh.agent.id"]);
    }
    {
        const auto secondQuery = nlohmann::json::parse(std::get<3>(ops[1]));
        ASSERT_TRUE(secondQuery.contains("search_after")) << "page 2 must resume after page 1's last sort key";
        EXPECT_EQ("c10999", secondQuery["search_after"][0]);
    }
}

TEST_F(SessionProcessorTest, MetadataAndGroupModesRunOneScopedUpdateByQuery)
{
    struct Case
    {
        invsync::test::fb::Mode mode;
        const char* mustContain;    // a fragment that identifies the script family
        const char* mustNotContain; // what the sibling family has and this one must not
    };
    // Both deltas compare before writing, exactly like their checks, so only the version stamp
    // separates the families now.
    const Case cases[] = {
        {invsync::test::fb::Mode_MetadataDelta, "state.document_version = params.globalVersion", nullptr},
        {invsync::test::fb::Mode_GroupDelta, "state.document_version = params.globalVersion", nullptr},
        {invsync::test::fb::Mode_MetadataCheck, "needsUpdate", "params.timestamp"},
        {invsync::test::fb::Mode_GroupCheck, "needsUpdate", "params.timestamp"},
    };

    for (const auto& testCase : cases)
    {
        auto localEvents = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync localConnector {localEvents, "sync"};

        SessionSpec spec;
        spec.mode = testCase.mode;
        spec.indices = {"wazuh-states-inventory-packages", "alerts"}; // the second must be filtered

        const auto prepared = prepare(invsync::test::buildBareSession(spec));
        const auto outcome = processor.executeImmediate(prepared.session, localConnector);

        EXPECT_EQ(200, outcome.status) << "mode " << static_cast<int>(testCase.mode);

        const auto ops = localEvents->syncOps();
        ASSERT_EQ(1U, ops.size());
        EXPECT_EQ("executeUpdateByQuery", std::get<0>(ops[0]));
        EXPECT_EQ("wazuh-states-inventory-packages", std::get<2>(ops[0])) << "out-of-family indices filtered";

        const auto query = nlohmann::json::parse(std::get<3>(ops[0]));
        EXPECT_EQ("001", query["query"]["bool"]["must"][0]["term"]["wazuh.agent.id"]);
        // addClusterScope appended the manager's cluster as a second must clause.
        EXPECT_EQ(CLUSTER, query["query"]["bool"]["must"][1]["term"]["wazuh.cluster.name"]);
        const auto script = query["script"]["source"].get<std::string>();
        EXPECT_NE(std::string::npos, script.find(testCase.mustContain)) << script;
        if (testCase.mustNotContain != nullptr)
        {
            EXPECT_EQ(std::string::npos, script.find(testCase.mustNotContain)) << script;
        }
    }
}

TEST_F(SessionProcessorTest, BothDeltasCompareBeforeTheyWrite)
{
    // Both deltas match `lte` and decide in the script, so a retry rewrites nothing the previous
    // attempt applied while a document already at this version is still repaired if it drifted.
    const struct
    {
        invsync::test::fb::Mode mode;
        const char* writes;
    } cases[] = {
        {invsync::test::fb::Mode_MetadataDelta, "wazuh.agent.host.hostname = params.hostname"},
        {invsync::test::fb::Mode_GroupDelta, "wazuh.agent.groups = params.groups"},
    };

    for (const auto& testCase : cases)
    {
        auto localEvents = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync localConnector {localEvents, "sync"};

        SessionSpec spec;
        spec.mode = testCase.mode;
        spec.indices = {"wazuh-states-inventory-packages"};

        const auto prepared = prepare(invsync::test::buildBareSession(spec));
        ASSERT_EQ(200, processor.executeImmediate(prepared.session, localConnector).status);

        const auto ops = localEvents->syncOps();
        ASSERT_EQ(1U, ops.size());
        const auto query = nlohmann::json::parse(std::get<3>(ops[0]));
        const auto mode = static_cast<int>(testCase.mode);

        const auto& range = query["query"]["bool"]["should"][1]["range"]["state.document_version"];
        EXPECT_TRUE(range.contains("lte")) << "mode " << mode << ": " << range.dump();

        const auto script = query["script"]["source"].get<std::string>();
        EXPECT_NE(std::string::npos, script.find("ctx.op = 'noop'")) << "mode " << mode << ": " << script;
        EXPECT_NE(std::string::npos, script.find(testCase.writes)) << "mode " << mode << ": " << script;
        EXPECT_NE(std::string::npos, script.find("state.modified_at = params.timestamp")) << script;
    }
}

TEST_F(SessionProcessorTest, MetadataWithOnlyOutOfFamilyIndicesIsANoOp)
{
    SessionSpec spec;
    spec.mode = invsync::test::fb::Mode_MetadataDelta;
    spec.indices = {"alerts"};

    const auto prepared = prepare(invsync::test::buildBareSession(spec));
    const auto outcome = processor.executeImmediate(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_NE(std::string::npos, outcome.body.find("noop"));
    EXPECT_TRUE(events->syncOps().empty());
}

TEST_F(SessionProcessorTest, ChecksumRefusalOnALaterPagePropagates)
{
    SessionSpec spec;
    spec.mode = invsync::test::fb::Mode_ModuleCheck;

    // A full first page forces a second query; the indexer refuses that one.
    std::vector<std::string> firstPage;
    for (int i = 0; i < 1000; ++i)
    {
        firstPage.push_back("c" + std::to_string(10000 + i));
    }
    events->m_searchResponses.push_back(searchPage(firstPage));
    {
        std::lock_guard<std::mutex> lock(events->m_mutex);
        events->m_syncThrowOn = "executeSearchQuery";
        events->m_syncThrowSkip = 1;
        events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::Unavailable;
    }

    const auto prepared =
        prepare(invsync::test::buildChecksumSession(spec, "wazuh-states-inventory-packages", "deadbeef"));
    try
    {
        const auto outcome = processor.executeImmediate(prepared.session, connector);
        FAIL() << "a refused page must not produce a verdict, got " << outcome.status << " " << outcome.body;
    }
    catch (const invsync::indexer::ConnectorError& e)
    {
        EXPECT_EQ(invsync::indexer::ConnectorError::Cause::Unavailable, e.cause());
    }

    EXPECT_EQ(1U, events->syncOps().size()) << "only the first page was read";
}

namespace
{
    constexpr auto PACKAGES {"wazuh-states-inventory-packages"};
    constexpr auto SYSTEM {"wazuh-states-inventory-system"};
    constexpr auto HOTFIXES {"wazuh-states-inventory-hotfixes"};

    void seedStash(invsync::sync::CaseStash& stash,
                   const std::string& agentId,
                   const std::string& index,
                   const std::string& id)
    {
        auto walk = stash.beginCapture(agentId, index);
        ASSERT_EQ(invsync::sync::CaseStash::AddResult::Kept, walk.add(id, R"({"status":"closed"})"));
        stash.publish(std::move(walk));
    }

    /// The deletion's target ("001") in three indices, and another agent as the control.
    std::shared_ptr<invsync::sync::CaseStash> seededForDeletion()
    {
        auto stash = std::make_shared<invsync::sync::CaseStash>();
        seedStash(*stash, "001", PACKAGES, "test-cluster_001_doc-1");
        seedStash(*stash, "001", SYSTEM, "test-cluster_001_doc-2");
        seedStash(*stash, "001", HOTFIXES, "test-cluster_001_doc-3");
        seedStash(*stash, "002", PACKAGES, "test-cluster_002_doc-1");
        return stash;
    }

    bool targetGone(const invsync::sync::CaseStash& stash)
    {
        return !stash.find("001", PACKAGES, "test-cluster_001_doc-1") &&
               !stash.find("001", SYSTEM, "test-cluster_001_doc-2") &&
               !stash.find("001", HOTFIXES, "test-cluster_001_doc-3");
    }

    bool controlKept(const invsync::sync::CaseStash& stash)
    {
        return stash.find("002", PACKAGES, "test-cluster_002_doc-1").has_value();
    }

    std::string deleteBody()
    {
        ValueSpec deletion;
        deletion.operation = invsync::test::fb::Operation_Delete;
        deletion.id = "doc-3";
        return invsync::test::buildSyncDataSession(SessionSpec {}, {deletion});
    }
} // namespace

TEST(SessionProcessorStash, StagedDeleteDropsEntry)
{
    const std::string elementId {"test-cluster_001_doc-3"};
    auto events = std::make_shared<ConnectorEvents>();
    FakeIndexerConnectorSync connector {events, "sync"};
    auto stash = std::make_shared<invsync::sync::CaseStash>();
    seedStash(*stash, "001", PACKAGES, elementId);
    seedStash(*stash, "001", SYSTEM, elementId);   // the same _id under another index
    seedStash(*stash, "002", PACKAGES, elementId); // and under another agent
    SessionProcessor processor {CLUSTER, nullptr, 0, stash};

    std::optional<bool> goneAtEntry;
    std::optional<bool> controlsAtEntry;
    events->m_entryHook = [&](const std::string& op)
    {
        if (op == "bulkDelete" && !goneAtEntry)
        {
            goneAtEntry = !stash->find("001", PACKAGES, elementId).has_value();
            controlsAtEntry = stash->find("001", SYSTEM, elementId).has_value() &&
                              stash->find("002", PACKAGES, elementId).has_value();
        }
    };
    {
        std::lock_guard<std::mutex> lock(events->m_mutex);
        events->m_syncThrowOn = "bulkDelete";
    }

    const auto prepared = prepare(deleteBody());
    EXPECT_THROW(processor.stageBulk(prepared.session, connector), std::runtime_error);

    ASSERT_TRUE(goneAtEntry.has_value()) << "the delete never reached the connector";
    EXPECT_TRUE(*goneAtEntry) << "the entry must be gone before the delete is staged";
    EXPECT_TRUE(*controlsAtEntry);
    EXPECT_TRUE(stash->find("001", SYSTEM, elementId).has_value());
    EXPECT_TRUE(stash->find("002", PACKAGES, elementId).has_value());
}

TEST(SessionProcessorStash, UpsertKeepsTheEntry)
{
    const std::string elementId {"test-cluster_001_doc-3"};
    for (const std::uint64_t version : {std::uint64_t {0}, std::uint64_t {7}})
    {
        SCOPED_TRACE(version == 0 ? "plain upsert" : "versioned upsert");
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync"};
        auto stash = std::make_shared<invsync::sync::CaseStash>();
        seedStash(*stash, "001", PACKAGES, elementId);
        const auto before = stash->find("001", PACKAGES, elementId);
        ASSERT_TRUE(before.has_value());
        SessionProcessor processor {CLUSTER, nullptr, 0, stash};

        ValueSpec upsert;
        upsert.id = "doc-3";
        upsert.version = version;
        const auto prepared = prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {upsert}));
        processor.stageBulk(prepared.session, connector);

        const auto ops = events->syncOps();
        ASSERT_EQ(1U, ops.size());
        EXPECT_EQ("bulkIndex", std::get<0>(ops[0]));
        EXPECT_EQ(elementId, std::get<1>(ops[0]));
        EXPECT_EQ(version == 0 ? std::string {} : std::to_string(version), std::get<4>(ops[0]));

        const auto after = stash->find("001", PACKAGES, elementId);
        ASSERT_TRUE(after.has_value()) << "an upsert keeps the stored annotation, so it keeps the entry";
        EXPECT_EQ(before->value, after->value);
        EXPECT_EQ(before->generation, after->generation);
    }
}

TEST(SessionProcessorStash, DeleteAgentDropsEntriesFirst)
{
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds {10};

    {
        SCOPED_TRACE("by id, with the agent-state writer already gone");
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync"};
        auto stash = seededForDeletion();
        SessionProcessor processor {CLUSTER, nullptr, 0, stash};
        invsync::sync::AgentDeletionDeps deletion;
        deletion.byId = true;
        deletion.agentState = std::make_shared<invsync::test::FakeWriter>(); // expires at once

        EXPECT_THROW(processor.executeDeleteAgent("001", connector, deletion, until), invsync::indexer::ConnectorError);
        EXPECT_TRUE(targetGone(*stash));
        EXPECT_TRUE(controlKept(*stash));
        EXPECT_TRUE(events->syncOps().empty());
    }

    {
        SCOPED_TRACE("by id, with a live writer");
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync"};
        auto stash = seededForDeletion();
        SessionProcessor processor {CLUSTER, nullptr, 0, stash};
        auto writer = std::make_shared<invsync::test::FakeWriter>();
        std::optional<bool> goneAtCancel;
        std::optional<bool> controlAtCancel;
        writer->onCancel(
            [&](std::string_view)
            {
                if (!goneAtCancel)
                {
                    goneAtCancel = targetGone(*stash);
                    controlAtCancel = controlKept(*stash);
                }
            });
        invsync::sync::AgentDeletionDeps deletion;
        deletion.byId = true;
        deletion.agentState = writer;

        // The fake's Group refuses every add, so the deletion fails right after the first cancel().
        EXPECT_THROW(processor.executeDeleteAgent("001", connector, deletion, until), invsync::indexer::ConnectorError);
        ASSERT_TRUE(goneAtCancel.has_value()) << "the deletion never reached the writer";
        EXPECT_TRUE(*goneAtCancel);
        EXPECT_TRUE(*controlAtCancel);
        EXPECT_TRUE(controlKept(*stash));
    }

    {
        SCOPED_TRACE("by query, failing");
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync"};
        auto stash = seededForDeletion();
        SessionProcessor processor {CLUSTER, nullptr, 0, stash};
        std::optional<bool> goneAtEntry;
        std::optional<bool> controlAtEntry;
        events->m_entryHook = [&](const std::string& op)
        {
            if (op == "deleteByQuery" && !goneAtEntry)
            {
                goneAtEntry = targetGone(*stash);
                controlAtEntry = controlKept(*stash);
            }
        };
        {
            std::lock_guard<std::mutex> lock(events->m_mutex);
            events->m_syncThrowOn = "deleteByQuery";
        }

        EXPECT_THROW(processor.executeDeleteAgent("001", connector), std::runtime_error);
        ASSERT_TRUE(goneAtEntry.has_value()) << "the deletion never reached the by-query";
        EXPECT_TRUE(*goneAtEntry);
        EXPECT_TRUE(*controlAtEntry);
        EXPECT_TRUE(controlKept(*stash));
    }
}

TEST(SessionProcessorStash, NoStashIsTodaysBehaviour)
{
    using Ops = std::vector<std::tuple<std::string, std::string, std::string, std::string, std::string>>;
    const auto run = [](std::shared_ptr<invsync::sync::CaseStash> stash)
    {
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync"};
        SessionProcessor processor {CLUSTER, nullptr, 0, std::move(stash)};

        const auto prepared = prepare(deleteBody());
        const auto staged = processor.stageBulk(prepared.session, connector);
        EXPECT_EQ(200, staged.status);
        EXPECT_TRUE(staged.staged);
        const auto deleted = processor.executeDeleteAgent("001", connector);
        EXPECT_EQ(200, deleted.status);
        return std::make_pair(events->syncOps(), events->m_syncFlushes.load());
    };

    const auto [withoutStash, flushesWithout] = run(nullptr);
    const Ops expected {
        {"bulkDelete", "test-cluster_001_doc-3", PACKAGES, "", ""},
        {"deleteByQuery", "001", std::string {invsync::sync::AGENT_DELETION_SCOPE_BY_QUERY[0]}, CLUSTER, ""}};
    EXPECT_EQ(expected, withoutStash);
    EXPECT_EQ(1, flushesWithout);

    const auto [withStash, flushesWith] = run(seededForDeletion());
    EXPECT_EQ(withoutStash, withStash) << "the stash changes no connector call";
    EXPECT_EQ(flushesWithout, flushesWith);
}

// ---- Cleans that capture wazuh.case into the stash before deleting ------------------------------------------------

namespace
{
    using End = invsync::indexer::CaptureResult::End;
    using CaptureScript = ConnectorEvents::CaptureScript;
    using invsync::sync::CaseStash;
    using invsync::test::LogRecorder;
    using SteadyClock = std::chrono::steady_clock;

    constexpr auto VULNERABILITIES {"wazuh-states-vulnerabilities"};

    /// Log::LOGLEVEL_WARNING and Log::LOGLEVEL_DEBUG: loggerHelper.h cannot be included here, its sink is private to
    /// the module's library.
    constexpr int LEVEL_WARNING {2};
    constexpr int LEVEL_DEBUG {0};

    /// The module's log sink is assigned once per process, by the first inventory_sync_server_start(): one start
    /// and stop on fakes makes sure this suite sees what the processor logs, whatever ran before it.
    void installLogRecorder()
    {
        static std::once_flag once;
        std::call_once(once,
                       []
                       {
                           const auto events = invsync::test::installAlwaysAvailableFakeIndexers();
                           inventory_sync_server_config_t config {};
                           std::snprintf(config.cluster_name, sizeof(config.cluster_name), "%s", CLUSTER);
                           const auto path = "/tmp/isproc_" + std::to_string(::getpid()) + ".sock";
                           std::snprintf(config.socket_path, sizeof(config.socket_path), "%s", path.c_str());
                           config.io_threads = 1;
                           config.drain_timeout = 1;
                           config.sync_workers = 1;
                           if (inventory_sync_server_start(invsync::test::testLogCallback, &config) == 0)
                           {
                               LogRecorder::waitForMessageContaining("listening on");
                               inventory_sync_server_stop();
                           }
                           invsync::test::resetIndexerConnectorFactoriesToProduction();
                       });
    }

    Prepared prepareFor(std::string body, const std::string& agentId)
    {
        Prepared prepared {std::move(body), {}};
        auto result = invsync::sync::validateFullSession(prepared.body, agentId, CLUSTER);
        auto* session = std::get_if<ValidatedSession>(&result);
        if (session == nullptr)
        {
            throw std::runtime_error {"test session failed validation"};
        }
        prepared.session = std::move(*session);
        return prepared;
    }

    std::string cleansOf(const std::vector<std::string>& indices, const std::string& agentId = "001")
    {
        SessionSpec spec;
        spec.agentId = agentId;
        return invsync::test::buildCleansSession(spec, indices);
    }

    /// A stash clock that throws once armed: Walk::add() and beginCapture() read it.
    struct ArmedClock
    {
        std::shared_ptr<std::atomic<bool>> armed {std::make_shared<std::atomic<bool>>(false)};

        CaseStash::Clock clock() const
        {
            return [armed = armed]
            {
                if (armed->load())
                {
                    throw std::runtime_error {"the stash clock failed"};
                }
                return SteadyClock::now();
            };
        }
    };

    /// A gauge that throws on every write, to prove the telemetry never changes a clean's outcome.
    class ThrowingGauge final : public wazuh::metrics::IGaugeInt
    {
    public:
        const std::string& name() const override
        {
            return m_name;
        }
        wazuh::metrics::MetricType type() const override
        {
            return wazuh::metrics::MetricType::GAUGE_INT;
        }
        bool isEnabled() const override
        {
            return true;
        }
        void enable() override {}
        void disable() override {}
        void reset() override {}
        double value() const override
        {
            return 0;
        }
        void set(int64_t) override
        {
            throw std::runtime_error {"gauge failure"};
        }
        void add(int64_t) override
        {
            throw std::runtime_error {"gauge failure"};
        }
        void sub(int64_t) override
        {
            throw std::runtime_error {"gauge failure"};
        }
        int64_t get() const override
        {
            return 0;
        }

    private:
        std::string m_name {"throwing"};
    };

    /// A real manager whose gauges throw.
    class ThrowingGaugeManager final : public wazuh::metrics::IManager
    {
    public:
        /// @param only When set, only the gauge of that name throws; the others are the real manager's.
        explicit ThrowingGaugeManager(std::string only = {})
            : m_only {std::move(only)}
        {
        }

        std::shared_ptr<wazuh::metrics::IGaugeInt> realGauge(const std::string& name)
        {
            return m_real.getOrCreateGaugeInt(name, "", "");
        }

        std::shared_ptr<wazuh::metrics::ICounter>
        getOrCreateCounter(const std::string& name, const std::string& description, const std::string& unit) override
        {
            return m_real.getOrCreateCounter(name, description, unit);
        }
        std::shared_ptr<wazuh::metrics::IGaugeInt>
        getOrCreateGaugeInt(const std::string& name, const std::string& description, const std::string& unit) override
        {
            if (m_only.empty() || name == m_only)
            {
                return std::make_shared<ThrowingGauge>();
            }
            return m_real.getOrCreateGaugeInt(name, description, unit);
        }
        std::shared_ptr<wazuh::metrics::IHistogram>
        getOrCreateHistogram(const std::string& name, const std::string& description, const std::string& unit) override
        {
            return m_real.getOrCreateHistogram(name, description, unit);
        }
        void registerPullMetric(const std::string& name,
                                std::function<uint64_t()> getter,
                                const std::string& description,
                                const std::string& unit) override
        {
            m_real.registerPullMetric(name, std::move(getter), description, unit);
        }
        void registerPullMetricDouble(const std::string& name,
                                      std::function<double()> getter,
                                      const std::string& description,
                                      const std::string& unit) override
        {
            m_real.registerPullMetricDouble(name, std::move(getter), description, unit);
        }
        std::shared_ptr<wazuh::metrics::IMetric> get(const std::string& name) const override
        {
            return m_real.get(name);
        }
        Metadata getMetadata(const std::string& name) const override
        {
            return m_real.getMetadata(name);
        }
        bool exists(const std::string& name) const override
        {
            return m_real.exists(name);
        }
        std::vector<std::string> getAllNames() const override
        {
            return m_real.getAllNames();
        }
        size_t count() const override
        {
            return m_real.count();
        }
        void enableAll() override
        {
            m_real.enableAll();
        }
        void disableAll() override
        {
            m_real.disableAll();
        }
        bool isEnabled() const override
        {
            return m_real.isEnabled();
        }
        void clear() override
        {
            m_real.clear();
        }

    private:
        std::string m_only;
        wazuh::metrics::Manager m_real;
    };

    /// Joins @p threads on every exit of the scope, a failed assertion included, after @p open lets them finish.
    class JoinOnExit final
    {
    public:
        JoinOnExit(std::vector<std::thread*> threads, std::function<void()> open = {})
            : m_threads {std::move(threads)}
            , m_open {std::move(open)}
        {
        }
        JoinOnExit(const JoinOnExit&) = delete;
        JoinOnExit& operator=(const JoinOnExit&) = delete;
        ~JoinOnExit()
        {
            if (m_open)
            {
                m_open();
            }
            for (auto* thread : m_threads)
            {
                if (thread->joinable())
                {
                    thread->join();
                }
            }
        }

    private:
        std::vector<std::thread*> m_threads;
        std::function<void()> m_open;
    };
} // namespace

class SessionProcessorCleans : public ::testing::Test
{
protected:
    void SetUp() override
    {
        installLogRecorder();
        LogRecorder::clear();
    }

    /// Runs a clean of @p indices for agent 001 through `processor`.
    ProcessOutcome clean(const std::vector<std::string>& indices)
    {
        const auto prepared = prepare(cleansOf(indices));
        return processor->executeImmediate(prepared.session, connector);
    }

    /// The error a clean of @p indices throws (empty when it does not).
    std::string cleanError(const std::vector<std::string>& indices,
                           std::optional<invsync::indexer::ConnectorError::Cause>* cause = nullptr)
    {
        try
        {
            clean(indices);
        }
        catch (const invsync::indexer::ConnectorError& error)
        {
            if (cause != nullptr)
            {
                *cause = error.cause();
            }
            return error.what();
        }
        catch (const std::exception& error)
        {
            return error.what();
        }
        return {};
    }

    void seed(const std::string& index, const std::string& id, const std::string& value = R"({"old":true})")
    {
        auto walk = stash->beginCapture("001", index);
        ASSERT_EQ(CaseStash::AddResult::Kept, walk.add(id, value));
        stash->publish(std::move(walk));
    }

    std::optional<std::string> valueOf(const std::string& index, const std::string& id, const char* agent = "001")
    {
        const auto found = stash->find(agent, index, id);
        return found ? std::optional<std::string> {found->value} : std::nullopt;
    }

    std::uint64_t counter(const char* name)
    {
        return metrics->getOrCreateCounter(name, "", "count")->get();
    }

    std::uint64_t durationSamples()
    {
        const auto metric = std::dynamic_pointer_cast<wazuh::metrics::IHistogram>(
            metrics->get(invsync::metrics::CASE_STASH_CAPTURE_DURATION));
        return metric ? metric->snapshot().count : 0;
    }

    std::uint64_t durationSum()
    {
        const auto metric = std::dynamic_pointer_cast<wazuh::metrics::IHistogram>(
            metrics->get(invsync::metrics::CASE_STASH_CAPTURE_DURATION));
        return metric ? metric->snapshot().sum : 0;
    }

    std::int64_t gauge(const char* name)
    {
        return metrics->getOrCreateGaugeInt(name, "", "")->get();
    }

    void spoilGauges()
    {
        for (const auto* name : {invsync::metrics::CASE_STASH_ENTRIES,
                                 invsync::metrics::CASE_STASH_BYTES,
                                 invsync::metrics::CASE_STASH_EXPIRED})
        {
            metrics->getOrCreateGaugeInt(name, "", "")->set(-7);
        }
    }

    void expectGaugesMatchTheStash()
    {
        const auto stats = stash->stats();
        EXPECT_EQ(static_cast<std::int64_t>(stats.entries), gauge(invsync::metrics::CASE_STASH_ENTRIES));
        EXPECT_EQ(static_cast<std::int64_t>(stats.bytes), gauge(invsync::metrics::CASE_STASH_BYTES));
        EXPECT_EQ(static_cast<std::int64_t>(stats.expired), gauge(invsync::metrics::CASE_STASH_EXPIRED));
    }

    /// Indices of the delete attempts, in order.
    std::vector<std::string> deletedIndices()
    {
        std::vector<std::string> indices;
        for (const auto& attempt : events->deleteAttempts())
        {
            indices.push_back(attempt.index);
        }
        return indices;
    }

    std::vector<std::string> capturedIndices()
    {
        std::vector<std::string> indices;
        for (const auto& capture : events->captures())
        {
            indices.push_back(capture.index);
        }
        return indices;
    }

    /// Runs @p check at the entry of the n-th delete (0-based), with that index.
    void atDeleteEntry(std::function<void(std::size_t)> check)
    {
        auto calls = std::make_shared<std::size_t>(0);
        events->m_entryHook = [calls, check = std::move(check)](const std::string& op)
        {
            if (op == "deleteByQuery")
            {
                check((*calls)++);
            }
        };
    }

    void useStash(std::shared_ptr<CaseStash> replacement)
    {
        stash = std::move(replacement);
        processor = std::make_unique<SessionProcessor>(CLUSTER, metrics, 0, stash);
    }

    std::shared_ptr<ConnectorEvents> events {std::make_shared<ConnectorEvents>()};
    FakeIndexerConnectorSync connector {events, "sync", "w0"};
    std::shared_ptr<wazuh::metrics::Manager> metrics {std::make_shared<wazuh::metrics::Manager>()};
    std::shared_ptr<CaseStash> stash {std::make_shared<CaseStash>()};
    std::unique_ptr<SessionProcessor> processor {std::make_unique<SessionProcessor>(CLUSTER, metrics, 0, stash)};

    // Set order: hotfixes, packages, system.
    const std::vector<std::string> threeIndices {HOTFIXES, PACKAGES, SYSTEM};
};

/// Per index, in set order: capture, invalidate, delete, publish. The carried entries of a complete capture are kept,
/// the walk's values are invisible at the delete's entry and visible after; one deadline for every delete, the
/// captures stop at its half.
TEST_F(SessionProcessorCleans, CapturesInvalidatesDeletesThenPublishes)
{
    for (const auto& index : threeIndices)
    {
        seed(index, "carried-" + index);
        events->scriptCapture(index, {End::Complete, {{"new-" + index, R"({"fresh":1})"}}, {}, {}});
    }
    std::vector<std::pair<bool, bool>> atEntry; // (carried found, new found)
    atDeleteEntry(
        [&](std::size_t n)
        {
            const auto& index = threeIndices.at(n);
            atEntry.emplace_back(valueOf(index, "carried-" + index).has_value(),
                                 valueOf(index, "new-" + index).has_value());
        });
    const auto before = SteadyClock::now();
    const auto outcome = clean(threeIndices);
    EXPECT_EQ(200, outcome.status) << outcome.body;

    ASSERT_EQ(3U, atEntry.size());
    for (std::size_t n = 0; n < 3; ++n)
    {
        EXPECT_TRUE(atEntry[n].first) << threeIndices[n] << ": a complete capture keeps the carried entries";
        EXPECT_FALSE(atEntry[n].second) << threeIndices[n] << ": the walk's value was visible before its delete";
        EXPECT_EQ(R"({"fresh":1})", valueOf(threeIndices[n], "new-" + threeIndices[n]));
        EXPECT_TRUE(valueOf(threeIndices[n], "carried-" + threeIndices[n]).has_value());
    }

    const std::vector<std::string> order {"settle",
                                          "capture " + threeIndices[0],
                                          "delete " + threeIndices[0],
                                          "capture " + threeIndices[1],
                                          "delete " + threeIndices[1],
                                          "capture " + threeIndices[2],
                                          "delete " + threeIndices[2]};
    EXPECT_EQ(order, events->cleanCalls());

    const auto budget = std::chrono::milliseconds {events->m_cleanBudgetMs.load()};
    const auto attempts = events->deleteAttempts();
    ASSERT_EQ(3U, attempts.size());
    const auto until = *attempts[0].until;
    // Read before the clean's first connector call (cleanBudget()) and no later.
    const SteadyClock::time_point firstEntry {SteadyClock::duration {events->m_cleanBudgetAt.load()}};
    EXPECT_GE(until, before + budget);
    EXPECT_LE(until, firstEntry + budget);
    for (const auto& attempt : attempts)
    {
        ASSERT_TRUE(attempt.until.has_value());
        EXPECT_EQ(until, *attempt.until) << "every delete of a clean shares one deadline";
    }
    const auto captures = events->captures();
    ASSERT_EQ(3U, captures.size());
    for (const auto& capture : captures)
    {
        EXPECT_EQ(until - std::chrono::duration_cast<SteadyClock::duration>(budget) / 2, capture.until)
            << "a capture gets half of the clean's budget";
        EXPECT_EQ("001", capture.agentId);
        EXPECT_EQ(CLUSTER, capture.clusterName);
        EXPECT_EQ("wazuh.case", capture.path);
        EXPECT_EQ("w0", capture.tag);
    }
    EXPECT_EQ(1, events->m_syncFlushes.load());
}

/// With a stash the clean settles the connector's writes once, before its first capture, with its own deadline; a
/// failed settle leaves the clean with nothing captured, invalidated or deleted. Without a stash it is not called.
TEST_F(SessionProcessorCleans, SettlesPendingWritesFirst)
{
    {
        SCOPED_TRACE("with a stash");
        EXPECT_EQ(200, clean(threeIndices).status);
        const auto settles = events->settles();
        ASSERT_EQ(1U, settles.size());
        const auto attempts = events->deleteAttempts();
        ASSERT_FALSE(attempts.empty());
        EXPECT_EQ(*attempts[0].until, settles[0]) << "the settle is bounded by the clean's deadline";
        const auto calls = events->cleanCalls();
        ASSERT_FALSE(calls.empty());
        EXPECT_EQ("settle", calls.front()) << "the settle comes before the first capture";
    }
    {
        SCOPED_TRACE("without a stash");
        auto otherEvents = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync other {otherEvents, "sync", "w0"};
        const SessionProcessor noStash {CLUSTER, metrics, 0, nullptr};
        const auto prepared = prepare(cleansOf(threeIndices));
        EXPECT_EQ(200, noStash.executeImmediate(prepared.session, other).status);
        EXPECT_TRUE(otherEvents->settles().empty());
        EXPECT_EQ(3U, otherEvents->deleteAttempts().size());
    }
    {
        SCOPED_TRACE("the settle fails");
        events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync failing {events, "sync", "w0"};
        seed(PACKAGES, "carried");
        events->m_settleHook = [](SteadyClock::time_point)
        {
            throw invsync::indexer::ConnectorError {"pending writes did not resolve in time",
                                                    invsync::indexer::ConnectorError::Cause::Unavailable};
        };
        spoilGauges();
        const auto prepared = prepare(cleansOf(threeIndices));
        try
        {
            processor->executeImmediate(prepared.session, failing);
            ADD_FAILURE() << "a failed settle did not fail the clean";
        }
        catch (const invsync::indexer::ConnectorError& error)
        {
            EXPECT_EQ(invsync::indexer::ConnectorError::Cause::Unavailable, error.cause());
            EXPECT_STREQ("pending writes did not resolve in time", error.what());
        }
        EXPECT_TRUE(events->captures().empty());
        EXPECT_TRUE(events->deleteAttempts().empty());
        EXPECT_TRUE(valueOf(PACKAGES, "carried").has_value());
        EXPECT_EQ(0U, counter(invsync::metrics::CASE_STASH_CAPTURES_FAILED));
        EXPECT_EQ(0U, counter(invsync::metrics::CASE_STASH_CAPTURES_SKIPPED));
        EXPECT_EQ(1U, durationSamples()) << "only the first block's clean sampled";
        expectGaugesMatchTheStash();
    }
}

/// A missing index captured nothing and is complete; the vulnerabilities index and a processor without a stash
/// only delete.
TEST_F(SessionProcessorCleans, MissingVulnerabilitiesAndNoStash)
{
    seed(PACKAGES, "carried");
    events->scriptCapture(PACKAGES, {End::Missing, {}, {}, {}});
    std::optional<bool> carriedAtEntry;
    atDeleteEntry(
        [&](std::size_t n)
        {
            if (n == 0)
            {
                carriedAtEntry = valueOf(PACKAGES, "carried").has_value();
            }
        });

    EXPECT_EQ(200, clean({PACKAGES, VULNERABILITIES}).status);
    EXPECT_EQ(std::vector<std::string> {PACKAGES}, capturedIndices()) << "the vulnerabilities index is not captured";
    EXPECT_EQ((std::vector<std::string> {PACKAGES, VULNERABILITIES}), deletedIndices());
    ASSERT_TRUE(carriedAtEntry.has_value());
    EXPECT_TRUE(*carriedAtEntry) << "a missing index is a complete capture";
    EXPECT_TRUE(valueOf(PACKAGES, "carried").has_value());

    auto otherEvents = std::make_shared<ConnectorEvents>();
    FakeIndexerConnectorSync other {otherEvents, "sync", "w0"};
    const SessionProcessor noStash {CLUSTER, nullptr, 0, nullptr};
    const auto prepared = prepare(cleansOf({PACKAGES, SYSTEM}));
    EXPECT_EQ(200, noStash.executeImmediate(prepared.session, other).status);
    EXPECT_TRUE(otherEvents->captures().empty());
    EXPECT_EQ(2U, otherEvents->deleteAttempts().size());
    EXPECT_EQ(2U, otherEvents->syncOps().size());
    EXPECT_EQ(1, otherEvents->m_syncFlushes.load());
}

/// A failed capture fails the clean before its delete: the indices from it on keep their carried entries and are
/// not deleted, the walk is released before the gauges are set, and the error leaves.
TEST_F(SessionProcessorCleans, FailedCaptureStopsBeforeItsDelete)
{
    struct Variant
    {
        const char* name;
        bool throwingSink;
        bool throwingBegin;
    };
    for (const auto& variant : {Variant {"Failed after one sink call", false, false},
                                Variant {"a throwing sink", true, false},
                                Variant {"a throwing beginCapture", false, true}})
    {
        SCOPED_TRACE(variant.name);
        events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync local {events, "sync", "w0"};
        metrics = std::make_shared<wazuh::metrics::Manager>();
        ArmedClock armed;
        useStash(std::make_shared<CaseStash>(CaseStash::Limits {}, armed.clock()));
        for (const auto& index : threeIndices)
        {
            seed(index, "carried-" + index);
        }
        events->scriptCapture(threeIndices[0], {End::Complete, {{"first", "1"}}, {}, {}});
        CaptureScript second {variant.throwingSink || variant.throwingBegin ? End::Complete : End::Failed,
                              {{"second", "2"}},
                              invsync::indexer::ConnectorError::Cause::Unavailable,
                              {}};
        if (variant.throwingSink)
        {
            second.onEntry = [armed]
            {
                armed.armed->store(true);
            };
        }
        events->scriptCapture(threeIndices[1], second);
        if (variant.throwingBegin)
        {
            atDeleteEntry([armed](std::size_t n) { armed.armed->store(n == 0); });
        }
        spoilGauges();

        const auto prepared = prepare(cleansOf(threeIndices));
        std::string error;
        std::optional<invsync::indexer::ConnectorError::Cause> cause;
        try
        {
            processor->executeImmediate(prepared.session, local);
        }
        catch (const invsync::indexer::ConnectorError& e)
        {
            error = e.what();
            cause = e.cause();
        }
        catch (const std::runtime_error& e)
        {
            error = e.what();
        }
        armed.armed->store(false);

        if (variant.throwingSink || variant.throwingBegin)
        {
            EXPECT_EQ("the stash clock failed", error) << "the original exception leaves";
        }
        else
        {
            ASSERT_TRUE(cause.has_value()) << error;
            EXPECT_EQ(invsync::indexer::ConnectorError::Cause::Unavailable, *cause);
            EXPECT_NE(std::string::npos, error.find("scripted capture failure"));
        }
        EXPECT_EQ(std::vector<std::string> {threeIndices[0]}, deletedIndices());
        EXPECT_EQ("1", valueOf(threeIndices[0], "first")) << "index 1 was published";
        EXPECT_TRUE(valueOf(threeIndices[1], "carried-" + threeIndices[1]).has_value());
        EXPECT_TRUE(valueOf(threeIndices[2], "carried-" + threeIndices[2]).has_value());
        EXPECT_FALSE(valueOf(threeIndices[1], "second").has_value());
        EXPECT_EQ(1U, counter(invsync::metrics::CASE_STASH_CAPTURES_FAILED));
        // The bytes gauge was set after the walk let its pending charge go: it equals what the stash holds now.
        expectGaugesMatchTheStash();
        EXPECT_EQ(0, events->m_syncFlushes.load());
    }
}

/// Whatever stopped the read of an index, its clean fails as a failure the agent retries: the cause the pipeline
/// answers 503 for, since nothing was deleted and the same clean can be sent again. Only an exhausted retry keeps its
/// own cause, which answers 503 as well. Mutants: the cause of the read passed on as it came (a point in time that
/// went away, or a request the indexer refused, would answer 500).
TEST_F(SessionProcessorCleans, FailedCaptureAnswersAsUnavailable)
{
    using Cause = invsync::indexer::ConnectorError::Cause;
    struct Row
    {
        Cause reported;
        Cause thrown;
    };
    for (const auto& row : {Row {Cause::Other, Cause::Unavailable},
                            Row {Cause::DocumentRejected, Cause::Unavailable},
                            Row {Cause::ConflictsExhausted, Cause::Unavailable},
                            Row {Cause::Unavailable, Cause::Unavailable},
                            Row {Cause::RetryExhausted, Cause::RetryExhausted}})
    {
        SCOPED_TRACE(static_cast<int>(row.reported));
        events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync local {events, "sync", "w0"};
        metrics = std::make_shared<wazuh::metrics::Manager>();
        useStash(std::make_shared<CaseStash>());
        events->scriptCapture(threeIndices[0], {End::Failed, {}, row.reported, {}});

        const auto prepared = prepare(cleansOf(threeIndices));
        std::optional<Cause> cause;
        try
        {
            processor->executeImmediate(prepared.session, local);
        }
        catch (const invsync::indexer::ConnectorError& e)
        {
            cause = e.cause();
        }
        ASSERT_TRUE(cause.has_value()) << "the clean did not fail";
        EXPECT_EQ(row.thrown, *cause);
        EXPECT_EQ(503, invsync::indexer::failureResponse(*cause, 1).status);
        EXPECT_TRUE(deletedIndices().empty()) << "nothing is deleted after a failed read";
        EXPECT_EQ(1U, counter(invsync::metrics::CASE_STASH_CAPTURES_FAILED));
    }
}

/// An incomplete capture still deletes: its index's carried entries are gone at the delete's entry, what it kept is
/// published, the next index is captured; one counter and one WARN for its reason.
TEST_F(SessionProcessorCleans, IncompleteCapturesStillDelete)
{
    struct Variant
    {
        const char* name;
        End end;
        bool oneHit;
        const char* counterName;
        const char* word;
    };
    for (const auto& variant : {Variant {"Rejected without a hit",
                                         End::Rejected,
                                         false,
                                         invsync::metrics::CASE_STASH_INCOMPLETE_REJECTED,
                                         "rejected"},
                                Variant {"Rejected after a hit",
                                         End::Rejected,
                                         true,
                                         invsync::metrics::CASE_STASH_INCOMPLETE_REJECTED,
                                         "rejected"},
                                Variant {"PageTooLarge after a hit",
                                         End::PageTooLarge,
                                         true,
                                         invsync::metrics::CASE_STASH_INCOMPLETE_SIZE,
                                         "size"},
                                Variant {"CursorIncomplete after a hit",
                                         End::CursorIncomplete,
                                         true,
                                         invsync::metrics::CASE_STASH_INCOMPLETE_CURSOR,
                                         "cursor"}})
    {
        SCOPED_TRACE(variant.name);
        events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync local {events, "sync", "w0"};
        metrics = std::make_shared<wazuh::metrics::Manager>();
        useStash(std::make_shared<CaseStash>());
        LogRecorder::clear();
        for (const auto& index : threeIndices)
        {
            seed(index, "carried-" + index);
        }
        CaptureScript script {variant.end, {}, {}, {}};
        if (variant.oneHit)
        {
            script.hits = {{"kept", R"({"k":1})"}};
        }
        events->scriptCapture(threeIndices[1], script);
        std::optional<bool> carriedAtEntry;
        std::optional<bool> keptAtEntry;
        atDeleteEntry(
            [&](std::size_t n)
            {
                if (n == 1)
                {
                    carriedAtEntry = valueOf(threeIndices[1], "carried-" + threeIndices[1]).has_value();
                    keptAtEntry = valueOf(threeIndices[1], "kept").has_value();
                }
            });

        const auto prepared = prepare(cleansOf(threeIndices));
        EXPECT_EQ(200, processor->executeImmediate(prepared.session, local).status);

        EXPECT_EQ(threeIndices, deletedIndices());
        EXPECT_EQ(threeIndices, capturedIndices()) << "index 3 is still captured";
        ASSERT_TRUE(carriedAtEntry.has_value());
        EXPECT_FALSE(*carriedAtEntry) << "an incomplete capture drops the index's entries before its delete";
        EXPECT_FALSE(*keptAtEntry);
        EXPECT_EQ(variant.oneHit, valueOf(threeIndices[1], "kept").has_value()) << "what it kept is published";
        EXPECT_TRUE(valueOf(threeIndices[0], "carried-" + threeIndices[0]).has_value());
        EXPECT_TRUE(valueOf(threeIndices[2], "carried-" + threeIndices[2]).has_value());
        EXPECT_EQ(1U, counter(variant.counterName));
        EXPECT_EQ(0U, counter(invsync::metrics::CASE_STASH_CAPTURES_SKIPPED));
        const auto warned = LogRecorder::countMessagesAt(LEVEL_WARNING, "Clean from agent 001");
        EXPECT_EQ(1U, warned);
        EXPECT_EQ(1U,
                  LogRecorder::countMessagesAt(LEVEL_WARNING,
                                               std::string {"(reason: "} + variant.word + "; first index: '" +
                                                   threeIndices[1] + "')"));
    }
}

/// A cut or a full stash latches: the later captures of the clean are skipped, their entries dropped before their
/// delete; so does a clock past the capture instant. One WARN per reason, naming the first index and the count.
TEST_F(SessionProcessorCleans, TimeCutAndCapSkipLaterCaptures)
{
    const auto expectSkippedLater = [this](const char* reasonCounter)
    {
        EXPECT_EQ(std::vector<std::string> {threeIndices[0]}, capturedIndices());
        EXPECT_EQ(threeIndices, deletedIndices());
        EXPECT_FALSE(valueOf(threeIndices[1], "carried-" + threeIndices[1]).has_value());
        EXPECT_FALSE(valueOf(threeIndices[2], "carried-" + threeIndices[2]).has_value());
        EXPECT_EQ(2U, counter(invsync::metrics::CASE_STASH_CAPTURES_SKIPPED));
        for (const auto* name : {invsync::metrics::CASE_STASH_INCOMPLETE_TIME,
                                 invsync::metrics::CASE_STASH_INCOMPLETE_CAP,
                                 invsync::metrics::CASE_STASH_INCOMPLETE_CURSOR,
                                 invsync::metrics::CASE_STASH_INCOMPLETE_SIZE,
                                 invsync::metrics::CASE_STASH_INCOMPLETE_REJECTED})
        {
            EXPECT_EQ(reasonCounter != nullptr && std::string {reasonCounter} == name ? 1U : 0U, counter(name)) << name;
        }
        EXPECT_EQ(1U,
                  LogRecorder::countMessagesAt(LEVEL_WARNING,
                                               "could not be kept across the delete (reason: skipped; first index: '" +
                                                   threeIndices[1] + "')"));
        EXPECT_EQ(1U, LogRecorder::countMessagesAt(LEVEL_WARNING, "annotations of 2 index(es)"));
    };
    std::vector<std::pair<bool, bool>> goneAtEntry;
    const auto watchEntries = [&]
    {
        goneAtEntry.clear();
        atDeleteEntry(
            [&](std::size_t n)
            {
                if (n > 0)
                {
                    goneAtEntry.emplace_back(!valueOf(threeIndices[n], "carried-" + threeIndices[n]).has_value(), true);
                }
            });
    };
    const auto reset = [this](std::shared_ptr<CaseStash> replacement)
    {
        events = std::make_shared<ConnectorEvents>();
        metrics = std::make_shared<wazuh::metrics::Manager>();
        useStash(std::move(replacement));
        LogRecorder::clear();
        for (const auto& index : threeIndices)
        {
            seed(index, "carried-" + index);
        }
    };

    {
        SCOPED_TRACE("Cut on index 1, with most of the budget left");
        reset(std::make_shared<CaseStash>());
        FakeIndexerConnectorSync local {events, "sync", "w0"};
        events->scriptCapture(threeIndices[0], {End::Cut, {{"early", "1"}}, {}, {}});
        watchEntries();
        const auto prepared = prepare(cleansOf(threeIndices));
        EXPECT_EQ(200, processor->executeImmediate(prepared.session, local).status);
        expectSkippedLater(invsync::metrics::CASE_STASH_INCOMPLETE_TIME);
        ASSERT_EQ(2U, goneAtEntry.size());
        EXPECT_TRUE(goneAtEntry[0].first && goneAtEntry[1].first) << "a skipped index kept its entries to its delete";
        EXPECT_EQ("1", valueOf(threeIndices[0], "early")) << "what the cut capture kept is published";
        EXPECT_EQ(1U, LogRecorder::countMessagesAt(LEVEL_WARNING, "(reason: time;"));
    }
    {
        SCOPED_TRACE("Full from the stash on index 1");
        // Room for exactly one 100-byte value of agent 001 in index 1 (the carried entries are dropped first).
        const std::size_t overhead = CaseStash::ENTRY_OVERHEAD_BYTES;
        const std::size_t charge = overhead + 3 + threeIndices[0].size() + 2 + 100;
        CaseStash::Limits limits;
        limits.maxBytes = 3 * (overhead + 3 + threeIndices[0].size() + 30 + 12) + charge;
        reset(std::make_shared<CaseStash>(limits));
        FakeIndexerConnectorSync local {events, "sync", "w0"};
        events->scriptCapture(threeIndices[0],
                              {End::Complete, {{"f1", std::string(100, 'a')}, {"f2", std::string(100, 'b')}}, {}, {}});
        watchEntries();
        const auto prepared = prepare(cleansOf(threeIndices));
        EXPECT_EQ(200, processor->executeImmediate(prepared.session, local).status);
        expectSkippedLater(invsync::metrics::CASE_STASH_INCOMPLETE_CAP);
        EXPECT_EQ(1U, LogRecorder::countMessagesAt(LEVEL_WARNING, "(reason: cap;"));
    }
    {
        SCOPED_TRACE("the clock past the capture instant before index 2");
        reset(std::make_shared<CaseStash>());
        FakeIndexerConnectorSync local {events, "sync", "w0"};
        events->m_cleanBudgetMs.store(400);
        watchEntries();
        atDeleteEntry(
            [&](std::size_t n)
            {
                if (n == 0)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds {300}); // past 200 ms, the capture instant
                }
                else
                {
                    goneAtEntry.emplace_back(!valueOf(threeIndices[n], "carried-" + threeIndices[n]).has_value(), true);
                }
            });
        const auto prepared = prepare(cleansOf(threeIndices));
        EXPECT_EQ(200, processor->executeImmediate(prepared.session, local).status);
        expectSkippedLater(nullptr);
        ASSERT_EQ(2U, goneAtEntry.size());
        EXPECT_TRUE(goneAtEntry[0].first && goneAtEntry[1].first);
        EXPECT_TRUE(valueOf(threeIndices[0], "carried-" + threeIndices[0]).has_value());
    }
}

/// A throwing delete publishes its walk and leaves; a throwing final flush leaves after every publish; a throwing
/// metric changes neither the answer nor the error.
TEST_F(SessionProcessorCleans, DeleteFailureStillPublishes)
{
    for (const auto& index : threeIndices)
    {
        events->scriptCapture(index, {End::Complete, {{"v-" + index, R"("x")"}}, {}, {}});
    }
    {
        SCOPED_TRACE("the delete of index 2 throws");
        seed(threeIndices[2], "carried");
        {
            std::lock_guard<std::mutex> lock(events->m_mutex);
            events->m_syncThrowOn = "deleteByQuery";
            events->m_syncThrowSkip = 1;
        }
        EXPECT_EQ("injected failure in deleteByQuery", cleanError(threeIndices));
        EXPECT_EQ(R"("x")", valueOf(threeIndices[1], "v-" + threeIndices[1])) << "the walk was not published";
        EXPECT_EQ((std::vector<std::string> {threeIndices[0], threeIndices[1]}), deletedIndices());
        EXPECT_EQ((std::vector<std::string> {threeIndices[0], threeIndices[1]}), capturedIndices());
        EXPECT_TRUE(valueOf(threeIndices[2], "carried").has_value()) << "index 3 was touched";
        EXPECT_FALSE(valueOf(threeIndices[2], "v-" + threeIndices[2]).has_value());
    }
    {
        SCOPED_TRACE("the final flush throws");
        events->m_captures.clear();
        events->m_deleteAttempts.clear();
        stash->clear();
        {
            std::lock_guard<std::mutex> lock(events->m_mutex);
            events->m_syncThrowOn = "flush";
            events->m_syncThrowSkip = 0;
        }
        // The clean's telemetry runs before flush(): it is all in place when the flush is entered, before it throws.
        const auto samplesBefore = durationSamples();
        spoilGauges();
        bool checkedAtFlush = false;
        events->m_entryHook = [&](const std::string& op)
        {
            if (op != "flush")
            {
                return;
            }
            checkedAtFlush = true;
            EXPECT_EQ(samplesBefore + 1, durationSamples());
            for (const auto* name : {invsync::metrics::CASE_STASH_CAPTURES_FAILED,
                                     invsync::metrics::CASE_STASH_CAPTURES_SKIPPED,
                                     invsync::metrics::CASE_STASH_ENTRIES_OVERSIZE,
                                     invsync::metrics::CASE_STASH_INCOMPLETE_TIME,
                                     invsync::metrics::CASE_STASH_INCOMPLETE_CURSOR,
                                     invsync::metrics::CASE_STASH_INCOMPLETE_CAP,
                                     invsync::metrics::CASE_STASH_INCOMPLETE_SIZE,
                                     invsync::metrics::CASE_STASH_INCOMPLETE_REJECTED})
            {
                EXPECT_EQ(0U, counter(name)) << name;
            }
            expectGaugesMatchTheStash();
            EXPECT_EQ(static_cast<std::int64_t>(threeIndices.size()), gauge(invsync::metrics::CASE_STASH_ENTRIES));
            for (const auto& index : threeIndices)
            {
                EXPECT_EQ(R"("x")", valueOf(index, "v-" + index)) << index;
            }
        };
        EXPECT_EQ("injected failure in flush", cleanError(threeIndices));
        events->m_entryHook = nullptr;
        EXPECT_TRUE(checkedAtFlush) << "the flush was never entered";
        EXPECT_EQ(threeIndices, deletedIndices());
        for (const auto& index : threeIndices)
        {
            EXPECT_EQ(R"("x")", valueOf(index, "v-" + index)) << index;
        }
        std::lock_guard<std::mutex> lock(events->m_mutex);
        events->m_syncThrowOn.clear();
    }
    {
        SCOPED_TRACE("a metric that throws");
        const SessionProcessor throwing {CLUSTER, std::make_shared<ThrowingGaugeManager>(), 0, stash};
        const auto prepared = prepare(cleansOf(threeIndices));
        EXPECT_EQ(200, throwing.executeImmediate(prepared.session, connector).status);
        {
            std::lock_guard<std::mutex> lock(events->m_mutex);
            events->m_syncThrowOn = "deleteByQuery";
            events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::ConflictsExhausted;
        }
        try
        {
            throwing.executeImmediate(prepared.session, connector);
            ADD_FAILURE() << "the delete's failure was swallowed";
        }
        catch (const invsync::indexer::ConnectorError& error)
        {
            EXPECT_EQ(invsync::indexer::ConnectorError::Cause::ConflictsExhausted, error.cause());
            EXPECT_STREQ("injected failure in deleteByQuery", error.what());
        }
    }
}

/// Real sequences: a clean whose delete threw published what it read; a complete retry keeps the entries of the
/// documents it no longer finds, an incomplete one drops them.
TEST_F(SessionProcessorCleans, RetriedClean)
{
    for (const bool cutRetry : {false, true})
    {
        SCOPED_TRACE(cutRetry ? "the retry is cut" : "the retry is complete");
        events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync local {events, "sync", "w0"};
        useStash(std::make_shared<CaseStash>());

        events->scriptCapture(PACKAGES, {End::Complete, {{"X", R"("x1")"}, {"Y", R"("y1")"}}, {}, {}});
        {
            std::lock_guard<std::mutex> lock(events->m_mutex);
            events->m_syncThrowOn = "deleteByQuery";
            events->m_syncThrowOnce = true;
        }
        const auto prepared = prepare(cleansOf({PACKAGES}));
        EXPECT_THROW(processor->executeImmediate(prepared.session, local), std::runtime_error);
        EXPECT_EQ(R"("x1")", valueOf(PACKAGES, "X"));
        EXPECT_EQ(R"("y1")", valueOf(PACKAGES, "Y"));

        events->scriptCapture(PACKAGES, {cutRetry ? End::Cut : End::Complete, {{"Y", R"("y2")"}}, {}, {}});
        EXPECT_EQ(200, processor->executeImmediate(prepared.session, local).status);
        EXPECT_EQ(R"("y2")", valueOf(PACKAGES, "Y"));
        if (cutRetry)
        {
            EXPECT_FALSE(valueOf(PACKAGES, "X").has_value()) << "a cut retry cannot vouch for X";
        }
        else
        {
            EXPECT_EQ(R"("x1")", valueOf(PACKAGES, "X")) << "a complete retry keeps what it no longer finds";
        }
        EXPECT_EQ(2U, events->deleteAttempts().size());
    }
}

/// A value over the entry cap makes the walk lossy without stopping it; a replacement that fits only without the old
/// charge is Full, and the old value is gone before the delete.
TEST_F(SessionProcessorCleans, OversizeValueMakesTheWalkLossy)
{
    {
        SCOPED_TRACE("over the entry cap");
        seed(PACKAGES, "carried");
        events->scriptCapture(
            PACKAGES, {End::Complete, {{"huge", std::string(64U * 1024U + 1U, 'h')}, {"small", R"("s")"}}, {}, {}});
        std::optional<bool> carriedAtEntry;
        atDeleteEntry([&](std::size_t) { carriedAtEntry = valueOf(PACKAGES, "carried").has_value(); });
        EXPECT_EQ(200, clean({PACKAGES}).status);
        EXPECT_EQ(R"("s")", valueOf(PACKAGES, "small")) << "the walk went on after the oversize value";
        EXPECT_FALSE(valueOf(PACKAGES, "huge").has_value());
        ASSERT_TRUE(carriedAtEntry.has_value());
        EXPECT_FALSE(*carriedAtEntry) << "a lossy walk drops the index's entries before its delete";
        EXPECT_FALSE(valueOf(PACKAGES, "carried").has_value());
        EXPECT_EQ(1U, counter(invsync::metrics::CASE_STASH_ENTRIES_OVERSIZE));
    }
    {
        SCOPED_TRACE("a replacement that fits only without the old value");
        events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync local {events, "sync", "w0"};
        const std::string oldValue(100, 'o');
        const std::string newValue(150, 'n');
        const std::size_t keyBytes = CaseStash::ENTRY_OVERHEAD_BYTES + 3 + std::string {PACKAGES}.size() + 1;
        CaseStash::Limits limits;
        limits.maxBytes = keyBytes + oldValue.size() + keyBytes + newValue.size() - 1;
        useStash(std::make_shared<CaseStash>(limits));
        seed(PACKAGES, "X", oldValue);
        events->scriptCapture(PACKAGES, {End::Complete, {{"X", newValue}}, {}, {}});
        std::optional<bool> oldAtEntry;
        atDeleteEntry([&](std::size_t) { oldAtEntry = valueOf(PACKAGES, "X").has_value(); });
        const auto prepared = prepare(cleansOf({PACKAGES}));
        EXPECT_EQ(200, processor->executeImmediate(prepared.session, local).status);
        ASSERT_TRUE(oldAtEntry.has_value());
        EXPECT_FALSE(*oldAtEntry) << "the old value survived to the delete";
        EXPECT_FALSE(valueOf(PACKAGES, "X").has_value());
        EXPECT_EQ(1U, counter(invsync::metrics::CASE_STASH_INCOMPLETE_CAP));
    }
}

/// Two cleans of two agents on two threads, both inside their capture at once, over a cap that holds one value:
/// exactly one is kept, both delete everything, the total never passes the cap.
TEST_F(SessionProcessorCleans, TwoCleansShareTheCap)
{
    const std::string value(200, 'v');
    const std::size_t charge = CaseStash::ENTRY_OVERHEAD_BYTES + std::string {"001"}.size() +
                               std::string {PACKAGES}.size() + std::string {"doc"}.size() + value.size();
    CaseStash::Limits limits;
    limits.maxBytes = charge;
    useStash(std::make_shared<CaseStash>(limits));

    std::mutex mutex;
    std::condition_variable cv;
    int inside {0};
    std::atomic<int> rendezvousMissed {0};
    const auto barrier = [&]
    {
        std::unique_lock<std::mutex> lock(mutex);
        ++inside;
        cv.notify_all();
        if (!cv.wait_for(lock, std::chrono::seconds {5}, [&] { return inside >= 2; }))
        {
            ++rendezvousMissed;
        }
    };

    std::array<std::shared_ptr<ConnectorEvents>, 2> agentEvents {std::make_shared<ConnectorEvents>(),
                                                                 std::make_shared<ConnectorEvents>()};
    for (auto& record : agentEvents)
    {
        record->scriptCapture(PACKAGES, {End::Complete, {{"doc", value}}, {}, barrier});
        record->scriptCapture(SYSTEM, {End::Complete, {}, {}, {}});
    }
    std::atomic<bool> running {true};
    std::atomic<std::size_t> peak {0};
    std::thread sampler {[&]
                         {
                             while (running.load())
                             {
                                 peak.store(std::max(peak.load(), stash->stats().bytes));
                                 std::this_thread::yield();
                             }
                         }};

    std::array<int, 2> statuses {0, 0};
    std::array<std::thread, 2> cleans;
    const JoinOnExit joined {{&cleans[0], &cleans[1], &sampler}, [&] { running.store(false); }};
    for (std::size_t i = 0; i < 2; ++i)
    {
        cleans[i] = std::thread(
            [&, i]
            {
                const std::string agent = i == 0 ? "001" : "002";
                FakeIndexerConnectorSync local {agentEvents[i], "sync", "w" + std::to_string(i)};
                const SessionProcessor worker {CLUSTER, metrics, 0, stash};
                const auto prepared = prepareFor(cleansOf({PACKAGES, SYSTEM}, agent), agent);
                statuses[i] = worker.executeImmediate(prepared.session, local).status;
            });
    }
    for (auto& thread : cleans)
    {
        thread.join();
    }
    running.store(false);
    sampler.join();

    ASSERT_EQ(0, rendezvousMissed.load()) << "the two captures were never inside at once";
    EXPECT_EQ(200, statuses[0]);
    EXPECT_EQ(200, statuses[1]);
    const auto kept = static_cast<int>(valueOf(PACKAGES, "doc", "001").has_value()) +
                      static_cast<int>(valueOf(PACKAGES, "doc", "002").has_value());
    EXPECT_EQ(1, kept) << "exactly one of the two values fits";
    for (const auto& record : agentEvents)
    {
        EXPECT_EQ(2U, record->deleteAttempts().size()) << "a clean skipped a delete";
    }
    EXPECT_LE(peak.load(), charge);
    EXPECT_LE(stash->stats().bytes, charge);
    EXPECT_EQ(1U, counter(invsync::metrics::CASE_STASH_INCOMPLETE_CAP));
}

/// The duration histogram, the gauges after every path (each set wrong first), the expired count, the log lines,
/// and the null cases.
TEST_F(SessionProcessorCleans, MetricsAndGauges)
{
    auto now = std::make_shared<std::atomic<SteadyClock::rep>>(SteadyClock::now().time_since_epoch().count());
    CaseStash::Limits limits;
    limits.ttl = std::chrono::seconds {60};
    useStash(std::make_shared<CaseStash>(
        limits, [now] { return SteadyClock::time_point {SteadyClock::duration {now->load()}}; }));

    {
        SCOPED_TRACE("a clean with a slow delete and an expired entry");
        seed(SYSTEM, "stale");
        now->fetch_add(std::chrono::duration_cast<SteadyClock::duration>(std::chrono::seconds {61}).count());
        // The capture takes at least 20 ms, the delete 300 ms: the sample holds the first and not the second.
        events->scriptCapture(
            PACKAGES,
            {End::Cut, {{"kept", R"("k")"}}, {}, [] { std::this_thread::sleep_for(std::chrono::milliseconds {20}); }});
        atDeleteEntry([](std::size_t) { std::this_thread::sleep_for(std::chrono::milliseconds {300}); });
        spoilGauges();
        EXPECT_EQ(200, clean({PACKAGES, SYSTEM}).status);
        EXPECT_EQ(1U, durationSamples());
        EXPECT_GE(durationSum(), 20000U) << "the capture's own time was not sampled";
        EXPECT_LT(durationSum(), 300000U) << "the delete's time was sampled as capture time";
        expectGaugesMatchTheStash();
        EXPECT_GT(gauge(invsync::metrics::CASE_STASH_EXPIRED), 0);
        EXPECT_EQ(1U, LogRecorder::countMessagesAt(LEVEL_WARNING, "(reason: time; first index: '"));
        EXPECT_EQ(1U, LogRecorder::countMessagesAt(LEVEL_WARNING, "(reason: skipped; first index: '"));
        EXPECT_EQ(1U,
                  LogRecorder::countMessagesAt(LEVEL_DEBUG,
                                               "Clean from agent 001 captured wazuh.case: 1 kept, 0 oversize, "));
        events->m_entryHook = nullptr;
    }
    {
        SCOPED_TRACE("a failed capture");
        events->scriptCapture(PACKAGES,
                              {End::Failed, {{"x", "1"}}, invsync::indexer::ConnectorError::Cause::Other, {}});
        spoilGauges();
        EXPECT_FALSE(cleanError({PACKAGES}).empty());
        EXPECT_EQ(2U, durationSamples()) << "a failed clean still samples its capture time";
        expectGaugesMatchTheStash();
    }
    {
        SCOPED_TRACE("a failed delete");
        events->scriptCapture(PACKAGES, {End::Complete, {{"y", "2"}}, {}, {}});
        {
            std::lock_guard<std::mutex> lock(events->m_mutex);
            events->m_syncThrowOn = "deleteByQuery";
            events->m_syncThrowOnce = true;
        }
        spoilGauges();
        EXPECT_FALSE(cleanError({PACKAGES}).empty());
        expectGaugesMatchTheStash();
        EXPECT_GT(gauge(invsync::metrics::CASE_STASH_ENTRIES), 0) << "the published value is counted";
    }
    {
        SCOPED_TRACE("a failed agent deletion");
        {
            std::lock_guard<std::mutex> lock(events->m_mutex);
            events->m_syncThrowOn = "deleteByQuery";
            events->m_syncThrowOnce = true;
        }
        spoilGauges();
        EXPECT_THROW(processor->executeDeleteAgent("001", connector), std::runtime_error);
        expectGaugesMatchTheStash();
    }
    {
        SCOPED_TRACE("a successful agent deletion");
        seed(PACKAGES, "again");
        spoilGauges();
        EXPECT_EQ(200, processor->executeDeleteAgent("001", connector).status);
        expectGaugesMatchTheStash();
        EXPECT_EQ(0, gauge(invsync::metrics::CASE_STASH_ENTRIES));
    }
    {
        SCOPED_TRACE("two timed captures in one clean");
        metrics = std::make_shared<wazuh::metrics::Manager>();
        useStash(stash);
        for (const auto* index : {PACKAGES, SYSTEM})
        {
            events->scriptCapture(index,
                                  {End::Complete,
                                   {{"timed", R"("t")"}},
                                   {},
                                   [] { std::this_thread::sleep_for(std::chrono::milliseconds {20}); }});
        }
        EXPECT_EQ(200, clean({PACKAGES, SYSTEM}).status);
        EXPECT_EQ(1U, durationSamples()) << "one sample per clean";
        EXPECT_GE(durationSum(), 40000U) << "the sample does not hold both captures";
    }
    {
        SCOPED_TRACE("the setup of a clean throws");
        auto otherEvents = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync other {otherEvents, "sync", "w0"};
        otherEvents->m_cleanBudgetThrows.store(true);
        spoilGauges();
        const auto prepared = prepare(cleansOf({PACKAGES}));
        try
        {
            processor->executeImmediate(prepared.session, other);
            ADD_FAILURE() << "the setup's exception was swallowed";
        }
        catch (const std::runtime_error& error)
        {
            EXPECT_STREQ("cleanBudget failed", error.what());
        }
        expectGaugesMatchTheStash();
        EXPECT_TRUE(otherEvents->captures().empty());
        EXPECT_TRUE(otherEvents->deleteAttempts().empty());
        EXPECT_TRUE(otherEvents->cleanCalls().empty());
    }
    {
        SCOPED_TRACE("an all-filtered clean");
        auto otherEvents = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync other {otherEvents, "sync", "w0"};
        spoilGauges();
        const auto prepared = prepare(cleansOf({"alerts"}));
        const auto outcome = processor->executeImmediate(prepared.session, other);
        EXPECT_EQ(200, outcome.status);
        EXPECT_NE(std::string::npos, outcome.body.find("noop"));
        expectGaugesMatchTheStash();
        EXPECT_TRUE(otherEvents->cleanCalls().empty()) << "a clean with nothing to delete called the connector";
        EXPECT_TRUE(otherEvents->syncOps().empty());
    }
    {
        SCOPED_TRACE("one throwing gauge, two healthy ones");
        auto partial = std::make_shared<ThrowingGaugeManager>(invsync::metrics::CASE_STASH_ENTRIES);
        const SessionProcessor throwing {CLUSTER, partial, 0, stash};
        partial->realGauge(invsync::metrics::CASE_STASH_BYTES)->set(-7);
        partial->realGauge(invsync::metrics::CASE_STASH_EXPIRED)->set(-7);
        auto otherEvents = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync other {otherEvents, "sync", "w0"};
        const auto prepared = prepare(cleansOf({PACKAGES}));
        EXPECT_EQ(200, throwing.executeImmediate(prepared.session, other).status);
        const auto stats = stash->stats();
        EXPECT_EQ(static_cast<std::int64_t>(stats.bytes),
                  partial->realGauge(invsync::metrics::CASE_STASH_BYTES)->get());
        EXPECT_EQ(static_cast<std::int64_t>(stats.expired),
                  partial->realGauge(invsync::metrics::CASE_STASH_EXPIRED)->get());
    }
    {
        SCOPED_TRACE("no metrics manager, no stash");
        auto otherEvents = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync other {otherEvents, "sync", "w0"};
        const SessionProcessor noMetrics {CLUSTER, nullptr, 0, stash};
        const auto prepared = prepare(cleansOf({PACKAGES}));
        EXPECT_EQ(200, noMetrics.executeImmediate(prepared.session, other).status);
        EXPECT_EQ(1U, otherEvents->captures().size());

        auto bareMetrics = std::make_shared<wazuh::metrics::Manager>();
        const SessionProcessor noStash {CLUSTER, bareMetrics, 0, nullptr};
        auto bareEvents = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync bare {bareEvents, "sync", "w0"};
        EXPECT_EQ(200, noStash.executeImmediate(prepared.session, bare).status);
        EXPECT_TRUE(bareEvents->captures().empty());
        EXPECT_EQ(0U, bareMetrics->getOrCreateCounter(invsync::metrics::CASE_STASH_CAPTURES_SKIPPED, "", "")->get());
        const auto histogram = std::dynamic_pointer_cast<wazuh::metrics::IHistogram>(
            bareMetrics->get(invsync::metrics::CASE_STASH_CAPTURE_DURATION));
        ASSERT_NE(nullptr, histogram);
        EXPECT_EQ(0U, histogram->snapshot().count);
    }
}
