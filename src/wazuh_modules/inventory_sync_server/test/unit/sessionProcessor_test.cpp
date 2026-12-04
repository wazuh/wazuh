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
#include "sync/caseStash.hpp"
#include "sync/fullSessionValidator.hpp"
#include "sync/stateIndexAllowlist.hpp"
#include "testIndexerConnectorFakes.hpp"
#include "testSessionBuilder.hpp"

#include "hashHelper.h"
#include "wazuhCommon.hpp"

#include <json.hpp>
#include <wazuh_metrics/manager.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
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
 * An agent must not send the user's annotation, but a body that carries `wazuh.case` reaches the connector with it
 * unchanged after the overlay and the merge. When the write is applied as a scripted update, the indexer client library
 * stores it if the stored document has no `wazuh.case` (on create or later) and keeps the stored one otherwise; an
 * over-size unversioned upsert written plain replaces it, and a stale versioned one changes nothing. The document's own
 * version survives as well. This case characterizes the pass-through to the connector; it does not exercise the
 * preserving write.
 */
TEST_F(SessionProcessorTest, AgentSuppliedCaseIsKeptAsSent)
{
    ValueSpec annotated;
    annotated.id = "doc-case";
    annotated.version = 3;
    annotated.data = R"({"package":{"name":"vim"},"state":{"document_version":3},)"
                     R"("wazuh":{"case":{"q7x":"open","n0de":{"k":[1,2]}},"agent":{"id":"999"}}})";

    const auto prepared = prepare(invsync::test::buildSyncDataSession(SessionSpec {}, {annotated}));
    const auto outcome = processor.stageBulk(prepared.session, connector);

    EXPECT_EQ(200, outcome.status);
    EXPECT_TRUE(outcome.staged);
    const auto ops = events->syncOps();
    ASSERT_EQ(1U, ops.size());
    EXPECT_EQ("3", std::get<4>(ops[0]));
    const auto document = nlohmann::json::parse(std::get<3>(ops[0]));
    EXPECT_EQ(nlohmann::json::parse(R"({"q7x":"open","n0de":{"k":[1,2]}})"), document["wazuh"]["case"])
        << "the agent's annotation was changed on its way to the connector";
    EXPECT_EQ(3, document["state"]["document_version"]);
    EXPECT_EQ("001", document["wazuh"]["agent"]["id"]) << "the overlay still applies";
    EXPECT_EQ(CLUSTER, document["wazuh"]["cluster"]["name"]);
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
