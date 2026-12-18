/*
 * Wazuh indexer client
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

// Per-operation encoding at submit (EncodingPerKind, EncodingRejectsInvalid) and
// the conflict policy on the wire, ReplacePreserving and the reason of a refused submit.

#include <atomic>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "bulkFixture.hpp"
#include "indexer_client/chunking.hpp"
#include "logSink.hpp"
#include "writeFixture.hpp"

using namespace write_component;

namespace
{
    // The v1's builders, transcribed literally (indexerConnectorAsyncImpl.hpp:660-790 and
    // indexerConnectorSyncImpl.hpp:121-145 of the v1 connector library removed in 5.x): the reference the
    // encoding must match byte for byte.
    std::string v1Index(const std::string& index, const std::string& id, const std::string& data)
    {
        std::string b;
        b.append(R"({"index":{"_index":")");
        b.append(index);
        if (!id.empty())
        {
            b.append(R"(","_id":")");
            b.append(id);
        }
        b.append(R"("}})");
        b.append("\n");
        b.append(data);
        b.append("\n");
        return b;
    }

    std::string v1Create(const std::string& index, const std::string& data)
    {
        std::string b;
        b.append(R"({"create":{"_index":")");
        b.append(index);
        b.append(R"("}})");
        b.append("\n");
        b.append(data);
        b.append("\n");
        return b;
    }

    std::string v1Delete(const std::string& index, const std::string& id)
    {
        std::string b;
        b.append(R"({"delete":{"_index":")");
        b.append(index);
        b.append(R"(","_id":")");
        b.append(id);
        b.append(R"("}})");
        b.append("\n");
        return b;
    }

    std::string v1ScriptedUpdate(const std::string& index,
                                 const std::string& id,
                                 const std::string& version,
                                 const std::string& data)
    {
        std::string b;
        b.append(R"({"update":{"_index":")");
        b.append(index);
        b.append(R"(","_id":")");
        b.append(id);
        b.append(R"("}})");
        b.append("\n");
        b.append(R"({"script":{"source":")");
        b.append(
            R"(if (ctx._source?.state?.document_version == null || ctx._source.state.document_version <= params.doc_version) { ctx._source = params.doc } else { ctx.op = 'none' })");
        b.append(R"(","lang":"painless","params":{"doc_version":)");
        b.append(version);
        b.append(R"(,"doc":)");
        b.append(data);
        b.append(R"(}},"upsert":)");
        b.append(data);
        b.append(R"(,"scripted_upsert":true})");
        b.append("\n");
        return b;
    }

    ic::Op make(ic::Op::Kind kind, std::string index, std::string id, std::string data, std::string version = {})
    {
        ic::Op op;
        op.kind = kind;
        op.index = std::move(index);
        op.id = std::move(id);
        op.body = std::move(data);
        op.version = std::move(version);
        return op;
    }

    ic::Op skippingUnchanged(ic::Op op)
    {
        op.mode.kind = ic::WriteMode::Kind::SkipUnchanged;
        return op;
    }

    /// The skip request of a write that preserves paths (or of whatever mode `op` has, for the refusals).
    ic::Op askingToSkip(ic::Op op)
    {
        op.mode.skipUnchanged = true;
        return op;
    }

    std::size_t occurrences(const std::string& haystack, const std::string& needle)
    {
        std::size_t n = 0;
        for (auto pos = haystack.find(needle); pos != std::string::npos; pos = haystack.find(needle, pos + 1))
        {
            ++n;
        }
        return n;
    }

    struct Case final
    {
        const char* name;
        ic::Op op;
        std::string expected;
    };

    std::vector<Case> everyKind()
    {
        const std::string doc = R"({"agent":{"id":"001"},"state":{"document_version":7}})";
        std::vector<Case> cases;
        cases.push_back({"Index", make(ic::Op::Kind::Index, "wazuh-states-a", "001_x", doc), {}});
        cases.back().expected = v1Index("wazuh-states-a", "001_x", doc);
        cases.push_back({"IndexAutoId", make(ic::Op::Kind::IndexAutoId, "wazuh-alerts-5.x", "", doc), {}});
        cases.back().expected = v1Index("wazuh-alerts-5.x", "", doc);
        cases.push_back({"IndexDataStream", make(ic::Op::Kind::IndexDataStream, "wazuh-events", "", doc), {}});
        cases.back().expected = v1Create("wazuh-events", doc);
        cases.push_back({"Delete", make(ic::Op::Kind::Delete, "wazuh-states-a", "001_x", ""), {}});
        cases.back().expected = v1Delete("wazuh-states-a", "001_x");
        cases.push_back({"IndexVersionedScript",
                         make(ic::Op::Kind::IndexVersionedScript, "wazuh-states-a", "001_x", doc, "42"),
                         {}});
        cases.back().expected = v1ScriptedUpdate("wazuh-states-a", "001_x", "42", doc);
        return cases;
    }
} // namespace

// Every kind gives the v1's bytes and its size is the charged payload; the versioned update carries the
// document twice (params.doc and the upsert). Checked on encode() and through submit (the lines handed to the sink and
// the bucket's charge).
TEST_F(WriteTest, EncodingPerKind)
{
    const std::string doc = R"({"agent":{"id":"001"},"state":{"document_version":7}})";
    for (auto& c : everyKind())
    {
        SCOPED_TRACE(c.name);
        auto copy = c.op;
        const auto encoded = wr::encode(std::move(copy), ic::ConflictPolicy {});
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        EXPECT_EQ(wireOf(encoded.value), c.expected);
        EXPECT_EQ(wireOf(encoded.value).size(), c.expected.size());
        EXPECT_EQ(encoded.value.wire(), c.expected.size());
        EXPECT_TRUE(copy.body.empty()) << "the body is moved into the lines";
        // A kind without script carries its document as `body` (moved, not copied) and `head` is its action
        // line; a script kind and Delete keep every line in `head` and an empty `body`.
        const bool withBody = c.op.kind == ic::Op::Kind::Index || c.op.kind == ic::Op::Kind::IndexAutoId ||
                              c.op.kind == ic::Op::Kind::IndexDataStream;
        if (withBody)
        {
            EXPECT_EQ(encoded.value.body, doc);
            EXPECT_EQ(std::string(encoded.value.headView()), c.expected.substr(0, c.expected.size() - doc.size() - 1));
        }
        else
        {
            EXPECT_TRUE(encoded.value.body.empty()) << encoded.value.body;
            EXPECT_EQ(encoded.value.head, c.expected);
        }
    }
    const auto versioned =
        wr::encode(make(ic::Op::Kind::IndexVersionedScript, "i", "1", doc, "3"), ic::ConflictPolicy {});
    ASSERT_TRUE(versioned.ok());
    EXPECT_EQ(occurrences(wireOf(versioned.value), doc), 2u) << "params.doc and the upsert";
    EXPECT_NE(wireOf(versioned.value).find(R"("upsert":)" + doc), std::string::npos);
    EXPECT_NE(wireOf(versioned.value).find(R"(,"scripted_upsert":true})"), std::string::npos);

    // The _id is escaped as the v1 escapes it (reflectiveJson's table): quote, backslash, short escapes, \u00XX.
    const std::string rawId = std::string("a\"b\\c\x01\td") + "\x7f" + "\xc3\xa9";
    const auto escaped = wr::encode(make(ic::Op::Kind::Delete, "i", rawId, ""), ic::ConflictPolicy {});
    ASSERT_TRUE(escaped.ok());
    EXPECT_EQ(wireOf(escaped.value),
              std::string("{\"delete\":{\"_index\":\"i\",\"_id\":\"a\\\"b\\\\c\\u0001\\td\x7f\xc3\xa9\"}}\n"));

    // Through submit: the sink receives exactly those lines, and the charge is their size plus the reserve.
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1)});
    auto writer = c->writer("b");
    std::size_t expectedBatches = 0;
    for (auto& k : everyKind())
    {
        SCOPED_TRACE(k.name);
        const auto before = stats("b").charge;
        const auto submit = writer->submit(k.op);
        ASSERT_TRUE(submit.accepted) << ic::toString(submit.cause);
        ASSERT_TRUE(sink->waitDispatched(++expectedBatches));
        auto batches = sink->take();
        ASSERT_EQ(batches.size(), 1u);
        ASSERT_EQ(batches[0].ops.size(), 1u);
        EXPECT_EQ(wireOf(*batches[0].ops[0]), k.expected);
        EXPECT_EQ(batches[0].ops[0]->payload, k.expected.size());
        EXPECT_EQ(batches[0].bytes, k.expected.size());
        EXPECT_EQ(stats("b").charge - before, k.expected.size() + wr::RESULT_RESERVE);
        for (const auto& op : batches[0].ops)
        {
            m_path->resolve(bucketOf(*op), op, TestSink::ok());
        }
    }
}

// What the encoding refuses is InvalidArgument at submit, counted, without a ticket nor a callback; the reason
// names the field. The boundary values are accepted.
TEST_F(WriteTest, EncodingRejectsInvalid)
{
    struct Bad final
    {
        const char* what;
        ic::Op op;
        const char* field;
    };
    std::vector<Bad> bad {
        {"empty index", make(ic::Op::Kind::Index, "", "1", "{}"), "index:"},
        {"index with '/'", make(ic::Op::Kind::Index, "a/b", "1", "{}"), "index:"},
        {"index with a space", make(ic::Op::Kind::Index, "a b", "1", "{}"), "index:"},
        {"index with ','", make(ic::Op::Kind::Index, "a,b", "1", "{}"), "index:"},
        {"index with a quote", make(ic::Op::Kind::Index, "a\"b", "1", "{}"), "index:"},
        {"Index without _id", make(ic::Op::Kind::Index, "i", "", "{}"), "id:"},
        {"Delete without _id", make(ic::Op::Kind::Delete, "i", "", ""), "id:"},
        {"IndexVersionedScript without _id", make(ic::Op::Kind::IndexVersionedScript, "i", "", "{}", "1"), "id:"},
        {"IndexAutoId with _id", make(ic::Op::Kind::IndexAutoId, "i", "x", "{}"), "id:"},
        // IndexDataStream takes an optional `_id` of at most 512 bytes of valid UTF-8.
        {"IndexDataStream _id of 513 bytes",
         make(ic::Op::Kind::IndexDataStream, "i", std::string(513, 'a'), "{}"),
         "id: longer than 512 bytes"},
        {"IndexDataStream _id 0xff", make(ic::Op::Kind::IndexDataStream, "i", "\xff", "{}"), "id: not valid UTF-8"},
        {"IndexDataStream _id truncated sequence",
         make(ic::Op::Kind::IndexDataStream, "i", "a\xc3", "{}"),
         "id: not valid UTF-8"},
        {"IndexDataStream _id overlong",
         make(ic::Op::Kind::IndexDataStream, "i", "\xc0\xaf", "{}"),
         "id: not valid UTF-8"},
        {"IndexDataStream _id surrogate",
         make(ic::Op::Kind::IndexDataStream, "i", "\xed\xa0\x80", "{}"),
         "id: not valid UTF-8"},
        {"IndexDataStream _id above U+10FFFF",
         make(ic::Op::Kind::IndexDataStream, "i", "\xf4\x90\x80\x80", "{}"),
         "id: not valid UTF-8"},
        {"versioned without version", make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", ""), "version:"},
        {"version not numeric", make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "1a"), "version:"},
        {"version negative", make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "-1"), "version:"},
        {"version 21 digits",
         make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "123456789012345678901"),
         "version:"},
        {"version above INT64_MAX",
         make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "9223372036854775808"),
         "version:"},
        {"version 20 digits",
         make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "12345678901234567890"),
         "version:"},
        {"version leading zero", make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "007"), "version:"},
        {"version injecting JSON",
         make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "1,\"doc\":{}"),
         "version:"},
        {"version on Index", make(ic::Op::Kind::Index, "i", "1", "{}", "3"), "version:"},
        {"version on Delete", make(ic::Op::Kind::Delete, "i", "1", "", "3"), "version:"},
        {"empty body", make(ic::Op::Kind::Index, "i", "1", ""), "body:"},
        {"body with newline", make(ic::Op::Kind::Index, "i", "1", "{\n}"), "body:"},
        {"versioned body with newline", make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{\n}", "1"), "body:"},
        {"Delete with body", make(ic::Op::Kind::Delete, "i", "1", "{}"), "body:"},
    };
    auto preserving = make(ic::Op::Kind::Index, "i", "1", "{}");
    preserving.mode.kind = ic::WriteMode::Kind::ReplacePreserving;
    bad.push_back({"ReplacePreserving", preserving, "mode:"});

    for (auto& b : bad)
    {
        SCOPED_TRACE(b.what);
        auto copy = b.op;
        const auto encoded = wr::encode(std::move(copy), ic::ConflictPolicy {});
        EXPECT_EQ(encoded.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(encoded.reason.rfind(b.field, 0), 0u) << encoded.reason;
        EXPECT_EQ(copy.body, b.op.body) << "a refused op is left untouched";
    }

    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1)});
    auto writer = c->writer("b");
    auto results = Results::create();
    std::uint64_t key = 0;
    for (auto& b : bad)
    {
        SCOPED_TRACE(b.what);
        const auto submit = writer->submit(b.op, results->callback(key++));
        EXPECT_FALSE(submit.accepted);
        EXPECT_EQ(submit.cause, ic::Cause::InvalidArgument);
        EXPECT_FALSE(submit.ticket.ready());
    }
    auto s = stats("b");
    EXPECT_EQ(s.invalidArgument, bad.size());
    EXPECT_EQ(s.submitted, bad.size());
    EXPECT_EQ(s.accepted, 0u);
    EXPECT_EQ(s.charge, 0u);
    expectInvariants(s);

    // The boundaries are valid: INT64_MAX, zero, every allowlisted index character; an IndexDataStream with an `_id`
    // of one byte and of 512 bytes; the 512-byte bound is IndexDataStream's alone (Index takes a longer one).
    const std::vector<ic::Op> good {
        make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "9223372036854775807"),
        make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "0"),
        make(ic::Op::Kind::Index, "aZ09._*-", "1", "{}"),
        make(ic::Op::Kind::IndexDataStream, "i", "x", "{}"),
        make(ic::Op::Kind::IndexDataStream, "i", std::string(512, 'a'), "{}"),
        make(ic::Op::Kind::Index, "i", std::string(513, 'a'), "{}"),
        // Valid multibyte UTF-8: 2, 3 and 4 bytes, and the valid edges of the E0/ED/F0/F4 ranges.
        make(ic::Op::Kind::IndexDataStream, "i", "\xc3\xb1", "{}"),         // U+00F1
        make(ic::Op::Kind::IndexDataStream, "i", "\xe2\x82\xac", "{}"),     // U+20AC
        make(ic::Op::Kind::IndexDataStream, "i", "\xf0\x9f\x98\x80", "{}"), // U+1F600
        make(ic::Op::Kind::IndexDataStream, "i", "\xe0\xa0\x80", "{}"),     // U+0800, lowest 3-byte
        make(ic::Op::Kind::IndexDataStream, "i", "\xed\x9f\xbf", "{}"),     // U+D7FF, below the surrogates
        make(ic::Op::Kind::IndexDataStream, "i", "\xee\x80\x80", "{}"),     // U+E000, above the surrogates
        make(ic::Op::Kind::IndexDataStream, "i", "\xf0\x90\x80\x80", "{}"), // U+10000, lowest 4-byte
        make(ic::Op::Kind::IndexDataStream, "i", "\xf4\x8f\xbf\xbf", "{}"), // U+10FFFF
        make(ic::Op::Kind::IndexDataStream, "i", std::string(510, 'a') + "\xc3\xb1", "{}"), // 512 bytes, multibyte last
    };
    for (const auto& op : good)
    {
        const auto submit = writer->submit(op, results->callback(key++));
        EXPECT_TRUE(submit.accepted) << ic::toString(submit.cause);
    }
    ASSERT_TRUE(sink->waitDispatched(good.size()));
    EXPECT_EQ(sink->resolveHeld(), good.size());
    ASSERT_TRUE(results->waitTotal(good.size()));
    EXPECT_EQ(results->total(), good.size()) << "no refused submit ever calls back";
    expectInvariants(stats("b"));
}

// An IndexDataStream with an `_id` is a `create` with its own action line, the `_id` escaped as any other (quote and
// backslash), never a shared line (no HeadTable entry, no cachedHead); 512 bytes is valid. Without an `_id` the line
// is today's byte for byte, and shared. Checked on encode() (with and without a table) and through
// submit (the bytes handed to the sink and the charge). Mutant: the `_id` left out of the line.
TEST_F(WriteTest, EncodingDataStreamId)
{
    const std::string doc = R"({"n":1})";
    const std::string longId(512, 'a');
    const std::vector<Case> cases {
        {"id x",
         make(ic::Op::Kind::IndexDataStream, "i", "x", doc),
         "{\"create\":{\"_index\":\"i\",\"_id\":\"x\"}}\n" + doc + "\n"},
        {"id with quote and backslash",
         make(ic::Op::Kind::IndexDataStream, "i", "a\"b\\c", doc),
         "{\"create\":{\"_index\":\"i\",\"_id\":\"a\\\"b\\\\c\"}}\n" + doc + "\n"},
        {"id of 512 bytes",
         make(ic::Op::Kind::IndexDataStream, "i", longId, doc),
         "{\"create\":{\"_index\":\"i\",\"_id\":\"" + longId + "\"}}\n" + doc + "\n"},
        {"no id", make(ic::Op::Kind::IndexDataStream, "i", "", doc), v1Create("i", doc)},
    };
    EXPECT_EQ(cases.front().expected, std::string("{\"create\":{\"_index\":\"i\",\"_id\":\"x\"}}\n{\"n\":1}\n"));

    wr::HeadTable table;
    for (const auto& c : cases)
    {
        SCOPED_TRACE(c.name);
        const bool withId = !c.op.id.empty();
        {
            auto copy = c.op;
            const auto encoded = wr::encode(std::move(copy), ic::ConflictPolicy {});
            ASSERT_TRUE(encoded.ok()) << encoded.reason;
            EXPECT_EQ(wireOf(encoded.value), c.expected);
            EXPECT_EQ(encoded.value.wire(), c.expected.size());
            EXPECT_EQ(encoded.value.body, doc) << "the body is moved in, as without an _id";
            EXPECT_EQ(encoded.value.cachedHead, nullptr);
        }
        const auto sizeBefore = table.size();
        auto copy = c.op;
        const auto shared = wr::encode(std::move(copy), ic::ConflictPolicy {}, false, &table);
        ASSERT_TRUE(shared.ok()) << shared.reason;
        EXPECT_EQ(wireOf(shared.value), c.expected);
        if (withId)
        {
            EXPECT_EQ(shared.value.cachedHead, nullptr) << "a line with an _id is never shared";
            EXPECT_EQ(std::string(shared.value.headView()), c.expected.substr(0, c.expected.size() - doc.size() - 1));
            EXPECT_EQ(table.size(), sizeBefore) << "a line with an _id is never interned";
        }
        else
        {
            EXPECT_NE(shared.value.cachedHead, nullptr) << "without an _id the line is shared, as today";
            EXPECT_EQ(shared.value.cachedHead, table.find(ic::Op::Kind::IndexDataStream, "i"));
        }
    }

    // Through submit: the sink receives exactly those bytes, and the charge is their size plus the reserve.
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1)});
    auto writer = c->writer("b");
    std::size_t expectedBatches = 0;
    for (const auto& k : cases)
    {
        SCOPED_TRACE(k.name);
        const auto before = stats("b").charge;
        const auto submit = writer->submit(k.op);
        ASSERT_TRUE(submit.accepted) << ic::toString(submit.cause);
        ASSERT_TRUE(sink->waitDispatched(++expectedBatches));
        auto batches = sink->take();
        ASSERT_EQ(batches.size(), 1u);
        ASSERT_EQ(batches[0].ops.size(), 1u);
        EXPECT_EQ(wireOf(*batches[0].ops[0]), k.expected);
        EXPECT_EQ(batches[0].ops[0]->cachedHead == nullptr, !k.op.id.empty());
        EXPECT_EQ(batches[0].bytes, k.expected.size());
        EXPECT_EQ(stats("b").charge - before, k.expected.size() + wr::RESULT_RESERVE);
        for (const auto& op : batches[0].ops)
        {
            m_path->resolve(bucketOf(*op), op, TestSink::ok());
        }
    }
    expectInvariants(stats("b"));
}

// ---- the conflict policy on the wire and ReplacePreserving (encoding.hpp is normative).

// The frozen wire vectors of ReplacePreserving: written out literally, byte for byte, except the script
// sources, which are the exported constants (OpenSearch caches the compiled script per source; the OpenSearch suite
// runs these same vectors against a real OpenSearch). Paths `case` and `a.b`, an `_id` that needs escaping (001"x),
// version 42; the document travels once (params.doc) with an empty upsert. The `wazuh.case` vectors are the path the
// consumers use. External linkage: bulkConflict_test.cpp checks the body the fake receives against these same vectors.
namespace preserving_vectors
{
    const std::string DOC_INDEX = "wazuh-states-a";
    const std::string DOC_ID = "001\"x";
    const std::string DOC_VERSION = "42";
    const std::string DOC = R"({"case":{"status":"open"},"a":{"b":"agent","c":1},"state":{"document_version":7}})";

    /// Index + ReplacePreserving{case, a.b}; `retry` = effective ConflictPolicy::Retry{5}.
    std::string indexVector(bool retry)
    {
        return std::string(retry ? R"({"update":{"_index":"wazuh-states-a","_id":"001\"x","retry_on_conflict":5}})"
                                 : R"({"update":{"_index":"wazuh-states-a","_id":"001\"x"}})") +
               "\n" + R"({"script":{"source":")" + std::string(wr::PRESERVE_SOURCE) +
               R"(","lang":"painless","params":{"paths":[["case"],["a","b"]],)"
               R"("doc":{"case":{"status":"open"},"a":{"b":"agent","c":1},"state":{"document_version":7}}}},)"
               R"("upsert":{},"scripted_upsert":true})"
               "\n";
    }

    /// IndexVersionedScript (version 42) + ReplacePreserving{case, a.b}; `retry` = effective Retry{5}.
    std::string versionedVector(bool retry)
    {
        return std::string(retry ? R"({"update":{"_index":"wazuh-states-a","_id":"001\"x","retry_on_conflict":5}})"
                                 : R"({"update":{"_index":"wazuh-states-a","_id":"001\"x"}})") +
               "\n" + R"({"script":{"source":")" + std::string(wr::PRESERVE_VERSIONED_SOURCE) +
               R"(","lang":"painless","params":{"doc_version":42,"paths":[["case"],["a","b"]],)"
               R"("doc":{"case":{"status":"open"},"a":{"b":"agent","c":1},"state":{"document_version":7}}}},)"
               R"("upsert":{},"scripted_upsert":true})"
               "\n";
    }

    /// The Painless sources written out byte for byte: the `wazuh.case` vectors below are literal down to the script.
    const std::string PRESERVE_SOURCE_BYTES =
        "def kept = []; for (def p : params.paths) { def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last && cur instanceof Map; ++i) { cur = cur.get(p[i]); } "
        "if (cur instanceof Map && cur.containsKey(p[last])) { kept.add([p, cur.get(p[last])]); } } "
        "ctx._source = new HashMap(params.doc); "
        "for (def k : kept) { def p = k[0]; def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last; ++i) { def next = cur.get(p[i]); "
        "next = next instanceof Map ? new HashMap(next) : new HashMap(); cur.put(p[i], next); cur = next; } "
        "cur.put(p[last], k[1]); }";
    const std::string PRESERVE_VERSIONED_SOURCE_BYTES =
        "def t = ctx._source?.state; def v = t instanceof Map ? t.document_version : null; "
        "if (!(v instanceof Number) || v <= params.doc_version) { "
        "def kept = []; for (def p : params.paths) { def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last && cur instanceof Map; ++i) { cur = cur.get(p[i]); } "
        "if (cur instanceof Map && cur.containsKey(p[last])) { kept.add([p, cur.get(p[last])]); } } "
        "def o = new HashMap(params.doc); "
        "for (def k : kept) { def p = k[0]; def cur = o; int last = p.size() - 1; "
        "for (int i = 0; i < last; ++i) { def next = cur.get(p[i]); "
        "next = next instanceof Map ? new HashMap(next) : new HashMap(); cur.put(p[i], next); cur = next; } "
        "cur.put(p[last], k[1]); } "
        "if (params.skip == true && ctx.op != 'create' && ctx._source.equals(o)) { ctx.op = 'none' } "
        "else { ctx._source = o } "
        "} else { ctx.op = 'none' }";

    /// Index / IndexVersionedScript (version 42) + ReplacePreserving{wazuh.case}; `retry` = effective Retry{5}. Every
    /// byte is a literal, the script sources included.
    std::string wazuhCaseVector(bool versioned, bool retry)
    {
        return std::string(retry ? R"({"update":{"_index":"wazuh-states-a","_id":"001\"x","retry_on_conflict":5}})"
                                 : R"({"update":{"_index":"wazuh-states-a","_id":"001\"x"}})") +
               "\n" + R"({"script":{"source":")" +
               (versioned ? PRESERVE_VERSIONED_SOURCE_BYTES : PRESERVE_SOURCE_BYTES) +
               (versioned ? R"(","lang":"painless","params":{"doc_version":42,"paths":[["wazuh","case"]],)"
                          : R"(","lang":"painless","params":{"paths":[["wazuh","case"]],)") +
               R"("doc":{"case":{"status":"open"},"a":{"b":"agent","c":1},"state":{"document_version":7}}}},)"
               R"("upsert":{},"scripted_upsert":true})"
               "\n";
    }

    /// The plain wazuh.case vector without Retry as one literal line pair.
    const std::string WAZUH_CASE_INDEX_LINES =
        "{\"update\":{\"_index\":\"wazuh-states-a\",\"_id\":\"001\\\"x\"}}\n"
        "{\"script\":{\"source\":\""
        "def kept = []; for (def p : params.paths) { def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last && cur instanceof Map; ++i) { cur = cur.get(p[i]); } "
        "if (cur instanceof Map && cur.containsKey(p[last])) { kept.add([p, cur.get(p[last])]); } } "
        "ctx._source = new HashMap(params.doc); "
        "for (def k : kept) { def p = k[0]; def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last; ++i) { def next = cur.get(p[i]); "
        "next = next instanceof Map ? new HashMap(next) : new HashMap(); cur.put(p[i], next); cur = next; } "
        "cur.put(p[last], k[1]); }"
        "\",\"lang\":\"painless\",\"params\":{\"paths\":[[\"wazuh\",\"case\"]],"
        "\"doc\":{\"case\":{\"status\":\"open\"},\"a\":{\"b\":\"agent\",\"c\":1},"
        "\"state\":{\"document_version\":7}}}},\"upsert\":{},\"scripted_upsert\":true}\n";

    /// The op of each vector (without onConflict).
    ic::Op op(bool versioned)
    {
        ic::Op o;
        o.kind = versioned ? ic::Op::Kind::IndexVersionedScript : ic::Op::Kind::Index;
        o.index = DOC_INDEX;
        o.id = DOC_ID;
        o.body = DOC;
        o.version = versioned ? DOC_VERSION : std::string {};
        o.mode.kind = ic::WriteMode::Kind::ReplacePreserving;
        o.mode.preservedPaths = {"case", "a.b"};
        return o;
    }
} // namespace preserving_vectors

namespace
{
    ic::ConflictPolicy retryPolicy(std::uint32_t n)
    {
        ic::ConflictPolicy policy;
        policy.kind = ic::ConflictPolicy::Kind::Retry;
        policy.retryOnConflict = n;
        return policy;
    }

    ic::Op preserving(ic::Op op, std::vector<std::string> paths)
    {
        op.mode.kind = ic::WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = std::move(paths);
        return op;
    }

    /// The v1 action line of `expected` with `,"retry_on_conflict":<n>` before its closing braces.
    std::string withRetryOnConflict(const std::string& expected, std::uint32_t n)
    {
        const auto end = expected.find("}}\n");
        EXPECT_NE(end, std::string::npos);
        return expected.substr(0, end) + R"(,"retry_on_conflict":)" + std::to_string(n) + expected.substr(end);
    }
} // namespace

// IndexVersionedScript + ReplacePreserving asked to skip unchanged documents: the same line with `"skip":true` after
// the version, and nothing else; without the request the parameter is absent. Never above what estimateCharge reserves.
TEST_F(WriteTest, EncodingPreservingSkipUnchanged)
{
    for (const bool retry : {false, true})
    {
        auto expected = preserving_vectors::wazuhCaseVector(true, retry);
        ASSERT_EQ(occurrences(expected, R"("skip")"), 0u);
        const std::string version = R"("doc_version":42,)";
        const auto at = expected.find(version);
        ASSERT_NE(at, std::string::npos);
        expected.insert(at + version.size() - 1, R"(,"skip":true)");

        auto op = askingToSkip(preserving(
            make(ic::Op::Kind::IndexVersionedScript, "wazuh-states-a", "001\"x", preserving_vectors::DOC, "42"),
            {"wazuh.case"}));
        const auto charge = ic::estimateCharge(op, 0);
        auto copy = op;
        const auto encoded = wr::encode(std::move(copy), retry ? retryPolicy(5) : ic::ConflictPolicy {});
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        EXPECT_EQ(wireOf(encoded.value), expected);
        EXPECT_EQ(encoded.value.wire(), expected.size());
        EXPECT_GE(charge, expected.size()) << "the estimate (the frame bound plus CHUNK_SKIP_BYTES) is below the wire";
    }
}

// IndexVersionedScript + SkipUnchanged: the versioned update with the other source, byte for byte, inside the frame
// bound the consumers size their chunks with.
TEST_F(WriteTest, EncodingSkipUnchanged)
{
    const std::string doc = R"({"agent":{"id":"001"},"state":{"document_version":7}})";
    const std::string guard =
        "if (ctx._source?.state?.document_version == null || ctx._source.state.document_version <= "
        "params.doc_version) { ctx._source = params.doc } else { ctx.op = 'none' }";
    const std::string skip =
        "if (ctx.op == 'create') { ctx._source = params.doc } else if (ctx._source?.state?.document_version == null "
        "|| ctx._source.state.document_version <= params.doc_version) { if (ctx._source.state?.document_version != "
        "params.doc.state?.document_version || !ctx._source.equals(params.doc)) { ctx._source = params.doc } else { "
        "ctx.op = 'none' } } else { ctx.op = 'none' }";
    ASSERT_EQ(std::string(wr::SKIP_UNCHANGED_SOURCE), skip);

    auto expected = v1ScriptedUpdate("wazuh-states-a", "001_x", "42", doc);
    const auto at = expected.find(guard);
    ASSERT_NE(at, std::string::npos);
    expected.replace(at, guard.size(), skip);

    const auto op = skippingUnchanged(make(ic::Op::Kind::IndexVersionedScript, "wazuh-states-a", "001_x", doc, "42"));
    const auto charge = ic::estimateCharge(op, 0);
    auto copy = op;
    const auto encoded = wr::encode(std::move(copy), ic::ConflictPolicy {});
    ASSERT_TRUE(encoded.ok()) << encoded.reason;
    EXPECT_EQ(wireOf(encoded.value), expected);
    EXPECT_EQ(encoded.value.wire(), expected.size());
    EXPECT_GE(charge, expected.size()) << "CHUNK_VERSIONED_FRAME_BYTES covers the longer source";
}

// Only an update action carries retry_on_conflict, and only with an effective Retry: IndexVersionedScript +
// Retry{5} ⇒ `…"_id":"x","retry_on_conflict":5}}`; with Success the line is the plain one (v1 parity); Index,
// IndexAutoId, IndexDataStream and Delete + Retry keep their line. Through submit, the op's onConflict overrides the
// bucket's both ways. Mutants: retry_on_conflict on every action / never.
TEST_F(WriteTest, EncodingConflictRetryLine)
{
    const std::string doc = R"({"agent":{"id":"001"}})";
    const auto versionedOp = make(ic::Op::Kind::IndexVersionedScript, "i", "x", doc, "3");
    const auto v1 = v1ScriptedUpdate("i", "x", "3", doc);
    const std::string retryLine = R"({"update":{"_index":"i","_id":"x","retry_on_conflict":5}})"
                                  "\n";
    {
        const auto encoded = wr::encode(ic::Op(versionedOp), retryPolicy(5));
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        EXPECT_EQ(wireOf(encoded.value).substr(0, retryLine.size()), retryLine);
        EXPECT_EQ(wireOf(encoded.value), withRetryOnConflict(v1, 5));
        EXPECT_EQ(wireOf(encoded.value).substr(retryLine.size()), v1.substr(v1.find('\n') + 1))
            << "the body line is the plain one";
    }
    {
        const auto encoded = wr::encode(ic::Op(versionedOp), retryPolicy(100));
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        EXPECT_EQ(wireOf(encoded.value), withRetryOnConflict(v1, 100));
    }
    {
        auto success = retryPolicy(5);
        success.kind = ic::ConflictPolicy::Kind::Success; // retryOnConflict is ignored without Retry.
        const auto encoded = wr::encode(ic::Op(versionedOp), success);
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        EXPECT_EQ(wireOf(encoded.value), v1) << "Success: the plain line (v1 parity)";
    }
    // The other kinds: a 409 follows the policy, the line never changes (an index/create/delete line with the
    // parameter is a 400 for the whole request).
    for (auto& c : everyKind())
    {
        if (c.op.kind == ic::Op::Kind::IndexVersionedScript)
        {
            continue;
        }
        SCOPED_TRACE(c.name);
        const auto encoded = wr::encode(ic::Op(c.op), retryPolicy(5));
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        EXPECT_EQ(wireOf(encoded.value), c.expected);
        EXPECT_EQ(wireOf(encoded.value).find("retry_on_conflict"), std::string::npos);
    }

    // Through submit: the effective policy is the op's when set, else the bucket's, and it lands in the line and in
    // OpState::conflictRetry.
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto retryBucket = bucketSpec("retry", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1);
    retryBucket.onConflict = retryPolicy(4);
    auto c = client("c", {bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1), retryBucket});
    struct Through final
    {
        const char* what;
        const char* bucket;
        std::optional<ic::ConflictPolicy> onConflict;
        std::string expected;
        bool conflictRetry;
    };
    auto success = ic::ConflictPolicy {};
    const std::vector<Through> through {
        {"Success bucket, no onConflict", "b", std::nullopt, v1, false},
        {"Success bucket, op Retry{5}", "b", retryPolicy(5), withRetryOnConflict(v1, 5), true},
        {"Retry{4} bucket, no onConflict", "retry", std::nullopt, withRetryOnConflict(v1, 4), true},
        {"Retry{4} bucket, op Success", "retry", success, v1, false},
        {"Retry{4} bucket, op Retry{7}", "retry", retryPolicy(7), withRetryOnConflict(v1, 7), true},
    };
    std::size_t expectedBatches = 0;
    for (const auto& t : through)
    {
        SCOPED_TRACE(t.what);
        auto op = versionedOp;
        op.onConflict = t.onConflict;
        const auto submit = c->writer(t.bucket)->submit(op);
        ASSERT_TRUE(submit.accepted) << ic::toString(submit.cause) << ": " << submit.reason;
        EXPECT_TRUE(submit.reason.empty()) << submit.reason;
        ASSERT_TRUE(sink->waitDispatched(++expectedBatches));
        auto batches = sink->take();
        ASSERT_EQ(batches.size(), 1u);
        ASSERT_EQ(batches[0].ops.size(), 1u);
        EXPECT_EQ(wireOf(*batches[0].ops[0]), t.expected);
        EXPECT_EQ(batches[0].ops[0]->conflictRetry, t.conflictRetry);
        m_path->resolve(bucketOf(*batches[0].ops[0]), batches[0].ops[0], TestSink::ok());
    }
    expectInvariants(stats("b"));
    expectInvariants(stats("retry"));
}

// Index / IndexVersionedScript + ReplacePreserving{case, a.b} and {wazuh.case} ⇒ the frozen vectors (an `update`
// with the constant source, the paths in params, the document once as params.doc and an empty upsert), with and
// without Retry; the paths keep their given order; the charge is the vector's size. Mutants: the paths embedded in the
// source; the document as the upsert.
TEST_F(WriteTest, EncodingPreservingShapes)
{
    for (const bool versioned : {false, true})
    {
        for (const bool retry : {false, true})
        {
            SCOPED_TRACE(std::string(versioned ? "versioned" : "index") + (retry ? " + Retry{5}" : ""));
            const auto expected =
                versioned ? preserving_vectors::versionedVector(retry) : preserving_vectors::indexVector(retry);
            auto op = preserving_vectors::op(versioned);
            const auto encoded = wr::encode(std::move(op), retry ? retryPolicy(5) : ic::ConflictPolicy {});
            ASSERT_TRUE(encoded.ok()) << encoded.reason;
            EXPECT_EQ(wireOf(encoded.value), expected);
            EXPECT_EQ(wireOf(encoded.value).size(), expected.size());
            EXPECT_TRUE(op.body.empty()) << "the body is moved into the lines";
            EXPECT_EQ(occurrences(wireOf(encoded.value), preserving_vectors::DOC), 1u) << "params.doc only";
            EXPECT_NE(wireOf(encoded.value).find(R"(,"upsert":{},"scripted_upsert":true})"), std::string::npos);
            EXPECT_EQ(encoded.value.wire(), expected.size());
            EXPECT_TRUE(encoded.value.body.empty()) << "a script kind keeps every line in head";
            EXPECT_EQ(encoded.value.head, expected);

            // The path the consumers use.
            auto wazuhCase = preserving_vectors::op(versioned);
            wazuhCase.mode.preservedPaths = {"wazuh.case"};
            const auto expectedCase = preserving_vectors::wazuhCaseVector(versioned, retry);
            const auto encodedCase = wr::encode(std::move(wazuhCase), retry ? retryPolicy(5) : ic::ConflictPolicy {});
            ASSERT_TRUE(encodedCase.ok()) << encodedCase.reason;
            EXPECT_EQ(wireOf(encodedCase.value), expectedCase);
            EXPECT_EQ(encodedCase.value.wire(), expectedCase.size());
            EXPECT_EQ(occurrences(wireOf(encodedCase.value), preserving_vectors::DOC), 1u) << "params.doc only";
            EXPECT_EQ(occurrences(wireOf(encodedCase.value), R"("upsert":{})"), 1u);
            if (!versioned && !retry)
            {
                EXPECT_EQ(wireOf(encodedCase.value), preserving_vectors::WAZUH_CASE_INDEX_LINES);
            }
        }
    }
    // The script sources are unchanged, byte for byte (OpenSearch caches the compiled script per source).
    EXPECT_EQ(std::string(wr::PRESERVE_SOURCE), preserving_vectors::PRESERVE_SOURCE_BYTES);
    EXPECT_EQ(std::string(wr::PRESERVE_VERSIONED_SOURCE), preserving_vectors::PRESERVE_VERSIONED_SOURCE_BYTES);
    EXPECT_EQ(wr::PRESERVE_SOURCE.size(), 566u);
    EXPECT_EQ(wr::PRESERVE_VERSIONED_SOURCE.size(), 833u);
    // The source is the same constant whatever the paths: only params.paths changes, in the given order.
    auto reordered = preserving(make(ic::Op::Kind::Index, "i", "1", "{}"), {"a.b", "case"});
    const auto encoded = wr::encode(std::move(reordered), ic::ConflictPolicy {});
    ASSERT_TRUE(encoded.ok()) << encoded.reason;
    EXPECT_EQ(wireOf(encoded.value),
              std::string(R"({"update":{"_index":"i","_id":"1"}})"
                          "\n"
                          R"({"script":{"source":")") +
                  std::string(wr::PRESERVE_SOURCE) +
                  R"(","lang":"painless","params":{"paths":[["a","b"],["case"]],"doc":{}}},"upsert":{},)"
                  R"("scripted_upsert":true})"
                  "\n");
    // A path of eight segments and every allowed character: no escaping needed, each segment quoted as given.
    auto deep = preserving(make(ic::Op::Kind::Index, "i", "1", "{}"), {"a.b.c.d.e.f.g.h", "Z_9@-x"});
    const auto deepEncoded = wr::encode(std::move(deep), ic::ConflictPolicy {});
    ASSERT_TRUE(deepEncoded.ok()) << deepEncoded.reason;
    EXPECT_NE(wireOf(deepEncoded.value).find(R"("paths":[["a","b","c","d","e","f","g","h"],["Z_9@-x"]],)"),
              std::string::npos)
        << wireOf(deepEncoded.value);

    // Through submit: the sink receives the vector and the bucket charges its size plus the reserve.
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1)});
    auto writer = c->writer("b");
    std::size_t expectedBatches = 0;
    for (const bool versioned : {false, true})
    {
        SCOPED_TRACE(versioned ? "versioned" : "index");
        auto op = preserving_vectors::op(versioned);
        op.onConflict = retryPolicy(5);
        const auto expected =
            versioned ? preserving_vectors::versionedVector(true) : preserving_vectors::indexVector(true);
        const auto before = stats("b").charge;
        const auto submit = writer->submit(op);
        ASSERT_TRUE(submit.accepted) << ic::toString(submit.cause) << ": " << submit.reason;
        ASSERT_TRUE(sink->waitDispatched(++expectedBatches));
        auto batches = sink->take();
        ASSERT_EQ(batches.size(), 1u);
        ASSERT_EQ(batches[0].ops.size(), 1u);
        EXPECT_EQ(wireOf(*batches[0].ops[0]), expected);
        EXPECT_EQ(stats("b").charge - before, expected.size() + wr::RESULT_RESERVE);
        m_path->resolve(bucketOf(*batches[0].ops[0]), batches[0].ops[0], TestSink::ok());
    }
    expectInvariants(stats("b"));
}

// Every negative of encoding.hpp is InvalidArgument with the field first, on encode() and through submit
// (counted, nothing charged, no callback, `reason` = encode's); the boundaries are accepted.
TEST_F(WriteTest, EncodingPreservingRejects)
{
    const auto index = make(ic::Op::Kind::Index, "i", "1", "{}");
    const auto versioned = make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "1");
    std::vector<std::string> seventeen;
    std::vector<std::string> sixteen;
    for (int i = 0; i < 17; ++i)
    {
        seventeen.push_back("p" + std::to_string(i));
        if (i < 16)
        {
            sixteen.push_back("p" + std::to_string(i));
        }
    }
    struct Bad final
    {
        const char* what;
        ic::Op op;
        std::optional<ic::ConflictPolicy> onConflict;
        const char* field;
    };
    auto replaceWithPaths = index;
    replaceWithPaths.mode.preservedPaths = {"a"}; // Kind stays Replace.
    std::vector<Bad> bad {
        {"Delete + preservation", preserving(make(ic::Op::Kind::Delete, "i", "1", ""), {"a"}), {}, "mode:"},
        {"IndexAutoId + preservation", preserving(make(ic::Op::Kind::IndexAutoId, "i", "", "{}"), {"a"}), {}, "mode:"},
        {"IndexDataStream + preservation",
         preserving(make(ic::Op::Kind::IndexDataStream, "i", "", "{}"), {"a"}),
         {},
         "mode:"},
        {"Replace with paths", replaceWithPaths, {}, "mode:"},
        {"SkipUnchanged + Index", skippingUnchanged(index), {}, "mode:"},
        {"SkipUnchanged + Delete", skippingUnchanged(make(ic::Op::Kind::Delete, "i", "1", "")), {}, "mode:"},
        {"SkipUnchanged with paths", skippingUnchanged(replaceWithPaths), {}, "mode:"},
        {"skipUnchanged + Replace",
         askingToSkip(make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "7")),
         {},
         "mode:"},
        {"skipUnchanged + SkipUnchanged",
         askingToSkip(skippingUnchanged(make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "7"))),
         {},
         "mode:"},
        {"skipUnchanged + unversioned preservation", askingToSkip(preserving(index, {"a"})), {}, "mode:"},
        {"skipUnchanged + Index", askingToSkip(index), {}, "mode:"},
        {"skipUnchanged + Delete", askingToSkip(make(ic::Op::Kind::Delete, "i", "1", "")), {}, "mode:"},
        {"skipUnchanged + IndexAutoId", askingToSkip(make(ic::Op::Kind::IndexAutoId, "i", "", "{}")), {}, "mode:"},
        {"skipUnchanged + IndexDataStream",
         askingToSkip(make(ic::Op::Kind::IndexDataStream, "i", "", "{}")),
         {},
         "mode:"},
        {"skipUnchanged + preserving Delete",
         askingToSkip(preserving(make(ic::Op::Kind::Delete, "i", "1", ""), {"a"})),
         {},
         "mode:"},
        {"skipUnchanged + preserving IndexAutoId",
         askingToSkip(preserving(make(ic::Op::Kind::IndexAutoId, "i", "", "{}"), {"a"})),
         {},
         "mode:"},
        {"no paths", preserving(index, {}), {}, "mode:"},
        {"17 paths", preserving(index, seventeen), {}, "mode:"},
        {"empty path", preserving(index, {""}), {}, "mode:"},
        {"empty middle segment", preserving(index, {"a..b"}), {}, "mode:"},
        {"leading dot", preserving(index, {".a"}), {}, "mode:"},
        {"trailing dot", preserving(index, {"a."}), {}, "mode:"},
        {"9 segments", preserving(index, {"a.b.c.d.e.f.g.h.i"}), {}, "mode:"},
        {"segment of 65", preserving(index, {"a." + std::string(65, 's')}), {}, "mode:"},
        {"space in a segment", preserving(index, {"a b"}), {}, "mode:"},
        {"quote in a segment", preserving(index, {"a\"b"}), {}, "mode:"},
        {"slash in a segment", preserving(index, {"a/b"}), {}, "mode:"},
        {"star in a segment", preserving(index, {"a*"}), {}, "mode:"},
        {"non-ASCII segment", preserving(index, {"caf\xc3\xa9"}), {}, "mode:"},
        {"duplicated path", preserving(index, {"a.b", "c", "a.b"}), {}, "mode:"},
        {"prefix first", preserving(index, {"a", "a.b"}), {}, "mode:"},
        {"prefix second", preserving(index, {"a.b.c", "a.b"}), {}, "mode:"},
        {"versioned: state", preserving(versioned, {"state"}), {}, "mode:"},
        {"versioned: state.document_version", preserving(versioned, {"state.document_version"}), {}, "mode:"},
        {"versioned: under state.document_version",
         preserving(versioned, {"case", "state.document_version.x"}),
         {},
         "mode:"},
        {"retryOnConflict 0 (Index)", index, retryPolicy(0), "onConflict.retryOnConflict:"},
        {"retryOnConflict 101 (Index)", index, retryPolicy(101), "onConflict.retryOnConflict:"},
        {"retryOnConflict 0 (versioned)", versioned, retryPolicy(0), "onConflict.retryOnConflict:"},
        {"retryOnConflict 101 (preserving)",
         preserving(versioned, {"case"}),
         retryPolicy(wr::MAX_RETRY_ON_CONFLICT + 1),
         "onConflict.retryOnConflict:"},
        // The first failure wins: the op's fields, then the policy, then the mode.
        {"id before mode", preserving(make(ic::Op::Kind::Index, "i", "", "{}"), {}), {}, "id:"},
        {"policy before mode", preserving(index, {}), retryPolicy(0), "onConflict.retryOnConflict:"},
    };
    for (auto& b : bad)
    {
        SCOPED_TRACE(b.what);
        auto copy = b.op;
        const auto encoded = wr::encode(std::move(copy), b.onConflict.value_or(ic::ConflictPolicy {}));
        EXPECT_EQ(encoded.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(encoded.reason.rfind(b.field, 0), 0u) << encoded.reason;
        EXPECT_EQ(copy.body, b.op.body) << "a refused op is left untouched";
    }

    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1)});
    auto writer = c->writer("b");
    auto results = Results::create();
    std::uint64_t key = 0;
    for (auto& b : bad)
    {
        SCOPED_TRACE(b.what);
        auto op = b.op;
        op.onConflict = b.onConflict;
        auto copy = op;
        const auto expected = wr::encode(std::move(copy), b.onConflict.value_or(ic::ConflictPolicy {}));
        const auto submit = writer->submit(op, results->callback(key++));
        EXPECT_FALSE(submit.accepted);
        EXPECT_EQ(submit.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(submit.reason.rfind(b.field, 0), 0u) << submit.reason;
        EXPECT_EQ(submit.reason, expected.reason) << "submit carries encode's reason";
        EXPECT_FALSE(submit.ticket.ready());
    }
    auto s = stats("b");
    EXPECT_EQ(s.invalidArgument, bad.size());
    EXPECT_EQ(s.submitted, bad.size());
    EXPECT_EQ(s.accepted, 0u);
    EXPECT_EQ(s.charge, 0u);
    expectInvariants(s);

    // The boundaries: 16 paths, 8 segments, a 64-byte segment, `a` beside `ab` (not a segment prefix), every allowed
    // character; `state` paths with Index (no guard to defeat), `state.x` beside the guard; retryOnConflict 1 and 100.
    struct Good final
    {
        const char* what;
        ic::Op op;
        std::optional<ic::ConflictPolicy> onConflict;
    };
    const std::vector<Good> good {
        {"16 paths", preserving(index, sixteen), {}},
        {"8 segments", preserving(index, {"a.b.c.d.e.f.g.h"}), {}},
        {"segment of 64", preserving(index, {std::string(64, 's')}), {}},
        {"a beside ab", preserving(index, {"a", "ab", "a_b.c"}), {}},
        {"every allowed character", preserving(index, {"azAZ09_@-"}), {}},
        {"Index: state", preserving(index, {"state"}), {}},
        {"Index: state.document_version", preserving(index, {"state.document_version"}), {}},
        {"Index: state.x", preserving(index, {"state.x"}), {}},
        {"versioned: state.x", preserving(versioned, {"state.x", "state.document_versions"}), {}},
        {"retryOnConflict 1", preserving(versioned, {"case"}), retryPolicy(1)},
        {"retryOnConflict 100", index, retryPolicy(wr::MAX_RETRY_ON_CONFLICT)},
    };
    for (const auto& g : good)
    {
        SCOPED_TRACE(g.what);
        auto op = g.op;
        op.onConflict = g.onConflict;
        const auto submit = writer->submit(op, results->callback(key++));
        EXPECT_TRUE(submit.accepted) << ic::toString(submit.cause) << ": " << submit.reason;
    }
    ASSERT_TRUE(sink->waitDispatched(good.size()));
    EXPECT_EQ(sink->resolveHeld(), good.size());
    ASSERT_TRUE(results->waitTotal(good.size()));
    EXPECT_EQ(results->total(), good.size()) << "no refused submit ever calls back";
    expectInvariants(stats("b"));
}

// ---- ReplacePreserving with values applied only when the write creates the document (WriteMode::createValues).

namespace create_vectors
{
    /// The two create sources written out byte for byte: the preserving sources with the create statement
    /// inserted right after the statement that copies params.doc.
    const std::string CREATE_SOURCE_BYTES =
        "def kept = []; for (def p : params.paths) { def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last && cur instanceof Map; ++i) { cur = cur.get(p[i]); } "
        "if (cur instanceof Map && cur.containsKey(p[last])) { kept.add([p, cur.get(p[last])]); } } "
        "ctx._source = new HashMap(params.doc); "
        "if (ctx.op == 'create') { for (int j = 0; j < params.paths.size(); ++j) "
        "{ kept.add([params.paths[j], params.create[j]]); } } "
        "for (def k : kept) { def p = k[0]; def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last; ++i) { def next = cur.get(p[i]); "
        "next = next instanceof Map ? new HashMap(next) : new HashMap(); cur.put(p[i], next); cur = next; } "
        "cur.put(p[last], k[1]); }";
    const std::string CREATE_VERSIONED_SOURCE_BYTES =
        "def t = ctx._source?.state; def v = t instanceof Map ? t.document_version : null; "
        "if (!(v instanceof Number) || v <= params.doc_version) { "
        "def kept = []; for (def p : params.paths) { def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last && cur instanceof Map; ++i) { cur = cur.get(p[i]); } "
        "if (cur instanceof Map && cur.containsKey(p[last])) { kept.add([p, cur.get(p[last])]); } } "
        "def o = new HashMap(params.doc); "
        "if (ctx.op == 'create') { for (int j = 0; j < params.paths.size(); ++j) "
        "{ kept.add([params.paths[j], params.create[j]]); } } "
        "for (def k : kept) { def p = k[0]; def cur = o; int last = p.size() - 1; "
        "for (int i = 0; i < last; ++i) { def next = cur.get(p[i]); "
        "next = next instanceof Map ? new HashMap(next) : new HashMap(); cur.put(p[i], next); cur = next; } "
        "cur.put(p[last], k[1]); } "
        "if (params.skip == true && ctx.op != 'create' && ctx._source.equals(o)) { ctx.op = 'none' } "
        "else { ctx._source = o } "
        "} else { ctx.op = 'none' }";

    /// The value restored at `wazuh.case` on create.
    const std::string CASE_VALUE = R"({"status":"open","by":"rule"})";

    /// The vectors' op (`001"x`, version 42 when versioned) preserving `wazuh.case` with CASE_VALUE.
    ic::Op op(bool versioned)
    {
        auto o = preserving_vectors::op(versioned);
        o.mode.preservedPaths = {"wazuh.case"};
        o.mode.createValues = {CASE_VALUE};
        return o;
    }

    /// The lines of op(versioned) with every byte a literal, the script sources included; `retry` = Retry{5}.
    std::string wazuhCaseVector(bool versioned, bool retry)
    {
        return std::string(retry ? R"({"update":{"_index":"wazuh-states-a","_id":"001\"x","retry_on_conflict":5}})"
                                 : R"({"update":{"_index":"wazuh-states-a","_id":"001\"x"}})") +
               "\n" + R"({"script":{"source":")" + (versioned ? CREATE_VERSIONED_SOURCE_BYTES : CREATE_SOURCE_BYTES) +
               (versioned ? R"(","lang":"painless","params":{"doc_version":42,"paths":[["wazuh","case"]],)"
                          : R"(","lang":"painless","params":{"paths":[["wazuh","case"]],)") +
               R"("create":[{"status":"open","by":"rule"}],)"
               R"("doc":{"case":{"status":"open"},"a":{"b":"agent","c":1},"state":{"document_version":7}}}},)"
               R"("upsert":{},"scripted_upsert":true})"
               "\n";
    }

    /// The plain vector without Retry as one literal line pair.
    const std::string WAZUH_CASE_INDEX_LINES =
        "{\"update\":{\"_index\":\"wazuh-states-a\",\"_id\":\"001\\\"x\"}}\n"
        "{\"script\":{\"source\":\""
        "def kept = []; for (def p : params.paths) { def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last && cur instanceof Map; ++i) { cur = cur.get(p[i]); } "
        "if (cur instanceof Map && cur.containsKey(p[last])) { kept.add([p, cur.get(p[last])]); } } "
        "ctx._source = new HashMap(params.doc); "
        "if (ctx.op == 'create') { for (int j = 0; j < params.paths.size(); ++j) "
        "{ kept.add([params.paths[j], params.create[j]]); } } "
        "for (def k : kept) { def p = k[0]; def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last; ++i) { def next = cur.get(p[i]); "
        "next = next instanceof Map ? new HashMap(next) : new HashMap(); cur.put(p[i], next); cur = next; } "
        "cur.put(p[last], k[1]); }"
        "\",\"lang\":\"painless\",\"params\":{\"paths\":[[\"wazuh\",\"case\"]],"
        "\"create\":[{\"status\":\"open\",\"by\":\"rule\"}],"
        "\"doc\":{\"case\":{\"status\":\"open\"},\"a\":{\"b\":\"agent\",\"c\":1},"
        "\"state\":{\"document_version\":7}}}},\"upsert\":{},\"scripted_upsert\":true}\n";
} // namespace create_vectors

// Index / IndexVersionedScript + ReplacePreserving{wazuh.case} with one create value ⇒ the literal line pairs: the
// create source of the kind (691 and 958 bytes, the preserving sources with the create statement), `"create":[<value>]`
// between `"paths"` and `"doc"`, the document once and `"upsert":{}`, with and without Retry; the charge through submit
// is the vector's size plus the reserve. Mutants: the preserving source kept for an op with values; `create` after
// `doc`.
// The longest line a write can have: versioned, asked to skip unchanged documents, with a create value. The same
// bytes as the create vector plus `,"skip":true` after the version, and never above what estimateCharge reserves.
TEST_F(WriteTest, EncodingCreateValueWithSkipUnchanged)
{
    for (const bool retry : {false, true})
    {
        SCOPED_TRACE(retry ? "Retry{5}" : "Success");
        auto expected = create_vectors::wazuhCaseVector(true, retry);
        const std::string version = R"("doc_version":42)";
        const auto at = expected.find(version);
        ASSERT_NE(at, std::string::npos);
        expected.insert(at + version.size(), R"(,"skip":true)");

        auto op = create_vectors::op(true);
        op.mode.skipUnchanged = true;
        const auto estimate = ic::estimateCharge(op, 0);
        const auto encoded = wr::encode(std::move(op), retry ? retryPolicy(5) : ic::ConflictPolicy {});
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        EXPECT_EQ(wireOf(encoded.value), expected);
        EXPECT_EQ(encoded.value.wire(), expected.size());
        EXPECT_GE(estimate, expected.size()) << "the estimate is below the wire";
    }
}

TEST_F(WriteTest, EncodingCreateValueShapes)
{
    EXPECT_EQ(std::string(wr::PRESERVE_CREATE_SOURCE), create_vectors::CREATE_SOURCE_BYTES);
    EXPECT_EQ(std::string(wr::PRESERVE_CREATE_VERSIONED_SOURCE), create_vectors::CREATE_VERSIONED_SOURCE_BYTES);
    EXPECT_EQ(wr::PRESERVE_CREATE_SOURCE.size(), 691u);
    EXPECT_EQ(wr::PRESERVE_CREATE_VERSIONED_SOURCE.size(), 958u);
    EXPECT_EQ(wr::PRESERVE_CREATE_SOURCE.size(), wr::PRESERVE_SOURCE.size() + 125u);
    EXPECT_EQ(wr::PRESERVE_CREATE_VERSIONED_SOURCE.size(), wr::PRESERVE_VERSIONED_SOURCE.size() + 125u);

    for (const bool versioned : {false, true})
    {
        for (const bool retry : {false, true})
        {
            SCOPED_TRACE(std::string(versioned ? "versioned" : "index") + (retry ? " + Retry{5}" : ""));
            const auto expected = create_vectors::wazuhCaseVector(versioned, retry);
            auto op = create_vectors::op(versioned);
            const auto encoded = wr::encode(std::move(op), retry ? retryPolicy(5) : ic::ConflictPolicy {});
            ASSERT_TRUE(encoded.ok()) << encoded.reason;
            const auto wire = wireOf(encoded.value);
            EXPECT_EQ(wire, expected);
            EXPECT_EQ(encoded.value.wire(), expected.size());
            EXPECT_TRUE(encoded.value.body.empty()) << "a script kind keeps every line in head";
            EXPECT_TRUE(op.body.empty()) << "the body is moved into the lines";
            EXPECT_EQ(occurrences(wire, preserving_vectors::DOC), 1u) << "params.doc only";
            EXPECT_EQ(occurrences(wire, R"("upsert":{})"), 1u);
            const auto paths = wire.find(R"("paths":[["wazuh","case"]])");
            const auto create = wire.find(R"(,"create":[{"status":"open","by":"rule"}],"doc":)");
            const auto doc = wire.find(R"("doc":)");
            ASSERT_NE(paths, std::string::npos);
            ASSERT_NE(create, std::string::npos);
            EXPECT_LT(paths, create);
            EXPECT_LT(create, doc) << "create between paths and doc";
            EXPECT_EQ(occurrences(wire, R"("create":)"), 1u);
            if (!versioned && !retry)
            {
                EXPECT_EQ(wire, create_vectors::WAZUH_CASE_INDEX_LINES);
            }
        }
    }

    // Through submit: the sink receives the vector and the bucket charges its size plus the reserve.
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1)});
    auto writer = c->writer("b");
    std::size_t expectedBatches = 0;
    for (const bool versioned : {false, true})
    {
        SCOPED_TRACE(versioned ? "versioned" : "index");
        auto op = create_vectors::op(versioned);
        op.onConflict = retryPolicy(5);
        const auto expected = create_vectors::wazuhCaseVector(versioned, true);
        const auto before = stats("b").charge;
        const auto submit = writer->submit(op);
        ASSERT_TRUE(submit.accepted) << ic::toString(submit.cause) << ": " << submit.reason;
        ASSERT_TRUE(sink->waitDispatched(++expectedBatches));
        auto batches = sink->take();
        ASSERT_EQ(batches.size(), 1u);
        ASSERT_EQ(batches[0].ops.size(), 1u);
        EXPECT_EQ(wireOf(*batches[0].ops[0]), expected);
        EXPECT_EQ(stats("b").charge - before, expected.size() + wr::RESULT_RESERVE);
        m_path->resolve(bucketOf(*batches[0].ops[0]), batches[0].ops[0], TestSink::ok());
    }
    expectInvariants(stats("b"));
}

// Two preserved paths with two values ⇒ `"create":[v0,v1]` in the order of the paths (also reordered), the create
// source and the paths unchanged. Mutant: the values joined in another order or without the comma.
TEST_F(WriteTest, EncodingCreateValueTwoPaths)
{
    for (const bool versioned : {false, true})
    {
        SCOPED_TRACE(versioned ? "versioned" : "index");
        auto op = preserving_vectors::op(versioned); // Paths case, a.b.
        op.mode.createValues = {R"({"status":"new"})", R"("v1")"};
        const auto encoded = wr::encode(std::move(op), ic::ConflictPolicy {});
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        const auto wire = wireOf(encoded.value);
        EXPECT_NE(wire.find(std::string(R"({"script":{"source":")") +
                            std::string(versioned ? wr::PRESERVE_CREATE_VERSIONED_SOURCE : wr::PRESERVE_CREATE_SOURCE) +
                            R"(","lang":"painless","params":{)"),
                  std::string::npos);
        EXPECT_NE(wire.find(R"("paths":[["case"],["a","b"]],"create":[{"status":"new"},"v1"],"doc":{)"),
                  std::string::npos)
            << wire;

        auto reordered = preserving_vectors::op(versioned);
        reordered.mode.preservedPaths = {"a.b", "case"};
        reordered.mode.createValues = {R"("v1")", R"({"status":"new"})"};
        const auto encodedReordered = wr::encode(std::move(reordered), ic::ConflictPolicy {});
        ASSERT_TRUE(encodedReordered.ok()) << encodedReordered.reason;
        EXPECT_NE(wireOf(encodedReordered.value)
                      .find(R"("paths":[["a","b"],["case"]],"create":["v1",{"status":"new"}],"doc":{)"),
                  std::string::npos)
            << wireOf(encodedReordered.value);
        EXPECT_EQ(wireOf(encodedReordered.value).size(), wire.size());
    }
}

// Every refusal of createValues is InvalidArgument with a reason `mode: createValues…` that never echoes the value,
// on encode() and through submit (counted, nothing charged): values with Replace; a count other than 0 or one per
// path; empty; a '\n' (also in a bucket with trustedBodies); null; a blank at either end; `tru`; `{} {}`; with Replace,
// no paths, on IndexAutoId after a warm head cache (a cache hit still validates the mode). Mutants: the '\n' search
// skipped with trustedBodies; values accepted without ReplacePreserving; nlohmann::json::accept replaced by a prefix
// parse.
TEST_F(WriteTest, EncodingCreateValueRejects)
{
    const std::string MARK = "Zq7mark";
    const auto index = preserving(make(ic::Op::Kind::Index, "i", "1", "{}"), {"wazuh.case"});
    const auto versioned = preserving(make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "1"), {"wazuh.case"});
    const auto withValues = [](ic::Op op, std::vector<std::string> values)
    {
        op.mode.createValues = std::move(values);
        return op;
    };
    auto replace = make(ic::Op::Kind::Index, "i", "1", "{}");
    replace.mode.createValues = {"\"" + MARK + "\""};
    auto twoPaths = preserving(make(ic::Op::Kind::Index, "i", "1", "{}"), {"wazuh.case", "wazuh.note"});
    // Every refusal is compared whole: the rule that fired, in the order newline, blank, JSON, null.
    const std::string COUNT = "mode: createValues must be empty or hold one value per preservedPaths entry";
    const std::string NEWLINE = "mode: createValues[0] contains '\\n' (compact JSON expected)";
    const std::string BLANK = "mode: createValues[0] starts or ends with a blank (compact JSON expected)";
    const std::string NOT_JSON = "mode: createValues[0] is not one complete JSON value";
    const std::string IS_NULL = "mode: createValues[0] is null";
    struct Bad final
    {
        const char* what;
        ic::Op op;
        std::string reason;
    };
    std::vector<Bad> bad {
        {"values with Replace", replace, "mode: createValues requires ReplacePreserving"},
        {"1 value for 2 paths", withValues(twoPaths, {"\"" + MARK + "\""}), COUNT},
        {"2 values for 1 path", withValues(index, {"\"" + MARK + "\"", "1"}), COUNT},
        {"empty value", withValues(index, {""}), NOT_JSON},
        {"a newline", withValues(index, {"{\"" + MARK + "\":\n1}"}), NEWLINE},
        {"a newline (versioned)", withValues(versioned, {"{\"" + MARK + "\":\n1}"}), NEWLINE},
        {"a newline at the end", withValues(index, {"1\n"}), NEWLINE},
        {"null", withValues(index, {"null"}), IS_NULL},
        {"null (versioned)", withValues(versioned, {"null"}), IS_NULL},
        {"leading blank", withValues(index, {" \"" + MARK + "\""}), BLANK},
        {"trailing blank", withValues(index, {"\"" + MARK + "\" "}), BLANK},
        {"leading tab", withValues(index, {"\t\"" + MARK + "\""}), BLANK},
        {"trailing tab", withValues(index, {"1\t"}), BLANK},
        {"leading carriage return", withValues(index, {"\r1"}), BLANK},
        {"trailing carriage return", withValues(index, {"1\r"}), BLANK},
        {"tru", withValues(index, {"tru"}), NOT_JSON},
        {"two values in one", withValues(index, {"{} {}"}), NOT_JSON},
        {"trailing token", withValues(index, {"{\"" + MARK + "\":1}x"}), NOT_JSON},
        {"a byte-order mark first",
         withValues(index,
                    {"\xEF\xBB\xBF"
                     "1"}),
         NOT_JSON},
        {"bytes after a raw NUL", withValues(index, {std::string("{}\0x", 4)}), NOT_JSON},
        {"second of two invalid",
         withValues(twoPaths, {"1", "{\"" + MARK + "\""}),
         "mode: createValues[1] is not one complete JSON value"},
    };
    for (auto& b : bad)
    {
        SCOPED_TRACE(b.what);
        for (const bool trusted : {false, true})
        {
            auto copy = b.op;
            const auto encoded = wr::encode(std::move(copy), ic::ConflictPolicy {}, trusted);
            EXPECT_EQ(encoded.cause, ic::Cause::InvalidArgument);
            EXPECT_EQ(encoded.reason, b.reason);
            EXPECT_EQ(encoded.reason.find(MARK), std::string::npos) << "no consumer bytes: " << encoded.reason;
            EXPECT_EQ(copy.body, b.op.body) << "a refused op is left untouched";
        }
    }

    // A warm head cache for (IndexAutoId, i): an op on it with Replace, no paths and values is still refused.
    {
        SCOPED_TRACE("Replace on IndexAutoId after a warm head cache");
        wr::HeadTable heads;
        const auto warm = wr::encode(
            make(ic::Op::Kind::IndexAutoId, "i-create-warm", "", "{}"), ic::ConflictPolicy {}, false, &heads);
        ASSERT_TRUE(warm.ok()) << warm.reason;
        ASSERT_NE(warm.value.cachedHead, nullptr) << "precondition: the cache holds (IndexAutoId, i-create-warm)";
        auto op = make(ic::Op::Kind::IndexAutoId, "i-create-warm", "", "{}");
        op.mode.createValues = {"\"" + MARK + "\""};
        const auto refused = wr::encode(std::move(op), ic::ConflictPolicy {}, false, &heads);
        EXPECT_EQ(refused.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(refused.reason, "mode: createValues requires ReplacePreserving");
        EXPECT_EQ(refused.reason.find(MARK), std::string::npos) << refused.reason;
        EXPECT_EQ(op.body, "{}") << "on failure the op is untouched";
    }

    // Through submit, in a scanning bucket and in one with trustedBodies: refused, counted, nothing charged.
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto trustedSpec = bucketSpec("t", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1);
    trustedSpec.trustedBodies = true;
    auto c = client("c", {bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1), trustedSpec});
    for (const char* bucket : {"b", "t"})
    {
        auto writer = c->writer(bucket);
        for (auto& b : bad)
        {
            SCOPED_TRACE(std::string(bucket) + ": " + b.what);
            const auto submit = writer->submit(b.op);
            EXPECT_FALSE(submit.accepted);
            EXPECT_EQ(submit.cause, ic::Cause::InvalidArgument);
            EXPECT_EQ(submit.reason, b.reason);
            EXPECT_EQ(submit.reason.find(MARK), std::string::npos) << submit.reason;
        }
        const auto s = stats(bucket);
        EXPECT_EQ(s.invalidArgument, bad.size());
        EXPECT_EQ(s.accepted, 0u);
        EXPECT_EQ(s.charge, 0u);
        expectInvariants(s);
    }

    // The boundaries: values of each JSON type, one per path, accepted.
    auto writer = c->writer("b");
    const std::vector<ic::Op> good {
        withValues(index, {R"({"a":[1,{"b":null}]})"}),
        withValues(index, {"\"text\""}),
        withValues(index, {"0"}),
        withValues(index, {"false"}),
        withValues(index, {"[]"}),
        withValues(versioned, {R"({"a": 1})"}),
        withValues(twoPaths, {"1", "{}"}),
    };
    for (const auto& op : good)
    {
        // Each value reaches the wire byte for byte, in the order of the paths.
        std::string expected = R"(,"create":[)";
        for (std::size_t i = 0; i < op.mode.createValues.size(); ++i)
        {
            expected += (i > 0 ? "," : "") + op.mode.createValues[i];
        }
        expected += R"(],"doc":)";
        auto copy = op;
        const auto encoded = wr::encode(std::move(copy), ic::ConflictPolicy {});
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        EXPECT_NE(wireOf(encoded.value).find(expected), std::string::npos) << wireOf(encoded.value);
    }
    auto results = Results::create();
    std::uint64_t key = 0;
    for (const auto& op : good)
    {
        const auto submit = writer->submit(op, results->callback(key++));
        EXPECT_TRUE(submit.accepted) << ic::toString(submit.cause) << ": " << submit.reason;
    }
    ASSERT_TRUE(sink->waitDispatched(good.size()));
    EXPECT_EQ(sink->resolveHeld(), good.size());
    ASSERT_TRUE(results->waitTotal(good.size()));
    expectInvariants(stats("b"));
}

// Every refused submit says why. InvalidArgument names the field first (encode's reason); QueueFull and
// PayloadTooLarge carry a non-empty reason; an accepted submit carries none. Replaces
// PerOpConflictPolicyRefusedUntilE3c: a per-op onConflict is no longer refused (EncodingConflictRetryLine covers its
// effect), and the op with it is accepted, charged and resolved like any other.
TEST_F(WriteTest, SubmitCarriesReason)
{
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    const auto size = wireSize(indexOp("x", 1000));
    const std::size_t maxBytes = size + 100;
    // Room for two ops: the third is QueueFull; an op over maxBytes is PayloadTooLarge.
    auto c = client("c", {bucketSpec("b", 2 * (size + wr::RESULT_RESERVE) + 10, ic::Overflow::Kind::Reject, maxBytes)});
    auto writer = c->writer("b");
    auto results = Results::create();

    const std::vector<std::pair<ic::Op, std::string>> invalid {
        {make(ic::Op::Kind::Index, "a b", "1", "{}"), "index:"},
        {make(ic::Op::Kind::Index, "i", "", "{}"), "id:"},
        {make(ic::Op::Kind::IndexVersionedScript, "i", "1", "{}", "x"), "version:"},
        {make(ic::Op::Kind::Index, "i", "1", ""), "body:"},
        {preserving(make(ic::Op::Kind::Index, "i", "1", "{}"), {"a..b"}), "mode:"},
    };
    std::uint64_t key = 0;
    for (const auto& [op, field] : invalid)
    {
        SCOPED_TRACE(field);
        const auto submit = writer->submit(op, results->callback(key++));
        EXPECT_FALSE(submit.accepted);
        EXPECT_EQ(submit.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(submit.reason.rfind(field, 0), 0u) << submit.reason;
        EXPECT_GT(submit.reason.size(), field.size()) << "the field and why";
    }
    auto retryZero = indexOp("x", 1000);
    retryZero.onConflict = retryPolicy(0);
    const auto policy = writer->submit(retryZero, results->callback(key++));
    EXPECT_EQ(policy.cause, ic::Cause::InvalidArgument);
    EXPECT_EQ(policy.reason.rfind("onConflict.retryOnConflict:", 0), 0u) << policy.reason;

    const auto tooLarge = writer->submit(indexOp("x", maxBytes), results->callback(key++));
    EXPECT_FALSE(tooLarge.accepted);
    EXPECT_EQ(tooLarge.cause, ic::Cause::PayloadTooLarge);
    EXPECT_FALSE(tooLarge.reason.empty()) << "PayloadTooLarge carries a reason";
    EXPECT_NE(tooLarge.reason, ic::toString(ic::Cause::PayloadTooLarge)) << tooLarge.reason;

    // A per-op onConflict is accepted: the op is charged and resolved like any other.
    for (int i = 0; i < 2; ++i)
    {
        auto op = indexOp("x" + std::to_string(i), 1000);
        op.onConflict = i == 0 ? retryPolicy(3) : ic::ConflictPolicy {};
        const auto accepted = writer->submit(op, results->callback(key++));
        EXPECT_TRUE(accepted.accepted) << ic::toString(accepted.cause) << ": " << accepted.reason;
        EXPECT_TRUE(accepted.reason.empty()) << accepted.reason;
    }
    const auto full = writer->submit(indexOp("y", 1000), results->callback(key++));
    EXPECT_FALSE(full.accepted);
    EXPECT_EQ(full.cause, ic::Cause::QueueFull);
    EXPECT_FALSE(full.reason.empty()) << "QueueFull carries a reason";
    EXPECT_NE(full.reason, ic::toString(ic::Cause::QueueFull)) << full.reason;

    auto s = stats("b");
    EXPECT_EQ(s.invalidArgument, invalid.size() + 1);
    EXPECT_EQ(s.payloadTooLarge, 1u);
    EXPECT_EQ(s.rejectedQueueFull, 1u);
    EXPECT_EQ(s.accepted, 2u);
    EXPECT_EQ(s.charge, wireSize(indexOp("x0", 1000)) + wireSize(indexOp("x1", 1000)) + 2 * wr::RESULT_RESERVE);
    expectInvariants(s);
    // The two accepted ops are pending (no threshold crossed): the close hands them to the sink, which resolves them.
    c->requestClose();
    ASSERT_TRUE(component::eventually(
        [&]
        {
            sink->resolveHeld();
            return results->total() >= 2;
        },
        5s));
    EXPECT_EQ(results->total(), 2u) << "only the accepted ops call back";
    expectInvariants(stats("b"));
}

namespace
{
    /// The action line (with its '\n') of a kind that carries its body verbatim: the frozen vector minus body + '\n'.
    std::string actionLine(const std::string& vector, const std::string& doc)
    {
        return vector.substr(0, vector.size() - doc.size() - 1);
    }
} // namespace

// The kinds without `_id` share their action line through the write path's HeadTable, reached by a
// thread_local cache keyed by (table generation, kind, index). On one thread: A, A again, B, an unsafe index, A, and A
// as the other kind without `_id`. Every encoding is the frozen vector; the second A shares the first's head, B and the
// other kind do not; the unsafe index is still refused (a hit never skips the validation of a different index). Mutant
// m7 (the cache hits without comparing the index).
TEST_F(WriteTest, SharedHeadIndexChange)
{
    wr::HeadTable heads; // The write path's table, here the case's.
    const std::string doc = R"({"agent":{"id":"001"},"event":{"n":1}})";
    const std::string a = "wazuh-events-shared-a";
    const std::string b = "wazuh-events-shared-b";
    const auto expectVector = [&](const wr::Encoded& encoded, const std::string& vector)
    {
        EXPECT_EQ(wireOf(encoded), vector);
        EXPECT_EQ(encoded.wire(), vector.size());
        EXPECT_EQ(std::string(encoded.headView()), actionLine(vector, doc));
        EXPECT_EQ(encoded.body, doc);
    };

    const auto first =
        wr::encode(make(ic::Op::Kind::IndexDataStream, a, "", doc), ic::ConflictPolicy {}, false, &heads);
    ASSERT_TRUE(first.ok()) << first.reason;
    expectVector(first.value, v1Create(a, doc));
    ASSERT_NE(first.value.cachedHead, nullptr) << "a kind without _id shares its head";

    const auto again =
        wr::encode(make(ic::Op::Kind::IndexDataStream, a, "", doc), ic::ConflictPolicy {}, false, &heads);
    ASSERT_TRUE(again.ok()) << again.reason;
    expectVector(again.value, v1Create(a, doc));
    EXPECT_EQ(again.value.cachedHead, first.value.cachedHead) << "the same index reuses the cached head";

    const auto other =
        wr::encode(make(ic::Op::Kind::IndexDataStream, b, "", doc), ic::ConflictPolicy {}, false, &heads);
    ASSERT_TRUE(other.ok()) << other.reason;
    expectVector(other.value, v1Create(b, doc));
    ASSERT_NE(other.value.cachedHead, nullptr);
    EXPECT_NE(other.value.cachedHead, first.value.cachedHead) << "another index has its own head";

    for (const std::string unsafe : {std::string("wazuh-events/x"), std::string(""), std::string("a\"b")})
    {
        SCOPED_TRACE(unsafe);
        auto op = make(ic::Op::Kind::IndexDataStream, unsafe, "", doc);
        const auto refused = wr::encode(std::move(op), ic::ConflictPolicy {}, false, &heads);
        EXPECT_FALSE(refused.ok());
        EXPECT_EQ(refused.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(refused.reason.rfind("index:", 0), 0u) << refused.reason;
        EXPECT_EQ(op.body, doc) << "on failure the op is untouched";
    }

    const auto back = wr::encode(make(ic::Op::Kind::IndexDataStream, a, "", doc), ic::ConflictPolicy {}, false, &heads);
    ASSERT_TRUE(back.ok()) << back.reason;
    expectVector(back.value, v1Create(a, doc));
    ASSERT_NE(back.value.cachedHead, nullptr);

    // The kind is part of the key: IndexAutoId on the cached index is an `index` action, not the cached `create`.
    const auto autoId = wr::encode(make(ic::Op::Kind::IndexAutoId, a, "", doc), ic::ConflictPolicy {}, false, &heads);
    ASSERT_TRUE(autoId.ok()) << autoId.reason;
    expectVector(autoId.value, v1Index(a, "", doc));
    ASSERT_NE(autoId.value.cachedHead, nullptr);
    EXPECT_NE(autoId.value.cachedHead, back.value.cachedHead);
    const auto autoIdAgain =
        wr::encode(make(ic::Op::Kind::IndexAutoId, a, "", doc), ic::ConflictPolicy {}, false, &heads);
    ASSERT_TRUE(autoIdAgain.ok()) << autoIdAgain.reason;
    expectVector(autoIdAgain.value, v1Index(a, "", doc));
    EXPECT_EQ(autoIdAgain.value.cachedHead, autoId.value.cachedHead);

    // The shared head outlives the cache entry: the first encodings still give their bytes after the cache moved on.
    expectVector(first.value, v1Create(a, doc));
    expectVector(other.value, v1Create(b, doc));
}

// A cache hit skips only the index checks, never the policy nor the mode. With the cache
// warm for (IndexDataStream, A), an op on A with an invalid effective policy (Retry with retryOnConflict 0) and another
// with an invalid mode (ReplacePreserving on IndexDataStream) are InvalidArgument naming their field, and a valid op
// on A still hits afterwards. Mutant: the `if (hit)` shortcut moved above validatePolicy/validateMode.
TEST_F(WriteTest, SharedHeadHitStillValidatesPolicyAndMode)
{
    wr::HeadTable heads;
    const std::string doc = R"({"agent":{"id":"001"},"event":{"n":1}})";
    const std::string a = "wazuh-events-shared-validate";
    const auto warm = wr::encode(make(ic::Op::Kind::IndexDataStream, a, "", doc), ic::ConflictPolicy {}, false, &heads);
    ASSERT_TRUE(warm.ok()) << warm.reason;
    ASSERT_NE(warm.value.cachedHead, nullptr) << "precondition: the cache holds (IndexDataStream, A)";

    {
        SCOPED_TRACE("invalid policy on a hit");
        auto op = make(ic::Op::Kind::IndexDataStream, a, "", doc);
        const auto refused = wr::encode(std::move(op), retryPolicy(0), false, &heads);
        EXPECT_FALSE(refused.ok());
        EXPECT_EQ(refused.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(refused.reason.rfind("onConflict.retryOnConflict:", 0), 0u) << refused.reason;
        EXPECT_EQ(op.body, doc) << "on failure the op is untouched";
    }
    {
        SCOPED_TRACE("invalid mode on a hit");
        auto op = preserving(make(ic::Op::Kind::IndexDataStream, a, "", doc), {"case"});
        const auto refused = wr::encode(std::move(op), ic::ConflictPolicy {}, false, &heads);
        EXPECT_FALSE(refused.ok());
        EXPECT_EQ(refused.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(refused.reason.rfind("mode:", 0), 0u) << refused.reason;
        EXPECT_EQ(op.body, doc) << "on failure the op is untouched";
    }

    const auto again =
        wr::encode(make(ic::Op::Kind::IndexDataStream, a, "", doc), ic::ConflictPolicy {}, false, &heads);
    ASSERT_TRUE(again.ok()) << again.reason;
    EXPECT_EQ(again.value.cachedHead, warm.value.cachedHead) << "the refusals left the cache warm";
    EXPECT_EQ(wireOf(again.value), v1Create(a, doc));
}

// Only the kinds without `_id` share a head. Index (with `_id`), Delete and the script kinds on the index
// just cached keep their own lines (`sharedHead` empty) and give the frozen vectors.
TEST_F(WriteTest, SharedHeadOnlyWithoutId)
{
    wr::HeadTable heads;
    const std::string doc = R"({"agent":{"id":"001"},"state":{"document_version":7}})";
    const std::string index = "wazuh-states-shared";
    const auto warm =
        wr::encode(make(ic::Op::Kind::IndexDataStream, index, "", doc), ic::ConflictPolicy {}, false, &heads);
    ASSERT_TRUE(warm.ok()) << warm.reason;
    ASSERT_NE(warm.value.cachedHead, nullptr) << "precondition: the cache holds this index";

    for (const auto& c : everyKind())
    {
        if (c.op.kind == ic::Op::Kind::IndexAutoId || c.op.kind == ic::Op::Kind::IndexDataStream)
        {
            continue;
        }
        SCOPED_TRACE(c.name);
        auto op = c.op;
        op.index = index;
        std::string vector;
        switch (c.op.kind)
        {
            case ic::Op::Kind::Index: vector = v1Index(index, c.op.id, doc); break;
            case ic::Op::Kind::Delete: vector = v1Delete(index, c.op.id); break;
            default: vector = v1ScriptedUpdate(index, c.op.id, c.op.version, doc); break;
        }
        const auto encoded = wr::encode(std::move(op), ic::ConflictPolicy {}, false, &heads);
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        EXPECT_EQ(encoded.value.cachedHead, nullptr) << "a kind with _id never shares its head";
        EXPECT_EQ(wireOf(encoded.value), vector);
        EXPECT_EQ(encoded.value.wire(), vector.size());
        EXPECT_EQ(std::string(encoded.value.headView()), encoded.value.head);
    }

    // ReplacePreserving (an update with a script) on the same index: no shared head either.
    auto preservingOp = preserving(make(ic::Op::Kind::Index, index, "001_x", doc), {"case"});
    const auto preserved = wr::encode(std::move(preservingOp), ic::ConflictPolicy {}, false, &heads);
    ASSERT_TRUE(preserved.ok()) << preserved.reason;
    EXPECT_EQ(preserved.value.cachedHead, nullptr);
    EXPECT_EQ(wireOf(preserved.value).rfind(R"({"update":{"_index":")" + index + R"(","_id":"001_x"}})" + "\n", 0), 0u)
        << wireOf(preserved.value);
}

// The cache is per thread over one table. Two threads encode 10 000 IndexDataStream ops each, at the
// same time, each into its own index: every Encoded has the bytes of its own index (no head of the other thread), and
// within a thread they all share one head.
TEST_F(WriteTest, SharedHeadPerThread)
{
    wr::HeadTable table; // One table for both threads (the write path's): each thread reaches it by its own cache.
    constexpr std::size_t OPS = 10000;
    const std::string doc = R"({"n":1})";
    const std::vector<std::string> indices {"wazuh-events-thread-a", "wazuh-events-thread-b"};
    std::atomic<int> ready {0};
    std::atomic<bool> go {false};
    std::vector<std::size_t> mismatches(indices.size(), 0);
    std::vector<std::size_t> unshared(indices.size(), 0);
    std::vector<const std::string*> heads(indices.size(), nullptr);
    std::vector<std::thread> threads;
    for (std::size_t t = 0; t < indices.size(); ++t)
    {
        threads.emplace_back(
            [&, t]
            {
                const auto expected = v1Create(indices[t], doc);
                std::vector<wr::Encoded> kept;
                kept.reserve(OPS);
                ++ready;
                while (!go.load())
                {
                    std::this_thread::yield();
                }
                for (std::size_t i = 0; i < OPS; ++i)
                {
                    auto encoded = wr::encode(
                        make(ic::Op::Kind::IndexDataStream, indices[t], "", doc), ic::ConflictPolicy {}, false, &table);
                    if (!encoded.ok() || wireOf(encoded.value) != expected)
                    {
                        ++mismatches[t];
                        continue;
                    }
                    kept.push_back(std::move(encoded.value));
                }
                // Checked after both threads are done encoding (the heads are kept alive): no mix between threads.
                for (const auto& encoded : kept)
                {
                    if (wireOf(encoded) != expected)
                    {
                        ++mismatches[t];
                    }
                    if (encoded.cachedHead == nullptr || encoded.cachedHead != kept.front().cachedHead)
                    {
                        ++unshared[t];
                    }
                }
                heads[t] = kept.empty() ? nullptr : kept.front().cachedHead;
            });
    }
    while (ready.load() < static_cast<int>(indices.size()))
    {
        std::this_thread::yield();
    }
    go = true;
    for (auto& thread : threads)
    {
        thread.join();
    }
    for (std::size_t t = 0; t < indices.size(); ++t)
    {
        SCOPED_TRACE(indices[t]);
        EXPECT_EQ(mismatches[t], 0u) << "an Encoded with the bytes of the other thread's index";
        EXPECT_EQ(unshared[t], 0u) << "one index on one thread shares one head";
        EXPECT_NE(heads[t], nullptr);
    }
    EXPECT_NE(heads[0], heads[1]) << "each index has its own line";
}

// BucketSpec::trustedBodies (default false). A body with a raw '\n' is InvalidArgument ("body:") in a default
// bucket through post, submit and Group::add, and accepted as is in a trusted bucket (its lines carry the body
// verbatim); an empty body is InvalidArgument either way. The same on wr::encode's trustedBody argument. Mutant m8
// (trustedBodies ignored: always scans).
TEST_F(WriteTest, TrustedBodiesSkipScan)
{
    const std::string newline = "{\"a\":1}\n{\"b\":2}";
    const std::string index = "wazuh-events-trusted";
    EXPECT_FALSE(ic::BucketSpec {}.trustedBodies) << "the default scans the body";

    {
        auto op = make(ic::Op::Kind::IndexDataStream, index, "", newline);
        const auto scanned = wr::encode(std::move(op), ic::ConflictPolicy {});
        EXPECT_EQ(scanned.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(scanned.reason.rfind("body:", 0), 0u) << scanned.reason;
        EXPECT_EQ(op.body, newline) << "on failure the op is untouched";
        const auto trusted =
            wr::encode(make(ic::Op::Kind::IndexDataStream, index, "", newline), ic::ConflictPolicy {}, true);
        ASSERT_TRUE(trusted.ok()) << trusted.reason;
        EXPECT_EQ(wireOf(trusted.value), v1Create(index, newline));
        const auto trustedIndex =
            wr::encode(make(ic::Op::Kind::Index, index, "1", newline), ic::ConflictPolicy {}, true);
        ASSERT_TRUE(trustedIndex.ok()) << trustedIndex.reason;
        EXPECT_EQ(wireOf(trustedIndex.value), v1Index(index, "1", newline));
        const auto empty = wr::encode(make(ic::Op::Kind::IndexDataStream, index, "", ""), ic::ConflictPolicy {}, true);
        EXPECT_EQ(empty.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(empty.reason.rfind("body:", 0), 0u) << empty.reason;
    }

    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto scanning = bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1);
    auto trusted = bucketSpec("t", 1u << 20, ic::Overflow::Kind::Reject, 64 * 1024, 1);
    trusted.trustedBodies = true;
    auto c = client("c", {scanning, trusted});
    auto bw = c->writer("b");
    auto tw = c->writer("t");

    const auto refused = bw->post(make(ic::Op::Kind::IndexDataStream, index, "", newline));
    EXPECT_FALSE(refused.accepted);
    EXPECT_EQ(refused.cause, ic::Cause::InvalidArgument);
    EXPECT_EQ(refused.reason.rfind("body:", 0), 0u) << refused.reason;
    const auto refusedSubmit = bw->submit(make(ic::Op::Kind::Index, index, "1", newline));
    EXPECT_FALSE(refusedSubmit.accepted);
    EXPECT_EQ(refusedSubmit.cause, ic::Cause::InvalidArgument);
    EXPECT_EQ(refusedSubmit.reason.rfind("body:", 0), 0u) << refusedSubmit.reason;
    {
        auto group = bw->group();
        EXPECT_EQ(group.add(make(ic::Op::Kind::IndexAutoId, index, "", newline)), ic::Cause::InvalidArgument);
        EXPECT_EQ(group.lastAddReason().rfind("body:", 0), 0u) << group.lastAddReason();
    }
    EXPECT_EQ(stats("b").invalidArgument, 3u);
    EXPECT_EQ(stats("b").accepted, 0u);

    const auto emptyPost = tw->post(make(ic::Op::Kind::IndexDataStream, index, "", ""));
    EXPECT_FALSE(emptyPost.accepted);
    EXPECT_EQ(emptyPost.cause, ic::Cause::InvalidArgument);
    EXPECT_EQ(emptyPost.reason.rfind("body:", 0), 0u) << emptyPost.reason;

    // Trusted: post, submit and Group::add accept the body as is; the sink receives it verbatim.
    std::size_t batches = 0;
    const auto expectDispatched = [&](const std::string& vector)
    {
        ASSERT_TRUE(sink->waitDispatched(++batches));
        auto taken = sink->take();
        ASSERT_EQ(taken.size(), 1u);
        ASSERT_EQ(taken[0].ops.size(), 1u);
        EXPECT_EQ(wireOf(*taken[0].ops[0]), vector);
        for (const auto& op : taken[0].ops)
        {
            m_path->resolve(bucketOf(*op), op, TestSink::ok());
        }
    };
    const auto posted = tw->post(make(ic::Op::Kind::IndexDataStream, index, "", newline));
    ASSERT_TRUE(posted.accepted) << ic::toString(posted.cause) << ": " << posted.reason;
    EXPECT_TRUE(posted.reason.empty()) << posted.reason;
    ASSERT_NO_FATAL_FAILURE(expectDispatched(v1Create(index, newline)));
    {
        // Scoped: without a callback the reserve is held while the Ticket lives.
        const auto submitted = tw->submit(make(ic::Op::Kind::Index, index, "1", newline));
        ASSERT_TRUE(submitted.accepted) << ic::toString(submitted.cause) << ": " << submitted.reason;
        ASSERT_NO_FATAL_FAILURE(expectDispatched(v1Index(index, "1", newline)));
    }
    {
        auto group = tw->group();
        ASSERT_EQ(group.add(make(ic::Op::Kind::IndexAutoId, index, "", newline)), ic::Cause::None)
            << group.lastAddReason();
        auto ticket = group.commit();
        ASSERT_NO_FATAL_FAILURE(expectDispatched(v1Index(index, "", newline)));
    }
    EXPECT_EQ(stats("t").invalidArgument, 1u) << "only the empty body";
    EXPECT_EQ(stats("t").accepted, 3u);
    EXPECT_TRUE(component::eventually([&] { return stats("t").charge == 0; }, 5s)) << describe(stats("t"));
    expectInvariants(stats("t"));
    expectInvariants(stats("b"));
}

// The precomputed size of the lines and the encoded bytes disagree (a library bug, forced here by the
// seam encodeSizeSkew). No abort in any build (the manager's Release builds keep assert live): the op is refused
// InvalidState before it is charged or queued, an ERROR line says why, testing_hooks::internalErrors() counts it, and
// `op` is untouched. Through submit the refusal is counted with the bucket's InvalidArgument ones. Mutant: the assert
// back in encode() (this case aborts the suite).
TEST_F(WriteInternalErrorTest, EncodeSizeMismatchRefusedNotAborted)
{
    ASSERT_NO_FATAL_FAILURE(start());
    installSink();
    auto c = client("c", {bucketSpec("b", 1u << 20)});
    auto writer = c->writer("b");
    const auto before = ic::testing_hooks::internalErrors();
    ic::testing_hooks::setEncodeSizeSkew(1);

    auto direct = indexOp("x", 300);
    const auto body = direct.body;
    const auto encoded = wr::encode(std::move(direct), ic::ConflictPolicy {});
    EXPECT_FALSE(encoded.ok());
    EXPECT_EQ(encoded.cause, ic::Cause::InvalidState);
    EXPECT_EQ(encoded.reason.rfind("internal error:", 0), 0u) << encoded.reason;
    EXPECT_EQ(direct.body, body) << "on failure the op is untouched"; // NOLINT(bugprone-use-after-move)
    EXPECT_EQ(ic::testing_hooks::internalErrors(), before + 1);

    const auto submit = writer->submit(indexOp("y", 300));
    EXPECT_FALSE(submit.accepted);
    EXPECT_EQ(submit.cause, ic::Cause::InvalidState);
    EXPECT_EQ(submit.reason.rfind("internal error:", 0), 0u) << submit.reason;
    EXPECT_EQ(ic::testing_hooks::internalErrors(), before + 2);
    EXPECT_EQ(errors("precomputed size of an operation and its encoded lines disagree"), 2u);

    const auto s = stats("b");
    EXPECT_EQ(s.invalidArgument, 1u);
    EXPECT_EQ(s.accepted, 0u);
    EXPECT_EQ(s.charge, 0u);
    EXPECT_EQ(globalCharge(), 0u);
    expectInvariants(s);

    // The size right again: the same op encodes, and nothing else was counted.
    ic::testing_hooks::setEncodeSizeSkew(0);
    EXPECT_TRUE(wr::encode(indexOp("x", 300), ic::ConflictPolicy {}).ok());
    EXPECT_EQ(ic::testing_hooks::internalErrors(), before + 2);
}

// ---- The size of the preserving writes, their too-large fallback and the versioned refusal.

namespace
{
    /// The pieces of the scripted lines (src/write/encoding.cpp), written out: SCRIPT_OPEN, SCRIPT_PARAMS,
    /// SCRIPT_VERSION, SCRIPT_PATHS, SCRIPT_DOC, SCRIPT_UPSERT, SCRIPT_TAIL, and the v1 guard source of
    /// IndexVersionedScript.
    constexpr std::size_t OPEN_BYTES = 21;
    constexpr std::size_t PARAMS_BYTES = 30;
    constexpr std::size_t VERSION_BYTES = 14;
    constexpr std::size_t PATHS_BYTES = 8;
    constexpr std::size_t DOC_BYTES = 7;
    constexpr std::size_t UPSERT_BYTES = 12;
    constexpr std::size_t TAIL_BYTES = 25;
    constexpr std::size_t GUARD_SOURCE_BYTES = 163;
    constexpr std::size_t PRESERVE_BYTES = 566;
    constexpr std::size_t PRESERVE_VERSIONED_BYTES = 833;
    /// `[["wazuh","case"]]`.
    constexpr std::size_t WAZUH_CASE_PATHS_BYTES = 18;
    /// The body size from which a versioned preserving write is no larger than the versioned Replace write.
    constexpr std::size_t DELTA = 699;

    /// The update action line of the vectors' op (wazuh-states-a, 001"x), without and with Retry{5}.
    const std::string ACTION_LINE = R"({"update":{"_index":"wazuh-states-a","_id":"001\"x"}})"
                                    "\n";
    const std::string ACTION_LINE_RETRY =
        R"({"update":{"_index":"wazuh-states-a","_id":"001\"x","retry_on_conflict":5}})"
        "\n";

    /// The vectors' op (`001"x`, version 42 when versioned) with `body`, preserving `wazuh.case` (or Replace).
    ic::Op sizedOp(bool versioned, std::string body, bool preserve = true)
    {
        auto op = preserving_vectors::op(versioned);
        op.body = std::move(body);
        if (preserve)
        {
            op.mode.preservedPaths = {"wazuh.case"};
        }
        else
        {
            op.mode = ic::WriteMode {};
        }
        return op;
    }

    std::uint64_t encodedWire(ic::Op op, const ic::ConflictPolicy& policy = {})
    {
        const auto encoded = wr::encode(std::move(op), policy);
        EXPECT_TRUE(encoded.ok()) << encoded.reason;
        return encoded.value.wire();
    }

    /// Today's (pre-change) size of a preserving write: the body twice (params.doc and `"upsert":<body>`).
    std::size_t oldPreservingSize(std::size_t action, bool versioned, std::size_t body)
    {
        return action + OPEN_BYTES + (versioned ? PRESERVE_VERSIONED_BYTES : PRESERVE_BYTES) + PARAMS_BYTES +
               (versioned ? VERSION_BYTES + 2 + 1 : 0) + PATHS_BYTES + WAZUH_CASE_PATHS_BYTES + DOC_BYTES + body +
               UPSERT_BYTES + body + TAIL_BYTES;
    }

    /// The size of a preserving write now: the body once and `"upsert":{}`.
    std::size_t newPreservingSize(std::size_t action, bool versioned, std::size_t body)
    {
        return oldPreservingSize(action, versioned, body) - body + 2;
    }

    /// The versioned Replace write (unchanged): the v1 guard source and the body twice.
    std::size_t versionedReplaceSize(std::size_t action, std::size_t body)
    {
        return action + OPEN_BYTES + GUARD_SOURCE_BYTES + PARAMS_BYTES + VERSION_BYTES + 2 + DOC_BYTES + body +
               UPSERT_BYTES + body + TAIL_BYTES;
    }
} // namespace

// The exact old and new sizes of the `wazuh.case` writes: the old one is computed (the body twice), the new one is
// encode()'s and equals the formula; the four values of the vectors' op are pinned; a versioned preserving write is no
// larger than the versioned Replace write exactly from a body of DELTA = 699 bytes (crossover pinned on both sides),
// with and without Retry; the new write is always smaller than the old one. Mutant: the upsert carrying the body again.
TEST_F(WriteTest, PreservingNotLargerThanTodayAboveDelta)
{
    // The vectors' op (81-byte body).
    ASSERT_EQ(preserving_vectors::DOC.size(), 81u);
    struct Pinned final
    {
        bool versioned;
        bool retry;
        std::size_t oldSize;
        std::size_t newSize;
    };
    for (const auto& p : {Pinned {false, false, 903, 824},
                          Pinned {true, false, 1187, 1108},
                          Pinned {false, true, 925, 846},
                          Pinned {true, true, 1209, 1130}})
    {
        SCOPED_TRACE(std::string(p.versioned ? "versioned" : "index") + (p.retry ? " + Retry{5}" : ""));
        const auto action = p.retry ? ACTION_LINE_RETRY.size() : ACTION_LINE.size();
        EXPECT_EQ(oldPreservingSize(action, p.versioned, 81), p.oldSize);
        EXPECT_EQ(newPreservingSize(action, p.versioned, 81), p.newSize);
        EXPECT_EQ(encodedWire(sizedOp(p.versioned, preserving_vectors::DOC),
                              p.retry ? retryPolicy(5) : ic::ConflictPolicy {}),
                  p.newSize);
    }
    EXPECT_EQ(encodedWire(sizedOp(true, preserving_vectors::DOC, false)), 490u) << "versioned Replace, unchanged";

    for (const bool retry : {false, true})
    {
        const auto action = retry ? ACTION_LINE_RETRY.size() : ACTION_LINE.size();
        const auto policy = retry ? retryPolicy(5) : ic::ConflictPolicy {};
        for (const std::size_t b :
             {std::size_t {8}, DELTA - 2, DELTA - 1, DELTA, DELTA + 1, DELTA + 2, std::size_t {65536}})
        {
            SCOPED_TRACE("body " + std::to_string(b) + (retry ? " + Retry{5}" : ""));
            const auto preserving = encodedWire(sizedOp(true, body(b)), policy);
            const auto replace = encodedWire(sizedOp(true, body(b), false), policy);
            EXPECT_EQ(preserving, newPreservingSize(action, true, b));
            EXPECT_EQ(replace, versionedReplaceSize(action, b));
            EXPECT_EQ(preserving <= replace, b >= DELTA) << preserving << " vs " << replace;
            EXPECT_LT(preserving, oldPreservingSize(action, true, b)) << "never larger than the old preserving write";
            EXPECT_EQ(encodedWire(sizedOp(false, body(b)), policy), newPreservingSize(action, false, b));
        }
    }
    // The crossover itself: one byte below DELTA the preserving write is one byte larger, at DELTA they are equal.
    EXPECT_EQ(encodedWire(sizedOp(true, body(DELTA - 1))), encodedWire(sizedOp(true, body(DELTA - 1), false)) + 1);
    EXPECT_EQ(encodedWire(sizedOp(true, body(DELTA))), encodedWire(sizedOp(true, body(DELTA), false)));
}

// Below DELTA, at one and the same cap — bulk.maxBytes, or the quota clipping it (maxBytes = quota - RESULT_RESERVE) —
// the versioned Replace write is admitted and the versioned preserving write of the same op is refused
// PayloadTooLarge, through submit, Group::add and post; it is never written plain (preservingFallbacks 0, nothing
// dispatched for it). Mutant: a versioned op let into the fallback.
TEST_F(WriteTest, VersionedBelowDeltaRefusedAtSameCap)
{
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    struct Size final
    {
        const char* name;
        std::string body;
    };
    const std::vector<Size> sizes {{"vectors", preserving_vectors::DOC}, {"delta1", body(DELTA - 1)}};
    std::vector<ic::BucketSpec> specs;
    std::vector<std::string> names;
    for (const auto& size : sizes)
    {
        auto replace = sizedOp(true, size.body, false);
        const auto encoded = wr::encode(ic::Op(replace), ic::ConflictPolicy {});
        ASSERT_TRUE(encoded.ok()) << encoded.reason;
        const auto replaceWire = encoded.value.wire();
        const auto replaceCharge = encoded.value.charge();
        ASSERT_LT(replaceWire, encodedWire(sizedOp(true, size.body))) << "below DELTA";
        // bulk.maxBytes is the cap; the quota is clipped so that the quota is the cap.
        specs.push_back(
            bucketSpec(std::string("cap-") + size.name, 1u << 20, ic::Overflow::Kind::Reject, replaceWire, 1));
        specs.push_back(bucketSpec(
            std::string("quota-") + size.name, replaceCharge + wr::RESULT_RESERVE, ic::Overflow::Kind::Reject, 0, 1));
        names.push_back(std::string("cap-") + size.name);
        names.push_back(std::string("quota-") + size.name);
    }
    auto c = client("c", specs);
    std::size_t dispatched = 0;
    for (std::size_t i = 0; i < names.size(); ++i)
    {
        const auto& size = sizes[i / 2];
        auto writer = c->writer(names[i]);
        ASSERT_NE(writer, nullptr);
        for (const char* path : {"submit", "group", "post"})
        {
            SCOPED_TRACE(names[i] + " " + path);
            const auto through = [&](ic::Op op)
            {
                if (std::string(path) == "submit")
                {
                    const auto submit = writer->submit(std::move(op));
                    return submit.accepted ? ic::Cause::None : submit.cause;
                }
                if (std::string(path) == "group")
                {
                    auto group = writer->group();
                    const auto cause = group.add(std::move(op));
                    if (cause == ic::Cause::None)
                    {
                        group.commit();
                    }
                    return cause;
                }
                const auto posted = writer->post(std::move(op));
                return posted.accepted ? ic::Cause::None : posted.cause;
            };
            const auto before = stats(names[i]);
            EXPECT_EQ(through(sizedOp(true, size.body, false)), ic::Cause::None) << "today's versioned write fits";
            ASSERT_TRUE(sink->waitDispatched(++dispatched));
            for (auto& batch : sink->take())
            {
                for (const auto& op : batch.ops)
                {
                    EXPECT_EQ(wireOf(*op).rfind(ACTION_LINE, 0), 0u);
                    EXPECT_NE(wireOf(*op).find(R"(ctx._source = params.doc)"), std::string::npos) << "the Replace";
                    m_path->resolve(batch.bucket, op, TestSink::ok());
                }
            }
            EXPECT_EQ(through(sizedOp(true, size.body)), ic::Cause::PayloadTooLarge) << "the preserving one does not";
            const auto after = stats(names[i]);
            EXPECT_EQ(after.payloadTooLarge, before.payloadTooLarge + 1);
            EXPECT_EQ(after.preservingFallbacks, 0u) << "a versioned op is never written plain";
        }
    }
    EXPECT_FALSE(sink->waitDispatched(dispatched + 1, 100ms)) << "nothing else dispatched";
    for (const auto& name : names)
    {
        expectInvariants(stats(name));
    }
}

namespace
{
    enum class AdmissionPath
    {
        Submit,
        Group,
        Post,
        PostStriped
    };

    /// What one admission through a path gave: the cause (None = accepted) and the handle for its result.
    struct Admission final
    {
        ic::Cause cause {ic::Cause::None};
        std::string reason;
        ic::Ticket ticket;
        ic::GroupTicket groupTicket;
    };

    Admission admitThrough(AdmissionPath path, ic::IWriter& writer, ic::Op op)
    {
        Admission admission;
        switch (path)
        {
            case AdmissionPath::Submit:
            {
                auto submit = writer.submit(std::move(op));
                admission.cause = submit.accepted ? ic::Cause::None : submit.cause;
                admission.reason = submit.reason;
                admission.ticket = submit.ticket;
                break;
            }
            case AdmissionPath::Group:
            {
                auto group = writer.group();
                admission.cause = group.add(std::move(op));
                admission.reason = group.lastAddReason();
                if (admission.cause == ic::Cause::None)
                {
                    admission.groupTicket = group.commit();
                }
                break;
            }
            case AdmissionPath::Post:
            case AdmissionPath::PostStriped:
            {
                const auto posted = writer.post(std::move(op));
                admission.cause = posted.accepted ? ic::Cause::None : posted.cause;
                admission.reason = posted.reason;
                break;
            }
        }
        return admission;
    }

    /// Index / IndexVersionedScript + ReplacePreserving{wazuh.case} of index wazuh-states-a, `_id` 001_x, with
    /// `bodyBytes` and onConflict Retry{5}.
    ic::Op caseOp(bool versioned, std::size_t bodyBytes)
    {
        ic::Op op;
        op.kind = versioned ? ic::Op::Kind::IndexVersionedScript : ic::Op::Kind::Index;
        op.index = "wazuh-states-a";
        op.id = "001_x";
        op.body = body(bodyBytes);
        op.version = versioned ? "42" : "";
        op.mode.kind = ic::WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = {"wazuh.case"};
        op.onConflict = retryPolicy(5);
        return op;
    }

    /// The plain `index` form of an op (WriteMode::Replace, as an Index).
    ic::Op plainOf(ic::Op op)
    {
        op.kind = ic::Op::Kind::Index;
        op.version.clear();
        op.mode = ic::WriteMode {};
        return op;
    }

    /// The value forEachMetric exports under `name` for `metrics`; nullopt when it emits no such name.
    std::optional<double> exported(const ic::ClientMetrics& metrics, const std::string& name)
    {
        std::optional<double> value;
        ic::forEachMetric(metrics,
                          [&](std::string_view emitted, ic::MetricKind, double v)
                          {
                              if (emitted == name)
                              {
                                  value = v;
                              }
                          });
        return value;
    }

    /// A preserved path of maximum size: 8 segments of 64 characters, the first one led by `lead`.
    std::string maxPath(char lead)
    {
        std::string path;
        for (int segment = 0; segment < 8; ++segment)
        {
            path += (segment == 0 ? "" : ".") + std::string(1, lead) + std::string(63, 'z');
        }
        return path;
    }
} // namespace

/// WriteTest plus the log sink (installed before the runtime starts).
class FallbackLogTest : public WriteTest
{
protected:
    /// loggerHelper.h's LOGLEVEL_WARNING.
    static constexpr int WARN = 2;
    /// The fixed part of the fallback WARN (bucket.cpp).
    static constexpr const char* FALLBACK = "were admitted as a plain index";

    void SetUp() override
    {
        WriteTest::SetUp();
        indexer_client::setLogFunction(m_logs.function());
    }

    void TearDown() override
    {
        WriteTest::TearDown();
        indexer_client::setLogFunction({}); // The runtime is down: valid again.
    }

    std::size_t fallbackWarns() const
    {
        return m_logs.count(WARN, FALLBACK);
    }

    /// Waits for the next dispatch, returns the wire of its single op and resolves it Ok.
    std::string takeOne(TestSink& sink, std::size_t& dispatched)
    {
        EXPECT_TRUE(sink.waitDispatched(++dispatched));
        auto batches = sink.take();
        EXPECT_EQ(batches.size(), 1u);
        if (batches.size() != 1 || batches[0].ops.size() != 1)
        {
            return {};
        }
        auto wire = wireOf(*batches[0].ops[0]);
        m_path->resolve(batches[0].bucket, batches[0].ops[0], TestSink::ok());
        return wire;
    }

    log_component::Sink m_logs;
};

/// FallbackLogTest over each admission path.
class PreservingFallbackTest
    : public FallbackLogTest
    , public ::testing::WithParamInterface<AdmissionPath>
{
protected:
    /// A bucket of one-op batches; DropNewest (staging, not ordered) for PostStriped, Reject otherwise.
    ic::BucketSpec spec(std::string name, std::size_t maxBytes, std::size_t quota = 1u << 20) const
    {
        const auto overflow =
            GetParam() == AdmissionPath::PostStriped ? ic::Overflow::Kind::DropNewest : ic::Overflow::Kind::Reject;
        return bucketSpec(std::move(name), quota, overflow, maxBytes, 1);
    }

    /// The accepted op's result is Ok (Ticket, GroupTicket, or the bucket's counter for post).
    void expectOk(const Admission& admission, const std::string& bucket)
    {
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        switch (GetParam())
        {
            case AdmissionPath::Submit:
            {
                const auto result = admission.ticket.wait(deadline);
                ASSERT_TRUE(result.ok()) << ic::toString(result.cause);
                EXPECT_EQ(result.value.status, ic::Status::Ok);
                break;
            }
            case AdmissionPath::Group:
            {
                const auto result = admission.groupTicket.wait(deadline);
                ASSERT_TRUE(result.ok()) << ic::toString(result.cause);
                ASSERT_EQ(result.value.size(), 1u);
                EXPECT_EQ(result.value[0].status, ic::Status::Ok);
                break;
            }
            default:
                EXPECT_TRUE(component::eventually([&] { return stats(bucket).resolvedOk == 1; }, 5s))
                    << describe(stats(bucket));
                break;
        }
    }
};

// Index + ReplacePreserving{wazuh.case} with Retry{5}, through submit, Group::add, post and the striped post:
// - scripted wire == bulk.maxBytes ⇒ the scripted update, no fallback;
// - one byte over ⇒ the plain `index` line (no retry_on_conflict), result Ok, preservingFallbacks + 1 (also in
//   Client::metrics() and in the value forEachMetric exports, 0 before), one WARN naming the bucket, index and `_id`;
// - neither form fits ⇒ PayloadTooLarge, counter unchanged;
// - the plain form fits bulk.maxBytes but its charge (a body with spare capacity) not the quota ⇒ PayloadTooLarge,
//   counter unchanged;
// - an invalid op (a path, a body with '\n') too large as a script ⇒ InvalidArgument naming the field.
// Whether the plain form fits is the bucket's admission alone (encodeForAdmission does not pre-check it): both refusals
// are PayloadTooLarge with the counter still 0. Mutants: the fallback not taken; the counter moved before the
// admission; the body not validated; the exporter reporting 0.
TEST_P(PreservingFallbackTest, PreservingTooLargeFallsBackPlain)
{
    constexpr std::size_t BODY = 4000;
    const auto scripted = encodedWire(caseOp(false, BODY), retryPolicy(5));
    const auto plain = encodedWire(plainOf(caseOp(false, BODY)), retryPolicy(5));
    ASSERT_LT(plain + 100, scripted);
    const auto quotaCap = plain + 100; // Plain fits it, scripted does not.
    const std::string OVER_FALLBACKS = "indexer_client.bucket.c.over.preserving_fallbacks";
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c",
                    {spec("atcap", scripted),
                     spec("over", scripted - 1),
                     spec("neither", plain - 1),
                     spec("quota", quotaCap, quotaCap + wr::RESULT_RESERVE),
                     spec("invalid", scripted - 1)});
    std::size_t dispatched = 0;

    {
        SCOPED_TRACE("at the cap");
        const auto admission = admitThrough(GetParam(), *c->writer("atcap"), caseOp(false, BODY));
        ASSERT_EQ(admission.cause, ic::Cause::None) << admission.reason;
        const auto wire = takeOne(*sink, dispatched);
        EXPECT_EQ(wire.size(), scripted);
        EXPECT_EQ(wire.rfind(R"({"update":{"_index":"wazuh-states-a","_id":"001_x","retry_on_conflict":5}})", 0), 0u)
            << wire.substr(0, 120);
        expectOk(admission, "atcap");
        EXPECT_EQ(stats("atcap").preservingFallbacks, 0u);
    }
    EXPECT_EQ(fallbackWarns(), 0u) << m_logs.dump();
    EXPECT_EQ(exported(c->metrics(), OVER_FALLBACKS), std::optional<double>(0)) << "exported before any fallback";
    {
        SCOPED_TRACE("one byte over");
        const auto admission = admitThrough(GetParam(), *c->writer("over"), caseOp(false, BODY));
        ASSERT_EQ(admission.cause, ic::Cause::None) << admission.reason;
        EXPECT_TRUE(admission.reason.empty()) << admission.reason;
        const auto wire = takeOne(*sink, dispatched);
        EXPECT_EQ(wire,
                  std::string(R"({"index":{"_index":"wazuh-states-a","_id":"001_x"}})") + "\n" + body(BODY) + "\n");
        EXPECT_EQ(wire.find("retry_on_conflict"), std::string::npos);
        expectOk(admission, "over");
        EXPECT_EQ(stats("over").preservingFallbacks, 1u);
        for (const auto& b : c->metrics().buckets)
        {
            EXPECT_EQ(b.preservingFallbacks, b.bucket == "over" ? 1u : 0u) << b.bucket;
        }
        EXPECT_EQ(exported(c->metrics(), OVER_FALLBACKS), std::optional<double>(1)) << "exported after the fallback";
        const auto warns = m_logs.atLeast(WARN, FALLBACK);
        ASSERT_EQ(warns.size(), 1u) << m_logs.dump();
        EXPECT_NE(warns[0].text.find("'c/over'"), std::string::npos) << warns[0].text;
        EXPECT_NE(warns[0].text.find("index 'wazuh-states-a', _id '001_x'"), std::string::npos) << warns[0].text;
    }
    {
        SCOPED_TRACE("neither fits");
        const auto admission = admitThrough(GetParam(), *c->writer("neither"), caseOp(false, BODY));
        EXPECT_EQ(admission.cause, ic::Cause::PayloadTooLarge) << admission.reason;
        EXPECT_EQ(stats("neither").payloadTooLarge, 1u);
        EXPECT_EQ(stats("neither").preservingFallbacks, 0u);
    }
    {
        SCOPED_TRACE("the plain form fits the cap, not the quota");
        auto op = caseOp(false, BODY);
        op.body.reserve(64 * 1024);
        const auto capacity = op.body.capacity();
        ASSERT_GT(plain - BODY + capacity + wr::RESULT_RESERVE, quotaCap + wr::RESULT_RESERVE);
        const auto admission = admitThrough(GetParam(), *c->writer("quota"), std::move(op));
        EXPECT_EQ(admission.cause, ic::Cause::PayloadTooLarge) << admission.reason;
        EXPECT_EQ(stats("quota").payloadTooLarge, 1u);
        EXPECT_EQ(stats("quota").preservingFallbacks, 0u);
    }
    {
        SCOPED_TRACE("invalid");
        auto badPath = caseOp(false, BODY);
        badPath.mode.preservedPaths = {"wazuh..case"};
        const auto refusedPath = admitThrough(GetParam(), *c->writer("invalid"), std::move(badPath));
        EXPECT_EQ(refusedPath.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(refusedPath.reason.rfind("mode:", 0), 0u) << refusedPath.reason;
        auto badBody = caseOp(false, BODY);
        badBody.body[100] = '\n';
        const auto refusedBody = admitThrough(GetParam(), *c->writer("invalid"), std::move(badBody));
        EXPECT_EQ(refusedBody.cause, ic::Cause::InvalidArgument);
        EXPECT_EQ(refusedBody.reason.rfind("body:", 0), 0u) << refusedBody.reason;
        EXPECT_EQ(stats("invalid").invalidArgument, 2u);
        EXPECT_EQ(stats("invalid").preservingFallbacks, 0u);
    }
    EXPECT_EQ(fallbackWarns(), 1u) << m_logs.dump();
    EXPECT_FALSE(sink->waitDispatched(dispatched + 1, 100ms)) << "nothing else dispatched";
    for (const char* name : {"atcap", "over", "neither", "quota", "invalid"})
    {
        expectInvariants(stats(name));
    }
}

// IndexVersionedScript + ReplacePreserving{wazuh.case} one byte over bulk.maxBytes, while its plain `index` form would
// fit, through every admission path ⇒ PayloadTooLarge, never written plain (counter 0, no WARN, nothing dispatched); at
// the cap it is the scripted update. Mutant: the fallback for every kind.
TEST_P(PreservingFallbackTest, VersionedPreservingNeverFallsBack)
{
    constexpr std::size_t BODY = 4000;
    const auto scripted = encodedWire(caseOp(true, BODY), retryPolicy(5));
    ASSERT_LT(encodedWire(plainOf(caseOp(true, BODY)), retryPolicy(5)), scripted - 1) << "the plain form would fit";
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {spec("atcap", scripted), spec("over", scripted - 1)});
    std::size_t dispatched = 0;

    const auto atCap = admitThrough(GetParam(), *c->writer("atcap"), caseOp(true, BODY));
    ASSERT_EQ(atCap.cause, ic::Cause::None) << atCap.reason;
    const auto wire = takeOne(*sink, dispatched);
    EXPECT_EQ(wire.size(), scripted);
    EXPECT_EQ(wire.rfind(R"({"update":)", 0), 0u);
    expectOk(atCap, "atcap");

    const auto over = admitThrough(GetParam(), *c->writer("over"), caseOp(true, BODY));
    EXPECT_EQ(over.cause, ic::Cause::PayloadTooLarge) << over.reason;
    EXPECT_EQ(stats("over").payloadTooLarge, 1u);
    EXPECT_EQ(stats("over").preservingFallbacks, 0u);
    EXPECT_EQ(stats("atcap").preservingFallbacks, 0u);
    EXPECT_EQ(fallbackWarns(), 0u) << m_logs.dump();
    EXPECT_FALSE(sink->waitDispatched(dispatched + 1, 100ms)) << "nothing written plain";
    expectInvariants(stats("atcap"));
    expectInvariants(stats("over"));
}

// Index + ReplacePreserving with 16 preserved paths of maximum size (8 segments of 64 characters), through every
// admission path: scripted wire == bulk.maxBytes ⇒ the scripted update, no fallback; one byte over ⇒ the plain `index`
// line, result Ok, preservingFallbacks + 1. The paths are most of the scripted size, so the fast size bound must count
// them to send this op through the size probe. Mutant: the paths left out of that bound (the op one byte over is then
// encoded as a script and refused PayloadTooLarge).
TEST_P(PreservingFallbackTest, MaxPathsFallbackBoundary)
{
    constexpr std::size_t BODY = 4000;
    const auto maxPathsOp = [&]
    {
        auto op = caseOp(false, BODY);
        op.mode.preservedPaths.clear();
        for (int i = 0; i < 16; ++i)
        {
            op.mode.preservedPaths.push_back(maxPath(static_cast<char>('a' + i)));
        }
        return op;
    };
    const auto scripted = encodedWire(maxPathsOp(), retryPolicy(5));
    const auto plain = encodedWire(plainOf(maxPathsOp()), retryPolicy(5));
    ASSERT_GT(scripted, plain + 16 * 8 * 64) << "the paths dominate the scripted size";
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {spec("atcap", scripted), spec("over", scripted - 1)});
    std::size_t dispatched = 0;

    {
        SCOPED_TRACE("at the cap");
        const auto admission = admitThrough(GetParam(), *c->writer("atcap"), maxPathsOp());
        ASSERT_EQ(admission.cause, ic::Cause::None) << admission.reason;
        const auto wire = takeOne(*sink, dispatched);
        EXPECT_EQ(wire.size(), scripted);
        EXPECT_EQ(wire.rfind(R"({"update":)", 0), 0u) << wire.substr(0, 120);
        expectOk(admission, "atcap");
        EXPECT_EQ(stats("atcap").preservingFallbacks, 0u);
    }
    {
        SCOPED_TRACE("one byte over");
        const auto admission = admitThrough(GetParam(), *c->writer("over"), maxPathsOp());
        ASSERT_EQ(admission.cause, ic::Cause::None) << admission.reason;
        const auto wire = takeOne(*sink, dispatched);
        EXPECT_EQ(wire.size(), plain);
        EXPECT_EQ(wire,
                  std::string(R"({"index":{"_index":"wazuh-states-a","_id":"001_x"}})") + "\n" + body(BODY) + "\n");
        expectOk(admission, "over");
        EXPECT_EQ(stats("over").preservingFallbacks, 1u);
    }
    EXPECT_EQ(fallbackWarns(), 1u) << m_logs.dump();
    EXPECT_FALSE(sink->waitDispatched(dispatched + 1, 100ms)) << "nothing else dispatched";
    expectInvariants(stats("atcap"));
    expectInvariants(stats("over"));
}

namespace
{
    /// caseOp(false, bodyBytes) with a short create value at `wazuh.case`.
    ic::Op caseCreateOp(std::size_t bodyBytes)
    {
        auto op = caseOp(false, bodyBytes);
        op.mode.createValues = {R"({"s":"new"})"};
        return op;
    }

    /// The fast size bound of encodeForAdmission (src/write/group.cpp), written out: it ignores the create values
    /// and the create source.
    std::uint64_t admissionBound(const ic::Op& op)
    {
        std::uint64_t bound = op.body.size() + wr::PRESERVE_SOURCE.size() + op.index.size() + 6 * op.id.size() + 512;
        for (const auto& path : op.mode.preservedPaths)
        {
            bound += 3 * path.size() + 5;
        }
        return bound;
    }
} // namespace

// Index + ReplacePreserving{wazuh.case} with a short create value and Retry{5}, through every admission path, while its
// plain `index` form fits the cap and the quota and the fast size bound (which ignores the values) is already over the
// cap: scripted wire == bulk.maxBytes ⇒ admitted as the scripted update with the create source; one byte over ⇒
// PayloadTooLarge (payloadTooLarge + 1), never written plain: preservingFallbacks 0, invalidArgument 0, no WARN,
// nothing dispatched. Mutant: an op with values let into the plain fallback.
TEST_P(PreservingFallbackTest, CreateValueNeverFallsBackPlain)
{
    constexpr std::size_t BODY = 4000;
    const auto scripted = encodedWire(caseCreateOp(BODY), retryPolicy(5));
    const auto plain = encodedWire(plainOf(caseCreateOp(BODY)), retryPolicy(5));
    ASSERT_LT(plain, scripted - 1) << "the plain form would fit the cap one byte below";
    ASSERT_GT(admissionBound(caseCreateOp(BODY)), scripted) << "the fast size bound is over the cap";
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {spec("atcap", scripted), spec("over", scripted - 1)});
    std::size_t dispatched = 0;

    {
        SCOPED_TRACE("at the cap");
        const auto admission = admitThrough(GetParam(), *c->writer("atcap"), caseCreateOp(BODY));
        ASSERT_EQ(admission.cause, ic::Cause::None) << admission.reason;
        const auto wire = takeOne(*sink, dispatched);
        EXPECT_EQ(wire.size(), scripted);
        EXPECT_EQ(wire.rfind(R"({"update":{"_index":"wazuh-states-a","_id":"001_x","retry_on_conflict":5}})", 0), 0u)
            << wire.substr(0, 120);
        EXPECT_NE(wire.find(std::string(wr::PRESERVE_CREATE_SOURCE)), std::string::npos);
        EXPECT_NE(wire.find(R"("paths":[["wazuh","case"]],"create":[{"s":"new"}],"doc":)"), std::string::npos);
        expectOk(admission, "atcap");
        EXPECT_EQ(stats("atcap").preservingFallbacks, 0u);
    }
    {
        SCOPED_TRACE("one byte over");
        const auto admission = admitThrough(GetParam(), *c->writer("over"), caseCreateOp(BODY));
        EXPECT_EQ(admission.cause, ic::Cause::PayloadTooLarge) << admission.reason;
        const auto s = stats("over");
        EXPECT_EQ(s.payloadTooLarge, 1u);
        EXPECT_EQ(s.preservingFallbacks, 0u) << "an op with values is never written plain";
        EXPECT_EQ(s.invalidArgument, 0u);
        EXPECT_EQ(s.accepted, 0u);
    }
    EXPECT_EQ(fallbackWarns(), 0u) << m_logs.dump();
    EXPECT_FALSE(sink->waitDispatched(dispatched + 1, 100ms)) << "nothing else dispatched";
    expectInvariants(stats("atcap"));
    expectInvariants(stats("over"));
}

// A bucket whose wire cap is the quota's (bulk.maxBytes = quotaBytes - RESULT_RESERVE) and an Index +
// ReplacePreserving op with a create value whose scripted head plus the reserve exceeds the quota by one byte, through
// every admission path ⇒ PayloadTooLarge, payloadTooLarge + 1, never written plain. Mutant: the plain fallback for an
// op with values (its plain form fits that quota). The cap here is the one derived from the quota, not a second
// refusal path: a valid spec keeps bulk.maxBytes plus the reserve within the quota, so the quota alone never refuses
// one scripted op.
TEST_P(PreservingFallbackTest, CreateValueQuotaRefusal)
{
    constexpr std::size_t BODY = 4000;
    const auto scripted = encodedWire(caseCreateOp(BODY), retryPolicy(5));
    const auto quota = scripted - 1 + wr::RESULT_RESERVE;
    ASSERT_GT(scripted + wr::RESULT_RESERVE, quota) << "head + reserve exceeds the quota";
    ASSERT_LT(encodedWire(plainOf(caseCreateOp(BODY)), retryPolicy(5)) + wr::RESULT_RESERVE, quota)
        << "the plain form would fit the quota";
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {spec("quota", quota - wr::RESULT_RESERVE, quota)});

    const auto admission = admitThrough(GetParam(), *c->writer("quota"), caseCreateOp(BODY));
    EXPECT_EQ(admission.cause, ic::Cause::PayloadTooLarge) << admission.reason;
    const auto s = stats("quota");
    EXPECT_EQ(s.payloadTooLarge, 1u);
    EXPECT_EQ(s.preservingFallbacks, 0u);
    EXPECT_EQ(s.invalidArgument, 0u);
    EXPECT_EQ(fallbackWarns(), 0u) << m_logs.dump();
    EXPECT_FALSE(sink->waitDispatched(1, 100ms)) << "nothing dispatched";
    expectInvariants(s);
}

INSTANTIATE_TEST_SUITE_P(
    Paths,
    PreservingFallbackTest,
    ::testing::Values(AdmissionPath::Submit, AdmissionPath::Group, AdmissionPath::Post, AdmissionPath::PostStriped),
    [](const ::testing::TestParamInfo<AdmissionPath>& info)
    {
        switch (info.param)
        {
            case AdmissionPath::Submit: return std::string("Submit");
            case AdmissionPath::Group: return std::string("Group");
            case AdmissionPath::Post: return std::string("Post");
            case AdmissionPath::PostStriped: return std::string("PostStriped");
        }
        return std::string("Unknown");
    });

// The fallback WARN is rate-limited per bucket (log_summary_interval_ms = 1000): three fallbacks inside the interval
// ⇒ one WARN (reporting 1, the latest op the first) and the counter at 3; once the interval has passed, a fourth ⇒ a
// second WARN reporting 3 (the two not reported plus this one) and naming the fourth op, counter 4. Mutant: the WARN
// not rate-limited (one per fallback).
TEST_F(FallbackLogTest, PreservingFallbackWarnRateLimited)
{
    constexpr std::size_t BODY = 4000;
    const auto scripted = encodedWire(caseOp(false, BODY), retryPolicy(5));
    ASSERT_NO_FATAL_FAILURE(start(1, 2, {{"log_summary_interval_ms", "1000"}}));
    auto sink = installSink();
    auto c = client("c", {bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, scripted - 1, 1)});
    auto writer = c->writer("b");
    std::size_t dispatched = 0;
    const auto fallback = [&](const std::string& docId)
    {
        auto op = caseOp(false, BODY);
        op.id = docId;
        const auto submit = writer->submit(std::move(op));
        ASSERT_TRUE(submit.accepted) << submit.reason;
        EXPECT_EQ(takeOne(*sink, dispatched).rfind(R"({"index":)", 0), 0u) << "written plain";
    };

    for (const char* docId : {"001_a", "001_b", "001_c"})
    {
        ASSERT_NO_FATAL_FAILURE(fallback(docId));
    }
    EXPECT_EQ(stats("b").preservingFallbacks, 3u);
    auto warns = m_logs.atLeast(WARN, FALLBACK);
    ASSERT_EQ(warns.size(), 1u) << m_logs.dump();
    EXPECT_NE(warns[0].text.find(": 1 preserving write(s)"), std::string::npos) << warns[0].text;
    EXPECT_NE(warns[0].text.find("_id '001_a'"), std::string::npos) << warns[0].text;

    std::this_thread::sleep_for(std::chrono::milliseconds(1100)); // Past the interval since the first WARN.
    ASSERT_NO_FATAL_FAILURE(fallback("001_d"));
    EXPECT_EQ(stats("b").preservingFallbacks, 4u);
    warns = m_logs.atLeast(WARN, FALLBACK);
    ASSERT_EQ(warns.size(), 2u) << m_logs.dump();
    EXPECT_NE(warns[1].text.find(": 3 preserving write(s)"), std::string::npos) << warns[1].text;
    EXPECT_NE(warns[1].text.find("_id '001_d'"), std::string::npos) << warns[1].text;
    expectInvariants(stats("b"));
}

// The fallback WARN never prints a caller's index or `_id` raw: an `_id` with a newline and an escape byte is shown
// with '?' for each (the line stays one line), and an `_id` or an index of 200 bytes is cut at 64 bytes and marked
// truncated with its size. The ops are admitted and written plain with their index and `_id` intact. Mutants: the
// `_id` logged as given; the index logged whole.
TEST_F(FallbackLogTest, PreservingFallbackWarnIdPrintable)
{
    constexpr std::size_t BODY = 4000;
    auto control = caseOp(false, BODY);
    control.id = "001\nFORGED\x1b[0m";
    auto longId = caseOp(false, BODY);
    longId.id = std::string(200, 'z');
    const std::string longIndexName = "wazuh-states-" + std::string(187, 'i');
    auto longIndex = caseOp(false, BODY);
    longIndex.index = longIndexName;
    const auto controlScripted = encodedWire(ic::Op(control), retryPolicy(5));
    const auto longScripted = encodedWire(ic::Op(longId), retryPolicy(5));
    const auto longIndexScripted = encodedWire(ic::Op(longIndex), retryPolicy(5));
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c",
                    {bucketSpec("ctl", 1u << 20, ic::Overflow::Kind::Reject, controlScripted - 1, 1),
                     bucketSpec("long", 1u << 20, ic::Overflow::Kind::Reject, longScripted - 1, 1),
                     bucketSpec("idx", 1u << 20, ic::Overflow::Kind::Reject, longIndexScripted - 1, 1)});
    std::size_t dispatched = 0;

    ASSERT_TRUE(c->writer("ctl")->submit(std::move(control)).accepted);
    EXPECT_NE(takeOne(*sink, dispatched).find(R"({"index":{"_index":"wazuh-states-a","_id":"001\nFORGED\u001b[0m"}})"),
              std::string::npos)
        << "written plain, the `_id` itself unchanged";
    ASSERT_TRUE(c->writer("long")->submit(std::move(longId)).accepted);
    EXPECT_NE(takeOne(*sink, dispatched).find(std::string(R"("_id":")") + std::string(200, 'z') + "\""),
              std::string::npos);
    ASSERT_TRUE(c->writer("idx")->submit(std::move(longIndex)).accepted);
    EXPECT_NE(takeOne(*sink, dispatched).find(R"({"index":{"_index":")" + longIndexName + "\""), std::string::npos);
    EXPECT_EQ(stats("ctl").preservingFallbacks, 1u);
    EXPECT_EQ(stats("long").preservingFallbacks, 1u);
    EXPECT_EQ(stats("idx").preservingFallbacks, 1u);

    const auto warns = m_logs.atLeast(WARN, FALLBACK);
    ASSERT_EQ(warns.size(), 3u) << m_logs.dump();
    for (const auto& warn : warns)
    {
        for (const char byte : warn.text)
        {
            const auto value = static_cast<unsigned char>(byte);
            EXPECT_FALSE(value < 0x20U || value == 0x7FU) << "a raw control byte in: " << warn.text;
        }
    }
    EXPECT_NE(warns[0].text.find("'c/ctl'"), std::string::npos) << warns[0].text;
    EXPECT_NE(warns[0].text.find("_id '001?FORGED?[0m')."), std::string::npos) << warns[0].text;
    EXPECT_NE(warns[1].text.find("'c/long'"), std::string::npos) << warns[1].text;
    EXPECT_NE(warns[1].text.find("_id '" + std::string(64, 'z') + "' (truncated, 200 bytes))."), std::string::npos)
        << warns[1].text;
    EXPECT_EQ(warns[1].text.find(std::string(65, 'z')), std::string::npos) << warns[1].text;
    EXPECT_NE(warns[0].text.find("index 'wazuh-states-a', _id"), std::string::npos) << "a short index whole";
    EXPECT_NE(warns[2].text.find("'c/idx'"), std::string::npos) << warns[2].text;
    EXPECT_NE(warns[2].text.find("index '" + longIndexName.substr(0, 64) + "' (truncated, 200 bytes), _id '001_x')."),
              std::string::npos)
        << warns[2].text;
    EXPECT_EQ(warns[2].text.find(longIndexName.substr(0, 65)), std::string::npos) << warns[2].text;
    expectInvariants(stats("ctl"));
    expectInvariants(stats("long"));
    expectInvariants(stats("idx"));
}

// The fallback WARN keeps its quoted fields unambiguous and its text valid UTF-8: a `'` inside an `_id` is shown as
// '?', so the field ends at the one closing quote; a cut that would fall inside a multibyte character moves back to the
// start of that character; and a byte that is not well-formed UTF-8 is shown as '?', one per byte, while the `_id`
// written keeps its bytes. Mutants: the `'` logged as given; the cut at 64 bytes whatever it splits; a malformed byte
// logged as given.
TEST_F(FallbackLogTest, PreservingFallbackWarnIdQuoteAndCharacterBoundary)
{
    constexpr std::size_t BODY = 4000;
    auto quoted = caseOp(false, BODY);
    quoted.id = "001', _id 'forged";
    auto multibyte = caseOp(false, BODY);
    // Bytes 63 and 64 are one two-byte character: 64 bytes would end in its first half.
    multibyte.id = std::string(63, 'z') + "\xC3\xA9" + std::string(100, 'z');
    auto fourBytes = caseOp(false, BODY);
    // A four-byte character from byte 62: only two of its bytes are inside the first 64.
    fourBytes.id = std::string(62, 'z') + "\xF0\x9F\x98\x80" + std::string(10, 'z');
    auto malformed = caseOp(false, BODY);
    // A byte that never appears in UTF-8, a lead byte with nothing after it that continues it, and a lone continuation.
    malformed.id = std::string("a\xFF") + "b\xC3" + "c\x80" + "d";
    auto continuations = caseOp(false, BODY);
    continuations.id = std::string(65, '\x80');
    const auto quotedScripted = encodedWire(ic::Op(quoted), retryPolicy(5));
    const auto multibyteScripted = encodedWire(ic::Op(multibyte), retryPolicy(5));
    const auto fourBytesScripted = encodedWire(ic::Op(fourBytes), retryPolicy(5));
    const auto malformedScripted = encodedWire(ic::Op(malformed), retryPolicy(5));
    const auto continuationsScripted = encodedWire(ic::Op(continuations), retryPolicy(5));
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c",
                    {bucketSpec("quote", 1u << 20, ic::Overflow::Kind::Reject, quotedScripted - 1, 1),
                     bucketSpec("multi", 1u << 20, ic::Overflow::Kind::Reject, multibyteScripted - 1, 1),
                     bucketSpec("four", 1u << 20, ic::Overflow::Kind::Reject, fourBytesScripted - 1, 1),
                     bucketSpec("bad", 1u << 20, ic::Overflow::Kind::Reject, malformedScripted - 1, 1),
                     bucketSpec("cont", 1u << 20, ic::Overflow::Kind::Reject, continuationsScripted - 1, 1)});
    std::size_t dispatched = 0;

    ASSERT_TRUE(c->writer("quote")->submit(std::move(quoted)).accepted);
    EXPECT_NE(takeOne(*sink, dispatched).find(R"("_id":"001', _id 'forged")"), std::string::npos)
        << "written plain, the `_id` itself unchanged";
    ASSERT_TRUE(c->writer("multi")->submit(std::move(multibyte)).accepted);
    EXPECT_NE(takeOne(*sink, dispatched).find(std::string(63, 'z') + "\xC3\xA9" + "z"), std::string::npos);
    ASSERT_TRUE(c->writer("four")->submit(std::move(fourBytes)).accepted);
    takeOne(*sink, dispatched);
    ASSERT_TRUE(c->writer("bad")->submit(std::move(malformed)).accepted);
    EXPECT_NE(takeOne(*sink, dispatched).find(std::string("\"_id\":\"a\xFF") + "b\xC3" + "c\x80" + "d\""),
              std::string::npos)
        << "written plain, the `_id` itself unchanged";
    ASSERT_TRUE(c->writer("cont")->submit(std::move(continuations)).accepted);
    takeOne(*sink, dispatched);

    const auto warns = m_logs.atLeast(WARN, FALLBACK);
    ASSERT_EQ(warns.size(), 5u) << m_logs.dump();
    for (const auto& warn : warns)
    {
        for (const char byte : warn.text)
        {
            EXPECT_LT(static_cast<unsigned char>(byte), 0x80U) << "every case here leaves ASCII only: " << warn.text;
        }
    }
    EXPECT_NE(warns[0].text.find("_id '001?, _id ?forged')."), std::string::npos) << warns[0].text;
    EXPECT_NE(warns[1].text.find("_id '" + std::string(63, 'z') + "' (truncated, 165 bytes))."), std::string::npos)
        << warns[1].text;
    EXPECT_NE(warns[2].text.find("_id '" + std::string(62, 'z') + "' (truncated, 76 bytes))."), std::string::npos)
        << warns[2].text;
    EXPECT_NE(warns[3].text.find("_id 'a?b?c?d')."), std::string::npos) << warns[3].text;
    EXPECT_NE(warns[4].text.find("_id '" + std::string(64, '?') + "' (truncated, 65 bytes))."), std::string::npos)
        << warns[4].text;
    expectInvariants(stats("quote"));
    expectInvariants(stats("multi"));
    expectInvariants(stats("four"));
    expectInvariants(stats("bad"));
    expectInvariants(stats("cont"));
}

// The fallback WARN shows a well-formed character as it is, whatever its length, except the C1 controls, the line
// and paragraph separators and the characters that change the direction of the text, shown as one '?' each while
// their neighbours in the code space stay. No other character of more than one byte is hidden: a zero-width
// character, a variation selector or a tag character is shown as given. A sequence that only looks
// like UTF-8 (an overlong form, a surrogate, a value past U+10FFFF) is shown as '?', one per byte. Mutants: every
// character that is not ASCII shown as '?'; a C1 control, a separator or a direction character logged as given; an
// overlong form, a surrogate or a value past U+10FFFF taken for a character.
TEST_F(FallbackLogTest, PreservingFallbackWarnKeepsTextAndHidesFormatCharacters)
{
    constexpr std::size_t BODY = 4000;
    auto text = caseOp(false, BODY);
    // Two, three and four bytes: e with acute, the euro sign and an emoji.
    text.id = "caf\xC3\xA9 \xE2\x82\xAC\xF0\x9F\x98\x80";
    auto controls = caseOp(false, BODY);
    // U+009B (CSI) and U+0085 (NEL) are C1 controls, U+009F is the last one; U+00A0 right after them is kept.
    controls.id = std::string("a\xC2\x9B") + "31mb\xC2\x85" + "c\xC2\x9F" + "d\xC2\xA0" + "e";
    auto direction = caseOp(false, BODY);
    // U+2028, U+2029 (separators), U+202A, U+202E (embedding, override), U+2066, U+2069 (isolates), U+200E, U+200F and
    // U+061C (marks); U+2027, U+202F and U+206A next to those ranges are kept.
    direction.id = std::string("a\xE2\x80\xA8") + "b\xE2\x80\xA9" + "c\xE2\x80\xAA" + "d\xE2\x80\xAE" +
                   "e\xE2\x81\xA6" + "f\xE2\x81\xA9" + "g\xE2\x80\x8E" + "h\xE2\x80\x8F" + "i\xD8\x9C" +
                   "j\xE2\x80\xA7" + "k\xE2\x80\xAF" + "l\xE2\x81\xAA" + "m";
    auto lookalike = caseOp(false, BODY);
    // An overlong '/', the surrogate U+D800 and the value 0x110000.
    lookalike.id = std::string("a\xC0\xAF") + "b\xED\xA0\x80" + "c\xF4\x90\x80\x80" + "d";
    const auto textScripted = encodedWire(ic::Op(text), retryPolicy(5));
    const auto controlsScripted = encodedWire(ic::Op(controls), retryPolicy(5));
    const auto directionScripted = encodedWire(ic::Op(direction), retryPolicy(5));
    const auto lookalikeScripted = encodedWire(ic::Op(lookalike), retryPolicy(5));
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c",
                    {bucketSpec("text", 1u << 20, ic::Overflow::Kind::Reject, textScripted - 1, 1),
                     bucketSpec("c1", 1u << 20, ic::Overflow::Kind::Reject, controlsScripted - 1, 1),
                     bucketSpec("dir", 1u << 20, ic::Overflow::Kind::Reject, directionScripted - 1, 1),
                     bucketSpec("look", 1u << 20, ic::Overflow::Kind::Reject, lookalikeScripted - 1, 1)});
    std::size_t dispatched = 0;

    ASSERT_TRUE(c->writer("text")->submit(std::move(text)).accepted);
    takeOne(*sink, dispatched);
    ASSERT_TRUE(c->writer("c1")->submit(std::move(controls)).accepted);
    EXPECT_NE(takeOne(*sink, dispatched).find(std::string("\"_id\":\"a\xC2\x9B") + "31mb"), std::string::npos)
        << "written plain, the `_id` itself unchanged";
    ASSERT_TRUE(c->writer("dir")->submit(std::move(direction)).accepted);
    takeOne(*sink, dispatched);
    ASSERT_TRUE(c->writer("look")->submit(std::move(lookalike)).accepted);
    takeOne(*sink, dispatched);

    const auto warns = m_logs.atLeast(WARN, FALLBACK);
    ASSERT_EQ(warns.size(), 4u) << m_logs.dump();
    EXPECT_NE(warns[0].text.find("_id 'caf\xC3\xA9 \xE2\x82\xAC\xF0\x9F\x98\x80')."), std::string::npos)
        << warns[0].text;
    EXPECT_NE(warns[1].text.find(std::string("_id 'a?31mb?c?d\xC2\xA0") + "e')."), std::string::npos) << warns[1].text;
    EXPECT_NE(warns[2].text.find(std::string("_id 'a?b?c?d?e?f?g?h?i?j\xE2\x80\xA7") + "k\xE2\x80\xAF" +
                                 "l\xE2\x81\xAA" + "m')."),
              std::string::npos)
        << warns[2].text;
    EXPECT_NE(warns[3].text.find("_id 'a??b???c????d')."), std::string::npos) << warns[3].text;
    expectInvariants(stats("text"));
    expectInvariants(stats("c1"));
    expectInvariants(stats("dir"));
    expectInvariants(stats("look"));
}

// A full DropNewest bucket (a plain op held by the sink takes most of its quota) and an op that would be a fallback,
// through submit, a tagged post and an untagged post (an op written plain is never staged, so all three reach
// admit()): each is accepted and dropped (Dropped(QueueFull) on the ticket, droppedNewest + 1), preservingFallbacks
// stays 0 and no fallback WARN is logged. Mutants: the fallback counted on a DropNewest drop; a plain op staged and
// counted before the stripe flush drops it.
TEST_F(FallbackLogTest, PreservingFallbackDroppedNewestNotCounted)
{
    constexpr std::size_t BODY = 4000;
    const auto scripted = encodedWire(caseOp(false, BODY), retryPolicy(5));
    const auto plainCharge = chargeOf(plainOf(caseOp(false, BODY)));
    const auto quota = scripted - 1 + wr::RESULT_RESERVE; // The smallest quota bulk.maxBytes = scripted - 1 allows.
    auto filler = plainOf(caseOp(false, BODY));
    filler.id = "001_filler";
    // The plain form alone fits the quota (it is not "never fits"), not next to the filler.
    ASSERT_LE(plainCharge + wr::RESULT_RESERVE, quota);
    ASSERT_GT(chargeOf(filler) + plainCharge + 2 * wr::RESULT_RESERVE, quota) << "the filler leaves no room";
    ASSERT_NO_FATAL_FAILURE(start());
    auto sink = installSink();
    auto c = client("c", {bucketSpec("full", quota, ic::Overflow::Kind::DropNewest, scripted - 1, 1)});
    auto writer = c->writer("full");
    std::size_t dispatched = 0;
    ASSERT_TRUE(writer->submit(std::move(filler)).accepted);
    ASSERT_TRUE(sink->waitDispatched(++dispatched)); // Held: its charge stays.

    const auto submit = writer->submit(caseOp(false, BODY));
    ASSERT_TRUE(submit.accepted) << submit.reason;
    const auto result = submit.ticket.wait(std::chrono::steady_clock::now() + 5s);
    ASSERT_TRUE(result.ok()) << ic::toString(result.cause);
    EXPECT_EQ(result.value.status, ic::Status::Dropped);
    EXPECT_EQ(result.value.cause, ic::Cause::QueueFull);
    auto tagged = caseOp(false, BODY);
    tagged.tag = "agent-001";
    EXPECT_TRUE(writer->post(std::move(tagged)).accepted);
    // Untagged on an unordered DropNewest bucket: the staged path, whose flush would drop it after staging.
    EXPECT_TRUE(writer->post(caseOp(false, BODY)).accepted);
    ASSERT_TRUE(component::eventually([this] { return stats("full").droppedNewest == 3u; }, 5s))
        << describe(stats("full"));
    const auto s = stats("full");
    EXPECT_EQ(s.droppedNewest, 3u) << describe(s);
    EXPECT_EQ(s.preservingFallbacks, 0u) << "dropped, never admitted plain";
    EXPECT_EQ(fallbackWarns(), 0u) << m_logs.dump();

    auto batches = sink->take();
    ASSERT_EQ(batches.size(), 1u);
    ASSERT_EQ(batches[0].ops.size(), 1u);
    m_path->resolve(batches[0].bucket, batches[0].ops[0], TestSink::ok());
    EXPECT_FALSE(sink->waitDispatched(dispatched + 1, 100ms)) << "the dropped ops are never dispatched";
    expectInvariants(stats("full"));
}

// A preserving op that fits as a script, answered by the node with a request-level 413 (one op) ⇒
// Failed(PayloadTooLarge) with 413 after one request, never resent in its plain form (the fallback is decided at
// admission only). Mutant: a plain resend after a 413.
TEST_F(BulkTest, PreservingTooLargeFallsBackPlainNotAfter413)
{
    bulk_component::FakeIndexerOptions options;
    options.recordBodies = true;
    const auto a = startNode(bulk_component::BulkScript::tooLarge(), "green", options);
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {bucketSpec("b", 4u << 20, ic::Overflow::Kind::Reject, 0, 1)});
    auto results = Results::create();
    ASSERT_TRUE(c->writer("b")->submit(caseOp(false, 4000), results->callback(0)).accepted);
    ASSERT_TRUE(results->waitTotal(1));
    const auto result = results->result(0);
    EXPECT_EQ(result->status, ic::Status::Failed);
    EXPECT_EQ(result->cause, ic::Cause::PayloadTooLarge);
    EXPECT_EQ(result->httpStatus, 413);
    EXPECT_FALSE(component::eventually([&] { return a.bulk->answered() > 1; }, 200ms)) << "no replacement send";
    std::size_t posts = 0;
    for (const auto& request : a.fake->requests())
    {
        if (request.method == "POST")
        {
            ++posts;
            EXPECT_EQ(request.body.rfind(R"({"update":)", 0), 0u) << request.body.substr(0, 120);
            EXPECT_EQ(request.body.find(R"({"index":)"), std::string::npos);
        }
    }
    EXPECT_EQ(posts, 1u);
    EXPECT_EQ(stats("b").preservingFallbacks, 0u);
    expectInvariants(stats("b"));
}
