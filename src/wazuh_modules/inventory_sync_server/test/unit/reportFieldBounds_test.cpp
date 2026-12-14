/*
 * Wazuh inventory sync server module - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "common/reportFieldBounds.hpp"

#include <gtest/gtest.h>

#include <cstddef>
#include <string>

using invsync::common::MAX_REPORT_FIELD_DEPTH;
using invsync::common::MAX_REPORT_FIELD_NAME_BYTES;
using invsync::common::MAX_REPORT_FIELDS;
using invsync::common::reportFieldNameViolation;
using invsync::common::reportFieldsViolation;

namespace
{
    bool storable(const std::string& modules)
    {
        return reportFieldsViolation(nlohmann::json::parse(modules)) == nullptr;
    }

    /// `{"m":{"k0":1,...}}` with @p keys scalar members: keys + 1 fields.
    nlohmann::json moduleWithKeys(std::size_t keys)
    {
        auto body = nlohmann::json::object();
        for (std::size_t i = 0; i < keys; ++i)
        {
            body["k" + std::to_string(i)] = 1;
        }
        return nlohmann::json {{"m", std::move(body)}};
    }

    /// `{"l1":{"l2":...{"l<levels>":1}}}`.
    nlohmann::json nestedObjects(std::size_t levels)
    {
        nlohmann::json value = 1;
        for (std::size_t level = levels; level > 0; --level)
        {
            value = nlohmann::json {{"l" + std::to_string(level), std::move(value)}};
        }
        return value;
    }
} // namespace

TEST(ReportFieldBoundsTest, TheReportsAgentsSendAreStorable)
{
    EXPECT_TRUE(storable(R"({"agent":{"status":"connected","msg_count":12},"logcollector":{"global":{"files":[]}}})"));
    EXPECT_TRUE(storable(R"({"fim":{"syscheck":{"directories":[{"path":"/etc","opts":["a","b"]},{"path":"/bin"}]}}})"));
    EXPECT_TRUE(storable(R"({"m":{}})"));
    EXPECT_TRUE(storable(R"({"m":{"key with spaces":1,"ключ":2,"a-b_c":3}})"));
}

TEST(ReportFieldBoundsTest, AMemberNameMayBeAsLongAsTheLimitAndNoLonger)
{
    EXPECT_EQ(nullptr, reportFieldNameViolation(std::string(MAX_REPORT_FIELD_NAME_BYTES, 'k')));
    EXPECT_NE(nullptr, reportFieldNameViolation(std::string(MAX_REPORT_FIELD_NAME_BYTES + 1, 'k')));

    auto modules = nlohmann::json {{"m", {{std::string(MAX_REPORT_FIELD_NAME_BYTES + 1, 'k'), 1}}}};
    EXPECT_NE(nullptr, reportFieldsViolation(modules));
}

TEST(ReportFieldBoundsTest, AMemberNameWithAControlCharacterIsRefusedAtAnyLevel)
{
    using namespace std::string_literals;

    for (const auto& name : {"k\0"s, "\0"s, "a\nb"s, "\tk"s, "k\x1f"s, "k\x7f"s, "a\rb"s})
    {
        EXPECT_NE(nullptr, reportFieldNameViolation(name));
        EXPECT_NE(nullptr, reportFieldsViolation(nlohmann::json {{name, nlohmann::json::object()}}));
        EXPECT_NE(nullptr, reportFieldsViolation(nlohmann::json {{"m", {{name, "x"}}}}));
        EXPECT_NE(nullptr,
                  reportFieldsViolation(nlohmann::json {{"m", {{"list", nlohmann::json::array({{{name, 1}}})}}}}));
    }

    // 0x20 and the bytes of a multi-byte UTF-8 sequence are not control characters.
    EXPECT_EQ(nullptr, reportFieldNameViolation("a b"));
    EXPECT_EQ(nullptr, reportFieldNameViolation("\xc3\xa9"));
}

TEST(ReportFieldBoundsTest, AMemberNameWithAnEmptySegmentIsRefused)
{
    for (const auto* name : {"", ".", ".a", "a.", "a..b"})
    {
        EXPECT_NE(nullptr, reportFieldNameViolation(name)) << "name: '" << name << "'";
    }
    EXPECT_EQ(nullptr, reportFieldNameViolation("a.b.c"));
    EXPECT_FALSE(storable(R"({"m":{"":1}})"));
}

TEST(ReportFieldBoundsTest, AReportMayNameAsManyFieldsAsTheLimitAndNoMore)
{
    // The module itself is a field.
    EXPECT_EQ(nullptr, reportFieldsViolation(moduleWithKeys(MAX_REPORT_FIELDS - 1)));
    EXPECT_NE(nullptr, reportFieldsViolation(moduleWithKeys(MAX_REPORT_FIELDS)));
}

/// The elements of an array share the fields of the member that holds it: a long list of entries
/// with the same members names those members once.
TEST(ReportFieldBoundsTest, RepeatedArrayElementsNameTheirFieldsOnce)
{
    auto entries = nlohmann::json::array();
    for (std::size_t i = 0; i < 10 * MAX_REPORT_FIELDS; ++i)
    {
        entries.push_back({{"path", "/var/log/" + std::to_string(i)}, {"format", "syslog"}});
    }
    EXPECT_EQ(nullptr, reportFieldsViolation(nlohmann::json {{"logcollector", {{"localfile", std::move(entries)}}}}));

    // Distinct members across the elements are distinct fields.
    auto distinct = nlohmann::json::array();
    for (std::size_t i = 0; i < MAX_REPORT_FIELDS; ++i)
    {
        distinct.push_back({{"k" + std::to_string(i), 1}});
    }
    EXPECT_NE(nullptr, reportFieldsViolation(nlohmann::json {{"m", {{"list", std::move(distinct)}}}}));
}

TEST(ReportFieldBoundsTest, FieldsMayNestAsDeepAsTheLimitAndNoDeeper)
{
    EXPECT_EQ(nullptr, reportFieldsViolation(nestedObjects(MAX_REPORT_FIELD_DEPTH)));
    EXPECT_NE(nullptr, reportFieldsViolation(nestedObjects(MAX_REPORT_FIELD_DEPTH + 1)));
}

/// Arrays add no level: only member names do.
TEST(ReportFieldBoundsTest, ArraysDoNotCountAsLevels)
{
    nlohmann::json value = 1;
    for (std::size_t i = 0; i < 4 * MAX_REPORT_FIELD_DEPTH; ++i)
    {
        value = nlohmann::json::array({std::move(value)});
    }
    EXPECT_EQ(nullptr, reportFieldsViolation(nlohmann::json {{"m", {{"x", std::move(value)}}}}));
}

/// The indexer maps `a.b` as the object `a` holding `b`, so a dotted name is counted, and nested, by
/// its segments, and names the same field as the nested spelling.
TEST(ReportFieldBoundsTest, ADottedNameCountsOncePerSegment)
{
    std::string dotted {"s1"};
    for (std::size_t i = 2; i <= MAX_REPORT_FIELD_DEPTH; ++i)
    {
        dotted += ".s" + std::to_string(i);
    }
    ASSERT_LE(dotted.size(), MAX_REPORT_FIELD_NAME_BYTES);
    EXPECT_EQ(nullptr, reportFieldsViolation(nlohmann::json {{dotted, 1}}));
    EXPECT_NE(nullptr, reportFieldsViolation(nlohmann::json {{"m", {{dotted, 1}}}}));

    // Both spellings of every member: still MAX_REPORT_FIELDS fields.
    auto nested = nlohmann::json::object();
    auto modules = nlohmann::json::object();
    for (std::size_t i = 0; i < MAX_REPORT_FIELDS - 1; ++i)
    {
        nested["k" + std::to_string(i)] = 1;
        modules["m.k" + std::to_string(i)] = 1;
    }
    modules["m"] = std::move(nested);
    EXPECT_EQ(nullptr, reportFieldsViolation(modules));

    modules["m.extra"] = 1;
    EXPECT_NE(nullptr, reportFieldsViolation(modules));
}
