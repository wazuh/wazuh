/*
 * Copyright (C) Wazuh Inc.
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#include <gtest/gtest.h>

#include <rapidjson/document.h>
#include <rapidjson/pointer.h>

#include <optional>
#include <string>
#include <vector>

#include "jsonToYaml.hpp"
#include "manager_config/manager_config.hpp"
#include "yamlToJson.hpp"
#include "yamlTwins.hpp"

namespace
{

    using manager_config::ValueRange;

    const std::string MASK = "\"*****\"";

    std::vector<ValueRange> rangesOk(const std::string& text, const std::vector<std::string>& pointers)
    {
        auto result = manager_config::yamlValueRanges(text, pointers);
        if (const auto* error = std::get_if<manager_config::Error>(&result))
        {
            ADD_FAILURE() << "unexpected error: " << error->what() << "\n" << text;
            return {};
        }
        return std::get<std::vector<ValueRange>>(result);
    }

    std::string slice(const std::string& text, const ValueRange& range)
    {
        return text.substr(range.begin, range.end - range.begin);
    }

    /// The one range `pointer` has in `text`, which must exist.
    ValueRange only(const std::string& text, const std::string& pointer)
    {
        const auto ranges = rangesOk(text, {pointer});
        EXPECT_EQ(ranges.size(), 1u) << pointer << "\n" << text;
        return ranges.empty() ? ValueRange {} : ranges.front();
    }

    std::string masked(const std::string& text, const ValueRange& range)
    {
        // An empty value is a zero-width range right after its colon: the mask needs a separating space.
        const std::string mask = range.begin == range.end ? " " + MASK : MASK;
        return text.substr(0, range.begin) + mask + text.substr(range.end);
    }

    /// Replacing the range with a quoted mask gives YAML whose document is the original one with only that value
    /// changed to the mask.
    void expectMaskable(const std::string& text, const ValueRange& range)
    {
        rapidjson::Document expected;
        std::vector<manager_config::Error> problems;
        ASSERT_FALSE(manager_config::detail::yamlToJson(text, expected, problems).has_value()) << text;
        rapidjson::Pointer(range.pointer.c_str()).Set(expected, "*****");

        const auto result = masked(text, range);
        rapidjson::Document reread;
        problems.clear();
        const auto error = manager_config::detail::yamlToJson(result, reread, problems);
        ASSERT_FALSE(error.has_value()) << error->what() << "\n" << result;
        EXPECT_EQ(manager_config::detail::firstDifference(expected, reread), std::nullopt) << result;
    }

    /// The range of `pointer` is exactly `expected`, and masking it keeps the document otherwise intact.
    void expectSlice(const std::string& text, const std::string& pointer, const std::string& expected)
    {
        const auto range = only(text, pointer);
        EXPECT_EQ(slice(text, range), expected) << pointer << "\n" << text;
        expectMaskable(text, range);
    }

} // namespace

TEST(YamlValueRanges, EveryScalarStyle)
{
    expectSlice("cluster:\n  key: 0123456789abcdef0123456789abcdef\n  name: wazuh\n",
                "/cluster/key",
                "0123456789abcdef0123456789abcdef");
    expectSlice(R"(cluster:
  key: "a\"b\\cé"
  name: wazuh
)",
                "/cluster/key",
                R"("a\"b\\cé")");
    expectSlice("cluster:\n  key: 'it''s a key'\n  name: wazuh\n", "/cluster/key", "'it''s a key'");
    expectSlice(
        "cluster:\n  key: first part\n    second part\n  name: wazuh\n", "/cluster/key", "first part\n    second part");
    expectSlice("cluster:\n  key: \"first part\n    second part\"\n  name: wazuh\n",
                "/cluster/key",
                "\"first part\n    second part\"");
    expectSlice("cluster:\n  key: secretvalue   # rotate monthly\n  name: wazuh\n", "/cluster/key", "secretvalue");

    const auto range = only("cluster:\n  key: 0123\n", "/cluster/key");
    EXPECT_EQ(range.beginLine, 2u);
    EXPECT_EQ(range.beginColumn, 8u);
    EXPECT_EQ(range.endLine, 2u);
    EXPECT_EQ(range.endColumn, 12u);
}

TEST(YamlValueRanges, BlockScalarsStopBeforeTheirLineBreak)
{
    const std::string literal = "cluster:\n  key: |\n    line one\n    line two\n  name: wazuh\n";
    expectSlice(literal, "/cluster/key", "|\n    line one\n    line two");
    const auto range = only(literal, "/cluster/key");
    EXPECT_EQ(range.endLine, 4u);
    EXPECT_EQ(range.endColumn, 13u);
    EXPECT_NE(masked(literal, range).find(MASK + "\n  name: wazuh\n"), std::string::npos);

    expectSlice("cluster:\n  key: >-\n    folded one\n    folded two\n\n  name: wazuh\n",
                "/cluster/key",
                ">-\n    folded one\n    folded two");
}

TEST(YamlValueRanges, BlockScalarsStopBeforeEveryLineBreakLibyamlReads)
{
    // libyaml also ends a line at CR, NEL, LS and PS: the block value stops before the break that closes it, and the
    // breaks inside it and after it count as lines.
    const std::vector<std::pair<std::string, std::string>> lineBreaks {
        {"CR LF", "\r\n"}, {"CR", "\r"}, {"NEL", "\xC2\x85"}, {"LS", "\xE2\x80\xA8"}, {"PS", "\xE2\x80\xA9"}};
    for (const auto& [name, lineBreak] : lineBreaks)
    {
        SCOPED_TRACE(name);
        const std::string text = "cluster:\n  key: |-\n    line one" + lineBreak + "    line two" + lineBreak +
                                 lineBreak + "  name: wazuh\n";
        expectSlice(text, "/cluster/key", "|-\n    line one" + lineBreak + "    line two");
        const auto range = only(text, "/cluster/key");
        EXPECT_EQ(range.endLine, 4u);
        EXPECT_EQ(range.endColumn, 13u);
    }
}

TEST(YamlValueRanges, Collections)
{
    const std::string blockMap =
        "indexer:\n  hosts:\n    - \"https://127.0.0.1:9200\"\n  ssl:\n    key: \"/k.pem\"\ncluster:\n  key: \"x\"\n";
    expectSlice(blockMap, "/indexer", "hosts:\n    - \"https://127.0.0.1:9200\"\n  ssl:\n    key: \"/k.pem\"");
    // Last in the file, followed by a comment, a blank line and another comment.
    expectSlice("cluster:\n  key: \"x\"\nindexer:\n  hosts:\n    - \"https://127.0.0.1:9200\"\n  ssl:\n"
                "    key: \"/k.pem\"   # trailing\n\n# end\n",
                "/indexer",
                "hosts:\n    - \"https://127.0.0.1:9200\"\n  ssl:\n    key: \"/k.pem\"");
    expectSlice("cluster: {name: wazuh, key: \"k-in-flow\", port: 1516}\n", "/cluster/key", "\"k-in-flow\"");
    expectSlice("indexer: {hosts: [\"https://a:9200\"], ssl: {key: \"/k.pem\"}}\ncluster: {key: \"x\"}\n",
                "/indexer",
                "{hosts: [\"https://a:9200\"], ssl: {key: \"/k.pem\"}}");
    expectSlice("indexer:\n  hosts: [\"https://a:9200\", https://b:9200]\n",
                "/indexer/hosts",
                "[\"https://a:9200\", https://b:9200]");
    expectSlice("indexer:\n  hosts:\n    - \"https://a:9200\"\n    - https://b:9200\n  ssl: {}\n",
                "/indexer/hosts",
                "- \"https://a:9200\"\n    - https://b:9200");
    // The root: the whole document, without the final line break.
    const auto root = only(blockMap, "");
    EXPECT_EQ(root.begin, 0u);
    EXPECT_EQ(root.end, blockMap.size() - 1);
}

TEST(YamlValueRanges, EmptyValueIsZeroWidthAfterTheColon)
{
    const std::string text = "cluster:\n  key:\n  name: wazuh\n";
    const auto range = only(text, "/cluster/key");
    EXPECT_EQ(range.begin, range.end);
    EXPECT_EQ(text.substr(0, range.begin), "cluster:\n  key:");
    EXPECT_EQ(range.beginLine, 2u);
    EXPECT_EQ(range.beginColumn, 7u);
    expectMaskable(text, range);
    // In flow style the range follows the colon and its space; an explicit key's colon may stand on its own line.
    const std::string flow = "cluster: {key: , name: wazuh}\n";
    const auto inFlow = only(flow, "/cluster/key");
    EXPECT_EQ(inFlow.begin, inFlow.end);
    EXPECT_EQ(flow.substr(0, inFlow.begin), "cluster: {key: ");
    expectMaskable(flow, inFlow);
    const std::string explicitKey = "cluster:\n  ? key\n  :\n  name: wazuh\n";
    const auto afterColon = only(explicitKey, "/cluster/key");
    EXPECT_EQ(explicitKey.substr(0, afterColon.begin), "cluster:\n  ? key\n  :");
    expectMaskable(explicitKey, afterColon);
    // With no colon at all, libyaml marks the empty value on the next token (the next key, a comma after spaces, the
    // closing brace): nowhere a value could be written, so no range is reported.
    for (const char* noColon : {"cluster:\n  ? key\n  name: wazuh\n",
                                "cluster:\n  ? key # a comment:\n  name: wazuh\n",
                                "cluster: {key   , name: wazuh}\n",
                                "cluster: {key}\n"})
    {
        EXPECT_TRUE(rangesOk(noColon, {"/cluster/key"}).empty()) << noColon;
    }
}

TEST(YamlValueRanges, OffsetsAreBytes)
{
    // Characters of two, three and four bytes before and inside the value; columns still count characters.
    const std::string utf8 =
        "# \xc3\xb1"
        "and\xc3\xba: \xe6\x9d\xb1\xe4\xba\xac \xf0\x9f\x99\x82\n"
        "cluster:\n  name: \"m\xc3\xbcnchen\"\n  key: \"k\xc3\xa9\xf0\x9f\x99\x82y\xe6\x9d\xb1\"\n";
    expectSlice(utf8, "/cluster/key", "\"k\xc3\xa9\xf0\x9f\x99\x82y\xe6\x9d\xb1\"");
    const auto range = only(utf8, "/cluster/key");
    EXPECT_EQ(range.beginLine, 4u);
    EXPECT_EQ(range.beginColumn, 8u);
    EXPECT_EQ(range.endColumn, 15u);

    expectSlice("cluster:\n  name: z\xc3\xbcrich\n  key: k\xc3\xa9\xf0\x9f\x99\x82y\xe6\x9d\xb1\n",
                "/cluster/key",
                "k\xc3\xa9\xf0\x9f\x99\x82y\xe6\x9d\xb1");
    expectSlice("\xef\xbb\xbf# a byte order mark first\ncluster:\n  key: \"bom-key\"\n", "/cluster/key", "\"bom-key\"");
    expectSlice("cluster:\r\n  key: \"crlf-key\"\r\n  name: wazuh\r\n", "/cluster/key", "\"crlf-key\"");
    // A literal at the end of a CRLF file stops before its CRLF too.
    expectSlice("cluster:\r\n  key: |\r\n    one\r\n", "/cluster/key", "|\r\n    one");
}

TEST(YamlValueRanges, EveryOccurrenceOfADuplicate)
{
    const std::string text = "cluster:\n  key: \"first\"\n  name: wazuh\n  key: \"second\"\n";
    const auto ranges = rangesOk(text, {"/cluster/key"});
    ASSERT_EQ(ranges.size(), 2u);
    EXPECT_EQ(slice(text, ranges[0]), "\"first\"");
    EXPECT_EQ(slice(text, ranges[1]), "\"second\"");
    // Masking both leaves no copy of either value.
    std::string result = text;
    for (auto it = ranges.rbegin(); it != ranges.rend(); ++it)
    {
        result = masked(result, *it);
    }
    EXPECT_EQ(result.find("first"), std::string::npos);
    EXPECT_EQ(result.find("second"), std::string::npos);
}

TEST(YamlValueRanges, NonStringKeyPairIsNotReported)
{
    const std::string text = "auth:\n  1515: x\n  port: 1\n";
    const auto ranges = rangesOk(text, {"/auth", "/auth/1515", ""});
    ASSERT_EQ(ranges.size(), 2u);
    EXPECT_EQ(ranges[0].pointer, "");
    EXPECT_EQ(ranges[1].pointer, "/auth");
    EXPECT_EQ(slice(text, ranges[1]), "1515: x\n  port: 1");
    // A key that is a collection: its contents are not reported under any pointer either.
    EXPECT_TRUE(rangesOk("auth:\n  ? [port]\n  : 1515\n", {"", "/auth/0", "/auth/port"}).size() == 1u);
    // Nor is a duplicate key inside either one, whose value would otherwise be reported under the pointer the left-out
    // subtree spells from its own root.
    EXPECT_TRUE(
        rangesOk("1:\n  cluster:\n    key: \"A\"\n    key: \"B\"\n", {"/cluster/key", "/1/cluster/key"}).empty());
    EXPECT_TRUE(rangesOk("auth:\n  ? {key: \"A\", key: \"B\"}\n  : 1515\n", {"/key", "/auth/key"}).empty());
}

TEST(YamlValueRanges, PointersAreEscapedAndNested)
{
    expectSlice("\"a/b~c\": 1\n", "/a~1b~0c", "1");
    const std::string text = "indexer:\n  hosts:\n    - \"https://h:9200\"\n  ssl:\n    key: \"/k.pem\"\n";
    const auto ranges = rangesOk(text, {"/indexer/ssl/key", "/indexer", "/indexer/hosts/0"});
    ASSERT_EQ(ranges.size(), 3u);
    EXPECT_EQ(ranges[0].pointer, "/indexer");
    EXPECT_EQ(ranges[1].pointer, "/indexer/hosts/0");
    EXPECT_EQ(ranges[2].pointer, "/indexer/ssl/key");
    EXPECT_EQ(slice(text, ranges[1]), "\"https://h:9200\"");
    for (const auto& range : ranges)
    {
        expectMaskable(text, range);
    }
}

TEST(YamlValueRanges, AbsentPointerAndEmptyRequest)
{
    const std::string text = "cluster:\n  key: \"x\"\n";
    EXPECT_TRUE(rangesOk(text, {"/cluster/name", "/indexer", "/cluster/key/0"}).empty());
    EXPECT_TRUE(rangesOk(text, {}).empty());
    EXPECT_TRUE(rangesOk("", {""}).empty());
}

TEST(YamlValueRanges, DocumentLevelRejectionsAreErrors)
{
    std::string deep;
    for (int i = 0; i < manager_config::detail::MAX_YAML_DEPTH; ++i)
    {
        deep += std::string(2 * static_cast<std::size_t>(i), ' ') + "k" + std::to_string(i) + ":\n";
    }
    deep += std::string(2 * static_cast<std::size_t>(manager_config::detail::MAX_YAML_DEPTH), ' ') + "leaf: 1\n";
    std::string big = "cluster:\n  key: \"x\"\n# ";
    big.append(manager_config::detail::MAX_YAML_BYTES, 'x');
    for (const auto& text : std::vector<std::string> {"cluster: &a\n  key: \"x\"\n",
                                                      "cluster:\n  key: !!str x\n",
                                                      "%TAG !w! tag:wazuh.com,2026:\n---\ncluster: {}\n",
                                                      "a: 1\n---\nb: 2\n",
                                                      "a: [1, 2\n",
                                                      deep,
                                                      big})
    {
        auto result = manager_config::yamlValueRanges(text, {"/cluster/key"});
        ASSERT_TRUE(std::holds_alternative<manager_config::Error>(result)) << text.substr(0, 60);
        rapidjson::Document ignored;
        std::vector<manager_config::Error> problems;
        const auto expected = manager_config::detail::yamlToJson(text, ignored, problems);
        ASSERT_TRUE(expected.has_value());
        EXPECT_EQ(std::get<manager_config::Error>(result).what(), expected->what());
    }
}

TEST(YamlValueRanges, EveryTwinMasksTheClusterKey)
{
    for (const auto& [name, text] : yaml_twins::twins())
    {
        const auto range = only(text, "/cluster/key");
        EXPECT_EQ(slice(text, range), "\"0123456789abcdef0123456789abcdef\"") << name;
        expectMaskable(text, range);
    }
}
