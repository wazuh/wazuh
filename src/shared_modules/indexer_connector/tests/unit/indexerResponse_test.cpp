/*
 * Wazuh - Indexer connector unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "indexerResponse.hpp"
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <string>

using ::testing::HasSubstr;

namespace
{
    // `depth` nested arrays: the shape that overflows the stack when a DOM built from it is copied or dumped.
    std::string nestedArrays(const std::size_t depth)
    {
        return std::string(depth, '[') + std::string(depth, ']');
    }
} // namespace

TEST(IndexerResponseTest, ParsesAnAnswerAtTheNestingLimit)
{
    const auto parsed = parseIndexerJson(nestedArrays(Utils::MAX_JSON_NESTING_DEPTH));
    EXPECT_TRUE(parsed.is_array());
}

TEST(IndexerResponseTest, RefusesAnAnswerOverTheNestingLimitAsAJsonException)
{
    // The exception family existing callers already handle for an unparseable answer.
    EXPECT_THROW(parseIndexerJson(nestedArrays(Utils::MAX_JSON_NESTING_DEPTH + 1)), nlohmann::json::exception);

    try
    {
        parseIndexerJson(nestedArrays(100000));
        FAIL() << "Expected a nlohmann::json::exception";
    }
    catch (const nlohmann::json::exception& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("response nested deeper than 256 levels"));
    }
}

TEST(IndexerResponseTest, BracketsInsideStringsDoNotCountAsNesting)
{
    const std::string body = R"({"reason":")" + std::string(1000, '[') + R"("})";
    EXPECT_NO_THROW(parseIndexerJson(body));
    EXPECT_FALSE(exceedsIndexerNestingDepth(body));
}

TEST(IndexerResponseTest, MalformedAnswerStillThrowsAParseError)
{
    EXPECT_THROW(parseIndexerJson("{ invalid json }"), nlohmann::json::parse_error);
}

TEST(IndexerResponseTest, NoThrowParseReportsBothRefusalsAsDiscarded)
{
    EXPECT_TRUE(parseIndexerJsonNoThrow("{ invalid json }").is_discarded());
    EXPECT_TRUE(parseIndexerJsonNoThrow(nestedArrays(100000)).is_discarded());
    EXPECT_TRUE(parseIndexerJsonNoThrow(R"({"took":1})").is_object());
}

TEST(IndexerResponseTest, ResponseTooLargeIsRecognisedByItsMessage)
{
    EXPECT_TRUE(isResponseTooLarge("Response body exceeds the maximum size of 1048576 bytes"));
    EXPECT_FALSE(isResponseTooLarge("Timeout was reached"));
    EXPECT_FALSE(isResponseTooLarge(""));
}

TEST(IndexerResponseTest, ErrorBodyIsReducedToTypeAndReason)
{
    const std::string body =
        R"({"error":{"root_cause":[{"type":"circuit_breaking_exception","reason":"[parent] Data too large"}],)"
        R"("type":"circuit_breaking_exception","reason":"[parent] Data too large","bytes_wanted":123},"status":429})";

    EXPECT_EQ(indexerErrorBodyForLog(body),
              R"({"error":{"reason":"[parent] Data too large","type":"circuit_breaking_exception"}})");
}

TEST(IndexerResponseTest, ErrorBodyWithAStringErrorKeepsIt)
{
    EXPECT_EQ(indexerErrorBodyForLog(R"({"error":"alias is missing","status":404})"),
              R"({"error":"alias is missing"})");
}

TEST(IndexerResponseTest, ErrorBodyReasonIsCutAndStaysParseable)
{
    const std::string body = R"({"error":{"type":"x_exception","reason":")" + std::string(10000, 'r') + R"("}})";

    const auto text = indexerErrorBodyForLog(body);

    EXPECT_LT(text.size(), 512u);
    const auto parsed = nlohmann::json::parse(text);
    EXPECT_EQ(parsed.at("error").at("type"), "x_exception");
    EXPECT_EQ(parsed.at("error").at("reason").get<std::string>().size(), 256u);
}

TEST(IndexerResponseTest, ErrorBodyCannotBreakTheLogLine)
{
    // A line break inside the reason (escaped in the JSON text, a real one once parsed) and a body that is
    // not JSON at all: neither may put a control byte in the result.
    const auto fromJson =
        indexerErrorBodyForLog("{\"error\":{\"type\":\"t\",\"reason\":\"first\\n2026/01/01 forged line\"}}");
    EXPECT_EQ(fromJson.find('\n'), std::string::npos);
    EXPECT_THAT(fromJson, HasSubstr(R"(first\n2026/01/01 forged line)"));

    const auto fromText = indexerErrorBodyForLog("<html>\r\n502 Bad Gateway\x1b[31m\n</html>");
    EXPECT_EQ(fromText.find('\n'), std::string::npos);
    EXPECT_EQ(fromText.find('\x1b'), std::string::npos);
    EXPECT_THAT(fromText, HasSubstr(R"(<html>\r\n502 Bad Gateway\x1b[31m\n</html>)"));
}

TEST(IndexerResponseTest, ErrorBodyThatIsNotAnErrorObjectIsQuotedBounded)
{
    const std::string body = R"({"took":3,"data":")" + std::string(5000, 'd') + R"("})";

    const auto text = indexerErrorBodyForLog(body);

    EXPECT_THAT(text, HasSubstr("... (" + std::to_string(body.size()) + " bytes)"));
    EXPECT_LT(text.size(), 600u);
}

TEST(IndexerResponseTest, ErrorBodyNestedTooDeepIsQuotedNotParsed)
{
    const auto text = indexerErrorBodyForLog(nestedArrays(10000));
    EXPECT_THAT(text, HasSubstr("... (20000 bytes)"));
}

TEST(IndexerResponseTest, EmptyErrorBodyGivesAnEmptyText)
{
    EXPECT_TRUE(indexerErrorBodyForLog("").empty());
}
