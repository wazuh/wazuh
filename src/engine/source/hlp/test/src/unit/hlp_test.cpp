// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include "hlp_test.hpp"

TEST_P(HlpBuildTest, Build)
{
    auto [success, builder, params] = GetParam();
    if (success)
    {
        EXPECT_NO_THROW(builder(params));
    }
    else
    {
        EXPECT_THROW(builder(params), std::exception);
    }
}

// Any parser builder should build with any stop tokens
TEST_P(HlpBuildTest, BuildStops)
{
    auto [success, builder, params] = GetParam();
    if (success)
    {
        params.stop = {"a", "b", "", "abc"};
        EXPECT_NO_THROW(builder(params));
    }
}

// Any parser builder should build with empty target field
TEST_P(HlpBuildTest, BuildEmptyTarget)
{
    auto [success, builder, params] = GetParam();
    if (success)
    {
        params.targetField = "";
        EXPECT_NO_THROW(builder(params));
    }
}

TEST(HlpRunTest, SyntaxFailureReturnsDetailedMessageWhenTraceEnabled)
{
    auto parser = getIPParser({"ipParser", "/target", {}, {}});
    auto event = json::Json {};
    event.setObject();

    auto error = hlp::parser::run(parser, ".20.30.40", event, true);

    ASSERT_TRUE(error.has_value());
    EXPECT_FALSE(error->message.empty());
    EXPECT_NE(error->message.find("Parser ipParser failed at:"), std::string::npos);
}

TEST(HlpRunTest, SemanticFailureReturnsDetailedMessageWhenTraceEnabled)
{
    auto parser = getIPParser({"ipParser", "/target", {}, {}});
    auto event = json::Json {};
    event.setObject();

    auto error = hlp::parser::run(parser, "256.168.0.1", event, true);

    ASSERT_TRUE(error.has_value());
    EXPECT_EQ(error->message, "Invalid IPv4 or IPv6 address");
}

TEST(HlpRunTest, SyntaxFailureSuppressesMessageWhenTraceDisabled)
{
    auto parser = getIPParser({"ipParser", "/target", {}, {}});
    auto event = json::Json {};
    event.setObject();

    auto error = hlp::parser::run(parser, ".20.30.40", event, false);

    ASSERT_TRUE(error.has_value());
    EXPECT_TRUE(error->message.empty());
}

TEST(HlpRunTest, SemanticFailureSuppressesMessageWhenTraceDisabled)
{
    auto parser = getIPParser({"ipParser", "/target", {}, {}});
    auto event = json::Json {};
    event.setObject();

    auto error = hlp::parser::run(parser, "256.168.0.1", event, false);

    ASSERT_TRUE(error.has_value());
    EXPECT_TRUE(error->message.empty());
}

TEST(HlpParseOnlyTest, HandsTheMappersToTheConsumer)
{
    auto parser = getJSONParser({"jsonParser", "/target", {""}, {}});
    const json::Json expected {R"({"target":{"a":{"b":1}}})"};

    // The same mappers write the same result into any number of documents
    auto called = 0;
    auto error = hlp::parser::parse(parser,
                                    R"({"a":{"b":1}})",
                                    true,
                                    [&](const std::vector<hlp::parser::Mapper>& mappers) -> base::OptError
                                    {
                                        ++called;
                                        EXPECT_FALSE(mappers.empty());
                                        for (auto i = 0; i < 2; ++i)
                                        {
                                            json::Json event;
                                            event.setObject();
                                            for (const auto& mapper : mappers)
                                            {
                                                mapper(event);
                                            }
                                            EXPECT_EQ(event, expected);
                                        }
                                        return base::noError();
                                    });

    EXPECT_FALSE(error.has_value());
    EXPECT_EQ(called, 1);
}

TEST(HlpParseOnlyTest, AParserThatWritesSeveralMembersCanBeAppliedTwice)
{
    struct Case
    {
        hlp::ParserBuilder builder;
        hlp::Options options;
        std::string text;
        const char* written;
    };
    const std::vector<Case> cases {
        {getFilePathParser,
         {},
         R"(C:\Windows\cmd.exe)",
         R"({"path":"C:\\Windows","name":"cmd.exe","ext":"exe","drive_letter":"C"})"},
        {getFileFieldParser,
         {},
         R"(C:\Windows\cmd.exe)",
         R"({"path":"C:\\Windows\\cmd.exe","directory":"C:\\Windows","name":"cmd.exe","extension":"exe","drive_letter":"C"})"},
        {getUriParser,
         {},
         "https://example.com:8080/a?b=1",
         R"({"original":"https://example.com:8080/a?b=1","scheme":"https","domain":"example.com","port":"8080","path":"/a","query":"b=1"})"},
        {getKVParser, {"=", " ", "\"", "\\"}, "a=1 b=two", R"({"a":"1","b":"two"})"},
        {getCSVParser, {"n", "s"}, "1,two", R"({"n":"1","s":"two"})"}};

    for (const auto& [builder, options, text, written] : cases)
    {
        auto parser = builder({"parser", "/target", {""}, options});

        // The first document is empty, the second holds a member of its own
        json::Json first;
        json::Json second {R"({"other":1})"};
        auto error = hlp::parser::parse(parser,
                                        text,
                                        true,
                                        [&](const std::vector<hlp::parser::Mapper>& mappers) -> base::OptError
                                        {
                                            for (const auto& mapper : mappers)
                                            {
                                                mapper(first);
                                            }
                                            for (const auto& mapper : mappers)
                                            {
                                                mapper(second);
                                            }
                                            return base::noError();
                                        });
        ASSERT_FALSE(error.has_value()) << text;

        json::Json expected;
        expected.set("/target", json::Json {written});
        EXPECT_EQ(first, expected) << text;
        expected.set("/other", json::Json {"1"});
        EXPECT_EQ(second, expected) << text;
    }
}

TEST(HlpParseOnlyTest, TheErrorOfTheConsumerIsReturned)
{
    auto parser = getIPParser({"ipParser", "/target", {}, {}});

    auto error = hlp::parser::parse(parser,
                                    "192.0.2.10",
                                    true,
                                    [](const std::vector<hlp::parser::Mapper>&) -> base::OptError
                                    { return base::Error {"refused by the consumer"}; });

    ASSERT_TRUE(error.has_value());
    EXPECT_EQ(error->message, "refused by the consumer");
}

TEST(HlpParseOnlyTest, FailsAsRunDoesWithoutCallingTheConsumer)
{
    auto parser = getIPParser({"ipParser", "/target", {}, {}});
    auto called = 0;
    const auto consumer = [&called](const std::vector<hlp::parser::Mapper>&) -> base::OptError
    {
        ++called;
        return base::noError();
    };

    auto syntax = hlp::parser::parse(parser, ".20.30.40", true, consumer);
    ASSERT_TRUE(syntax.has_value());
    EXPECT_EQ(syntax->message, "Parser ipParser failed at: .20.30.40");

    auto semantic = hlp::parser::parse(parser, "256.168.0.1", true, consumer);
    ASSERT_TRUE(semantic.has_value());
    EXPECT_EQ(semantic->message, "Invalid IPv4 or IPv6 address");

    auto silent = hlp::parser::parse(parser, "256.168.0.1", false, consumer);
    ASSERT_TRUE(silent.has_value());
    EXPECT_TRUE(silent->message.empty());

    EXPECT_EQ(called, 0);
}

void parseTest(
    bool success, std::string_view input, const json::Json& expected, size_t index, const hlp::parser::Parser& parser)
{
    auto result = parser(input);
    if (success)
    {
        ASSERT_TRUE(result.success()) << result.trace() << "failed at: '" << result.remaining() << "'";
        ASSERT_TRUE(result.hasValue());
        auto mapper = result.value().semParser(result.value().parsed, true);
        ASSERT_TRUE(std::holds_alternative<hlp::parser::Mapper>(mapper))
            << "SemParser failed: " << std::get<base::Error>(mapper).message;
        auto event = json::Json {};
        event.setObject();
        std::get<hlp::parser::Mapper>(mapper)(event);
        ASSERT_EQ(event, expected);
    }
    else
    {
        if (result.success())
        {
            ASSERT_TRUE(result.hasValue());
            auto mapper = result.value().semParser(result.value().parsed, true);
            ASSERT_TRUE(std::holds_alternative<base::Error>(mapper)) << "Parser succeeded";
        }
    }

    ASSERT_EQ(input.size() - result.remaining().size(), index) << "Index mismatch";
}

TEST_P(HlpParseTest, Parse)
{
    auto [success, input, expected, index, builder, params] = GetParam();
    auto parser = builder(params);

    parseTest(success, input, expected, index, parser);
}

// Any parser should ignore text before the input view
TEST_P(HlpParseTest, PreppendParse)
{
    auto [success, input, expected, index, builder, params] = GetParam();
    auto parser = builder(params);
    auto prepended = "0123" + input;
    std::string_view sv(prepended);
    parseTest(success, sv.substr(4), expected, index, parser);
}

// Any parser should fail if the input is empty, i.e. at the end of the original input (except for the eof parser)
TEST_P(HlpParseTest, EOFParse)
{
    auto [success, input, expected, index, builder, params] = GetParam();
    if (params.name != "eofParser") // We have an HLP eof parser, exclude this case, not ideal but works
    {
        auto parser = builder(params);
        std::string_view sv(input);
        parseTest(false, sv.substr(sv.size()), {}, 0, parser);
    }
}

// Any parser should not map if the target field is empty
TEST_P(HlpParseTest, NoMappingParse)
{
    auto [success, input, expected, index, builder, params] = GetParam();
    params.targetField = "";
    expected.setObject();
    auto parser = builder(params);
    parseTest(success, input, expected, index, parser);
}

// Build from a short-lived params copy to catch use-after-free
TEST_P(HlpParseTest, MapperLifetime)
{
    auto [success, input, expected, index, builder, params] = GetParam();
    auto parser = [&]
    {
        auto params_tmp = params;
        return builder(params_tmp);
    }();
    parseTest(success, input, expected, index, parser);
}
