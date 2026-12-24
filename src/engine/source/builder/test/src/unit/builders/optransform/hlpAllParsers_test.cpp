// SPDX-License-Identifier: AGPL-3.0-or-later
#include "builders/baseBuilders_test.hpp"
#include "builders/optransform/hlp.hpp"

#include <fmt/format.h>
#include <hlp/hlp.hpp>

using namespace builder::builders::optransform;

namespace
{
using namespace builder::builders;

// ─────────────────────────────────────────────────────────────────────────────
// Helper to set up mock expectations for a given reference field
// ─────────────────────────────────────────────────────────────────────────────
auto expectRef(const std::string& ref)
{
    return [ref](const BuildersMocks& mocks)
    {
        EXPECT_CALL(*mocks.ctx, validator());
        // The target is looked up too: an object target of the schema gets its members validated
        EXPECT_CALL(*mocks.validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
        EXPECT_CALL(*mocks.validator, hasField(DotPath(ref))).WillOnce(testing::Return(false));
        return None {};
    };
}

auto expectRefWithEvent(const std::string& ref, base::Event result)
{
    return [=](const BuildersMocks& mocks)
    {
        EXPECT_CALL(*mocks.ctx, validator());
        // The target is looked up too: an object target of the schema gets its members validated
        EXPECT_CALL(*mocks.validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
        EXPECT_CALL(*mocks.validator, hasField(DotPath(ref))).WillOnce(testing::Return(false));
        return result;
    };
}

} // namespace

// =============================================================================
// Section 1: Parametrized test over all real parsers with valid input
// =============================================================================

struct HlpParserTestParam
{
    std::string name;
    TransformBuilder builder;
    std::string inputEvent;       // JSON event with source field
    std::vector<OpArg> extraArgs; // Additional builder args beyond the source ref
};

class HlpAllParsersTest
    : public BaseBuilderTest
    , public testing::WithParamInterface<HlpParserTestParam>
{
};

TEST_P(HlpAllParsersTest, BuildAndExecuteSuccess)
{
    const auto& param = GetParam();

    // Set expectations
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, isTestMode()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, validator());
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(false));

    // Build args: first arg is always the source ref
    std::vector<OpArg> opArgs;
    opArgs.push_back(makeRef("source"));
    for (const auto& arg : param.extraArgs)
    {
        opArgs.push_back(arg);
    }

    Reference targetField("target");

    // Build should not throw
    TransformOp op;
    ASSERT_NO_THROW(op = param.builder(targetField, opArgs, mocks->ctx));

    // Execute with valid input
    auto event = makeEvent(param.inputEvent);
    auto result = op(event);
    EXPECT_TRUE(result.success()) << "Parser '" << param.name << "' failed on valid input";
}

INSTANTIATE_TEST_SUITE_P(
    RealParsers,
    HlpAllParsersTest,
    testing::Values(
        HlpParserTestParam {"parse_bool", boolParseBuilder, R"({"source": "true"})", {}},
        HlpParserTestParam {"parse_byte", byteParseBuilder, R"({"source": "42"})", {}},
        HlpParserTestParam {"parse_short", shortParseBuilder, R"({"source": "1234"})", {}},
        HlpParserTestParam {"parse_integer", integerParseBuilder, R"({"source": "123456"})", {}},
        HlpParserTestParam {"parse_unsigned_long", unsignedLongParseBuilder, R"({"source": "9999999"})", {}},
        HlpParserTestParam {"parse_long", longParseBuilder, R"({"source": "-123456789"})", {}},
        HlpParserTestParam {"parse_float", floatParseBuilder, R"({"source": "3.14"})", {}},
        HlpParserTestParam {"parse_double", doubleParseBuilder, R"({"source": "3.141592653589793"})", {}},
        HlpParserTestParam {"parse_half_float", halfFloatParseBuilder, R"({"source": "1.5"})", {}},
        HlpParserTestParam {"parse_binary", binaryParseBuilder, R"({"source": "SGVsbG8="})", {}},
        HlpParserTestParam {
            "parse_date", dateParseBuilder, R"({"source": "2023-01-15T10:30:00Z"})", {makeValue(R"("ISO8601Z")")}},
        HlpParserTestParam {"parse_ip", ipParseBuilder, R"({"source": "192.168.1.1"})", {}},
        HlpParserTestParam {"parse_uri", uriParseBuilder, R"({"source": "https://example.com/path?q=1"})", {}},
        HlpParserTestParam {"parse_fqdn", fqdnParseBuilder, R"({"source": "www.example.com"})", {}},
        HlpParserTestParam {"parse_json", jsonParseBuilder, R"({"source": "{\"key\":\"value\"}"})", {}},
        HlpParserTestParam {"parse_xml", xmlParseBuilder, R"({"source": "<root><item>value</item></root>"})", {}},
        HlpParserTestParam {"parse_csv",
                            csvParseBuilder,
                            R"({"source": "one,two,three"})",
                            {makeValue(R"("field1")"), makeValue(R"("field2")"), makeValue(R"("field3")")}},
        HlpParserTestParam {"parse_dsv",
                            dsvParseBuilder,
                            R"({"source": "one|two|three"})",
                            {makeValue(R"("|")"),
                             makeValue(R"("\"")"),
                             makeValue(R"("\\")"),
                             makeValue(R"("field1")"),
                             makeValue(R"("field2")"),
                             makeValue(R"("field3")")}},
        HlpParserTestParam {"parse_kv",
                            keyValueParseBuilder,
                            R"({"source": "key1=val1 key2=val2"})",
                            {makeValue(R"("=")"), makeValue(R"(" ")"), makeValue(R"("\"")"), makeValue(R"("\\")")}},
        HlpParserTestParam {"parse_quoted", quotedParseBuilder, R"({"source": "\"hello world\""})", {}},
        HlpParserTestParam {"parse_between",
                            betweenParseBuilder,
                            R"({"source": "[content]"})",
                            {makeValue(R"("[")"), makeValue(R"("]")")}},
        HlpParserTestParam {"parse_alphanumeric", alphanumericParseBuilder, R"({"source": "abc123"})", {}},
        HlpParserTestParam {"parse_file", filePathParseBuilder, R"({"source": "/usr/local/bin/test"})", {}}),
    [](const testing::TestParamInfo<HlpParserTestParam>& info) { return info.param.name; });

// =============================================================================
// Section 2: Generic negative cases (shared, not duplicated per parser)
// =============================================================================

class HlpNegativeTest : public BaseBuilderTest
{
};

// Handle a missing source field
TEST_F(HlpNegativeTest, MissingSourceField)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, isTestMode()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, validator());
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(false));

    std::vector<OpArg> opArgs {makeRef("source")};
    Reference targetField("target");

    auto op = boolParseBuilder(targetField, opArgs, mocks->ctx);

    // Event without the source field
    auto event = makeEvent(R"({"other": "value"})");
    auto result = op(event);
    EXPECT_FALSE(result.success());
}

// Handle a source field that is not a string
TEST_F(HlpNegativeTest, NonStringSourceField)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, isTestMode()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, validator());
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(false));

    std::vector<OpArg> opArgs {makeRef("source")};
    Reference targetField("target");

    auto op = integerParseBuilder(targetField, opArgs, mocks->ctx);

    // Source field is a number, not a string
    auto event = makeEvent(R"({"source": 12345})");
    auto result = op(event);
    EXPECT_FALSE(result.success());
}

// Handle invalid input for a parser
TEST_F(HlpNegativeTest, InvalidInputForParser)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, isTestMode()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, validator());
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(false));

    std::vector<OpArg> opArgs {makeRef("source")};
    Reference targetField("target");

    auto op = ipParseBuilder(targetField, opArgs, mocks->ctx);

    // Not a valid IP address
    auto event = makeEvent(R"({"source": "not-an-ip"})");
    auto result = op(event);
    EXPECT_FALSE(result.success());
}

// Reject a target field that is not allowed
TEST_F(HlpNegativeTest, DisallowedTargetField)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->allowedFields, check(testing::_, DotPath("forbidden_field"))).WillOnce(testing::Return(false));

    std::vector<OpArg> opArgs {makeRef("source")};
    Reference targetField("forbidden_field");

    EXPECT_THROW(boolParseBuilder(targetField, opArgs, mocks->ctx), std::runtime_error);
}

// Reject a source reference that is in schema but not of string type
TEST_F(HlpNegativeTest, NonStringSourceInSchema)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, validator()).Times(testing::AtLeast(1));
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(true));
    EXPECT_CALL(*mocks->validator, getJsonType(DotPath("source"))).WillOnce(testing::Return(json::Json::Type::Number));

    std::vector<OpArg> opArgs {makeRef("source")};
    Reference targetField("target");

    EXPECT_THROW(boolParseBuilder(targetField, opArgs, mocks->ctx), std::runtime_error);
}

// =============================================================================
// Section 3: Tests with isTestMode enabled (trace messages)
// =============================================================================

class HlpTestModeTest : public BaseBuilderTest
{
};

// Success path with isTestMode=true includes trace message
TEST_F(HlpTestModeTest, SuccessWithTestModeTrace)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, isTestMode()).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*mocks->ctx, validator());
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(false));

    std::vector<OpArg> opArgs {makeRef("source")};
    Reference targetField("target");

    auto op = boolParseBuilder(targetField, opArgs, mocks->ctx);

    auto event = makeEvent(R"({"source": "true"})");
    auto result = op(event);
    EXPECT_TRUE(result.success());
    EXPECT_TRUE(result.hasTrace());
    EXPECT_THAT(result.trace(), testing::HasSubstr("Success"));
}

// Missing source field failure with isTestMode=true includes trace
TEST_F(HlpTestModeTest, MissingSourceWithTestModeTrace)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, isTestMode()).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*mocks->ctx, validator());
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(false));

    std::vector<OpArg> opArgs {makeRef("source")};
    Reference targetField("target");

    auto op = boolParseBuilder(targetField, opArgs, mocks->ctx);

    auto event = makeEvent(R"({"other": "value"})");
    auto result = op(event);
    EXPECT_FALSE(result.success());
    EXPECT_TRUE(result.hasTrace());
    EXPECT_THAT(result.trace(), testing::HasSubstr("doesn't exist"));
}

// Non-string source failure with isTestMode=true includes trace
TEST_F(HlpTestModeTest, NonStringSourceWithTestModeTrace)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, isTestMode()).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*mocks->ctx, validator());
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(false));

    std::vector<OpArg> opArgs {makeRef("source")};
    Reference targetField("target");

    auto op = integerParseBuilder(targetField, opArgs, mocks->ctx);

    auto event = makeEvent(R"({"source": 12345})");
    auto result = op(event);
    EXPECT_FALSE(result.success());
    EXPECT_TRUE(result.hasTrace());
    EXPECT_THAT(result.trace(), testing::HasSubstr("is not a string"));
}

// Parser failure with isTestMode=true includes trace with error message
TEST_F(HlpTestModeTest, ParserFailureWithTestModeTrace)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, isTestMode()).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*mocks->ctx, validator());
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(false));

    std::vector<OpArg> opArgs {makeRef("source")};
    Reference targetField("target");

    auto op = ipParseBuilder(targetField, opArgs, mocks->ctx);

    auto event = makeEvent(R"({"source": "not-an-ip"})");
    auto result = op(event);
    EXPECT_FALSE(result.success());
    EXPECT_TRUE(result.hasTrace());
    EXPECT_THAT(result.trace(), testing::HasSubstr("->"));
    // The failing parser is named after its target field, not a generic "parser"
    EXPECT_THAT(result.trace(), testing::HasSubstr("Parser <target> failed at: not-an-ip"));
    EXPECT_THAT(result.trace(), testing::Not(testing::HasSubstr("Parser parser")));
}

// =============================================================================
// Section 4: target == source aliasing (RapidJSON short-string optimization)
// =============================================================================
//
// Some HLP mappers (e.g. ip.cpp's getMapper) capture a raw std::string_view into
// the source text and only read it when the Mapper runs, via
// json::Json::setString(). When target and source are the same field and the
// value is short enough for RapidJSON's short-string optimization (inline,
// no separate allocation -- see document.h's ShortString, up to 21 chars on
// 64-bit builds), that read and the target overwrite touch the exact same
// inline byte buffer. This is safe today only because
// specificHLPBuilder's captured sourceValue is fully consumed by
// hlp::parser::run before any mapper writes to the event (hlp.cpp:164-165),
// and because json::Json::setString() itself copies the value into an
// independent temporary rapidjson::Value before committing the overwrite
// (json.cpp). Neither guarantee was covered by a test, so pin both here
// against real, shipped parsers.
class HlpAliasingTest : public BaseBuilderTest
{
};

TEST_F(HlpAliasingTest, IpParserTargetEqualsSourceWithShortValue)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, isTestMode()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, validator());
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    // Target and source are the same field
    EXPECT_CALL(*mocks->validator, hasField(DotPath("field"))).Times(2).WillRepeatedly(testing::Return(false));

    std::vector<OpArg> opArgs {makeRef("field")};
    Reference targetField("field");

    auto op = ipParseBuilder(targetField, opArgs, mocks->ctx);

    // 9 bytes: well within RapidJSON's inline short-string range.
    auto event = makeEvent(R"({"field": "127.0.0.1"})");
    auto result = op(event);

    ASSERT_TRUE(result.success());
    ASSERT_EQ(*result.payload(), *makeEvent(R"({"field": "127.0.0.1"})"));
}

TEST_F(HlpAliasingTest, DateParserTargetEqualsSourceWithShortValue)
{
    EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, isTestMode()).Times(testing::AtLeast(1));
    EXPECT_CALL(*mocks->ctx, validator());
    // The target is looked up too: an object target of the schema gets its members validated
    EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
    // Target and source are the same field
    EXPECT_CALL(*mocks->validator, hasField(DotPath("field"))).Times(2).WillRepeatedly(testing::Return(false));

    std::vector<OpArg> opArgs {makeRef("field"), makeValue(R"("ISO8601Z")")};
    Reference targetField("field");

    // 20 bytes: still within RapidJSON's inline short-string range, unlike the
    // reformatted (24-byte, heap-allocated) output written back to the same path.
    auto event = makeEvent(R"({"field": "2023-01-15T10:30:00Z"})");
    auto op = dateParseBuilder(targetField, opArgs, mocks->ctx);
    auto result = op(event);

    ASSERT_TRUE(result.success());
    ASSERT_EQ(*result.payload(), *makeEvent(R"({"field": "2023-01-15T10:30:00.000Z"})"));
}

// =============================================================================
// Section 5: nesting depth limit of the parsers that build a structure
// =============================================================================
//
// parse_json, parse_xml and parse_kv build a JSON structure from the
// source text, and json::Json::MAX_DEPTH bounds how deep it can nest. A source
// one level over the limit fails with a test-mode trace that names the limit
// and leaves the event untouched; a source exactly at the limit is mapped.
namespace
{
// The part every depth failure message shares: "nesting depth exceeds the limit (256)"
// Written as a literal on purpose: a silent change of json::Json::MAX_DEPTH must break these cases too.
constexpr std::size_t DEPTH_LIMIT = 256;

std::string depthTrace()
{
    return fmt::format("{} ({})", json::Json::DEPTH_ERROR_MSG, DEPTH_LIMIT);
}

// JSON text of `levels` nested arrays: [[...]]
std::string nestedJsonArrays(std::size_t levels)
{
    return std::string(levels, '[') + std::string(levels, ']');
}

// XML text of `levels` nested elements: <e1><e2>...</e2></e1>
std::string nestedXmlElements(std::size_t levels)
{
    std::string xml;
    for (std::size_t i = 1; i <= levels; ++i)
    {
        xml += fmt::format("<e{}>", i);
    }
    for (std::size_t i = levels; i >= 1; --i)
    {
        xml += fmt::format("</e{}>", i);
    }
    return xml;
}

// Pointer to the innermost element of nestedXmlElements(levels) mapped to /target: /target/e1/.../e<levels>
std::string nestedXmlPath(std::size_t levels)
{
    std::string path {"/target"};
    for (std::size_t i = 1; i <= levels; ++i)
    {
        path += fmt::format("/e{}", i);
    }
    return path;
}

// Key-value text whose key has `tokens` dot-separated tokens: k.k...k=v
std::string dottedKeyValue(std::size_t tokens)
{
    std::string key {"k"};
    for (std::size_t i = 1; i < tokens; ++i)
    {
        key += ".k";
    }
    return key + "=v";
}

// JSON pointer made of `base` followed by `count` times "/<token>"
std::string repeatedPath(const std::string& base, const std::string& token, std::size_t count)
{
    std::string path {base};
    for (std::size_t i = 0; i < count; ++i)
    {
        path += "/" + token;
    }
    return path;
}

std::vector<OpArg> kvArgs()
{
    return {makeValue(R"("=")"), makeValue(R"(" ")"), makeValue(R"("\"")"), makeValue(R"("\\")")};
}
} // namespace

class HlpDepthTest : public BaseBuilderTest
{
protected:
    // The op captures isTestMode() when it is built, so the expectation goes before the builder call
    TransformOp buildInTestMode(const TransformBuilder& builder, const std::vector<OpArg>& extraArgs = {})
    {
        EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
        EXPECT_CALL(*mocks->ctx, isTestMode()).WillRepeatedly(testing::Return(true));
        EXPECT_CALL(*mocks->ctx, validator());
        // The target is looked up too: an object target of the schema gets its members validated
        EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
        EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(false));

        std::vector<OpArg> opArgs {makeRef("source")};
        opArgs.insert(opArgs.end(), extraArgs.begin(), extraArgs.end());
        return builder(Reference("target"), opArgs, mocks->ctx);
    }

    // The deep text travels as a JSON string, never as a nested structure
    static base::Event sourceEvent(const std::string& text)
    {
        auto event = makeEvent(R"({})");
        event->setString(text, "/source");
        return event;
    }

    static void expectTooDeep(const TransformOp& op, const std::string& text)
    {
        auto event = sourceEvent(text);
        const json::Json original {*event};

        auto result = op(event);

        EXPECT_FALSE(result.success());
        EXPECT_THAT(result.trace(), testing::HasSubstr(depthTrace()));
        EXPECT_TRUE(result.payload()->exists("/source"));
        EXPECT_FALSE(result.payload()->exists("/target"));
        EXPECT_EQ(*result.payload(), original);
    }

    static void expectMapped(const TransformOp& op, const std::string& text, const std::string& leafPath)
    {
        auto result = op(sourceEvent(text));

        EXPECT_TRUE(result.success()) << result.trace();
        EXPECT_TRUE(result.payload()->exists("/target"));
        EXPECT_TRUE(result.payload()->exists(leafPath)) << leafPath;
    }
};

TEST_F(HlpDepthTest, JsonOverLimitFailsWithTrace)
{
    auto op = buildInTestMode(jsonParseBuilder);
    expectTooDeep(op, nestedJsonArrays(DEPTH_LIMIT + 1));
}

TEST_F(HlpDepthTest, JsonAtLimitIsMapped)
{
    auto op = buildInTestMode(jsonParseBuilder);
    // The outer array is /target itself: the innermost one is MAX_DEPTH - 1 indexes below it
    expectMapped(op, nestedJsonArrays(DEPTH_LIMIT), repeatedPath("/target", "0", DEPTH_LIMIT - 1));
}

TEST_F(HlpDepthTest, XmlOverLimitFailsWithTrace)
{
    auto op = buildInTestMode(xmlParseBuilder);
    // The root of the document is the first container: MAX_DEPTH nested elements are one too many
    expectTooDeep(op, nestedXmlElements(DEPTH_LIMIT));
}

TEST_F(HlpDepthTest, XmlAtLimitIsMapped)
{
    auto op = buildInTestMode(xmlParseBuilder);
    // The root of the document is the first container: MAX_DEPTH - 1 nested elements fill the cap
    expectMapped(op, nestedXmlElements(DEPTH_LIMIT - 1), nestedXmlPath(DEPTH_LIMIT - 1));
}

TEST_F(HlpDepthTest, XmlWindowsOverLimitFailsWithTrace)
{
    auto op = buildInTestMode(xmlParseBuilder, {makeValue(R"("windows")")});
    // The root of the document is the first container: MAX_DEPTH nested elements are one too many
    expectTooDeep(op, nestedXmlElements(DEPTH_LIMIT));
}

TEST_F(HlpDepthTest, XmlWindowsAtLimitIsMapped)
{
    auto op = buildInTestMode(xmlParseBuilder, {makeValue(R"("windows")")});
    // The root of the document is the first container: MAX_DEPTH - 1 nested elements fill the cap
    expectMapped(op, nestedXmlElements(DEPTH_LIMIT - 1), nestedXmlPath(DEPTH_LIMIT - 1));
}

TEST_F(HlpDepthTest, KeyValueOverLimitFailsWithTrace)
{
    auto op = buildInTestMode(keyValueParseBuilder, kvArgs());
    expectTooDeep(op, dottedKeyValue(DEPTH_LIMIT + 1));
}

TEST_F(HlpDepthTest, KeyValueAtLimitIsMapped)
{
    auto op = buildInTestMode(keyValueParseBuilder, kvArgs());
    expectMapped(op, dottedKeyValue(DEPTH_LIMIT), repeatedPath("/target", "k", DEPTH_LIMIT));
}

TEST_F(HlpDepthTest, KeyValueInvalidPointerEscapeFailsWithTrace)
{
    auto op = buildInTestMode(keyValueParseBuilder, kvArgs());
    auto event = sourceEvent("a~2=1 b=2");
    const json::Json original {*event};

    ASSERT_NO_THROW(op(event));
    auto result = op(event);

    EXPECT_FALSE(result.success());
    EXPECT_THAT(result.trace(), testing::HasSubstr("key 'a~2' has an invalid JSON Pointer escape"));
    EXPECT_FALSE(result.payload()->exists("/target"));
    EXPECT_EQ(*result.payload(), original);
}

TEST_F(HlpDepthTest, KeyValuePointerEscapesAreMapped)
{
    auto op = buildInTestMode(keyValueParseBuilder, kvArgs());
    auto result = op(sourceEvent("a~0b=1 c~1d=2"));

    EXPECT_TRUE(result.success()) << result.trace();
    // ~0 and ~1 are the JSON Pointer escapes: the members are "a~b" and "c/d"
    EXPECT_TRUE(result.payload()->exists("/target/a~0b"));
    EXPECT_TRUE(result.payload()->exists("/target/c~1d"));
}

// An object parsed into an object field of the schema must fit the subtree of the field
class HlpObjectTargetTest : public BaseBuilderTest
{
protected:
    TransformOp buildJsonIntoObjectField()
    {
        const schemf::ValueValidator subtree = [](const json::Json& value) -> base::OptError
        {
            if (value.exists("/unknown"))
            {
                return base::Error {"Field 'target.unknown' is not defined in WCS schema"};
            }
            return base::noError();
        };

        EXPECT_CALL(*mocks->ctx, context()).Times(testing::AtLeast(1));
        EXPECT_CALL(*mocks->ctx, isTestMode()).WillRepeatedly(testing::Return(true));
        EXPECT_CALL(*mocks->ctx, validator()).Times(testing::AtLeast(1));
        // The target is looked up too: an object target of the schema gets its members validated
        EXPECT_CALL(*mocks->validator, hasField(testing::_)).WillRepeatedly(testing::Return(false));
        EXPECT_CALL(*mocks->validator, hasField(DotPath("source"))).WillOnce(testing::Return(false));
        EXPECT_CALL(*mocks->validator, hasField(DotPath("target"))).WillOnce(testing::Return(true));
        EXPECT_CALL(*mocks->validator, getType(DotPath("target"))).WillOnce(testing::Return(schemf::Type::OBJECT));
        EXPECT_CALL(*mocks->validator, validate(DotPath("target"), testing::An<const schemf::ValidationToken&>()))
            .WillOnce(testing::Return(schemf::ValidationResult(subtree)));

        return jsonParseBuilder(Reference("target"), {makeRef("source")}, mocks->ctx);
    }
};

TEST_F(HlpObjectTargetTest, ObjectThatFitsTheSchemaIsMapped)
{
    auto op = buildJsonIntoObjectField();
    auto event = makeEvent(R"({})");
    event->setString(R"({"known":1})", "/source");

    auto result = op(event);

    EXPECT_TRUE(result.success()) << result.trace();
    EXPECT_TRUE(result.payload()->exists("/target/known"));
}

TEST_F(HlpObjectTargetTest, ObjectWithMemberNotInSchemaFailsAndIsNotMapped)
{
    auto op = buildJsonIntoObjectField();
    auto event = makeEvent(R"({})");
    event->setString(R"({"known":1,"unknown":2})", "/source");

    auto result = op(event);

    EXPECT_FALSE(result.success());
    EXPECT_THAT(result.trace(),
                testing::HasSubstr("schema validation failed: Field 'target.unknown' is not defined in WCS schema"));
    EXPECT_FALSE(result.payload()->exists("/target"));
    EXPECT_TRUE(result.payload()->exists("/source"));
}
