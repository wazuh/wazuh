// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <array>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <hlp/hlp.hpp>
#include <schemf/schema.hpp>

#include "builders/baseBuilders_test.hpp"
#include "builders/opmap/opBuilderHelperMap.hpp"
#include "builders/optransform/hlp.hpp"

using namespace builder::builders;

namespace
{
using ST = schemf::Type;

/**
 * @brief Transform helpers that write a whole value into an object field, built against a real schema: "dns" is an
 * object with declared members, "dns.answers" a nested one and "labels" an object without declared members.
 */
class ObjectTargetTest : public BaseBuilderTest
{
protected:
    schemf::Schema m_schema;
    static constexpr std::array FILE_MEMBERS {"path", "directory", "name", "extension", "drive_letter"};

    void SetUp() override
    {
        BaseBuilderTest::SetUp();
        m_schema.addField("dns.question.name", schemf::Field::Parameters {.type = ST::KEYWORD});
        m_schema.addField("dns.question.type", schemf::Field::Parameters {.type = ST::KEYWORD});
        m_schema.addField("dns.resolved_ip", schemf::Field::Parameters {.type = ST::IP});
        m_schema.addField("dns.answers", schemf::Field::Parameters {.type = ST::NESTED});
        m_schema.addField("dns.answers.ttl", schemf::Field::Parameters {.type = ST::LONG});
        m_schema.addField("labels", schemf::Field::Parameters {.type = ST::OBJECT});
        // The members the shipped schema declares for a file that a parsed path can fill
        for (const std::string root : {"file", "threat.indicator.file"})
        {
            for (const auto* member : {"path", "directory", "name", "extension", "drive_letter"})
            {
                m_schema.addField(root + "." + member, schemf::Field::Parameters {.type = ST::KEYWORD});
            }
        }
        // Fields that are not a file: one shares two of the names, and for each member of a file one that declares
        // the other four ("missing_<member>") and one that declares it as a number ("number_<member>")
        for (const auto* member : {"partial.path", "partial.extension"})
        {
            m_schema.addField(member, schemf::Field::Parameters {.type = ST::KEYWORD});
        }
        for (const std::string odd : FILE_MEMBERS)
        {
            for (const std::string member : FILE_MEMBERS)
            {
                if (member != odd)
                {
                    m_schema.addField("missing_" + odd + "." + member, schemf::Field::Parameters {.type = ST::KEYWORD});
                }
                m_schema.addField("number_" + odd + "." + member,
                                  schemf::Field::Parameters {.type = member == odd ? ST::LONG : ST::KEYWORD});
            }
        }
        for (const auto* member : {"url.original", "url.domain", "url.path", "url.scheme", "url.fragment"})
        {
            m_schema.addField(member, schemf::Field::Parameters {.type = ST::KEYWORD});
        }

        m_schema.addField("url.port", schemf::Field::Parameters {.type = ST::LONG});
        // A second field with a numeric port, and one whose port is declared as a string
        for (const std::string root : {"threat.indicator.url", "textport"})
        {
            for (const auto* member : {"original", "domain", "path", "scheme"})
            {
                m_schema.addField(root + "." + member, schemf::Field::Parameters {.type = ST::KEYWORD});
            }
        }
        m_schema.addField("threat.indicator.url.port", schemf::Field::Parameters {.type = ST::LONG});
        m_schema.addField("textport.port", schemf::Field::Parameters {.type = ST::KEYWORD});

        EXPECT_CALL(*mocks->ctx, validator()).WillRepeatedly(testing::ReturnRef(m_schema));
        EXPECT_CALL(*mocks->ctx, context()).Times(testing::AnyNumber());
        EXPECT_CALL(*mocks->ctx, allowedFieldsPtr()).Times(testing::AnyNumber());
        EXPECT_CALL(*mocks->ctx, allowedFields()).Times(testing::AnyNumber());
        EXPECT_CALL(*mocks->allowedFields, check(testing::_, testing::_)).Times(testing::AnyNumber());
        EXPECT_CALL(*mocks->ctx, isTestMode()).WillRepeatedly(testing::Return(true));
    }

    TransformOp build(const TransformBuilder& builder, const std::string& target, std::vector<OpArg> args)
    {
        return builder(Reference(target), args, mocks->ctx);
    }

    /** @brief Run the operation and expect it to fail with the trace, leaving the event as it was. */
    static void expectRefused(const TransformOp& op, const char* event, const std::string& trace)
    {
        const json::Json original {event};
        auto result = op(std::make_shared<json::Json>(event));

        EXPECT_FALSE(result.success());
        EXPECT_THAT(result.trace(), testing::HasSubstr(trace));
        EXPECT_EQ(*result.payload(), original);
    }

    static std::string stringAt(const TransformResult& result, const char* path)
    {
        std::string value;
        EXPECT_EQ(result.payload()->getString(value, path), json::RetGet::Success) << path;
        return value;
    }

    static void expectMapped(const TransformOp& op, const char* event, const char* expected)
    {
        auto result = op(std::make_shared<json::Json>(event));

        EXPECT_TRUE(result.success()) << result.trace();
        EXPECT_EQ(*result.payload(), json::Json {expected});
    }
};

TEST_F(ObjectTargetTest, RenameIntoObjectField)
{
    auto op = build(opBuilderHelperRenameField, "dns", {makeRef("_t")});

    expectMapped(op, R"({"_t":{"question":{"name":"a"}}})", R"({"dns":{"question":{"name":"a"}}})");
    expectRefused(op, R"({"_t":{"resolved_data":"x"}})", "Field 'dns.resolved_data' is not defined in WCS schema");
    expectRefused(
        op, R"({"_t":{"resolved_ip":"not-an-ip"}})", "Field 'dns.resolved_ip' of type 'ip' is not valid: Invalid IP");
    expectRefused(op, R"({"_t":"text"})", "Value is not an object");
}

TEST_F(ObjectTargetTest, RenameIntoNestedField)
{
    auto op = build(opBuilderHelperRenameField, "dns.answers", {makeRef("_t")});

    expectMapped(op, R"({"_t":[{"ttl":1},{"ttl":2}]})", R"({"dns":{"answers":[{"ttl":1},{"ttl":2}]}})");
    expectMapped(op, R"({"_t":[]})", R"({"dns":{"answers":[]}})");
    expectRefused(op, R"({"_t":[{"ttl":1},{"bogus":2}]})", "Field 'dns.answers.bogus' is not defined in WCS schema");
    expectRefused(
        op, R"({"_t":{"ttl":"abc"}})", "Field 'dns.answers.ttl' of type 'long' is not valid: Value is not a long");
}

TEST_F(ObjectTargetTest, ItemOfNestedFieldAsTarget)
{
    auto rename = build(opBuilderHelperRenameField, "dns.answers.0", {makeRef("_t")});
    expectMapped(rename, R"({"_t":{"ttl":1}})", R"({"dns":{"answers":[{"ttl":1}]}})");
    expectRefused(rename, R"({"_t":{"bogus":1}})", "Field 'dns.answers.0.bogus' is not defined in WCS schema");
    expectRefused(rename,
                  R"({"_t":{"ttl":"abc"}})",
                  "Field 'dns.answers.0.ttl' of type 'long' is not valid: Value is not a long");

    auto merge = build(opBuilderHelperMerge, "dns.answers.0", {makeRef("_t")});
    expectMapped(merge, R"({"_t":{"ttl":2},"dns":{"answers":[{"ttl":1}]}})", R"({"dns":{"answers":[{"ttl":2}]}})");
    expectRefused(merge,
                  R"({"_t":{"bogus":1},"dns":{"answers":[{"ttl":1}]}})",
                  "schema validation failed: Field 'dns.answers.0.bogus' is not defined in WCS schema");

    auto parse = build(optransform::jsonParseBuilder, "dns.answers.0", {makeRef("_j")});
    expectRefused(parse,
                  R"({"_j":"{\"bogus\":1}"})",
                  "schema validation failed: Field 'dns.answers.0.bogus' is not defined in WCS schema");
    expectRefused(parse,
                  R"({"_j":"{\"ttl\":\"abc\"}"})",
                  "schema validation failed: Field 'dns.answers.0.ttl' of type 'long' is not valid");
}

TEST_F(ObjectTargetTest, RenameIntoObjectFieldWithoutDeclaredMembers)
{
    auto op = build(opBuilderHelperRenameField, "labels", {makeRef("_t")});

    expectMapped(op, R"({"_t":{"any":{"deep":1}}})", R"({"labels":{"any":{"deep":1}}})");
    expectRefused(op, R"({"_t":"text"})", "Value is not an object");
}

TEST_F(ObjectTargetTest, MergeIntoObjectField)
{
    for (const auto& args :
         {std::vector<OpArg> {makeRef("_t")}, std::vector<OpArg> {makeRef("_t"), makeValue(R"("deep")")}})
    {
        auto op = build(opBuilderHelperMerge, "dns", args);

        expectMapped(op,
                     R"({"dns":{"question":{"name":"a"}},"_t":{"resolved_ip":"192.0.2.10"}})",
                     R"({"dns":{"question":{"name":"a"},"resolved_ip":"192.0.2.10"}})");
        expectRefused(op,
                      R"({"dns":{"question":{"name":"a"}},"_t":{"question":{"bogus":1}}})",
                      "schema validation failed: Field 'dns.question.bogus' is not defined in WCS schema");
        expectRefused(op,
                      R"({"dns":{"question":{"name":"a"}},"_t":{"resolved_ip":"not-an-ip"}})",
                      "schema validation failed: Field 'dns.resolved_ip' of type 'ip' is not valid: Invalid IP");
    }
}

TEST_F(ObjectTargetTest, MergeIntoNestedArray)
{
    auto op = build(opBuilderHelperMerge, "dns.answers", {makeRef("_t")});

    expectMapped(
        op, R"({"dns":{"answers":[{"ttl":1}]},"_t":[{"ttl":2}]})", R"({"dns":{"answers":[{"ttl":1},{"ttl":2}]}})");
    expectMapped(op, R"({"dns":{"answers":[{"ttl":1}]},"_t":[]})", R"({"dns":{"answers":[{"ttl":1}]}})");
    expectRefused(op,
                  R"({"dns":{"answers":[{"ttl":1}]},"_t":[{"bogus":1},{"ttl":2}]})",
                  "schema validation failed: Field 'dns.answers.bogus' is not defined in WCS schema");
    expectRefused(op,
                  R"({"dns":{"answers":[{"ttl":1}]},"_t":[{"ttl":2},{"bogus":1}]})",
                  "schema validation failed: Field 'dns.answers.bogus' is not defined in WCS schema");
}

TEST_F(ObjectTargetTest, ParseIntoObjectField)
{
    auto op = build(optransform::jsonParseBuilder, "dns", {makeRef("_j")});

    expectMapped(op,
                 R"({"_j":"{\"question\":{\"name\":\"a\"}}"})",
                 R"({"_j":"{\"question\":{\"name\":\"a\"}}","dns":{"question":{"name":"a"}}})");
    expectRefused(op,
                  R"({"_j":"{\"resolved_data\":\"x\"}"})",
                  "schema validation failed: Field 'dns.resolved_data' is not defined in WCS schema");
    // What the target held before the parse is kept
    expectRefused(op,
                  R"({"_j":"{\"resolved_data\":\"x\"}","dns":{"question":{"name":"kept"}}})",
                  "schema validation failed: Field 'dns.resolved_data' is not defined in WCS schema");
}

TEST_F(ObjectTargetTest, ParseIntoNestedField)
{
    auto op = build(optransform::jsonParseBuilder, "dns.answers", {makeRef("_j")});

    expectMapped(op, R"({"_j":"[{\"ttl\":1}]"})", R"({"_j":"[{\"ttl\":1}]","dns":{"answers":[{"ttl":1}]}})");
    // Nothing is written: no target, no parent created for it, and a parent of any shape keeps its value
    const std::string trace = "schema validation failed: Field 'dns.answers.bogus' is not defined in WCS schema";
    expectRefused(op, R"({"_j":"[{\"ttl\":1},{\"bogus\":2}]"})", trace);
    expectRefused(op, R"({"_j":"[{\"bogus\":2}]","dns":{"question":{"name":"kept"}}})", trace);
    expectRefused(op, R"({"_j":"[{\"bogus\":2}]","dns":{"answers":[{"ttl":9}]}})", trace);
    expectRefused(op, R"({"_j":"[{\"bogus\":2}]","dns":null})", trace);
    expectRefused(op, R"({"_j":"[{\"bogus\":2}]","dns":"text"})", trace);
    expectRefused(op, R"({"_j":"[{\"bogus\":2}]","dns":[{"question":{"name":"kept"}}]})", trace);
}

TEST_F(ObjectTargetTest, ParseWhoseSourceIsInsideTheTarget)
{
    auto op = build(optransform::jsonParseBuilder, "dns", {makeRef("dns.question.name")});

    expectRefused(op,
                  R"({"dns":{"question":{"name":"{\"resolved_data\":\"x\"}"}}})",
                  "schema validation failed: Field 'dns.resolved_data' is not defined in WCS schema");
    expectMapped(op,
                 R"({"dns":{"question":{"name":"{\"resolved_ip\":\"192.0.2.10\"}"}}})",
                 R"({"dns":{"resolved_ip":"192.0.2.10"}})");
}

TEST_F(ObjectTargetTest, ParseThatFailsLeavesTheEventAsItWas)
{
    auto op = build(optransform::jsonParseBuilder, "dns", {makeRef("_j")});

    expectRefused(op, R"({"_j":"not json","dns":{"question":{"name":"kept"}}})", "failed at");
}

TEST_F(ObjectTargetTest, MergeAndParseIntoObjectFieldWithoutDeclaredMembers)
{
    auto merge = build(opBuilderHelperMerge, "labels", {makeRef("_t")});
    expectMapped(merge, R"({"labels":{"a":1},"_t":{"any":{"deep":1}}})", R"({"labels":{"a":1,"any":{"deep":1}}})");

    auto parse = build(optransform::jsonParseBuilder, "labels", {makeRef("_j")});
    expectMapped(
        parse, R"({"_j":"{\"any\":{\"deep\":1}}"})", R"({"_j":"{\"any\":{\"deep\":1}}","labels":{"any":{"deep":1}}})");
    expectRefused(parse, R"({"_j":"\"text\"","labels":{"a":1}})", "schema validation failed: Value is not an object");
}

TEST_F(ObjectTargetTest, DeepMergeOfOverlappingObjects)
{
    auto deep = build(opBuilderHelperMerge, "dns", {makeRef("_t"), makeValue(R"("deep")")});
    expectMapped(deep,
                 R"({"dns":{"question":{"name":"a"}},"_t":{"question":{"type":"A"}}})",
                 R"({"dns":{"question":{"name":"a","type":"A"}}})");

    auto shallow = build(opBuilderHelperMerge, "dns", {makeRef("_t")});
    expectMapped(shallow,
                 R"({"dns":{"question":{"name":"a"}},"_t":{"question":{"type":"A"}}})",
                 R"({"dns":{"question":{"type":"A"}}})");
}

TEST_F(ObjectTargetTest, KeyValueParseIntoObjectField)
{
    auto op =
        build(optransform::keyValueParseBuilder,
              "dns",
              {makeRef("_kv"), makeValue(R"("=")"), makeValue(R"(" ")"), makeValue(R"("\"")"), makeValue(R"("\\")")});

    expectMapped(op,
                 R"({"_kv":"resolved_ip=192.0.2.10"})",
                 R"({"_kv":"resolved_ip=192.0.2.10","dns":{"resolved_ip":"192.0.2.10"}})");
    expectRefused(
        op, R"({"_kv":"bogus=1"})", "schema validation failed: Field 'dns.bogus' is not defined in WCS schema");
}
// The parsers below write their target member by member instead of replacing it
TEST_F(ObjectTargetTest, FileParseIntoObjectField)
{
    auto op = build(optransform::filePathParseBuilder, "file", {makeRef("_p")});

    // The members have the names and the meaning the schema gives them: "path" is the whole path
    expectMapped(
        op,
        R"({"_p":"/usr/local/bin/test.SH"})",
        R"({"_p":"/usr/local/bin/test.SH","file":{"path":"/usr/local/bin/test.SH","directory":"/usr/local/bin","name":"test.SH","extension":"sh"}})");
    expectMapped(
        op,
        R"({"_p":"c:\\Windows\\System32\\cmd.exe"})",
        R"({"_p":"c:\\Windows\\System32\\cmd.exe","file":{"path":"c:\\Windows\\System32\\cmd.exe","directory":"c:\\Windows\\System32","name":"cmd.exe","extension":"exe","drive_letter":"C"}})");

    // A part the path does not have is not written
    expectMapped(op, R"({"_p":"README"})", R"({"_p":"README","file":{"path":"README","name":"README"}})");
    expectMapped(op,
                 R"({"_p":"/etc/hosts"})",
                 R"({"_p":"/etc/hosts","file":{"path":"/etc/hosts","directory":"/etc","name":"hosts"}})");
    expectMapped(op, R"({"_p":"/"})", R"({"_p":"/","file":{"path":"/","directory":"/"}})");
    expectMapped(
        op,
        R"({"_p":"Windows\\notepad.exe"})",
        R"({"_p":"Windows\\notepad.exe","file":{"path":"Windows\\notepad.exe","directory":"Windows","name":"notepad.exe","extension":"exe"}})");

    // A member the parser does not write stays in the target, also one of its own that this path does not have
    expectMapped(
        op,
        R"({"_p":"hosts","file":{"extension":"old","directory":"/old","drive_letter":"X","name":"old"}})",
        R"({"_p":"hosts","file":{"extension":"old","directory":"/old","drive_letter":"X","path":"hosts","name":"hosts"}})");

    // Any field that declares the members of a file, and an item of it written by its index
    for (const std::string target : {"threat.indicator.file", "file.0", "file.3", "threat.indicator.file.12"})
    {
        auto other = build(optransform::filePathParseBuilder, target, {makeRef("_p")});
        auto mapped = other(std::make_shared<json::Json>(R"({"_p":"/usr/local/bin/test.sh"})"));
        ASSERT_TRUE(mapped.success()) << target << ": " << mapped.trace();
        EXPECT_EQ(
            mapped.payload()->getJson(Reference {target}.jsonPath()),
            json::Json {
                R"({"path":"/usr/local/bin/test.sh","directory":"/usr/local/bin","name":"test.sh","extension":"sh"})"})
            << target;
    }

    // "dns" declares none of the members of a file: it gets the other names, and the first one is refused
    auto intoDns = build(optransform::filePathParseBuilder, "dns", {makeRef("_p")});
    const std::string refused = " -> schema validation failed: Field 'dns.ext' is not defined in WCS schema";
    expectRefused(intoDns, R"({"_p":"/usr/local/bin/test.sh"})", refused);
    expectRefused(intoDns, R"({"_p":"/usr/local/bin/test.sh","dns":{"question":{"name":"kept"}}})", refused);
    expectRefused(intoDns, R"({"_p":"/usr/local/bin/test.sh","dns":"text"})", refused);

    // The source is not there, or is not text
    expectRefused(op, R"({"other":1})", " -> Reference '_p' doesn't exist");
    expectRefused(op, R"({"_p":1})", " -> Reference '_p' is not a string");
}

TEST_F(ObjectTargetTest, FileParseIntoAFieldThatIsNotAFile)
{
    // A field takes the members of a file only when it declares all of them as text. One that shares some of the
    // names gets the other names, as any target that is not a file, and the validation refuses the one it lacks
    std::vector<std::string> notFiles {"partial", "url"};
    for (const std::string member : FILE_MEMBERS)
    {
        notFiles.emplace_back("missing_" + member);
        notFiles.emplace_back("number_" + member);
    }
    for (const auto& target : notFiles)
    {
        // A path without a drive: as a file it would fit the fields that only lack "drive_letter"
        auto op = build(optransform::filePathParseBuilder, target, {makeRef("_p")});
        expectRefused(op,
                      R"({"_p":"/usr/local/bin/test.sh"})",
                      fmt::format(" -> schema validation failed: Field '{}.ext' is not defined in WCS schema", target));
    }

    // The schema resolves an index only at the end of a path: with one in the middle the target is not a schema
    // field for any operation, so it is neither a file nor validated
    auto middle = build(optransform::filePathParseBuilder, "threat.0.indicator.file", {makeRef("_p")});
    auto mapped = middle(std::make_shared<json::Json>(R"({"_p":"/usr/local/bin/test.sh"})"));
    ASSERT_TRUE(mapped.success()) << mapped.trace();
    EXPECT_EQ(mapped.payload()->getJson("/threat/0/indicator/file"),
              json::Json {R"({"path":"/usr/local/bin","name":"test.sh","ext":"sh"})"});
}

TEST_F(ObjectTargetTest, FileParseKeepsItsNamesOutsideTheFileFields)
{
    // A target that does not declare the members of a file gets the names the assets read from a temporary field:
    // "path" is the text before the last separator, "ext" is always written
    for (const std::string target : {"_tmp.file", "labels"})
    {
        auto op = build(optransform::filePathParseBuilder, target, {makeRef("_p")});
        const auto expected = [&target](const char* source, const char* members)
        {
            json::Json event {fmt::format(R"({{"_p":"{}"}})", source).c_str()};
            event.set(Reference {target}.jsonPath(), json::Json {members});
            return event;
        };
        const auto run = [&op](const char* source)
        {
            return op(std::make_shared<json::Json>(fmt::format(R"({{"_p":"{}"}})", source).c_str()));
        };

        auto unixPath = run("/usr/local/bin/test.SH");
        ASSERT_TRUE(unixPath.success()) << target << ": " << unixPath.trace();
        EXPECT_EQ(*unixPath.payload(),
                  expected("/usr/local/bin/test.SH", R"({"path":"/usr/local/bin","name":"test.SH","ext":"sh"})"))
            << target;

        auto windowsPath = run(R"(C:\\Windows\\cmd.exe)");
        ASSERT_TRUE(windowsPath.success()) << target << ": " << windowsPath.trace();
        EXPECT_EQ(*windowsPath.payload(),
                  expected(R"(C:\\Windows\\cmd.exe)",
                           R"({"path":"C:\\Windows","name":"cmd.exe","ext":"exe","drive_letter":"C"})"))
            << target;

        auto noExtension = run("README");
        ASSERT_TRUE(noExtension.success()) << target << ": " << noExtension.trace();
        EXPECT_EQ(*noExtension.payload(), expected("README", R"({"path":"README","name":"README","ext":""})"))
            << target;
    }

    // The root has no schema field to look the members up in, and a parser given the root as its target maps
    // nothing: the event stays as it was
    auto root = build(optransform::filePathParseBuilder, ".", {makeRef("_p")});
    expectMapped(root, R"({"_p":"/usr/local/bin/test.sh"})", R"({"_p":"/usr/local/bin/test.sh"})");

    // A name with an escaped dot is looked up as it was written
    auto escaped = build(optransform::filePathParseBuilder, R"(_tmp.a\.)", {makeRef("_p")});
    expectMapped(escaped,
                 R"({"_p":"/etc/hosts"})",
                 R"({"_p":"/etc/hosts","_tmp":{"a.":{"path":"/etc","name":"hosts","ext":""}}})");
}

TEST_F(ObjectTargetTest, SourceIsParsedOncePerEvent)
{
    // A JSON parser that counts how many times it is given the text
    auto calls = std::make_shared<int>(0);
    const auto counting = [calls](const hlp::Params& params) -> hlp::parser::Parser
    {
        return [calls, parser = hlp::parsers::getJSONParser(params)](std::string_view text)
        {
            ++*calls;
            return parser(text);
        };
    };

    // Into an object field of the schema the result is validated before it reaches the event
    auto validated = optransform::detail::specificHLPBuilder(Reference {"dns"}, {makeRef("_j")}, mocks->ctx, counting);
    expectMapped(validated,
                 R"({"_j":"{\"question\":{\"name\":\"a\"}}"})",
                 R"({"_j":"{\"question\":{\"name\":\"a\"}}","dns":{"question":{"name":"a"}}})");
    EXPECT_EQ(*calls, 1);
    expectRefused(validated,
                  R"({"_j":"{\"resolved_data\":\"x\"}"})",
                  "schema validation failed: Field 'dns.resolved_data' is not defined in WCS schema");
    EXPECT_EQ(*calls, 2);
    expectRefused(validated, R"({"_j":"not json"})", " -> Parser <dns> failed at: not json");
    EXPECT_EQ(*calls, 3);

    // And into a field outside the schema
    *calls = 0;
    auto plain = optransform::detail::specificHLPBuilder(Reference {"_tmp"}, {makeRef("_j")}, mocks->ctx, counting);
    expectMapped(plain, R"({"_j":"{\"any\":1}"})", R"({"_j":"{\"any\":1}","_tmp":{"any":1}})");
    EXPECT_EQ(*calls, 1);
}

TEST_F(ObjectTargetTest, UriParseIntoObjectField)
{
    auto op = build(optransform::uriParseBuilder, "url", {makeRef("_u")});

    auto mapped = op(std::make_shared<json::Json>(R"({"_u":"https://example.com/index"})"));
    ASSERT_TRUE(mapped.success()) << mapped.trace();
    EXPECT_EQ(stringAt(mapped, "/url/domain"), "example.com");
    EXPECT_EQ(stringAt(mapped, "/url/scheme"), "https");
    EXPECT_EQ(stringAt(mapped, "/url/path"), "/index");

    // What is validated is what the parser writes: a member it does not write stays in the target
    auto kept = op(std::make_shared<json::Json>(R"({"_u":"https://example.com/index","url":{"fragment":"kept"}})"));
    ASSERT_TRUE(kept.success()) << kept.trace();
    EXPECT_EQ(stringAt(kept, "/url/fragment"), "kept");
    EXPECT_EQ(stringAt(kept, "/url/domain"), "example.com");

    // The query is a member "url" does not declare in this schema
    const std::string trace = "schema validation failed: Field 'url.query' is not defined in WCS schema";
    expectRefused(op, R"({"_u":"https://example.com/index?q=1"})", trace);
    expectRefused(op, R"({"_u":"https://example.com/index?q=1","url":{"domain":"kept"}})", trace);
    expectRefused(op, R"({"_u":"https://example.com/index?q=1","url":["kept"]})", trace);
}

TEST_F(ObjectTargetTest, UriPortIsANumberWhereTheSchemaDeclaresItAsOne)
{
    // "url.port" is a long: a URL with an explicit port fits the field
    auto op = build(optransform::uriParseBuilder, "url", {makeRef("_u")});
    auto mapped = op(std::make_shared<json::Json>(R"({"_u":"https://example.com:8080/login"})"));
    ASSERT_TRUE(mapped.success()) << mapped.trace();
    EXPECT_TRUE(mapped.payload()->isInt("/url/port") || mapped.payload()->isInt64("/url/port"));
    EXPECT_EQ(mapped.payload()->getIntAsInt64("/url/port"), 8080);
    EXPECT_EQ(stringAt(mapped, "/url/domain"), "example.com");
    EXPECT_EQ(stringAt(mapped, "/url/scheme"), "https");
    EXPECT_EQ(stringAt(mapped, "/url/path"), "/login");
    EXPECT_EQ(stringAt(mapped, "/url/original"), "https://example.com:8080/login");

    // Any field that declares a numeric port, and an item of it written by its index
    const char* numeric[][2] = {{"threat.indicator.url", "/threat/indicator/url/port"},
                                {"url.0", "/url/0/port"},
                                {"threat.indicator.url.3", "/threat/indicator/url/3/port"}};
    for (const auto& [target, path] : numeric)
    {
        auto other = build(optransform::uriParseBuilder, target, {makeRef("_u")});
        auto number = other(std::make_shared<json::Json>(R"({"_u":"https://example.com:8080/login"})"));
        ASSERT_TRUE(number.success()) << target << ": " << number.trace();
        EXPECT_EQ(number.payload()->getIntAsInt64(path), 8080) << target;
    }

    // The item keeps the members it had, and a URL that does not fit it is refused as for the field
    auto item = build(optransform::uriParseBuilder, "url.0", {makeRef("_u")});
    expectMapped(
        item,
        R"({"_u":"https://example.com:8080/login","url":[{"fragment":"kept"}]})",
        R"({"_u":"https://example.com:8080/login","url":[{"fragment":"kept","original":"https://example.com:8080/login","domain":"example.com","path":"/login","scheme":"https","port":8080}]})");
    expectRefused(item,
                  R"({"_u":"https://example.com:8080/login?q=1"})",
                  "schema validation failed: Field 'url.0.query' is not defined in WCS schema");

    // A target that declares no numeric "port" keeps the string: outside the schema, without declared members, and
    // with a port declared as text
    const char* text[][2] = {
        {"_tmp.url", "/_tmp/url/port"}, {"labels", "/labels/port"}, {"textport", "/textport/port"}};
    for (const auto& [target, path] : text)
    {
        auto other = build(optransform::uriParseBuilder, target, {makeRef("_u")});
        auto kept = other(std::make_shared<json::Json>(R"({"_u":"https://example.com:8080/login"})"));
        ASSERT_TRUE(kept.success()) << target << ": " << kept.trace();
        EXPECT_EQ(stringAt(kept, path), "8080") << target;
    }

    // The root has no schema field to look the port up in
    EXPECT_NO_THROW(build(optransform::uriParseBuilder, ".", {makeRef("_u")}));

    // A name with an escaped dot is looked up as it was written
    auto escaped = build(optransform::uriParseBuilder, R"(_tmp.a\.)", {makeRef("_u")});
    auto dotted = escaped(std::make_shared<json::Json>(R"({"_u":"https://example.com:8080/login"})"));
    ASSERT_TRUE(dotted.success()) << dotted.trace();
    EXPECT_EQ(stringAt(dotted, "/_tmp/a./port"), "8080");
}

TEST_F(ObjectTargetTest, RefusedOutsideTestModeToo)
{
    EXPECT_CALL(*mocks->ctx, isTestMode()).WillRepeatedly(testing::Return(false));

    // No trace is produced outside test mode: the result and the event are what count
    expectRefused(build(optransform::jsonParseBuilder, "dns", {makeRef("_j")}),
                  R"({"_j":"{\"resolved_data\":\"x\"}","dns":{"question":{"name":"kept"}}})",
                  "");
    expectRefused(build(optransform::uriParseBuilder, "url", {makeRef("_u")}),
                  R"({"_u":"https://example.com/index?q=1","url":{"domain":"kept"}})",
                  "");
    expectRefused(build(opBuilderHelperMerge, "dns.answers", {makeRef("_t")}),
                  R"({"dns":{"answers":[{"ttl":1}]},"_t":[{"bogus":1}]})",
                  "");
    expectRefused(build(opBuilderHelperRenameField, "dns", {makeRef("_t")}), R"({"_t":{"resolved_data":"x"}})", "");
}

/**
 * @brief The parsers that pick their member names from the schema, built against the schema the engine ships: a name
 * the schema does not declare fails here.
 */
class ShippedSchemaObjectTargetTest : public BaseBuilderTest
{
protected:
    schemf::Schema m_schema;

    void SetUp() override
    {
        BaseBuilderTest::SetUp();

        std::ifstream file {ENGINE_SCHEMA_PATH_TEST};
        ASSERT_TRUE(file.is_open()) << ENGINE_SCHEMA_PATH_TEST;
        std::stringstream content;
        content << file.rdbuf();
        ASSERT_NO_THROW(m_schema.load(json::Json {content.str().c_str()}));

        EXPECT_CALL(*mocks->ctx, validator()).WillRepeatedly(testing::ReturnRef(m_schema));
        EXPECT_CALL(*mocks->ctx, context()).Times(testing::AnyNumber());
        EXPECT_CALL(*mocks->ctx, allowedFieldsPtr()).Times(testing::AnyNumber());
        EXPECT_CALL(*mocks->ctx, allowedFields()).Times(testing::AnyNumber());
        EXPECT_CALL(*mocks->allowedFields, check(testing::_, testing::_)).Times(testing::AnyNumber());
        EXPECT_CALL(*mocks->ctx, isTestMode()).WillRepeatedly(testing::Return(true));
    }

    void
    expectMapped(const TransformBuilder& builder, const std::string& target, const char* source, const char* written)
    {
        auto op = builder(Reference(target), {makeRef("_s")}, mocks->ctx);
        json::Json event;
        event.setString(source, "/_s");
        auto expected = event;
        expected.set(Reference {target}.jsonPath(), json::Json {written});

        auto result = op(std::make_shared<json::Json>(event));
        EXPECT_TRUE(result.success()) << target << ": " << result.trace();
        EXPECT_EQ(*result.payload(), expected) << target;
    }
};

TEST_F(ShippedSchemaObjectTargetTest, FileParseFitsTheFileFields)
{
    for (const std::string target : {"file",
                                     "threat.indicator.file",
                                     "threat.enrichments.indicator.file",
                                     "wazuh.threat.indicator.file",
                                     "wazuh.threat.enrichments.indicator.file"})
    {
        expectMapped(
            optransform::filePathParseBuilder,
            target,
            "/usr/local/bin/test.sh",
            R"({"path":"/usr/local/bin/test.sh","directory":"/usr/local/bin","name":"test.sh","extension":"sh"})");
        expectMapped(
            optransform::filePathParseBuilder,
            target,
            R"(C:\Windows\System32\cmd.exe)",
            R"({"path":"C:\\Windows\\System32\\cmd.exe","directory":"C:\\Windows\\System32","name":"cmd.exe","extension":"exe","drive_letter":"C"})");
        expectMapped(optransform::filePathParseBuilder, target, "README", R"({"path":"README","name":"README"})");
    }
}

TEST_F(ShippedSchemaObjectTargetTest, FileParseIntoAFieldThatIsNotAFileIsRefused)
{
    // Fields that declare "extension" without being a file, and one that declares none of the names: nothing is
    // written, with the trace of any target that does not declare the members of a file
    for (const std::string target :
         {"url", "threat.indicator.url", "threat.enrichments.indicator.url", "email.attachments.file", "dns"})
    {
        auto op = optransform::filePathParseBuilder(Reference(target), {makeRef("_s")}, mocks->ctx);
        const json::Json event {R"({"_s":"/usr/local/bin/test.sh"})"};

        auto result = op(std::make_shared<json::Json>(event));
        EXPECT_FALSE(result.success()) << target;
        EXPECT_THAT(result.trace(),
                    testing::EndsWith(fmt::format(
                        " -> schema validation failed: Field '{}.ext' is not defined in WCS schema", target)))
            << target;
        EXPECT_EQ(*result.payload(), event) << target;
    }
}

TEST_F(ShippedSchemaObjectTargetTest, UriParseFitsTheUrlFields)
{
    for (const std::string target : {"url", "threat.indicator.url", "threat.enrichments.indicator.url"})
    {
        expectMapped(
            optransform::uriParseBuilder,
            target,
            "https://user:pass@example.com:8080/login?q=1#top",
            R"({"original":"https://user:pass@example.com:8080/login?q=1#top","scheme":"https","username":"user","password":"pass","domain":"example.com","port":8080,"path":"/login","query":"q=1","fragment":"top"})");
    }
}
} // namespace
