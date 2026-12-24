// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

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

    void SetUp() override
    {
        BaseBuilderTest::SetUp();
        m_schema.addField("dns.question.name", schemf::Field::Parameters {.type = ST::KEYWORD});
        m_schema.addField("dns.question.type", schemf::Field::Parameters {.type = ST::KEYWORD});
        m_schema.addField("dns.resolved_ip", schemf::Field::Parameters {.type = ST::IP});
        m_schema.addField("dns.answers", schemf::Field::Parameters {.type = ST::NESTED});
        m_schema.addField("dns.answers.ttl", schemf::Field::Parameters {.type = ST::LONG});
        m_schema.addField("labels", schemf::Field::Parameters {.type = ST::OBJECT});
        for (const auto* member : {"file.path",
                                   "file.name",
                                   "file.ext",
                                   "url.original",
                                   "url.domain",
                                   "url.path",
                                   "url.scheme",
                                   "url.fragment"})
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

    auto mapped = op(std::make_shared<json::Json>(R"({"_p":"/usr/local/bin/test.sh"})"));
    ASSERT_TRUE(mapped.success()) << mapped.trace();
    EXPECT_EQ(stringAt(mapped, "/file/name"), "test.sh");
    EXPECT_EQ(stringAt(mapped, "/file/ext"), "sh");
    EXPECT_TRUE(mapped.payload()->exists("/file/path"));

    // "dns" declares none of the members a path is parsed into
    auto intoDns = build(optransform::filePathParseBuilder, "dns", {makeRef("_p")});
    expectRefused(intoDns, R"({"_p":"/usr/local/bin/test.sh"})", "schema validation failed: Field 'dns.");
    expectRefused(intoDns,
                  R"({"_p":"/usr/local/bin/test.sh","dns":{"question":{"name":"kept"}}})",
                  "is not defined in WCS schema");
    expectRefused(intoDns, R"({"_p":"/usr/local/bin/test.sh","dns":"text"})", "schema validation failed: Field 'dns.");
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
} // namespace
