// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <algorithm>
#include <set>

#include <schemf/ivalidator.hpp>
#include <schemf/schema.hpp>

#include <base/behaviour.hpp>

#define GFAIL_CASE "[   CASE   ]"

using namespace base::test;
using namespace schemf;
using namespace testing;

namespace
{

using VT = ValidationToken;
using ST = schemf::Type;
using JT = json::Json::Type;

const std::set<ST> ALLSCHEMATYPES = {ST::BOOLEAN,
                                     ST::BYTE,
                                     ST::SHORT,
                                     ST::INTEGER,
                                     ST::LONG,
                                     ST::FLOAT,
                                     ST::HALF_FLOAT,
                                     ST::SCALED_FLOAT,
                                     ST::DOUBLE,
                                     ST::KEYWORD,
                                     ST::TEXT,
                                     ST::MATCH_ONLY_TEXT,
                                     ST::WILDCARD,
                                     ST::CONSTANT_KEYWORD,
                                     ST::DATE,
                                     ST::DATE_NANOS,
                                     ST::IP,
                                     ST::BINARY,
                                     ST::OBJECT,
                                     ST::NESTED,
                                     ST::FLAT_OBJECT,
                                     ST::GEO_POINT,
                                     ST::UNSIGNED_LONG,
                                     ST::COMPLETION,
                                     ST::SEARCH_AS_YOU_TYPE,
                                     ST::TOKEN_COUNT,
                                     ST::SEMANTIC,
                                     ST::JOIN,
                                     ST::KNN_VECTOR,
                                     ST::SPARSE_VECTOR,
                                     ST::RANK_FEATURE,
                                     ST::RANK_FEATURES,
                                     ST::PERCOLATOR,
                                     ST::STAR_TREE,
                                     ST::DERIVED,
                                     ST::INTEGER_RANGE,
                                     ST::LONG_RANGE,
                                     ST::FLOAT_RANGE,
                                     ST::DOUBLE_RANGE,
                                     ST::DATE_RANGE,
                                     ST::IP_RANGE};

const std::set<JT> ALLJTYPES = {JT::Boolean, JT::Number, JT::String, JT::Object};

const json::Json J_BOOL {"true"};
const json::Json J_BYTE {"1"};
const json::Json J_SHORT {"1"};
const json::Json J_INTEGER {std::to_string(int(std::numeric_limits<int8_t>::max()) + 1).c_str()};
const json::Json J_LONG {std::to_string(int64_t(std::numeric_limits<int32_t>::min()) - 1).c_str()};
const json::Json J_FLOAT {"0.1"};
const json::Json J_HALF_FLOAT {"1.0"};
const json::Json J_SCALED_FLOAT {"1.0"};
const json::Json J_DOUBLE {std::to_string(double(std::numeric_limits<float_t>::max()) + 1).c_str()};
const json::Json J_KEYWORD {"\"keyword\""};
const json::Json J_TEXT {"\"text\""};
const json::Json J_MATCH_ONLY_TEXT {"\"match_only_text\""};
const json::Json J_WILDCARD {"\"wildcard\""};
const json::Json J_CONSTANT_KEYWORD {"\"constant_keyword\""};
const json::Json J_DATE {"\"2020-01-01T01:00:00Z\""};
const json::Json J_DATE_NANOS {"\"2020-01-01T00:00:00.000000000Z\""};
const json::Json J_IP {"\"192.168.0.1\""};
const json::Json J_BINARY {"\"SGksIEkgYW0gTWFyaWFubyBLb3JlbWJsdW0sIGFuZCBJIGFtIGEgV2F6dWggc29mdHdhcmUgZW5naW5lZXI=\""};
const json::Json J_OBJECT {"{}"};
const json::Json J_NESTED {"{}"};
const json::Json J_FLAT_OBJECT {"{}"};
const json::Json J_GEO_POINT {"{\"lat\":40.71,\"lon\":-74.00}"};
const json::Json J_UNSIGNED_LONG {"1"};
const json::Json J_COMPLETION {"\"completion\""};
const json::Json J_SEARCH_AS_YOU_TYPE {"\"search_as_you_type\""};
const json::Json J_TOKEN_COUNT {"1"};
const json::Json J_SEMANTIC {"\"semantic\""};
const json::Json J_JOIN {"{}"};
// Incompatible types - these types should not be used for validation tests as they are marked incompatible
const json::Json J_KNN_VECTOR {"null"};
const json::Json J_SPARSE_VECTOR {"null"};
const json::Json J_RANK_FEATURE {"null"};
const json::Json J_RANK_FEATURES {"null"};
const json::Json J_PERCOLATOR {"null"};
const json::Json J_STAR_TREE {"null"};
const json::Json J_DERIVED {"null"};
const json::Json J_INTEGER_RANGE {"null"};
const json::Json J_LONG_RANGE {"null"};
const json::Json J_FLOAT_RANGE {"null"};
const json::Json J_DOUBLE_RANGE {"null"};
const json::Json J_DATE_RANGE {"null"};
const json::Json J_IP_RANGE {"null"};

const std::map<ST, json::Json> SCHEMA_JSON = {{ST::BOOLEAN, J_BOOL},
                                              {ST::BYTE, J_BYTE},
                                              {ST::SHORT, J_SHORT},
                                              {ST::INTEGER, J_INTEGER},
                                              {ST::LONG, J_LONG},
                                              {ST::FLOAT, J_FLOAT},
                                              {ST::HALF_FLOAT, J_HALF_FLOAT},
                                              {ST::SCALED_FLOAT, J_SCALED_FLOAT},
                                              {ST::DOUBLE, J_DOUBLE},
                                              {ST::KEYWORD, J_KEYWORD},
                                              {ST::TEXT, J_TEXT},
                                              {ST::MATCH_ONLY_TEXT, J_MATCH_ONLY_TEXT},
                                              {ST::WILDCARD, J_WILDCARD},
                                              {ST::CONSTANT_KEYWORD, J_CONSTANT_KEYWORD},
                                              {ST::DATE, J_DATE},
                                              {ST::DATE_NANOS, J_DATE_NANOS},
                                              {ST::IP, J_IP},
                                              {ST::BINARY, J_BINARY},
                                              {ST::OBJECT, J_OBJECT},
                                              {ST::NESTED, J_NESTED},
                                              {ST::FLAT_OBJECT, J_FLAT_OBJECT},
                                              {ST::GEO_POINT, J_GEO_POINT},
                                              {ST::UNSIGNED_LONG, J_UNSIGNED_LONG},
                                              {ST::COMPLETION, J_COMPLETION},
                                              {ST::SEARCH_AS_YOU_TYPE, J_SEARCH_AS_YOU_TYPE},
                                              {ST::TOKEN_COUNT, J_TOKEN_COUNT},
                                              {ST::SEMANTIC, J_SEMANTIC},
                                              {ST::JOIN, J_JOIN},
                                              {ST::KNN_VECTOR, J_KNN_VECTOR},
                                              {ST::SPARSE_VECTOR, J_SPARSE_VECTOR},
                                              {ST::RANK_FEATURE, J_RANK_FEATURE},
                                              {ST::RANK_FEATURES, J_RANK_FEATURES},
                                              {ST::PERCOLATOR, J_PERCOLATOR},
                                              {ST::STAR_TREE, J_STAR_TREE},
                                              {ST::DERIVED, J_DERIVED},
                                              {ST::INTEGER_RANGE, J_INTEGER_RANGE},
                                              {ST::LONG_RANGE, J_LONG_RANGE},
                                              {ST::FLOAT_RANGE, J_FLOAT_RANGE},
                                              {ST::DOUBLE_RANGE, J_DOUBLE_RANGE},
                                              {ST::DATE_RANGE, J_DATE_RANGE},
                                              {ST::IP_RANGE, J_IP_RANGE}};

DotPath getField(ST stype)
{
    return {fmt::format("field_{}", schemf::typeToStr(stype))};
}

} // namespace

namespace buildvalidationtest
{

// targetField schemaType
// valid schemaTypes(does not need runtime validation)
// valid schemaTypes(does need runtime validation)
// valid jsonTypes(does need runtime validation)
using BuildT = std::tuple<ST, std::set<ST>, std::set<ST>, std::set<JT>>;

class BuildValidation : public TestWithParam<BuildT>
{
protected:
    std::shared_ptr<Schema> schema;

    void SetUp() override
    {
        schema = std::make_shared<Schema>();

        // Add a field for each stype
        for (auto stype : ALLSCHEMATYPES)
        {
            schema->addField(getField(stype), Field(Field::Parameters {.type = stype}));
        }
    }

    std::shared_ptr<IValidator> getValidator() { return schema; }
};

void validateTest(const std::shared_ptr<IValidator>& validator,
                  const DotPath& targetField,
                  const ValidationToken& valToken,
                  bool success,
                  bool runtimeValidation,
                  const std::string& trace)
{
    base::RespOrError<ValidationResult> result;
    EXPECT_NO_THROW(result = validator->validate(targetField, valToken)) << trace << "Threw exception on validation";
    if (success)
    {
        EXPECT_FALSE(base::isError(result)) << trace << "Got validation error: " << base::getError(result).message;
        EXPECT_EQ(runtimeValidation, base::getResponse<ValidationResult>(result).needsRuntimeValidation())
            << trace
            << fmt::format("Expected {}",
                           runtimeValidation ? "to have runtime validation" : "to not have runtime validation");
    }
    else
    {
        EXPECT_TRUE(base::isError(result)) << trace << "Passed validation when it should have failed";
    }
}

TEST_P(BuildValidation, CompatibleSType)
{
    auto [targetType, validSTypesNoRun, validSTypesRun, validJTypesRun] = GetParam();
    auto validator = getValidator();

    auto target = getField(targetType);

    // Non array success schema validations
    for (auto type : validSTypesNoRun)
    {
        auto valToken = STypeToken::create(type);
        auto trace = fmt::format("{} [targetSType: {}, tokenStype: {}] -> ",
                                 GFAIL_CASE,
                                 schemf::typeToStr(targetType),
                                 schemf::typeToStr(type));
        validateTest(validator, target, valToken, true, false, trace);
    }
    for (auto type : validSTypesRun)
    {
        auto valToken = STypeToken::create(type);
        auto trace = fmt::format("{} [targetSType: {}, tokenStype: {}] -> ",
                                 GFAIL_CASE,
                                 schemf::typeToStr(targetType),
                                 schemf::typeToStr(type));
        validateTest(validator, target, valToken, true, true, trace);
    }
}

TEST_P(BuildValidation, IncompatibleSType)
{
    auto [targetType, validSTypesNoRun, validSTypesRun, validJTypesRun] = GetParam();
    auto validator = getValidator();
    std::set<ST> validSTypes;
    std::set_union(validSTypesNoRun.begin(),
                   validSTypesNoRun.end(),
                   validSTypesRun.begin(),
                   validSTypesRun.end(),
                   std::inserter(validSTypes, validSTypes.end()));

    auto target = getField(targetType);

    // Non array failure schema validations
    std::set<ST> invalidSTypes;
    std::set_difference(ALLSCHEMATYPES.begin(),
                        ALLSCHEMATYPES.end(),
                        validSTypes.begin(),
                        validSTypes.end(),
                        std::inserter(invalidSTypes, invalidSTypes.end()));
    for (auto type : invalidSTypes)
    {
        auto valToken = STypeToken::create(type);
        auto trace = fmt::format("{} [targetSType: {}, tokenStype: {}] -> ",
                                 GFAIL_CASE,
                                 schemf::typeToStr(targetType),
                                 schemf::typeToStr(type));
        validateTest(validator, target, valToken, false, false, trace);
    }
}

TEST_P(BuildValidation, CompatibleJType)
{
    auto [targetType, validSTypesNoRun, validSTypesRun, validJTypesRun] = GetParam();
    auto validator = getValidator();

    auto target = getField(targetType);

    // Non array success json validations
    for (auto type : validJTypesRun)
    {
        auto valToken = JTypeToken::create(type);
        auto trace = fmt::format("{} [targetSType: {}, tokenJtype: {}] -> ",
                                 GFAIL_CASE,
                                 schemf::typeToStr(targetType),
                                 json::Json::typeToStr(type));
        validateTest(validator, target, valToken, true, true, trace);
    }
}

TEST_P(BuildValidation, IncompatibleJType)
{
    auto [targetType, validSTypesNoRun, validSTypesRun, validJTypesRun] = GetParam();
    auto validator = getValidator();

    auto target = getField(targetType);

    // Non array failure json validations
    std::set<JT> invalidJTypes;
    std::set_difference(ALLJTYPES.begin(),
                        ALLJTYPES.end(),
                        validJTypesRun.begin(),
                        validJTypesRun.end(),
                        std::inserter(invalidJTypes, invalidJTypes.end()));
    for (auto type : invalidJTypes)
    {
        auto valToken = JTypeToken::create(type);
        auto trace = fmt::format("{} [targetSType: {}, tokenJtype: {}] -> ",
                                 GFAIL_CASE,
                                 schemf::typeToStr(targetType),
                                 json::Json::typeToStr(type));
        validateTest(validator, target, valToken, false, false, trace);
    }
}

TEST_P(BuildValidation, JValueCompatible)
{
    auto [targetType, validSTypesNoRun, validSTypesRun, validJTypesRun] = GetParam();
    auto validator = getValidator();

    auto target = getField(targetType);

    std::set<ST> validSTypes;
    std::set_union(validSTypesNoRun.begin(),
                   validSTypesNoRun.end(),
                   validSTypesRun.begin(),
                   validSTypesRun.end(),
                   std::inserter(validSTypes, validSTypes.end()));

    // Non array success json validations
    for (auto type : validSTypesNoRun)
    {
        auto valToken = ValueToken::create(SCHEMA_JSON.at(type));
        auto trace = fmt::format("{} [targetSType: {}, tokenJvalue: {}] -> ",
                                 GFAIL_CASE,
                                 schemf::typeToStr(targetType),
                                 SCHEMA_JSON.at(type).str());
        validateTest(validator, target, valToken, true, false, trace);
    }
}

INSTANTIATE_TEST_SUITE_P(
    SchemvalTest,
    BuildValidation,
    Values(BuildT(ST::BOOLEAN, {ST::BOOLEAN}, {}, {JT::Boolean}),
           BuildT(ST::BYTE, {ST::BYTE}, {ST::INTEGER, ST::LONG, ST::SHORT}, {JT::Number}),
           BuildT(ST::SHORT, {ST::BYTE, ST::SHORT}, {ST::INTEGER, ST::LONG}, {JT::Number}),
           BuildT(ST::INTEGER, {ST::BYTE, ST::SHORT, ST::INTEGER}, {ST::LONG}, {JT::Number}),
           BuildT(ST::LONG, {ST::BYTE, ST::SHORT, ST::INTEGER, ST::LONG}, {}, {JT::Number}),
           BuildT(ST::FLOAT, {ST::FLOAT, ST::HALF_FLOAT, ST::SCALED_FLOAT}, {ST::DOUBLE}, {JT::Number}),
           BuildT(ST::HALF_FLOAT, {ST::HALF_FLOAT}, {ST::FLOAT, ST::SCALED_FLOAT, ST::DOUBLE}, {JT::Number}),
           BuildT(ST::SCALED_FLOAT, {ST::FLOAT, ST::HALF_FLOAT, ST::SCALED_FLOAT}, {ST::DOUBLE}, {JT::Number}),
           BuildT(ST::DOUBLE, {ST::FLOAT, ST::HALF_FLOAT, ST::SCALED_FLOAT, ST::DOUBLE}, {}, {JT::Number}),
           BuildT(ST::KEYWORD,
                  {ST::TEXT,
                   ST::KEYWORD,
                   ST::MATCH_ONLY_TEXT,
                   ST::CONSTANT_KEYWORD,
                   ST::WILDCARD,
                   ST::DATE,
                   ST::DATE_NANOS,
                   ST::IP,
                   ST::BINARY,
                   ST::COMPLETION,
                   ST::SEARCH_AS_YOU_TYPE,
                   ST::SEMANTIC,
                   ST::WILDCARD},
                  {},
                  {JT::String}),
           BuildT(ST::MATCH_ONLY_TEXT,
                  {ST::MATCH_ONLY_TEXT,
                   ST::TEXT,
                   ST::KEYWORD,
                   ST::CONSTANT_KEYWORD,
                   ST::WILDCARD,
                   ST::DATE,
                   ST::DATE_NANOS,
                   ST::IP,
                   ST::BINARY,
                   ST::COMPLETION,
                   ST::SEARCH_AS_YOU_TYPE,
                   ST::SEMANTIC,
                   ST::WILDCARD},
                  {},
                  {JT::String}),
           BuildT(ST::CONSTANT_KEYWORD,
                  {ST::CONSTANT_KEYWORD,
                   ST::TEXT,
                   ST::KEYWORD,
                   ST::MATCH_ONLY_TEXT,
                   ST::WILDCARD,
                   ST::DATE,
                   ST::DATE_NANOS,
                   ST::IP,
                   ST::BINARY,
                   ST::COMPLETION,
                   ST::SEARCH_AS_YOU_TYPE,
                   ST::SEMANTIC,
                   ST::WILDCARD},
                  {},
                  {JT::String}),
           BuildT(ST::TEXT,
                  {ST::TEXT,
                   ST::KEYWORD,
                   ST::MATCH_ONLY_TEXT,
                   ST::CONSTANT_KEYWORD,
                   ST::WILDCARD,
                   ST::DATE,
                   ST::DATE_NANOS,
                   ST::IP,
                   ST::BINARY,
                   ST::COMPLETION,
                   ST::SEARCH_AS_YOU_TYPE,
                   ST::SEMANTIC,
                   ST::WILDCARD},
                  {},
                  {JT::String}),
           BuildT(ST::WILDCARD,
                  {ST::WILDCARD,
                   ST::TEXT,
                   ST::KEYWORD,
                   ST::MATCH_ONLY_TEXT,
                   ST::CONSTANT_KEYWORD,
                   ST::DATE,
                   ST::DATE_NANOS,
                   ST::IP,
                   ST::BINARY,
                   ST::COMPLETION,
                   ST::SEARCH_AS_YOU_TYPE,
                   ST::SEMANTIC},
                  {},
                  {JT::String}),
           BuildT(ST::DATE, {ST::DATE}, {ST::TEXT, ST::WILDCARD, ST::KEYWORD, ST::DATE_NANOS}, {JT::String}),
           BuildT(ST::DATE_NANOS, {ST::DATE_NANOS}, {ST::TEXT, ST::WILDCARD, ST::KEYWORD, ST::DATE}, {JT::String}),
           BuildT(ST::IP, {ST::IP}, {ST::TEXT, ST::WILDCARD, ST::KEYWORD}, {JT::String}),
           BuildT(ST::BINARY, {ST::BINARY}, {ST::TEXT, ST::WILDCARD, ST::KEYWORD}, {JT::String}),
           BuildT(ST::OBJECT, {ST::OBJECT}, {}, {JT::Object}),
           BuildT(ST::NESTED, {ST::NESTED}, {}, {JT::Object}),
           BuildT(ST::FLAT_OBJECT, {ST::FLAT_OBJECT}, {}, {JT::Object}),
           BuildT(ST::TOKEN_COUNT, {ST::TOKEN_COUNT}, {}, {JT::Number}),
           BuildT(ST::SEMANTIC,
                  {ST::SEMANTIC,
                   ST::SEARCH_AS_YOU_TYPE,
                   ST::KEYWORD,
                   ST::MATCH_ONLY_TEXT,
                   ST::CONSTANT_KEYWORD,
                   ST::WILDCARD,
                   ST::DATE,
                   ST::DATE_NANOS,
                   ST::IP,
                   ST::BINARY,
                   ST::COMPLETION,
                   ST::TEXT,
                   ST::SEMANTIC,
                   ST::WILDCARD},
                  {},
                  {JT::String}),
           BuildT(ST::UNSIGNED_LONG, {ST::UNSIGNED_LONG}, {}, {JT::Number}),
           BuildT(ST::COMPLETION,
                  {ST::COMPLETION,
                   ST::KEYWORD,
                   ST::MATCH_ONLY_TEXT,
                   ST::CONSTANT_KEYWORD,
                   ST::WILDCARD,
                   ST::DATE,
                   ST::DATE_NANOS,
                   ST::IP,
                   ST::BINARY,
                   ST::TEXT,
                   ST::SEARCH_AS_YOU_TYPE,
                   ST::SEMANTIC,
                   ST::WILDCARD},
                  {},
                  {JT::String}),
           BuildT(ST::SEARCH_AS_YOU_TYPE,
                  {ST::SEARCH_AS_YOU_TYPE,
                   ST::KEYWORD,
                   ST::MATCH_ONLY_TEXT,
                   ST::CONSTANT_KEYWORD,
                   ST::WILDCARD,
                   ST::DATE,
                   ST::DATE_NANOS,
                   ST::IP,
                   ST::BINARY,
                   ST::COMPLETION,
                   ST::TEXT,
                   ST::SEMANTIC,
                   ST::WILDCARD},
                  {},
                  {JT::String}),
           BuildT(ST::GEO_POINT, {ST::GEO_POINT}, {}, {JT::String, JT::Object}),
           BuildT(ST::JOIN, {ST::JOIN}, {}, {JT::Object})),
    [](const testing::TestParamInfo<BuildValidation::ParamType>& info)
    {
        std::string name = schemf::typeToStr(std::get<0>(info.param));
        return name;
    });

} // namespace buildvalidationtest

namespace incompatibletypetest
{

class IncompatibleTypeTest : public Test
{
protected:
    std::shared_ptr<Schema> schema;
    const std::set<ST> INCOMPATIBLE_TYPES = {ST::KNN_VECTOR,
                                             ST::SPARSE_VECTOR,
                                             ST::RANK_FEATURE,
                                             ST::RANK_FEATURES,
                                             ST::PERCOLATOR,
                                             ST::STAR_TREE,
                                             ST::DERIVED,
                                             ST::INTEGER_RANGE,
                                             ST::LONG_RANGE,
                                             ST::FLOAT_RANGE,
                                             ST::DOUBLE_RANGE,
                                             ST::DATE_RANGE,
                                             ST::IP_RANGE};

    void SetUp() override
    {
        schema = std::make_shared<Schema>();
        for (auto stype : INCOMPATIBLE_TYPES)
        {
            schema->addField(getField(stype), Field(Field::Parameters {.type = stype}));
        }
    }

    std::shared_ptr<IValidator> getValidator() { return schema; }
};

TEST_F(IncompatibleTypeTest, IncompatibleTypesRejectAllJTypes)
{
    auto validator = getValidator();

    // Incompatible types should reject all JSON types
    for (auto incompatibleType : INCOMPATIBLE_TYPES)
    {
        auto target = getField(incompatibleType);
        for (auto jtype : ALLJTYPES)
        {
            auto valToken = JTypeToken::create(jtype);
            auto result = validator->validate(target, valToken);
            EXPECT_TRUE(base::isError(result)) << fmt::format("Incompatible type {} should reject JSON type {}",
                                                              schemf::typeToStr(incompatibleType),
                                                              json::Json::typeToStr(jtype));
        }
    }
}

TEST_F(IncompatibleTypeTest, IncompatibleTypesOnlyAcceptThemselves)
{
    auto validator = getValidator();

    // Incompatible types should only accept their own type
    for (auto incompatibleType : INCOMPATIBLE_TYPES)
    {
        auto target = getField(incompatibleType);

        // TODO: check usage Should accept self
        auto selfToken = STypeToken::create(incompatibleType);
        auto selfResult = validator->validate(target, selfToken);
        EXPECT_FALSE(base::isError(selfResult)) << fmt::format("Incompatible type {} should accept itself: {}",
                                                               schemf::typeToStr(incompatibleType),
                                                               base::getError(selfResult).message);

        // Should reject all other types
        for (auto otherType : ALLSCHEMATYPES)
        {
            if (otherType == incompatibleType)
                continue;

            auto valToken = STypeToken::create(otherType);
            auto result = validator->validate(target, valToken);
            EXPECT_TRUE(base::isError(result)) << fmt::format("Incompatible type {} should reject schema type {}",
                                                              schemf::typeToStr(incompatibleType),
                                                              schemf::typeToStr(otherType));
        }
    }
}

} // namespace incompatibletypetest

namespace fieldmappingruletest
{

TEST(ValidatorFieldMappingRules, UnknownFieldAllowedOnlyForUnderscoreRoot)
{
    auto schema = std::make_shared<Schema>();
    schema->addField("host.domain", Field(Field::Parameters {.type = ST::KEYWORD}));

    std::shared_ptr<IValidator> validator = schema;

    // Allowed temporary fields (root starts with '_')
    EXPECT_FALSE(base::isError(validator->validate(DotPath("_tmp"), VT {})));
    EXPECT_FALSE(base::isError(validator->validate(DotPath("_abc"), VT {})));
    EXPECT_FALSE(base::isError(validator->validate(DotPath("_host.domain"), VT {})));

    // Known WCS field
    EXPECT_FALSE(base::isError(validator->validate(DotPath("host.domain"), VT {})));

    // Unknown non-temporary fields must fail
    auto invalidNested = validator->validate(DotPath("host.domain._id"), VT {});
    EXPECT_TRUE(base::isError(invalidNested));
    EXPECT_NE(base::getError(invalidNested).message.find("host.domain._id"), std::string::npos);

    auto invalidHostTmp = validator->validate(DotPath("host._tmp"), VT {});
    EXPECT_TRUE(base::isError(invalidHostTmp));
    EXPECT_NE(base::getError(invalidHostTmp).message.find("host._tmp"), std::string::npos);

    auto invalidCustom = validator->validate(DotPath("host123.doman"), VT {});
    EXPECT_TRUE(base::isError(invalidCustom));
    EXPECT_NE(base::getError(invalidCustom).message.find("host123.doman"), std::string::npos);
}

} // namespace fieldmappingruletest

namespace objectsubtreetest
{
class ObjectSubtree : public ::testing::Test
{
protected:
    std::shared_ptr<Schema> m_schema;

    void SetUp() override
    {
        m_schema = std::make_shared<Schema>();
        m_schema->addField("dns.question.name", Field(Field::Parameters {.type = ST::KEYWORD}));
        m_schema->addField("dns.resolved_ip", Field(Field::Parameters {.type = ST::IP}));
        m_schema->addField("dns.answers", Field(Field::Parameters {.type = ST::NESTED}));
        m_schema->addField("dns.answers.ttl", Field(Field::Parameters {.type = ST::LONG}));
        m_schema->addField("dns.answers.data", Field(Field::Parameters {.type = ST::KEYWORD}));
        m_schema->addField("dns.header.flags.name", Field(Field::Parameters {.type = ST::KEYWORD}));
        m_schema->addField("labels", Field(Field::Parameters {.type = ST::OBJECT}));
        m_schema->addField("file.imports", Field(Field::Parameters {.type = ST::FLAT_OBJECT}));
    }

    ValueValidator runtimeValidator(const std::string& field, const VT& token = runtimeValidation()) const
    {
        auto res = m_schema->validate(DotPath(field), token);
        EXPECT_FALSE(base::isError(res)) << base::getError(res).message;
        return base::getResponse(res).getValidator();
    }

    /// What errorOf() returns for a value that passes, so that an empty error message is not taken for a pass
    static constexpr const char* VALID = "<valid>";

    static std::string errorOf(const ValueValidator& validator, const std::string& value)
    {
        auto res = validator(json::Json {value.c_str()});
        return base::isError(res) ? res.value().message : std::string {VALID};
    }

    /// `depth` arrays, one inside the other, around `item`
    static std::string nestedArrays(std::size_t depth, const std::string& item)
    {
        return std::string(depth, '[') + item + std::string(depth, ']');
    }
};

TEST_F(ObjectSubtree, AcceptsDeclaredMembers)
{
    auto validator = runtimeValidator("dns");
    ASSERT_NE(validator, nullptr);

    EXPECT_EQ(errorOf(validator, R"({})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"question":{"name":"example.com"},"resolved_ip":"192.0.2.10"})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"resolved_ip":["192.0.2.10","2001:db8::1"]})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"answers":[{"ttl":60,"data":"a"},{"ttl":30}]})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"answers":{"ttl":60}})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"question":null,"resolved_ip":null})"), VALID);
    EXPECT_EQ(errorOf(validator, R"([{"question":{"name":"a"}},{"resolved_ip":"192.0.2.10"}])"), VALID);
}

TEST_F(ObjectSubtree, RejectsMembersNotInSchema)
{
    auto validator = runtimeValidator("dns");

    EXPECT_EQ(errorOf(validator, R"({"question":{"name":"a"},"resolved_data":"192.0.2.10"})"),
              "Field 'dns.resolved_data' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, R"({"question":{"name":"a","bogus":1}})"),
              "Field 'dns.question.bogus' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, R"({"answers":[{"ttl":60},{"bogus":1}]})"),
              "Field 'dns.answers.bogus' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, R"([{"question":{"name":"a"}},{"bogus":1}])"),
              "Field 'dns.bogus' is not defined in WCS schema");
}

TEST_F(ObjectSubtree, RejectsMembersOfTheWrongType)
{
    auto validator = runtimeValidator("dns");

    EXPECT_EQ(errorOf(validator, R"({"resolved_ip":"not-an-ip"})"),
              "Field 'dns.resolved_ip' of type 'ip' is not valid: Invalid IP");
    EXPECT_EQ(errorOf(validator, R"({"question":{"name":12345}})"),
              "Field 'dns.question.name' of type 'keyword' is not valid: Value is not a string");
    EXPECT_EQ(errorOf(validator, R"({"answers":[{"ttl":"abc"}]})"),
              "Field 'dns.answers.ttl' of type 'long' is not valid: Value is not a long");
    EXPECT_EQ(errorOf(validator, R"({"question":"example.com"})"),
              "Field 'dns.question' of type 'object' is not valid: Value is not an object");
    EXPECT_EQ(errorOf(validator, R"("example.com")"), "Value is not an object");
}

TEST_F(ObjectSubtree, MemberNamesWithDotsAreSchemaPaths)
{
    auto validator = runtimeValidator("dns");

    EXPECT_EQ(errorOf(validator, R"({"question.name":"example.com"})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"question.name":1})"),
              "Field 'dns.question.name' of type 'keyword' is not valid: Value is not a string");
    EXPECT_EQ(errorOf(validator, R"({"question.bogus":"a"})"),
              "Field 'dns.question.bogus' is not defined in WCS schema");
}

TEST_F(ObjectSubtree, ObjectsWithoutDeclaredMembersAcceptAnyMember)
{
    EXPECT_EQ(errorOf(runtimeValidator("labels"), R"({"any":"value","other":{"deep":1}})"), VALID);
    EXPECT_EQ(errorOf(runtimeValidator("file.imports"), R"({"any":"value","other":{"deep":1}})"), VALID);
    EXPECT_EQ(errorOf(runtimeValidator("labels"), R"("text")"), "Value is not an object");
}

TEST_F(ObjectSubtree, EveryTokenOfAnObjectValueChecksTheMembers)
{
    const char* unknownMember = R"({"resolved_data":"192.0.2.10"})";
    const char* expected = "Field 'dns.resolved_data' is not defined in WCS schema";

    // A reference to another object of the schema, or a helper that returns an object
    EXPECT_EQ(errorOf(runtimeValidator("dns", STypeToken::create(ST::OBJECT)), unknownMember), expected);
    EXPECT_EQ(errorOf(runtimeValidator("dns", JTypeToken::create(JT::Object)), unknownMember), expected);
    EXPECT_EQ(errorOf(runtimeValidator("dns", elementValidationToken()), unknownMember), expected);

    // Same schema type on a field that has no members to check keeps needing no runtime validation
    auto openObject = m_schema->validate(DotPath("labels"), STypeToken::create(ST::OBJECT));
    ASSERT_FALSE(base::isError(openObject));
    EXPECT_FALSE(base::getResponse(openObject).needsRuntimeValidation());
    auto leaf = m_schema->validate(DotPath("dns.resolved_ip"), STypeToken::create(ST::IP));
    ASSERT_FALSE(base::isError(leaf));
    EXPECT_FALSE(base::getResponse(leaf).needsRuntimeValidation());
}

TEST_F(ObjectSubtree, LiteralObjectIsCheckedWhenTheAssetIsBuilt)
{
    auto valid = m_schema->validate(DotPath("dns"), json::Json {R"({"question":{"name":"example.com"}})"});
    EXPECT_FALSE(base::isError(valid));

    auto unknown = m_schema->validate(DotPath("dns"), json::Json {R"({"resolved_data":"192.0.2.10"})"});
    ASSERT_TRUE(base::isError(unknown));
    EXPECT_NE(base::getError(unknown).message.find("Field 'dns.resolved_data' is not defined in WCS schema"),
              std::string::npos);

    auto wrongType = m_schema->validate(DotPath("dns"), json::Json {R"({"resolved_ip":"not-an-ip"})"});
    ASSERT_TRUE(base::isError(wrongType));
    EXPECT_NE(base::getError(wrongType).message.find("Field 'dns.resolved_ip' of type 'ip' is not valid: Invalid IP"),
              std::string::npos);

    // The items of a fixed array of objects are checked too
    auto item = m_schema->validate(DotPath("dns.answers"), json::Json {R"([{"ttl":60},{"bogus":1}])"});
    ASSERT_TRUE(base::isError(item));
    EXPECT_NE(base::getError(item).message.find("Field 'dns.answers.bogus' is not defined in WCS schema"),
              std::string::npos);
    EXPECT_FALSE(base::isError(m_schema->validate(DotPath("dns.answers"), json::Json {R"([{"ttl":60}])"})));
}

TEST_F(ObjectSubtree, ItemOfAnArrayOfObjectsIsCheckedLikeTheField)
{
    auto validator = runtimeValidator("dns.answers.0");
    ASSERT_NE(validator, nullptr);

    EXPECT_EQ(errorOf(validator, R"({})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"ttl":60,"data":"a"})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"bogus":1})"), "Field 'dns.answers.0.bogus' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, R"({"ttl":60,"bogus":1})"),
              "Field 'dns.answers.0.bogus' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, R"({"ttl":"abc"})"),
              "Field 'dns.answers.0.ttl' of type 'long' is not valid: Value is not a long");
    EXPECT_EQ(errorOf(validator, R"("text")"), "Value is not an object");

    // Any index, and a literal object too
    EXPECT_EQ(errorOf(runtimeValidator("dns.answers.12"), R"({"bogus":1})"),
              "Field 'dns.answers.12.bogus' is not defined in WCS schema");
    auto literal = m_schema->validate(DotPath("dns.answers.0"), json::Json {R"({"bogus":1})"});
    ASSERT_TRUE(base::isError(literal));
    EXPECT_NE(base::getError(literal).message.find("Field 'dns.answers.0.bogus' is not defined in WCS schema"),
              std::string::npos);
    EXPECT_FALSE(base::isError(m_schema->validate(DotPath("dns.answers.0"), json::Json {R"({"ttl":60})"})));

    // An item of an object field without declared members takes any member, as the field does
    EXPECT_EQ(errorOf(runtimeValidator("labels.0"), R"({"anything":1})"), VALID);
}

TEST_F(ObjectSubtree, EmptyAndNullValues)
{
    auto validator = runtimeValidator("dns");

    EXPECT_EQ(errorOf(validator, R"(null)"), VALID);
    EXPECT_EQ(errorOf(validator, R"([])"), VALID);
    EXPECT_EQ(errorOf(validator, R"([{}, null])"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"answers":[]})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"question":{}})"), VALID);
    EXPECT_EQ(errorOf(validator, R"([1])"), "Value is not an object");
    EXPECT_EQ(errorOf(validator, R"({"answers":[1]})"),
              "Field 'dns.answers' of type 'nested' is not valid: Value is not an object");
}

TEST_F(ObjectSubtree, MembersBelowSeveralLevels)
{
    auto validator = runtimeValidator("dns");

    EXPECT_EQ(errorOf(validator, R"({"header":{"flags":{"name":"a"}}})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"header.flags.name":"a"})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"header.flags":{"name":"a"}})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"header":{"flags.name":"a"}})"), VALID);
    EXPECT_EQ(errorOf(validator, R"({"header":{"flags":{"name":1}}})"),
              "Field 'dns.header.flags.name' of type 'keyword' is not valid: Value is not a string");
    EXPECT_EQ(errorOf(validator, R"({"header":{"flags":{"bogus":1}}})"),
              "Field 'dns.header.flags.bogus' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, R"({"header.flags.bogus":1})"),
              "Field 'dns.header.flags.bogus' is not defined in WCS schema");
    // The same member twice: both are checked
    EXPECT_EQ(errorOf(validator, R"({"resolved_ip":"192.0.2.10","resolved_ip":"not-an-ip"})"),
              "Field 'dns.resolved_ip' of type 'ip' is not valid: Invalid IP");
    EXPECT_EQ(errorOf(validator, R"({"resolved_ip":"not-an-ip","resolved_ip":"192.0.2.10"})"),
              "Field 'dns.resolved_ip' of type 'ip' is not valid: Invalid IP");
}

TEST_F(ObjectSubtree, MemberNamesThatAreNotSchemaPaths)
{
    auto validator = runtimeValidator("dns");

    EXPECT_EQ(errorOf(validator, R"({"":1})"), "Field 'dns.' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, R"({"question":{"":1}})"), "Field 'dns.question.' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, R"({".question":{}})"), "Field 'dns..question' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, R"({"question.":{}})"), "Field 'dns.question.' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, R"({"question..name":"a"})"),
              "Field 'dns.question..name' is not defined in WCS schema");

    // A name is compared whole, a NUL character in it included
    EXPECT_EQ(errorOf(validator, R"({"resolved_ip\u0000bogus":"192.0.2.10"})"),
              std::string("Field 'dns.resolved_ip") + '\0' + "bogus' is not defined in WCS schema");
}

TEST_F(ObjectSubtree, ArraysInsideArraysAreWalkedUpToTheLimit)
{
    constexpr std::size_t LIMIT = 16;
    auto validator = runtimeValidator("dns");

    EXPECT_EQ(errorOf(validator, nestedArrays(LIMIT, R"({"resolved_ip":"192.0.2.10"})")), VALID);
    EXPECT_EQ(errorOf(validator, nestedArrays(LIMIT, R"({"bogus":1})")),
              "Field 'dns.bogus' is not defined in WCS schema");
    EXPECT_EQ(errorOf(validator, nestedArrays(LIMIT + 1, R"({"resolved_ip":"192.0.2.10"})")),
              "Arrays nested deeper than 16 levels");

    // The limit is counted for each member on its own
    EXPECT_EQ(errorOf(validator, nestedArrays(LIMIT, R"({"answers":)" + nestedArrays(LIMIT, R"({"ttl":1})") + "}")),
              VALID);
    EXPECT_EQ(errorOf(validator, R"({"answers":)" + nestedArrays(LIMIT + 1, R"({"ttl":1})") + "}"),
              "Field 'dns.answers' of type 'nested' is not valid: Arrays nested deeper than 16 levels");
}
} // namespace objectsubtreetest
