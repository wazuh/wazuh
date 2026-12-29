// SPDX-License-Identifier: AGPL-3.0-or-later
#include <defs/defs.hpp>

#include "builders/baseBuilders_test.hpp"
#include "builders/stage/check.hpp"
#include "expressionCmp.hpp"

using namespace builder::builders;

namespace
{
OpBuilderEntry getDummyFilterThrow()
{
    ValidationInfo info {schemf::ValidationToken {}};
    OpBuilder builder = [](const Reference& ref,
                           const std::vector<OpArg>& args,
                           const std::shared_ptr<const IBuildCtx>& buildCtx) -> FilterOp
    {
        throw std::runtime_error("Dummy helper throw");
    };

    return std::make_tuple(info, builder);
}

OpBuilderEntry getDummyFilter(bool result)
{
    ValidationInfo info {schemf::ValidationToken {}};
    FilterBuilder builder = [result](const Reference& ref,
                                     const std::vector<OpArg>& args,
                                     const std::shared_ptr<const IBuildCtx>& buildCtx) -> FilterOp
    {
        return [result](base::ConstEvent) -> FilterResult
        {
            if (result)
            {
                return base::result::makeSuccess(true);
            }

            return base::result::makeFailure(false);
        };
    };

    return std::make_tuple(info, builder);
}

} // namespace

namespace stagebuildtest
{
INSTANTIATE_TEST_SUITE_P(
    Builders,
    StageBuilderTest,
    testing::Values(
        StageT(R"({})", checkBuilder, FAILURE()),
        StageT(R"(1)", checkBuilder, FAILURE()),
        StageT(R"(null)", checkBuilder, FAILURE()),
        /*** Array check ***/
        StageT(R"([])", checkBuilder, FAILURE()),
        StageT(R"(["notObject"])", checkBuilder, FAILURE()),
        StageT(R"z([{"target": "dummyThrow()"}])z",
               checkBuilder,
               FAILURE(expectFilterHelper<OpBuilderEntry>("dummyThrow", getDummyFilterThrow()))),
        StageT(R"z([{"target": "dummyOk()"}])z",
               checkBuilder,
               SUCCESS(
                   [](const BuildersMocks& mocks)
                   {
                       expectFilterHelper<OpBuilderEntry>("dummyOk", getDummyFilter(true))(mocks);
                       return base::And::create("stage.check", {dummyTerm("target: dummyOk")});
                   })),
        StageT(R"z([{"target": "dummyOk()"}, {"target": "dummyOk2()"}])z",
               checkBuilder,
               SUCCESS(
                   [](const BuildersMocks& mocks)
                   {
                       expectAnyFilterHelper<OpBuilderEntry>(Helper<OpBuilderEntry> {"dummyOk", getDummyFilter(true)},
                                                             Helper<OpBuilderEntry> {"dummyOk2", getDummyFilter(true)})(
                           mocks);
                       return base::And::create("stage.check",
                                                {dummyTerm("target: dummyOk"), dummyTerm("target: dummyOk2")});
                   })),
        StageT(R"z([{"target": "dummyOk()"}, {"target": "dummyOk2()"}, {"target": "dummythrow()"}])z",
               checkBuilder,
               FAILURE(expectAnyFilterHelper<OpBuilderEntry>(Helper<OpBuilderEntry> {"dummyOk", getDummyFilter(true)},
                                                             Helper<OpBuilderEntry> {"dummyOk2", getDummyFilter(true)},
                                                             Helper<OpBuilderEntry> {"dummythrow",
                                                                                     getDummyFilterThrow()}))),
        StageT(R"z([{"target": "dummyOk()"}, {"target": "dummythrow()"}, {"target": "dummyOk2()"}])z",
               checkBuilder,
               FAILURE(expectAnyFilterHelper<OpBuilderEntry>(Helper<OpBuilderEntry> {"dummyOk", getDummyFilter(true)},
                                                             Helper<OpBuilderEntry> {"dummythrow",
                                                                                     getDummyFilterThrow()}))),
        /*** Expression check ***/
        StageT(R"("")", checkBuilder, FAILURE()),
        StageT(R"z("dummyThrow($arg)")z",
               checkBuilder,
               FAILURE(
                   [](const BuildersMocks& mocks)
                   {
                       expectFilterHelper<OpBuilderEntry>("dummyThrow", getDummyFilterThrow())(mocks);
                       EXPECT_CALL(*mocks.ctx, definitions()).WillOnce(testing::ReturnRef(*mocks.definitions));
                       EXPECT_CALL(*mocks.definitions, replace(testing::_))
                           .WillOnce(testing::Invoke([](auto expr) { return std::string(expr); }));
                       return None {};
                   })),
        StageT(R"z("invalid expression")z",
               checkBuilder,
               FAILURE(
                   [](const BuildersMocks& mocks)
                   {
                       EXPECT_CALL(*mocks.ctx, definitions()).WillOnce(testing::ReturnRef(*mocks.definitions));
                       EXPECT_CALL(*mocks.definitions, replace(testing::_))
                           .WillOnce(testing::Invoke([](auto expr) { return std::string(expr); }));
                       return None {};
                   })),
        StageT(R"z("dummyOk($arg)")z",
               checkBuilder,
               SUCCESS(
                   [](const BuildersMocks& mocks)
                   {
                       expectFilterHelper<OpBuilderEntry>("dummyOk", getDummyFilter(true))(mocks);
                       EXPECT_CALL(*mocks.ctx, definitions()).WillOnce(testing::ReturnRef(*mocks.definitions));
                       EXPECT_CALL(*mocks.definitions, replace(testing::_))
                           .WillOnce(testing::Invoke([](auto expr) { return std::string(expr); }));
                       return dummyTerm("stage.check");
                   })),
        StageT(R"z("dummyOk($arg) AND dummyOk2($arg)")z",
               checkBuilder,
               SUCCESS(
                   [](const BuildersMocks& mocks)
                   {
                       expectAnyFilterHelper<OpBuilderEntry>(Helper<OpBuilderEntry> {"dummyOk", getDummyFilter(true)},
                                                             Helper<OpBuilderEntry> {"dummyOk2", getDummyFilter(true)})(
                           mocks);
                       EXPECT_CALL(*mocks.ctx, definitions()).WillOnce(testing::ReturnRef(*mocks.definitions));
                       EXPECT_CALL(*mocks.definitions, replace(testing::_))
                           .WillOnce(testing::Invoke([](auto expr) { return std::string(expr); }));
                       return dummyTerm("stage.check");
                   })),
        StageT(R"z("dummyOk($arg) AND dummyOk2($arg) AND dummyThrow($arg)")z",
               checkBuilder,
               FAILURE(
                   [](const BuildersMocks& mocks)
                   {
                       expectFilterHelper<OpBuilderEntry>("dummyThrow", getDummyFilterThrow())(mocks);
                       EXPECT_CALL(*mocks.ctx, definitions()).WillOnce(testing::ReturnRef(*mocks.definitions));
                       EXPECT_CALL(*mocks.definitions, replace(testing::_))
                           .WillOnce(testing::Invoke([](auto expr) { return std::string(expr); }));
                       return None {};
                   })),
        StageT(R"z("dummyOk($arg) AND dummyThrow($arg) AND dummyOk2($arg)")z",
               checkBuilder,
               FAILURE(
                   [](const BuildersMocks& mocks)
                   {
                       expectAnyFilterHelper<OpBuilderEntry>(
                           Helper<OpBuilderEntry> {"dummyOk2", getDummyFilter(true)},
                           Helper<OpBuilderEntry> {"dummyThrow", getDummyFilterThrow()})(mocks);
                       EXPECT_CALL(*mocks.ctx, definitions()).WillOnce(testing::ReturnRef(*mocks.definitions));
                       EXPECT_CALL(*mocks.definitions, replace(testing::_))
                           .WillOnce(testing::Invoke([](auto expr) { return std::string(expr); }));
                       return None {};
                   }))),
    testNameFormatter<StageBuilderTest>("Check"));
} // namespace stagebuildtest

namespace
{
const std::string DEPTH_REFUSAL = "Expression nesting depth exceeds the limit (256)";

// NOT (NOT (... dummyOk($arg))), with the given number of operators
std::string nestedNot(std::size_t operators)
{
    std::string expression;
    for (std::size_t i = 0; i < operators; ++i)
    {
        expression += "NOT (";
    }
    expression += "dummyOk($arg)";
    expression.append(operators, ')');
    return expression;
}

// dummyOk($arg) AND dummyOk($arg) ..., with the given number of operators
std::string andChain(std::size_t operators)
{
    std::string expression = "dummyOk($arg)";
    for (std::size_t i = 0; i < operators; ++i)
    {
        expression += " AND dummyOk($arg)";
    }
    return expression;
}
} // namespace

// A check string is parsed after its definitions are replaced: "deep" and "chain" each expand to an expression with
// exactly as many operators as the nesting limit admits.
class CheckStageDefinitionsTest : public BaseBuilderTest
{
protected:
    std::unique_ptr<defs::Definitions> m_definitions;

    void SetUp() override
    {
        BaseBuilderTest::SetUp();

        json::Json definitions;
        definitions.setString(nestedNot(json::Json::MAX_DEPTH), "/deep");
        definitions.setString(andChain(json::Json::MAX_DEPTH), "/chain");
        m_definitions = std::make_unique<defs::Definitions>(definitions);

        EXPECT_CALL(*mocks->ctx, definitions()).WillOnce(testing::ReturnRef(*m_definitions));
    }

    base::Expression build(const std::string& expression)
    {
        json::Json definition;
        definition.setString(expression);
        return checkBuilder(definition, mocks->ctx);
    }

    // Message of the exception the check stage throws for the expression, empty if it builds
    std::string buildError(const std::string& expression)
    {
        try
        {
            build(expression);
        }
        catch (const std::runtime_error& e)
        {
            return e.what();
        }
        return {};
    }
};

TEST_F(CheckStageDefinitionsTest, BuildsAtNestingLimitAfterDefinitions)
{
    expectFilterHelper<OpBuilderEntry>("dummyOk", getDummyFilter(true))(*mocks);

    base::Expression got;
    ASSERT_NO_THROW(got = build("$deep"));
    builder::test::assertEqualExpr(dummyTerm("stage.check"), got);
}

TEST_F(CheckStageDefinitionsTest, RefusesNestingPastLimitAfterDefinitions)
{
    // The expression is refused before any of its helpers is built
    EXPECT_CALL(*mocks->ctx, clone()).Times(0);

    const auto error = buildError("NOT ($deep)");
    EXPECT_NE(error.find("Stage 'check' failed to build expression 'NOT ($deep)'"), std::string::npos) << error;
    EXPECT_NE(error.find(DEPTH_REFUSAL), std::string::npos) << error;
}

TEST_F(CheckStageDefinitionsTest, RefusesChainPastLimitAfterDefinitions)
{
    EXPECT_CALL(*mocks->ctx, clone()).Times(0);

    const auto error = buildError("$chain AND dummyOk($arg)");
    EXPECT_NE(error.find("Stage 'check' failed to build expression '$chain AND dummyOk($arg)'"), std::string::npos)
        << error;
    EXPECT_NE(error.find(DEPTH_REFUSAL), std::string::npos) << error;
}
