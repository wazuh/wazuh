// SPDX-License-Identifier: AGPL-3.0-or-later
#include <logicexpr/logicexpr.hpp>

#include "gtest/gtest.h"

using namespace logicexpr;

TEST(LogicExpression, buildDijstraEvaluator)
{
    // True if: (even or odd and not i>5) and i>1
    // tldr: true if 3,5 or even>1

    auto fakeTermBuilder = [](std::string s) -> std::function<bool(int)>
    {
        if (s == "even")
        {
            return [](int i)
            {
                return i % 2 == 0;
            };
        }
        else if (s == "odd")
        {
            return [](int i)
            {
                return i % 2 != 0;
            };
        }
        else if (s == "great5")
        {
            return [](int i)
            {
                return i > 5;
            };
        }
        else if (s == "great1")
        {
            return [](int i)
            {
                return i > 1;
            };
        }
        else
        {
            throw std::runtime_error("Error test fakeBuilder, got unexpected term: " + s);
        }
    };

    parsec::Parser<std::string> termP = [](std::string_view text, size_t pos) -> parsec::Result<std::string>
    {
        // Until space, ( or ) without including it
        auto end = text.find_first_of(" ()", pos);
        if (end == std::string_view::npos)
        {
            end = text.size();
        }
        // the keyword cannot be a operator, so we check it here
        if (std::isupper(text[pos]) || text[pos] == '(' || text[pos] == ')')
        {
            return parsec::makeError<std::string>("Unexpected token", pos);
        }
        return parsec::makeSuccess<std::string>(std::string {text.substr(pos, end - pos)}, end);
    };

    auto expression = "(even OR odd AND NOT great5) AND great1";
    std::function<bool(int)> evaluator;
    EXPECT_NO_THROW((evaluator = buildDijstraEvaluator<int, std::string>(expression, fakeTermBuilder, termP)));

    EXPECT_FALSE(evaluator(0));
    EXPECT_FALSE(evaluator(1));
    EXPECT_TRUE(evaluator(2));
    EXPECT_TRUE(evaluator(3));
    EXPECT_TRUE(evaluator(4));
    EXPECT_TRUE(evaluator(5));
    EXPECT_TRUE(evaluator(6));
    EXPECT_FALSE(evaluator(7));
}

namespace
{
// A term is a lowercase keyword, up to a space or a parenthesis
parsec::Parser<std::string> keywordParser()
{
    return [](std::string_view text, size_t pos) -> parsec::Result<std::string>
    {
        auto end = text.find_first_of(" ()", pos);
        if (end == std::string_view::npos)
        {
            end = text.size();
        }
        if (end == pos || std::isupper(text[pos]))
        {
            return parsec::makeError<std::string>("Unexpected token", pos);
        }
        return parsec::makeSuccess<std::string>(std::string {text.substr(pos, end - pos)}, end);
    };
}

// <first> AND pos AND pos ..., with the given number of operators
std::string conjunction(const std::string& first, std::size_t operators)
{
    std::string expression = first;
    for (std::size_t i = 0; i < operators; ++i)
    {
        expression += " AND pos";
    }
    return expression;
}

// "pos" holds for a positive number and "neg" for a negative one; calls counts the terms built
auto signTermBuilder(std::size_t& calls)
{
    return [&calls](std::string term) -> std::function<bool(int)>
    {
        ++calls;
        if (term == "pos")
        {
            return [](int i)
            {
                return i > 0;
            };
        }
        return [](int i)
        {
            return i < 0;
        };
    };
}
} // namespace

TEST(LogicExpression, EvaluatesAtDepthLimit)
{
    const auto operators = parser::Expression::MAX_DEPTH;
    std::size_t calls = 0;

    std::function<bool(int)> allPositive;
    ASSERT_NO_THROW((allPositive = buildDijstraEvaluator<int, std::string>(
                         conjunction("pos", operators), signTermBuilder(calls), keywordParser())));
    EXPECT_EQ(calls, operators + 1);
    EXPECT_TRUE(allPositive(1));

    std::function<bool(int)> oneNegative;
    ASSERT_NO_THROW((oneNegative = buildDijstraEvaluator<int, std::string>(
                         conjunction("neg", operators), signTermBuilder(calls), keywordParser())));
    EXPECT_FALSE(oneNegative(1));
}

TEST(LogicExpression, PastDepthLimitBuildsNoTerm)
{
    const auto expression = conjunction("pos", parser::Expression::MAX_DEPTH + 1);
    std::size_t calls = 0;

    try
    {
        auto evaluator = buildDijstraEvaluator<int, std::string>(expression, signTermBuilder(calls), keywordParser());
        FAIL() << "An expression past the depth limit was built";
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_NE(std::string {e.what()}.find("Expression nesting depth exceeds the limit (256)"), std::string::npos)
            << e.what();
    }
    EXPECT_EQ(calls, 0U);
}
