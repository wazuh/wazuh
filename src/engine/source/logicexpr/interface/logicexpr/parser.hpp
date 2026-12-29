// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _LOGICEXPR_PARSER_H
#define _LOGICEXPR_PARSER_H

#include <cstddef>
#include <functional>
#include <memory>
#include <sstream>
#include <stack>
#include <string>
#include <string_view>
#include <vector>

#include <base/json.hpp>
#include <base/utils/stringUtils.hpp>
#include <fmt/format.h>

#include "tokenizer.hpp"

/**
 * @brief Namespace containing parsing logic expressions functionality
 */
namespace logicexpr::parser
{

namespace
{
/**
 * @brief Helper to validate syntax of a logical expression in infix notation.
 *
 * Uses a two-state machine: state 0 expects operand/unary operator/parenthesis,
 * state 1 expects binary operator.
 *
 * @see https://stackoverflow.com/questions/29634992/shunting-yard-validate-expression
 */
struct syntaxChecker
{
    bool m_state; ///< Current state: false = expect operand, true = expect operator.

    /** @brief Check if an operand is expected. */
    bool expectedOperand() const { return m_state == false; }

    /** @brief Switch to expecting an operand. */
    void expectOperand() { m_state = false; }

    /** @brief Check if a binary operator is expected. */
    bool expectedOperator() const { return m_state == true; }

    /** @brief Switch to expecting a binary operator. */
    void expectOperator() { m_state = true; }

    /** @brief Construct a new syntaxChecker, initially expecting an operand. */
    syntaxChecker()
        : m_state {false}
    {
    }

    /**
     * @brief Validate the next token against the current state.
     *
     * @param token Token to validate.
     * @throws std::runtime_error If the token is unexpected in the current state.
     */
    void operator()(const Token& token)
    {
        // Got term
        if (token->isTerm())
        {
            if (expectedOperator())
            {
                throw std::runtime_error(
                    fmt::format("Unexpected token TERM '{}' at position '{}'", token->text(), token->pos()));
            }

            expectOperator();
            return;
        }

        // Got unary operator
        if (token->isUnaryOperator())
        {
            if (expectedOperator())
            {
                throw std::runtime_error(fmt::format("Unexpected unary operator 'NOT' at position '{}'", token->pos()));
            }

            // Still wanting operand
            return;
        }

        // Got binary operator
        if (token->isBinaryOperator())
        {
            if (expectedOperand())
            {
                throw std::runtime_error(
                    fmt::format("Unexpected binary operator '{}' at position '{}'", token->text(), token->pos()));
            }

            expectOperand();
            return;
        }

        // Got parenthesis open
        if (token->isParenthesisOpen())
        {
            if (expectedOperator())
            {
                throw std::runtime_error(fmt::format("Unexpected parenthesis '(' at position '{}'", token->pos()));
            }

            // Still wanting operand
            return;
        }

        // Got parenthesis close
        if (token->isParenthesisClose())
        {
            if (expectedOperand())
            {
                throw std::runtime_error(fmt::format("Unexpected parenthesis ')' at position '{}'", token->pos()));
            }

            // Still wanting operator
            return;
        }
    }
};

/**
 * @brief Transforms a queue of tokens in infix notation into a stack of tokens in postfix notation using the
 * Shunting-Yard algorithm.
 *
 * @param infix Queue of tokens in infix notation.
 * @return std::stack<Token> Stack of tokens in postfix notation.
 * @throw std::runtime_error if the parenthesis are not balanced.
 */
std::stack<Token> infixToPostfix(std::queue<Token>& infix)
{
    std::stack<Token> postfix;
    std::stack<Token> operatorStack;

    syntaxChecker checker;
    while (!infix.empty())
    {
        auto token = std::move(infix.front());
        infix.pop();
        checker(token);

        if (token->isTerm())
        {
            postfix.push(std::move(token));
        }
        else if (token->isParenthesisOpen())
        {
            operatorStack.push(std::move(token));
        }
        else if (token->isParenthesisClose())
        {
            while (!operatorStack.empty() && !operatorStack.top()->isParenthesisOpen())
            {
                postfix.push(std::move(operatorStack.top()));
                operatorStack.pop();
            }
            if (operatorStack.empty())
            {
                throw std::runtime_error("Parenthesis are not balanced");
            }
            operatorStack.pop();
        }
        else
        {
            while (!operatorStack.empty() && !operatorStack.top()->isParenthesisOpen()
                   && operatorStack.top()->getPtr<OpToken>()->precedence() >= token->getPtr<OpToken>()->precedence())
            {
                postfix.push(std::move(operatorStack.top()));
                operatorStack.pop();
            }

            operatorStack.push(std::move(token));
        }
    }

    while (!operatorStack.empty())
    {
        if (operatorStack.top()->isParenthesisOpen())
        {
            throw std::runtime_error("Parenthesis are not balanced");
        }
        postfix.push(std::move(operatorStack.top()));
        operatorStack.pop();
    }

    return postfix;
};

} // namespace

/**
 * @brief Represents an expression node, where the whole expression is a binary
 * tree linked by m_left and m_right.
 *
 */
class Expression : public std::enable_shared_from_this<Expression>
{
public:
    Token m_token;                       ///< Token of this node.
    std::shared_ptr<Expression> m_left;  ///< Left child expression (or sole child for unary operators).
    std::shared_ptr<Expression> m_right; ///< Right child expression (for binary operators).

    /** @brief Maximum number of operators on a path from the root to a term, same as json::Json::MAX_DEPTH */
    static constexpr std::size_t MAX_DEPTH = json::Json::MAX_DEPTH;

    /**
     * @brief Get the Ptr object
     *
     * @return std::shared_ptr<Expression>
     */
    std::shared_ptr<Expression> getPtr() { return shared_from_this(); }

    /**
     * @brief Get the const Ptr object
     *
     * @return std::shared_ptr<const Expression>
     */
    std::shared_ptr<const Expression> getPtr() const { return shared_from_this(); }

    /**
     * @brief Create a new Expression object from a postfix token stack
     *
     * @param postfix stack with all tokens if postfix notation
     * @return std::shared_ptr<Expression> root of the expression tree
     * @throw std::logic_error if the stack is empty or contains an unbalanced
     * expression
     * @throw std::runtime_error if a path from the root to a term has more than MAX_DEPTH operators
     */
    [[nodiscard]] static std::shared_ptr<Expression> create(std::stack<Token>& postfix)
    {
        return std::shared_ptr<Expression>(new Expression(postfix, 0));
    }

    /**
     * @brief Creates empty expression
     *
     * @return std::shared_ptr<Expression>
     */
    [[nodiscard]] static std::shared_ptr<Expression> create() { return std::shared_ptr<Expression>(new Expression()); }

    /**
     * @brief Visit Expression tree in pre-order
     *
     * @param expr Expression root of the tree to be visited
     * @param visitor visitor function
     */
    static void visitPreOrder(const std::shared_ptr<const Expression>& expr,
                              std::function<void(const Expression&)> visitor)
    {
        if (expr)
        {
            visitor(*expr);
            if (expr->m_left)
            {
                visitPreOrder(expr->m_left, visitor);
            }
            if (expr->m_right)
            {
                visitPreOrder(expr->m_right, visitor);
            }
        }
    }

    /**
     * @brief Obtains the graphviz representation string of the expression tree
     *
     * @param root root of the expression tree
     * @return std::string
     */
    static std::string toDotString(const std::shared_ptr<const Expression>& root)
    {
        // Not using visitPreOrder because we need to handle repeated names and
        // we need to now if current node is left or right child
        std::stringstream ss;
        ss << "digraph G {" << std::endl;

        auto visit = [&ss](const std::shared_ptr<const Expression>& root, int depth, int width, auto& visit_ref) -> void
        {
            ss << fmt::format("{}_{}{};", root->m_token->text(), depth, width) << std::endl;
            if (root->m_left)
            {
                ss << fmt::format("{}_{}{} -> {}_{}{};",
                                  root->m_token->text(),
                                  depth,
                                  width,
                                  root->m_left->m_token->text(),
                                  depth + 1,
                                  0)
                   << std::endl;

                visit_ref(root->m_left, depth + 1, 0, visit_ref);
            }
            if (root->m_right)
            {
                ss << fmt::format("{}_{}{} -> {}_{}{};",
                                  root->m_token->text(),
                                  depth,
                                  width,
                                  root->m_right->m_token->text(),
                                  depth + 1,
                                  1)
                   << std::endl;

                visit_ref(root->m_right, depth + 1, 1, visit_ref);
            }
        };

        visit(root, 0, 0, visit);
        ss << "}" << std::endl;
        return ss.str();
    }

private:
    /**
     * @brief Construct an Expression tree from a postfix token stack (recursive).
     *
     * @param postfix Stack of tokens in postfix notation.
     * @param operatorsAbove Number of operators between the root and this node.
     * @throws std::logic_error If the stack is empty or contains invalid tokens.
     * @throws std::runtime_error If this node is an operator and there are already MAX_DEPTH above it.
     */
    Expression(std::stack<Token>& postfix, std::size_t operatorsAbove)

    {
        if (postfix.empty())
        {
            throw std::logic_error("Engine logic expression parser: Got unbalanced expression.");
        }
        if (postfix.top()->isParenthesisOpen() || postfix.top()->isParenthesisClose())
        {
            throw std::logic_error("Engine logic expression parser: Got invalid token "
                                   "with \"PARENTHESIS_OPEN\" or \"PARENTHESIS_CLOSE\".");
        }

        m_token = std::move(postfix.top());
        postfix.pop();

        if (!m_token->isUnaryOperator() && !m_token->isBinaryOperator())
        {
            return;
        }

        // Each operator is one level of this recursion and of every later walk of the tree
        const auto depth = operatorsAbove + 1;
        if (depth > MAX_DEPTH)
        {
            throw std::runtime_error(fmt::format("Expression {} ({})", json::Json::DEPTH_ERROR_MSG, MAX_DEPTH));
        }

        m_left = std::shared_ptr<Expression>(new Expression(postfix, depth));
        if (m_token->isBinaryOperator())
        {
            m_right = std::shared_ptr<Expression>(new Expression(postfix, depth));
        }
    }

    /** @brief Construct an empty Expression. */
    Expression() = default;
};

/**
 * @brief Creates and returns a new Expression binary tree from a raw string
 *
 * @param rawExpression raw string expression in infix notation
 * @return std::shared_ptr<Expression> root of the expression tree
 *
 * @throw std::runtime_error if the expression is not valid, or if it is nested deeper than Expression::MAX_DEPTH.
 */
template<typename TermParser>
std::shared_ptr<Expression> parse(const std::string& rawExpression, TermParser&& termParser)
{
    auto expression = Expression::create();
    Tokenizer tokenizer(std::forward<TermParser>(termParser));
    try
    {
        auto tokens = tokenizer(rawExpression);
        auto postfix = infixToPostfix(tokens);
        expression = Expression::create(postfix);
    }
    catch (const std::exception& e)
    {
        throw std::runtime_error(fmt::format("Expression parsing failed.{}", e.what()));
    }

    return expression;
};

} // namespace logicexpr::parser

#endif // _LOGICEXPR_PARSER_H
