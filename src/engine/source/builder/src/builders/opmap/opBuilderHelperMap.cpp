// SPDX-License-Identifier: AGPL-3.0-or-later
#include "opBuilderHelperMap.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <iterator>
#include <numeric>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

#include <date/date.h>
#include <date/tz.h>
#include <re2/re2.h>

#include <base/error.hpp>
#include <base/jsonPathWriter.hpp>
#include <base/utils/communityId.hpp>
#include <base/utils/hash.hpp>
#include <base/utils/ipUtils.hpp>
#include <base/utils/sanitizers.hpp>
#include <base/utils/stringUtils.hpp>

#include "base/error.hpp"
#include "builders/builders.hpp"
#include "syntax.hpp"

namespace
{

using namespace builder::builders;

constexpr auto TRACE_SUCCESS = "[{}] -> Success";

constexpr auto TRACE_TARGET_NOT_FOUND = "[{}] -> Failure: Target field '{}' reference not found";
constexpr auto TRACE_TARGET_TYPE_NOT_STRING = "[{}] -> Failure: Target field '{}' type is not string";
constexpr auto TRACE_REFERENCE_NOT_FOUND = "[{}] -> Failure: Parameter '{}' reference not found";
constexpr auto TRACE_REFERENCE_TYPE_IS_NOT = "[{}] -> Failure: Parameter '{}' type is not ";

constexpr std::array<std::string_view, 24> SYSLOG_FACILITY_NAMES = {
    "kernel", "user",   "mail",     "daemon", "auth",   "syslog",   "lpr",      "news",
    "uucp",   "cron",   "authpriv", "ftp",    "ntp",    "logaudit", "logalert", "solaris-cron",
    "local0", "local1", "local2",   "local3", "local4", "local5",   "local6",   "local7"};

constexpr std::array<std::string_view, 8> SYSLOG_SEVERITY_NAMES = {
    "emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug"};

/**
 * @brief NumberOperators supported by the string helpers.
 *
 */
enum class StringOperator
{
    UP,
    LO,
    TR
};

/**
 * @brief NumberOperators supported by the int helpers.
 *
 */
enum class NumberOperator
{
    SUM,
    SUB,
    MUL,
    DIV
};

NumberOperator strToOp(const std::string& op)
{
    if ("sum" == op)
    {
        return NumberOperator::SUM;
    }
    else if ("sub" == op)
    {
        return NumberOperator::SUB;
    }
    else if ("mul" == op)
    {
        return NumberOperator::MUL;
    }
    else if ("div" == op)
    {
        return NumberOperator::DIV;
    }
    throw std::runtime_error(fmt::format("Operation '{}' not supported", op));
}

/**
 * @brief Operators supported by the int helpers.
 *
 */
enum class NumCastOperator
{
    TRUNCATE,
    ROUND
};

NumCastOperator strToNumCastOp(const std::string& op)
{
    if ("truncate" == op)
    {
        return NumCastOperator::TRUNCATE;
    }
    else if ("round" == op)
    {
        return NumCastOperator::ROUND;
    }

    throw std::runtime_error(fmt::format("Operation '{}' not supported", op));
}

/**
 * @brief Tranform the string in `field` path in the base::Event `e` according to the
 * `op` definition and the `value` or the `refValue`
 *
 * @param definition The transformation definition. i.e : field: +s_[up|lo]/value|$ref
 * @param op The operator to use:
 * - `UP`: Upper case
 * - `LO`: Lower case
 * @return base::Expression
 */
MapOp opBuilderHelperStringTransformation(const std::vector<OpArg>& opArgs,
                                          const std::shared_ptr<const IBuildCtx>& buildCtx,
                                          StringOperator op)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 1);

    if (opArgs[0]->isValue())
    {
        if (std::static_pointer_cast<const Value>(opArgs[0])->type() != json::Json::Type::String)
        {
            throw std::runtime_error(
                fmt::format("Expected 'string' parameter but got type '{}'",
                            json::Json::typeToStr(std::static_pointer_cast<const Value>(opArgs[0])->type())));
        }
    }
    else
    {
        auto ref = std::static_pointer_cast<Reference>(opArgs[0]);
        if (buildCtx->validator().hasField(ref->dotPath()))
        {
            auto jtype = buildCtx->validator().getJsonType(ref->dotPath());
            if (jtype != json::Json::Type::String)
            {
                throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                     ref->dotPath(),
                                                     json::Json::typeToStr(jtype)));
            }
        }
    }

    // Format name for the tracer
    const auto name = buildCtx->context().opName;

    const auto& rightParameter = opArgs[0];

    // Depending on the operator we return the correct function
    std::function<std::string(const std::string& value)> transformFunction;
    switch (op)
    {
        case StringOperator::UP:
            transformFunction = [](const std::string& value)
            {
                std::string result;
                std::transform(value.begin(), value.end(), std::back_inserter(result), ::toupper);
                return result;
            };
            break;
        case StringOperator::LO:
            transformFunction = [](const std::string& value)
            {
                std::string result;
                std::transform(value.begin(), value.end(), std::back_inserter(result), ::tolower);
                return result;
            };
            break;
        default: break;
    }

    // Tracing messages
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};

    const std::string failureTrace1 {fmt::format("[{}] -> Failure: Reference not found", name)};
    const std::string failureTrace2 {fmt::format("[{}] -> Failure: Reference is not a string", name)};
    const auto rightParamPP =
        rightParameter->isReference()
            ? std::make_optional<json::PointerPath>(std::static_pointer_cast<Reference>(rightParameter)->jsonPath())
            : std::nullopt;

    // Pre-extract value string to avoid lazy json::Json creation per-event
    std::optional<std::string> preExtractedValueStr;
    if (rightParameter->isValue())
    {
        auto asValue = std::static_pointer_cast<const Value>(rightParameter);
        std::string_view sv;
        if (asValue->getString(sv) == json::RetGet::Success)
        {
            preExtractedValueStr = std::string(sv);
        }
    }

    // Function that implements the helper
    return [=, isTestMode = buildCtx->isTestMode()](base::ConstEvent event) -> MapResult
    {
        // We assert that references exists, checking if the optional from Json getter
        // is empty ot not. Then if is a reference we get the value from the event,
        // otherwise we get the value from the parameter

        // REF

        if (rightParameter->isReference())
        {
            std::string resolvedRValue;
            if (auto ret = event->getString(resolvedRValue, *rightParamPP); ret != json::RetGet::Success)
            {
                RETURN_FAILURE(
                    isTestMode, json::Json {}, ret == json::RetGet::NotFound ? failureTrace1 : failureTrace2);
            }
            else
            {
                // TODO: should we check the result?
                auto res {transformFunction(resolvedRValue)};
                json::Json result;
                result.setString(res);
                RETURN_SUCCESS(isTestMode, result, successTrace);
            }
        }
        else
        {
            if (!preExtractedValueStr.has_value())
            {
                RETURN_FAILURE(isTestMode, json::Json {}, failureTrace2);
            }
            const auto res {transformFunction(*preExtractedValueStr)};
            json::Json result;
            result.setString(res);
            RETURN_SUCCESS(isTestMode, result, successTrace);
        }
    };
}

/**
 * @brief Tranform the int in `field` path in the base::Event `e` according to the
 * `op` definition and the `value` or the `refValue`
 *
 * @param definition The transformation definition. i.e :
 * +int_calculate/[+|-|*|/]/<val1|$ref1>/<.../valN|$refN>/
 * @param op The operator to use:
 * - `SUM`: Sum
 * - `SUB`: Subtract
 * - `MUL`: Multiply
 * - `DIV`: Divide
 * @return base::Expression
 */
MapOp opBuilderHelperIntTransformation(NumberOperator op,
                                       const std::vector<OpArg>& opArgs,
                                       const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    std::vector<std::function<int64_t(base::ConstEvent)>> getOperandFn {}; // Throws on error

    // Tracing messages
    const auto name = buildCtx->context().opName;
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};
    const std::string failureTrace2 {fmt::format(R"([{}] -> Failure: Reference not found or not an integer: )", name)};
    const std::string failureTrace3 = fmt::format(R"([{}] -> Failure: Parameter value makes division by zero: )", name);
    const std::string overflowFailureTrace =
        fmt::format(R"([{}] -> Failure: operation result in integer Overflown)", name);

    // Depending on rValue type we store the reference or the integer value, avoiding
    // iterating again through values inside lambda
    bool isFirstOperand = true;
    for (const auto& arg : opArgs)
    {
        int64_t rValue {};
        if (arg->isValue())
        {
            const auto& asValue = std::static_pointer_cast<Value>(arg);
            if (!asValue->value().isInt64())
            {
                throw std::runtime_error(
                    fmt::format("Expected 'int64_t' parameter but got type '{}'", asValue->value().typeName()));
            }

            rValue = asValue->value().getIntAsInt64().value();

            if (NumberOperator::DIV == op && !isFirstOperand
                && 0 == rValue) // Only the first value can be 0 and the result always will be 0
            {
                throw std::runtime_error("Division by zero is not allowed");
            }

            isFirstOperand = false;

            getOperandFn.emplace_back([rValue](base::ConstEvent) -> int64_t { return rValue; });
        }
        else
        {
            auto ref = std::static_pointer_cast<Reference>(arg);
            if (buildCtx->validator().hasField(ref->dotPath()))
            {
                auto sType = buildCtx->validator().getType(ref->dotPath());
                if (sType != schemf::Type::INTEGER && sType != schemf::Type::SHORT && sType != schemf::Type::LONG)
                {
                    throw std::runtime_error(fmt::format("Expected 'INTEGER', 'SHORT' or 'LONG' reference but got "
                                                         "reference '{}' of type '{}'",
                                                         ref->dotPath(),
                                                         schemf::typeToStr(sType)));
                }
            }

            getOperandFn.emplace_back(
                [ref, failureTrace2](base::ConstEvent event) -> int64_t
                {
                    auto resolvedRValue {event->getIntAsInt64(ref->jsonPath())};
                    if (!resolvedRValue.has_value())
                    {
                        throw std::runtime_error(failureTrace2 + ref->dotPath());
                    }

                    return resolvedRValue.value();
                });

            isFirstOperand = false;
        }
    }

    // Depending on the operator we return the correct function
    std::function<int64_t(int64_t l, int64_t r)> transformFunction;
    switch (op)
    {
        case NumberOperator::SUM:
            transformFunction = [overflowFailureTrace](int64_t l, int64_t r)
            {
                bool overflow = (r > 0) && (l > std::numeric_limits<int64_t>::max() - r);
                overflow = overflow || (r < 0) && (l < std::numeric_limits<int64_t>::min() - r);

                if (overflow)
                {
                    throw std::runtime_error(overflowFailureTrace);
                }

                return l + r;
            };
            break;
        case NumberOperator::SUB:
            transformFunction = [overflowFailureTrace](int64_t l, int64_t r)
            {
                bool overflow = (r < 0) && (l > std::numeric_limits<int64_t>::max() + r);
                overflow = overflow || (r > 0) && (l < std::numeric_limits<int64_t>::min() + r);

                if (overflow)
                {
                    throw std::runtime_error(overflowFailureTrace);
                }

                return l - r;
            };
            break;
        case NumberOperator::MUL:
            transformFunction = [overflowFailureTrace](int64_t l, int64_t r)
            {
                bool overflow = (l > 0) && (r > 0) && (l > std::numeric_limits<int64_t>::max() / r);
                overflow = overflow || (l < 0) && (r < 0) && (l < std::numeric_limits<int64_t>::max() / r);
                // Divide by l, not r: min() / -1 is itself an overflow and traps (SIGFPE)
                overflow = overflow || (l > 0) && (r < 0) && (r < std::numeric_limits<int64_t>::min() / l);
                overflow = overflow || (l < 0) && (r > 0) && (l < std::numeric_limits<int64_t>::min() / r);

                if (overflow)
                {
                    throw std::runtime_error(overflowFailureTrace);
                }
                return l * r;
            };
            break;
        case NumberOperator::DIV:
            transformFunction = [name, overflowFailureTrace](int64_t l, int64_t r)
            {
                if (0 == r)
                {
                    throw std::runtime_error(fmt::format(R"("{}" function: Division by zero)", name));
                }
                else if (std::numeric_limits<int64_t>::min() == l && -1 == r)
                {
                    // The quotient is max() + 1, and the division traps (SIGFPE)
                    throw std::runtime_error(overflowFailureTrace);
                }
                else
                {
                    return l / r;
                }
            };
            break;
        default: break;
    }

    if (getOperandFn.size() < 2)
    {
        throw std::runtime_error("Expected at least two operands");
    }

    // Function that implements the helper
    return [=, isTestMode = buildCtx->isTestMode(), getOperandFn = std::move(getOperandFn)](
               base::ConstEvent event) -> MapResult
    {
        int64_t res {};
        try
        {
            std::vector<int64_t> auxVector {};
            auto leftOp = getOperandFn[0](event);
            // Skip the first element
            for (size_t i = 1; i < getOperandFn.size(); i++)
            {
                auxVector.emplace_back(getOperandFn[i](event));
            }
            res = std::accumulate(auxVector.begin(), auxVector.end(), leftOp, transformFunction);
        }
        catch (const std::runtime_error& e)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, e.what());
        }

        json::Json result;
        result.setInt64(res);
        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

/**
 * @brief Tranform the number in `field` path in the base::Event `e` according to the
 * `op` definition and the `value` or the `refValue`
 *
 * @param definition The transformation definition. i.e :
 * +float_calculate/[+|-|*|/]/<val1|$ref1>/<.../valN|$refN>/
 * @param op The operator to use:
 * - `SUM`: Sum
 * - `SUB`: Subtract
 * - `MUL`: Multiply
 * - `DIV`: Divide
 * @return base::Expression
 */
MapOp opBuilderHelperFloatTransformation(NumberOperator op,
                                         const std::vector<OpArg>& opArgs,
                                         const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    std::vector<std::function<double(base::ConstEvent)>> getOperandFn {}; // Throws on error

    // Tracing messages
    const auto name = buildCtx->context().opName;
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};
    const std::string failureTrace2 {fmt::format(R"([{}] -> Failure: Reference not found or not a number: )", name)};
    const std::string failureTrace3 = fmt::format(R"([{}] -> Failure: Parameter value makes division by zero: )", name);
    const std::string overflowFailureTrace =
        fmt::format(R"([{}] -> Failure: operation result in float Overflown)", name);

    // Depending on rValue type we store the reference or the integer value, avoiding
    // iterating again through values inside lambda
    bool isFirstOperand = true;
    for (const auto& arg : opArgs)
    {
        double rValue {};
        if (arg->isValue())
        {
            const auto& asValue = std::static_pointer_cast<Value>(arg);
            if (const auto opNum = asValue->value().getIntAsInt64(); opNum.has_value())
            {
                rValue = static_cast<double>(opNum.value());
            }
            else if (const auto opNum = asValue->value().getDouble(); opNum.has_value())
            {
                rValue = opNum.value();
            }
            else
            {
                throw std::runtime_error(
                    fmt::format("Expected 'number' parameter but got type '{}'", asValue->value().typeName()));
            }

            if (NumberOperator::DIV == op && !isFirstOperand
                && 0 == rValue) // Only the first value can be 0 and the result always will be 0
            {
                throw std::runtime_error("Division by zero is not allowed");
            }

            isFirstOperand = false;

            getOperandFn.emplace_back([rValue](base::ConstEvent) -> double { return rValue; });
        }
        else
        {
            auto ref = std::static_pointer_cast<Reference>(arg);
            if (buildCtx->validator().hasField(ref->dotPath()))
            {
                auto sType = buildCtx->validator().getType(ref->dotPath());
                if (typeToJType(sType) != json::Json::Type::Number)
                {
                    throw std::runtime_error(fmt::format("Expected a number reference but got "
                                                         "reference '{}' of type '{}'",
                                                         ref->dotPath(),
                                                         schemf::typeToStr(sType)));
                }
            }

            getOperandFn.emplace_back(
                [ref, failureTrace2](base::ConstEvent event) -> double
                {
                    if (const auto opNum = event->getIntAsInt64(ref->jsonPath()); opNum.has_value())
                    {
                        return static_cast<double>(opNum.value());
                    }

                    if (const auto opNum = event->getDouble(ref->jsonPath()); opNum.has_value())
                    {
                        return opNum.value();
                    }

                    throw std::runtime_error(failureTrace2 + ref->dotPath());
                });

            isFirstOperand = false;
        }
    }

    // Depending on the operator we return the correct function
    std::function<double(double l, double r)> transformFunction;
    switch (op)
    {
        case NumberOperator::SUM:
            transformFunction = [overflowFailureTrace](double l, double r)
            {
                double result = l + r;
                if (std::isinf(result) || std::isnan(result))
                {
                    throw std::runtime_error(overflowFailureTrace);
                }
                return result;
            };
            break;
        case NumberOperator::SUB:
            transformFunction = [overflowFailureTrace](double l, double r)
            {
                double result = l - r;
                if (std::isinf(result) || std::isnan(result))
                {
                    throw std::runtime_error(overflowFailureTrace);
                }
                return result;
            };
            break;
        case NumberOperator::MUL:
            transformFunction = [overflowFailureTrace](double l, double r)
            {
                double result = l * r;
                if (std::isinf(result) || std::isnan(result))
                {
                    throw std::runtime_error(overflowFailureTrace);
                }
                return result;
            };
            break;
        case NumberOperator::DIV:
            transformFunction = [name, overflowFailureTrace](double l, double r)
            {
                if (0.0f == r)
                {
                    throw std::runtime_error(fmt::format(R"("{}" function: Division by zero)", name));
                }

                // A subnormal divisor passes the zero check and still overflows; a NaN operand propagates
                double result = l / r;
                if (std::isinf(result) || std::isnan(result))
                {
                    throw std::runtime_error(overflowFailureTrace);
                }
                return result;
            };
            break;
        default: break;
    }

    if (getOperandFn.size() < 2)
    {
        throw std::runtime_error("Expected at least two operands");
    }

    // Function that implements the helper
    return [=, isTestMode = buildCtx->isTestMode(), getOperandFn = std::move(getOperandFn)](
               base::ConstEvent event) -> MapResult
    {
        double res = 0.0;
        try
        {
            std::vector<double> auxVector {};
            double leftOp = getOperandFn[0](event);
            // Skip the first element
            for (size_t i = 1; i < getOperandFn.size(); i++)
            {
                auxVector.emplace_back(getOperandFn[i](event));
            }
            res = std::accumulate(auxVector.begin(), auxVector.end(), leftOp, transformFunction);
        }
        catch (const std::runtime_error& e)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, e.what());
        }

        json::Json result;
        result.setDouble(res);
        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

} // namespace

namespace builder::builders
{

//*************************************************
//*           String tranform                     *
//*************************************************

// field: +uppercase/value|$ref
MapOp opBuilderHelperStringUP(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    auto op = opBuilderHelperStringTransformation(opArgs, buildCtx, StringOperator::UP);
    return op;
}

// field: +lowercase/value|$ref
MapOp opBuilderHelperStringLO(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    auto op = opBuilderHelperStringTransformation(opArgs, buildCtx, StringOperator::LO);
    return op;
}

namespace
{

enum class TrimSide
{
    START,
    END,
    BOTH
};

/**
 * @brief Build the trim / trim_start / trim_end helpers: remove a set of characters (default: whitespace) from
 * the chosen side(s) of the target string, in place.
 */
TransformOp trimBuilder(const Reference& targetField,
                        const std::vector<OpArg>& opArgs,
                        const std::shared_ptr<const IBuildCtx>& buildCtx,
                        TrimSide side)
{
    // Check Allowed field
    const auto assetType = base::Name(buildCtx->context().assetName).parts().front();
    if (!buildCtx->allowedFields().check(assetType, targetField.dotPath()))
    {
        throw std::runtime_error(fmt::format("Field '{}' is not allowed", targetField.dotPath()));
    }

    // Assert expected number of parameters: the optional set of characters
    builder::builders::utils::assertSize(opArgs, 0, 1);

    std::string trimChars {" \t\n\r\f\v"};
    if (!opArgs.empty())
    {
        builder::builders::utils::assertValue(opArgs, 0);
        if (std::static_pointer_cast<Value>(opArgs[0])->value().getString(trimChars) != json::RetGet::Success)
        {
            throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'",
                                                 std::static_pointer_cast<Value>(opArgs[0])->value().typeName()));
        }
        if (trimChars.empty())
        {
            throw std::runtime_error("Expected parameter 1 to be a non-empty set of characters");
        }
    }

    // Format name for the tracer
    const auto name = buildCtx->context().opName;

    // Tracing messages
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};
    const std::string failureTrace1 {fmt::format(TRACE_TARGET_NOT_FOUND, name, targetField.dotPath())};
    const std::string failureTrace2 {fmt::format(TRACE_TARGET_TYPE_NOT_STRING, name, targetField.dotPath())};

    // Return Op
    return [=,
            isTestMode = buildCtx->isTestMode(),
            targetField = targetField.jsonPath(),
            targetFieldPP = json::PointerPath(targetField.jsonPath())](base::Event event) -> TransformResult
    {
        std::string strToTrim;
        if (auto ret = event->getString(strToTrim, targetFieldPP); ret != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, event, ret == json::RetGet::NotFound ? failureTrace1 : failureTrace2);
        }

        if (side != TrimSide::END)
        {
            const auto first = strToTrim.find_first_not_of(trimChars);
            strToTrim.erase(0, first == std::string::npos ? strToTrim.size() : first);
        }
        if (side != TrimSide::START)
        {
            const auto last = strToTrim.find_last_not_of(trimChars);
            strToTrim.erase(last == std::string::npos ? 0 : last + 1);
        }

        event->setString(strToTrim, targetField);

        RETURN_SUCCESS(isTestMode, event, successTrace);
    };
}

} // namespace

// field: trim(['chars'])
TransformOp opBuilderHelperStringTrim(const Reference& targetField,
                                      const std::vector<OpArg>& opArgs,
                                      const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return trimBuilder(targetField, opArgs, buildCtx, TrimSide::BOTH);
}

// field: trim_start(['chars'])
TransformOp opBuilderHelperStringTrimStart(const Reference& targetField,
                                           const std::vector<OpArg>& opArgs,
                                           const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return trimBuilder(targetField, opArgs, buildCtx, TrimSide::START);
}

// field: trim_end(['chars'])
TransformOp opBuilderHelperStringTrimEnd(const Reference& targetField,
                                         const std::vector<OpArg>& opArgs,
                                         const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return trimBuilder(targetField, opArgs, buildCtx, TrimSide::END);
}

// field: to_int($value[, 'truncate'|'round'])
MapOp opBuilderHelperToInt(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 1, 2);

    // Parameter type check
    builder::builders::utils::assertRef(opArgs, 0);

    // default operation
    auto op = NumCastOperator::TRUNCATE;

    if (opArgs.size() > 1)
    {
        builder::builders::utils::assertValue(opArgs, 1);

        if (!std::static_pointer_cast<Value>(opArgs[1])->value().isString())
        {
            throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'",
                                                 std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
        }

        std::string castOpStr;
        if (std::static_pointer_cast<Value>(opArgs[1])->value().getString(castOpStr) != json::RetGet::Success)
        {
            throw std::runtime_error(fmt::format("Failed to get the string value of parameter 2 got type '{}'",
                                                 std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
        }
        op = strToNumCastOp(castOpStr);
    }

    const auto ref = std::static_pointer_cast<Reference>(opArgs[0]);
    if (buildCtx->validator().hasField(ref->dotPath()))
    {
        auto sType = buildCtx->validator().getType(ref->dotPath());
        const auto jType = typeToJType(sType);
        if (jType != json::Json::Type::Number && jType != json::Json::Type::String)
        {
            throw std::runtime_error(
                fmt::format("Expected number or string reference but got reference '{}' of type '{}'",
                            ref->dotPath(),
                            schemf::typeToStr(sType)));
        }
    }

    // Format name for the tracer
    const auto name = buildCtx->context().opName;

    // Tracing messages
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};
    const std::string failureTrace1 {fmt::format(TRACE_REFERENCE_NOT_FOUND, name, ref->dotPath())};
    const std::string failureTrace2 {
        fmt::format("{} -> Reference '{}' is not a number or a numeric string", name, ref->dotPath())};
    const std::string failureTrace3 {
        fmt::format("{} -> Reference '{}' is a number outside the 64-bit integer range", name, ref->dotPath())};

    // Cast a floating point value with the selected mode; a value outside the int64 range is rejected
    const auto castDouble = [op](double value) -> std::optional<int64_t>
    {
        const double integral = op == NumCastOperator::TRUNCATE ? std::trunc(value) : std::round(value);
        if (!(integral >= -9223372036854775808.0 && integral < 9223372036854775808.0))
        {
            return std::nullopt;
        }
        return static_cast<int64_t>(integral);
    };

    // Parse a string holding a decimal integer or floating point number (the whole string must be the number)
    const auto parseString = [castDouble](std::string_view str) -> std::optional<int64_t>
    {
        if (str.empty() || str.find_first_not_of("0123456789+-.eE") != std::string_view::npos)
        {
            return std::nullopt;
        }

        // One leading '+' is accepted (std::from_chars does not take it); a second sign is not
        if (str.front() == '+')
        {
            str.remove_prefix(1);
            if (str.empty() || str.front() == '+' || str.front() == '-')
            {
                return std::nullopt;
            }
        }

        // Integer syntax: exact, and out of the int64 range is a failure, not a double
        if (str.find_first_of(".eE") == std::string_view::npos)
        {
            int64_t asInt {};
            const auto [intEnd, intErr] = std::from_chars(str.data(), str.data() + str.size(), asInt);
            if (intErr != std::errc() || intEnd != str.data() + str.size())
            {
                return std::nullopt;
            }
            return asInt;
        }

        const std::string copy {str};
        char* end = nullptr;
        errno = 0;
        const double asDouble = std::strtod(copy.c_str(), &end);
        if (end != copy.c_str() + copy.size() || errno == ERANGE || !std::isfinite(asDouble))
        {
            return std::nullopt;
        }

        return castDouble(asDouble);
    };

    return [failureTrace1,
            failureTrace2,
            failureTrace3,
            successTrace,
            castDouble,
            parseString,
            refPath = ref->jsonPath(),
            isTestMode = buildCtx->isTestMode()](base::ConstEvent event) -> MapResult
    {
        if (!event->exists(refPath))
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace1);
        }

        std::optional<int64_t> res;
        if (const auto asInt = event->getIntAsInt64(refPath); asInt.has_value())
        {
            res = asInt.value();
        }
        else if (const auto asDouble = event->getNumberAsDouble(refPath); asDouble.has_value())
        {
            res = castDouble(asDouble.value());
        }
        else
        {
            std::string_view str;
            if (event->getString(str, refPath) == json::RetGet::Success)
            {
                res = parseString(str);
            }
        }

        if (!res.has_value())
        {
            // A JSON number that reached this point is an integer or a double outside the int64 range
            if (event->isNumber(refPath))
            {
                RETURN_FAILURE(isTestMode, json::Json {}, failureTrace3);
            }
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace2);
        }

        json::Json result;
        result.setInt64(res.value());
        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

// field: to_bool($value)
MapOp opBuilderHelperToBool(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 1);

    // Parameter type check
    builder::builders::utils::assertRef(opArgs, 0);

    const auto ref = std::static_pointer_cast<Reference>(opArgs[0]);

    if (buildCtx->validator().hasField(ref->dotPath()))
    {
        auto sType = buildCtx->validator().getType(ref->dotPath());
        const auto jType = typeToJType(sType);
        if (jType != json::Json::Type::Number && jType != json::Json::Type::String
            && jType != json::Json::Type::Boolean)
        {
            throw std::runtime_error(
                fmt::format("Expected boolean, number or string reference but got reference '{}' of type '{}'",
                            ref->dotPath(),
                            schemf::typeToStr(sType)));
        }
    }

    // Format name for the tracer
    const auto name = buildCtx->context().opName;

    // Tracing messages
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};
    const std::string failureTrace1 {fmt::format(TRACE_REFERENCE_NOT_FOUND, name, ref->dotPath())};
    const std::string failureTrace2 {fmt::format(
        "{} -> Reference '{}' is not a boolean, a number or a 'true'/'false' string", name, ref->dotPath())};

    return [failureTrace1, failureTrace2, successTrace, refPath = ref->jsonPath(), isTestMode = buildCtx->isTestMode()](
               base::ConstEvent event) -> MapResult
    {
        if (!event->exists(refPath))
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace1);
        }

        std::optional<bool> value;
        if (const auto boolOpt = event->getBool(refPath); boolOpt.has_value())
        {
            value = boolOpt.value();
        }
        else if (const auto numOpt = event->getNumberAsDouble(refPath); numOpt.has_value())
        {
            value = numOpt.value() != 0.0;
        }
        else
        {
            std::string_view str;
            if (event->getString(str, refPath) == json::RetGet::Success)
            {
                const auto equalsIgnoreCase = [](std::string_view a, std::string_view b)
                {
                    return a.size() == b.size()
                           && std::equal(a.begin(),
                                         a.end(),
                                         b.begin(),
                                         [](unsigned char x, unsigned char y)
                                         { return std::tolower(x) == std::tolower(y); });
                };

                if (equalsIgnoreCase(str, "true"))
                {
                    value = true;
                }
                else if (equalsIgnoreCase(str, "false"))
                {
                    value = false;
                }
            }
        }

        if (!value.has_value())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace2);
        }

        json::Json result;
        result.setBool(value.value());
        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

// field: concat(value1, value2, ...) -> atleastOne is false: a missing reference fails the operation
// field: concat_any(value1, value2, ...) -> atleastOne is true: missing references are skipped; fails if no reference
// resolves (a literal never counts, and a call without any reference is a build error)
MapBuilder opBuilderHelperStringConcat(bool atleastOne)
{
    return [atleastOne](const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx) -> MapOp
    {
        // Assert expected number of parameters
        builder::builders::utils::assertSize(opArgs, 2, builder::builders::utils::MAX_OP_ARGS);

        // concat_any needs a reference that can resolve: a call made of literals only is a build error
        if (atleastOne
            && std::none_of(opArgs.begin(), opArgs.end(), [](const OpArg& arg) { return arg->isReference(); }))
        {
            throw std::runtime_error("Expected at least one reference argument; use 'concat' to join literals only");
        }

        for (const auto& arg : opArgs)
        {
            if (arg->isValue())
            {
                const auto& asValue = std::static_pointer_cast<Value>(arg);
                if (!asValue->value().isString() && !asValue->value().isNumber() && !asValue->value().isObject())
                {
                    throw std::runtime_error(fmt::format("Expected 'string/number/object' parameter but got type '{}'",
                                                         asValue->value().typeName()));
                }
            }
            else
            {
                auto ref = std::static_pointer_cast<Reference>(arg);
                if (buildCtx->validator().hasField(ref->dotPath()))
                {
                    auto jtype = buildCtx->validator().getJsonType(ref->dotPath());
                    if (jtype != json::Json::Type::String && jtype != json::Json::Type::Number
                        && jtype != json::Json::Type::Object)
                    {
                        throw std::runtime_error(
                            fmt::format("Expected 'string/number/object' reference but got reference '{}' of type '{}'",
                                        ref->dotPath(),
                                        json::Json::typeToStr(jtype)));
                    }
                }
            }
        }

        // Format name for the tracer
        const auto name = buildCtx->context().opName;

        // Tracing messages
        const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};

        const std::string failureTrace1 {fmt::format("{} -> Failure: ", name)};
        const std::string failureTrace2 {fmt::format("{} -> Failure: ", name)};

        // Return Op
        return [=, isTestMode = buildCtx->isTestMode()](base::ConstEvent event) -> MapResult
        {
            std::string result {};
            bool anyResolved {false};

            for (const auto& arg : opArgs)
            {
                if (arg->isReference())
                {
                    // Check path exists
                    std::string resolvedField {};
                    const auto& ref = std::static_pointer_cast<Reference>(arg)->jsonPath();

                    auto isExist = event->exists(ref);

                    if (!isExist)
                    {
                        if (!atleastOne)
                        {
                            RETURN_FAILURE(isTestMode,
                                           json::Json {},
                                           failureTrace1 + fmt::format("Reference '{}' not found", ref));
                        }

                        result.append(resolvedField);
                        continue;
                    }

                    anyResolved = true;

                    // Get field value
                    if (event->isString(ref))
                    {
                        event->getString(resolvedField, ref);
                    }
                    else if (event->isDouble(ref))
                    {
                        resolvedField = std::to_string(event->getDouble(ref).value());
                    }
                    else if (event->isInt(ref) || event->isInt64(ref))
                    {
                        resolvedField = std::to_string(event->getIntAsInt64(ref).value());
                    }
                    else if (event->isObject(ref))
                    {
                        resolvedField = event->str(ref).value();
                    }
                    else
                    {
                        RETURN_FAILURE(isTestMode,
                                       json::Json {},
                                       failureTrace2 + fmt::format("Parameter '{}' type cannot be handled", ref));
                    }

                    result.append(resolvedField);
                }
                else
                {
                    std::string value;
                    if (std::static_pointer_cast<Value>(arg)->value().isString())
                    {
                        std::static_pointer_cast<Value>(arg)->value().getString(value);
                    }
                    else
                    {
                        value = std::static_pointer_cast<Value>(arg)->value().str();
                    }
                    result.append(value);
                }
            }

            if (atleastOne && !anyResolved)
            {
                RETURN_FAILURE(isTestMode, json::Json {}, failureTrace1 + "No reference could be resolved");
            }

            json::Json resultJson;
            resultJson.setString(result);
            RETURN_SUCCESS(isTestMode, resultJson, successTrace);
        };
    };
}

// field: +join/$<array_reference1>/<separator>
MapOp opBuilderHelperStringFromArray(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 2);

    // Check Array reference parameter
    builder::builders::utils::assertRef(opArgs, 0);
    const auto arrayRef = *std::static_pointer_cast<Reference>(opArgs[0]);

    // Check separator parameter
    builder::builders::utils::assertValue(opArgs, 1);
    if (!std::static_pointer_cast<Value>(opArgs[1])->value().isString())
    {
        throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'",
                                             std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
    }
    std::string separator;
    if (std::static_pointer_cast<Value>(opArgs[1])->value().getString(separator) != json::RetGet::Success)
    {
        throw std::runtime_error(fmt::format("Failed to get the string value of parameter 2 got type '{}'",
                                             std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
    }

    if (buildCtx->validator().hasField(arrayRef.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(arrayRef.dotPath());
        if (jType != json::Json::Type::String)
        {
            throw std::runtime_error(
                fmt::format("Expected array of 'string' but got array of '{}'", json::Json::typeToStr(jType)));
        }
    }

    const std::string traceName = buildCtx->context().opName;

    // Tracing
    const std::string successTrace {fmt::format(TRACE_SUCCESS, traceName)};

    const std::string failureTrace1 {
        fmt::format("[{}] -> Failure: Array member from '{}' should be a string", traceName, arrayRef.dotPath())};
    const std::string failureTrace2 {fmt::format(TRACE_REFERENCE_NOT_FOUND, traceName, arrayRef.dotPath())};
    const std::string failureTrace3 {fmt::format(TRACE_REFERENCE_TYPE_IS_NOT, "array", traceName, arrayRef.dotPath())};

    // Return Op
    return
        [=, isTestMode = buildCtx->isTestMode(), arrayName = arrayRef.jsonPath()](base::ConstEvent event) -> MapResult
    {
        // Check if reference exists
        if (!event->exists(arrayName))
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace2);
        }

        // Getting array field, must be a reference
        const auto stringJsonArray = event->getArray(arrayName);
        if (!stringJsonArray.has_value())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace3);
        }

        std::vector<std::string> stringArray;
        for (const auto& s_param : stringJsonArray.value())
        {
            if (s_param.isString())
            {
                std::string strVal;
                s_param.getString(strVal);
                stringArray.emplace_back(std::move(strVal));
            }
            else
            {
                RETURN_FAILURE(isTestMode, json::Json {}, failureTrace1);
            }
        }

        // accumulated concation without trailing indexes
        const std::string composedValueString {base::utils::string::join(stringArray, separator)};

        json::Json result;
        result.setString(composedValueString);

        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

namespace
{
constexpr auto DECODE_BASE16_QUOTED_MODE = "quoted";

/**
 * @brief Decode one value in the 'quoted' mode of decode_hex (auditd EXECVE arguments).
 *
 * auditd writes an argument between double quotes unless it contains a double quote, a byte below 0x21 or above 0x7E;
 * then it writes the bytes in upper-case hexadecimal without quotes. So a quoted value is text and only an unquoted
 * value can be hexadecimal.
 *
 * @param value Raw value, quotes included.
 * @return std::string The text between the quotes for a quoted value; the decoded UTF-8 text for an unquoted value of
 * upper-case hexadecimal digits that decodes to valid UTF-8; the value unchanged otherwise.
 */
std::string decodeQuotedValue(std::string_view value)
{
    if (value.size() >= 2 && value.front() == '"' && value.back() == '"')
    {
        return std::string(value.substr(1, value.size() - 2));
    }

    if (!value.empty())
    {
        if (auto decoded = base::utils::string::hexToUtf8(value, true))
        {
            return std::move(decoded.value());
        }
    }

    return std::string(value);
}
} // namespace

// field: decode_hex($<hex_reference>[, 'quoted'])
// Without the mode the reference must be a string of hexadecimal digits that decodes to ASCII.
// With the 'quoted' mode the reference can be a string or an array, and each value is decoded by its quoting
// (see decodeQuotedValue); the operation does not fail on the values.
MapOp opBuilderHelperStringFromHexa(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 1, 2);
    // Parameter type check
    builder::builders::utils::assertRef(opArgs, 0);

    bool quotedMode = false;
    if (opArgs.size() == 2)
    {
        builder::builders::utils::assertValue(opArgs, 1);
        const auto& modeValue = std::static_pointer_cast<Value>(opArgs[1])->value();
        std::string mode;
        if (modeValue.getString(mode) != json::RetGet::Success || mode != DECODE_BASE16_QUOTED_MODE)
        {
            throw std::runtime_error(
                fmt::format("Expected the mode '{}' but got '{}'", DECODE_BASE16_QUOTED_MODE, modeValue.str()));
        }
        quotedMode = true;
    }

    const auto hexRef = *std::static_pointer_cast<Reference>(opArgs[0]);
    if (buildCtx->validator().hasField(hexRef.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(hexRef.dotPath());
        if (jType != json::Json::Type::String)
        {
            throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                 hexRef.dotPath(),
                                                 json::Json::typeToStr(jType)));
        }
    }

    const std::string traceName = buildCtx->context().opName;

    // Tracing
    const std::string successTrace {fmt::format(TRACE_SUCCESS, traceName)};

    const std::string failureTrace1 {fmt::format(TRACE_REFERENCE_NOT_FOUND, traceName, hexRef.dotPath())};
    const std::string failureTrace2 {
        quotedMode ? fmt::format("[{}] -> Failure: Parameter '{}' type is neither string nor array",
                                 traceName,
                                 hexRef.dotPath())
                   : fmt::format(TRACE_REFERENCE_TYPE_IS_NOT, traceName, hexRef.dotPath()) + "string"};
    const std::string failureTrace3 {
        fmt::format("[{}] -> Failure: Hexa string has not an even quantity of digits", traceName)};
    const std::string failureTrace4 {
        fmt::format("[{}] -> Failure: Hexa string has a non hexadecimal digit or a non ASCII byte", traceName)};

    // Return Op
    return [=,
            isTestMode = buildCtx->isTestMode(),
            sourceField = hexRef.jsonPath(),
            sourceFieldPP = json::PointerPath(hexRef.jsonPath())](base::ConstEvent event) -> MapResult
    {
        std::string_view strHex;
        const auto ret = event->getString(strHex, sourceFieldPP);
        if (ret == json::RetGet::NotFound)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace1);
        }

        if (quotedMode)
        {
            json::Json result;
            if (ret == json::RetGet::Success)
            {
                result.setString(decodeQuotedValue(strHex));
                RETURN_SUCCESS(isTestMode, result, successTrace);
            }

            auto elements = event->getArray(sourceField);
            if (!elements)
            {
                RETURN_FAILURE(isTestMode, json::Json {}, failureTrace2);
            }

            // Each string element is decoded by its quoting; any other element is copied unchanged
            result.setArray();
            for (const auto& element : elements.value())
            {
                std::string_view strElement;
                if (element.getString(strElement) == json::RetGet::Success)
                {
                    result.appendString(decodeQuotedValue(strElement));
                }
                else
                {
                    result.appendJson(element);
                }
            }

            RETURN_SUCCESS(isTestMode, result, successTrace);
        }

        if (ret != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace2);
        }

        if (strHex.length() % 2 != 0)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace3);
        }

        auto strASCII = base::utils::string::hexToAscii(strHex);
        if (!strASCII)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace4);
        }

        json::Json result;
        result.setString(strASCII.value());

        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

// field: +hex_to_int/$ref
MapOp opBuilderHelperHexToNumber(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 1);
    // Check Array reference parameter
    builder::builders::utils::assertRef(opArgs);

    const auto hexRef = *std::static_pointer_cast<Reference>(opArgs[0]);
    if (buildCtx->validator().hasField(hexRef.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(hexRef.dotPath());
        if (jType != json::Json::Type::String)
        {
            throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                 hexRef.dotPath(),
                                                 json::Json::typeToStr(jType)));
        }
    }

    const std::string traceName = buildCtx->context().opName;

    // Tracing
    const std::string successTrace {fmt::format(TRACE_SUCCESS, traceName)};

    const std::string failureTrace1 {fmt::format(TRACE_REFERENCE_NOT_FOUND, traceName, hexRef.dotPath())};
    const std::string failureTrace2 {fmt::format(TRACE_REFERENCE_TYPE_IS_NOT, "string", traceName, hexRef.dotPath())};
    const std::string failureTrace3 {fmt::format("[{}] -> Failure: ", traceName)};

    // Return Op
    return [=,
            isTestMode = buildCtx->isTestMode(),
            sourceField = hexRef.jsonPath(),
            sourceFieldPP = json::PointerPath(hexRef.jsonPath())](base::ConstEvent event) -> MapResult
    {
        std::string refStrHEX;
        if (auto ret = event->getString(refStrHEX, sourceFieldPP); ret != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, ret == json::RetGet::NotFound ? failureTrace1 : failureTrace2);
        }
        std::stringstream ss;
        ss << refStrHEX;
        std::int64_t result;
        ss >> std::hex >> result;
        if (ss.fail() || !ss.eof())
        {
            RETURN_FAILURE(isTestMode,
                           json::Json {},
                           failureTrace3 + fmt::format("String '{}' is not a hexadecimal value", refStrHEX));
        }

        json::Json resultJson;
        resultJson.setInt64(result);
        RETURN_SUCCESS(isTestMode, resultJson, successTrace);
    };
}

// field: +iana_protocol_number/$<protocol_name_reference>
MapOp opBuilderHelperIanaProtocolNameToNumber(const std::vector<OpArg>& opArgs,
                                              const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Exactly one argument: must be a reference to a JSON string.
    builder::builders::utils::assertSize(opArgs, 1);
    builder::builders::utils::assertRef(opArgs, 0);

    const auto ref = *std::static_pointer_cast<Reference>(opArgs[0]);

    if (buildCtx->validator().hasField(ref.dotPath()))
    {
        const auto jType = buildCtx->validator().getJsonType(ref.dotPath());
        if (jType != json::Json::Type::String)
        {
            throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                 ref.dotPath(),
                                                 json::Json::typeToStr(jType)));
        }
    }
    const std::string name = buildCtx->context().opName;
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};
    const std::string failureMissingOrNotString {
        fmt::format("{} -> Reference '{}' is missing or not a string", name, ref.dotPath())};

    const json::PointerPath sourcePath(ref.jsonPath());

    return [sourcePath, name, successTrace, failureMissingOrNotString, isTestMode = buildCtx->isTestMode()](
               base::ConstEvent event) -> MapResult
    {
        // returns failure if missing or not a string
        std::string s;
        if (event->getString(s, sourcePath) != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureMissingOrNotString);
        }

        // Strict IANA lookup
        if (auto code = ::utils::ip::ianaProtocolNameToNumber(s))
        {
            json::Json out;
            out.setString(std::to_string(static_cast<unsigned>(*code)));
            RETURN_SUCCESS(isTestMode, out, successTrace);
        }

        const std::string failureUnknown = fmt::format("[{}] -> Failure: Unknown IANA protocol name '{}'", name, s);
        RETURN_FAILURE(isTestMode, json::Json {}, failureUnknown);
    };
}

// field: +iana_protocol_name/$<protocol_number_reference>
MapOp opBuilderHelperIanaProtocolNumberToName(const std::vector<OpArg>& opArgs,
                                              const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    builder::builders::utils::assertSize(opArgs, 1);
    builder::builders::utils::assertRef(opArgs, 0);

    const auto ref = *std::static_pointer_cast<Reference>(opArgs[0]);

    if (buildCtx->validator().hasField(ref.dotPath()))
    {
        const auto jType = buildCtx->validator().getJsonType(ref.dotPath());
        if (jType != json::Json::Type::Number && jType != json::Json::Type::String)
        {
            throw std::runtime_error(
                fmt::format("Expected 'number|string' reference but got reference '{}' of type '{}'",
                            ref.dotPath(),
                            json::Json::typeToStr(jType)));
        }
    }

    const std::string name = buildCtx->context().opName;
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};
    const std::string failureMissingOrNotNumOrStr {
        fmt::format("{} -> Reference '{}' is missing or not a number/string", name, ref.dotPath())};
    const std::string failureNotIntegerOrRange {
        fmt::format("{} -> Protocol number must be an integer in [0,255]", name)};

    const auto sourcePath = ref.jsonPath();

    return [sourcePath,
            name,
            successTrace,
            failureMissingOrNotNumOrStr,
            failureNotIntegerOrRange,
            isTestMode = buildCtx->isTestMode()](base::ConstEvent event) -> MapResult
    {
        if (const auto intOpt = event->getIntAsInt64(sourcePath))
        {
            const auto v = *intOpt;
            if (v < 0 || v > 255)
            {
                RETURN_FAILURE(isTestMode, json::Json {}, failureNotIntegerOrRange);
            }

            const auto code = static_cast<uint8_t>(v);
            if (auto nameOpt = ::utils::ip::ianaProtocolNumberToName(code))
            {
                json::Json out;
                out.setString(std::string {nameOpt->data(), nameOpt->size()});
                RETURN_SUCCESS(isTestMode, out, successTrace);
            }

            const std::string failureUnknown = fmt::format(
                "[{}] -> Failure: Unknown/unassigned IANA protocol number '{}'", name, static_cast<int>(code));
            RETURN_FAILURE(isTestMode, json::Json {}, failureUnknown);
        }

        std::string s;
        if (event->getString(s, sourcePath) == json::RetGet::Success)
        {
            int64_t parsed = 0;
            const char* first = s.data();
            const char* last = s.data() + s.size();
            std::from_chars_result res = std::from_chars(first, last, parsed, 10);
            const bool ok = (res.ec == std::errc {} && res.ptr == last);
            if (!ok || parsed < 0 || parsed > 255)
            {
                RETURN_FAILURE(isTestMode, json::Json {}, failureNotIntegerOrRange);
            }

            const auto code = static_cast<uint8_t>(parsed);
            if (auto nameOpt = ::utils::ip::ianaProtocolNumberToName(code))
            {
                json::Json out;
                out.setString(std::string {nameOpt->data(), nameOpt->size()});
                RETURN_SUCCESS(isTestMode, out, successTrace);
            }

            const std::string failureUnknown = fmt::format(
                "[{}] -> Failure: Unknown/unassigned IANA protocol number '{}'", name, static_cast<int>(code));
            RETURN_FAILURE(isTestMode, json::Json {}, failureUnknown);
        }

        RETURN_FAILURE(isTestMode, json::Json {}, failureMissingOrNotNumOrStr);
    };
}

// field: array_to_object($array, 'key_path', 'value_path', ['raw_keys'])
MapOp opBuilderHelperArrayObjToMapkv(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    builder::builders::utils::assertSize(opArgs, 3, 4);
    builder::builders::utils::assertRef(opArgs, 0);

    const auto arrayRef = *std::static_pointer_cast<Reference>(opArgs[0]);

    if (buildCtx->validator().hasField(arrayRef.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(arrayRef.dotPath());
        if (jType != json::Json::Type::Object)
        {
            throw std::runtime_error(
                fmt::format("Expected array of 'object' but got array of '{}'", json::Json::typeToStr(jType)));
        }
    }

    builder::builders::utils::assertValue(opArgs, 1);
    const auto keyValue = std::static_pointer_cast<Value>(opArgs[1])->value();
    if (!keyValue.isString())
    {
        throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'", keyValue.typeName()));
    }

    std::string keyName;
    if (keyValue.getString(keyName) != json::RetGet::Success)
    {
        throw std::runtime_error(
            fmt::format("Failed to get the string value of parameter 2 got type '{}'", keyValue.typeName()));
    }

    if (keyName.empty())
    {
        throw std::runtime_error("Key path cannot be an empty string");
    }
    if (keyName.front() == '/')
    {
        throw std::runtime_error("Key path must be a dot path: a JSON pointer starting with '/' is not accepted");
    }
    const auto keyPointer = json::Json::formatJsonPath(keyName);

    builder::builders::utils::assertValue(opArgs, 2);
    const auto fieldValueJson = std::static_pointer_cast<Value>(opArgs[2])->value();
    if (!fieldValueJson.isString())
    {
        throw std::runtime_error(
            fmt::format("Expected 'string' parameter but got type '{}'", fieldValueJson.typeName()));
    }
    std::string fieldValue;
    if (fieldValueJson.getString(fieldValue) != json::RetGet::Success)
    {
        throw std::runtime_error(
            fmt::format("Failed to get the string value of parameter 3 got type '{}'", fieldValueJson.typeName()));
    }
    if (fieldValue.empty())
    {
        throw std::runtime_error("Value path cannot be an empty string");
    }
    if (fieldValue.front() == '/')
    {
        throw std::runtime_error("Value path must be a dot path: a JSON pointer starting with '/' is not accepted");
    }
    const auto valuePointer = json::Json::formatJsonPath(fieldValue);

    // Optional 'raw_keys' mode: keep the keys verbatim instead of normalizing them to lowercase snake_case
    bool skipSerializer = false;
    if (opArgs.size() == 4)
    {
        builder::builders::utils::assertValue(opArgs, 3);
        std::string mode;
        if (std::static_pointer_cast<Value>(opArgs[3])->value().getString(mode) != json::RetGet::Success
            || mode != "raw_keys")
        {
            throw std::runtime_error(
                fmt::format("Expected the literal 'raw_keys' as parameter 4 but got {}", opArgs[3]->str()));
        }
        skipSerializer = true;
    }

    const auto normalizeStr = [](std::string_view in) -> std::string
    {
        std::string out;
        out.reserve(in.size());
        bool lastUnderscore = false;

        auto push_underscore = [&]()
        {
            if (!out.empty() && !lastUnderscore)
            {
                out.push_back('_');
                lastUnderscore = true;
            }
        };

        for (unsigned char c : std::string(in))
        {
            if (c >= 'A' && c <= 'Z')
            {
                c = static_cast<unsigned char>(c + 32);
            }

            if (std::isalnum(c) || c == '_')
            {
                if (c == '_')
                {
                    if (!out.empty() && !lastUnderscore)
                    {
                        out.push_back('_');
                        lastUnderscore = true;
                    }
                }
                else
                {
                    out.push_back(static_cast<char>(c));
                    lastUnderscore = false;
                }
                continue;
            }

            if (c == ' ' || c == '/' || c == '.' || c == '-' || c == '\\' || c == ':')
            {
                push_underscore();
            }
        }

        if (!out.empty() && out.back() == '_')
        {
            out.pop_back();
        }

        return out;
    };

    const std::string traceName = buildCtx->context().opName;
    const std::string successTrace {fmt::format(TRACE_SUCCESS, traceName)};
    const std::string failureArrNotFound = fmt::format(TRACE_REFERENCE_NOT_FOUND, traceName, arrayRef.dotPath());
    const std::string failureTrace = fmt::format("[{}] -> Failure: Result map is empty", traceName);

    return [normalizeStr,
            keyNamePP = json::PointerPath(keyPointer),
            valuePointer,
            skipSerializer,
            traceName,
            successTrace,
            failureArrNotFound,
            failureTrace,
            isTestMode = buildCtx->isTestMode(),
            arrayPath = arrayRef.jsonPath()](base::ConstEvent event) -> MapResult
    {
        const auto arrayOpt = event->getArray(arrayPath);
        if (!arrayOpt.has_value())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureArrNotFound);
        }

        json::Json result;
        result.setObject();
        // One writer for the whole result: it indexes the object once it has many members
        json::PathWriter writer(result);

        size_t inserts {0};

        try
        {
            for (const auto& element : arrayOpt.value())
            {
                if (!element.isObject())
                {
                    continue;
                }

                std::string keyStr;
                if (element.getString(keyStr, keyNamePP) != json::RetGet::Success || keyStr.empty())
                {
                    continue;
                }

                const auto valueOpt = valuePointer.empty() ? element.getJson() : element.getJson(valuePointer);
                if (!valueOpt.has_value())
                {
                    continue;
                }

                const std::string normalizedKey = skipSerializer ? keyStr : normalizeStr(std::string_view {keyStr});
                if (normalizedKey.empty())
                {
                    continue;
                }

                const std::string basePath = json::Json::formatJsonPath(normalizedKey, /*skipDot=*/true);

                writer.set(basePath, valueOpt.value());
                ++inserts;
            }
        }
        catch (const std::exception& e)
        {
            RETURN_FAILURE(isTestMode,
                           json::Json {},
                           fmt::format("[{}] -> Failure: Failed to build object from array: {}", traceName, e.what()));
        }

        if (inserts == 0)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace);
        }

        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

// field: array_to_object_changes($array, 'key_path', 'new_value_path', 'old_value_path', ['raw_keys'])
MapOp opBuilderHelperArrayExtractKeyObj(const std::vector<OpArg>& opArgs,
                                        const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    builder::builders::utils::assertSize(opArgs, 4, 5);
    builder::builders::utils::assertRef(opArgs, 0);

    const auto arrayRef = *std::static_pointer_cast<Reference>(opArgs[0]);

    if (buildCtx->validator().hasField(arrayRef.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(arrayRef.dotPath());
        if (jType != json::Json::Type::Object)
        {
            throw std::runtime_error(
                fmt::format("Expected array of 'object' but got array of '{}'", json::Json::typeToStr(jType)));
        }
    }

    builder::builders::utils::assertValue(opArgs, 1);
    const auto keyValue = std::static_pointer_cast<Value>(opArgs[1])->value();
    if (!keyValue.isString())
    {
        throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'", keyValue.typeName()));
    }
    std::string keyName;
    if (keyValue.getString(keyName) != json::RetGet::Success)
    {
        throw std::runtime_error(
            fmt::format("Failed to get the string value of parameter 2 got type '{}'", keyValue.typeName()));
    }
    if (keyName.empty())
    {
        throw std::runtime_error("Key path cannot be an empty string");
    }
    if (keyName.front() == '/')
    {
        throw std::runtime_error("Key path must be a dot path: a JSON pointer starting with '/' is not accepted");
    }
    const auto keyPointer = json::Json::formatJsonPath(keyName);

    builder::builders::utils::assertValue(opArgs, 2);
    const auto newValueJson = std::static_pointer_cast<Value>(opArgs[2])->value();
    if (!newValueJson.isString())
    {
        throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'", newValueJson.typeName()));
    }
    std::string newValuePath;
    if (newValueJson.getString(newValuePath) != json::RetGet::Success)
    {
        throw std::runtime_error(
            fmt::format("Failed to get the string value of parameter 3 got type '{}'", newValueJson.typeName()));
    }
    if (newValuePath.empty())
    {
        throw std::runtime_error("New value path cannot be an empty string");
    }
    if (newValuePath.front() == '/')
    {
        throw std::runtime_error("New value path must be a dot path: a JSON pointer starting with '/' is not accepted");
    }
    const auto newValuePointer = json::Json::formatJsonPath(newValuePath);

    builder::builders::utils::assertValue(opArgs, 3);
    const auto oldValueJson = std::static_pointer_cast<Value>(opArgs[3])->value();
    if (!oldValueJson.isString())
    {
        throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'", oldValueJson.typeName()));
    }
    std::string oldValuePath;
    if (oldValueJson.getString(oldValuePath) != json::RetGet::Success)
    {
        throw std::runtime_error(
            fmt::format("Failed to get the string value of parameter 4 got type '{}'", oldValueJson.typeName()));
    }
    if (oldValuePath.empty())
    {
        throw std::runtime_error("Old value path cannot be an empty string");
    }
    if (oldValuePath.front() == '/')
    {
        throw std::runtime_error("Old value path must be a dot path: a JSON pointer starting with '/' is not accepted");
    }
    const auto oldValuePointer = json::Json::formatJsonPath(oldValuePath);

    // Optional 'raw_keys' mode: keep the keys verbatim instead of normalizing them to lowercase snake_case
    bool skipSerializer = false;
    if (opArgs.size() == 5)
    {
        builder::builders::utils::assertValue(opArgs, 4);
        std::string mode;
        if (std::static_pointer_cast<Value>(opArgs[4])->value().getString(mode) != json::RetGet::Success
            || mode != "raw_keys")
        {
            throw std::runtime_error(
                fmt::format("Expected the literal 'raw_keys' as parameter 5 but got {}", opArgs[4]->str()));
        }
        skipSerializer = true;
    }

    const auto normalizeStr = [](std::string_view in) -> std::string
    {
        std::string out;
        out.reserve(in.size());
        bool lastUnderscore = false;

        auto push_underscore = [&]()
        {
            if (!out.empty() && !lastUnderscore)
            {
                out.push_back('_');
                lastUnderscore = true;
            }
        };

        for (unsigned char c : std::string(in))
        {
            if (c >= 'A' && c <= 'Z')
            {
                c = static_cast<unsigned char>(c + 32);
            }

            if (std::isalnum(c) || c == '_')
            {
                if (c == '_')
                {
                    if (!out.empty() && !lastUnderscore)
                    {
                        out.push_back('_');
                        lastUnderscore = true;
                    }
                }
                else
                {
                    out.push_back(static_cast<char>(c));
                    lastUnderscore = false;
                }
                continue;
            }

            if (c == ' ' || c == '/' || c == '.' || c == '-' || c == '\\' || c == ':')
            {
                push_underscore();
            }
        }

        if (!out.empty() && out.back() == '_')
        {
            out.pop_back();
        }

        return out;
    };

    const std::string traceName = buildCtx->context().opName;
    const std::string successTrace {fmt::format(TRACE_SUCCESS, traceName)};
    const std::string failureArrNotFound = fmt::format(TRACE_REFERENCE_NOT_FOUND, traceName, arrayRef.dotPath());
    const std::string failureTrace = fmt::format("[{}] -> Failure: Result map is empty", traceName);

    return [normalizeStr,
            keyNamePP = json::PointerPath(keyPointer),
            newValuePointer,
            oldValuePointer,
            skipSerializer,
            traceName,
            successTrace,
            failureArrNotFound,
            failureTrace,
            isTestMode = buildCtx->isTestMode(),
            arrayPath = arrayRef.jsonPath()](base::ConstEvent event) -> MapResult
    {
        const auto arrayOpt = event->getArray(arrayPath);
        if (!arrayOpt.has_value())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureArrNotFound);
        }

        json::Json result;
        result.setObject();
        // One writer for the whole result: it indexes the object once it has many members
        json::PathWriter writer(result);

        size_t inserts {0};

        try
        {
            for (const auto& element : arrayOpt.value())
            {
                if (!element.isObject())
                {
                    continue;
                }

                std::string keyStr;
                if (element.getString(keyStr, keyNamePP) != json::RetGet::Success || keyStr.empty())
                {
                    continue;
                }

                const auto newValueOpt = newValuePointer.empty() ? element.getJson() : element.getJson(newValuePointer);
                if (!newValueOpt.has_value())
                {
                    continue;
                }

                const auto oldValueOpt = oldValuePointer.empty() ? element.getJson() : element.getJson(oldValuePointer);

                const std::string normalizedKey = skipSerializer ? keyStr : normalizeStr(std::string_view {keyStr});
                if (normalizedKey.empty())
                {
                    continue;
                }

                const std::string basePath = json::Json::formatJsonPath(normalizedKey, /*skipDot=*/true);

                const auto setValue = [&](std::string_view relPath, const json::Json& value)
                {
                    if (relPath.empty())
                    {
                        writer.set(basePath, value);
                    }
                    else
                    {
                        writer.set(fmt::format("{}{}", basePath, relPath), value);
                    }
                };

                setValue(newValuePointer, newValueOpt.value());
                if (oldValueOpt.has_value())
                {
                    std::string oldValStr;
                    bool skipOld = oldValueOpt->isString() && oldValueOpt->getString(oldValStr) == json::RetGet::Success
                                   && base::utils::string::trim(oldValStr).empty();
                    if (!skipOld)
                    {
                        setValue(oldValuePointer, *oldValueOpt);
                    }
                }

                ++inserts;
            }
        }
        catch (const std::exception& e)
        {
            RETURN_FAILURE(isTestMode,
                           json::Json {},
                           fmt::format("[{}] -> Failure: Failed to build object from array: {}", traceName, e.what()));
        }

        if (inserts == 0)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace);
        }

        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

// field: +replace/substring/new_substring
TransformOp opBuilderHelperStringReplace(const Reference& targetField,
                                         const std::vector<OpArg>& opArgs,
                                         const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Check Allowed field
    const auto assetType = base::Name(buildCtx->context().assetName).parts().front();
    if (!buildCtx->allowedFields().check(assetType, targetField.dotPath()))
    {
        throw std::runtime_error(fmt::format("Field '{}' is not allowed", targetField.dotPath()));
    }

    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 2);
    builder::builders::utils::assertValue(opArgs);
    for (const auto& arg : opArgs)
    {
        if (arg->isValue())
        {
            const auto& asValue = std::static_pointer_cast<Value>(arg);
            if (!asValue->value().isString())
            {
                throw std::runtime_error(
                    fmt::format("Expected 'string' parameter but got type '{}'", asValue->value().typeName()));
            }
        }
    }

    // Get values
    std::string oldSubstr;
    if (std::static_pointer_cast<Value>(opArgs[0])->value().getString(oldSubstr) != json::RetGet::Success)
    {
        throw std::runtime_error(fmt::format("Failed to get the string value of parameter 1 got type '{}'",
                                             std::static_pointer_cast<Value>(opArgs[0])->value().typeName()));
    }

    if (oldSubstr.empty())
    {
        throw std::runtime_error("First argument cannot be an empty string");
    }

    std::string newSubstr;
    if (std::static_pointer_cast<Value>(opArgs[1])->value().getString(newSubstr) != json::RetGet::Success)
    {
        throw std::runtime_error(fmt::format("Failed to get the string value of parameter 2 got type '{}'",
                                             std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
    }

    // Format name for the tracer
    const auto name = buildCtx->context().opName;

    // Tracing messages
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};

    const std::string failureTrace1 {fmt::format(TRACE_TARGET_NOT_FOUND, name, targetField.dotPath())};
    const std::string failureTrace2 {fmt::format(TRACE_TARGET_TYPE_NOT_STRING, name, targetField.dotPath())};

    // Return Op
    return [=,
            isTestMode = buildCtx->isTestMode(),
            targetField = targetField.jsonPath(),
            targetFieldPP = json::PointerPath(targetField.jsonPath())](base::Event event) -> TransformResult
    {
        if (!event->exists(targetField))
        {
            RETURN_FAILURE(isTestMode, event, failureTrace1);
        }

        // Get field value
        std::string newString;
        if (event->getString(newString, targetFieldPP) != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, event, failureTrace2);
        }

        // Build the result in one pass: non-overlapping matches, left to right; the inserted text is not rescanned.
        std::size_t pos = newString.find(oldSubstr);
        if (pos != std::string::npos)
        {
            std::string replaced;
            replaced.reserve(newString.size()); // grows at most geometrically when |new| > |old|
            std::size_t from = 0;
            for (; pos != std::string::npos; pos = newString.find(oldSubstr, from))
            {
                replaced.append(newString, from, pos - from);
                replaced.append(newSubstr);
                from = pos + oldSubstr.size();
            }
            replaced.append(newString, from, std::string::npos);
            newString = std::move(replaced);
        }

        event->setString(newString, targetField);

        RETURN_SUCCESS(isTestMode, event, successTrace);
    };
}

//*************************************************
//*           Int tranform                        *
//*************************************************

// field: to_string($value)
MapOp opBuilderHelperNumberToString(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 1);
    builder::builders::utils::assertRef(opArgs);
    const auto name = buildCtx->context().opName;

    auto& arg = opArgs[0];
    auto reference = std::static_pointer_cast<Reference>(opArgs[0]);

    // Tracing messages
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};
    const std::string failureTrace2 {
        fmt::format(R"([{}] -> Failure: Reference '{}' not found: )", name, reference->dotPath())};
    const std::string failureTrace3 {
        fmt::format(R"([{}] -> Failure: Parameter is not a number, a boolean or a string: )", name)};

    // Function that implements the helper
    return [successTrace,
            failureTrace2,
            failureTrace3,
            reference = reference->jsonPath(),
            isTestMode = buildCtx->isTestMode()](base::ConstEvent event) -> MapResult
    {
        std::string valueConverted;
        if (event->isInt64(reference) || event->isInt(reference))
        {
            valueConverted = std::to_string(event->getIntAsInt64(reference).value());
        }
        else if (event->isDouble(reference))
        {
            valueConverted = std::to_string(event->getDouble(reference).value());
        }
        else if (event->isFloat(reference))
        {
            valueConverted = std::to_string(event->getFloat(reference).value());
        }
        else if (event->isBool(reference))
        {
            valueConverted = event->getBool(reference).value() ? "true" : "false";
        }
        else if (event->getString(valueConverted, reference) == json::RetGet::Success)
        {
            // A string is mapped as it is
        }
        else
        {
            RETURN_FAILURE(isTestMode,
                           json::Json(),
                           (!event->exists(reference)) ? (failureTrace2 + reference) : (failureTrace3 + reference));
        }

        json::Json result;
        result.setString(valueConverted);
        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

// field: +int_calculate/[+|-|*|/]/<val1|$ref1>/.../<valN|$refN>
// field: +float_calculate/[+|-|*|/]/<val1|$ref1>/.../<valN|$refN>
MapBuilder getOpBuilderHelperCalc(bool intCalc)
{
    return [intCalc](const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx) -> MapOp
    {
        // Assert expected number of parameters
        builder::builders::utils::assertSize(opArgs, 2, builder::builders::utils::MAX_OP_ARGS);
        // Parameter type check
        builder::builders::utils::assertValue(opArgs, 0);
        if (!std::static_pointer_cast<Value>(opArgs[0])->value().isString())
        {
            throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'",
                                                 std::static_pointer_cast<Value>(opArgs[0])->value().typeName()));
        }

        std::string opStr;
        if (std::static_pointer_cast<Value>(opArgs[0])->value().getString(opStr) != json::RetGet::Success)
        {
            throw std::runtime_error(fmt::format("Failed to get the string value of parameter 1 got type '{}'",
                                                 std::static_pointer_cast<Value>(opArgs[0])->value().typeName()));
        }
        auto op = strToOp(opStr);

        auto newArgs = std::vector<OpArg>(opArgs.begin() + 1, opArgs.end());
        builder::builders::MapOp mapOp;
        if (intCalc)
        {
            mapOp = opBuilderHelperIntTransformation(op, newArgs, buildCtx);
        }
        else
        {
            mapOp = opBuilderHelperFloatTransformation(op, newArgs, buildCtx);
        }

        return mapOp;
    };
}

//*************************************************
//*           Regex tranform                      *
//*************************************************

// field: +regex_extract/_field/regexp/
MapOp opBuilderHelperRegexExtract(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 2);
    // Parameter type check
    builder::builders::utils::assertRef(opArgs, 0);
    builder::builders::utils::assertValue(opArgs, 1);

    // Get regex
    if (!std::static_pointer_cast<Value>(opArgs[1])->value().isString())
    {
        throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'",
                                             std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
    }
    std::string regexStr;
    if (std::static_pointer_cast<Value>(opArgs[1])->value().getString(regexStr) != json::RetGet::Success)
    {
        throw std::runtime_error(fmt::format("Failed to get the string value of parameter 2 got type '{}'",
                                             std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
    }

    auto regex_ptr = std::make_shared<RE2>(regexStr);
    if (!regex_ptr->ok())
    {
        throw std::runtime_error(fmt::format("Invalid regex: {}", regex_ptr->error()));
    }

    // Get field reference
    const auto refField = *std::static_pointer_cast<Reference>(opArgs[0]);
    if (buildCtx->validator().hasField(refField.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(refField.dotPath());
        if (jType != json::Json::Type::String)
        {
            throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                 refField.dotPath(),
                                                 json::Json::typeToStr(jType)));
        }
    }

    // Tracing
    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace1 = fmt::format("{} -> Reference '{}' not found", name, refField.dotPath());
    const auto failureTrace2 = fmt::format("{} -> Reference '{}' is not a string", name, refField.dotPath());
    const auto failureTrace3 = fmt::format("[{}] -> Regex did not match", name);

    // Return Op
    return [=,
            isTestMode = buildCtx->isTestMode(),
            refField = refField.jsonPath(),
            refFieldPP = json::PointerPath(refField.jsonPath())](base::ConstEvent event) -> MapResult
    {
        if (!event->exists(refField))
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace1);
        }

        std::string resolvedField;
        if (event->getString(resolvedField, refFieldPP) != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace2);
        }

        std::string match {};
        if (RE2::PartialMatch(resolvedField, *regex_ptr, &match))
        {
            json::Json result;
            result.setString(match);

            RETURN_SUCCESS(isTestMode, result, successTrace);
        }

        RETURN_FAILURE(isTestMode, json::Json {}, failureTrace3);
    };
}

// field: regex_extract_all($<string_reference>, 'regex')
MapOp opBuilderHelperRegexExtractAll(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 2);
    // Parameter type check
    builder::builders::utils::assertRef(opArgs, 0);
    builder::builders::utils::assertValue(opArgs, 1);

    // Get regex
    std::string regexStr;
    if (std::static_pointer_cast<Value>(opArgs[1])->value().getString(regexStr) != json::RetGet::Success)
    {
        throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'",
                                             std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
    }

    auto regex = std::make_shared<RE2>(regexStr);
    if (!regex->ok())
    {
        throw std::runtime_error(fmt::format("Invalid regex: {}", regex->error()));
    }
    if (regex->NumberOfCapturingGroups() < 1)
    {
        throw std::runtime_error(fmt::format("The regex '{}' has no capturing group", regexStr));
    }

    // Get field reference
    const auto refField = *std::static_pointer_cast<Reference>(opArgs[0]);
    if (buildCtx->validator().hasField(refField.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(refField.dotPath());
        if (jType != json::Json::Type::String)
        {
            throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                 refField.dotPath(),
                                                 json::Json::typeToStr(jType)));
        }
    }

    // Tracing
    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format(TRACE_SUCCESS, name);
    const auto failureTrace1 = fmt::format(TRACE_REFERENCE_NOT_FOUND, name, refField.dotPath());
    const auto failureTrace2 = fmt::format(TRACE_REFERENCE_TYPE_IS_NOT, name, refField.dotPath()) + "string";
    const auto failureTrace3 = fmt::format("[{}] -> Failure: Regex did not match", name);

    // Return Op
    return [=, isTestMode = buildCtx->isTestMode(), refFieldPP = json::PointerPath(refField.jsonPath())](
               base::ConstEvent event) -> MapResult
    {
        std::string_view input;
        if (auto ret = event->getString(input, refFieldPP); ret != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, ret == json::RetGet::NotFound ? failureTrace1 : failureTrace2);
        }

        const absl::string_view text(input.data(), input.size());
        std::array<absl::string_view, 2> groups;
        json::Json result;
        result.setArray();
        bool matched = false;
        std::size_t pos = 0;
        while (pos <= text.size() && regex->Match(text, pos, text.size(), RE2::UNANCHORED, groups.data(), 2))
        {
            matched = true;
            // An optional group that did not take part in the match yields an empty string
            result.appendString(std::string_view(groups[1].data(), groups[1].size()));

            const auto matchEnd = static_cast<std::size_t>(groups[0].data() - text.data()) + groups[0].size();
            if (!groups[0].empty())
            {
                pos = matchEnd;
                continue;
            }

            // Empty match: move past the next character (a whole UTF-8 sequence) so the loop always advances
            pos = matchEnd + 1;
            while (pos < text.size() && (static_cast<unsigned char>(text[pos]) & 0xC0) == 0x80)
            {
                ++pos;
            }
        }

        if (!matched)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace3);
        }

        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

// .: delete_custom_fields()
TransformOp opBuilderHelperEraseCustomFields(const Reference& targetField,
                                             const std::vector<OpArg>& opArgs,
                                             const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 0);

    // Only the root can be the target: below the root the schema lookup would match bare key names
    if (!targetField.jsonPath().empty())
    {
        throw std::runtime_error(fmt::format(
            "delete_custom_fields can only be used with the root target field '.', got '{}'", targetField.dotPath()));
    }

    const auto name = buildCtx->context().opName;

    // Tracing
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};

    // Function that check if a field is a custom field
    auto isCustomField = [validator = buildCtx->validatorPtr()](const std::string& path) -> bool
    {
        // Check if field is a custom field
        return !validator->hasField(path);
    };

    // Return Op
    return [isTestMode = buildCtx->isTestMode(), isCustomField, targetField = targetField.jsonPath(), successTrace](
               base::Event event) -> TransformResult
    {
        // Erase custom fields
        event->eraseIfKey(isCustomField, false, targetField);
        RETURN_SUCCESS(isTestMode, event, successTrace);
    };
}

// field: snake_case_keys(['deep'])
TransformOp opBuilderHelperSanitizeFields(const Reference& targetField,
                                          const std::vector<OpArg>& opArgs,
                                          const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 0, 1);

    // Optional 'deep' mode: also rename the keys of nested objects
    const bool op = utils::parseDeepMode(opArgs, 0);

    const auto name = buildCtx->context().opName;

    // Tracing
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};

    // Return Op
    return [isTestMode = buildCtx->isTestMode(), targetField = targetField.jsonPath(), successTrace, name, op](
               base::Event event) -> TransformResult
    {
        try
        {
            event->renameIfKey(&sanitizer::basicNormalize, op, targetField);
            RETURN_SUCCESS(isTestMode, event, successTrace);
        }
        catch (const std::exception& e)
        {
            RETURN_FAILURE(isTestMode,
                           event,
                           fmt::format("{} -> An error has occurred during sanitization: '{}'", name, e.what()));
        }
    };
}

// wazuh.space.event_discarded: discard_event()
TransformOp opBuilderHelperDiscardEvents(const Reference& targetField,
                                         const std::vector<OpArg>& opArgs,
                                         const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    builder::builders::utils::assertSize(opArgs, 0);

    if (targetField.dotPath() != syntax::asset::discard::TARGET_FIELD)
    {
        throw std::runtime_error(fmt::format("discard_event helper can only be used with target field '{}', got '{}'",
                                             syntax::asset::discard::TARGET_FIELD,
                                             targetField.dotPath()));
    }

    const auto name = buildCtx->context().opName;

    // Get policy configuration
    const bool indexDiscardedEvents = buildCtx->getIndexDiscardedEvents();

    const std::string successTrace =
        fmt::format("{} -> Success (index_discarded_events={})", name, indexDiscardedEvents);

    return [isTestMode = buildCtx->isTestMode(),
            targetField = targetField.jsonPath(),
            indexDiscardedEvents,
            successTrace,
            name](base::Event event) -> TransformResult
    {
        // Only modify event if index_discarded_events is true
        if (indexDiscardedEvents)
        {
            try
            {
                // Erase all event fields
                event->erase();
            }
            catch (const std::exception& e)
            {
                RETURN_FAILURE(isTestMode, event, fmt::format("{} -> Failed to clear fields: {}", name, e.what()));
            }
        }

        // Populate the field despite configuration value.
        try
        {
            event->setBool(true, targetField);
        }
        catch (const std::exception& e)
        {
            RETURN_FAILURE(isTestMode, event, fmt::format("{} -> Failed to set discard field: {}", name, e.what()));
        }

        RETURN_SUCCESS(isTestMode, event, successTrace);
    };
}

// field: split($source, 'separator') -- sets the target to the array of parts
TransformOp opBuilderHelperAppendSplitString(const Reference& targetField,
                                             const std::vector<OpArg>& opArgs,
                                             const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Check Allowed field
    const auto assetType = base::Name(buildCtx->context().assetName).parts().front();
    if (!buildCtx->allowedFields().check(assetType, targetField.dotPath()))
    {
        throw std::runtime_error(fmt::format("Field '{}' is not allowed", targetField.dotPath()));
    }

    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 2);
    // Parameter type check
    builder::builders::utils::assertRef(opArgs, 0);
    builder::builders::utils::assertValue(opArgs, 1);
    if (!std::static_pointer_cast<Value>(opArgs[1])->value().isString())
    {
        throw std::runtime_error(fmt::format("Expected 'string' parameter but got type '{}'",
                                             std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
    }
    std::string separator;
    if (std::static_pointer_cast<Value>(opArgs[1])->value().getString(separator) != json::RetGet::Success)
    {
        throw std::runtime_error(fmt::format("Failed to get the string value of parameter 2 got type '{}'",
                                             std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
    }
    if (separator.empty())
    {
        throw std::runtime_error("Separator cannot be an empty string");
    }

    const auto ref = *std::static_pointer_cast<Reference>(opArgs[0]);
    if (buildCtx->validator().hasField(ref.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(ref.dotPath());
        if (jType != json::Json::Type::String)
        {
            throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                 ref.dotPath(),
                                                 json::Json::typeToStr(jType)));
        }
    }

    // Tracing
    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace1 = fmt::format("{} -> Reference '{}' not found", name, ref.dotPath());
    const auto failureTrace2 = fmt::format("{} -> Reference '{}' is not a string", name, ref.dotPath());

    // Return Op
    return [=,
            isTestMode = buildCtx->isTestMode(),
            targetField = targetField.jsonPath(),
            fieldReference = ref.jsonPath(),
            fieldReferencePP = json::PointerPath(ref.jsonPath())](base::Event event) -> TransformResult
    {
        // Check if reference exists
        if (!event->exists(fieldReference))
        {
            RETURN_FAILURE(isTestMode, event, failureTrace1);
        }
        std::string resolvedReference;
        if (event->getString(resolvedReference, fieldReferencePP) != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, event, failureTrace2);
        }

        // Token rules: one leading separator is dropped, empty parts in the middle are kept and a trailing empty
        // part is dropped
        json::Json parts;
        parts.setArray();
        std::string_view rest {resolvedReference};
        if (rest.substr(0, separator.size()) == separator)
        {
            rest.remove_prefix(separator.size());
        }
        for (auto pos = rest.find(separator); pos != std::string_view::npos; pos = rest.find(separator))
        {
            parts.appendString(rest.substr(0, pos));
            rest.remove_prefix(pos + separator.size());
        }
        if (!rest.empty())
        {
            parts.appendString(rest);
        }

        // The target is replaced by the array of parts
        event->set(targetField, parts);

        RETURN_SUCCESS(isTestMode, event, successTrace);
    };
}

// field: merge($source[, 'deep'])
TransformOp opBuilderHelperMerge(const Reference& targetField,
                                 const std::vector<OpArg>& opArgs,
                                 const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Check Allowed field
    const auto assetType = base::Name(buildCtx->context().assetName).parts().front();
    if (!buildCtx->allowedFields().check(assetType, targetField.dotPath()))
    {
        throw std::runtime_error(fmt::format("Field '{}' is not allowed", targetField.dotPath()));
    }

    // Assert expected number of parameters: the source reference plus the optional 'deep' mode
    builder::builders::utils::assertSize(opArgs, 1, 2);
    // Parameter type check
    builder::builders::utils::assertRef(opArgs, 0);
    const bool recursive = utils::parseDeepMode(opArgs, 1);

    // In deep mode a schema target must be an object (arrays are only merged through temporary fields)
    if (recursive && buildCtx->validator().hasField(targetField.dotPath()))
    {
        const auto type = buildCtx->validator().getType(targetField.dotPath());
        if (type != schemf::Type::OBJECT)
        {
            throw std::runtime_error(
                fmt::format("Expected 'object' target field for a deep merge but got '{}' of type '{}'",
                            targetField.dotPath(),
                            schemf::typeToStr(type)));
        }
    }

    const auto name = buildCtx->context().opName;
    const auto& refField = *std::static_pointer_cast<Reference>(opArgs[0]);

    // Tracing
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace1 = fmt::format("{} -> Target field '{}' not found", name, targetField.dotPath());
    const auto failureTrace2 = fmt::format("{} -> Source field '{}' not found", name, refField.dotPath());
    const auto failureTrace3 = fmt::format("{} -> Field types do not match", name);
    const auto failureTrace4 = fmt::format("{} -> Field types not supported", name);
    const auto failureTrace5 = fmt::format(
        "{} -> Cannot map subfields of {} because is not allowed for {}", name, targetField.dotPath(), assetType);
    const auto failureTrace6 = fmt::format("{} -> Merge error: ", name);
    const auto failureTrace7 = fmt::format("{} -> schema validation failed: ", name);

    // The objects merged into an object target, or appended to an array of them, must fit the schema subtree of the
    // target
    const auto runValidator = utils::objectTargetValidator(targetField, buildCtx->validator());

    // Return Op
    return [=,
            isTestMode = buildCtx->isTestMode(),
            targetField = targetField.jsonPath(),
            targetFieldDotPath = targetField.dotPath(),
            allowedFields = buildCtx->allowedFieldsPtr(),
            fieldReference = refField.jsonPath()](base::Event event) -> TransformResult
    {
        // Check target and reference field exists
        if (!event->exists(targetField))
        {
            RETURN_FAILURE(isTestMode, event, failureTrace1);
        }

        if (!event->exists(fieldReference))
        {
            RETURN_FAILURE(isTestMode, event, failureTrace2);
        }

        // Check fields types
        auto targetType = event->type(targetField);
        if (targetType != event->type(fieldReference))
        {
            RETURN_FAILURE(isTestMode, event, failureTrace3);
        }
        if (targetType != json::Json::Type::Array && targetType != json::Json::Type::Object)
        {
            RETURN_FAILURE(isTestMode, event, failureTrace4);
        }

        if (targetType == json::Json::Type::Object)
        {
            auto ref = event->getJson(fieldReference).value();
            auto fields = ref.getFields().value();
            for (const auto& field : fields)
            {
                if (!allowedFields->check(assetType, DotPath::append(targetFieldDotPath, field)))
                {
                    RETURN_FAILURE(isTestMode, event, failureTrace5)
                }
            }
        }

        // The source is copied first: it may sit inside the target, which the merge grows. A conflict leaves the
        // event untouched; on success the source field is deleted
        const auto source = event->getJson(fieldReference).value();
        if (runValidator != nullptr)
        {
            if (auto error = runValidator(source); base::isError(error))
            {
                RETURN_FAILURE(isTestMode, event, failureTrace7 + error.value().message);
            }
        }

        try
        {
            utils::mergeIntoField(event, targetField, source, recursive);
        }
        catch (const std::exception& e)
        {
            RETURN_FAILURE(isTestMode, event, failureTrace6 + e.what());
        }
        event->erase(fieldReference);

        RETURN_SUCCESS(isTestMode, event, successTrace);
    };
}

//*************************************************
//*             JSON tranform                     *
//*************************************************

// field: +delete
TransformOp opBuilderHelperDeleteField(const Reference& targetField,
                                       const std::vector<OpArg>& opArgs,
                                       const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Check Allowed field
    const auto assetType = base::Name(buildCtx->context().assetName).parts().front();
    if (!buildCtx->allowedFields().check(assetType, targetField.dotPath()))
    {
        throw std::runtime_error(fmt::format("Field '{}' is not allowed", targetField.dotPath()));
    }

    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 0);

    // Format name for the tracer
    const auto name = buildCtx->context().opName;

    // Tracing messages
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};

    const std::string failureTrace1 {fmt::format("[{}] -> Failure: ", name)};
    const std::string failureTrace2 {
        fmt::format("[{}] -> Failure: Target field '{}' could not be erased", name, targetField.dotPath())};

    // Return Op
    return [=, isTestMode = buildCtx->isTestMode(), targetField = targetField.jsonPath()](
               base::Event event) -> TransformResult
    {
        bool result {false};
        try
        {
            result = event->erase(targetField);
        }
        catch (const std::exception& e)
        {
            RETURN_FAILURE(isTestMode, event, failureTrace1 + e.what());
        }

        if (result)
        {
            RETURN_SUCCESS(isTestMode, event, successTrace);
        }

        RETURN_FAILURE(isTestMode, event, failureTrace2);
    };
}

// field: +delete_fields_with_value/<value|$ref>
TransformOp opBuilderHelperDeleteFieldsWithValue(const Reference& targetField,
                                                 const std::vector<OpArg>& opArgs,
                                                 const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    const auto assetType = base::Name(buildCtx->context().assetName).parts().front();
    if (!buildCtx->allowedFields().check(assetType, targetField.dotPath()))
    {
        throw std::runtime_error(fmt::format("Field '{}' is not allowed", targetField.dotPath()));
    }

    builder::builders::utils::assertSize(opArgs, 1);

    const bool argIsValue = opArgs[0]->isValue();

    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace1 =
        fmt::format("[{}] -> Failure: Target field '{}' type is not object or not exist", name, targetField.dotPath());
    const auto failureTrace2 = fmt::format("[{}] -> Failure: ", name);

    const auto isTestMode = buildCtx->isTestMode();
    const auto tgtPath = targetField.jsonPath();

    // Literal comparison value: share the Value's compact document
    const std::shared_ptr<const json::Json> capturedVal =
        argIsValue ? std::static_pointer_cast<Value>(opArgs[0])->sharedValue() : nullptr;

    const std::optional<std::string> refPath =
        (!argIsValue) ? std::optional<std::string>(std::static_pointer_cast<Reference>(opArgs[0])->jsonPath())
                      : std::nullopt;

    return [isTestMode, tgtPath, successTrace, failureTrace1, failureTrace2, capturedVal, refPath](
               base::Event event) -> TransformResult
    {
        if (!event->isObject(tgtPath))
        {
            RETURN_FAILURE(isTestMode, event, failureTrace1);
        }

        // Comparison value: the shared literal, or a per-event snapshot of the reference.
        const json::Json* cmp = capturedVal.get();
        std::optional<json::Json> refSnap;
        if (cmp == nullptr && refPath)
        {
            try
            {
                refSnap = event->getJson(*refPath);
                if (refSnap)
                {
                    cmp = &*refSnap;
                }
            }
            catch (const std::runtime_error& e)
            {
                RETURN_FAILURE(isTestMode, event, failureTrace2 + e.what());
            }
        }

        // Without a comparison value (the reference does not exist) nothing is deleted
        if (cmp != nullptr)
        {
            try
            {
                (void)event->eraseMembersEqualTo(tgtPath, *cmp);
            }
            catch (const std::exception& e)
            {
                RETURN_FAILURE(isTestMode, event, failureTrace2 + e.what());
            }
        }

        RETURN_SUCCESS(isTestMode, event, successTrace);
    };
}

// field: +rename/$sourceField
TransformOp opBuilderHelperRenameField(const Reference& targetField,
                                       const std::vector<OpArg>& opArgs,
                                       const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number and type of parameters
    builder::builders::utils::assertSize(opArgs, 1);
    // Parameter type check
    builder::builders::utils::assertRef(opArgs);

    const auto& srcField = *std::static_pointer_cast<Reference>(opArgs[0]);

    // Check Allowed field
    const auto assetType = base::Name(buildCtx->context().assetName).parts().front();
    if (!buildCtx->allowedFields().check(assetType, srcField.dotPath()))
    {
        throw std::runtime_error(fmt::format("Field '{}' is not allowed", srcField.dotPath()));
    }

    if (!buildCtx->allowedFields().check(assetType, targetField.dotPath()))
    {
        throw std::runtime_error(fmt::format("Field '{}' is not allowed", targetField.dotPath()));
    }

    // Format name for the tracer
    const auto name = buildCtx->context().opName;

    schemf::ValueValidator runValidator;
    if (buildCtx->validator().hasField(targetField.dotPath()))
    {
        auto res = buildCtx->validator().validate(
            srcField.dotPath(), schemf::tokenFromReference(srcField.dotPath(), buildCtx->validator()));
        if (base::isError(res))
        {
            throw std::runtime_error(
                fmt::format("Reference '{}' is not valid: {}", srcField.dotPath(), base::getError(res).message));
        }

        auto validationRes = base::getResponse<schemf::ValidationResult>(res);
        runValidator = validationRes.getValidator();
    }

    // A whole object moved into an object target must fit the schema subtree of the target
    if (auto objectValidator = utils::objectTargetValidator(targetField, buildCtx->validator()))
    {
        runValidator = objectValidator;
    }

    // Tracing messages
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace1 = fmt::format("{} -> Target field '{}' already exists", name, targetField.dotPath());
    const auto failureTrace2 = fmt::format("{} -> Source field '{}' does not exists", name, srcField.dotPath());
    const auto failureTrace3 = fmt::format("{} -> Source field '{}' could not be erased", name, targetField.dotPath());
    const auto failureTrace4 = fmt::format("{} -> Source field '{}' is not valid: ", name, srcField.dotPath());

    return [=,
            isTestMode = buildCtx->isTestMode(),
            targetField = targetField.jsonPath(),
            sourceField = srcField.jsonPath()](base::Event event) -> TransformResult
    {
        if (event->exists(targetField))
        {
            RETURN_FAILURE(isTestMode, event, failureTrace1);
        }

        if (!event->exists(sourceField))
        {
            RETURN_FAILURE(isTestMode, event, failureTrace2);
        }

        auto refValue = event->getJson(sourceField).value();
        if (runValidator != nullptr)
        {
            auto res = runValidator(refValue);
            if (base::isError(res))
            {
                RETURN_FAILURE(isTestMode, event, failureTrace4 + base::getError(res).message);
            }
        }

        if (!event->erase(sourceField))
        {
            RETURN_FAILURE(isTestMode, event, failureTrace3);
        }

        event->set(targetField, refValue);

        RETURN_SUCCESS(isTestMode, event, successTrace);
    };
}

//*************************************************
//*              IP tranform                      *
//*************************************************
// field: +s_IPVersion/$ip_field
MapOp opBuilderHelperIPVersionFromIPStr(const std::vector<OpArg>& opArgs,
                                        const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected number of parameters
    builder::builders::utils::assertSize(opArgs, 1);
    // Parameter type check
    builder::builders::utils::assertRef(opArgs);

    const auto& ipRef = *std::static_pointer_cast<Reference>(opArgs[0]);
    if (buildCtx->validator().hasField(ipRef.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(ipRef.dotPath());

        if (jType != json::Json::Type::String)
        {
            throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                 ipRef.dotPath(),
                                                 json::Json::typeToStr(jType)));
        }
    }

    // Tracing
    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace1 = fmt::format("{} -> Reference '{}' not found", name, ipRef.dotPath());
    const auto failureTrace2 = fmt::format("{} -> Reference '{}' is not a string", name, ipRef.dotPath());
    const auto failureTrace3 =
        fmt::format("{} -> Reference '{}' value is not a valid IP address", name, ipRef.dotPath());

    // Return Op
    return [=,
            isTestMode = buildCtx->isTestMode(),
            ipStrPath = ipRef.jsonPath(),
            ipStrPathPP = json::PointerPath(ipRef.jsonPath())](base::ConstEvent event) -> MapResult
    {
        std::string strIP;
        if (auto ret = event->getString(strIP, ipStrPathPP); ret != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, ret == json::RetGet::NotFound ? failureTrace1 : failureTrace2);
        }

        std::string result;
        if (::utils::ip::checkStrIsIPv4(strIP))
        {
            result = "IPv4";
        }
        else if (::utils::ip::checkStrIsIPv6(strIP))
        {
            result = "IPv6";
        }
        else
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace3);
        }

        json::Json resultJson;
        resultJson.setString(result);
        RETURN_SUCCESS(isTestMode, resultJson, successTrace);
    };
}
// field: + community.id
MapOp opBuilderHelperNetworkCommunityId(const std::vector<OpArg>& opArgs,
                                        const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    builder::builders::utils::assertSize(opArgs, 5);
    builder::builders::utils::assertRef(opArgs, 0, 1, 2, 3);

    constexpr uint16_t defaultSeed = 0;

    auto saddrRef = *std::static_pointer_cast<Reference>(opArgs[0]);
    auto daddrRef = *std::static_pointer_cast<Reference>(opArgs[1]);
    auto sportRef = *std::static_pointer_cast<Reference>(opArgs[2]);
    auto dportRef = *std::static_pointer_cast<Reference>(opArgs[3]);

    const auto& validator = buildCtx->validator();

    auto ensureStringRef = [&validator](const Reference& ref)
    {
        if (validator.hasField(ref.dotPath()))
        {
            const auto type = validator.getJsonType(ref.dotPath());
            if (type != json::Json::Type::String)
            {
                throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                     ref.dotPath(),
                                                     json::Json::typeToStr(type)));
            }
        }
    };

    auto ensureNumericRef = [&validator](const Reference& ref)
    {
        if (validator.hasField(ref.dotPath()))
        {
            const auto type = validator.getType(ref.dotPath());
            if (type != schemf::Type::INTEGER && type != schemf::Type::SHORT && type != schemf::Type::LONG)
            {
                throw std::runtime_error(fmt::format("Expected numeric reference but got reference '{}' of type '{}'",
                                                     ref.dotPath(),
                                                     schemf::typeToStr(type)));
            }
        }
    };

    ensureStringRef(saddrRef);
    ensureStringRef(daddrRef);
    ensureNumericRef(sportRef);
    ensureNumericRef(dportRef);

    const std::string saddrRefPath = saddrRef.jsonPath();
    const std::string daddrRefPath = daddrRef.jsonPath();
    const std::string sportRefPath = sportRef.jsonPath();
    const std::string dportRefPath = dportRef.jsonPath();
    const json::PointerPath saddrRefPathPP(saddrRefPath);
    const json::PointerPath daddrRefPathPP(daddrRefPath);

    std::string protoRefPath;
    std::optional<uint8_t> protoLiteral {};

    if (opArgs[4]->isReference())
    {
        const auto ref = *std::static_pointer_cast<Reference>(opArgs[4]);
        if (validator.hasField(ref.dotPath()))
        {
            ensureNumericRef(ref);
        }
        protoRefPath = ref.jsonPath();
    }
    else
    {
        const auto protoOpt = std::static_pointer_cast<Value>(opArgs[4])->value().getIntAsInt64();

        if (!protoOpt.has_value())
        {
            throw std::runtime_error("Expected 'network.iana_number' argument to be a number");
        }

        const auto proto64 = protoOpt.value();
        if (proto64 < 0 || proto64 > std::numeric_limits<uint8_t>::max())
        {
            throw std::runtime_error("network.iana_number out of range (expected 0..255)");
        }

        protoLiteral = static_cast<uint8_t>(proto64);
    }

    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);

    const auto missingTrace = [name](const std::string& path)
    {
        return fmt::format("{} -> Reference '{}' not found", name, path);
    };
    const auto numberTrace = [name](const std::string& path)
    {
        return fmt::format("{} -> Reference '{}' must be a number", name, path);
    };
    const auto stringTrace = [name](const std::string& path)
    {
        return fmt::format("{} -> Reference '{}' must be a string", name, path);
    };

    const auto protoOutOfRangeTrace = fmt::format("{} -> network.iana_number out of range (expected 0..255)", name);

    return [=, isTestMode = buildCtx->isTestMode()](base::ConstEvent event) -> MapResult
    {
        std::string saddr;
        std::string daddr;

        if (auto ret = event->getString(saddr, saddrRefPathPP); ret != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode,
                           json::Json {},
                           ret == json::RetGet::NotFound ? missingTrace(saddrRefPath) : stringTrace(saddrRefPath));
        }

        if (auto ret = event->getString(daddr, daddrRefPathPP); ret != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode,
                           json::Json {},
                           ret == json::RetGet::NotFound ? missingTrace(daddrRefPath) : stringTrace(daddrRefPath));
        }

        uint8_t proto = 0;
        if (protoLiteral)
        {
            proto = protoLiteral.value();
        }
        else
        {
            const auto opt64 = event->getIntAsInt64(protoRefPath);
            if (!opt64)
            {
                RETURN_FAILURE(isTestMode, json::Json {}, missingTrace(protoRefPath));
            }

            const auto value = opt64.value();
            if (value < 0 || value > std::numeric_limits<uint8_t>::max())
            {
                RETURN_FAILURE(isTestMode, json::Json {}, protoOutOfRangeTrace);
            }

            proto = static_cast<uint8_t>(value);
        }

        int64_t sport = 0;
        int64_t dport = 0;

        if (const auto sportOpt = event->getIntAsInt64(sportRefPath))
        {
            sport = sportOpt.value();
        }
        // If the field exists but has an invalid value (cannot be parsed as int) we return an error.
        else if (event->exists(sportRef.jsonPath()))
        {
            RETURN_FAILURE(isTestMode, json::Json {}, numberTrace(sportRefPath));
        }

        if (const auto dportOpt = event->getIntAsInt64(dportRefPath))
        {
            dport = dportOpt.value();
        }
        // If the field exists but has an invalid value (cannot be parsed as int) we return an error.
        else if (event->exists(dportRef.jsonPath()))
        {
            RETURN_FAILURE(isTestMode, json::Json {}, numberTrace(dportRefPath));
        }

        const auto cid = base::utils::CommunityId::getCommunityIdV1(saddr, daddr, sport, dport, proto, defaultSeed);

        if (base::isError(cid))
        {
            const auto failureTrace = fmt::format("{} -> {}", name, base::getError(cid).message);
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace);
        }

        json::Json result;
        result.setString(std::get<std::string>(cid));
        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

// field: +syslog_facility/$<log.syslog.priority>
MapOp opBuilderHelperSyslogExtractFacility(const std::vector<OpArg>& opArgs,
                                           const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    builder::builders::utils::assertSize(opArgs, 1);
    builder::builders::utils::assertRef(opArgs, 0);

    const auto priorityRef = *std::static_pointer_cast<Reference>(opArgs[0]);
    const auto& validator = buildCtx->validator();

    if (validator.hasField(priorityRef.dotPath()))
    {
        const auto type = validator.getJsonType(priorityRef.dotPath());
        if (type != json::Json::Type::Number)
        {
            throw std::runtime_error(fmt::format("Expected 'number' reference but got reference '{}' of type '{}'",
                                                 priorityRef.dotPath(),
                                                 json::Json::typeToStr(type)));
        }
    }

    const auto name = buildCtx->context().opName;
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};
    const std::string failureNotFound = fmt::format(TRACE_REFERENCE_NOT_FOUND, name, priorityRef.dotPath());
    const std::string failureOutOfRange =
        fmt::format("[{}] -> Failure: 'priority' out of range (expected 0-191)", name);

    // 5) Lambda runtime (solo una lectura del campo priority)
    return [successTrace,
            failureNotFound,
            failureOutOfRange,
            priorityPath = priorityRef.jsonPath(),
            isTestMode = buildCtx->isTestMode()](base::ConstEvent event) -> MapResult
    {
        const auto syslogObj = event->getIntAsInt64(priorityPath);
        if (!syslogObj.has_value())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureNotFound);
        }
        const int64_t priority = syslogObj.value();
        if (priority < 0 || priority > 191)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureOutOfRange);
        }

        const int facilityCode = static_cast<int>(priority / 8);

        const std::string facilityName =
            (facilityCode >= 0 && facilityCode < static_cast<int>(SYSLOG_FACILITY_NAMES.size()))
                ? std::string {SYSLOG_FACILITY_NAMES[facilityCode]}
                : fmt::format("unknown({})", facilityCode);

        json::Json result;
        result.setInt64(facilityCode, "/code");
        result.setString(facilityName, "/name");
        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

// field: +syslog_severity/$<log.syslog.priority>
MapOp opBuilderHelperSyslogExtractSeverity(const std::vector<OpArg>& opArgs,
                                           const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    builder::builders::utils::assertSize(opArgs, 1);
    builder::builders::utils::assertRef(opArgs, 0);

    const auto priorityRef = *std::static_pointer_cast<Reference>(opArgs[0]);
    const auto& validator = buildCtx->validator();

    if (validator.hasField(priorityRef.dotPath()))
    {
        const auto type = validator.getJsonType(priorityRef.dotPath());
        if (type != json::Json::Type::Number)
        {
            throw std::runtime_error(fmt::format("Expected 'number' reference but got reference '{}' of type '{}'",
                                                 priorityRef.dotPath(),
                                                 json::Json::typeToStr(type)));
        }
    }

    const auto name = buildCtx->context().opName;
    const std::string successTrace {fmt::format(TRACE_SUCCESS, name)};
    const std::string failureNotFound = fmt::format(TRACE_REFERENCE_NOT_FOUND, name, priorityRef.dotPath());
    const std::string failureOutOfRange =
        fmt::format("[{}] -> Failure: 'priority' out of range (expected 0-191)", name);

    // 5) Lambda runtime (solo una lectura del campo priority)
    return [successTrace,
            failureNotFound,
            failureOutOfRange,
            priorityPath = priorityRef.jsonPath(),
            isTestMode = buildCtx->isTestMode()](base::ConstEvent event) -> MapResult
    {
        const auto syslogObj = event->getIntAsInt64(priorityPath);
        if (!syslogObj.has_value())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureNotFound);
        }
        const int64_t priority = syslogObj.value();
        if (priority < 0 || priority > 191)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureOutOfRange);
        }

        const int severityCode = static_cast<int>(priority % 8);
        const std::string severityName =
            (severityCode >= 0 && severityCode < static_cast<int>(SYSLOG_SEVERITY_NAMES.size()))
                ? std::string {SYSLOG_SEVERITY_NAMES[severityCode]}
                : fmt::format("unknown({})", severityCode);

        json::Json result;
        result.setInt64(severityCode, "/code");
        result.setString(severityName, "/name");
        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}
//*************************************************
//*              Time tranform                    *
//*************************************************

// field: + now_epoch
MapOp opBuilderHelperEpochTimeFromSystem(const std::vector<OpArg>& opArgs,
                                         const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Check parameters
    builder::builders::utils::assertSize(opArgs, 0);

    // Tracing
    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace = fmt::format("{} -> Value overflow", name);

    // Return Op
    return [=, isTestMode = buildCtx->isTestMode()](base::ConstEvent event) -> MapResult
    {
        auto sec = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
                       .count();
        // TODO: Delete this and dd SetInt64 or SetIntAny to JSON class, get
        // Number of any type (fix concat helper)
        if (sec > std::numeric_limits<int64_t>::max())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace);
        }

        json::Json result;
        result.setInt64(sec);

        RETURN_SUCCESS(isTestMode, result, successTrace);
    };
}

namespace
{
/// 0000-01-01T00:00:00Z and 9999-12-31T23:59:59Z in seconds since the Unix epoch: the instants epoch_to_date() and
/// date_to_epoch() convert.
constexpr double MIN_DATE_EPOCH_SECONDS {-62167219200.0};
constexpr double MAX_DATE_EPOCH_SECONDS {253402300799.0};

/// The instant `epoch` seconds after the Unix epoch, rounded to the nearest microsecond and an exact half to the even
/// one. The exact binary value of `epoch` is rounded: splitting it at the whole second loses nothing, and `std::fma`
/// gives the error of scaling the fraction to microseconds, which decides a product that lands on a half. A fraction
/// that rounds up to a whole second carries into the seconds, minutes and date when the time point is formatted.
date::sys_time<std::chrono::microseconds> roundToMicroseconds(double epoch)
{
    const double whole = std::trunc(epoch);
    const double magnitude = std::abs(epoch - whole);
    const double scaled = magnitude * 1e6;

    double micros = std::floor(scaled);
    const double rest = scaled - micros;
    if (rest == 0.5)
    {
        // The exact product is above, below or on the half
        const double scaleError = std::fma(magnitude, 1e6, -scaled);
        if (scaleError > 0.0 || (scaleError == 0.0 && std::fmod(micros, 2.0) != 0.0))
        {
            micros += 1.0;
        }
    }
    else if (rest > 0.5)
    {
        micros += 1.0;
    }

    return date::sys_time<std::chrono::microseconds> {
        std::chrono::seconds {static_cast<std::chrono::seconds::rep>(whole)}
        + std::chrono::microseconds {static_cast<std::chrono::microseconds::rep>(std::copysign(micros, epoch))}};
}
} // namespace

// field: epoch_to_date($epoch_field_ref)
MapOp opBuilderHelperDateFromEpochTime(const std::vector<OpArg>& opArgs,
                                       const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Check parameters
    builder::builders::utils::assertSize(opArgs, 1);
    builder::builders::utils::assertRef(opArgs);

    const auto& epochRef = *std::static_pointer_cast<Reference>(opArgs[0]);
    if (buildCtx->validator().hasField(epochRef.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(epochRef.dotPath());

        if (jType != json::Json::Type::Number)
        {
            throw std::runtime_error(fmt::format("Expected 'number' reference but got reference '{}' of type '{}'",
                                                 epochRef.dotPath(),
                                                 json::Json::typeToStr(jType)));
        }
    }

    // Tracing
    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace1 = fmt::format("{} -> Reference '{}' not found", name, epochRef.dotPath());
    const auto failureTrace2 = fmt::format("{} -> Reference '{}' is not a number", name, epochRef.dotPath());
    const auto failureTrace3 =
        fmt::format("{} -> Reference '{}' does not hold a valid integer epoch number", name, epochRef.dotPath());
    const auto failureTrace4 = fmt::format("{} -> Epoch number is out of range", name);

    // Return Op
    return [=, isTestMode = buildCtx->isTestMode(), refPath = epochRef.jsonPath()](base::ConstEvent event) -> MapResult
    {
        // Check if reference exists
        if (!event->exists(refPath))
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace1);
        }

        const auto epoch = event->getNumberAsDouble(refPath);
        if (!epoch.has_value())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace2);
        }

        // Only the instants a four-digit year can name. The negated test also refuses NaN; outside these bounds the
        // conversion to days below would not be representable.
        if (!(epoch.value() >= MIN_DATE_EPOCH_SECONDS && epoch.value() <= MAX_DATE_EPOCH_SECONDS))
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace4);
        }

        // Rounded before formatting: formatting a floating-point time point rounds the seconds field alone and
        // writes second 60 instead of carrying into the minute
        auto result = date::format("%Y-%m-%dT%H:%M:%SZ", roundToMicroseconds(epoch.value()));
        if (result.empty())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace3);
        }

        json::Json resultJson;
        resultJson.setString(result);
        RETURN_SUCCESS(isTestMode, resultJson, successTrace);
    };
}

// field: +date_to_epoch/<$date_field_ref>/format
MapOp opBuilderHelperDateToEpochTime(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Check parameters
    utils::assertSize(opArgs, 1, 2);
    utils::assertRef(opArgs, 0);
    const bool hasFormat = (opArgs.size() == 2);
    if (hasFormat)
    {
        utils::assertValue(opArgs, 1);
    }

    const auto& dateRef = *std::static_pointer_cast<Reference>(opArgs[0]);
    if (buildCtx->validator().hasField(dateRef.dotPath()))
    {
        const auto sType = buildCtx->validator().getType(dateRef.dotPath());
        if (!(sType == schemf::Type::DATE || sType == schemf::Type::DATE_NANOS))
        {
            throw std::runtime_error(fmt::format("Expected 'date' reference but got reference '{}' of type '{}'",
                                                 dateRef.dotPath(),
                                                 schemf::typeToStr(sType)));
        }
    }

    constexpr size_t kMaxFormatLen = 64;
    constexpr const char* kDefaultFmt = "%Y-%m-%dT%H:%M:%SZ";

    std::string formatLiteral;
    if (hasFormat)
    {
        const auto v = std::static_pointer_cast<Value>(opArgs[1])->value();
        if (!v.isString())
        {
            throw std::runtime_error("date_to_epoch format must be a string literal");
        }
        if (v.getString(formatLiteral) != json::RetGet::Success)
        {
            throw std::runtime_error("Failed to get date_to_epoch format string literal");
        }
        if (formatLiteral.empty())
        {
            throw std::runtime_error("date_to_epoch format must be a non-empty string");
        }
        if (formatLiteral.size() > kMaxFormatLen)
        {
            throw std::runtime_error(fmt::format("date_to_epoch format exceeds maximum length '{}'", kMaxFormatLen));
        }
    }

    const std::string fmt = hasFormat ? formatLiteral : kDefaultFmt;

    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace1 = fmt::format("{} -> Reference '{}' not found", name, dateRef.dotPath());
    const auto failureTrace2 = fmt::format("{} -> Reference '{}' is not a string", name, dateRef.dotPath());
    const auto failureTrace3 = fmt::format("{} -> Invalid date/time per format", name);
    const auto failureTrace4 = fmt::format("{} -> Epoch number is out of range", name);
    const auto failureTraceTZ = fmt::format("{} -> Time zone not found/unsupported in tzdb", name);

    return [isTestMode = buildCtx->isTestMode(),
            refPath = json::PointerPath(dateRef.jsonPath()),
            fmt = std::move(fmt),
            successTrace,
            failureTrace1,
            failureTrace2,
            failureTrace3,
            failureTrace4,
            failureTraceTZ](base::ConstEvent event) -> MapResult
    {
        std::string dateStr;
        {
            const auto ret = event->getString(dateStr, refPath);
            if (ret != json::RetGet::Success)
            {
                RETURN_FAILURE(
                    isTestMode, json::Json {}, ret == json::RetGet::WrongType ? failureTrace2 : failureTrace1);
            }
        }

        // The date and the time of day are parsed apart and joined in microseconds. Joined in nanoseconds, as the
        // library does for a time point of that precision, a year before 1678 or after 2261 overflows.
        date::sys_time<std::chrono::microseconds> tp;
        bool subMicrosecond = false;
        {
            std::istringstream is {dateStr};
            is.imbue(std::locale::classic());

            ::date::fields<std::chrono::nanoseconds> parsed {};
            parsed.has_tod = true;
            std::string abbr;
            std::chrono::minutes off {0};

            ::date::from_stream(is, fmt.c_str(), parsed, &abbr, &off);
            if (is.fail() || is.peek() != std::char_traits<char>::eof() || !parsed.ymd.ok()
                || !parsed.tod.in_conventional_range())
            {
                RETURN_FAILURE(isTestMode, json::Json {}, failureTrace3);
            }

            const auto year = static_cast<int>(parsed.ymd.year());
            if (year < 0 || year > 9999)
            {
                RETURN_FAILURE(isTestMode, json::Json {}, failureTrace4);
            }

            const auto timeOfDay = parsed.tod.to_duration();
            const auto wholeMicroseconds = std::chrono::duration_cast<std::chrono::microseconds>(timeOfDay);
            subMicrosecond = timeOfDay != wholeMicroseconds;
            const ::date::local_time<std::chrono::microseconds> lt {::date::local_days(parsed.ymd).time_since_epoch()
                                                                    + wholeMicroseconds};

            try
            {
                if (!abbr.empty())
                {
                    const ::date::time_zone* tz = ::date::locate_zone(abbr);
                    tp = tz->to_sys(lt);
                }
                else
                {
                    tp = ::date::sys_time<std::chrono::microseconds>(lt.time_since_epoch()) - off;
                }
            }
            catch (const date::nonexistent_local_time&)
            {
                // DST spring-forward gap
                RETURN_FAILURE(isTestMode, json::Json {}, fmt::format("{} (DST gap)", failureTrace3));
            }
            catch (const date::ambiguous_local_time&)
            {
                // DST fall-back fold
                RETURN_FAILURE(isTestMode, json::Json {}, fmt::format("{} (DST fold)", failureTrace3));
            }
            catch (const std::runtime_error&)
            {
                // Unknown IANA zone / tzdb not available
                RETURN_FAILURE(isTestMode, json::Json {}, fmt::format("{} ('{}')", failureTraceTZ, abbr));
            }
        }

        // The digits below the microsecond are cut towards zero, as when the whole instant was held in nanoseconds:
        // before the epoch that is one microsecond later than the floor taken above.
        auto us = tp.time_since_epoch().count();
        if (us < 0 && subMicrosecond)
        {
            ++us;
        }
        const double sd = static_cast<double>(us) / 1'000'000.0;

        // The offset or the zone may have moved the instant just outside the years accepted above.
        if (!(sd >= MIN_DATE_EPOCH_SECONDS && sd <= MAX_DATE_EPOCH_SECONDS))
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace4);
        }

        json::Json out;
        out.setDouble(sd);
        RETURN_SUCCESS(isTestMode, out, successTrace);
    };
}

// field: now()
MapOp opBuilderHelperGetDate(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Check parameters
    utils::assertSize(opArgs, 0);

    // Tracing
    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace = fmt::format("{} -> Failed to generate current date", name);

    // Return Op
    return [=, isTestMode = buildCtx->isTestMode()](base::ConstEvent event) -> MapResult
    {
        // Get the current time point
        auto now = std::chrono::system_clock::now();
        auto tp = date::floor<std::chrono::seconds>(now);
        auto result = date::format("%Y-%m-%dT%H:%M:%SZ", tp);

        if (result.empty())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace);
        }

        json::Json resultJson;
        resultJson.setString(result);
        RETURN_SUCCESS(isTestMode, resultJson, successTrace);
    };
}

//*************************************************
//*              Checksum and hash                *
//*************************************************

// field: +sha1/<string1>|<string_reference1>
MapOp opBuilderHelperHashSHA1(const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // Assert expected minimun number of parameters
    builder::builders::utils::assertSize(opArgs, 1);
    builder::builders::utils::assertRef(opArgs);

    const auto& ref = *std::static_pointer_cast<Reference>(opArgs[0]);
    if (buildCtx->validator().hasField(ref.dotPath()))
    {
        auto jType = buildCtx->validator().getJsonType(ref.dotPath());

        if (jType != json::Json::Type::String)
        {
            throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                 ref.dotPath(),
                                                 json::Json::typeToStr(jType)));
        }
    }

    // Tracing
    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace1 = fmt::format("{} -> Reference '{}' not found", name, ref.dotPath());
    const auto failureTrace2 = fmt::format("{} -> Reference '{}' is not a string", name, ref.dotPath());
    const auto failureTrace3 = fmt::format("{} -> Could not hash string", name);

    // Return Op
    return [=,
            isTestMode = buildCtx->isTestMode(),
            refPath = ref.jsonPath(),
            refPathPP = json::PointerPath(ref.jsonPath())](base::ConstEvent event) -> MapResult
    {
        std::string str;
        if (auto ret = event->getString(str, refPathPP); ret != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, json::Json {}, ret == json::RetGet::NotFound ? failureTrace1 : failureTrace2);
        }

        auto resultHash = base::utils::hash::sha1(str);
        if (resultHash.empty())
        {
            RETURN_FAILURE(isTestMode, json::Json {}, failureTrace3);
        }

        json::Json resultJson;
        resultJson.setString(std::move(resultHash));

        RETURN_SUCCESS(isTestMode, resultJson, successTrace);
    };
}

//*************************************************
//*                  Definition                   *
//*************************************************

TransformOp opBuilderHelperGetValueGeneric(const Reference& targetField,
                                           const std::vector<OpArg>& opArgs,
                                           const std::shared_ptr<const IBuildCtx>& buildCtx,
                                           bool isMerge)
{
    // Check Allowed field
    const auto assetType = base::Name(buildCtx->context().assetName).parts().front();
    if (!buildCtx->allowedFields().check(assetType, targetField.dotPath()))
    {
        throw std::runtime_error(fmt::format("Field '{}' is not allowed", targetField.dotPath()));
    }

    // Assert expected number of parameters: (object, key) plus the optional 'deep' mode when merging
    builder::builders::utils::assertSize(opArgs, 2, isMerge ? 3 : 2);
    const bool recursive = isMerge && utils::parseDeepMode(opArgs, 2);
    if (opArgs[0]->isValue())
    {
        if (!std::static_pointer_cast<Value>(opArgs[0])->value().isObject())
        {
            throw std::runtime_error(fmt::format("Expected 'object' parameter but got type '{}'",
                                                 std::static_pointer_cast<Value>(opArgs[0])->value().typeName()));
        }
    }
    else
    {
        const auto& ref = *std::static_pointer_cast<Reference>(opArgs[0]);
        if (buildCtx->validator().hasField(ref.dotPath()))
        {
            auto sType = buildCtx->validator().getType(ref.dotPath());
            if (sType != schemf::Type::OBJECT)
            {
                throw std::runtime_error(fmt::format("Expected 'object' reference but got reference '{}' of type '{}'",
                                                     ref.dotPath(),
                                                     schemf::typeToStr(sType)));
            }
        }
    }

    // Key: a literal string or a reference to a string field
    const bool keyIsLiteral = opArgs[1]->isValue();
    std::string literalKey;
    std::string keyRefJsonPath;
    std::string keyDescription;
    if (keyIsLiteral)
    {
        if (std::static_pointer_cast<Value>(opArgs[1])->value().getString(literalKey) != json::RetGet::Success)
        {
            throw std::runtime_error(fmt::format("Expected 'string' key parameter but got type '{}'",
                                                 std::static_pointer_cast<Value>(opArgs[1])->value().typeName()));
        }
        if (literalKey.empty())
        {
            throw std::runtime_error("Expected a non-empty string as key parameter but got an empty one");
        }
        keyDescription = literalKey;
    }
    else
    {
        const auto& keyRef = *std::static_pointer_cast<Reference>(opArgs[1]);
        if (buildCtx->validator().hasField(keyRef.dotPath()))
        {
            auto jType = buildCtx->validator().getJsonType(keyRef.dotPath());

            if (jType != json::Json::Type::String)
            {
                throw std::runtime_error(fmt::format("Expected 'string' reference but got reference '{}' of type '{}'",
                                                     keyRef.dotPath(),
                                                     json::Json::typeToStr(jType)));
            }
        }
        keyRefJsonPath = keyRef.jsonPath();
        keyDescription = keyRef.dotPath();
    }

    if (isMerge && buildCtx->validator().hasField(targetField.dotPath()))
    {
        auto type = buildCtx->validator().getType(targetField.dotPath());
        if (type != schemf::Type::OBJECT)
        {
            throw std::runtime_error(fmt::format("Expected 'object' target field but got field '{}' of type '{}'",
                                                 targetField.dotPath(),
                                                 schemf::typeToStr(type)));
        }
    }

    // Runtime validation function
    auto validationRes = buildCtx->validator().validate(targetField.dotPath(), schemf::runtimeValidation());
    if (base::isError(validationRes))
    {
        throw std::runtime_error(fmt::format(
            "Target field '{}' is not valid: {}", targetField.dotPath(), base::getError(validationRes).message));
    }

    auto runValidator = base::getResponse<schemf::ValidationResult>(validationRes).getValidator();

    // Tracing
    const auto name = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", name);
    const auto failureTrace1 = fmt::format("{} -> Key reference '{}' not found", name, keyDescription);
    const auto failureTrace2 = fmt::format("{} -> Key reference '{}' is not a string", name, keyDescription);
    const auto failureTrace3 = fmt::format("{} -> Reference Object not found", name);
    const auto failureTrace4 = fmt::format("{} -> Reference Object has an invalid type", name);
    const auto failureTrace5 = fmt::format("{} -> Error retreiving key: ", name);
    const auto failureTrace6 = fmt::format("{} -> Key not found", name);
    const auto failureTrace7 = fmt::format("{} -> Merge error: ", name);
    const auto failureTrace8 = fmt::format("{} -> Validator error: ", name);
    const auto failureTrace9 = fmt::format(
        "{} -> Cannot map subfields of {} because is not allowed for {}", name, targetField.dotPath(), assetType);

    // Literal object parameter: share the Value's compact document once at build time
    // instead of materializing a 64 KB json::Json copy per event.
    const std::shared_ptr<const json::Json> valueObject =
        opArgs[0]->isValue() ? std::static_pointer_cast<Value>(opArgs[0])->sharedValue() : nullptr;

    // Return Op
    return [=,
            isTestMode = buildCtx->isTestMode(),
            targetField = targetField.jsonPath(),
            targetFieldDotPath = targetField.dotPath(),
            allowedFields = buildCtx->allowedFieldsPtr(),
            parameter = opArgs[0],
            keyPP = json::PointerPath(keyRefJsonPath)](base::Event event) -> TransformResult
    {
        std::string resolvedKey;
        if (keyIsLiteral)
        {
            resolvedKey = literalKey;
        }
        else if (auto ret = event->getString(resolvedKey, keyPP); ret != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, event, ret == json::RetGet::NotFound ? failureTrace1 : failureTrace2);
        }

        // The key is matched literally: a dot in it is part of the key, not a path separator
        auto pointerPath = json::Json::formatJsonPath(resolvedKey, true);

        // Get object: the shared literal, or a per-event snapshot of the reference.
        const json::Json* resolvedObject = valueObject.get();
        std::optional<json::Json> refObject;

        if (parameter->isReference())
        {
            // Parameter is a reference
            const auto& ref = *std::static_pointer_cast<Reference>(parameter);

            // Get reference object
            if (!event->exists(ref.jsonPath()))
            {
                RETURN_FAILURE(isTestMode, event, failureTrace3);
            }
            refObject = event->getJson(ref.jsonPath());
            if (!refObject.value().isObject())
            {
                RETURN_FAILURE(isTestMode, event, failureTrace4);
            }
            resolvedObject = &*refObject;
        }

        // Get value from object
        std::optional<json::Json> resolvedValue {std::nullopt};

        try
        {
            resolvedValue = resolvedObject->getJson(pointerPath);
        }
        catch (const std::exception& e)
        {
            RETURN_FAILURE(isTestMode, event, failureTrace5 + e.what());
        }

        if (!resolvedValue.has_value())
        {
            RETURN_FAILURE(isTestMode, event, failureTrace6);
        }

        if (runValidator != nullptr)
        {
            auto res = runValidator(resolvedValue.value());
            if (base::isError(res))
            {
                RETURN_FAILURE(isTestMode, event, failureTrace8 + base::getError(res).message);
            }
        }

        if (resolvedValue.value().isObject())
        {
            auto fields = resolvedValue.value().getFields().value();
            for (const auto& field : fields)
            {
                if (!allowedFields->check(assetType, DotPath::append(targetFieldDotPath, field)))
                {
                    RETURN_FAILURE(isTestMode, event, failureTrace9)
                }
            }
        }

        if (!isMerge)
        {
            event->set(targetField, resolvedValue.value());
        }
        else
        {
            if (!event->exists(targetField))
            {
                RETURN_FAILURE(isTestMode, event, failureTrace7 + "target field not found");
            }
            try
            {
                utils::mergeIntoField(event, targetField, resolvedValue.value(), recursive);
            }
            catch (std::runtime_error& e)
            {
                RETURN_FAILURE(isTestMode, event, failureTrace7 + e.what());
            }
        }

        RETURN_SUCCESS(isTestMode, event, successTrace);
    };
}

// <field>: lookup($<definition_object>|$<object_reference>, key)
TransformOp opBuilderHelperGetValue(const Reference& targetField,
                                    const std::vector<OpArg>& opArgs,
                                    const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return opBuilderHelperGetValueGeneric(targetField, opArgs, buildCtx, false);
}

// <field>: lookup_merge($<definition_object>|$<object_reference>, key[, 'deep'])
TransformOp opBuilderHelperMergeValue(const Reference& targetField,
                                      const std::vector<OpArg>& opArgs,
                                      const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return opBuilderHelperGetValueGeneric(targetField, opArgs, buildCtx, true);
}

} // namespace builder::builders
