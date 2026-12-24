// SPDX-License-Identifier: AGPL-3.0-or-later
#include "baseHelper.hpp"

#include <base/utils/stringUtils.hpp>
#include <fmt/format.h>

#include "builders/types.hpp"
#include "helperParser.hpp"

namespace
{
/**
 * @brief Set the Object if it does not exist
 *
 * @param targetField
 * @return base::Expression
 */
auto setObjectTerm(const std::string& field) -> base::Expression
{
    auto name {fmt::format("map.value[{}={}]", field, "{}")};
    auto successTrace {fmt::format("[{}] -> Success", name)};

    auto fn = [field, successTrace](const auto& e)
    {
        if (!e->isObject(field))
        {
            e->setObject(field);
        }
        return base::result::makeSuccess(std::move(e), successTrace);
    };
    return base::Term<base::EngineOp>::create("setObjectOp", fn);
}

/**
 * @brief Delete the Object if it is empty
 *
 * @param targetField
 * @return base::Expression
 */
auto deleteEmptyObjectTerm(const std::string& field) -> base::Expression
{
    auto name {fmt::format("unmap.ifEmpty.value[{}]", field)};
    auto successTrace {fmt::format("[{}] -> Success", name)};

    auto fn = [field, successTrace](const auto& e)
    {
        if (e->isObject(field) && e->isEmpty(field))
        {
            e->erase(field);
        }
        return base::result::makeSuccess(std::move(e), successTrace);
    };
    return base::Term<base::EngineOp>::create("deleteEmptyObject", fn);
}
} // namespace
namespace builder::builders
{

OpBuilder buildType(const OpBuilder& builder,
                    const Reference& targetField,
                    const schemf::ValidationToken& validationToken,
                    const schemf::IValidator& validator)
{
    auto resp = validator.validate(targetField.dotPath(), validationToken);
    if (base::isError(resp))
    {
        throw std::runtime_error(base::getError(resp).message);
    }

    auto validation = base::getResponse<schemf::ValidationResult>(resp);

    if (!validation.needsRuntimeValidation())
    {
        return builder;
    }

    return runType(builder, targetField, validation);
}

OpBuilder
runType(const OpBuilder& builder, const Reference& targetField, const schemf::ValidationResult& validationResult)
{
    if (!std::holds_alternative<MapBuilder>(builder))
    {
        return builder;
    }

    // Get runtime validator for target field if has any
    auto runValidator = validationResult.getValidator();

    // Wrapper Builder
    return [builder = std::get<MapBuilder>(builder),
            runValidator](const std::vector<OpArg>& opArgs, const std::shared_ptr<const IBuildCtx>& buildCtx) -> MapOp
    {
        auto mapOp = builder(opArgs, buildCtx);

        // Wrapper MapOp
        const auto& invalidTrace = fmt::format("{} -> schema validation failed: ", buildCtx->context().opName);
        return [invalidTrace, mapOp, runValidator, isTestMode = buildCtx->isTestMode()](
                   base::ConstEvent event) -> MapResult
        {
            auto mapRes = mapOp(event);
            if (mapRes.failure())
            {
                return std::move(mapRes);
            }

            const auto& value = mapRes.payload();

            // Allow null values
            if (!value.isNull())
            {
                auto error = runValidator(value);
                if (error)
                {
                    RETURN_FAILURE(isTestMode, json::Json(), invalidTrace + error.value().message);
                }
            }
            return std::move(mapRes);
        };
    };
}

TransformBuilder filterToTransform(FilterBuilder builder)
{
    return [builder = std::move(builder)](const Reference& targetField,
                                          const std::vector<OpArg>& opArgs,
                                          const std::shared_ptr<const IBuildCtx>& buildCtx) -> TransformOp
    {
        auto filterOp = builder(targetField, opArgs, buildCtx);

        // Wrapper TransformOp
        return
            [filterOp = std::move(filterOp), isTestMode = buildCtx->isTestMode()](base::Event event) -> TransformResult
        {
            auto filterRes = filterOp(event);
            if (filterRes.failure())
            {
                RETURN_FAILURE(isTestMode, event, filterRes.popTrace());
            }

            RETURN_SUCCESS(isTestMode, event, filterRes.popTrace());
        };
    };
}

TransformBuilder mapToTransform(MapBuilder builder, Reference targetField)
{
    return [builder = std::move(builder),
            targetField = std::move(targetField)](const Reference&,
                                                  const std::vector<OpArg>& opArgs,
                                                  const std::shared_ptr<const IBuildCtx>& buildCtx) -> TransformOp
    {
        // Check allowed fields for map operation first
        auto assetType = base::Name(buildCtx->context().assetName).parts()[0];
        if (!buildCtx->allowedFields().check(assetType, targetField.dotPath()))
        {
            throw std::runtime_error(fmt::format("Map operation '{}' not allowed on target field '{}'",
                                                 buildCtx->context().opName,
                                                 targetField.dotPath()));
        }

        // Build the map operation
        auto mapOp = builder(opArgs, buildCtx);

        // Wrapper TransformOp
        return [mapOp = std::move(mapOp), targetField, isTestMode = buildCtx->isTestMode()](
                   base::Event event) -> TransformResult
        {
            auto mapRes = mapOp(event);
            if (mapRes.failure())
            {
                RETURN_FAILURE(isTestMode, event, mapRes.popTrace());
            }

            event->set(targetField.jsonPath(), mapRes.popPayload());

            RETURN_SUCCESS(isTestMode, event, mapRes.popTrace());
        };
    };
}

TransformBuilder toTransform(OpBuilder builder, const Reference& targetField)
{
    switch (builder.index())
    {
        case 0: return mapToTransform(std::move(std::get<0>(builder)), targetField); // MapBuilder
        case 1: return std::move(std::get<1>(builder));                              // TransformBuilder
        case 2: return filterToTransform(std::move(std::get<2>(builder)));           // FilterBuilder
        default: throw std::runtime_error("Invalid builder type");
    }
}

base::Expression toExpression(TransformOp op, const std::string& name)
{
    return base::Term<base::EngineOp>::create(name, std::move(op));
}

base::Expression baseHelperBuilder(const std::string& helperName,
                                   const Reference& targetField,
                                   std::vector<OpArg>& opArgs,
                                   const std::shared_ptr<const IBuildCtx>& buildCtx,
                                   HelperType helperType)
{
    // Resolve definition
    for (auto i = 0; i < opArgs.size(); ++i)
    {
        auto& arg = opArgs[i];
        if (arg->isReference())
        {
            auto ref = std::static_pointer_cast<Reference>(arg);
            auto isDef = buildCtx->definitions().contains(ref->jsonPath());
            if (isDef)
            {
                auto def = buildCtx->definitions().get(ref->jsonPath());
                opArgs[i] = std::make_shared<Value>(def);
            }
        }
    }

    // Obtain the builder
    auto resp = buildCtx->registry().get<OpBuilderEntry>(helperName);
    if (base::isError(resp))
    {
        throw std::runtime_error(fmt::format("Operation builder '{}' not found", helperName));
    }

    const auto& [validationInfo, builder] = base::getResponse<OpBuilderEntry>(resp);

    // Check builder is the same type as the helper type
    switch (helperType)
    {
        case HelperType::MAP:
            if (!std::holds_alternative<MapBuilder>(builder) && !std::holds_alternative<TransformBuilder>(builder))
            {
                throw std::runtime_error(
                    fmt::format("Operation builder '{}' is not a map/transform builder", helperName));
            }
            break;
        case HelperType::FILTER:
            if (!std::holds_alternative<FilterBuilder>(builder))
            {
                throw std::runtime_error(fmt::format("Operation builder '{}' is not a filter builder", helperName));
            }
            break;
        default: throw std::runtime_error("Invalid helper type");
    }

    schemf::ValidationToken validationToken;
    // Resolve validator if needed
    if (std::holds_alternative<DynamicValToken>(validationInfo))
    {
        auto& dynamicValToken = std::get<DynamicValToken>(validationInfo);
        validationToken = dynamicValToken(opArgs, buildCtx->validator());
    }
    else
    {
        validationToken = std::get<schemf::ValidationToken>(validationInfo);
    }

    // Set operation name
    std::vector<std::string> opArgsStr;
    std::transform(
        opArgs.begin(), opArgs.end(), std::back_inserter(opArgsStr), [](const OpArg& arg) { return arg->str(); });
    auto opArgsStrJoined = base::utils::string::join(opArgsStr, ", ");
    auto name = fmt::format("{}: {}", targetField.dotPath(), helperName);
    if (!opArgsStrJoined.empty())
    {
        name += fmt::format("({})", opArgsStrJoined);
    }

    // Set new context
    auto newBuildCtx = buildCtx->clone();
    newBuildCtx->context().opName = name;

    // Apply wrappers
    base::Expression op;
    try
    {
        auto finalBuilder =
            toTransform(buildType(builder, targetField, validationToken, newBuildCtx->validator()), targetField);

        op = toExpression(finalBuilder(targetField, opArgs, newBuildCtx), name);
    }
    catch (const std::exception& e)
    {
        throw std::runtime_error(fmt::format("Failed to build operation '{}': {}", name, e.what()));
    }

    return op;
}

base::Expression
baseHelperBuilder(const json::Json& definition, const std::shared_ptr<const IBuildCtx>& buildCtx, HelperType helperType)
{
    if (!definition.isObject())
    {
        throw std::runtime_error(fmt::format("Expected 'object' type for operation definition, got '{}'",
                                             json::Json::typeToStr(definition.type())));
    }

    if (definition.size() != 1)
    {
        throw std::runtime_error(
            fmt::format("Expected operation definition to have 1 key, got '{}'", definition.size()));
    }

    auto defObj = definition.getObject().value();

    auto [targetStr, jValue] = defObj[0];
    Reference targetField(targetStr);
    std::vector<OpArg> opArgs;
    std::string helperName;

    if (jValue.isBool() || jValue.isNumber())
    {
        // Default helper names
        switch (helperType)
        {
            case HelperType::MAP: helperName = "map"; break;
            case HelperType::FILTER: helperName = "filter"; break;
            default: throw std::runtime_error("Invalid helper type");
        }

        opArgs.emplace_back(std::make_shared<Value>(json::Json(jValue)));
    }
    else if (jValue.isString())
    {
        std::string strValue;
        jValue.getString(strValue); // No need to check return value since we already checked it's a string
        if (parsers::isDefaultHelper(strValue))
        {
            // Check for reference
            if (strValue.find(syntax::field::REF_ANCHOR) == 0)
            {
                // The whole value must be the reference: only trailing whitespace may follow it
                auto parseRes = (parsers::getHelperRefArgParser() << parsers::getEndOfInputParser(true))(strValue, 0);
                if (!parseRes.success())
                {
                    throw std::runtime_error(fmt::format("Failed to parse helper reference '{}: {}'{}",
                                                         targetField.dotPath(),
                                                         strValue,
                                                         parsec::formatTrace(strValue, parseRes.trace(), 0)));
                }
                opArgs.emplace_back(parseRes.value());
            }
            else
            {
                // Look if the reference is scaped
                if (strValue.size() >= 2 && strValue[0] == syntax::helper::DEFAULT_ESCAPE
                    && strValue[1] == syntax::field::REF_ANCHOR)
                {
                    opArgs.emplace_back(std::make_shared<Value>(strValue.substr(1)));
                }
                else
                {
                    opArgs.emplace_back(std::make_shared<Value>(std::string(strValue)));
                }
            }

            // Default helper names
            switch (helperType)
            {
                case HelperType::MAP: helperName = "map"; break;
                case HelperType::FILTER: helperName = "filter"; break;
                default: throw std::runtime_error("Invalid helper type");
            }
        }
        else
        {
            auto resParse = parsers::getHelperParser(true)(strValue, 0);
            if (!resParse.success())
            {
                throw std::runtime_error(fmt::format("Failed to parse helper definition '{}: {}'{}",
                                                     targetField.dotPath(),
                                                     strValue,
                                                     parsec::formatTrace(strValue, resParse.trace(), 0)));
            }

            helperName = resParse.value().name;
            opArgs = resParse.value().args;
        }
    }
    else if (jValue.isArray())
    {
        auto arrValue = jValue.getArray().value();
        std::vector<base::Expression> subExpressions;
        for (auto i = 0; i < arrValue.size(); ++i)
        {
            auto targetFieldItem = targetField.dotPath() + "." + std::to_string(i);
            auto def = json::Json::makeObjectJson(targetFieldItem, arrValue[i]);
            subExpressions.emplace_back(baseHelperBuilder(def, buildCtx, helperType));
        }

        auto opName = fmt::format("{}: arrayExpression", targetField.dotPath());
        switch (helperType)
        {
            case HelperType::FILTER: return base::And::create(opName, subExpressions);
            default: return base::Chain::create(opName, subExpressions);
        };
    }
    else if (jValue.isObject())
    {
        auto objValue = jValue.getObject().value();
        std::vector<base::Expression> subExpressions;

        if (helperType == HelperType::MAP)
        {
            subExpressions.emplace_back(setObjectTerm(targetField.jsonPath()));
        }

        for (auto& [key, value] : objValue)
        {
            auto targetFieldItem = targetField.dotPath() + syntax::field::SEPARATOR + key;
            auto def = json::Json::makeObjectJson(targetFieldItem, value);
            subExpressions.emplace_back(baseHelperBuilder(def, buildCtx, helperType));
        }

        if (helperType == HelperType::MAP)
        {
            subExpressions.emplace_back(deleteEmptyObjectTerm(targetField.jsonPath()));
        }

        auto opName = fmt::format("{}: objectExpression", targetField.dotPath());
        switch (helperType)
        {
            case HelperType::FILTER: return base::And::create(opName, subExpressions);
            default: return base::Chain::create(opName, subExpressions);
        };
    }
    else if (jValue.isNull())
    {
        // Null values accepted
        switch (helperType)
        {
            case HelperType::MAP: helperName = "map"; break;
            case HelperType::FILTER: helperName = "filter"; break;
            default: throw std::runtime_error("Invalid helper type");
        }
        opArgs.emplace_back(std::make_shared<Value>(json::Json(jValue)));
    }
    else
    {
        throw std::runtime_error(
            fmt::format("Invalid type for operation definition, got '{}'", json::Json::typeToStr(jValue.type())));
    }

    auto expression = baseHelperBuilder(helperName, targetField, opArgs, buildCtx, helperType);
    return expression;
}

} // namespace builder::builders
