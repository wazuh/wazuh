// SPDX-License-Identifier: AGPL-3.0-or-later
#include "validator.hpp"
#include "valueValidators.hpp"

#include <algorithm>
#include <fmt/format.h>
#include <fmt/ranges.h>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace schemf
{

namespace
{
bool isTemporaryField(const DotPath& name)
{
    if (name.isRoot())
    {
        return false;
    }

    const auto& root = name.parts().front();
    return !root.empty() && root.front() == '_';
}

/**
 * @brief Schema subtree an object value is checked against.
 *
 * A node with children is a closed object: its value must be an object (or an array of them) whose members are all
 * children of the node. A node without children is checked with the validator of its type.
 */
struct SubtreeNode
{
    Type type {Type::ERROR};
    ValueValidator validator;                              ///< Used when the node has no children.
    std::unordered_map<std::string, SubtreeNode> children; ///< Declared properties of a closed object.
};

/** @brief Member of a value that does not fit the subtree. */
struct SubtreeFailure
{
    std::string path;        ///< Path of the member below the validated field.
    std::string reason;      ///< Why the member is not valid.
    Type type {Type::ERROR}; ///< Schema type of the member, ERROR when it is not in the schema.
    bool isMember {false};   ///< False when the value itself is not valid, true for one of its members.
};

/** @brief Arrays directly inside arrays that an object value may carry; bounds the walk of a value. */
constexpr std::size_t MAX_ARRAY_NESTING = 16;

/**
 * @brief Find the node a member name refers to. A name with dots is a path below the node, the way the indexer
 * reads it.
 */
const SubtreeNode* findChild(const SubtreeNode& node, const std::string& key)
{
    if (auto it = node.children.find(key); it != node.children.end())
    {
        return &it->second;
    }

    const auto dot = key.find('.');
    if (dot == std::string::npos)
    {
        return nullptr;
    }

    auto it = node.children.find(key.substr(0, dot));
    return it == node.children.end() ? nullptr : findChild(it->second, key.substr(dot + 1));
}

std::optional<SubtreeFailure> checkSubtree(const SubtreeNode& node, const json::Json& value, std::size_t arrayDepth = 0)
{
    if (value.isNull())
    {
        return std::nullopt;
    }

    if (node.children.empty())
    {
        if (node.validator)
        {
            if (auto error = node.validator(value); base::isError(error))
            {
                return SubtreeFailure {"", error.value().message, node.type};
            }
        }
        return std::nullopt;
    }

    if (value.isArray())
    {
        if (arrayDepth == MAX_ARRAY_NESTING)
        {
            return SubtreeFailure {
                "", fmt::format("Arrays nested deeper than {} levels", MAX_ARRAY_NESTING), node.type};
        }

        const auto items = value.getArray();
        for (const auto& item : items.value())
        {
            if (auto failure = checkSubtree(node, item, arrayDepth + 1))
            {
                return failure;
            }
        }
        return std::nullopt;
    }

    auto members = value.getObject();
    if (!members)
    {
        return SubtreeFailure {"", "Value is not an object", node.type};
    }

    for (const auto& [key, member] : members.value())
    {
        const auto* child = findChild(node, key);
        if (child == nullptr)
        {
            return SubtreeFailure {key, "", Type::ERROR, true};
        }

        if (auto failure = checkSubtree(*child, member))
        {
            failure->path = failure->isMember ? fmt::format("{}.{}", key, failure->path) : key;
            failure->isMember = true;
            return failure;
        }
    }

    return std::nullopt;
}

/** @brief True for the objects whose members are all declared in the schema. */
bool isClosedObject(const Field& field)
{
    return (field.type() == Type::OBJECT || field.type() == Type::NESTED) && !field.properties().empty();
}
} // namespace

void Schema::Validator::registerCompatibles()
{
    // All types are compatible with null jsons type.
    m_compatibles.emplace(Type::BOOLEAN,
                          ValidationInfo {{json::Json::Type::Boolean}, validators::getBoolValidator(), {}});
    m_compatibles.emplace(Type::BYTE,
                          ValidationInfo {{json::Json::Type::Number},
                                          validators::getByteValidator(),
                                          {{Type::INTEGER, true}, {Type::LONG, true}, {Type::SHORT, true}}});
    m_compatibles.emplace(Type::SHORT,
                          ValidationInfo {{json::Json::Type::Number},
                                          validators::getShortValidator(),
                                          {{Type::INTEGER, true}, {Type::LONG, true}, {Type::BYTE, false}}});
    m_compatibles.emplace(Type::INTEGER,
                          ValidationInfo {{json::Json::Type::Number},
                                          validators::getIntegerValidator(),
                                          {{Type::LONG, true}, {Type::SHORT, false}, {Type::BYTE, false}}});
    m_compatibles.emplace(Type::LONG,
                          ValidationInfo {{json::Json::Type::Number},
                                          validators::getLongValidator(),
                                          {{Type::INTEGER, false}, {Type::SHORT, false}, {Type::BYTE, false}}});
    m_compatibles.emplace(
        Type::FLOAT,
        ValidationInfo {{json::Json::Type::Number},
                        validators::getFloatValidator(),
                        {{Type::DOUBLE, true}, {Type::HALF_FLOAT, false}, {Type::SCALED_FLOAT, false}}});
    m_compatibles.emplace(Type::HALF_FLOAT,
                          ValidationInfo {{json::Json::Type::Number},
                                          validators::getFloatValidator(),
                                          {{Type::FLOAT, true}, {Type::DOUBLE, true}, {Type::SCALED_FLOAT, true}}});
    m_compatibles.emplace(Type::SCALED_FLOAT,
                          ValidationInfo {{json::Json::Type::Number},
                                          validators::getFloatValidator(),
                                          {{Type::FLOAT, false}, {Type::HALF_FLOAT, false}, {Type::DOUBLE, true}}});
    m_compatibles.emplace(
        Type::DOUBLE,
        ValidationInfo {{json::Json::Type::Number},
                        validators::getDoubleValidator(),
                        {{Type::FLOAT, false}, {Type::HALF_FLOAT, false}, {Type::SCALED_FLOAT, false}}});
    m_compatibles.emplace(Type::KEYWORD,
                          ValidationInfo {{json::Json::Type::String},
                                          validators::getStringValidator(),
                                          {{Type::TEXT, false},
                                           {Type::MATCH_ONLY_TEXT, false},
                                           {Type::CONSTANT_KEYWORD, false},
                                           {Type::DATE, false},
                                           {Type::DATE_NANOS, false},
                                           {Type::IP, false},
                                           {Type::BINARY, false},
                                           {Type::WILDCARD, false},
                                           {Type::COMPLETION, false},
                                           {Type::SEARCH_AS_YOU_TYPE, false},
                                           {Type::SEMANTIC, false}}});
    m_compatibles.emplace(Type::TEXT,
                          ValidationInfo {{json::Json::Type::String},
                                          validators::getStringValidator(),
                                          {{Type::KEYWORD, false},
                                           {Type::MATCH_ONLY_TEXT, false},
                                           {Type::CONSTANT_KEYWORD, false},
                                           {Type::DATE, false},
                                           {Type::DATE_NANOS, false},
                                           {Type::IP, false},
                                           {Type::BINARY, false},
                                           {Type::WILDCARD, false},
                                           {Type::COMPLETION, false},
                                           {Type::SEARCH_AS_YOU_TYPE, false},
                                           {Type::SEMANTIC, false}}});
    m_compatibles.emplace(Type::MATCH_ONLY_TEXT,
                          ValidationInfo {{json::Json::Type::String},
                                          validators::getStringValidator(),
                                          {{Type::TEXT, false},
                                           {Type::KEYWORD, false},
                                           {Type::CONSTANT_KEYWORD, false},
                                           {Type::WILDCARD, false},
                                           {Type::DATE, false},
                                           {Type::DATE_NANOS, false},
                                           {Type::IP, false},
                                           {Type::BINARY, false},
                                           {Type::SEMANTIC, false},
                                           {Type::COMPLETION, false},
                                           {Type::SEARCH_AS_YOU_TYPE, false}}});
    m_compatibles.emplace(Type::WILDCARD,
                          ValidationInfo {{json::Json::Type::String},
                                          validators::getStringValidator(),
                                          {{Type::KEYWORD, false},
                                           {Type::TEXT, false},
                                           {Type::MATCH_ONLY_TEXT, false},
                                           {Type::CONSTANT_KEYWORD, false},
                                           {Type::DATE, false},
                                           {Type::DATE_NANOS, false},
                                           {Type::IP, false},
                                           {Type::BINARY, false},
                                           {Type::COMPLETION, false},
                                           {Type::SEARCH_AS_YOU_TYPE, false},
                                           {Type::SEMANTIC, false}}});
    m_compatibles.emplace(Type::CONSTANT_KEYWORD,
                          ValidationInfo {{json::Json::Type::String},
                                          validators::getStringValidator(),
                                          {{Type::TEXT, false},
                                           {Type::KEYWORD, false},
                                           {Type::MATCH_ONLY_TEXT, false},
                                           {Type::WILDCARD, false},
                                           {Type::DATE, false},
                                           {Type::DATE_NANOS, false},
                                           {Type::IP, false},
                                           {Type::BINARY, false},
                                           {Type::COMPLETION, false},
                                           {Type::SEARCH_AS_YOU_TYPE, false},
                                           {Type::SEMANTIC, false}}});
    m_compatibles.emplace(
        Type::DATE,
        ValidationInfo {{json::Json::Type::String},
                        validators::getDateValidator(),
                        {{Type::KEYWORD, true}, {Type::TEXT, true}, {Type::WILDCARD, true}, {Type::DATE_NANOS, true}}});
    m_compatibles.emplace(
        Type::DATE_NANOS,
        ValidationInfo {{json::Json::Type::String},
                        validators::getDateNanosValidator(),
                        {{Type::KEYWORD, true}, {Type::TEXT, true}, {Type::WILDCARD, true}, {Type::DATE, true}}});
    m_compatibles.emplace(Type::IP,
                          ValidationInfo {{json::Json::Type::String},
                                          validators::getIpValidator(),
                                          {{Type::KEYWORD, true}, {Type::TEXT, true}, {Type::WILDCARD, true}}});
    m_compatibles.emplace(Type::BINARY,
                          ValidationInfo {{json::Json::Type::String},
                                          validators::getBinaryValidator(),
                                          {{Type::KEYWORD, true}, {Type::TEXT, true}, {Type::WILDCARD, true}}});
    m_compatibles.emplace(Type::OBJECT,
                          ValidationInfo {{json::Json::Type::Object}, validators::getObjectValidator(), {}});
    m_compatibles.emplace(Type::NESTED,
                          ValidationInfo {{json::Json::Type::Object}, validators::getObjectValidator(), {}});
    m_compatibles.emplace(Type::FLAT_OBJECT,
                          ValidationInfo {{json::Json::Type::Object}, validators::getObjectValidator(), {}});
    m_compatibles.emplace(
        Type::GEO_POINT,
        ValidationInfo {{json::Json::Type::Object, json::Json::Type::String}, validators::getGeoValidator(), {}, true});
    m_compatibles.emplace(Type::UNSIGNED_LONG,
                          ValidationInfo {{json::Json::Type::Number}, validators::getUnsignedLongValidator(), {}});
    m_compatibles.emplace(Type::COMPLETION,
                          ValidationInfo {{json::Json::Type::String},
                                          validators::getStringValidator(),
                                          {
                                              {Type::TEXT, false},
                                              {Type::KEYWORD, false},
                                              {Type::MATCH_ONLY_TEXT, false},
                                              {Type::CONSTANT_KEYWORD, false},
                                              {Type::DATE, false},
                                              {Type::DATE_NANOS, false},
                                              {Type::IP, false},
                                              {Type::BINARY, false},
                                              {Type::SEARCH_AS_YOU_TYPE, false},
                                              {Type::SEMANTIC, false},
                                              {Type::WILDCARD, false},
                                          }});
    m_compatibles.emplace(Type::SEARCH_AS_YOU_TYPE,
                          ValidationInfo {{json::Json::Type::String},
                                          validators::getStringValidator(),
                                          {{Type::KEYWORD, false},
                                           {Type::TEXT, false},
                                           {Type::MATCH_ONLY_TEXT, false},
                                           {Type::CONSTANT_KEYWORD, false},
                                           {Type::DATE, false},
                                           {Type::DATE_NANOS, false},
                                           {Type::IP, false},
                                           {Type::BINARY, false},
                                           {Type::COMPLETION, false},
                                           {Type::SEMANTIC, false},
                                           {Type::WILDCARD, false}}});
    m_compatibles.emplace(Type::TOKEN_COUNT,
                          ValidationInfo {{json::Json::Type::Number}, validators::getUnsignedLongValidator(), {}});
    m_compatibles.emplace(Type::SEMANTIC,
                          ValidationInfo {{json::Json::Type::String},
                                          validators::getStringValidator(),
                                          {
                                              {Type::TEXT, false},
                                              {Type::KEYWORD, false},
                                              {Type::MATCH_ONLY_TEXT, false},
                                              {Type::CONSTANT_KEYWORD, false},
                                              {Type::DATE, false},
                                              {Type::DATE_NANOS, false},
                                              {Type::IP, false},
                                              {Type::BINARY, false},
                                              {Type::SEARCH_AS_YOU_TYPE, false},
                                              {Type::COMPLETION, false},
                                              {Type::WILDCARD, false},
                                          }});
    m_compatibles.emplace(Type::JOIN,
                          ValidationInfo {{json::Json::Type::Object}, validators::getObjectValidator(), {}});
    // Incompatible types
    m_compatibles.emplace(Type::KNN_VECTOR,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::SPARSE_VECTOR,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::RANK_FEATURE,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::RANK_FEATURES,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::PERCOLATOR,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::STAR_TREE,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::DERIVED,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::INTEGER_RANGE,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::LONG_RANGE,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::FLOAT_RANGE,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::DOUBLE_RANGE,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::DATE_RANGE,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
    m_compatibles.emplace(Type::IP_RANGE,
                          ValidationInfo {{json::Json::Type::Unknown}, validators::getIncompatibleValidator(), {}});
}

ValueValidator Schema::Validator::runtimeValidator(const DotPath& name) const
{
    const auto field = m_schema.get(name);
    const auto& entry = m_compatibles.at(field.type());

    if (!isClosedObject(field))
    {
        return entry.skipArrayWrap ? entry.validator : asArray(entry.validator);
    }

    // Build the subtree once, the returned validator only reads it
    std::function<SubtreeNode(const Field&)> toNode = [&](const Field& f) -> SubtreeNode
    {
        const auto& info = m_compatibles.at(f.type());
        SubtreeNode node {f.type(), info.skipArrayWrap ? info.validator : asArray(info.validator), {}};
        if (isClosedObject(f))
        {
            for (const auto& [childName, child] : f.properties())
            {
                node.children.emplace(childName, toNode(child));
            }
        }
        return node;
    };

    return [root = std::make_shared<const SubtreeNode>(toNode(field)),
            rootName = name.str()](const json::Json& value) -> base::OptError
    {
        if (auto failure = checkSubtree(*root, value))
        {
            if (!failure->isMember)
            {
                return base::Error {failure->reason};
            }
            if (failure->type == Type::ERROR)
            {
                return base::Error {fmt::format("Field '{}.{}' is not defined in WCS schema", rootName, failure->path)};
            }
            return base::Error {fmt::format("Field '{}.{}' of type '{}' is not valid: {}",
                                            rootName,
                                            failure->path,
                                            typeToStr(failure->type),
                                            failure->reason)};
        }
        return base::noError();
    };
}

base::RespOrError<ValidationResult> Schema::Validator::validate(const DotPath& name, const JTypeToken& token) const
{
    const auto& entry = m_compatibles.at(m_schema.getType(name));

    if (entry.types.find(token.type()) == entry.types.end())
    {
        std::vector<std::string> accepted;
        accepted.reserve(entry.types.size());
        for (const auto& t : entry.types) accepted.push_back(json::Json::typeToStr(t));

        return base::Error {fmt::format("Operation expects a JSON type '{}', but field '{}' does not accept it. "
                                        "Accepted types: [{}]",
                                        json::Json::typeToStr(token.type()),
                                        name,
                                        fmt::join(accepted, ", "))};
    }

    return ValidationResult(runtimeValidator(name));
}

base::RespOrError<ValidationResult> Schema::Validator::validate(const DotPath& name, const STypeToken& token) const
{
    auto sType = m_schema.getType(name);
    // If same schema type return success with no runtime validator, unless the field is an object with declared
    // properties: the type says nothing about the members the value will carry
    if (sType == token.type())
    {
        if (isClosedObject(m_schema.get(name)))
        {
            return ValidationResult(runtimeValidator(name));
        }
        return ValidationResult();
    }

    // If the schema type is compatible with the token type, use the compatible validator if it exists
    const auto& entry = m_compatibles.at(sType);

    const auto& compatible = entry.compatibles.find(token.type());
    if (compatible != entry.compatibles.end())
    {
        if (compatible->second)
        {
            return ValidationResult(asArray(entry.validator));
        }

        return ValidationResult();
    }

    return base::Error {
        fmt::format("Operation expects schema type '{}', but field '{}' is of incompatible schema type '{}'",
                    typeToStr(token.type()),
                    name,
                    typeToStr(sType))};
}

base::RespOrError<ValidationResult> Schema::Validator::validate(const DotPath& name, const ValueToken& token) const
{
    // null is always accepted
    if (token.value().isNull())
    {
        return ValidationResult();
    }

    const auto& entry = m_compatibles.at(m_schema.getType(name));

    // When validating json values, if the schema type has a validator, validate the value
    auto validator = runtimeValidator(name);
    if (entry.validator)
    {
        auto res = validator(token.value());

        if (base::isError(res))
        {
            return base::Error {fmt::format("Field '{}' of type '{}' value validation failed: {}",
                                            name,
                                            typeToStr(m_schema.getType(name)),
                                            res.value().message)};
        }
    }

    // If the value is valid, return success with no runtime validator
    return ValidationResult();
}

base::RespOrError<TargetFieldKind> Schema::Validator::validateTargetField(const DotPath& name) const
{
    // Root target (.) is allowed (e.g. merge operations into event root)
    if (name.isRoot())
    {
        return TargetFieldKind::TEMPORARY;
    }

    // If not a schema field, allow only temporary fields rooted at '_'
    if (!m_schema.hasField(name))
    {
        if (isTemporaryField(name))
        {
            return TargetFieldKind::TEMPORARY;
        }

        return base::Error {fmt::format(
            "Field '{}' is not defined in WCS schema and is not a temporary field (root must start with '_')", name)};
    }

    return TargetFieldKind::SCHEMA;
}

base::RespOrError<ValidationResult> Schema::Validator::validate(const DotPath& name, const ValidationToken& token) const
{
    auto fieldKind = validateTargetField(name);
    if (base::isError(fieldKind))
    {
        return base::getError(fieldKind);
    }

    if (base::getResponse(fieldKind) == TargetFieldKind::TEMPORARY)
    {
        return ValidationResult();
    }

    // If no token, runtime validation only
    if (!token)
    {
        return ValidationResult(runtimeValidator(name));
    }

    // Call the appropriate validation function based on the token type
    if (token->isJType())
    {
        return validate(name, *std::static_pointer_cast<JTypeToken>(token));
    }
    if (token->isSType())
    {
        return validate(name, *std::static_pointer_cast<STypeToken>(token));
    }
    if (token->isValue())
    {
        return validate(name, *std::static_pointer_cast<ValueToken>(token));
    }

    // Base token does not perform build-time validation; return runtime validator
    return ValidationResult(runtimeValidator(name));
}

} // namespace schemf
