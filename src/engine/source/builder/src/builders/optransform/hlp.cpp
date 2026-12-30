// SPDX-License-Identifier: AGPL-3.0-or-later
#include "builders/optransform/hlp.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <optional>
#include <type_traits>

#include <fmt/format.h>

#include <base/logging.hpp>
#include <hlp/hlp.hpp>

using builder::syntax::field::REF_ANCHOR;

namespace
{
using namespace builder::builders;

static_assert(std::is_base_of_v<rapidjson::MemoryPoolAllocator<json::BaseAllocator>, json::Document::AllocatorType>,
              "HLP transforms require the engine pool allocator: parser mappers retain string_views into "
              "the event while mutating it, so replacing the allocator may invalidate those views.");

enum class HLPParserType
{
    ALPHANUMERIC,
    BOOL,
    BYTE,
    LONG,
    FLOAT,
    DOUBLE,
    SCALED_FLOAT,
    TEXT,
    QUOTED,
    BETWEEN,
    BINARY,
    DATE,
    IP,
    URI,
    FQDN,
    FILE,
    JSON,
    XML,
    DSV,
    CSV,
    KV,
    UNSIGNED_LONG,
    INTEGER,
    SHORT,
    HALF_FLOAT
};

auto parserGetter(HLPParserType parserType)
{

    switch (parserType)
    {
        case HLPParserType::ALPHANUMERIC: return hlp::parsers::getAlphanumericParser;
        case HLPParserType::BOOL: return hlp::parsers::getBoolParser;
        case HLPParserType::BYTE: return hlp::parsers::getByteParser;
        case HLPParserType::LONG: return hlp::parsers::getLongParser;
        case HLPParserType::FLOAT: return hlp::parsers::getFloatParser;
        case HLPParserType::DOUBLE: return hlp::parsers::getDoubleParser;
        case HLPParserType::SCALED_FLOAT: return hlp::parsers::getScaledFloatParser;
        case HLPParserType::QUOTED: return hlp::parsers::getQuotedParser;
        case HLPParserType::BETWEEN: return hlp::parsers::getBetweenParser;
        case HLPParserType::BINARY: return hlp::parsers::getBinaryParser;
        case HLPParserType::DATE: return hlp::parsers::getDateParser;
        case HLPParserType::IP: return hlp::parsers::getIPParser;
        case HLPParserType::URI: return hlp::parsers::getUriParser;
        case HLPParserType::FQDN: return hlp::parsers::getFQDNParser;
        case HLPParserType::FILE: return hlp::parsers::getFilePathParser;
        case HLPParserType::JSON: return hlp::parsers::getJSONParser;
        case HLPParserType::XML: return hlp::parsers::getXMLParser;
        case HLPParserType::DSV: return hlp::parsers::getDSVParser;
        case HLPParserType::CSV: return hlp::parsers::getCSVParser;
        case HLPParserType::KV: return hlp::parsers::getKVParser;
        case HLPParserType::UNSIGNED_LONG: return hlp::parsers::getUnsignedLongParser;
        case HLPParserType::INTEGER: return hlp::parsers::getIntegerParser;
        case HLPParserType::SHORT: return hlp::parsers::getShortParser;
        case HLPParserType::HALF_FLOAT: return hlp::parsers::getHalfFloatParser;
        default: throw std::logic_error("Invalid HLP parser type");
    }
}

} // namespace

namespace builder::builders::optransform
{

namespace
{
using ParserBuilder = std::function<hlp::parser::Parser(const hlp::Params& params)>;
/// Builds the parser when what it writes depends on the schema of the target
using SchemaParserBuilder = std::function<hlp::parser::Parser(const hlp::Params& params, const schemf::IValidator&)>;

/**
 * @brief Get the path of the schema field a target is written into.
 *
 * @param targetField Target field of the operation.
 * @return The path of the target as it was written (a name may carry an escaped dot), without the index when the
 * target is an item written by its index ("url.0" is the field "url"). Empty for the event root.
 */
std::string schemaFieldOf(const Reference& targetField)
{
    const DotPath target {targetField.dotPath()};
    const auto& parts = target.parts();
    if (parts.empty())
    {
        return {};
    }

    auto field = targetField.dotPath();
    const auto& last = parts.back();
    if (parts.size() > 1 && std::all_of(last.begin(), last.end(), [](unsigned char c) { return std::isdigit(c); }))
    {
        field.erase(field.size() - last.size() - 1);
    }

    return field;
}

TransformOp hlpBuilder(const Reference& targetField,
                       const std::vector<OpArg>& opArgs,
                       const std::shared_ptr<const IBuildCtx>& buildCtx,
                       const ParserBuilder& parserBuilder,
                       const SchemaParserBuilder& schemaParserBuilder)
{
    // Check if the number of parameters is correct
    utils::assertSize(opArgs, 1, utils::MAX_OP_ARGS);
    utils::assertRef(opArgs, 0);

    // Allowed fields check
    const auto assetType = base::Name(buildCtx->context().assetName).parts().front();
    if (!buildCtx->allowedFields().check(assetType, targetField.dotPath()))
    {
        throw std::runtime_error(fmt::format("Field '{}' is not allowed in '{}'", targetField.dotPath(), assetType));
    }

    // Get parser builder parameters
    std::vector<OpArg> newParameters(opArgs.begin() + 1, opArgs.end());
    hlp::Options hlpOptionsList {};
    hlpOptionsList.reserve(newParameters.size());

    // Check that the rest of parameter are values and get the value
    utils::assertValue(newParameters);
    for (const auto& param : newParameters)
    {
        auto value = std::static_pointer_cast<Value>(param);

        std::string_view sv;
        if (value->getString(sv) != json::RetGet::Success)
        {
            throw std::runtime_error(fmt::format("Got non 'string' parameter {}", value->value().str()));
        }
        hlpOptionsList.emplace_back(sv);
    }

    hlp::parser::Parser parser;
    // The parser name is what a failure trace prints ("Parser <name> failed at: ..."): name it after its target
    hlp::Params params {.name = fmt::format("<{}>", targetField.dotPath()),
                        .targetField = targetField.jsonPath(),
                        .stop = {""},
                        .options = hlpOptionsList};

    const schemf::IValidator* schema = nullptr;
    if (schemaParserBuilder)
    {
        schema = &buildCtx->validator();
        parser = schemaParserBuilder(params, *schema);
    }
    else
    {
        parser = parserBuilder(params);
    }

    // Parser must consume all input, add EOF parser
    parser = hlp::parser::combinator::all({parser, hlp::parsers::getEofParser({.name = "EOF"})});

    // Get the source
    const auto& source = *std::static_pointer_cast<Reference>(opArgs[0]);

    const auto& validator = schema != nullptr ? *schema : buildCtx->validator();
    if (validator.hasField(source.dotPath()))
    {
        auto jType = validator.getJsonType(source.dotPath());
        if (jType != json::Json::Type::String)
        {
            throw std::runtime_error(
                fmt::format("Expected source reference to be of type 'string' but got '{}' which is of type '{}'",
                            source.dotPath(),
                            json::Json::typeToStr(jType)));
        }
    }

    const auto traceName = buildCtx->context().opName;
    const auto successTrace = fmt::format("{} -> Success", traceName);
    const auto failureTrace = fmt::format("{} -> ", traceName);
    const auto failureTrace1 = fmt::format("{} -> Reference '{}' doesn't exist", traceName, source.dotPath());
    const auto failureTrace2 = fmt::format("{} -> Reference '{}' is not a string", traceName, source.dotPath());
    const auto failureTrace3 = fmt::format("{} -> There is still text to analyze after parsing", traceName);
    const auto failureTrace4 = fmt::format("{} -> schema validation failed: ", traceName);

    // An object parsed into an object target must fit the schema subtree of the target
    const auto runValidator = utils::objectTargetValidator(targetField, validator);

    // Return Op
    return [=,
            source = source.jsonPath(),
            target = targetField.jsonPath(),
            isTestMode = buildCtx->isTestMode(),
            parser = std::move(parser)](base::Event event) -> TransformResult
    {
        // Check if source is a reference
        // HLP mappers may retain views into the source while they write the event. The storage of a string that
        // is replaced stays allocated in the document (MemoryPoolAllocator), and Json::setString() copies the
        // value before it replaces one; a view into a value stored inline in its member does not have that
        // protection once the member is overwritten.
        std::string_view sourceValue;
        if (auto ret = event->getString(sourceValue, source); ret != json::RetGet::Success)
        {
            RETURN_FAILURE(isTestMode, event, ret == json::RetGet::NotFound ? failureTrace1 : failureTrace2);
        }

        // What goes into an object target of the schema is validated first, so a value that does not fit never
        // reaches the event: the text is parsed once, and what the parser would write is applied to a document of
        // its own, validated, and only then applied to the event
        if (runValidator != nullptr)
        {
            auto invalid = false;
            const auto validateAndMap = [&](const std::vector<hlp::parser::Mapper>& mappers) -> base::OptError
            {
                json::Json staged;
                for (const auto& mapper : mappers)
                {
                    mapper(staged);
                }

                if (const auto written = staged.getJson(target); written.has_value())
                {
                    if (auto error = runValidator(written.value()); base::isError(error))
                    {
                        invalid = true;
                        return error;
                    }
                }

                for (const auto& mapper : mappers)
                {
                    mapper(*event);
                }

                return base::noError();
            };

            if (auto error = hlp::parser::parse(parser, sourceValue, isTestMode, validateAndMap); error)
            {
                RETURN_FAILURE(isTestMode, event, (invalid ? failureTrace4 : failureTrace) + error.value().message);
            }

            RETURN_SUCCESS(isTestMode, event, successTrace);
        }

        // Parse source
        auto error = hlp::parser::run(parser, sourceValue, *event, isTestMode);
        if (error)
        {
            RETURN_FAILURE(isTestMode, event, failureTrace + error.value().message);
        }

        RETURN_SUCCESS(isTestMode, event, successTrace);
    };
}
} // namespace

namespace detail
{
TransformOp specificHLPBuilder(const Reference& targetField,
                               const std::vector<OpArg>& opArgs,
                               const std::shared_ptr<const IBuildCtx>& buildCtx,
                               const std::function<hlp::parser::Parser(const hlp::Params& params)>& parserBuilder)
{
    return hlpBuilder(targetField, opArgs, buildCtx, parserBuilder, nullptr);
}

} // namespace detail

//*************************************************
//*         HLP Specific parser Helpers           *
//*************************************************
// +parse_bool/[$ref|value]
TransformOp boolParseBuilder(const Reference& targetField,
                             const std::vector<OpArg>& opArgs,
                             const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::BOOL));
}

// +parse_byte/[$ref|value]
TransformOp byteParseBuilder(const Reference& targetField,
                             const std::vector<OpArg>& opArgs,
                             const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::BYTE));
}

// +parse_long/[$ref|value]
TransformOp longParseBuilder(const Reference& targetField,
                             const std::vector<OpArg>& opArgs,
                             const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::LONG));
}

// +parse_float/[$ref|value]
TransformOp floatParseBuilder(const Reference& targetField,
                              const std::vector<OpArg>& opArgs,
                              const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::FLOAT));
}

// +parse_double/[$ref|value]
TransformOp doubleParseBuilder(const Reference& targetField,
                               const std::vector<OpArg>& opArgs,
                               const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::DOUBLE));
}

// +parse_binary/[$ref|value]
TransformOp binaryParseBuilder(const Reference& targetField,
                               const std::vector<OpArg>& opArgs,
                               const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::BINARY));
}

// +parse_date/[$ref|value]
TransformOp dateParseBuilder(const Reference& targetField,
                             const std::vector<OpArg>& opArgs,
                             const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::DATE));
}

// +parse_ip/[$ref|value]
TransformOp ipParseBuilder(const Reference& targetField,
                           const std::vector<OpArg>& opArgs,
                           const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::IP));
}

// +parse_uri/[$ref|value]
TransformOp uriParseBuilder(const Reference& targetField,
                            const std::vector<OpArg>& opArgs,
                            const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // The port is a number where the schema declares it as one ("url.port"); elsewhere it stays the string the
    // assets that parse into a temporary field expect
    const auto uriParser = [&targetField](const hlp::Params& params, const schemf::IValidator& schema)
    {
        if (const auto field = schemaFieldOf(targetField); !field.empty())
        {
            const DotPath port {field + ".port"};
            if (schema.hasField(port) && schema.getJsonType(port) == json::Json::Type::Number)
            {
                return hlp::parsers::getUriNumericPortParser(params);
            }
        }
        return hlp::parsers::getUriParser(params);
    };

    return hlpBuilder(targetField, opArgs, buildCtx, nullptr, uriParser);
}

// +parse_fqdn/[$ref|value]
TransformOp fqdnParseBuilder(const Reference& targetField,
                             const std::vector<OpArg>& opArgs,
                             const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::FQDN));
}

// +parse_file/[$ref|value]
TransformOp filePathParseBuilder(const Reference& targetField,
                                 const std::vector<OpArg>& opArgs,
                                 const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    // A target that declares every member of a file in the schema ("file", "threat.indicator.file") gets them by the
    // names the schema gives them; any other target keeps the names the assets that parse into a temporary field
    // read. A field that only shares some of the names ("url" has "path" and "extension") is not a file.
    const auto fileParser = [&targetField](const hlp::Params& params, const schemf::IValidator& schema)
    {
        if (const auto field = schemaFieldOf(targetField); !field.empty())
        {
            const auto declared = [&schema, &field](const char* member)
            {
                const DotPath path {field + "." + member};
                return schema.hasField(path) && schema.getJsonType(path) == json::Json::Type::String;
            };

            constexpr std::array FILE_MEMBERS {"path", "directory", "name", "extension", "drive_letter"};
            if (std::all_of(FILE_MEMBERS.begin(), FILE_MEMBERS.end(), declared))
            {
                return hlp::parsers::getFileFieldParser(params);
            }
        }
        return hlp::parsers::getFilePathParser(params);
    };

    return hlpBuilder(targetField, opArgs, buildCtx, nullptr, fileParser);
}

// +parse_json/[$ref|value]
TransformOp jsonParseBuilder(const Reference& targetField,
                             const std::vector<OpArg>& opArgs,
                             const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::JSON));
}

// +parse_xml/[$ref|value]
TransformOp xmlParseBuilder(const Reference& targetField,
                            const std::vector<OpArg>& opArgs,
                            const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::XML));
}

// +parse_cvs/[$ref|value]/parser options
TransformOp csvParseBuilder(const Reference& targetField,
                            const std::vector<OpArg>& opArgs,
                            const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::CSV));
}

// +parse_dvs/[$ref|value]/parser options
TransformOp dsvParseBuilder(const Reference& targetField,
                            const std::vector<OpArg>& opArgs,
                            const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::DSV));
}

// +parse_kv/[$ref|value]
TransformOp keyValueParseBuilder(const Reference& targetField,
                                 const std::vector<OpArg>& opArgs,
                                 const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::KV));
}

// +parse_quoted/[$ref|value]
TransformOp quotedParseBuilder(const Reference& targetField,
                               const std::vector<OpArg>& opArgs,
                               const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::QUOTED));
}

TransformOp betweenParseBuilder(const Reference& targetField,
                                const std::vector<OpArg>& opArgs,
                                const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::BETWEEN));
}

// +parse_alphanumeric/[$ref|value]
TransformOp alphanumericParseBuilder(const Reference& targetField,
                                     const std::vector<OpArg>& opArgs,
                                     const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::ALPHANUMERIC));
}

// +parse_unsigned_long/[$ref|value]
TransformOp unsignedLongParseBuilder(const Reference& targetField,
                                     const std::vector<OpArg>& opArgs,
                                     const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::UNSIGNED_LONG));
}

// +parse_integer/[$ref|value]
TransformOp integerParseBuilder(const Reference& targetField,
                                const std::vector<OpArg>& opArgs,
                                const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::INTEGER));
}

// +parse_short/[$ref|value]
TransformOp shortParseBuilder(const Reference& targetField,
                              const std::vector<OpArg>& opArgs,
                              const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::SHORT));
}

// +parse_half_float/[$ref|value]
TransformOp halfFloatParseBuilder(const Reference& targetField,
                                  const std::vector<OpArg>& opArgs,
                                  const std::shared_ptr<const IBuildCtx>& buildCtx)
{
    return detail::specificHLPBuilder(targetField, opArgs, buildCtx, parserGetter(HLPParserType::HALF_FLOAT));
}

} // namespace builder::builders::optransform
