// SPDX-License-Identifier: AGPL-3.0-or-later
#include "cmstore/icmstore.hpp"
#include <algorithm>
#include <memory>
#include <sstream>
#include <vector>

#include <eMessages/tester.pb.h>
#include <router/iapi.hpp>

#include <api/adapter/adapter.hpp>
#include <api/adapter/helpers.hpp>
#include <api/tester/handlers.hpp>
#include <base/dotPath.hpp>
#include <base/logging.hpp>

namespace api::tester::handlers
{
namespace eTester = ::com::wazuh::api::engine::tester;
namespace eEngine = ::com::wazuh::api::engine;
using namespace adapter::helpers;

template<typename RequestType>
using TesterAndRequest = std::pair<std::shared_ptr<::router::ITesterAPI>, RequestType>; ///< Tester and request

namespace
{

/**
 * @brief Transform a router::test::Entry to a eTester::Session
 *
 * @param entry Entry to transform
 * @return eTester::Session
 */
eTester::Session toSession(const ::router::test::Entry& entry, const std::weak_ptr<cm::store::ICMStore>& wStore)
{
    eTester::Session session;
    session.set_name(entry.name());
    session.set_namespaceid(entry.namespaceId().toStr());
    session.set_lifetime(static_cast<uint32_t>(entry.lifetime()));
    if (entry.description().has_value())
    {
        session.mutable_description()->assign(entry.description().value());
    }

    eTester::State state = ::router::env::State::ENABLED == entry.status()    ? eTester::State::ENABLED
                           : ::router::env::State::DISABLED == entry.status() ? eTester::State::DISABLED
                                                                              : eTester::State::STATE_UNKNOWN;

    session.set_entry_status(state);
    session.set_last_use(static_cast<uint32_t>(entry.lastUse()));
    return session;
}

/// Start of the request error a test run answers when its output event does not fit the response format.
constexpr auto OUTPUT_NOT_SHOWABLE {
    "The output event cannot be shown in the response (it may nest deeper than the response format allows)"};

/**
 * @brief Build the response of a test run.
 *
 * The output event travels as a protobuf Struct, whose JSON form nests far less deep than the parsers
 * accept. An event that converts into the Struct can still be refused when the response is
 * serialised, so that step is checked here too: both are properties of the tested input and are
 * answered as a request error, not as an internal one.
 *
 * @tparam Res Response type of the handler.
 * @param eResponse Response carrying the run result.
 * @return The HTTP response.
 */
template<typename Res>
httpsrv::Response runResponse(const Res& eResponse)
{
    const auto serialized = eMessage::eMessageToJson<Res>(eResponse);
    if (std::holds_alternative<base::Error>(serialized))
    {
        return adapter::userErrorResponse<Res>(
            fmt::format("{}: {}", OUTPUT_NOT_SHOWABLE, std::get<base::Error>(serialized).message));
    }

    httpsrv::Response response;
    response.status = 200;
    response.setContent(std::get<std::string>(serialized), "application/json");
    return response;
}

/**
 * @brief Transform a router::test::Output to a eTester::Result
 *
 * @param output Output to transform
 * @return eTester::Result
 */
eTester::Result fromOutput(const ::router::test::Output& output)
{
    eTester::Result result {};

    // Set event - Convert json::Json to google::protobuf::Struct
    auto structOrErr = eMessage::eMessageFromJson<google::protobuf::Struct>(output.event()->str());
    if (std::holds_alternative<base::Error>(structOrErr))
    {
        throw std::runtime_error(
            fmt::format("{}: {}", OUTPUT_NOT_SHOWABLE, std::get<base::Error>(structOrErr).message));
    }
    *result.mutable_output() = std::get<google::protobuf::Struct>(structOrErr);

    // Set traces
    for (const auto& [assetName, assetTrace] : output.traceList())
    {
        eTester::Result_AssetTrace eTrace {};
        eTrace.set_asset(assetName);
        eTrace.set_success(assetTrace.success);
        for (const auto& trace : assetTrace.traces)
        {
            eTrace.add_traces(trace);
        }

        result.mutable_asset_traces()->Add(std::move(eTrace));
    }

    return result;
}

std::variant<std::string, json::Json> validatePublicMetadata(const json::Json& metadataObj)
{
    // Empty metadata is allowed
    if (metadataObj.isEmpty())
    {
        return json::Json("{}");
    }

    if (metadataObj.size() > 1)
    {
        return "If not empty metadata must contain only 'wazuh' as the top-level key";
    }

    auto wazuhMetadataObject = metadataObj.getJson("/wazuh");
    if (!wazuhMetadataObject.has_value() || !wazuhMetadataObject->isObject())
    {
        return "Metadata should contain 'wazuh' as root";
    }

    return wazuhMetadataObject.value();
}

bool validateMetadataLeaves(const json::Json& node,
                            const std::shared_ptr<schemf::IValidator>& schemaValidator,
                            std::string& currentPath,
                            std::string& error)
{
    if (node.isObject())
    {
        auto objOpt = node.getObject();
        if (!objOpt.has_value())
        {
            return true;
        }

        for (const auto& [key, value] : objOpt.value())
        {
            const auto originalSize = currentPath.size();
            if (!currentPath.empty())
            {
                currentPath.push_back('.');
            }
            currentPath.append(key);

            if (!validateMetadataLeaves(value, schemaValidator, currentPath, error))
            {
                return false;
            }

            currentPath.resize(originalSize);
        }

        return true;
    }

    try
    {
        const auto& dotPath = DotPath(currentPath);
        if (base::isError(schemaValidator->validate(dotPath, node)))
        {
            error = fmt::format("Metadata field '{}' doesn't exist or doesn't match the expected one from the schema",
                                dotPath.str());
            return false;
        }
    }
    catch (const std::exception& e)
    {
        error = fmt::format("Error validating metadata path '{}': {}", currentPath, e.what());
        return false;
    }

    return true;
}

/**
 * @brief Build a Result_ValidationError protobuf message.
 *
 * @param path Field path in the output event (dot notation, may include array indices like `foo[0].bar`).
 * @param kind Error kind string: `"unknown_field"`, `"temporary_field_not_allowed"`, or `"invalid_type"`.
 * @param expected Expected WCS type string. Only set for `invalid_type` errors (e.g. `"keyword"`, `"long"`).
 * @param actual Actual JSON type string of the value. Only set for `invalid_type` errors (e.g. `"number"`, `"string"`).
 * @return eTester::Result_ValidationError Populated validation error message.
 */
eTester::Result_ValidationError makeValidationError(const std::string& path,
                                                    const std::string& kind,
                                                    const std::string& expected = {},
                                                    const std::string& actual = {})
{
    eTester::Result_ValidationError err;
    err.set_path(path);
    err.set_kind(kind);
    if (!expected.empty())
    {
        err.set_expected(expected);
    }
    if (!actual.empty())
    {
        err.set_actual(actual);
    }
    return err;
}

std::string joinPath(const std::string& base, const std::string& key)
{
    return base.empty() ? key : base + "." + key;
}

std::string appendIndexToReportPath(const std::string& base, size_t idx)
{
    return base.empty() ? fmt::format("[{}]", idx) : fmt::format("{}[{}]", base, idx);
}

/**
 * @brief Classify a schema field using validateTargetField from the IValidator.
 *
 * @param schemaPath Index-free dot path used for schema lookup (e.g. `"event.category"`).
 * @param reportPath Path exposed in validation errors, may include array indices (e.g. `"event.category[1]"`).
 * @param schema The WCS schema validator.
 * @param errors Output vector where a validation error is appended when the field is temporary or unknown.
 * @return true if the field is a SCHEMA field and traversal should continue.
 * @return false if the field was classified as temporary or unknown (error already pushed).
 */
bool classifyField(const std::string& schemaPath,
                   const std::string& reportPath,
                   const schemf::IValidator& schema,
                   std::vector<eTester::Result_ValidationError>& errors)
{
    const DotPath dotPath(schemaPath);
    auto fieldKind = schema.validateTargetField(dotPath);

    if (base::isError(fieldKind))
    {
        // validateTargetField returns error for fields not in schema and not temporary
        errors.push_back(makeValidationError(reportPath, "unknown_field"));
        return false;
    }

    if (base::getResponse(fieldKind) == schemf::TargetFieldKind::TEMPORARY)
    {
        errors.push_back(makeValidationError(reportPath, "temporary_field_not_allowed"));
        return false;
    }

    return true; // SCHEMA field
}

/**
 * @brief Recursively validate the output event against WCS and collect validation errors.
 *
 * @param node The JSON node to validate.
 * @param schema The WCS schema validator.
 * @param schemaPath Index-free dot path used for schema lookup (always without array indices).
 * @param reportPath Path exposed in validation errors (may include array indices like `foo[0].bar`).
 * @param errors Output vector where validation errors are appended.
 * @param isArrayItem Whether the current node is an element inside an array field.
 *
 * @note Rules applied during traversal:
 *   - Temporary fields rooted at `_` are reported once and the subtree is skipped.
 *   - Unknown fields are reported once and the subtree is skipped.
 *   - Field classification uses IValidator::validateTargetField (no duplicated logic).
 *   - Type validation uses IValidator::validate(DotPath, json::Json).
 *   - Empty known objects/arrays are valid.
 *   - Arrays reuse the same schemaPath for all items.
 *   - Nested arrays are reported as `invalid_type`.
 *   - FLAT_OBJECT and GEO_POINT fields are treated as opaque and their children are not validated.
 */
void collectOutputErrors(const json::Json& node,
                         const schemf::IValidator& schema,
                         const std::string& schemaPath,
                         const std::string& reportPath,
                         std::vector<eTester::Result_ValidationError>& errors,
                         bool isArrayItem = false)
{
    // Root object has no schema field to classify.
    if (!schemaPath.empty())
    {
        if (!classifyField(schemaPath, reportPath, schema, errors))
        {
            return; // temporary or unknown — subtree skipped
        }
    }

    // Null accepted and treated as a missing value for every type.
    if (node.isNull())
    {
        return;
    }

    if (node.isObject())
    {
        if (!schemaPath.empty())
        {
            const DotPath dotPath(schemaPath);
            try
            {
                auto validation = schema.validate(dotPath, node);
                if (base::isError(validation))
                {
                    errors.push_back(makeValidationError(reportPath,
                                                         "invalid_type",
                                                         schemf::typeToStr(schema.getType(dotPath)),
                                                         json::Json::typeToStr(node.type())));
                    return;
                }

                if (schema.getType(dotPath) == schemf::Type::FLAT_OBJECT
                    || schema.getType(dotPath) == schemf::Type::GEO_POINT)
                {
                    return;
                }
            }
            catch (const std::exception&)
            {
                errors.push_back(
                    makeValidationError(reportPath, "invalid_type", {}, json::Json::typeToStr(node.type())));
                return;
            }
        }

        auto objOpt = node.getObject();
        if (!objOpt.has_value())
        {
            return;
        }

        auto entries = std::move(objOpt.value());

        for (const auto& [key, value] : entries)
        {
            collectOutputErrors(value, schema, joinPath(schemaPath, key), joinPath(reportPath, key), errors, false);
        }

        return;
    }

    if (node.isArray())
    {
        if (!schemaPath.empty())
        {
            const DotPath dotPath(schemaPath);
            if (schema.getType(dotPath) == schemf::Type::GEO_POINT)
            {
                // GEO_POINT allows arrays of two floats as representation.
                auto validation = schema.validate(dotPath, node);
                if (base::isError(validation))
                {
                    errors.push_back(makeValidationError(reportPath,
                                                         "invalid_type",
                                                         schemf::typeToStr(schema.getType(dotPath)),
                                                         json::Json::typeToStr(node.type())));
                }
                return;
            }
            else if (isArrayItem)
            {
                // Arrays of arrays are not supported. Report as invalid_type.
                try
                {
                    errors.push_back(makeValidationError(reportPath,
                                                         "invalid_type",
                                                         schemf::typeToStr(schema.getType(dotPath)),
                                                         json::Json::typeToStr(node.type())));
                }
                catch (const std::exception&)
                {
                    errors.push_back(
                        makeValidationError(reportPath, "invalid_type", {}, json::Json::typeToStr(node.type())));
                }
                return;
            }
        }

        auto arrOpt = node.getArray();
        if (!arrOpt.has_value())
        {
            return;
        }

        size_t idx = 0;
        for (const auto& item : arrOpt.value())
        {
            collectOutputErrors(item, schema, schemaPath, appendIndexToReportPath(reportPath, idx), errors, true);
            ++idx;
        }

        return;
    }

    // Scalar leaf
    if (schemaPath.empty())
    {
        return;
    }

    try
    {
        const DotPath dotPath(schemaPath);
        auto validation = schema.validate(dotPath, node);
        if (base::isError(validation))
        {
            errors.push_back(makeValidationError(reportPath,
                                                 "invalid_type",
                                                 schemf::typeToStr(schema.getType(dotPath)),
                                                 json::Json::typeToStr(node.type())));
        }
    }
    catch (const std::exception&)
    {
        errors.push_back(makeValidationError(reportPath, "invalid_type", {}, json::Json::typeToStr(node.type())));
    }
}

/**
 * @brief Validate the final output event from the pipeline against the WCS schema.
 *
 * @param outputJson The final output event as json::Json.
 * @param schema The WCS schema validator.
 * @return eTester::Result_Validation Validation summary with any errors found.
 */
eTester::Result_Validation validateOutputEvent(const json::Json& outputJson, const schemf::IValidator& schema)
{
    std::vector<eTester::Result_ValidationError> errors;
    collectOutputErrors(outputJson, schema, "", "", errors, false);

    // Sort errors for deterministic output
    std::sort(errors.begin(),
              errors.end(),
              [](const auto& a, const auto& b)
              {
                  if (a.path() != b.path())
                  {
                      return a.path() < b.path();
                  }
                  return a.kind() < b.kind();
              });

    eTester::Result_Validation validation;
    validation.set_valid(errors.empty());
    for (auto& err : errors)
    {
        *validation.add_errors() = std::move(err);
    }
    return validation;
}

/**
 * @brief Tells whether the body of a run request names a trace level the endpoint does not have.
 *
 * The request parser ignores an enum value it does not know and leaves the default (NONE), so the level is
 * read from the body as it was sent: one of the names, or its number.
 *
 * @return The error for the caller, or nothing when the level is absent or valid.
 */
std::optional<std::string> unknownTraceLevelInBody(std::string_view body)
{
    const auto isLevelNumber = [](double number)
    {
        return number == static_cast<int>(number) && number >= eTester::TraceLevel_MIN
               && number <= eTester::TraceLevel_MAX;
    };

    try
    {
        // The body is a view into the transport's buffer, not a terminated string
        const json::Json parsed {std::string {body}.c_str()};

        // The request parser takes the field under both spellings
        for (const auto* path : {"/trace_level", "/traceLevel"})
        {
            if (!parsed.exists(path) || parsed.isNull(path))
            {
                continue;
            }

            std::string level;
            if (parsed.getString(level, path) == json::RetGet::Success)
            {
                // What the parser reads as a level: a name, or a number written as a string. An empty
                // string is no level (NONE)
                eTester::TraceLevel known {};
                const bool isNumber = level.size() == 1 && level[0] >= '0' && isLevelNumber(level[0] - '0');
                if (level.empty() || isNumber || eTester::TraceLevel_Parse(level, &known))
                {
                    continue;
                }
                return fmt::format("Invalid trace level: {}. Only support: NONE, ASSET_ONLY, ALL",
                                   truncateForMessage(level));
            }

            if (const auto number = parsed.getNumberAsDouble(path); number.has_value() && isLevelNumber(*number))
            {
                continue;
            }
            return std::string {"Invalid trace level. Only support: NONE, ASSET_ONLY, ALL"};
        }
    }
    catch (const std::exception&)
    {
        // Not a JSON document: the request parser has already answered for it
    }

    return std::nullopt;
}

} // namespace

adapter::RouteHandler sessionPost(const std::shared_ptr<::router::ITesterAPI>& tester)
{
    return [wTester = std::weak_ptr<::router::ITesterAPI>(tester)](const auto& req, auto& res)
    {
        using RequestType = eTester::SessionPost_Request;
        using ResponseType = eEngine::GenericStatus_Response;

        auto result = adapter::getReqAndHandler<RequestType, ResponseType, ::router::ITesterAPI>(req, wTester);
        if (adapter::isError(result))
        {
            res = adapter::getErrorResp(result);
            return;
        }

        auto [tester, protoReq] = adapter::getRes(result);

        // Validate the params request
        auto protoSession = tryGetProperty<ResponseType, eTester::SessionPost>(
            protoReq.has_session(), [&protoReq]() { return protoReq.session(); }, "session", "session");
        if (adapter::isError(protoSession))
        {
            res = adapter::getErrorResp(protoSession);
            return;
        }

        auto namespaceId = tryGetProperty<ResponseType, cm::store::NamespaceId>(
            true,
            [&protoSession]() { return cm::store::NamespaceId(adapter::getRes(protoSession).namespaceid()); },
            "policy",
            "name");
        if (adapter::isError(namespaceId))
        {
            res = adapter::getErrorResp(namespaceId);
            return;
        }

        // Add the session
        ::router::test::EntryPost entryPost(
            protoReq.session().name(), adapter::getRes(namespaceId), protoReq.session().lifetime());

        if (protoReq.session().has_description() && !protoReq.session().description().empty())
        {
            entryPost.description(protoReq.session().description());
        }

        auto error = tester->postTestEntry(entryPost);
        if (base::isError(error))
        {
            res = adapter::userErrorResponse<ResponseType>(base::getError(error).message);
            return;
        }

        ResponseType eResponse;
        eResponse.set_status(eEngine::ReturnStatus::OK);
        res = adapter::userResponse(eResponse);
    };
}

adapter::RouteHandler sessionDelete(const std::shared_ptr<::router::ITesterAPI>& tester)
{
    return [wTester = std::weak_ptr<::router::ITesterAPI>(tester)](const auto& req, auto& res)
    {
        using RequestType = eTester::SessionDelete_Request;
        using ResponseType = eEngine::GenericStatus_Response;

        auto result = adapter::getReqAndHandler<RequestType, ResponseType, ::router::ITesterAPI>(req, wTester);
        if (adapter::isError(result))
        {
            res = adapter::getErrorResp(result);
            return;
        }

        auto [tester, protoReq] = adapter::getRes(result);

        // Validate request
        auto name = tryGetProperty<ResponseType, base::Name>(
            true, [&protoReq]() { return base::Name(protoReq.name()); }, "name", "name");
        if (adapter::isError(name))
        {
            res = adapter::getErrorResp(name);
            return;
        }

        // Delete the session
        auto error = tester->deleteTestEntry(adapter::getRes(name));
        if (base::isError(error))
        {
            res = adapter::userErrorResponse<ResponseType>(error.value().message);
            return;
        }

        ResponseType eResponse;
        eResponse.set_status(eEngine::ReturnStatus::OK);
        res = adapter::userResponse(eResponse);
    };
}

adapter::RouteHandler sessionGet(const std::shared_ptr<::router::ITesterAPI>& tester,
                                 const std::shared_ptr<cm::store::ICMStore>& store)
{
    return [wTester = std::weak_ptr<::router::ITesterAPI>(tester),
            wStore = std::weak_ptr<cm::store::ICMStore>(store)](const auto& req, auto& res)
    {
        using RequestType = eTester::SessionGet_Request;
        using ResponseType = eTester::SessionGet_Response;

        // Validate request
        auto result = adapter::getReqAndHandler<RequestType, ResponseType, ::router::ITesterAPI>(req, wTester);
        if (adapter::isError(result))
        {
            res = adapter::getErrorResp(result);
            return;
        }

        auto [tester, protoReq] = adapter::getRes(result);

        // Get the session
        auto entry = tester->getTestEntry(protoReq.name());
        if (base::isError(entry))
        {
            res = adapter::userErrorResponse<ResponseType>(base::getError(entry).message);
            return;
        }

        ResponseType eResponse;
        eResponse.mutable_session()->CopyFrom(toSession(base::getResponse(entry), wStore));
        eResponse.set_status(eEngine::ReturnStatus::OK);
        res = adapter::userResponse(eResponse);
    };
}

adapter::RouteHandler sessionReload(const std::shared_ptr<::router::ITesterAPI>& tester)
{
    return [wTester = std::weak_ptr<::router::ITesterAPI>(tester)](const auto& req, auto& res)
    {
        using RequestType = eTester::SessionReload_Request;
        using ResponseType = eEngine::GenericStatus_Response;

        auto result = adapter::getReqAndHandler<RequestType, ResponseType, ::router::ITesterAPI>(req, wTester);
        if (adapter::isError(result))
        {
            res = adapter::getErrorResp(result);
            return;
        }

        auto [tester, protoReq] = adapter::getRes(result);

        // Validate the params request
        auto name = tryGetProperty<ResponseType, base::Name>(
            true, [&protoReq]() { return base::Name(protoReq.name()); }, "name", "name");
        if (adapter::isError(name))
        {
            res = adapter::getErrorResp(name);
            return;
        }

        // Execute the command
        const auto& getResult = tester->reloadTestEntry(adapter::getRes(name));
        if (base::isError(getResult))
        {
            res = adapter::userErrorResponse<ResponseType>(base::getError(getResult).message);
            return;
        }

        ResponseType eResponse;
        eResponse.set_status(eEngine::ReturnStatus::OK);
        res = adapter::userResponse(eResponse);
    };
}

adapter::RouteHandler tableGet(const std::shared_ptr<::router::ITesterAPI>& tester,
                               const std::shared_ptr<cm::store::ICMStore>& store)
{
    return [wTester = std::weak_ptr<::router::ITesterAPI>(tester),
            wStore = std::weak_ptr<cm::store::ICMStore>(store)](const auto& req, auto& res)
    {
        using RequestType = eTester::TableGet_Request;
        using ResponseType = eTester::TableGet_Response;

        auto result = adapter::getReqAndHandler<RequestType, ResponseType, ::router::ITesterAPI>(req, wTester);
        if (adapter::isError(result))
        {
            res = adapter::getErrorResp(result);
            return;
        }

        auto [tester, protoReq] = adapter::getRes(result);

        // Get the table
        auto entries = tester->getTestEntries();

        // Create the response
        ResponseType eResponse;
        for (const auto& entry : entries)
        {
            eResponse.add_sessions()->CopyFrom(toSession(entry, wStore));
        }
        eResponse.set_status(eEngine::ReturnStatus::OK);
        res = adapter::userResponse(eResponse);
    };
}

adapter::RouteHandler runPost(const std::shared_ptr<::router::ITesterAPI>& tester,
                              const base::eventParsers::ProtocolHandler& protocolHandler,
                              const std::shared_ptr<schemf::IValidator>& schemaValidator)
{
    return [wTester = std::weak_ptr<::router::ITesterAPI>(tester),
            protocolHandler,
            wSchemaValidator = std::weak_ptr<schemf::IValidator>(schemaValidator)](const auto& req, auto& res)
    {
        using RequestType = eTester::RunPost_Request;
        using ResponseType = eTester::RunPost_Response;

        // Validate request
        auto result = adapter::getReqAndHandler<RequestType, ResponseType, ::router::ITesterAPI>(req, wTester);
        if (adapter::isError(result))
        {
            res = adapter::getErrorResp(result);
            return;
        }

        auto [tester, protoReq] = adapter::getRes(result);

        // Both fields are checked before the test is queued: a run without a session name would only end at
        // the tester timeout, and a trace level the parser does not know would run as NONE
        if (protoReq.name().empty())
        {
            res = adapter::userErrorResponse<ResponseType>("Missing /name: the name of the session is required");
            return;
        }
        if (const auto levelError = unknownTraceLevelInBody(req.body); levelError.has_value())
        {
            res = adapter::userErrorResponse<ResponseType>(*levelError);
            return;
        }

        // Checks params
        using OTraceLavel = ::router::test::Options::TraceLevel;
        OTraceLavel traceLevel = protoReq.trace_level() == eTester::TraceLevel::NONE         ? OTraceLavel::NONE
                                 : protoReq.trace_level() == eTester::TraceLevel::ASSET_ONLY ? OTraceLavel::ASSET_ONLY
                                                                                             : OTraceLavel::ALL;

        // Find the list of assets to trace
        std::unordered_set<std::string> assetToTrace {};
        if (traceLevel != OTraceLavel::NONE)
        {
            // Get the assets of the policy filtered by namespaces
            auto resPolicyAssets = tester->getAssets(protoReq.name());
            if (base::isError(resPolicyAssets))
            {
                res = adapter::userErrorResponse<ResponseType>(base::getError(resPolicyAssets).message);
                return;
            }

            auto& policyAssets = base::getResponse(resPolicyAssets);

            if (protoReq.asset_trace_size() == 0)
            {
                assetToTrace = std::move(policyAssets);
            }
            else // If eRequest.assets() has assets, then only those assets should be traced
            {
                std::unordered_set<std::string> requestAssets {};
                for (const auto& asset : protoReq.asset_trace())
                {
                    if (policyAssets.find(asset) == policyAssets.end())
                    {
                        const auto message = fmt::format("Asset {} not found in store", truncateForMessage(asset));
                        res = adapter::userErrorResponse<ResponseType>(message);
                        return;
                    }
                    requestAssets.insert(asset);
                }
                assetToTrace = std::move(requestAssets);
            }
        }

        // Create The event to test
        base::Event event;
        json::Json agentMetadata;

        // Use provided agent_metadata if available, otherwise use empty struct
        if (protoReq.has_agent_metadata())
        {
            auto jsonOrErr = getJsonFieldFromBody(req.body, "/agent_metadata", "Field /agent_metadata cannot be empty");
            if (base::isError(jsonOrErr))
            {
                res = adapter::userErrorResponse<ResponseType>(base::getError(jsonOrErr).message);
                return;
            }

            agentMetadata = std::move(base::getResponse(jsonOrErr));
        }
        else
        {
            agentMetadata = json::Json("{}");
        }

        try
        {
            event = protocolHandler(protoReq.event(), agentMetadata);
        }
        catch (const std::exception& e)
        {
            res = adapter::userErrorResponse<ResponseType>(fmt::format("Error parsing event: {}", e.what()));
            return;
        }

        // Run the test
        auto opt = ::router::test::Options(traceLevel, assetToTrace, protoReq.name());

        auto futureResult = tester->ingestTest(std::move(event), opt);
        event = nullptr;

        // Bounded by analysisd.server_api_timeout (milliseconds). Only an expired wait is a timeout
        if (futureResult.wait_for(std::chrono::milliseconds(tester->getTestTimeout())) == std::future_status::timeout)
        {
            res = adapter::userErrorResponse<ResponseType>("Timeout waiting for ingestTest");
            return;
        }
        auto response = futureResult.get();

        if (base::isError(response))
        {
            res = adapter::userErrorResponse<ResponseType>(base::getError(response).message);
            return;
        }

        ResponseType eResponse {};
        // The response carries the event as a protobuf Struct, which nests far less deep than the
        // parsers accept: an event it cannot hold is a property of the tested input, answered as such
        // instead of escaping as an uncaught 500.
        eTester::Result eResult {};
        try
        {
            eResult = fromOutput(base::getResponse(response));
        }
        catch (const std::exception& e)
        {
            res = adapter::userErrorResponse<ResponseType>(e.what());
            return;
        }

        // Validate the final output event against WCS schema (informational, non-blocking)
        if (auto schemaValidatorLocked = wSchemaValidator.lock())
        {
            const auto& outputEvent = base::getResponse(response).event();
            if (outputEvent)
            {
                *eResult.mutable_validation() = validateOutputEvent(*outputEvent, *schemaValidatorLocked);
            }
        }

        eResponse.mutable_result()->CopyFrom(std::move(eResult));
        eResponse.set_status(eEngine::ReturnStatus::OK);
        res = runResponse(eResponse);
    };
}

adapter::RouteHandler publicRunPost(const std::shared_ptr<::router::ITesterAPI>& tester,
                                    const base::eventParsers::PublicProtocolHandler& protocolHandler,
                                    const std::shared_ptr<schemf::IValidator>& schemaValidator)
{
    return [wTester = std::weak_ptr<::router::ITesterAPI>(tester),
            protocolHandler,
            wSchemaValidator = std::weak_ptr<schemf::IValidator>(schemaValidator)](const auto& req, auto& res)
    {
        using RequestType = eTester::PublicRunPost_Request;
        using ResponseType = eTester::RunPost_Response;

        // Validate request
        auto result = adapter::getReqAndHandler<RequestType, ResponseType, ::router::ITesterAPI>(req, wTester);
        if (adapter::isError(result))
        {
            res = adapter::getErrorResp(result);
            return;
        }

        auto [tester, protoReq] = adapter::getRes(result);

        // The indexer stores the queue as a signed byte: a value above 127 would never be indexed. The ingest socket
        // accepts the same range (base::eventParsers::parseLegacyEvent).
        const uint32_t q = protoReq.queue();
        if (q == 0)
        {
            res =
                adapter::userErrorResponse<ResponseType>(fmt::format("queue is required and must be non-zero ({}..{})",
                                                                     base::eventParsers::MIN_QUEUE_ID,
                                                                     base::eventParsers::MAX_QUEUE_ID));
            return;
        }

        if (q > static_cast<uint32_t>(base::eventParsers::MAX_QUEUE_ID))
        {
            res = adapter::userErrorResponse<ResponseType>(fmt::format("Invalid queue: {} (must be {}..{})",
                                                                       q,
                                                                       base::eventParsers::MIN_QUEUE_ID,
                                                                       base::eventParsers::MAX_QUEUE_ID));
            return;
        }

        const auto queue = static_cast<uint8_t>(q);

        // Checks params: an absent or empty trace level means NONE (callers such as the indexer's logtest only
        // forward the field when their user sets it).
        using OTraceLavel = ::router::test::Options::TraceLevel;
        OTraceLavel traceLevel = OTraceLavel::NONE;
        if (!protoReq.trace_level().empty())
        {
            traceLevel = ::router::test::Options::stringToTraceLevel(protoReq.trace_level());
        }
        if (traceLevel == OTraceLavel::UNKNOWN)
        {
            const auto shownLevel = truncateForMessage(protoReq.trace_level());
            res = adapter::userErrorResponse<ResponseType>(
                fmt::format("Invalid trace level: {}. Only support: NONE, ASSET_ONLY, ALL", shownLevel));
            return;
        }

        json::Json metadata {"{}"};
        std::string eventStr {};
        if (protoReq.has_metadata())
        {
            auto metadataOrError = getJsonFieldFromBody(req.body, "/metadata", "Field /metadata cannot be empty");
            if (base::isError(metadataOrError))
            {
                res = adapter::userErrorResponse<ResponseType>(base::getError(metadataOrError).message);
                return;
            }

            metadata = std::move(base::getResponse(metadataOrError));
            if (!metadata.isObject())
            {
                res = adapter::userErrorResponse<ResponseType>("Metadata must be a JSON object");
                return;
            }

            auto errorOrMetadata = validatePublicMetadata(metadata);
            if (std::holds_alternative<std::string>(errorOrMetadata))
            {
                res = adapter::userErrorResponse<ResponseType>(std::get<std::string>(errorOrMetadata));
                return;
            }

            // Ensure schemaValidator is available
            auto schemaValidatorLocked = wSchemaValidator.lock();
            if (!schemaValidatorLocked)
            {
                res = adapter::userErrorResponse<ResponseType>("Schema is not available");
                return;
            }

            std::string badFieldMsg {};
            std::string metadataPath {"wazuh"};
            auto metadataObj = std::get<json::Json>(errorOrMetadata);
            if (!validateMetadataLeaves(metadataObj, schemaValidatorLocked, metadataPath, badFieldMsg))
            {
                res = adapter::userErrorResponse<ResponseType>(badFieldMsg);
                return;
            }
        }

        eventStr = protoReq.event();
        if (eventStr.empty()
            || std::all_of(eventStr.begin(), eventStr.end(), [](unsigned char c) { return std::isspace(c); }))
        {
            res = adapter::userErrorResponse<ResponseType>("event is required and cannot be empty");
            return;
        }

        const std::string sessionName = protoReq.space();
        if (sessionName.empty())
        {
            res = adapter::userErrorResponse<ResponseType>("space is required and cannot be empty");
            return;
        }

        // Create The event to test
        base::Event event;
        auto location = protoReq.location();
        try
        {
            event = protocolHandler(queue, location, eventStr, metadata);
        }
        catch (const std::exception& e)
        {
            res = adapter::userErrorResponse<ResponseType>(fmt::format("Error parsing event: {}", e.what()));
            return;
        }

        // Find the list of assets to trace
        std::unordered_set<std::string> assetToTrace {};
        if (traceLevel != OTraceLavel::NONE)
        {
            // Get the assets of the policy filtered by namespaces
            auto resPolicyAssets = tester->getAssets(sessionName);
            if (base::isError(resPolicyAssets))
            {
                res = adapter::userErrorResponse<ResponseType>(base::getError(resPolicyAssets).message);
                return;
            }

            auto& policyAssets = base::getResponse(resPolicyAssets);
            assetToTrace = std::move(policyAssets);
        }

        // Run the test
        auto opt = ::router::test::Options(traceLevel, assetToTrace, sessionName);

        auto futureResult = tester->ingestTest(std::move(event), opt);
        event = nullptr;

        // Bounded by analysisd.server_api_timeout (milliseconds)
        if (futureResult.wait_for(std::chrono::milliseconds(tester->getTestTimeout())) != std::future_status::ready)
        {
            res = adapter::userErrorResponse<ResponseType>("Timeout waiting for ingestTest");
            return;
        }
        auto response = futureResult.get();

        if (base::isError(response))
        {
            res = adapter::userErrorResponse<ResponseType>(base::getError(response).message);
            return;
        }

        ResponseType eResponse {};

        // Temporary fields (_...) are cleaned before building the response and validation.
        {
            const auto& outputEvent = base::getResponse(response).event();
            if (outputEvent)
            {
                outputEvent->eraseRootKeysByPrefix("_");
            }
        }

        // The response carries the event as a protobuf Struct, which nests far less deep than the
        // parsers accept: an event it cannot hold is a property of the tested input, answered as such
        // instead of escaping as an uncaught 500.
        eTester::Result eResult {};
        try
        {
            eResult = fromOutput(base::getResponse(response));
        }
        catch (const std::exception& e)
        {
            res = adapter::userErrorResponse<ResponseType>(e.what());
            return;
        }

        // Validate the final output event against WCS schema (informational, non-blocking).
        if (auto schemaValidatorLocked = wSchemaValidator.lock())
        {
            const auto& outputEvent = base::getResponse(response).event();
            if (outputEvent)
            {
                *eResult.mutable_validation() = validateOutputEvent(*outputEvent, *schemaValidatorLocked);
            }
        }

        eResponse.mutable_result()->CopyFrom(std::move(eResult));
        eResponse.set_status(eEngine::ReturnStatus::OK);
        res = runResponse(eResponse);
    };
}

adapter::RouteHandler logtestDelete(const std::shared_ptr<::router::ITesterAPI>& tester,
                                    const std::shared_ptr<cm::store::ICMStore>& store)
{
    return [wTester = std::weak_ptr<::router::ITesterAPI>(tester),
            wStore = std::weak_ptr<cm::store::ICMStore>(store)](const auto& req, auto& res)
    {
        using RequestType = eTester::LogtestDelete_Request;
        using ResponseType = eEngine::GenericStatus_Response;

        auto result = adapter::getReqAndHandler<RequestType, ResponseType, ::router::ITesterAPI>(req, wTester);
        if (adapter::isError(result))
        {
            res = adapter::getErrorResp(result);
            return;
        }

        auto [tester, protoReq] = adapter::getRes(result);

        const std::string sessionName = protoReq.space();
        if (sessionName.empty())
        {
            res = adapter::userErrorResponse<ResponseType>("space is required and cannot be empty");
            return;
        }

        auto storeLocked = wStore.lock();
        if (!storeLocked)
        {
            res = adapter::userErrorResponse<ResponseType>("CMStore is not available");
            return;
        }

        auto cleanupNamespace = [&](const cm::store::NamespaceId& nsId) -> base::OptError
        {
            try
            {
                storeLocked->deleteNamespace(nsId);
                return std::nullopt;
            }
            catch (const std::exception& e)
            {
                return base::Error {fmt::format("Cleanup: failed deleting namespace '{}': {}", nsId.toStr(), e.what())};
            }
        };

        // Only a namespace the tester created may go with the session: a session can point at any namespace
        // (a synchronized space, one a route uses), and deleting that would remove live content.
        auto refuseForeign = [&](const cm::store::NamespaceId& nsId)
        {
            res = adapter::userErrorResponse<ResponseType>(
                fmt::format("Refusing to delete space '{}': its namespace '{}' was not created by the tester",
                            sessionName,
                            nsId.toStr()));
        };

        // Refused before anything is removed, so the session survives the refusal.
        if (auto current = tester->getTestEntry(sessionName); !base::isError(current))
        {
            const auto nsId = base::getResponse(current).namespaceId();
            if (!::router::test::isTesterOwnedNamespace(nsId))
            {
                refuseForeign(nsId);
                return;
            }
        }

        // Remove the session first: whoever extracts it owns the namespace cleanup.
        auto extracted = tester->extractTestEntry(sessionName);
        if (base::isError(extracted))
        {
            res = adapter::userErrorResponse<ResponseType>(fmt::format(
                "Cleanup: failed deleting session '{}': {}", sessionName, base::getError(extracted).message));
            return;
        }

        const auto& entry = base::getResponse(extracted);
        if (!entry)
        {
            ResponseType eResponse;
            eResponse.set_status(eEngine::ReturnStatus::OK);
            res = adapter::userResponse(eResponse);
            return;
        }

        const auto nsId = entry->namespaceId();

        // Replaced by a foreign one since the check above: the namespace is still never deleted.
        if (!::router::test::isTesterOwnedNamespace(nsId))
        {
            refuseForeign(nsId);
            return;
        }

        if (storeLocked->existsNamespace(nsId))
        {
            if (auto nerr = cleanupNamespace(nsId))
            {
                LOG_WARNING("Session '{}' deleted but its namespace '{}' was not deleted: {}",
                            sessionName,
                            nsId.toStr(),
                            nerr->message);
                res = adapter::userErrorResponse<ResponseType>(nerr->message);
                return;
            }
        }

        ResponseType eResponse;
        eResponse.set_status(eEngine::ReturnStatus::OK);
        res = adapter::userResponse(eResponse);
    };
}

} // namespace api::tester::handlers
