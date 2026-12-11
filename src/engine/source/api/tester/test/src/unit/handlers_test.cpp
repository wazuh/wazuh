// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <future>
#include <map>
#include <stdexcept>
#include <string>
#include <tuple>

#include <api/adapter/baseHandler_test.hpp>
#include <api/tester/handlers.hpp>
#include <base/json.hpp>
#include <cmstore/mockcmstore.hpp>
#include <eMessages/tester.pb.h>
#include <router/mockTester.hpp>
#include <schemf/mockSchema.hpp>

using namespace api::adapter;
using namespace api::test;
using namespace api::tester;
using namespace api::tester::handlers;
using namespace ::tester::mocks;

using TesterHandlerTest = BaseHandlerTest<::router::ITesterAPI, MockTesterAPI>;

namespace
{
::router::test::Entry makeEntry(std::string name, std::string nsId)
{
    ::router::test::EntryPost post(std::move(name), cm::store::NamespaceId {std::move(nsId)}, 0);
    return ::router::test::Entry {post};
}

httpsrv::Response makeOkResponse()
{
    eEngine::GenericStatus_Response protoRes;
    protoRes.set_status(eEngine::ReturnStatus::OK);
    return userResponse<eEngine::GenericStatus_Response>(protoRes);
}

httpsrv::Response makeRunPostSuccessResponse(const std::string& jsonBody = R"({})", bool validOutput = true)
{
    eEngine::tester::RunPost_Response protoRes;
    protoRes.set_status(eEngine::ReturnStatus::OK);

    auto structOrErr = eMessage::eMessageFromJson<google::protobuf::Struct>(jsonBody);
    if (std::holds_alternative<base::Error>(structOrErr))
    {
        throw std::logic_error("Failed to build expected success response payload");
    }

    *protoRes.mutable_result()->mutable_output() = std::get<google::protobuf::Struct>(structOrErr);

    auto* validation = protoRes.mutable_result()->mutable_validation();
    validation->set_valid(validOutput);

    return userResponse<eEngine::tester::RunPost_Response>(protoRes);
}

::router::test::Output makeOutput(const std::string& jsonBody = R"({})")
{
    ::router::test::Output output;
    output.event() = std::make_shared<json::Json>(jsonBody.c_str());
    return output;
}

struct LogtestDeleteCase
{
    std::string name;
    std::function<void(MockTesterAPI&, cm::store::MockICMstore&)> mocker;
    std::function<httpsrv::Response()> expectedResponse;
};

struct LogtestPostCase
{
    std::string name;
    std::function<eEngine::tester::PublicRunPost_Request()> makeReq;
    std::function<void(MockTesterAPI&)> mocker;
    std::function<httpsrv::Response()> expectedResponse;
    std::function<std::shared_ptr<schemf::IValidator>()> makeSchema;
};

std::shared_ptr<schemf::IValidator> makeSchemaValidator(bool shouldValidate)
{
    auto schema = std::make_shared<schemf::mocks::MockSchema>();
    EXPECT_CALL(*schema, validate(testing::_, testing::Matcher<const json::Json&>(testing::_)))
        .WillRepeatedly(
            [shouldValidate](const auto&, const auto&) -> base::RespOrError<schemf::ValidationResult>
            {
                if (shouldValidate)
                {
                    return schemf::ValidationResult {};
                }

                return base::Error {"schema validation failed"};
            });

    // For output validation: validateTargetField delegates to the existing validator logic
    EXPECT_CALL(*schema, validateTargetField(testing::_))
        .WillRepeatedly(
            [shouldValidate](const DotPath&) -> base::RespOrError<schemf::TargetFieldKind>
            {
                if (shouldValidate)
                {
                    return schemf::TargetFieldKind::SCHEMA;
                }
                return base::Error {"unknown field"};
            });

    return schema;
}
} // namespace

TEST_P(TesterHandlerTest, Handler)
{
    auto [reqGetter, handlerGetter, resGetter, mocker] = GetParam();
    handlerTest(reqGetter, handlerGetter, resGetter, m_iHandler, m_mockHandler, mocker);
}

using HandlerT = Params<::router::ITesterAPI, MockTesterAPI>;

INSTANTIATE_TEST_SUITE_P(
    Api,
    TesterHandlerTest,
    ::testing::Values(
        /***********************************************************************
         * SessionPost
         **********************************************************************/
        // Success
        HandlerT(
            []()
            {
                eEngine::tester::SessionPost_Request protoReq;
                protoReq.mutable_session()->set_name("name");
                protoReq.mutable_session()->set_namespaceid("policy");
                protoReq.mutable_session()->set_lifetime(10);
                protoReq.mutable_session()->set_description("some_description");
                return createRequest<eEngine::tester::SessionPost_Request>(protoReq);
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionPost(tester); },
            []()
            {
                eEngine::GenericStatus_Response protoRes;
                protoRes.set_status(eEngine::ReturnStatus::OK);
                return userResponse<eEngine::GenericStatus_Response>(protoRes);
            },
            [](auto& mock)
            { EXPECT_CALL(mock, postTestEntry(testing::_)).WillOnce(testing::Return(base::noError())); }),
        // Handler Error
        HandlerT(
            []()
            {
                eEngine::tester::SessionPost_Request protoReq;
                protoReq.mutable_session()->set_name("name");
                protoReq.mutable_session()->set_namespaceid("policy");
                protoReq.mutable_session()->set_lifetime(10);
                return createRequest<eEngine::tester::SessionPost_Request>(protoReq);
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionPost(tester); },
            []() { return userErrorResponse<eEngine::GenericStatus_Response>("error"); },
            [](auto& mock)
            { EXPECT_CALL(mock, postTestEntry(testing::_)).WillOnce(testing::Return(base::Error {"error"})); }),
        // Wrong request type
        HandlerT(
            []()
            {
                return httpsrv::Request::fromOwned(
                    httpsrv::Method::POST, "/", "not json proto request", {{"Content-Type", "text/plain"}});
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionPost(tester); },
            []()
            {
                return userErrorResponse<eEngine::GenericStatus_Response>(
                    "Failed to parse protobuff json request: INVALID_ARGUMENT:Unexpected token.\nnot json proto "
                    "reque\n^");
            },
            [](auto&) {}),
        // Missing session
        HandlerT(
            []()
            {
                json::Json jsonReq;
                jsonReq.setObject();
                return httpsrv::Request::fromOwned(
                    httpsrv::Method::POST, "/", jsonReq.str(), {{"Content-Type", "plain/text"}});
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionPost(tester); },
            []() { return userErrorResponse<eEngine::GenericStatus_Response>("Missing /session"); },
            [](auto&) {}),
        // Invalid policy
        HandlerT(
            []()
            {
                json::Json jsonReq;
                jsonReq.setObject("/session");
                jsonReq.setInt(10, "/route/lifetime");
                return httpsrv::Request::fromOwned(
                    httpsrv::Method::POST, "/", jsonReq.str(), {{"Content-Type", "plain/text"}});
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionPost(tester); },
            []()
            {
                return userErrorResponse<eEngine::GenericStatus_Response>(
                    "Invalid policy name: Invalid namespace ID: ");
            },
            [](auto&) {}),
        // Invalid namespace ID
        HandlerT(
            []()
            {
                json::Json jsonReq;
                jsonReq.setObject("/session");
                jsonReq.setString("not-valid", "/session/namespaceId");
                jsonReq.setInt(10, "/session/lifetime");
                return httpsrv::Request::fromOwned(
                    httpsrv::Method::POST, "/", jsonReq.str(), {{"Content-Type", "plain/text"}});
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionPost(tester); },
            []()
            {
                return userErrorResponse<eEngine::GenericStatus_Response>(
                    "Invalid policy name: Invalid namespace ID: not-valid");
            },
            [](auto&) {}),
        // Route with description
        HandlerT(
            []()
            {
                eEngine::tester::SessionPost_Request protoReq;
                protoReq.mutable_session()->set_name("name");
                protoReq.mutable_session()->set_namespaceid("policy");
                protoReq.mutable_session()->set_lifetime(10);
                protoReq.mutable_session()->set_description("description");
                return createRequest<eEngine::tester::SessionPost_Request>(protoReq);
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionPost(tester); },
            []()
            {
                eEngine::GenericStatus_Response protoRes;
                protoRes.set_status(eEngine::ReturnStatus::OK);
                return userResponse<eEngine::GenericStatus_Response>(protoRes);
            },
            [](auto& mock)
            { EXPECT_CALL(mock, postTestEntry(testing::_)).WillOnce(testing::Return(base::noError())); }),
        /***********************************************************************
         * SessionDelete
         **********************************************************************/
        // Success
        HandlerT(
            []()
            {
                eEngine::tester::SessionDelete_Request protoReq;
                protoReq.set_name("name");
                return createRequest<eEngine::tester::SessionDelete_Request>(protoReq);
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionDelete(tester); },
            []()
            {
                eEngine::GenericStatus_Response protoRes;
                protoRes.set_status(eEngine::ReturnStatus::OK);
                return userResponse<eEngine::GenericStatus_Response>(protoRes);
            },
            [](auto& mock)
            { EXPECT_CALL(mock, deleteTestEntry(testing::_)).WillOnce(testing::Return(base::noError())); }),
        // Handler Error
        HandlerT(
            []()
            {
                eEngine::tester::SessionDelete_Request protoReq;
                protoReq.set_name("name");
                return createRequest<eEngine::tester::SessionDelete_Request>(protoReq);
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionDelete(tester); },
            []() { return userErrorResponse<eEngine::GenericStatus_Response>("error"); },
            [](auto& mock)
            { EXPECT_CALL(mock, deleteTestEntry(testing::_)).WillOnce(testing::Return(base::Error {"error"})); }),
        // Wrong request type
        HandlerT(
            []()
            {
                return httpsrv::Request::fromOwned(
                    httpsrv::Method::POST, "/", "not json proto request", {{"Content-Type", "text/plain"}});
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionDelete(tester); },
            []()
            {
                return userErrorResponse<eEngine::GenericStatus_Response>(
                    "Failed to parse protobuff json request: INVALID_ARGUMENT:Unexpected token.\nnot json proto "
                    "reque\n^");
            },
            [](auto&) {}),
        // Invalid name
        HandlerT(
            []()
            {
                json::Json jsonReq;
                jsonReq.setObject();
                return httpsrv::Request::fromOwned(
                    httpsrv::Method::POST, "/", jsonReq.str(), {{"Content-Type", "plain/text"}});
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionDelete(tester); },
            []() { return userErrorResponse<eEngine::GenericStatus_Response>("Invalid name: Name cannot be empty"); },
            [](auto&) {}),
        /***********************************************************************
         * SessionReload
         **********************************************************************/
        // Success
        HandlerT(
            []()
            {
                eEngine::tester::SessionReload_Request protoReq;
                protoReq.set_name("name");
                return createRequest<eEngine::tester::SessionReload_Request>(protoReq);
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionReload(tester); },
            []()
            {
                eEngine::GenericStatus_Response protoRes;
                protoRes.set_status(eEngine::ReturnStatus::OK);
                return userResponse<eEngine::GenericStatus_Response>(protoRes);
            },
            [](auto& mock)
            { EXPECT_CALL(mock, reloadTestEntry(testing::_)).WillOnce(testing::Return(base::noError())); }),
        // Handler Error
        HandlerT(
            []()
            {
                eEngine::tester::SessionReload_Request protoReq;
                protoReq.set_name("name");
                return createRequest<eEngine::tester::SessionReload_Request>(protoReq);
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionReload(tester); },
            []() { return userErrorResponse<eEngine::GenericStatus_Response>("error"); },
            [](auto& mock)
            { EXPECT_CALL(mock, reloadTestEntry(testing::_)).WillOnce(testing::Return(base::Error {"error"})); }),
        // Wrong request type
        HandlerT(
            []()
            {
                return httpsrv::Request::fromOwned(
                    httpsrv::Method::POST, "/", "not json proto request", {{"Content-Type", "text/plain"}});
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionReload(tester); },
            []()
            {
                return userErrorResponse<eEngine::GenericStatus_Response>(
                    "Failed to parse protobuff json request: INVALID_ARGUMENT:Unexpected token.\nnot json proto "
                    "reque\n^");
            },
            [](auto&) {}),
        // Invalid name
        HandlerT(
            []()
            {
                json::Json jsonReq;
                jsonReq.setObject();
                return httpsrv::Request::fromOwned(
                    httpsrv::Method::POST, "/", jsonReq.str(), {{"Content-Type", "plain/text"}});
            },
            [](const std::shared_ptr<::router::ITesterAPI>& tester) { return sessionReload(tester); },
            []() { return userErrorResponse<eEngine::GenericStatus_Response>("Invalid name: Name cannot be empty"); },
            [](auto&) {})));

// TODO: add separate tests for routeGet tableGet and runPost (need more than one mock)

class LogtestPostTest : public ::testing::TestWithParam<LogtestPostCase>
{
};

TEST_P(LogtestPostTest, Handler)
{
    auto tester = std::make_shared<MockTesterAPI>();
    const auto& testCase = GetParam();
    testCase.mocker(*tester);

    std::shared_ptr<schemf::IValidator> schema = testCase.makeSchema();

    auto handler = publicRunPost(tester, base::eventParsers::parsePublicEvent, schema);

    auto protoReq = testCase.makeReq();
    auto req = createRequest<eEngine::tester::PublicRunPost_Request>(protoReq);

    httpsrv::Response res;
    handler(req, res);

    auto expected = testCase.expectedResponse();
    EXPECT_EQ(res.status, expected.status);
    EXPECT_EQ(res.body, expected.body);
}

INSTANTIATE_TEST_SUITE_P(
    Api,
    LogtestPostTest,
    ::testing::Values(
        // Success case with valid metadata and NONE trace level
        LogtestPostCase {
            "Success",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(1);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("some event");
                protoReq.set_trace_level("NONE");
                protoReq.set_space("test-session");

                google::protobuf::Struct meta;
                auto& wazuhValue = (*meta.mutable_fields())["wazuh"];
                auto* wazuhStruct = wazuhValue.mutable_struct_value();
                (*wazuhStruct->mutable_fields())["agent_name"].set_string_value("AgentName");
                *protoReq.mutable_metadata() = meta;
                return protoReq;
            },
            [](auto& tester)
            {
                EXPECT_CALL(tester, ingestTest(testing::_, testing::_))
                    .WillOnce(
                        [](auto&&, auto&&)
                        {
                            std::promise<base::RespOrError<::router::test::Output>> p;
                            p.set_value(makeOutput(R"({"status":"ok"})"));
                            return p.get_future();
                        });
            },
            []() { return makeRunPostSuccessResponse(R"({"status":"ok"})"); },
            // Schema: validation OK, fields exist
            []() { return makeSchemaValidator(true); },
        },
        // Fail case with invalid metadata
        LogtestPostCase {
            "Failed metadata",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(1);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("some event");
                protoReq.set_trace_level("NONE");

                google::protobuf::Struct meta;
                (*meta.mutable_fields())["notwazuh.agent"].set_string_value("RandomField");
                *protoReq.mutable_metadata() = meta;
                return protoReq;
            },
            [](auto& tester) { EXPECT_CALL(tester, ingestTest(testing::_, testing::_)).Times(0); },
            []()
            { return userErrorResponse<eEngine::tester::RunPost_Response>("Metadata should contain 'wazuh' as root"); },
            []() { return makeSchemaValidator(false); },
        },
        // Additional fail case with invalid metadata
        LogtestPostCase {
            "Failed metadata",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(1);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("some event");
                protoReq.set_trace_level("NONE");

                google::protobuf::Struct meta;
                (*meta.mutable_fields())["wazuh"].set_number_value(123);
                *protoReq.mutable_metadata() = meta;
                return protoReq;
            },
            [](auto& tester) { EXPECT_CALL(tester, ingestTest(testing::_, testing::_)).Times(0); },
            []()
            { return userErrorResponse<eEngine::tester::RunPost_Response>("Metadata should contain 'wazuh' as root"); },
            []() { return makeSchemaValidator(false); },
        },
        LogtestPostCase {
            "QueueZero",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(0);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("some event");
                protoReq.set_trace_level("NONE");

                google::protobuf::Struct meta;
                (*meta.mutable_fields())["foo"].set_string_value("bar");
                *protoReq.mutable_metadata() = meta;

                return protoReq;
            },
            [](auto& tester)
            {
                // Handler should fail before calling ingestTest
                EXPECT_CALL(tester, ingestTest(testing::_, testing::_)).Times(0);
            },
            []()
            {
                return userErrorResponse<eEngine::tester::RunPost_Response>(
                    "queue is required and must be non-zero (1..127)");
            },
            []() { return makeSchemaValidator(true); },
        },
        LogtestPostCase {
            "QueueTooHigh",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(300);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("some event");
                protoReq.set_trace_level("NONE");

                google::protobuf::Struct meta;
                (*meta.mutable_fields())["foo"].set_string_value("bar");
                *protoReq.mutable_metadata() = meta;

                return protoReq;
            },
            [](auto& tester) { EXPECT_CALL(tester, ingestTest(testing::_, testing::_)).Times(0); },
            []()
            { return userErrorResponse<eEngine::tester::RunPost_Response>("Invalid queue: 300 (must be 1..127)"); },
            []() { return makeSchemaValidator(true); },
        },
        LogtestPostCase {
            "QueueAbove127",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(128);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("some event");
                protoReq.set_trace_level("NONE");
                return protoReq;
            },
            [](auto& tester) { EXPECT_CALL(tester, ingestTest(testing::_, testing::_)).Times(0); },
            []()
            { return userErrorResponse<eEngine::tester::RunPost_Response>("Invalid queue: 128 (must be 1..127)"); },
            []() { return makeSchemaValidator(true); },
        },
        LogtestPostCase {
            "Ok Without Metadata",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(1);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("some event");
                protoReq.set_trace_level("NONE");
                protoReq.set_space("test-session");
                // No metadata set
                return protoReq;
            },
            [](auto& tester)
            {
                EXPECT_CALL(tester, ingestTest(testing::_, testing::_))
                    .WillOnce(
                        [](auto&&, auto&&)
                        {
                            std::promise<base::RespOrError<::router::test::Output>> p;
                            p.set_value(makeOutput(R"({"status":"ok"})"));
                            return p.get_future();
                        });
            },
            []() { return makeRunPostSuccessResponse(R"({"status":"ok"})"); },
            []() { return makeSchemaValidator(true); },
        },
        LogtestPostCase {
            "Failed metadata type",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(1);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("   ");
                protoReq.set_trace_level("NONE");

                google::protobuf::Struct meta;
                auto& wazuhValue = (*meta.mutable_fields())["wazuh"];
                auto* wazuhStruct = wazuhValue.mutable_struct_value();
                (*wazuhStruct->mutable_fields())["foo"].set_string_value("bar");
                *protoReq.mutable_metadata() = meta;

                return protoReq;
            },
            [](auto& tester) { EXPECT_CALL(tester, ingestTest(testing::_, testing::_)).Times(0); },
            []()
            {
                return userErrorResponse<eEngine::tester::RunPost_Response>(
                    "Metadata field 'wazuh.foo' doesn't exist or doesn't match the expected one from the schema");
            },
            []() { return makeSchemaValidator(false); },
        },
        LogtestPostCase {
            "EmptyEvent",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(1);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("   ");
                protoReq.set_trace_level("NONE");

                google::protobuf::Struct meta;
                auto& wazuhValue = (*meta.mutable_fields())["wazuh"];
                auto* wazuhStruct = wazuhValue.mutable_struct_value();
                (*wazuhStruct->mutable_fields())["foo"].set_string_value("bar");
                *protoReq.mutable_metadata() = meta;

                return protoReq;
            },
            [](auto& tester) { EXPECT_CALL(tester, ingestTest(testing::_, testing::_)).Times(0); },
            []()
            { return userErrorResponse<eEngine::tester::RunPost_Response>("event is required and cannot be empty"); },
            []() { return makeSchemaValidator(true); },
        },
        // An absent trace level means NONE: no asset lookup, the event still runs
        LogtestPostCase {
            "TraceLevelAbsentMeansNone",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(1);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("some event");
                protoReq.set_space("test-session");
                return protoReq;
            },
            [](auto& tester)
            {
                EXPECT_CALL(tester, getAssets(testing::_)).Times(0);
                EXPECT_CALL(tester, ingestTest(testing::_, testing::_))
                    .WillOnce(
                        [](auto&&, auto&&)
                        {
                            std::promise<base::RespOrError<::router::test::Output>> p;
                            p.set_value(makeOutput(R"({"status":"ok"})"));
                            return p.get_future();
                        });
            },
            []() { return makeRunPostSuccessResponse(R"({"status":"ok"})"); },
            []() { return makeSchemaValidator(true); },
        },
        // An unknown trace level is refused and echoed bounded
        LogtestPostCase {
            "TraceLevelInvalidIsBounded",
            []()
            {
                eEngine::tester::PublicRunPost_Request protoReq;
                protoReq.set_queue(1);
                protoReq.set_location("/var/log/test");
                protoReq.set_event("some event");
                protoReq.set_trace_level(std::string(5000, 'V'));
                protoReq.set_space("test-session");
                return protoReq;
            },
            [](auto& tester) { EXPECT_CALL(tester, ingestTest(testing::_, testing::_)).Times(0); },
            []()
            {
                const std::string shown = std::string(128, 'V') + "... (5000 bytes)";
                const std::string message = "Invalid trace level: " + shown + ". Only support: NONE, ASSET_ONLY, ALL";
                return userErrorResponse<eEngine::tester::RunPost_Response>(message);
            },
            []() { return makeSchemaValidator(true); },
        }));

/***********************************************************************
 * Output Validation Tests
 *
 * Each test exercises validateOutputEvent() through publicRunPost.
 *
 * runOutputValidation() drives the full handler with a fixed request
 * and returns the Validation sub-message so each test can focus on
 * the validation logic alone.
 *
 * makeSchemaMock() builds a MockSchema where:
 *   - validateTargetField: TEMPORARY for _ prefix, SCHEMA for known
 *     fields, error for everything else.
 *   - validate(DotPath, json::Json): delegates to the optional
 *     ValidateFn; defaults to always OK.
 *   - getType: looks up the known-fields map; throws for unknowns.
 *
 * Init-captures ([copy = value]) ensure the maps are owned by each
 * lambda and never dangle.
 **********************************************************************/

namespace
{

using ValidateFn = std::function<base::RespOrError<schemf::ValidationResult>(const DotPath&, const json::Json&)>;

struct OutputValidationCase
{
    std::string name;
    std::string outputJson;
    std::function<std::shared_ptr<schemf::IValidator>()> makeSchema;
    std::function<void(const eEngine::tester::Result_Validation&)> check;
};

/// Build a MockSchema driven by a dot-path→Type map.
std::shared_ptr<schemf::mocks::MockSchema> makeSchemaMock(const std::map<std::string, schemf::Type>& knownFields,
                                                          ValidateFn validateFn = nullptr)
{
    auto schema = std::make_shared<schemf::mocks::MockSchema>();

    EXPECT_CALL(*schema, validate(testing::_, testing::Matcher<const json::Json&>(testing::_)))
        .WillRepeatedly(
            [validateFn](const DotPath& name, const json::Json& value) -> base::RespOrError<schemf::ValidationResult>
            {
                if (validateFn)
                    return validateFn(name, value);
                return schemf::ValidationResult {};
            });

    EXPECT_CALL(*schema, validateTargetField(testing::_))
        .WillRepeatedly(
            [known = knownFields](const DotPath& name) -> base::RespOrError<schemf::TargetFieldKind>
            {
                if (!name.isRoot() && !name.parts().empty() && !name.parts().front().empty()
                    && name.parts().front().front() == '_')
                {
                    return schemf::TargetFieldKind::TEMPORARY;
                }
                if (known.count(name.str()))
                {
                    return schemf::TargetFieldKind::SCHEMA;
                }
                return base::Error {"unknown field: " + name.str()};
            });

    EXPECT_CALL(*schema, getType(testing::_))
        .WillRepeatedly(
            [known = knownFields](const DotPath& name) -> schemf::Type
            {
                auto it = known.find(name.str());
                if (it != known.end())
                    return it->second;
                throw std::runtime_error("unknown field: " + name.str());
            });

    return schema;
}

/// Run publicRunPost with a canned output event; return the Validation sub-message.
eEngine::tester::Result_Validation runOutputValidation(const std::string& outputJson,
                                                       const std::shared_ptr<schemf::IValidator>& schema)
{
    auto tester = std::make_shared<MockTesterAPI>();
    EXPECT_CALL(*tester, ingestTest(testing::_, testing::_))
        .WillOnce(
            [outputJson](auto&&, auto&&)
            {
                std::promise<base::RespOrError<::router::test::Output>> p;
                p.set_value(makeOutput(outputJson));
                return p.get_future();
            });

    eEngine::tester::PublicRunPost_Request protoReq;
    protoReq.set_queue(1);
    protoReq.set_location("/var/log/test");
    protoReq.set_event("some event");
    protoReq.set_trace_level("NONE");
    protoReq.set_space("test-session");

    httpsrv::Response res;
    publicRunPost(tester, base::eventParsers::parsePublicEvent, schema)(
        createRequest<eEngine::tester::PublicRunPost_Request>(protoReq), res);

    EXPECT_EQ(res.status, 200);

    auto parsed = eMessage::eMessageFromJson<eEngine::tester::RunPost_Response>(res.body);
    if (!std::holds_alternative<eEngine::tester::RunPost_Response>(parsed))
    {
        ADD_FAILURE() << "Failed to parse RunPost_Response";
        return {};
    }

    const auto& r = std::get<eEngine::tester::RunPost_Response>(parsed);
    EXPECT_EQ(r.status(), eEngine::ReturnStatus::OK);
    EXPECT_TRUE(r.has_result());
    EXPECT_TRUE(r.result().has_validation());
    return r.result().validation();
}

} // namespace

class OutputValidationTest : public ::testing::TestWithParam<OutputValidationCase>
{
};

TEST_P(OutputValidationTest, Handler)
{
    const auto& tc = GetParam();
    auto schema = tc.makeSchema();
    auto v = runOutputValidation(tc.outputJson, schema);
    tc.check(v);
}

INSTANTIATE_TEST_SUITE_P(
    Api,
    OutputValidationTest,
    ::testing::Values(
        // 1 ─ valid scalar
        OutputValidationCase {
            "ScalarValid",
            R"({"code":"42"})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({{"code", schemf::Type::KEYWORD}}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 2 ─ valid array of scalars
        OutputValidationCase {
            "ArrayOfScalarsValid",
            R"({"tags":["a","b","c"]})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({{"tags", schemf::Type::KEYWORD}}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 3 ─ valid array of objects
        OutputValidationCase {
            "ArrayOfObjectsValid",
            R"({"hits":[{"id":"x"},{"id":"y"}]})",
            []() -> std::shared_ptr<schemf::IValidator>
            { return makeSchemaMock({{"hits", schemf::Type::NESTED}, {"hits.id", schemf::Type::KEYWORD}}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 4 ─ known empty object
        OutputValidationCase {
            "KnownEmptyObject",
            R"({"event":{}})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({{"event", schemf::Type::OBJECT}}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 5 ─ known empty array
        OutputValidationCase {
            "KnownEmptyArray",
            R"({"tags":[]})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({{"tags", schemf::Type::KEYWORD}}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 6 ─ unknown scalar
        OutputValidationCase {
            "UnknownScalar",
            R"({"foo":"bar"})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                ASSERT_FALSE(v.valid());
                ASSERT_EQ(v.errors_size(), 1);
                EXPECT_EQ(v.errors(0).path(), "foo");
                EXPECT_EQ(v.errors(0).kind(), "unknown_field");
            },
        },
        // 7 ─ unknown empty object (subtree skipped at the parent)
        OutputValidationCase {
            "UnknownEmptyObject",
            R"({"foo":{}})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                ASSERT_FALSE(v.valid());
                ASSERT_EQ(v.errors_size(), 1);
                EXPECT_EQ(v.errors(0).path(), "foo");
                EXPECT_EQ(v.errors(0).kind(), "unknown_field");
            },
        },
        // 8 ─ unknown empty array (subtree skipped at the parent)
        OutputValidationCase {
            "UnknownEmptyArray",
            R"({"foo":[]})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                ASSERT_FALSE(v.valid());
                ASSERT_EQ(v.errors_size(), 1);
                EXPECT_EQ(v.errors(0).path(), "foo");
                EXPECT_EQ(v.errors(0).kind(), "unknown_field");
            },
        },
        // 9 ─ _tmp.* (entire subtree excluded from validation report)
        OutputValidationCase {
            "TemporaryField",
            R"({"_tmp":{"stage1":"data","stage2":42}})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 10 ─ object where the schema expects a scalar
        OutputValidationCase {
            "ObjectWhereScalarExpected",
            R"({"code":{"nested":"val"}})",
            []() -> std::shared_ptr<schemf::IValidator>
            {
                return makeSchemaMock(
                    {{"code", schemf::Type::KEYWORD}},
                    [](const DotPath&, const json::Json& value) -> base::RespOrError<schemf::ValidationResult>
                    {
                        if (value.isObject())
                            return base::Error {"expected scalar"};
                        return schemf::ValidationResult {};
                    });
            },
            [](const eEngine::tester::Result_Validation& v)
            {
                ASSERT_FALSE(v.valid());
                ASSERT_EQ(v.errors_size(), 1);
                EXPECT_EQ(v.errors(0).path(), "code");
                EXPECT_EQ(v.errors(0).kind(), "invalid_type");
                EXPECT_EQ(v.errors(0).expected(), "keyword");
                EXPECT_EQ(v.errors(0).actual(), "object");
            },
        },
        // 11 ─ array with one invalid item (only the bad item is reported)
        OutputValidationCase {
            "ArrayWithOneInvalidItem",
            R"({"tags":["a",123]})",
            []() -> std::shared_ptr<schemf::IValidator>
            {
                return makeSchemaMock(
                    {{"tags", schemf::Type::KEYWORD}},
                    [](const DotPath& name, const json::Json& value) -> base::RespOrError<schemf::ValidationResult>
                    {
                        if (name.str() == "tags" && value.isNumber())
                            return base::Error {"expected string"};
                        return schemf::ValidationResult {};
                    });
            },
            [](const eEngine::tester::Result_Validation& v)
            {
                ASSERT_FALSE(v.valid());
                ASSERT_EQ(v.errors_size(), 1);
                EXPECT_EQ(v.errors(0).path(), "tags[1]");
                EXPECT_EQ(v.errors(0).kind(), "invalid_type");
                EXPECT_EQ(v.errors(0).expected(), "keyword");
                EXPECT_EQ(v.errors(0).actual(), "number");
            },
        },
        // 12 ─ FLAT_OBJECT without recursion (arbitrary children are never visited)
        OutputValidationCase {
            "FlatObjectNoRecursion",
            R"({"labels":{"arbitrary":"key","other":42}})",
            []() -> std::shared_ptr<schemf::IValidator>
            { return makeSchemaMock({{"labels", schemf::Type::FLAT_OBJECT}}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 13 ─ deterministic error ordering (temporaries excluded from report)
        // The final validateOutputEvent sort is the only ordering guarantee;
        // object children are visited in getObject() order (not sorted).
        OutputValidationCase {
            "DeterministicErrorOrdering",
            R"({"_b":"x","zzz":"y","_a":"x","aaa":"y"})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                ASSERT_FALSE(v.valid());
                ASSERT_EQ(v.errors_size(), 2);
                EXPECT_EQ(v.errors(0).path(), "aaa");
                EXPECT_EQ(v.errors(0).kind(), "unknown_field");
                EXPECT_EQ(v.errors(1).path(), "zzz");
                EXPECT_EQ(v.errors(1).kind(), "unknown_field");
            },
        },
        // 14 ─ Geo Array with correct format
        OutputValidationCase {
            "GEO_POINTarrayCorrectCase",
            R"({"observer_geo_location": [-74.00, 40.71]})",
            []() -> std::shared_ptr<schemf::IValidator>
            { return makeSchemaMock({{"observer_geo_location", schemf::Type::GEO_POINT}}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                ASSERT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 15 ─ null leaf on known schema fields is accepted
        OutputValidationCase {
            "NullLeafKnownField",
            R"({"agent.id":null,"source.port":null})",
            []() -> std::shared_ptr<schemf::IValidator>
            { return makeSchemaMock({{"agent.id", schemf::Type::KEYWORD}, {"source.port", schemf::Type::INTEGER}}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        }),
    [](const testing::TestParamInfo<OutputValidationCase>& info) { return info.param.name; });

// Additional tests: /logtest excludes temporary fields from validation (issue #35416)
//
// These verify that temporary fields (_...) are ignored by
// /logtest WCS validation, while real schema errors are still reported.

struct LogtestTemporaryExclusionCase
{
    std::string name;
    std::string outputJson;
    std::function<std::shared_ptr<schemf::IValidator>()> makeSchema;
    std::function<void(const eEngine::tester::Result_Validation&)> check;
};

class LogtestTemporaryExclusionTest : public ::testing::TestWithParam<LogtestTemporaryExclusionCase>
{
};

TEST_P(LogtestTemporaryExclusionTest, Handler)
{
    const auto& tc = GetParam();
    auto schema = tc.makeSchema();
    auto v = runOutputValidation(tc.outputJson, schema);
    tc.check(v);
}

INSTANTIATE_TEST_SUITE_P(
    Api,
    LogtestTemporaryExclusionTest,
    ::testing::Values(
        // 1 ─ only temporaries + valid WCS fields → valid, no errors
        LogtestTemporaryExclusionCase {
            "TemporaryPlusValidWcsFields",
            R"({"_tmp":{"stage":"data"},"code":"42"})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({{"code", schemf::Type::KEYWORD}}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 2 ─ temporaries + real type error → only invalid_type reported
        LogtestTemporaryExclusionCase {
            "TemporaryPlusTypeMismatch",
            R"({"_tmp":{"x":1},"severity":"bad"})",
            []() -> std::shared_ptr<schemf::IValidator>
            {
                return makeSchemaMock(
                    {{"severity", schemf::Type::LONG}},
                    [](const DotPath& name, const json::Json& value) -> base::RespOrError<schemf::ValidationResult>
                    {
                        if (name.str() == "severity" && value.isString())
                            return base::Error {"expected long"};
                        return schemf::ValidationResult {};
                    });
            },
            [](const eEngine::tester::Result_Validation& v)
            {
                ASSERT_FALSE(v.valid());
                ASSERT_EQ(v.errors_size(), 1);
                EXPECT_EQ(v.errors(0).path(), "severity");
                EXPECT_EQ(v.errors(0).kind(), "invalid_type");
            },
        },
        // 3 ─ unknown real field + temporaries → only unknown_field for the real field
        LogtestTemporaryExclusionCase {
            "UnknownFieldPlusTemporary",
            R"({"custom_foo":"val","_decoder_vars":{"a":1}})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                ASSERT_FALSE(v.valid());
                ASSERT_EQ(v.errors_size(), 1);
                EXPECT_EQ(v.errors(0).path(), "custom_foo");
                EXPECT_EQ(v.errors(0).kind(), "unknown_field");
            },
        },
        // 4 ─ temporary as nested subtree/object with children → excluded entirely
        LogtestTemporaryExclusionCase {
            "TemporarySubtreeObject",
            R"({"_internal":{"deep":{"nested":"value"},"list":[1,2,3]}})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 5 ─ multiple temporaries in an otherwise valid event
        LogtestTemporaryExclusionCase {
            "MultipleTemporariesValid",
            R"({"_a":"x","_b":{"nested":true},"_c":[1,2],"code":"42"})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({{"code", schemf::Type::KEYWORD}}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        },
        // 6 ─ empty event (no fields at all) → valid
        LogtestTemporaryExclusionCase {
            "EmptyEvent",
            R"({})",
            []() -> std::shared_ptr<schemf::IValidator> { return makeSchemaMock({}); },
            [](const eEngine::tester::Result_Validation& v)
            {
                EXPECT_TRUE(v.valid());
                EXPECT_EQ(v.errors_size(), 0);
            },
        }),
    [](const testing::TestParamInfo<LogtestTemporaryExclusionCase>& info) { return info.param.name; });

/***********************************************************************
 * /tester/run/post: verify that temporary fields ARE reported
 *
 * Unlike /logtest, the private endpoint preserves temporary_field_not_allowed
 * in the validation report. This test drives runPost() directly.
 **********************************************************************/

/// Helper: run runPost with a canned output event and return validation.
namespace
{
eEngine::tester::Result_Validation runPrivateOutputValidation(const std::string& outputJson,
                                                              const std::shared_ptr<schemf::IValidator>& schema)
{
    auto tester = std::make_shared<MockTesterAPI>();
    EXPECT_CALL(*tester, ingestTest(testing::_, testing::_))
        .WillOnce(
            [outputJson](auto&&, auto&&)
            {
                std::promise<base::RespOrError<::router::test::Output>> p;
                p.set_value(makeOutput(outputJson));
                return p.get_future();
            });

    eEngine::tester::RunPost_Request protoReq;
    protoReq.set_name("test-session");
    protoReq.set_event("1:/var/log/test:some event");
    protoReq.set_trace_level(eEngine::tester::TraceLevel::NONE);

    httpsrv::Response res;
    runPost(tester, base::eventParsers::parseLegacyEvent, schema)(
        createRequest<eEngine::tester::RunPost_Request>(protoReq), res);

    EXPECT_EQ(res.status, 200);

    auto parsed = eMessage::eMessageFromJson<eEngine::tester::RunPost_Response>(res.body);
    if (!std::holds_alternative<eEngine::tester::RunPost_Response>(parsed))
    {
        ADD_FAILURE() << "Failed to parse RunPost_Response";
        return {};
    }

    const auto& r = std::get<eEngine::tester::RunPost_Response>(parsed);
    EXPECT_EQ(r.status(), eEngine::ReturnStatus::OK);
    EXPECT_TRUE(r.has_result());
    EXPECT_TRUE(r.result().has_validation());
    return r.result().validation();
}
} // namespace

TEST(RunPostTemporaryValidation, TemporaryFieldReportsError)
{
    auto schema = makeSchemaMock({});
    auto v = runPrivateOutputValidation(R"({"_tmp":{"stage":"data"}})", schema);

    ASSERT_FALSE(v.valid());
    ASSERT_EQ(v.errors_size(), 1);
    EXPECT_EQ(v.errors(0).path(), "_tmp");
    EXPECT_EQ(v.errors(0).kind(), "temporary_field_not_allowed");
}

TEST(RunPostTemporaryValidation, TemporaryPlusUnknownReportsBoth)
{
    auto schema = makeSchemaMock({});
    auto v = runPrivateOutputValidation(R"({"_tmp":"x","custom":"y"})", schema);

    ASSERT_FALSE(v.valid());
    ASSERT_EQ(v.errors_size(), 2);
    EXPECT_EQ(v.errors(0).path(), "_tmp");
    EXPECT_EQ(v.errors(0).kind(), "temporary_field_not_allowed");
    EXPECT_EQ(v.errors(1).path(), "custom");
    EXPECT_EQ(v.errors(1).kind(), "unknown_field");
}

TEST(RunPostTemporaryValidation, ValidFieldsNoTemporariesNoErrors)
{
    auto schema = makeSchemaMock({{"code", schemf::Type::KEYWORD}});
    auto v = runPrivateOutputValidation(R"({"code":"42"})", schema);

    EXPECT_TRUE(v.valid());
    EXPECT_EQ(v.errors_size(), 0);
}

// The wait for the test result is bounded by the configured tester timeout (analysisd.server_api_timeout)
TEST(RunPostTimeout, UsesConfiguredTestTimeout)
{
    auto tester = std::make_shared<MockTesterAPI>();
    // Never fulfilled while the handler waits: the promise outlives the call
    auto pending = std::make_shared<std::promise<base::RespOrError<::router::test::Output>>>();
    EXPECT_CALL(*tester, getTestTimeout()).WillRepeatedly(testing::Return(10));
    EXPECT_CALL(*tester, ingestTest(testing::_, testing::_))
        .WillOnce([pending](auto&&, auto&&) { return pending->get_future(); });

    eEngine::tester::RunPost_Request protoReq;
    protoReq.set_name("test-session");
    protoReq.set_event("1:/var/log/test:some event");
    protoReq.set_trace_level(eEngine::tester::TraceLevel::NONE);

    httpsrv::Response res;
    const auto start = std::chrono::steady_clock::now();
    runPost(tester, base::eventParsers::parseLegacyEvent, makeSchemaMock({}))(
        createRequest<eEngine::tester::RunPost_Request>(protoReq), res);
    const auto elapsed = std::chrono::steady_clock::now() - start;

    EXPECT_EQ(res.status, 400);
    EXPECT_NE(res.body.find("Timeout waiting for ingestTest"), std::string::npos);
    // Far below the former hard-coded 5 s wait
    EXPECT_LT(elapsed, std::chrono::seconds(4));
}

/***********************************************************************
 * Output events nested deeper than the response format allows
 *
 * The response carries the output event as a protobuf Struct. An event of up to 31 levels of objects or
 * arrays is returned; a value nested deeper is refused when the response is serialised (a value inside the
 * 32nd container, so an empty container at level 32 is still returned) or, before that step, when the event
 * is converted into the Struct (nested objects from 34 levels). Both are answered as a request error instead
 * of escaping the handler.
 **********************************************************************/
namespace
{
constexpr auto OUTPUT_NOT_SHOWABLE_MSG = "The output event cannot be shown in the response";

/// An event of `depth` nested objects, the root included.
std::string nestedObjects(const std::size_t depth)
{
    std::string text {R"({"leaf":"v"})"};
    for (std::size_t i = 1; i < depth; ++i)
    {
        text = R"({"a":)" + text + "}";
    }
    return text;
}

/// An event of `depth` levels: the root object holding `depth - 1` nested arrays.
std::string nestedArrays(const std::size_t depth)
{
    return R"({"a":)" + std::string(depth - 1, '[') + R"("v")" + std::string(depth - 1, ']') + "}";
}

/// An event of `depth` nested objects, the root included, the innermost one empty.
std::string nestedObjectsEmptyLeaf(const std::size_t depth)
{
    std::string text {"{}"};
    for (std::size_t i = 1; i < depth; ++i)
    {
        text = R"({"a":)" + text + "}";
    }
    return text;
}

/// An event of `depth` levels: the root object holding `depth - 1` nested arrays, the innermost one empty.
std::string nestedArraysEmptyLeaf(const std::size_t depth)
{
    return R"({"a":)" + std::string(depth - 1, '[') + std::string(depth - 1, ']') + "}";
}

std::shared_ptr<MockTesterAPI> makeTesterAnswering(const std::string& outputJson)
{
    auto tester = std::make_shared<MockTesterAPI>();
    EXPECT_CALL(*tester, ingestTest(testing::_, testing::_))
        .WillOnce(
            [outputJson](auto&&, auto&&)
            {
                std::promise<base::RespOrError<::router::test::Output>> p;
                p.set_value(makeOutput(outputJson));
                return p.get_future();
            });
    return tester;
}

/// Run publicRunPost (`POST /logtest`) with a canned output event.
httpsrv::Response runLogtestWithOutput(const std::string& outputJson)
{
    eEngine::tester::PublicRunPost_Request protoReq;
    protoReq.set_queue(1);
    protoReq.set_location("/var/log/test");
    protoReq.set_event("some event");
    protoReq.set_trace_level("NONE");
    protoReq.set_space("test-session");

    httpsrv::Response res;
    publicRunPost(makeTesterAnswering(outputJson), base::eventParsers::parsePublicEvent, makeSchemaMock({}))(
        createRequest<eEngine::tester::PublicRunPost_Request>(protoReq), res);
    return res;
}

/// Run runPost (the internal tester run) with a canned output event.
httpsrv::Response runTesterWithOutput(const std::string& outputJson)
{
    eEngine::tester::RunPost_Request protoReq;
    protoReq.set_name("test-session");
    protoReq.set_event("1:/var/log/test:some event");
    protoReq.set_trace_level(eEngine::tester::TraceLevel::NONE);

    httpsrv::Response res;
    runPost(makeTesterAnswering(outputJson), base::eventParsers::parseLegacyEvent, makeSchemaMock({}))(
        createRequest<eEngine::tester::RunPost_Request>(protoReq), res);
    return res;
}

struct NestedOutputCase
{
    std::string name;
    std::function<httpsrv::Response(const std::string&)> run;
    std::function<std::string(std::size_t)> makeEvent;
    std::size_t depth;
    bool shown;
};

std::vector<NestedOutputCase> nestedOutputCases()
{
    std::vector<NestedOutputCase> cases;
    const std::vector<std::pair<std::string, std::function<httpsrv::Response(const std::string&)>>> routes {
        {"Logtest", runLogtestWithOutput}, {"TesterRun", runTesterWithOutput}};
    using Depths = std::vector<std::pair<std::size_t, bool>>;
    // 31: deepest event returned. 32: refused when the response is serialised. 34: nested objects are refused
    // when the event is converted. 64 and 256: far beyond both, 256 being the deepest event the parsers accept.
    const Depths valueLeaf {{1, true}, {31, true}, {32, false}, {33, false}, {34, false}, {64, false}, {256, false}};
    // What is refused is a value inside the 32nd container: an empty one there is still returned.
    const Depths emptyLeaf {{32, true}, {33, false}};
    const std::vector<std::tuple<std::string, std::function<std::string(std::size_t)>, Depths>> shapes {
        {"Objects", nestedObjects, valueLeaf},
        {"Arrays", nestedArrays, valueLeaf},
        {"EmptyObject", nestedObjectsEmptyLeaf, emptyLeaf},
        {"EmptyArray", nestedArraysEmptyLeaf, emptyLeaf}};

    for (const auto& [routeName, run] : routes)
    {
        for (const auto& [shapeName, makeEvent, depths] : shapes)
        {
            for (const auto& [depth, shown] : depths)
            {
                cases.push_back(
                    {routeName + shapeName + "Depth" + std::to_string(depth), run, makeEvent, depth, shown});
            }
        }
    }
    return cases;
}
} // namespace

class NestedOutputTest : public ::testing::TestWithParam<NestedOutputCase>
{
};

TEST_P(NestedOutputTest, Handler)
{
    const auto& tc = GetParam();
    const auto event = tc.makeEvent(tc.depth);

    const auto res = tc.run(event);

    auto parsed = eMessage::eMessageFromJson<eEngine::tester::RunPost_Response>(res.body);
    if (tc.shown)
    {
        EXPECT_EQ(res.status, 200);
        ASSERT_TRUE(std::holds_alternative<eEngine::tester::RunPost_Response>(parsed)) << res.body;
        const auto& response = std::get<eEngine::tester::RunPost_Response>(parsed);
        EXPECT_EQ(response.status(), eEngine::ReturnStatus::OK);
        EXPECT_TRUE(response.has_result());
        // The event travels unchanged
        EXPECT_NE(res.body.find(event), std::string::npos) << res.body;
        return;
    }

    // A request error in the endpoint's own format, never the server's generic answer
    EXPECT_EQ(res.status, 400);
    ASSERT_TRUE(std::holds_alternative<eEngine::tester::RunPost_Response>(parsed)) << res.body;
    const auto& response = std::get<eEngine::tester::RunPost_Response>(parsed);
    EXPECT_EQ(response.status(), eEngine::ReturnStatus::ERROR);
    EXPECT_EQ(response.error().rfind(OUTPUT_NOT_SHOWABLE_MSG, 0), 0) << response.error();
    // The reason given by the conversion follows the fixed text
    const auto separator = response.error().find("): ");
    ASSERT_NE(separator, std::string::npos) << response.error();
    EXPECT_GT(response.error().size(), separator + 3) << response.error();
    EXPECT_FALSE(response.has_result());
}

INSTANTIATE_TEST_SUITE_P(Api,
                         NestedOutputTest,
                         ::testing::ValuesIn(nestedOutputCases()),
                         [](const ::testing::TestParamInfo<NestedOutputCase>& info) { return info.param.name; });

class LogtestDeleteTest : public ::testing::TestWithParam<LogtestDeleteCase>
{
};

TEST_P(LogtestDeleteTest, Handler)
{
    auto tester = std::make_shared<MockTesterAPI>();
    auto store = std::make_shared<cm::store::MockICMstore>();

    eEngine::tester::LogtestDelete_Request protoReq;
    protoReq.set_space("test");
    auto req = createRequest<eEngine::tester::LogtestDelete_Request>(protoReq);

    const auto& testCase = GetParam();
    testCase.mocker(*tester, *store);

    auto handler = logtestDelete(tester, store);
    httpsrv::Response res;
    handler(req, res);

    auto expected = testCase.expectedResponse();
    EXPECT_EQ(res.status, expected.status);
    EXPECT_EQ(res.body, expected.body);
}

INSTANTIATE_TEST_SUITE_P(
    Api,
    LogtestDeleteTest,
    ::testing::Values(
        LogtestDeleteCase {
            "SessionMissingReturnsOk",
            [](auto& tester, auto& store)
            {
                EXPECT_CALL(tester, getTestEntry("test")).WillOnce(::testing::Return(base::Error {"not found"}));
                EXPECT_CALL(tester, extractTestEntry("test"))
                    .WillOnce(::testing::Return(std::optional<::router::test::Entry> {}));
                EXPECT_CALL(store, existsNamespace(::testing::_)).Times(0);
                EXPECT_CALL(store, deleteNamespace(::testing::_)).Times(0);
                EXPECT_CALL(tester, deleteTestEntry(::testing::_)).Times(0);
            },
            []() { return makeOkResponse(); },
        },
        LogtestDeleteCase {
            "NamespaceExistsDeletesSessionThenNamespace",
            [](auto& tester, auto& store)
            {
                const auto entry = makeEntry("test", "logtest_x");
                ::testing::InSequence seq;
                EXPECT_CALL(tester, getTestEntry("test")).WillOnce(::testing::Return(entry));
                EXPECT_CALL(tester, extractTestEntry("test"))
                    .WillOnce(::testing::Return(std::optional<::router::test::Entry> {entry}));
                EXPECT_CALL(store, existsNamespace(::testing::_)).WillOnce(::testing::Return(true));
                EXPECT_CALL(store, deleteNamespace(::testing::_)).WillOnce(::testing::Return());
            },
            []() { return makeOkResponse(); },
        },
        LogtestDeleteCase {
            "NamespaceMissingDeletesSessionOnly",
            [](auto& tester, auto& store)
            {
                const auto entry = makeEntry("test", "logtest_x");
                EXPECT_CALL(tester, getTestEntry("test")).WillOnce(::testing::Return(entry));
                EXPECT_CALL(tester, extractTestEntry("test"))
                    .WillOnce(::testing::Return(std::optional<::router::test::Entry> {entry}));
                EXPECT_CALL(store, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));
                EXPECT_CALL(store, deleteNamespace(::testing::_)).Times(0);
            },
            []() { return makeOkResponse(); },
        },
        LogtestDeleteCase {
            "NamespaceDeleteFailsReturnsError",
            [](auto& tester, auto& store)
            {
                const auto entry = makeEntry("test", "logtest_x");
                EXPECT_CALL(tester, getTestEntry("test")).WillOnce(::testing::Return(entry));
                EXPECT_CALL(tester, extractTestEntry("test"))
                    .WillOnce(::testing::Return(std::optional<::router::test::Entry> {entry}));
                EXPECT_CALL(store, existsNamespace(::testing::_)).WillOnce(::testing::Return(true));
                EXPECT_CALL(store, deleteNamespace(::testing::_))
                    .WillOnce(::testing::Throw(std::runtime_error {"boom"}));
            },
            []()
            {
                return userErrorResponse<eEngine::GenericStatus_Response>(
                    "Cleanup: failed deleting namespace 'logtest_x': boom");
            },
        },
        LogtestDeleteCase {
            "ForeignNamespaceIsRefused",
            [](auto& tester, auto& store)
            {
                const auto entry = makeEntry("test", "cmsync_standard_abcdef");
                EXPECT_CALL(tester, getTestEntry("test")).WillOnce(::testing::Return(entry));
                EXPECT_CALL(store, existsNamespace(::testing::_)).Times(0);
                EXPECT_CALL(store, deleteNamespace(::testing::_)).Times(0);
                EXPECT_CALL(tester, deleteTestEntry(::testing::_)).Times(0);
                EXPECT_CALL(tester, extractTestEntry(::testing::_)).Times(0);
            },
            []()
            {
                return userErrorResponse<eEngine::GenericStatus_Response>(
                    "Refusing to delete space 'test': its namespace 'cmsync_standard_abcdef' was not created by the "
                    "tester");
            },
        },
        LogtestDeleteCase {
            "BarePrefixNamespaceIsRefused",
            [](auto& tester, auto& store)
            {
                const auto entry = makeEntry("test", "logtest_");
                EXPECT_CALL(tester, getTestEntry("test")).WillOnce(::testing::Return(entry));
                EXPECT_CALL(store, deleteNamespace(::testing::_)).Times(0);
                EXPECT_CALL(tester, deleteTestEntry(::testing::_)).Times(0);
                EXPECT_CALL(tester, extractTestEntry(::testing::_)).Times(0);
            },
            []()
            {
                return userErrorResponse<eEngine::GenericStatus_Response>(
                    "Refusing to delete space 'test': its namespace 'logtest_' was not created by the tester");
            },
        },
        LogtestDeleteCase {
            "SessionDeleteFailsReturnsError",
            [](auto& tester, auto& store)
            {
                const auto entry = makeEntry("test", "logtest_x");
                EXPECT_CALL(tester, getTestEntry("test")).WillOnce(::testing::Return(entry));
                EXPECT_CALL(tester, extractTestEntry("test"))
                    .WillOnce(::testing::Return(base::Error {"session locked"}));
                EXPECT_CALL(store, existsNamespace(::testing::_)).Times(0);
                EXPECT_CALL(store, deleteNamespace(::testing::_)).Times(0);
            },
            []()
            {
                return userErrorResponse<eEngine::GenericStatus_Response>(
                    "Cleanup: failed deleting session 'test': session locked");
            },
        }),
    [](const testing::TestParamInfo<LogtestDeleteCase>& info) { return info.param.name; });

TEST(LogtestDeleteMissingSpace, MissingSpaceReturnsError)
{
    auto tester = std::make_shared<MockTesterAPI>();
    auto store = std::make_shared<cm::store::MockICMstore>();

    eEngine::tester::LogtestDelete_Request protoReq;
    // space is not set (empty)
    auto req = createRequest<eEngine::tester::LogtestDelete_Request>(protoReq);

    auto handler = logtestDelete(tester, store);
    httpsrv::Response res;
    handler(req, res);

    auto expected = userErrorResponse<eEngine::GenericStatus_Response>("space is required and cannot be empty");
    EXPECT_EQ(res.status, expected.status);
    EXPECT_EQ(res.body, expected.body);
}
