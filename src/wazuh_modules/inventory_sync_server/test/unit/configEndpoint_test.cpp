/*
 * Wazuh inventory sync server module - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "common/clusterIdentity.hpp"
#include "common/jsonNestingDepth.hpp"
#include "common/reportFieldBounds.hpp"
#include "endpoints/configEndpoint.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <json.hpp>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

using wazuh::uds_http::HttpRequest;
using wazuh::uds_http::HttpResponse;
using wazuh::uds_http::IHttpResponder;
using wazuh::uds_http::Method;

namespace
{
    /// Captures whatever the handler sends, so the endpoint can be tested with no socket at all.
    class CapturingResponder final : public IHttpResponder
    {
    public:
        void send(HttpResponse response) override
        {
            ++sendCount;
            captured = std::move(response);
        }

        int sendCount {0};
        std::optional<HttpResponse> captured;
    };

    /// The transport lower-cases header names, so the fixture stores them the way a real request would.
    std::shared_ptr<const HttpRequest> makeRequest(std::string body, std::string agentId, bool withAgentHeader = true)
    {
        auto request = std::make_shared<HttpRequest>();
        request->method = Method::Post;
        request->target = "/config";
        request->body = std::move(body);
        if (withAgentHeader)
        {
            request->headers.emplace(invsync::endpoints::config::agentIdHeader(), std::move(agentId));
        }
        return request;
    }

    /**
     * @brief Stand-in for the async indexer connector.
     *
     * Local to this file rather than reused from testIndexerConnectorFakes.hpp on purpose: those fakes
     * exist to drive the facade's startup gate and carry its teardown bookkeeping, none of which an
     * endpoint test needs. Same reasoning as CapturingResponder above.
     */
    class FakeAsyncConnector final : public invsync::indexer::IIndexerConnectorAsync
    {
    public:
        explicit FakeAsyncConnector(bool available = true)
            : m_available {available}
        {
        }

        bool isAvailable() const override
        {
            return m_available;
        }

        // Simulates a transient write-time failure (e.g. a queue/broker error) on an otherwise
        // healthy, available connector -- distinct from isAvailable()==false, which the handler
        // checks beforehand and never even reaches this call.
        void index(std::string_view id, std::string_view index, std::string_view data) override
        {
            if (throwOnIndex)
            {
                throw std::runtime_error {"simulated indexer write failure"};
            }
            indexed.emplace_back(std::string {id}, std::string {index}, std::string {data});
        }

        bool throwOnIndex {false};

        void indexDataStream(std::string_view index, std::string_view data) override
        {
            dataStreamed.emplace_back(std::string {index}, std::string {data});
        }

        /// On the seam for the deletion route's sake, never called by this endpoint -- recorded so a
        /// regression that made /config delete something would fail a test instead of passing.
        void bulkDelete(std::string_view id, std::string_view index) override
        {
            deleted.emplace_back(std::string {id}, std::string {index});
        }

        std::vector<std::tuple<std::string, std::string, std::string>> indexed;
        std::vector<std::pair<std::string, std::string>> dataStreamed;
        std::vector<std::pair<std::string, std::string>> deleted;

    private:
        bool m_available;
    };

    /// A fixed, non-empty identity most tests use -- only the cluster-stamping tests need a
    /// different one (and the empty-identity test needs the zeroed default).
    invsync::common::ClusterIdentity testClusterIdentity()
    {
        return {"test-cluster"};
    }

    /// Sends one request through a fresh handler and returns what came back. The connector is available
    /// unless a test says otherwise.
    HttpResponse run(const std::shared_ptr<const HttpRequest>& request,
                     const std::shared_ptr<FakeAsyncConnector>& connector,
                     invsync::common::ClusterIdentity cluster)
    {
        auto handler = invsync::endpoints::config::makeHandler(connector, std::move(cluster));
        auto responder = std::make_shared<CapturingResponder>();
        handler(request, responder);
        EXPECT_EQ(1, responder->sendCount) << "the transport's exactly-once contract requires one send";
        return responder->captured.value_or(HttpResponse {});
    }

    HttpResponse run(const std::shared_ptr<const HttpRequest>& request,
                     const std::shared_ptr<FakeAsyncConnector>& connector)
    {
        return run(request, connector, testClusterIdentity());
    }

    HttpResponse run(const std::shared_ptr<const HttpRequest>& request)
    {
        return run(request, std::make_shared<FakeAsyncConnector>(), testClusterIdentity());
    }

    /// Parses the data half of the single write a test expects `connector` to have received.
    nlohmann::json soleIndexedDocument(const FakeAsyncConnector& connector)
    {
        if (connector.indexed.size() != 1)
        {
            return nlohmann::json {};
        }
        const auto document = nlohmann::json::parse(std::get<2>(connector.indexed.front()), nullptr, false);
        return document.is_discarded() ? nlohmann::json {} : document;
    }
} // namespace

/**
 * The path and verb are a wire contract with remoted's downstream target for /config, which lives in a
 * different binary. Pinning them on both sides is what turns a drift into a failing test.
 */
TEST(ConfigEndpointTest, PathAndMethodAreStable)
{
    EXPECT_EQ(Method::Post, invsync::endpoints::config::method());
    EXPECT_STREQ("/config", invsync::endpoints::config::path());
}

/// Lower-case, because the transport normalizes header names and the handler looks it up directly.
TEST(ConfigEndpointTest, AgentIdHeaderNameIsLowerCase)
{
    EXPECT_STREQ("x-wazuh-agent-id", invsync::endpoints::config::agentIdHeader());
}

/**
 * The core positive path: a report with two modules lands, sanitized, under the agent id, in
 * wazuh-agent-config, and the agent gets the protocol-defined empty acknowledgment rather than the
 * document echoed back.
 */
TEST(ConfigEndpointTest, IndexesTheSanitizedModulesUnderTheAgentIdAndFixedIndexName)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    const auto body = R"({"modules":{"fim":{"cpu":42},"logcollector":{"lines":1}}})";

    const auto response = run(makeRequest(body, "007"), connector);

    ASSERT_EQ(200, response.status);
    EXPECT_EQ("{}", response.body);

    ASSERT_EQ(1U, connector->indexed.size());
    const auto& [id, index, data] = connector->indexed.front();
    EXPECT_EQ("007", id);
    EXPECT_EQ("wazuh-agent-config", index);

    const auto document = nlohmann::json::parse(data, nullptr, false);
    ASSERT_FALSE(document.is_discarded());
    EXPECT_EQ("007", document["/wazuh/agent/id"_json_pointer].get<std::string>());
    const auto content = document["/wazuh/agent/configuration/content"_json_pointer];
    ASSERT_TRUE(content.is_object());
    ASSERT_EQ(2U, content.size());
    EXPECT_EQ(42, content.at("fim").at("cpu").get<int>());
    EXPECT_EQ(1, content.at("logcollector").at("lines").get<int>());
}

/// `modules` is derived from `content`'s keys, so the two can never drift apart.
TEST(ConfigEndpointTest, ModulesListsExactlyTheContentKeys)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    const auto body = R"({"modules":{"fim":{},"logcollector":{}}})";

    ASSERT_EQ(200, run(makeRequest(body, "007"), connector).status);

    const auto document = soleIndexedDocument(*connector);
    const auto modules = document["/wazuh/agent/configuration/modules"_json_pointer];
    ASSERT_TRUE(modules.is_array());
    ASSERT_EQ(2U, modules.size());
    EXPECT_NE(std::find(modules.begin(), modules.end(), "fim"), modules.end());
    EXPECT_NE(std::find(modules.begin(), modules.end(), "logcollector"), modules.end());
}

/**
 * A module is unique per report by construction: `modules` is a JSON object, so a duplicate key in
 * the raw body resolves to the last value (nlohmann's parse semantics) rather than reaching `content`
 * twice or being rejected.
 */
TEST(ConfigEndpointTest, ADuplicateModuleNameIsResolvedByTheLastEntryWinning)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    const auto body = R"({"modules":{"fim":{"cpu":1},"fim":{"cpu":2}}})";

    ASSERT_EQ(200, run(makeRequest(body, "001"), connector).status);

    const auto document = soleIndexedDocument(*connector);
    const auto content = document["/wazuh/agent/configuration/content"_json_pointer];
    EXPECT_EQ(1U, content.size());
    EXPECT_EQ(2, content.at("fim").at("cpu").get<int>());
    const auto modules = document["/wazuh/agent/configuration/modules"_json_pointer];
    ASSERT_EQ(1U, modules.size());
    EXPECT_EQ("fim", modules[0].get<std::string>());
}

TEST(ConfigEndpointTest, IndexedDocumentStampsTheWcsSchemaVersion)
{
    auto connector = std::make_shared<FakeAsyncConnector>();

    ASSERT_EQ(200, run(makeRequest(R"({"modules":{"fim":{}}})", "001"), connector).status);

    const auto document = soleIndexedDocument(*connector);
    EXPECT_EQ("1.0", document["/wazuh/schema/version"_json_pointer].get<std::string>());
}

/**
 * The timestamp shape is what makes the document indexable, so pin it rather than just its presence:
 * Utils::getCurrentISO8601() yields YYYY-MM-DDTHH:MM:SS.mmmZ (24 chars, milliseconds, trailing Z).
 */
TEST(ConfigEndpointTest, IndexedDocumentModifiedAtIsIso8601WithMillisecondsAndZulu)
{
    auto connector = std::make_shared<FakeAsyncConnector>();

    ASSERT_EQ(200, run(makeRequest(R"({"modules":{"fim":{}}})", "001"), connector).status);

    const auto document = soleIndexedDocument(*connector);
    const auto timestamp = document["/state/modified_at"_json_pointer].get<std::string>();

    ASSERT_EQ(24U, timestamp.size()) << "unexpected timestamp: " << timestamp;
    EXPECT_EQ('T', timestamp[10]);
    EXPECT_EQ('.', timestamp[19]);
    EXPECT_EQ('Z', timestamp.back());
}

/// The layout generation of `configuration`, not a per-report counter -- always 1 for this layout.
TEST(ConfigEndpointTest, IndexedDocumentVersionIsAlwaysOne)
{
    auto connector = std::make_shared<FakeAsyncConnector>();

    ASSERT_EQ(200, run(makeRequest(R"({"modules":{"fim":{}}})", "001"), connector).status);

    const auto document = soleIndexedDocument(*connector);
    EXPECT_EQ(1, document["/state/document_version"_json_pointer].get<int>());
}

TEST(ConfigEndpointTest, ResponseIsAnEmptyJsonAcknowledgment)
{
    const auto response = run(makeRequest(R"({"modules":{"fim":{}}})", "001"));

    EXPECT_EQ(200, response.status);
    EXPECT_EQ("{}", response.body);

    bool hasJsonContentType {false};
    for (const auto& [name, value] : response.headers)
    {
        if (name == "Content-Type" && value == "application/json")
        {
            hasJsonContentType = true;
        }
    }
    EXPECT_TRUE(hasJsonContentType);
}

/**
 * An empty `modules` object is rejected, not indexed: the document `_id` is the agent id, so a push
 * with no modules would replace the agent's last good configuration with an empty one. The agent's
 * collector skips a cycle rather than send an empty report, so this is a protocol violation. Same
 * rule POST /stats applies to its own empty report.
 */
TEST(ConfigEndpointTest, AnEmptyModulesObjectIsRejected)
{
    auto connector = std::make_shared<FakeAsyncConnector>();

    const auto response = run(makeRequest(R"({"modules":{}})", "001"), connector);

    EXPECT_EQ(400, response.status);
    EXPECT_TRUE(connector->indexed.empty()) << "an empty report must never overwrite the stored document";
}

/**
 * The endpoint stores each module's configuration verbatim: it never judges or rewrites the inner
 * `config` object (the template is `dynamic: true`, so an undeclared key is indexed like any other
 * field). Only the outer shape -- a `modules` object whose every value is an object -- is validated.
 */
TEST(ConfigEndpointTest, ModuleConfigurationIsStoredVerbatim)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    const auto body = R"({"modules":{"fim":{"cpu":1,"undeclared":"kept"}}})";

    ASSERT_EQ(200, run(makeRequest(body, "001"), connector).status);

    const auto document = soleIndexedDocument(*connector);
    const auto content = document["/wazuh/agent/configuration/content"_json_pointer];
    EXPECT_EQ(1U, content.size()) << content.dump();
    EXPECT_EQ(1, content.at("fim").at("cpu").get<int>());
    EXPECT_EQ("kept", content.at("fim").at("undeclared").get<std::string>());
}

TEST(ConfigEndpointTest, BodiesWithoutAModulesObjectAreRejected)
{
    // Each parses as valid JSON but does not carry a `modules` object, so there is nothing to store.
    for (const auto* body : {R"({"modules":[{"fim":{}}]})", // the legacy array wire, no longer accepted
                             R"({"modules":[]})",           // modules must be an object, not an array
                             R"({"modules":42})",
                             R"({"nope":{}})",
                             R"("a string")",
                             "42",
                             "true",
                             "null"})
    {
        const auto response = run(makeRequest(body, "001"));
        EXPECT_EQ(400, response.status) << "body: " << body;
    }
}

TEST(ConfigEndpointTest, MalformedJsonIsRejected)
{
    for (const auto* body : {"", "{", R"({"a":})", "not json at all"})
    {
        const auto response = run(makeRequest(body, "001"));
        EXPECT_EQ(400, response.status) << "body: " << body;
    }
}

TEST(ConfigEndpointTest, NonObjectModuleConfigurationsAreRejected)
{
    for (const auto* body : {R"({"modules":{"fim":"not an object"}})",
                             R"({"modules":{"fim":42}})",
                             R"({"modules":{"fim":[]}})",
                             R"({"modules":{"fim":null}})"})
    {
        const auto response = run(makeRequest(body, "001"));
        EXPECT_EQ(400, response.status) << "body: " << body;
    }
}

/**
 * The copy out of the parsed document and dump() both recurse once per level: a deep enough report
 * would overflow the I/O thread's stack and crash the whole of modulesd. The cap is checked on the raw
 * body, so the deepest legal report still goes through and one level more never reaches the parser or
 * the indexer. The attack-sized body would crash this test binary without the cap.
 */
TEST(ConfigEndpointTest, ReportsNestedPastTheLimitAreRejectedBeforeParsing)
{
    // root, modules and the module body are three levels; the rest is arrays under one field.
    const auto nested = [](std::size_t depth)
    {
        const std::size_t arrays = depth - 3;
        return R"({"modules":{"fim":{"x":)" + std::string(arrays, '[') + std::string(arrays, ']') + "}}}";
    };

    auto connector = std::make_shared<FakeAsyncConnector>();
    EXPECT_EQ(200, run(makeRequest(nested(invsync::common::MAX_JSON_NESTING_DEPTH), "001"), connector).status);
    EXPECT_EQ(1U, connector->indexed.size());

    connector = std::make_shared<FakeAsyncConnector>();
    EXPECT_EQ(400, run(makeRequest(nested(invsync::common::MAX_JSON_NESTING_DEPTH + 1), "001"), connector).status);
    EXPECT_EQ(400, run(makeRequest(nested(1'000'000), "001"), connector).status);
    EXPECT_TRUE(connector->indexed.empty());
}

/**
 * The report is stored as it arrives, so the fields it names are the ones the index maps. A report
 * whose fields the mapping could not hold is a 400 and writes nothing: the write is asynchronous, so
 * this answer is the only one the agent gets.
 */
TEST(ConfigEndpointTest, AReportWhoseFieldsTheIndexCouldNotHoldIsRejected)
{
    using namespace std::string_literals;

    const auto report = [](nlohmann::json body)
    {
        return nlohmann::json {{"modules", {{"fim", std::move(body)}}}}.dump();
    };

    auto manyFields = nlohmann::json::object();
    for (std::size_t i = 0; i < invsync::common::MAX_REPORT_FIELDS; ++i)
    {
        manyFields["k" + std::to_string(i)] = 1;
    }

    nlohmann::json deep = 1;
    for (std::size_t i = 0; i < invsync::common::MAX_REPORT_FIELD_DEPTH; ++i)
    {
        deep = nlohmann::json {{"l", std::move(deep)}};
    }

    auto connector = std::make_shared<FakeAsyncConnector>();
    for (const auto& body : {report({{std::string(invsync::common::MAX_REPORT_FIELD_NAME_BYTES + 1, 'k'), 1}}),
                             report({{"k\0"s, "x"}}),
                             report({{"a\nb", "x"}}),
                             report({{"", "x"}}),
                             report({{"a..b", "x"}}),
                             report(std::move(manyFields)),
                             report(std::move(deep)),
                             R"({"modules":{"a\u0000":{}}})"s})
    {
        const auto response = run(makeRequest(body, "001"), connector);
        EXPECT_EQ(400, response.status) << "body: " << body.substr(0, 80);
        EXPECT_FALSE(nlohmann::json::parse(response.body, nullptr, false).is_discarded());
    }
    EXPECT_TRUE(connector->indexed.empty());
}

/// The bounds leave the reports within them alone: the widest and deepest legal report is stored whole.
TEST(ConfigEndpointTest, AReportAtTheFieldBoundsIsStored)
{
    // The module is a field and the first level; the chain below it adds the remaining levels.
    nlohmann::json chain = 1;
    for (std::size_t i = 1; i < invsync::common::MAX_REPORT_FIELD_DEPTH; ++i)
    {
        chain = nlohmann::json {{"l", std::move(chain)}};
    }
    auto body = nlohmann::json::object();
    body["l"] = chain["l"];
    for (std::size_t i = body.size() + invsync::common::MAX_REPORT_FIELD_DEPTH - 1;
         i < invsync::common::MAX_REPORT_FIELDS;
         ++i)
    {
        body[std::string(invsync::common::MAX_REPORT_FIELD_NAME_BYTES - 8, 'k') + std::to_string(i)] = 1;
    }

    auto connector = std::make_shared<FakeAsyncConnector>();
    const auto text = nlohmann::json {{"modules", {{"fim", std::move(body)}}}}.dump();
    EXPECT_EQ(200, run(makeRequest(text, "001"), connector).status);
    EXPECT_EQ(1U, connector->indexed.size());
}

TEST(ConfigEndpointTest, The400BodyIsValidParseableJsonEvenWhenTheReasonContainsQuotes)
{
    const auto response = run(makeRequest(R"({"modules":{"fim":42}})", "001"));

    ASSERT_EQ(400, response.status);
    const auto parsed = nlohmann::json::parse(response.body, nullptr, /*allow_exceptions=*/false);
    ASSERT_FALSE(parsed.is_discarded()) << "400 body is not valid JSON: " << response.body;
    EXPECT_EQ(400, parsed.value("code", 0));
    EXPECT_NE(parsed.value("error", std::string {}).find("object"), std::string::npos) << response.body;
}

/**
 * A request without the header did not come through remoted's authenticated route, so it is a
 * contract violation rather than agent input. Rejecting it is what stops the endpoint from inventing
 * an identity.
 */
TEST(ConfigEndpointTest, AMissingAgentIdHeaderIsRejected)
{
    const auto response = run(makeRequest(R"({"modules":{"fim":{}}})", "", /*withAgentHeader=*/false));

    EXPECT_EQ(400, response.status);
    EXPECT_NE(response.body.find("agent id"), std::string::npos) << response.body;
}

/// The faults this route shares with /stats are answered with the same bytes there: one reason per
/// fault, in the documented {"error":...,"code":...} order.
TEST(ConfigEndpointTest, TheSharedFaultsAreAnsweredWithTheCommonBodies)
{
    EXPECT_EQ(R"({"error":"Missing agent id header","code":400})",
              run(makeRequest(R"({"modules":{"fim":{}}})", "", /*withAgentHeader=*/false)).body);
    EXPECT_EQ(R"({"error":"Agent id header must be a canonical agent id","code":400})",
              run(makeRequest(R"({"modules":{"fim":{}}})", "1")).body);
    EXPECT_EQ(R"({"error":"Malformed JSON body","code":400})", run(makeRequest("{not json", "001")).body);
    EXPECT_EQ(R"({"error":"Malformed JSON body","code":400})", run(makeRequest("", "001")).body);
}

TEST(ConfigEndpointTest, AnEmptyAgentIdHeaderIsRejected)
{
    const auto response = run(makeRequest(R"({"modules":{"fim":{}}})", ""));

    EXPECT_EQ(400, response.status);
}

/// The header is the document id and `wazuh.agent.id`, so it must be the one canonical spelling the
/// whole-agent deletion matches. remoted only ever sends that form; a caller that bypasses it with
/// another spelling, or an id out of range, would index a document no deletion reaches.
TEST(ConfigEndpointTest, ANonCanonicalAgentIdHeaderIsRejected)
{
    for (const auto* agentId : {"1", "07", "0007", "agent-one", "4294967297"})
    {
        auto connector = std::make_shared<FakeAsyncConnector>();
        const auto response = run(makeRequest(R"({"modules":{"fim":{}}})", agentId), connector);

        EXPECT_EQ(400, response.status) << "header '" << agentId << "'";
        EXPECT_TRUE(connector->indexed.empty()) << "header '" << agentId << "'";
    }
}

// A null request must not crash the handler: the transport never passes one today, but a null deref
// here would be a daemon crash.
TEST(ConfigEndpointTest, NullRequestIsToleratedAndStillAnswered)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    auto handler = invsync::endpoints::config::makeHandler(connector, testClusterIdentity());
    auto responder = std::make_shared<CapturingResponder>();

    handler(nullptr, responder);

    ASSERT_TRUE(responder->captured.has_value());
    EXPECT_EQ(400, responder->captured->status);
}

// The handler must not retain the payload: it does not need it once the sanitized copy is built, and
// holding the request would silently pin the transport's in-flight byte reservation.
TEST(ConfigEndpointTest, HandlerDoesNotRetainTheRequest)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    auto handler = invsync::endpoints::config::makeHandler(connector, testClusterIdentity());
    auto responder = std::make_shared<CapturingResponder>();

    auto request = makeRequest(R"({"modules":{"fim":{}}})", "001");
    std::weak_ptr<const HttpRequest> observer {request};

    handler(request, responder);
    request.reset();

    EXPECT_TRUE(observer.expired()) << "the handler must not keep the payload alive";
}

/**
 * The indexer gate. An unreachable indexer is a transient, server-side condition, so the caller gets a
 * 503 to retry rather than a 200 that pretends the document was handled.
 */
TEST(ConfigEndpointTest, UnavailableIndexerYields503)
{
    auto connector = std::make_shared<FakeAsyncConnector>(/*available=*/false);

    const auto response = run(makeRequest(R"({"modules":{"fim":{}}})", "001"), connector);

    EXPECT_EQ(503, response.status);
    EXPECT_NE(response.body.find("Service unavailable"), std::string::npos) << response.body;
    EXPECT_TRUE(connector->indexed.empty());
}

TEST(ConfigEndpointTest, AWriteFailureOnAnAvailableIndexerYields503NotBadRequest)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    connector->throwOnIndex = true;

    const auto response = run(makeRequest(R"({"modules":{"fim":{"cpu":1}}})", "001"), connector);

    EXPECT_EQ(503, response.status);
    EXPECT_NE(response.body.find("Service unavailable"), std::string::npos) << response.body;
    EXPECT_TRUE(connector->indexed.empty());
}

/**
 * The weak capture's other branch: stop() has already cleared the facade's connector, so lock() fails.
 * Same 503 to the caller (retry later is the same advice), distinguished only in the logs.
 */
TEST(ConfigEndpointTest, AnExpiredConnectorYields503)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    auto handler = invsync::endpoints::config::makeHandler(connector, testClusterIdentity());
    auto responder = std::make_shared<CapturingResponder>();

    connector.reset(); // the facade's phase-2 teardown, from the handler's point of view

    handler(makeRequest(R"({"modules":{"fim":{}}})", "001"), responder);

    ASSERT_TRUE(responder->captured.has_value());
    EXPECT_EQ(503, responder->captured->status);
}

/**
 * Pins the ORDER of the checks, which is a deliberate design decision rather than an accident: a
 * malformed document is the caller's fault and stays a 400 even while the indexer is down. With the
 * checks reversed the agent would get a 503 and retry forever a payload that can never work.
 */
TEST(ConfigEndpointTest, ValidationStillWinsOverAnUnavailableIndexer)
{
    auto connector = std::make_shared<FakeAsyncConnector>(/*available=*/false);

    for (const auto* body : {"", "{", "{}", R"("a string")", "not json at all", R"({"modules":{"fim":42}})"})
    {
        const auto response = run(makeRequest(body, "001"), connector);
        EXPECT_EQ(400, response.status) << "body: " << body;
    }
}

TEST(ConfigEndpointTest, AMissingAgentIdHeaderIsRejectedEvenWhenTheIndexerIsDown)
{
    auto connector = std::make_shared<FakeAsyncConnector>(/*available=*/false);

    const auto response = run(makeRequest(R"({"modules":{"fim":{}}})", "", /*withAgentHeader=*/false), connector);

    EXPECT_EQ(400, response.status);
    EXPECT_NE(response.body.find("agent id"), std::string::npos) << response.body;
}

/**
 * The load-bearing property of the whole injection: the handler holds the connector WEAKLY.
 *
 * If it ever captured a strong reference, the facade's stop() would stop destroying the connector at
 * the point its phase-2 comment claims -- the transport's route table would keep it alive, and its
 * destructor (with its background threads) would run later, on whatever thread released the last
 * responder. This test is what makes that regression a failure instead of a subtle shutdown change.
 */
TEST(ConfigEndpointTest, HandlerDoesNotHoldTheConnectorAliveAfterReturning)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    std::weak_ptr<FakeAsyncConnector> observer {connector};

    auto handler = invsync::endpoints::config::makeHandler(connector, testClusterIdentity());
    auto responder = std::make_shared<CapturingResponder>();
    handler(makeRequest(R"({"modules":{"fim":{}}})", "001"), responder);
    ASSERT_EQ(200, responder->captured->status) << "the handler must have used the connector";

    connector.reset();

    EXPECT_TRUE(observer.expired())
        << "the handler (still alive) must not keep the connector alive -- see stop()'s phase 2";
}

/// The agent's groups and host land under `wazuh.agent`, next to the authenticated id and the
/// configuration, and nothing else from the `agent` block follows them.
TEST(ConfigEndpointTest, CopiesReportedGroupsAndHostUnderWazuhAgent)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    const auto body = R"({"modules":{"fim":{"cpu":42}},)"
                      R"("agent":{"id":"999","version":"v5.0.0","groups":["default"],)"
                      R"("host":{"architecture":"aarch64","hostname":"db-01",)"
                      R"("os":{"name":"Amazon Linux","platform":"amzn","type":"linux","version":"2023"}}}})";

    ASSERT_EQ(200, run(makeRequest(body, "007"), connector).status);

    const auto document = soleIndexedDocument(*connector);
    const auto& agent = document["/wazuh/agent"_json_pointer];
    EXPECT_EQ("007", agent.at("id").get<std::string>()) << "claimed 999";
    EXPECT_EQ(nlohmann::json::parse(R"(["default"])"), agent.at("groups"));
    EXPECT_EQ("aarch64", agent.at("host").at("architecture").get<std::string>());
    EXPECT_EQ("amzn", agent.at("host").at("os").at("platform").get<std::string>());
    EXPECT_FALSE(agent.contains("version"));
    EXPECT_EQ(42, agent.at("configuration").at("content").at("fim").at("cpu").get<int>());
}

/// An agent that predates the metadata sends no `agent` block: no empty groups or host are made up.
TEST(ConfigEndpointTest, AReportWithoutAgentMetadataIndexesNoGroupsOrHost)
{
    auto connector = std::make_shared<FakeAsyncConnector>();

    ASSERT_EQ(200, run(makeRequest(R"({"modules":{"fim":{}}})", "001"), connector).status);

    const auto document = soleIndexedDocument(*connector);
    const auto& agent = document["/wazuh/agent"_json_pointer];
    EXPECT_FALSE(agent.contains("groups"));
    EXPECT_FALSE(agent.contains("host"));
}

/// Bad metadata is left empty, never a 400: the agent would resend it every cycle and stop reporting.
TEST(ConfigEndpointTest, InvalidAgentMetadataIsLeftEmptyNotRejected)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    const auto body = R"({"modules":{"fim":{}},"agent":{"groups":"default","host":{"os":{"version":2023}}}})";

    ASSERT_EQ(200, run(makeRequest(body, "001"), connector).status);

    const auto document = soleIndexedDocument(*connector);
    EXPECT_EQ(nlohmann::json::array(), document["/wazuh/agent/groups"_json_pointer]);
    EXPECT_EQ("", document["/wazuh/agent/host/os/version"_json_pointer].get<std::string>());
    EXPECT_TRUE(document["/wazuh/agent/configuration/content"_json_pointer].contains("fim"));
}

/**
 * The cluster identity is injected at registration time (makeHandler()'s `cluster` parameter), not
 * read from anything the caller sends -- there is no per-request source for it in the new array body
 * shape either.
 */
TEST(ConfigEndpointTest, StampsTheInjectedClusterName)
{
    auto connector = std::make_shared<FakeAsyncConnector>();
    invsync::common::ClusterIdentity cluster {"prod-cluster"};

    ASSERT_EQ(200, run(makeRequest(R"({"modules":{"fim":{}}})", "001"), connector, cluster).status);

    const auto document = soleIndexedDocument(*connector);
    EXPECT_EQ("prod-cluster", document["/wazuh/cluster/name"_json_pointer].get<std::string>());
}

/**
 * inventory_sync_server_config_t documents an empty cluster_name buffer as "no opinion", not as
 * "omit the field" -- so an unconfigured identity is stamped as an explicit empty string, exactly
 * like buildClusterIdentity() reads it. Silently dropping the field on empty would leave an
 * unclustered manager's documents impossible to tell apart from a stamping bug.
 */
TEST(ConfigEndpointTest, AnEmptyClusterIdentityIsStampedAsEmptyStringNotOmitted)
{
    auto connector = std::make_shared<FakeAsyncConnector>();

    ASSERT_EQ(
        200,
        run(makeRequest(R"({"modules":{"fim":{}}})", "001"), connector, invsync::common::ClusterIdentity {}).status);

    const auto document = soleIndexedDocument(*connector);
    ASSERT_TRUE(document.contains("wazuh"));
    EXPECT_EQ("", document["/wazuh/cluster/name"_json_pointer].get<std::string>());
}
