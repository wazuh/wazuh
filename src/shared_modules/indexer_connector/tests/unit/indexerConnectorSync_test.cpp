// SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
#include "indexerConnectorSyncImpl.hpp"
#include "mocks/MockHTTPRequest.hpp"
#include "mocks/MockServerSelector.hpp"
#include "scopedLogCapture.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <json.hpp>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string_view>
#include <thread>
#include <tuple>
#include <variant>
#include <vector>

using ::testing::_;
using ::testing::AtLeast;
using ::testing::DoAll;
using ::testing::HasSubstr;
using ::testing::Invoke;
using ::testing::NiceMock;
using ::testing::Not;
using ::testing::Return;
using ::testing::SaveArg;
using ::testing::StrictMock;
using ::testing::Throw;

// Define different connector types with GMock
using IndexerConnectorSyncImplTest = IndexerConnectorSyncImpl<MockServerSelector, MockHTTPRequest>;
using IndexerConnectorSyncImplSmallBulk = IndexerConnectorSyncImpl<MockServerSelector, MockHTTPRequest, 1024, 1>; // 1KB
using IndexerConnectorSyncImplNoFlushInterval =
    IndexerConnectorSyncImpl<MockServerSelector, MockHTTPRequest, 1024, 1, 0>; // 1KB
/// Conflict paths pin how many times they re-POST, not how long they sleep, so the wait is zero.
using IndexerConnectorSyncImplNoConflictDelay =
    IndexerConnectorSyncImpl<MockServerSelector, MockHTTPRequest, 10 * 1024 * 1024, 1, 20, 15, 0>;

// Test fixture using GMock
class IndexerConnectorSyncTest : public ::testing::Test
{
protected:
    nlohmann::json config;
    NiceMock<MockHTTPRequest> mockHttpRequest;
    NiceMock<MockServerSelector> mockServerSelector;

    // Helper to track calls and simulate responses
    std::atomic<int> callCount {0};
    std::vector<std::string> receivedData;

    void SetUp() override
    {
        config["hosts"] = nlohmann::json::array({"localhost:9200"});
        callCount.store(0);
        receivedData.clear();

        // Default behavior for server selector - suppress warnings for internal calls
        ON_CALL(mockServerSelector, getNext()).WillByDefault(Return("mockserver:9200"));

        // Default behavior for HTTP request - success (using NiceMock suppresses warnings)
        ON_CALL(mockHttpRequest, post(_, _, _))
            .WillByDefault(Invoke([this](auto requestParams, const auto& postParams, auto configParams)
                                  { this->simulateSuccessfulPost(requestParams, postParams, configParams); }));
    }

    void TearDown() override
    {
        // Clean up any test files
        std::filesystem::remove("/tmp/ca_test.pem");
        std::filesystem::remove("/tmp/cert_test.pem");
        std::filesystem::remove("/tmp/key_test.pem");
        std::filesystem::remove("/tmp/ca1_test.pem");
        std::filesystem::remove("/tmp/ca2_test.pem");
        std::filesystem::remove("/tmp/ca3_test.pem");
    }

    void simulateSuccessfulPost(RequestParamsVariant requestParams,
                                PostRequestParametersVariant postParams,
                                ConfigurationParameters /*configParams*/)
    {
        callCount++;

        // Extract data from variant
        std::string data;
        if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
        {
            data = std::get<TRequestParameters<std::string>>(requestParams).data;
        }
        else
        {
            data = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
        }
        receivedData.push_back(data);

        // Simulate successful response
        if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
        {
            std::get<TPostRequestParameters<const std::string&>>(postParams)
                .onSuccess(R"({"took":1,"errors":false,"items":[]})");
        }
        else
        {
            std::get<TPostRequestParameters<std::string&&>>(postParams)
                .onSuccess(R"({"took":1,"errors":false,"items":[]})");
        }
    }
};

// Basic constructor and destructor tests
TEST_F(IndexerConnectorSyncTest, ConstructorWithValidConfig)
{
    EXPECT_NO_THROW({ IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest); });
}

TEST_F(IndexerConnectorSyncTest, DestructorStopsThread)
{
    auto connector = std::make_unique<IndexerConnectorSyncImplTest>(config, nullptr, &mockHttpRequest);
    connector.reset();
    SUCCEED();
}

// Basic operations tests
TEST_F(IndexerConnectorSyncTest, BulkIndexAddsToBuffer)
{
    // Pass our mock selector to the constructor
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("id2", "index2", R"({"field":"value"})");
    SUCCEED();
}

TEST_F(IndexerConnectorSyncTest, BulkDeleteAddsToBuffer)
{
    // Pass our mock selector to the constructor
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkDelete("id1", "index1");
    SUCCEED();
}

TEST_F(IndexerConnectorSyncTest, BulkDeleteEscapesIdInPayload)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkDelete("id-\"001\"", "index1");
    connector.flush();

    ASSERT_FALSE(receivedData.empty());
    EXPECT_THAT(receivedData.front(), HasSubstr(R"("_id":"id-\"001\"")"));
}

TEST_F(IndexerConnectorSyncTest, AppendEscapedIdWithoutSpecialCharacters)
{
    std::string bulkData;
    const std::string id {"agent-001"};

    appendEscapedId(bulkData, id);

    EXPECT_EQ(bulkData, id);
}

TEST_F(IndexerConnectorSyncTest, AppendEscapedIdWithSpecialCharacters)
{
    std::string bulkData;
    const std::string id {"agent-\"001\""};

    appendEscapedId(bulkData, id);

    EXPECT_EQ(bulkData, R"(agent-\"001\")");
}

TEST_F(IndexerConnectorSyncTest, DeleteByQueryAddsToMap)
{
    // DeleteByQuery typically doesn't trigger immediate HTTP calls
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest);
    connector.deleteByQuery("index3", "agent1");
    SUCCEED();
}

/**
 * A flush that fails before any request is sent (no host available) drops what was staged, like every
 * other failed flush: the caller is told it failed and stages its own operations again. Kept, they
 * were sent with the next flush, whose result then depended on operations it did not stage.
 */
TEST_F(IndexerConnectorSyncTest, AFlushThatFindsNoHostDropsWhatWasStaged)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext())
        .WillOnce(Throw(std::runtime_error("No available server")))
        .WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("first-id", "index1", R"({"field":"first"})");
    EXPECT_THROW(connector.flush(), std::runtime_error);
    EXPECT_TRUE(receivedData.empty()) << "nothing was sent: no host was available";

    connector.bulkIndex("second-id", "index1", R"({"field":"second"})");
    EXPECT_NO_THROW(connector.flush());

    ASSERT_EQ(receivedData.size(), 1U);
    EXPECT_THAT(receivedData.front(), HasSubstr("second-id"));
    EXPECT_THAT(receivedData.front(), Not(HasSubstr("first-id")));
}

/**
 * The same failure on the timer drops nothing: the timer has nobody to tell, so the operations stay
 * staged for the flush of the caller that owns them. Dropped there, that caller's flush would find
 * an empty buffer and return cleanly over operations that never reached the indexer.
 */
TEST_F(IndexerConnectorSyncTest, ATimerFlushThatFindsNoHostKeepsWhatWasStaged)
{
    config["flush_interval_seconds"] = 1;

    std::atomic<bool> hostUp {false};
    std::atomic<int> refusals {0};
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext())
        .WillRepeatedly(Invoke(
            [&hostUp, &refusals]() -> std::string
            {
                if (!hostUp.load())
                {
                    ++refusals;
                    throw std::runtime_error("No available server");
                }
                return "mockserver:9200";
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        const auto lock = connector.scopeLock();
        connector.bulkIndex("first-id", "index1", R"({"field":"first"})");
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (refusals.load() == 0 && std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_GT(refusals.load(), 0) << "the timer never tried to flush";

    // Whoever sends it once a host is back, the timer or this flush, the operation was not lost.
    hostUp.store(true);
    EXPECT_NO_THROW(connector.flush());

    const auto lock = connector.scopeLock();
    ASSERT_EQ(receivedData.size(), 1U);
    EXPECT_THAT(receivedData.front(), HasSubstr("first-id"));
}

/**
 * A flush that holds queries and bulk operations and fails in its bulk phase leaves neither staged:
 * the caller stages both again. The query ran once; kept, the next flush would run it again.
 */
TEST_F(IndexerConnectorSyncTest, AFlushThatFailsInItsBulkPhaseDropsTheStagedQueriesToo)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::vector<std::string> urls;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&urls](RequestParamsVariant requestParams, auto postParams, ConfigurationParameters)
            {
                const auto url = std::visit([](const auto& params) { return params.url.url(); }, requestParams);
                urls.push_back(url);
                const auto bulk = url.find("/_bulk") != std::string::npos;
                std::visit(
                    [bulk](const auto& params)
                    {
                        if (bulk)
                        {
                            params.onError("Internal Server Error", 500, "");
                        }
                        else
                        {
                            params.onSuccess(R"({"took":1,"errors":false,"items":[]})");
                        }
                    },
                    postParams);
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("test-index", "agent-123");
    connector.bulkIndex("id1", "test-index", R"({"field":"value"})");

    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    ASSERT_EQ(urls.size(), 2U);
    EXPECT_THAT(urls[0], HasSubstr("/_delete_by_query"));
    EXPECT_THAT(urls[1], HasSubstr("/_bulk"));

    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(urls.size(), 2U) << "nothing was left staged: the second flush sends nothing";
}

/// The other phase: a query that fails drops the bulk operations staged with it.
TEST_F(IndexerConnectorSyncTest, AFlushThatFailsInItsQueryPhaseDropsTheStagedBulkToo)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                ++postCount;
                std::visit([](const auto& params) { params.onError("Document version conflict", 409, ""); },
                           postParams);
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("test-index", "agent-123");
    connector.bulkIndex("id1", "test-index", R"({"field":"value"})");

    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_EQ(postCount.load(), 1);

    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(postCount.load(), 1) << "nothing was left staged: the second flush sends nothing";
}

// HTTP error handling tests using GMock
TEST_F(IndexerConnectorSyncTest, HandleError413PayloadTooLarge)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // The mock always responds with 413.  The expected flow is:
    //  1. flush() posts the full batch (2 docs) → 413
    //     → splitAndProcessBulk() splits into two single-doc chunks
    //  2. processBulkChunk(first chunk, 1 boundary) → 413
    //     → cannot split further (only 1 op) → throws IndexerConnectorException
    // The second chunk is never reached because the first throws.
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(2)) // initial batch + at least one split chunk
        .WillRepeatedly(Invoke(
            [this](auto requestParams, auto postParams, ConfigurationParameters)
            {
                this->callCount++;

                std::string data;
                if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string>>(requestParams).data;
                }
                else if (std::holds_alternative<TRequestParameters<std::string_view>>(requestParams))
                {
                    data = std::string(std::get<TRequestParameters<std::string_view>>(requestParams).data);
                }
                else
                {
                    data = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
                }
                this->receivedData.push_back(data);

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Payload Too Large", 413, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Payload Too Large", 413, "");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    connector.bulkIndex("id1", "index1", std::string(600, 'a'));
    connector.bulkIndex("id2", "index1", std::string(600, 'a'));

    // flush() submits the 2-doc batch; 413 triggers splitting; the first
    // single-doc chunk also gets 413 and throws because it cannot be split.
    EXPECT_THROW(connector.flush(), IndexerConnectorException);

    // Prove the splitting path was exercised: at least 2 calls (full batch + 1 chunk).
    EXPECT_GE(callCount, 2)
        << "Expected at least 2 HTTP calls: the initial 2-doc batch and at least one split chunk after 413";
}

TEST_F(IndexerConnectorSyncTest, HandleError409VersionConflict)
{
    // Create and configure mock selector
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [this](auto requestParams, auto postParams, ConfigurationParameters)
            {
                this->callCount++;

                // Extract data from variant
                std::string data;
                if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string>>(requestParams).data;
                }
                else
                {
                    data = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
                }
                this->receivedData.push_back(data);

                // Return 409 error - should throw exception instead of retrying
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Version Conflict", 409, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Version Conflict", 409, "");
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add data to force sending (using small bulk size)
    // Now we expect an exception instead of retry
    EXPECT_THROW(
        {
            for (int i = 0; i < 20; ++i)
            {
                std::string id = "id" + std::to_string(i);
                std::string data = R"({"field":"value)" + std::to_string(i) + R"("})";
                connector.bulkIndex(id, "index1", data);
            }
        },
        IndexerConnectorException);

    // Verify that only 1 call was made (no retry)
    EXPECT_EQ(callCount, 1);
}

TEST_F(IndexerConnectorSyncTest, HandleError429TooManyRequests)
{
    int errorCallCount = 0;

    // Create and configure mock selector
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(2))
        .WillRepeatedly(Invoke(
            [this, &errorCallCount](auto requestParams, auto postParams, ConfigurationParameters)
            {
                this->callCount++;

                // Extract data from variant
                std::string data;
                if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string>>(requestParams).data;
                }
                else
                {
                    data = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
                }
                this->receivedData.push_back(data);

                if (errorCallCount == 0)
                {
                    errorCallCount++;
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Too Many Requests", 429, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Too Many Requests", 429, "");
                    }
                }
                else
                {
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                    }
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add data to force sending (using small bulk size)
    EXPECT_NO_THROW({
        for (int i = 0; i < 20; ++i)
        {
            std::string id = "id" + std::to_string(i);
            std::string data = R"({"field":"value)" + std::to_string(i) + R"("})";
            connector.bulkIndex(id, "index1", data);
        }
    });

    // Verify that at least 2 calls were made (1 error + 1 success)
    EXPECT_GE(callCount, 2);
}

TEST_F(IndexerConnectorSyncTest, TransportFailureRetriesWithoutDataLoss)
{
    int errorCallCount = 0;

    // Create and configure mock selector
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(2))
        .WillRepeatedly(Invoke(
            [this, &errorCallCount](auto requestParams, auto postParams, ConfigurationParameters)
            {
                this->callCount++;

                // Extract data from variant
                std::string data;
                if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string>>(requestParams).data;
                }
                else
                {
                    data = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
                }
                this->receivedData.push_back(data);

                if (errorCallCount == 0)
                {
                    errorCallCount++;
                    // Transport-level failure: no HTTP response at all (timeout, connection
                    // refused, TLS failure). The transport reports these with a negative status.
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Timeout was reached", -1, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Timeout was reached", -1, "");
                    }
                }
                else
                {
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                    }
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Stage one document and flush explicitly: the timed-out batch must be retried, not discarded.
    EXPECT_NO_THROW({
        connector.bulkIndex("id1", "index1", R"({"field":"value1"})");
        connector.flush();
    });

    // The batch survives the transport failure: the retried request carries the exact
    // payload the failed one did.
    ASSERT_GE(receivedData.size(), 2u);
    EXPECT_EQ(receivedData.front(), receivedData.back());
    EXPECT_THAT(receivedData.back(), HasSubstr(R"("_id":"id1")"));
}

TEST_F(IndexerConnectorSyncTest, HandleError500InternalServerError)
{
    // Create and configure mock selector
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(Invoke(
            [this](auto requestParams, auto postParams, ConfigurationParameters)
            {
                this->callCount++;

                // Extract data from variant
                std::string data;
                if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string>>(requestParams).data;
                }
                else
                {
                    data = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
                }
                this->receivedData.push_back(data);

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Internal Server Error", 500, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onError("Internal Server Error", 500, "");
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add data to force sending (using small bulk size)
    EXPECT_ANY_THROW({
        for (int i = 0; i < 20; ++i)
        {
            std::string id = "id" + std::to_string(i);
            std::string data = R"({"field":"value)" + std::to_string(i) + R"("})";
            connector.bulkIndex(id, "index1", data);
        }
    });

    // Verify that HTTP request was called
    EXPECT_GT(callCount, 0);
}

TEST_F(IndexerConnectorSyncTest, VerifyDataSentToHttpRequest)
{
    // Create and configure mock selector
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(Invoke([this](auto requestParams, auto postParams, const ConfigurationParameters& configParams)
                               { this->simulateSuccessfulPost(requestParams, postParams, configParams); }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add specific data
    connector.bulkIndex("test_id_1", "test_index", R"({"test":"data1"})");
    connector.bulkIndex("test_id_2", "test_index", R"({"test":"data2"})");

    // Force sending by adding more data
    for (int i = 0; i < 15; ++i)
    {
        std::string id = "id" + std::to_string(i);
        std::string data = R"({"field":"value)" + std::to_string(i) + R"("})";
        connector.bulkIndex(id, "index1", data);
    }

    // Verify that data was sent
    EXPECT_GT(callCount, 0);
    EXPECT_GT(receivedData.size(), 0);
}

TEST_F(IndexerConnectorSyncTest, TestSuccessfulBulkOperation)
{
    // Create and configure mock selector
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(Invoke([this](auto requestParams, auto postParams, const ConfigurationParameters& configParams)
                               { this->simulateSuccessfulPost(requestParams, postParams, configParams); }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add data to force sending
    for (int i = 0; i < 20; ++i)
    {
        std::string id = "id" + std::to_string(i);
        std::string data = R"({"field":"value)" + std::to_string(i) + R"("})";
        connector.bulkIndex(id, "index1", data);
    }

    // Verify that it was sent successfully
    EXPECT_GT(callCount, 0);
}

// Configuration tests
TEST_F(IndexerConnectorSyncTest, ConstructorWithMultipleHosts)
{
    config["hosts"] = nlohmann::json::array({"localhost:9200", "localhost:9201", "localhost:9202"});
    EXPECT_NO_THROW({
        IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest);
        SUCCEED();
    });
}

TEST_F(IndexerConnectorSyncTest, ConstructorWithEmptyHostsThrows)
{
    config["hosts"] = nlohmann::json::array();
    EXPECT_ANY_THROW({ IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest); });
}

TEST_F(IndexerConnectorSyncTest, ConstructorWithMissingHostsThrows)
{
    config.erase("hosts");
    EXPECT_ANY_THROW({ IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest); });
}

TEST_F(IndexerConnectorSyncTest, ConstructorWithInvalidJSONThrows)
{
    nlohmann::json invalidConfig = "invalid";
    EXPECT_ANY_THROW({ IndexerConnectorSyncImplTest connector(invalidConfig, nullptr, &mockHttpRequest); });
}

// Additional SSL Configuration Tests
TEST_F(IndexerConnectorSyncTest, ConstructorWithSSLConfigurationValid)
{
    std::string caFile = "/tmp/ca_test.pem";
    std::string certFile = "/tmp/cert_test.pem";
    std::string keyFile = "/tmp/key_test.pem";

    // Create test SSL files
    std::ofstream(caFile) << "-----BEGIN CERTIFICATE-----\ntest ca cert\n-----END CERTIFICATE-----";
    std::ofstream(certFile) << "-----BEGIN CERTIFICATE-----\ntest cert\n-----END CERTIFICATE-----";
    std::ofstream(keyFile) << "-----BEGIN PRIVATE KEY-----\ntest key\n-----END PRIVATE KEY-----";

    config["ssl"]["certificate_authorities"] = nlohmann::json::array({caFile});
    config["ssl"]["certificate"] = certFile;
    config["ssl"]["key"] = keyFile;

    EXPECT_NO_THROW({ IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest); });

    // Cleanup
    std::filesystem::remove(caFile);
    std::filesystem::remove(certFile);
    std::filesystem::remove(keyFile);
}

TEST_F(IndexerConnectorSyncTest, ConstructorWithInvalidSSLPathsThrows)
{
    config["ssl"]["certificate_authorities"] = nlohmann::json::array({"/nonexistent/ca.pem"});
    config["ssl"]["certificate"] = "/nonexistent/cert.pem";
    config["ssl"]["key"] = "/nonexistent/key.pem";

    EXPECT_ANY_THROW({ IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest); });
}

// Authentication Tests
TEST_F(IndexerConnectorSyncTest, ConstructorWithUsernamePasswordAuth)
{
    config["username"] = "test_user";
    config["password"] = "test_password";

    EXPECT_NO_THROW({ IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest); });
}

TEST_F(IndexerConnectorSyncTest, ConstructorWithUsernameOnlyAuth)
{
    config["username"] = "test_user";
    // No password should still work

    EXPECT_NO_THROW({ IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest); });
}

// Bulk Size Configuration Tests
TEST_F(IndexerConnectorSyncTest, SmallBulkSizeTriggersFrequentSending)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(1)) // At least one call should be made
        .WillRepeatedly(Invoke([this](auto requestParams, auto postParams, const ConfigurationParameters& configParams)
                               { this->simulateSuccessfulPost(requestParams, postParams, configParams); }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add many small operations to force multiple bulk sends
    for (int i = 0; i < 30; ++i)
    {
        std::string id = "id" + std::to_string(i);
        std::string data = R"({"operation":)" + std::to_string(i) + R"(})";
        connector.bulkIndex(id, "test_index", data);
    }

    // Allow some time for background thread to process
    // std::this_thread::sleep_for(std::chrono::milliseconds(200));

    EXPECT_GT(callCount, 0); // Should have made at least one call
}

// Mixed Operations Test
TEST_F(IndexerConnectorSyncTest, MixedBulkAndDeleteOperations)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // Use a simple mock to avoid JSON parsing in the actual implementation
    EXPECT_CALL(mockHttpRequest, post(_, _, _)).Times(0); // Don't expect any calls to avoid triggering JSON processing

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Mix different operations - these should be buffered
    connector.bulkIndex("index_id_1", "test_index", R"({"simple":"data"})");
    connector.bulkDelete("delete_id_1", "test_index");
    connector.bulkIndex("index_id_2", "test_index", R"({"simple":"data"})");

    // Test passes if no exceptions are thrown
    SUCCEED();
}

// Background flush Test
TEST_F(IndexerConnectorSyncTest, BackgroundFlushTest)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // Use a promise/future to wait for the post call
    std::promise<void> postCalledPromise;
    std::future<void> postCalledFuture = postCalledPromise.get_future();

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1) // One call should be made
        .WillOnce(DoAll(
            Invoke(
                [this](RequestParamsVariant requestParams, auto postParams, const ConfigurationParameters& configParams)
                { this->simulateSuccessfulPost(requestParams, postParams, configParams); }),
            Invoke([&postCalledPromise](auto, auto, auto) { postCalledPromise.set_value(); })));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add data to force sending
    std::string id = "id1";
    std::string data = R"({"field":"value1"})";
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex(id, "index1", data);
    }

    // Force flush to process the data
    connector.flush();

    // Wait for the post call with timeout (5 seconds)
    auto status = postCalledFuture.wait_for(std::chrono::seconds(5));
    EXPECT_EQ(status, std::future_status::ready) << "Timeout waiting for post call";
}

// Test Error 413 handling with data splitting validation
TEST_F(IndexerConnectorSyncTest, HandleError413WithDataSplittingValidation)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // Track the sequence of calls and their data
    std::vector<std::string> callSequenceData;
    std::vector<bool> callSequenceIsError;
    std::promise<void> allCallsCompletedPromise;
    std::future<void> allCallsCompletedFuture = allCallsCompletedPromise.get_future();

    int callCounter = 0;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(3) // Should be called 3 times: 1 initial failure + 2 successful chunks
        .WillOnce(Invoke(
            [&callSequenceData, &callSequenceIsError, &callCounter](
                auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                callCounter++;

                // Extract data from variant
                std::string data;
                if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string>>(requestParams).data;
                }
                else if (std::holds_alternative<TRequestParameters<std::string_view>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string_view>>(requestParams).data;
                }
                else
                {
                    data = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
                }

                callSequenceData.push_back(data);
                callSequenceIsError.push_back(true);

                // First call should fail with 413
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Payload Too Large", 413, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Payload Too Large", 413, "");
                }
            }))
        .WillOnce(Invoke(
            [&callSequenceData, &callSequenceIsError, &callCounter](
                auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                callCounter++;

                // Extract data from variant
                std::string data;
                if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string>>(requestParams).data;
                }
                else if (std::holds_alternative<TRequestParameters<std::string_view>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string_view>>(requestParams).data;
                }
                else
                {
                    data = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
                }

                callSequenceData.push_back(data);
                callSequenceIsError.push_back(false);

                // Second call (first chunk) should succeed
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
            }))
        .WillOnce(Invoke(
            [&callSequenceData, &callSequenceIsError, &callCounter, &allCallsCompletedPromise](
                auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                callCounter++;

                // Extract data from variant
                std::string data;
                if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string>>(requestParams).data;
                }
                else if (std::holds_alternative<TRequestParameters<std::string_view>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string_view>>(requestParams).data;
                }
                else
                {
                    data = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
                }

                callSequenceData.push_back(data);
                callSequenceIsError.push_back(false);

                // Third call (second chunk) should succeed
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }

                // Signal that all calls are completed
                allCallsCompletedPromise.set_value();
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add multiple documents to create a bulk operation that will be split
    std::vector<std::string> testDocuments;
    for (int i = 0; i < 4; ++i)
    {
        std::string id = "test_id_" + std::to_string(i);
        std::string data = R"({"field":"value)" + std::to_string(i) + R"(","large_data":")" + std::string(100, 'x') +
                           std::to_string(i) + R"("})";
        testDocuments.push_back(data);
        connector.bulkIndex(id, "test_index", data);
    }

    // Force flush to trigger the processing
    connector.flush();

    // Wait for all calls to complete with timeout
    auto status = allCallsCompletedFuture.wait_for(std::chrono::seconds(10));
    ASSERT_EQ(status, std::future_status::ready) << "Timeout waiting for all HTTP calls to complete";

    // Validate the call sequence
    ASSERT_EQ(callSequenceData.size(), 3) << "Expected exactly 3 HTTP calls";
    ASSERT_EQ(callSequenceIsError.size(), 3) << "Expected 3 call results";

    // Validate first call failed
    EXPECT_TRUE(callSequenceIsError[0]) << "First call should have failed with 413";

    // Validate second and third calls succeeded
    EXPECT_FALSE(callSequenceIsError[1]) << "Second call should have succeeded";
    EXPECT_FALSE(callSequenceIsError[2]) << "Third call should have succeeded";

    // Validate data splitting: the original data should be split into two chunks
    const std::string& originalData = callSequenceData[0];
    const std::string& firstChunk = callSequenceData[1];
    const std::string& secondChunk = callSequenceData[2];

    // Both chunks should be smaller than the original
    EXPECT_LT(firstChunk.size(), originalData.size()) << "First chunk should be smaller than original data";
    EXPECT_LT(secondChunk.size(), originalData.size()) << "Second chunk should be smaller than original data";

    // Both chunks should be non-empty
    EXPECT_FALSE(firstChunk.empty()) << "First chunk should not be empty";
    EXPECT_FALSE(secondChunk.empty()) << "Second chunk should not be empty";

    // Count the number of operations in each chunk by counting newlines
    auto countOperations = [](const std::string& data) -> int
    {
        return static_cast<int>(std::count(data.begin(), data.end(), '\n')) / 2; // Each operation has 2 lines
    };

    int originalOps = countOperations(originalData);
    int firstChunkOps = countOperations(firstChunk);
    int secondChunkOps = countOperations(secondChunk);

    // The sum of operations in both chunks should equal the original
    EXPECT_EQ(firstChunkOps + secondChunkOps, originalOps)
        << "Sum of operations in chunks should equal original operations";

    // Each chunk should have about half the operations (±1 due to rounding)
    EXPECT_TRUE(std::abs(firstChunkOps - secondChunkOps) <= 1)
        << "Chunks should have approximately equal number of operations";

    // Validate that each chunk contains valid bulk operations
    auto validateBulkFormat = [](const std::string& data) -> int
    {
        std::istringstream stream(data);
        std::string line;
        int lineCount = 0;
        while (std::getline(stream, line))
        {
            if (!line.empty())
            {
                lineCount++;
                if (lineCount % 2 == 1)
                {
                    // Odd lines should be index operations
                    EXPECT_TRUE(line.find(R"({"index":)") != std::string::npos)
                        << "Odd lines should contain index operations: " << line;
                }
                else
                {
                    // Even lines should be document data (JSON)
                    try
                    {
                        auto result = nlohmann::json::parse(line);
                        (void)result; // Suppress unused variable warning
                    }
                    catch (const std::exception&)
                    {
                        ADD_FAILURE() << "Even lines should be valid JSON: " << line;
                    }
                }
            }
        }
        return lineCount;
    };

    EXPECT_GT(validateBulkFormat(firstChunk), 0) << "First chunk should contain valid bulk operations";
    EXPECT_GT(validateBulkFormat(secondChunk), 0) << "Second chunk should contain valid bulk operations";
}

/// The residue path of a FAILED split: a 413 splits the batch, the first chunk then fails with a
/// clearing error, and the whole flush throws. The buffer must come out empty -- kept bytes
/// would be re-sent by whoever flushes next.
TEST_F(IndexerConnectorSyncTest, HandleError413FailedSplitLeavesAnEmptyBuffer)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    const auto respondWith = [](auto postParams, const char* error, long status)
    {
        if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
        {
            std::get<TPostRequestParameters<const std::string&>>(postParams).onError(error, status, "");
        }
        else
        {
            std::get<TPostRequestParameters<std::string&&>>(postParams).onError(error, status, "");
        }
    };

    // Call 1 (the full 2-doc batch): 413, so the batch splits. Call 2 (the first 1-doc chunk):
    // 500, which aborts the split with a throw. The second chunk is never attempted.
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillOnce(Invoke(
            [this, &respondWith](auto, auto postParams, ConfigurationParameters)
            {
                this->callCount++;
                respondWith(postParams, "Payload Too Large", 413);
            }))
        .WillOnce(Invoke(
            [this, &respondWith](auto, auto postParams, ConfigurationParameters)
            {
                this->callCount++;
                respondWith(postParams, "Internal Server Error", 500);
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "index1", std::string(200, 'a'));
        connector.bulkIndex("id2", "index1", std::string(200, 'b'));
    }

    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_EQ(callCount, 2);

    // The buffer must be empty now: a second flush is a clean no-op with NO further post.
    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(callCount, 2) << "a failed split must not leave bytes for the next flush to resend";
}

// Test processBulkChunk error handling - 413 with successful recursive splitting
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkError413RecursiveSplittingSuccess)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::vector<std::string> callSequenceData;
    std::vector<int> callSequenceStatusCodes;
    std::atomic<bool> allCallsCompleted {false};
    std::atomic<int> callCounter {0};

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(2)) // At least initial bulk + some splits
        .WillOnce(Invoke(
            [&callSequenceData, &callSequenceStatusCodes, &callCounter](
                auto requestParams, auto /*postParams*/, const ConfigurationParameters& /*configParams*/)
            {
                callCounter++;
                std::string data;
                if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string>>(requestParams).data;
                }
                else if (std::holds_alternative<TRequestParameters<std::string_view>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string_view>>(requestParams).data;
                }
                else
                {
                    data = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
                }
                callSequenceData.push_back(data);
                callSequenceStatusCodes.push_back(413);
            }))
        .WillRepeatedly(Invoke(
            [&callSequenceData, &callSequenceStatusCodes, &callCounter, &allCallsCompleted](
                RequestParamsVariant requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                callCounter++;
                std::string data;
                if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
                {
                    data = std::get<TRequestParameters<std::string>>(requestParams).data;
                }
                callSequenceData.push_back(data);
                callSequenceStatusCodes.push_back(200);
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                if (callCounter >= 2) // Complete after at least 2 calls
                {
                    allCallsCompleted = true;
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add multiple documents to trigger splitting when 413 error occurs
    for (int i = 0; i < 4; ++i)
    {
        std::string id = "large_doc_" + std::to_string(i);
        std::string data = R"({"field":"value)" + std::to_string(i) + R"(","large_data":")" + std::string(200, 'x') +
                           std::to_string(i) + R"("})";
        connector.bulkIndex(id, "test_index", data);
    }

    connector.flush();

    // Wait for completion with timeout
    auto startTime = std::chrono::steady_clock::now();
    while (!allCallsCompleted && std::chrono::steady_clock::now() - startTime < std::chrono::seconds(15))
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    ASSERT_TRUE(allCallsCompleted) << "Timeout waiting for recursive splitting to complete";
    EXPECT_GE(callCounter.load(), 2) << "Should have made at least 2 calls (1 initial + 1+ splits)";
    EXPECT_EQ(callSequenceStatusCodes[0], 413); // Initial bulk fails
    // Subsequent calls should succeed
    for (size_t i = 1; i < callSequenceStatusCodes.size(); ++i)
    {
        EXPECT_EQ(callSequenceStatusCodes[i], 200) << "Split " << i << " should succeed";
    }
}

// Test processBulkChunk error handling - 413 with single operation too large
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkError413SingleOperationTooLarge)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1) // Should be called once and fail
        .WillOnce(Invoke(
            [](RequestParamsVariant /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Single operation exceeds server limits", 413, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onError("Single operation exceeds server limits", 413, "");
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add a document that will trigger processing when flush is called
    std::string id = "huge_doc";
    std::string data = R"({"field":"value","huge_data":")" + std::string(800, 'x') + R"("})";

    // This should trigger an exception during flush
    EXPECT_THROW(
        {
            connector.bulkIndex(id, "test_index", data);
            connector.flush();
        },
        IndexerConnectorException);
}

// Test processBulkChunk error handling - 409 Version Conflict with retry
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkError409VersionConflictWithRetry)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int callCount = 0;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1) // Should throw exception, no retry
        .WillOnce(Invoke(
            [&callCount](RequestParamsVariant /*requestParams*/,
                         auto postParams,
                         const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Document version conflict", 409, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onError("Document version conflict", 409, "");
                }
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("test_id", "test_index", R"({"field":"value"})");
    }
    EXPECT_THROW(connector.flush(), IndexerConnectorException);

    EXPECT_EQ(callCount, 1) << "Should have made exactly 1 call (no retry on 409)";
}

// Test processBulkChunk error handling - 429 Too Many Requests with retry
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkError429TooManyRequestsWithRetry)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::promise<void> retryCompletedPromise;
    std::future<void> retryCompletedFuture = retryCompletedPromise.get_future();

    int callCount = 0;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2) // Should retry once after 429 error
        .WillOnce(Invoke(
            [&callCount](RequestParamsVariant /*requestParams*/,
                         auto postParams,
                         const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Too many requests", 429, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Too many requests", 429, "");
                }
            }))
        .WillOnce(Invoke(
            [&callCount, &retryCompletedPromise](RequestParamsVariant /*requestParams*/,
                                                 auto postParams,
                                                 const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                retryCompletedPromise.set_value();
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("test_id", "test_index", R"({"field":"value"})");
    }
    connector.flush();

    auto status = retryCompletedFuture.wait_for(std::chrono::seconds(10));
    ASSERT_EQ(status, std::future_status::ready) << "Timeout waiting for too many requests retry";

    EXPECT_EQ(callCount, 2) << "Should have made exactly 2 calls (1 initial + 1 retry)";
}

// Test processBulkChunk error handling - Generic server error should throw exception
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkGenericServerErrorThrowsException)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](RequestParamsVariant /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Internal Server Error", 500, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onError("Internal Server Error", 500, "");
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    connector.bulkIndex("test_id", "test_index", R"({"field":"value"})");

    EXPECT_THROW({ connector.flush(); }, IndexerConnectorException);
}

// Test processBulkChunk error handling - Stopping during chunk processing
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkStoppingDuringProcessing)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<bool> processingStarted {false};
    std::atomic<int> callCount {0};

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(Invoke(
            [&processingStarted, &callCount](RequestParamsVariant /*requestParams*/,
                                             auto postParams,
                                             const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                processingStarted = true;
                // Simulate a shorter delay
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
            }));

    auto connector = std::make_unique<IndexerConnectorSyncImplNoFlushInterval>(
        config, nullptr, &mockHttpRequest, std::move(mockSelector));

    {
        auto lock = connector->scopeLock();
        connector->bulkIndex("test_id", "test_index", R"({"field":"value"})");
    }
    connector->flush();

    // Wait for processing to start with shorter timeout
    auto startTime = std::chrono::steady_clock::now();
    while (!processingStarted && std::chrono::steady_clock::now() - startTime < std::chrono::seconds(2))
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    ASSERT_TRUE(processingStarted) << "Processing should have started";

    // Stop the connector (destructor should handle stopping gracefully)
    connector.reset();

    SUCCEED(); // If we reach here without hanging, the stop mechanism worked
}

// Simple tests for DeleteByQuery callback behavior
TEST_F(IndexerConnectorSyncTest, DeleteByQuerySuccessCallback)
{
    bool callbackCalled = false;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&callbackCalled](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                callbackCalled = true;
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":5,"deleted":10})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(R"({"took":5,"deleted":10})");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("test-index", "agent-123");
    connector.flush();

    EXPECT_TRUE(callbackCalled);
}

/// A request-level 409 means the delete was not applied; confirming it anyway is how an agent's
/// documents outlive its deletion. The staged query is dropped on the way out -- the caller
/// re-stages, and a kept query would be re-fired by a LATER flush after the retry succeeded.
TEST_F(IndexerConnectorSyncTest, DeleteByQueryError409ThrowsAndDropsTheStagedQuery)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                ++postCount;
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Document version conflict", 409, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onError("Document version conflict", 409, "");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("test-index", "agent-123");

    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_EQ(postCount.load(), 1);

    // The failed query was dropped: a second flush is a clean no-op with NO further post.
    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(postCount.load(), 1);
}

TEST_F(IndexerConnectorSyncTest, DeleteByQueryError429RetriesUntilSuccess)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                if (++postCount <= 2)
                {
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Too many requests", 429, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Too many requests", 429, "");
                    }
                    return;
                }
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":5,"deleted":10})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(R"({"took":5,"deleted":10})");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("test-index", "agent-123");

    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(postCount.load(), 3) << "two 429s must be retried, the third attempt succeeds";
}

TEST_F(IndexerConnectorSyncTest, DeleteByQueryGenericErrorThrows)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Internal server error", 500, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onError("Internal server error", 500, "");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("test-index", "agent-123");

    // Generic HTTP errors should cause exception
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
}

/// A _delete_by_query answers 200 even when it deleted nothing it was asked to. These pin the two
/// ways that happens, because reporting either as success is how documents outlive a deletion
/// everyone upstream believes worked -- and for a whole-agent deletion nothing ever overwrites them.
class IndexerConnectorSyncDeleteByQueryOutcomeTest
    : public IndexerConnectorSyncTest
    , public ::testing::WithParamInterface<std::pair<std::string, bool>>
{
};

TEST_P(IndexerConnectorSyncDeleteByQueryOutcomeTest, ADeleteByQueryReportsWhatItLeftBehind)
{
    const auto& [responseBody, shouldThrow] = GetParam();

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [body = responseBody](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string(body));
                }
            }));

    IndexerConnectorSyncImplNoConflictDelay connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("wazuh-states-inventory-packages", "007", "cluster01");

    if (shouldThrow)
    {
        EXPECT_THROW(connector.flush(), IndexerConnectorException) << "response: " << responseBody;
    }
    else
    {
        EXPECT_NO_THROW(connector.flush()) << "response: " << responseBody;
    }
}

INSTANTIATE_TEST_SUITE_P(
    DeleteByQueryOutcomes,
    IndexerConnectorSyncDeleteByQueryOutcomeTest,
    ::testing::Values(
        // Everything the query matched was deleted: the only response that may pass silently.
        std::make_pair(std::string(R"({"took":5,"deleted":10,"version_conflicts":0,"failures":[]})"), false),
        // A response that predates these fields must still pass (the connector serves other callers).
        std::make_pair(std::string(R"({"took":5,"deleted":10})"), false),
        // Per-shard error inside a 200.
        std::make_pair(std::string(R"({"took":5,"deleted":4,"failures":[{"index":"wazuh-states-inventory-packages",)"
                                   R"("shard":0,"status":500,"reason":{"type":"i_o_exception"}}]})"),
                       true),
        // `conflicts: "proceed"` tallies skipped documents HERE, not in `failures` -- the path the
        // shard-failure check alone misses. Retried first; this mock never stops conflicting, so
        // the allowance runs out and the caller is told.
        std::make_pair(std::string(R"({"took":5,"deleted":9,"version_conflicts":3,"failures":[]})"), true),
        // Both at once.
        std::make_pair(std::string(R"({"took":5,"deleted":1,"version_conflicts":2,)"
                                   R"("failures":[{"shard":1,"status":503}]})"),
                       true),
        // A 200 whose body is not JSON (e.g. a proxy error page) confirms nothing.
        std::make_pair(std::string("<html>502 Bad Gateway</html>"), true),
        // Neither does an empty body.
        std::make_pair(std::string(), true)));

/// A write the indexer has acknowledged but not yet refreshed makes the delete that follows it
/// conflict on every document it touched, and the retry's search reads the refreshed index. The two
/// rows are the whole rule: the retry clears it (2 POSTs, no throw), or the allowance runs out and
/// the documents left behind become the caller's problem (3 POSTs, throw).
class IndexerConnectorSyncConflictRetryTest
    : public IndexerConnectorSyncTest
    , public ::testing::WithParamInterface<std::pair<bool, int>>
{
};

TEST_P(IndexerConnectorSyncConflictRetryTest, ADeleteByQueryRetriesAVersionConflict)
{
    const auto& [retryClearsIt, expectedPosts] = GetParam();

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [retryClearsIt, &postCount](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                const auto attempt = ++postCount;
                const std::string body =
                    (retryClearsIt && attempt > 1)
                        ? R"({"took":5,"total":300,"deleted":300,"version_conflicts":0,"failures":[]})"
                        : R"({"took":5,"total":300,"deleted":0,"version_conflicts":300,"failures":[]})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string(body));
                }
            }));

    IndexerConnectorSyncImplNoConflictDelay connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("wazuh-states-inventory-packages", "007", "cluster01");

    if (retryClearsIt)
    {
        EXPECT_NO_THROW(connector.flush());
    }
    else
    {
        try
        {
            connector.flush();
            FAIL() << "an exhausted conflict allowance must fail the flush";
        }
        catch (const IndexerConnectorException& e)
        {
            EXPECT_EQ(IndexerConnectorException::Category::ConflictsExhausted, e.category())
                << "the documents are consistent, a competing writer was still running: not a rejection";
        }
    }
    EXPECT_EQ(expectedPosts, postCount.load());
}

INSTANTIATE_TEST_SUITE_P(ConflictRetry,
                         IndexerConnectorSyncConflictRetryTest,
                         ::testing::Values(std::make_pair(true, 2), std::make_pair(false, 3)));

/// A shard failure on the re-run is still a rejection: only the allowance running out is contention.
TEST_F(IndexerConnectorSyncTest, AShardFailureAfterAClearedConflictIsStillARejection)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                const std::string body =
                    (++postCount == 1)
                        ? R"({"took":5,"total":300,"deleted":0,"version_conflicts":300,"failures":[]})"
                        : R"({"took":5,"total":300,"deleted":299,"version_conflicts":0,"failures":[{"shard":0}]})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string(body));
                }
            }));

    IndexerConnectorSyncImplNoConflictDelay connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("wazuh-states-inventory-packages", "007", "cluster01");

    try
    {
        connector.flush();
        FAIL() << "a shard failure must fail the flush";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(IndexerConnectorException::Category::DocumentRejected, e.category());
    }
    EXPECT_EQ(2, postCount.load());
}

TEST_F(IndexerConnectorSyncTest, DeleteByQueryWithoutBulkDataTriggersNotify)
{
    // This test verifies the fix for DataClean: when there's only deleteByQuery (no bulk data),
    // the notify callbacks should still be triggered after flush
    bool notifyCalled = false;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                // Simulate successful deleteByQuery response
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":5,"deleted":10})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(R"({"took":5,"deleted":10})");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Register notify callback
    connector.registerNotify([&notifyCalled]() { notifyCalled = true; });

    // Call deleteByQuery (no bulk data)
    connector.deleteByQuery("test-index", "agent-123");

    // Flush should process deleteByQuery and trigger notify callback even without bulk data
    connector.flush();

    EXPECT_TRUE(notifyCalled);
}

TEST_F(IndexerConnectorSyncTest, DeleteByQueryWithBulkDataTriggersNotifyOnce)
{
    // Verify that notify is only called once when there's both deleteByQuery and bulk data
    int notifyCallCount = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Register notify callback
    connector.registerNotify([&notifyCallCount]() { notifyCallCount++; });

    // Add both bulk data and deleteByQuery
    connector.bulkIndex("id1", "test-index", R"({"field":"value"})");
    connector.deleteByQuery("test-index", "agent-123");

    // Flush should process both and trigger notify callback only once (from bulk onSuccess)
    connector.flush();

    EXPECT_EQ(notifyCallCount, 1);
}

// Test to specifically trigger processBulkChunk execution
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkDirectExecution)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // Track if processBulkChunk was called
    std::atomic<bool> processBulkChunkCalled {false};
    std::atomic<int> callCount {0};

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(3)) // Initial bulk + 2 chunks from split
        .WillOnce(Invoke(
            [&callCount](RequestParamsVariant /*requestParams*/,
                         auto postParams,
                         const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                // First call fails with 413 to trigger splitAndProcessBulk
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Payload Too Large", 413, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Payload Too Large", 413, "");
                }
            }))
        .WillRepeatedly(Invoke(
            [&callCount, &processBulkChunkCalled](RequestParamsVariant /*requestParams*/,
                                                  auto postParams,
                                                  const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                processBulkChunkCalled = true;
                // Subsequent calls succeed
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
            }));

    // Use a larger bulk size to ensure we have enough data to trigger splitting
    IndexerConnectorSyncImpl<MockServerSelector, MockHTTPRequest, 2048, 1> connector(
        config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add multiple documents to create a bulk operation that will be split
    for (int i = 0; i < 10; ++i)
    {
        std::string id = "test_id_" + std::to_string(i);
        std::string data = R"({"field":"value)" + std::to_string(i) + R"(","large_data":")" + std::string(100, 'x') +
                           std::to_string(i) + R"("})";
        connector.bulkIndex(id, "test_index", data);
    }

    // Force flush to trigger processing
    connector.flush();

    // Wait a bit for processing to complete
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // Verify that processBulkChunk was called
    EXPECT_TRUE(processBulkChunkCalled.load()) << "processBulkChunk should have been called";
    EXPECT_GE(callCount.load(), 3) << "Should have made at least 3 calls (1 initial + 2 chunks)";
}

// Test to specifically trigger processBulkChunk onError execution
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkOnErrorExecution)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // Track calls to processBulkChunk
    std::atomic<int> callCount {0};
    std::atomic<bool> onErrorCalled {false};

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2) // Initial bulk + 1 chunk (the flow is interrupted by exception)
        .WillOnce(Invoke(
            [&callCount](RequestParamsVariant /*requestParams*/,
                         auto postParams,
                         const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                // First call fails with 413 to trigger splitAndProcessBulk
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Payload Too Large", 413, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Payload Too Large", 413, "");
                }
            }))
        .WillOnce(Invoke(
            [&callCount, &onErrorCalled](RequestParamsVariant /*requestParams*/,
                                         auto postParams,
                                         const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                // Second call (first chunk) fails with 500 to trigger onError without retry
                onErrorCalled = true;
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Internal Server Error", 500, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onError("Internal Server Error", 500, "");
                }
            }));

    // Use a larger bulk size to ensure we have enough data to trigger splitting
    IndexerConnectorSyncImpl<MockServerSelector, MockHTTPRequest, 2048, 1> connector(
        config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Add multiple documents to create a bulk operation that will be split
    for (int i = 0; i < 10; ++i)
    {
        std::string id = "test_id_" + std::to_string(i);
        std::string data = R"({"field":"value)" + std::to_string(i) + R"(","large_data":")" + std::string(100, 'x') +
                           std::to_string(i) + R"("})";
        connector.bulkIndex(id, "test_index", data);
    }

    // Force flush to trigger processing - this should throw due to 500 error
    EXPECT_THROW(connector.flush(), IndexerConnectorException);

    // Verify that onError was called
    EXPECT_TRUE(onErrorCalled.load()) << "processBulkChunk onError should have been called";
    EXPECT_GE(callCount.load(), 2) << "Should have made at least 2 calls (1 initial + 1 chunk)";
}

// Test to simulate 413 -> 429 -> 409 -> 200 success flow
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkError413Then429ThenSuccess)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // Track calls and error states
    std::atomic<int> callCount {0};
    std::atomic<bool> error413Called {false};
    std::atomic<bool> error429Called {false};
    std::atomic<bool> successCalled {false};
    std::atomic<bool> finished {false};

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&callCount, &error413Called, &error429Called, &successCalled, &finished](
                RequestParamsVariant /*requestParams*/,
                auto postParams,
                const ConfigurationParameters& /*configParams*/)
            {
                ++callCount;
                if (callCount == 1)
                {
                    error413Called = true;
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Payload Too Large", 413, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Payload Too Large", 413, "");
                    }
                }
                else if (callCount == 2)
                {
                    error429Called = true;
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Too Many Requests", 429, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Too Many Requests", 429, "");
                    }
                }
                else
                {
                    successCalled = true;
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                    }
                    finished = true;
                }
            }));

    IndexerConnectorSyncImpl<MockServerSelector, MockHTTPRequest, 2048, 1> connector(
        config, nullptr, &mockHttpRequest, std::move(mockSelector));

    for (int i = 0; i < 10; ++i)
    {
        std::string id = "test_id_" + std::to_string(i);
        std::string data = R"({"field":"value)" + std::to_string(i) + R"(","large_data":")" + std::string(100, 'x') +
                           std::to_string(i) + R"("})";
        connector.bulkIndex(id, "test_index", data);
    }

    connector.flush();

    EXPECT_TRUE(error413Called.load()) << "Error 413 should have been called";
    EXPECT_TRUE(error429Called.load()) << "Error 429 should have been called";
    EXPECT_TRUE(successCalled.load()) << "Success should have been called";
    EXPECT_GE(callCount.load(), 3) << "Should have made at least 3 calls (413, 429, success)";
    EXPECT_TRUE(finished.load()) << "Test did not finish in time (possible infinite retry)";
}

// Test to simulate 413 -> 413 -> 200 success flow
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkError413Then413ThenSuccess)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // Track calls and error states
    std::atomic<int> callCount {0};
    std::atomic<bool> error413CalledFirst {false};
    std::atomic<bool> error413CalledSecond {false};
    std::atomic<bool> successCalled {false};
    std::atomic<bool> finished {false};

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&callCount, &error413CalledFirst, &error413CalledSecond, &successCalled, &finished](
                RequestParamsVariant /*requestParams*/,
                auto postParams,
                const ConfigurationParameters& /*configParams*/)
            {
                ++callCount;
                if (callCount == 1)
                {
                    error413CalledFirst = true;
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Payload Too Large", 413, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Payload Too Large", 413, "");
                    }
                }
                else if (callCount == 2)
                {
                    error413CalledSecond = true;
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Too Many Requests", 413, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Too Many Requests", 413, "");
                    }
                }
                else
                {
                    successCalled = true;
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                    }
                    finished = true;
                }
            }));

    IndexerConnectorSyncImpl<MockServerSelector, MockHTTPRequest, 2048, 1> connector(
        config, nullptr, &mockHttpRequest, std::move(mockSelector));

    for (int i = 0; i < 10; ++i)
    {
        std::string id = "test_id_" + std::to_string(i);
        std::string data = R"({"field":"value)" + std::to_string(i) + R"(","large_data":")" + std::string(100, 'x') +
                           std::to_string(i) + R"("})";
        connector.bulkIndex(id, "test_index", data);
    }

    connector.flush();

    EXPECT_TRUE(error413CalledFirst.load()) << "Error 413 should have been called";
    EXPECT_TRUE(error413CalledSecond.load()) << "Error 413 should have been called";
    EXPECT_TRUE(successCalled.load()) << "Success should have been called";
    EXPECT_GE(callCount.load(), 3) << "Should have made at least 3 calls";
    EXPECT_TRUE(finished.load()) << "Test did not finish in time (possible infinite retry)";
}

// Test to simulate 413 -> 413 -> exception flow
TEST_F(IndexerConnectorSyncTest, ProcessBulkChunkError413Then413ThenException)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // Track calls and error states
    std::atomic<int> callCount {0};
    std::atomic<bool> error413CalledFirst {false};
    std::atomic<bool> error413CalledSecond {false};
    std::atomic<bool> successCalled {false};
    std::atomic<bool> finished {false};

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&callCount, &error413CalledFirst, &error413CalledSecond, &successCalled, &finished](
                RequestParamsVariant /*requestParams*/,
                auto postParams,
                const ConfigurationParameters& /*configParams*/)
            {
                ++callCount;
                if (callCount == 1)
                {
                    error413CalledFirst = true;
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Payload Too Large", 413, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Payload Too Large", 413, "");
                    }
                }
                else if (callCount == 2)
                {
                    error413CalledSecond = true;
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Too Many Requests", 413, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Too Many Requests", 413, "");
                    }
                }
                else
                {
                    successCalled = true;
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                    }
                    finished = true;
                }
            }));

    IndexerConnectorSyncImpl<MockServerSelector, MockHTTPRequest, 2048, 1> connector(
        config, nullptr, &mockHttpRequest, std::move(mockSelector));

    for (int i = 0; i < 2; ++i)
    {
        std::string id = "test_id_" + std::to_string(i);
        std::string data = R"({"field":"value)" + std::to_string(i) + R"(","large_data":")" + std::string(100, 'x') +
                           std::to_string(i) + R"("})";
        connector.bulkIndex(id, "test_index", data);
    }

    EXPECT_THROW(connector.flush(), IndexerConnectorException);

    EXPECT_TRUE(error413CalledFirst.load()) << "Error 413 should have been called";
    EXPECT_TRUE(error413CalledSecond.load()) << "Error 413 should have been called";
    EXPECT_FALSE(successCalled.load()) << "Success should not have been called";
    EXPECT_GE(callCount.load(), 2) << "Should have made at least 3 calls";
    EXPECT_FALSE(finished.load()) << "Test should have thrown an exception";
}

// Test version handling in bulk index operations for sync connector
TEST_F(IndexerConnectorSyncTest, BulkIndexWithVersionHandling)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::promise<void> processingCompletedPromise;
    std::future<void> processingCompletedFuture = processingCompletedPromise.get_future();
    std::string capturedBulkData;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedBulkData, &processingCompletedPromise](
                RequestParamsVariant requestParams, auto postParams, const ConfigurationParameters& configParams)
            {
                std::visit([&capturedBulkData](auto&& request) { capturedBulkData = request.data; }, requestParams);

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                processingCompletedPromise.set_value();
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Test with version
    connector.bulkIndex("doc1", "index1", R"({"field":"value1"})", "12345");
    // Test without version
    connector.bulkIndex("doc2", "index1", R"({"field":"value2"})");

    connector.flush();

    // Wait for processing to complete
    auto status = processingCompletedFuture.wait_for(std::chrono::seconds(5));
    EXPECT_EQ(status, std::future_status::ready) << "Timeout waiting for version test processing";

    // Verify version is included in the bulk data for doc1 using update with script
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("update")"));
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("doc_version":12345)"));
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("scripted_upsert":true)"));
    // Without an UnchangedDocument argument the script is the plain version guard: every admitted document is written,
    // identical or not, and nothing compares the stored document with the sent one.
    EXPECT_THAT(capturedBulkData,
                ::testing::HasSubstr(
                    R"("source":"if (ctx._source?.state?.document_version == null || )"
                    R"(ctx._source.state.document_version <= params.doc_version) { ctx._source = params.doc } )"
                    R"x(else { ctx.op = 'none' }","lang":"painless")x"));
    EXPECT_THAT(capturedBulkData, ::testing::Not(::testing::HasSubstr("equals(")));
    // The update API only accepts 'none' as a no-op; 'noop' is skipped too but logs a WARN per document.
    EXPECT_THAT(capturedBulkData, ::testing::Not(::testing::HasSubstr("'noop'")));

    // Verify doc2 does not have version information
    std::size_t doc2_pos = capturedBulkData.find("doc2");
    EXPECT_NE(doc2_pos, std::string::npos);
    std::size_t doc2_end = capturedBulkData.find('\n', doc2_pos);
    std::string doc2_metadata = capturedBulkData.substr(doc2_pos, doc2_end - doc2_pos);
    EXPECT_THAT(doc2_metadata, ::testing::Not(::testing::HasSubstr("version")));
}

// UnchangedDocument::Skip: the script also leaves an admitted document identical to the stored one untouched.
// UnchangedDocument::Write is the plain version guard.
TEST_F(IndexerConnectorSyncTest, BulkIndexChoosesWhatHappensToUnchangedDocuments)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::promise<void> processingCompletedPromise;
    std::future<void> processingCompletedFuture = processingCompletedPromise.get_future();
    std::string capturedBulkData;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedBulkData, &processingCompletedPromise](
                RequestParamsVariant requestParams, auto postParams, const ConfigurationParameters& configParams)
            {
                std::visit([&capturedBulkData](auto&& request) { capturedBulkData = request.data; }, requestParams);

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                processingCompletedPromise.set_value();
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    connector.bulkIndex("skip", "index1", R"({"field":"value1"})", "7", UnchangedDocument::Skip);
    connector.bulkIndex("write", "index1", R"({"field":"value2"})", "7", UnchangedDocument::Write);

    connector.flush();

    auto status = processingCompletedFuture.wait_for(std::chrono::seconds(5));
    ASSERT_EQ(status, std::future_status::ready) << "Timeout waiting for the bulk request";

    // One action + one script line per document, in staging order.
    std::vector<std::string> lines;
    std::istringstream stream(capturedBulkData);
    for (std::string line; std::getline(stream, line);)
    {
        lines.push_back(line);
    }
    ASSERT_EQ(lines.size(), 4U);
    const auto& skipScript = lines[1];
    const auto& writeScript = lines[3];

    // A missing document is created before anything is compared: with scripted_upsert the script runs on the upsert
    // body, which equals params.doc, so comparing first would turn every creation into a no-op.
    EXPECT_THAT(skipScript, ::testing::HasSubstr(R"(if (ctx.op == 'create') { ctx._source = params.doc })"));
    // An existing document identical to the sent one is left untouched instead of being rewritten. A document whose
    // own state.document_version differs is replaced without the whole-document comparison: the || short-circuits.
    EXPECT_THAT(skipScript,
                ::testing::HasSubstr(
                    R"(if (ctx._source.state?.document_version != params.doc.state?.document_version || )"
                    R"(!ctx._source.equals(params.doc)) { ctx._source = params.doc } else { ctx.op = 'none' })"));
    // The version guard still holds in front of the comparison.
    EXPECT_THAT(skipScript, ::testing::HasSubstr(R"(ctx._source.state.document_version <= params.doc_version)"));

    // Write is the plain version guard, the same script as the overload without the argument.
    EXPECT_THAT(writeScript,
                ::testing::HasSubstr(
                    R"("source":"if (ctx._source?.state?.document_version == null || )"
                    R"(ctx._source.state.document_version <= params.doc_version) { ctx._source = params.doc } )"
                    R"x(else { ctx.op = 'none' }","lang":"painless")x"));
}

// Test escaping special characters in document IDs for bulkIndex
TEST_F(IndexerConnectorSyncTest, BulkIndexEscapesSpecialCharactersInId)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::promise<void> processingCompletedPromise;
    std::future<void> processingCompletedFuture = processingCompletedPromise.get_future();
    std::string capturedBulkData;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedBulkData, &processingCompletedPromise](
                RequestParamsVariant requestParams, auto postParams, const ConfigurationParameters& configParams)
            {
                std::visit([&capturedBulkData](auto&& request) { capturedBulkData = request.data; }, requestParams);

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                processingCompletedPromise.set_value();
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Test various special characters that need escaping
    connector.bulkIndex("001_dum\\amy", "test_index", R"({"group":"dum\\amy"})");
    connector.bulkIndex("002_tab\tchar", "test_index", R"({"name":"tab\tchar"})");
    connector.bulkIndex("003_quote\"char", "test_index", R"({"name":"quote\"char"})");
    connector.bulkIndex("004_newline\nchar", "test_index", R"({"name":"newline\nchar"})");

    connector.flush();

    // Wait for processing to complete
    auto status = processingCompletedFuture.wait_for(std::chrono::seconds(5));
    EXPECT_EQ(status, std::future_status::ready) << "Timeout waiting for escape test processing";

    // Verify backslash is properly escaped in ID
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("_id":"001_dum\\amy")"));

    // Verify tab is properly escaped in ID
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("_id":"002_tab\tchar")"));

    // Verify quote is properly escaped in ID
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("_id":"003_quote\"char")"));

    // Verify newline is properly escaped in ID
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("_id":"004_newline\nchar")"));

    // Verify the bulk data is valid (no JSON parse errors would occur)
    EXPECT_FALSE(capturedBulkData.empty());
}

// Test escaping special characters in document IDs for bulkDelete
TEST_F(IndexerConnectorSyncTest, BulkDeleteEscapesSpecialCharactersInId)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::promise<void> processingCompletedPromise;
    std::future<void> processingCompletedFuture = processingCompletedPromise.get_future();
    std::string capturedBulkData;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedBulkData, &processingCompletedPromise](
                RequestParamsVariant requestParams, auto postParams, const ConfigurationParameters& configParams)
            {
                std::visit([&capturedBulkData](auto&& request) { capturedBulkData = request.data; }, requestParams);

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                processingCompletedPromise.set_value();
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Test special characters in delete operations
    connector.bulkDelete("001_dum\\amy", "test_index");
    connector.bulkDelete("002_tab\tchar", "test_index");

    connector.flush();

    // Wait for processing to complete
    auto status = processingCompletedFuture.wait_for(std::chrono::seconds(5));
    EXPECT_EQ(status, std::future_status::ready) << "Timeout waiting for delete escape test processing";

    // Verify backslash is properly escaped in delete ID
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("_id":"001_dum\\amy")"));

    // Verify tab is properly escaped in delete ID
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("_id":"002_tab\tchar")"));
}

// Test that IDs without special characters are not unnecessarily escaped
TEST_F(IndexerConnectorSyncTest, BulkIndexDoesNotEscapeNormalIds)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::promise<void> processingCompletedPromise;
    std::future<void> processingCompletedFuture = processingCompletedPromise.get_future();
    std::string capturedBulkData;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedBulkData, &processingCompletedPromise](
                RequestParamsVariant requestParams, auto postParams, const ConfigurationParameters& configParams)
            {
                std::visit([&capturedBulkData](auto&& request) { capturedBulkData = request.data; }, requestParams);

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                processingCompletedPromise.set_value();
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Test normal IDs that don't need escaping
    connector.bulkIndex("001_normal_id", "test_index", R"({"field":"value"})");
    connector.bulkIndex("002-another-normal-id_123", "test_index", R"({"field":"value"})");

    connector.flush();

    // Wait for processing to complete
    auto status = processingCompletedFuture.wait_for(std::chrono::seconds(5));
    EXPECT_EQ(status, std::future_status::ready) << "Timeout waiting for normal ID test processing";

    // Verify normal IDs are passed through unchanged
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("_id":"001_normal_id")"));
    EXPECT_THAT(capturedBulkData, ::testing::HasSubstr(R"("_id":"002-another-normal-id_123")"));
}

// Test error handling for invalid input with version in sync connector
TEST_F(IndexerConnectorSyncTest, ErrorHandlingForInvalidInputWithVersion)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Test with empty index - should throw exception
    EXPECT_THROW(connector.bulkIndex("doc1", "", R"({"field":"value"})", "123"), IndexerConnectorException);

    // Test with version provided but empty id - should throw exception
    EXPECT_THROW(connector.bulkIndex("", "index1", R"({"field":"value"})", "456"), IndexerConnectorException);

    // Test with empty data - should not throw but log warning
    EXPECT_NO_THROW(connector.bulkIndex("doc2", "index1", "", "789"));
}

// Tests for executeUpdateByQuery - generic update by query operation
TEST_F(IndexerConnectorSyncTest, ExecuteUpdateByQuerySuccess)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    std::vector<std::string> indices = {"wazuh-states-fim-files", "wazuh-states-sca"};
    bool notifyCalled = false;

    // Setup expectations
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [this](auto requestParams, const auto& postParams, auto)
            {
                this->callCount++;
                this->receivedData.push_back(std::get<TRequestParameters<std::string>>(requestParams).data);
                const std::string body = R"({"took":3,"updated":2,"total":2,"noops":0,"failures":[]})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string(body));
                }
            }));

    connector.registerNotify([&notifyCalled]() { notifyCalled = true; });

    // Build a sample update query (simulating what inventory_sync_server would build)
    nlohmann::json updateQuery;
    updateQuery["query"]["bool"]["must"][0]["term"]["wazuh.agent.id"] = "agent-001";
    updateQuery["query"]["bool"]["should"][0]["bool"]["must_not"]["exists"]["field"] = "state.document_version";
    updateQuery["query"]["bool"]["should"][1]["range"]["state.document_version"]["lte"] = 12345;
    updateQuery["query"]["bool"]["minimum_should_match"] = 1;
    updateQuery["script"]["source"] = "ctx._source.field = params.value";
    updateQuery["script"]["lang"] = "painless";
    updateQuery["script"]["params"]["value"] = "test-value";

    // Call the generic function
    EXPECT_NO_THROW(connector.executeUpdateByQuery(indices, updateQuery));
    connector.invokePendingCallbacks();

    // Verify the request was made
    EXPECT_EQ(callCount, 1);
    EXPECT_TRUE(notifyCalled) << "Notify callback should have been called";

    // Verify the request contained the correct data
    auto requestData = nlohmann::json::parse(receivedData[0]);
    EXPECT_EQ(requestData["query"]["bool"]["must"][0]["term"]["wazuh.agent.id"], "agent-001");
    EXPECT_EQ(requestData["query"]["bool"]["should"][0]["bool"]["must_not"]["exists"]["field"],
              "state.document_version");
    EXPECT_EQ(requestData["query"]["bool"]["should"][1]["range"]["state.document_version"]["lte"], 12345);
    EXPECT_EQ(requestData["query"]["bool"]["minimum_should_match"], 1);
    EXPECT_TRUE(requestData.contains("script"));
    EXPECT_EQ(requestData["script"]["source"], "ctx._source.field = params.value");
    EXPECT_EQ(requestData["script"]["params"]["value"], "test-value");
}

TEST_F(IndexerConnectorSyncTest, ExecuteUpdateByQueryError)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    std::vector<std::string> indices = {"wazuh-states-fim-files"};
    bool notifyCalled = false;

    // Setup error expectation
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [](auto /*requestParams*/, const auto& postParams, auto /*configParams*/)
            {
                // The transport calls onError(error, statusCode, responseBody).
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Server error", 500, "Internal server error");
                }
            }));

    connector.registerNotify([&notifyCalled]() { notifyCalled = true; });

    // Build a sample update query
    nlohmann::json updateQuery;
    updateQuery["query"]["term"]["field"] = "value";
    updateQuery["script"]["source"] = "ctx._source.field = params.value";
    updateQuery["script"]["params"]["value"] = "new-value";

    // Call should throw exception on fatal error, carrying the status and the body
    try
    {
        connector.executeUpdateByQuery(indices, updateQuery);
        FAIL() << "executeUpdateByQuery should have thrown";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("Update by query failed (status 500): Server error"));
        EXPECT_THAT(e.what(), HasSubstr(" - Internal server error"));
        EXPECT_EQ(e.statusCode(), 500);
    }

    EXPECT_FALSE(notifyCalled) << "Notify callback should not have been called on error";
}

// Test with version conflict - should throw exception
TEST_F(IndexerConnectorSyncTest, ExecuteUpdateByQueryWithRetry)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    std::vector<std::string> indices = {"wazuh-states-sca"};
    bool notifyCalled = false;

    // Call fails with version conflict
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [](auto /*requestParams*/, const auto& postParams, auto /*configParams*/)
            {
                // The transport calls onError(error, statusCode, responseBody).
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Client error", 409, "Version conflict");
                }
            }));

    connector.registerNotify([&notifyCalled]() { notifyCalled = true; });

    // Build a sample update query
    nlohmann::json updateQuery;
    updateQuery["query"]["term"]["wazuh.agent.id"] = "agent-003";
    updateQuery["script"]["source"] = "ctx._source.groups = params.groups";
    updateQuery["script"]["params"]["groups"] = std::vector<std::string> {"default"};

    // Call should throw exception on version conflict
    EXPECT_THROW(connector.executeUpdateByQuery(indices, updateQuery), IndexerConnectorException);

    EXPECT_FALSE(notifyCalled) << "Notify callback should not have been called on error";
}

/// An _update_by_query 200 confirms nothing when its body tallies failures or version conflicts,
/// cannot be parsed, or lacks the documented counters. Reporting any of those as success means
/// nothing ever re-runs the update.
class IndexerConnectorSyncUpdateByQueryOutcomeTest
    : public IndexerConnectorSyncTest
    , public ::testing::WithParamInterface<std::pair<std::string, bool>>
{
};

TEST_P(IndexerConnectorSyncUpdateByQueryOutcomeTest, AnUpdateByQueryReportsWhatItLeftBehind)
{
    const auto& [responseBody, shouldThrow] = GetParam();

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [body = responseBody](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string(body));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    bool notifyCalled = false;
    connector.registerNotify([&notifyCalled]() { notifyCalled = true; });

    nlohmann::json updateQuery;
    updateQuery["query"]["match_all"] = nlohmann::json::object();

    if (shouldThrow)
    {
        EXPECT_THROW(connector.executeUpdateByQuery({"wazuh-states-sca"}, updateQuery), IndexerConnectorException)
            << "response: " << responseBody;
        connector.invokePendingCallbacks();
        EXPECT_FALSE(notifyCalled) << "an unconfirmed update must not fire the session callbacks";
    }
    else
    {
        EXPECT_NO_THROW(connector.executeUpdateByQuery({"wazuh-states-sca"}, updateQuery))
            << "response: " << responseBody;
        connector.invokePendingCallbacks();
        EXPECT_TRUE(notifyCalled);
    }
}

INSTANTIATE_TEST_SUITE_P(
    UpdateByQueryOutcomes,
    IndexerConnectorSyncUpdateByQueryOutcomeTest,
    ::testing::Values(
        // Everything the query matched was updated: the only response that may pass silently.
        std::make_pair(std::string(R"({"took":5,"updated":10,"total":10,"noops":0,"failures":[]})"), false),
        // Per-shard error inside a 200.
        std::make_pair(std::string(R"({"took":5,"updated":4,"total":10,)"
                                   R"("failures":[{"shard":0,"status":500,"reason":{"type":"i_o_exception"}}]})"),
                       true),
        // conflicts=proceed tallies skipped documents in `version_conflicts`, not in `failures`.
        // Retried first, and raised because this mock keeps conflicting.
        std::make_pair(std::string(R"({"took":5,"updated":7,"total":10,"version_conflicts":3,"failures":[]})"), true),
        // A body without the documented counters is not an _update_by_query response.
        std::make_pair(std::string(R"({"took":5})"), true),
        // A 200 whose body is not JSON (e.g. a proxy error page) confirms nothing.
        std::make_pair(std::string("<html>502 Bad Gateway</html>"), true),
        // Neither does an empty body.
        std::make_pair(std::string(), true)));

/// The same rule on _update_by_query, whose conflicts have the same cause.
TEST_F(IndexerConnectorSyncTest, AnUpdateByQueryRetriesAVersionConflictUntilItClears)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                const std::string body =
                    (++postCount == 1)
                        ? R"({"took":5,"updated":0,"total":10,"version_conflicts":10,"failures":[]})"
                        : R"({"took":5,"updated":10,"total":10,"noops":0,"version_conflicts":0,"failures":[]})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string(body));
                }
            }));

    IndexerConnectorSyncImplNoConflictDelay connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    bool notifyCalled = false;
    connector.registerNotify([&notifyCalled]() { notifyCalled = true; });

    nlohmann::json updateQuery;
    updateQuery["query"]["match_all"] = nlohmann::json::object();

    EXPECT_NO_THROW(connector.executeUpdateByQuery({"wazuh-states-sca"}, updateQuery));
    EXPECT_EQ(2, postCount.load());
    EXPECT_EQ(1U, connector.takeBulkRequestStats().conflictRetries) << "a cleared conflict fails no flush";
    connector.invokePendingCallbacks();
    EXPECT_TRUE(notifyCalled) << "the retry that succeeded is the one that completes the session";
}

/// A writer that keeps conflicting through every attempt is contention, not a rejection: the
/// caller answers a retryable status and the notify callbacks never fire for this call.
TEST_F(IndexerConnectorSyncTest, AnUpdateByQueryThatExhaustsItsConflictAllowanceFailsAsContention)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](RequestParamsVariant, auto postParams, ConfigurationParameters)
            {
                ++postCount;
                const std::string body = R"({"took":5,"updated":0,"total":10,"version_conflicts":10,"failures":[]})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string(body));
                }
            }));

    IndexerConnectorSyncImplNoConflictDelay connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    bool notifyCalled = false;
    connector.registerNotify([&notifyCalled]() { notifyCalled = true; });

    nlohmann::json updateQuery;
    updateQuery["query"]["match_all"] = nlohmann::json::object();

    try
    {
        connector.executeUpdateByQuery({"wazuh-states-sca"}, updateQuery);
        FAIL() << "an exhausted conflict allowance must fail the call";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(IndexerConnectorException::Category::ConflictsExhausted, e.category());
    }
    EXPECT_EQ(3, postCount.load()) << "three attempts: the query and two re-runs";
    EXPECT_EQ(2U, connector.takeBulkRequestStats().conflictRetries);
    connector.invokePendingCallbacks();
    EXPECT_FALSE(notifyCalled) << "nothing completed, so nothing is notified";
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQuerySuccess)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    std::string requestData;
    std::string requestUrl;

    // Setup expectations for successful search
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [&requestData, &requestUrl](auto requestParams, const auto& postParams, auto /*configParams*/)
            {
                std::visit([&requestUrl](const auto& params) { requestUrl = params.url.url(); }, requestParams);
                std::visit([&requestData](const auto& params) { requestData = params.data; }, requestParams);

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    nlohmann::json response;
                    response["hits"]["total"]["value"] = 2;
                    response["hits"]["hits"] = nlohmann::json::array();

                    nlohmann::json hit1;
                    hit1["_id"] = "doc1";
                    hit1["_source"]["checksum"]["hash"]["sha1"] = "abc123";
                    hit1["_source"]["wazuh"]["agent"]["id"] = "001";
                    hit1["sort"] = nlohmann::json::array({"doc1"});
                    response["hits"]["hits"].push_back(hit1);

                    nlohmann::json hit2;
                    hit2["_id"] = "doc2";
                    hit2["_source"]["checksum"]["hash"]["sha1"] = "def456";
                    hit2["_source"]["wazuh"]["agent"]["id"] = "001";
                    hit2["sort"] = nlohmann::json::array({"doc2"});
                    response["hits"]["hits"].push_back(hit2);

                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response.dump());
                }
            }));

    nlohmann::json searchQuery;
    searchQuery["query"]["term"]["wazuh.agent.id"] = "001";
    searchQuery["_source"] = nlohmann::json::array({"checksum.hash.sha1"});
    searchQuery["sort"] = nlohmann::json::array({nlohmann::json::object({{"checksum.hash.sha1", "asc"}})});
    searchQuery["size"] = 1000;

    nlohmann::json result = connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);

    // Verify URL is correct
    EXPECT_EQ(requestUrl, "mockserver:9200/wazuh-states-vulnerabilities/_search?allow_partial_search_results=false");

    // Verify request data contains the query
    nlohmann::json parsedRequest = nlohmann::json::parse(requestData);
    EXPECT_EQ(parsedRequest["query"]["term"]["wazuh.agent.id"], "001");
    EXPECT_EQ(parsedRequest["size"], 1000);

    // Verify response structure
    EXPECT_TRUE(result.contains("hits"));
    EXPECT_EQ(result["hits"]["total"]["value"], 2);
    EXPECT_EQ(result["hits"]["hits"].size(), 2);
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryWithSearchAfter)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    std::string requestData;

    // Setup expectations for search with search_after
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [&requestData](auto requestParams, const auto& postParams, auto /*configParams*/)
            {
                std::visit([&requestData](const auto& params) { requestData = params.data; }, requestParams);

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    nlohmann::json response;
                    response["hits"]["hits"] = nlohmann::json::array();
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response.dump());
                }
            }));

    nlohmann::json searchQuery;
    searchQuery["query"]["term"]["wazuh.agent.id"] = "001";
    searchQuery["_source"] = nlohmann::json::array({"checksum.hash.sha1"});
    searchQuery["sort"] = nlohmann::json::array({nlohmann::json::object({{"checksum.hash.sha1", "asc"}})});
    searchQuery["search_after"] = nlohmann::json::array({"previous_doc_id"});
    searchQuery["size"] = 1000;

    nlohmann::json result = connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);

    // Verify request data contains search_after
    nlohmann::json parsedRequest = nlohmann::json::parse(requestData);
    EXPECT_TRUE(parsedRequest.contains("search_after"));
    EXPECT_EQ(parsedRequest["search_after"][0], "previous_doc_id");
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryError)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Setup error expectation
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [](auto /*requestParams*/, const auto& postParams, auto /*configParams*/)
            {
                // The transport calls onError(error, statusCode, responseBody).
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Server error", 500, "Internal server error");
                }
            }));

    nlohmann::json searchQuery;
    searchQuery["query"]["term"]["wazuh.agent.id"] = "001";

    // Call should throw exception on error, carrying the status and the body
    try
    {
        connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);
        FAIL() << "executeSearchQuery should have thrown";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_STREQ(e.what(), "Search query failed (status 500): Server error - Internal server error");
        EXPECT_EQ(e.statusCode(), 500);
    }
}

namespace
{
    /// What OpenSearch answers when the queried index does not exist.
    constexpr auto INDEX_NOT_FOUND_BODY =
        R"({"error":{"root_cause":[{"type":"index_not_found_exception","reason":"no such index [wazuh-states-vulnerabilities]","index":"wazuh-states-vulnerabilities"}],"type":"index_not_found_exception","reason":"no such index [wazuh-states-vulnerabilities]","index":"wazuh-states-vulnerabilities"},"status":404})";

    /// Fails a POST the way the transport does: onError(error, statusCode, responseBody).
    template<typename PostParams>
    void answerPostError(PostParams& postParams, const std::string& error, long statusCode, const std::string& body)
    {
        if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
        {
            std::get<TPostRequestParameters<const std::string&>>(postParams).onError(error, statusCode, body);
        }
        else
        {
            std::get<TPostRequestParameters<std::string&&>>(postParams).onError(error, statusCode, body);
        }
    }

    /// Answers a POST with a successful, empty search result.
    template<typename PostParams>
    void answerPostEmptyHits(PostParams& postParams)
    {
        nlohmann::json response;
        response["hits"]["total"]["value"] = 0;
        response["hits"]["hits"] = nlohmann::json::array();
        if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
        {
            std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response.dump());
        }
        else
        {
            std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(response.dump());
        }
    }

    /// Runs a search answered with (error, statusCode, body) and returns the exception it threw.
    IndexerConnectorException failedSearch(IndexerConnectorSyncImplTest& connector,
                                           MockHTTPRequest& mockHttpRequest,
                                           const std::string& error,
                                           long statusCode,
                                           const std::string& body)
    {
        EXPECT_CALL(mockHttpRequest, post(_, _, _))
            .WillOnce(Invoke([error, statusCode, body](auto, auto postParams, auto)
                             { answerPostError(postParams, error, statusCode, body); }));

        nlohmann::json searchQuery;
        searchQuery["query"]["term"]["wazuh.agent.id"] = "001";
        try
        {
            connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);
        }
        catch (const IndexerConnectorException& e)
        {
            return e;
        }
        ADD_FAILURE() << "executeSearchQuery should have thrown";
        return IndexerConnectorException("no exception");
    }
} // namespace

// CA-E4-1: a missing index is the caller's decision, so the search logs it at debug2, not as a warning.
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryIndexNotFoundLogsAtDebugAndThrows)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    const auto e = failedSearch(connector, mockHttpRequest, "Client error", 404, INDEX_NOT_FOUND_BODY);

    EXPECT_EQ(std::string(e.what()),
              std::string("Search query failed (status 404): Client error - ") +
                  std::string(INDEX_NOT_FOUND_BODY).substr(0, 256));
    EXPECT_THAT(e.what(), HasSubstr("index_not_found_exception"));
    EXPECT_EQ(e.statusCode(), 404);
    EXPECT_EQ(logs.countAtLevel(Log::LOGLEVEL_DEBUG_VERBOSE, "Search query failed: Client error, status code: 404"),
              1U);
    EXPECT_FALSE(logs.containsAtLevel(Log::LOGLEVEL_WARNING, "Search query failed"));
}

// CA-E4-2: any other failure still warns -- a 500, and a 404 that is not a missing index. 502/503/504 are
// NOT here: they are retried now (see ExecuteSearchQueryRetriesARetryableServerError).
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryOtherFailuresWarnAndThrow)
{
    const std::vector<std::tuple<std::string, long, std::string>> failures {
        {"Server error", 500, R"({"error":"internal error"})"},
        {"Client error", 403, R"({"error":{"type":"security_exception"},"status":403})"},
        {"Client error", 404, "Not Found"},
    };

    for (const auto& [error, statusCode, body] : failures)
    {
        SCOPED_TRACE(statusCode);
        ScopedLogCapture logs;
        auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
        EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
        IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

        const auto e = failedSearch(connector, mockHttpRequest, error, statusCode, body);

        EXPECT_EQ(std::string(e.what()),
                  "Search query failed (status " + std::to_string(statusCode) + "): " + error + " - " + body);
        EXPECT_EQ(e.statusCode(), statusCode);
        EXPECT_EQ(logs.countAtLevel(Log::LOGLEVEL_WARNING,
                                    "Search query failed: " + error + ", status code: " + std::to_string(statusCode)),
                  1U);
        EXPECT_FALSE(logs.containsAtLevel(Log::LOGLEVEL_DEBUG_VERBOSE, "Search query failed"));
    }
}

// A read is idempotent, so a transport failure (no HTTP status) is retried instead of losing the caller's
// whole operation -- for the VD, a scan including the new findings it had already computed.
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryRetriesATransportFailure)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int calls = 0;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillOnce(Invoke(
            [&calls](auto, auto postParams, auto)
            {
                ++calls;
                answerPostError(postParams, "Connection refused", -1, "");
            }))
        .WillOnce(Invoke(
            [&calls](auto, auto postParams, auto)
            {
                ++calls;
                answerPostEmptyHits(postParams);
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json searchQuery;
    searchQuery["query"]["term"]["wazuh.agent.id"] = "001";
    const auto result = connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);

    EXPECT_EQ(calls, 2) << "a transport failure must be retried, not thrown on the first attempt";
    EXPECT_EQ(result["hits"]["total"]["value"], 0);
}

// 502/503/504 are what a cluster answers while it reshuffles; the retry goes to the next host.
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryRetriesARetryableServerError)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int calls = 0;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillOnce(Invoke(
            [&calls](auto, auto postParams, auto)
            {
                ++calls;
                answerPostError(postParams, "Server error", 503, R"({"error":"cluster unavailable"})");
            }))
        .WillOnce(Invoke(
            [&calls](auto, auto postParams, auto)
            {
                ++calls;
                answerPostEmptyHits(postParams);
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json searchQuery;
    searchQuery["query"]["term"]["wazuh.agent.id"] = "001";
    const auto result = connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);

    EXPECT_EQ(calls, 2) << "a 503 must be retried like the bulk path does";
    EXPECT_EQ(result["hits"]["total"]["value"], 0);
}

// 500 stays non-retryable: it may be deterministic, and retrying it would only burn the budget.
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryDoesNotRetryA500)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int calls = 0;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&calls](auto, auto postParams, auto)
            {
                ++calls;
                answerPostError(postParams, "Server error", 500, "Internal server error");
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json searchQuery;
    searchQuery["query"]["term"]["wazuh.agent.id"] = "001";
    EXPECT_THROW(connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery), IndexerConnectorException);

    EXPECT_EQ(calls, 1) << "a 500 must fail on the first attempt";
}

// A 2xx whose body is not JSON (e.g. a proxy's HTML page) is deterministic: it fails on the first
// attempt with the parse error, instead of being retried as a transport failure. The mock reproduces
// HTTPRequest::post()'s real contract -- onSuccess runs inside its try, and any exception it throws is
// forwarded to onError with status -1 -- which a mock that only calls onSuccess would bypass.
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryInvalidResponseIsNotRetried)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    constexpr auto HTML_BODY = "<html><body>proxy page</body></html>";
    int calls = 0;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&calls](auto, auto postParams, auto)
            {
                ++calls;
                auto& params = std::get<TPostRequestParameters<const std::string&>>(postParams);
                try
                {
                    params.onSuccess(HTML_BODY);
                }
                catch (const std::exception& ex)
                {
                    params.onError(ex.what(), -1, "");
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json searchQuery;
    searchQuery["query"]["term"]["wazuh.agent.id"] = "001";
    try
    {
        connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);
        FAIL() << "executeSearchQuery should have thrown";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("Search query returned an invalid response: "));
        EXPECT_THAT(e.what(), HasSubstr("parse_error"));
        EXPECT_THAT(e.what(), HasSubstr(HTML_BODY));
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::Other);
    }

    EXPECT_EQ(calls, 1) << "an unparseable 2xx body must fail on the first attempt, not be retried";
    EXPECT_TRUE(logs.containsAtLevel(Log::LOGLEVEL_WARNING, "Search query returned an invalid response"));
    EXPECT_FALSE(logs.containsAtLevel(Log::LOGLEVEL_DEBUG_VERBOSE, "Transport-level failure"));
}

// The update path gains the same 502/503/504 retry the transport failure already had.
TEST_F(IndexerConnectorSyncTest, ExecuteUpdateByQueryRetriesARetryableServerError)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int calls = 0;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillOnce(Invoke(
            [&calls](auto, auto postParams, auto)
            {
                ++calls;
                answerPostError(postParams, "Server error", 502, R"({"error":"bad gateway"})");
            }))
        .WillOnce(Invoke(
            [&calls](auto, auto postParams, auto)
            {
                ++calls;
                const std::string body = R"({"took":1,"updated":1,"total":1,"noops":0,"failures":[]})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string(body));
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json updateQuery;
    updateQuery["query"]["term"]["wazuh.agent.id"] = "001";
    updateQuery["script"]["source"] = "ctx._source.host.os = params.os";
    EXPECT_NO_THROW(connector.executeUpdateByQuery({"wazuh-states-vulnerabilities"}, updateQuery));

    EXPECT_EQ(calls, 2) << "a 502 must be retried, like the transport failure above it";
}

// CA-E4-3: an update_by_query on a missing index carries the status and the body, logs at debug2 and
// KEEPS the pending notify callbacks: it is a no-op for the caller, not a failed write.
TEST_F(IndexerConnectorSyncTest, ExecuteUpdateByQueryIndexNotFoundLogsAtDebugAndThrows)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke([](auto, auto postParams, auto)
                         { answerPostError(postParams, "Client error", 404, INDEX_NOT_FOUND_BODY); }));

    bool notifyCalled = false;
    connector.registerNotify([&notifyCalled]() { notifyCalled = true; });

    nlohmann::json updateQuery;
    updateQuery["query"]["term"]["wazuh.agent.id"] = "001";
    updateQuery["script"]["source"] = "ctx._source.host.os = params.os";

    try
    {
        connector.executeUpdateByQuery({"wazuh-states-vulnerabilities"}, updateQuery);
        FAIL() << "executeUpdateByQuery should have thrown";
    }
    catch (const IndexerConnectorException& e)
    {
        // The whole message pins the 256-byte truncation of the body, as the search test does.
        EXPECT_EQ(std::string(e.what()),
                  std::string("Update by query failed (status 404): Client error - ") +
                      std::string(INDEX_NOT_FOUND_BODY).substr(0, 256));
        EXPECT_THAT(e.what(), HasSubstr(R"({"error":{"root_cause":[{"type":"index_not_found_exception")"));
        EXPECT_EQ(e.statusCode(), 404);
    }
    EXPECT_EQ(logs.countAtLevel(Log::LOGLEVEL_DEBUG_VERBOSE, "Update by query failed: Client error, status code: 404"),
              1U);
    EXPECT_FALSE(logs.containsAtLevel(Log::LOGLEVEL_WARNING, "Update by query failed"));

    // Nothing was written, so the session that registered them is not broken: the callbacks (e.g.
    // unlockAgent) must still fire, exactly as on the filtered-indices no-op. Dropping them would
    // hang the session on an update the caller treats as a no-op (the VD's host.os refresh on a
    // fresh install).
    connector.invokePendingCallbacks();
    EXPECT_TRUE(notifyCalled) << "a missing index is a no-op: the pending callbacks must be preserved";
}

// CA-E4-3: any other update_by_query failure warns, with the status in what().
TEST_F(IndexerConnectorSyncTest, ExecuteUpdateByQueryServerErrorWarnsAndThrows)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke([](auto, auto postParams, auto)
                         { answerPostError(postParams, "Server error", 500, "Internal server error"); }));

    bool notifyCalled = false;
    connector.registerNotify([&notifyCalled]() { notifyCalled = true; });

    nlohmann::json updateQuery;
    updateQuery["query"]["term"]["wazuh.agent.id"] = "001";
    updateQuery["script"]["source"] = "ctx._source.host.os = params.os";

    try
    {
        connector.executeUpdateByQuery({"wazuh-states-vulnerabilities"}, updateQuery);
        FAIL() << "executeUpdateByQuery should have thrown";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_STREQ(e.what(), "Update by query failed (status 500): Server error - Internal server error");
        EXPECT_EQ(e.statusCode(), 500);
    }
    EXPECT_EQ(logs.countAtLevel(Log::LOGLEVEL_WARNING, "Update by query failed: Server error, status code: 500"), 1U);
    EXPECT_FALSE(logs.containsAtLevel(Log::LOGLEVEL_DEBUG_VERBOSE, "Update by query failed"));

    // A real failure still drops them: only the missing-index no-op keeps the callbacks.
    connector.invokePendingCallbacks();
    EXPECT_FALSE(notifyCalled) << "a failed update must not notify the session as if it had been applied";
}

// CA-E4-3: a 404 that is NOT a missing index (no index_not_found_exception in the body) still warns: the
// debug level is keyed on the body, not on the status alone.
TEST_F(IndexerConnectorSyncTest, ExecuteUpdateByQueryPlainNotFoundWarnsAndThrows)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(
            Invoke([](auto, auto postParams, auto) { answerPostError(postParams, "Client error", 404, "Not Found"); }));

    nlohmann::json updateQuery;
    updateQuery["query"]["term"]["wazuh.agent.id"] = "001";
    updateQuery["script"]["source"] = "ctx._source.host.os = params.os";

    try
    {
        connector.executeUpdateByQuery({"wazuh-states-vulnerabilities"}, updateQuery);
        FAIL() << "executeUpdateByQuery should have thrown";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_STREQ(e.what(), "Update by query failed (status 404): Client error - Not Found");
        EXPECT_EQ(e.statusCode(), 404);
    }
    EXPECT_EQ(logs.countAtLevel(Log::LOGLEVEL_WARNING, "Update by query failed: Client error, status code: 404"), 1U);
    EXPECT_FALSE(logs.containsAtLevel(Log::LOGLEVEL_DEBUG_VERBOSE, "Update by query failed"));
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryError429TooManyRequestsWithRetry)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int callCount = 0;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillOnce(Invoke(
            [&callCount](RequestParamsVariant /*requestParams*/,
                         auto postParams,
                         const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Too many requests", 429, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Too many requests", 429, "");
                }
            }))
        .WillOnce(Invoke(
            [&callCount](RequestParamsVariant /*requestParams*/,
                         auto postParams,
                         const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                nlohmann::json response;
                response["hits"]["total"]["value"] = 0;
                response["hits"]["hits"] = nlohmann::json::array();
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response.dump());
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(response.dump());
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json searchQuery;
    searchQuery["query"]["term"]["wazuh.agent.id"] = "001";

    const auto result = connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);

    EXPECT_EQ(callCount, 2) << "Should have made exactly 2 calls (1 initial 429 + 1 successful retry)";
    EXPECT_EQ(result["hits"]["total"]["value"], 0);
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryEmptyResults)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Setup expectations for empty search results
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [](auto /*requestParams*/, const auto& postParams, auto /*configParams*/)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    nlohmann::json response;
                    response["hits"]["total"]["value"] = 0;
                    response["hits"]["hits"] = nlohmann::json::array();
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response.dump());
                }
            }));

    nlohmann::json searchQuery;
    searchQuery["query"]["term"]["wazuh.agent.id"] = "999";

    nlohmann::json result = connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);

    // Verify response structure with no results
    EXPECT_TRUE(result.contains("hits"));
    EXPECT_EQ(result["hits"]["total"]["value"], 0);
    EXPECT_EQ(result["hits"]["hits"].size(), 0);
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryWithPaginationEmptyResults)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [](auto, const auto& postParams, auto)
            {
                std::string mockResponse = R"({"took":1,"hits":{"total":{"value":0}}})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(mockResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(mockResponse));
                }
            }));

    nlohmann::json query;
    query["size"] = 1000;
    query["query"]["term"]["package.name"] = "test-package";

    // Execute with callback (required by new signature)
    EXPECT_NO_THROW(connector.executeSearchQueryWithPagination("test-index", query, [](const nlohmann::json&) {}));
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryWithPaginationWithCallbackTwoPages)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    int callbackCount = 0;
    int postCallCount = 0;
    std::vector<std::string> postedUrls;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillOnce(Invoke(
            [&postCallCount, &postedUrls](auto requestParams, const auto& postParams, auto)
            {
                postCallCount++;
                std::visit([&postedUrls](const auto& params) { postedUrls.push_back(params.url.url()); },
                           requestParams);
                // First page with data, hits has an ID and sort field for pagination
                // NOTE: Returns 1 hit.
                std::string mockResponse =
                    R"({"took":1,"hits":{"total":{"value":2},"hits":[{"_id":"1","sort":["1"]}]}})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(mockResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(mockResponse));
                }
            }))
        .WillOnce(Invoke(
            [&postCallCount, &postedUrls](auto requestParams, const auto& postParams, auto)
            {
                postCallCount++;
                std::visit([&postedUrls](const auto& params) { postedUrls.push_back(params.url.url()); },
                           requestParams);
                // Second page empty, hits is empty
                std::string mockResponse = R"({"took":1,"hits":{"total":{"value":0},"hits":[]}})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(mockResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(mockResponse));
                }
            }));

    nlohmann::json query;
    query["size"] = 1;
    query["query"]["term"]["package.name"] = "test-package";
    query["sort"][0]["_id"] = "asc";

    auto callback = [&callbackCount](const nlohmann::json& response)
    {
        callbackCount++;
    };

    EXPECT_NO_THROW(connector.executeSearchQueryWithPagination("test-index", query, callback));

    EXPECT_EQ(postCallCount, 2) << "Should have made 2 POST requests (2 pages)";
    ASSERT_EQ(postedUrls.size(), 2U);
    EXPECT_EQ(postedUrls[0], "mockserver:9200/test-index/_search?allow_partial_search_results=false");
    EXPECT_EQ(postedUrls[1], "mockserver:9200/test-index/_search?allow_partial_search_results=false");
    EXPECT_EQ(callbackCount, 2) << "Callback should have been invoked 2 times (first page + empty page)";
}

// ==================== Document-Level Bulk Response Validation Tests ====================

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationAllSuccess)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Simulate successful bulk response with no errors
                std::string successResponse = R"({
                    "took": 10,
                    "errors": false,
                    "items": [
                        {"index": {"_id": "1", "status": 200}},
                        {"index": {"_id": "2", "status": 201}},
                        {"delete": {"_id": "3", "status": 200}}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(successResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(successResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");
    connector.bulkIndex("2", "test-index", R"({"field":"value2"})");
    connector.bulkDelete("3", "test-index");

    EXPECT_NO_THROW(connector.flush());
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationVersionConflictAccepted)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Simulate bulk response with version conflict (same version already indexed)
                std::string versionConflictResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"index": {"_id": "1", "status": 200}},
                        {"index": {
                            "_id": "2",
                            "status": 409,
                            "error": {
                                "type": "version_conflict_engine_exception",
                                "reason": "[2]: version conflict, current version [5] is higher or equal to the one provided [5]"
                            }
                        }},
                        {"index": {"_id": "3", "status": 200}}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(versionConflictResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(std::move(versionConflictResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");
    connector.bulkIndex("2", "test-index", R"({"field":"value2"})");
    connector.bulkIndex("3", "test-index", R"({"field":"value3"})");

    // Should not throw - an index item's version conflict is acceptable
    EXPECT_NO_THROW(connector.flush());
    EXPECT_TRUE(postCalled);
}

/// A versioned bulkIndex is a scripted `update`. The update API reads the document, runs the script and
/// writes with the document's seq_no as a condition, so a concurrent write to the same document (the group or
/// metadata _update_by_query) makes the item answer 409 and drops its data. Without `retry_on_conflict` OpenSearch
/// does not re-read and retry. The action line has to carry it.
TEST_F(IndexerConnectorSyncTest, ScriptedUpdateActionCarriesRetryOnConflict)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})", "5");
    connector.flush();

    ASSERT_EQ(receivedData.size(), 1u);
    const auto& body = receivedData.front();
    const auto actionLine = nlohmann::json::parse(body.substr(0, body.find('\n')));
    ASSERT_TRUE(actionLine.contains("update")) << "a versioned bulkIndex is expected to be a scripted update";
    ASSERT_TRUE(actionLine["update"].contains("retry_on_conflict"))
        << "the update action has no retry_on_conflict, so a concurrent write loses this document's data: "
        << actionLine.dump();
    EXPECT_GT(actionLine["update"]["retry_on_conflict"].get<int>(), 0);
}

/// For an `index` action with external versioning a 409 means "this version is already stored" and is safe
/// to accept (BulkResponseValidationVersionConflictAccepted). For a scripted `update` item the same 409 means the
/// write was REJECTED and this item's data is NOT stored. Once the retries are exhausted it must fail the flush so
/// the agent is not told `200` and sends the change again.
TEST_F(IndexerConnectorSyncTest, BulkResponseUpdateItemVersionConflictIsAFailure)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                // The shape OpenSearch returns when a concurrent write moved the document under a scripted update.
                std::string conflictResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"update": {"_id": "1", "status": 200, "result": "updated"}},
                        {"update": {
                            "_id": "2",
                            "status": 409,
                            "error": {
                                "type": "version_conflict_engine_exception",
                                "reason": "[2]: version conflict, required seqNo [7], primary term [1]. current document has seqNo [8] and primary term [1]"
                            }
                        }}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(conflictResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(conflictResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})", "5");
    connector.bulkIndex("2", "test-index", R"({"field":"value2"})", "5");

    EXPECT_THROW(connector.flush(), IndexerConnectorException)
        << "a 409 on a scripted update item means its data was NOT stored, it cannot be counted as success";
}

/// The 409 rule is decided per item operation, not per response: an `index` 409 next to an `update` 200 in the
/// same bulk answer is still the accepted "already applied" conflict and must not fail the flush.
TEST_F(IndexerConnectorSyncTest, BulkResponseIndexVersionConflictNextToAnUpdateIsStillAccepted)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                std::string mixedResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"update": {"_id": "1", "status": 200, "result": "updated"}},
                        {"index": {
                            "_id": "2",
                            "status": 409,
                            "error": {
                                "type": "version_conflict_engine_exception",
                                "reason": "[2]: version conflict, current version [5] is higher or equal to the one provided [5]"
                            }
                        }}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(mixedResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(mixedResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})", "5");
    connector.bulkIndex("2", "test-index", R"({"field":"value2"})");

    EXPECT_NO_THROW(connector.flush()) << "an index 409 is accepted even when the same response carries update items";
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationRealFailure)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Simulate bulk response with real indexing failure (e.g., 400 bad request)
                std::string failureResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"index": {"_id": "1", "status": 200}},
                        {"index": {
                            "_id": "2",
                            "status": 400,
                            "error": {
                                "type": "mapper_parsing_exception",
                                "reason": "failed to parse field [timestamp] of type [date]"
                            }
                        }},
                        {"index": {"_id": "3", "status": 200}}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(failureResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(failureResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");
    connector.bulkIndex("2", "test-index", R"({"timestamp":"invalid"})");
    connector.bulkIndex("3", "test-index", R"({"field":"value3"})");

    // Should throw - real indexing failure
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationMixedOperations)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Simulate bulk response with mixed operations and version conflicts
                std::string mixedResponse = R"({
                    "took": 15,
                    "errors": true,
                    "items": [
                        {"index": {"_id": "1", "status": 201}},
                        {"delete": {"_id": "2", "status": 200}},
                        {"index": {
                            "_id": "3",
                            "status": 409,
                            "error": {
                                "type": "version_conflict_engine_exception",
                                "reason": "[3]: version conflict, current version [3] is higher or equal to the one provided [3]"
                            }
                        }},
                        {"index": {"_id": "4", "status": 200}},
                        {"delete": {
                            "_id": "5",
                            "status": 409,
                            "error": {
                                "type": "version_conflict_engine_exception",
                                "reason": "version conflict on delete"
                            }
                        }}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(mixedResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(mixedResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})", "1");
    connector.bulkDelete("2", "test-index");
    connector.bulkIndex("3", "test-index", R"({"field":"value3"})", "3");
    connector.bulkIndex("4", "test-index", R"({"field":"value4"})", "4");
    connector.bulkDelete("5", "test-index");

    // Should not throw - all are either success or acceptable version conflicts
    EXPECT_NO_THROW(connector.flush());
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationVersionConflictWithoutErrorType)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Simulate version conflict without proper error details - should be treated as failure
                std::string badConflictResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"index": {"_id": "1", "status": 200}},
                        {"index": {
                            "_id": "2",
                            "status": 409,
                            "error": "Some generic error string"
                        }}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(badConflictResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(std::move(badConflictResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");
    connector.bulkIndex("2", "test-index", R"({"field":"value2"})");

    // Should throw - version conflict without proper error type
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationMultipleRealFailures)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Simulate multiple real failures
                std::string multiFailureResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"index": {"_id": "1", "status": 200}},
                        {"index": {
                            "_id": "2",
                            "status": 400,
                            "error": {
                                "type": "mapper_parsing_exception",
                                "reason": "failed to parse"
                            }
                        }},
                        {"index": {
                            "_id": "3",
                            "status": 500,
                            "error": {
                                "type": "internal_error",
                                "reason": "internal server error"
                            }
                        }}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(multiFailureResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(std::move(multiFailureResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");
    connector.bulkIndex("2", "test-index", R"({"bad":"data"})");
    connector.bulkIndex("3", "test-index", R"({"field":"value3"})");

    // Should throw - multiple real failures
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationMissingErrorsFieldFails)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // A real _bulk 200 always carries 'errors'; a body without it confirms nothing.
                std::string noErrorsFieldResponse = R"({
                    "took": 10,
                    "items": [
                        {"index": {"_id": "1", "status": 200}}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(noErrorsFieldResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(std::move(noErrorsFieldResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");

    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationErrorsTrueButMissingItems)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // errors=true but no 'items' array - should fail
                std::string missingItemsResponse = R"({
                    "took": 10,
                    "errors": true
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(missingItemsResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(std::move(missingItemsResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");

    // Should throw - errors=true but items array missing
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationEmptyItem)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Empty item in items array
                std::string emptyItemResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"index": {"_id": "1", "status": 200}},
                        {},
                        {"index": {"_id": "3", "status": 200}}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(emptyItemResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(emptyItemResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");
    connector.bulkIndex("2", "test-index", R"({"field":"value2"})");
    connector.bulkIndex("3", "test-index", R"({"field":"value3"})");

    // Should throw - empty item counts as failure
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationItemMissingStatus)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Item missing 'status' field
                std::string missingStatusResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"index": {"_id": "1", "status": 200}},
                        {"index": {"_id": "2"}},
                        {"index": {"_id": "3", "status": 200}}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(missingStatusResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(std::move(missingStatusResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");
    connector.bulkIndex("2", "test-index", R"({"field":"value2"})");
    connector.bulkIndex("3", "test-index", R"({"field":"value3"})");

    // Should throw - item missing status field
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationInvalidJSON)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Invalid JSON - should trigger parse exception
                std::string invalidJSON = R"({"took": 10, "errors": false, invalid json})";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(invalidJSON);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(invalidJSON));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");

    // Should throw - invalid JSON triggers parse exception
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationErrorAsString)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Error as simple string instead of object
                std::string errorStringResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"index": {
                            "_id": "1",
                            "status": 500,
                            "error": "Internal server error"
                        }}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(errorStringResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(std::move(errorStringResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");

    // Should throw - error as string still counts as failure
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

// ==================== Additional Tests for Coverage Improvement ====================

// Tests for scopeLock()
TEST_F(IndexerConnectorSyncTest, ScopeLockCanBeLocked)
{
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest);

    // Test that we can acquire a scope lock
    {
        auto lock = connector.scopeLock();
        EXPECT_TRUE(lock.owns_lock());
    }

    // Test that we can acquire it again after releasing
    {
        auto lock = connector.scopeLock();
        EXPECT_TRUE(lock.owns_lock());
    }
}

TEST_F(IndexerConnectorSyncTest, ScopeLockPreventsRaceConditions)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    std::atomic<int> counter {0};

    auto incrementWithLock = [&connector, &counter]()
    {
        for (int i = 0; i < 100; ++i)
        {
            auto lock = connector.scopeLock();
            counter++;
        }
    };

    std::thread t1(incrementWithLock);
    std::thread t2(incrementWithLock);

    t1.join();
    t2.join();

    EXPECT_EQ(counter, 200);
}

// Tests for isAvailable()
TEST_F(IndexerConnectorSyncTest, IsAvailableReturnsTrueWhenSelectorAvailable)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, isAvailable()).WillOnce(Return(true));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_TRUE(connector.isAvailable());
}

TEST_F(IndexerConnectorSyncTest, IsAvailableReturnsFalseWhenSelectorUnavailable)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, isAvailable()).WillOnce(Return(false));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_FALSE(connector.isAvailable());
}

// Tests for Multiple CA Certificates
TEST_F(IndexerConnectorSyncTest, ConstructorWithSingleCACertificate)
{
    std::string caFile = "/tmp/ca1_test.pem";

    // Create test SSL file
    std::ofstream(caFile) << "-----BEGIN CERTIFICATE-----\ntest ca cert\n-----END CERTIFICATE-----";

    config["ssl"]["certificate_authorities"] = nlohmann::json::array({caFile});

    EXPECT_NO_THROW({ IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest); });

    // Cleanup
    std::filesystem::remove(caFile);
}

// Tests for bulkIndex edge cases
TEST_F(IndexerConnectorSyncTest, BulkIndexWithEmptyIndex)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Empty index should throw
    EXPECT_THROW(connector.bulkIndex("id1", "", R"({"field":"value"})"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, BulkIndexWithEmptyData)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Empty data should not throw but should log a warning
    EXPECT_NO_THROW(connector.bulkIndex("id1", "test-index", ""));
}

TEST_F(IndexerConnectorSyncTest, BulkIndexWithVersionButNoId)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Version without ID should throw
    EXPECT_THROW(connector.bulkIndex("", "test-index", R"({"field":"value"})", "1"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, BulkIndexWithEmptyIdButNoVersion)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Empty ID without version should be allowed (auto-generated ID)
    EXPECT_NO_THROW(connector.bulkIndex("", "test-index", R"({"field":"value"})"));
}

// Tests for executeSearchQueryWithPagination edge cases
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryWithPaginationNoSortField)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int callCount = 0;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [&callCount](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                // Response without sort field - should stop pagination
                std::string response = R"({
                    "hits": {
                        "total": {"value": 1},
                        "hits": [
                            {"_id": "1", "_source": {"field": "value1"}}
                        ]
                    }
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(response));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json query = {{"size", 10}, {"query", {{"match_all", {}}}}};

    int responseCount = 0;
    connector.executeSearchQueryWithPagination(
        "test-index", query, [&responseCount](const nlohmann::json& response) { responseCount++; });

    EXPECT_EQ(callCount, 1);
    EXPECT_EQ(responseCount, 1);
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryWithPaginationSortNotString)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int callCount = 0;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [&callCount](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                // Response with sort field that is not a string - should stop pagination
                std::string response = R"({
                    "hits": {
                        "total": {"value": 1},
                        "hits": [
                            {"_id": "1", "_source": {"field": "value1"}, "sort": [123]}
                        ]
                    }
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(response));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json query = {{"size", 10}, {"query", {{"match_all", {}}}}};

    int responseCount = 0;
    connector.executeSearchQueryWithPagination(
        "test-index", query, [&responseCount](const nlohmann::json& response) { responseCount++; });

    EXPECT_EQ(callCount, 1);
    EXPECT_EQ(responseCount, 1);
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryWithPaginationNoSizeInQuery)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int callCount = 0;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillOnce(Invoke(
            [&callCount](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                std::string response = R"({
                    "hits": {
                        "total": {"value": 2},
                        "hits": [
                            {"_id": "1", "_source": {"field": "value1"}, "sort": ["sort1"]}
                        ]
                    }
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(response));
                }
            }))
        .WillOnce(Invoke(
            [&callCount](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                std::string response = R"({
                    "hits": {
                        "total": {"value": 2},
                        "hits": []
                    }
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(response));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Query without size field
    nlohmann::json query = {{"query", {{"match_all", {}}}}};

    int responseCount = 0;
    connector.executeSearchQueryWithPagination(
        "test-index", query, [&responseCount](const nlohmann::json& response) { responseCount++; });

    EXPECT_EQ(callCount, 2);
    EXPECT_EQ(responseCount, 2);
}

// Tests for flush() edge cases
TEST_F(IndexerConnectorSyncTest, FlushWithNoData)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // Should not call HTTP post if there's no data
    EXPECT_CALL(mockHttpRequest, post(_, _, _)).Times(0);

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Flush without adding any data should not throw
    EXPECT_NO_THROW(connector.flush());
}

// Tests for validateBulkResponse edge cases
TEST_F(IndexerConnectorSyncTest, BulkResponseValidationErrorObjectWithoutReason)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Error as object without reason field
                std::string errorObjectResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"index": {
                            "_id": "1",
                            "status": 500,
                            "error": {
                                "type": "some_error_type"
                            }
                        }}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(errorObjectResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(std::move(errorObjectResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");

    // Should throw - error without reason is still a failure
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

TEST_F(IndexerConnectorSyncTest, BulkResponseValidationVersionConflictWithDifferentType)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;
                // Version conflict with a different error type (not version_conflict_engine_exception)
                std::string versionConflictResponse = R"({
                    "took": 10,
                    "errors": true,
                    "items": [
                        {"index": {
                            "_id": "1",
                            "status": 409,
                            "error": {
                                "type": "some_other_conflict_type",
                                "reason": "Different kind of conflict"
                            }
                        }}
                    ]
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(versionConflictResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(std::move(versionConflictResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");

    // Should throw - version conflict without version_conflict_engine_exception is a failure
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_TRUE(postCalled);
}

// Answers a bulk POST with `body` through whichever postParams variant the connector used.
template<typename PostParams>
static void answerBulkPostSuccess(PostParams& postParams, std::string body)
{
    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
    {
        std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
    }
    else
    {
        std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(body));
    }
}

// A 409 item that validateBulkResponse() accepts.
static constexpr auto ACCEPTABLE_CONFLICT_ITEM = R"({"index": {
    "_id": "present",
    "status": 409,
    "error": {
        "type": "version_conflict_engine_exception",
        "reason": "[present]: version conflict, current version [1] is higher than the one provided [0]"
    }
}})";

// Real response of probe 2 (r2), trimmed to the fields the validator reads: delete not_found + index 200 updated +
// index 409 version conflict.
TEST_F(IndexerConnectorSyncTest, BulkResponseValidationDeleteNotFoundWithVersionConflict)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                answerBulkPostSuccess(postParams, R"({
                    "took": 2,
                    "errors": true,
                    "items": [
                        {"delete": {"_index": "del404-40178-b", "_id": "absent2", "_version": 1,
                                    "result": "not_found", "status": 404}},
                        {"index": {"_index": "del404-40178-b", "_id": "present", "_version": 1,
                                   "result": "updated", "status": 200}},
                        {"index": {
                            "_index": "del404-40178-b",
                            "_id": "present",
                            "status": 409,
                            "error": {
                                "type": "version_conflict_engine_exception",
                                "reason": "[present]: version conflict, current version [1] is higher than the one provided [0]",
                                "index": "del404-40178-b",
                                "shard": "0"
                            }
                        }}
                    ]
                })");
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkDelete("absent2", "test-index");
    connector.bulkIndex("present", "test-index", R"({"f":"a"})", "1");
    connector.bulkIndex("present", "test-index", R"({"f":"b"})", "0");

    EXPECT_NO_THROW(connector.flush());
    EXPECT_FALSE(logs.contains("Indexing failure"));
    EXPECT_FALSE(logs.containsAtLevel(Log::LOGLEVEL_WARNING, "Bulk operation summary"));
    EXPECT_TRUE(
        logs.containsAtLevel(Log::LOGLEVEL_DEBUG_VERBOSE, "1 acceptable version conflicts, 1 already-absent deletes"));
    EXPECT_TRUE(logs.containsAtLevel(Log::LOGLEVEL_DEBUG_VERBOSE,
                                     "Delete of document 'absent2' answered 404 not_found: already absent"));
}

// Real response of probe 2 (r1), trimmed to the fields the validator reads: a lone delete not_found, "errors": false.
TEST_F(IndexerConnectorSyncTest, BulkResponseValidationDeleteNotFoundAloneIsSuccess)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                answerBulkPostSuccess(postParams, R"({
                    "took": 1,
                    "errors": false,
                    "items": [
                        {"delete": {"_index": "del404-40178-b", "_id": "absent", "_version": 1,
                                    "result": "not_found", "status": 404}}
                    ]
                })");
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkDelete("absent", "test-index");

    EXPECT_NO_THROW(connector.flush());
    EXPECT_FALSE(logs.contains("Indexing failure"));
}

// Items 2 and 4 of probe 1, trimmed to the fields the validator reads: a delete on a missing index
// (index_not_found_exception) and an index 201.
TEST_F(IndexerConnectorSyncTest, BulkResponseValidationDeleteIndexNotFoundFails)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                answerBulkPostSuccess(postParams, R"({
                    "took": 18,
                    "errors": true,
                    "items": [
                        {"delete": {
                            "_index": "nonexistent-idx-40178",
                            "_id": "x",
                            "status": 404,
                            "error": {
                                "type": "index_not_found_exception",
                                "reason": "no such index [nonexistent-idx-40178]",
                                "index": "nonexistent-idx-40178",
                                "resource.id": "nonexistent-idx-40178",
                                "resource.type": "index_expression",
                                "index_uuid": "_na_"
                            }
                        }},
                        {"index": {"_index": "del404-40178", "_id": "new", "_version": 1,
                                   "result": "created", "status": 201}}
                    ]
                })");
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkDelete("x", "nonexistent-idx-40178");
    connector.bulkIndex("new", "test-index", R"({"f":"a"})");

    try
    {
        connector.flush();
        FAIL() << "a delete on a missing index must fail the flush";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::DocumentRejected);
    }
    EXPECT_TRUE(logs.containsAtLevel(Log::LOGLEVEL_WARNING,
                                     "Indexing failure for delete operation (status 404): no such index ["));
}

// Synthetic: only `delete` items get the not_found exemption.
TEST_F(IndexerConnectorSyncTest, BulkResponseValidationIndexOperationNotFoundFails)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                answerBulkPostSuccess(postParams,
                                      std::string(R"({"took":1,"errors":true,"items":[)") +
                                          R"({"index":{"_id":"x","status":404,"result":"not_found"}},)" +
                                          ACCEPTABLE_CONFLICT_ITEM + "]}");
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("x", "test-index", R"({"f":"a"})");
    connector.bulkIndex("present", "test-index", R"({"f":"b"})");

    try
    {
        connector.flush();
        FAIL() << "an index item answering 404 not_found must fail the flush";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::DocumentRejected);
    }
}

// Synthetic: a delete 404 not_found that carries an `error` element is a failure.
TEST_F(IndexerConnectorSyncTest, BulkResponseValidationDeleteNotFoundWithErrorFails)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                answerBulkPostSuccess(postParams,
                                      std::string(R"({"took":1,"errors":true,"items":[)") +
                                          R"({"delete":{"_id":"x","status":404,"result":"not_found",)" +
                                          R"("error":{"type":"some_error","reason":"x"}}},)" +
                                          ACCEPTABLE_CONFLICT_ITEM + "]}");
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkDelete("x", "test-index");
    connector.bulkIndex("present", "test-index", R"({"f":"b"})");

    try
    {
        connector.flush();
        FAIL() << "a delete 404 not_found with an error element must fail the flush";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::DocumentRejected);
    }
}

// Synthetic: a delete 404 without "result":"not_found" is a failure.
TEST_F(IndexerConnectorSyncTest, BulkResponseValidationDelete404WithoutNotFoundResultFails)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                answerBulkPostSuccess(postParams,
                                      std::string(R"({"took":1,"errors":true,"items":[)") +
                                          R"({"delete":{"_id":"x","status":404}},)" + ACCEPTABLE_CONFLICT_ITEM + "]}");
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkDelete("x", "test-index");
    connector.bulkIndex("present", "test-index", R"({"f":"b"})");

    try
    {
        connector.flush();
        FAIL() << "a delete 404 without result not_found must fail the flush";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::DocumentRejected);
    }
}

// Synthetic: an absent delete (without `_id`, logged as '?') next to a real failure; the summary reports both and the
// delete is not a failure.
TEST_F(IndexerConnectorSyncTest, BulkResponseValidationDeleteNotFoundWithRealFailure)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                answerBulkPostSuccess(postParams, R"({
                    "took": 1,
                    "errors": true,
                    "items": [
                        {"delete": {"result": "not_found", "status": 404}},
                        {"index": {"_id": "y", "status": 500, "error": {"type": "t", "reason": "boom"}}}
                    ]
                })");
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkDelete("x", "test-index");
    connector.bulkIndex("y", "test-index", R"({"f":"a"})");

    try
    {
        connector.flush();
        FAIL() << "a real failure must fail the flush";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::DocumentRejected);
    }
    EXPECT_TRUE(logs.containsAtLevel(Log::LOGLEVEL_WARNING, "1 already-absent deletes, 1 failures"));
    EXPECT_FALSE(logs.contains("Indexing failure for delete"));
    EXPECT_TRUE(logs.containsAtLevel(Log::LOGLEVEL_DEBUG_VERBOSE, "Delete of document '?' answered 404 not_found"));
}

// Synthetic: 413 splits the bulk; every chunk answers a delete not_found plus an acceptable conflict.
TEST_F(IndexerConnectorSyncTest, SplitBulkDeleteNotFoundIsSuccess)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(3)
        .WillRepeatedly(Invoke(
            [&postCount](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                if (++postCount == 1)
                {
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Payload Too Large", 413, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Payload Too Large", 413, "");
                    }
                    return;
                }
                answerBulkPostSuccess(postParams,
                                      std::string(R"({"took":1,"errors":true,"items":[)") +
                                          R"({"delete":{"_id":"x","result":"not_found","status":404}},)" +
                                          ACCEPTABLE_CONFLICT_ITEM + "]}");
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkDelete("a", "test-index");
    connector.bulkDelete("b", "test-index");
    connector.bulkDelete("c", "test-index");

    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(postCount.load(), 3);
}

// Tests for deleteByQuery with 404 response
TEST_F(IndexerConnectorSyncTest, DeleteByQueryWith404Response)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    bool postCalled = false;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&postCalled](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                postCalled = true;

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Index not found", 404, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Index not found", 404, "");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("nonexistent-index", "agent1");

    // Should not throw - 404 is acceptable for deleteByQuery
    EXPECT_NO_THROW(connector.flush());
    EXPECT_TRUE(postCalled);
}

// Tests for registerNotify
TEST_F(IndexerConnectorSyncTest, RegisterNotifyMultipleCallbacks)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int callback1Count = 0;
    int callback2Count = 0;
    int callback3Count = 0;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke([this](auto requestParams, auto postParams, const ConfigurationParameters& configParams)
                         { this->simulateSuccessfulPost(requestParams, postParams, configParams); }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Register multiple callbacks
    connector.registerNotify([&callback1Count]() { callback1Count++; });
    connector.registerNotify([&callback2Count]() { callback2Count++; });
    connector.registerNotify([&callback3Count]() { callback3Count++; });

    // Trigger bulk operation
    connector.bulkIndex("1", "test-index", R"({"field":"value1"})");
    connector.flush();

    // All callbacks should be called once
    EXPECT_EQ(callback1Count, 1);
    EXPECT_EQ(callback2Count, 1);
    EXPECT_EQ(callback3Count, 1);
}

TEST_F(IndexerConnectorSyncTest, RegisterNotifyCallbacksNotCalledOnError)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int callbackCount = 0;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(Invoke(
            [](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Internal Server Error", 500, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onError("Internal Server Error", 500, "");
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Register callback
    connector.registerNotify([&callbackCount]() { callbackCount++; });

    // Trigger bulk operation that will fail - this will throw when buffer fills
    EXPECT_ANY_THROW({
        for (int i = 0; i < 20; ++i)
        {
            std::string id = "id" + std::to_string(i);
            std::string data = R"({"field":"value)" + std::to_string(i) + R"("})";
            connector.bulkIndex(id, "test-index", data);
        }
    });

    // Callback should not be called on error
    EXPECT_EQ(callbackCount, 0);
}

// =============================================================================
// Point In Time (PIT) Tests — Sync
// =============================================================================

TEST_F(IndexerConnectorSyncTest, CreatePointInTimeSuccess)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                std::string pitResponse = R"({
                    "pit_id": "abc123pitid",
                    "creation_time": 1700000000000,
                    "_shards": {"total": 5, "successful": 5, "skipped": 0, "failed": 0}
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(pitResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(pitResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    PointInTime pit = connector.createPointInTime({"wazuh-states-*"}, "5m", true);
    EXPECT_EQ(pit.getPitId(), "abc123pitid");
    EXPECT_EQ(pit.getCreationTime(), 1700000000000ULL);
    EXPECT_EQ(pit.getKeepAlive(), "5m");
}

TEST_F(IndexerConnectorSyncTest, CreatePointInTimeMultipleIndices)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string capturedUrl;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedUrl](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                std::visit([&capturedUrl](auto&& req) { capturedUrl = req.url.url(); }, requestParams);

                std::string pitResponse = R"({"pit_id": "multi_pit", "creation_time": 100})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(pitResponse);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(pitResponse));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    auto pit = connector.createPointInTime({"index-a", "index-b", "index-c"}, "1h");
    EXPECT_EQ(pit.getPitId(), "multi_pit");
    // URL should contain comma-separated indices
    EXPECT_THAT(capturedUrl, HasSubstr("index-a,index-b,index-c"));
    EXPECT_THAT(capturedUrl, HasSubstr("keep_alive=1h"));
    // No expand_wildcards by default
    EXPECT_THAT(capturedUrl, ::testing::Not(HasSubstr("expand_wildcards")));
}

TEST_F(IndexerConnectorSyncTest, CreatePointInTimeWithExpandWildcards)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string capturedUrl;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedUrl](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                std::visit([&capturedUrl](auto&& req) { capturedUrl = req.url.url(); }, requestParams);

                std::string resp = R"({"pit_id": "pit_wc", "creation_time": 200})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(resp);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(resp));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.createPointInTime({"wazuh-*"}, "10m", true);

    EXPECT_THAT(capturedUrl, HasSubstr("expand_wildcards=all"));
}

TEST_F(IndexerConnectorSyncTest, CreatePointInTimeEmptyIndicesThrows)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_THROW(connector.createPointInTime({}, "5m"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, CreatePointInTimeEmptyKeepAliveThrows)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_THROW(connector.createPointInTime({"index"}, ""), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, CreatePointInTimeServerErrorThrows)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onError("Server error", 500, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Server error", 500, "");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    EXPECT_THROW(connector.createPointInTime({"index"}, "5m"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, CreatePointInTimeMissingPitIdThrows)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                // Response missing pit_id
                std::string resp = R"({"creation_time": 100})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(resp);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(resp));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    EXPECT_THROW(connector.createPointInTime({"index"}, "5m"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, DeletePointInTimeSuccess)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string capturedUrl;
    std::string capturedBody;
    EXPECT_CALL(mockHttpRequest, delete_(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedUrl,
             &capturedBody](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                std::visit(
                    [&capturedUrl, &capturedBody](auto&& req)
                    {
                        capturedUrl = req.url.url();
                        if constexpr (std::is_same_v<std::decay_t<decltype(req.data)>, std::string>)
                        {
                            capturedBody = req.data;
                        }
                    },
                    requestParams);

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"succeeded":true,"num_freed":5})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"succeeded":true,"num_freed":5})");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("test_pit_id_123", 1700000000000ULL, "5m");

    EXPECT_NO_THROW(connector.deletePointInTime(pit));
    EXPECT_THAT(capturedUrl, HasSubstr("/_search/point_in_time"));
    auto bodyJson = nlohmann::json::parse(capturedBody);
    EXPECT_EQ(bodyJson["pit_id"], "test_pit_id_123");
}

TEST_F(IndexerConnectorSyncTest, DeletePointInTimeEmptyIdThrows)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    PointInTime pit("", 0, "5m");
    EXPECT_THROW(connector.deletePointInTime(pit), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, DeletePointInTimeServerErrorThrows)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, delete_(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onError("Server error", 500, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Server error", 500, "");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("valid_pit_id", 100, "5m");

    EXPECT_THROW(connector.deletePointInTime(pit), IndexerConnectorException);
}

// =============================================================================
// Search Tests — Sync (PIT-based)
// =============================================================================

TEST_F(IndexerConnectorSyncTest, SearchWithPitSuccess)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string capturedUrl;
    std::string capturedBody;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedUrl,
             &capturedBody](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                std::visit(
                    [&capturedUrl, &capturedBody](auto&& req)
                    {
                        capturedUrl = req.url.url();
                        if constexpr (std::is_same_v<std::decay_t<decltype(req.data)>, std::string>)
                        {
                            capturedBody = req.data;
                        }
                    },
                    requestParams);

                std::string response = R"({
                    "hits": {
                        "total": {"value": 2, "relation": "eq"},
                        "hits": [
                            {"_id": "doc1", "_source": {"field": "value1"}, "sort": [1, "doc1"]},
                            {"_id": "doc2", "_source": {"field": "value2"}, "sort": [2, "doc2"]}
                        ]
                    }
                })";

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(response));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("search_pit_id", 100, "5m");
    nlohmann::json query = {{"match_all", nlohmann::json::object()}};
    nlohmann::json sort = nlohmann::json::array({{{"_shard_doc", "asc"}}});

    auto hits = connector.search(pit, 10, query, sort);

    EXPECT_THAT(capturedUrl, HasSubstr("/_search"));
    auto body = nlohmann::json::parse(capturedBody);
    EXPECT_EQ(body["pit"]["id"], "search_pit_id");
    EXPECT_EQ(body["pit"]["keep_alive"], "5m");
    EXPECT_EQ(body["size"], 10);
    EXPECT_TRUE(body.contains("track_total_hits"));
    EXPECT_TRUE(hits.contains("hits"));
    EXPECT_EQ(hits["hits"].size(), 2);
}

TEST_F(IndexerConnectorSyncTest, SearchWithPitAndSearchAfter)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string capturedBody;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedBody](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                std::visit(
                    [&capturedBody](auto&& req)
                    {
                        if constexpr (std::is_same_v<std::decay_t<decltype(req.data)>, std::string>)
                        {
                            capturedBody = req.data;
                        }
                    },
                    requestParams);

                std::string response = R"({"hits":{"total":{"value":1},"hits":[{"_id":"doc3","sort":[3,"doc3"]}]}})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(response));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("pit_sa", 100, "5m");
    nlohmann::json query = {{"match_all", nlohmann::json::object()}};
    nlohmann::json sort = nlohmann::json::array({{{"_shard_doc", "asc"}}});
    nlohmann::json searchAfter = nlohmann::json::array({2, "doc2"});

    auto hits = connector.search(pit, 10, query, sort, searchAfter);

    auto body = nlohmann::json::parse(capturedBody);
    EXPECT_TRUE(body.contains("search_after"));
    EXPECT_FALSE(body.contains("track_total_hits")); // search_after disables track_total_hits
    EXPECT_EQ(body["search_after"], searchAfter);
}

TEST_F(IndexerConnectorSyncTest, SearchWithPitAndSourceFilter)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string capturedBody;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedBody](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                std::visit(
                    [&capturedBody](auto&& req)
                    {
                        if constexpr (std::is_same_v<std::decay_t<decltype(req.data)>, std::string>)
                        {
                            capturedBody = req.data;
                        }
                    },
                    requestParams);

                std::string response = R"({"hits":{"total":{"value":0},"hits":[]}})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(response));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("pit_src", 100, "5m");
    nlohmann::json query = {{"match_all", nlohmann::json::object()}};
    nlohmann::json sort = nlohmann::json::array({{{"_shard_doc", "asc"}}});
    nlohmann::json source = {{"includes", nlohmann::json::array({"field1"})}, {"excludes", nlohmann::json::array()}};

    connector.search(pit, 5, query, sort, std::nullopt, source);

    auto body = nlohmann::json::parse(capturedBody);
    EXPECT_TRUE(body.contains("_source"));
    EXPECT_EQ(body["_source"]["includes"], nlohmann::json::array({"field1"}));
}

TEST_F(IndexerConnectorSyncTest, SearchWithPitAndSlice)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string capturedBody;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedBody](auto requestParams, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                std::visit(
                    [&capturedBody](auto&& req)
                    {
                        if constexpr (std::is_same_v<std::decay_t<decltype(req.data)>, std::string>)
                        {
                            capturedBody = req.data;
                        }
                    },
                    requestParams);

                std::string response = R"({"hits":{"total":{"value":0},"hits":[]}})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(response));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("pit_slice", 100, "5m");
    nlohmann::json query = {{"match_all", nlohmann::json::object()}};
    nlohmann::json sort = nlohmann::json::array({{{"_shard_doc", "asc"}}});
    nlohmann::json slice = {{"id", 0}, {"max", 4}};

    connector.search(pit, 10, query, sort, std::nullopt, std::nullopt, slice);

    auto body = nlohmann::json::parse(capturedBody);
    EXPECT_TRUE(body.contains("slice"));
    EXPECT_EQ(body["slice"]["id"], 0);
    EXPECT_EQ(body["slice"]["max"], 4);
}

TEST_F(IndexerConnectorSyncTest, SearchWithPitServerErrorThrows)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onError("Search failed", 500, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Search failed", 500, "");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("pit_err", 100, "5m");
    nlohmann::json query = {{"match_all", nlohmann::json::object()}};
    nlohmann::json sort = nlohmann::json::array({{{"_shard_doc", "asc"}}});

    EXPECT_THROW(connector.search(pit, 10, query, sort), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, SearchWithPitError429TooManyRequestsWithRetry)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int callCount = 0;

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillOnce(Invoke(
            [&callCount](RequestParamsVariant /*requestParams*/,
                         auto postParams,
                         const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Too many requests", 429, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Too many requests", 429, "");
                }
            }))
        .WillOnce(Invoke(
            [&callCount](RequestParamsVariant /*requestParams*/,
                         auto postParams,
                         const ConfigurationParameters& /*configParams*/)
            {
                callCount++;
                std::string response = R"({"hits":{"total":{"value":1},"hits":[{"_id":"doc1","sort":[1,"doc1"]}]}})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(response));
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("pit_429", 100, "5m");
    nlohmann::json query = {{"match_all", nlohmann::json::object()}};
    nlohmann::json sort = nlohmann::json::array({{{"_shard_doc", "asc"}}});

    auto hits = connector.search(pit, 10, query, sort);

    EXPECT_EQ(callCount, 2) << "Should have made exactly 2 calls (1 initial 429 + 1 successful retry)";
    EXPECT_EQ(hits["hits"].size(), 1);
}

TEST_F(IndexerConnectorSyncTest, SearchWithPitMissingHitsThrows)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                std::string response = R"({"took":1})"; // No hits field
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(response);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(response));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("pit_nohits", 100, "5m");
    nlohmann::json query = {{"match_all", nlohmann::json::object()}};
    nlohmann::json sort = nlohmann::json::array({{{"_shard_doc", "asc"}}});

    EXPECT_THROW(connector.search(pit, 10, query, sort), IndexerConnectorException);
}

// =============================================================================
// Partial answers — Sync (the indexer is asked to refuse them; its refusals keep their status)
// =============================================================================

namespace
{
    // Trimmed copies of what a two-node indexer answered, healthy or refusing with one data node stopped.
    constexpr auto PIT_CREATION_REFUSED = R"({
        "error": {"root_cause": [], "type": "search_phase_execution_exception", "reason": "",
                  "phase": "create_pit", "grouped": true, "failed_shards": []},
        "status": 503
    })";
    constexpr auto SEARCH_REFUSED_FOR_A_FAILED_SHARD = R"({
        "error": {"root_cause": [{"type": "illegal_state_exception", "reason": "no node found for id: node-b"}],
                  "type": "search_phase_execution_exception", "reason": "Partial shards failure",
                  "phase": "can_match", "grouped": true},
        "status": 500
    })";
    constexpr auto COMPLETE_SEARCH = R"({
        "took": 3, "timed_out": false,
        "_shards": {"total": 2, "successful": 2, "skipped": 0, "failed": 0},
        "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [{"_id": "a1"}]}
    })";

    const nlohmann::json MATCH_ALL = {{"match_all", nlohmann::json::object()}};

    // URL of a mocked request.
    std::string postedUrl(const RequestParamsVariant& requestParams)
    {
        return std::visit([](auto&& request) { return request.url.url(); }, requestParams);
    }

    // Answers a mocked request with a 2xx body.
    void answerBody(const PostRequestParametersVariant& postParams, std::string body)
    {
        if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
        {
            std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
        }
        else
        {
            std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(body));
        }
    }

    // Answers a mocked request with an HTTP error.
    void answerError(const PostRequestParametersVariant& postParams,
                     const std::string& error,
                     long statusCode,
                     const std::string& body = "")
    {
        if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
        {
            std::get<TPostRequestParameters<const std::string&>>(postParams).onError(error, statusCode, body);
        }
        else
        {
            std::get<TPostRequestParameters<std::string&&>>(postParams).onError(error, statusCode, body);
        }
    }

    // Runs a call expected to throw and returns the exception.
    template<typename Call>
    IndexerConnectorException captureException(Call&& call)
    {
        try
        {
            call();
        }
        catch (const IndexerConnectorException& e)
        {
            return e;
        }
        ADD_FAILURE() << "Expected an IndexerConnectorException";
        return IndexerConnectorException("not thrown");
    }
} // namespace

TEST_F(IndexerConnectorSyncTest, CreatePointInTimeRequestsNoPartialResults)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string capturedUrl;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [&capturedUrl](auto requestParams, auto postParams, const ConfigurationParameters&)
            {
                capturedUrl = postedUrl(requestParams);
                answerBody(postParams,
                           R"({"pit_id":"pit","_shards":{"total":2,"successful":2,"skipped":0,"failed":0},)"
                           R"("creation_time":1})");
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    auto pit = connector.createPointInTime({"index-a", "index-b"}, "5m", true);

    EXPECT_EQ(pit.getPitId(), "pit");
    EXPECT_EQ(capturedUrl,
              "mockserver:9200/index-a,index-b/_search/point_in_time?keep_alive=5m&expand_wildcards=all"
              "&allow_partial_pit_creation=false");
}

TEST_F(IndexerConnectorSyncTest, CreatePointInTimeFlagRefusalKeepsStatus)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke([](auto, auto postParams, const ConfigurationParameters&)
                         { answerError(postParams, "Service Unavailable", 503, PIT_CREATION_REFUSED); }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    const auto e = captureException([&connector]() { connector.createPointInTime({"index"}, "5m"); });

    EXPECT_EQ(e.statusCode(), 503);
    EXPECT_EQ(e.category(), IndexerConnectorException::Category::Other);
}

TEST_F(IndexerConnectorSyncTest, SearchWithPitRequestsNoPartialResults)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string capturedUrl;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [&capturedUrl](auto requestParams, auto postParams, const ConfigurationParameters&)
            {
                capturedUrl = postedUrl(requestParams);
                answerBody(postParams, COMPLETE_SEARCH);
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("pit", 100, "5m");

    auto hits = connector.search(pit, 10, MATCH_ALL, nlohmann::json::array());

    EXPECT_EQ(hits["hits"].size(), 1U);
    EXPECT_EQ(capturedUrl, "mockserver:9200/_search?allow_partial_search_results=false");
}

TEST_F(IndexerConnectorSyncTest, SearchWithPitFlagRefusalKeepsStatus)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(
            Invoke([](auto, auto postParams, const ConfigurationParameters&)
                   { answerError(postParams, "Internal Server Error", 500, SEARCH_REFUSED_FOR_A_FAILED_SHARD); }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    PointInTime pit("pit", 100, "5m");

    const auto e =
        captureException([&connector, &pit]() { connector.search(pit, 10, MATCH_ALL, nlohmann::json::array()); });

    EXPECT_EQ(e.statusCode(), 500);
    EXPECT_EQ(e.category(), IndexerConnectorException::Category::Other);
}

// A 503 refusal is retried like any other 503 and, once the budget is spent, keeps its status; a 500
// refusal is not retried.
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryRefusalKeepsStatus)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    for (const long status : {503L, 500L})
    {
        auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
        EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

        NiceMock<MockHTTPRequest> localHttpRequest;
        int postCalls = 0;
        EXPECT_CALL(localHttpRequest, post(_, _, _))
            .WillRepeatedly(Invoke(
                [&postCalls, status](auto, auto postParams, const ConfigurationParameters&)
                {
                    ++postCalls;
                    answerError(postParams, "Server error", status, SEARCH_REFUSED_FOR_A_FAILED_SHARD);
                }));

        IndexerConnectorSyncImplTest connector(config, nullptr, &localHttpRequest, std::move(mockSelector));

        nlohmann::json query;
        query["query"] = MATCH_ALL;

        const auto e = captureException([&connector, &query]() { connector.executeSearchQuery("test-index", query); });

        EXPECT_EQ(e.statusCode(), status);
        if (status == 503)
        {
            EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted);
            EXPECT_EQ(postCalls, 2) << "status " << status;
        }
        else
        {
            EXPECT_EQ(e.category(), IndexerConnectorException::Category::Other);
            EXPECT_EQ(postCalls, 1) << "status " << status;
        }
    }
}

// The exhaustion exception carries the status of the last attempt when it was a 502/503/504.
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryExhaustionKeepsTheLastServerStatus)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    const std::vector<std::pair<std::vector<long>, long>> cases {
        {{502L, 502L}, 502L}, {{504L, 504L}, 504L}, {{502L, 504L}, 504L}, {{504L, 502L}, 502L}};

    for (const auto& [statuses, expectedStatus] : cases)
    {
        auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
        EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

        NiceMock<MockHTTPRequest> localHttpRequest;
        int postCalls = 0;
        EXPECT_CALL(localHttpRequest, post(_, _, _))
            .WillRepeatedly(Invoke(
                [&postCalls, &statuses = statuses](auto, auto postParams, const ConfigurationParameters&)
                {
                    const auto index = std::min(static_cast<std::size_t>(postCalls), statuses.size() - 1);
                    ++postCalls;
                    answerError(postParams, "Server error", statuses[index], R"({"error":"cluster unavailable"})");
                }));

        IndexerConnectorSyncImplTest connector(config, nullptr, &localHttpRequest, std::move(mockSelector));

        nlohmann::json query;
        query["query"] = MATCH_ALL;

        const auto e = captureException([&connector, &query]() { connector.executeSearchQuery("test-index", query); });

        EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted)
            << "last status " << expectedStatus;
        EXPECT_EQ(e.statusCode(), expectedStatus);
        EXPECT_EQ(std::string(e.what()), "Search query retry budget exhausted");
        EXPECT_EQ(postCalls, 2) << "last status " << expectedStatus;
    }
}

// A last attempt answered 429, or with no HTTP response at all, leaves the exhaustion without a status,
// even after a 503.
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryExhaustionAfterA429HasNoStatus)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    for (const long lastStatus : {429L, -1L})
    {
        auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
        EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

        NiceMock<MockHTTPRequest> localHttpRequest;
        int postCalls = 0;
        EXPECT_CALL(localHttpRequest, post(_, _, _))
            .WillRepeatedly(Invoke(
                [&postCalls, lastStatus](auto, auto postParams, const ConfigurationParameters&)
                {
                    if (++postCalls == 1)
                    {
                        answerError(postParams, "Server error", 503, R"({"error":"cluster unavailable"})");
                    }
                    else if (lastStatus == 429L)
                    {
                        answerError(postParams, "Too many requests", lastStatus);
                    }
                    else
                    {
                        answerError(postParams, "Couldn't connect to server", lastStatus);
                    }
                }));

        IndexerConnectorSyncImplTest connector(config, nullptr, &localHttpRequest, std::move(mockSelector));

        nlohmann::json query;
        query["query"] = MATCH_ALL;

        const auto e = captureException([&connector, &query]() { connector.executeSearchQuery("test-index", query); });

        EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted) << "last status " << lastStatus;
        EXPECT_EQ(e.statusCode(), 0) << "last status " << lastStatus;
        EXPECT_EQ(postCalls, 2) << "last status " << lastStatus;
    }
}

TEST_F(IndexerConnectorSyncTest, UpdateByQueryExhaustionKeepsTheLastServerStatus)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    for (const auto& [lastStatus, expectedStatus] : {std::pair<long, long> {502L, 502L},
                                                     std::pair<long, long> {504L, 504L},
                                                     std::pair<long, long> {429L, 0L},
                                                     std::pair<long, long> {-1L, 0L}})
    {
        auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
        EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

        NiceMock<MockHTTPRequest> localHttpRequest;
        int postCalls = 0;
        EXPECT_CALL(localHttpRequest, post(_, _, _))
            .WillRepeatedly(Invoke(
                [&postCalls, lastStatus = lastStatus](auto, auto postParams, auto)
                {
                    const long status = (++postCalls == 1) ? 503L : lastStatus;
                    answerError(postParams, "Server error", status, R"({"error":"cluster unavailable"})");
                }));

        IndexerConnectorSyncImplTest connector(config, nullptr, &localHttpRequest, std::move(mockSelector));

        nlohmann::json updateQuery;
        updateQuery["query"]["term"]["field"] = "value";
        updateQuery["script"]["source"] = "ctx._source.field = params.value";

        const auto e = captureException([&connector, &updateQuery]()
                                        { connector.executeUpdateByQuery({"test-index"}, updateQuery); });

        EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted) << "last status " << lastStatus;
        EXPECT_EQ(e.statusCode(), expectedStatus) << "last status " << lastStatus;
        EXPECT_EQ(std::string(e.what()), "Update by query retry budget exhausted") << "last status " << lastStatus;
        EXPECT_EQ(postCalls, 2) << "last status " << lastStatus;
    }
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryMissingIndexKeepsStatusAndMessage)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string body = R"({"error":{"type":"index_not_found_exception","reason":"no such index [test-index]"},)"
                       R"("status":404})";
    body += std::string(300 - body.size(), ' ');
    ASSERT_EQ(body.size(), 300U);
    ASSERT_NE(body.substr(0, 256).find("index_not_found_exception"), std::string::npos);

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke([&body](auto, auto postParams, const ConfigurationParameters&)
                         { answerError(postParams, "Client error", 404, body); }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json query;
    query["query"] = MATCH_ALL;

    const auto e = captureException([&connector, &query]() { connector.executeSearchQuery("test-index", query); });

    EXPECT_EQ(e.statusCode(), 404);
    EXPECT_EQ(std::string(e.what()), "Search query failed (status 404): Client error - " + body.substr(0, 256));
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryWithPaginationRefusalOnSecondPagePropagates)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int postCalls = 0;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCalls](auto, auto postParams, const ConfigurationParameters&)
            {
                if (++postCalls == 1)
                {
                    answerBody(postParams,
                               R"({"took":1,"hits":{"total":{"value":4},"hits":[)"
                               R"({"_id":"1","sort":["1"]},{"_id":"2","sort":["2"]}]}})");
                }
                else
                {
                    answerError(postParams, "Server error", 503, SEARCH_REFUSED_FOR_A_FAILED_SHARD);
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json query;
    query["size"] = 2;
    query["query"] = MATCH_ALL;
    query["sort"][0]["_id"] = "asc";

    int callbackCount = 0;
    const auto e = captureException(
        [&]()
        {
            connector.executeSearchQueryWithPagination(
                "test-index", query, [&](const nlohmann::json&) { ++callbackCount; });
        });

    EXPECT_EQ(callbackCount, 1);
    EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted);
    EXPECT_EQ(e.statusCode(), 503);
    EXPECT_EQ(postCalls, 3) << "One request for the first page and two for the refused page, within the budget";
}

// =============================================================================
// ExecuteSearchQueryWithPagination edge cases — Sync
// =============================================================================

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryWithPaginationSortArray)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    int pageCount = 0;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                // First page — 2 results with multi-element sort array
                std::string resp = R"({
                    "hits": {
                        "total": {"value": 3},
                        "hits": [
                            {"_id": "d1", "sort": [100, "d1"]},
                            {"_id": "d2", "sort": [200, "d2"]}
                        ]
                    }
                })";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(resp);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(resp));
                }
            }))
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, const ConfigurationParameters& /*configParams*/)
            {
                // Second page — 1 result (less than page size → stops)
                std::string resp = R"({
                    "hits": {
                        "total": {"value": 3},
                        "hits": [
                            {"_id": "d3", "sort": [300, "d3"]}
                        ]
                    }
                })";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(resp);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::move(resp));
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    nlohmann::json query;
    query["size"] = 2;
    query["query"] = {{"match_all", nlohmann::json::object()}};
    query["sort"] = nlohmann::json::array({{{"_shard_doc", "asc"}}, {{"_id", "asc"}}});

    connector.executeSearchQueryWithPagination(
        "test-index", query, [&pageCount](const nlohmann::json& /*response*/) { pageCount++; });

    EXPECT_EQ(pageCount, 2);
}

// =============================================================================
// PTests for the connector-layer `isSafeIndexName` allowlist.
// The connector refuses any index name that is empty or contains characters
// outside [a-zA-Z0-9._*-]. Domain rules (e.g. "starts with wazuh-states-")
// are enforced by callers, not here.
// =============================================================================

TEST_F(IndexerConnectorSyncTest, BulkIndex_RejectsIndexWithSlash)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_THROW(connector.bulkIndex("id1", "wazuh-states-/secret", R"({"a":1})"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, BulkIndex_RejectsIndexWithQuestionMark)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_THROW(connector.bulkIndex("id1", "wazuh-states-?q=1", R"({"a":1})"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, BulkIndex_RejectsIndexWithComma)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_THROW(connector.bulkIndex("id1", "wazuh-states-a,wazuh-states-b", R"({"a":1})"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, BulkIndex_RejectsIndexWithNewline)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_THROW(connector.bulkIndex("id1", "wazuh-states-\nfoo", R"({"a":1})"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, BulkIndex_AcceptsSystemIndexWithDotPrefix)
{
    // Indexes like `.wazuh-cti-consumers` are valid OpenSearch system indices
    // used by other modules (content_manager). They must pass the safety check
    // because they contain only [a-zA-Z0-9._-].
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_NO_THROW(connector.bulkIndex("id1", ".wazuh-cti-consumers", R"({"a":1})"));
}

TEST_F(IndexerConnectorSyncTest, BulkDelete_RejectsIndexWithSlash)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_THROW(connector.bulkDelete("id1", "wazuh-states-/secret"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, DeleteByQuery_RejectsUnsafeIndex_Throws)
{
    // An unsafe index must throw so the caller can't assume the delete was
    // enqueued. The follow-up flush() must not POST anything because nothing
    // was enqueued.
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _)).Times(0);

    EXPECT_THROW(connector.deleteByQuery("wazuh-states-/evil", "001"), IndexerConnectorException);
    connector.flush();
}

TEST_F(IndexerConnectorSyncTest, DeleteByQuery_AcceptsSafeIndex_Enqueues)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    std::string capturedUrl;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedUrl](auto requestParams, auto postParams, auto /*configParams*/)
            {
                std::visit([&capturedUrl](const auto& p) { capturedUrl = p.url.url(); }, requestParams);
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess("{}");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess("{}");
                }
            }));

    connector.deleteByQuery("wazuh-states-vulnerabilities", "001");
    connector.flush();
    EXPECT_THAT(capturedUrl, HasSubstr("/wazuh-states-vulnerabilities/_delete_by_query"));
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQuery_RejectsUnsafeIndex_Throws)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _)).Times(0);
    EXPECT_THROW(connector.executeSearchQuery("wazuh-states-/x", nlohmann::json::object()), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryWithPagination_RejectsUnsafeIndex_Throws)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _)).Times(0);
    EXPECT_THROW(connector.executeSearchQueryWithPagination(
                     "wazuh-states-/x", nlohmann::json::object(), [](const nlohmann::json&) {}),
                 IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, ExecuteUpdateByQuery_FiltersUnsafeEntries)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    std::string capturedUrl;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedUrl](auto requestParams, auto postParams, auto /*configParams*/)
            {
                std::visit([&capturedUrl](const auto& p) { capturedUrl = p.url.url(); }, requestParams);
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"updated":0,"total":0,"failures":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"updated":0,"total":0,"failures":[]})");
                }
            }));

    nlohmann::json q;
    q["query"]["match_all"] = nlohmann::json::object();

    std::vector<std::string> indices = {"wazuh-states-fim-files", "wazuh-states-/evil", "bad name with space"};
    connector.executeUpdateByQuery(indices, q);

    // Only the safe entry should appear in the URL path.
    EXPECT_THAT(capturedUrl, HasSubstr("/wazuh-states-fim-files/_update_by_query"));
    EXPECT_THAT(capturedUrl, ::testing::Not(HasSubstr("/evil")));
    EXPECT_THAT(capturedUrl, ::testing::Not(HasSubstr("bad name")));
}

TEST_F(IndexerConnectorSyncTest, ExecuteUpdateByQuery_AllUnsafe_FiresPendingNotify)
{
    // When all entries are filtered out, the function must still mark
    // m_shouldNotifyAfterBulk=true so that the caller's invokePendingCallbacks
    // can fire the registered notify (this is what kept the agent unlocked
    // after the GroupCheck flow).
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _)).Times(0);

    std::atomic<bool> called {false};
    connector.registerNotify([&called]() { called = true; });

    nlohmann::json q;
    q["query"]["match_all"] = nlohmann::json::object();
    connector.executeUpdateByQuery({"wazuh-states-/x", ""}, q);
    connector.invokePendingCallbacks();

    EXPECT_TRUE(called);
}

TEST_F(IndexerConnectorSyncTest, ExecuteUpdateByQuery_AcceptsAnyValidNameRegardlessOfPrefix)
{
    // The connector no longer enforces the "wazuh-states-" prefix — that domain
    // rule belongs to the inventory_sync_server caller. The connector only refuses
    // injection-unsafe characters. Therefore an arbitrary safe name like
    // "wazuh-other-foo" must be forwarded to the indexer.
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    std::string capturedUrl;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedUrl](auto requestParams, auto postParams, auto /*configParams*/)
            {
                std::visit([&capturedUrl](const auto& p) { capturedUrl = p.url.url(); }, requestParams);
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"updated":0,"total":0,"failures":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"updated":0,"total":0,"failures":[]})");
                }
            }));

    nlohmann::json q;
    q["query"]["match_all"] = nlohmann::json::object();
    connector.executeUpdateByQuery({"wazuh-other-foo"}, q);

    EXPECT_THAT(capturedUrl, HasSubstr("/wazuh-other-foo/_update_by_query"));
}

TEST_F(IndexerConnectorSyncTest, CreatePointInTime_RejectsAnyUnsafeEntry_Throws)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _)).Times(0);
    EXPECT_THROW(connector.createPointInTime({"wazuh-states-x", "wazuh-states-/x"}, "5m"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, CreatePointInTime_AcceptsWildcardIndices)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [](auto /*requestParams*/, auto postParams, auto /*configParams*/)
            {
                const std::string ok = R"({"pit_id":"abc","creation_time":1})";
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(ok);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string(ok));
                }
            }));

    EXPECT_NO_THROW(connector.createPointInTime({"wazuh-states-*"}, "5m"));
}

TEST_F(IndexerConnectorSyncTest, Refresh_RejectsUnsafePattern)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_CALL(mockHttpRequest, post(_, _, _)).Times(0);
    EXPECT_THROW(connector.refresh("wazuh-states-/oh"), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, Refresh_AcceptsWildcard)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    std::string capturedUrl;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke(
            [&capturedUrl](auto requestParams, auto postParams, auto /*configParams*/)
            {
                std::visit([&capturedUrl](const auto& p) { capturedUrl = p.url.url(); }, requestParams);
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess("{}");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess("{}");
                }
            }));

    EXPECT_NO_THROW(connector.refresh("wazuh-states-*"));
    EXPECT_THAT(capturedUrl, HasSubstr("/wazuh-states-*/_refresh"));
}

TEST_F(IndexerConnectorSyncTest, IsSafeIndexName_Allowlist)
{
    // Spot-check the helper directly with a representative set of vectors so
    // the documented allowlist is locked in by a regression test rather than
    // only by indirect API exercising.
    EXPECT_FALSE(isSafeIndexName(""));
    EXPECT_FALSE(isSafeIndexName("wazuh-states-/x"));
    EXPECT_FALSE(isSafeIndexName("wazuh-states-?q=1"));
    EXPECT_FALSE(isSafeIndexName("wazuh-states-#x"));
    EXPECT_FALSE(isSafeIndexName("wazuh-states-a,b"));
    EXPECT_FALSE(isSafeIndexName("wazuh-states- "));
    EXPECT_FALSE(isSafeIndexName("wazuh-states-\nfoo"));
    EXPECT_FALSE(isSafeIndexName("wazuh-states-\"foo\""));
    EXPECT_FALSE(isSafeIndexName("wazuh-states-foo\\bar"));

    EXPECT_TRUE(isSafeIndexName("wazuh-states-vulnerabilities"));
    EXPECT_TRUE(isSafeIndexName("wazuh-states-inventory-system"));
    EXPECT_TRUE(isSafeIndexName("wazuh-states-fim-files"));
    EXPECT_TRUE(isSafeIndexName(".wazuh-cti-consumers"));
    EXPECT_TRUE(isSafeIndexName("wazuh-states-*"));
    EXPECT_TRUE(isSafeIndexName("Idx_With.MixedCase-1.2.3"));
}

// JSON config override tests for max_bulk_size and flush_interval_seconds
TEST_F(IndexerConnectorSyncTest, MaxBulkSizeFromJsonConfigTriggersFlush)
{
    // SmallBulk but setting max_bulk_size=100 in config overrides the 1024-byte threshold to 100 bytes.
    // processBulk() is called synchronously from within bulkIndex() when the size check fires,
    // so callCount increments on the calling thread—no race with the 20s background timer.
    //
    // Size math for bulkIndex("id1", "test_index", R"({"data":"x"})"):
    //   FORMATTED_SIZE(33) + VERSION_SIZE(32) + "test_index"(10) + "id1"(3) + R"({"data":"x"})"(13) = 91
    // First call:  m_bulkData(0) + 91 = 91 <= 100 → no flush, ~60 bytes appended to buffer.
    // Second call: m_bulkData(60) + 91 = 151 > 100 → processBulk() called synchronously.
    config["max_bulk_size"] = 100;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(Invoke([this](auto requestParams, auto postParams, auto configParams)
                               { this->simulateSuccessfulPost(requestParams, postParams, configParams); }));

    // SmallBulk
    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    connector.bulkIndex("id1", "test_index", R"({"data":"x"})");
    EXPECT_EQ(callCount, 0) << "Flush should not occur before the configured size is exceeded";

    connector.bulkIndex("id2", "test_index", R"({"data":"x"})");
    EXPECT_GT(callCount, 0) << "processBulk() was not called when max_bulk_size was exceeded";
}

TEST_F(IndexerConnectorSyncTest, MaxBulkSizeMinValueTriggersFlushOnSecondElement)
{
    // Extreme low value: max_bulk_size=91 is the smallest value where the first element still fits
    // (totalSize check = 91, condition is strictly >, so 91 > 91 is false → element added).
    // The second element's check (60 + 91 = 151 > 91) triggers an immediate synchronous flush.
    config["max_bulk_size"] = 91;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(Invoke([this](auto requestParams, auto postParams, auto configParams)
                               { this->simulateSuccessfulPost(requestParams, postParams, configParams); }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_NO_THROW(connector.bulkIndex("id1", "test_index", R"({"data":"x"})"))
        << "First element should fit at max_bulk_size=91 without triggering processBulk on empty buffer";
    EXPECT_EQ(callCount, 0) << "No flush expected after first element";

    EXPECT_NO_THROW(connector.bulkIndex("id2", "test_index", R"({"data":"x"})"))
        << "Second element should trigger flush without throwing";
    EXPECT_GT(callCount, 0) << "Flush should have been triggered by second element";
}

TEST_F(IndexerConnectorSyncTest, MaxBulkSizeDefaultUsedWhenAbsentFromJsonConfig)
{
    // No max_bulk_size in JSON config. SmallBulk's template default is MaxBulkSize=1024 bytes
    // Two small elements whose total size check (~151 bytes) is below 1024 must NOT trigger a flush.
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // SmallBulk
    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    connector.bulkIndex("id1", "test_index", R"({"data":"x"})");
    connector.bulkIndex("id2", "test_index", R"({"data":"x"})");

    EXPECT_EQ(callCount, 0) << "No flush should occur: total ~151 bytes is below the 1024-byte template default";
}

TEST_F(IndexerConnectorSyncTest, FlushIntervalSecondsFromJsonConfigTimerFires)
{
    // Verify that flush_interval_seconds from JSON config actually drives the background timer.
    // Pushing one small element (well below the 10 MB size threshold) means only the timer
    // can cause a flush.
    config["flush_interval_seconds"] = 1;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> timerFlushCount {0};

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(Invoke(
            [&timerFlushCount](auto, auto postParams, auto)
            {
                timerFlushCount++;

                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(R"({"took":1,"errors":false,"items":[]})");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"data":"timer-test"})");
    }

    // 2s is enough for the 1s timer.
    std::this_thread::sleep_for(std::chrono::seconds(2));

    EXPECT_GT(timerFlushCount.load(), 0) << "Expected 1s timer (from JSON flush_interval_seconds) to fire within 2s";
}

TEST_F(IndexerConnectorSyncTest, FlushIntervalTimerDoesNotFlushWhenNoData)
{
    // When the periodic timer fires but the buffer is empty, processBulk() must NOT be called.
    config["flush_interval_seconds"] = 1;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    // Let the timer fire at least once with no data in the buffer.
    std::this_thread::sleep_for(std::chrono::seconds(2));

    EXPECT_EQ(callCount, 0) << "No HTTP post should be made when the timer fires on an empty buffer";
}

namespace
{
    /// Threads alive in this process, from /proc/self/task. std::thread's constructor returns
    /// only after the native thread exists, so the count is deterministic -- no sleeps.
    std::size_t liveThreadCount()
    {
        std::size_t count = 0;
        for ([[maybe_unused]] const auto& entry : std::filesystem::directory_iterator("/proc/self/task"))
        {
            ++count;
        }
        return count;
    }

    /// liveThreadCount() once it settles. A joined thread's tid can linger in /proc/self/task for a
    /// moment after join() returns, so counts taken after a join or a destructor must wait for it.
    /// Without `expected` (baseline): polls every 10ms until 5 consecutive equal reads (or the deadline)
    /// and returns the MINIMUM seen -- a leftover tid can only disappear, never appear.
    /// With `expected`: polls until it reads `expected` or the deadline passes, and returns the last read.
    /// Limit: this asserts "the thread ends", not "the thread was joined" -- a detach with the stop
    /// signalled is indistinguishable.
    std::size_t waitForStableThreadCount(std::size_t expected = std::string::npos,
                                         std::chrono::milliseconds deadline = std::chrono::seconds(2))
    {
        constexpr std::size_t QUIET_READS = 5;
        constexpr auto POLL = std::chrono::milliseconds(10);
        const auto until = std::chrono::steady_clock::now() + deadline;

        auto last = liveThreadCount();
        if (expected != std::string::npos)
        {
            while (last != expected && std::chrono::steady_clock::now() < until)
            {
                std::this_thread::sleep_for(POLL);
                last = liveThreadCount();
            }
            return last;
        }

        auto minimum = last;
        std::size_t equalReads = 1;
        while (equalReads < QUIET_READS && std::chrono::steady_clock::now() < until)
        {
            std::this_thread::sleep_for(POLL);
            const auto current = liveThreadCount();
            equalReads = current == last ? equalReads + 1 : 1;
            last = current;
            minimum = std::min(minimum, current);
        }
        return minimum;
    }
} // namespace

/// flush_interval_seconds = 0 means the CALLER owns every flush: no background thread exists,
/// and staged data waits for an explicit flush() instead of racing a timer.
TEST_F(IndexerConnectorSyncTest, ZeroFlushIntervalStartsNoBackgroundThread)
{
    config["flush_interval_seconds"] = 0;

    const auto baseline = waitForStableThreadCount();
    {
        IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest);
        EXPECT_EQ(baseline, liveThreadCount()) << "a zero interval must not start a flush thread";

        // The caller-owned flush still works.
        {
            auto lock = connector.scopeLock();
            connector.bulkIndex("id1", "index1", R"({"field":"value1"})");
        }
        connector.flush();
    }
    EXPECT_EQ(waitForStableThreadCount(baseline), baseline) << "destruction must not leak a thread either";
    EXPECT_EQ(callCount, 1) << "the explicit flush must have posted the staged document";
}

/**
 * A caller that staged data and then flushed must NEVER be told the flush succeeded unless it
 * did. With flush_interval_seconds = 0 the caller is the ONLY flusher, so a failure cannot be
 * consumed behind its back by a background thread with nobody to report to. The test asserts the
 * contract, not the mechanism: nothing may POST before the caller flushes, and the failure must
 * reach the caller.
 */
TEST_F(IndexerConnectorSyncTest, TimerFlushFailureIsReportedToTheOwningCaller)
{
    config["flush_interval_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // Every attempt fails with a clearing error: the kind a background flush would swallow.
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [this](auto, auto postParams, ConfigurationParameters)
            {
                this->callCount++;
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Internal Server Error", 500, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onError("Internal Server Error", 500, "");
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "index1", R"({"field":"value1"})");
    }

    // A bounded quiet window: nobody but the owner may flush the staged batch.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    ASSERT_EQ(callCount, 0) << "a background thread flushed the caller's staged batch";

    // The owner flushes; the failure must reach it -- never a clean return over lost data.
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_GE(callCount, 1);
}

/// The counting companion of the test above: a non-zero interval starts exactly one flush thread,
/// which pins that liveThreadCount() can tell the two configurations apart.
TEST_F(IndexerConnectorSyncTest, NonZeroFlushIntervalStartsTheBackgroundThread)
{
    const auto baseline = waitForStableThreadCount();
    {
        IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest); // default interval
        EXPECT_EQ(baseline + 1, liveThreadCount()) << "a non-zero interval must start one flush thread";
    }
    // Asserts the flush thread ends after destruction (see waitForStableThreadCount's limit).
    EXPECT_EQ(waitForStableThreadCount(baseline), baseline) << "the destructor must stop the flush thread";
}

// Empty-buffer guard tests
TEST_F(IndexerConnectorSyncTest, BulkIndexOnEmptyBufferDoesNotThrowWhenSingleDocExceedsMaxBulkSize)
{
    // max_bulk_size=1 forces totalSize > m_maxBulkSize on every call.
    config["max_bulk_size"] = 1;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_NO_THROW(connector.bulkIndex("id1", "test_index", R"({"data":"x"})"))
        << "First bulkIndex must not throw when totalSize > max_bulk_size on an empty buffer";
    EXPECT_EQ(callCount, 0) << "Empty-buffer guard must suppress the flush on the first call";
}

TEST_F(IndexerConnectorSyncTest, BulkIndexFlushesPreviousBufferWhenMaxBulkSizeIsTiny)
{
    // With max_bulk_size=1, every call after the first sees a non-empty buffer
    // and totalSize > 1, so the guard does NOT inhibit flushing.
    config["max_bulk_size"] = 1;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(2))
        .WillRepeatedly(Invoke([this](auto requestParams, auto postParams, auto configParams)
                               { this->simulateSuccessfulPost(requestParams, postParams, configParams); }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_NO_THROW(connector.bulkIndex("id1", "test_index", R"({"data":"x"})"));
    EXPECT_EQ(callCount, 0) << "First call: empty buffer, no flush expected";

    EXPECT_NO_THROW(connector.bulkIndex("id2", "test_index", R"({"data":"x"})"));
    EXPECT_EQ(callCount, 1) << "Second call must flush the previously buffered element";

    EXPECT_NO_THROW(connector.bulkIndex("id3", "test_index", R"({"data":"x"})"));
    EXPECT_EQ(callCount, 2) << "Third call must flush the second element";
}

TEST_F(IndexerConnectorSyncTest, BulkDeleteOnEmptyBufferDoesNotThrowWhenSingleDocExceedsMaxBulkSize)
{
    // Symmetric to BulkIndexOnEmptyBufferDoesNotThrow… but for the delete path,
    // which has its own size guard using DELETE_FORMATTED_LENGTH as overhead.
    config["max_bulk_size"] = 1;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_NO_THROW(connector.bulkDelete("id1", "test_index"))
        << "First bulkDelete must not throw when totalSize > max_bulk_size on an empty buffer";
    EXPECT_EQ(callCount, 0) << "Empty-buffer guard must suppress the flush on the first delete";
}

TEST_F(IndexerConnectorSyncTest, BulkDeleteFlushesPreviousBufferWhenMaxBulkSizeIsTiny)
{
    // Symmetric to BulkIndexFlushesPreviousBufferWhenMaxBulkSizeIsTiny for the
    // delete path.
    config["max_bulk_size"] = 1;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(2))
        .WillRepeatedly(Invoke([this](auto requestParams, auto postParams, auto configParams)
                               { this->simulateSuccessfulPost(requestParams, postParams, configParams); }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_NO_THROW(connector.bulkDelete("id1", "test_index"));
    EXPECT_EQ(callCount, 0) << "First call: empty buffer, no flush expected";

    EXPECT_NO_THROW(connector.bulkDelete("id2", "test_index"));
    EXPECT_EQ(callCount, 1) << "Second delete must flush the previously buffered delete";

    EXPECT_NO_THROW(connector.bulkDelete("id3", "test_index"));
    EXPECT_EQ(callCount, 2) << "Third delete must flush the second delete";
}

TEST_F(IndexerConnectorSyncTest, MixedBulkIndexAndDeleteRespectEmptyBufferGuard)
{
    // Proves the guard and the size check share buffer state across both entry points
    config["max_bulk_size"] = 1;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(Invoke([this](auto requestParams, auto postParams, auto configParams)
                               { this->simulateSuccessfulPost(requestParams, postParams, configParams); }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_NO_THROW(connector.bulkDelete("id1", "test_index"));
    EXPECT_EQ(callCount, 0) << "Empty buffer + bulkDelete: guard suppresses flush";

    EXPECT_NO_THROW(connector.bulkIndex("id2", "test_index", R"({"data":"x"})"));
    EXPECT_EQ(callCount, 1) << "bulkIndex must flush the previously buffered bulkDelete";
}

// ============================================================================
// Concurrency: many threads staging and flushing against ONE connector. The
// oracle is conservation, not survival: every staged document must arrive in a
// well-formed _bulk frame exactly once -- no loss, no duplicate, no torn frame.
// ============================================================================

namespace
{
    /// Thread-safe capture of every _bulk body a mocked post() saw.
    class BulkBodyRecorder final
    {
    public:
        void record(const RequestParamsVariant& requestParams)
        {
            std::string body;
            if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
            {
                body = std::get<TRequestParameters<std::string>>(requestParams).data;
            }
            else if (std::holds_alternative<TRequestParameters<std::string_view>>(requestParams))
            {
                body = std::string {std::get<TRequestParameters<std::string_view>>(requestParams).data};
            }
            else
            {
                body = std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
            }
            std::lock_guard lock {m_mutex};
            m_bodies.push_back(std::move(body));
        }

        size_t bodyCount() const
        {
            std::lock_guard lock {m_mutex};
            return m_bodies.size();
        }

        /// Every "_id" across all recorded bodies, with multiplicity. Fails the running test on
        /// any torn frame: an unparsable line, an action line without its document line, an
        /// orphan document line, or a body without its final newline.
        std::multiset<std::string> deliveredIds() const
        {
            std::multiset<std::string> ids;
            std::lock_guard lock {m_mutex};
            for (const auto& body : m_bodies)
            {
                EXPECT_FALSE(body.empty()) << "an empty _bulk body was posted";
                if (!body.empty())
                {
                    EXPECT_EQ(body.back(), '\n') << "torn frame: body not newline-terminated";
                }
                bool expectDocLine = false;
                std::istringstream stream {body};
                std::string line;
                while (std::getline(stream, line))
                {
                    const auto parsed = nlohmann::json::parse(line, nullptr, false);
                    EXPECT_FALSE(parsed.is_discarded()) << "torn frame, unparsable line: " << line;
                    if (parsed.is_discarded())
                    {
                        continue;
                    }
                    if (expectDocLine)
                    {
                        expectDocLine = false;
                    }
                    else if (parsed.contains("index"))
                    {
                        ids.insert(parsed.at("index").at("_id").get<std::string>());
                        expectDocLine = true;
                    }
                    else if (parsed.contains("delete"))
                    {
                        ids.insert(parsed.at("delete").at("_id").get<std::string>());
                    }
                    else
                    {
                        ADD_FAILURE() << "torn frame, orphan document line: " << line;
                    }
                }
                EXPECT_FALSE(expectDocLine) << "torn frame: action line without its document line";
            }
            return ids;
        }

    private:
        mutable std::mutex m_mutex;
        std::vector<std::string> m_bodies;
    };

    void respondBulkSuccess(const PostRequestParametersVariant& postParams,
                            const std::string& body = R"({"took":1,"errors":false,"items":[]})")
    {
        if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
        {
            std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
        }
        else
        {
            std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string {body});
        }
    }

    void respondBulkError(const PostRequestParametersVariant& postParams, const std::string& error, long statusCode)
    {
        if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
        {
            std::get<TPostRequestParameters<const std::string&>>(postParams).onError(error, statusCode, "");
        }
        else
        {
            std::get<TPostRequestParameters<std::string&&>>(postParams).onError(error, statusCode, "");
        }
    }

    /// Asserts `delivered` holds exactly the ids in `expected`, once each.
    void expectExactlyOnce(const std::multiset<std::string>& delivered, const std::vector<std::string>& expected)
    {
        EXPECT_EQ(delivered.size(), expected.size());
        std::string missing;
        std::string duplicated;
        size_t missingCount = 0;
        size_t duplicatedCount = 0;
        constexpr size_t REPORT_CAP = 10;
        for (const auto& id : expected)
        {
            const auto seen = delivered.count(id);
            if (seen == 0 && ++missingCount <= REPORT_CAP)
            {
                missing += " " + id;
            }
            else if (seen > 1 && ++duplicatedCount <= REPORT_CAP)
            {
                duplicated += " " + id + " x" + std::to_string(seen);
            }
        }
        EXPECT_EQ(missingCount, 0u) << "lost documents (first " << REPORT_CAP << "):" << missing;
        EXPECT_EQ(duplicatedCount, 0u) << "documents delivered more than once (first " << REPORT_CAP
                                       << "):" << duplicated;
    }
} // namespace

/// Stagers (scopeLock + bulkIndex, the documented contract) race dedicated flushers and the
/// inline size-triggered flushes of the 1KB connector. Every POST succeeds, so conservation
/// must be exact.
TEST_F(IndexerConnectorSyncTest, ConcurrentStagersAndFlushersDeliverEveryDocumentExactlyOnce)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    BulkBodyRecorder recorder;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&recorder](auto requestParams, auto postParams, auto)
            {
                recorder.record(requestParams);
                respondBulkSuccess(postParams);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    constexpr size_t STAGERS = 4;
    constexpr size_t DOCS_PER_STAGER = 250;
    constexpr size_t FLUSHERS = 2;
    std::atomic<bool> stagingDone {false};

    std::vector<std::string> expected;
    for (size_t stager = 0; stager < STAGERS; ++stager)
    {
        for (size_t doc = 0; doc < DOCS_PER_STAGER; ++doc)
        {
            expected.push_back("s" + std::to_string(stager) + "-" + std::to_string(doc));
        }
    }

    std::vector<std::thread> stagers;
    for (size_t stager = 0; stager < STAGERS; ++stager)
    {
        stagers.emplace_back(
            [&connector, stager]()
            {
                for (size_t doc = 0; doc < DOCS_PER_STAGER; ++doc)
                {
                    const auto id = "s" + std::to_string(stager) + "-" + std::to_string(doc);
                    auto lock = connector.scopeLock();
                    connector.bulkIndex(id, "test_index", R"({"v":"x"})");
                }
            });
    }
    std::vector<std::thread> flushers;
    for (size_t flusher = 0; flusher < FLUSHERS; ++flusher)
    {
        flushers.emplace_back(
            [&connector, &stagingDone]()
            {
                while (!stagingDone.load())
                {
                    connector.flush();
                    std::this_thread::yield();
                }
            });
    }
    for (auto& thread : stagers)
    {
        thread.join();
    }
    stagingDone.store(true);
    for (auto& thread : flushers)
    {
        thread.join();
    }
    connector.flush();

    expectExactlyOnce(recorder.deliveredIds(), expected);
}

/// Adds the third flush owner: the background timer at its smallest configurable scale (1s).
/// Stagers and flushers run across ~3 timer periods so timer-driven flushes interleave with
/// explicit ones mid-staging.
TEST_F(IndexerConnectorSyncTest, TimerFlushersAndStagersRacingDeliverEveryDocumentExactlyOnce)
{
    config["flush_interval_seconds"] = 1;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    BulkBodyRecorder recorder;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&recorder](auto requestParams, auto postParams, auto)
            {
                recorder.record(requestParams);
                respondBulkSuccess(postParams);
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    constexpr size_t STAGERS = 4;
    constexpr size_t FLUSHERS = 2;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    std::atomic<bool> stagingDone {false};
    std::vector<std::vector<std::string>> staged(STAGERS);

    std::vector<std::thread> stagers;
    for (size_t stager = 0; stager < STAGERS; ++stager)
    {
        stagers.emplace_back(
            [&connector, &staged, stager, deadline]()
            {
                size_t doc = 0;
                while (std::chrono::steady_clock::now() < deadline)
                {
                    const auto id = "t" + std::to_string(stager) + "-" + std::to_string(doc++);
                    {
                        auto lock = connector.scopeLock();
                        connector.bulkIndex(id, "test_index", R"({"v":"x"})");
                    }
                    staged[stager].push_back(id);
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            });
    }
    std::vector<std::thread> flushers;
    for (size_t flusher = 0; flusher < FLUSHERS; ++flusher)
    {
        flushers.emplace_back(
            [&connector, &stagingDone]()
            {
                while (!stagingDone.load())
                {
                    connector.flush();
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                }
            });
    }
    for (auto& thread : stagers)
    {
        thread.join();
    }
    stagingDone.store(true);
    for (auto& thread : flushers)
    {
        thread.join();
    }
    connector.flush();

    std::vector<std::string> expected;
    for (const auto& perStager : staged)
    {
        expected.insert(expected.end(), perStager.begin(), perStager.end());
    }
    ASSERT_FALSE(expected.empty()) << "the stagers never staged anything; the race never happened";
    expectExactlyOnce(recorder.deliveredIds(), expected);
}

/// Transport failures (-1) hit mid-race: the retry loop must resend the SAME buffer while
/// other threads keep staging behind scopeLock. Conservation of what was eventually delivered
/// stays exact -- the retried frame arrives once, nothing staged around it is lost.
TEST_F(IndexerConnectorSyncTest, TransportRetriesUnderConcurrentStagingLoseNothing)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    BulkBodyRecorder recorder;
    std::atomic<int> transportFailuresLeft {2};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&recorder, &transportFailuresLeft](auto requestParams, auto postParams, auto)
            {
                if (transportFailuresLeft.fetch_sub(1) > 0)
                {
                    respondBulkError(postParams, "Couldn't connect to server", -1);
                    return;
                }
                recorder.record(requestParams);
                respondBulkSuccess(postParams);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    constexpr size_t STAGERS = 2;
    constexpr size_t DOCS_PER_STAGER = 150;
    std::atomic<bool> stagingDone {false};

    std::vector<std::string> expected;
    for (size_t stager = 0; stager < STAGERS; ++stager)
    {
        for (size_t doc = 0; doc < DOCS_PER_STAGER; ++doc)
        {
            expected.push_back("r" + std::to_string(stager) + "-" + std::to_string(doc));
        }
    }

    std::vector<std::thread> stagers;
    for (size_t stager = 0; stager < STAGERS; ++stager)
    {
        stagers.emplace_back(
            [&connector, stager]()
            {
                for (size_t doc = 0; doc < DOCS_PER_STAGER; ++doc)
                {
                    const auto id = "r" + std::to_string(stager) + "-" + std::to_string(doc);
                    auto lock = connector.scopeLock();
                    connector.bulkIndex(id, "test_index", R"({"v":"x"})");
                }
            });
    }
    std::thread flusher(
        [&connector, &stagingDone]()
        {
            while (!stagingDone.load())
            {
                connector.flush();
                std::this_thread::yield();
            }
        });
    for (auto& thread : stagers)
    {
        thread.join();
    }
    stagingDone.store(true);
    flusher.join();
    connector.flush();

    EXPECT_LE(transportFailuresLeft.load(), 0) << "the transport failures never fired; the retry path went untested";
    expectExactlyOnce(recorder.deliveredIds(), expected);
}

/// The timer at its smallest configurable scale (1s) over an extended period -- default 10s,
/// INDEXER_CONNECTOR_SOAK_SECONDS extends it -- with stagers running the whole time. The timer
/// is the ONLY flusher (the 10MB default threshold keeps inline flushes out), so the POST
/// floor attributes the flushes to it. Conservation stays exact and no thread accumulates.
TEST_F(IndexerConnectorSyncTest, ReducedScaleTimerSoakDeliversEveryDocumentExactlyOnce)
{
    config["flush_interval_seconds"] = 1;
    const char* soakEnv = std::getenv("INDEXER_CONNECTOR_SOAK_SECONDS");
    const int soakSeconds = std::max(soakEnv ? std::atoi(soakEnv) : 10, 3);

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    BulkBodyRecorder recorder;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&recorder](auto requestParams, auto postParams, auto)
            {
                recorder.record(requestParams);
                respondBulkSuccess(postParams);
            }));

    const auto baseline = waitForStableThreadCount();
    std::vector<std::string> expected;
    {
        IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
        EXPECT_EQ(baseline + 1, liveThreadCount()) << "exactly one timer thread must exist";

        constexpr size_t STAGERS = 2;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(soakSeconds);
        std::vector<std::vector<std::string>> staged(STAGERS);

        std::vector<std::thread> stagers;
        for (size_t stager = 0; stager < STAGERS; ++stager)
        {
            stagers.emplace_back(
                [&connector, &staged, stager, deadline]()
                {
                    size_t doc = 0;
                    while (std::chrono::steady_clock::now() < deadline)
                    {
                        const auto id = "k" + std::to_string(stager) + "-" + std::to_string(doc++);
                        {
                            auto lock = connector.scopeLock();
                            connector.bulkIndex(id, "test_index", R"({"v":"x"})");
                        }
                        staged[stager].push_back(id);
                        std::this_thread::sleep_for(std::chrono::milliseconds(2));
                    }
                });
        }
        for (auto& thread : stagers)
        {
            thread.join();
        }

        EXPECT_EQ(waitForStableThreadCount(baseline + 1), baseline + 1) << "the soak must not grow threads";
        EXPECT_GE(recorder.bodyCount(), static_cast<size_t>(soakSeconds) / 2)
            << "the 1s timer was expected to flush the continuously refilled buffer on most ticks";

        connector.flush();
        for (const auto& perStager : staged)
        {
            expected.insert(expected.end(), perStager.begin(), perStager.end());
        }
    }
    EXPECT_EQ(waitForStableThreadCount(baseline), baseline) << "destruction must stop the timer thread";
    ASSERT_FALSE(expected.empty()) << "the stagers never staged anything; the soak never exercised the timer";
    expectExactlyOnce(recorder.deliveredIds(), expected);
}

// ============================================================================
// A 200 _bulk answer whose items report failures. HTTPRequest::post() runs
// onSuccess INSIDE its try block and remaps anything thrown there to
// onError(statusCode = -1); the mocks below reproduce that remapping because
// it is the production semantics the connector's callbacks live under -- a
// mock that lets the exception fly cannot see this bug class.
// ============================================================================

namespace
{
    /// Calls onSuccess(body) the way the real HTTPRequest::post() does: inside a try whose
    /// generic catch remaps the exception to onError(what, -1, ...).
    void respondLikeHttpRequestPost(const PostRequestParametersVariant& postParams, const std::string& body)
    {
        try
        {
            if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
            {
                std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(body);
            }
            else
            {
                std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string {body});
            }
        }
        catch (const std::exception& e)
        {
            respondBulkError(postParams, e.what(), -1);
        }
    }

    constexpr auto BULK_200_WITH_ITEM_ERRORS =
        R"({"took":1,"errors":true,"items":[{"index":{"_index":"test_index","_id":"id1","status":500,)"
        R"("error":{"type":"mapper_parsing_exception"}}}]})";
} // namespace

/// A 200 whose items failed used to be reported by THROWING out of onSuccess AFTER clearing
/// m_bulkData; the remapped onError(-1) then took the transport branch and retried -- resending
/// an emptied buffer. The failure must surface once, with exactly one POST.
TEST_F(IndexerConnectorSyncTest, BulkItemFailuresSurfaceOnceAndNeverRetryAnEmptiedBuffer)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                if (++postCount == 1)
                {
                    respondLikeHttpRequestPost(postParams, BULK_200_WITH_ITEM_ERRORS);
                    return;
                }
                // A real indexer answers an empty _bulk with 400; reaching this at all means the
                // emptied buffer was retried.
                respondBulkError(postParams, "Validation Failed: 1: no requests added;", 400);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
    }

    try
    {
        connector.flush();
        FAIL() << "flush() must report the indexing failures";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("indexing failures"));
    }
    EXPECT_EQ(postCount.load(), 1) << "the emptied buffer was retried against the indexer";

    // The failed batch was consumed: nothing may be left to flush.
    connector.flush();
    EXPECT_EQ(postCount.load(), 1);
}

/// The same remapping in the 413-split path: a chunk whose 200 answer carries item failures used
/// to throw out of onSuccess, remap to onError(-1) and retry THE SAME CHUNK -- whose next 200
/// carried the same failing items, forever. It must fail once, bounded.
TEST_F(IndexerConnectorSyncTest, ChunkItemFailuresFailBoundedInsteadOfLivelocking)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                const auto attempt = ++postCount;
                if (attempt == 1)
                {
                    respondBulkError(postParams, "Payload Too Large", 413);
                    return;
                }
                if (attempt == 2)
                {
                    respondLikeHttpRequestPost(postParams, BULK_200_WITH_ITEM_ERRORS);
                    return;
                }
                // The livelock escape hatch: if the fix regresses, the retried chunk lands here
                // instead of spinning this test forever.
                respondBulkError(postParams, "Bad Request", 400);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
        connector.bulkIndex("id2", "test_index", R"({"v":"x"})");
    }

    try
    {
        connector.flush();
        FAIL() << "flush() must report the chunk's indexing failures";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("indexing failures"));
    }
    EXPECT_EQ(postCount.load(), 2) << "the failing chunk was retried";
}

// ============================================================================
// Recursive 413 splits. The nested split must slice the FAILING CHUNK, not the
// whole buffer: rebuilding halves from m_bulkData resends other chunks'
// operations and extends a nested second half to the end of the buffer.
// ============================================================================

namespace
{
    std::string extractBulkBody(const RequestParamsVariant& requestParams)
    {
        if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
        {
            return std::get<TRequestParameters<std::string>>(requestParams).data;
        }
        if (std::holds_alternative<TRequestParameters<std::string_view>>(requestParams))
        {
            return std::string {std::get<TRequestParameters<std::string_view>>(requestParams).data};
        }
        return std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
    }

    size_t bulkActionCount(const std::string& body)
    {
        size_t actions = 0;
        bool expectDocLine = false;
        std::istringstream stream {body};
        std::string line;
        while (std::getline(stream, line))
        {
            if (expectDocLine)
            {
                expectDocLine = false;
                continue;
            }
            const auto parsed = nlohmann::json::parse(line, nullptr, false);
            if (parsed.is_discarded())
            {
                continue;
            }
            if (parsed.contains("index"))
            {
                ++actions;
                expectDocLine = true;
            }
            else if (parsed.contains("delete"))
            {
                ++actions;
            }
        }
        return actions;
    }
} // namespace

/// Conservation oracle across a full recursive split: every multi-operation frame is refused
/// with 413, so each document must arrive in exactly one ACCEPTED single-operation frame. Odd
/// counts cover the asymmetric midpoints of the nested splits.
TEST_F(IndexerConnectorSyncTest, Recursive413SplitsDeliverEveryDocumentExactlyOnce)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    BulkBodyRecorder recorder;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&recorder](auto requestParams, auto postParams, auto)
            {
                if (bulkActionCount(extractBulkBody(requestParams)) > 1)
                {
                    respondBulkError(postParams, "Payload Too Large", 413);
                    return;
                }
                recorder.record(requestParams);
                respondBulkSuccess(postParams);
            }));

    std::vector<std::string> expected;
    for (const size_t docCount : {4, 5, 7})
    {
        IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
        mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
        EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

        for (size_t doc = 0; doc < docCount; ++doc)
        {
            const auto id = "n" + std::to_string(docCount) + "-" + std::to_string(doc);
            expected.push_back(id);
            auto lock = connector.scopeLock();
            connector.bulkIndex(id, "test_index", R"({"v":"x"})");
        }
        EXPECT_NO_THROW(connector.flush()) << "a clean recursive split of " << docCount << " docs must not throw";
    }

    expectExactlyOnce(recorder.deliveredIds(), expected);
}

/// The terminal "single operation too large" throw is only legitimate on a view that really
/// holds one operation; the broken arithmetic reached it with a view spanning several.
// The three write paths that retry a 502/503/504 record it the way executeSearchQuery() does: the
// exhaustion carries the status of the last failed attempt, and 0 when that attempt was a 429 or a
// transport failure. deleteByQuery and the point-in-time search retry only 429, so they stay at 0.
TEST_F(IndexerConnectorSyncTest, BulkExhaustionKeepsTheLastServerStatus)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    // A 503 first so the status has something to keep; the last attempt decides what survives.
    for (const auto& [lastStatus, expectedStatus] : {std::pair<long, long> {503L, 503L},
                                                     std::pair<long, long> {504L, 504L},
                                                     std::pair<long, long> {429L, 0L},
                                                     std::pair<long, long> {-1L, 0L}})
    {
        auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
        EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

        NiceMock<MockHTTPRequest> localHttpRequest;
        int postCalls = 0;
        EXPECT_CALL(localHttpRequest, post(_, _, _))
            .WillRepeatedly(Invoke(
                [&postCalls, lastStatus = lastStatus](auto, auto postParams, auto)
                {
                    const long status = (++postCalls == 1) ? 503L : lastStatus;
                    respondBulkError(postParams, "Service Unavailable", status);
                }));

        IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &localHttpRequest, std::move(mockSelector));
        {
            auto lock = connector.scopeLock();
            connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
        }

        const auto e = captureException([&connector]() { connector.flush(); });

        EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted) << "last status " << lastStatus;
        EXPECT_EQ(e.statusCode(), expectedStatus) << "last status " << lastStatus;
        EXPECT_EQ(std::string(e.what()), "Bulk retry budget exhausted") << "last status " << lastStatus;
        EXPECT_EQ(postCalls, 2) << "last status " << lastStatus;
    }
}

TEST_F(IndexerConnectorSyncTest, BulkChunkExhaustionKeepsTheLastServerStatus)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    for (const auto& [lastStatus, expectedStatus] :
         {std::pair<long, long> {503L, 503L}, std::pair<long, long> {429L, 0L}})
    {
        auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
        EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

        // A multi-operation frame 413s so the bulk splits; every single-operation chunk is then
        // answered with a 5xx until its own budget runs out.
        NiceMock<MockHTTPRequest> localHttpRequest;
        int chunkCalls = 0;
        EXPECT_CALL(localHttpRequest, post(_, _, _))
            .WillRepeatedly(Invoke(
                [&chunkCalls, lastStatus = lastStatus](auto requestParams, auto postParams, auto)
                {
                    if (bulkActionCount(extractBulkBody(requestParams)) > 1)
                    {
                        respondBulkError(postParams, "Payload Too Large", 413);
                        return;
                    }
                    const long status = (++chunkCalls == 1) ? 503L : lastStatus;
                    respondBulkError(postParams, "Service Unavailable", status);
                }));

        IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &localHttpRequest, std::move(mockSelector));
        {
            auto lock = connector.scopeLock();
            connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
            connector.bulkIndex("id2", "test_index", R"({"v":"y"})");
        }

        const auto e = captureException([&connector]() { connector.flush(); });

        EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted) << "last status " << lastStatus;
        EXPECT_EQ(e.statusCode(), expectedStatus) << "last status " << lastStatus;
        EXPECT_EQ(std::string(e.what()), "Bulk chunk retry budget exhausted") << "last status " << lastStatus;
    }
}

TEST_F(IndexerConnectorSyncTest, Exhausted413SplitThrowsOnASingleOperationChunkOnly)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::string lastBody;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&lastBody](auto requestParams, auto postParams, auto)
            {
                lastBody = extractBulkBody(requestParams);
                respondBulkError(postParams, "Payload Too Large", 413);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        for (size_t doc = 0; doc < 4; ++doc)
        {
            connector.bulkIndex("doc-" + std::to_string(doc), "test_index", R"({"v":"x"})");
        }
    }

    try
    {
        connector.flush();
        FAIL() << "an unsplittable 413 must surface";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("Single operation exceeds"));
    }
    EXPECT_EQ(bulkActionCount(lastBody), 1u) << "the terminal 413 was reported for a multi-operation view";
}

/// TSAN target: stagers race flushers while every multi-operation frame 413s, so each flush
/// runs the full recursive split under m_mutex. Conservation must stay exact.
TEST_F(IndexerConnectorSyncTest, ConcurrentStagersWith413SplitsDeliverEveryDocumentExactlyOnce)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    BulkBodyRecorder recorder;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&recorder](auto requestParams, auto postParams, auto)
            {
                if (bulkActionCount(extractBulkBody(requestParams)) > 1)
                {
                    respondBulkError(postParams, "Payload Too Large", 413);
                    return;
                }
                recorder.record(requestParams);
                respondBulkSuccess(postParams);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    constexpr size_t STAGERS = 4;
    constexpr size_t DOCS_PER_STAGER = 100;
    std::atomic<bool> stagingDone {false};
    std::atomic<size_t> flushThrows {0};

    std::vector<std::string> expected;
    for (size_t stager = 0; stager < STAGERS; ++stager)
    {
        for (size_t doc = 0; doc < DOCS_PER_STAGER; ++doc)
        {
            expected.push_back("r" + std::to_string(stager) + "-" + std::to_string(doc));
        }
    }

    std::vector<std::thread> stagers;
    for (size_t stager = 0; stager < STAGERS; ++stager)
    {
        stagers.emplace_back(
            [&connector, stager]()
            {
                for (size_t doc = 0; doc < DOCS_PER_STAGER; ++doc)
                {
                    const auto id = "r" + std::to_string(stager) + "-" + std::to_string(doc);
                    auto lock = connector.scopeLock();
                    connector.bulkIndex(id, "test_index", R"({"v":"x"})");
                }
            });
    }
    std::vector<std::thread> flushers;
    for (size_t flusher = 0; flusher < 2; ++flusher)
    {
        flushers.emplace_back(
            [&connector, &stagingDone, &flushThrows]()
            {
                while (!stagingDone.load())
                {
                    try
                    {
                        connector.flush();
                    }
                    catch (const IndexerConnectorException&)
                    {
                        ++flushThrows;
                    }
                    std::this_thread::yield();
                }
            });
    }
    for (auto& thread : stagers)
    {
        thread.join();
    }
    stagingDone.store(true);
    for (auto& thread : flushers)
    {
        thread.join();
    }
    connector.flush();

    EXPECT_EQ(flushThrows.load(), 0u) << "single-operation frames always got 200, no flush may throw";
    expectExactlyOnce(recorder.deliveredIds(), expected);
}

// ============================================================================
// Retry budget: every retry loop is bounded by attempts and by wall-clock
// time. Without it, a persistent 429 or a dead transport blocks the flushing
// worker -- and the shard behind it -- forever.
// ============================================================================

TEST_F(IndexerConnectorSyncTest, ConstructorWithNegativeRetryBudgetThrows)
{
    config["max_retry_attempts"] = -1;
    EXPECT_THROW(IndexerConnectorSyncImplTest(config, nullptr, &mockHttpRequest), IndexerConnectorException);

    config.erase("max_retry_attempts");
    config["max_retry_duration_seconds"] = -1;
    EXPECT_THROW(IndexerConnectorSyncImplTest(config, nullptr, &mockHttpRequest), IndexerConnectorException);
}

TEST_F(IndexerConnectorSyncTest, AlwaysRateLimitedBulkFlushStopsAtTheAttemptsCap)
{
    config["max_retry_attempts"] = 3;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                ++postCount;
                respondBulkError(postParams, "Too many requests", 429);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
    }

    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_EQ(postCount.load(), 3) << "a budget of N attempts must produce exactly N POSTs";

    // The exhausted batch was consumed: the caller was told, and re-stages.
    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(postCount.load(), 3);
}

TEST_F(IndexerConnectorSyncTest, TransportFailuresStopAtTheAttemptsCap)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                ++postCount;
                respondBulkError(postParams, "Couldn't connect to server", -1);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
    }

    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_EQ(postCount.load(), 2);
}

TEST_F(IndexerConnectorSyncTest, ChunkRetryBudgetBoundsSplitRetries)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                if (++postCount == 1)
                {
                    respondBulkError(postParams, "Payload Too Large", 413);
                    return;
                }
                respondBulkError(postParams, "Too many requests", 429);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
        connector.bulkIndex("id2", "test_index", R"({"v":"x"})");
    }

    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_EQ(postCount.load(), 3) << "full batch once, then the first chunk twice";

    // The split's DEFER consumed the buffer: nothing left for the next flush to resend.
    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(postCount.load(), 3);
}

// ============================================================================
// 502/503/504: a proxy, load balancer or overloaded node answering for the indexer. Transient, so
// a _bulk -- whole or a chunk of a 413 split -- is retried with the same backoff and budget as a
// 429; resending is idempotent because every Sync operation carries its _id.
// ============================================================================

namespace
{
    std::string bulkBodyOf(const RequestParamsVariant& requestParams)
    {
        if (std::holds_alternative<TRequestParameters<std::string>>(requestParams))
        {
            return std::get<TRequestParameters<std::string>>(requestParams).data;
        }
        if (std::holds_alternative<TRequestParameters<std::string_view>>(requestParams))
        {
            return std::string {std::get<TRequestParameters<std::string_view>>(requestParams).data};
        }
        return std::get<TRequestParameters<nlohmann::json>>(requestParams).data.dump();
    }
} // namespace

class IndexerConnectorSyncServerUnavailableTest
    : public IndexerConnectorSyncTest
    , public ::testing::WithParamInterface<long>
{
};

TEST_P(IndexerConnectorSyncServerUnavailableTest, ServerUnavailableRetriesWithinBudget)
{
    const long statusCode = GetParam();

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::vector<std::string> bodies;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&bodies, statusCode](auto requestParams, auto postParams, auto)
            {
                bodies.push_back(bulkBodyOf(requestParams));
                if (bodies.size() == 1)
                {
                    respondBulkError(postParams, "Server unavailable", statusCode);
                    return;
                }
                respondBulkSuccess(postParams);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
    }

    EXPECT_NO_THROW(connector.flush()) << "HTTP " << statusCode << " must be retried, not discarded";
    ASSERT_EQ(bodies.size(), 2u);
    EXPECT_EQ(bodies.front(), bodies.back()) << "the retry must resend the exact batch";
    EXPECT_THAT(bodies.back(), HasSubstr(R"("_id":"id1")"));
}

INSTANTIATE_TEST_SUITE_P(ServerUnavailable,
                         IndexerConnectorSyncServerUnavailableTest,
                         ::testing::Values(502L, 503L, 504L),
                         [](const ::testing::TestParamInfo<long>& info) { return std::to_string(info.param); });

TEST_F(IndexerConnectorSyncTest, ServerUnavailableStopsAtTheAttemptsCap)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                ++postCount;
                respondBulkError(postParams, "Service Unavailable", 503);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
    }

    try
    {
        connector.flush();
        FAIL() << "a 503 that never clears must exhaust the retry budget";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted);
    }
    EXPECT_EQ(postCount.load(), 2) << "a budget of N attempts must produce exactly N POSTs";

    // The exhausted batch was consumed: the caller was told, and re-stages.
    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(postCount.load(), 2);
}

TEST_F(IndexerConnectorSyncTest, ChunkServerUnavailableRetriesWithoutResendingFirstHalf)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::vector<std::string> bodies;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&bodies](auto requestParams, auto postParams, auto)
            {
                bodies.push_back(bulkBodyOf(requestParams));
                switch (bodies.size())
                {
                    case 1: respondBulkError(postParams, "Payload Too Large", 413); break;
                    case 2: respondBulkSuccess(postParams); break;
                    case 3: respondBulkError(postParams, "Service Unavailable", 503); break;
                    default: respondBulkSuccess(postParams); break;
                }
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
        connector.bulkIndex("id2", "test_index", R"({"v":"x"})");
    }

    EXPECT_NO_THROW(connector.flush()) << "the second chunk's 503 must be retried, not abandon the split";

    // Only the POSTs after the 413: the full batch carried both ids once.
    const auto postsAfterSplitWith = [&bodies](const std::string& id)
    {
        const std::string needle = R"("_id":")" + id + R"(")";
        return std::count_if(bodies.begin() + 1,
                             bodies.end(),
                             [&needle](const std::string& body) { return body.find(needle) != std::string::npos; });
    };
    ASSERT_EQ(bodies.size(), 4u) << "full batch, first chunk once, second chunk twice";
    EXPECT_EQ(postsAfterSplitWith("id1"), 1) << "the first half must not be resent when the second retries";
    EXPECT_EQ(postsAfterSplitWith("id2"), 2);
}

TEST_F(IndexerConnectorSyncTest, ChunkServerUnavailableStopsAtTheAttemptsCap)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                if (++postCount == 1)
                {
                    respondBulkError(postParams, "Payload Too Large", 413);
                    return;
                }
                respondBulkError(postParams, "Service Unavailable", 503);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
        connector.bulkIndex("id2", "test_index", R"({"v":"x"})");
    }

    try
    {
        connector.flush();
        FAIL() << "a chunk's 503 that never clears must exhaust the flush's retry budget";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted);
    }
    EXPECT_EQ(postCount.load(), 3) << "full batch once, then the first chunk twice";

    // The split's DEFER consumed the buffer: nothing left for the next flush to resend.
    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(postCount.load(), 3);
}

/// The chunks of a 413 split draw from their flush's budget: the attempt one chunk spends is gone
/// for the next, so a split cannot multiply what one flush may retry.
TEST_F(IndexerConnectorSyncTest, SplitChunksShareTheFlushRetryAttempts)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                switch (++postCount)
                {
                    case 1: respondBulkError(postParams, "Payload Too Large", 413); break;
                    case 2: respondBulkError(postParams, "Too many requests", 429); break;
                    case 3: respondBulkSuccess(postParams); break;
                    case 4: respondBulkError(postParams, "Too many requests", 429); break;
                    default: respondBulkSuccess(postParams); break;
                }
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
        connector.bulkIndex("id2", "test_index", R"({"v":"x"})");
    }

    try
    {
        connector.flush();
        FAIL() << "the second chunk's 429 must exhaust the attempts the first chunk already spent";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted);
    }
    EXPECT_EQ(postCount.load(), 4) << "full batch, first chunk twice, second chunk once";

    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(postCount.load(), 4) << "the split's DEFER consumed the buffer";
}

/// Same for the deadline: the second chunk's first backoff would cross the flush's deadline, so
/// the flush fails after ~1 s instead of granting every chunk its own window.
TEST_F(IndexerConnectorSyncTest, SplitChunksShareTheFlushRetryDeadline)
{
    config["max_retry_attempts"] = 0;
    config["max_retry_duration_seconds"] = 2;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                switch (++postCount)
                {
                    case 1: respondBulkError(postParams, "Payload Too Large", 413); break;
                    case 2: respondBulkError(postParams, "Too many requests", 429); break;
                    case 3: respondBulkSuccess(postParams); break;
                    case 4: respondBulkError(postParams, "Too many requests", 429); break;
                    default: respondBulkSuccess(postParams); break;
                }
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
        connector.bulkIndex("id2", "test_index", R"({"v":"x"})");
    }

    try
    {
        connector.flush();
        FAIL() << "the second chunk's backoff must not be granted past the flush's deadline";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted);
    }
    EXPECT_EQ(postCount.load(), 4) << "full batch, first chunk twice, second chunk once";
}

TEST_F(IndexerConnectorSyncTest, DeleteByQueryBudgetBounds429Retries)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                ++postCount;
                respondBulkError(postParams, "Too many requests", 429);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("test-index", "agent-123");

    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_EQ(postCount.load(), 2);

    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(postCount.load(), 2) << "the staged query was dropped with the failure";
}

TEST_F(IndexerConnectorSyncTest, UpdateByQueryBudgetBounds429Retries)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                ++postCount;
                respondBulkError(postParams, "Too many requests", 429);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    bool notifyCalled = false;
    connector.registerNotify([&notifyCalled]() { notifyCalled = true; });

    nlohmann::json updateQuery;
    updateQuery["query"]["match_all"] = nlohmann::json::object();

    EXPECT_THROW(connector.executeUpdateByQuery({"wazuh-states-sca"}, updateQuery), IndexerConnectorException);
    EXPECT_EQ(postCount.load(), 2);
    connector.invokePendingCallbacks();
    EXPECT_FALSE(notifyCalled);
}

TEST_F(IndexerConnectorSyncTest, SearchQueryBudgetBounds429Retries)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                ++postCount;
                respondBulkError(postParams, "Too many requests", 429);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    const auto e =
        captureException([&connector]() { connector.executeSearchQuery("test-index", nlohmann::json::object()); });
    EXPECT_EQ(postCount.load(), 2);
    EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted);
    EXPECT_EQ(e.statusCode(), 0);
}

/// The deadline half of the budget: with attempts unbounded, a short deadline still fails the
/// flush promptly instead of backing off forever.
TEST_F(IndexerConnectorSyncTest, RetryDeadlineFailsTheFlushPromptly)
{
    config["max_retry_attempts"] = 0;
    config["max_retry_duration_seconds"] = 1;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(
            Invoke([](auto, auto postParams, auto) { respondBulkError(postParams, "Too many requests", 429); }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "test_index", R"({"v":"x"})");
    }

    const auto start = std::chrono::steady_clock::now();
    EXPECT_THROW(connector.flush(), IndexerConnectorException);
    EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(10))
        << "the deadline must cut the backoff short";
}

/// Destroying the connector while a flush sleeps in an unbounded backoff must wake the sleeper
/// and come back promptly -- the shutdown path the budget must not regress.
TEST_F(IndexerConnectorSyncTest, DestructionDuringUnboundedBackoffExitsPromptly)
{
    config["max_retry_attempts"] = 0;
    config["max_retry_duration_seconds"] = 0;
    config["max_retry_delay_seconds"] = 3600;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto, auto postParams, auto)
            {
                ++postCount;
                respondBulkError(postParams, "Too many requests", 429);
            }));

    auto connector = std::make_unique<IndexerConnectorSyncImplNoFlushInterval>(
        config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector->scopeLock();
        connector->bulkIndex("id1", "test_index", R"({"v":"x"})");
    }

    std::thread flusher(
        [&connector]()
        {
            try
            {
                connector->flush();
            }
            catch (const IndexerConnectorException&)
            {
            }
        });

    while (postCount.load() < 1)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    const auto start = std::chrono::steady_clock::now();
    connector.reset();
    flusher.join();
    EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(10))
        << "destruction must wake the retry sleep instead of waiting out the backoff";
}

/// TSAN target: concurrent stagers and flushers while budgets expire. Nothing may be delivered
/// twice or torn, every exhaustion surfaces as an exception, and the connector stays usable.
TEST_F(IndexerConnectorSyncTest, BudgetExhaustionUnderConcurrentStagingLeavesConnectorReusable)
{
    config["max_retry_attempts"] = 1;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    BulkBodyRecorder recorder;
    std::atomic<int> failuresLeft {20};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&recorder, &failuresLeft](auto requestParams, auto postParams, auto)
            {
                if (failuresLeft.fetch_sub(1) > 0)
                {
                    respondBulkError(postParams, "Too many requests", 429);
                    return;
                }
                recorder.record(requestParams);
                respondBulkSuccess(postParams);
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    constexpr size_t STAGERS = 2;
    constexpr size_t DOCS_PER_STAGER = 100;
    std::atomic<bool> stagingDone {false};
    std::atomic<size_t> flushThrows {0};

    std::set<std::string> expected;
    for (size_t stager = 0; stager < STAGERS; ++stager)
    {
        for (size_t doc = 0; doc < DOCS_PER_STAGER; ++doc)
        {
            expected.insert("b" + std::to_string(stager) + "-" + std::to_string(doc));
        }
    }

    std::vector<std::thread> stagers;
    for (size_t stager = 0; stager < STAGERS; ++stager)
    {
        // The 1KB connector also flushes inline from bulkIndex, so a stager can be the one whose
        // flush exhausts the budget -- count its throws too.
        stagers.emplace_back(
            [&connector, &flushThrows, stager]()
            {
                for (size_t doc = 0; doc < DOCS_PER_STAGER; ++doc)
                {
                    const auto id = "b" + std::to_string(stager) + "-" + std::to_string(doc);
                    try
                    {
                        auto lock = connector.scopeLock();
                        connector.bulkIndex(id, "test_index", R"({"v":"x"})");
                    }
                    catch (const IndexerConnectorException&)
                    {
                        ++flushThrows;
                    }
                }
            });
    }
    std::vector<std::thread> flushers;
    for (size_t flusher = 0; flusher < 2; ++flusher)
    {
        flushers.emplace_back(
            [&connector, &stagingDone, &flushThrows]()
            {
                while (!stagingDone.load())
                {
                    try
                    {
                        connector.flush();
                    }
                    catch (const IndexerConnectorException&)
                    {
                        ++flushThrows;
                    }
                    std::this_thread::yield();
                }
            });
    }
    for (auto& thread : stagers)
    {
        thread.join();
    }
    stagingDone.store(true);
    for (auto& thread : flushers)
    {
        thread.join();
    }

    EXPECT_GE(flushThrows.load(), 1u) << "exhausted budgets must surface, not vanish";

    // Exhaustion drops the staged batch (the caller re-stages), so delivery is a subset -- but
    // never a duplicate, never an unknown id, never a torn frame.
    for (const auto& id : recorder.deliveredIds())
    {
        EXPECT_EQ(expected.count(id), 1u) << "unknown or duplicated id: " << id;
        expected.erase(id);
    }

    // The connector must remain usable after exhaustion: heal the mock, then new work lands.
    failuresLeft.store(0);
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("sentinel", "test_index", R"({"v":"x"})");
    }
    EXPECT_NO_THROW(connector.flush());
    EXPECT_EQ(recorder.deliveredIds().count("sentinel"), 1u);
}

// ============================================================================
// Host selection discipline (R-09)
//
// A host is consumed from the round-robin only by the request actually sent to
// it: no pre-selection before knowing what the flush contains, and each request
// of a mixed flush (deletes, then bulk) picks its own host.
// ============================================================================

TEST_F(IndexerConnectorSyncTest, BulkOnlyFlushConsumesExactlyOneHostSelection)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).Times(1).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("id1", "index1", R"({"field":"value"})");
    connector.flush();

    EXPECT_EQ(callCount.load(), 1);
}

TEST_F(IndexerConnectorSyncTest, EachRequestOfAMixedFlushUsesItsOwnSelectedHost)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext())
        .Times(3)
        .WillOnce(Return("host-a:9200"))
        .WillOnce(Return("host-b:9200"))
        .WillOnce(Return("host-c:9200"));

    std::vector<std::string> urls;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [this, &urls](auto requestParams, auto postParams, auto configParams)
            {
                std::string url;
                std::visit([&url](const auto& params) { url = params.url.url(); }, requestParams);
                urls.push_back(url);
                this->simulateSuccessfulPost(requestParams, postParams, configParams);
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.deleteByQuery("index-a", "agent-1");
    connector.deleteByQuery("index-b", "agent-1");
    connector.bulkIndex("id1", "index-a", R"({"field":"value"})");
    connector.flush();

    ASSERT_EQ(urls.size(), 3U);
    EXPECT_THAT(urls[0], HasSubstr("host-a"));
    EXPECT_THAT(urls[0], HasSubstr("index-a/_delete_by_query"));
    EXPECT_THAT(urls[1], HasSubstr("host-b"));
    EXPECT_THAT(urls[1], HasSubstr("index-b/_delete_by_query"));
    EXPECT_THAT(urls[2], HasSubstr("host-c"));
    EXPECT_THAT(urls[2], HasSubstr("/_bulk"));
}

// ============================================================================
// Real _bulk request accounting (R-08)
//
// takeBulkRequestStats() reports every _bulk POST actually sent -- splits and
// retries included -- so a caller comparing its own flush count against these
// numbers can see the amplification its flushes produced.
// ============================================================================

TEST_F(IndexerConnectorSyncTest, BulkRequestStatsCountEveryAttemptAndResetOnTake)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    EXPECT_EQ(connector.takeBulkRequestStats().requests, 0U);

    connector.bulkIndex("id1", "index1", R"({"field":"value"})");
    connector.flush();

    ASSERT_EQ(receivedData.size(), 1U);
    const auto stats = connector.takeBulkRequestStats();
    EXPECT_EQ(stats.requests, 1U);
    EXPECT_EQ(stats.bytes, receivedData.front().size());

    const auto taken = connector.takeBulkRequestStats();
    EXPECT_EQ(taken.requests, 0U) << "taking the stats resets them";
    EXPECT_EQ(taken.bytes, 0U);
}

TEST_F(IndexerConnectorSyncTest, BulkRequestStatsIncludeSplitChunks)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<int> postCount {0};
    std::atomic<size_t> postedBytes {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount, &postedBytes](auto requestParams, auto postParams, auto)
            {
                const std::string body = extractBulkBody(requestParams);
                postedBytes += body.size();
                // Reject the first (multi-operation) frame with 413; accept the two halves.
                if (postCount++ == 0)
                {
                    respondBulkError(postParams, "Payload too large", 413);
                }
                else
                {
                    respondBulkSuccess(postParams);
                }
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    connector.bulkIndex("id1", "index1", R"({"f":"a"})");
    connector.bulkIndex("id2", "index1", R"({"f":"b"})");
    connector.flush();

    EXPECT_EQ(postCount.load(), 3);
    const auto stats = connector.takeBulkRequestStats();
    EXPECT_EQ(stats.requests, 3U) << "the rejected full frame and both chunks are all real requests";
    EXPECT_EQ(stats.bytes, postedBytes.load());
}

// ============================================================================
// Failure categories and the idempotency contract (R-07 / R-11)
// ============================================================================

TEST_F(IndexerConnectorSyncTest, FlushFailuresCarryTheirCause)
{
    config["max_retry_attempts"] = 2;
    config["max_retry_duration_seconds"] = 0;

    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::atomic<long> statusToReturn {429};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&statusToReturn](auto, auto postParams, auto)
            {
                if (statusToReturn.load() == 200)
                {
                    // A 200 whose items report a real (non-conflict) failure.
                    respondBulkSuccess(postParams,
                                       R"({"took":1,"errors":true,"items":[{"index":{"_id":"id1","status":400,)"
                                       R"("error":{"type":"mapper_parsing_exception","reason":"bad field"}}}]})");
                }
                else
                {
                    respondBulkError(postParams, "Too many requests", statusToReturn.load());
                }
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    connector.bulkIndex("id1", "index1", R"({"f":"a"})");
    try
    {
        connector.flush();
        FAIL() << "a permanently rate-limited flush must throw";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::RetryExhausted);
    }

    statusToReturn.store(200);
    connector.bulkIndex("id1", "index1", R"({"f":"a"})");
    try
    {
        connector.flush();
        FAIL() << "rejected documents must fail the flush";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_EQ(e.category(), IndexerConnectorException::Category::DocumentRejected);
    }
}

/**
 * R-11, idempotency as a contract: replaying a session the indexer already applied -- the exact
 * recovery this module's 500/503-then-re-POST design leans on -- must stage byte-identical
 * operations and be confirmed by the indexer, never duplicated and never reported as a failure.
 * A versioned item is a scripted update: the replay of the same version is rewritten by the
 * version-guarded script and answered 200 `updated`; the delete of a document that is already gone answers 404.
 */
TEST_F(IndexerConnectorSyncTest, ReplayingAnAppliedSessionIsANoOpNotADuplicate)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    std::vector<std::string> bodies;
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&bodies](auto requestParams, auto postParams, auto)
            {
                bodies.push_back(extractBulkBody(requestParams));
                if (bodies.size() == 1)
                {
                    respondBulkSuccess(postParams);
                    return;
                }
                // The replay: the update is rewritten at the same version, the document is already deleted.
                respondBulkSuccess(postParams,
                                   R"({"took":1,"errors":true,"items":[)"
                                   R"({"update":{"_id":"cluster_agent1_doc1","status":200,"result":"updated"}},)"
                                   R"({"delete":{"_id":"cluster_agent1_doc2","status":404,"result":"not_found"}}]})");
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    const auto stageSession = [&connector]()
    {
        connector.bulkIndex("cluster_agent1_doc1", "index1", R"({"f":"a"})", "7");
        connector.bulkDelete("cluster_agent1_doc2", "index1");
    };

    stageSession();
    EXPECT_NO_THROW(connector.flush());

    stageSession();
    EXPECT_NO_THROW(connector.flush()) << "a full replay must be confirmed, not failed";

    ASSERT_EQ(bodies.size(), 2U);
    EXPECT_EQ(bodies[0], bodies[1]) << "deterministic ids and versions: the replay is byte-identical";
}

TEST_F(IndexerConnectorSyncTest, ANoopUpdateItemIsASuccessWhenTheBulkReportsErrors)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    // `errors` is set by the already-absent delete, so every item is validated one by one: the update the script
    // skipped because nothing changed answers 200 `noop` and must count as applied.
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [this](auto, auto postParams, auto)
            {
                respondBulkSuccess(postParams,
                                   R"({"took":1,"errors":true,"items":[)"
                                   R"({"update":{"_id":"cluster_agent1_doc1","status":200,"result":"noop"}},)"
                                   R"({"delete":{"_id":"cluster_agent1_doc2","status":404,"result":"not_found"}}]})");
            }));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    connector.bulkIndex("cluster_agent1_doc1", "index1", R"({"f":"a"})", "7");
    connector.bulkDelete("cluster_agent1_doc2", "index1");

    EXPECT_NO_THROW(connector.flush());
    EXPECT_FALSE(logs.containsAtLevel(Log::LOGLEVEL_WARNING, "Version conflict"));
}

TEST_F(IndexerConnectorSyncTest, TimerFlushWithEveryNodeDownLogsAWarning)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext())
        .WillRepeatedly(Invoke(
            []() -> std::string
            { throw IndexerConnectorException("No available server. Unavailable nodes: mockserver:9200: down"); }));
    EXPECT_CALL(mockHttpRequest, post(_, _, _)).Times(0);

    config["flush_interval_seconds"] = 1;
    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("id1", "index1", R"({"field":"value1"})");
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!logs.containsAtLevel(Log::LOGLEVEL_WARNING, "Error processing bulk: No available server") &&
           std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_TRUE(logs.containsAtLevel(Log::LOGLEVEL_WARNING, "Error processing bulk: No available server"));
}

// =============================================================================
// What the connector accepts from the indexer: size, depth, redirections, error text
// =============================================================================

// A search bounds the answer it keeps and refuses to follow a redirection: the request carries the indexer
// credentials.
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryBoundsItsAnswerAndFollowsNoRedirection)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    size_t maxResponseSize {0};
    bool followRedirects {true};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [&maxResponseSize, &followRedirects](
                auto /*requestParams*/, const auto& postParams, const ConfigurationParameters& configParams)
            {
                maxResponseSize = configParams.maxResponseSize;
                followRedirects = configParams.followRedirects;
                std::get<TPostRequestParameters<const std::string&>>(postParams)
                    .onSuccess(R"({"hits":{"total":{"value":0},"hits":[]}})");
            }));

    nlohmann::json searchQuery;
    searchQuery["query"]["match_all"] = nlohmann::json::object();
    connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);

    EXPECT_EQ(maxResponseSize, size_t {128} * 1024 * 1024);
    EXPECT_FALSE(followRedirects);
}

// An answer nested deeper than the limit fails the search at once, like any other 2xx body that is not usable:
// callers copy and serialise the result, and both recurse once per level.
TEST_F(IndexerConnectorSyncTest, ExecuteSearchQueryRefusesAnAnswerNestedTooDeep)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    IndexerConnectorSyncImplTest connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));

    const std::string deepAnswer = R"({"hits":{"total":{"value":1},"hits":[{"_id":"d","_source":)" +
                                   std::string(100000, '[') + std::string(100000, ']') + R"(}]}})";
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(1)
        .WillOnce(Invoke([&deepAnswer](auto /*requestParams*/, const auto& postParams, auto /*configParams*/)
                         { std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(deepAnswer); }));

    nlohmann::json searchQuery;
    searchQuery["query"]["match_all"] = nlohmann::json::object();

    try
    {
        connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);
        FAIL() << "Expected an IndexerConnectorException";
    }
    catch (const IndexerConnectorException& e)
    {
        const std::string message {e.what()};
        EXPECT_THAT(message, HasSubstr("Search query returned an invalid response"));
        EXPECT_THAT(message, HasSubstr("response nested deeper than 256 levels"));
        EXPECT_LT(message.size(), 1024u) << "the refused body must not be carried whole";
    }
}

// A bulk answer nested too deep confirms nothing: it is a failed bulk, not a crash.
TEST(IndexerConnectorSyncBulkResponseTest, ValidateBulkResponseRefusesAnAnswerNestedTooDeep)
{
    const std::string deepAnswer = R"({"errors":true,"items":[{"index":{"status":400,"error":)" +
                                   std::string(100000, '[') + std::string(100000, ']') + R"(}}]})";

    EXPECT_FALSE(validateBulkResponse(deepAnswer, "test"));
}

// The indexer's words in a per-item failure line are quoted on one line, bounded.
TEST(IndexerConnectorSyncBulkResponseTest, ValidateBulkResponseLogsTheIndexerReasonOnOneBoundedLine)
{
    ScopedLogCapture logs;

    const std::string answer = "{\"errors\":true,\"items\":[{\"index\":{\"_id\":\"1\",\"status\":400,\"error\":"
                               "{\"type\":\"mapper_parsing_exception\",\"reason\":\"failed to parse\\n2026/01/01 "
                               "forged line " +
                               std::string(4096, 'x') + "\"}}}]}";

    EXPECT_FALSE(validateBulkResponse(answer, "test"));

    EXPECT_TRUE(logs.containsAtLevel(Log::LOGLEVEL_WARNING,
                                     R"(Indexing failure for index operation (status 400): failed to parse\n2026)"));
    EXPECT_FALSE(logs.contains("failed to parse\n2026")) << "the reason must not break the line";
    EXPECT_FALSE(logs.contains(std::string(600, 'x'))) << "the reason must be cut";
}

// A search answer is document content: at the most verbose level it is still quoted bounded and on one line.
TEST_F(IndexerConnectorSyncTest, SearchAnswerIsNotWrittenRawToTheLog)
{
    ScopedLogCapture logs;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));

    const std::string answer = "{\"hits\":{\"total\":{\"value\":1},\n\"hits\":[{\"_source\":{\"padding\":\"" +
                               std::string(600, 'p') + "\",\"user\":\"document-content-marker\"}}]}}";
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [&answer](auto, auto postParams, auto)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(answer);
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(std::string {answer});
                }
            }));

    IndexerConnectorSyncImplSmallBulk connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    nlohmann::json searchQuery;
    searchQuery["query"]["term"]["wazuh.agent.id"] = "001";
    connector.executeSearchQuery("wazuh-states-vulnerabilities", searchQuery);

    EXPECT_TRUE(logs.contains("Search query response: ")) << "the line under test was not captured";
    EXPECT_FALSE(logs.contains("document-content-marker")) << "content past the quoted length reached the log";
    EXPECT_FALSE(logs.contains("},\n\"hits\"")) << "a raw newline of the answer was written to the log";
}

namespace
{
    using StoredIds = std::unordered_set<std::string>;
}

// Only the items a failed bulk would not fail for count as stored, and only for a caller that asks.
TEST(IndexerConnectorSyncBulkResponseTest, ValidateBulkResponseReportsTheItemsThatAreDone)
{
    std::unordered_set<std::string> stored;
    const std::string mixed = R"({"errors":true,"items":[
        {"index":{"_id":"rejected","status":400,"error":{"type":"mapper_parsing_exception"}}},
        {"index":{"_id":"created","status":201}}
    ]})";
    EXPECT_FALSE(validateBulkResponse(mixed, "test", &stored));
    EXPECT_EQ(stored, StoredIds({"created"}));
    EXPECT_FALSE(validateBulkResponse(mixed, "test"));

    // Each kind of item that counts as done, on its own next to a rejected one.
    for (const auto& [id, done] : std::map<std::string, std::string> {
             {"deleted", R"({"delete":{"_id":"deleted","status":200}})"},
             {"same-version",
              R"({"index":{"_id":"same-version","status":409,"error":{"type":"version_conflict_engine_exception"}}})"},
             {"already-absent", R"({"delete":{"_id":"already-absent","status":404,"result":"not_found"}})"}})
    {
        stored.clear();
        const auto answer =
            std::string(R"({"errors":true,"items":[)") + done +
            R"(,{"index":{"_id":"rejected","status":400,"error":{"type":"mapper_parsing_exception"}}}]})";
        EXPECT_FALSE(validateBulkResponse(answer, "test", &stored));
        EXPECT_EQ(stored, StoredIds({id}));
    }

    // Failures that are not done: a refused update, a delete on a missing index, a rejected document.
    stored.clear();
    const std::string rejected = R"({"errors":true,"items":[
        {"update":{"_id":"update-conflict","status":409,"error":{"type":"version_conflict_engine_exception"}}},
        {"delete":{"_id":"no-index","status":404,"error":{"type":"index_not_found_exception"}}},
        {"index":{"_id":"rejected","status":400,"error":{"type":"mapper_parsing_exception"}}}
    ]})";
    EXPECT_FALSE(validateBulkResponse(rejected, "test", &stored));
    EXPECT_TRUE(stored.empty());

    const std::string clean =
        R"({"errors":false,"items":[{"index":{"_id":"a","status":201}},{"delete":{"_id":"b","status":200}}]})";
    EXPECT_TRUE(validateBulkResponse(clean, "test", &stored));
    EXPECT_EQ(stored, StoredIds({"a", "b"}));

    // A clean answer without its items confirms no id, and is still a success.
    stored.clear();
    EXPECT_TRUE(validateBulkResponse(R"({"errors":false})", "test", &stored));
    EXPECT_TRUE(stored.empty());
}

namespace
{
    /// A `_bulk` answer for `body`: every action is stored except those whose id is in `rejected`.
    std::string bulkAnswerRejecting(const std::string& body, const std::set<std::string>& rejected)
    {
        nlohmann::json answer {{"took", 3}, {"errors", false}, {"items", nlohmann::json::array()}};
        std::istringstream stream {body};
        std::string line;
        while (std::getline(stream, line))
        {
            const auto action = nlohmann::json::parse(line);
            const auto& operation = action.begin().key();
            const auto id = action.begin().value().at("_id").get<std::string>();
            nlohmann::json item {{"_index", "wazuh-states-vulnerabilities"}, {"_id", id}};
            if (rejected.contains(id))
            {
                answer["errors"] = true;
                item["status"] = 400;
                item["error"] = {{"type", "mapper_parsing_exception"}, {"reason", "failed to parse"}};
            }
            else
            {
                item["status"] = operation == "delete" ? 200 : 201;
                item["result"] = operation == "delete" ? "deleted" : "created";
            }
            answer["items"].push_back({{operation, item}});
            if (operation != "delete")
            {
                std::getline(stream, line); // the document line
            }
        }
        return answer.dump();
    }
} // namespace

TEST_F(IndexerConnectorSyncTest, TrackStoredSeesTheStoredItemsOfAPartlyRejectedFlush)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [](auto requestParams, auto postParams, auto)
            { respondBulkSuccess(postParams, bulkAnswerRejecting(extractBulkBody(requestParams), {"CVE-3"})); }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.trackStored();
        connector.bulkIndex("CVE-1", "wazuh-states-vulnerabilities", R"({"v":"1"})");
        connector.bulkDelete("CVE-2", "wazuh-states-vulnerabilities");
        connector.bulkIndex("CVE-3", "wazuh-states-vulnerabilities", R"({"v":"3"})");
        connector.bulkIndex("CVE-4", "wazuh-states-vulnerabilities", R"({"v":"4"})");
    }

    const auto e = captureException([&connector]() { connector.flush(); });
    EXPECT_EQ(std::string(e.what()), "Bulk operation had indexing failures");
    EXPECT_EQ(e.category(), IndexerConnectorException::Category::DocumentRejected);
    EXPECT_EQ(connector.takeStored(), StoredIds({"CVE-1", "CVE-2", "CVE-4"}));
}

// The first chunk of a 413 split answers `errors:false` and is stored before the second one is rejected whole.
TEST_F(IndexerConnectorSyncTest, TrackStoredKeepsAChunkStoredBeforeARejectedChunk)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    std::atomic<int> postCount {0};
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillRepeatedly(Invoke(
            [&postCount](auto requestParams, auto postParams, auto)
            {
                if (++postCount == 1)
                {
                    respondBulkError(postParams, "Payload Too Large", 413);
                    return;
                }
                respondBulkSuccess(postParams,
                                   bulkAnswerRejecting(extractBulkBody(requestParams), {"CVE-b1", "CVE-b2"}));
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.trackStored();
        connector.bulkIndex("CVE-a1", "wazuh-states-vulnerabilities", R"({"v":"a1"})");
        connector.bulkIndex("CVE-a2", "wazuh-states-vulnerabilities", R"({"v":"a2"})");
        connector.bulkIndex("CVE-b1", "wazuh-states-vulnerabilities", R"({"v":"b1"})");
        connector.bulkIndex("CVE-b2", "wazuh-states-vulnerabilities", R"({"v":"b2"})");
    }

    const auto e = captureException([&connector]() { connector.flush(); });
    EXPECT_EQ(postCount.load(), 3);
    EXPECT_EQ(std::string(e.what()), "Bulk chunk operation had indexing failures");
    EXPECT_EQ(e.category(), IndexerConnectorException::Category::DocumentRejected);
    EXPECT_EQ(connector.takeStored(), StoredIds({"CVE-a1", "CVE-a2"}));
}

// A flush that staging triggers at the bulk size stores its part before the caller's own flush fails.
TEST_F(IndexerConnectorSyncTest, TrackStoredKeepsASizeTriggeredFlushWhenTheFinalFlushIsRejected)
{
    config["max_bulk_size"] = 1;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillRepeatedly(Invoke(
            [](auto requestParams, auto postParams, auto)
            { respondBulkSuccess(postParams, bulkAnswerRejecting(extractBulkBody(requestParams), {"CVE-s2"})); }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.trackStored();
        connector.bulkIndex("CVE-s1", "wazuh-states-vulnerabilities", R"({"v":"s1"})");
        // Sends s1 on its own.
        connector.bulkIndex("CVE-s2", "wazuh-states-vulnerabilities", R"({"v":"s2"})");
    }

    const auto e = captureException([&connector]() { connector.flush(); });
    EXPECT_EQ(std::string(e.what()), "Bulk operation had indexing failures");
    EXPECT_EQ(connector.takeStored(), StoredIds({"CVE-s1"}));
}

// The size-triggered flush that fails throws from bulkIndex(), inside the caller's staging.
TEST_F(IndexerConnectorSyncTest, TrackStoredKeepsAnEarlierSizeTriggeredFlushWhenBulkIndexThrows)
{
    config["max_bulk_size"] = 1;
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillRepeatedly(Invoke(
            [](auto requestParams, auto postParams, auto)
            { respondBulkSuccess(postParams, bulkAnswerRejecting(extractBulkBody(requestParams), {"CVE-s2"})); }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.trackStored();
        connector.bulkIndex("CVE-s1", "wazuh-states-vulnerabilities", R"({"v":"s1"})");
        connector.bulkIndex("CVE-s2", "wazuh-states-vulnerabilities", R"({"v":"s2"})");
        const auto e = captureException(
            [&connector]() { connector.bulkIndex("CVE-s3", "wazuh-states-vulnerabilities", R"({"v":"s3"})"); });
        EXPECT_EQ(std::string(e.what()), "Bulk operation had indexing failures");
    }

    EXPECT_EQ(connector.takeStored(), StoredIds({"CVE-s1"}));
}

// Without trackStored() a flush tracks nothing and fails exactly as it always did.
TEST_F(IndexerConnectorSyncTest, StoredIsNotTrackedWithoutTrackStored)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [](auto requestParams, auto postParams, auto)
            { respondBulkSuccess(postParams, bulkAnswerRejecting(extractBulkBody(requestParams), {"CVE-2"})); }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("CVE-1", "wazuh-states-vulnerabilities", R"({"v":"1"})");
        connector.bulkIndex("CVE-2", "wazuh-states-vulnerabilities", R"({"v":"2"})");
    }

    const auto e = captureException([&connector]() { connector.flush(); });
    EXPECT_EQ(std::string(e.what()), "Bulk operation had indexing failures");
    EXPECT_EQ(e.category(), IndexerConnectorException::Category::DocumentRejected);
    EXPECT_TRUE(connector.takeStored().empty());
}

// A bulk the indexer rejects whole stored nothing.
TEST_F(IndexerConnectorSyncTest, TrackStoredIsEmptyWhenEveryItemIsRejected)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .WillOnce(Invoke(
            [](auto requestParams, auto postParams, auto)
            {
                respondBulkSuccess(postParams, bulkAnswerRejecting(extractBulkBody(requestParams), {"CVE-1", "CVE-2"}));
            }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.trackStored();
        connector.bulkIndex("CVE-1", "wazuh-states-vulnerabilities", R"({"v":"1"})");
        connector.bulkDelete("CVE-2", "wazuh-states-vulnerabilities");
    }

    const auto e = captureException([&connector]() { connector.flush(); });
    EXPECT_EQ(std::string(e.what()), "Bulk operation had indexing failures");
    EXPECT_TRUE(connector.takeStored().empty());
}

// takeStored() ends the tracking: the next scan on the connector, or its flush thread, does not set it.
TEST_F(IndexerConnectorSyncTest, TakeStoredStopsTracking)
{
    auto mockSelector = std::make_unique<NiceMock<MockServerSelector>>();
    EXPECT_CALL(*mockSelector, getNext()).WillRepeatedly(Return("mockserver:9200"));
    EXPECT_CALL(mockHttpRequest, post(_, _, _))
        .Times(2)
        .WillRepeatedly(
            Invoke([](auto requestParams, auto postParams, auto)
                   { respondBulkSuccess(postParams, bulkAnswerRejecting(extractBulkBody(requestParams), {})); }));

    IndexerConnectorSyncImplNoFlushInterval connector(config, nullptr, &mockHttpRequest, std::move(mockSelector));
    {
        auto lock = connector.scopeLock();
        connector.trackStored();
        connector.bulkIndex("CVE-1", "wazuh-states-vulnerabilities", R"({"v":"1"})");
    }
    connector.flush();
    EXPECT_EQ(connector.takeStored(), StoredIds({"CVE-1"}));

    {
        auto lock = connector.scopeLock();
        connector.bulkIndex("CVE-2", "wazuh-states-vulnerabilities", R"({"v":"2"})");
    }
    connector.flush();
    EXPECT_TRUE(connector.takeStored().empty());
}
