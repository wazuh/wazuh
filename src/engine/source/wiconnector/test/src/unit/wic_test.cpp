// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <wiconnector/mockIndexerConnectorAsync.hpp>
#include <wiconnector/windexerconnector.hpp>

#include <algorithm>
#include <atomic>
#include <base/logCapture.hpp>
#include <base/logging.hpp>
#include <base/utils/generator.hpp>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <keyStore.hpp>
#include <mutex>
#include <numeric>
#include <string>
#include <thread>
#include <vector>

#include "indexerConnectorAsyncAdapter.hpp"

namespace
{
bool seedIndexerCredentials()
{
    try
    {
        // Keystore::put() opens `queue/keystore` relative to the working directory and creates the
        // store itself, but not the directory above it.
        std::filesystem::create_directories("queue");
        Keystore::put("indexer", "username", "test-user");
        Keystore::put("indexer", "password", "test-password");
        return true;
    }
    catch (const std::exception&)
    {
        return false;
    }
}

/// Seeded before main(): the connector caches the indexer credentials on its first use and throws
/// when they are unset.
const bool g_credentialsSeeded = seedIndexerCredentials();
} // namespace

class WIndexerConnectorTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        logging::testInit(logging::Level::Debug);
        logFunction = logging::createStandaloneLogFunction();
    }

    void TearDown() override
    {
        // Clean up any resources if needed
    }

    wiconnector::LogFunctionType logFunction;
    const std::size_t maxHitsPerRequest {1000};
};

// Test Config class functionality
class ConfigTest : public ::testing::Test
{
};

TEST_F(ConfigTest, BasicConfigToJson)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    std::string jsonStr = config.toJson();

    // Verify the JSON contains expected fields
    EXPECT_TRUE(jsonStr.find("\"hosts\"") != std::string::npos);
    EXPECT_TRUE(jsonStr.find("\"max_retry_delay_seconds\"") != std::string::npos);
    EXPECT_TRUE(jsonStr.find("localhost:9200") != std::string::npos);
}

TEST_F(ConfigTest, ConfigWithSSLToJson)
{
    wiconnector::Config config;
    config.hosts = {"https://localhost:9200"};
    config.ssl.cacert = {"/path/to/ca.crt"};
    config.ssl.cert = "/path/to/client.crt";
    config.ssl.key = "/path/to/client.key";

    std::string jsonStr = config.toJson();

    // Verify SSL fields are present
    EXPECT_TRUE(jsonStr.find("\"ssl\"") != std::string::npos);
    EXPECT_TRUE(jsonStr.find("\"certificate_authorities\"") != std::string::npos);
    EXPECT_TRUE(jsonStr.find("\"certificate\"") != std::string::npos);
    EXPECT_TRUE(jsonStr.find("\"key\"") != std::string::npos);
}

TEST_F(ConfigTest, ConfigWithoutCredentialsToJson)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    std::string jsonStr = config.toJson();

    // Credentials come from the keystore, never from Config
    EXPECT_TRUE(jsonStr.find("\"username\"") == std::string::npos);
    EXPECT_TRUE(jsonStr.find("\"password\"") == std::string::npos);
}

TEST_F(ConfigTest, ConfigDefaultMaxRetryDelayToJson)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    const auto jsonConfig = nlohmann::json::parse(config.toJson());

    ASSERT_TRUE(jsonConfig.contains("max_retry_delay_seconds"));
    EXPECT_EQ(jsonConfig["max_retry_delay_seconds"].get<std::size_t>(), 15U);
}

TEST_F(ConfigTest, ConfigMaxRetryDelayMaximumValueToJson)
{
    constexpr std::size_t MAX_RETRY_DELAY_SECONDS {3600};

    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};
    config.maxRetryDelaySeconds = MAX_RETRY_DELAY_SECONDS;

    const auto jsonConfig = nlohmann::json::parse(config.toJson());

    ASSERT_TRUE(jsonConfig.contains("max_retry_delay_seconds"));
    EXPECT_EQ(jsonConfig["max_retry_delay_seconds"].get<std::size_t>(), MAX_RETRY_DELAY_SECONDS);
}

// Test WIndexerConnector construction
TEST_F(WIndexerConnectorTest, ConstructorWithValidConfig)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    EXPECT_NO_THROW({ wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest); });
}

TEST_F(WIndexerConnectorTest, ConstructorWithValidJsonConfig)
{
    std::string validJson = R"({
        "hosts": ["http://localhost:9200"]
    })";

    EXPECT_NO_THROW({ wiconnector::WIndexerConnector connector(validJson, maxHitsPerRequest); });
}

TEST_F(WIndexerConnectorTest, ConstructorWithEmptyJsonConfig)
{
    std::string emptyJson = "";

    EXPECT_THROW({ wiconnector::WIndexerConnector connector(emptyJson, maxHitsPerRequest); }, std::runtime_error);
}

TEST_F(WIndexerConnectorTest, ConstructorWithInvalidJsonConfig)
{
    std::string invalidJson = "{ invalid json }";

    EXPECT_THROW({ wiconnector::WIndexerConnector connector(invalidJson, maxHitsPerRequest); }, std::runtime_error);
}

// Test that constructor throws when maxHitsPerRequest is zero
TEST_F(WIndexerConnectorTest, ConstructorMaxHitsToZero)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    // Should not throw maxHitsPerRequest set to 0 will fallback to 1.
    EXPECT_NO_THROW({ wiconnector::WIndexerConnector connector(config, logFunction, 0); });
}

// Test indexing functionality
TEST_F(WIndexerConnectorTest, IndexValidData)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"}; // This will likely fail to connect, but that's OK for unit test

    wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest);

    // This should not throw, even if connection fails (it logs warnings internally)
    EXPECT_NO_THROW({ connector.index("test-index", R"({"field": "value"})"); });
}

TEST_F(WIndexerConnectorTest, IndexEmptyIndex)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest);

    // Should handle empty index name gracefully
    EXPECT_NO_THROW({ connector.index("", R"({"field": "value"})"); });
}

TEST_F(WIndexerConnectorTest, IndexEmptyData)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest);

    // Should handle empty data gracefully
    EXPECT_NO_THROW({ connector.index("test-index", ""); });
}

// Test shutdown functionality
TEST_F(WIndexerConnectorTest, ShutdownConnector)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest);

    // Shutdown should work without throwing
    EXPECT_NO_THROW({ connector.shutdown(); });

    // After shutdown, indexing should still not throw (but will log debug message)
    EXPECT_NO_THROW({ connector.index("test-index", R"({"field": "value"})"); });
}

// Test thread safety
TEST_F(WIndexerConnectorTest, ConcurrentIndexing)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest);

    std::vector<std::thread> threads;
    const int numThreads = 5;
    const int numOperationsPerThread = 10;

    // Launch multiple threads that index data concurrently
    for (int i = 0; i < numThreads; ++i)
    {
        threads.emplace_back(
            [&connector, numOperationsPerThread, i]()
            {
                for (int j = 0; j < numOperationsPerThread; ++j)
                {
                    std::string data =
                        R"({"thread": )" + std::to_string(i) + R"(, "operation": )" + std::to_string(j) + "}";
                    connector.index("test-index-" + std::to_string(i), data);
                }
            });
    }

    // Wait for all threads to complete
    for (auto& thread : threads)
    {
        thread.join();
    }

    // If we reach here without crashing, thread safety test passed
    SUCCEED();
}

TEST_F(WIndexerConnectorTest, ConcurrentIndexingAndShutdown)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest);

    std::atomic<bool> shouldStop {false};
    std::vector<std::thread> threads;

    // Launch indexing threads
    for (int i = 0; i < 3; ++i)
    {
        threads.emplace_back(
            [&connector, &shouldStop, i]()
            {
                int counter = 0;
                while (!shouldStop.load())
                {
                    std::string data =
                        R"({"thread": )" + std::to_string(i) + R"(, "counter": )" + std::to_string(counter++) + "}";
                    connector.index("test-index", data);
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                }
            });
    }

    // Let threads run for a bit
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // Shutdown the connector while threads are running
    EXPECT_NO_THROW({ connector.shutdown(); });

    // Stop the threads
    shouldStop = true;
    for (auto& thread : threads)
    {
        thread.join();
    }

    SUCCEED();
}

// Test requestShutdown is callable and is non-destructive
TEST_F(WIndexerConnectorTest, RequestShutdownIsNonDestructive)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest);

    // requestShutdown only sets a flag; should not throw and should not destroy the connector
    EXPECT_NO_THROW({ connector.requestShutdown(); });

    // Indexing should still be possible after requestShutdown (only the destructive shutdown
    // resets the underlying async connector).
    EXPECT_NO_THROW({ connector.index("test-index", R"({"field": "value"})"); });
}

// Test that requestShutdown followed by shutdown works cleanly
TEST_F(WIndexerConnectorTest, RequestShutdownThenShutdown)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest);

    EXPECT_NO_THROW({ connector.requestShutdown(); });
    EXPECT_NO_THROW({ connector.shutdown(); });
}

// Test that requestShutdown is idempotent (safe to call multiple times)
TEST_F(WIndexerConnectorTest, RequestShutdownIdempotent)
{
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest);

    EXPECT_NO_THROW({ connector.requestShutdown(); });
    EXPECT_NO_THROW({ connector.requestShutdown(); });
    EXPECT_NO_THROW({ connector.requestShutdown(); });
}

// Integration-style test (will be skipped if no real indexer available)
TEST_F(WIndexerConnectorTest, DISABLED_IntegrationTest)
{
    // This test is disabled by default as it requires a real Elasticsearch/OpenSearch instance
    wiconnector::Config config;
    config.hosts = {"http://localhost:9200"};

    wiconnector::WIndexerConnector connector(config, logFunction, maxHitsPerRequest);

    // Try to index some data
    connector.index("test-integration-index", R"({
        "timestamp": "2025-09-18T10:00:00Z",
        "level": "INFO",
        "message": "Test message from WIndexerConnector integration test",
        "source": "wic_test"
    })");

    // Give some time for async operation
    std::this_thread::sleep_for(std::chrono::seconds(2));

    SUCCEED() << "Integration test completed. Check your indexer for the document.";
}

/****************************************************************************************
 * Mock-backed tests for the indexer-async-facing methods.
 *
 ****************************************************************************************/

using ::testing::_;
using ::testing::An;
using ::testing::DoAll;
using ::testing::HasSubstr;
using ::testing::Invoke;
using ::testing::NiceMock;
using ::testing::Return;
using ::testing::SaveArg;
using ::testing::Throw;

namespace
{

using namespace std::chrono_literals;

/// Clock that only moves when the code under test sleeps or a test advances it.
struct FakeTiming
{
    std::chrono::steady_clock::time_point now {};
    std::vector<std::chrono::milliseconds> sleeps; ///< Every slice slept, in order
    std::vector<double> jitters;                   ///< Jitter of each retry; 0 once used up
    std::size_t nextJitter {0};
    std::function<void(std::chrono::milliseconds)> onSleep; ///< Called after each slice

    wiconnector::RetryTiming timing()
    {
        return {[this]() { return now; },
                [this](std::chrono::milliseconds slice)
                {
                    sleeps.push_back(slice);
                    now += slice;
                    if (onSleep)
                    {
                        onSleep(slice);
                    }
                },
                [this]() { return nextJitter < jitters.size() ? jitters[nextJitter++] : 0.0; }};
    }

    std::chrono::milliseconds slept() const
    {
        std::chrono::milliseconds total {0};
        for (const auto& slice : sleeps)
        {
            total += slice;
        }
        return total;
    }
};

/// One page search as the backend received it.
struct PageCall
{
    std::string pitId;
    std::size_t size;
    std::optional<nlohmann::json> searchAfter;
    std::chrono::milliseconds sleptBefore; ///< Time slept by the retry since the previous search
};

/**
 * @brief An IOC index of @p total documents served by search_after, as many per page as the request asks for.
 *
 * Before answering call @p n (0-based), `beforeAnswer(n)` may throw (the failure of that call) or advance the clock.
 */
struct PagedIocBackend
{
    std::size_t total {0};
    std::function<void(std::size_t)> beforeAnswer;
    std::function<void()> onConsumerCheck; ///< Called when the consumer check is searched (not a page)
    FakeTiming* timing {nullptr};
    std::vector<PageCall> calls;

    static nlohmann::json hitOf(std::size_t i)
    {
        const auto name = fmt::format("ioc-{:05}", i);
        return {{"_id", name},
                {"_source", {{"document", {{"name", name}, {"type", "ip"}}}}},
                {"sort", nlohmann::json::array({i, name})}};
    }

    nlohmann::json answer(const PointInTime& pit, std::size_t size, const std::optional<nlohmann::json>& searchAfter)
    {
        const auto slept = timing != nullptr ? timing->slept() : 0ms;
        std::chrono::milliseconds before = slept;
        for (const auto& call : calls)
        {
            before -= call.sleptBefore;
        }
        calls.push_back({pit.getPitId(), size, searchAfter, before});

        if (beforeAnswer)
        {
            beforeAnswer(calls.size() - 1);
        }

        const std::size_t start = searchAfter.has_value() ? searchAfter->at(0).get<std::size_t>() + 1 : 0;
        nlohmann::json hits = nlohmann::json::array();
        for (std::size_t i = start; i < total && hits.size() < size; ++i)
        {
            hits.push_back(hitOf(i));
        }
        return {{"hits", hits}};
    }

    void install(NiceMock<wiconnector::mocks::MockIndexerConnectorAsync>& mock)
    {
        ON_CALL(mock, search(An<const PointInTime&>(), _, _, _, _, _))
            .WillByDefault(Invoke(
                [this](const PointInTime& pit,
                       std::size_t size,
                       const nlohmann::json& query,
                       const nlohmann::json&,
                       const std::optional<nlohmann::json>& searchAfter,
                       const std::optional<nlohmann::json>&) -> nlohmann::json
                {
                    if (query.contains("ids") && query["ids"]["values"][0] == "consumer")
                    {
                        if (onConsumerCheck)
                        {
                            onConsumerCheck();
                        }
                        return {{"total", {{"value", 1}}},
                                {"hits",
                                 {{{"_source", {{"status", "ready"}}}, {"sort", nlohmann::json::array({0, "c"})}}}}};
                    }
                    return answer(pit, size, searchAfter);
                }));
    }
};

} // namespace

class WIndexerConnectorMockTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        logging::testInit(logging::Level::Debug);
        mockOwned = std::make_unique<NiceMock<wiconnector::mocks::MockIndexerConnectorAsync>>();
        mock = mockOwned.get();
    }

    /// Build the connector.
    std::unique_ptr<wiconnector::WIndexerConnector> makeConnector(std::size_t maxHits = 1000)
    {
        return std::make_unique<wiconnector::WIndexerConnector>(std::move(mockOwned), maxHits);
    }

    static PointInTime makePit(const std::string& id = "pit-id-1") { return PointInTime(id, 1234567890ULL, "5m"); }

    /// Serve page searches from an IOC index of @p total documents, on the fake clock.
    void servePages(std::size_t total)
    {
        ON_CALL(*mock, createPointInTime(_, _, _)).WillByDefault(Return(makePit()));
        backend.total = total;
        backend.timing = &clock;
        backend.install(*mock);
    }

    /// Build the connector with the fake clock.
    std::unique_ptr<wiconnector::WIndexerConnector> makeRetryingConnector()
    {
        return std::make_unique<wiconnector::WIndexerConnector>(std::move(mockOwned), 1000, clock.timing());
    }

    /// Streams the IOCs, returning the names received.
    static std::vector<std::string> stream(wiconnector::WIndexerConnector& connector, std::size_t batchSize)
    {
        std::vector<std::string> names;
        connector.streamIocsByType(
            "ip", batchSize, [&names](const std::string& name, const std::string&) { names.push_back(name); });
        return names;
    }

    static std::vector<std::string> allNames(std::size_t total)
    {
        std::vector<std::string> names;
        for (std::size_t i = 0; i < total; ++i)
        {
            names.push_back(fmt::format("ioc-{:05}", i));
        }
        return names;
    }

    std::unique_ptr<NiceMock<wiconnector::mocks::MockIndexerConnectorAsync>> mockOwned;
    NiceMock<wiconnector::mocks::MockIndexerConnectorAsync>* mock {nullptr};
    FakeTiming clock;
    PagedIocBackend backend;
};

/**************************
 * getQueueSize / getDroppedEvents / getRequeuedEvents
 **************************/
TEST_F(WIndexerConnectorMockTest, GetQueueSizeForwardsToBackend)
{
    EXPECT_CALL(*mock, getQueueSize()).WillOnce(Return(uint64_t {42}));
    auto connector = makeConnector();
    EXPECT_EQ(connector->getQueueSize(), 42U);
}

TEST_F(WIndexerConnectorMockTest, GetQueueSizeReturnsZeroAfterShutdown)
{
    auto connector = makeConnector();
    connector->shutdown();
    EXPECT_EQ(connector->getQueueSize(), 0U);
}

TEST_F(WIndexerConnectorMockTest, GetDroppedEventsForwardsToBackend)
{
    EXPECT_CALL(*mock, getDroppedEvents()).WillOnce(Return(uint64_t {7}));
    auto connector = makeConnector();
    EXPECT_EQ(connector->getDroppedEvents(), 7U);
}

TEST_F(WIndexerConnectorMockTest, GetDroppedEventsReturnsZeroAfterShutdown)
{
    auto connector = makeConnector();
    connector->shutdown();
    EXPECT_EQ(connector->getDroppedEvents(), 0U);
}

TEST_F(WIndexerConnectorMockTest, GetRequeuedEventsForwardsToBackend)
{
    EXPECT_CALL(*mock, getRequeuedEvents()).WillOnce(Return(uint64_t {5}));
    auto connector = makeConnector();
    EXPECT_EQ(connector->getRequeuedEvents(), 5U);
}

TEST_F(WIndexerConnectorMockTest, GetRequeuedEventsReturnsZeroAfterShutdown)
{
    auto connector = makeConnector();
    connector->shutdown();
    EXPECT_EQ(connector->getRequeuedEvents(), 0U);
}

TEST_F(WIndexerConnectorMockTest, GetDeduplicatedEventsForwardsToBackend)
{
    EXPECT_CALL(*mock, getDeduplicatedEvents()).WillOnce(Return(uint64_t {5}));
    ON_CALL(*mock, getDroppedEvents()).WillByDefault(Return(uint64_t {7}));
    auto connector = makeConnector();
    EXPECT_EQ(connector->getDeduplicatedEvents(), 5U);
}

TEST_F(WIndexerConnectorMockTest, GetDeduplicatedEventsReturnsZeroAfterShutdown)
{
    auto connector = makeConnector();
    connector->shutdown();
    EXPECT_EQ(connector->getDeduplicatedEvents(), 0U);
}

/**************************
 * index()
 **************************/
TEST_F(WIndexerConnectorMockTest, IndexSwallowsIndexerConnectorException)
{
    EXPECT_CALL(*mock, indexDataStream(_, _, _)).WillOnce(Throw(IndexerConnectorException("boom")));
    auto connector = makeConnector();
    EXPECT_NO_THROW(connector->index("idx", R"({"a":1})"));
}

TEST_F(WIndexerConnectorMockTest, IndexSwallowsStdException)
{
    EXPECT_CALL(*mock, indexDataStream(_, _, _)).WillOnce(Throw(std::runtime_error("oops")));
    auto connector = makeConnector();
    EXPECT_NO_THROW(connector->index("idx", R"({"a":1})"));
}

namespace
{
struct IdCapture
{
    std::mutex mtx;
    std::vector<std::string> ids;
    std::vector<std::string> indices;
    std::vector<std::string> datas;
};

bool isValidDocId(const std::string& id)
{
    if (id.size() != base::utils::generators::DOC_ID_LENGTH)
    {
        return false;
    }
    return std::all_of(
        id.begin(), id.end(), [](unsigned char c) { return std::isalnum(c) != 0 || c == '_' || c == '-'; });
}

int failingRand(unsigned char*, int)
{
    return 0;
}

// Restores the previous random source when the test ends.
class DocIdRandSourceGuard
{
public:
    explicit DocIdRandSourceGuard(base::utils::generators::detail::RandBytesFn fn)
        : m_previous(base::utils::generators::detail::exchangeRandBytesForTesting(fn))
    {
    }

    ~DocIdRandSourceGuard() { base::utils::generators::detail::exchangeRandBytesForTesting(m_previous); }

    DocIdRandSourceGuard(const DocIdRandSourceGuard&) = delete;
    DocIdRandSourceGuard& operator=(const DocIdRandSourceGuard&) = delete;

private:
    base::utils::generators::detail::RandBytesFn m_previous;
};
} // namespace

TEST_F(WIndexerConnectorMockTest, IndexGeneratesDistinctIdPerCall)
{
    IdCapture cap;
    ON_CALL(*mock, indexDataStream(_, _, _))
        .WillByDefault(Invoke(
            [&cap](std::string_view index, std::string_view id, std::string_view data)
            {
                std::lock_guard<std::mutex> lock(cap.mtx);
                cap.indices.emplace_back(index);
                cap.ids.emplace_back(id);
                cap.datas.emplace_back(data);
            }));
    auto connector = makeConnector();
    const std::string body = R"({"a":1})";
    connector->index("idx", body);
    connector->index("idx", body);

    ASSERT_EQ(cap.ids.size(), 2U);
    EXPECT_EQ(cap.indices[0], "idx");
    EXPECT_EQ(cap.indices[1], "idx");
    EXPECT_EQ(cap.datas[0], body);
    EXPECT_EQ(cap.datas[1], body);
    EXPECT_NE(cap.ids[0], cap.ids[1]);
}

TEST_F(WIndexerConnectorMockTest, IndexPassesDocIdFormat)
{
    IdCapture cap;
    ON_CALL(*mock, indexDataStream(_, _, _))
        .WillByDefault(Invoke(
            [&cap](std::string_view, std::string_view id, std::string_view)
            {
                std::lock_guard<std::mutex> lock(cap.mtx);
                cap.ids.emplace_back(id);
            }));
    auto connector = makeConnector();
    connector->index("idx", R"({"a":1})");

    ASSERT_EQ(cap.ids.size(), 1U);
    EXPECT_EQ(cap.ids[0].size(), 27U);
    EXPECT_TRUE(isValidDocId(cap.ids[0])) << cap.ids[0];
}

TEST_F(WIndexerConnectorMockTest, IndexIdsUniqueAcrossThreads)
{
    constexpr int kThreads = 4;
    constexpr int kPerThread = 250;
    IdCapture cap;
    ON_CALL(*mock, indexDataStream(_, _, _))
        .WillByDefault(Invoke(
            [&cap](std::string_view, std::string_view id, std::string_view)
            {
                std::lock_guard<std::mutex> lock(cap.mtx);
                cap.ids.emplace_back(id);
            }));
    auto connector = makeConnector();

    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [&connector]()
            {
                for (int i = 0; i < kPerThread; ++i)
                {
                    connector->index("idx", R"({"a":1})");
                }
            });
    }
    for (auto& th : threads)
    {
        th.join();
    }

    ASSERT_EQ(cap.ids.size(), static_cast<size_t>(kThreads * kPerThread));
    std::sort(cap.ids.begin(), cap.ids.end());
    EXPECT_EQ(std::adjacent_find(cap.ids.begin(), cap.ids.end()), cap.ids.end());
}

TEST_F(WIndexerConnectorMockTest, IndexDropsEventWhenIdGenerationFails)
{
    IdCapture cap;
    ON_CALL(*mock, indexDataStream(_, _, _))
        .WillByDefault(Invoke(
            [&cap](std::string_view, std::string_view id, std::string_view)
            {
                std::lock_guard<std::mutex> lock(cap.mtx);
                cap.ids.emplace_back(id);
            }));
    auto connector = makeConnector();

    size_t afterFirst = 0;
    // A new thread has no per-thread prefix yet, so the failing source makes generateDocId() throw.
    std::thread worker(
        [&]()
        {
            {
                DocIdRandSourceGuard guard(&failingRand);
                EXPECT_NO_THROW(connector->index("idx", R"({"a":1})"));
            }
            {
                std::lock_guard<std::mutex> lock(cap.mtx);
                afterFirst = cap.ids.size();
            }
            EXPECT_NO_THROW(connector->index("idx", R"({"a":1})"));
        });
    worker.join();

    EXPECT_EQ(afterFirst, 0U);
    ASSERT_EQ(cap.ids.size(), 1U);
    EXPECT_TRUE(isValidDocId(cap.ids[0])) << cap.ids[0];
}

TEST(IndexerConnectorAsyncAdapterTest, ForwardsIdAsSecondArgument)
{
    logging::testInit(logging::Level::Debug);
    const nlohmann::json config = {{"hosts", {"http://127.0.0.1:1"}}};
    auto inner = std::make_unique<IndexerConnectorAsync>(
        config, LoggingContext {logging::default_tag(), logging::createStandaloneLogFunction()});
    auto adapter = std::make_unique<wiconnector::IndexerConnectorAsyncAdapter>(std::move(inner));

    EXPECT_THROW(adapter->indexDataStream("idx", std::string(513, 'x'), "{}"), IndexerConnectorException);
    EXPECT_NO_THROW(adapter->indexDataStream("idx", "id", std::string(513, 'x')));
    adapter.reset();
}

/**************************
 * existsPolicy
 **************************/
TEST_F(WIndexerConnectorMockTest, ExistsPolicyTrueWhenHits)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", nlohmann::json::array()}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), _, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_TRUE(connector->existsPolicy("default"));
}

TEST_F(WIndexerConnectorMockTest, ExistsPolicyFalseWhenZeroHits)
{
    nlohmann::json hits = {{"total", {{"value", 0}}}, {"hits", nlohmann::json::array()}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), _, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_FALSE(connector->existsPolicy("default"));
}

TEST_F(WIndexerConnectorMockTest, ExistsPolicyEmptySpaceThrows)
{
    auto connector = makeConnector();
    EXPECT_THROW(connector->existsPolicy(""), std::runtime_error);
}

TEST_F(WIndexerConnectorMockTest, ExistsPolicyAfterShutdownThrows)
{
    auto connector = makeConnector();
    connector->shutdown();
    EXPECT_THROW(connector->existsPolicy("default"), std::runtime_error);
}

/**************************
 * existsIocDataIndex
 **************************/
TEST_F(WIndexerConnectorMockTest, ExistsIocDataIndexTrue)
{
    EXPECT_CALL(*mock, search(An<std::string_view>(), 0U, _, _)).WillOnce(Return(nlohmann::json::object()));
    auto connector = makeConnector();
    EXPECT_TRUE(connector->existsIocDataIndex());
}

TEST_F(WIndexerConnectorMockTest, ExistsIocDataIndexFalseOnNotFound)
{
    EXPECT_CALL(*mock, search(An<std::string_view>(), 0U, _, _))
        .WillOnce(Throw(
            IndexerConnectorException("index_not_found_exception", IndexerConnectorException::Category::Other, 404)));
    auto connector = makeConnector();
    EXPECT_FALSE(connector->existsIocDataIndex());
}

TEST_F(WIndexerConnectorMockTest, ExistsIocDataIndexThrowsOnServerError)
{
    EXPECT_CALL(*mock, search(An<std::string_view>(), 0U, _, _))
        .WillOnce(
            Throw(IndexerConnectorException("Search request failed", IndexerConnectorException::Category::Other, 503)));
    auto connector = makeConnector();
    EXPECT_THROW(connector->existsIocDataIndex(), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, ExistsIocDataIndexThrowsWhenNoServerIsAvailable)
{
    EXPECT_CALL(*mock, search(An<std::string_view>(), 0U, _, _))
        .WillOnce(Throw(IndexerConnectorException("No available server")));
    auto connector = makeConnector();
    EXPECT_THROW(connector->existsIocDataIndex(), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, ExistsIocDataIndexAfterShutdownThrows)
{
    auto connector = makeConnector();
    connector->shutdown();
    EXPECT_THROW(connector->existsIocDataIndex(), std::runtime_error);
}

/**************************
 * getPolicyHashAndEnabled
 **************************/
namespace
{
constexpr auto ROOT_DECODER_UUID = "5c1df6b6-1458-4b2e-9001-96f67a8b12c8";

// rootDecoder == std::nullopt leaves the root_decoder key out of the document
nlohmann::json policyHit(const std::string& hash,
                         bool enabled,
                         const std::vector<std::string>& integrations = {"int1"},
                         const std::optional<nlohmann::json>& rootDecoder = nlohmann::json(ROOT_DECODER_UUID))
{
    nlohmann::json document = {{"enabled", enabled}, {"integrations", integrations}};
    if (rootDecoder.has_value())
    {
        document["root_decoder"] = *rootDecoder;
    }
    nlohmann::json hit = {{"_source", {{"space", {{"hash", {{"sha256", hash}}}}}, {"document", document}}}};
    return hit;
}
} // namespace

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledHappyPath)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {policyHit("abc123", true)}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    auto result = connector->getPolicyHashAndEnabled("default");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->first, "abc123");
    EXPECT_TRUE(result->second);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledDisabledWhenNoIntegrations)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {policyHit("zz", true, {})}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    auto result = connector->getPolicyHashAndEnabled("default");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->first, "zz");
    EXPECT_FALSE(result->second);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledDisabledWhenRootDecoderNull)
{
    nlohmann::json hits = {{"total", {{"value", 1}}},
                           {"hits", {policyHit("h-null", true, {"int1"}, nlohmann::json())}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    auto result = connector->getPolicyHashAndEnabled("default");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->first, "h-null");
    EXPECT_FALSE(result->second);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledDisabledWhenRootDecoderEmpty)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {policyHit("h-empty", true, {"int1"}, "")}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    auto result = connector->getPolicyHashAndEnabled("default");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->first, "h-empty");
    EXPECT_FALSE(result->second);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledDisabledWhenRootDecoderMissing)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {policyHit("h-missing", true, {"int1"}, std::nullopt)}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    std::optional<std::pair<std::string, bool>> result;
    EXPECT_NO_THROW(result = connector->getPolicyHashAndEnabled("default"));
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->first, "h-missing");
    EXPECT_FALSE(result->second);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledDisabledWhenRootDecoderNotString)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {policyHit("h-number", true, {"int1"}, 42)}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    std::optional<std::pair<std::string, bool>> result;
    EXPECT_NO_THROW(result = connector->getPolicyHashAndEnabled("default"));
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->first, "h-number");
    EXPECT_FALSE(result->second);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledRequestsRootDecoder)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {policyHit("abc123", true)}}};
    std::optional<nlohmann::json> source;
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(DoAll(SaveArg<3>(&source), Return(hits)));
    auto connector = makeConnector();
    connector->getPolicyHashAndEnabled("default");
    ASSERT_TRUE(source.has_value());
    const auto& includes = source->at("includes");
    EXPECT_NE(std::find(includes.begin(), includes.end(), "document.root_decoder"), includes.end());
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledDisabledWhenEnabledFalse)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {policyHit("zz", false, {"a"})}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    auto pair = connector->getPolicyHashAndEnabled("default");
    ASSERT_TRUE(pair.has_value());
    EXPECT_FALSE(pair->second);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledZeroHitsThrows)
{
    nlohmann::json hits = {{"total", {{"value", 0}}}, {"hits", nlohmann::json::array()}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicyHashAndEnabled("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledMultipleHitsThrows)
{
    nlohmann::json hits = {{"total", {{"value", 2}}}, {"hits", {policyHit("a", true), policyHit("b", true)}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicyHashAndEnabled("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledMissingFieldsThrows)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {{{"_source", {{"space", {{"hash", {}}}}}}}}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicyHashAndEnabled("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledMissingEnabledThrows)
{
    nlohmann::json hits = {
        {"total", {{"value", 1}}},
        {"hits",
         {{{"_source", {{"space", {{"hash", {{"sha256", "abc"}}}}}, {"document", {{"integrations", {"a"}}}}}}}}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicyHashAndEnabled("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledMissingIntegrationsThrows)
{
    nlohmann::json hits = {
        {"total", {{"value", 1}}},
        {"hits", {{{"_source", {{"space", {{"hash", {{"sha256", "abc"}}}}}, {"document", {{"enabled", true}}}}}}}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicyHashAndEnabled("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledEmptySpaceThrows)
{
    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicyHashAndEnabled(""), std::runtime_error);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledAfterShutdownThrows)
{
    auto connector = makeConnector();
    connector->shutdown();
    EXPECT_THROW(connector->getPolicyHashAndEnabled("default"), std::runtime_error);
}

/**************************
 * getPolicy
 **************************/
namespace
{
nlohmann::json makePolicyHit(const std::string& indexName,
                             const std::string& docName,
                             const nlohmann::json& sortVal,
                             std::optional<std::string> spaceHash = std::nullopt)
{
    nlohmann::json src = {{"document", {{"name", docName}}}};
    if (spaceHash.has_value())
    {
        src["space"] = {{"hash", {{"sha256", *spaceHash}}}};
    }
    return {{"_index", indexName}, {"_source", src}, {"sort", sortVal}};
}
} // namespace

TEST_F(WIndexerConnectorMockTest, GetPolicyHappyPath)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, true)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {
        {"total", {{"value", 5}}},
        {"hits",
         {makePolicyHit("wazuh-threatintel-kvdbs", "kv1", nlohmann::json::array({1, "a"})),
          makePolicyHit("wazuh-threatintel-decoders", "d1", nlohmann::json::array({2, "b"})),
          makePolicyHit("wazuh-threatintel-filters", "f1", nlohmann::json::array({3, "c"})),
          makePolicyHit("wazuh-threatintel-integrations", "i1", nlohmann::json::array({4, "d"})),
          makePolicyHit(
              "wazuh-threatintel-policies", "policy1", nlohmann::json::array({5, "e"}), std::string("HASHX"))}}};

    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector(/*maxHits=*/10);
    auto resources = connector->getPolicy("default");

    ASSERT_TRUE(resources.has_value());
    EXPECT_EQ(resources->kvdbs.size(), 1U);
    EXPECT_EQ(resources->decoders.size(), 1U);
    EXPECT_EQ(resources->filters.size(), 1U);
    EXPECT_EQ(resources->integration.size(), 1U);
    EXPECT_TRUE(resources->policy.isObject());
    std::string hash;
    EXPECT_EQ(resources->policy.getString(hash, "/hash"), json::RetGet::Success);
    EXPECT_EQ(hash, "HASHX");
    std::string originSpace;
    EXPECT_EQ(resources->policy.getString(originSpace, "/origin_space"), json::RetGet::Success);
    EXPECT_EQ(originSpace, "default");
}

TEST_F(WIndexerConnectorMockTest, GetPolicyEmptyResultEndsPagination)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {{"total", {{"value", 0}}}, {"hits", nlohmann::json::array()}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    auto resources = connector->getPolicy("default");
    ASSERT_TRUE(resources.has_value());
    EXPECT_TRUE(resources->kvdbs.empty());
    EXPECT_TRUE(resources->decoders.empty());
    EXPECT_TRUE(resources->filters.empty());
    EXPECT_TRUE(resources->integration.empty());
}

TEST_F(WIndexerConnectorMockTest, GetPolicyEmptySpaceThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);
    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicy(""), std::runtime_error);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyShutdownDuringPaginationThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    auto connector = makeConnector();
    connector->requestShutdown();
    EXPECT_THROW(connector->getPolicy("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyAfterShutdownThrows)
{
    auto connector = makeConnector();
    connector->shutdown();
    EXPECT_THROW(connector->getPolicy("default"), std::runtime_error);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyUnknownIndexNameThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {{"total", {{"value", 1}}},
                           {"hits", {makePolicyHit("not-a-known-index", "x", nlohmann::json::array({1, "a"}))}}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicy("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyMissingPolicyHashThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // Provide a hit whose _source.space.hash.sha256 is the wrong type (number instead of string)
    // so the get<string>() conversion throws, exercising the catch in getPolicy.
    nlohmann::json badHit = {{"_index", "wazuh-threatintel-policies"},
                             {"_source", {{"document", {{"name", "p"}}}, {"space", {{"hash", {{"sha256", 12345}}}}}}},
                             {"sort", nlohmann::json::array({1, "a"})}};
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {badHit}}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicy("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyMultiPageCompleteSucceeds)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json firstPage = {{"total", {{"value", 3}}},
                                {"hits",
                                 {makePolicyHit("wazuh-threatintel-kvdbs", "kv1", nlohmann::json::array({1, "a"})),
                                  makePolicyHit("wazuh-threatintel-decoders", "d1", nlohmann::json::array({2, "b"}))}}};
    nlohmann::json secondPage = {
        {"total", {{"value", 3}}},
        {"hits",
         {makePolicyHit(
             "wazuh-threatintel-policies", "policy1", nlohmann::json::array({3, "c"}), std::string("HASHX"))}}};

    std::vector<std::optional<nlohmann::json>> searchAfters;
    EXPECT_CALL(*mock, search(_, _, _, _, _, _))
        .Times(2)
        .WillRepeatedly(Invoke(
            [&](const PointInTime&,
                std::size_t,
                const nlohmann::json&,
                const nlohmann::json&,
                const std::optional<nlohmann::json>& searchAfter,
                const std::optional<nlohmann::json>&)
            {
                searchAfters.push_back(searchAfter);
                return searchAfters.size() == 1 ? firstPage : secondPage;
            }));

    auto connector = makeConnector(/*maxHits=*/2);
    auto resources = connector->getPolicy("default");

    ASSERT_TRUE(resources.has_value());
    EXPECT_EQ(resources->kvdbs.size(), 1U);
    EXPECT_EQ(resources->decoders.size(), 1U);
    EXPECT_TRUE(resources->policy.isObject());
    ASSERT_EQ(searchAfters.size(), 2U);
    EXPECT_FALSE(searchAfters[0].has_value());
    ASSERT_TRUE(searchAfters[1].has_value());
    EXPECT_EQ(*searchAfters[1], nlohmann::json::array({2, "b"}));
}

TEST_F(WIndexerConnectorMockTest, GetPolicyShortPaginationThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // The first page carries the policy and one decoder and announces 5 documents; the next page comes
    // back empty. Returning here would hand the content sync a policy whose other assets were never
    // downloaded.
    nlohmann::json firstPage = {
        {"total", {{"value", 5}}},
        {"hits",
         {makePolicyHit("wazuh-threatintel-policies", "policy1", nlohmann::json::array({1, "a"}), std::string("HASHX")),
          makePolicyHit("wazuh-threatintel-decoders", "d1", nlohmann::json::array({2, "b"}))}}};
    nlohmann::json emptyPage = {{"total", {{"value", 5}}}, {"hits", nlohmann::json::array()}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(firstPage)).WillOnce(Return(emptyPage));

    auto connector = makeConnector(/*maxHits=*/2);
    try
    {
        connector->getPolicy("default");
        FAIL() << "Expected an IndexerConnectorException";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("Policy download for space 'default' ended after 2 of 5 documents"));
    }
}

TEST_F(WIndexerConnectorMockTest, GetPolicyPitSearchFailureMidPaginationThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json firstPage = {{"total", {{"value", 4}}},
                                {"hits",
                                 {makePolicyHit("wazuh-threatintel-kvdbs", "kv1", nlohmann::json::array({1, "a"})),
                                  makePolicyHit("wazuh-threatintel-decoders", "d1", nlohmann::json::array({2, "b"}))}}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _))
        .WillOnce(Return(firstPage))
        .WillOnce(Throw(IndexerConnectorException(
            "Search request failed with status 500: Server error. Response: "
            "{\"error\":{\"type\":\"search_phase_execution_exception\",\"reason\":\"Partial shards failure\"}}",
            IndexerConnectorException::Category::Other,
            500)));

    auto connector = makeConnector(/*maxHits=*/2);
    try
    {
        connector->getPolicy("default");
        FAIL() << "Expected an IndexerConnectorException";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("search_phase_execution_exception"));
        EXPECT_EQ(e.statusCode(), 500);
    }
}

/**************************
 * getEngineRemoteConfig
 **************************/
TEST_F(WIndexerConnectorMockTest, GetEngineRemoteConfigHappyPath)
{
    nlohmann::json hits = {{"total", {{"value", 1}}},
                           {"hits", {{{"_source", {{"engine", {{"index_raw_events", false}}}}}}}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    auto cfg = connector->getEngineRemoteConfig();
    EXPECT_TRUE(cfg.isObject());
}

TEST_F(WIndexerConnectorMockTest, GetEngineRemoteConfigZeroHitsThrows)
{
    nlohmann::json hits = {{"total", {{"value", 0}}}, {"hits", nlohmann::json::array()}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_THROW(connector->getEngineRemoteConfig(), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetEngineRemoteConfigMultipleHitsThrows)
{
    nlohmann::json hits = {
        {"total", {{"value", 2}}},
        {"hits", {{{"_source", {{"engine", {{"a", 1}}}}}}, {{"_source", {{"engine", {{"b", 2}}}}}}}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_THROW(connector->getEngineRemoteConfig(), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetEngineRemoteConfigMissingEngineThrows)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {{{"_source", {{"other", "value"}}}}}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_THROW(connector->getEngineRemoteConfig(), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetEngineRemoteConfigEngineNotObjectThrows)
{
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {{{"_source", {{"engine", "not-an-object"}}}}}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(hits));
    auto connector = makeConnector();
    EXPECT_THROW(connector->getEngineRemoteConfig(), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetEngineRemoteConfigAfterShutdownThrows)
{
    auto connector = makeConnector();
    connector->shutdown();
    EXPECT_THROW(connector->getEngineRemoteConfig(), std::runtime_error);
}

/**************************
 * getIocTypeHashes
 **************************/
TEST_F(WIndexerConnectorMockTest, GetIocTypeHashesHappyPath)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json firstPage = {
        {"hits",
         {{{"_id", "__ioc_type_hashes__"},
           {"_source",
            {{"type_hashes",
              {{"ip", {{"hash", {{"sha256", "h-ip"}}}}}, {"domain", {{"hash", {{"sha256", "h-dom"}}}}}}}}},
           {"sort", nlohmann::json::array({1, "a"})}}}}};
    nlohmann::json emptyPage = {{"hits", nlohmann::json::array()}};

    // batchSize is 1: queryByBatches keeps paginating while size == batchSize, so we need
    // a second empty response to terminate the loop.
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(firstPage)).WillOnce(Return(emptyPage));

    auto connector = makeConnector();
    auto result = connector->getIocTypeHashes();
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->size(), 2U);
    EXPECT_EQ((*result)["ip"], "h-ip");
    EXPECT_EQ((*result)["domain"], "h-dom");
}

TEST_F(WIndexerConnectorMockTest, GetIocTypeHashesNoDocumentThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {{"hits", nlohmann::json::array()}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    EXPECT_EQ(connector->getIocTypeHashes(), std::nullopt);
}

TEST_F(WIndexerConnectorMockTest, GetIocTypeHashesFlatFormat)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json firstPage = {{"hits",
                                 {{{"_id", "__ioc_type_hashes__"},
                                   {"_source", {{"ip", {{"hash", {{"sha256", "h-ip"}}}}}}},
                                   {"sort", nlohmann::json::array({1, "a"})}}}}};
    nlohmann::json emptyPage = {{"hits", nlohmann::json::array()}};

    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(firstPage)).WillOnce(Return(emptyPage));

    auto connector = makeConnector();
    auto result = connector->getIocTypeHashes();
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ((*result)["ip"], "h-ip");
}

/**************************
 * streamIocsByType
 **************************/
TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeHappyPath)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    auto makeIocHit = [](const std::string& name, const nlohmann::json& sortVal)
    {
        return nlohmann::json {
            {"_id", name}, {"_source", {{"document", {{"name", name}, {"type", "ip"}}}}}, {"sort", sortVal}};
    };

    // Two hits: first call returns 2, which equals batchSize → loop terminates.
    nlohmann::json firstPage = {
        {"hits",
         {makeIocHit("ioc1", nlohmann::json::array({1, "a"})), makeIocHit("ioc2", nlohmann::json::array({2, "b"}))}}};

    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(firstPage));

    std::vector<std::pair<std::string, std::string>> received;
    auto connector = makeConnector();
    auto count = connector->streamIocsByType("ip",
                                             /*batchSize=*/10,
                                             [&received](const std::string& k, const std::string& v)
                                             { received.emplace_back(k, v); });
    EXPECT_EQ(count, 2U);
    EXPECT_EQ(received.size(), 2U);
    EXPECT_EQ(received[0].first, "ioc1");
    EXPECT_EQ(received[1].first, "ioc2");
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeEmptyTypeThrows)
{
    auto connector = makeConnector();
    EXPECT_THROW(connector->streamIocsByType("", 10, [](const std::string&, const std::string&) {}),
                 std::runtime_error);
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeNullCallbackThrows)
{
    auto connector = makeConnector();
    wiconnector::IWIndexerConnector::IocRecordCallback nullCb;
    EXPECT_THROW(connector->streamIocsByType("ip", 10, nullCb), std::runtime_error);
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeSkipsHitWithoutDocumentName)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {{"hits",
                            {{{"_id", "missing-name"},
                              {"_source", {{"document", {{"type", "ip"}}}}},
                              {"sort", nlohmann::json::array({1, "a"})}}}}};

    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    auto count = connector->streamIocsByType("ip", 10, [](const std::string&, const std::string&) {});
    EXPECT_EQ(count, 0U);
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeSkipsHitWithoutSource)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {{"hits", {{{"_id", "no-source"}, {"sort", nlohmann::json::array({1, "a"})}}}}};

    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    auto count = connector->streamIocsByType("ip", 10, [](const std::string&, const std::string&) {});
    EXPECT_EQ(count, 0U);
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypePaginatesAndStopsOnShutdown)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    auto fullPage = [&](const std::string& prefix)
    {
        nlohmann::json arr = nlohmann::json::array();
        for (int i = 0; i < 2; ++i)
        {
            arr.push_back({{"_id", prefix + std::to_string(i)},
                           {"_source", {{"document", {{"name", prefix + std::to_string(i)}, {"type", "ip"}}}}},
                           {"sort", nlohmann::json::array({i, "x"})}});
        }
        return nlohmann::json {{"hits", arr}};
    };

    auto connector = makeConnector();

    // First call returns a full page, then we trigger shutdown so the
    // second iteration short-circuits with an exception.
    EXPECT_CALL(*mock, search(_, _, _, _, _, _))
        .WillOnce(DoAll(Invoke([connector_ptr = connector.get()](const PointInTime&,
                                                                 std::size_t,
                                                                 const nlohmann::json&,
                                                                 const nlohmann::json&,
                                                                 const std::optional<nlohmann::json>&,
                                                                 const std::optional<nlohmann::json>&)
                               { connector_ptr->requestShutdown(); }),
                        Return(fullPage("a"))));

    EXPECT_THROW(connector->streamIocsByType("ip", 2, [](const std::string&, const std::string&) {}),
                 IndexerConnectorException);
}

/****************************************************************************************
 * Consumer validation (consumerIdToValidate) & PIT tests
 ****************************************************************************************/

namespace
{
/// Helper: consumer hit with given status
nlohmann::json consumerHit(const std::string& status)
{
    return {{"_source", {{"status", status}}}, {"sort", nlohmann::json::array({1, "a"})}};
}

/// Helper: consumer hit with status and local_offset
nlohmann::json consumerHitWithOffset(const std::string& status, int64_t offset)
{
    return {{"_source", {{"status", status}, {"local_offset", offset}}}, {"sort", nlohmann::json::array({1, "a"})}};
}

/// Helper: consumer search response
nlohmann::json consumerResponse(const std::string& status)
{
    return {{"total", {{"value", 1}}}, {"hits", {consumerHit(status)}}};
}

/// Helper: empty consumer response (not found)
nlohmann::json emptyConsumerResponse()
{
    return {{"total", {{"value", 0}}}, {"hits", nlohmann::json::array()}};
}

/// Helper: consumer response with status and local_offset (for isConsumerReadyForSync)
nlohmann::json consumerReadyResponse(const std::string& status, int64_t offset)
{
    return {{"total", {{"value", 1}}}, {"hits", {consumerHitWithOffset(status, offset)}}};
}
} // namespace

/**************************
 * isConsumerReadyForSync
 **************************/
TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncWhenReadyWithOffset)
{
    nlohmann::json resp = consumerReadyResponse("ready", 42);
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(resp));
    auto connector = makeConnector();
    EXPECT_TRUE(connector->isConsumerReadyForSync("my-consumer"));
}

TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncWhenNotReady)
{
    nlohmann::json resp = consumerReadyResponse("running", 42);
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(resp));
    auto connector = makeConnector();
    EXPECT_FALSE(connector->isConsumerReadyForSync("my-consumer"));
}

TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncWhenReadyWithZeroOffset)
{
    nlohmann::json resp = consumerReadyResponse("ready", 0);
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(resp));
    auto connector = makeConnector();
    EXPECT_FALSE(connector->isConsumerReadyForSync("my-consumer"));
}

TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncNotFound)
{
    nlohmann::json resp = emptyConsumerResponse();
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(resp));
    auto connector = makeConnector();
    EXPECT_FALSE(connector->isConsumerReadyForSync("my-consumer"));
}

TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncMissingStatusField)
{
    nlohmann::json resp = {
        {"total", {{"value", 1}}},
        {"hits", {{{"_source", {{"local_offset", 10}}}, {"sort", nlohmann::json::array({1, "a"})}}}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(resp));
    auto connector = makeConnector();
    EXPECT_FALSE(connector->isConsumerReadyForSync("my-consumer"));
}

TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncMissingLocalOffsetField)
{
    nlohmann::json resp = {{"total", {{"value", 1}}},
                           {"hits", {{{"_source", {{"status", "ready"}}}, {"sort", nlohmann::json::array({1, "a"})}}}}};
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Return(resp));
    auto connector = makeConnector();
    EXPECT_FALSE(connector->isConsumerReadyForSync("my-consumer"));
}

TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncReturnsFalseAfterShutdown)
{
    auto connector = makeConnector();
    connector->shutdown();
    EXPECT_FALSE(connector->isConsumerReadyForSync("my-consumer"));
}

TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncFalseWhenConsumersIndexIsMissing)
{
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _))
        .WillOnce(Throw(
            IndexerConnectorException("index_not_found_exception", IndexerConnectorException::Category::Other, 404)));
    auto connector = makeConnector();
    EXPECT_FALSE(connector->isConsumerReadyForSync("my-consumer"));
}

TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncThrowsOnServerError)
{
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _))
        .WillOnce(
            Throw(IndexerConnectorException("Search request failed", IndexerConnectorException::Category::Other, 503)));
    auto connector = makeConnector();
    EXPECT_THROW(connector->isConsumerReadyForSync("my-consumer"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncThrowsOnAuthError)
{
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _))
        .WillOnce(
            Throw(IndexerConnectorException("Search request failed", IndexerConnectorException::Category::Other, 401)));
    auto connector = makeConnector();
    EXPECT_THROW(connector->isConsumerReadyForSync("my-consumer"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, IsConsumerReadyForSyncThrowsOnException)
{
    EXPECT_CALL(*mock, search(An<std::string_view>(), 1U, _, _)).WillOnce(Throw(std::runtime_error("network error")));
    auto connector = makeConnector();
    EXPECT_THROW(connector->isConsumerReadyForSync("my-consumer"), std::runtime_error);
}

/**************************
 * getPolicyHashAndEnabled with consumerIdToValidate
 **************************/
TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledWithConsumerReady)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // First PIT search: consumer validation → ready
    // Second PIT search: policy hash query
    nlohmann::json consumerResp = consumerResponse("ready");
    nlohmann::json policyResp = {{"total", {{"value", 1}}}, {"hits", {policyHit("hash-abc", true)}}};

    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _))
        .WillOnce(Return(consumerResp))
        .WillOnce(Return(policyResp));

    auto connector = makeConnector();
    auto result = connector->getPolicyHashAndEnabled("default", std::optional<std::string_view>("my-consumer"));
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->first, "hash-abc");
    EXPECT_TRUE(result->second);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledWithConsumerNotReady)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json consumerResp = consumerResponse("running");

    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _)).WillOnce(Return(consumerResp));

    auto connector = makeConnector();
    auto result = connector->getPolicyHashAndEnabled("default", std::optional<std::string_view>("my-consumer"));
    EXPECT_FALSE(result.has_value());
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledWithConsumerNotFound)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json consumerResp = emptyConsumerResponse();
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _)).WillOnce(Return(consumerResp));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicyHashAndEnabled("default", std::optional<std::string_view>("no-such-consumer")),
                 IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHashAndEnabledWithConsumerMissingStatus)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json consumerResp = {
        {"total", {{"value", 1}}},
        {"hits", {{{"_source", {{"other", "field"}}}, {"sort", nlohmann::json::array({1, "a"})}}}}};
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _)).WillOnce(Return(consumerResp));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicyHashAndEnabled("default", std::optional<std::string_view>("my-consumer")),
                 IndexerConnectorException);
}

/**************************
 * getPolicy with consumerIdToValidate
 **************************/
TEST_F(WIndexerConnectorMockTest, GetPolicyWithConsumerReady)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // First PIT search: consumer validation → ready
    nlohmann::json consumerResp = consumerResponse("ready");
    // Second PIT search: policy resources (includes a consumer index hit that should be skipped)
    nlohmann::json policyPage = {
        {"total", {{"value", 3}}},
        {"hits",
         {// Consumer hit from PIT — should be skipped
          {{"_index", ".wazuh-cti-consumers"},
           {"_source", {{"status", "ready"}}},
           {"sort", nlohmann::json::array({0, "z"})}},
          makePolicyHit("wazuh-threatintel-decoders", "d1", nlohmann::json::array({1, "a"})),
          makePolicyHit(
              "wazuh-threatintel-policies", "policy1", nlohmann::json::array({2, "b"}), std::string("HASH1"))}}};

    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _))
        .WillOnce(Return(consumerResp))
        .WillOnce(Return(policyPage));

    auto connector = makeConnector(/*maxHits=*/10);
    auto resources = connector->getPolicy("standard", std::optional<std::string_view>("my-consumer"));
    ASSERT_TRUE(resources.has_value());
    EXPECT_EQ(resources->decoders.size(), 1U);
    EXPECT_TRUE(resources->policy.isObject());
    // Consumer index hit was filtered out
    EXPECT_TRUE(resources->kvdbs.empty());
}

TEST_F(WIndexerConnectorMockTest, GetPolicyWithConsumerNotReady)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json consumerResp = consumerResponse("running");
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _)).WillOnce(Return(consumerResp));

    auto connector = makeConnector();
    auto resources = connector->getPolicy("standard", std::optional<std::string_view>("my-consumer"));
    EXPECT_FALSE(resources.has_value());
}

TEST_F(WIndexerConnectorMockTest, GetPolicyWithConsumerNotFound)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json consumerResp = emptyConsumerResponse();
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _)).WillOnce(Return(consumerResp));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicy("standard", std::optional<std::string_view>("no-consumer")),
                 IndexerConnectorException);
}

/**************************
 * getIocTypeHashes with consumerIdToValidate
 **************************/
TEST_F(WIndexerConnectorMockTest, GetIocTypeHashesWithConsumerReady)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // First PIT search: consumer validation → ready
    nlohmann::json consumerResp = consumerResponse("ready");
    // Second PIT search: hash document
    nlohmann::json hashPage = {{"hits",
                                {{{"_id", "__ioc_type_hashes__"},
                                  {"_source", {{"type_hashes", {{"ip", {{"hash", {{"sha256", "h-ip"}}}}}}}}},
                                  {"sort", nlohmann::json::array({1, "a"})}}}}};
    nlohmann::json emptyPage = {{"hits", nlohmann::json::array()}};

    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _))
        .WillOnce(Return(consumerResp))
        .WillOnce(Return(hashPage))
        .WillOnce(Return(emptyPage));

    auto connector = makeConnector();
    auto result = connector->getIocTypeHashes(std::optional<std::string_view>("my-consumer"));
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->size(), 1U);
    EXPECT_EQ((*result)["ip"], "h-ip");
}

TEST_F(WIndexerConnectorMockTest, GetIocTypeHashesWithConsumerNotReady)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json consumerResp = consumerResponse("running");
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _)).WillOnce(Return(consumerResp));

    auto connector = makeConnector();
    auto result = connector->getIocTypeHashes(std::optional<std::string_view>("my-consumer"));
    EXPECT_FALSE(result.has_value());
}

TEST_F(WIndexerConnectorMockTest, GetIocTypeHashesWithConsumerNotFound)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json consumerResp = emptyConsumerResponse();
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _)).WillOnce(Return(consumerResp));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getIocTypeHashes(std::optional<std::string_view>("no-consumer")),
                 IndexerConnectorException);
}

/**************************
 * streamIocsByType with consumerIdToValidate
 **************************/
TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeWithConsumerReady)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json consumerResp = consumerResponse("ready");
    nlohmann::json iocPage = {{"hits",
                               {{{"_id", "ioc1"},
                                 {"_source", {{"document", {{"name", "ioc1"}, {"type", "ip"}}}}},
                                 {"sort", nlohmann::json::array({1, "a"})}}}}};

    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _))
        .WillOnce(Return(consumerResp))
        .WillOnce(Return(iocPage));

    std::vector<std::string> received;
    auto connector = makeConnector();
    auto count = connector->streamIocsByType(
        "ip",
        10,
        [&received](const std::string& k, const std::string&) { received.push_back(k); },
        std::optional<std::string_view>("my-consumer"));
    ASSERT_TRUE(count.has_value());
    EXPECT_EQ(*count, 1U);
    EXPECT_EQ(received.size(), 1U);
    EXPECT_EQ(received[0], "ioc1");
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeWithConsumerNotReady)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json consumerResp = consumerResponse("running");
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _)).WillOnce(Return(consumerResp));

    auto connector = makeConnector();
    auto count = connector->streamIocsByType(
        "ip", 10, [](const std::string&, const std::string&) {}, std::optional<std::string_view>("my-consumer"));
    EXPECT_FALSE(count.has_value());
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeWithConsumerNotFound)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json consumerResp = emptyConsumerResponse();
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _)).WillOnce(Return(consumerResp));

    auto connector = makeConnector();
    EXPECT_THROW(
        connector->streamIocsByType(
            "ip", 10, [](const std::string&, const std::string&) {}, std::optional<std::string_view>("no-consumer")),
        IndexerConnectorException);
}

/****************************************************************************************
 * Answers the indexer is not supposed to give
 ****************************************************************************************/
TEST_F(WIndexerConnectorMockTest, GetPolicyHitWithoutIndexNameThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // The member is absent, not of another type: on a const document that lookup must not be reached.
    nlohmann::json hit = {{"_source", {{"document", {{"name", "p"}}}}}, {"sort", nlohmann::json::array({1, "a"})}};
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {hit}}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicy("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyHitThatIsNotAnObjectThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", nlohmann::json::array({"not-a-hit"})}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicy("default"), IndexerConnectorException);
}

namespace
{
// A policy hit whose '_source.space' is the given value, or absent when it is null.
nlohmann::json policyHitWithSpace(const nlohmann::json& space)
{
    nlohmann::json source = {{"document", {{"name", "p"}}}};
    if (!space.is_null())
    {
        source["space"] = space;
    }
    return {{"_index", "wazuh-threatintel-policies"}, {"_source", source}, {"sort", nlohmann::json::array({1, "a"})}};
}
} // namespace

// The members are absent, not of another type: each level of space.hash.sha256 in turn.
TEST_F(WIndexerConnectorMockTest, GetPolicyPolicyWithoutSpaceThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {policyHitWithSpace(nullptr)}}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicy("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyPolicyWithoutSpaceHashThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {policyHitWithSpace(nlohmann::json::object())}}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicy("default"), IndexerConnectorException);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyPolicyWithoutSpaceHashSha256Throws)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {{"total", {{"value", 1}}},
                           {"hits", {policyHitWithSpace({{"hash", nlohmann::json::object()}})}}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    try
    {
        connector->getPolicy("default");
        FAIL() << "Expected an IndexerConnectorException";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("space.hash.sha256 field not found for policy"));
    }
}

TEST_F(WIndexerConnectorMockTest, GetPolicyAnswerThatIsNotAnObjectThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(nlohmann::json::array({1, 2, 3})));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicy("default"), std::runtime_error);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyNegativeTotalThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // Converted to an unsigned size it would be a request to reserve the whole address space.
    nlohmann::json hits = {{"total", {{"value", -1}}}, {"hits", nlohmann::json::array()}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    EXPECT_THROW(connector->getPolicy("default"), std::runtime_error);
}

TEST_F(WIndexerConnectorMockTest, GetPolicyTotalAboveTheCeilingThrowsBeforeAnyDocumentIsRead)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {
        {"total", {{"value", 100'001}}},
        {"hits", {makePolicyHit("wazuh-threatintel-kvdbs", "kv1", nlohmann::json::array({1, "a"}))}}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    try
    {
        connector->getPolicy("default");
        FAIL() << "Expected an IndexerConnectorException";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("the indexer announces 100001 documents"));
    }
}

TEST_F(WIndexerConnectorMockTest, GetPolicyCursorThatDoesNotAdvanceThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // Every page ends on the same sort values: the third request would repeat the second one forever.
    nlohmann::json page = {{"total", {{"value", 1000}}},
                           {"hits",
                            {makePolicyHit("wazuh-threatintel-kvdbs", "kv1", nlohmann::json::array({1, "a"})),
                             makePolicyHit("wazuh-threatintel-decoders", "d1", nlohmann::json::array({2, "b"}))}}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).Times(2).WillRepeatedly(Return(page));

    auto connector = makeConnector(/*maxHits=*/2);
    try
    {
        connector->getPolicy("default");
        FAIL() << "Expected an IndexerConnectorException";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("the page cursor did not advance"));
    }
}

TEST_F(WIndexerConnectorMockTest, GetPolicyLastPageNeedsNoCursor)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // The page that completes the total is not followed by another request, so its hits need no 'sort'.
    nlohmann::json hit = {{"_index", "wazuh-threatintel-kvdbs"}, {"_source", {{"document", {{"name", "kv1"}}}}}};
    nlohmann::json hits = {{"total", {{"value", 1}}}, {"hits", {hit}}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    auto resources = connector->getPolicy("default");
    ASSERT_TRUE(resources.has_value());
    EXPECT_EQ(resources->kvdbs.size(), 1U);
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeAnswerThatIsNotAnObjectThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(nlohmann::json("not-hits")));

    auto connector = makeConnector();
    EXPECT_THROW(connector->streamIocsByType("ip", 2, [](const std::string&, const std::string&) {}),
                 std::runtime_error);
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeSkipsAHitThatIsNotAnObject)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {{"hits", nlohmann::json::array({42})}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).WillOnce(Return(hits));

    auto connector = makeConnector();
    std::size_t delivered = 0;
    connector->streamIocsByType("ip", 2, [&delivered](const std::string&, const std::string&) { ++delivered; });
    EXPECT_EQ(delivered, 0U);
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeCursorThatDoesNotAdvanceThrows)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // A full page that always ends on the same sort values.
    nlohmann::json arr = nlohmann::json::array();
    for (int i = 0; i < 2; ++i)
    {
        arr.push_back({{"_id", "ioc" + std::to_string(i)},
                       {"_source", {{"document", {{"name", "ioc" + std::to_string(i)}, {"type", "ip"}}}}},
                       {"sort", nlohmann::json::array({i, "x"})}});
    }
    nlohmann::json page = {{"hits", arr}};
    EXPECT_CALL(*mock, search(_, _, _, _, _, _)).Times(2).WillRepeatedly(Return(page));

    auto connector = makeConnector();
    try
    {
        connector->streamIocsByType("ip", 2, [](const std::string&, const std::string&) {});
        FAIL() << "Expected an IndexerConnectorException";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("the page cursor did not advance"));
    }
}

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeStopsAtThePageCeiling)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // An indexer that never runs out of full pages, each with a cursor of its own.
    constexpr std::size_t PAGE_CEILING {100'000};
    std::size_t requests = 0;
    EXPECT_CALL(*mock, search(_, _, _, _, _, _))
        .WillRepeatedly(Invoke(
            [&requests](const PointInTime&,
                        std::size_t,
                        const nlohmann::json&,
                        const nlohmann::json&,
                        const std::optional<nlohmann::json>&,
                        const std::optional<nlohmann::json>&)
            {
                ++requests;
                return nlohmann::json {
                    {"hits",
                     nlohmann::json::array({{{"_id", "ioc"},
                                             {"_source", {{"document", {{"name", "ioc"}, {"type", "ip"}}}}},
                                             {"sort", nlohmann::json::array({requests, "x"})}}})}};
            }));

    auto connector = makeConnector();
    try
    {
        connector->streamIocsByType("ip", 1, [](const std::string&, const std::string&) {});
        FAIL() << "Expected an IndexerConnectorException";
    }
    catch (const IndexerConnectorException& e)
    {
        EXPECT_THAT(e.what(), HasSubstr("the indexer keeps answering after 100000 pages"));
    }
    EXPECT_EQ(requests, PAGE_CEILING);
}

/**************************
 * Sort criteria of the paged searches
 **************************/
namespace
{
const nlohmann::json BATCH_SORT =
    R"([{"_shard_doc": "asc"}, {"document.id": {"order": "asc", "unmapped_type": "keyword"}}])"_json;
const nlohmann::json ID_SORT = R"([{"_shard_doc": "asc"}, {"_id": "asc"}])"_json;
const nlohmann::json CONSUMER_SORT = R"([{"_shard_doc": "asc"}])"_json;

/// One search as the connector sent it.
struct CapturedSearch
{
    nlohmann::json query;
    nlohmann::json sort;
    std::optional<nlohmann::json> searchAfter;
};
} // namespace

TEST_F(WIndexerConnectorMockTest, StreamIocsByTypeSortsByShardDocThenDocumentId)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    auto iocPage = [](const std::string& name, int shardDoc)
    {
        return nlohmann::json {{"hits",
                                {{{"_id", name},
                                  {"_source", {{"document", {{"name", name}, {"type", "ip"}}}}},
                                  {"sort", nlohmann::json::array({shardDoc, name})}}}}};
    };
    const std::vector<nlohmann::json> pages = {
        iocPage("ioc1", 1), iocPage("ioc2", 2), nlohmann::json {{"hits", nlohmann::json::array()}}};

    std::vector<CapturedSearch> captured;
    std::size_t nextPage = 0;
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _))
        .WillRepeatedly(Invoke(
            [&](const PointInTime&,
                std::size_t,
                const nlohmann::json& query,
                const nlohmann::json& sort,
                const std::optional<nlohmann::json>& searchAfter,
                const std::optional<nlohmann::json>&) -> nlohmann::json
            {
                captured.push_back({query, sort, searchAfter});
                if (query.contains("ids"))
                {
                    return consumerResponse("ready");
                }
                return pages.at(nextPage++);
            }));

    auto connector = makeConnector();
    auto count = connector->streamIocsByType(
        "ip", 1, [](const std::string&, const std::string&) {}, std::optional<std::string_view>("my-consumer"));
    ASSERT_TRUE(count.has_value());
    EXPECT_EQ(*count, 2U);

    std::size_t pageSearches = 0;
    std::size_t consumerSearches = 0;
    for (const auto& search : captured)
    {
        if (search.query.contains("ids"))
        {
            ++consumerSearches;
            EXPECT_EQ(search.sort, CONSUMER_SORT);
        }
        else
        {
            ++pageSearches;
            EXPECT_EQ(search.query, R"({"term": {"document.type": "ip"}})"_json);
            EXPECT_EQ(search.sort, BATCH_SORT);
        }
    }
    EXPECT_EQ(consumerSearches, 1U);
    EXPECT_EQ(pageSearches, 3U);

    // Each page resumes from the sort value of the last hit of the previous one.
    std::vector<std::optional<nlohmann::json>> cursors;
    for (const auto& search : captured)
    {
        if (!search.query.contains("ids"))
        {
            cursors.push_back(search.searchAfter);
        }
    }
    ASSERT_EQ(cursors.size(), 3U);
    EXPECT_FALSE(cursors[0].has_value());
    EXPECT_EQ(cursors[1], nlohmann::json::array({1, "ioc1"}));
    EXPECT_EQ(cursors[2], nlohmann::json::array({2, "ioc2"}));
}

TEST_F(WIndexerConnectorMockTest, GetIocTypeHashesSortsByShardDocThenDocumentId)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hashPage = {{"hits",
                                {{{"_id", "__ioc_type_hashes__"},
                                  {"_source", {{"type_hashes", {{"ip", {{"hash", {{"sha256", "h-ip"}}}}}}}}},
                                  {"sort", nlohmann::json::array({1, "a"})}}}}};
    nlohmann::json emptyPage = {{"hits", nlohmann::json::array()}};

    std::vector<CapturedSearch> captured;
    std::size_t nextPage = 0;
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _))
        .WillRepeatedly(Invoke(
            [&](const PointInTime&,
                std::size_t,
                const nlohmann::json& query,
                const nlohmann::json& sort,
                const std::optional<nlohmann::json>& searchAfter,
                const std::optional<nlohmann::json>&) -> nlohmann::json
            {
                captured.push_back({query, sort, searchAfter});
                if (query.at("ids").at("values").at(0) == "my-consumer")
                {
                    return consumerResponse("ready");
                }
                return nextPage++ == 0 ? hashPage : emptyPage;
            }));

    auto connector = makeConnector();
    auto result = connector->getIocTypeHashes(std::optional<std::string_view>("my-consumer"));
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ((*result)["ip"], "h-ip");

    std::size_t pageSearches = 0;
    std::size_t consumerSearches = 0;
    for (const auto& search : captured)
    {
        if (search.query.at("ids").at("values").at(0) == "my-consumer")
        {
            ++consumerSearches;
            EXPECT_EQ(search.sort, CONSUMER_SORT);
        }
        else
        {
            ++pageSearches;
            EXPECT_EQ(search.query.at("ids").at("values").at(0), "__ioc_type_hashes__");
            EXPECT_EQ(search.sort, BATCH_SORT);
        }
    }
    EXPECT_EQ(consumerSearches, 1U);
    EXPECT_EQ(pageSearches, 2U);
}

TEST_F(WIndexerConnectorMockTest, GetIocTypeHashesPagesPastAManifestWithoutDocumentId)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    // The manifest is the only IOC document without document.id: its sort value comes back null.
    nlohmann::json manifestPage = {{"hits",
                                    {{{"_id", "__ioc_type_hashes__"},
                                      {"_source", {{"type_hashes", {{"ip", {{"hash", {{"sha256", "h-ip"}}}}}}}}},
                                      {"sort", nlohmann::json::array({7, nullptr})}}}}};
    nlohmann::json emptyPage = {{"hits", nlohmann::json::array()}};

    std::vector<std::optional<nlohmann::json>> pageCursors;
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _))
        .WillRepeatedly(Invoke(
            [&](const PointInTime&,
                std::size_t,
                const nlohmann::json& query,
                const nlohmann::json&,
                const std::optional<nlohmann::json>& searchAfter,
                const std::optional<nlohmann::json>&) -> nlohmann::json
            {
                if (query.at("ids").at("values").at(0) == "my-consumer")
                {
                    return consumerResponse("ready");
                }
                pageCursors.push_back(searchAfter);
                return pageCursors.size() == 1 ? manifestPage : emptyPage;
            }));

    auto connector = makeConnector();
    std::optional<std::unordered_map<std::string, std::string>> result;
    ASSERT_NO_THROW(result = connector->getIocTypeHashes(std::optional<std::string_view>("my-consumer")));
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ((*result)["ip"], "h-ip");

    ASSERT_EQ(pageCursors.size(), 2U);
    EXPECT_FALSE(pageCursors[0].has_value());
    ASSERT_TRUE(pageCursors[1].has_value());
    EXPECT_EQ(*pageCursors[1], nlohmann::json::array({7, nullptr}));
}

TEST_F(WIndexerConnectorMockTest, PolicySearchesKeepTheIdTiebreaker)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json hits = {
        {"total", {{"value", 1}}},
        {"hits",
         {makePolicyHit(
             "wazuh-threatintel-policies", "policy1", nlohmann::json::array({5, "e"}), std::string("HASHX"))}}};

    std::vector<nlohmann::json> sorts;
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _))
        .WillRepeatedly(Invoke(
            [&](const PointInTime&,
                std::size_t,
                const nlohmann::json&,
                const nlohmann::json& sort,
                const std::optional<nlohmann::json>&,
                const std::optional<nlohmann::json>&) -> nlohmann::json
            {
                sorts.push_back(sort);
                return hits;
            }));

    auto connector = makeConnector(/*maxHits=*/10);
    auto resources = connector->getPolicy("default");
    ASSERT_TRUE(resources.has_value());

    ASSERT_FALSE(sorts.empty());
    for (const auto& sort : sorts)
    {
        EXPECT_EQ(sort, ID_SORT);
    }
}

TEST_F(WIndexerConnectorMockTest, PolicyHashSearchKeepsTheIdTiebreaker)
{
    auto pit = makePit();
    EXPECT_CALL(*mock, createPointInTime(_, _, _)).WillOnce(Return(pit));
    EXPECT_CALL(*mock, deletePointInTime(_)).Times(1);

    nlohmann::json policyResp = {{"total", {{"value", 1}}}, {"hits", {policyHit("hash-abc", true)}}};

    std::vector<nlohmann::json> sorts;
    EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _))
        .WillRepeatedly(Invoke(
            [&](const PointInTime&,
                std::size_t,
                const nlohmann::json&,
                const nlohmann::json& sort,
                const std::optional<nlohmann::json>&,
                const std::optional<nlohmann::json>&) -> nlohmann::json
            {
                sorts.push_back(sort);
                return sorts.size() == 1 ? consumerResponse("ready") : policyResp;
            }));

    auto connector = makeConnector();
    auto result = connector->getPolicyHashAndEnabled("default", std::optional<std::string_view>("my-consumer"));
    ASSERT_TRUE(result.has_value());

    ASSERT_EQ(sorts.size(), 2U);
    EXPECT_EQ(sorts[0], CONSUMER_SORT);
    EXPECT_EQ(sorts[1], ID_SORT);
}

/****************************************************************************************
 * Per-page retry of the IOC download
 ****************************************************************************************/

namespace
{

IndexerConnectorException
failure(long status, IndexerConnectorException::Category category = IndexerConnectorException::Category::Other)
{
    return IndexerConnectorException(fmt::format("Search request failed with status {}", status), category, status);
}

std::size_t countRecords(const base::test::LogCapture& capture, logging::Level level, std::string_view text)
{
    std::size_t count = 0;
    for (const auto& record : capture.records(level))
    {
        if (record.message.find(text) != std::string::npos)
        {
            ++count;
        }
    }
    return count;
}

} // namespace

class IocThrottleTest
    : public WIndexerConnectorMockTest
    , public ::testing::WithParamInterface<long>
{
};

// A throttled page is asked again on the same point in time and cursor, for half the hits each time, and nothing
// already downloaded is lost.
TEST_P(IocThrottleTest, ThrottledPageIsRetriedOnTheSameCursor)
{
    const long status = GetParam();
    servePages(2600);
    backend.beforeAnswer = [status](std::size_t call)
    {
        if (call == 1 || call == 2)
        {
            throw failure(status);
        }
    };

    auto connector = makeRetryingConnector();
    base::test::LogCapture capture;
    const auto names = stream(*connector, 1000);

    EXPECT_EQ(names, allNames(2600));
    ASSERT_GE(backend.calls.size(), 4U);
    EXPECT_EQ(backend.calls[1].size, 1000U);
    EXPECT_EQ(backend.calls[2].size, 500U);
    EXPECT_EQ(backend.calls[3].size, 250U);
    ASSERT_GE(backend.calls.size(), 5U);
    EXPECT_EQ(backend.calls[4].size, 500U); // grows back one step at a time
    for (std::size_t call = 1; call <= 3; ++call)
    {
        EXPECT_EQ(backend.calls[call].searchAfter, backend.calls[1].searchAfter) << call;
        EXPECT_EQ(backend.calls[call].pitId, backend.calls[0].pitId) << call;
    }
    ASSERT_TRUE(backend.calls[1].searchAfter.has_value());
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, "retrying"), 2U);
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, fmt::format("(status {}); retrying 1 of 5", status)), 1U);
}

INSTANTIATE_TEST_SUITE_P(ByStatus,
                         IocThrottleTest,
                         ::testing::Values(429L, 502L, 503L, 504L),
                         [](const ::testing::TestParamInfo<long>& info) { return fmt::format("S{}", info.param); });

class IocTransportTest
    : public WIndexerConnectorMockTest
    , public ::testing::WithParamInterface<long>
{
};

// A search that got no HTTP answer (curl's -1, or 0) is transport and is retried like a 429.
TEST_P(IocTransportTest, TransportFailureIsRetried)
{
    const long status = GetParam();
    servePages(30);
    backend.beforeAnswer = [status](std::size_t call)
    {
        if (call == 1)
        {
            throw failure(status);
        }
    };

    auto connector = makeRetryingConnector();
    base::test::LogCapture capture;
    EXPECT_EQ(stream(*connector, 10), allNames(30));
    ASSERT_GE(backend.calls.size(), 3U);
    EXPECT_EQ(backend.calls[2].size, 5U);
    EXPECT_EQ(backend.calls[2].searchAfter, backend.calls[1].searchAfter);
    // No HTTP status: the warning carries the failure itself
    EXPECT_EQ(
        countRecords(capture,
                     logging::Level::Warn,
                     fmt::format("(status {}: Search request failed with status {}); retrying 1 of 5", status, status)),
        1U);
}

INSTANTIATE_TEST_SUITE_P(ByStatus,
                         IocTransportTest,
                         ::testing::Values(-1L, 0L),
                         [](const ::testing::TestParamInfo<long>& info)
                         { return std::string(info.param < 0 ? "Minus1" : "Zero"); });

// A page cut down by a retry that comes back full is not the end of the download, and the size grows back.
TEST_F(WIndexerConnectorMockTest, ShrunkPageThatComesBackFullIsNotTheLast)
{
    servePages(2000);
    backend.beforeAnswer = [](std::size_t call)
    {
        if (call == 1)
        {
            throw failure(429);
        }
    };

    auto connector = makeRetryingConnector();
    EXPECT_EQ(stream(*connector, 1000), allNames(2000));
    ASSERT_EQ(backend.calls.size(), 4U);
    EXPECT_EQ(backend.calls[2].size, 500U);
    EXPECT_EQ(backend.calls[3].size, 1000U);
}

// The hash manifest is one document read under its own retry in IocSync: its pages are not retried here.
TEST_F(WIndexerConnectorMockTest, HashReadIsNotRetriedPerPage)
{
    servePages(1);
    backend.beforeAnswer = [](std::size_t)
    {
        throw failure(429);
    };

    auto connector = makeRetryingConnector();
    EXPECT_THROW(connector->getIocTypeHashes(), IndexerConnectorException);
    EXPECT_EQ(backend.calls.size(), 1U);
    EXPECT_TRUE(clock.sleeps.empty());
}

// An answer that will not change by asking again goes to the caller at once.
TEST_F(WIndexerConnectorMockTest, ClientErrorIsNotRetried)
{
    servePages(30);
    backend.beforeAnswer = [](std::size_t call)
    {
        if (call == 1)
        {
            throw failure(400);
        }
    };

    auto connector = makeRetryingConnector();
    EXPECT_THROW(stream(*connector, 10), IndexerConnectorException);
    EXPECT_EQ(backend.calls.size(), 2U);
    EXPECT_TRUE(clock.sleeps.empty());
}

TEST_F(WIndexerConnectorMockTest, ServerErrorIsNotRetried)
{
    servePages(30);
    backend.beforeAnswer = [](std::size_t call)
    {
        if (call == 1)
        {
            throw failure(500);
        }
    };

    auto connector = makeRetryingConnector();
    EXPECT_THROW(stream(*connector, 10), IndexerConnectorException);
    EXPECT_EQ(backend.calls.size(), 2U);
    EXPECT_TRUE(clock.sleeps.empty());
}

TEST_F(WIndexerConnectorMockTest, InvalidBodyIsNotRetried)
{
    servePages(30);
    backend.beforeAnswer = [](std::size_t call)
    {
        if (call == 1)
        {
            throw IndexerConnectorException("Search request returned an invalid response: no hits",
                                            IndexerConnectorException::Category::DocumentRejected,
                                            0);
        }
    };

    auto connector = makeRetryingConnector();
    EXPECT_THROW(stream(*connector, 10), IndexerConnectorException);
    EXPECT_EQ(backend.calls.size(), 2U);
    EXPECT_TRUE(clock.sleeps.empty());
}

// Five retries, each after a wait that doubles from 2 s with the jitter applied before the 30 s cap; then the
// last failure goes to the caller.
TEST_F(WIndexerConnectorMockTest, PermanentThrottlingGivesUpAfterFiveRetries)
{
    const std::vector<std::pair<double, std::vector<std::chrono::milliseconds>>> cases {{0.5, {3s, 6s, 12s, 24s, 30s}},
                                                                                        {-0.5, {1s, 2s, 4s, 8s, 16s}}};

    for (const auto& [jitter, expected] : cases)
    {
        SCOPED_TRACE(jitter);
        mockOwned = std::make_unique<NiceMock<wiconnector::mocks::MockIndexerConnectorAsync>>();
        mock = mockOwned.get();
        clock = FakeTiming {};
        clock.jitters.assign(10, jitter);
        backend = PagedIocBackend {};
        servePages(10);
        // Every attempt is throttled; the last one answers 503
        backend.beforeAnswer = [](std::size_t call)
        {
            throw failure(call == 5 ? 503 : 429);
        };
        EXPECT_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _)).Times(6);

        auto connector = makeRetryingConnector();
        try
        {
            stream(*connector, 10);
            FAIL() << "Expected an IndexerConnectorException";
        }
        catch (const IndexerConnectorException& e)
        {
            EXPECT_EQ(e.statusCode(), 503);
        }

        ASSERT_EQ(backend.calls.size(), 6U);
        for (std::size_t retry = 1; retry <= 5; ++retry)
        {
            EXPECT_EQ(backend.calls[retry].sleptBefore, expected[retry - 1]) << "retry " << retry;
        }
        EXPECT_EQ(clock.slept(), std::accumulate(expected.begin(), expected.end(), 0ms));
        connector.reset(); // destroys the mock, which verifies its Times(6)
    }
}

// A stop requested while a retry waits ends the download without the rest of the wait.
TEST_F(WIndexerConnectorMockTest, StopDuringTheWaitEndsTheDownload)
{
    servePages(30);
    backend.beforeAnswer = [](std::size_t call)
    {
        if (call == 0)
        {
            throw failure(429);
        }
    };

    auto connector = makeRetryingConnector();
    clock.onSleep = [connector = connector.get()](std::chrono::milliseconds)
    {
        connector->requestShutdown();
    };

    EXPECT_THROW(stream(*connector, 10), IndexerConnectorException);
    EXPECT_LE(clock.slept(), 100ms);
    EXPECT_EQ(backend.calls.size(), 1U);
}

// Same, with the real clock and sleep: the shutdown does not wait for the backoff.
TEST_F(WIndexerConnectorMockTest, StopDuringTheRealWaitReturnsQuickly)
{
    ON_CALL(*mock, createPointInTime(_, _, _)).WillByDefault(Return(makePit()));
    std::atomic<int> calls {0};
    ON_CALL(*mock, search(An<const PointInTime&>(), _, _, _, _, _))
        .WillByDefault(Invoke(
            [&calls](const PointInTime&,
                     std::size_t,
                     const nlohmann::json&,
                     const nlohmann::json&,
                     const std::optional<nlohmann::json>&,
                     const std::optional<nlohmann::json>&) -> nlohmann::json
            {
                if (calls++ == 0)
                {
                    throw failure(429);
                }
                return {{"hits", nlohmann::json::array()}};
            }));

    auto connector =
        std::make_unique<wiconnector::WIndexerConnector>(std::move(mockOwned), 1000, wiconnector::RetryTiming {});
    std::thread stopper(
        [connector = connector.get()]()
        {
            std::this_thread::sleep_for(50ms);
            connector->requestShutdown();
        });

    const auto start = std::chrono::steady_clock::now();
    EXPECT_THROW(connector->streamIocsByType("ip", 10, [](const std::string&, const std::string&) {}),
                 IndexerConnectorException);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    stopper.join();

    EXPECT_LT(elapsed, 1s);
    EXPECT_EQ(calls.load(), 1);
}

// The keep-alive of the point in time is renewed when the indexer receives a request: the window of a retry is
// counted from when the last good page was sent, not from when its answer arrived.
TEST_F(WIndexerConnectorMockTest, RetryWindowIsCountedFromTheLastGoodRequest)
{
    servePages(30);
    backend.beforeAnswer = [this](std::size_t call)
    {
        if (call == 0)
        {
            clock.now += 60s; // the answer arrives 60 s after the request was sent
        }
        else if (call == 1)
        {
            // 239 s after the good page was sent, 179 s after its answer: a 2 s wait ends past 240 s from the send
            clock.now = std::chrono::steady_clock::time_point {} + 239s;
            throw failure(429);
        }
    };

    auto connector = makeRetryingConnector();
    EXPECT_THROW(stream(*connector, 10), IndexerConnectorException);
    EXPECT_EQ(backend.calls.size(), 2U);
    EXPECT_TRUE(clock.sleeps.empty());
}

// Every good page moves the window: a download longer than the window still retries a late page.
TEST_F(WIndexerConnectorMockTest, RetryWindowMovesWithEveryGoodPage)
{
    servePages(50);
    backend.beforeAnswer = [this](std::size_t call)
    {
        if (call < 3)
        {
            clock.now += 100s; // three good pages: 300 s since the point in time was created
        }
        else if (call == 3)
        {
            throw failure(429);
        }
    };

    auto connector = makeRetryingConnector();
    EXPECT_EQ(stream(*connector, 10), allNames(50));
    ASSERT_GE(backend.calls.size(), 5U);
    EXPECT_EQ(backend.calls[4].searchAfter, backend.calls[3].searchAfter);
    EXPECT_EQ(backend.calls[4].sleptBefore, 2s);
}

// A page cut down to one hit is not cut down to none: an empty page would end the download as if complete.
TEST_F(WIndexerConnectorMockTest, ShrunkPageNeverAsksForZeroHits)
{
    servePages(7);
    backend.beforeAnswer = [](std::size_t call)
    {
        if (call == 1 || call == 2)
        {
            throw failure(429);
        }
    };

    auto connector = makeRetryingConnector();
    EXPECT_EQ(stream(*connector, 2), allNames(7));
    ASSERT_GE(backend.calls.size(), 4U);
    EXPECT_EQ(backend.calls[1].size, 2U);
    EXPECT_EQ(backend.calls[2].size, 1U);
    EXPECT_EQ(backend.calls[3].size, 1U);
}

namespace
{
/// The point in time is created in 100 s: sent at 0, answered at 100.
void createPitIn100s(NiceMock<wiconnector::mocks::MockIndexerConnectorAsync>& mock, FakeTiming& clock)
{
    ON_CALL(mock, createPointInTime(_, _, _))
        .WillByDefault(Invoke(
            [&clock](const std::vector<std::string>&, std::string_view, bool)
            {
                clock.now += 100s;
                return PointInTime("pit-id-1", 1234567890ULL, "5m");
            }));
}

/// Streams with consumer validation, returning the names received.
std::vector<std::string> streamValidated(wiconnector::WIndexerConnector& connector)
{
    std::vector<std::string> names;
    connector.streamIocsByType(
        "ip",
        10,
        [&names](const std::string& name, const std::string&) { names.push_back(name); },
        std::optional<std::string_view>("consumer"));
    return names;
}

const auto T0 = std::chrono::steady_clock::time_point {};
} // namespace

// The consumer check sent at 100 s (answered at 160 s) went through: a 429 on the first page at 338 s waits 2 s and
// ends at 340 s, within 240 s of that send, so it is retried; counted from the PIT creation (0 s) it would not be.
TEST_F(WIndexerConnectorMockTest, RetryWindowStartsAtTheSendOfTheConsumerCheck)
{
    servePages(30);
    createPitIn100s(*mock, clock);
    backend.onConsumerCheck = [this]()
    {
        clock.now += 60s;
    };
    backend.beforeAnswer = [this](std::size_t call)
    {
        if (call == 0)
        {
            clock.now = T0 + 338s;
            throw failure(429);
        }
    };

    auto connector = makeRetryingConnector();
    EXPECT_EQ(streamValidated(*connector), allNames(30));
    ASSERT_GE(backend.calls.size(), 2U);
    EXPECT_EQ(backend.calls[1].sleptBefore, 2s);
}

// Same, with the 429 at 360 s: a wait ending at 362 s is past 240 s from the send of the consumer check (100 s),
// though not from its answer (160 s), so it is not retried.
TEST_F(WIndexerConnectorMockTest, RetryWindowDoesNotStartAtTheAnswerOfTheConsumerCheck)
{
    servePages(30);
    createPitIn100s(*mock, clock);
    backend.onConsumerCheck = [this]()
    {
        clock.now += 60s;
    };
    backend.beforeAnswer = [this](std::size_t call)
    {
        if (call == 0)
        {
            clock.now = T0 + 360s;
            throw failure(429);
        }
    };

    auto connector = makeRetryingConnector();
    EXPECT_THROW(streamValidated(*connector), IndexerConnectorException);
    EXPECT_EQ(backend.calls.size(), 1U);
    EXPECT_TRUE(clock.sleeps.empty());
}

// Without a consumer check the window starts when the PIT creation is sent (0 s), not when it is answered (100 s):
// a 429 at 290 s, whose wait would end at 292 s, is not retried.
TEST_F(WIndexerConnectorMockTest, RetryWindowStartsAtTheSendOfThePitCreation)
{
    servePages(30);
    createPitIn100s(*mock, clock);
    backend.beforeAnswer = [this](std::size_t call)
    {
        if (call == 0)
        {
            clock.now = T0 + 290s;
            throw failure(429);
        }
    };

    auto connector = makeRetryingConnector();
    EXPECT_THROW(stream(*connector, 10), IndexerConnectorException);
    EXPECT_EQ(backend.calls.size(), 1U);
    EXPECT_TRUE(clock.sleeps.empty());
}
