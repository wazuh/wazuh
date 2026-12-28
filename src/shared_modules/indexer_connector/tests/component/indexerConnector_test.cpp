/*
 * Wazuh Indexer Connector - Component tests
 * Copyright (C) 2015, Wazuh Inc.
 * January 09, 2024.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "indexerConnector_test.hpp"
#include "fakeIndexer.hpp"
#include "indexerConnector.hpp"
#include "json.hpp"
#include "loggerHelper.h"
#include "stringHelper.h"
#include "gtest/gtest.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <rocksdb/convenience.h>
#include <rocksdb/db.h>
#include <rocksdb/utilities/options_util.h>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace Log
{
    std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>
        GLOBAL_LOG_FUNCTION;
}; // namespace Log

namespace
{
    std::mutex CAPTURED_LOGS_MUTEX;
    std::vector<std::pair<int, std::string>> CAPTURED_LOGS;

    /**
     * @brief Drops every log entry captured so far.
     */
    void clearCapturedLogs()
    {
        std::lock_guard<std::mutex> lock {CAPTURED_LOGS_MUTEX};
        CAPTURED_LOGS.clear();
    }

    /**
     * @brief Checks whether a log entry of the given level whose formatted message contains the given substring was
     * captured.
     *
     * @param logLevel Log level to look for.
     * @param substring Substring to look for in the formatted message.
     * @return true if a matching entry was captured, false otherwise.
     */
    bool hasCapturedLog(const int logLevel, const std::string& substring)
    {
        std::lock_guard<std::mutex> lock {CAPTURED_LOGS_MUTEX};
        return std::any_of(CAPTURED_LOGS.begin(),
                           CAPTURED_LOGS.end(),
                           [logLevel, &substring](const auto& entry)
                           { return entry.first == logLevel && entry.second.find(substring) != std::string::npos; });
    }

    /**
     * @brief Counts the captured log entries of the given level whose formatted message contains the given substring.
     *
     * @param logLevel Log level to look for.
     * @param substring Substring to look for in the formatted message.
     * @return Number of matching entries.
     */
    std::size_t countCapturedLogs(const int logLevel, const std::string& substring)
    {
        std::lock_guard<std::mutex> lock {CAPTURED_LOGS_MUTEX};
        return static_cast<std::size_t>(
            std::count_if(CAPTURED_LOGS.begin(),
                          CAPTURED_LOGS.end(),
                          [logLevel, &substring](const auto& entry)
                          { return entry.first == logLevel && entry.second.find(substring) != std::string::npos; }));
    }

    /**
     * @brief Log function shared by every log-capturing test in this file.
     *
     * `Log::assignLogFunction` installs the first callable it is given and never replaces it, process-wide. Passing
     * this same function to every IndexerConnector construction keeps that behavior irrelevant: whichever test runs
     * first installs it, and each test only clears the buffer before its own scenario.
     *
     * @param logLevel Log level of the message.
     * @param tag Tag of the message.
     * @param file Source file the message was logged from.
     * @param line Source line the message was logged from.
     * @param func Function the message was logged from.
     * @param logMessage Message format string.
     * @param args Format arguments.
     */
    void sharedTestLogFunction(const int logLevel,
                               const char* tag,
                               const char* file,
                               const int line,
                               const char* func,
                               const char* logMessage,
                               va_list args)
    {
        std::ignore = tag;
        std::ignore = file;
        std::ignore = line;
        std::ignore = func;

        char formattedStr[MAXLEN] = {0};
        vsnprintf(formattedStr, MAXLEN, logMessage, args);

        std::lock_guard<std::mutex> lock {CAPTURED_LOGS_MUTEX};
        CAPTURED_LOGS.emplace_back(logLevel, formattedStr);
    }
} // namespace

// Template.
static const auto TEMPLATE_FILE_PATH {std::filesystem::temp_directory_path() / "template.json"};
static const auto TEMPLATE_DATA = R"(
    {
        "index_patterns": [
            "logs-2020-01-*"
        ],
        "template": {
            "aliases": {
                "my_logs": {}
            },
            "settings": {
                "number_of_shards": 2,
                "number_of_replicas": 1
            },
            "mappings": {
                "properties": {
                    "timestamp": {
                        "type": "date",
                        "format": "yyyy-MM-dd HH:mm:ss||yyyy-MM-dd||epoch_millis"
                    },
                    "value": {
                        "type": "double"
                    }
                }
            }
        }
    }
)"_json; // Real template example.

// Indexers.
static const auto INDEXER_TIMEOUT {0u};
static const std::string INDEXER_HOSTNAME {"localhost"};
static const auto INDEXER_NAME {"indexer_connector_test"}; // Should be in lowercase for a real indexer.
static const auto MAX_INDEXER_INIT_TIME_MS {2000};
static const auto CONNECTOR_INITIALIZED_LOG {"IndexerConnector initialized successfully"};
static const auto MAX_INDEXER_PUBLISH_TIME_MS {7500};
static const auto INDEX_ID_A {"A"};
static const auto INDEX_ID_B {"B"};

// Indexer A.
static const auto A_IDX {0};
static const auto A_PORT {9999};
static const auto A_ADDRESS {INDEXER_HOSTNAME + ":" + std::to_string(A_PORT)};

// Indexer B.
static const auto B_IDX {1};
static const auto B_PORT {8888};
static const auto B_ADDRESS {INDEXER_HOSTNAME + ":" + std::to_string(B_PORT)};

// Indexer C.
static const auto C_IDX {2};
static const auto C_PORT {7777};
static const auto C_ADDRESS {INDEXER_HOSTNAME + ":" + std::to_string(C_PORT)};

void IndexerConnectorTest::SetUp()
{
    // Create dummy template file.
    std::ofstream outputFile(TEMPLATE_FILE_PATH);
    outputFile << TEMPLATE_DATA.dump();
    outputFile.close();

    // Initialize fake indexers.
    m_indexerServers.push_back(std::make_unique<FakeIndexer>(INDEXER_HOSTNAME, A_PORT, "green", INDEXER_NAME));
    m_indexerServers.push_back(std::make_unique<FakeIndexer>(INDEXER_HOSTNAME, B_PORT, "red", INDEXER_NAME));
    m_indexerServers.push_back(std::make_unique<FakeIndexer>(INDEXER_HOSTNAME, C_PORT, "red", INDEXER_NAME));

    // Start fake indexers.
    for (auto& server : m_indexerServers)
    {
        server->start();
    }
}

void IndexerConnectorTest::TearDown()
{
    const auto QUEUE_FOLDER {std::filesystem::current_path() / "queue"};

    // Remove generated data.
    std::filesystem::remove(TEMPLATE_FILE_PATH);
    std::filesystem::remove_all(QUEUE_FOLDER);

    clearCapturedLogs();

    // Delete fake indexers.
    for (auto& server : m_indexerServers)
    {
        server.reset();
    }
    m_indexerServers.clear();
}

void IndexerConnectorTest::waitUntil(const std::function<bool()>& stopCondition,
                                     const unsigned int& maxSleepTimeMs) const
{
    const unsigned int sleepTimeMilli {100};
    unsigned int totalSleepTime {0};

    do
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(sleepTimeMilli));
        totalSleepTime += sleepTimeMilli;

        if (totalSleepTime > maxSleepTimeMs)
        {
            throw std::runtime_error {"Waiting took too long"};
        }

    } while (!stopCondition());
}

/**
 * @brief Test the connection to an available server. The initialization is checked by reading the index and template
 * data.
 *
 */
TEST_F(IndexerConnectorTest, Connection)
{
    // Callback used to check if the indexer connector is correctly initialized.
    // This callback should be called twice: The first time to initialize the template and the second one to initialize
    // the index.
    nlohmann::json indexData;
    nlohmann::json templateData;
    unsigned int callbackCalled {0};
    const auto checkInitDataCallback {[&callbackCalled, &indexData, &templateData](const std::string& data)
                                      {
                                          auto responseData = nlohmann::json::parse(data);
                                          ++callbackCalled;

                                          if (1 == callbackCalled)
                                          {
                                              templateData = std::move(responseData);
                                              return;
                                          }

                                          indexData = std::move(responseData);
                                      }};
    m_indexerServers[A_IDX]->setInitTemplateCallback(checkInitDataCallback);
    m_indexerServers[A_IDX]->setInitIndexCallback(checkInitDataCallback);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Check init data.
    constexpr auto EXPECTED_CALLBACK_CALLED_TIMES {2};
    ASSERT_EQ(callbackCalled, EXPECTED_CALLBACK_CALLED_TIMES);
    ASSERT_EQ(templateData, TEMPLATE_DATA);
    ASSERT_EQ(indexData, TEMPLATE_DATA.at("template"));
}

/**
 * @brief Test the connection to an available server with user and password data.
 *
 * @note The credentials are dummy ones and there are no functionality checks here. The target of this test is to
 * increase the test coverage.
 *
 */
TEST_F(IndexerConnectorTest, ConnectionWithUserAndPassword)
{
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    indexerConfig["username"] = "user";
    indexerConfig["password"] = "password";

    // Create connector and wait until the connection is established.
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    EXPECT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));
}

/**
 * @brief Test the connection to an available server with SSL credentials.
 *
 * @note The SSL data is a dummy one and there are no functionality checks here. The target of this test is to increase
 * the test coverage.
 *
 */
TEST_F(IndexerConnectorTest, ConnectionWithSslCredentials)
{
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    indexerConfig["ssl"]["certificate_authorities"] = nlohmann::json::array({"/etc/filebeat/certs/root-ca.pem"});
    indexerConfig["ssl"]["certificate"] = "/etc/filebeat/certs/filebeat.pem";
    indexerConfig["ssl"]["key"] = "/etc/filebeat/certs/filebeat-key.pem";

    // Create connector and wait until the connection is established.
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    EXPECT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));
}

/**
 * @brief Test the connection to an unavailable server.
 *
 */
TEST_F(IndexerConnectorTest, ConnectionUnavailableServer)
{
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({B_ADDRESS});

    // Create connector and wait until the max time is reached.
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    EXPECT_THROW(waitUntil([this]() { return m_indexerServers[B_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS),
                 std::runtime_error);
}

/**
 * @brief Test the connection to a list of servers. The connection is expected to be made to the only available server.
 *
 */
TEST_F(IndexerConnectorTest, ConnectionMultipleServers)
{
    // Set the servers health.
    m_indexerServers[A_IDX]->setHealth("red");
    m_indexerServers[B_IDX]->setHealth("red");
    m_indexerServers[C_IDX]->setHealth("green");

    // Create connector and wait until the connection is made with the available server.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS, B_ADDRESS, C_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[C_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));
}

/**
 * @brief Test the connection to an inexistant server.
 *
 */
TEST_F(IndexerConnectorTest, ConnectionInvalidServer)
{
    // Trigger connection and expect that it is not made.
    constexpr auto INEXISTANT_SERVER {"localhost:6789"};
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({INEXISTANT_SERVER});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS),
                 std::runtime_error);
}

/**
 * @brief Test the connection to a server that responds the template initialization with an error.
 *
 */
TEST_F(IndexerConnectorTest, ConnectionInitTemplateErrorFromServer)
{
    // Callback function that checks if the callback was executed or not.
    std::atomic<bool> callbackCalled {false};
    const auto forceErrorCallback {[&callbackCalled](const std::string& data)
                                   {
                                       std::ignore = data;
                                       callbackCalled = true;
                                       throw std::runtime_error {"Forced server error"};
                                   }};
    m_indexerServers[A_IDX]->setInitTemplateCallback(forceErrorCallback);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS),
                 std::runtime_error);
}

/**
 * @brief Test the connection to a server that responds the index initialization with an error.
 *
 */
TEST_F(IndexerConnectorTest, ConnectionInitIndexErrorFromServer)
{
    // Callback function that checks if the callback was executed or not.
    std::atomic<bool> callbackCalled {false};
    const auto forceErrorCallback {[&callbackCalled](const std::string& data)
                                   {
                                       std::ignore = data;
                                       callbackCalled = true;
                                       throw std::runtime_error {"Forced server error"};
                                   }};
    m_indexerServers[A_IDX]->setInitIndexCallback(forceErrorCallback);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS),
                 std::runtime_error);
}

/**
 * @brief Test the connection and posterior data publication into a server. The published data is checked against the
 * expected one.
 *
 */
TEST_F(IndexerConnectorTest, Publish)
{
    nlohmann::json expectedMetadata;
    expectedMetadata["index"]["_index"] = INDEXER_NAME;
    expectedMetadata["index"]["_id"] = INDEX_ID_A;

    // Callback that checks the expected data to be published.
    // The format of the data published is divided in two lines:
    // First line: JSON data with the metadata (indexer name, index ID)
    // Second line: Index data.
    constexpr auto INDEX_DATA {"content"};
    std::atomic<bool> callbackCalled {false};
    const auto checkPublishedData {[&expectedMetadata, &callbackCalled, &INDEX_DATA](const std::string& data)
                                   {
                                       const auto splitData {Utils::split(data, '\n')};
                                       ASSERT_EQ(nlohmann::json::parse(splitData.front()), expectedMetadata);
                                       ASSERT_EQ(nlohmann::json::parse(splitData.back()), INDEX_DATA);
                                       callbackCalled = true;
                                   }};
    m_indexerServers[A_IDX]->setPublishCallback(checkPublishedData);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Publish content and wait until the publication finishes.
    nlohmann::json publishData;
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "INSERT";
    publishData["data"] = INDEX_DATA;
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
}

/**
 * @brief Test the indexer connector when the simplified object is created. We expect that no data is indexed and that
 * no local DB is kept: the one a previous run left is removed and a later sync has nothing to push.
 *
 */
TEST_F(IndexerConnectorTest, NoPublish)
{
    nlohmann::json expectedMetadata;
    std::string agentId {"001"};
    expectedMetadata["index"]["_index"] = INDEXER_NAME;
    expectedMetadata["index"]["_id"] = agentId + "_" + INDEX_ID_A;

    // Callback that checks the expected data to be published.
    // The format of the data published is divided in two lines:
    // First line: JSON data with the metadata (indexer name, index ID)
    // Second line: Index data.
    constexpr auto INDEX_DATA {"content"};
    std::atomic<bool> callbackCalled {false};
    const auto checkPublishedData {[&expectedMetadata, &callbackCalled, &INDEX_DATA](const std::string& data)
                                   {
                                       const auto splitData {Utils::split(data, '\n')};
                                       ASSERT_EQ(nlohmann::json::parse(splitData.front()), expectedMetadata);
                                       ASSERT_EQ(nlohmann::json::parse(splitData.back()), INDEX_DATA);
                                       callbackCalled = true;
                                   }};
    m_indexerServers[A_IDX]->setPublishCallback(checkPublishedData);

    const auto mirrorPath {std::filesystem::path("queue/indexer/db") / INDEXER_NAME};
    std::filesystem::create_directories(mirrorPath);
    std::ofstream(mirrorPath / "000001.sst") << "stale";

    // Create connector and make sure the connection isn't established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        std::make_shared<IndexerConnector>(indexerConfig,
                                           true,
                                           static_cast<std::function<void(const int,
                                                                          const std::string&,
                                                                          const std::string&,
                                                                          const int,
                                                                          const std::string&,
                                                                          const std::string&,
                                                                          va_list)>>(nullptr))}; // Simplified object.
    EXPECT_ANY_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));
    EXPECT_FALSE(std::filesystem::exists(mirrorPath)) << "The local DB of a previous run was kept";

    // Publish content. Neither the local DB nor the index should be updated.
    nlohmann::json publishData;
    publishData["id"] = agentId + "_" + INDEX_ID_A;
    publishData["operation"] = "INSERT";
    publishData["data"] = INDEX_DATA;
    ASSERT_NO_THROW(indexerConnector->publish(publishData.dump()));
    EXPECT_ANY_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    ASSERT_FALSE(callbackCalled);

    // Now we create the normal object and check that the sync has nothing to push

    indexerConnector.reset();
    EXPECT_FALSE(std::filesystem::exists(mirrorPath)) << "The local DB was created with the indexer disabled";
    indexerConnector =
        std::make_shared<IndexerConnector>(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT);
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    auto searchCallbackCalled {false};
    m_indexerServers[A_IDX]->setSearchCallback(
        [&](const std::string& data) -> std::string
        {
            EXPECT_NE(data.find(agentId), std::string::npos);
            searchCallbackCalled = true;
            return R"({"_scroll_id":"abcdef","hits": {"total" : {"value": 0}, "hits": []}})";
        });

    auto deleteScrollCallbackCalled {false};
    m_indexerServers[A_IDX]->setDeleteScrollCallback(
        [&](const std::string& data) -> std::string
        {
            EXPECT_EQ(data.compare("abcdef"), 0);
            deleteScrollCallbackCalled = true;
            return R"({"_scroll_id":"abcdef","hits": {"total" : {"value": 0}, "hits": []}})";
        });
    indexerConnector->sync(agentId);
    EXPECT_ANY_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    ASSERT_FALSE(callbackCalled);
    ASSERT_TRUE(searchCallbackCalled);
    ASSERT_TRUE(deleteScrollCallbackCalled);
}

/**
 * @brief Test the connection and posterior data publication into a server. The published data is checked against the
 * expected one. The publication contains a DELETED operation.
 *
 */
TEST_F(IndexerConnectorTest, PublishDeleted)
{
    nlohmann::json expectedMetadata;

    // Callback that checks the expected data to be published.
    // The format of the data published is divided in two lines:
    // First line: JSON data with the metadata (indexer name, index ID)
    // Second line: Index data. When the operation is DELETED, no data is present.
    std::atomic<bool> callbackCalled {false};
    const auto checkPublishedData {[&expectedMetadata, &callbackCalled](const std::string& data)
                                   {
                                       const auto splitData {Utils::split(data, '\n')};
                                       ASSERT_EQ(nlohmann::json::parse(splitData.front()), expectedMetadata);
                                       callbackCalled = true;
                                   }};
    m_indexerServers[A_IDX]->setPublishCallback(checkPublishedData);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Publish content and wait until the publication finishes.
    nlohmann::json publishData;
    expectedMetadata["index"]["_index"] = INDEXER_NAME;
    expectedMetadata["index"]["_id"] = INDEX_ID_A;
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "INSERTED";
    publishData["data"] = "content";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    callbackCalled = false;
    publishData.erase("data");
    expectedMetadata.clear();
    expectedMetadata["delete"]["_index"] = INDEXER_NAME;
    expectedMetadata["delete"]["_id"] = INDEX_ID_A;
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "DELETED";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
}

/**
 * @brief Test the connection and posterior data publication into a server. The published data is checked against the
 * expected one. The publication contains DELETED operations with document IDs that include characters requiring
 * JSON escaping: a control byte (0x04), backslashes (as seen in Windows AD domain groups), and a double quote.
 * Verifies that each ID is correctly escaped in the bulk delete request sent to the indexer.
 *
 */
TEST_F(IndexerConnectorTest, PublishDeletedWithSpecialCharId)
{
    // IDs that require JSON escaping
    const std::vector<std::string> specialIds {
        "000_test\x04id",
        "000_DOMAIN\\ggroup",
        "000_test\"id",
    };

    nlohmann::json expectedMetadata;

    std::atomic<bool> callbackCalled {false};
    const auto checkPublishedData {[&expectedMetadata, &callbackCalled](const std::string& data)
                                   {
                                       const auto splitData {Utils::split(data, '\n')};
                                       ASSERT_EQ(nlohmann::json::parse(splitData.front()), expectedMetadata);
                                       callbackCalled = true;
                                   }};
    m_indexerServers[A_IDX]->setPublishCallback(checkPublishedData);

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    for (const auto& specialId : specialIds)
    {
        nlohmann::json publishData;

        // INSERT first to populate the local RocksDB entry required by m_useSeekDelete.
        callbackCalled = false;
        expectedMetadata.clear();
        expectedMetadata["index"]["_index"] = INDEXER_NAME;
        expectedMetadata["index"]["_id"] = specialId;
        publishData["id"] = specialId;
        publishData["operation"] = "INSERTED";
        publishData["data"] = "content";
        ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
        ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

        callbackCalled = false;
        publishData.erase("data");
        expectedMetadata.clear();
        expectedMetadata["delete"]["_index"] = INDEXER_NAME;
        expectedMetadata["delete"]["_id"] = specialId;
        publishData["id"] = specialId;
        publishData["operation"] = "DELETED";
        ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
        ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    }
}

/**
 * @brief Test that a DELETED operation only removes its own exact document id, not a longer sibling id that merely
 * starts with it - the raw prefix-scan `seek()` would otherwise sweep both out of the index and the local mirror.
 *
 */
TEST_F(IndexerConnectorTest, PublishDeletedDoesNotCollideWithLongerItemId)
{
    const std::string deletedId {"000_openssl_CVE-2023-1"};
    const std::string siblingId {"000_openssl_CVE-2023-100"};
    const std::string unrelatedId {"000_zlib_CVE-2024-9"};

    std::atomic<bool> callbackCalled {false};
    std::mutex deleteRequestsMutex;
    std::string deleteRequests;
    m_indexerServers[A_IDX]->setPublishCallback(
        [&callbackCalled, &deleteRequestsMutex, &deleteRequests](const std::string& data)
        {
            if (data.find(R"("delete")") != std::string::npos)
            {
                std::lock_guard<std::mutex> lock {deleteRequestsMutex};
                deleteRequests.append(data);
            }
            callbackCalled = true;
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Populate the local mirror.
    for (const auto& id : {deletedId, siblingId, unrelatedId})
    {
        callbackCalled = false;
        nlohmann::json publishData;
        publishData["id"] = id;
        publishData["operation"] = "INSERTED";
        publishData["data"] = "content";
        ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
        ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    }

    callbackCalled = false;
    nlohmann::json deleteData;
    deleteData["id"] = deletedId;
    deleteData["operation"] = "DELETED";
    ASSERT_NO_THROW(indexerConnector.publish(deleteData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    {
        std::lock_guard<std::mutex> lock {deleteRequestsMutex};
        EXPECT_NE(deleteRequests.find(R"("_id":")" + deletedId + R"(")"), std::string::npos)
            << "The requested document was not deleted from the index";
        EXPECT_EQ(deleteRequests.find(R"("_id":")" + siblingId + R"(")"), std::string::npos)
            << "The longer sibling document was also deleted from the index";
    }

    // The sibling must still be in the local mirror: a routine resync finding it in the index must not
    // conclude it is stale and delete it.
    m_indexerServers[A_IDX]->setSearchCallback(
        [&siblingId, &unrelatedId](const std::string&) -> std::string
        {
            return R"({"_scroll_id":"abcdef","hits":{"total":{"value":2},"hits":[{"_id":")" + siblingId +
                   R"("},{"_id":")" + unrelatedId + R"("}]}})";
        });

    std::atomic<bool> deleteRequested {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&deleteRequested](const std::string& data)
        {
            if (data.find(R"("delete")") != std::string::npos)
            {
                deleteRequested = true;
            }
        });

    indexerConnector.sync("000");

    EXPECT_ANY_THROW(waitUntil([&deleteRequested]() { return deleteRequested.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    ASSERT_FALSE(deleteRequested) << "The sibling document was wrongly removed from the local mirror";
}

/**
 * @brief Test that a DELETED operation whose id carries no version suffix removes every document indexed under
 * "<id>_<suffix>" - the shape the vulnerability scanner publishes, where the documents are versioned with the feed
 * offset and the deletions are not - while a sibling id that merely shares the byte prefix is left alone, in the
 * index and in the local mirror.
 *
 */
TEST_F(IndexerConnectorTest, PublishDeletedRemovesEveryVersionedDocument)
{
    const std::string deletedId {"000_openssl_CVE-2023-1"};
    const std::vector<std::string> versionedIds {"000_openssl_CVE-2023-1_3984622", "000_openssl_CVE-2023-1_4058234"};
    const std::string siblingId {"000_openssl_CVE-2023-100_3990122"};

    std::atomic<bool> callbackCalled {false};
    std::mutex deleteRequestsMutex;
    std::string deleteRequests;
    m_indexerServers[A_IDX]->setPublishCallback(
        [&callbackCalled, &deleteRequestsMutex, &deleteRequests](const std::string& data)
        {
            if (data.find(R"("delete")") != std::string::npos)
            {
                std::lock_guard<std::mutex> lock {deleteRequestsMutex};
                deleteRequests.append(data);
            }
            callbackCalled = true;
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    for (const auto& id : {versionedIds[0], versionedIds[1], siblingId})
    {
        callbackCalled = false;
        nlohmann::json publishData;
        publishData["id"] = id;
        publishData["operation"] = "INSERTED";
        publishData["data"] = "content";
        ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
        ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    }

    callbackCalled = false;
    nlohmann::json deleteData;
    deleteData["id"] = deletedId;
    deleteData["operation"] = "DELETED";
    ASSERT_NO_THROW(indexerConnector.publish(deleteData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS))
        << "The DELETED operation matched no document, so no bulk request was sent";

    {
        std::lock_guard<std::mutex> lock {deleteRequestsMutex};
        for (const auto& id : versionedIds)
        {
            EXPECT_NE(deleteRequests.find(R"("_id":")" + id + R"(")"), std::string::npos)
                << "Versioned document " << id << " was not deleted from the index";
        }
        EXPECT_EQ(deleteRequests.find(R"("_id":")" + siblingId + R"(")"), std::string::npos)
            << "The sibling document was also deleted from the index";
    }

    // The mirror must agree with the index: a resync that finds only the sibling there has nothing to delete and
    // nothing to reindex, so no bulk request fires at all.
    std::atomic<bool> searchRequested {false};
    m_indexerServers[A_IDX]->setSearchCallback(
        [&searchRequested, &siblingId](const std::string&) -> std::string
        {
            searchRequested = true;
            return R"({"_scroll_id":"abcdef","hits":{"total":{"value":1},"hits":[{"_id":")" + siblingId + R"("}]}})";
        });

    std::atomic<bool> publishCallbackFired {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&publishCallbackFired](const std::string& data)
        {
            std::ignore = data;
            publishCallbackFired = true;
        });

    indexerConnector.sync("000");

    EXPECT_ANY_THROW(
        waitUntil([&publishCallbackFired]() { return publishCallbackFired.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    ASSERT_TRUE(searchRequested) << "sync() never queried the index, so the mirror assertion proves nothing";
    ASSERT_FALSE(publishCallbackFired) << "The local mirror and the index disagree after the versioned deletion";
}

/**
 * @brief Test that the requests reach the indexer in the order of the operations: a delete by query must not run after
 * the documents published behind it, or it would remove them.
 *
 */
TEST_F(IndexerConnectorTest, PublishKeepsTheOrderBetweenBulksAndDeletesByQuery)
{
    std::mutex requestsMutex;
    std::vector<std::string> requests;
    m_indexerServers[A_IDX]->setPublishCallback(
        [&requestsMutex, &requests](const std::string& data)
        {
            std::lock_guard<std::mutex> lock {requestsMutex};
            requests.push_back(data);
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Published back to back so that they reach the dispatcher in the same batch.
    nlohmann::json before;
    before["id"] = "000_before_CVE-1_1";
    before["operation"] = "INSERTED";
    before["data"] = "content";
    nlohmann::json deleteByQuery;
    deleteByQuery["id"] = "000";
    deleteByQuery["operation"] = "DELETED_BY_QUERY";
    nlohmann::json after;
    after["id"] = "000_after_CVE-2_1";
    after["operation"] = "INSERTED";
    after["data"] = "content";

    ASSERT_NO_THROW(indexerConnector.publish(before.dump()));
    ASSERT_NO_THROW(indexerConnector.publish(deleteByQuery.dump()));
    ASSERT_NO_THROW(indexerConnector.publish(after.dump()));

    ASSERT_NO_THROW(waitUntil(
        [&requestsMutex, &requests]()
        {
            std::lock_guard<std::mutex> lock {requestsMutex};
            return requests.size() >= 3;
        },
        MAX_INDEXER_PUBLISH_TIME_MS));

    std::lock_guard<std::mutex> lock {requestsMutex};
    ASSERT_EQ(requests.size(), 3);
    EXPECT_NE(requests[0].find(before["id"].get<std::string>()), std::string::npos) << requests[0];
    EXPECT_NE(requests[1].find("agent.id"), std::string::npos) << requests[1];
    EXPECT_NE(requests[2].find(after["id"].get<std::string>()), std::string::npos) << requests[2];
}

/**
 * @brief Test that the operations of different agents are grouped: the deletes by query of two agents go in one
 * request, ahead of the bulk with the documents of both, since only the order within an agent matters.
 *
 */
TEST_F(IndexerConnectorTest, PublishGroupsTheRequestsOfDifferentAgents)
{
    std::mutex requestsMutex;
    std::vector<std::string> requests;
    m_indexerServers[A_IDX]->setPublishCallback(
        [&requestsMutex, &requests](const std::string& data)
        {
            std::lock_guard<std::mutex> lock {requestsMutex};
            requests.push_back(data);
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    const auto operation = [](const std::string& id, const std::string& type)
    {
        nlohmann::json element;
        element["id"] = id;
        element["operation"] = type;
        if (type == "INSERTED")
        {
            element["data"] = "content";
        }
        return element.dump();
    };

    // Published back to back so that they reach the dispatcher in the same batch.
    ASSERT_NO_THROW(indexerConnector.publish(operation("001", "DELETED_BY_QUERY")));
    ASSERT_NO_THROW(indexerConnector.publish(operation("001_first_CVE-1_1", "INSERTED")));
    ASSERT_NO_THROW(indexerConnector.publish(operation("002", "DELETED_BY_QUERY")));
    ASSERT_NO_THROW(indexerConnector.publish(operation("002_second_CVE-2_1", "INSERTED")));

    ASSERT_NO_THROW(waitUntil(
        [&requestsMutex, &requests]()
        {
            std::lock_guard<std::mutex> lock {requestsMutex};
            return requests.size() >= 2;
        },
        MAX_INDEXER_PUBLISH_TIME_MS));

    std::lock_guard<std::mutex> lock {requestsMutex};
    ASSERT_EQ(requests.size(), 2);
    EXPECT_NE(requests[0].find("agent.id"), std::string::npos) << requests[0];
    EXPECT_NE(requests[0].find("\"001\""), std::string::npos) << requests[0];
    EXPECT_NE(requests[0].find("\"002\""), std::string::npos) << requests[0];
    EXPECT_NE(requests[1].find("001_first_CVE-1_1"), std::string::npos) << requests[1];
    EXPECT_NE(requests[1].find("002_second_CVE-2_1"), std::string::npos) << requests[1];
}

/**
 * @brief Test the connection and posterior data publication into a server. The published data is checked against the
 * expected one. The publication contains a DELETED_BY_QUERY operation.
 *
 */
TEST_F(IndexerConnectorTest, PublishDeletedByQuery)
{
    // Define the agent IDs
    std::vector<std::string> agentIds {INDEX_ID_A};
    nlohmann::json expectedMetadata;
    expectedMetadata["query"]["bool"]["filter"]["terms"]["agent.id"] = agentIds;

    // Callback that checks the expected data to be published.
    // The format of the data published is divided in two lines:
    // First line: JSON data with the metadata (indexer name, index ID)
    // Second line: Index data. When the operation is DELETED, no data is present.
    std::atomic<bool> callbackCalled {false};
    const auto checkPublishedData {[&expectedMetadata, &callbackCalled](const std::string& data)
                                   {
                                       ASSERT_EQ(nlohmann::json::parse(data), expectedMetadata);
                                       callbackCalled = true;
                                   }};
    m_indexerServers[A_IDX]->setPublishCallback(checkPublishedData);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Publish content and wait until the publication finishes.
    nlohmann::json publishData;
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "DELETED_BY_QUERY";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
}

/**
 * @brief Test that a delete by query for an index that no longer exists is accepted instead of failing with a 404 and
 * being retried, since a later bulk recreates the index.
 *
 */
TEST_F(IndexerConnectorTest, PublishDeletedByQueryIgnoresAMissingIndex)
{
    m_indexerServers[A_IDX]->setIndexMissing(true);

    std::atomic<bool> callbackCalled {false};
    m_indexerServers[A_IDX]->setPublishCallback([&callbackCalled](const std::string&) { callbackCalled = true; });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    nlohmann::json publishData;
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "DELETED_BY_QUERY";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
}

/**
 * @brief Test that deleting a shorter agent ID does not sweep a longer sibling agent ID's mirror
 * entries out via the raw prefix-scan `seek()`, by checking the sibling's entry is still readable from the
 * mirror afterwards - a later sync() that finds the index missing that document must reindex it.
 *
 */
TEST_F(IndexerConnectorTest, PublishDeletedByQueryDoesNotCollideWithLongerAgentId)
{
    std::atomic<bool> callbackCalled {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&callbackCalled](const std::string& data)
        {
            std::ignore = data;
            callbackCalled = true;
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Insert the sibling agents' own documents, populating the local mirror.
    for (const auto& id : {std::string("250_admins"), std::string("2502_wheel")})
    {
        callbackCalled = false;
        nlohmann::json publishData;
        publishData["id"] = id;
        publishData["operation"] = "INSERTED";
        publishData["data"] = "content";
        ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
        ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    }

    // Delete the shorter agent "250" - this must only remove "250"'s own mirror entry, not "2502"'s.
    callbackCalled = false;
    nlohmann::json deleteData;
    deleteData["id"] = "250";
    deleteData["operation"] = "DELETED_BY_QUERY";
    ASSERT_NO_THROW(indexerConnector.publish(deleteData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    // Agent "2502"'s routine resync, with the index reporting no document for it. The assertion is that
    // diff() reindexes "2502_wheel", which it can only do by reading that key back out of the local mirror -
    // so it holds exactly when the mirror survived agent "250"'s deletion.
    std::atomic<bool> searchRequested {false};
    m_indexerServers[A_IDX]->setSearchCallback(
        [&searchRequested](const std::string&) -> std::string
        {
            searchRequested = true;
            return R"({"_scroll_id":"abcdef","hits":{"total":{"value":0},"hits":[]}})";
        });

    std::atomic<bool> reindexRequested {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&reindexRequested](const std::string& data)
        {
            if (data.find(R"("index")") != std::string::npos && data.find(R"("_id":"2502_wheel")") != std::string::npos)
            {
                reindexRequested = true;
            }
        });

    indexerConnector.sync("2502");

    // EXPECT, not ASSERT: on a regression the timeout must not abort before the assertions below, which name
    // the actual defect instead of reporting a bare wait timeout.
    EXPECT_NO_THROW(waitUntil([&reindexRequested]() { return reindexRequested.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    ASSERT_TRUE(searchRequested) << "sync() never queried the index, so the assertion below proves nothing";
    ASSERT_TRUE(reindexRequested) << "Agent 2502's mirror entry was swept away by agent 250's deletion";
}

/**
 * @brief Test that `diff()` deletes the index documents of an agent whose local mirror holds nothing: this connector
 * stands in for a cluster node the agent has just moved to, so the documents the index reports were written by the
 * previous node and the full sync the agent is now sending will reinsert the current ones. Skipping the deletion here
 * leaves the previous node's documents next to the new ones for every item whose identity changed with the move.
 *
 */
TEST_F(IndexerConnectorTest, DiffDeletesPreviousNodeDocumentsOnEmptyMirror)
{
    const std::string staleId {"010_stale_process"};

    std::atomic<bool> searchRequested {false};
    m_indexerServers[A_IDX]->setSearchCallback(
        [&searchRequested, &staleId](const std::string&) -> std::string
        {
            searchRequested = true;
            return R"({"_scroll_id":"abcdef","hits":{"total":{"value":1},"hits":[{"_id":")" + staleId + R"("}]}})";
        });

    std::atomic<bool> deleteRequested {false};
    std::mutex deleteRequestsMutex;
    std::string deleteRequests;
    m_indexerServers[A_IDX]->setPublishCallback(
        [&deleteRequested, &deleteRequestsMutex, &deleteRequests](const std::string& data)
        {
            if (data.find(R"("delete")") != std::string::npos)
            {
                std::lock_guard<std::mutex> lock {deleteRequestsMutex};
                deleteRequests.append(data);
                deleteRequested = true;
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Nothing is ever published for agent "010" here: its mirror partition is empty by construction.
    indexerConnector.sync("010");

    ASSERT_NO_THROW(waitUntil([&deleteRequested]() { return deleteRequested.load(); }, MAX_INDEXER_PUBLISH_TIME_MS))
        << "The previous node's document was kept in the index";
    ASSERT_TRUE(searchRequested) << "sync() never queried the index";

    std::lock_guard<std::mutex> lock {deleteRequestsMutex};
    EXPECT_NE(deleteRequests.find(R"("_id":")" + staleId + R"(")"), std::string::npos)
        << "The deletion did not target the previous node's document";
}

/**
 * @brief Test that `diff()` is a clean no-op once an agent's deletion has fully landed on both sides: the local
 * mirror is empty because the agent's own DELETED_BY_QUERY purged it, and the index no longer reports any
 * document for it either. No request of any kind should reach the indexer.
 *
 */
TEST_F(IndexerConnectorTest, DiffIsNoOpOnceAgentDeletionHasFullyLanded)
{
    std::atomic<bool> callbackCalled {false};
    std::atomic<bool> searchRequested {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&callbackCalled](const std::string& data)
        {
            std::ignore = data;
            callbackCalled = true;
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Populate agent "250"'s mirror entry first, so its mirror ends up empty because the deletion below
    // legitimately emptied it - not because it was never written.
    nlohmann::json publishData;
    publishData["id"] = "250_admins";
    publishData["operation"] = "INSERTED";
    publishData["data"] = "content";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    callbackCalled = false;
    nlohmann::json deleteData;
    deleteData["id"] = "250";
    deleteData["operation"] = "DELETED_BY_QUERY";
    ASSERT_NO_THROW(indexerConnector.publish(deleteData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    // The index-side deletion has landed too: the scroll search reports no documents for this agent.
    m_indexerServers[A_IDX]->setSearchCallback(
        [&searchRequested](const std::string&) -> std::string
        {
            searchRequested = true;
            return R"({"_scroll_id":"abcdef","hits":{"total":{"value":0},"hits":[]}})";
        });

    // sendBulkReactive() skips the HTTP call entirely when there is nothing to send, so the assertion is that no
    // _bulk request fires at all, not that no "delete" action appears inside one.
    std::atomic<bool> publishCallbackFired {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&publishCallbackFired](const std::string& data)
        {
            std::ignore = data;
            publishCallbackFired = true;
        });

    indexerConnector.sync("250");

    EXPECT_ANY_THROW(
        waitUntil([&publishCallbackFired]() { return publishCallbackFired.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    // The reconciliation really ran: without this the negative assertion below would also hold for a sync() that
    // never reached diff() at all.
    ASSERT_TRUE(searchRequested) << "sync() never queried the index, so the no-op assertion proves nothing";
    ASSERT_FALSE(publishCallbackFired) << "A fully deleted agent's sync issued a bulk request instead of a no-op";
}

/**
 * @brief Test the publication to an unavailable server.
 *
 */
TEST_F(IndexerConnectorTest, PublishUnavailableServer)
{
    // Callback function that checks if the callback was executed or not.
    std::atomic<bool> callbackCalled {false};
    const auto checkPublishedData {[&callbackCalled](const std::string& data)
                                   {
                                       std::ignore = data;
                                       callbackCalled = true;
                                   }};
    m_indexerServers[B_IDX]->setPublishCallback(checkPublishedData);

    // Initialize connector.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({B_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};

    // Trigger publication and expect that it is not made.
    const auto publishData = R"({"dummy":true})"_json;
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS),
                 std::runtime_error);
}

/**
 * @brief Test the connection and posterior publication of invalid data to an available server.
 *
 */
TEST_F(IndexerConnectorTest, PublishInvalidNoOperation)
{
    // Callback function that checks if the callback was executed or not.
    std::atomic<bool> callbackCalled {false};
    const auto checkCallbackCalled {[&callbackCalled](const std::string& data)
                                    {
                                        std::ignore = data;
                                        callbackCalled = true;
                                    }};
    m_indexerServers[A_IDX]->setPublishCallback(checkCallbackCalled);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Trigger publication and expect that it is not made.
    nlohmann::json publishData;
    publishData["id"] = "111";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS),
                 std::runtime_error);
    ASSERT_EQ(callbackCalled, false);
}

/**
 * @brief Test the connection and posterior publication of invalid data to an available server.
 *
 */
TEST_F(IndexerConnectorTest, PublishInvalidNoID)
{
    // Callback function that checks if the callback was executed or not.
    std::atomic<bool> callbackCalled {false};
    const auto checkCallbackCalled {[&callbackCalled](const std::string& data)
                                    {
                                        std::ignore = data;
                                        callbackCalled = true;
                                    }};
    m_indexerServers[A_IDX]->setPublishCallback(checkCallbackCalled);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Trigger publication and expect that it is not made.
    nlohmann::json publishData;
    publishData["operation"] = "DELETED";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS),
                 std::runtime_error);
    ASSERT_EQ(callbackCalled, false);
}

/**
 * @brief Test the connection and posterior publication of invalid data to an available server.
 *
 */
TEST_F(IndexerConnectorTest, PublishNoInsertData)
{
    // Callback function that checks if the callback was executed or not.
    std::atomic<bool> callbackCalled {false};
    const auto checkCallbackCalled {[&callbackCalled](const std::string& data)
                                    {
                                        std::ignore = data;
                                        callbackCalled = true;
                                    }};
    m_indexerServers[A_IDX]->setPublishCallback(checkCallbackCalled);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Trigger publication and expect that it is not made.
    nlohmann::json publishData;
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "INSERT";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS),
                 std::runtime_error);
    ASSERT_EQ(callbackCalled, false);
}

/**
 * @brief Test the connection and posterior double data publication into a server. The published data is checked against
 * the expected one.
 *
 */
TEST_F(IndexerConnectorTest, PublishTwoIndexes)
{
    auto publishedData = nlohmann::json::array();

    // Callback that stores the published data into a JSON array. It also counts the times the callback was called.
    // The format of the data published is divided in two lines:
    // First line: JSON data with the metadata (indexer name, index ID).
    // Second line: Index data.
    std::atomic<bool> callbackCalled {false};
    const auto checkPublishedData {[&callbackCalled, &publishedData](const std::string& data)
                                   {
                                       const auto splitData {Utils::split(data, '\n')};
                                       nlohmann::json entry;
                                       entry["metadata"] = nlohmann::json::parse(splitData.front());
                                       entry["data"] = nlohmann::json::parse(splitData.back());
                                       publishedData.push_back(std::move(entry));
                                       callbackCalled = true;
                                   }};
    m_indexerServers[A_IDX]->setPublishCallback(checkPublishedData);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Publish content to INDEX_ID_A and wait until is finished.
    constexpr auto INDEX_DATA_A {"contentA"};
    nlohmann::json publishData;
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "INSERT";
    publishData["data"] = INDEX_DATA_A;
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    // Publish content to INDEX_ID_B and wait until is finished.
    const auto INDEX_DATA_B = R"({"contentB":true})"_json;
    publishData["id"] = INDEX_ID_B;
    publishData["data"] = INDEX_DATA_B;
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    callbackCalled = false;
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    // Check expected data.
    nlohmann::json expectedDataA;
    expectedDataA["metadata"]["index"]["_index"] = INDEXER_NAME;
    expectedDataA["metadata"]["index"]["_id"] = INDEX_ID_A;
    expectedDataA["data"] = INDEX_DATA_A;
    nlohmann::json expectedDataB;
    expectedDataB["metadata"]["index"]["_index"] = INDEXER_NAME;
    expectedDataB["metadata"]["index"]["_id"] = INDEX_ID_B;
    expectedDataB["data"] = INDEX_DATA_B;
    const auto expectedData = nlohmann::json::array({expectedDataA, expectedDataB});
    ASSERT_EQ(expectedData, publishedData);
}

/**
 * @brief Test the connection and posterior publication to a server that responds the publication with an error.
 *
 */
TEST_F(IndexerConnectorTest, PublishErrorFromServer)
{
    clearCapturedLogs();

    // Callback function that checks if the callback was executed or not.
    std::atomic<bool> callbackCalled {false};
    const auto forceErrorCallback {[&callbackCalled](const std::string& data)
                                   {
                                       std::ignore = data;
                                       callbackCalled = true;
                                       throw std::runtime_error {"Forced server error"};
                                   }};
    m_indexerServers[A_IDX]->setPublishCallback(forceErrorCallback);

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // Trigger publication and expect that it is not made.
    nlohmann::json publishData;
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "INSERTED";
    publishData["data"] = "content";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    // A server error, unlike an expected retry, is reported by the dispatcher.
    ASSERT_NO_THROW(waitUntil([]() { return countCapturedLogs(Log::LOGLEVEL_WARNING, "dispatch handler error") > 0; },
                              MAX_INDEXER_PUBLISH_TIME_MS));

    callbackCalled = false;
    publishData.erase("data");
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "DELETED";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&callbackCalled]() { return callbackCalled.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
}

/**
 * @brief Test the connection to a server with an invalid template file path.
 *
 */
TEST_F(IndexerConnectorTest, TemplateFileNotFoundThrows)
{
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});

    constexpr auto INVALID_TEMPLATE_FILE_PATH {"inexistant.json"};
    EXPECT_THROW(IndexerConnector(indexerConfig, INVALID_TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT),
                 std::runtime_error);
}

/**
 * @brief Test the initialization with upper case character in the index name.
 *
 */
TEST_F(IndexerConnectorTest, UpperCaseCharactersIndexName)
{

    // Create connector and wait until the connection is established.
    nlohmann::json indexerConfig;
    indexerConfig["name"] = "UPPER_case_INDEX";
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    EXPECT_THROW(IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT),
                 std::runtime_error);
}

TEST_F(IndexerConnectorTest, QueueCorruptionTest)
{
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    indexerConfig["username"] = "user";
    indexerConfig["password"] = "password";

    auto spIndexerConnector =
        std::make_unique<IndexerConnector>(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT);

    spIndexerConnector.reset();

    bool corrupted {false};
    std::string prefix {"queue/indexer/indexer_connector_test/MANIFEST"};
    for (const auto& entry : std::filesystem::directory_iterator("queue/indexer/indexer_connector_test"))
    {
        if (entry.path().string().substr(0, prefix.size()).compare(prefix) == 0)
        {
            std::filesystem::remove(entry.path());
            corrupted = true;
            break;
        }
    }
    EXPECT_TRUE(corrupted);

    clearCapturedLogs();

    EXPECT_NO_THROW({
        spIndexerConnector = std::make_unique<IndexerConnector>(
            indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT);
    });

    EXPECT_TRUE(hasCapturedLog(Log::LOGLEVEL_WARNING, "was repaired because it was corrupt"))
        << "The log that indicates the database was repaired wasn't found";
}

/**
 * @brief Test that a per-item `_bulk` rejection inside an HTTP 200 response is logged at warning level with the
 * document id, error type and reason, and that the dispatch queue keeps draining afterwards (no throw/stall on a
 * rejected-but-200 batch).
 */
TEST_F(IndexerConnectorTest, PublishBulkErrorLogged)
{
    clearCapturedLogs();

    // A real per-item `_bulk` rejection body: HTTP 200, `errors: true`, one item carrying an `error`.
    m_indexerServers[A_IDX]->setPublishResponseCallback(
        [](const std::string&) -> std::string
        {
            return R"({"took":1,"errors":true,"items":[{"index":{"_id":"003_broken","status":400,)"
                   R"("error":{"type":"strict_dynamic_mapping_exception","reason":"mapping set to strict"}}}]})";
        });

    std::atomic<bool> firstPublishSeen {false};
    std::atomic<bool> secondPublishSeen {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&firstPublishSeen, &secondPublishSeen](const std::string& data)
        {
            if (data.find("003_broken") != std::string::npos)
            {
                firstPublishSeen = true;
            }
            if (data.find("004_ok") != std::string::npos)
            {
                secondPublishSeen = true;
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    nlohmann::json publishData;
    publishData["id"] = "003_broken";
    publishData["operation"] = "INSERTED";
    publishData["data"] = "content";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&firstPublishSeen]() { return firstPublishSeen.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    // Matched as one whole formatted entry, so id, type and reason are pinned as coming from the same rejection.
    const std::string expectedWarning {
        "1 document(s) rejected by index '" + std::string {INDEXER_NAME} +
        "' - type: 'strict_dynamic_mapping_exception', reason: 'mapping set to strict', sample id: '003_broken'"};
    ASSERT_NO_THROW(waitUntil([&expectedWarning]() { return hasCapturedLog(Log::LOGLEVEL_WARNING, expectedWarning); },
                              MAX_INDEXER_PUBLISH_TIME_MS));

    // The queue must keep draining after a rejected-but-200 item: a second, unrelated publish should still go
    // through promptly, not stall behind the rejected one.
    publishData["id"] = "004_ok";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(
        waitUntil([&secondPublishSeen]() { return secondPublishSeen.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
}

/**
 * @brief Test that a `_bulk` answered with a version conflict, too many requests and a too large request is retried
 * until it is indexed, without any warning or error in the log.
 */
TEST_F(IndexerConnectorTest, PublishRetriesExpectedErrorsWithoutWarning)
{
    std::atomic<int> attempts {0};
    m_indexerServers[A_IDX]->setPublishStatusCallback(
        [&attempts](const std::string&)
        {
            switch (++attempts)
            {
                case 1: return 409;
                case 2: return 429;
                case 3: return 413;
                default: return 200;
            }
        });
    // Bodies as an indexer sends them; the 413 one is not JSON.
    m_indexerServers[A_IDX]->setPublishResponseCallback(
        [&attempts](const std::string&) -> std::string
        {
            switch (attempts.load())
            {
                case 1:
                    return R"({"error":{"type":"version_conflict_engine_exception","reason":"[A]: version conflict"},)"
                           R"("status":409})";
                case 2:
                    return R"({"error":{"type":"es_rejected_execution_exception","reason":"rejected execution of )"
                           R"(coordinating operation"},"status":429})";
                case 3: return "Request Entity Too Large";
                default: return R"({"took":0,"errors":false,"items":[]})";
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(
        waitUntil([]() { return hasCapturedLog(Log::LOGLEVEL_INFO, "IndexerConnector initialized successfully"); },
                  MAX_INDEXER_INIT_TIME_MS));
    clearCapturedLogs();

    nlohmann::json publishData;
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "INSERTED";
    publishData["data"] = "content";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    // Each retry waits for the queue's bulk timeout (5 s) on top of the dispatcher's 1 s sleep. The last debug line of
    // the successful attempt is the one about the bulk size reduced by the 413.
    ASSERT_NO_THROW(waitUntil(
        []() { return hasCapturedLog(Log::LOGLEVEL_DEBUG_VERBOSE, "successful requests to increase the bulk size"); },
        6 * MAX_INDEXER_PUBLISH_TIME_MS));

    EXPECT_EQ(attempts.load(), 4);
    EXPECT_EQ(countCapturedLogs(Log::LOGLEVEL_DEBUG_VERBOSE, "Document version conflict, retrying in 1 second."), 1);
    EXPECT_EQ(countCapturedLogs(Log::LOGLEVEL_DEBUG_VERBOSE, "Too many requests, retrying in 1 second."), 1);
    EXPECT_EQ(countCapturedLogs(Log::LOGLEVEL_DEBUG_VERBOSE, "Reducing the elements to be sent to the indexer"), 1);
    EXPECT_EQ(countCapturedLogs(Log::LOGLEVEL_WARNING, ""), 0);
    EXPECT_EQ(countCapturedLogs(Log::LOGLEVEL_ERROR, ""), 0);

    // The accepted batch ended the streak: a conflict after the silent retry time starts a new one and stays quiet.
    std::this_thread::sleep_for(std::chrono::minutes(1));
    attempts = 0;
    publishData["id"] = INDEX_ID_B;
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&attempts]() { return attempts.load() >= 4; }, 6 * MAX_INDEXER_PUBLISH_TIME_MS));
    EXPECT_EQ(countCapturedLogs(Log::LOGLEVEL_WARNING, ""), 0);
}

/**
 * @brief Test that an indexer that keeps answering too many requests for longer than the silent retry time is reported
 * by the dispatcher, and that the document is indexed once the indexer accepts it.
 */
TEST_F(IndexerConnectorTest, PublishWarnsWhenTheIndexerKeepsRejecting)
{
    std::atomic<bool> accept {false};
    std::atomic<int> accepted {0};
    m_indexerServers[A_IDX]->setPublishStatusCallback(
        [&accept, &accepted](const std::string&)
        {
            if (!accept)
            {
                return 429;
            }
            ++accepted;
            return 200;
        });
    m_indexerServers[A_IDX]->setPublishResponseCallback(
        [&accept](const std::string&) -> std::string
        {
            if (!accept)
            {
                return R"({"error":{"type":"circuit_breaking_exception","reason":"[parent] Data too large"},)"
                       R"("status":429})";
            }
            return R"({"took":0,"errors":false,"items":[]})";
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(
        waitUntil([]() { return hasCapturedLog(Log::LOGLEVEL_INFO, "IndexerConnector initialized successfully"); },
                  MAX_INDEXER_INIT_TIME_MS));
    clearCapturedLogs();

    nlohmann::json publishData;
    publishData["id"] = INDEX_ID_A;
    publishData["operation"] = "INSERTED";
    publishData["data"] = "content";
    const auto start {std::chrono::steady_clock::now()};
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));

    // The silent retry time (1 min) plus the bulk timeout and a few retries.
    constexpr auto MAX_REJECTING_TIME_MS {90000u};
    ASSERT_NO_THROW(waitUntil(
        []() { return countCapturedLogs(Log::LOGLEVEL_WARNING, "dispatch handler error, Too many requests") > 0; },
        MAX_REJECTING_TIME_MS));
    EXPECT_GE(std::chrono::steady_clock::now() - start, std::chrono::minutes(1));
    EXPECT_TRUE(hasCapturedLog(Log::LOGLEVEL_WARNING,
                               "Too many requests, retrying in 1 second. Indexer error type: "
                               "'circuit_breaking_exception', reason: '[parent] Data too large'."));

    accept = true;
    ASSERT_NO_THROW(waitUntil([&accepted]() { return accepted.load() > 0; }, 2 * MAX_INDEXER_PUBLISH_TIME_MS));
    EXPECT_EQ(countCapturedLogs(Log::LOGLEVEL_WARNING, "dispatch handler error"), 1);
}

/**
 * @brief Test that control characters in the agent-controlled document id and in the indexer-supplied error reason
 * are stripped before they reach the log, so a crafted value cannot forge extra log lines.
 */
TEST_F(IndexerConnectorTest, PublishBulkErrorLogSanitizesControlCharacters)
{
    clearCapturedLogs();

    // `_id` and `error.reason` both carry an embedded newline followed by a forged log line.
    m_indexerServers[A_IDX]->setPublishResponseCallback(
        [](const std::string&) -> std::string
        {
            return R"({"took":1,"errors":true,"items":[{"index":{"_id":"003_bad\nwazuh-modulesd: forged id",)"
                   R"("status":400,"error":{"type":"mapper_parsing_exception",)"
                   R"("reason":"bad value\nwazuh-modulesd: forged reason"}}}]})";
        });

    std::atomic<bool> publishSeen {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&publishSeen](const std::string& data)
        {
            if (data.find("003_bad") != std::string::npos)
            {
                publishSeen = true;
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    nlohmann::json publishData;
    publishData["id"] = "003_bad";
    publishData["operation"] = "INSERTED";
    publishData["data"] = "content";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&publishSeen]() { return publishSeen.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    ASSERT_NO_THROW(waitUntil([]() { return hasCapturedLog(Log::LOGLEVEL_WARNING, "rejected by index"); },
                              MAX_INDEXER_PUBLISH_TIME_MS));

    EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_WARNING, "003_bad\nwazuh-modulesd"))
        << "The newline injected in the document id reached the log unescaped";
    EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_WARNING, "bad value\nwazuh-modulesd"))
        << "The newline injected in the error reason reached the log unescaped";

    // Each newline must have become a space, keeping the whole rejection on a single formatted entry.
    const std::string expectedWarning {
        "1 document(s) rejected by index '" + std::string {INDEXER_NAME} +
        "' - type: 'mapper_parsing_exception', reason: 'bad value wazuh-modulesd: forged reason', sample id: '003_bad "
        "wazuh-modulesd: forged id'"};
    EXPECT_TRUE(hasCapturedLog(Log::LOGLEVEL_WARNING, expectedWarning))
        << "The rejection was not logged as a single sanitized entry";
}

/**
 * @brief Test that a `_delete_by_query` response reporting failures inside an HTTP 200 body is logged. That shape
 * carries no `errors` flag, so the bulk-specific handling alone never reports it.
 *
 */
TEST_F(IndexerConnectorTest, PublishDeleteByQueryFailuresLogged)
{
    clearCapturedLogs();

    m_indexerServers[A_IDX]->setDeleteByQueryResponseCallback(
        [](const std::string&) -> std::string
        {
            return R"({"took":12,"deleted":1,"version_conflicts":0,"failures":[)"
                   R"({"index":"indexer_connector_test","id":"250_admins",)"
                   R"("cause":{"type":"version_conflict_engine_exception","reason":"document already updated"}}]})";
        });

    std::atomic<bool> deleteRequested {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&deleteRequested](const std::string& data)
        {
            if (data.find("agent.id") != std::string::npos)
            {
                deleteRequested = true;
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    nlohmann::json publishData;
    publishData["id"] = "250";
    publishData["operation"] = "DELETED_BY_QUERY";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&deleteRequested]() { return deleteRequested.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    const std::string expectedWarning {"Delete by query on index '" + std::string {INDEXER_NAME} +
                                       "' completed with issues - version_conflicts: 0, failures: 1, sample id: "
                                       "'250_admins', sample reason: 'document already updated'"};
    ASSERT_NO_THROW(waitUntil([&expectedWarning]() { return hasCapturedLog(Log::LOGLEVEL_WARNING, expectedWarning); },
                              MAX_INDEXER_PUBLISH_TIME_MS));
}

/**
 * @brief Test that a `_delete_by_query` response is still inspected even though it carries no `"errors":true`
 * anywhere, which is what the fully successful bulk fast path keys on. Guards against gating both response shapes
 * behind that single substring probe.
 *
 */
TEST_F(IndexerConnectorTest, PublishDeleteByQueryIssuesLoggedWithoutBulkErrorsFlag)
{
    clearCapturedLogs();

    const std::string responseBody {R"({"took":7,"deleted":0,"version_conflicts":3,"failures":[]})"};
    ASSERT_EQ(responseBody.find(R"("errors":true)"), std::string::npos)
        << "The response body must not carry the bulk errors flag for this test to exercise the intended path";

    m_indexerServers[A_IDX]->setDeleteByQueryResponseCallback([responseBody](const std::string&) -> std::string
                                                              { return responseBody; });

    std::atomic<bool> deleteRequested {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&deleteRequested](const std::string& data)
        {
            if (data.find("agent.id") != std::string::npos)
            {
                deleteRequested = true;
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    nlohmann::json publishData;
    publishData["id"] = "251";
    publishData["operation"] = "DELETED_BY_QUERY";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&deleteRequested]() { return deleteRequested.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    const std::string expectedWarning {
        "Delete by query on index '" + std::string {INDEXER_NAME} +
        "' completed with issues - version_conflicts: 3, failures: 0, sample id: '', sample reason: ''"};
    ASSERT_NO_THROW(waitUntil([&expectedWarning]() { return hasCapturedLog(Log::LOGLEVEL_WARNING, expectedWarning); },
                              MAX_INDEXER_PUBLISH_TIME_MS));
}

/**
 * @brief Test that a successful `_bulk` response body is never parsed, by returning a body that is too malformed to
 * parse: no parse failure is reported for it, while the same malformed body carrying the errors flag does report one.
 *
 */
TEST_F(IndexerConnectorTest, PublishSuccessfulBulkResponseIsNotParsed)
{
    clearCapturedLogs();

    // Both bodies are unparseable JSON; only the second one carries the flag that opens the parse path.
    const std::string filler(64 * 1024, 'x');
    m_indexerServers[A_IDX]->setPublishResponseCallback(
        [filler](const std::string& data) -> std::string
        {
            if (data.find("006_parsed") != std::string::npos)
            {
                return R"({"took":1,"errors":true,"items":[)" + filler;
            }
            return R"({"took":1,"errors":false,"items":[)" + filler;
        });

    std::atomic<bool> successSeen {false};
    std::atomic<bool> errorSeen {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&successSeen, &errorSeen](const std::string& data)
        {
            if (data.find("005_ignored") != std::string::npos)
            {
                successSeen = true;
            }
            if (data.find("006_parsed") != std::string::npos)
            {
                errorSeen = true;
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    nlohmann::json publishData;
    publishData["id"] = "005_ignored";
    publishData["operation"] = "INSERTED";
    publishData["data"] = "content";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&successSeen]() { return successSeen.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    publishData["id"] = "006_parsed";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&errorSeen]() { return errorSeen.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    // The second body reaching the parse is what proves the first one was skipped rather than parsed silently.
    ASSERT_NO_THROW(waitUntil([]()
                              { return hasCapturedLog(Log::LOGLEVEL_ERROR, "Failed to parse response body JSON"); },
                              MAX_INDEXER_PUBLISH_TIME_MS));
    EXPECT_EQ(countCapturedLogs(Log::LOGLEVEL_ERROR, "Failed to parse response body JSON"), 1U)
        << "The successful bulk response was parsed instead of being skipped";
}

/**
 * @brief Test that the per-item rejections of a `_bulk` response are aggregated into one entry per distinct error
 * type and reason, instead of one entry per rejected document.
 *
 */
TEST_F(IndexerConnectorTest, PublishBulkErrorsAggregatedByTypeAndReason)
{
    clearCapturedLogs();

    m_indexerServers[A_IDX]->setPublishResponseCallback(
        [](const std::string&) -> std::string
        {
            return R"({"took":1,"errors":true,"items":[)"
                   R"({"index":{"_id":"007_a","status":400,"error":{"type":"mapper_parsing_exception",)"
                   R"("reason":"bad value"}}},)"
                   R"({"index":{"_id":"007_b","status":400,"error":{"type":"mapper_parsing_exception",)"
                   R"("reason":"bad value"}}},)"
                   R"({"index":{"_id":"007_c","status":400,"error":{"type":"mapper_parsing_exception",)"
                   R"("reason":"bad value"}}},)"
                   R"({"index":{"_id":"007_d","status":400,"error":{"type":"strict_dynamic_mapping_exception",)"
                   R"("reason":"mapping set to strict"}}}]})";
        });

    std::atomic<bool> publishSeen {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&publishSeen](const std::string& data)
        {
            if (data.find("007_a") != std::string::npos)
            {
                publishSeen = true;
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    nlohmann::json publishData;
    publishData["id"] = "007_a";
    publishData["operation"] = "INSERTED";
    publishData["data"] = "content";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&publishSeen]() { return publishSeen.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    const std::string expectedGrouped {"3 document(s) rejected by index '" + std::string {INDEXER_NAME} +
                                       "' - type: 'mapper_parsing_exception', reason: 'bad value', sample id: '007_a'"};
    ASSERT_NO_THROW(waitUntil([&expectedGrouped]() { return hasCapturedLog(Log::LOGLEVEL_WARNING, expectedGrouped); },
                              MAX_INDEXER_PUBLISH_TIME_MS));

    const std::string expectedSingle {
        "1 document(s) rejected by index '" + std::string {INDEXER_NAME} +
        "' - type: 'strict_dynamic_mapping_exception', reason: 'mapping set to strict', sample id: '007_d'"};
    EXPECT_TRUE(hasCapturedLog(Log::LOGLEVEL_WARNING, expectedSingle));

    // Two distinct (type, reason) pairs, so two entries - not one per rejected document.
    EXPECT_EQ(countCapturedLogs(Log::LOGLEVEL_WARNING, "rejected by index"), 2U);
    EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_WARNING, "007_b")) << "A rejection was logged per document";
    EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_WARNING, "007_c")) << "A rejection was logged per document";
}

/**
 * @brief Test that a search-phase `_delete_by_query` failure, which carries no document id and holds its cause under
 * `reason` instead of `cause`, is still reported with its text rather than as an empty sample.
 *
 */
TEST_F(IndexerConnectorTest, PublishDeleteByQuerySearchPhaseFailureLogged)
{
    clearCapturedLogs();

    m_indexerServers[A_IDX]->setDeleteByQueryResponseCallback(
        [](const std::string&) -> std::string
        {
            return R"({"took":3,"deleted":0,"version_conflicts":0,"failures":[)"
                   R"({"shard":0,"index":"indexer_connector_test","node":"node-1",)"
                   R"("reason":{"type":"search_phase_execution_exception","reason":"all shards failed"}}]})";
        });

    std::atomic<bool> deleteRequested {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&deleteRequested](const std::string& data)
        {
            if (data.find("agent.id") != std::string::npos)
            {
                deleteRequested = true;
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    nlohmann::json publishData;
    publishData["id"] = "252";
    publishData["operation"] = "DELETED_BY_QUERY";
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));
    ASSERT_NO_THROW(waitUntil([&deleteRequested]() { return deleteRequested.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    const std::string expectedWarning {
        "Delete by query on index '" + std::string {INDEXER_NAME} +
        "' completed with issues - version_conflicts: 0, failures: 1, sample id: '', sample reason: 'all shards "
        "failed'"};
    ASSERT_NO_THROW(waitUntil([&expectedWarning]() { return hasCapturedLog(Log::LOGLEVEL_WARNING, expectedWarning); },
                              MAX_INDEXER_PUBLISH_TIME_MS));
}

// Local database of the connector, as written by a version without compression.
static const std::string LOCAL_DB_PATH {std::string("queue/indexer/db/") + INDEXER_NAME};
// Queue of documents pending to be sent by the connector.
static const std::string QUEUE_DB_PATH {std::string("queue/indexer/") + INDEXER_NAME};
static const auto OLD_ENTRIES {200};

/**
 * @brief Opens the connector's local database with the plain RocksDB API.
 *
 * Utils::RocksDBWrapper is not used here: its inline logging would be exported by this binary and take over the
 * library's, so the library's warnings would no longer reach sharedTestLogFunction.
 */
static std::unique_ptr<rocksdb::DB> openLocalDatabase()
{
    std::filesystem::create_directories(LOCAL_DB_PATH);
    rocksdb::Options options;
    options.create_if_missing = true;
    rocksdb::DB* rawDb {nullptr};
    if (const auto status {rocksdb::DB::Open(options, LOCAL_DB_PATH, &rawDb)}; !status.ok())
    {
        throw std::runtime_error("Failed to open the local database: " + status.ToString());
    }
    return std::unique_ptr<rocksdb::DB>(rawDb);
}

/**
 * @brief Creates the connector's local database with no compression, holding "2502_<n>" entries.
 */
static void createOldLocalDatabase()
{
    const auto db {openLocalDatabase()};
    for (int i = 0; i < OLD_ENTRIES; ++i)
    {
        const auto status {
            db->Put(rocksdb::WriteOptions(), "2502_" + std::to_string(i), nlohmann::json(std::string(16, 'x')).dump())};
        ASSERT_TRUE(status.ok()) << status.ToString();
    }
    ASSERT_TRUE(db->Flush(rocksdb::FlushOptions()).ok());
}

/**
 * @brief Reads the compression settings of the default column from the newest OPTIONS file of a closed database.
 *
 * @param path Database path.
 * @return rocksdb::ColumnFamilyOptions Options of the default column.
 */
static rocksdb::ColumnFamilyOptions latestDefaultColumnOptions(const std::string& path)
{
    rocksdb::ConfigOptions configOptions;
    configOptions.ignore_unknown_options = true;
    rocksdb::DBOptions dbOptions;
    std::vector<rocksdb::ColumnFamilyDescriptor> columns;
    if (const auto status {rocksdb::LoadLatestOptions(configOptions, path, &dbOptions, &columns)}; !status.ok())
    {
        throw std::runtime_error("Failed to load the options of " + path + ": " + status.ToString());
    }
    for (const auto& column : columns)
    {
        if (column.name == rocksdb::kDefaultColumnFamilyName)
        {
            return column.options;
        }
    }
    throw std::runtime_error("No default column in the options of " + path);
}

/**
 * @brief Test that a local database written without compression is used by the sync as before.
 *
 */
TEST_F(IndexerConnectorTest, OldLocalDatabaseStillWorks)
{
    createOldLocalDatabase();

    std::atomic<bool> searchRequested {false};
    m_indexerServers[A_IDX]->setSearchCallback(
        [&searchRequested](const std::string&) -> std::string
        {
            searchRequested = true;
            return R"({"_scroll_id":"abcdef","hits":{"total":{"value":0},"hits":[]}})";
        });

    std::atomic<bool> reindexRequested {false};
    m_indexerServers[A_IDX]->setPublishCallback(
        [&reindexRequested](const std::string& data)
        {
            if (data.find(R"("index")") != std::string::npos && data.find(R"("_id":"2502_7")") != std::string::npos)
            {
                reindexRequested = true;
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {IndexerConnector(
        indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT, Utils::RocksDBCompression::LZ4_ZSTD)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    indexerConnector.sync("2502");

    EXPECT_NO_THROW(waitUntil([&reindexRequested]() { return reindexRequested.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    EXPECT_TRUE(searchRequested);
    EXPECT_TRUE(reindexRequested) << "The entry of the old local database was not reindexed";
}

/**
 * @brief Test that a connector built without the compression argument, as the inventory harvester builds it, writes
 * its local database and its queue without compression.
 *
 */
TEST_F(IndexerConnectorTest, DefaultConnectorDoesNotCompress)
{
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    {
        auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
        ASSERT_NO_THROW(
            waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));
        indexerConnector.publish(R"({"id":"2502_1","operation":"INSERTED","data":{"field":"value"}})");
    }

    for (const auto& path : {LOCAL_DB_PATH, QUEUE_DB_PATH})
    {
        const auto options {latestDefaultColumnOptions(path)};
        EXPECT_EQ(options.compression, rocksdb::kNoCompression) << path;
        EXPECT_NE(options.bottommost_compression, rocksdb::kZSTD) << path;
    }
}

/**
 * @brief Test that a connector built with LZ4_ZSTD writes its local database and its queue with lz4 and zstd on the
 * bottommost level.
 *
 */
TEST_F(IndexerConnectorTest, CompressedConnectorCompressesReplicaAndQueue)
{
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    {
        auto indexerConnector {IndexerConnector(indexerConfig,
                                                TEMPLATE_FILE_PATH,
                                                "",
                                                true,
                                                nullptr,
                                                INDEXER_TIMEOUT,
                                                Utils::RocksDBCompression::LZ4_ZSTD)};
        ASSERT_NO_THROW(
            waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));
        indexerConnector.publish(R"({"id":"2502_1","operation":"INSERTED","data":{"field":"value"}})");
    }

    for (const auto& path : {LOCAL_DB_PATH, QUEUE_DB_PATH})
    {
        const auto options {latestDefaultColumnOptions(path)};
        EXPECT_EQ(options.compression, rocksdb::kLZ4Compression) << path;
        EXPECT_EQ(options.bottommost_compression, rocksdb::kZSTD) << path;
        EXPECT_TRUE(options.bottommost_compression_opts.enabled) << path;
    }
}

/**
 * @brief The sync guard runs on the sync worker after the rate limit and before the reconciliation: std::nullopt
 * skips the reconciliation and keeps the agent out of the rate limit, a set of IDs runs it, and a request the rate
 * limit drops never runs the guard.
 */
TEST_F(IndexerConnectorTest, SyncGuardDecidesTheReconciliation)
{
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerConnector indexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT);
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    std::atomic<int> searches {0};
    m_indexerServers[A_IDX]->setSearchCallback(
        [&searches](const std::string&) -> std::string
        {
            ++searches;
            return R"({"_scroll_id":"abcdef","hits": {"total" : {"value": 0}, "hits": []}})";
        });

    std::atomic<int> guardRuns {0};
    const auto guard = [&guardRuns](const bool allow)
    {
        return [&guardRuns, allow](const std::string& agentId) -> std::optional<std::unordered_set<std::string>>
        {
            EXPECT_EQ(agentId, "001");
            ++guardRuns;
            if (!allow)
            {
                return std::nullopt;
            }
            return std::unordered_set<std::string> {};
        };
    };

    // Declined: the guard ran and the indexer was not searched.
    indexerConnector.sync("001", guard(false));
    ASSERT_NO_THROW(waitUntil([&guardRuns]() { return guardRuns.load() == 1; }, MAX_INDEXER_PUBLISH_TIME_MS));
    EXPECT_ANY_THROW(waitUntil([&searches]() { return searches.load() > 0; }, 500));
    EXPECT_EQ(searches, 0);

    // Not counted as synced: the next request is examined again, and this time allowed.
    indexerConnector.sync("001", guard(true));
    ASSERT_NO_THROW(waitUntil([&searches]() { return searches.load() == 1; }, MAX_INDEXER_PUBLISH_TIME_MS));
    EXPECT_EQ(guardRuns, 2);

    // Synced a moment ago: the rate limit drops the request before the guard.
    indexerConnector.sync("001", guard(true));
    EXPECT_ANY_THROW(waitUntil([&guardRuns]() { return guardRuns.load() > 2; }, 500));
    EXPECT_EQ(guardRuns, 2);
    EXPECT_EQ(searches, 1);
}

/**
 * @brief A guard still running on the sync worker keeps the connector's destruction waiting, and the reconciliation
 * it allows completes with every member alive: the index name the search needs, the dispatcher, the sync
 * bookkeeping. Without a sanitizer this only proves the wait; built with AddressSanitizer, a destructor that joined
 * the worker after those members fails it with a heap-use-after-free on the index name.
 */
TEST_F(IndexerConnectorTest, DestructionWaitsForARunningSyncGuard)
{
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        std::make_unique<IndexerConnector>(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    std::atomic<int> searches {0};
    m_indexerServers[A_IDX]->setSearchCallback(
        [&searches](const std::string&) -> std::string
        {
            ++searches;
            return R"({"_scroll_id":"abcdef","hits": {"total" : {"value": 0}, "hits": []}})";
        });

    std::promise<void> release;
    auto released = release.get_future().share();
    std::atomic<bool> guardStarted {false};
    std::atomic<std::size_t> pendingSeen {0};
    auto* connector = indexerConnector.get();
    indexerConnector->sync("001",
                           [&](const std::string&) -> std::optional<std::unordered_set<std::string>>
                           {
                               guardStarted = true;
                               released.wait();
                               // The guard's view of the connector, read after destruction began.
                               pendingSeen = connector->pendingMirrorWrites() + connector->appliedMirrorWrites() + 1;
                               return std::unordered_set<std::string> {};
                           });
    ASSERT_NO_THROW(waitUntil([&guardStarted]() { return guardStarted.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));

    std::atomic<bool> destroyed {false};
    std::thread destroyer(
        [&]()
        {
            indexerConnector.reset();
            destroyed = true;
        });
    EXPECT_ANY_THROW(waitUntil([&destroyed]() { return destroyed.load(); }, 500));
    EXPECT_FALSE(destroyed);

    release.set_value();
    destroyer.join();
    EXPECT_TRUE(destroyed);
    EXPECT_GE(pendingSeen, 1u);
    // The reconciliation the guard allowed ran during the destruction, against a live connector.
    EXPECT_EQ(searches, 1);
}

/**
 * @brief The documents the sync guard returns are not deleted by the reconciliation even though the local mirror
 * lacks them; the rest of the documents the mirror lacks are.
 */
TEST_F(IndexerConnectorTest, SyncGuardKeepsTheDocumentsItReturns)
{
    m_indexerServers[A_IDX]->setSearchCallback(
        [](const std::string&) -> std::string
        {
            return R"({"_scroll_id":"abcdef","hits":{"total":{"value":2},"hits":[{"_id":"010_kept"},{"_id":"010_gone"}]}})";
        });

    std::atomic<bool> deleteRequested {false};
    std::mutex deleteRequestsMutex;
    std::string deleteRequests;
    m_indexerServers[A_IDX]->setPublishCallback(
        [&deleteRequested, &deleteRequestsMutex, &deleteRequests](const std::string& data)
        {
            if (data.find(R"("delete")") != std::string::npos)
            {
                std::lock_guard<std::mutex> lock {deleteRequestsMutex};
                deleteRequests.append(data);
                deleteRequested = true;
            }
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerConnector indexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT);
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    // The mirror holds nothing for agent "010": both documents are missing from it, and the guard keeps one.
    indexerConnector.sync("010",
                          [](const std::string&) -> std::optional<std::unordered_set<std::string>>
                          { return std::unordered_set<std::string> {"010_kept"}; });

    ASSERT_NO_THROW(waitUntil([&deleteRequested]() { return deleteRequested.load(); }, MAX_INDEXER_PUBLISH_TIME_MS));
    std::lock_guard<std::mutex> lock {deleteRequestsMutex};
    EXPECT_NE(deleteRequests.find(R"("_id":"010_gone")"), std::string::npos);
    EXPECT_EQ(deleteRequests.find(R"("_id":"010_kept")"), std::string::npos);
}

/**
 * @brief A batch that sends nothing to the indexer (only operations flagged no-index, already applied to the local
 * mirror) still counts as applied, so the count keeps up with the queue it is compared against.
 */
TEST_F(IndexerConnectorTest, ABatchWithoutIndexerRequestsCountsAsApplied)
{
    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerConnector indexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT);
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    nlohmann::json publishData;
    publishData["id"] = "001_x";
    publishData["operation"] = "DELETED";
    publishData["no-index"] = true;
    ASSERT_NO_THROW(indexerConnector.publish(publishData.dump()));

    ASSERT_NO_THROW(waitUntil([&indexerConnector]() { return indexerConnector.appliedMirrorWrites() == 1; },
                              MAX_INDEXER_PUBLISH_TIME_MS));
    EXPECT_EQ(indexerConnector.pendingMirrorWrites(), 0u);
}

namespace
{
    const auto TEMPLATE_PRIORITY_CONFLICT {
        R"({"error":{"root_cause":[{"type":"illegal_argument_exception","reason":"index template )"
        R"([indexer_connector_test_template] has index patterns [indexer_connector_test] matching patterns from )"
        R"(existing templates [other_template] with patterns (other_template => [indexer_connector_*]) that have )"
        R"(the same priority [10], multiple index templates may not match during index creation, please use a )"
        R"(different priority"}],"type":"illegal_argument_exception","reason":"index template )"
        R"([indexer_connector_test_template] has index patterns [indexer_connector_test] matching patterns from )"
        R"(existing templates [other_template] with patterns (other_template => [indexer_connector_*]) that have )"
        R"(the same priority [10], multiple index templates may not match during index creation, please use a )"
        R"(different priority"},"status":400})"};
} // namespace

/**
 * @brief Test that an exclusive template is scoped to the index name, above the priority of the wildcard templates.
 *
 */
TEST_F(IndexerConnectorTest, ExclusiveTemplateTargetsOnlyTheIndex)
{
    std::mutex templateMutex;
    nlohmann::json templateData;
    m_indexerServers[A_IDX]->setInitTemplateCallback(
        [&templateMutex, &templateData](const std::string& data)
        {
            std::lock_guard lock(templateMutex);
            templateData = nlohmann::json::parse(data);
        });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    indexerConfig["exclusive_template"] = true;
    auto indexerConnector {IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, nullptr, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([this]() { return m_indexerServers[A_IDX]->initialized(); }, MAX_INDEXER_INIT_TIME_MS));

    std::lock_guard lock(templateMutex);
    EXPECT_EQ(templateData.at("index_patterns"), nlohmann::json::array({INDEXER_NAME}));
    EXPECT_EQ(templateData.at("priority"), 10);
    EXPECT_EQ(templateData.at("template"), TEMPLATE_DATA.at("template"));
}

/**
 * @brief Test that a template rejected for its priority is reported as a warning when the template is exclusive, and
 * that the initialization still completes.
 *
 */
TEST_F(IndexerConnectorTest, TemplatePriorityConflictWarnedWhenExclusive)
{
    clearCapturedLogs();
    m_indexerServers[A_IDX]->setInitTemplateResponseCallback([](const std::string&) -> std::pair<int, std::string>
                                                             { return {400, TEMPLATE_PRIORITY_CONFLICT}; });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    indexerConfig["exclusive_template"] = true;
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([]() { return hasCapturedLog(Log::LOGLEVEL_INFO, CONNECTOR_INITIALIZED_LOG); },
                              MAX_INDEXER_INIT_TIME_MS));

    EXPECT_TRUE(hasCapturedLog(
        Log::LOGLEVEL_WARNING,
        "Index template 'indexer_connector_test_template' was rejected: index template "
        "[indexer_connector_test_template] "
        "has index patterns [indexer_connector_test] matching patterns from existing templates [other_template]"));
    EXPECT_TRUE(hasCapturedLog(Log::LOGLEVEL_WARNING,
                               "Another template with the same priority matches index 'indexer_connector_test'."));
}

/**
 * @brief Test that a template rejected for its priority is only a debug message when the template is not exclusive.
 *
 */
TEST_F(IndexerConnectorTest, TemplatePriorityConflictNotWarnedWhenNotExclusive)
{
    clearCapturedLogs();
    m_indexerServers[A_IDX]->setInitTemplateResponseCallback([](const std::string&) -> std::pair<int, std::string>
                                                             { return {400, TEMPLATE_PRIORITY_CONFLICT}; });

    nlohmann::json indexerConfig;
    indexerConfig["name"] = INDEXER_NAME;
    indexerConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    auto indexerConnector {
        IndexerConnector(indexerConfig, TEMPLATE_FILE_PATH, "", true, sharedTestLogFunction, INDEXER_TIMEOUT)};
    ASSERT_NO_THROW(waitUntil([]() { return hasCapturedLog(Log::LOGLEVEL_INFO, CONNECTOR_INITIALIZED_LOG); },
                              MAX_INDEXER_INIT_TIME_MS));

    EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_WARNING, "was rejected"));
    EXPECT_TRUE(
        hasCapturedLog(Log::LOGLEVEL_DEBUG_VERBOSE, "Index template 'indexer_connector_test_template' was rejected"));
}

namespace
{
    using namespace std::chrono_literals;

    constexpr auto MONITORING_INTERVAL_SECONDS {1U};
    // Longer than that interval, and between the limits of an ordinary request and of a step of a migration when the
    // first one is 2 seconds.
    constexpr auto SLOW_ANSWER {3s};
    // Enough for a request that reaches the longest limit, and for the initialization to be retried.
    constexpr auto MAX_LIMIT_TIME_MS {30000};
    constexpr auto NO_ANSWER {0};
    constexpr auto OK {200};
    // The clock of the indexer, far from the one of the test.
    constexpr auto CLOCK {1000000000s};
    const auto UPDATE_MAPPINGS_PATH {std::filesystem::temp_directory_path() / "update_mappings.json"};

    // Requests are named after their method and path, with the name of the index replaced by "index".
    using Requests = std::vector<std::string>;
    const std::string TEMPLATE {"PUT /_index_template/index_template"};
    const std::string BLOCK {"PUT /index/_block/write"};
    const std::string CLONE {"PUT /index/_clone/index-backup"};
    const std::string PROTECT {"PUT /index-backup/_block/read_only"};
    const std::string DROP {"DELETE /index"};
    const std::string CREATE {"PUT /index"};
    const std::string REINDEX {"POST /_reindex"};
    const std::string RELEASE {"PUT /index-backup/_settings"};
    const std::string CLEAN {"DELETE /index-backup"};
    const std::string UNBLOCK {"PUT /index/_settings"};
    const std::string ADD_FIELDS {"PUT /index/_mapping"};
    const std::string BULK {"POST /_bulk"};
    const std::string MAPPINGS {"GET /index/_mapping"};
    const std::string SETTINGS {"GET /index/_settings"};
    const std::string BACKUP {"GET /index-backup/_settings"};
    const std::string BACKUP_COUNT {"GET /index-backup/_count"};
    const Requests MIGRATION {BLOCK, CLONE, PROTECT, DROP, CREATE, REINDEX, RELEASE, CLEAN};
    const Requests TAKEOVER {RELEASE, CLEAN, BLOCK, CLONE, PROTECT, DROP, CREATE, REINDEX, RELEASE, CLEAN};
    const Requests DISCARD {RELEASE, CLEAN, UNBLOCK, ADD_FIELDS};

    // The requests of a migration until one of them, and the ones that follow it: by default, those of the fallback.
    Requests until(const std::string& last, const Requests& next = {UNBLOCK, ADD_FIELDS})
    {
        Requests requests(MIGRATION.begin(), std::find(MIGRATION.begin(), MIGRATION.end(), last) + 1);
        requests.insert(requests.end(), next.begin(), next.end());
        return requests;
    }

    // State of an index and how its indexer answers.
    struct State
    {
        std::map<std::string, std::vector<int>> answers {}; // Status codes of the first answers to a request, in order.
        std::string error {"injected"};                     // Type of the error of those answers.
        std::string unacknowledged {};                      // Request that is accepted, but not completed.
        std::string slow {};                                // Request answered after SLOW_ANSWER.
        int requestTimeout {1};                             // Limit of an ordinary request, in seconds.
        std::optional<std::chrono::minutes> backupAge {};   // None if there is no backup.
        int backupDocuments {5};                            // The index has five.
        int outdated {1000};    // Times that its mappings are found outdated, until another manager updates it.
        bool blocked {false};   // Whether a manager that stopped left it blocked.
        bool red {false};       // Whether the cluster is red while the backup exists.
        int agentDocuments {1}; // Documents of an agent in the index.
    };

    // An index with its indexer and its connector.
    class Index
    {
        const State m_state;
        std::mutex m_mutex;
        std::vector<std::pair<std::string, std::string>> m_requests;
        std::atomic<bool> m_ended {false};
        std::atomic<bool> m_red {false};
        httplib::Server m_server;
        std::thread m_thread;

        // Waits before an answer, unless the test ends.
        void hold(const std::chrono::milliseconds time) const
        {
            const auto end = std::chrono::steady_clock::now() + time;
            while (!m_ended && std::chrono::steady_clock::now() < end)
            {
                std::this_thread::sleep_for(10ms);
            }
        }

        void handle(const httplib::Request& req, httplib::Response& res)
        {
            auto request = req.method + " " + req.path;
            Utils::replaceAll(request, name, "index");
            const auto answer = [&res](const nlohmann::json& body, const int code = OK)
            {
                res.status = code;
                res.set_content(body.dump(), "application/json");
            };
            if (request == "GET /_cat/health" && !req.has_param("h")) // The monitoring of the server.
            {
                return answer({{{"status", m_red ? "red" : "green"}}});
            }
            if (request == CLONE || request == CLEAN)
            {
                m_red = m_state.red && request == CLONE;
            }

            const auto previous = static_cast<int>(bodies(request).size());
            {
                std::lock_guard lock {m_mutex};
                m_requests.emplace_back(request, req.body);
            }
            const auto codes = m_state.answers.find(request);
            if (codes != m_state.answers.end() && previous < static_cast<int>(codes->second.size()) &&
                codes->second.at(previous) != OK)
            {
                const auto code = codes->second.at(previous);
                hold(std::chrono::milliseconds(code == NO_ANSWER ? 2 * MAX_LIMIT_TIME_MS : 0));
                return answer({{"error", {{"type", m_state.error}}}}, code == NO_ANSWER ? OK : code);
            }
            hold(m_state.slow == request ? SLOW_ANSWER : 0s);

            auto mappings = TEMPLATE_DATA.at("template").at("mappings");
            if (previous < m_state.outdated)
            {
                mappings["properties"]["outdated"] = {{"type", "keyword"}};
            }
            nlohmann::json settings {{"number_of_shards", "1"}, {"number_of_replicas", "0"}};
            settings["blocks"]["write"] = nullptr; // As in an index that somebody made as a clone of another one.
            if (m_state.blocked)
            {
                settings["blocks"]["write"] = "true";
            }
            const std::chrono::milliseconds created {CLOCK - m_state.backupAge.value_or(0min)};
            const nlohmann::json backup {{"creation_date", std::to_string(created.count())}};
            const nlohmann::json hits {{"total", {{"value", m_state.agentDocuments}}}, {"hits", {{{"_id", "stale"}}}}};
            const std::map<std::string, nlohmann::json> answers {
                {MAPPINGS, {{name, {{"mappings", mappings}}}}},
                {SETTINGS, {{name, {{"settings", {{"index", settings}}}}}}},
                {"GET /_cat/health", {{{"epoch", std::to_string(CLOCK.count())}}}},
                {BACKUP, {{name + "-backup", {{"settings", {{"index", backup}}}}}}},
                {"GET /index/_count", {{"count", 5}}},
                {BACKUP_COUNT, {{"count", m_state.backupDocuments}}},
                {"POST /index/_search", {{"_scroll_id", "scroll"}, {"hits", hits}}},
                {m_state.unacknowledged, {{"shards_acknowledged", false}, {"canceled", "by user request"}}}};
            // The rest only needs to be accepted.
            const auto it = answers.find(request);
            answer(it != answers.end() ? it->second : nlohmann::json {{"shards_acknowledged", true}},
                   request == BACKUP && !m_state.backupAge ? 404 : OK);
        }

    public:
        const std::string name;
        const int port;
        std::unique_ptr<IndexerConnector> connector;

        Index(const int position, State state)
            : m_state {std::move(state)}
            , name {"states_" + std::to_string(100 + position)} // Of a fixed length: no name is part of another one.
            , port {10100 + position}
        {
            const auto handler = [this](const httplib::Request& req, httplib::Response& res)
            {
                handle(req, res);
            };
            m_server.Get(".*", handler).Put(".*", handler).Post(".*", handler).Delete(".*", handler);
            m_server.set_keep_alive_max_count(1);
            m_thread = std::thread([this]() { m_server.listen(INDEXER_HOSTNAME, port); });
            m_server.wait_until_ready();
        }

        ~Index()
        {
            m_ended = true;
            connector.reset();
            m_server.stop();
            m_thread.join();
        }

        void start()
        {
            const nlohmann::json config {{"name", name},
                                         {"hosts", {INDEXER_HOSTNAME + ":" + std::to_string(port)}},
                                         {"request_timeout_seconds", m_state.requestTimeout}};
            connector = std::make_unique<IndexerConnector>(config,
                                                           TEMPLATE_FILE_PATH,
                                                           UPDATE_MAPPINGS_PATH,
                                                           true,
                                                           sharedTestLogFunction,
                                                           MONITORING_INTERVAL_SECONDS);
        }

        // Bodies of a request, in order.
        std::vector<std::string> bodies(const std::string& request)
        {
            std::lock_guard lock {m_mutex};
            std::vector<std::string> found;
            for (const auto& [other, body] : m_requests)
            {
                if (other == request)
                {
                    found.push_back(body);
                }
            }
            return found;
        }

        // Requests that change the index or its backup, in order. Every start creates the index and its template.
        Requests changes()
        {
            std::lock_guard lock {m_mutex};
            Requests requests;
            for (const auto& [request, body] : m_requests)
            {
                if (request.rfind("GET ", 0) != 0 && request != TEMPLATE &&
                    (request != CREATE || (!requests.empty() && requests.back() == DROP)))
                {
                    requests.push_back(request);
                }
            }
            return requests;
        }
    };

    // Runs connectors against indices in a given state, all of them at once.
    class IndexerConnectorStatesTest : public IndexerConnectorTest
    {
    protected:
        std::vector<std::unique_ptr<Index>> m_indices;

        Index& addIndex(State state = {})
        {
            return *m_indices.emplace_back(std::make_unique<Index>(m_indices.size(), std::move(state)));
        }

        void initialize()
        {
            std::ofstream(UPDATE_MAPPINGS_PATH) << R"({"properties":{}})";
            for (const auto& index : m_indices)
            {
                index->start();
            }
            for (const auto& index : m_indices)
            {
                const auto log = std::string(CONNECTOR_INITIALIZED_LOG) + " for index: " + index->name + ".";
                EXPECT_NO_THROW(
                    waitUntil([&log]() { return hasCapturedLog(Log::LOGLEVEL_INFO, log); }, MAX_LIMIT_TIME_MS))
                    << log;
            }
        }

        void TearDown() override
        {
            m_indices.clear();
            // An unanswered request is always explained.
            EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_WARNING, "Timeout was reached"));
            EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_ERROR, "Timeout was reached"));
            IndexerConnectorTest::TearDown();
        }
    };

    struct Case
    {
        std::string name;
        State state;
        Requests changes;
        std::string warning {}; // None about the index if empty.
    };

    // The documents of an index are never left without a copy, whatever the indexer or another manager do.
    class IndexerConnectorMigrationTest
        : public IndexerConnectorStatesTest
        , public ::testing::WithParamInterface<Case>
    {
    };

    TEST_P(IndexerConnectorMigrationTest, KeepsACopyOfTheDocuments)
    {
        const auto& [name, state, changes, warning] = GetParam();
        auto& index = addIndex(state);

        const auto start = std::chrono::steady_clock::now();
        initialize();

        // The wait for another manager counts on the limit of a step, shorter than the one of a reindex.
        EXPECT_TRUE(warning.find("in 2 seconds") == std::string::npos ||
                    std::chrono::steady_clock::now() - start < 10s);
        EXPECT_EQ(index.changes(), changes);
        EXPECT_EQ(hasCapturedLog(Log::LOGLEVEL_WARNING, warning.empty() ? index.name : warning), !warning.empty());
    }

    const std::string FAILED {"Failed to reindex for"};
    const std::string LATE {
        "The indexer did not answer in 2 seconds. It is tried again later, unless the index is already deleted."};
    const std::string WAITING {"Reason: Another manager may be migrating the index."};
    const std::string BEATEN {"Reason: Another manager has just made the backup index."};
    const std::string EXISTS {"resource_already_exists_exception"};
    const std::string KEPT {"a migration may not have finished"};
    const std::string RUNNING {"its reindex may be running"};

    INSTANTIATE_TEST_SUITE_P(
        Migration,
        IndexerConnectorMigrationTest,
        ::testing::Values(
            Case {"SameMappings", {.outdated = 0}, {}},
            Case {"OtherMappings", {}, MIGRATION},
            Case {"NoOtherServer", {.slow = CLONE, .requestTimeout = 2, .red = true}, MIGRATION},
            Case {"NoRoomForTheBackup",
                  {.unacknowledged = CLONE, .slow = CLONE, .requestTimeout = 2, .red = true},
                  until(CLONE, DISCARD),
                  "did not complete the backup index"},
            Case {"OldBackup", {.backupAge = 25h, .outdated = 0}, {RELEASE, CLEAN}},
            Case {"RecentBackup", {.backupAge = 23h, .outdated = 0}, {}},
            Case {"OldFullerBackup", {.backupAge = 25h, .backupDocuments = 6, .outdated = 0}, {}, KEPT},
            Case {"RecentFullerBackup", {.backupAge = 23h, .backupDocuments = 6, .outdated = 0}, {}, KEPT},
            Case {"MigrationOfAnotherManager", {.backupAge = 9min, .outdated = 1}, {}, WAITING},
            Case {"MigrationThatDidNotFinish", {.backupAge = 11min}, TAKEOVER},
            Case {"IndexBeingCopied", {.backupAge = 23h, .backupDocuments = 6}, {ADD_FIELDS}, RUNNING},
            Case {"IndexThatWasNotCopied", {.backupAge = 25h, .backupDocuments = 6}, TAKEOVER},
            // The backup may be the one that another manager is using.
            Case {"BackupRefused", {.answers = {{CLONE, {400}}}}, until(CLONE), FAILED},
            Case {"BackupForbidden", {.answers = {{CLONE, {403}}}}, until(CLONE), FAILED},
            Case {"BackupWithoutAnswer", {.answers = {{CLONE, {NO_ANSWER}}}}, until(CLONE), LATE},
            Case {
                "BackupNotProtected", {.unacknowledged = PROTECT}, until(PROTECT), "did not protect the backup index"},
            Case {"ProtectionWithoutAnswer", {.answers = {{PROTECT, {NO_ANSWER}}}}, until(PROTECT), LATE},
            Case {"BackupDeletedByAnotherManager", {.answers = {{PROTECT, {404}}}}, until(PROTECT), FAILED},
            // The other manager needs the index blocked. Once it is updated, it may still have the block of this one.
            Case {"BackupOfAnotherManager",
                  {.answers = {{CLONE, {400}}}, .error = EXISTS, .outdated = 1},
                  until(CLONE, {UNBLOCK}),
                  BEATEN},
            Case {"ProtectedBackup",
                  {.answers = {{CLONE, {403}}}, .error = "cluster_block_exception", .outdated = 1},
                  until(CLONE, {UNBLOCK}),
                  BEATEN},
            Case {"DeletionRefused", {.answers = {{DROP, {400}}}}, until(DROP, DISCARD), FAILED},
            // The backup may be the only copy.
            Case {"DeletionWithoutAnswer", {.answers = {{DROP, {NO_ANSWER}}}}, until(DROP), LATE},
            Case {"DeletionWithServerError", {.answers = {{DROP, {503}}}}, until(DROP), FAILED},
            Case {"DeletionOfAMissingIndex", {.answers = {{DROP, {404}}}}, until(DROP), FAILED},
            Case {"IndexCreatedByAnotherManager", {.answers = {{CREATE, {OK, 400}}}, .error = EXISTS}, MIGRATION},
            Case {"BackupRemoved", {.answers = {{RELEASE, {404}}, {CLEAN, {404}}}}, MIGRATION},
            Case {"BackupDeletionWithoutAnswer",
                  {.answers = {{CLEAN, {NO_ANSWER}}}},
                  MIGRATION,
                  "-backup': The indexer did not answer in 2 seconds."},
            Case {"FailedReindex", {.answers = {{REINDEX, {500}}}}, until(REINDEX, {ADD_FIELDS}), FAILED},
            Case {"ReindexWithoutAnswer",
                  {.answers = {{REINDEX, {NO_ANSWER}}}},
                  until(REINDEX, {}),
                  "is not known to have finished after 10 seconds: it may go on in the indexer"},
            // A proxy that waits less than the reindex.
            Case {"ReindexCut504", {.answers = {{REINDEX, {504}}}}, until(REINDEX, {}), " seconds: Server error. "},
            Case {"ReindexCut502", {.answers = {{REINDEX, {502}}}}, until(REINDEX, {}), " seconds: Server error. "},
            Case {"CancelledReindex", {.unacknowledged = REINDEX}, until(REINDEX, {}), " seconds: {\"canceled\""},
            // Nothing is decided without an answer: another manager may be migrating the index, and need it blocked.
            Case {"UnknownSettings",
                  {.answers = {{SETTINGS, {NO_ANSWER}}}},
                  MIGRATION,
                  "Reason: The indexer did not answer in 1 seconds. Check the status and the load of the indexer."},
            Case {"UnknownBackup",
                  {.answers = {{BACKUP, {408, 429, 503}}}, .blocked = true},
                  MIGRATION,
                  "Reason: Client error, status code: 408, response body: {"},
            Case {"UnknownCount",
                  {.answers = {{BACKUP_COUNT, {503}}}, .backupAge = 11min, .backupDocuments = 6},
                  {ADD_FIELDS},
                  RUNNING},
            Case {"IndexDeletedByAnotherManager",
                  {.answers = {{SETTINGS, {404}}}},
                  MIGRATION,
                  "Reason: Client error, status code: 404"},
            // A manager that stopped left the index blocked, and this one cannot take over.
            Case {"BlockedWithForbiddenBackup",
                  {.answers = {{BACKUP, {403}}}, .blocked = true},
                  {UNBLOCK, ADD_FIELDS},
                  FAILED},
            Case {"BlockedWithBackupThatStays",
                  {.answers = {{CLEAN, {400}}}, .backupAge = 11min, .blocked = true},
                  DISCARD,
                  FAILED},
            Case {"BlockedAndNotBlockedAgain", {.answers = {{BLOCK, {429}}}, .blocked = true}, until(BLOCK), FAILED},
            // The block may be in place unless the indexer refused it.
            Case {"BlockWithoutAnswer", {.answers = {{BLOCK, {NO_ANSWER}}}}, until(BLOCK), LATE},
            Case {"BlockWithServerError", {.answers = {{BLOCK, {504}}}}, until(BLOCK), FAILED},
            Case {"BlockRefused", {.answers = {{BLOCK, {403}}}}, until(BLOCK, {ADD_FIELDS}), FAILED},
            Case {"RollbackOfAnEarlierAttempt",
                  {.answers = {{CLONE, {503}}, {UNBLOCK, {NO_ANSWER}}}},
                  {BLOCK, CLONE, UNBLOCK, UNBLOCK, BLOCK, CLONE, PROTECT, DROP, CREATE, REINDEX, RELEASE, CLEAN},
                  "Reason: The indexer did not answer in 2 seconds."}),
        [](const ::testing::TestParamInfo<Case>& info) { return info.param.name; });

    // The backup is out of the searches on a pattern, the new index has the mappings of the template, and the reindex
    // does not overwrite what the managers write to it meanwhile.
    TEST_F(IndexerConnectorStatesTest, MigrationCreatesTheIndexAndItsMissingDocuments)
    {
        auto& index = addIndex();
        initialize();

        const auto& definition = TEMPLATE_DATA.at("template");
        const nlohmann::json backup {{"number_of_shards", 1}, {"number_of_replicas", 0}, {"hidden", true}};
        const std::map<std::string, std::vector<nlohmann::json>> expected {
            {CLONE, {{{"settings", {{"index", backup}}}}}},
            // At the start, in the migration and at the end. The settings of the second one are left to the templates.
            {CREATE, {definition, {{"mappings", definition.at("mappings")}}, definition}},
            {REINDEX,
             {{{"conflicts", "proceed"},
               {"source", {{"index", index.name + "-backup"}, {"size", 5000}}},
               {"dest", {{"op_type", "create"}, {"index", index.name}}}}}},
            {RELEASE, {{{"index", {{"blocks", {{"read_only", false}}}}}}}}};
        for (const auto& [request, bodies] : expected)
        {
            const auto sent = index.bodies(request);
            ASSERT_EQ(sent.size(), bodies.size()) << request;
            for (std::size_t i = 0; i < sent.size(); ++i)
            {
                EXPECT_EQ(nlohmann::json::parse(sent[i]), bodies[i]) << request;
            }
        }
    }

    // Every request of the initialization that gets no answer fails, and the connector ends up initialized.
    TEST_F(IndexerConnectorStatesTest, EveryRequestOfTheInitializationHasALimit)
    {
        for (const auto& request : until(CLEAN, {TEMPLATE, MAPPINGS, BACKUP, SETTINGS}))
        {
            addIndex({.answers = {{request, {NO_ANSWER}}}});
        }
        for (const auto& request : Requests {"GET /_cat/health", BACKUP_COUNT, "GET /index/_count"})
        {
            addIndex({.answers = {{request, {NO_ANSWER}}}, .backupAge = 25h, .outdated = 0});
        }
        // The index is also created at the end of the start, in a migration, and after a failed one.
        addIndex({.answers = {{CREATE, {OK, NO_ANSWER}}}, .outdated = 0});
        addIndex({.answers = {{CREATE, {OK, NO_ANSWER}}}});
        addIndex({.answers = {{CREATE, {OK, OK, NO_ANSWER}}, {REINDEX, {503}}}});
        addIndex({.answers = {{BLOCK, {403}}, {ADD_FIELDS, {NO_ANSWER}}}});

        initialize();
        EXPECT_TRUE(hasCapturedLog(Log::LOGLEVEL_ERROR, "status code: 503"));
    }

    // The steps of a migration may take longer than an ordinary request, and what moves documents longer than a step.
    TEST_F(IndexerConnectorStatesTest, SlowerRequestsHaveALongerLimit)
    {
        for (const auto& request : {BLOCK, CLONE, PROTECT, DROP, RELEASE, CLEAN})
        {
            addIndex({.slow = request, .requestTimeout = 2});
        }
        addIndex({.slow = REINDEX});
        addIndex({.answers = {{CLONE, {503}}}, .slow = UNBLOCK, .requestTimeout = 2});
        auto& queue = addIndex({.slow = BULK, .outdated = 0});
        initialize();
        queue.connector->publish(R"({"id":"A","operation":"INSERT","data":"content"})");

        EXPECT_NO_THROW(waitUntil([&]() { return queue.connector->appliedMirrorWrites() == 1; }, MAX_LIMIT_TIME_MS));
        EXPECT_EQ(queue.changes(), Requests {BULK});
        EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_WARNING, "did not answer"));
        EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_WARNING, "is not known to have finished"));
        EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_DEBUG_VERBOSE, "Timeout was reached"));
    }

    // The requests of the synchronization of an agent have a limit, longer for the bulk.
    TEST_F(IndexerConnectorStatesTest, SynchronizationRequestsHaveALimit)
    {
        const std::vector<std::pair<State, std::string>> cases {
            {{.answers = {{"POST /index/_search", {NO_ANSWER}}}}, "1"},
            {{.answers = {{"POST /_search/scroll", {NO_ANSWER}}}, .agentDocuments = 10001}, "1"},
            {{.answers = {{BULK, {NO_ANSWER}}}}, "10"},
            {{.answers = {{"DELETE /_search/scroll/scroll", {NO_ANSWER}}}}, ""},
            {{.slow = BULK}, ""}};
        for (const auto& [state, seconds] : cases)
        {
            addIndex(state);
        }
        initialize();
        for (const auto& index : m_indices)
        {
            index->connector->sync(index->name);
        }

        for (std::size_t i = 0; i < cases.size(); ++i)
        {
            const auto& seconds = cases[i].second;
            const auto level = seconds.empty() ? Log::LOGLEVEL_DEBUG_VERBOSE : Log::LOGLEVEL_WARNING;
            const auto log = "gent '" + m_indices[i]->name + "'" +
                             (seconds.empty() ? " sync succeeded."
                                              : ": The indexer did not answer in " + seconds +
                                                    " seconds. The agent is synchronized again later.");
            EXPECT_NO_THROW(waitUntil([&]() { return hasCapturedLog(level, log); }, MAX_LIMIT_TIME_MS)) << log;
        }
    }

    // A bulk without an answer is sent again with half of the elements, in case the indexer needs longer than the limit
    // for it. One that the indexer answers with an error, or that is too small, is sent again as it was.
    TEST_F(IndexerConnectorStatesTest, BulkWithoutAnswerIsSentAgainWithFewerElements)
    {
        // Answer to the first bulk, its elements, and the most and the least that the second one may have.
        const std::vector<std::tuple<int, int, int, int>> cases {
            {NO_ANSWER, 1000, 500, 1}, {503, 1000, 1000, 1000}, {NO_ANSWER, 1, 1, 1}};
        for (const auto& test : cases)
        {
            addIndex({.answers = {{BULK, {std::get<0>(test)}}}, .outdated = 0});
        }
        initialize();
        for (std::size_t i = 0; i < cases.size(); ++i)
        {
            for (auto id = 0; id < std::get<1>(cases[i]); ++id)
            {
                m_indices[i]->connector->publish(R"({"id":")" + std::to_string(id) +
                                                 R"(","operation":"INSERT","data":"content"})");
            }
        }

        for (std::size_t i = 0; i < cases.size(); ++i)
        {
            const auto [answer, sent, most, least] = cases[i];
            auto& index = *m_indices[i];
            ASSERT_NO_THROW(waitUntil([&index]() { return index.bodies(BULK).size() > 1; }, MAX_LIMIT_TIME_MS)) << i;
            const auto second = index.bodies(BULK).at(1);
            const auto elements = std::count(second.begin(), second.end(), '\n') / 2; // Two lines per element.
            EXPECT_LE(elements, most) << i;
            EXPECT_GE(elements, least) << i;
            EXPECT_EQ(hasCapturedLog(Log::LOGLEVEL_WARNING,
                                     "The indexer did not answer in 10 seconds. The documents of index '" + index.name +
                                         "' stay in the queue and will be sent again."),
                      answer == NO_ANSWER);
        }
        EXPECT_FALSE(hasCapturedLog(Log::LOGLEVEL_WARNING, "dispatch handler error, The indexer did not answer"));
    }

    // The failures of the initialization are reported with the name of the index, and not each time.
    TEST_F(IndexerConnectorStatesTest, FailedInitializationIsReportedOnceInAWhile)
    {
        const auto& index = addIndex({.answers = {{TEMPLATE, {NO_ANSWER, 503}}}});
        initialize();

        const auto warning = "IndexerConnector initialization failed for index '" + index.name + "'";
        EXPECT_EQ(countCapturedLogs(Log::LOGLEVEL_WARNING, warning), 1);
        EXPECT_TRUE(hasCapturedLog(Log::LOGLEVEL_WARNING, "Reason: The indexer did not answer in 1 seconds. "));
    }
} // namespace
