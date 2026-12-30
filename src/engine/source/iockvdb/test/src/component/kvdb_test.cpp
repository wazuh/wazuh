// SPDX-License-Identifier: AGPL-3.0-or-later
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <fmt/format.h>
#include <gtest/gtest.h>
#include <rocksdb/advanced_cache.h>
#include <rocksdb/db.h>
#include <rocksdb/options.h>
#include <rocksdb/table_properties.h>
#include <rocksdb/utilities/stackable_db.h>

#include <base/logCapture.hpp>
#include <base/logging.hpp>
#include <iockvdb/dbInstance.hpp>
#include <iockvdb/helpers.hpp>
#include <iockvdb/manager.hpp>
#include <iockvdb/types.hpp>
#include <store/mockStore.hpp>

namespace fs = std::filesystem;

// Component/Integration tests for full KVDB workflow
class KVDBComponentTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        logging::testInit();
        // Use unique directory per test to allow parallel execution
        auto testInfo = ::testing::UnitTest::GetInstance()->current_test_info();
        std::string testName = std::string(testInfo->test_suite_name()) + "_" + std::string(testInfo->name());
        testDir = fs::temp_directory_path() / ("kvdbioc_test_" + testName);
        fs::remove_all(testDir);
        fs::create_directories(testDir);

        // Create mock store with default behaviors
        auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
        ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
        ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(base::Error {"Not found"}));
        ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_)).WillByDefault(::testing::Return(std::nullopt));
        store = mockStore;
    }

    void TearDown() override { fs::remove_all(testDir); }

    std::shared_ptr<::testing::NiceMock<store::mocks::MockStore>> makeStoreWithPersistedState(const json::Json& state)
    {
        auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
        ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_)).WillByDefault(::testing::Return(std::nullopt));
        ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(base::Error {"not found"}));

        EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
        EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(state));

        return mockStore;
    }

    void expectMalformedPersistedEntryStartsFresh(const json::Json& entry)
    {
        json::Json state;
        state.setArray();
        state.appendJson(entry);

        auto mockStore = makeStoreWithPersistedState(state);

        EXPECT_NO_THROW({
            ioc::kvdb::KVDBManager manager(testDir, mockStore);
            EXPECT_THROW(manager.get("testdb", "key"), std::runtime_error);
        });
    }

    fs::path testDir;
    std::shared_ptr<store::IStore> store;
};

// ============================================================================
// CONCURRENCY TESTS WITH PRIMITIVE API
// ============================================================================

// Test readers during hot-swap: threads reading → swap happens → threads see new data
TEST_F(KVDBComponentTest, ConcurrentReadsDuringHotSwap)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    // Create production DB with initial data
    EXPECT_NO_THROW(manager.add("production"));
    EXPECT_NO_THROW(manager.put("production", "status", R"({"state":"initial"})"));

    const int numReaders = 10;
    std::atomic<bool> keepReading {true};
    std::atomic<int> readsVersion1 {0};
    std::atomic<int> readsVersion2 {0};
    std::vector<std::thread> readers;

    // Launch readers that continuously read from PRODUCTION
    for (int i = 0; i < numReaders; ++i)
    {
        readers.emplace_back(
            [&]()
            {
                while (keepReading)
                {
                    EXPECT_NO_THROW({
                        auto result = manager.get("production", "status");
                        if (result.has_value())
                        {
                            std::string state;
                            result->getString(state, "/state");
                            if (state == "initial")
                            {
                                readsVersion1++;
                            }
                            else if (state == "updated")
                            {
                                readsVersion2++;
                            }
                        }
                    });
                    std::this_thread::sleep_for(std::chrono::microseconds(100));
                }
            });
    }

    // Let readers see initial version
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // Build new STAGING database with updated data
    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.put("staging", "status", R"({"state":"updated"})"));
    // Hot-swap: replace production's data with staging's data
    EXPECT_NO_THROW(manager.hotSwap("staging", "production"));

    // Let readers see the new version (production handle now points to staging's data)
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    keepReading = false;
    for (auto& t : readers)
    {
        t.join();
    }

    // Should have reads from both versions
    EXPECT_GT(readsVersion1.load(), 0);
    EXPECT_GT(readsVersion2.load(), 0);
}

// Test concurrent operations on multiple databases
TEST_F(KVDBComponentTest, MultiDatabaseConcurrentOperations)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    const int numDBs = 5;
    const int numReadersPerDB = 3;
    std::vector<std::thread> threads;
    std::atomic<int> totalSuccesses {0};

    // Create multiple DBs
    for (int db = 0; db < numDBs; ++db)
    {
        std::string stageName = "stage-" + std::to_string(db);
        std::string dbName = "multidb-" + std::to_string(db);

        EXPECT_NO_THROW(manager.add(stageName));
        for (int i = 0; i < 50; ++i)
        {
            std::string key = "key:" + std::to_string(i);
            std::string value = R"({"db":)" + std::to_string(db) + R"(,"item":)" + std::to_string(i) + "}";
            EXPECT_NO_THROW(manager.put(stageName, key, value));
        }

        EXPECT_NO_THROW(manager.add(dbName));
        EXPECT_NO_THROW(manager.hotSwap(stageName, dbName));
    }

    // Launch readers for each DB
    for (int db = 0; db < numDBs; ++db)
    {
        std::string dbName = "multidb-" + std::to_string(db);

        for (int r = 0; r < numReadersPerDB; ++r)
        {
            threads.emplace_back(
                [&manager, &totalSuccesses, dbName, db]()
                {
                    for (int i = 0; i < 100; ++i)
                    {
                        int keyId = i % 50;
                        std::string key = "key:" + std::to_string(keyId);
                        EXPECT_NO_THROW({
                            auto result = manager.get(dbName, key);
                            if (result.has_value() && result->getInt("/db").value() == db)
                            {
                                totalSuccesses++;
                            }
                        });
                    }
                });
        }
    }

    for (auto& t : threads)
    {
        t.join();
    }

    EXPECT_EQ(totalSuccesses.load(), numDBs * numReadersPerDB * 100);
}

// Test rapid database creation and deletion
TEST_F(KVDBComponentTest, RapidCreateDeleteCycle)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    const int numCycles = 10;

    for (int cycle = 0; cycle < numCycles; ++cycle)
    {
        EXPECT_NO_THROW(manager.add("staging"));
        for (int i = 0; i < 20; ++i)
        {
            std::string key = "item:" + std::to_string(i);
            std::string value = R"({"cycle":)" + std::to_string(cycle) + R"(,"item":)" + std::to_string(i) + "}";
            EXPECT_NO_THROW(manager.put("staging", key, value));
        }

        EXPECT_NO_THROW(manager.add("rapid-cycle"));
        EXPECT_NO_THROW(manager.hotSwap("staging", "rapid-cycle"));

        EXPECT_NO_THROW({
            auto result = manager.get("rapid-cycle", "item:0");
            EXPECT_TRUE(result.has_value());
            EXPECT_EQ(result->getInt("/cycle").value(), cycle);
        });

        EXPECT_NO_THROW(manager.remove("rapid-cycle"));
    }
}

// Test massive parallel put operations
TEST_F(KVDBComponentTest, MassiveParallelPuts)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));

    const int numThreads = 10;
    const int putsPerThread = 100;
    std::vector<std::thread> writers;
    std::atomic<int> successfulPuts {0};

    for (int t = 0; t < numThreads; ++t)
    {
        writers.emplace_back(
            [&, threadId = t]()
            {
                for (int i = 0; i < putsPerThread; ++i)
                {
                    std::string key = "t" + std::to_string(threadId) + ":i" + std::to_string(i);
                    std::string value =
                        R"({"thread":)" + std::to_string(threadId) + R"(,"index":)" + std::to_string(i) + "}";
                    EXPECT_NO_THROW(manager.put("staging", key, value));
                    successfulPuts++;
                }
            });
    }

    for (auto& t : writers)
    {
        t.join();
    }

    EXPECT_EQ(successfulPuts.load(), numThreads * putsPerThread);

    EXPECT_NO_THROW(manager.add("massive-puts"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "massive-puts"));

    // Spot check
    EXPECT_NO_THROW({
        auto r1 = manager.get("massive-puts", "t0:i0");
        EXPECT_TRUE(r1.has_value());
        EXPECT_EQ(r1->getInt("/thread").value(), 0);
    });
    EXPECT_NO_THROW({
        auto r2 = manager.get("massive-puts", "t5:i50");
        EXPECT_TRUE(r2.has_value());
        EXPECT_EQ(r2->getInt("/thread").value(), 5);
        EXPECT_EQ(r2->getInt("/index").value(), 50);
    });
}

// Test removal works correctly
TEST_F(KVDBComponentTest, RemovalTest)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.put("staging", "key1", R"({"version":1})"));

    EXPECT_NO_THROW(manager.add("lifetime-test"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "lifetime-test"));

    EXPECT_NO_THROW({
        auto result = manager.get("lifetime-test", "key1");
        EXPECT_TRUE(result.has_value());
        EXPECT_EQ(result->getInt("/version").value(), 1);
    });

    EXPECT_NO_THROW(manager.remove("lifetime-test"));

    // After removal, get should throw exception for non-existent DB
    EXPECT_THROW(manager.get("lifetime-test", "key1"), std::runtime_error);
}

// Test concurrent get operations
TEST_F(KVDBComponentTest, ConcurrentGetOperations)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    for (int i = 0; i < 50; ++i)
    {
        std::string key = "item:" + std::to_string(i);
        std::string value = R"({"id":)" + std::to_string(i) + "}";
        EXPECT_NO_THROW(manager.put("staging", key, value));
    }

    EXPECT_NO_THROW(manager.add("handler-factory"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "handler-factory"));

    const int numThreads = 20;
    std::vector<std::thread> threads;
    std::atomic<int> successfulReads {0};

    for (int i = 0; i < numThreads; ++i)
    {
        threads.emplace_back(
            [&]()
            {
                for (int j = 0; j < 10; ++j)
                {
                    int id = j;
                    std::string key = "item:" + std::to_string(id);
                    EXPECT_NO_THROW({
                        auto result = manager.get("handler-factory", key);
                        if (result.has_value() && result->getInt("/id").value() == id)
                        {
                            successfulReads++;
                        }
                    });
                }
            });
    }

    for (auto& t : threads)
    {
        t.join();
    }

    EXPECT_EQ(successfulReads.load(), numThreads * 10);
}

// Test error handling under concurrency
TEST_F(KVDBComponentTest, ConcurrentErrorHandling)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.put("staging", "existing", R"({"data":"value"})"));

    EXPECT_NO_THROW(manager.add("error-test"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "error-test"));

    const int numThreads = 10;
    std::vector<std::thread> threads;
    std::atomic<int> nulloptReturns {0};

    for (int i = 0; i < numThreads; ++i)
    {
        threads.emplace_back(
            [&, threadId = i]()
            {
                for (int j = 0; j < 5; ++j)
                {
                    std::string key = "nonexistent:" + std::to_string(threadId);
                    EXPECT_NO_THROW({
                        auto result = manager.get("error-test", key);
                        if (!result.has_value())
                        {
                            nulloptReturns++;
                        }
                    });
                }

                EXPECT_NO_THROW({
                    auto result = manager.get("error-test", "existing");
                    EXPECT_TRUE(result.has_value());
                    EXPECT_TRUE(result->isObject());
                });
            });
    }

    for (auto& t : threads)
    {
        t.join();
    }

    EXPECT_EQ(nulloptReturns.load(), numThreads * 5);
}

// Test concurrent reads with multiget
TEST_F(KVDBComponentTest, ConcurrentMultigetOperations)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    for (int i = 0; i < 50; ++i)
    {
        std::string key = "item:" + std::to_string(i);
        std::string value = R"({"value":)" + std::to_string(i) + "}";
        EXPECT_NO_THROW(manager.put("staging", key, value));
    }

    EXPECT_NO_THROW(manager.add("concurrent-db"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "concurrent-db"));

    const int numThreads = 5;
    const int opsPerThread = 50;
    std::vector<std::thread> threads;
    std::atomic<int> successfulReads {0};

    for (int t = 0; t < numThreads; ++t)
    {
        threads.emplace_back(
            [&manager, &successfulReads, opsPerThread]()
            {
                for (int i = 0; i < opsPerThread; ++i)
                {
                    int key = i % 50;
                    std::string keyStr = "item:" + std::to_string(key);

                    EXPECT_NO_THROW({
                        auto result = manager.get("concurrent-db", keyStr);
                        if (result.has_value() && result->getInt("/value").value() == key)
                        {
                            successfulReads++;
                        }
                    });
                }
            });
    }

    for (auto& thread : threads)
    {
        thread.join();
    }

    EXPECT_EQ(successfulReads.load(), numThreads * opsPerThread);
}

// Test concurrent multiget operations
TEST_F(KVDBComponentTest, ConcurrentMultigetBatch)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.put("staging", "config:timeout", R"({"value":30})"));
    EXPECT_NO_THROW(manager.put("staging", "config:retries", R"({"value":5})"));

    EXPECT_NO_THROW(manager.add("shared-db"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "shared-db"));

    const int numThreads = 5;
    std::vector<std::thread> threads;
    std::atomic<int> totalSuccessfulReads {0};

    for (int i = 0; i < numThreads; ++i)
    {
        threads.emplace_back(
            [&manager, &totalSuccessfulReads]()
            {
                for (int j = 0; j < 20; ++j)
                {
                    std::vector<std::string_view> keys = {"config:timeout", "config:retries"};
                    EXPECT_NO_THROW({
                        auto results = manager.multiGet("shared-db", keys);
                        if (results.size() == 2 && results[0].has_value() && results[1].has_value()
                            && results[0]->getInt("/value").value() == 30 && results[1]->getInt("/value").value() == 5)
                        {
                            totalSuccessfulReads++;
                        }
                    });
                }
            });
    }

    for (auto& thread : threads)
    {
        thread.join();
    }

    EXPECT_EQ(totalSuccessfulReads.load(), numThreads * 20);
}

// Test thread-safe concurrent access
TEST_F(KVDBComponentTest, ThreadSafeConcurrentAccess)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.put("staging", "item:1", R"({"value":"data"})"));

    EXPECT_NO_THROW(manager.add("destruction-db"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "destruction-db"));

    std::atomic<int> successfulReads {0};
    std::vector<std::thread> threads;

    for (int i = 0; i < 5; ++i)
    {
        threads.emplace_back(
            [&manager, &successfulReads]()
            {
                for (int j = 0; j < 20; ++j)
                {
                    EXPECT_NO_THROW({
                        auto result = manager.get("destruction-db", "item:1");
                        if (result.has_value())
                        {
                            successfulReads++;
                        }
                    });
                }
            });
    }

    for (auto& thread : threads)
    {
        thread.join();
    }

    EXPECT_EQ(successfulReads.load(), 5 * 20);
}

// ============================================================================
// ADVANCED HOT-SWAP AND CONCURRENCY TESTS
// ============================================================================

// Test hot-swap from staging to production (different DBs)
TEST_F(KVDBComponentTest, HotSwapBetweenDifferentDatabases)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    // Create initial production
    EXPECT_NO_THROW(manager.add("initial"));
    EXPECT_NO_THROW(manager.put("initial", "version", R"({"number":1})"));
    EXPECT_NO_THROW(manager.put("initial", "config", R"({"timeout":30})"));

    EXPECT_NO_THROW(manager.add("production"));
    EXPECT_NO_THROW(manager.hotSwap("initial", "production"));

    // Launch readers to verify initial state
    std::atomic<int> readsV1 {0};
    std::atomic<bool> keepReading {true};
    std::vector<std::thread> readers;

    for (int i = 0; i < 5; ++i)
    {
        readers.emplace_back(
            [&]()
            {
                while (keepReading)
                {
                    EXPECT_NO_THROW({
                        auto v = manager.get("production", "version");
                        if (v.has_value() && v->getInt("/number").value() == 1)
                            readsV1++;
                    });
                    std::this_thread::sleep_for(std::chrono::microseconds(100));
                }
            });
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(10));

    // Build new version in staging
    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.put("staging", "version", R"({"number":2})"));
    EXPECT_NO_THROW(manager.put("staging", "config", R"({"timeout":60})"));
    EXPECT_NO_THROW(manager.put("staging", "new-feature", R"({"enabled":true})"));

    // Hot-swap: move staging data to production
    EXPECT_NO_THROW(manager.hotSwap("staging", "production"));

    keepReading = false;
    for (auto& t : readers) t.join();

    EXPECT_GT(readsV1.load(), 0);

    // Verify with multiple threads
    std::atomic<int> successfulChecks {0};
    std::vector<std::thread> verifiers;

    for (int i = 0; i < 10; ++i)
    {
        verifiers.emplace_back(
            [&]()
            {
                EXPECT_NO_THROW({
                    auto v2 = manager.get("production", "version");
                    auto config = manager.get("production", "config");
                    auto feature = manager.get("production", "new-feature");

                    if (v2.has_value() && v2->getInt("/number").value() == 2 && config.has_value()
                        && config->getInt("/timeout").value() == 60 && feature.has_value()
                        && feature->getBool("/enabled").value())
                    {
                        successfulChecks++;
                    }
                });
            });
    }

    for (auto& t : verifiers) t.join();
    EXPECT_EQ(successfulChecks.load(), 10);
}

// Test reading from staging BEFORE hot-swap (DB is immediately queryable)
TEST_F(KVDBComponentTest, ReadFromStagingBeforeHotSwap)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.put("staging", "key1", R"({"value":"data1"})"));
    EXPECT_NO_THROW(manager.put("staging", "key2", R"({"value":"data2"})"));

    // Multiple threads reading while populating
    std::atomic<int> successfulReads {0};
    std::vector<std::thread> readers;

    for (int i = 0; i < 8; ++i)
    {
        readers.emplace_back(
            [&]()
            {
                for (int j = 0; j < 10; ++j)
                {
                    EXPECT_NO_THROW({
                        auto r1 = manager.get("staging", "key1");
                        auto r2 = manager.get("staging", "key2");

                        std::string r1Val;
                        std::string r2Val;
                        if (r1.has_value())
                        {
                            r1->getString(r1Val, "/value");
                        }
                        if (r2.has_value())
                        {
                            r2->getString(r2Val, "/value");
                        }
                        if (r1.has_value() && r1Val == "data1" && r2.has_value() && r2Val == "data2")
                        {
                            successfulReads++;
                        }
                    });
                }
            });
    }

    for (auto& t : readers) t.join();
    EXPECT_EQ(successfulReads.load(), 80);

    // Now hot-swap to production
    EXPECT_NO_THROW(manager.add("production"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "production"));

    // Multiple threads verifying production
    successfulReads = 0;
    readers.clear();

    for (int i = 0; i < 8; ++i)
    {
        readers.emplace_back(
            [&]()
            {
                for (int j = 0; j < 10; ++j)
                {
                    EXPECT_NO_THROW({
                        auto r3 = manager.get("production", "key1");
                        std::string r3Val;
                        if (r3.has_value())
                        {
                            r3->getString(r3Val, "/value");
                        }
                        if (r3.has_value() && r3Val == "data1")
                        {
                            successfulReads++;
                        }
                    });
                }
            });
    }

    for (auto& t : readers) t.join();
    EXPECT_EQ(successfulReads.load(), 80);
}

// Test multiple consecutive hot-swaps
TEST_F(KVDBComponentTest, MultipleConsecutiveHotSwaps)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("initial"));
    EXPECT_NO_THROW(manager.put("initial", "counter", R"({"value":1})"));

    EXPECT_NO_THROW(manager.add("production"));
    EXPECT_NO_THROW(manager.hotSwap("initial", "production"));

    for (int i = 2; i <= 5; ++i)
    {
        EXPECT_NO_THROW(manager.add("staging"));
        EXPECT_NO_THROW(manager.put("staging", "counter", R"({"value":)" + std::to_string(i) + "}"));

        // Launch readers while building
        std::atomic<bool> keepReading {true};
        std::atomic<int> correctReads {0};
        std::vector<std::thread> readers;

        for (int t = 0; t < 5; ++t)
        {
            readers.emplace_back(
                [&, expected = i - 1]()
                {
                    while (keepReading)
                    {
                        EXPECT_NO_THROW({
                            auto r = manager.get("production", "counter");
                            if (r.has_value() && r->getInt("/value").value() == expected)
                            {
                                correctReads++;
                            }
                        });
                        std::this_thread::sleep_for(std::chrono::microseconds(50));
                    }
                });
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        EXPECT_NO_THROW(manager.hotSwap("staging", "production"));
        std::this_thread::sleep_for(std::chrono::milliseconds(5));

        keepReading = false;
        for (auto& t : readers) t.join();

        EXPECT_GT(correctReads.load(), 0);

        EXPECT_NO_THROW({
            auto result = manager.get("production", "counter");
            EXPECT_TRUE(result.has_value());
            EXPECT_EQ(result->getInt("/value").value(), i);
        });
    }
}

// Test hot-swap with empty database
TEST_F(KVDBComponentTest, HotSwapWithEmptyDatabase)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("initial"));
    EXPECT_NO_THROW(manager.put("initial", "key1", R"({"data":"value"})"));

    EXPECT_NO_THROW(manager.add("filled"));
    EXPECT_NO_THROW(manager.hotSwap("initial", "filled"));

    // Multiple threads verify data exists
    std::atomic<int> foundCount {0};
    std::vector<std::thread> readers;

    for (int i = 0; i < 6; ++i)
    {
        readers.emplace_back(
            [&]()
            {
                EXPECT_NO_THROW({
                    auto before = manager.get("filled", "key1");
                    if (before.has_value())
                        foundCount++;
                });
            });
    }
    for (auto& t : readers) t.join();
    EXPECT_EQ(foundCount.load(), 6);

    // Create empty staging and swap
    EXPECT_NO_THROW(manager.add("empty"));
    EXPECT_NO_THROW(manager.hotSwap("empty", "filled"));

    // Multiple threads verify data is gone
    std::atomic<int> notFoundCount {0};
    readers.clear();

    for (int i = 0; i < 6; ++i)
    {
        readers.emplace_back(
            [&]()
            {
                EXPECT_NO_THROW({
                    auto after = manager.get("filled", "key1");
                    if (!after.has_value())
                        notFoundCount++;
                });
            });
    }
    for (auto& t : readers) t.join();
    EXPECT_EQ(notFoundCount.load(), 6);
}

// Test multiget with mixed existing and non-existing keys
TEST_F(KVDBComponentTest, MultigetWithMixedKeys)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.put("staging", "exists1", R"({"value":1})"));
    EXPECT_NO_THROW(manager.put("staging", "exists2", R"({"value":2})"));

    EXPECT_NO_THROW(manager.add("testdb"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "testdb"));

    std::vector<std::string_view> keys = {"exists1", "nonexistent1", "exists2", "nonexistent2"};
    EXPECT_NO_THROW({
        auto results = manager.multiGet("testdb", keys);
        ASSERT_EQ(results.size(), 4);
        EXPECT_TRUE(results[0].has_value());
        EXPECT_EQ(results[0]->getInt("/value").value(), 1);
        EXPECT_FALSE(results[1].has_value());
        EXPECT_TRUE(results[2].has_value());
        EXPECT_EQ(results[2]->getInt("/value").value(), 2);
        EXPECT_FALSE(results[3].has_value());
    });
}

// Test concurrent readers on source DB during hot-swap
// Note: After hotSwap(source, target), source loses its instance (moved to target)
TEST_F(KVDBComponentTest, ReadersOnSourceDuringHotSwap)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("source"));
    EXPECT_NO_THROW(manager.put("source", "data", R"({"value":"source-data"})"));

    std::atomic<bool> keepReading {true};
    std::atomic<int> successfulReads {0};
    std::atomic<int> failedReads {0};

    // Launch readers on source
    std::thread reader(
        [&]()
        {
            while (keepReading)
            {
                try
                {
                    auto result = manager.get("source", "data");
                    if (result.has_value())
                    {
                        successfulReads++;
                    }
                }
                catch (const std::runtime_error&)
                {
                    // After hotSwap, source has no instance - expected
                    failedReads++;
                }
                std::this_thread::sleep_for(std::chrono::microseconds(100));
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(10));

    // Perform hot-swap to target while readers are active
    EXPECT_NO_THROW(manager.add("target"));
    EXPECT_NO_THROW(manager.put("target", "data", R"({"value":"target-data"})"));

    std::thread swapper([&]() { EXPECT_NO_THROW(manager.hotSwap("source", "target")); });

    swapper.join();

    // Verify target has the source data (not original target data)
    EXPECT_NO_THROW({
        auto targetResult = manager.get("target", "data");
        EXPECT_TRUE(targetResult.has_value());
        {
            std::string tmp;
            EXPECT_EQ(json::RetGet::Success, targetResult->getString(tmp, "/value"));
            EXPECT_EQ(tmp, "source-data");
        }
    });

    // Verify source is NO LONGER readable (instance moved to target)
    EXPECT_THROW({ manager.get("source", "data"); }, std::runtime_error);

    keepReading = false;
    reader.join();

    // Should have some successful reads BEFORE swap, and failures AFTER swap
    EXPECT_GT(successfulReads.load(), 0);
    EXPECT_GT(failedReads.load(), 0);
}

// Test attempting to remove DB while it has active operations
TEST_F(KVDBComponentTest, CannotRemoveDatabaseDuringOperations)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.put("staging", "key", R"({"value":"data"})"));

    EXPECT_NO_THROW(manager.add("busy-db"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "busy-db"));

    std::atomic<bool> keepReading {true};
    std::atomic<int> successfulReads {0};
    std::thread reader(
        [&]()
        {
            while (keepReading)
            {
                try
                {
                    manager.get("busy-db", "key");
                    successfulReads++;
                }
                catch (const std::runtime_error&)
                {
                    // Expected after remove() is called
                }
                std::this_thread::sleep_for(std::chrono::microseconds(100));
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(10));

    // Attempting to remove while reader is active should succeed
    // (removal only fails if handlers exist, not during concurrent reads)
    EXPECT_NO_THROW(manager.remove("busy-db"));

    keepReading = false;
    reader.join();

    // Verify that some reads succeeded before removal
    EXPECT_GT(successfulReads.load(), 0);

    // After removal, database should not exist
    EXPECT_THROW(manager.get("busy-db", "key"), std::runtime_error);
}

// Test hot-swap while another DB is being written
TEST_F(KVDBComponentTest, HotSwapWhileAnotherDBIsBeingWritten)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging1"));
    EXPECT_NO_THROW(manager.put("staging1", "key", R"({"value":1})"));

    EXPECT_NO_THROW(manager.add("db1"));
    EXPECT_NO_THROW(manager.hotSwap("staging1", "db1"));

    EXPECT_NO_THROW(manager.add("db2"));

    std::atomic<bool> keepWriting {true};
    std::thread writer(
        [&]()
        {
            int counter = 0;
            while (keepWriting)
            {
                EXPECT_NO_THROW(manager.put("db2", "item:" + std::to_string(counter++), R"({"data":"value"})"));
                std::this_thread::sleep_for(std::chrono::microseconds(100));
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(10));

    // Hot-swap db1 while db2 is being written
    EXPECT_NO_THROW(manager.add("staging2"));
    EXPECT_NO_THROW(manager.put("staging2", "key", R"({"value":2})"));
    EXPECT_NO_THROW(manager.hotSwap("staging2", "db1"));

    EXPECT_NO_THROW({
        auto result = manager.get("db1", "key");
        EXPECT_TRUE(result.has_value());
        EXPECT_EQ(result->getInt("/value").value(), 2);
    });

    keepWriting = false;
    writer.join();

    // db2 should be readable
    EXPECT_NO_THROW({
        auto db2Result = manager.get("db2", "item:0");
        EXPECT_TRUE(db2Result.has_value());
    });
}

// Test rapid hot-swaps between staging and production
TEST_F(KVDBComponentTest, RapidHotSwapsBetweenTwoDatabases)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.put("staging", "version", R"({"number":1})"));

    EXPECT_NO_THROW(manager.add("production"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "production"));

    for (int i = 2; i <= 10; ++i)
    {
        EXPECT_NO_THROW(manager.add("staging"));
        EXPECT_NO_THROW(manager.put("staging", "version", R"({"number":)" + std::to_string(i) + "}"));
        EXPECT_NO_THROW(manager.hotSwap("staging", "production"));

        EXPECT_NO_THROW({
            auto result = manager.get("production", "version");
            EXPECT_TRUE(result.has_value());
            EXPECT_EQ(result->getInt("/number").value(), i);
        });
    }
}

// Test multiget performance with large key sets
TEST_F(KVDBComponentTest, MultigetWithLargeKeySet)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("staging"));
    const int numKeys = 100;
    for (int i = 0; i < numKeys; ++i)
    {
        std::string key = "key:" + std::to_string(i);
        std::string value = R"({"index":)" + std::to_string(i) + "}";
        EXPECT_NO_THROW(manager.put("staging", key, value));
    }

    EXPECT_NO_THROW(manager.add("large-db"));
    EXPECT_NO_THROW(manager.hotSwap("staging", "large-db"));

    std::vector<std::string> keyStrings;
    std::vector<std::string_view> keys;
    for (int i = 0; i < numKeys; i += 2)
    {
        keyStrings.push_back("key:" + std::to_string(i));
    }
    for (const auto& k : keyStrings)
    {
        keys.push_back(k);
    }

    EXPECT_NO_THROW({
        auto results = manager.multiGet("large-db", keys);
        ASSERT_EQ(results.size(), numKeys / 2);
        for (size_t i = 0; i < results.size(); ++i)
        {
            EXPECT_TRUE(results[i].has_value());
            EXPECT_EQ(results[i]->getInt("/index").value(), static_cast<int>(i * 2));
        }
    });
}

// Test hot-swap chain: A -> B, B -> C
TEST_F(KVDBComponentTest, HotSwapChain)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    // Create A
    EXPECT_NO_THROW(manager.add("dbA"));
    EXPECT_NO_THROW(manager.put("dbA", "data", R"({"source":"A"})"));

    // Create B and swap A into B
    EXPECT_NO_THROW(manager.add("dbB"));
    EXPECT_NO_THROW(manager.put("dbB", "temp", R"({"value":"temp"})"));
    EXPECT_NO_THROW(manager.hotSwap("dbA", "dbB"));

    EXPECT_NO_THROW({
        auto bResult = manager.get("dbB", "data");
        EXPECT_TRUE(bResult.has_value());
        {
            std::string tmp;
            EXPECT_EQ(json::RetGet::Success, bResult->getString(tmp, "/source"));
            EXPECT_EQ(tmp, "A");
        }
    });

    // Create C and swap B into C
    // Note: After the first swap, dbB has a published instance but no build state
    // So we need to create new data in dbB before we can swap it to dbC
    EXPECT_NO_THROW(manager.put("dbB", "data", R"({"source":"A"})"));

    EXPECT_NO_THROW(manager.add("dbC"));
    EXPECT_NO_THROW(manager.hotSwap("dbB", "dbC"));

    EXPECT_NO_THROW({
        auto cResult = manager.get("dbC", "data");
        EXPECT_TRUE(cResult.has_value());
        {
            std::string tmp;
            EXPECT_EQ(json::RetGet::Success, cResult->getString(tmp, "/source"));
            EXPECT_EQ(tmp, "A");
        }
    });
}

// Test concurrent hot-swaps on different databases
TEST_F(KVDBComponentTest, ConcurrentHotSwapsOnDifferentDatabases)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    const int numDBs = 5;

    // Create initial production DBs
    for (int i = 0; i < numDBs; ++i)
    {
        std::string stageName = "init-" + std::to_string(i);
        std::string prodName = "prod-" + std::to_string(i);

        EXPECT_NO_THROW(manager.add(stageName));
        EXPECT_NO_THROW(manager.put(stageName, "version", R"({"number":1})"));

        EXPECT_NO_THROW(manager.add(prodName));
        EXPECT_NO_THROW(manager.hotSwap(stageName, prodName));
    }

    std::vector<std::thread> swappers;

    // Perform concurrent hot-swaps using staging DBs
    for (int i = 0; i < numDBs; ++i)
    {
        swappers.emplace_back(
            [&, i]()
            {
                std::string prodName = "prod-" + std::to_string(i);
                for (int v = 2; v <= 5; ++v)
                {
                    std::string stageName = "stage-" + std::to_string(i) + "-v" + std::to_string(v);
                    EXPECT_NO_THROW(manager.add(stageName));
                    EXPECT_NO_THROW(manager.put(stageName, "version", R"({"number":)" + std::to_string(v) + "}"));
                    EXPECT_NO_THROW(manager.hotSwap(stageName, prodName));
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            });
    }

    for (auto& t : swappers)
    {
        t.join();
    }

    // Verify final versions in production DBs
    for (int i = 0; i < numDBs; ++i)
    {
        std::string prodName = "prod-" + std::to_string(i);
        EXPECT_NO_THROW({
            auto result = manager.get(prodName, "version");
            EXPECT_TRUE(result.has_value());
            EXPECT_EQ(result->getInt("/number").value(), 5);
        });
    }
}

// Test multiget on non-existent database
TEST_F(KVDBComponentTest, MultigetOnNonExistentDatabase)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    std::vector<std::string_view> keys = {"key1", "key2"};

    // Should throw exception for non-existent DB
    EXPECT_THROW(manager.multiGet("nonexistent", keys), std::runtime_error);
}

// Test that source DB becomes unusable after hot-swap
TEST_F(KVDBComponentTest, SourceDatabaseAfterHotSwap)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("source"));
    EXPECT_NO_THROW(manager.put("source", "key", R"({"value":"original"})"));

    EXPECT_NO_THROW(manager.add("target"));
    EXPECT_NO_THROW(manager.hotSwap("source", "target"));

    // Multiple threads trying to put to source should fail
    std::atomic<int> exceptions {0};
    std::vector<std::thread> writers;

    for (int i = 0; i < 8; ++i)
    {
        writers.emplace_back(
            [&, id = i]()
            {
                try
                {
                    manager.put("source", "new-key-" + std::to_string(id), R"({"value":"new"})");
                }
                catch (const std::runtime_error&)
                {
                    exceptions++;
                }
            });
    }

    for (auto& t : writers) t.join();
    EXPECT_EQ(exceptions.load(), 8);

    // Multiple threads verify target has the data
    std::atomic<int> correctReads {0};
    std::vector<std::thread> readers;

    for (int i = 0; i < 10; ++i)
    {
        readers.emplace_back(
            [&]()
            {
                EXPECT_NO_THROW({
                    auto result = manager.get("target", "key");
                    std::string resultVal;
                    if (result.has_value())
                    {
                        result->getString(resultVal, "/value");
                    }
                    if (result.has_value() && resultVal == "original")
                    {
                        correctReads++;
                    }
                });
            });
    }

    for (auto& t : readers) t.join();
    EXPECT_EQ(correctReads.load(), 10);
}

// Test stress: rapid operations on same database
TEST_F(KVDBComponentTest, StressTestRapidOperations)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    const int numIterations = 50;

    // Create initial production
    EXPECT_NO_THROW(manager.add("init"));
    EXPECT_NO_THROW(manager.put("init", "key:0", R"({"iteration":0,"item":0})"));

    EXPECT_NO_THROW(manager.add("production"));
    EXPECT_NO_THROW(manager.hotSwap("init", "production"));

    for (int i = 1; i < numIterations; ++i)
    {
        EXPECT_NO_THROW(manager.add("staging"));

        for (int j = 0; j < 10; ++j)
        {
            std::string key = "key:" + std::to_string(j);
            std::string value = R"({"iteration":)" + std::to_string(i) + R"(,"item":)" + std::to_string(j) + "}";
            EXPECT_NO_THROW(manager.put("staging", key, value));
        }

        // Read during build from staging
        EXPECT_NO_THROW({
            auto buildRead = manager.get("staging", "key:5");
            EXPECT_TRUE(buildRead.has_value());
        });

        EXPECT_NO_THROW(manager.hotSwap("staging", "production"));

        // Verify production has new data
        EXPECT_NO_THROW({
            auto result = manager.get("production", "key:5");
            EXPECT_TRUE(result.has_value());
            EXPECT_EQ(result->getInt("/iteration").value(), i);
        });
    }
}

// ============================================================================
// PERSISTENCE TESTS
// ============================================================================

// Test state is saved after add
TEST_F(KVDBComponentTest, PersistenceAfterAdd)
{
    std::shared_ptr<json::Json> capturedState;
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();

    // Capture what gets saved
    EXPECT_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillRepeatedly(
            ::testing::DoAll(::testing::Invoke([&capturedState](const base::Name&, const json::Json& j)
                                               { capturedState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));

    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));

    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_NO_THROW(manager.add("testdb"));
        EXPECT_NO_THROW(manager.put("testdb", "key1", R"({"value":"data"})"));
    }

    // Verify state was saved with correct structure
    ASSERT_NE(capturedState, nullptr);
    EXPECT_TRUE(capturedState->isArray());
    auto arr = capturedState->getArray();
    EXPECT_TRUE(arr.has_value());
    EXPECT_EQ(arr->size(), 1);

    auto dbState = (*arr)[0];
    {
        std::string tmp;
        EXPECT_EQ(json::RetGet::Success, dbState.getString(tmp, "/name"));
        EXPECT_EQ(tmp, "testdb");
    }
    EXPECT_TRUE(dbState.exists("/instance_path"));
    EXPECT_TRUE(dbState.exists("/created"));
}

// Test state is loaded on manager restart
TEST_F(KVDBComponentTest, PersistenceLoadStateOnRestart)
{
    std::shared_ptr<json::Json> savedState;
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();

    // First manager - create DB and capture state
    EXPECT_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillRepeatedly(
            ::testing::DoAll(::testing::Invoke([&savedState](const base::Name&, const json::Json& j)
                                               { savedState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));

    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));

    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_NO_THROW(manager.add("persistent-db"));
        EXPECT_NO_THROW(manager.put("persistent-db", "key1", R"({"value":"original"})"));

        // Verify data exists
        auto result = manager.get("persistent-db", "key1");
        EXPECT_TRUE(result.has_value());
        {
            std::string tmp;
            EXPECT_EQ(json::RetGet::Success, result->getString(tmp, "/value"));
            EXPECT_EQ(tmp, "original");
        }
    }

    ASSERT_NE(savedState, nullptr);

    // Second manager - restore from saved state
    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(*savedState));

    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);

        // Should be able to read data from restored DB
        auto result = manager.get("persistent-db", "key1");
        EXPECT_TRUE(result.has_value());
        {
            std::string tmp;
            EXPECT_EQ(json::RetGet::Success, result->getString(tmp, "/value"));
            EXPECT_EQ(tmp, "original");
        }

        // Should be able to write to restored DB
        EXPECT_NO_THROW(manager.put("persistent-db", "key2", R"({"value":"new"})"));

        auto newResult = manager.get("persistent-db", "key2");
        EXPECT_TRUE(newResult.has_value());
        {
            std::string tmp;
            EXPECT_EQ(json::RetGet::Success, newResult->getString(tmp, "/value"));
            EXPECT_EQ(tmp, "new");
        }
    }
}

// Writes a store without the bloom filter, as earlier versions did: two flushed tables with RocksDB's defaults
static void writeUnfilteredStore(const fs::path& instanceDir, int keys)
{
    fs::create_directories(instanceDir);
    rocksdb::Options legacy;
    legacy.create_if_missing = true;
    legacy.disable_auto_compactions = true;
    rocksdb::DB* rawDb = nullptr;
    auto status = rocksdb::DB::Open(legacy, instanceDir.string(), &rawDb);
    ASSERT_TRUE(status.ok()) << status.ToString();
    std::unique_ptr<rocksdb::DB> db(rawDb);
    for (int i = 0; i < keys; ++i)
    {
        ASSERT_TRUE(
            db->Put(rocksdb::WriteOptions {}, "ioc-" + std::to_string(i), R"({"value":)" + std::to_string(i) + "}")
                .ok());
        if (i == keys / 2)
        {
            ASSERT_TRUE(db->Flush(rocksdb::FlushOptions {}).ok());
        }
    }
    ASSERT_TRUE(db->Flush(rocksdb::FlushOptions {}).ok());
}

// Table properties of a closed store, keyed by table file
static rocksdb::TablePropertiesCollection readTableProperties(const fs::path& instanceDir)
{
    rocksdb::TablePropertiesCollection tables;
    rocksdb::DB* rawDb = nullptr;
    auto status = rocksdb::DB::OpenForReadOnly(rocksdb::Options {}, instanceDir.string(), &rawDb);
    EXPECT_TRUE(status.ok()) << status.ToString();
    if (status.ok())
    {
        std::unique_ptr<rocksdb::DB> db(rawDb);
        EXPECT_TRUE(db->GetPropertiesOfAllTables(&tables).ok());
    }
    return tables;
}

// Returns the single RocksDB instance directory a store has under the manager root
static fs::path singleInstanceDir(const fs::path& root, const std::string& dbName)
{
    std::vector<fs::path> dirs;
    for (const auto& entry : fs::directory_iterator(root / dbName))
    {
        if (entry.is_directory())
        {
            dirs.push_back(entry.path());
        }
    }
    EXPECT_EQ(dirs.size(), 1U);
    return dirs.empty() ? fs::path {} : dirs.front();
}

// add() creates the store with a whole-key bloom filter policy (recorded in RocksDB's OPTIONS file)
TEST_F(KVDBComponentTest, AddCreatesStoreWithBloomFilterPolicy)
{
    ioc::kvdb::KVDBManager manager(testDir, store);
    ASSERT_NO_THROW(manager.add("bloomdb"));

    const auto instanceDir = singleInstanceDir(testDir, "bloomdb");
    ASSERT_FALSE(instanceDir.empty());

    std::size_t optionsFiles = 0;
    for (const auto& entry : fs::directory_iterator(instanceDir))
    {
        if (entry.path().filename().string().rfind("OPTIONS-", 0) != 0)
        {
            continue;
        }
        ++optionsFiles;
        std::ifstream in(entry.path());
        const std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        EXPECT_NE(content.find("filter_policy=bloomfilter:10:false"), std::string::npos) << entry.path();
        EXPECT_NE(content.find("whole_key_filtering=true"), std::string::npos) << entry.path();
    }
    EXPECT_GT(optionsFiles, 0U);
}

// A store reopened at start-up writes its tables with a bloom filter, and lookups keep the same hits and misses
TEST_F(KVDBComponentTest, ReloadedStoreTablesCarryBloomFilter)
{
    constexpr int kKeys = 1000;

    std::shared_ptr<json::Json> savedState;
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
    ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillByDefault(
            ::testing::DoAll(::testing::Invoke([&savedState](const base::Name&, const json::Json& j)
                                               { savedState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));

    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        ASSERT_NO_THROW(manager.add("bloomdb"));
        for (int i = 0; i < kKeys; ++i)
        {
            ASSERT_NO_THROW(
                manager.put("bloomdb", "ioc-" + std::to_string(i), R"({"value":)" + std::to_string(i) + "}"));
        }
    }
    ASSERT_NE(savedState, nullptr);

    // Reopen through the persisted state: WAL recovery flushes the memtable into a table with the tuned options
    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(*savedState));
    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);

        auto hit = manager.get("bloomdb", "ioc-42");
        ASSERT_TRUE(hit.has_value());
        EXPECT_EQ(hit->getInt("/value").value(), 42);
        EXPECT_FALSE(manager.get("bloomdb", "absent").has_value());

        std::vector<std::string_view> keys = {"ioc-0", "absent-1", "ioc-999", "absent-2"};
        auto results = manager.multiGet("bloomdb", keys);
        ASSERT_EQ(results.size(), 4U);
        ASSERT_TRUE(results[0].has_value());
        EXPECT_EQ(results[0]->getInt("/value").value(), 0);
        EXPECT_FALSE(results[1].has_value());
        ASSERT_TRUE(results[2].has_value());
        EXPECT_EQ(results[2]->getInt("/value").value(), 999);
        EXPECT_FALSE(results[3].has_value());
    }

    const auto instanceDir = singleInstanceDir(testDir, "bloomdb");
    ASSERT_FALSE(instanceDir.empty());

    rocksdb::DB* rawDb = nullptr;
    auto status = rocksdb::DB::OpenForReadOnly(rocksdb::Options {}, instanceDir.string(), &rawDb);
    ASSERT_TRUE(status.ok()) << status.ToString();
    std::unique_ptr<rocksdb::DB> db(rawDb);

    rocksdb::TablePropertiesCollection tables;
    ASSERT_TRUE(db->GetPropertiesOfAllTables(&tables).ok());
    ASSERT_FALSE(tables.empty());
    uint64_t entries = 0;
    for (const auto& [file, props] : tables)
    {
        EXPECT_EQ(props->filter_policy_name, "bloomfilter") << file;
        EXPECT_GT(props->filter_size, 0U) << file;
        entries += props->num_entries;
    }
    EXPECT_EQ(entries, static_cast<uint64_t>(kKeys));
}

// A KVDB state document with one store entry, as the manager persists it
static json::Json singleStoreState(const std::string& name, const std::string& instancePath)
{
    json::Json entry {};
    entry.setString(name, "/name");
    entry.setString(instancePath, "/instance_path");
    entry.setInt64(0, "/created");
    json::Json state {};
    state.setArray();
    state.appendJson(entry);
    return state;
}

// A store whose tables were written without a filter (by an earlier version) gets them rewritten with one when it
// is reopened, and its data does not change
TEST_F(KVDBComponentTest, ReloadRewritesTablesWrittenWithoutBloomFilter)
{
    constexpr int kKeys = 1000;
    const std::string instanceRel = "legacydb/00c0ffee";
    writeUnfilteredStore(testDir / instanceRel, kKeys);
    ASSERT_FALSE(HasFatalFailure());
    {
        const auto before = readTableProperties(testDir / instanceRel);
        ASSERT_EQ(before.size(), 2U);
        for (const auto& [file, props] : before)
        {
            ASSERT_TRUE(props->filter_policy_name.empty()) << file;
        }
    }

    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*mockStore, readDoc(::testing::_))
        .WillOnce(::testing::Return(singleStoreState("legacydb", instanceRel)));
    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);

        auto hit = manager.get("legacydb", "ioc-42");
        ASSERT_TRUE(hit.has_value());
        EXPECT_EQ(hit->getInt("/value").value(), 42);
        auto lastHit = manager.get("legacydb", "ioc-999");
        ASSERT_TRUE(lastHit.has_value());
        EXPECT_EQ(lastHit->getInt("/value").value(), 999);
        EXPECT_FALSE(manager.get("legacydb", "absent").has_value());
    }

    const auto after = readTableProperties(testDir / instanceRel);
    ASSERT_FALSE(after.empty());
    uint64_t entries = 0;
    for (const auto& [file, props] : after)
    {
        EXPECT_EQ(props->filter_policy_name, "bloomfilter") << file;
        EXPECT_GT(props->filter_size, 0U) << file;
        entries += props->num_entries;
    }
    EXPECT_EQ(entries, static_cast<uint64_t>(kKeys));
}

// Once every table carries a filter, reopening a store leaves its tables as they are
TEST_F(KVDBComponentTest, ReloadKeepsTablesThatAlreadyCarryBloomFilter)
{
    const std::string instanceRel = "legacydb/00c0ffee";
    writeUnfilteredStore(testDir / instanceRel, 100);
    ASSERT_FALSE(HasFatalFailure());

    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(true));
    ON_CALL(*mockStore, readDoc(::testing::_))
        .WillByDefault(::testing::Return(singleStoreState("legacydb", instanceRel)));

    // The first reopen rewrites the tables
    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
    }
    const auto rewritten = readTableProperties(testDir / instanceRel);
    ASSERT_FALSE(rewritten.empty());

    // The second finds every table filtered and rewrites nothing
    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        auto hit = manager.get("legacydb", "ioc-7");
        ASSERT_TRUE(hit.has_value());
        EXPECT_EQ(hit->getInt("/value").value(), 7);
    }
    const auto reopened = readTableProperties(testDir / instanceRel);
    ASSERT_EQ(reopened.size(), rewritten.size());
    for (const auto& [file, props] : reopened)
    {
        EXPECT_EQ(rewritten.count(file), 1U) << file;
        EXPECT_EQ(props->filter_policy_name, "bloomfilter") << file;
    }
}

// Test state is updated after hotSwap
TEST_F(KVDBComponentTest, PersistenceAfterHotSwap)
{
    std::vector<std::shared_ptr<json::Json>> savedStates;
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();

    // Capture all state saves
    EXPECT_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillRepeatedly(::testing::DoAll(
            ::testing::Invoke([&savedStates](const base::Name&, const json::Json& j)
                              { savedStates.push_back(std::make_shared<json::Json>(j.str().c_str())); }),
            ::testing::Return(std::nullopt)));

    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));

    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);

        // Create staging and target
        EXPECT_NO_THROW(manager.add("staging"));
        EXPECT_NO_THROW(manager.put("staging", "key1", R"({"value":"staged"})"));
        EXPECT_NO_THROW(manager.add("target"));

        // Perform hot-swap
        EXPECT_NO_THROW(manager.hotSwap("staging", "target"));
    }

    // Verify final state has only target (source was removed)
    EXPECT_FALSE(savedStates.empty());
    auto finalState = savedStates.back();

    EXPECT_TRUE(finalState->isArray());
    auto arr = finalState->getArray();
    EXPECT_TRUE(arr.has_value());

    // Should only have target DB, staging should be removed
    EXPECT_EQ(arr->size(), 1);
    {
        std::string tmp;
        EXPECT_EQ(json::RetGet::Success, (*arr)[0].getString(tmp, "/name"));
        EXPECT_EQ(tmp, "target");
    }
}

// Test state is updated after remove
TEST_F(KVDBComponentTest, PersistenceAfterRemove)
{
    std::shared_ptr<json::Json> finalState;
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();

    EXPECT_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillRepeatedly(
            ::testing::DoAll(::testing::Invoke([&finalState](const base::Name&, const json::Json& j)
                                               { finalState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));

    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));

    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);

        // Create two DBs
        EXPECT_NO_THROW(manager.add("db1"));
        EXPECT_NO_THROW(manager.add("db2"));

        // Remove one
        EXPECT_NO_THROW(manager.remove("db1"));
    }

    // Verify state only has db2
    ASSERT_NE(finalState, nullptr);
    EXPECT_TRUE(finalState->isArray());
    auto arr = finalState->getArray();
    EXPECT_TRUE(arr.has_value());
    EXPECT_EQ(arr->size(), 1);
    {
        std::string tmp;
        EXPECT_EQ(json::RetGet::Success, (*arr)[0].getString(tmp, "/name"));
        EXPECT_EQ(tmp, "db2");
    }
}

// Test manager handles missing persisted DB files gracefully
TEST_F(KVDBComponentTest, PersistenceHandlesMissingFiles)
{
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();

    // Create corrupted state pointing to non-existent path
    json::Json corruptedState;
    corruptedState.setArray();
    json::Json dbEntry;
    dbEntry.setString("missing-db", "/name");
    dbEntry.setString("non-existent/path", "/instance_path");
    dbEntry.setInt64(123456789, "/created");
    corruptedState.appendJson(dbEntry);

    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(corruptedState));
    EXPECT_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_)).WillRepeatedly(::testing::Return(std::nullopt));

    // Manager should start without crashing
    EXPECT_NO_THROW({
        ioc::kvdb::KVDBManager manager(testDir, mockStore);

        // The DB handle exists but has no instance
        // Trying to read should fail
        EXPECT_THROW(manager.get("missing-db", "key1"), std::runtime_error);
    });
}

// ============================================================================
// DBState::fromJson() VALIDATION TESTS
// ============================================================================

TEST_F(KVDBComponentTest, DBStateFromJsonRejectsObjectWithoutName)
{
    json::Json entry;
    entry.setString("/some/path", "/instance_path");
    entry.setInt64(1234567890, "/created");

    expectMalformedPersistedEntryStartsFresh(entry);
}

TEST_F(KVDBComponentTest, DBStateFromJsonRejectsNonStringName)
{
    json::Json entry;
    entry.setInt(42, "/name");
    entry.setString("/some/path", "/instance_path");
    entry.setInt64(1234567890, "/created");

    expectMalformedPersistedEntryStartsFresh(entry);
}

TEST_F(KVDBComponentTest, DBStateFromJsonRejectsEmptyName)
{
    json::Json entry;
    entry.setString("", "/name");
    entry.setString("/some/path", "/instance_path");
    entry.setInt64(1234567890, "/created");

    expectMalformedPersistedEntryStartsFresh(entry);
}

TEST_F(KVDBComponentTest, DBStateFromJsonRejectsObjectWithoutInstancePath)
{
    json::Json entry;
    entry.setString("testdb", "/name");
    entry.setInt64(1234567890, "/created");

    expectMalformedPersistedEntryStartsFresh(entry);
}

TEST_F(KVDBComponentTest, DBStateFromJsonRejectsNonStringInstancePath)
{
    json::Json entry;
    entry.setString("testdb", "/name");
    entry.setInt(999, "/instance_path");
    entry.setInt64(1234567890, "/created");

    expectMalformedPersistedEntryStartsFresh(entry);
}

TEST_F(KVDBComponentTest, DBStateFromJsonRejectsEmptyInstancePath)
{
    json::Json entry;
    entry.setString("testdb", "/name");
    entry.setString("", "/instance_path");
    entry.setInt64(1234567890, "/created");

    expectMalformedPersistedEntryStartsFresh(entry);
}

TEST_F(KVDBComponentTest, DBStateFromJsonRejectsObjectWithoutCreated)
{
    json::Json entry;
    entry.setString("testdb", "/name");
    entry.setString("/some/path", "/instance_path");

    expectMalformedPersistedEntryStartsFresh(entry);
}

TEST_F(KVDBComponentTest, DBStateFromJsonRejectsInvalidCreatedType)
{
    json::Json entry;
    entry.setString("testdb", "/name");
    entry.setString("/some/path", "/instance_path");
    entry.setString("not-a-timestamp", "/created");

    expectMalformedPersistedEntryStartsFresh(entry);
}

TEST_F(KVDBComponentTest, DBStateFromJsonLoadsValidObjectWithoutRestorableInstance)
{
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("testdb", "/name");
    entry.setString("testdb/abcd", "/instance_path");
    entry.setInt64(1234567890, "/created");
    state.appendJson(entry);

    auto mockStore = makeStoreWithPersistedState(state);

    EXPECT_NO_THROW({
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_FALSE(manager.exists("testdb"));
        EXPECT_THROW(manager.get("testdb", "key"), std::runtime_error);
    });
}

// ============================================================================
// KVDBManager CONSTRUCTION TESTS
// ============================================================================

TEST_F(KVDBComponentTest, ConstructionRejectsNullStore)
{
    EXPECT_THROW(ioc::kvdb::KVDBManager(testDir, nullptr), std::runtime_error);
}

TEST_F(KVDBComponentTest, ConstructionCreatesRootDirectoryWhenMissing)
{
    auto newRoot = testDir / "new_kvdb_root";
    ASSERT_FALSE(fs::exists(newRoot));

    EXPECT_NO_THROW({ ioc::kvdb::KVDBManager manager(newRoot, store); });

    EXPECT_TRUE(fs::exists(newRoot));
}

TEST_F(KVDBComponentTest, ConstructionFailsWhenRootDirectoryCannotBeCreated)
{
    auto blockerFile = testDir / "blocker";
    std::ofstream(blockerFile).close();
    auto invalidRoot = blockerFile / "subdir";

    EXPECT_THROW(ioc::kvdb::KVDBManager(invalidRoot, store), std::runtime_error);
}

// ============================================================================
// PERSISTED STATE LOADING TESTS
// ============================================================================

TEST_F(KVDBComponentTest, LoadStateHandlesStoreReadFailure)
{
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_)).WillByDefault(::testing::Return(std::nullopt));

    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(base::Error {"store unavailable"}));

    EXPECT_NO_THROW({
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_THROW(manager.get("anydb", "key"), std::runtime_error);
    });
}

TEST_F(KVDBComponentTest, LoadStateRejectsNonArrayDocument)
{
    json::Json notAnArray(R"({"name":"testdb","value":42})");
    auto mockStore = makeStoreWithPersistedState(notAnArray);

    EXPECT_NO_THROW({
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_THROW(manager.get("testdb", "key"), std::runtime_error);
    });
}

TEST_F(KVDBComponentTest, LoadStateAddsHandleWithoutInstanceWhenRocksDBOpenFails)
{
    auto fakePath = testDir / "testdb" / "0000";
    fs::create_directories(fakePath);

    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("testdb", "/name");
    entry.setString("testdb/0000", "/instance_path");
    entry.setInt64(1234567890, "/created");
    state.appendJson(entry);

    auto mockStore = makeStoreWithPersistedState(state);

    EXPECT_NO_THROW({
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_THROW(manager.add("testdb"), std::runtime_error);
        EXPECT_THROW(manager.get("testdb", "key"), std::runtime_error);
    });
}

TEST_F(KVDBComponentTest, LoadStateRestoresSubsequentEntriesWhenOneDiskPathIsMissing)
{
    std::shared_ptr<json::Json> persistedState;
    auto writerStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*writerStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
    EXPECT_CALL(*writerStore, upsertDoc(::testing::_, ::testing::_))
        .WillRepeatedly(
            ::testing::DoAll(::testing::Invoke([&persistedState](const base::Name&, const json::Json& j)
                                               { persistedState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));

    {
        ioc::kvdb::KVDBManager manager(testDir, writerStore);
        ASSERT_NO_THROW(manager.add("db2"));
        ASSERT_NO_THROW(manager.put("db2", "key", R"({"value":2})"));
    }

    ASSERT_NE(persistedState, nullptr);
    auto persistedArray = persistedState->getArray();
    ASSERT_TRUE(persistedArray.has_value());
    ASSERT_EQ(persistedArray->size(), 1);

    json::Json state;
    state.setArray();
    json::Json entry1;
    entry1.setString("db1", "/name");
    entry1.setString("db1/missing", "/instance_path");
    entry1.setInt64(1234567890, "/created");
    state.appendJson(entry1);
    state.appendJson((*persistedArray)[0]);

    auto mockStore = makeStoreWithPersistedState(state);

    EXPECT_NO_THROW({
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_THROW(manager.add("db1"), std::runtime_error);
        EXPECT_THROW(manager.add("db2"), std::runtime_error);

        auto value = manager.get("db2", "key");
        ASSERT_TRUE(value.has_value());
        EXPECT_EQ(value->getInt("/value").value(), 2);
    });
}

// ============================================================================
// PERSISTED STATE SAVING TESTS
// ============================================================================

TEST_F(KVDBComponentTest, SaveStateLogsErrorWhenUpsertFails)
{
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(base::Error {"not found"}));
    ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillByDefault(::testing::Return(base::Error {"store write failed"}));

    EXPECT_NO_THROW({
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_NO_THROW(manager.add("testdb"));
        EXPECT_NO_THROW(manager.put("testdb", "key", R"({"v":1})"));

        auto value = manager.get("testdb", "key");
        EXPECT_TRUE(value.has_value());
    });
}

TEST_F(KVDBComponentTest, SaveStateIgnoresMalformedPreviousState)
{
    json::Json previousState;
    previousState.setArray();
    json::Json malformedEntry;
    malformedEntry.setString("testdb/missing", "/instance_path");
    malformedEntry.setInt64(1234567890, "/created");
    previousState.appendJson(malformedEntry);

    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(previousState));
    ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_)).WillByDefault(::testing::Return(std::nullopt));

    ioc::kvdb::KVDBManager manager(testDir, mockStore);

    EXPECT_NO_THROW(manager.add("testdb"));
    EXPECT_TRUE(manager.exists("testdb"));
}

TEST_F(KVDBComponentTest, SaveStatePreservesPreviousInstancePathForHandleWithoutInstance)
{
    std::shared_ptr<json::Json> capturedState;
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();

    EXPECT_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillRepeatedly(
            ::testing::DoAll(::testing::Invoke([&capturedState](const base::Name&, const json::Json& j)
                                               { capturedState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));

    {
        ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
        ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(base::Error {"not found"}));

        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_NO_THROW(manager.add("legacy-db"));
    }

    ASSERT_NE(capturedState, nullptr);
    auto capturedArray = capturedState->getArray();
    ASSERT_TRUE(capturedArray.has_value());
    ASSERT_EQ(capturedArray->size(), 1);

    std::string legacyPath;
    ASSERT_EQ(json::RetGet::Success, (*capturedArray)[0].getString(legacyPath, "/instance_path"));
    ASSERT_FALSE(legacyPath.empty());

    fs::remove_all(testDir / "legacy-db");

    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(*capturedState));

    std::shared_ptr<json::Json> finalState;
    EXPECT_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillRepeatedly(
            ::testing::DoAll(::testing::Invoke([&finalState](const base::Name&, const json::Json& j)
                                               { finalState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));

    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_THROW(manager.add("legacy-db"), std::runtime_error);
        EXPECT_NO_THROW(manager.add("new-db"));
    }

    ASSERT_NE(finalState, nullptr);
    auto finalArray = finalState->getArray();
    ASSERT_TRUE(finalArray.has_value());
    EXPECT_EQ(finalArray->size(), 2);

    bool foundLegacy = false;
    bool foundNew = false;
    for (const auto& entry : *finalArray)
    {
        std::string name;
        ASSERT_EQ(json::RetGet::Success, entry.getString(name, "/name"));

        if (name == "legacy-db")
        {
            foundLegacy = true;
            std::string path;
            ASSERT_EQ(json::RetGet::Success, entry.getString(path, "/instance_path"));
            EXPECT_EQ(path, legacyPath);
        }
        else if (name == "new-db")
        {
            foundNew = true;
        }
    }

    EXPECT_TRUE(foundLegacy);
    EXPECT_TRUE(foundNew);
}

TEST_F(KVDBComponentTest, AddMakesDbVisibleThroughExists)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_FALSE(manager.exists("new-db"));

    EXPECT_NO_THROW(manager.add("new-db"));

    EXPECT_TRUE(manager.exists("new-db"));
}

TEST_F(KVDBComponentTest, ExistsReturnsFalseForHandleWithoutInstance)
{
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("testdb", "/name");
    entry.setString("testdb/missing", "/instance_path");
    entry.setInt64(1234567890, "/created");
    state.appendJson(entry);

    auto mockStore = makeStoreWithPersistedState(state);

    ioc::kvdb::KVDBManager manager(testDir, mockStore);
    EXPECT_FALSE(manager.exists("testdb"));
}

TEST_F(KVDBComponentTest, ExistsReturnsFalseAfterRemove)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("testdb"));
    EXPECT_TRUE(manager.exists("testdb"));

    EXPECT_NO_THROW(manager.remove("testdb"));
    EXPECT_FALSE(manager.exists("testdb"));
}

TEST_F(KVDBComponentTest, PutRejectsNonExistentDb)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_THROW(manager.put("nonexistent", "key", R"({"v":1})"), std::runtime_error);
}

TEST_F(KVDBComponentTest, PutWrapsExceptionWhenHandleHasNoInstance)
{
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("stale-db", "/name");
    entry.setString("stale-db/missing", "/instance_path");
    entry.setInt64(1234567890, "/created");
    state.appendJson(entry);

    auto mockStore = makeStoreWithPersistedState(state);

    ioc::kvdb::KVDBManager manager(testDir, mockStore);
    EXPECT_THROW(manager.put("stale-db", "key", R"({"v":1})"), std::runtime_error);
}

TEST_F(KVDBComponentTest, GetThrowsWhenStoredValueIsInvalidJson)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("testdb"));
    EXPECT_NO_THROW(manager.put("testdb", "bad-key", "{broken json"));

    EXPECT_THROW(manager.get("testdb", "bad-key"), std::runtime_error);
}

TEST_F(KVDBComponentTest, MultiGetThrowsWhenOneValueIsInvalidJson)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("testdb"));
    EXPECT_NO_THROW(manager.put("testdb", "good-key", R"({"v":1})"));
    EXPECT_NO_THROW(manager.put("testdb", "bad-key", "{broken json"));

    std::vector<std::string_view> keys = {"good-key", "bad-key"};
    EXPECT_THROW(manager.multiGet("testdb", keys), std::runtime_error);
}

TEST_F(KVDBComponentTest, HotSwapRejectsSwapToItself)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("testdb"));

    EXPECT_THROW(manager.hotSwap("testdb", "testdb"), std::runtime_error);
}

TEST_F(KVDBComponentTest, HotSwapRejectsWhenTargetNotFound)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("source"));

    EXPECT_THROW(manager.hotSwap("source", "nonexistent"), std::runtime_error);
}

TEST_F(KVDBComponentTest, HotSwapRejectsWhenSourceNotFound)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_NO_THROW(manager.add("target"));

    EXPECT_THROW(manager.hotSwap("nonexistent", "target"), std::runtime_error);
}

TEST_F(KVDBComponentTest, HotSwapRejectsWhenSourceHasNoInstance)
{
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("stale-db", "/name");
    entry.setString("stale-db/missing", "/instance_path");
    entry.setInt64(1234567890, "/created");
    state.appendJson(entry);

    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_)).WillByDefault(::testing::Return(std::nullopt));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(state));
    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));

    ioc::kvdb::KVDBManager manager(testDir, mockStore);

    EXPECT_NO_THROW(manager.add("target"));
    EXPECT_THROW(manager.hotSwap("stale-db", "target"), std::runtime_error);
}

TEST_F(KVDBComponentTest, HotSwapToHandleWithoutInstanceSucceeds)
{
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("target", "/name");
    entry.setString("target/missing", "/instance_path");
    entry.setInt64(1234567890, "/created");
    state.appendJson(entry);

    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_)).WillByDefault(::testing::Return(std::nullopt));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(state));
    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));

    ioc::kvdb::KVDBManager manager(testDir, mockStore);

    EXPECT_FALSE(manager.exists("target"));
    EXPECT_NO_THROW(manager.add("source"));
    EXPECT_NO_THROW(manager.put("source", "key", R"({"v":1})"));

    EXPECT_NO_THROW(manager.hotSwap("source", "target"));

    EXPECT_FALSE(manager.exists("source"));
    EXPECT_TRUE(manager.exists("target"));
    auto value = manager.get("target", "key");
    ASSERT_TRUE(value.has_value());
    EXPECT_EQ(value->getInt("/v").value(), 1);
}

TEST_F(KVDBComponentTest, HotSwapPersistenceFailureIsLogged)
{
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(base::Error {"not found"}));
    ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillByDefault(::testing::Return(base::Error {"write failed"}));

    ioc::kvdb::KVDBManager manager(testDir, mockStore);

    EXPECT_NO_THROW(manager.add("staging"));
    EXPECT_NO_THROW(manager.add("production"));
    EXPECT_NO_THROW(manager.put("staging", "key", R"({"v":1})"));

    EXPECT_NO_THROW(manager.hotSwap("staging", "production"));

    EXPECT_THROW(manager.get("staging", "key"), std::runtime_error);
    EXPECT_TRUE(manager.get("production", "key").has_value());
}

TEST_F(KVDBComponentTest, RemoveRejectsNonExistentDb)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    EXPECT_THROW(manager.remove("nonexistent"), std::runtime_error);
}

TEST_F(KVDBComponentTest, RemovePersistenceFailureIsLogged)
{
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(base::Error {"not found"}));
    ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillByDefault(::testing::Return(base::Error {"write failed"}));

    ioc::kvdb::KVDBManager manager(testDir, mockStore);

    EXPECT_NO_THROW(manager.add("testdb"));
    EXPECT_NO_THROW(manager.remove("testdb"));

    EXPECT_FALSE(manager.exists("testdb"));
    EXPECT_THROW(manager.get("testdb", "key"), std::runtime_error);
}

// Test persistence survives multiple restart cycles
TEST_F(KVDBComponentTest, PersistenceMultipleRestarts)
{
    std::shared_ptr<json::Json> persistedState;
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();

    EXPECT_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillRepeatedly(
            ::testing::DoAll(::testing::Invoke([&persistedState](const base::Name&, const json::Json& j)
                                               { persistedState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));

    // First manager - create initial DB
    {
        ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));

        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        EXPECT_NO_THROW(manager.add("cycle-db"));
        EXPECT_NO_THROW(manager.put("cycle-db", "counter", R"({"value":1})"));
    }

    ASSERT_NE(persistedState, nullptr);

    // Second restart - read and update
    {
        EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
        EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(*persistedState));

        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        auto result = manager.get("cycle-db", "counter");
        EXPECT_TRUE(result.has_value());
        EXPECT_EQ(result->getInt("/value").value(), 1);

        EXPECT_NO_THROW(manager.put("cycle-db", "counter", R"({"value":2})"));
    }

    // Third restart - verify persistence again
    {
        EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
        EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(*persistedState));

        ioc::kvdb::KVDBManager manager(testDir, mockStore);
        auto result = manager.get("cycle-db", "counter");
        EXPECT_TRUE(result.has_value());
        EXPECT_EQ(result->getInt("/value").value(), 2);
    }
}

// Test add() rollback on failure - handle removed from registry if operation fails
TEST_F(KVDBComponentTest, AddRollbackOnFailure)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    // Strategy: Create a regular FILE where manager expects a DIRECTORY
    // This will cause create_directories() to fail reliably
    fs::path conflictPath = testDir / "conflict-db";
    fs::create_directories(testDir); // Ensure parent exists

    // Create a regular file instead of directory
    std::ofstream conflictFile(conflictPath);
    conflictFile << "This is a file, not a directory";
    conflictFile.close();

    // First add() attempt should fail because it can't create subdirectories
    // inside a regular file
    EXPECT_THROW(
        {
            try
            {
                manager.add("conflict-db");
            }
            catch (const std::runtime_error& e)
            {
                // Verify error mentions the DB name
                std::string msg = e.what();
                EXPECT_TRUE(msg.find("conflict-db") != std::string::npos);
                throw;
            }
        },
        std::runtime_error);

    // Remove the blocking file
    fs::remove(conflictPath);

    // Second add() attempt should succeed (rollback worked - handle was removed)
    EXPECT_NO_THROW(manager.add("conflict-db"));

    // Verify DB is functional
    EXPECT_NO_THROW(manager.put("conflict-db", "test-key", R"({"status":"working"})"));
    auto result = manager.get("conflict-db", "test-key");
    EXPECT_TRUE(result.has_value());
    {
        std::string tmp;
        EXPECT_EQ(json::RetGet::Success, result->getString(tmp, "/status"));
        EXPECT_EQ(tmp, "working");
    }
}

// Test add() rollback when RocksDB open fails
TEST_F(KVDBComponentTest, AddRollbackOnRocksDBOpenFailure)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    // Strategy: Create a regular FILE where manager expects to create DB directory
    // This will cause create_directories() to fail when trying to create instance subdirectory
    fs::path dbPath = testDir / "corrupted-db";

    // Create a regular file instead of directory
    std::ofstream corruptedFile(dbPath);
    corruptedFile << "This blocks directory creation";
    corruptedFile.close();

    // First attempt should fail because it can't create subdirectories inside a file
    EXPECT_THROW(
        {
            try
            {
                manager.add("corrupted-db");
            }
            catch (const std::runtime_error& e)
            {
                std::string msg = e.what();
                EXPECT_TRUE(msg.find("corrupted-db") != std::string::npos);
                throw;
            }
        },
        std::runtime_error);

    // Clean up the corrupted state
    fs::remove(dbPath);

    // Second attempt should succeed after rollback
    EXPECT_NO_THROW(manager.add("corrupted-db"));
    EXPECT_NO_THROW(manager.put("corrupted-db", "recovery", R"({"status":"recovered"})"));

    auto result = manager.get("corrupted-db", "recovery");
    EXPECT_TRUE(result.has_value());
    {
        std::string tmp;
        EXPECT_EQ(json::RetGet::Success, result->getString(tmp, "/status"));
        EXPECT_EQ(tmp, "recovered");
    }
}

// Test concurrent add() attempts don't leave duplicate handles
TEST_F(KVDBComponentTest, AddRollbackConcurrentAttempts)
{
    ioc::kvdb::KVDBManager manager(testDir, store);

    std::atomic<int> successCount {0};
    std::atomic<int> failureCount {0};
    std::vector<std::thread> threads;

    // Launch multiple threads trying to add the same DB
    for (int i = 0; i < 10; ++i)
    {
        threads.emplace_back(
            [&]()
            {
                try
                {
                    manager.add("concurrent-db");
                    successCount++;
                }
                catch (const std::runtime_error&)
                {
                    // Expected: only one thread succeeds, others get "already exists"
                    failureCount++;
                }
            });
    }

    for (auto& t : threads)
    {
        t.join();
    }

    // Exactly one thread should succeed
    EXPECT_EQ(successCount.load(), 1);
    EXPECT_EQ(failureCount.load(), 9);

    // DB should be functional
    EXPECT_NO_THROW(manager.put("concurrent-db", "test", R"({"value":42})"));
    auto result = manager.get("concurrent-db", "test");
    EXPECT_TRUE(result.has_value());
    EXPECT_EQ(result->getInt("/value").value(), 42);
}

// ============================================================================
// SHARED BLOCK CACHE
// ============================================================================

namespace
{
constexpr std::size_t kTestBlockCacheBytes = 8ULL * 1024 * 1024;

std::string blockCacheTestValue(const std::string& db, int i)
{
    return fmt::format(R"({{"db":"{}","i":{},"pad":"{}"}})", db, i, std::string(64, 'x'));
}

std::string blockCacheTestDb(const json::Json& value)
{
    std::string db;
    value.getString(db, "/db");
    return db;
}
} // namespace

// Every store (live, temporary and the ones that survive a hot swap) reads through the manager's single cache
TEST_F(KVDBComponentTest, SharedBlockCacheAcrossStoresAndHotSwap)
{
    // Without the third argument the manager gets the documented default capacity
    {
        ioc::kvdb::KVDBManager defaultManager(testDir / "default", store);
        ASSERT_NE(defaultManager.blockCache(), nullptr);
        EXPECT_EQ(defaultManager.blockCache()->GetCapacity(), 64ULL * 1024 * 1024);
    }

    ioc::kvdb::KVDBManager manager(testDir, store, kTestBlockCacheBytes);

    const auto cache = manager.blockCache();
    ASSERT_NE(cache, nullptr);
    EXPECT_EQ(cache->GetCapacity(), kTestBlockCacheBytes);

    constexpr int kStores = 6;
    constexpr int kKeys = 20;
    std::vector<std::string> live;
    std::vector<std::string> temp;
    for (int s = 0; s < kStores; ++s)
    {
        live.push_back(fmt::format("ioc_{}", s));
        temp.push_back(fmt::format("tmp_{}", s));
    }

    for (int s = 0; s < kStores; ++s)
    {
        ASSERT_NO_THROW(manager.add(live[s]));
        ASSERT_NO_THROW(manager.add(temp[s]));
        for (int i = 0; i < kKeys; ++i)
        {
            ASSERT_NO_THROW(manager.put(live[s], fmt::format("k{}", i), blockCacheTestValue(live[s], i)));
            ASSERT_NO_THROW(manager.put(temp[s], fmt::format("k{}", i), blockCacheTestValue(temp[s], i)));
        }
    }

    for (const auto* names : {&live, &temp})
    {
        for (const auto& name : *names)
        {
            EXPECT_EQ(manager.blockCacheOf(name), cache) << name;
            EXPECT_EQ(manager.blockCacheCapacityOf(name), std::optional<std::uint64_t> {kTestBlockCacheBytes}) << name;
        }
    }

    for (int s = 0; s < kStores; ++s)
    {
        ASSERT_NO_THROW(manager.hotSwap(temp[s], live[s]));
    }

    for (int s = 0; s < kStores; ++s)
    {
        EXPECT_FALSE(manager.exists(temp[s]));
        EXPECT_EQ(manager.blockCacheOf(live[s]), cache) << live[s];
        EXPECT_EQ(manager.blockCacheCapacityOf(live[s]), std::optional<std::uint64_t> {kTestBlockCacheBytes})
            << live[s];
        for (int i = 0; i < kKeys; ++i)
        {
            // After the swap the live name serves the temporary store's data
            auto value = manager.get(live[s], fmt::format("k{}", i));
            ASSERT_TRUE(value.has_value());
            EXPECT_EQ(blockCacheTestDb(*value), temp[s]);
            EXPECT_EQ(value->getInt("/i").value(), i);
        }
    }
}

// Stores reopened at start-up from the persisted state use the new manager's cache, and their reads fill it
TEST_F(KVDBComponentTest, SharedBlockCacheSurvivesReopen)
{
    std::shared_ptr<json::Json> persistedState;
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(base::Error {"not found"}));
    EXPECT_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillRepeatedly(
            ::testing::DoAll(::testing::Invoke([&persistedState](const base::Name&, const json::Json& j)
                                               { persistedState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));

    const std::vector<std::string> names {"ioc_a", "ioc_b"};
    constexpr int kKeys = 2000;

    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore, kTestBlockCacheBytes);
        for (const auto& name : names)
        {
            ASSERT_NO_THROW(manager.add(name));
            for (int i = 0; i < kKeys; ++i)
            {
                ASSERT_NO_THROW(manager.put(name, fmt::format("k{}", i), blockCacheTestValue(name, i)));
            }
        }
        // Destroying the manager flushes every store, so the reopened ones read from SST files
    }
    ASSERT_NE(persistedState, nullptr);

    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(*persistedState));

    ioc::kvdb::KVDBManager manager(testDir, mockStore, kTestBlockCacheBytes);
    const auto cache = manager.blockCache();
    ASSERT_NE(cache, nullptr);

    for (const auto& name : names)
    {
        ASSERT_TRUE(manager.exists(name)) << name;
        EXPECT_EQ(manager.blockCacheOf(name), cache) << name;
        EXPECT_EQ(manager.blockCacheCapacityOf(name), std::optional<std::uint64_t> {kTestBlockCacheBytes}) << name;
    }

    const auto usageBefore = cache->GetUsage();
    for (const auto& name : names)
    {
        for (int i = 0; i < kKeys; ++i)
        {
            auto value = manager.get(name, fmt::format("k{}", i));
            ASSERT_TRUE(value.has_value()) << name << " k" << i;
            EXPECT_EQ(blockCacheTestDb(*value), name);
            EXPECT_EQ(value->getInt("/i").value(), i);
        }
    }
    const auto usageAfter = cache->GetUsage();

    EXPECT_GT(usageAfter, usageBefore);
}

// A manager with capacity 0 also reopens persisted stores without a block cache (the indexer's engine runs this way)
TEST_F(KVDBComponentTest, ZeroCapacityAppliesToReopenedStores)
{
    std::shared_ptr<json::Json> persistedState;
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(base::Error {"not found"}));
    EXPECT_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillRepeatedly(
            ::testing::DoAll(::testing::Invoke([&persistedState](const base::Name&, const json::Json& j)
                                               { persistedState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));

    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore, kTestBlockCacheBytes);
        ASSERT_NO_THROW(manager.add("ioc_a"));
        ASSERT_NO_THROW(manager.put("ioc_a", "key", blockCacheTestValue("ioc_a", 1)));
    }
    ASSERT_NE(persistedState, nullptr);

    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(*persistedState));

    ioc::kvdb::KVDBManager manager(testDir, mockStore, 0);
    EXPECT_EQ(manager.blockCache(), nullptr);
    ASSERT_TRUE(manager.exists("ioc_a"));
    EXPECT_EQ(manager.blockCacheOf("ioc_a"), nullptr);
    EXPECT_EQ(manager.blockCacheCapacityOf("ioc_a"), std::nullopt);

    auto value = manager.get("ioc_a", "key");
    ASSERT_TRUE(value.has_value());
    EXPECT_EQ(blockCacheTestDb(*value), "ioc_a");
}

// The diagnostic accessors reject a store that does not exist or has no live instance instead of returning a null
TEST_F(KVDBComponentTest, BlockCacheAccessorsThrowForMissingStoreOrInstance)
{
    const auto errorOf = [](const auto& call) -> std::string
    {
        try
        {
            call();
        }
        catch (const std::runtime_error& e)
        {
            return e.what();
        }
        return "no exception";
    };

    {
        ioc::kvdb::KVDBManager manager(testDir, store, kTestBlockCacheBytes);
        EXPECT_THAT(errorOf([&] { manager.blockCacheOf("missing"); }), ::testing::HasSubstr("not found"));
        EXPECT_THAT(errorOf([&] { manager.blockCacheCapacityOf("missing"); }), ::testing::HasSubstr("not found"));
    }

    // A persisted store whose RocksDB cannot be opened stays registered, without an instance
    auto fakePath = testDir / "noinstance" / "0000";
    fs::create_directories(fakePath);
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("noinstance", "/name");
    entry.setString("noinstance/0000", "/instance_path");
    entry.setInt64(1234567890, "/created");
    state.appendJson(entry);

    ioc::kvdb::KVDBManager manager(testDir, makeStoreWithPersistedState(state), kTestBlockCacheBytes);
    EXPECT_THAT(errorOf([&] { manager.blockCacheOf("noinstance"); }), ::testing::HasSubstr("has no instance"));
    EXPECT_THAT(errorOf([&] { manager.blockCacheCapacityOf("noinstance"); }), ::testing::HasSubstr("has no instance"));
}

// The capacity line is what an operator (and the runtime checks) read to know how the IoC stores are bounded
TEST_F(KVDBComponentTest, BlockCacheCapacityIsLogged)
{
    const auto previous = logging::getLevel();
    logging::setLevel(logging::Level::Info);

    testing::internal::CaptureStdout();
    {
        ioc::kvdb::KVDBManager shared(testDir / "shared", store, kTestBlockCacheBytes);
        ioc::kvdb::KVDBManager disabled(testDir / "disabled", store, 0);
    }
    const auto out = testing::internal::GetCapturedStdout();
    logging::setLevel(previous);

    EXPECT_NE(out.find("[IOC::KVDB] block cache: 8388608 bytes shared by all IoC stores"), std::string::npos) << out;
    EXPECT_NE(out.find("[IOC::KVDB] block cache: disabled (capacity 0)"), std::string::npos) << out;
}

// A capacity of 0 leaves every store without a block cache instead of falling back to RocksDB's per-store default
TEST_F(KVDBComponentTest, ZeroCapacityDisablesBlockCache)
{
    ioc::kvdb::KVDBManager manager(testDir, store, 0);
    EXPECT_EQ(manager.blockCache(), nullptr);

    for (const std::string name : {"ioc_a", "ioc_b"})
    {
        ASSERT_NO_THROW(manager.add(name));
        ASSERT_NO_THROW(manager.put(name, "key", blockCacheTestValue(name, 1)));

        auto value = manager.get(name, "key");
        ASSERT_TRUE(value.has_value());
        EXPECT_EQ(blockCacheTestDb(*value), name);

        EXPECT_EQ(manager.blockCacheOf(name), nullptr) << name;
        EXPECT_EQ(manager.blockCacheCapacityOf(name), std::nullopt) << name;
    }
}

// ============================================================================
// LOAD READS (getForLoad)
// ============================================================================

namespace
{
// Data blocks currently held by the cache; index and filter blocks are not counted.
std::size_t dataBlocksIn(const std::shared_ptr<rocksdb::Cache>& cache)
{
    std::size_t count = 0;
    cache->ApplyToAllEntries(
        [&count](
            const rocksdb::Slice&, rocksdb::Cache::ObjectPtr, std::size_t, const rocksdb::Cache::CacheItemHelper* h)
        {
            if (h != nullptr && h->role == rocksdb::CacheEntryRole::kDataBlock)
            {
                ++count;
            }
        },
        {});
    return count;
}

// Message of the std::runtime_error a call throws, or a marker when it throws nothing or something else.
template<typename Call>
std::string runtimeErrorOf(const Call& call)
{
    try
    {
        call();
    }
    catch (const std::runtime_error& e)
    {
        return e.what();
    }
    catch (...)
    {
        return "unexpected exception type";
    }
    return "no exception";
}

// Store whose upserts keep the last persisted registry, so a second manager can reopen what the first one wrote.
std::shared_ptr<::testing::NiceMock<store::mocks::MockStore>>
makeRecordingStore(std::shared_ptr<json::Json>& persistedState)
{
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(false));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(base::Error {"not found"}));
    ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_))
        .WillByDefault(
            ::testing::DoAll(::testing::Invoke([&persistedState](const base::Name&, const json::Json& j)
                                               { persistedState = std::make_shared<json::Json>(j.str().c_str()); }),
                             ::testing::Return(std::nullopt)));
    return mockStore;
}
} // namespace

// A load that merges every key of a store read from SST files leaves no data block in the cache; enrichment's get
// still fills it afterwards.
TEST_F(KVDBComponentTest, LoadReadsDoNotFillBlockCache)
{
    std::shared_ptr<json::Json> persistedState;
    auto mockStore = makeRecordingStore(persistedState);

    const std::string name {"ioc_a"};
    constexpr int kKeys = 2000;

    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore, kTestBlockCacheBytes);
        ASSERT_NO_THROW(manager.add(name));
        for (int i = 0; i < kKeys; ++i)
        {
            ASSERT_NO_THROW(manager.put(name, fmt::format("k{}", i), blockCacheTestValue(name, i)));
        }
        // Destroying the manager flushes the store, so the reopened one reads from SST files
    }
    ASSERT_NE(persistedState, nullptr);

    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(*persistedState));

    auto manager = std::make_shared<ioc::kvdb::KVDBManager>(testDir, mockStore, kTestBlockCacheBytes);
    const auto cache = manager->blockCache();
    ASSERT_NE(cache, nullptr);
    ASSERT_TRUE(manager->exists(name));

    const std::shared_ptr<ioc::kvdb::IKVDBManager> loader = manager;
    for (int i = 0; i < kKeys; ++i)
    {
        json::Json repeated(blockCacheTestValue(name, i).c_str());
        ASSERT_NO_THROW(ioc::kvdb::details::updateValueInDB(loader, name, fmt::format("k{}", i), repeated));
    }

    // Counted before any get: a lookup would fill the cache itself
    EXPECT_EQ(dataBlocksIn(cache), 0U);

    for (int i = 0; i < kKeys; ++i)
    {
        auto value = manager->get(name, fmt::format("k{}", i));
        ASSERT_TRUE(value.has_value()) << "k" << i;
        ASSERT_TRUE(value->isArray()) << "k" << i;
        EXPECT_EQ(value->size(), 2U) << "k" << i;
    }
}

// getForLoad returns what get returns and fails the same way; only the caching of the blocks read differs.
TEST_F(KVDBComponentTest, GetForLoadMatchesGet)
{
    std::shared_ptr<json::Json> persistedState;
    auto mockStore = makeRecordingStore(persistedState);

    constexpr int kKeys = 50;
    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore, kTestBlockCacheBytes);
        ASSERT_NO_THROW(manager.add("ioc_a"));
        for (int i = 0; i < kKeys; ++i)
        {
            ASSERT_NO_THROW(manager.put("ioc_a", fmt::format("k{}", i), blockCacheTestValue("ioc_a", i)));
        }
        ASSERT_NO_THROW(manager.put("ioc_a", "bad-key", "{broken json"));
    }
    ASSERT_NE(persistedState, nullptr);

    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(*persistedState));

    ioc::kvdb::KVDBManager manager(testDir, mockStore, kTestBlockCacheBytes);
    ASSERT_TRUE(manager.exists("ioc_a"));

    for (int i = 0; i < kKeys; ++i)
    {
        const auto key = fmt::format("k{}", i);
        const auto viaGet = manager.get("ioc_a", key);
        const auto viaLoad = manager.getForLoad("ioc_a", key);
        ASSERT_TRUE(viaGet.has_value()) << key;
        ASSERT_TRUE(viaLoad.has_value()) << key;
        EXPECT_EQ(viaLoad->str(), viaGet->str()) << key;
        EXPECT_EQ(viaLoad->getInt("/i").value(), i) << key;
    }

    EXPECT_EQ(manager.get("ioc_a", "absent"), std::nullopt);
    EXPECT_EQ(manager.getForLoad("ioc_a", "absent"), std::nullopt);

    const auto missingGet = runtimeErrorOf([&] { manager.get("missing", "k0"); });
    EXPECT_THAT(missingGet, ::testing::HasSubstr("not found"));
    EXPECT_EQ(runtimeErrorOf([&] { manager.getForLoad("missing", "k0"); }), missingGet);

    const auto badJsonGet = runtimeErrorOf([&] { manager.get("ioc_a", "bad-key"); });
    EXPECT_THAT(badJsonGet, ::testing::HasSubstr("JSON parse error"));
    EXPECT_EQ(runtimeErrorOf([&] { manager.getForLoad("ioc_a", "bad-key"); }), badJsonGet);
}

// A persisted store whose RocksDB cannot be opened stays registered without an instance: both reads reject it alike.
TEST_F(KVDBComponentTest, GetForLoadMatchesGetWithoutInstance)
{
    auto fakePath = testDir / "testdb" / "0000";
    fs::create_directories(fakePath);

    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("testdb", "/name");
    entry.setString("testdb/0000", "/instance_path");
    entry.setInt64(1234567890, "/created");
    state.appendJson(entry);

    ioc::kvdb::KVDBManager manager(testDir, makeStoreWithPersistedState(state), kTestBlockCacheBytes);

    const auto viaGet = runtimeErrorOf([&] { manager.get("testdb", "key"); });
    EXPECT_THAT(viaGet, ::testing::HasSubstr("no instance available"));
    EXPECT_EQ(runtimeErrorOf([&] { manager.getForLoad("testdb", "key"); }), viaGet);
}

// ============================================================================
// isEmpty / isRegistered / registered names without an instance
// ============================================================================

namespace
{
/// Persisted state naming @p dbName at an instance directory that does not exist.
json::Json stateWithMissingInstance(const std::string& dbName)
{
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString(dbName, "/name");
    entry.setString(dbName + "/missing", "/instance_path");
    entry.setInt64(1234567890, "/created");
    state.appendJson(entry);
    return state;
}

/// Store that restores @p state and accepts every later write (a manager that add()s checks the document again).
std::shared_ptr<::testing::NiceMock<store::mocks::MockStore>> storeRestoring(const json::Json& state)
{
    auto mockStore = std::make_shared<::testing::NiceMock<store::mocks::MockStore>>();
    ON_CALL(*mockStore, existsDoc(::testing::_)).WillByDefault(::testing::Return(true));
    ON_CALL(*mockStore, readDoc(::testing::_)).WillByDefault(::testing::Return(state));
    ON_CALL(*mockStore, upsertDoc(::testing::_, ::testing::_)).WillByDefault(::testing::Return(std::nullopt));
    return mockStore;
}

/// A DB whose iterators fail: every other call reaches the wrapped DB.
class FailingIteratorDB : public rocksdb::StackableDB
{
public:
    using rocksdb::StackableDB::NewIterator;
    using rocksdb::StackableDB::StackableDB;

    rocksdb::Iterator* NewIterator(const rocksdb::ReadOptions&, rocksdb::ColumnFamilyHandle*) override
    {
        return rocksdb::NewErrorIterator(rocksdb::Status::Corruption("injected iterator failure"));
    }
};
} // namespace

TEST_F(KVDBComponentTest, IsEmptyTracksContent)
{
    {
        ioc::kvdb::KVDBManager manager(testDir, store);
        ASSERT_NO_THROW(manager.add("db"));

        EXPECT_TRUE(manager.isEmpty("db"));
        manager.put("db", "key", R"({"value":1})");
        EXPECT_FALSE(manager.isEmpty("db"));

        EXPECT_THROW(manager.isEmpty("not-registered"), std::runtime_error);
    }

    auto mockStore = storeRestoring(stateWithMissingInstance("orphan"));
    ioc::kvdb::KVDBManager manager(testDir, mockStore);
    ASSERT_TRUE(manager.isRegistered("orphan"));
    EXPECT_THROW(manager.isEmpty("orphan"), std::runtime_error);
}

// isEmpty() seeks the first key of a store read from SST files without leaving its data block in the cache.
TEST_F(KVDBComponentTest, IsEmptyDoesNotFillBlockCache)
{
    std::shared_ptr<json::Json> persistedState;
    auto mockStore = makeRecordingStore(persistedState);

    const std::string name {"ioc_a"};
    {
        ioc::kvdb::KVDBManager manager(testDir, mockStore, kTestBlockCacheBytes);
        ASSERT_NO_THROW(manager.add(name));
        for (int i = 0; i < 100; ++i)
        {
            ASSERT_NO_THROW(manager.put(name, fmt::format("k{}", i), blockCacheTestValue(name, i)));
        }
        // Destroying the manager flushes the store, so the reopened one reads from SST files
    }
    ASSERT_NE(persistedState, nullptr);

    EXPECT_CALL(*mockStore, existsDoc(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*mockStore, readDoc(::testing::_)).WillOnce(::testing::Return(*persistedState));

    ioc::kvdb::KVDBManager manager(testDir, mockStore, kTestBlockCacheBytes);
    const auto cache = manager.blockCache();
    ASSERT_NE(cache, nullptr);

    EXPECT_FALSE(manager.isEmpty(name));
    EXPECT_EQ(dataBlocksIn(cache), 0U);

    // The same first key read through get() does fill the cache: the count above can see a cached block
    ASSERT_TRUE(manager.get(name, "k0").has_value());
    EXPECT_GT(dataBlocksIn(cache), 0U);
}

TEST_F(KVDBComponentTest, IsEmptyThrowsWhenTheReadFails)
{
    const auto path = (testDir / "failing").string();
    rocksdb::Options options;
    options.create_if_missing = true;
    rocksdb::DB* rawDb = nullptr;
    ASSERT_TRUE(rocksdb::DB::Open(options, path, &rawDb).ok());

    ioc::kvdb::DbInstance instance(path, new FailingIteratorDB(rawDb));

    try
    {
        instance.isEmpty();
        FAIL() << "isEmpty() did not throw";
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_NE(std::string(e.what()).find("injected iterator failure"), std::string::npos) << e.what();
    }
}

TEST_F(KVDBComponentTest, IsRegisteredSeesHandlesWithoutInstance)
{
    auto mockStore = storeRestoring(stateWithMissingInstance("orphan"));
    ioc::kvdb::KVDBManager manager(testDir, mockStore);
    ASSERT_NO_THROW(manager.add("live"));

    EXPECT_TRUE(manager.isRegistered("live"));
    EXPECT_TRUE(manager.exists("live"));

    EXPECT_TRUE(manager.isRegistered("orphan"));
    EXPECT_FALSE(manager.exists("orphan"));

    EXPECT_FALSE(manager.isRegistered("absent"));
    EXPECT_FALSE(manager.exists("absent"));
}

TEST_F(KVDBComponentTest, InitializeDBsLeavesAHandleWithoutInstanceRegistered)
{
    const std::string dbName {"ioc_urls_domain"};
    auto mockStore = storeRestoring(stateWithMissingInstance(dbName));

    // A missing directory is not opened, so the start-up logs no warning: the next sync reports the missing data
    base::test::LogCapture capture {logging::Level::Warn};
    auto manager = std::make_shared<ioc::kvdb::KVDBManager>(testDir, mockStore);
    EXPECT_NO_THROW(ioc::kvdb::details::initializeDBs(manager));
    EXPECT_TRUE(capture.records(logging::Level::Warn).empty());

    EXPECT_TRUE(manager->isRegistered(dbName));
    EXPECT_FALSE(manager->exists(dbName));
    EXPECT_THROW(manager->add(dbName), std::runtime_error);
    for (const auto& entry : ioc::kvdb::details::IOC_TYPE_TABLE)
    {
        EXPECT_TRUE(manager->isRegistered(entry.dbName)) << entry.dbName;
    }
}
