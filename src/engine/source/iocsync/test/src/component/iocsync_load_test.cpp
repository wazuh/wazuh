// SPDX-License-Identifier: AGPL-3.0-or-later
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include <fmt/format.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <rocksdb/advanced_cache.h>

#include <base/json.hpp>
#include <base/logging.hpp>
#include <iockvdb/helpers.hpp>
#include <iockvdb/manager.hpp>
#include <store/mockStore.hpp>
#include <wiconnector/iindexerConnectorAsync.hpp>
#include <wiconnector/mockswindexerconnector.hpp>
#include <wiconnector/windexerconnector.hpp>

#include <iocsync/iocsync.hpp>

namespace fs = std::filesystem;
using namespace ::testing;

namespace
{

constexpr std::size_t kBlockCacheBytes = 8ULL * 1024 * 1024;

// ~24 MiB of ~400 B documents: with 8 MiB memtables and at most two immutable ones, writing the fourth memtable
// guarantees the first one is already an SST file, so repeated keys are read from tables, not from memory.
constexpr int kUniqueDocs = 60000;
constexpr int kRepeatedDocs = 1000; // the first keys written, all in the first memtable
constexpr int kSampleFirst = 1000;  // unique keys of the first memtable read back at the end
constexpr int kSampleCount = 100;

// Spread keys over the key space, as IOC names are: monotonic keys would let a lookup skip whole tables by range.
std::string iocKey(int i)
{
    auto x = static_cast<std::uint64_t>(i) + 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return fmt::format("{:016x}.example.com", x);
}

std::string iocDoc(int i, int copy)
{
    return fmt::format(R"({{"name":"{}","type":"url_domain","i":{},"copy":{},"pad":"{}"}})",
                       iocKey(i),
                       i,
                       copy,
                       std::string(320, 'p'));
}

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

class IocSyncLoadTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        logging::testInit();
        const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
        m_dir = fs::temp_directory_path() / fmt::format("iocsync_ctest_{}_{}", info->test_suite_name(), info->name());
        fs::remove_all(m_dir);
        fs::create_directories(m_dir);

        // First start for both IocSync and KVDBManager: nothing persisted, every write accepted
        m_store = std::make_shared<NiceMock<store::mocks::MockStore>>();
        ON_CALL(*m_store, existsDoc(_)).WillByDefault(Return(false));
        ON_CALL(*m_store, readDoc(_)).WillByDefault(Return(base::Error {"not found"}));
        ON_CALL(*m_store, upsertDoc(_, _)).WillByDefault(Return(store::mocks::storeOk()));
    }

    void TearDown() override { fs::remove_all(m_dir); }

    fs::path m_dir;
    std::shared_ptr<NiceMock<store::mocks::MockStore>> m_store;
};

} // namespace

// IocSync loads a feed with getForLoad: the download leaves no data block in the shared cache, the merged values are
// served afterwards, and enrichment's get still fills the cache.
TEST_F(IocSyncLoadTest, SyncCallbackStoresDocumentsWithoutFillingBlockCache)
{
    auto kvdb = std::make_shared<ioc::kvdb::KVDBManager>(m_dir, m_store, kBlockCacheBytes);
    const auto cache = kvdb->blockCache();
    ASSERT_NE(cache, nullptr);

    auto indexer = std::make_shared<NiceMock<wiconnector::mocks::MockWIndexerConnector>>();
    EXPECT_CALL(*indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
    EXPECT_CALL(*indexer, existsIocDataIndex()).WillOnce(Return(true));
    EXPECT_CALL(*indexer, getIocTypeHashes(_))
        .WillOnce(Return(std::optional<std::unordered_map<std::string, std::string>> {{{"url_domain", "hash-1"}}}));
    EXPECT_CALL(*indexer, streamIocsByType(std::string_view {"url_domain"}, _, _, _))
        .WillOnce(
            [](std::string_view,
               std::size_t,
               const wiconnector::IWIndexerConnector::IocRecordCallback& onIoc,
               const auto&)
            {
                for (int i = 0; i < kUniqueDocs; ++i)
                {
                    onIoc(iocKey(i), iocDoc(i, 0));
                }
                for (int i = 0; i < kRepeatedDocs; ++i)
                {
                    onIoc(iocKey(i), iocDoc(i, 1));
                }
                return std::optional<std::size_t> {kUniqueDocs + kRepeatedDocs};
            });

    ioc::sync::IocSync sync(indexer, kvdb, m_store, 1, 0, 1000);
    sync.synchronize();

    // Counted before any get: a lookup would fill the cache itself
    EXPECT_EQ(dataBlocksIn(cache), 0U);

    const std::string dbName {ioc::kvdb::details::getDbNameFromType("url_domain")};
    ASSERT_TRUE(kvdb->exists(dbName));

    for (int i = 0; i < kRepeatedDocs; ++i)
    {
        auto value = kvdb->get(dbName, iocKey(i));
        ASSERT_TRUE(value.has_value()) << iocKey(i);
        ASSERT_TRUE(value->isArray()) << iocKey(i);
        ASSERT_EQ(value->size(), 2U) << iocKey(i);
        EXPECT_EQ(value->getInt("/0/copy").value(), 0);
        EXPECT_EQ(value->getInt("/1/copy").value(), 1);
    }

    for (int i = kSampleFirst; i < kSampleFirst + kSampleCount; ++i)
    {
        auto value = kvdb->get(dbName, iocKey(i));
        ASSERT_TRUE(value.has_value()) << iocKey(i);
        ASSERT_TRUE(value->isObject()) << iocKey(i);
        EXPECT_EQ(value->getInt("/i").value(), i);
    }

    // Enrichment lookups go through get, which still caches the blocks it reads
    EXPECT_GT(dataBlocksIn(cache), 0U);
}

namespace
{
constexpr int kSmallFeed = 10;

/// Remote hashes answering @p hash for url_domain, with a stream of kSmallFeed documents.
void expectSmallUrlDomainFeed(wiconnector::mocks::MockWIndexerConnector& indexer, const std::string& hash)
{
    EXPECT_CALL(indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
    EXPECT_CALL(indexer, existsIocDataIndex()).WillOnce(Return(true));
    EXPECT_CALL(indexer, getIocTypeHashes(_))
        .WillOnce(Return(std::optional<std::unordered_map<std::string, std::string>> {{{"url_domain", hash}}}));
    EXPECT_CALL(indexer, streamIocsByType(std::string_view {"url_domain"}, _, _, _))
        .WillOnce(
            [](std::string_view,
               std::size_t,
               const wiconnector::IWIndexerConnector::IocRecordCallback& onIoc,
               const auto&)
            {
                for (int i = 0; i < kSmallFeed; ++i)
                {
                    onIoc(iocKey(i), iocDoc(i, 0));
                }
                return std::optional<std::size_t> {kSmallFeed};
            });
}

void expectSmallFeedStored(const ioc::kvdb::KVDBManager& kvdb, const std::string& dbName)
{
    ASSERT_TRUE(kvdb.exists(dbName));
    EXPECT_FALSE(kvdb.isEmpty(dbName));
    for (int i = 0; i < kSmallFeed; ++i)
    {
        auto value = kvdb.get(dbName, iocKey(i));
        ASSERT_TRUE(value.has_value()) << iocKey(i);
        EXPECT_EQ(value->getInt("/i").value(), i);
    }
}
} // namespace

// The stored hash matches the indexer's, but the database holds nothing: the sync downloads it again.
TEST_F(IocSyncLoadTest, EmptyDatabaseWithSameHashIsRefilled)
{
    const std::string dbName {ioc::kvdb::details::getDbNameFromType("url_domain")};
    auto kvdb = std::make_shared<ioc::kvdb::KVDBManager>(m_dir, m_store, kBlockCacheBytes);
    kvdb->add(dbName);
    ASSERT_TRUE(kvdb->isEmpty(dbName));

    // IocSync restores url_domain at hash-1, the indexer's hash
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("url_domain", "/ioc_type");
    entry.setString("hash-1", "/last_data_hash");
    entry.setInt64(1700000000, "/last_successful_update");
    state.appendJson(entry);
    ON_CALL(*m_store, existsDoc(_)).WillByDefault(Return(true));
    ON_CALL(*m_store, readDoc(_)).WillByDefault(Return(state));

    auto indexer = std::make_shared<NiceMock<wiconnector::mocks::MockWIndexerConnector>>();
    expectSmallUrlDomainFeed(*indexer, "hash-1");

    ioc::sync::IocSync sync(indexer, kvdb, m_store, 1, 0, 1000);
    sync.synchronize();

    const auto status = sync.getIocStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_EQ(status[0].status, base::SyncStatus::READY);
    EXPECT_GT(status[0].lastSuccessfulUpdate, 1700000000U); // UPDATED, not UNCHANGED
    expectSmallFeedStored(*kvdb, dbName);
}

// A database registered without an instance (its directory missing at start-up) does not stop the start-up and is
// filled by the next sync through the hot-swap.
TEST_F(IocSyncLoadTest, MissingDirectoryIsRefilledByTheNextSync)
{
    const std::string dbName {ioc::kvdb::details::getDbNameFromType("url_domain")};

    // KVDBManager restores a state naming the database at a directory that does not exist
    json::Json kvdbState;
    kvdbState.setArray();
    json::Json entry;
    entry.setString(dbName, "/name");
    entry.setString(dbName + "/missing", "/instance_path");
    entry.setInt64(1234567890, "/created");
    kvdbState.appendJson(entry);
    auto kvdbStore = std::make_shared<NiceMock<store::mocks::MockStore>>();
    ON_CALL(*kvdbStore, existsDoc(_)).WillByDefault(Return(true));
    ON_CALL(*kvdbStore, readDoc(_)).WillByDefault(Return(kvdbState));
    ON_CALL(*kvdbStore, upsertDoc(_, _)).WillByDefault(Return(store::mocks::storeOk()));

    auto kvdb = std::make_shared<ioc::kvdb::KVDBManager>(m_dir, kvdbStore, kBlockCacheBytes);
    ASSERT_NO_THROW(ioc::kvdb::details::initializeDBs(kvdb)); // what main.cpp does at start-up
    ASSERT_TRUE(kvdb->isRegistered(dbName));
    ASSERT_FALSE(kvdb->exists(dbName));

    auto indexer = std::make_shared<NiceMock<wiconnector::mocks::MockWIndexerConnector>>();
    expectSmallUrlDomainFeed(*indexer, "hash-1");

    ioc::sync::IocSync sync(indexer, kvdb, m_store, 1, 0, 1000); // first setup: every type, no hash
    sync.synchronize();

    bool found = false;
    for (const auto& status : sync.getIocStatus())
    {
        if (status.type == "url_domain")
        {
            found = true;
            EXPECT_EQ(status.status, base::SyncStatus::READY);
            EXPECT_EQ(status.hash, "hash-1");
            EXPECT_TRUE(status.available);
        }
    }
    EXPECT_TRUE(found);
    expectSmallFeedStored(*kvdb, dbName);
}

namespace
{
constexpr std::size_t kRetriedFeed = 25;

std::string retriedName(std::size_t i)
{
    return fmt::format("domain-{:03}.example.com", i);
}

/**
 * @brief The indexer as the real WIndexerConnector sees it: the IOC consumer ready, the IOC index present, a manifest
 * naming only url_domain, and url_domain served by search_after, whose second page is throttled twice.
 */
class FakeIndexerAsync : public wiconnector::IIndexerConnectorAsync
{
public:
    std::size_t urlDomainSearches {0};
    std::vector<std::optional<nlohmann::json>> urlDomainCursors; ///< search_after of every url_domain search

    void indexDataStream(std::string_view, std::string_view, std::string_view) override {}
    uint64_t getQueueSize() const override { return 0; }
    uint64_t getDroppedEvents() const override { return 0; }
    uint64_t getRequeuedEvents() const override { return 0; }
    uint64_t getDeduplicatedEvents() const override { return 0; }

    PointInTime createPointInTime(const std::vector<std::string>&, std::string_view keepAlive, bool) override
    {
        return PointInTime("fake-pit", 1, std::string(keepAlive));
    }

    void deletePointInTime(const PointInTime&) override {}

    nlohmann::json search(const PointInTime&,
                          std::size_t size,
                          const nlohmann::json& query,
                          const nlohmann::json&,
                          const std::optional<nlohmann::json>& searchAfter,
                          const std::optional<nlohmann::json>&) override
    {
        if (query.contains("ids"))
        {
            const auto id = query["ids"]["values"][0].get<std::string>();
            if (id == wiconnector::IOC_ENRICHMENT_CONSUMER_ID)
            {
                return {{"total", {{"value", 1}}},
                        {"hits", {{{"_source", {{"status", "ready"}}}, {"sort", nlohmann::json::array({0, "c"})}}}}};
            }
            if (searchAfter.has_value())
            {
                return {{"hits", nlohmann::json::array()}};
            }
            return {{"hits",
                     {{{"_id", id},
                       {"_source", {{"type_hashes", {{"url_domain", {{"hash", {{"sha256", "hash-1"}}}}}}}}},
                       {"sort", nlohmann::json::array({0, "m"})}}}}};
        }

        if (query["term"]["document.type"] != "url_domain")
        {
            throw IndexerConnectorException("unexpected IOC type", IndexerConnectorException::Category::Other, 400);
        }
        urlDomainCursors.push_back(searchAfter);
        const auto call = urlDomainSearches++;
        if (call == 1 || call == 2)
        {
            throw IndexerConnectorException(
                "Search request failed with status 429", IndexerConnectorException::Category::Other, 429);
        }

        const std::size_t start = searchAfter.has_value() ? searchAfter->at(0).get<std::size_t>() + 1 : 0;
        nlohmann::json hits = nlohmann::json::array();
        for (std::size_t i = start; i < kRetriedFeed && hits.size() < size; ++i)
        {
            hits.push_back({{"_id", retriedName(i)},
                            {"_source", {{"document", {{"name", retriedName(i)}, {"type", "url_domain"}}}}},
                            {"sort", nlohmann::json::array({i, retriedName(i)})}});
        }
        return {{"hits", hits}};
    }

    nlohmann::json
    search(std::string_view index, std::size_t, const nlohmann::json&, const std::optional<nlohmann::json>&) override
    {
        if (index == ".wazuh-cti-consumers")
        {
            return {{"total", {{"value", 1}}}, {"hits", {{{"_source", {{"status", "ready"}, {"local_offset", 42}}}}}}};
        }
        return {{"total", {{"value", 0}}}, {"hits", nlohmann::json::array()}}; // the IOC index exists
    }
};
} // namespace

// A throttled page of the download is retried by the real connector, and the type ends up updated with every IOC.
TEST_F(IocSyncLoadTest, ThrottledPageIsRetriedAndTheTypeIsUpdated)
{
    const std::string dbName {ioc::kvdb::details::getDbNameFromType("url_domain")};
    auto kvdb = std::make_shared<ioc::kvdb::KVDBManager>(m_dir, m_store, kBlockCacheBytes);

    auto fake = std::make_unique<FakeIndexerAsync>();
    auto* backend = fake.get();
    auto now = std::make_shared<std::chrono::steady_clock::time_point>();
    wiconnector::RetryTiming timing {
        [now]() { return *now; }, [now](std::chrono::milliseconds slice) { *now += slice; }, []() { return 0.0; }};
    auto indexer = std::make_shared<wiconnector::WIndexerConnector>(std::move(fake), 1000, timing);

    ioc::sync::IocSync sync(indexer, kvdb, m_store, 1, 0, 10);
    sync.synchronize();

    // 10 hits, the second page throttled at 10 and at 5, then answered at 2 hits on the same cursor
    ASSERT_GE(backend->urlDomainCursors.size(), 4U);
    ASSERT_TRUE(backend->urlDomainCursors[1].has_value());
    EXPECT_EQ(backend->urlDomainCursors[2], backend->urlDomainCursors[1]);
    EXPECT_EQ(backend->urlDomainCursors[3], backend->urlDomainCursors[1]);
    bool found = false;
    for (const auto& status : sync.getIocStatus())
    {
        if (status.type == "url_domain")
        {
            found = true;
            EXPECT_EQ(status.status, base::SyncStatus::READY);
            EXPECT_EQ(status.hash, "hash-1");
            EXPECT_GT(status.lastSuccessfulUpdate, 0U);
        }
    }
    EXPECT_TRUE(found);

    ASSERT_TRUE(kvdb->exists(dbName));
    for (std::size_t i = 0; i < kRetriedFeed; ++i)
    {
        EXPECT_TRUE(kvdb->get(dbName, retriedName(i)).has_value()) << retriedName(i);
    }
}
