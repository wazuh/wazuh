// SPDX-License-Identifier: AGPL-3.0-or-later
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

#include <fmt/format.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <rocksdb/advanced_cache.h>

#include <base/json.hpp>
#include <base/logging.hpp>
#include <iockvdb/helpers.hpp>
#include <iockvdb/manager.hpp>
#include <store/mockStore.hpp>

#include <cmcontent/iocTypeSink.hpp>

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

constexpr auto IOC_TYPE = "url_domain";
constexpr int kPageSize = 1000;

// One hit as the indexer returns it: the stored value is its /_source/document.
nlohmann::json iocHit(int i, int copy)
{
    return nlohmann::json {
        {"_id", fmt::format("{}-{}", i, copy)},
        {"_source",
         {{"document",
           {{"name", iocKey(i)}, {"type", IOC_TYPE}, {"i", i}, {"copy", copy}, {"pad", std::string(320, 'p')}}}}}};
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

class IocTypeSinkLoadTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        logging::testInit();
        const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
        m_dir = fs::temp_directory_path() / fmt::format("cmcontent_ctest_{}_{}", info->test_suite_name(), info->name());
        fs::remove_all(m_dir);
        fs::create_directories(m_dir);

        // First start of the KVDBManager: nothing persisted, every write accepted
        m_store = std::make_shared<NiceMock<store::mocks::MockStore>>();
        ON_CALL(*m_store, existsDoc(_)).WillByDefault(Return(false));
        ON_CALL(*m_store, readDoc(_)).WillByDefault(Return(base::Error {"not found"}));
        ON_CALL(*m_store, upsertDoc(_, _)).WillByDefault(Return(store::mocks::storeOk()));
    }

    void TearDown() override { fs::remove_all(m_dir); }

    /// Hand the sink the documents [first, last) as pages of kPageSize hits.
    static void feed(cmcontent::IocTypeSink& sink, int first, int last, int copy)
    {
        for (int begin = first; begin < last; begin += kPageSize)
        {
            auto hits = nlohmann::json::array();
            for (int i = begin; i < std::min(begin + kPageSize, last); ++i)
            {
                hits.push_back(iocHit(i, copy));
            }
            content_manager::ContentPage page;
            page.topic = "content.ioc.url_domain";
            page.hits = &hits;
            ASSERT_EQ(sink.acceptPage(page).status, content_manager::PageStatus::Accepted);
        }
    }

    fs::path m_dir;
    std::shared_ptr<NiceMock<store::mocks::MockStore>> m_store;
};

} // namespace

// The sink loads a feed with getForLoad: the download leaves no data block in the shared cache, the merged values are
// served afterwards, and enrichment's get still fills the cache.
TEST_F(IocTypeSinkLoadTest, AFullReloadStoresDocumentsWithoutFillingBlockCache)
{
    auto kvdb = std::make_shared<ioc::kvdb::KVDBManager>(m_dir, m_store, kBlockCacheBytes);
    const auto cache = kvdb->blockCache();
    ASSERT_NE(cache, nullptr);

    cmcontent::IocTypeSink sink(kvdb, IOC_TYPE);

    content_manager::SessionInfo session;
    session.topic = "content.ioc.url_domain";
    session.kind = content_manager::SessionKind::FullReload;
    session.remoteToken = "hash-1";
    ASSERT_EQ(sink.beginSession(session), content_manager::SessionDecision::Proceed);

    feed(sink, 0, kUniqueDocs, 0);
    feed(sink, 0, kRepeatedDocs, 1);

    ASSERT_EQ(sink.commit({}).status, content_manager::CommitStatus::Committed);

    // Counted before any get: a lookup would fill the cache itself
    EXPECT_EQ(dataBlocksIn(cache), 0U);

    const std::string dbName {ioc::kvdb::details::getDbNameFromType(IOC_TYPE)};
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
