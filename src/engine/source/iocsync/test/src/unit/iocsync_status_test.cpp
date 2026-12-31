// SPDX-License-Identifier: AGPL-3.0-or-later
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <base/json.hpp>
#include <base/logCapture.hpp>
#include <base/logging.hpp>
#include <base/syncStatus.hpp>
#include <iockvdb/helpers.hpp>
#include <iockvdb/mockManager.hpp>
#include <store/mockStore.hpp>
#include <wiconnector/mockswindexerconnector.hpp>

#include <iocsync/iocsync.hpp>

using namespace ioc::sync;
using namespace ::testing;

namespace
{

constexpr std::size_t DEFAULT_RETRIES = 1;
constexpr std::size_t DEFAULT_WAIT = 0;
constexpr std::size_t DEFAULT_BATCH = 100;

using HashMap = std::unordered_map<std::string, std::string>;

class IocSyncStatusTest : public ::testing::Test
{
public:
    void SetUp() override { logging::testInit(); }

    std::shared_ptr<StrictMock<wiconnector::mocks::MockWIndexerConnector>> indexer {
        std::make_shared<StrictMock<wiconnector::mocks::MockWIndexerConnector>>()};
    std::shared_ptr<StrictMock<ioc::kvdb::MockKVDBManager>> kvdb {
        std::make_shared<StrictMock<ioc::kvdb::MockKVDBManager>>()};
    std::shared_ptr<StrictMock<store::mocks::MockStore>> store {
        std::make_shared<StrictMock<store::mocks::MockStore>>()};

    /// Create IocSync with no persisted state (first setup)
    std::unique_ptr<IocSync> createFirstSetup(std::size_t attempts = DEFAULT_RETRIES)
    {
        const auto numTypes = ioc::kvdb::details::getSupportedIocTypes().size();

        EXPECT_CALL(*store, existsDoc(_)).WillOnce(Return(false));
        // 6 from addIOCTypeToSync + 1 explicit saveStateToStore in constructor
        EXPECT_CALL(*store, upsertDoc(_, _)).Times(numTypes + 1).WillRepeatedly(Return(store::mocks::storeOk()));

        return std::make_unique<IocSync>(indexer, kvdb, store, attempts, DEFAULT_WAIT, DEFAULT_BATCH);
    }

    /// Create IocSync restoring @p state from the store. Set kvdb->exists() first when a type has a hash.
    std::unique_ptr<IocSync> createWithState(const json::Json& state)
    {
        EXPECT_CALL(*store, existsDoc(_)).WillOnce(Return(true));
        EXPECT_CALL(*store, readDoc(_)).WillOnce(Return(store::mocks::storeReadDocResp(state)));
        return std::make_unique<IocSync>(indexer, kvdb, store, DEFAULT_RETRIES, DEFAULT_WAIT, DEFAULT_BATCH);
    }

    /// One cycle that reaches the per-type loop with @p hashes as the remote hashes.
    void expectCycle(const HashMap& hashes)
    {
        EXPECT_CALL(*indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
        EXPECT_CALL(*indexer, existsIocDataIndex()).WillOnce(Return(true));
        EXPECT_CALL(*indexer, getIocTypeHashes(_)).WillOnce(Return(std::optional<HashMap>(hashes)));
    }

    /// Drop the expectations of the cycle that just ran; kvdb->exists() keeps answering @p exists.
    void nextCycle(bool exists = true)
    {
        Mock::VerifyAndClearExpectations(indexer.get());
        Mock::VerifyAndClearExpectations(kvdb.get());
        Mock::VerifyAndClearExpectations(store.get());
        EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(exists));
    }
};

/// Persisted state with @p types, all with the stored hash @p hash.
json::Json stateWith(const std::vector<std::string>& types, std::string_view hash)
{
    json::Json state;
    state.setArray();
    for (const auto& type : types)
    {
        json::Json entry;
        entry.setString(type, "/ioc_type");
        entry.setString(hash, "/last_data_hash");
        entry.setInt64(1700000000, "/last_successful_update");
        state.appendJson(entry);
    }
    return state;
}

/// Records captured at @p level whose message contains @p text.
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

/// The sync of hash_md5, the first of @p numTypes types, was cut short by a stop: one abort INFO holding every text
/// of @p fragments, no WARNING of a failed step, no ERROR, and the type reported FAILED.
void expectOnlyTheAbort(const IocSync& sync,
                        const base::test::LogCapture& capture,
                        const std::vector<std::string>& fragments,
                        std::size_t numTypes = 1)
{
    const std::string_view abortLine {"[IOC::Sync] Synchronization aborted for IOC type 'hash_md5' by the shutdown: "};

    EXPECT_EQ(countRecords(capture, logging::Level::Warn, "[IOC::Sync] Failed to"), 0U);
    EXPECT_TRUE(capture.records(logging::Level::Err).empty());
    EXPECT_EQ(countRecords(capture, logging::Level::Info, abortLine), 1U);
    for (const auto& record : capture.records(logging::Level::Info))
    {
        if (record.message.find(abortLine) == std::string::npos)
        {
            continue;
        }
        for (const auto& fragment : fragments)
        {
            EXPECT_NE(record.message.find(fragment), std::string::npos) << record.message;
        }
    }

    const auto status = sync.getIocStatus();
    ASSERT_EQ(status.size(), numTypes);
    EXPECT_EQ(status[0].status, base::SyncStatus::FAILED);
}

const std::string MD5_DB {ioc::kvdb::details::getDbNameFromType("hash_md5")};

} // namespace

TEST_F(IocSyncStatusTest, InitialStatusAllReady)
{
    // On first setup the hash is empty for every type, so updateIocStatusSnapshot() skips
    // kvdb->exists() and reports available = false.
    auto sync = createFirstSetup();

    auto status = sync->getIocStatus();
    ASSERT_EQ(status.size(), ioc::kvdb::details::getSupportedIocTypes().size());

    for (const auto& s : status)
    {
        EXPECT_EQ(s.status, base::SyncStatus::READY);
        EXPECT_FALSE(s.available);
        EXPECT_TRUE(s.hash.empty());
        EXPECT_EQ(s.lastSuccessfulUpdate, 0U);
    }
}

TEST_F(IocSyncStatusTest, InitialStatusContainsAllIocTypes)
{
    auto sync = createFirstSetup();

    auto status = sync->getIocStatus();
    auto supportedTypes = ioc::kvdb::details::getSupportedIocTypes();

    ASSERT_EQ(status.size(), supportedTypes.size());

    for (std::size_t i = 0; i < supportedTypes.size(); ++i)
    {
        EXPECT_EQ(status[i].type, supportedTypes[i]);
    }
}

// A sync cycle that cannot reach/use the indexer must report FAILED for types without a usable
// version (e.g. first start with no indexer connector), not leave them at the seeded READY.
TEST_F(IocSyncStatusTest, FailedSyncMarksUnsyncedTypesFailed)
{
    auto sync = createFirstSetup(); // 6 types seeded READY, empty hash, unavailable

    // Indexer consumer not ready (e.g. no indexer connector) → the sync cycle aborts in pre-flight.
    EXPECT_CALL(*indexer, isConsumerReadyForSync(_)).WillOnce(Return(false));

    sync->synchronize();

    auto status = sync->getIocStatus();
    ASSERT_EQ(status.size(), ioc::kvdb::details::getSupportedIocTypes().size());
    for (const auto& s : status)
    {
        EXPECT_EQ(s.status, base::SyncStatus::FAILED);
        EXPECT_FALSE(s.available);
    }
}

TEST_F(IocSyncStatusTest, IndexCheckFailureIsRetriedThenFailsTheCycle)
{
    constexpr std::size_t attempts {3};
    auto sync = createFirstSetup(attempts);

    EXPECT_CALL(*indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
    EXPECT_CALL(*indexer, existsIocDataIndex())
        .Times(attempts)
        .WillRepeatedly(Throw(std::runtime_error("No available server")));

    sync->synchronize();

    for (const auto& s : sync->getIocStatus())
    {
        EXPECT_EQ(s.status, base::SyncStatus::FAILED);
    }
}

TEST_F(IocSyncStatusTest, MissingIocIndexIsNotRetried)
{
    auto sync = createFirstSetup(3);

    EXPECT_CALL(*indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
    EXPECT_CALL(*indexer, existsIocDataIndex()).WillOnce(Return(false));

    sync->synchronize();

    for (const auto& s : sync->getIocStatus())
    {
        EXPECT_EQ(s.status, base::SyncStatus::FAILED);
    }
}

// last_successful_update persisted in the store must be restored on load (survives restart).
TEST_F(IocSyncStatusTest, RestoresLastSuccessfulUpdateFromStore)
{
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("hash_md5", "/ioc_type");
    entry.setString("deadbeef", "/last_data_hash");
    entry.setInt64(1700000000, "/last_successful_update");
    state.appendJson(entry);

    EXPECT_CALL(*store, existsDoc(_)).WillOnce(Return(true));
    EXPECT_CALL(*store, readDoc(_)).WillOnce(Return(store::mocks::storeReadDocResp(state)));
    // Hash is non-empty, so availability is checked against the KVDB.
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));

    IocSync sync(indexer, kvdb, store, DEFAULT_RETRIES, DEFAULT_WAIT, DEFAULT_BATCH);

    auto status = sync.getIocStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_EQ(status[0].type, "hash_md5");
    EXPECT_TRUE(status[0].available);
    EXPECT_EQ(status[0].hash, "deadbeef");
    EXPECT_EQ(status[0].lastSuccessfulUpdate, 1700000000U);
}

namespace
{
/// Persisted state with one IOC type that already holds a synced version.
json::Json singleSyncedTypeState()
{
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("hash_md5", "/ioc_type");
    entry.setString("oldhash", "/last_data_hash");
    entry.setInt64(1700000000, "/last_successful_update");
    state.appendJson(entry);
    return state;
}
} // namespace

// A per-type sync that errors must report FAILED (not READY), while the old version stays available.
TEST_F(IocSyncStatusTest, FailedTypeDownloadReportsFailedAndKeepsOldVersion)
{
    EXPECT_CALL(*store, existsDoc(_)).WillOnce(Return(true));
    EXPECT_CALL(*store, readDoc(_)).WillOnce(Return(store::mocks::storeReadDocResp(singleSyncedTypeState())));
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));

    IocSync sync(indexer, kvdb, store, DEFAULT_RETRIES, DEFAULT_WAIT, DEFAULT_BATCH);

    EXPECT_CALL(*indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
    EXPECT_CALL(*indexer, existsIocDataIndex()).WillOnce(Return(true));
    EXPECT_CALL(*indexer, getIocTypeHashes(_))
        .WillOnce(Return(std::optional<std::unordered_map<std::string, std::string>>(
            std::unordered_map<std::string, std::string> {{"hash_md5", "newhash"}})));
    EXPECT_CALL(*kvdb, add(_)).Times(1);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Throw(std::runtime_error("indexer timeout")));
    EXPECT_CALL(*kvdb, remove(_)).Times(1); // temporary database rolled back

    sync.synchronize();

    const auto status = sync.getIocStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_EQ(status[0].status, base::SyncStatus::FAILED);
    EXPECT_TRUE(status[0].available);
    EXPECT_EQ(status[0].hash, "oldhash");
    EXPECT_EQ(status[0].lastSuccessfulUpdate, 1700000000U);
}

// A successful per-type sync reports READY with the new hash and persists the state.
TEST_F(IocSyncStatusTest, SuccessfulTypeSyncReportsReady)
{
    EXPECT_CALL(*store, existsDoc(_)).WillOnce(Return(true));
    EXPECT_CALL(*store, readDoc(_)).WillOnce(Return(store::mocks::storeReadDocResp(singleSyncedTypeState())));
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));

    IocSync sync(indexer, kvdb, store, DEFAULT_RETRIES, DEFAULT_WAIT, DEFAULT_BATCH);

    EXPECT_CALL(*indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
    EXPECT_CALL(*indexer, existsIocDataIndex()).WillOnce(Return(true));
    EXPECT_CALL(*indexer, getIocTypeHashes(_))
        .WillOnce(Return(std::optional<std::unordered_map<std::string, std::string>>(
            std::unordered_map<std::string, std::string> {{"hash_md5", "newhash"}})));
    EXPECT_CALL(*kvdb, add(_)).Times(1);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Return(std::optional<std::size_t>(0)));
    {
        InSequence promotion;
        EXPECT_CALL(*kvdb, isRegistered(_)).WillOnce(Return(true)); // target registered: not added again
        EXPECT_CALL(*kvdb, hotSwap(_, _)).Times(1);
        EXPECT_CALL(*kvdb, isEmpty(_)).WillOnce(Return(false)); // known-empty check after the promotion
    }
    EXPECT_CALL(*store, upsertDoc(_, _)).WillOnce(Return(store::mocks::storeOk()));

    sync.synchronize();

    const auto status = sync.getIocStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_EQ(status[0].status, base::SyncStatus::READY);
    EXPECT_TRUE(status[0].available);
    EXPECT_EQ(status[0].hash, "newhash");
    EXPECT_GT(status[0].lastSuccessfulUpdate, 1700000000U);
}

// A type with no remote hash and no usable version is reported FAILED; nothing is downloaded.
TEST_F(IocSyncStatusTest, MissingRemoteHashForUnsyncedTypeReportsFailed)
{
    auto sync = createFirstSetup();

    EXPECT_CALL(*indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
    EXPECT_CALL(*indexer, existsIocDataIndex()).WillOnce(Return(true));
    EXPECT_CALL(*indexer, getIocTypeHashes(_))
        .WillOnce(Return(std::optional<std::unordered_map<std::string, std::string>>(
            std::unordered_map<std::string, std::string> {})));

    sync->synchronize();

    for (const auto& s : sync->getIocStatus())
    {
        EXPECT_EQ(s.status, base::SyncStatus::FAILED);
        EXPECT_FALSE(s.available);
    }
}

// The stored hash matches the indexer's but the database lost its data: the type is downloaded again.
TEST_F(IocSyncStatusTest, EmptyDatabaseWithSameHashForcesFullResync)
{
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));
    auto sync = createWithState(singleSyncedTypeState());

    expectCycle({{"hash_md5", "oldhash"}});
    EXPECT_CALL(*kvdb, isEmpty(MD5_DB)).WillOnce(Return(true)).WillOnce(Return(false));
    EXPECT_CALL(*kvdb, add(_)).Times(1);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Return(std::optional<std::size_t>(10)));
    EXPECT_CALL(*kvdb, isRegistered(MD5_DB)).WillOnce(Return(true));
    EXPECT_CALL(*kvdb, hotSwap(_, MD5_DB)).Times(1);
    EXPECT_CALL(*store, upsertDoc(_, _)).WillOnce(Return(store::mocks::storeOk()));

    base::test::LogCapture capture;
    sync->synchronize();

    EXPECT_EQ(countRecords(capture,
                           logging::Level::Warn,
                           fmt::format("[IOC::Sync] Database '{}' for IOC type 'hash_md5' exists but holds no IOCs; "
                                       "forcing a full resync",
                                       MD5_DB)),
              1U);
    // The WARNING replaces the INFO of an ordinary change
    EXPECT_EQ(countRecords(capture, logging::Level::Info, "Changes detected"), 0U);
    EXPECT_EQ(sync->getIocStatus()[0].status, base::SyncStatus::READY);
}

// A type promoted empty is not downloaded again while its hash stays the same, and nothing is logged.
TEST_F(IocSyncStatusTest, LegitimatelyEmptyTypeIsNotDownloadedAgain)
{
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));
    auto sync = createWithState(singleSyncedTypeState());

    // Cycle 1: the new hash is promoted with an empty database
    expectCycle({{"hash_md5", "emptyhash"}});
    EXPECT_CALL(*kvdb, add(_)).Times(1);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Return(std::optional<std::size_t>(0)));
    EXPECT_CALL(*kvdb, isRegistered(MD5_DB)).WillOnce(Return(true));
    EXPECT_CALL(*kvdb, hotSwap(_, MD5_DB)).Times(1);
    EXPECT_CALL(*kvdb, isEmpty(MD5_DB)).WillOnce(Return(true));
    EXPECT_CALL(*store, upsertDoc(_, _)).WillOnce(Return(store::mocks::storeOk()));
    sync->synchronize();

    // Cycle 2: same hash, still empty
    nextCycle();
    expectCycle({{"hash_md5", "emptyhash"}});
    EXPECT_CALL(*kvdb, isEmpty(MD5_DB)).WillOnce(Return(true));
    EXPECT_CALL(*kvdb, add(_)).Times(0);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).Times(0);

    base::test::LogCapture capture;
    sync->synchronize();

    EXPECT_TRUE(capture.records(logging::Level::Warn).empty());
    EXPECT_EQ(sync->getIocStatus()[0].status, base::SyncStatus::READY);
}

// Once the type gets data the known-empty hash is cleared: losing that data later forces a download again.
TEST_F(IocSyncStatusTest, KnownEmptyIsClearedWhenTheTypeGetsData)
{
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));
    auto sync = createWithState(singleSyncedTypeState());

    // 1) Hash H promoted with an empty database
    expectCycle({{"hash_md5", "H"}});
    EXPECT_CALL(*kvdb, add(_)).Times(1);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Return(std::optional<std::size_t>(0)));
    EXPECT_CALL(*kvdb, isRegistered(MD5_DB)).WillOnce(Return(true));
    EXPECT_CALL(*kvdb, hotSwap(_, MD5_DB)).Times(1);
    EXPECT_CALL(*kvdb, isEmpty(MD5_DB)).WillOnce(Return(true));
    EXPECT_CALL(*store, upsertDoc(_, _)).WillOnce(Return(store::mocks::storeOk()));
    sync->synchronize();

    // 2) The database is gone: reloaded with H, now with data
    nextCycle(false);
    expectCycle({{"hash_md5", "H"}});
    EXPECT_CALL(*kvdb, add(_)).Times(1);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Return(std::optional<std::size_t>(5)));
    EXPECT_CALL(*kvdb, isRegistered(MD5_DB)).WillOnce(Return(true));
    EXPECT_CALL(*kvdb, hotSwap(_, MD5_DB)).Times(1);
    EXPECT_CALL(*kvdb, isEmpty(MD5_DB)).WillOnce(Return(false));
    EXPECT_CALL(*store, upsertDoc(_, _)).WillOnce(Return(store::mocks::storeOk()));
    sync->synchronize();

    // 3) Same hash H, but the database is empty again: it is downloaded again
    nextCycle();
    expectCycle({{"hash_md5", "H"}});
    EXPECT_CALL(*kvdb, isEmpty(MD5_DB)).WillOnce(Return(true)).WillOnce(Return(false));
    EXPECT_CALL(*kvdb, add(_)).Times(1);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Return(std::optional<std::size_t>(5)));
    EXPECT_CALL(*kvdb, isRegistered(MD5_DB)).WillOnce(Return(true));
    EXPECT_CALL(*kvdb, hotSwap(_, MD5_DB)).Times(1);
    EXPECT_CALL(*store, upsertDoc(_, _)).WillOnce(Return(store::mocks::storeOk()));
    sync->synchronize();
}

// A forced resync of an empty database that fails keeps the stored hash, so the type stays available.
TEST_F(IocSyncStatusTest, ForcedResyncFailureKeepsHashAndAvailability)
{
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));
    auto sync = createWithState(singleSyncedTypeState());

    expectCycle({{"hash_md5", "oldhash"}});
    EXPECT_CALL(*kvdb, isEmpty(MD5_DB)).WillOnce(Return(true));
    EXPECT_CALL(*kvdb, add(_)).Times(1);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Throw(std::runtime_error("indexer timeout")));
    EXPECT_CALL(*kvdb, remove(_)).Times(1);

    sync->synchronize();

    const auto status = sync->getIocStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_EQ(status[0].status, base::SyncStatus::FAILED);
    EXPECT_TRUE(status[0].available);
    EXPECT_EQ(status[0].hash, "oldhash");
}

// Five failed downloads of a type with no version: WARNING, WARNING, ERROR, WARNING, WARNING.
TEST_F(IocSyncStatusTest, ThirdConsecutiveFailureLogsOneError)
{
    auto sync = createWithState(stateWith({"hash_md5"}, ""));

    for (int cycle = 1; cycle <= 5; ++cycle)
    {
        nextCycle();
        expectCycle({{"hash_md5", "newhash"}});
        EXPECT_CALL(*kvdb, add(_)).Times(1);
        EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Throw(std::runtime_error("indexer timeout")));
        EXPECT_CALL(*kvdb, remove(_)).Times(1);

        base::test::LogCapture capture;
        sync->synchronize();

        const auto warnings =
            countRecords(capture, logging::Level::Warn, "[IOC::Sync] Failed to download IOCs for type 'hash_md5'");
        const auto errors = countRecords(capture,
                                         logging::Level::Err,
                                         "[IOC::Sync] IOC type 'hash_md5' failed to synchronize 3 times in a row; IOC "
                                         "detection for it uses no data: ");
        EXPECT_EQ(warnings, cycle == 3 ? 0U : 1U) << "cycle " << cycle;
        EXPECT_EQ(errors, cycle == 3 ? 1U : 0U) << "cycle " << cycle;
        EXPECT_EQ(capture.records(logging::Level::Err).size(), errors) << "cycle " << cycle;
    }
}

// A stop that lands on what would have been the third failure of a streak is an abort: no ERROR, nothing counted.
TEST_F(IocSyncStatusTest, StopOnTheThirdFailureLogsOnlyTheAbort)
{
    auto sync = createWithState(stateWith({"hash_md5"}, ""));

    for (int cycle = 1; cycle <= 2; ++cycle)
    {
        nextCycle();
        expectCycle({{"hash_md5", "newhash"}});
        EXPECT_CALL(*kvdb, add(_)).Times(1);
        EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Throw(std::runtime_error("indexer timeout")));
        EXPECT_CALL(*kvdb, remove(_)).Times(1);
        sync->synchronize();
    }
    ASSERT_EQ(sync->consecutiveFailures("hash_md5"), 2U);

    nextCycle();
    expectCycle({{"hash_md5", "newhash"}});
    EXPECT_CALL(*kvdb, add(_)).Times(1);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _))
        .WillOnce(
            [&sync](auto&&...) -> std::optional<std::size_t>
            {
                sync->requestShutdown();
                throw std::runtime_error("indexer connector shutting down");
            });
    EXPECT_CALL(*kvdb, remove(_)).Times(1);

    base::test::LogCapture capture;
    sync->synchronize();

    expectOnlyTheAbort(*sync, capture, {"': indexer connector shutting down"});
    EXPECT_EQ(sync->consecutiveFailures("hash_md5"), 2U);
}

// A type that holds a version and whose database still exists keeps using it: the ERROR says so.
TEST_F(IocSyncStatusTest, EscalationNamesThePreviousVersion)
{
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));
    auto sync = createWithState(singleSyncedTypeState());

    base::test::LogCapture capture;
    for (int cycle = 1; cycle <= 3; ++cycle)
    {
        nextCycle();
        expectCycle({{"hash_md5", "newhash"}});
        EXPECT_CALL(*kvdb, add(_)).Times(1);
        EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _)).WillOnce(Throw(std::runtime_error("indexer timeout")));
        EXPECT_CALL(*kvdb, remove(_)).Times(1);
        if (cycle == 3)
        {
            EXPECT_CALL(*kvdb, isEmpty(MD5_DB)).WillOnce(Return(false)); // the previous version holds IOCs
        }
        sync->synchronize();
    }

    const auto errors = capture.records(logging::Level::Err);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].message.find("IOC type 'hash_md5' failed to synchronize 3 times in a row; IOC detection for "
                                     "it uses the previous version: "),
              std::string::npos)
        << errors[0].message;
}

namespace
{
/// Three failed downloads of hash_md5, stored at "oldhash"; @p atEscalation adds the mock calls of the third one.
void failThreeDownloads(IocSyncStatusTest& test,
                        IocSync& sync,
                        bool exists,
                        const std::function<void()>& atEscalation = {});
} // namespace

// The ERROR names the previous version only if the database still holds IOCs: an empty one gives no data.
TEST_F(IocSyncStatusTest, EscalationSaysNoDataWhenTheDatabaseIsEmpty)
{
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));
    auto sync = createWithState(singleSyncedTypeState());

    base::test::LogCapture capture;
    failThreeDownloads(*this, *sync, true, [this]() { EXPECT_CALL(*kvdb, isEmpty(MD5_DB)).WillOnce(Return(true)); });

    const auto errors = capture.records(logging::Level::Err);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].message.find("IOC detection for it uses no data: "), std::string::npos) << errors[0].message;
}

// An emptiness check that fails proves no data is served: the ERROR says no data.
TEST_F(IocSyncStatusTest, EscalationSaysNoDataWhenTheEmptinessCheckThrows)
{
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));
    auto sync = createWithState(singleSyncedTypeState());

    base::test::LogCapture capture;
    failThreeDownloads(*this,
                       *sync,
                       true,
                       [this]()
                       { EXPECT_CALL(*kvdb, isEmpty(MD5_DB)).WillOnce(Throw(std::runtime_error("RocksDB error"))); });

    const auto errors = capture.records(logging::Level::Err);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].message.find("IOC detection for it uses no data: "), std::string::npos) << errors[0].message;
}

// A stored hash whose database is gone serves nothing: the ERROR says no data (StrictMock: isEmpty is not asked).
TEST_F(IocSyncStatusTest, EscalationSaysNoDataWhenTheDatabaseIsGone)
{
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(false));
    auto sync = createWithState(singleSyncedTypeState());

    base::test::LogCapture capture;
    failThreeDownloads(*this, *sync, false);

    const auto errors = capture.records(logging::Level::Err);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].message.find("IOC detection for it uses no data: "), std::string::npos) << errors[0].message;
}

// A cycle that fails before the types keeps its WARNING and adds, once, one ERROR naming every type.
TEST_F(IocSyncStatusTest, CycleFailureLogsOneErrorNamingEveryType)
{
    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));
    auto sync = createWithState(stateWith({"hash_md5", "url_domain"}, "oldhash"));

    for (int cycle = 1; cycle <= 4; ++cycle)
    {
        nextCycle();
        EXPECT_CALL(*indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
        EXPECT_CALL(*indexer, existsIocDataIndex()).WillOnce(Return(false));

        base::test::LogCapture capture;
        sync->synchronize();

        EXPECT_EQ(countRecords(capture,
                               logging::Level::Warn,
                               "[IOC::Sync] Remote IOC data index does not exist; skipping sync cycle"),
                  1U)
            << "cycle " << cycle;
        const auto errors = capture.records(logging::Level::Err);
        if (cycle != 3)
        {
            EXPECT_TRUE(errors.empty()) << "cycle " << cycle;
            continue;
        }
        ASSERT_EQ(errors.size(), 1U);
        EXPECT_NE(errors[0].message.find("[IOC::Sync] IOC types "), std::string::npos) << errors[0].message;
        EXPECT_NE(errors[0].message.find("'hash_md5'"), std::string::npos) << errors[0].message;
        EXPECT_NE(errors[0].message.find("'url_domain'"), std::string::npos) << errors[0].message;
        EXPECT_NE(
            errors[0].message.find("failed to synchronize 3 times in a row: remote IOC data index does not exist"),
            std::string::npos)
            << errors[0].message;
    }
}

namespace
{

/// What a cause row can touch in its cycle.
struct CauseContext
{
    StrictMock<wiconnector::mocks::MockWIndexerConnector>& indexer;
    StrictMock<ioc::kvdb::MockKVDBManager>& kvdb;
    StrictMock<store::mocks::MockStore>& store;
    IocSync& sync;
    const HashMap& hashes; ///< Remote hashes of the cause cycle
};

/// One cycle reaching the types with the row's remote hashes.
void expectTypesReached(CauseContext& c)
{
    EXPECT_CALL(c.indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
    EXPECT_CALL(c.indexer, existsIocDataIndex()).WillOnce(Return(true));
    EXPECT_CALL(c.indexer, getIocTypeHashes(_)).WillOnce(Return(std::optional<HashMap>(c.hashes)));
}

/// A download of the temporary database that delivers @p docs.
void expectDownload(CauseContext& c, std::optional<std::size_t> docs)
{
    EXPECT_CALL(c.kvdb, add(StartsWith("iocsync_"))).Times(1);
    EXPECT_CALL(c.indexer, streamIocsByType(_, _, _, _)).WillOnce(Return(docs));
}

struct EscalationCase
{
    std::string name;                         ///< Row name (test name suffix)
    std::string initialHash;                  ///< Stored hash of every type
    HashMap preconditionHashes;               ///< Remote hashes of the cycle that fails once
    HashMap causeHashes;                      ///< Remote hashes of the cause cycle
    std::size_t numTypes;                     ///< Types in the state: hash_md5 (and url_domain)
    std::function<void(CauseContext&)> cause; ///< Mock actions of the cause cycle
    std::size_t expectedCount;                ///< 2 counts, 1 does not count, 0 resets
    std::string causeWarning {};              ///< Counting rows: the WARNING the cause logs until the ERROR replaces it
    std::function<void(IocSync&, const base::test::LogCapture&)> extraCheck {};
};

void PrintTo(const EscalationCase& c, std::ostream* os)
{
    *os << c.name;
}

/// Extra check of the rows that stop the manager inside the step that then fails.
std::function<void(IocSync&, const base::test::LogCapture&)> abortedByTheShutdown(std::vector<std::string> fragments)
{
    return [fragments = std::move(fragments)](IocSync& sync, const base::test::LogCapture& capture)
    {
        expectOnlyTheAbort(sync, capture, fragments);
    };
}

class IocSyncEscalationTest
    : public IocSyncStatusTest
    , public WithParamInterface<EscalationCase>
{
};

const HashMap ONE_REMOTE_1 {{"hash_md5", "remote-1"}};
const HashMap ONE_REMOTE_2 {{"hash_md5", "remote-2"}};
const HashMap TWO_REMOTE_1 {{"hash_md5", "remote-1"}, {"url_domain", "remote-1"}};
const HashMap TWO_REMOTE_2 {{"hash_md5", "remote-2"}, {"url_domain", "remote-2"}};

} // namespace

TEST_P(IocSyncEscalationTest, CountByCause)
{
    const auto& param = GetParam();
    std::vector<std::string> types {"hash_md5", "url_domain"};
    types.resize(param.numTypes);

    EXPECT_CALL(*kvdb, exists(_)).WillRepeatedly(Return(true));
    auto sync = createWithState(stateWith(types, param.initialHash));

    // Precondition: one failed download of every type
    expectCycle(param.preconditionHashes);
    EXPECT_CALL(*kvdb, add(_)).Times(param.numTypes);
    EXPECT_CALL(*indexer, streamIocsByType(_, _, _, _))
        .Times(param.numTypes)
        .WillRepeatedly(Throw(std::runtime_error("indexer timeout")));
    EXPECT_CALL(*kvdb, remove(_)).Times(param.numTypes);
    sync->synchronize();
    for (const auto& type : types)
    {
        ASSERT_EQ(sync->consecutiveFailures(type), 1U) << type;
    }

    // One cycle with the cause
    nextCycle();
    CauseContext context {*indexer, *kvdb, *store, *sync, param.causeHashes};
    param.cause(context);

    base::test::LogCapture capture;
    sync->synchronize();

    for (const auto& type : types)
    {
        EXPECT_EQ(sync->consecutiveFailures(type), param.expectedCount) << type;
    }
    if (param.extraCheck)
    {
        param.extraCheck(*sync, capture);
    }
    if (param.causeWarning.empty())
    {
        return;
    }

    // Counting rows: the second failure logs the cause's WARNING and no ERROR; the third logs the ERROR instead of
    // the WARNING (per type) or besides the cycle's WARNING (whole cycle), once
    const bool cycleCause = param.numTypes > 1;
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, param.causeWarning), 1U);
    EXPECT_TRUE(capture.records(logging::Level::Err).empty());

    nextCycle();
    EXPECT_CALL(*kvdb, isEmpty(_)).Times(AnyNumber()).WillRepeatedly(Return(false)); // previous version holds IOCs
    param.cause(context);
    capture.clear();
    sync->synchronize();

    for (const auto& type : types)
    {
        EXPECT_EQ(sync->consecutiveFailures(type), 3U) << type;
    }
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, param.causeWarning), cycleCause ? 1U : 0U);
    const auto errors = capture.records(logging::Level::Err);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].message.find(cycleCause ? "[IOC::Sync] IOC types 'hash_md5', 'url_domain' failed to "
                                                  "synchronize 3 times in a row: "
                                                : "[IOC::Sync] IOC type 'hash_md5' failed to synchronize 3 times "
                                                  "in a row; IOC detection for it uses "),
              std::string::npos)
        << errors[0].message;
}

INSTANTIATE_TEST_SUITE_P(
    ByCause,
    IocSyncEscalationTest,
    Values(
        // Counts
        EscalationCase {"DownloadThrows",
                        "oldhash",
                        ONE_REMOTE_1,
                        ONE_REMOTE_2,
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            EXPECT_CALL(c.kvdb, add(_)).Times(1);
                            EXPECT_CALL(c.indexer, streamIocsByType(_, _, _, _))
                                .WillOnce(Throw(std::runtime_error("indexer timeout")));
                            EXPECT_CALL(c.kvdb, remove(_)).Times(1);
                        },
                        2,
                        "[IOC::Sync] Failed to download IOCs for type 'hash_md5'"},
        EscalationCase {"EnsureTargetThrows",
                        "oldhash",
                        ONE_REMOTE_1,
                        ONE_REMOTE_2,
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            expectDownload(c, 3);
                            EXPECT_CALL(c.kvdb, isRegistered(MD5_DB)).WillOnce(Return(false));
                            EXPECT_CALL(c.kvdb, add(MD5_DB)).WillOnce(Throw(std::runtime_error("disk full")));
                            EXPECT_CALL(c.kvdb, remove(StartsWith("iocsync_"))).Times(1);
                        },
                        2,
                        "[IOC::Sync] Failed to ensure target database for IOC type 'hash_md5'"},
        EscalationCase {"HotSwapThrows",
                        "oldhash",
                        ONE_REMOTE_1,
                        ONE_REMOTE_2,
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            expectDownload(c, 3);
                            EXPECT_CALL(c.kvdb, isRegistered(MD5_DB)).WillOnce(Return(true));
                            EXPECT_CALL(c.kvdb, hotSwap(_, MD5_DB)).WillOnce(Throw(std::runtime_error("swap failed")));
                            EXPECT_CALL(c.kvdb, remove(StartsWith("iocsync_"))).Times(1);
                        },
                        2,
                        "[IOC::Sync] Failed to hot-swap database for IOC type 'hash_md5'"},
        EscalationCase {"MissingHashOfASyncedType",
                        "oldhash",
                        ONE_REMOTE_1,
                        {},
                        1,
                        [](CauseContext& c) { expectTypesReached(c); },
                        2,
                        "[IOC::Sync] Hash not found for IOC type 'hash_md5'"},
        EscalationCase {
            "EmptinessCheckThrowsOnSameHash",
            "oldhash",
            ONE_REMOTE_1,
            {{"hash_md5", "oldhash"}},
            1,
            [](CauseContext& c)
            {
                expectTypesReached(c);
                EXPECT_CALL(c.kvdb, isEmpty(MD5_DB)).WillRepeatedly(Throw(std::runtime_error("RocksDB error")));
            },
            2,
            "[IOC::Sync] Failed to synchronize database for IOC type 'hash_md5'"},
        EscalationCase {"IocIndexMissing",
                        "oldhash",
                        TWO_REMOTE_1,
                        TWO_REMOTE_2,
                        2,
                        [](CauseContext& c)
                        {
                            EXPECT_CALL(c.indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
                            EXPECT_CALL(c.indexer, existsIocDataIndex()).WillOnce(Return(false));
                        },
                        2,
                        "[IOC::Sync] Remote IOC data index does not exist"},
        EscalationCase {
            "HashReadThrows",
            "oldhash",
            TWO_REMOTE_1,
            TWO_REMOTE_2,
            2,
            [](CauseContext& c)
            {
                EXPECT_CALL(c.indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
                EXPECT_CALL(c.indexer, existsIocDataIndex()).WillOnce(Return(true));
                EXPECT_CALL(c.indexer, getIocTypeHashes(_)).WillOnce(Throw(std::runtime_error("No available server")));
            },
            2,
            "[IOC::Sync] Synchronization cycle failed"},
        // Does not count
        EscalationCase {"ConsumerNotReady",
                        "oldhash",
                        TWO_REMOTE_1,
                        TWO_REMOTE_2,
                        2,
                        [](CauseContext& c)
                        { EXPECT_CALL(c.indexer, isConsumerReadyForSync(_)).WillOnce(Return(false)); },
                        1},
        EscalationCase {"HashesNotReady",
                        "oldhash",
                        TWO_REMOTE_1,
                        TWO_REMOTE_2,
                        2,
                        [](CauseContext& c)
                        {
                            EXPECT_CALL(c.indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
                            EXPECT_CALL(c.indexer, existsIocDataIndex()).WillOnce(Return(true));
                            EXPECT_CALL(c.indexer, getIocTypeHashes(_)).WillOnce(Return(std::nullopt));
                        },
                        1},
        EscalationCase {"ConsumerNotReadyDuringDownload",
                        "oldhash",
                        ONE_REMOTE_1,
                        ONE_REMOTE_2,
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            expectDownload(c, std::nullopt);
                            EXPECT_CALL(c.kvdb, remove(StartsWith("iocsync_"))).Times(1);
                        },
                        1},
        EscalationCase {"StopDuringDownload",
                        "oldhash",
                        ONE_REMOTE_1,
                        ONE_REMOTE_2,
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            EXPECT_CALL(c.kvdb, add(StartsWith("iocsync_"))).Times(1);
                            EXPECT_CALL(c.indexer, streamIocsByType(_, _, _, _))
                                .WillOnce(
                                    [&sync = c.sync](auto&&...) -> std::optional<std::size_t>
                                    {
                                        sync.requestShutdown();
                                        throw std::runtime_error("indexer connector shutting down");
                                    });
                            EXPECT_CALL(c.kvdb, remove(StartsWith("iocsync_"))).Times(1);
                        },
                        1,
                        "",
                        abortedByTheShutdown({"by the shutdown: Failed to download IOCs to database 'iocsync_hash_md5_",
                                              "': indexer connector shutting down"})},
        EscalationCase {
            "StopDuringDownloadOfTheFirstType",
            "oldhash",
            TWO_REMOTE_1,
            TWO_REMOTE_2,
            2,
            [](CauseContext& c)
            {
                // One download: the strict mocks refuse a second one for the type that follows
                expectTypesReached(c);
                EXPECT_CALL(c.kvdb, add(StartsWith("iocsync_hash_md5_"))).Times(1);
                EXPECT_CALL(c.indexer, streamIocsByType(_, _, _, _))
                    .WillOnce(
                        [&sync = c.sync](auto&&...) -> std::optional<std::size_t>
                        {
                            sync.requestShutdown();
                            throw std::runtime_error("indexer connector shutting down");
                        });
                EXPECT_CALL(c.kvdb, remove(StartsWith("iocsync_hash_md5_"))).Times(1);
            },
            1,
            "",
            [](IocSync& sync, const base::test::LogCapture& capture)
            {
                expectOnlyTheAbort(sync, capture, {"': indexer connector shutting down"}, 2);

                // The cycle ends at the next type, after the abort of the one in flight
                const std::string_view cycleAbort {"[IOC::Sync] Synchronization aborted during IOC type iteration"};
                EXPECT_EQ(countRecords(capture, logging::Level::Info, cycleAbort), 1U);
                std::optional<std::size_t> typeAbortAt;
                std::optional<std::size_t> cycleAbortAt;
                const auto records = capture.records();
                for (std::size_t i = 0; i < records.size(); ++i)
                {
                    const auto& message = records[i].message;
                    EXPECT_EQ(message.find("'url_domain'"), std::string::npos) << message;
                    if (message.find("aborted for IOC type 'hash_md5' by the shutdown") != std::string::npos)
                    {
                        typeAbortAt = i;
                    }
                    else if (message.find(cycleAbort) != std::string::npos)
                    {
                        cycleAbortAt = i;
                    }
                }
                ASSERT_TRUE(typeAbortAt.has_value());
                ASSERT_TRUE(cycleAbortAt.has_value());
                EXPECT_LT(*typeAbortAt, *cycleAbortAt);
            }},
        EscalationCase {"StopDuringEnsureTarget",
                        "oldhash",
                        ONE_REMOTE_1,
                        ONE_REMOTE_2,
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            expectDownload(c, 3);
                            EXPECT_CALL(c.kvdb, isRegistered(MD5_DB)).WillOnce(Return(false));
                            EXPECT_CALL(c.kvdb, add(MD5_DB))
                                .WillOnce(
                                    [&sync = c.sync](auto&&...)
                                    {
                                        sync.requestShutdown();
                                        throw std::runtime_error("disk full");
                                    });
                            EXPECT_CALL(c.kvdb, remove(StartsWith("iocsync_"))).Times(1);
                        },
                        1,
                        "",
                        abortedByTheShutdown({"by the shutdown: Failed to ensure target database '", "': disk full"})},
        EscalationCase {"StopDuringHotSwap",
                        "oldhash",
                        ONE_REMOTE_1,
                        ONE_REMOTE_2,
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            expectDownload(c, 3);
                            EXPECT_CALL(c.kvdb, isRegistered(MD5_DB)).WillOnce(Return(true));
                            EXPECT_CALL(c.kvdb, hotSwap(_, MD5_DB))
                                .WillOnce(
                                    [&sync = c.sync](auto&&...)
                                    {
                                        sync.requestShutdown();
                                        throw std::runtime_error("swap failed");
                                    });
                            EXPECT_CALL(c.kvdb, remove(StartsWith("iocsync_"))).Times(1);
                        },
                        1,
                        "",
                        abortedByTheShutdown({"by the shutdown: swap failed"})},
        EscalationCase {"StopDuringEmptinessCheck",
                        "oldhash",
                        ONE_REMOTE_1,
                        {{"hash_md5", "oldhash"}},
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            EXPECT_CALL(c.kvdb, isEmpty(MD5_DB))
                                .WillOnce(
                                    [&sync = c.sync](auto&&...) -> bool
                                    {
                                        sync.requestShutdown();
                                        throw std::runtime_error("RocksDB error");
                                    });
                        },
                        1,
                        "",
                        abortedByTheShutdown({"by the shutdown: RocksDB error"})},
        EscalationCase {"StopDuringIocIndexCheck",
                        "oldhash",
                        TWO_REMOTE_1,
                        TWO_REMOTE_2,
                        2,
                        [](CauseContext& c)
                        {
                            EXPECT_CALL(c.indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
                            EXPECT_CALL(c.indexer, existsIocDataIndex())
                                .WillOnce(
                                    [&sync = c.sync]()
                                    {
                                        sync.requestShutdown();
                                        return false;
                                    });
                        },
                        1},
        EscalationCase {"StopDuringHashRead",
                        "oldhash",
                        TWO_REMOTE_1,
                        TWO_REMOTE_2,
                        2,
                        [](CauseContext& c)
                        {
                            EXPECT_CALL(c.indexer, isConsumerReadyForSync(_)).WillOnce(Return(true));
                            EXPECT_CALL(c.indexer, existsIocDataIndex()).WillOnce(Return(true));
                            EXPECT_CALL(c.indexer, getIocTypeHashes(_))
                                .WillOnce(
                                    [&sync = c.sync](auto&&...) -> std::optional<HashMap>
                                    {
                                        sync.requestShutdown();
                                        throw std::runtime_error("indexer connector shutting down");
                                    });
                        },
                        1},
        EscalationCase {
            "MissingHashOfANewType", "", ONE_REMOTE_1, {}, 1, [](CauseContext& c) { expectTypesReached(c); }, 1},
        // Resets
        EscalationCase {"Updated",
                        "oldhash",
                        ONE_REMOTE_1,
                        ONE_REMOTE_2,
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            expectDownload(c, 3);
                            EXPECT_CALL(c.kvdb, isRegistered(MD5_DB)).WillOnce(Return(true));
                            EXPECT_CALL(c.kvdb, hotSwap(_, MD5_DB)).Times(1);
                            EXPECT_CALL(c.kvdb, isEmpty(MD5_DB)).WillOnce(Return(false));
                            EXPECT_CALL(c.store, upsertDoc(_, _)).WillOnce(Return(store::mocks::storeOk()));
                        },
                        0},
        EscalationCase {"Unchanged",
                        "oldhash",
                        ONE_REMOTE_1,
                        {{"hash_md5", "oldhash"}},
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            EXPECT_CALL(c.kvdb, isEmpty(MD5_DB)).WillOnce(Return(false));
                        },
                        0},
        EscalationCase {"EmptinessCheckThrowsAfterPromotion",
                        "oldhash",
                        ONE_REMOTE_1,
                        ONE_REMOTE_2,
                        1,
                        [](CauseContext& c)
                        {
                            expectTypesReached(c);
                            expectDownload(c, 3);
                            EXPECT_CALL(c.kvdb, isRegistered(MD5_DB)).WillOnce(Return(true));
                            EXPECT_CALL(c.kvdb, hotSwap(_, MD5_DB)).Times(1);
                            EXPECT_CALL(c.kvdb, isEmpty(MD5_DB)).WillOnce(Throw(std::runtime_error("RocksDB error")));
                            EXPECT_CALL(c.store, upsertDoc(_, _)).WillOnce(Return(store::mocks::storeOk()));
                        },
                        0,
                        "",
                        [](IocSync& sync, const base::test::LogCapture& capture)
                        {
                            EXPECT_EQ(countRecords(capture,
                                                   logging::Level::Warn,
                                                   "[IOC::Sync] Could not check whether IOC type 'hash_md5' is empty: "
                                                   "RocksDB error"),
                                      1U);
                            const auto status = sync.getIocStatus();
                            ASSERT_EQ(status.size(), 1U);
                            EXPECT_EQ(status[0].status, base::SyncStatus::READY);
                            EXPECT_EQ(status[0].hash, "remote-2");
                        }}),
    [](const TestParamInfo<EscalationCase>& info) { return info.param.name; });

namespace
{
void failThreeDownloads(IocSyncStatusTest& test, IocSync& sync, bool exists, const std::function<void()>& atEscalation)
{
    for (int cycle = 1; cycle <= 3; ++cycle)
    {
        test.nextCycle(exists);
        test.expectCycle({{"hash_md5", "newhash"}});
        EXPECT_CALL(*test.kvdb, add(_)).Times(1);
        EXPECT_CALL(*test.indexer, streamIocsByType(_, _, _, _)).WillOnce(Throw(std::runtime_error("indexer timeout")));
        EXPECT_CALL(*test.kvdb, remove(_)).Times(1);
        if (cycle == 3 && atEscalation)
        {
            atEscalation();
        }
        sync.synchronize();
    }
}
} // namespace
