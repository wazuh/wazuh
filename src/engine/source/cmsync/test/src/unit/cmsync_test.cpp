// SPDX-License-Identifier: AGPL-3.0-or-later
#include <memory>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <base/json.hpp>
#include <base/syncStatus.hpp>
#include <cmcrud/mockcmcrud.hpp>
#include <cmsync/cmsync.hpp>
#include <router/mockRouter.hpp>
#include <store/mockStore.hpp>
#include <wiconnector/mockswindexerconnector.hpp>

#include "captureLogs.hpp"

namespace
{

constexpr std::string_view STORE_ORIGIN_STANDARD = "standard";
constexpr std::string_view STORE_ORIGIN_CUSTOM = "custom";
const base::Name STORE_NAME_CMSYNC {"cmsync/status/0"};
constexpr size_t DEFAULT_ATTEMPTS = 3U;
constexpr size_t DEFAULT_WAIT_SECONDS = 5U;

constexpr std::string_view STANDARD_CONSUMER_ID = "beta-2-ruleset-5_public-ruleset-5";

json::Json createStoredState()
{
    json::Json state {};
    state.setArray();

    json::Json standard {};
    standard.setString(std::string(STORE_ORIGIN_STANDARD), "/origin_space");
    standard.setString("stored_standard_ns", "/namespace_id");
    standard.setString(std::string(STANDARD_CONSUMER_ID), "/consumer_id");
    state.appendJson(standard);

    json::Json custom {};
    custom.setString(std::string(STORE_ORIGIN_CUSTOM), "/origin_space");
    custom.setString("stored_custom_ns", "/namespace_id");
    state.appendJson(custom);

    return state;
}

json::Json createStoredStateWithNs(const std::string& space, const std::string& nsId)
{
    json::Json state {};
    state.setArray();

    json::Json entry {};
    entry.setString(space, "/origin_space");
    entry.setString(nsId, "/namespace_id");
    if (space == STORE_ORIGIN_STANDARD)
    {
        entry.setString(std::string(STANDARD_CONSUMER_ID), "/consumer_id");
    }
    state.appendJson(entry);

    return state;
}

void expectStateDocHasSpaces(const store::Doc& doc, const std::vector<std::string>& expectedSpaces)
{
    const auto config = doc.getArray();
    ASSERT_TRUE(config.has_value());
    ASSERT_EQ(config->size(), expectedSpaces.size());

    for (size_t i = 0; i < expectedSpaces.size(); ++i)
    {
        std::string origin;
        std::string nsId;
        ASSERT_EQ(json::RetGet::Success, config->at(i).getString(origin, "/origin_space"));
        ASSERT_EQ(json::RetGet::Success, config->at(i).getString(nsId, "/namespace_id"));
        EXPECT_EQ(origin, expectedSpaces.at(i));
        EXPECT_FALSE(nsId.empty());
    }
}

// Namespace id that a dumped state document holds for its first space
std::string storedNamespaceId(const store::Doc& doc)
{
    std::string nsId;
    const auto config = doc.getArray();
    if (config.has_value() && !config->empty())
    {
        config->at(0).getString(nsId, "/namespace_id");
    }
    return nsId;
}

router::prod::Entry makeRouterEntry(const std::string& name,
                                    const std::string& nsId,
                                    std::size_t priority,
                                    router::env::State state,
                                    const std::string& hash)
{
    router::prod::EntryPost post(name, cm::store::NamespaceId(nsId), priority);
    router::prod::Entry entry(post);
    entry.status(state);
    entry.hash(hash);
    return entry;
}

class CMSyncConstructorTest : public ::testing::Test
{
protected:
    std::shared_ptr<::testing::StrictMock<wiconnector::mocks::MockWIndexerConnector>> indexer {
        std::make_shared<::testing::StrictMock<wiconnector::mocks::MockWIndexerConnector>>()};
    std::shared_ptr<::testing::StrictMock<cm::crud::MockCrudService>> crud {
        std::make_shared<::testing::StrictMock<cm::crud::MockCrudService>>()};
    std::shared_ptr<::testing::StrictMock<store::mocks::MockStore>> store {
        std::make_shared<::testing::StrictMock<store::mocks::MockStore>>()};
    std::shared_ptr<::testing::StrictMock<router::mocks::MockRouterAPI>> router {
        std::make_shared<::testing::StrictMock<router::mocks::MockRouterAPI>>()};

    void SetUp() override { logging::testInit(); }
};

class CMSyncSynchronizeTest : public ::testing::Test
{
protected:
    std::shared_ptr<::testing::StrictMock<wiconnector::mocks::MockWIndexerConnector>> indexer {
        std::make_shared<::testing::StrictMock<wiconnector::mocks::MockWIndexerConnector>>()};
    std::shared_ptr<::testing::StrictMock<cm::crud::MockCrudService>> crud {
        std::make_shared<::testing::StrictMock<cm::crud::MockCrudService>>()};
    std::shared_ptr<::testing::StrictMock<store::mocks::MockStore>> store {
        std::make_shared<::testing::StrictMock<store::mocks::MockStore>>()};
    std::shared_ptr<::testing::StrictMock<router::mocks::MockRouterAPI>> router {
        std::make_shared<::testing::StrictMock<router::mocks::MockRouterAPI>>()};

    std::unique_ptr<cm::sync::CMSync> createSyncWithState(const json::Json& state)
    {
        EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
        EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC))
            .WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));
        // Constructor calls updateSpacesStatusSnapshot which queries the router
        EXPECT_CALL(*router, existsEntry(::testing::_)).WillRepeatedly(::testing::Return(false));

        return std::make_unique<cm::sync::CMSync>(indexer, crud, store, router, DEFAULT_ATTEMPTS, DEFAULT_WAIT_SECONDS);
    }

    void SetUp() override { logging::testInit(); }
};

} // namespace

// ==================== Constructor Tests ====================

TEST_F(CMSyncConstructorTest, InitializesDefaultSpacesOnFirstSetup)
{
    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(false));
    EXPECT_CALL(*store,
                upsertDoc(STORE_NAME_CMSYNC,
                          ::testing::Truly(
                              [](const store::Doc& doc)
                              {
                                  const auto config = doc.getArray();
                                  return config.has_value() && config->size() == 2;
                              })))
        .WillOnce(::testing::Invoke(
            [](const base::Name&, const store::Doc& doc)
            {
                expectStateDocHasSpaces(doc, {std::string(STORE_ORIGIN_STANDARD), std::string(STORE_ORIGIN_CUSTOM)});
                return store::mocks::storeOk();
            }));
    // Constructor calls updateSpacesStatusSnapshot which queries the router
    EXPECT_CALL(*router, existsEntry(::testing::_)).WillRepeatedly(::testing::Return(false));

    EXPECT_NO_THROW((cm::sync::CMSync {indexer, crud, store, router, DEFAULT_ATTEMPTS, DEFAULT_WAIT_SECONDS}));
}

TEST_F(CMSyncConstructorTest, LoadsExistingStateWithoutReinitializingDefaults)
{
    const auto storedState = createStoredState();

    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC))
        .WillOnce(::testing::Return(store::mocks::storeReadDocResp(storedState)));
    EXPECT_CALL(*store, upsertDoc(::testing::_, ::testing::_)).Times(0);
    EXPECT_CALL(*router, existsEntry(::testing::_)).WillRepeatedly(::testing::Return(false));

    EXPECT_NO_THROW((cm::sync::CMSync {indexer, crud, store, router, DEFAULT_ATTEMPTS, DEFAULT_WAIT_SECONDS}));
}

TEST_F(CMSyncConstructorTest, LoadsExistingStateWithoutReinitializingDefaultsOnZeroAttempts)
{
    const auto storedState = createStoredState();

    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC))
        .WillOnce(::testing::Return(store::mocks::storeReadDocResp(storedState)));
    EXPECT_CALL(*store, upsertDoc(::testing::_, ::testing::_)).Times(0);
    EXPECT_CALL(*router, existsEntry(::testing::_)).WillRepeatedly(::testing::Return(false));

    EXPECT_NO_THROW((cm::sync::CMSync {indexer, crud, store, router, 0u, DEFAULT_WAIT_SECONDS}));
}

TEST_F(CMSyncConstructorTest, LoadsExistingStateWithoutReinitializingDefaultsOnZeroWaitSeconds)
{
    const auto storedState = createStoredState();

    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC))
        .WillOnce(::testing::Return(store::mocks::storeReadDocResp(storedState)));
    EXPECT_CALL(*store, upsertDoc(::testing::_, ::testing::_)).Times(0);
    EXPECT_CALL(*router, existsEntry(::testing::_)).WillRepeatedly(::testing::Return(false));

    EXPECT_NO_THROW((cm::sync::CMSync {indexer, crud, store, router, DEFAULT_ATTEMPTS, 0u}));
}

// A route restored from the store whose policy did not build exists but is not enabled: the space is enabled
// and has no working route, which is what the status reports as not ready
TEST_F(CMSyncConstructorTest, RestoredRouteThatIsNotEnabledIsNotAvailable)
{
    auto state = createStoredStateWithNs("standard", "current_ns");
    json::Json enabledEntry {state.getArray().value().front()};
    enabledEntry.setBool(true, "/enabled");
    state.setArray();
    state.appendJson(enabledEntry);

    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillRepeatedly(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "current_ns", 1, router::env::State::DISABLED, "");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillRepeatedly(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));

    cm::sync::CMSync sync {indexer, crud, store, router, DEFAULT_ATTEMPTS, 0U};

    const auto status = sync.getSpacesStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_TRUE(status[0].enabled);
    EXPECT_FALSE(status[0].available);
}

TEST_F(CMSyncConstructorTest, RestoredRouteThatIsEnabledIsAvailable)
{
    auto state = createStoredStateWithNs("standard", "current_ns");

    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillRepeatedly(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "current_ns", 1, router::env::State::ENABLED, "hash");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillRepeatedly(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));

    cm::sync::CMSync sync {indexer, crud, store, router, DEFAULT_ATTEMPTS, 0U};

    const auto status = sync.getSpacesStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_TRUE(status[0].available);
    EXPECT_EQ(status[0].hash, "hash");
}

TEST_F(CMSyncConstructorTest, ThrowsWhenReadDocFailsDuringLoad)
{
    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC))
        .WillOnce(::testing::Return(store::mocks::storeReadError<store::Doc>()));

    EXPECT_THROW((cm::sync::CMSync {indexer, crud, store, router, DEFAULT_ATTEMPTS, DEFAULT_WAIT_SECONDS}),
                 std::runtime_error);
}

TEST_F(CMSyncConstructorTest, ThrowsWhenStoredStateIsNotArray)
{
    json::Json notArray {};
    notArray.setString("not an array");

    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC))
        .WillOnce(::testing::Return(store::mocks::storeReadDocResp(notArray)));

    EXPECT_THROW((cm::sync::CMSync {indexer, crud, store, router, DEFAULT_ATTEMPTS, DEFAULT_WAIT_SECONDS}),
                 std::runtime_error);
}

TEST_F(CMSyncConstructorTest, ThrowsWhenUpsertFailsOnFirstSetup)
{
    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(false));
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeError()));

    EXPECT_THROW((cm::sync::CMSync {indexer, crud, store, router, DEFAULT_ATTEMPTS, DEFAULT_WAIT_SECONDS}),
                 std::runtime_error);
}

TEST_F(CMSyncConstructorTest, ThrowsWhenStoredEntryMissingOriginSpace)
{
    json::Json state {};
    state.setArray();
    json::Json badEntry {};
    badEntry.setString("some_ns", "/namespace_id");
    // No /origin_space field
    state.appendJson(badEntry);

    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));

    EXPECT_THROW((cm::sync::CMSync {indexer, crud, store, router, DEFAULT_ATTEMPTS, DEFAULT_WAIT_SECONDS}),
                 std::runtime_error);
}

TEST_F(CMSyncConstructorTest, ThrowsWhenStoredEntryHasEmptyOriginSpace)
{
    json::Json state {};
    state.setArray();
    json::Json badEntry {};
    badEntry.setString("", "/origin_space");
    badEntry.setString("some_ns", "/namespace_id");
    state.appendJson(badEntry);

    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));

    EXPECT_THROW((cm::sync::CMSync {indexer, crud, store, router, DEFAULT_ATTEMPTS, DEFAULT_WAIT_SECONDS}),
                 std::runtime_error);
}

// ==================== Synchronize Tests ====================

// Case: Space does not exist in remote — should skip, and report the space as pending
TEST_F(CMSyncSynchronizeTest, SkipsWhenSpaceDoesNotExistInRemote)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(false));

    EXPECT_TRUE(sync->synchronize());
}

// A space not published yet may stay missing for several cycles: each cycle is still pending
TEST_F(CMSyncSynchronizeTest, StaysPendingWhileUnpublishedSpaceIsMissing)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).Times(3).WillRepeatedly(::testing::Return(false));

    logging::setLevel(logging::Level::Debug);
    auto logs = captureLogs([&]() { EXPECT_TRUE(sync->synchronize()); });
    // Never deployed: the first miss is INFO, never a warning
    EXPECT_NE(logs.info.find("Space 'standard' is not published in wazuh-indexer yet"), std::string::npos);
    EXPECT_EQ(logs.warn.find("does not exist"), std::string::npos);
    logs = captureLogs([&]() { EXPECT_TRUE(sync->synchronize()); });
    // Repeats are DEBUG only
    EXPECT_EQ(logs.info.find("is not published"), std::string::npos);
    EXPECT_NE(logs.info.find("Space 'standard' still does not exist in wazuh-indexer"), std::string::npos);
    EXPECT_EQ(logs.warn.find("does not exist"), std::string::npos);
    logs = captureLogs([&]() { EXPECT_TRUE(sync->synchronize()); });
    EXPECT_EQ(logs.warn.find("does not exist"), std::string::npos);
    logging::setLevel(logging::Level::Warn);
}

// A synced space that disappears from the indexer keeps its route (not pending) and syncs again once it is back
TEST_F(CMSyncSynchronizeTest, KeepsRouteWhileSyncedSpaceIsMissingAndResumesWhenBack)
{
    auto state = createStoredStateWithNs("standard", "current_ns");
    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillRepeatedly(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "current_ns", 1, router::env::State::ENABLED, "same_hash");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillRepeatedly(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));
    cm::sync::CMSync sync {indexer, crud, store, router, 1U, 0U};

    ::testing::InSequence seq;
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).Times(2).WillRepeatedly(::testing::Return(false));
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("same_hash"), true))));

    logging::setLevel(logging::Level::Debug);
    auto logs = captureLogs([&]() { EXPECT_FALSE(sync.synchronize()); });
    EXPECT_TRUE(sync.getSpacesStatus()[0].available);
    // Deployed space gone from the indexer: one warning
    EXPECT_NE(logs.warn.find("Space 'standard' does not exist in wazuh-indexer, the deployed content is kept"),
              std::string::npos);
    logs = captureLogs([&]() { EXPECT_FALSE(sync.synchronize()); });
    EXPECT_TRUE(sync.getSpacesStatus()[0].available);
    // Still missing: DEBUG only, no second warning
    EXPECT_EQ(logs.warn.find("does not exist"), std::string::npos);
    EXPECT_NE(logs.info.find("Space 'standard' still does not exist in wazuh-indexer"), std::string::npos);
    logs = captureLogs([&]() { EXPECT_FALSE(sync.synchronize()); });
    EXPECT_TRUE(sync.getSpacesStatus()[0].available);
    EXPECT_EQ(sync.getSpacesStatus()[0].status, base::SyncStatus::READY);
    // Back: INFO once
    EXPECT_NE(logs.info.find("Space 'standard' is published in wazuh-indexer, resuming synchronization"),
              std::string::npos);
    logging::setLevel(logging::Level::Warn);
}

// Case 1: Policy disabled in indexer, route exists — deletes route and namespace
TEST_F(CMSyncSynchronizeTest, Case1_PolicyDisabledWithExistingRoute)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    // existSpaceInRemote
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));

    // isConsumerReadyForSync → ready
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));

    // getPolicyHashAndEnabledFromRemote → disabled
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash1"), false))));

    // Route exists
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillOnce(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "old_ns", 1, router::env::State::ENABLED, "hash1");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));

    // Delete route
    EXPECT_CALL(*router, deleteEntry("cmsync_standard")).WillOnce(::testing::Return(std::nullopt));

    // Delete namespace
    EXPECT_CALL(*crud, deleteNamespace(cm::store::NamespaceId("old_ns"))).Times(1);

    // Dump state: disabled-by-policy flag set, then dummy ns id after the delete
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .Times(2)
        .WillRepeatedly(::testing::Return(store::mocks::storeOk()));

    EXPECT_FALSE(sync->synchronize());
}

// Case 1: the route removal fails — the route still serves its namespace, so namespace and stored id are kept
TEST_F(CMSyncSynchronizeTest, Case1_KeepsNamespaceWhenRouteRemovalFails)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash1"), false))));

    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillOnce(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "old_ns", 1, router::env::State::ENABLED, "hash1");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));
    EXPECT_CALL(*router, deleteEntry("cmsync_standard")).WillOnce(::testing::Return(base::Error {"route error"}));

    // Only the disabled-by-policy flag is dumped; the strict crud mock refuses any namespace deletion
    std::string dumpedNamespaceId;
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Invoke(
            [&dumpedNamespaceId](const base::Name&, const store::Doc& doc)
            {
                dumpedNamespaceId = storedNamespaceId(doc);
                return store::mocks::storeOk();
            }));

    bool pending {true};
    const auto logs = captureLogs([&]() { pending = sync->synchronize(); });

    EXPECT_FALSE(pending);
    EXPECT_EQ(countAtLevel(logs.warn, "warning", "Failed to delete route 'cmsync_standard'"), 1) << logs.warn;
    EXPECT_EQ(dumpedNamespaceId, "old_ns");

    const auto status = sync->getSpacesStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_EQ(status[0].status, base::SyncStatus::FAILED);
    EXPECT_TRUE(status[0].available); // the route is still deployed
    EXPECT_FALSE(status[0].enabled);  // follows the disabled remote policy
}

// Case 1: the router refuses the removal because the engine is stopping — an abort, not a warning
TEST_F(CMSyncSynchronizeTest, Case1_ReportsRouteRemovalAbortedByShutdownAsInfo)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash1"), false))));

    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillOnce(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "old_ns", 1, router::env::State::ENABLED, "hash1");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));
    EXPECT_CALL(*router, deleteEntry("cmsync_standard"))
        .WillOnce(::testing::DoAll(::testing::InvokeWithoutArgs([&sync]() { sync->requestShutdown(); }),
                                   ::testing::Return(base::Error {"Orchestrator has been shutdown"})));

    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));

    logging::setLevel(logging::Level::Info);
    const auto logs = captureLogs([&]() { EXPECT_NO_THROW(sync->synchronize()); });
    logging::setLevel(logging::Level::Warn);

    EXPECT_EQ(countAtLevel(logs.info, "info", "Synchronization aborted for space 'standard' by the shutdown: "), 1)
        << logs.info;
    EXPECT_EQ(countAtLevel(logs.info, "info", "Orchestrator has been shutdown"), 1) << logs.info;
    EXPECT_EQ(logs.warn.find("Failed to delete route"), std::string::npos) << logs.warn;
    EXPECT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::FAILED);
}

// Case 1: a removal that failed is retried by the next cycle, which then drops the namespace
TEST_F(CMSyncSynchronizeTest, Case1_RemovesNamespaceOnceRouteRemovalSucceeds)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).Times(2).WillRepeatedly(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).Times(2).WillRepeatedly(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .Times(2)
        .WillRepeatedly(::testing::Return(std::optional(std::make_pair(std::string("hash1"), false))));

    EXPECT_CALL(*router, existsEntry("cmsync_standard")).Times(2).WillRepeatedly(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "old_ns", 1, router::env::State::ENABLED, "hash1");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .Times(2)
        .WillRepeatedly(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));
    EXPECT_CALL(*router, deleteEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::Error {"route error"}))
        .WillOnce(::testing::Return(std::nullopt));

    EXPECT_CALL(*crud, deleteNamespace(cm::store::NamespaceId("old_ns"))).Times(1);

    std::vector<std::string> dumpedNamespaceIds;
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .Times(2) // the disabled-by-policy flag in the first cycle, the dummy namespace id in the second
        .WillRepeatedly(::testing::Invoke(
            [&dumpedNamespaceIds](const base::Name&, const store::Doc& doc)
            {
                dumpedNamespaceIds.push_back(storedNamespaceId(doc));
                return store::mocks::storeOk();
            }));

    sync->synchronize();
    ASSERT_EQ(dumpedNamespaceIds.size(), 1U);
    EXPECT_EQ(dumpedNamespaceIds[0], "old_ns");
    ASSERT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::FAILED);

    sync->synchronize();
    ASSERT_EQ(dumpedNamespaceIds.size(), 2U);
    EXPECT_NE(dumpedNamespaceIds[1], "old_ns");
    EXPECT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::READY);
    EXPECT_FALSE(sync->getSpacesStatus()[0].available);
}

// Case 1: Policy disabled in indexer, no route — just skips
TEST_F(CMSyncSynchronizeTest, Case1_PolicyDisabledNoRoute)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash1"), false))));

    // No route
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillOnce(::testing::Return(false));

    // Dump state: disabled-by-policy flag set
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));

    EXPECT_FALSE(sync->synchronize());
}

// Case 2: Policy enabled, hash unchanged — skips synchronization
TEST_F(CMSyncSynchronizeTest, Case2_PolicyEnabledHashUnchanged)
{
    auto state = createStoredStateWithNs("standard", "current_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("same_hash"), true))));

    // Route exists with same hash
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillOnce(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "current_ns", 1, router::env::State::ENABLED, "same_hash");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));

    // No download, no route update
    EXPECT_FALSE(sync->synchronize());
}

// Case 3: Policy enabled, no route exists — full sync (download + create route)
TEST_F(CMSyncSynchronizeTest, Case3_PolicyEnabledNoRouteExists)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("new_hash"), true))));

    // Route does NOT exist (for synchronize's route check)
    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(false))  // routeConfig check
        .WillOnce(::testing::Return(false)); // syncNamespaceInRoute check

    // downloadAndEnrichNamespace: existsNamespace for generated ID
    EXPECT_CALL(*crud, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));

    // getPolicy for download
    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));

    // importNamespace
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .Times(1);

    // syncNamespaceInRoute: no existing route → create new
    EXPECT_CALL(*router, getEntries()).WillOnce(::testing::Return(std::list<router::prod::Entry> {}));
    EXPECT_CALL(*router, postEntry(::testing::_)).WillOnce(::testing::Return(std::nullopt));

    // Dump state after sync
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));

    EXPECT_FALSE(sync->synchronize());
}

// Case 4: Policy enabled, hash changed — hot-swap + delete old namespace
TEST_F(CMSyncSynchronizeTest, Case4_PolicyEnabledHashChanged)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("new_hash"), true))));

    // Route exists with different hash
    auto entry = makeRouterEntry("cmsync_standard", "old_ns", 1, router::env::State::ENABLED, "old_hash");
    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(true))  // routeConfig check
        .WillOnce(::testing::Return(true)); // syncNamespaceInRoute check
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));

    // downloadAndEnrichNamespace
    EXPECT_CALL(*crud, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));
    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .Times(1);

    // hot-swap
    EXPECT_CALL(*router, hotSwapNamespace("cmsync_standard", ::testing::_)).WillOnce(::testing::Return(std::nullopt));

    // Dump state
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));

    // Delete old namespace (old_ns != dummy_ns_id)
    EXPECT_CALL(*crud, deleteNamespace(cm::store::NamespaceId("old_ns"))).Times(1);

    EXPECT_NO_THROW(sync->synchronize());
}

// Case 4 variant: route exists but disabled (different hash) — should still sync
TEST_F(CMSyncSynchronizeTest, Case4_RouteDisabledHashChanged)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("new_hash"), true))));

    // Route exists but DISABLED — enabledRoute is false, so hash comparison is skipped → sync happens
    auto entry = makeRouterEntry("cmsync_standard", "old_ns", 1, router::env::State::DISABLED, "old_hash");
    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(true))
        .WillOnce(::testing::Return(true));
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));

    EXPECT_CALL(*crud, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));
    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .Times(1);

    EXPECT_CALL(*router, hotSwapNamespace("cmsync_standard", ::testing::_)).WillOnce(::testing::Return(std::nullopt));
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));
    EXPECT_CALL(*crud, deleteNamespace(cm::store::NamespaceId("old_ns"))).Times(1);

    EXPECT_NO_THROW(sync->synchronize());
}

// Error: getEntry fails for existing route — should throw during synchronize (caught per-namespace)
TEST_F(CMSyncSynchronizeTest, ContinuesWhenGetEntryFails)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash1"), true))));

    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillOnce(::testing::Return(true));
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(base::Error {"route error"})));

    // The per-namespace catch block handles the error without throwing, and reports it as a warning
    logging::setLevel(logging::Level::Info);
    const auto logs = captureLogs([&]() { EXPECT_NO_THROW(sync->synchronize()); });
    logging::setLevel(logging::Level::Warn);
    EXPECT_EQ(countAtLevel(logs.warn,
                           "warning",
                           "Failed to synchronize namespace for space 'standard': Failed to get route entry for "
                           "'cmsync_standard': route error"),
              1)
        << logs.warn;
    EXPECT_EQ(logs.info.find("by the shutdown"), std::string::npos) << logs.info;
    EXPECT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::FAILED);
}

// The router is torn down by the engine shutdown during the route lookup: the space fails, logged as an abort
TEST_F(CMSyncSynchronizeTest, ReportsRouteLookupAbortedByShutdownAsInfo)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::DoAll(::testing::InvokeWithoutArgs([&sync]() { sync->requestShutdown(); }),
                                   ::testing::Return(std::optional(std::make_pair(std::string("hash1"), true)))));

    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillOnce(::testing::Return(true));
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(
            ::testing::Return(base::RespOrError<router::prod::Entry>(base::Error {"Orchestrator has been shutdown"})));

    logging::setLevel(logging::Level::Info);
    const auto logs = captureLogs([&]() { EXPECT_NO_THROW(sync->synchronize()); });
    logging::setLevel(logging::Level::Warn);
    EXPECT_EQ(countAtLevel(logs.info,
                           "info",
                           "Synchronization aborted for space 'standard' by the shutdown: Failed to get route entry "
                           "for 'cmsync_standard': Orchestrator has been shutdown"),
              1)
        << logs.info;
    EXPECT_EQ(logs.warn.find("Failed to synchronize namespace"), std::string::npos) << logs.warn;
    EXPECT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::FAILED);
}

// Error: hot-swap fails — should rollback new namespace and continue
TEST_F(CMSyncSynchronizeTest, RollsBackWhenHotSwapFails)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("new_hash"), true))));

    auto entry = makeRouterEntry("cmsync_standard", "old_ns", 1, router::env::State::ENABLED, "old_hash");
    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(true))
        .WillOnce(::testing::Return(true));
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));

    EXPECT_CALL(*crud, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));
    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .Times(1);

    // hot-swap fails
    EXPECT_CALL(*router, hotSwapNamespace("cmsync_standard", ::testing::_))
        .WillOnce(::testing::Return(base::Error {"hot-swap failed"}));

    // Rollback: delete newly created namespace
    EXPECT_CALL(*crud, deleteNamespace(::testing::_)).Times(1);

    // Should not throw — error is caught per-namespace and reported as an error
    logging::setLevel(logging::Level::Info);
    const auto logs = captureLogs([&]() { EXPECT_NO_THROW(sync->synchronize()); });
    logging::setLevel(logging::Level::Warn);
    EXPECT_EQ(countAtLevel(logs.warn, "error", "Failed to sync namespace in route for space 'standard': "), 1)
        << logs.warn;
    EXPECT_EQ(logs.info.find("by the shutdown"), std::string::npos) << logs.info;
    EXPECT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::FAILED);
}

// The engine shutdown starts while the new content is imported: the hot swap meets the stopped router, the new
// namespace is rolled back and the space fails, logged as an abort
TEST_F(CMSyncSynchronizeTest, ReportsRouteSyncAbortedByShutdownAsInfo)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("new_hash"), true))));

    auto entry = makeRouterEntry("cmsync_standard", "old_ns", 1, router::env::State::ENABLED, "old_hash");
    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(true))
        .WillOnce(::testing::Return(true));
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));

    EXPECT_CALL(*crud, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));
    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .WillOnce(::testing::InvokeWithoutArgs([&sync]() { sync->requestShutdown(); }));

    EXPECT_CALL(*router, hotSwapNamespace("cmsync_standard", ::testing::_))
        .WillOnce(::testing::Return(base::Error {"Hot swap aborted: orchestrator shutting down"}));
    EXPECT_CALL(*crud, deleteNamespace(::testing::_)).Times(1);

    logging::setLevel(logging::Level::Info);
    const auto logs = captureLogs([&]() { EXPECT_NO_THROW(sync->synchronize()); });
    logging::setLevel(logging::Level::Warn);
    EXPECT_EQ(countAtLevel(logs.info, "info", "Synchronization aborted for space 'standard' by the shutdown: "), 1)
        << logs.info;
    EXPECT_EQ(countAtLevel(logs.info, "info", "Hot swap aborted: orchestrator shutting down"), 1) << logs.info;
    EXPECT_EQ(logs.warn.find("Failed to sync namespace in route"), std::string::npos) << logs.warn;
    EXPECT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::FAILED);
}

// Error: importNamespace fails during download — rolls back and rethrows (caught per-namespace)
TEST_F(CMSyncSynchronizeTest, ContinuesWhenImportNamespaceFails)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("new_hash"), true))));

    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillOnce(::testing::Return(false));

    EXPECT_CALL(*crud, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));
    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));

    // importNamespace throws
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .WillOnce(::testing::Throw(std::runtime_error("import failed")));

    // Rollback in downloadNamespace
    EXPECT_CALL(*crud, deleteNamespace(::testing::_)).Times(1);

    // Error caught per-namespace
    EXPECT_NO_THROW(sync->synchronize());
}

// Multiple spaces: one fails, other succeeds
TEST_F(CMSyncSynchronizeTest, ContinuesWithNextSpaceAfterFailure)
{
    auto state = createStoredState(); // standard + custom
    auto sync = createSyncWithState(state);

    // Standard — space does not exist in remote
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(false));

    // Custom — enabled, no route, full sync
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("custom"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("custom"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash_custom"), true))));

    EXPECT_CALL(*router, existsEntry("cmsync_custom"))
        .WillOnce(::testing::Return(false))
        .WillOnce(::testing::Return(false));

    EXPECT_CALL(*crud, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));
    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("custom"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .Times(1);

    EXPECT_CALL(*router, getEntries()).WillOnce(::testing::Return(std::list<router::prod::Entry> {}));
    EXPECT_CALL(*router, postEntry(::testing::_)).WillOnce(::testing::Return(std::nullopt));
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));

    // Delete old namespace (stored_custom_ns != dummy_ns_id)
    EXPECT_CALL(*crud, deleteNamespace(cm::store::NamespaceId("stored_custom_ns"))).Times(1);

    EXPECT_TRUE(sync->synchronize());
}

// A space without a route whose CTI consumer is not ready yet is pending
TEST_F(CMSyncSynchronizeTest, ReportsPendingWhenConsumerNotReady)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(false));

    EXPECT_TRUE(sync->synchronize());
}

// A space without a route whose sync fails on an indexer error is pending
TEST_F(CMSyncSynchronizeTest, ReportsPendingWhenIndexerFailsWithoutRoute)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillRepeatedly(::testing::Return(false));
    cm::sync::CMSync sync {indexer, crud, store, router, 1U, 0U};

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard")))
        .WillOnce(::testing::Throw(std::runtime_error("429 Too Many Requests")));

    EXPECT_TRUE(sync.synchronize());
}

// A failed cycle on a space that keeps its route is not pending: the old route keeps processing events
TEST_F(CMSyncSynchronizeTest, NotPendingWhenFailedSpaceKeepsItsRoute)
{
    auto state = createStoredStateWithNs("standard", "current_ns");
    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillRepeatedly(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "current_ns", 1, router::env::State::ENABLED, "hash1");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));
    cm::sync::CMSync sync {indexer, crud, store, router, 1U, 0U};

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard")))
        .WillOnce(::testing::Throw(std::runtime_error("429 Too Many Requests")));

    EXPECT_FALSE(sync.synchronize());
}

// A cycle that fails on the indexer leaves the space FAILED; the next cycle with the content unchanged clears it
TEST_F(CMSyncSynchronizeTest, ClearsFailedStatusWhenNextCycleFindsNoChanges)
{
    auto state = createStoredStateWithNs("standard", "current_ns");
    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillRepeatedly(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "current_ns", 1, router::env::State::ENABLED, "same_hash");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillRepeatedly(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));
    cm::sync::CMSync sync {indexer, crud, store, router, 1U, 0U};

    ::testing::InSequence seq;
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard")))
        .WillOnce(::testing::Throw(std::runtime_error("No available server")));
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("same_hash"), true))));

    logging::setLevel(logging::Level::Debug);
    auto logs = captureLogs([&]() { EXPECT_FALSE(sync.synchronize()); });
    EXPECT_EQ(sync.getSpacesStatus()[0].status, base::SyncStatus::FAILED);
    EXPECT_NE(logs.warn.find("Failed to synchronize namespace for space 'standard'"), std::string::npos);
    logs = captureLogs([&]() { EXPECT_FALSE(sync.synchronize()); });
    EXPECT_EQ(sync.getSpacesStatus()[0].status, base::SyncStatus::READY);
    EXPECT_TRUE(sync.getSpacesStatus()[0].available);
    // The recovery is reported at INFO, not at DEBUG
    EXPECT_NE(logs.info.find("Space 'standard' is back in sync with wazuh-indexer, the deployed content is current"),
              std::string::npos);
    EXPECT_EQ(logs.info.find("No changes detected"), std::string::npos);
    logging::setLevel(logging::Level::Warn);
}

// While an indexer node restarts, a request can be refused (503) because a shard is unavailable. The retry
// recovers within the same cycle: the content is unchanged, so the deployed route is kept as it is, with no
// download, import or hot swap.
TEST_F(CMSyncSynchronizeTest, RecoversFromARefusedReadinessCheckWithinTheCycle)
{
    auto state = createStoredStateWithNs("standard", "current_ns");
    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillRepeatedly(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "current_ns", 1, router::env::State::ENABLED, "same_hash");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillRepeatedly(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));
    cm::sync::CMSync sync {indexer, crud, store, router, 2U, 0U};

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_))
        .WillOnce(::testing::Throw(std::runtime_error(
            "Search request failed with status 503: Server error. Response: "
            "{\"error\":{\"type\":\"search_phase_execution_exception\",\"phase\":\"query\"},\"status\":503}")))
        .WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("same_hash"), true))));

    // The strict crud and router mocks fail the test on any download, import or hot swap.
    EXPECT_FALSE(sync.synchronize());
    EXPECT_EQ(sync.getSpacesStatus()[0].status, base::SyncStatus::READY);
    EXPECT_TRUE(sync.getSpacesStatus()[0].available);
}

// A policy disabled in an earlier cycle is not pending when a later cycle fails on the indexer
TEST_F(CMSyncSynchronizeTest, NotPendingWhenDisabledSpaceFailsLaterCycle)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(state)));
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillRepeatedly(::testing::Return(false));
    cm::sync::CMSync sync {indexer, crud, store, router, 1U, 0U};

    // Cycle 1: policy disabled, no route
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard")))
        .WillOnce(::testing::Return(true))
        .WillOnce(::testing::Throw(std::runtime_error("429 Too Many Requests")));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash1"), false))));
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));
    EXPECT_FALSE(sync.synchronize());

    // Cycle 2: the indexer fails before the policy is read
    EXPECT_FALSE(sync.synchronize());
}

// The disabled-by-policy decision survives a restart: a failed first cycle does not make the space pending
TEST_F(CMSyncSynchronizeTest, NotPendingWhenStoredDisabledSpaceFailsAfterRestart)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    // Stored state written by a cycle that read the policy as disabled
    json::Json entry {};
    ASSERT_TRUE(state.getJson("/0").has_value());
    entry = *state.getJson("/0");
    entry.setBool(true, "/disabled_by_policy");
    json::Json stored {};
    stored.setArray();
    stored.appendJson(entry);

    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*store, readDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(store::mocks::storeReadDocResp(stored)));
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillRepeatedly(::testing::Return(false));
    cm::sync::CMSync sync {indexer, crud, store, router, 1U, 0U};

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard")))
        .WillOnce(::testing::Throw(std::runtime_error("429 Too Many Requests")));

    EXPECT_FALSE(sync.synchronize());
}

// The early retry is never later than the regular cycle, and 0 keeps it disabled
TEST(CMSyncEarlyRetryInterval, CappedAtTheRegularInterval)
{
    EXPECT_EQ(cm::sync::earlyRetryInterval(30, 120), 30U);
    EXPECT_EQ(cm::sync::earlyRetryInterval(30, 10), 10U);
    EXPECT_EQ(cm::sync::earlyRetryInterval(3600, 120), 120U);
    EXPECT_EQ(cm::sync::earlyRetryInterval(0, 120), 0U);
}

// Edge case: dummy namespace ID not deleted after sync (old=dummy)
TEST_F(CMSyncSynchronizeTest, DoesNotDeleteDummyNamespaceAfterSync)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash1"), true))));

    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(false))
        .WillOnce(::testing::Return(false));

    EXPECT_CALL(*crud, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));
    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .Times(1);

    EXPECT_CALL(*router, getEntries()).WillOnce(::testing::Return(std::list<router::prod::Entry> {}));
    EXPECT_CALL(*router, postEntry(::testing::_)).WillOnce(::testing::Return(std::nullopt));
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));

    // StrictMock ensures deleteNamespace is NOT called (old ns = dummy)
    EXPECT_NO_THROW(sync->synchronize());
}

// Error: postEntry fails when creating a new route — should rollback new namespace
TEST_F(CMSyncSynchronizeTest, RollsBackWhenPostEntryFails)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash"), true))));

    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(false))
        .WillOnce(::testing::Return(false));

    EXPECT_CALL(*crud, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));
    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .Times(1);

    EXPECT_CALL(*router, getEntries()).WillOnce(::testing::Return(std::list<router::prod::Entry> {}));
    EXPECT_CALL(*router, postEntry(::testing::_)).WillOnce(::testing::Return(base::Error {"post failed"}));

    // Rollback: delete the newly created namespace
    EXPECT_CALL(*crud, deleteNamespace(::testing::_)).Times(1);

    EXPECT_NO_THROW(sync->synchronize());
}

// Namespace ID collision during generation — retries until unique
TEST_F(CMSyncSynchronizeTest, RetriesNamespaceIdGenerationOnCollision)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash"), true))));

    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(false))
        .WillOnce(::testing::Return(false));

    // First generated ID already exists, second is unique
    EXPECT_CALL(*crud, existsNamespace(::testing::_))
        .WillOnce(::testing::Return(true))
        .WillOnce(::testing::Return(false));

    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .Times(1);

    EXPECT_CALL(*router, getEntries()).WillOnce(::testing::Return(std::list<router::prod::Entry> {}));
    EXPECT_CALL(*router, postEntry(::testing::_)).WillOnce(::testing::Return(std::nullopt));
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));

    EXPECT_NO_THROW(sync->synchronize());
}

// ==================== Shutdown Tests ====================

// Shutdown before loop: requestShutdown() called before synchronize — no remote calls
TEST_F(CMSyncSynchronizeTest, AbortsBeforeLoopWhenShutdownRequested)
{
    auto state = createStoredState(); // standard + custom
    auto sync = createSyncWithState(state);

    // Request shutdown before synchronize
    sync->requestShutdown();

    // No expectations on indexer, crud, or router — nothing should be called
    EXPECT_NO_THROW(sync->synchronize());
}

// Shutdown mid-loop: requestShutdown() triggered via mock side effect after first namespace
TEST_F(CMSyncSynchronizeTest, AbortsMidLoopAfterFirstNamespace)
{
    auto state = createStoredState(); // standard + custom
    auto sync = createSyncWithState(state);

    // Standard space: does not exist in remote — skipped quickly
    // After existsPolicy returns, trigger shutdown so "custom" iteration aborts
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard")))
        .WillOnce(::testing::DoAll(::testing::InvokeWithoutArgs([&sync]() { sync->requestShutdown(); }),
                                   ::testing::Return(false)));

    // Custom space: should NOT be called because shutdown triggers at start of second iteration
    EXPECT_NO_THROW(sync->synchronize());
}

// Shutdown before download: requestShutdown() triggered via mock after getting policy info
TEST_F(CMSyncSynchronizeTest, AbortsBeforeDownload)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::DoAll(::testing::InvokeWithoutArgs([&sync]() { sync->requestShutdown(); }),
                                   ::testing::Return(std::optional(std::make_pair(std::string("new_hash"), true)))));

    // No route exists — case 3 (new sync needed), but shutdown triggers before download
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillOnce(::testing::Return(false));

    // No download or route sync should happen
    EXPECT_NO_THROW(sync->synchronize());
}

// Hot swap failure triggers rollback (tests the rollback path, not shutdown per se)
TEST_F(CMSyncSynchronizeTest, RollsBackOnHotSwapFailure)
{
    auto state = createStoredStateWithNs("standard", "stored_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("new_hash"), true))));

    // Route exists → hot swap path
    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(true))  // routeConfig check
        .WillOnce(::testing::Return(true)); // syncNamespaceInRoute check

    auto routeEntry = makeRouterEntry("cmsync_standard", "stored_ns", 1, router::env::State::ENABLED, "old_hash");
    EXPECT_CALL(*router, getEntry("cmsync_standard")).WillOnce(::testing::Return(routeEntry));

    EXPECT_CALL(*crud, existsNamespace(::testing::_)).WillOnce(::testing::Return(false));
    wiconnector::PolicyResources resources;
    EXPECT_CALL(*indexer, getPolicy(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(resources)));
    EXPECT_CALL(
        *crud,
        importNamespace(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, true))
        .Times(1);

    // hotSwapNamespace returns error
    EXPECT_CALL(*router, hotSwapNamespace("cmsync_standard", ::testing::_))
        .WillOnce(::testing::Return(base::Error {"Hot swap failed"}));

    // Rollback: the downloaded namespace should be deleted after hot swap failure
    EXPECT_CALL(*crud, deleteNamespace(::testing::_)).Times(1);

    EXPECT_NO_THROW(sync->synchronize());
}

// Synchronize works normally without requestShutdown
TEST_F(CMSyncSynchronizeTest, WorksNormallyWithoutShutdown)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(false));

    EXPECT_NO_THROW(sync->synchronize());
}

// Consumer not ready: isConsumerReadyForSync returns false — sync skipped for that space
TEST_F(CMSyncSynchronizeTest, SkipsWhenConsumerNotReady)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(false));

    // No getPolicyHashAndEnabled, no download — StrictMock ensures nothing else is called
    EXPECT_NO_THROW(sync->synchronize());
}

// Consumer not ready for standard, but custom (no consumer) proceeds normally
TEST_F(CMSyncSynchronizeTest, SkipsStandardWhenConsumerNotReadyButCustomProceeds)
{
    auto state = createStoredState(); // standard + custom
    auto sync = createSyncWithState(state);

    // Standard — exists but consumer not ready
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(false));

    // Custom — no consumer ID, so no isConsumerReadyForSync check, but space doesn't exist
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("custom"))).WillOnce(::testing::Return(false));

    EXPECT_NO_THROW(sync->synchronize());
}

// ==================== getSpacesStatus Tests ====================

TEST_F(CMSyncConstructorTest, InitialStatusAllReady)
{
    EXPECT_CALL(*store, existsDoc(STORE_NAME_CMSYNC)).WillOnce(::testing::Return(false));
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));
    // updateSpacesStatusSnapshot checks router for each space
    EXPECT_CALL(*router, existsEntry(::testing::_)).WillRepeatedly(::testing::Return(false));

    cm::sync::CMSync sync {indexer, crud, store, router, DEFAULT_ATTEMPTS, DEFAULT_WAIT_SECONDS};

    auto status = sync.getSpacesStatus();
    ASSERT_EQ(status.size(), 2U);

    for (const auto& s : status)
    {
        EXPECT_EQ(s.status, base::SyncStatus::READY);
        EXPECT_FALSE(s.available);
        EXPECT_FALSE(s.enabled);
        EXPECT_EQ(s.lastSuccessfulUpdate, 0U);
    }
}

TEST_F(CMSyncSynchronizeTest, StatusReflectsAvailableAfterSync)
{
    auto state = createStoredStateWithNs("standard", "existing_ns");
    auto sync = createSyncWithState(state);

    // Initial status: not available (no routes at construction)
    auto initialStatus = sync->getSpacesStatus();
    ASSERT_EQ(initialStatus.size(), 1U);
    EXPECT_EQ(initialStatus[0].name, "standard");
    EXPECT_FALSE(initialStatus[0].available);
    EXPECT_EQ(initialStatus[0].status, base::SyncStatus::READY);
}

// last_successful_update persisted in the store must be restored on load (survives restart).
TEST_F(CMSyncSynchronizeTest, RestoresLastSuccessfulUpdateFromStore)
{
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("standard", "/origin_space");
    entry.setString("stored_ns", "/namespace_id");
    entry.setString(std::string(STANDARD_CONSUMER_ID), "/consumer_id");
    entry.setInt64(1700000000, "/last_successful_update");
    state.appendJson(entry);

    auto sync = createSyncWithState(state);

    auto status = sync->getSpacesStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_EQ(status[0].name, "standard");
    EXPECT_EQ(status[0].lastSuccessfulUpdate, 1700000000U);
}

// The enabled flag (remote-policy decision) must survive restart; available/hash are NOT persisted
// (live state, re-derived from the router on the next sync).
TEST_F(CMSyncSynchronizeTest, RestoresEnabledFromStoreButNotAvailable)
{
    json::Json state;
    state.setArray();
    json::Json entry;
    entry.setString("standard", "/origin_space");
    entry.setString("stored_ns", "/namespace_id");
    entry.setString(std::string(STANDARD_CONSUMER_ID), "/consumer_id");
    entry.setBool(true, "/enabled");
    state.appendJson(entry);

    auto sync = createSyncWithState(state);

    auto status = sync->getSpacesStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_EQ(status[0].name, "standard");
    EXPECT_TRUE(status[0].enabled);    // restored from store
    EXPECT_FALSE(status[0].available); // not persisted → false until re-derived from the router
}

// 'enabled' must reflect the remote policy (remoteEnabled), NOT the router route state. Here the route
// is ENABLED in the router but the remote policy is DISABLED → reported enabled must be false.
TEST_F(CMSyncSynchronizeTest, EnabledReflectsRemotePolicyNotRouteState)
{
    auto state = createStoredStateWithNs("standard", "old_ns");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).WillOnce(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true));
    // Remote policy is DISABLED.
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash1"), false))));

    // ...but the existing route is ENABLED in the router.
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).WillOnce(::testing::Return(true));
    auto entry = makeRouterEntry("cmsync_standard", "old_ns", 1, router::env::State::ENABLED, "hash1");
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));
    EXPECT_CALL(*router, deleteEntry("cmsync_standard")).WillOnce(::testing::Return(std::nullopt));
    EXPECT_CALL(*crud, deleteNamespace(cm::store::NamespaceId("old_ns"))).Times(1);
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .Times(2) // disabled-by-policy flag, then the dummy namespace id
        .WillRepeatedly(::testing::Return(store::mocks::storeOk()));

    sync->synchronize();

    auto status = sync->getSpacesStatus();
    ASSERT_EQ(status.size(), 1U);
    EXPECT_EQ(status[0].name, "standard");
    EXPECT_FALSE(status[0].enabled);   // follows the DISABLED remote policy, not the ENABLED route
    EXPECT_FALSE(status[0].available); // route removed by the disable handling
}

// A route removed out-of-band (e.g. manual delete) must flip the space to not-available on the next
// sync — detected up-front from the router, so it works even when the indexer-dependent steps abort.
TEST_F(CMSyncSynchronizeTest, MarksUnavailableWhenRouteRemovedOutOfBand)
{
    auto state = createStoredStateWithNs("standard", "current_ns");
    auto sync = createSyncWithState(state);

    auto entry = makeRouterEntry("cmsync_standard", "current_ns", 1, router::env::State::ENABLED, "h");
    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(true))   // 1st sync: route present (up-front check + reused by routeConfig)
        .WillOnce(::testing::Return(false)); // 2nd sync: route removed out-of-band
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry))); // 1st sync routeConfig
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard")))
        .WillOnce(::testing::Return(true))   // 1st sync
        .WillOnce(::testing::Return(false)); // 2nd sync: aborts here; up-front check already refreshed availability
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillOnce(::testing::Return(true)); // 1st sync only
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("h"), true)))); // 1st sync only

    // 1st sync: no-change → standard becomes available.
    sync->synchronize();
    ASSERT_EQ(sync->getSpacesStatus().size(), 1U);
    ASSERT_TRUE(sync->getSpacesStatus()[0].available);

    // 2nd sync: route is gone → up-front check marks it unavailable before aborting.
    sync->synchronize();
    EXPECT_FALSE(sync->getSpacesStatus()[0].available); // route removed → not available
    EXPECT_TRUE(sync->getSpacesStatus()[0].enabled);    // policy still enabled (last known)
}

// A FAILED check followed by a successful one that finds no changes (Case 2) must return the space to
// READY; otherwise it stays FAILED until the next content change.
TEST_F(CMSyncSynchronizeTest, Case2_ClearsFailedStatusWhenHashUnchanged)
{
    auto state = createStoredStateWithNs("standard", "current_ns");
    auto sync = createSyncWithState(state);

    auto entry = makeRouterEntry("cmsync_standard", "current_ns", 1, router::env::State::ENABLED, "same_hash");
    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).Times(2).WillRepeatedly(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).Times(2).WillRepeatedly(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .Times(2)
        .WillRepeatedly(::testing::Return(std::optional(std::make_pair(std::string("same_hash"), true))));
    EXPECT_CALL(*router, existsEntry("cmsync_standard")).Times(2).WillRepeatedly(::testing::Return(true));
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(base::Error {"route error"}))) // 1st
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(entry)));                      // 2nd

    // 1st sync: the check throws → FAILED.
    sync->synchronize();
    ASSERT_EQ(sync->getSpacesStatus().size(), 1U);
    ASSERT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::FAILED);

    // 2nd sync: check succeeds, same hash → no download, but the status is back to READY.
    sync->synchronize();
    EXPECT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::READY);
    EXPECT_TRUE(sync->getSpacesStatus()[0].available);
}

// Same as above for a policy found disabled in the indexer (Case 1): the check succeeded, so an earlier
// FAILED must be cleared.
TEST_F(CMSyncSynchronizeTest, Case1_ClearsFailedStatusWhenPolicyDisabled)
{
    auto state = createStoredStateWithNs("standard", "dummy_ns_id");
    auto sync = createSyncWithState(state);

    EXPECT_CALL(*indexer, existsPolicy(::testing::Eq("standard"))).Times(2).WillRepeatedly(::testing::Return(true));
    EXPECT_CALL(*indexer, isConsumerReadyForSync(::testing::_)).Times(2).WillRepeatedly(::testing::Return(true));
    EXPECT_CALL(*indexer, getPolicyHashAndEnabled(::testing::Eq("standard"), ::testing::_))
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash1"), true))))   // 1st
        .WillOnce(::testing::Return(std::optional(std::make_pair(std::string("hash1"), false)))); // 2nd
    EXPECT_CALL(*router, existsEntry("cmsync_standard"))
        .WillOnce(::testing::Return(true))   // 1st: route present, getEntry fails below
        .WillOnce(::testing::Return(false)); // 2nd: no route
    EXPECT_CALL(*router, getEntry("cmsync_standard"))
        .WillOnce(::testing::Return(base::RespOrError<router::prod::Entry>(base::Error {"route error"})));

    // 1st sync: the check throws → FAILED.
    sync->synchronize();
    ASSERT_EQ(sync->getSpacesStatus().size(), 1U);
    ASSERT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::FAILED);

    // 2nd sync: policy disabled, nothing to remove → READY (the disabled-by-policy flag is persisted).
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_CMSYNC, ::testing::_))
        .WillOnce(::testing::Return(store::mocks::storeOk()));
    sync->synchronize();
    EXPECT_EQ(sync->getSpacesStatus()[0].status, base::SyncStatus::READY);
    EXPECT_FALSE(sync->getSpacesStatus()[0].available);
}
