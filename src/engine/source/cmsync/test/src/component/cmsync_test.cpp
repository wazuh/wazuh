// SPDX-License-Identifier: AGPL-3.0-or-later
#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <base/expression.hpp>
#include <base/logging.hpp>
#include <base/utils/singletonLocator.hpp>
#include <base/utils/singletonLocatorStrategies.hpp>
#include <bk/mockController.hpp>
#include <builder/mockBuilder.hpp>
#include <builder/mockPolicy.hpp>
#include <cmcrud/mockcmcrud.hpp>
#include <cmsync/cmsync.hpp>
#include <fastmetrics/mockCounter.hpp>
#include <fastmetrics/mockManager.hpp>
#include <queue/mockQueue.hpp>
#include <rawevtindexer/mockraweventindexer.hpp>
#include <router/orchestrator.hpp>
#include <store/istore.hpp>
#include <wiconnector/mockswindexerconnector.hpp>

#include "../unit/captureLogs.hpp"

namespace
{

constexpr auto ROUTE_NAME {"cmsync_standard"};
constexpr auto EVENT_TEXT {"event for the restored route"};

// Stops a run whose event never reaches the route. It is not a performance bound: the wait ends as soon as the
// controller receives the event.
constexpr std::chrono::seconds HANG_SAFEGUARD {60};

// Documents kept in memory, so that a second orchestrator and a second CMSync read what the first ones wrote
class MemoryStore : public store::IStore
{
public:
    base::OptError createDoc(const base::Name& name, const store::Doc& content) override
    {
        if (!m_docs.emplace(name.toStr(), content.str()).second)
        {
            return base::Error {"Document already exists"};
        }
        return std::nullopt;
    }

    base::RespOrError<store::Doc> readDoc(const base::Name& name) const override
    {
        const auto it = m_docs.find(name.toStr());
        if (it == m_docs.end())
        {
            return base::Error {"Document does not exist"};
        }
        return store::Doc {it->second.c_str()};
    }

    base::OptError updateDoc(const base::Name& name, const store::Doc& content) override
    {
        const auto it = m_docs.find(name.toStr());
        if (it == m_docs.end())
        {
            return base::Error {"Document does not exist"};
        }
        it->second = content.str();
        return std::nullopt;
    }

    base::OptError upsertDoc(const base::Name& name, const store::Doc& content) override
    {
        m_docs[name.toStr()] = content.str();
        return std::nullopt;
    }

    base::OptError deleteDoc(const base::Name& name) override
    {
        m_docs.erase(name.toStr());
        return std::nullopt;
    }

    base::RespOrError<store::Col> readCol(const base::Name&) const override
    {
        return base::Error {"Collections are not kept"};
    }

    bool existsDoc(const base::Name& name) const override { return m_docs.count(name.toStr()) != 0; }

private:
    std::map<std::string, std::string> m_docs;
};

} // namespace

// The real orchestrator and the real CMSync over one store, as two generations of the engine: the first one is
// stopped in the middle of a synchronization, the second one starts from what the first left in the store.
class CMSyncRouterRestartTest : public ::testing::Test
{
protected:
    using ControllerFactory = std::function<std::shared_ptr<bk::IController>(const std::string& namespaceId)>;

    std::shared_ptr<MemoryStore> m_store;
    std::shared_ptr<::testing::NiceMock<cm::crud::MockCrudService>> m_crud;
    std::shared_ptr<::testing::NiceMock<builder::mocks::MockBuilder>> m_builder;
    std::shared_ptr<::testing::NiceMock<bk::mocks::MockMakerController>> m_controllerMaker;
    std::shared_ptr<::testing::NiceMock<fastmetrics::MockCounter>> m_counter;
    std::shared_ptr<::testing::NiceMock<raweventindexer::mocks::MockRawEventIndexer>> m_rawIndexer;

    std::set<std::string> m_liveNamespaces;        ///< Namespaces imported and not deleted
    std::vector<std::string> m_importedNamespaces; ///< In import order
    std::vector<std::string> m_deletedNamespaces;  ///< In deletion order
    std::function<void(const std::string&)> m_onImport;
    ControllerFactory m_makeController;

    std::atomic<bool> m_eventReady {false}; ///< The production queue hands out one event when set
    std::shared_ptr<router::Orchestrator> m_runningOrchestrator;

    void SetUp() override
    {
        logging::testInit();

        SingletonLocator::registerManager<
            fastmetrics::IManager,
            base::PtrSingleton<fastmetrics::IManager, ::testing::NiceMock<fastmetrics::MockManager>>>();
        auto* metrics = dynamic_cast<::testing::NiceMock<fastmetrics::MockManager>*>(
            &SingletonLocator::instance<fastmetrics::IManager>());
        ASSERT_NE(metrics, nullptr);

        m_counter = std::make_shared<::testing::NiceMock<fastmetrics::MockCounter>>();
        ON_CALL(*metrics, getOrCreateCounter(::testing::_, ::testing::_, ::testing::_))
            .WillByDefault(::testing::Return(m_counter));

        m_store = std::make_shared<MemoryStore>();
        m_rawIndexer = std::make_shared<::testing::NiceMock<raweventindexer::mocks::MockRawEventIndexer>>();

        m_crud = std::make_shared<::testing::NiceMock<cm::crud::MockCrudService>>();
        ON_CALL(*m_crud, existsNamespace(::testing::_))
            .WillByDefault([this](const cm::store::NamespaceId& nsId)
                           { return m_liveNamespaces.count(nsId.toStr()) != 0; });
        ON_CALL(*m_crud,
                importNamespace(
                    ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_))
            .WillByDefault(
                [this](const cm::store::NamespaceId& nsId,
                       const std::vector<json::Json>&,
                       const std::vector<json::Json>&,
                       const std::vector<json::Json>&,
                       const std::vector<json::Json>&,
                       const json::Json&,
                       bool)
                {
                    m_liveNamespaces.insert(nsId.toStr());
                    m_importedNamespaces.push_back(nsId.toStr());
                    if (m_onImport)
                    {
                        m_onImport(nsId.toStr());
                    }
                });
        ON_CALL(*m_crud, deleteNamespace(::testing::_))
            .WillByDefault(
                [this](const cm::store::NamespaceId& nsId)
                {
                    m_liveNamespaces.erase(nsId.toStr());
                    m_deletedNamespaces.push_back(nsId.toStr());
                });

        // A policy can only be built from a namespace that still exists. Its expression carries the namespace, so
        // that the controller maker knows which namespace a controller serves.
        m_builder = std::make_shared<::testing::NiceMock<builder::mocks::MockBuilder>>();
        ON_CALL(*m_builder, buildPolicy(::testing::_, ::testing::_))
            .WillByDefault(
                [this](const cm::store::NamespaceId& nsId, bool) -> std::shared_ptr<builder::IPolicy>
                {
                    if (m_liveNamespaces.count(nsId.toStr()) == 0)
                    {
                        throw std::runtime_error {"Namespace '" + nsId.toStr() + "' does not exist"};
                    }

                    auto policy = std::make_shared<::testing::NiceMock<builder::mocks::MockPolicy>>();
                    ON_CALL(*policy, assets())
                        .WillByDefault(
                            ::testing::ReturnRefOfCopy(std::unordered_set<base::Name> {base::Name {"asset/test/0"}}));
                    ON_CALL(*policy, expression())
                        .WillByDefault(
                            ::testing::ReturnRefOfCopy(base::Expression {base::And::create(nsId.toStr(), {})}));
                    ON_CALL(*policy, hash()).WillByDefault(::testing::ReturnRefOfCopy("hash of " + nsId.toStr()));
                    return policy;
                });

        m_makeController = [](const std::string&) -> std::shared_ptr<bk::IController>
        {
            return std::make_shared<::testing::NiceMock<bk::mocks::MockController>>();
        };
        m_controllerMaker = std::make_shared<::testing::NiceMock<bk::mocks::MockMakerController>>();
        ON_CALL(*m_controllerMaker, create(::testing::_, ::testing::_, ::testing::_))
            .WillByDefault([this](const base::Expression& expression,
                                  const std::unordered_set<std::string>&,
                                  const std::function<void()>&) { return m_makeController(expression->getName()); });
    }

    void TearDown() override
    {
        // Also reached when an assertion ended the test early: the worker threads must be joined before the mocks
        // they call are destroyed.
        m_eventReady.store(false);
        stopRunningOrchestrator();
        SingletonLocator::unregisterManager<fastmetrics::IManager>();
    }

    std::shared_ptr<router::Orchestrator> startOrchestrator()
    {
        auto prodQueue = std::make_shared<::testing::NiceMock<fastqueue::mocks::MockQueue<router::IngestEvent>>>();
        ON_CALL(*prodQueue, waitPop(::testing::_, ::testing::_))
            .WillByDefault(
                [this](router::IngestEvent& event, int64_t)
                {
                    if (m_eventReady.exchange(false))
                    {
                        event = router::IngestEvent {
                            std::make_shared<json::Json>(R"({"agent":{"id":"001","name":"test"}})"),
                            std::string {"1:/var/log/test.log:"} + EVENT_TEXT};
                        return true;
                    }
                    std::this_thread::yield();
                    return false;
                });

        auto testQueue = std::make_shared<::testing::NiceMock<fastqueue::mocks::MockQueue<router::test::EventTest>>>();
        ON_CALL(*testQueue, waitPop(::testing::_, ::testing::_))
            .WillByDefault(
                [](router::test::EventTest&, int64_t)
                {
                    std::this_thread::yield();
                    return false;
                });

        router::Orchestrator::Options options {.m_numThreads = 1,
                                               .m_wStore = m_store,
                                               .m_builder = m_builder,
                                               .m_controllerMaker = m_controllerMaker,
                                               .m_prodQueue = prodQueue,
                                               .m_testQueue = testQueue,
                                               .m_rawIndexer = m_rawIndexer,
                                               .m_testTimeout = 1000};

        m_runningOrchestrator = std::make_shared<router::Orchestrator>(options);
        m_runningOrchestrator->start();
        return m_runningOrchestrator;
    }

    void stopRunningOrchestrator()
    {
        if (m_runningOrchestrator)
        {
            m_runningOrchestrator->requestShutdown();
            m_runningOrchestrator.reset();
        }
    }

    std::unique_ptr<cm::sync::CMSync> makeSync(const std::shared_ptr<wiconnector::IWIndexerConnector>& indexer,
                                               const std::shared_ptr<router::Orchestrator>& orchestrator)
    {
        // One attempt per indexer request: a failed request is not retried, so nothing waits
        return std::make_unique<cm::sync::CMSync>(indexer, m_crud, m_store, orchestrator, 1, 1);
    }

    // An indexer that publishes the standard space, enabled, with the given content hash
    static std::shared_ptr<::testing::NiceMock<wiconnector::mocks::MockWIndexerConnector>>
    makeIndexer(const std::shared_ptr<std::string>& remoteHash)
    {
        auto indexer = std::make_shared<::testing::NiceMock<wiconnector::mocks::MockWIndexerConnector>>();
        ON_CALL(*indexer, existsPolicy(::testing::_))
            .WillByDefault([](std::string_view space) { return space == "standard"; });
        ON_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillByDefault(::testing::Return(true));
        ON_CALL(*indexer, getPolicyHashAndEnabled(::testing::_, ::testing::_))
            .WillByDefault([remoteHash](std::string_view, const std::optional<std::string_view>&)
                           { return std::optional(std::make_pair(*remoteHash, true)); });
        ON_CALL(*indexer, getPolicy(::testing::_, ::testing::_))
            .WillByDefault([](std::string_view, const std::optional<std::string_view>&)
                           { return std::optional(wiconnector::PolicyResources {}); });
        return indexer;
    }

    // An indexer that cannot be reached: every request fails
    static std::shared_ptr<::testing::NiceMock<wiconnector::mocks::MockWIndexerConnector>> makeUnreachableIndexer()
    {
        auto indexer = std::make_shared<::testing::NiceMock<wiconnector::mocks::MockWIndexerConnector>>();
        const auto unreachable = [](auto&&...) -> bool
        {
            throw std::runtime_error {"wazuh-indexer is unreachable"};
        };
        ON_CALL(*indexer, existsPolicy(::testing::_)).WillByDefault(unreachable);
        ON_CALL(*indexer, isConsumerReadyForSync(::testing::_)).WillByDefault(unreachable);
        ON_CALL(*indexer, getPolicyHashAndEnabled(::testing::_, ::testing::_))
            .WillByDefault([](std::string_view,
                              const std::optional<std::string_view>&) -> std::optional<std::pair<std::string, bool>>
                           { throw std::runtime_error {"wazuh-indexer is unreachable"}; });
        ON_CALL(*indexer, getPolicy(::testing::_, ::testing::_))
            .WillByDefault([](std::string_view,
                              const std::optional<std::string_view>&) -> std::optional<wiconnector::PolicyResources>
                           { throw std::runtime_error {"wazuh-indexer is unreachable"}; });
        return indexer;
    }
};

TEST_F(CMSyncRouterRestartTest, CycleCutByShutdownKeepsTheRouteForARestartWithoutIndexer)
{
    // First generation: a normal cycle deploys the route on a first namespace
    auto remoteHash = std::make_shared<std::string>("first content");
    auto indexer = makeIndexer(remoteHash);
    auto orchestrator = startOrchestrator();
    auto sync = makeSync(indexer, orchestrator);

    sync->synchronize();

    ASSERT_EQ(m_importedNamespaces.size(), 1U);
    const auto previousNamespace = m_importedNamespaces.front();
    {
        const auto entry = orchestrator->getEntry(ROUTE_NAME);
        ASSERT_FALSE(base::isError(entry)) << base::getError(entry).message;
        ASSERT_EQ(base::getResponse(entry).status(), router::env::State::ENABLED);
        ASSERT_EQ(base::getResponse(entry).namespaceId().toStr(), previousNamespace);
    }

    // The content changes, and the engine is asked to stop while the new namespace is being downloaded: CMSync
    // first and then the orchestrator, as the exit handler does. The cycle is past its last shutdown check.
    *remoteHash = "second content";
    m_onImport = [&](const std::string&)
    {
        sync->requestShutdown();
        stopRunningOrchestrator();
    };

    const auto cutCycleLogs = captureLogs([&]() { sync->synchronize(); });
    m_onImport = nullptr;

    ASSERT_EQ(m_importedNamespaces.size(), 2U);
    const auto abandonedNamespace = m_importedNamespaces.back();
    ASSERT_NE(abandonedNamespace, previousNamespace);

    // Nothing was committed: only the namespace of the cut cycle is gone, and the stop logged no problem
    EXPECT_EQ(m_deletedNamespaces, std::vector<std::string> {abandonedNamespace});
    EXPECT_EQ(m_liveNamespaces, std::set<std::string> {previousNamespace});
    EXPECT_EQ(countAtLevel(cutCycleLogs.warn, "warning", ""), 0) << cutCycleLogs.warn;
    EXPECT_EQ(countAtLevel(cutCycleLogs.warn, "error", ""), 0) << cutCycleLogs.warn;

    sync.reset();
    orchestrator.reset();

    // Second generation, from the same store, with the indexer down. Only the previous namespace may get a
    // controller, and that controller must receive the event once.
    // Shared with the controller, which a worker thread may still call if an assertion ends this test early
    auto delivered = std::make_shared<std::promise<std::string>>();
    auto deliveredEvent = delivered->get_future();
    auto deliveredOnce = std::make_shared<std::atomic<bool>>(false);
    std::shared_ptr<::testing::NiceMock<bk::mocks::MockController>> restoredController;
    std::vector<std::string> otherNamespacesBuilt;

    m_makeController = [&](const std::string& namespaceId) -> std::shared_ptr<bk::IController>
    {
        auto controller = std::make_shared<::testing::NiceMock<bk::mocks::MockController>>();
        if (namespaceId != previousNamespace)
        {
            otherNamespacesBuilt.push_back(namespaceId);
            return controller;
        }

        EXPECT_CALL(*controller, ingest(::testing::_))
            .Times(1)
            .WillOnce(
                [delivered, deliveredOnce](base::Event&& event)
                {
                    if (!deliveredOnce->exchange(true))
                    {
                        delivered->set_value(event->str());
                    }
                });
        restoredController = controller;
        return controller;
    };

    auto restartedOrchestrator = startOrchestrator();
    auto unreachableIndexer = makeUnreachableIndexer();
    auto restartedSync = makeSync(unreachableIndexer, restartedOrchestrator);

    restartedSync->synchronize();

    {
        const auto entry = restartedOrchestrator->getEntry(ROUTE_NAME);
        ASSERT_FALSE(base::isError(entry)) << base::getError(entry).message;
        EXPECT_EQ(base::getResponse(entry).status(), router::env::State::ENABLED);
        EXPECT_EQ(base::getResponse(entry).namespaceId().toStr(), previousNamespace);
    }
    ASSERT_NE(restoredController, nullptr);
    EXPECT_TRUE(otherNamespacesBuilt.empty());
    EXPECT_TRUE(m_deletedNamespaces == std::vector<std::string> {abandonedNamespace});

    const auto spaces = restartedSync->getSpacesStatus();
    ASSERT_FALSE(spaces.empty());
    EXPECT_EQ(spaces.front().name, "standard");
    EXPECT_TRUE(spaces.front().available);

    // The restored route processes an event
    m_eventReady.store(true);
    ASSERT_EQ(deliveredEvent.wait_for(HANG_SAFEGUARD), std::future_status::ready)
        << "The event never reached the controller of the restored route";
    EXPECT_NE(deliveredEvent.get().find(EVENT_TEXT), std::string::npos);

    // Once the workers are joined no further delivery can happen: exactly one
    stopRunningOrchestrator();
    EXPECT_TRUE(::testing::Mock::VerifyAndClearExpectations(restoredController.get()));
}
