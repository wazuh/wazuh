/*
 * Wazuh Inventory Harvester - Mirror completeness unit tests
 * Copyright (C) 2015, Wazuh Inc.
 * November 30, 2026.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <chrono>
#include <future>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <thread>
#include <tuple>

#include "MockIndexerConnector.hpp"
#include "MockSocketDBWrapper.hpp"
#include "MockSystemContext.hpp"
#include "common/indexSync.hpp"
#include "systemInventory/mirrorCompleteness.hpp"

using ::testing::_;
using ::testing::AllOf;
using ::testing::Gt;
using ::testing::IsEmpty;
using ::testing::Le;
using ::testing::NiceMock;
using ::testing::Optional;
using ::testing::Return;
using ::testing::SaveArg;
using ::testing::SetArgReferee;
using ::testing::SizeIs;
using ::testing::Throw;

namespace
{
    using Type = MockSystemContext::AffectedComponentType;
    using Connectors = std::map<Type, std::unique_ptr<MockIndexerConnector>, std::less<>>;
    using MirrorCheck = MirrorCompleteness<MockSystemContext, MockIndexerConnector, MockSocketDBWrapper>;
    using Ids = std::unordered_set<std::string>;
    using Guard = std::function<std::optional<Ids>(const std::string&)>;
    // The guard's answer when the reconciliation is skipped.
    const std::optional<Ids> SKIPPED {std::nullopt};
    // The guard's answer when the reconciliation runs and may delete whatever the mirror lacks.
    const std::optional<Ids> ALLOWED {Ids {}};
    // The budget of a whole check is 5 s; every page is asked for with what is left of it.
    const auto TIMEOUT = Optional(AllOf(Gt(std::chrono::milliseconds::zero()), Le(std::chrono::seconds(5))));
    constexpr auto NO_DATA_REQUEST {"syscollector_packages dbsync no_data {\"begin\":\"a\",\"end\":\"z\",\"id\":43}"};

    // The page after rowid `after` ("" for the first one).
    std::string pageQuery(const std::string& after,
                          const std::string& table = "sys_programs",
                          const std::string& column = "item_id",
                          const std::string& limit = "400",
                          const std::string& keys = "")
    {
        return "agent 001 sql SELECT rowid, COALESCE(CAST(" + column + " AS TEXT), '') AS id" +
               (keys.empty() ? "" : ", " + keys + " AS keys") + " FROM " + table +
               (after.empty() ? "" : " WHERE rowid > " + after) + " ORDER BY rowid LIMIT " + limit;
    }

    constexpr auto SERVICE_KEYS {"COALESCE(service_id, '')"};
    constexpr auto EXTENSION_KEYS {
        "COALESCE(browser_name, '') || COALESCE(user_id, '') || COALESCE(browser_profile_path, '') || "
        "COALESCE(package_name, '') || COALESCE(package_version, '')"};

    // A page of rows with consecutive rowids from `firstRowid`.
    nlohmann::json rows(const std::vector<std::string>& ids, int64_t firstRowid = 1)
    {
        auto page = nlohmann::json::array();
        for (const auto& id : ids)
        {
            page.push_back({{"rowid", firstRowid++}, {"id", id}});
        }
        return page;
    }
} // namespace

/**
 * @brief The handler hands the component's connector a guard; the connector's sync worker runs it before the
 * reconciliation. These tests capture the guard the mock connector receives and run it in place of the worker: it
 * answers the documents the reconciliation must keep, or that it is skipped. An item is asked for when it is still
 * missing one session later, so most tests run two sessions (42, then 43).
 */
class InventoryHarvesterMirrorCompletenessTest : public ::testing::Test
{
protected:
    Connectors m_connectors;
    MockSocketDBWrapper m_wdb;
    std::vector<std::pair<std::string, std::string>> m_sent;
    std::shared_ptr<NiceMock<MockSystemContext>> m_context;
    std::shared_ptr<MirrorCheck> m_check;
    std::shared_ptr<AbstractHandler<std::shared_ptr<MockSystemContext>>> m_chain;
    Guard m_guard;
    int64_t m_session {42};

    void SetUp() override
    {
        connector(Type::Package);
        m_context = std::make_shared<NiceMock<MockSystemContext>>();
        ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::Package));
        ON_CALL(*m_context, agentId()).WillByDefault(Return("001"));
        ON_CALL(*m_context, syncAttributesType()).WillByDefault(Return("syscollector_packages"));
        ON_CALL(*m_context, syncRangeBegin()).WillByDefault(Return("a"));
        ON_CALL(*m_context, syncRangeEnd()).WillByDefault(Return("z"));
        ON_CALL(*m_context, syncSessionId()).WillByDefault([this]() { return m_session; });
        chain([this](std::string_view agentId, const std::string& message) { m_sent.emplace_back(agentId, message); });
    }

    void chain(std::function<void(std::string_view, const std::string&)> sender,
               std::chrono::milliseconds budget = std::chrono::seconds(5))
    {
        m_check = std::make_shared<MirrorCheck>(m_connectors, m_wdb, std::move(sender), budget);
        m_chain = m_check;
        m_chain->setLast(std::make_shared<IndexSync<MockSystemContext, MockIndexerConnector>>(m_connectors));
    }

    // A connector for the component whose guarded sync requests hand their guard to the test.
    MockIndexerConnector& connector(Type type)
    {
        auto& mock = *m_connectors.emplace(type, std::make_unique<NiceMock<MockIndexerConnector>>()).first->second;
        ON_CALL(mock, pendingMirrorWrites()).WillByDefault(Return(0));
        ON_CALL(mock, appliedMirrorWrites()).WillByDefault(Return(0));
        ON_CALL(mock, sync(_, _)).WillByDefault(SaveArg<1>(&m_guard));
        return mock;
    }

    MockIndexerConnector& packages()
    {
        return *m_connectors.at(Type::Package);
    }

    // wazuh-db holds these IDs, in one page.
    void wdbIds(const std::vector<std::string>& ids, int times = 1)
    {
        EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT)).Times(times).WillRepeatedly(SetArgReferee<1>(rows(ids)));
    }

    // Processes the integrity check and runs the guard it produced, as the sync worker would: the documents the
    // reconciliation must keep, or std::nullopt when it is skipped.
    std::optional<Ids> run()
    {
        m_guard = nullptr;
        EXPECT_EQ(m_chain->handleRequest(m_context), nullptr);
        EXPECT_TRUE(m_guard) << "no guarded sync was requested";
        return m_guard ? m_guard("001") : std::optional<Ids> {};
    }

    // The same, for the next sync session of the agent.
    std::optional<Ids> runNextSession()
    {
        ++m_session;
        return run();
    }
};

TEST_F(InventoryHarvesterMirrorCompletenessTest, TheEventThreadOnlyHandsTheConnectorAGuard)
{
    EXPECT_CALL(packages(), agentDocumentIds(_)).Times(0);
    EXPECT_CALL(m_wdb, query(_, _, _)).Times(0);
    EXPECT_CALL(packages(), sync(_)).Times(0);
    EXPECT_CALL(packages(), sync("001", _)).WillOnce(SaveArg<1>(&m_guard));

    EXPECT_EQ(m_chain->handleRequest(m_context), nullptr);

    EXPECT_TRUE(m_guard);
    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, CompleteMirrorAllowsTheIndexSync)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1", "001_p2"}));
    wdbIds({"p1", "p2"});
    EXPECT_CALL(packages(), sync(_)).Times(0);

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, StaleMirrorEntriesDoNotBlockTheIndexSync)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_old", "001_p1", "001_p2"}));
    wdbIds({"p1", "p2"});

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, MissingItemsAreKeptAndRequestedWhenStillMissingNextSession)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2", "p3"}, 2);

    // First sighting: the items may still be on their way. The reconciliation runs and keeps their documents.
    EXPECT_EQ(run(), (Ids {"001_p2", "001_p3"}));
    EXPECT_TRUE(m_sent.empty());

    // Still missing one session later: the agent is asked for its full state with the session of that check.
    EXPECT_EQ(runNextSession(), (Ids {"001_p2", "001_p3"}));
    ASSERT_EQ(m_sent.size(), 1);
    EXPECT_EQ(m_sent.front().first, "001");
    EXPECT_EQ(m_sent.front().second, NO_DATA_REQUEST);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, SameCountDifferentIdsIsAPartialMirror)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_a", "001_b"}));
    wdbIds({"b", "c"}, 2);

    EXPECT_EQ(run(), Ids {"001_c"});
    EXPECT_EQ(runNextSession(), Ids {"001_c"});

    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, ItemsInFlightAtEverySessionAreKeptAndNeverRequested)
{
    // A table that changes at every scan: the events of each scan are still behind its integrity check, so the
    // mirror lacks a different item every time. None of them is missing twice in a row, and the reconciliation runs
    // at every session without deleting them.
    EXPECT_CALL(packages(), agentDocumentIds("001"))
        .WillOnce(Return(Ids {"001_p1"}))
        .WillOnce(Return(Ids {"001_p1", "001_p2"}))
        .WillOnce(Return(Ids {"001_p1", "001_p2", "001_p3"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(rows({"p1", "p2"})))
        .WillOnce(SetArgReferee<1>(rows({"p1", "p2", "p3"})))
        .WillOnce(SetArgReferee<1>(rows({"p1", "p2", "p3", "p4"})));

    EXPECT_EQ(run(), Ids {"001_p2"});
    EXPECT_EQ(runNextSession(), Ids {"001_p3"});
    EXPECT_EQ(runNextSession(), Ids {"001_p4"});

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, ADeletionAheadOfWazuhDBIsNotRequested)
{
    // The delete reached the mirror through the router before wazuh-db processed it: the row counts as missing
    // once, and is gone from wazuh-db by the next session.
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(rows({"p1", "p2"})))
        .WillOnce(SetArgReferee<1>(rows({"p1"})));

    EXPECT_EQ(run(), Ids {"001_p2"});
    EXPECT_EQ(runNextSession(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, ACheckSupersededByANewerSessionIsSkipped)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 2);

    EXPECT_EQ(run(), Ids {"001_p2"});
    // Two checks queued before either guard runs (the sync worker lags): the older one must not ask with a session
    // the agent has already left.
    ++m_session;
    m_chain->handleRequest(m_context);
    const auto older = m_guard;
    ++m_session;
    m_chain->handleRequest(m_context);
    const auto newer = m_guard;

    EXPECT_EQ(older("001"), SKIPPED);
    EXPECT_TRUE(m_sent.empty());
    EXPECT_EQ(newer("001"), Ids {"001_p2"});
    ASSERT_EQ(m_sent.size(), 1);
    EXPECT_EQ(m_sent.front().second, "syscollector_packages dbsync no_data {\"begin\":\"a\",\"end\":\"z\",\"id\":44}");
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, ANewerSessionDuringTheReadStopsTheRequest)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    std::promise<void> reading;
    std::promise<void> newerRegistered;
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(rows({"p1", "p2"})))
        .WillOnce(
            [&](const std::string&, nlohmann::json& response, const std::optional<std::chrono::milliseconds>&)
            {
                reading.set_value();
                newerRegistered.get_future().wait();
                response = rows({"p1", "p2"});
            });

    EXPECT_EQ(run(), Ids {"001_p2"});
    ++m_session;
    m_chain->handleRequest(m_context);
    const auto guard = m_guard;
    std::thread worker([&guard]() { EXPECT_EQ(guard("001"), SKIPPED); });

    // While that check reads wazuh-db, the agent starts a newer session: the old check must not ask with its id.
    reading.get_future().wait();
    ++m_session;
    m_chain->handleRequest(m_context);
    newerRegistered.set_value();
    worker.join();

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, TheGuardCarriesTheSessionOfItsOwnCheck)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 2);
    EXPECT_CALL(*m_context, syncRangeBegin()).WillOnce(Return("a")).WillOnce(Return("b"));

    run();
    runNextSession();

    ASSERT_EQ(m_sent.size(), 1);
    EXPECT_EQ(m_sent.front().second, "syscollector_packages dbsync no_data {\"begin\":\"b\",\"end\":\"z\",\"id\":43}");
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, IdsAreReadFromWazuhDBInPages)
{
    std::vector<std::string> first(400);
    Ids mirror;
    for (std::size_t i = 0; i < first.size(); ++i)
    {
        first[i] = "p" + std::to_string(1000 + i);
        mirror.insert("001_" + first[i]);
    }
    mirror.insert("001_p9999");
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(mirror));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT)).WillOnce(SetArgReferee<1>(rows(first)));
    EXPECT_CALL(m_wdb, query(pageQuery("400"), _, TIMEOUT)).WillOnce(SetArgReferee<1>(rows({"p9999"}, 401)));

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, OversizedPageIsReadAgainWithFewerRows)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1", "001_p2"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT))
        .WillOnce(Throw(std::runtime_error("Error parsing JSON response: [{\"id\":\"p1\"},{\"id\":\"p")));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_programs", "item_id", "100"), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(rows({"p1", "p2"})));

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, NumericIdsAreComparedAsText)
{
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::Process));
    auto& processes = connector(Type::Process);
    EXPECT_CALL(processes, agentDocumentIds("001")).WillOnce(Return(Ids {"001_1", "001_42"}));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_processes", "pid"), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(nlohmann::json::array({{{"rowid", 1}, {"id", 1}}, {{"rowid", 2}, {"id", "42"}}})));

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, PidsAreTheOnesTheProcessBuilderConverts)
{
    // The process builder converts the pid with std::stoull and names the document after the raw text: "12abc"
    // becomes a document, "n/a" and a pid out of range do not.
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::Process));
    auto& processes = connector(Type::Process);
    EXPECT_CALL(processes, agentDocumentIds("001")).WillOnce(Return(Ids {"001_7"}));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_processes", "pid"), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(rows({"7", "n/a", "12abc", "99999999999999999999"})));

    EXPECT_EQ(run(), Ids {"001_12abc"});
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, EmptyIdsNeverBecomeDocumentsAndAreNotWaitedFor)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    wdbIds({"", "p1"});

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, EmptyHardwareSerialIsTheUnknownDocument)
{
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::Hardware));
    ON_CALL(*m_context, syncAttributesType()).WillByDefault(Return("syscollector_hwinfo"));
    auto& hardware = connector(Type::Hardware);
    EXPECT_CALL(hardware, agentDocumentIds("001"))
        .WillOnce(Return(Ids {}))
        .WillOnce(Return(Ids {}))
        .WillOnce(Return(Ids {"001_unknown"}));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_hwinfo", "board_serial"), _, TIMEOUT))
        .Times(3)
        .WillRepeatedly(SetArgReferee<1>(rows({""})));

    EXPECT_EQ(run(), Ids {"001_unknown"});
    EXPECT_EQ(runNextSession(), Ids {"001_unknown"});
    EXPECT_EQ(runNextSession(), ALLOWED);

    ASSERT_EQ(m_sent.size(), 1);
    EXPECT_EQ(m_sent.front().second, "syscollector_hwinfo dbsync no_data {\"begin\":\"a\",\"end\":\"z\",\"id\":43}");
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, EmptySystemNameIsADocument)
{
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::System));
    auto& system = connector(Type::System);
    EXPECT_CALL(system, agentDocumentIds("001")).WillOnce(Return(Ids {"001_"}));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_osinfo", "os_name"), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(rows({""})));

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, TheSameSessionIsNotCountedTwice)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(3).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 3);

    // The check of a session processed twice (a retried integrity check) is one sighting.
    run();
    run();
    EXPECT_TRUE(m_sent.empty());
    runNextSession();
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, NoRequestWhileTheQueueDoesNotAdvance)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(4).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 4);
    // The indexer is unavailable: the queue only grows and nothing is applied across sessions. A resend could
    // not be applied either.
    EXPECT_CALL(packages(), pendingMirrorWrites()).WillOnce(Return(7)).WillRepeatedly(Return(9));
    EXPECT_CALL(packages(), appliedMirrorWrites())
        .WillOnce(Return(0))
        .WillOnce(Return(0))
        .WillOnce(Return(0))
        .WillOnce(Return(9));

    EXPECT_EQ(run(), Ids {"001_p2"});
    EXPECT_EQ(runNextSession(), Ids {"001_p2"});
    EXPECT_EQ(runNextSession(), Ids {"001_p2"});
    EXPECT_TRUE(m_sent.empty());

    // The indexer is back and the connector applied what was queued at the sighting: the items are still missing,
    // the request goes out.
    EXPECT_EQ(runNextSession(), Ids {"001_p2"});
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, WritesQueuedAtTheLastCheckHoldTheRequestUntilApplied)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(3).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 3);
    // A slow but moving connector, with a backlog longer than a scan interval: 600 writes were queued at the
    // sighting, and p2 may be among them until 600 more have been applied.
    EXPECT_CALL(packages(), pendingMirrorWrites()).WillOnce(Return(600)).WillOnce(Return(500)).WillOnce(Return(400));
    EXPECT_CALL(packages(), appliedMirrorWrites()).WillOnce(Return(5000)).WillOnce(Return(5400)).WillOnce(Return(5600));

    run();
    runNextSession();
    EXPECT_TRUE(m_sent.empty());
    runNextSession();
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, QueueRefilledToTheSameDepthDoesNotStarveTheRequest)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 2);
    // Steady load: the queue drained and refilled to the same depth between the two checks.
    ON_CALL(packages(), pendingMirrorWrites()).WillByDefault(Return(5));
    EXPECT_CALL(packages(), appliedMirrorWrites()).WillOnce(Return(0)).WillOnce(Return(5));

    run();
    EXPECT_TRUE(m_sent.empty());
    runNextSession();
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, DrainedQueueWithoutProgressLiftsTheWait)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 2);
    // The first check ran between the last batch's count and its pop: the final count next to a queue about to
    // drain. Nothing else is ever applied, but the empty queue is enough.
    EXPECT_CALL(packages(), pendingMirrorWrites()).WillOnce(Return(9)).WillOnce(Return(0));
    EXPECT_CALL(packages(), appliedMirrorWrites()).WillOnce(Return(9)).WillOnce(Return(9));

    run();
    EXPECT_TRUE(m_sent.empty());
    runNextSession();
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, ResendsThatLeaveTheItemsMissingSpaceOut)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(14).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 14);

    // First resend after two checks, the second after four more, the third after eight more.
    std::vector<std::size_t> sentAfter;
    for (int session = 1; session <= 14; ++session)
    {
        EXPECT_EQ(runNextSession(), Ids {"001_p2"});
        sentAfter.push_back(m_sent.size());
    }
    EXPECT_EQ(sentAfter, (std::vector<std::size_t> {0, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 3}));
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, AResendStillLandingDelaysTheNextOne)
{
    // A resend arriving at a few items per scan interval: the missing set shrinks at every check, and the next
    // resend is only asked for once it stops shrinking.
    EXPECT_CALL(packages(), agentDocumentIds("001"))
        .WillOnce(Return(Ids {"001_p1"}))
        .WillOnce(Return(Ids {"001_p1"}))
        .WillOnce(Return(Ids {"001_p1"}))
        .WillOnce(Return(Ids {"001_p1", "001_p2"}))
        .WillOnce(Return(Ids {"001_p1", "001_p2", "001_p3"}))
        .WillRepeatedly(Return(Ids {"001_p1", "001_p2", "001_p3", "001_p4"}));
    wdbIds({"p1", "p2", "p3", "p4", "p5"}, 8);

    std::vector<std::size_t> sentAfter;
    for (int session = 1; session <= 8; ++session)
    {
        runNextSession();
        sentAfter.push_back(m_sent.size());
    }
    // Without the landing rule the second resend would go out at the sixth check, while p4 was still arriving.
    EXPECT_EQ(sentAfter, (std::vector<std::size_t> {0, 1, 1, 1, 1, 1, 1, 2}));
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, AServiceWithoutAnIdNeverBecomesADocumentAndIsNotWaitedFor)
{
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::Service));
    auto& services = connector(Type::Service);
    EXPECT_CALL(services, agentDocumentIds("001")).WillOnce(Return(Ids {"001_s1"}));
    // The service builder rejects a row without a service ID, so the check reads that field too.
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_services", "item_id", "400", SERVICE_KEYS), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(nlohmann::json::array(
            {{{"rowid", 1}, {"id", "s1"}, {"keys", "sshd"}}, {{"rowid", 2}, {"id", "s2"}, {"keys", ""}}})));

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, ABrowserExtensionWithoutKeyFieldsIsNotWaitedFor)
{
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::BrowserExtension));
    auto& extensions = connector(Type::BrowserExtension);
    EXPECT_CALL(extensions, agentDocumentIds("001"))
        .WillOnce(Return(Ids {"001_e1", "001_e3"}))
        .WillOnce(Return(Ids {"001_e1"}))
        .WillOnce(Return(Ids {"001_e1"}));
    // The extension builder rejects a row whose key fields are all empty; one with any of them is a document.
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_browser_extensions", "item_id", "400", EXTENSION_KEYS), _, TIMEOUT))
        .Times(3)
        .WillRepeatedly(SetArgReferee<1>(nlohmann::json::array({{{"rowid", 1}, {"id", "e1"}, {"keys", "chrome"}},
                                                                {{"rowid", 2}, {"id", "e2"}, {"keys", ""}},
                                                                {{"rowid", 3}, {"id", "e3"}, {"keys", "firefox"}}})));

    // e2 is not a document and is not waited for; e3 is, and it is asked for when still missing a session later.
    EXPECT_EQ(run(), ALLOWED);
    EXPECT_EQ(runNextSession(), Ids {"001_e3"});
    EXPECT_EQ(runNextSession(), Ids {"001_e3"});

    ASSERT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, TheEventThreadIsNotHeldByASlowRead)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    std::promise<void> reading;
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _))
        .WillOnce(
            [&reading](const std::string&, nlohmann::json& response, const std::optional<std::chrono::milliseconds>&)
            {
                reading.set_value();
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                response = rows({"p1"});
            });

    m_chain->handleRequest(m_context);
    const auto guard = m_guard;
    std::thread worker([&guard]() { EXPECT_EQ(guard("001"), ALLOWED); });
    reading.get_future().wait();

    // The next integrity check arrives while the read holds the wazuh-db client: handing out its guard must not
    // wait for the read.
    const auto started = std::chrono::steady_clock::now();
    ++m_session;
    m_chain->handleRequest(m_context);
    const auto handled = std::chrono::steady_clock::now() - started;
    worker.join();

    EXPECT_LT(handled, std::chrono::milliseconds(50));
    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, TheEventThreadIsNotHeldByASlowRequest)
{
    std::promise<void> sending;
    chain(
        [this, &sending](std::string_view agentId, const std::string& message)
        {
            // A full remoted queue: the send waits for its timeout.
            sending.set_value();
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            m_sent.emplace_back(agentId, message);
        });
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 2);

    run();
    ++m_session;
    m_chain->handleRequest(m_context);
    const auto guard = m_guard;
    std::thread worker([&guard]() { EXPECT_EQ(guard("001"), Ids {"001_p2"}); });
    sending.get_future().wait();

    // The next integrity check arrives while the request is being sent: handing out its guard must not wait.
    const auto started = std::chrono::steady_clock::now();
    ++m_session;
    m_chain->handleRequest(m_context);
    const auto handled = std::chrono::steady_clock::now() - started;
    worker.join();

    EXPECT_LT(handled, std::chrono::milliseconds(50));
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, TheCursorIsTheRowidOfTheLastRowRead)
{
    // rowids need not be consecutive: the next page starts after the last rowid read, whatever the ID says.
    std::vector<std::string> first(400);
    Ids mirror;
    for (std::size_t i = 0; i < first.size(); ++i)
    {
        first[i] = "p" + std::to_string(1000 + i);
        mirror.insert("001_" + first[i]);
    }
    first.back() = "O'Brien";
    mirror.insert("001_O'Brien");
    auto page = rows(first, 10);
    page.back()["rowid"] = 7000;
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(mirror));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT)).WillOnce(SetArgReferee<1>(page));
    EXPECT_CALL(m_wdb, query(pageQuery("7000"), _, TIMEOUT)).WillOnce(SetArgReferee<1>(rows({})));

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, WazuhDBTimeoutPausesTheChecks)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _)).WillOnce(Throw(std::runtime_error("DB query timed out")));

    EXPECT_EQ(run(), SKIPPED);
    // Within the cooldown wazuh-db is not queried again and nothing is reconciled.
    EXPECT_EQ(runNextSession(), SKIPPED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, TheCooldownIsSharedByEveryComponent)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _)).WillOnce(Throw(std::runtime_error("DB query timed out")));
    EXPECT_EQ(run(), SKIPPED);

    // wazuh-db is one for all: the users check of the same pause asks nothing either.
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::User));
    auto& users = connector(Type::User);
    EXPECT_CALL(users, agentDocumentIds("001")).WillOnce(Return(Ids {"001_root"}));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_users", "user_name"), _, _)).Times(0);
    EXPECT_EQ(run(), SKIPPED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, AnAgentMissingFromGlobalDBSkipsWithoutACooldown)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    // Enrolled on the master, not yet in this worker's global.db: wazuh-db refuses the agent's tables.
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT))
        .WillOnce(Throw(std::runtime_error("DB query error: Agent not found")))
        .WillOnce(SetArgReferee<1>(rows({"p1"})));

    EXPECT_EQ(run(), SKIPPED);
    EXPECT_EQ(runNextSession(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, LaterPagesGetWhatIsLeftOfTheBudget)
{
    std::vector<std::string> fullPage(400);
    for (std::size_t i = 0; i < fullPage.size(); ++i)
    {
        fullPage[i] = "p" + std::to_string(1000 + i);
    }
    std::vector<std::chrono::milliseconds> timeouts;
    const auto answer = [&timeouts](const nlohmann::json& page, std::chrono::milliseconds delay)
    {
        return [&timeouts, page, delay](const std::string&,
                                        nlohmann::json& response,
                                        const std::optional<std::chrono::milliseconds>& timeout)
        {
            timeouts.push_back(timeout.value());
            std::this_thread::sleep_for(delay);
            response = page;
        };
    };
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1000"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT))
        .WillOnce(answer(rows(fullPage), std::chrono::milliseconds(30)));
    EXPECT_CALL(m_wdb, query(pageQuery("400"), _, TIMEOUT))
        .WillOnce(answer(rows({}), std::chrono::milliseconds::zero()));

    EXPECT_THAT(run(), Optional(SizeIs(399)));

    ASSERT_EQ(timeouts.size(), 2u);
    EXPECT_LE(timeouts[1], timeouts[0] - std::chrono::milliseconds(30));
    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, SlowPagesExhaustTheBudgetOfTheWholeCheck)
{
    chain([this](std::string_view agentId, const std::string& message) { m_sent.emplace_back(agentId, message); },
          std::chrono::milliseconds(50));
    std::vector<std::string> fullPage(400);
    for (std::size_t i = 0; i < fullPage.size(); ++i)
    {
        fullPage[i] = "p" + std::to_string(1000 + i);
    }
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1000"}));
    // Each page answers within its own timeout, but the first one leaves nothing for the second.
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _))
        .WillOnce(
            [page = rows(fullPage)](
                const std::string&, nlohmann::json& response, const std::optional<std::chrono::milliseconds>&)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(80));
                response = page;
            });
    EXPECT_CALL(m_wdb, query(pageQuery("400"), _, _)).Times(0);

    EXPECT_EQ(run(), SKIPPED);
    // The exhausted budget pauses the checks like a timeout: nothing is asked within the cooldown.
    EXPECT_EQ(runNextSession(), SKIPPED);

    EXPECT_TRUE(m_sent.empty());
}

class InventoryHarvesterMirrorSourceTest
    : public InventoryHarvesterMirrorCompletenessTest
    , public ::testing::WithParamInterface<std::tuple<Type, const char*, const char*>>
{
};

TEST_P(InventoryHarvesterMirrorSourceTest, EveryComponentReadsItsOwnTableAndColumn)
{
    const auto [type, table, column] = GetParam();
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(type));
    auto& mock = type == Type::Package ? packages() : connector(type);
    EXPECT_CALL(mock, agentDocumentIds("001")).WillOnce(Return(Ids {"001_x"}));
    const std::string keys = type == Type::Service            ? SERVICE_KEYS
                             : type == Type::BrowserExtension ? EXTENSION_KEYS
                                                              : "";
    EXPECT_CALL(m_wdb, query(pageQuery("", table, column, "400", keys), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(rows({"x"})));

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

INSTANTIATE_TEST_SUITE_P(Sources,
                         InventoryHarvesterMirrorSourceTest,
                         ::testing::Values(std::make_tuple(Type::Package, "sys_programs", "item_id"),
                                           std::make_tuple(Type::Process, "sys_processes", "pid"),
                                           std::make_tuple(Type::System, "sys_osinfo", "os_name"),
                                           std::make_tuple(Type::Port, "sys_ports", "item_id"),
                                           std::make_tuple(Type::Hotfix, "sys_hotfixes", "hotfix"),
                                           std::make_tuple(Type::Hardware, "sys_hwinfo", "board_serial"),
                                           std::make_tuple(Type::NetProto, "sys_netproto", "item_id"),
                                           std::make_tuple(Type::NetIface, "sys_netiface", "item_id"),
                                           std::make_tuple(Type::NetworkAddress, "sys_netaddr", "item_id"),
                                           std::make_tuple(Type::User, "sys_users", "user_name"),
                                           std::make_tuple(Type::Group, "sys_groups", "group_name"),
                                           std::make_tuple(Type::BrowserExtension, "sys_browser_extensions", "item_id"),
                                           std::make_tuple(Type::Service, "sys_services", "item_id")));

TEST_F(InventoryHarvesterMirrorCompletenessTest, OneRequestPerSyncSession)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(3).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 3);

    run();
    runNextSession();
    EXPECT_EQ(m_sent.size(), 1);
    // The same session checked again after its request: the documents are still kept, the request is not repeated.
    EXPECT_EQ(run(), Ids {"001_p2"});
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, MirrorFilledAgainAllowsTheIndexSync)
{
    EXPECT_CALL(packages(), agentDocumentIds("001"))
        .WillOnce(Return(Ids {"001_p1"}))
        .WillOnce(Return(Ids {"001_p1", "001_p2"}));
    wdbIds({"p1", "p2"}, 2);

    EXPECT_EQ(run(), Ids {"001_p2"});
    EXPECT_EQ(runNextSession(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, AFilledMirrorResetsTheSpacingOfTheResends)
{
    EXPECT_CALL(packages(), agentDocumentIds("001"))
        .WillOnce(Return(Ids {"001_p1"}))
        .WillOnce(Return(Ids {"001_p1"}))
        .WillOnce(Return(Ids {"001_p1", "001_p2"}))
        .WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 5);

    runNextSession();
    runNextSession();
    EXPECT_EQ(m_sent.size(), 1);
    // The resend filled the mirror: a later loss is asked for after two checks again, not four.
    EXPECT_EQ(runNextSession(), ALLOWED);
    runNextSession();
    runNextSession();
    EXPECT_EQ(m_sent.size(), 2);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, ARemovedAgentIsForgotten)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(3).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 3);

    run();
    // The agent removal event goes through the step that drops the agent's state.
    ForgetMirrorCheckState<MockSystemContext, MirrorCheck> forget {m_check};
    EXPECT_EQ(forget.handleRequest(m_context), m_context);

    // Its sighting is gone: the next session is a first sighting again.
    runNextSession();
    EXPECT_TRUE(m_sent.empty());
    runNextSession();
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, NoMirrorAllowsTheIndexSyncWithoutQueryingWazuhDB)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(std::nullopt));
    EXPECT_CALL(m_wdb, query(_, _, _)).Times(0);

    EXPECT_EQ(run(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, ComponentWithoutATableSyncsUnguarded)
{
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::Invalid));
    auto& other = connector(Type::Invalid);
    EXPECT_CALL(other, sync(_, _)).Times(0);
    EXPECT_CALL(other, sync("001")).Times(1);
    EXPECT_CALL(m_wdb, query(_, _, _)).Times(0);

    m_chain->handleRequest(m_context);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, WazuhDBErrorSkipsTheIndexSync)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _)).WillOnce(Throw(std::runtime_error("Cannot execute SQL query")));

    EXPECT_EQ(run(), SKIPPED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, UnexpectedWazuhDBResponseSkipsTheIndexSync)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _)).WillOnce(SetArgReferee<1>(nlohmann::json::object()));

    EXPECT_EQ(run(), SKIPPED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, ClosedWazuhDBClientSkipsWithoutACooldown)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    // The module is stopping: the client answers nothing. The next check, if any, asks again.
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(nlohmann::json()))
        .WillOnce(SetArgReferee<1>(rows({"p1"})));

    EXPECT_EQ(run(), SKIPPED);
    EXPECT_EQ(runNextSession(), ALLOWED);

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, FailedRequestIsRetriedOnTheNextCheck)
{
    chain(
        [this](std::string_view agentId, const std::string& message)
        {
            m_sent.emplace_back(agentId, message);
            if (m_sent.size() == 1)
            {
                throw std::runtime_error("remoted queue unavailable");
            }
        });

    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(3).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 3);

    run();
    EXPECT_EQ(runNextSession(), Ids {"001_p2"}); // the request fails: nothing is recorded
    EXPECT_EQ(runNextSession(), Ids {"001_p2"}); // still missing: asked again

    EXPECT_EQ(m_sent.size(), 2);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, AReadQueuedBehindATimeoutSkipsAtOnce)
{
    chain([this](std::string_view agentId, const std::string& message) { m_sent.emplace_back(agentId, message); },
          std::chrono::milliseconds(50));
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    auto& users = connector(Type::User);
    EXPECT_CALL(users, agentDocumentIds("001")).WillOnce(Return(Ids {"001_root"}));
    // The packages read holds the one wazuh-db client until it times out; the users read, queued behind it on
    // another worker, must give up within its own budget instead of reading after it.
    std::promise<void> packagesReading;
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _))
        .WillOnce(
            [&packagesReading](const std::string&, nlohmann::json&, const std::optional<std::chrono::milliseconds>&)
            {
                packagesReading.set_value();
                std::this_thread::sleep_for(std::chrono::milliseconds(80));
                throw std::runtime_error("DB query timed out");
            });
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_users", "user_name"), _, _)).Times(0);

    m_chain->handleRequest(m_context);
    const auto packagesGuard = m_guard;
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::User));
    m_chain->handleRequest(m_context);
    const auto usersGuard = m_guard;

    std::thread packagesWorker([&packagesGuard]() { EXPECT_EQ(packagesGuard("001"), SKIPPED); });
    // The users read starts once the packages read holds the client.
    packagesReading.get_future().wait();
    const auto usersStarted = std::chrono::steady_clock::now();
    EXPECT_EQ(usersGuard("001"), SKIPPED);
    const auto usersWaited = std::chrono::steady_clock::now() - usersStarted;
    packagesWorker.join();

    EXPECT_LT(usersWaited, std::chrono::milliseconds(150));
    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, TheWaitForTheClientCountsAgainstTheBudget)
{
    chain([this](std::string_view agentId, const std::string& message) { m_sent.emplace_back(agentId, message); },
          std::chrono::milliseconds(50));
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    auto& users = connector(Type::User);
    EXPECT_CALL(users, agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_root"}));
    // The packages read holds the client for longer than a budget but answers, so there is no cooldown. The users
    // read queued behind it spends its budget waiting and is skipped; the next users check reads as usual.
    std::promise<void> packagesReading;
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _))
        .WillOnce(
            [&packagesReading](
                const std::string&, nlohmann::json& response, const std::optional<std::chrono::milliseconds>&)
            {
                packagesReading.set_value();
                std::this_thread::sleep_for(std::chrono::milliseconds(120));
                response = rows({"p1"});
            });
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_users", "user_name"), _, _)).WillOnce(SetArgReferee<1>(rows({"root"})));

    m_chain->handleRequest(m_context);
    const auto packagesGuard = m_guard;
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::User));
    m_chain->handleRequest(m_context);
    const auto usersGuard = m_guard;

    std::thread packagesWorker([&packagesGuard]() { EXPECT_EQ(packagesGuard("001"), ALLOWED); });
    packagesReading.get_future().wait();
    const auto usersStarted = std::chrono::steady_clock::now();
    EXPECT_EQ(usersGuard("001"), SKIPPED);
    const auto usersWaited = std::chrono::steady_clock::now() - usersStarted;
    packagesWorker.join();

    // It gave up at its budget, not when the packages read let the client go.
    EXPECT_LT(usersWaited, std::chrono::milliseconds(100));
    ++m_session;
    EXPECT_EQ(run(), ALLOWED);
}
