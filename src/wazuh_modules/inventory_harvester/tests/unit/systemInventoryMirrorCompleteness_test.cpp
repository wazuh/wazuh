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
using ::testing::Le;
using ::testing::NiceMock;
using ::testing::Optional;
using ::testing::Return;
using ::testing::SaveArg;
using ::testing::SetArgReferee;
using ::testing::Throw;

namespace
{
    using Type = MockSystemContext::AffectedComponentType;
    using Connectors = std::map<Type, std::unique_ptr<MockIndexerConnector>, std::less<>>;
    using MirrorCheck = MirrorCompleteness<MockSystemContext, MockIndexerConnector, MockSocketDBWrapper>;
    using Ids = std::unordered_set<std::string>;
    using Guard = std::function<bool(const std::string&)>;
    // The budget of a whole check is 5 s; every page is asked for with what is left of it.
    const auto TIMEOUT = Optional(AllOf(Gt(std::chrono::milliseconds::zero()), Le(std::chrono::seconds(5))));
    constexpr auto NO_DATA_REQUEST {"syscollector_packages dbsync no_data {\"begin\":\"a\",\"end\":\"z\",\"id\":42}"};

    // The page after rowid `after` ("" for the first one).
    std::string pageQuery(const std::string& after,
                          const std::string& table = "sys_programs",
                          const std::string& column = "item_id",
                          const std::string& limit = "400")
    {
        return "agent 001 sql SELECT rowid, COALESCE(CAST(" + column + " AS TEXT), '') AS id FROM " + table +
               (after.empty() ? "" : " WHERE rowid > " + after) + " ORDER BY rowid LIMIT " + limit;
    }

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
 * reconciliation. These tests capture the guard the mock connector receives and run it in place of the worker.
 */
class InventoryHarvesterMirrorCompletenessTest : public ::testing::Test
{
protected:
    Connectors m_connectors;
    MockSocketDBWrapper m_wdb;
    std::vector<std::pair<std::string, std::string>> m_sent;
    std::shared_ptr<NiceMock<MockSystemContext>> m_context;
    std::shared_ptr<AbstractHandler<std::shared_ptr<MockSystemContext>>> m_chain;
    Guard m_guard;

    void SetUp() override
    {
        connector(Type::Package);
        m_context = std::make_shared<NiceMock<MockSystemContext>>();
        ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::Package));
        ON_CALL(*m_context, agentId()).WillByDefault(Return("001"));
        ON_CALL(*m_context, syncAttributesType()).WillByDefault(Return("syscollector_packages"));
        ON_CALL(*m_context, syncRangeBegin()).WillByDefault(Return("a"));
        ON_CALL(*m_context, syncRangeEnd()).WillByDefault(Return("z"));
        ON_CALL(*m_context, syncSessionId()).WillByDefault(Return(42));
        chain([this](std::string_view agentId, const std::string& message) { m_sent.emplace_back(agentId, message); });
    }

    void chain(std::function<void(std::string_view, const std::string&)> sender,
               std::chrono::milliseconds budget = std::chrono::seconds(5))
    {
        m_chain = std::make_shared<MirrorCheck>(m_connectors, m_wdb, std::move(sender), budget);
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

    // Processes the integrity check and runs the guard it produced, as the sync worker would: whether the
    // reconciliation may run.
    bool run()
    {
        m_guard = nullptr;
        EXPECT_EQ(m_chain->handleRequest(m_context), nullptr);
        EXPECT_TRUE(m_guard) << "no guarded sync was requested";
        return m_guard && m_guard("001");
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

    EXPECT_TRUE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, StaleMirrorEntriesDoNotBlockTheIndexSync)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_old", "001_p1", "001_p2"}));
    wdbIds({"p1", "p2"});

    EXPECT_TRUE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, PartialMirrorRequestsAFullResyncInsteadOfTheIndexSync)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2", "p3"});

    EXPECT_FALSE(run());

    ASSERT_EQ(m_sent.size(), 1);
    EXPECT_EQ(m_sent.front().first, "001");
    EXPECT_EQ(m_sent.front().second, NO_DATA_REQUEST);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, SameCountDifferentIdsIsAPartialMirror)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_a", "001_b"}));
    wdbIds({"b", "c"});

    EXPECT_FALSE(run());

    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, TheGuardCarriesTheSessionOfItsOwnCheck)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 2);
    EXPECT_CALL(*m_context, syncSessionId()).WillOnce(Return(42)).WillOnce(Return(43));
    EXPECT_CALL(*m_context, syncRangeBegin()).WillOnce(Return("a")).WillOnce(Return("b"));

    // Two checks queued before either guard runs: each carries the fields of its own integrity check.
    m_chain->handleRequest(m_context);
    const auto first = m_guard;
    m_chain->handleRequest(m_context);
    const auto second = m_guard;

    EXPECT_FALSE(second("001"));
    EXPECT_FALSE(first("001"));

    ASSERT_EQ(m_sent.size(), 2);
    EXPECT_EQ(m_sent[0].second, "syscollector_packages dbsync no_data {\"begin\":\"b\",\"end\":\"z\",\"id\":43}");
    EXPECT_EQ(m_sent[1].second, NO_DATA_REQUEST);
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

    EXPECT_TRUE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, OversizedPageIsReadAgainWithFewerRows)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1", "001_p2"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT))
        .WillOnce(Throw(std::runtime_error("Error parsing JSON response: [{\"id\":\"p1\"},{\"id\":\"p")));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_programs", "item_id", "100"), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(rows({"p1", "p2"})));

    EXPECT_TRUE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, NumericIdsAreComparedAsText)
{
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::Process));
    auto& processes = connector(Type::Process);
    EXPECT_CALL(processes, agentDocumentIds("001")).WillOnce(Return(Ids {"001_1", "001_42"}));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_processes", "pid"), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(nlohmann::json::array({{{"rowid", 1}, {"id", 1}}, {{"rowid", 2}, {"id", "42"}}})));

    EXPECT_TRUE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, EmptyIdsNeverBecomeDocumentsAndAreNotWaitedFor)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    wdbIds({"", "p1"});

    EXPECT_TRUE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, EmptyHardwareSerialIsTheUnknownDocument)
{
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::Hardware));
    ON_CALL(*m_context, syncAttributesType()).WillByDefault(Return("syscollector_hwinfo"));
    auto& hardware = connector(Type::Hardware);
    EXPECT_CALL(hardware, agentDocumentIds("001")).WillOnce(Return(Ids {})).WillOnce(Return(Ids {"001_unknown"}));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_hwinfo", "board_serial"), _, TIMEOUT))
        .Times(2)
        .WillRepeatedly(SetArgReferee<1>(rows({""})));

    EXPECT_FALSE(run());
    EXPECT_TRUE(run());

    ASSERT_EQ(m_sent.size(), 1);
    EXPECT_EQ(m_sent.front().second, "syscollector_hwinfo dbsync no_data {\"begin\":\"a\",\"end\":\"z\",\"id\":42}");
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, EmptySystemNameIsADocument)
{
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::System));
    auto& system = connector(Type::System);
    EXPECT_CALL(system, agentDocumentIds("001")).WillOnce(Return(Ids {"001_"}));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_osinfo", "os_name"), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(rows({""})));

    EXPECT_TRUE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, PendingMirrorWritesDeferTheDecision)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"});
    EXPECT_CALL(packages(), pendingMirrorWrites()).WillOnce(Return(5));

    EXPECT_FALSE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, PendingWritesDeferOneSessionWhileTheConnectorAdvances)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(3).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 3);
    // 5 writes pending at the first check; the connector keeps applying batches afterwards.
    EXPECT_CALL(packages(), pendingMirrorWrites()).WillOnce(Return(5));
    EXPECT_CALL(packages(), appliedMirrorWrites()).WillOnce(Return(0)).WillOnce(Return(2)).WillOnce(Return(5));
    EXPECT_CALL(*m_context, syncSessionId()).WillRepeatedly(Return(42));

    EXPECT_FALSE(run());
    EXPECT_FALSE(run());
    EXPECT_TRUE(m_sent.empty());

    // A later session, the queue still busy because of other agents but advancing: no more waiting.
    EXPECT_CALL(*m_context, syncSessionId()).WillRepeatedly(Return(43));
    EXPECT_FALSE(run());
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, NoRequestWhileTheQueueDoesNotAdvance)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(4).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 4);
    // The indexer is unavailable: the queue only grows and nothing is applied across sessions. A resend could
    // not be applied either.
    EXPECT_CALL(packages(), pendingMirrorWrites()).WillOnce(Return(5)).WillOnce(Return(7)).WillOnce(Return(9));
    EXPECT_CALL(packages(), appliedMirrorWrites())
        .WillOnce(Return(0))
        .WillOnce(Return(0))
        .WillOnce(Return(0))
        .WillOnce(Return(9));
    EXPECT_CALL(*m_context, syncSessionId())
        .WillOnce(Return(42))
        .WillOnce(Return(43))
        .WillOnce(Return(44))
        .WillOnce(Return(45));

    for (int i = 0; i < 3; ++i)
    {
        EXPECT_FALSE(run());
    }
    EXPECT_TRUE(m_sent.empty());

    // The indexer is back and the connector applied something: the request goes out.
    EXPECT_FALSE(run());
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, QueueRefilledToTheSameDepthDoesNotStarveTheRequest)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 2);
    // Steady load: the queue drained and refilled to the same depth between the two checks.
    EXPECT_CALL(packages(), pendingMirrorWrites()).WillOnce(Return(5));
    EXPECT_CALL(packages(), appliedMirrorWrites()).WillOnce(Return(0)).WillOnce(Return(5));
    EXPECT_CALL(*m_context, syncSessionId()).WillOnce(Return(42)).WillOnce(Return(43));

    EXPECT_FALSE(run());
    EXPECT_TRUE(m_sent.empty());
    EXPECT_FALSE(run());
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, DrainedQueueWithoutProgressLiftsTheDeferral)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 2);
    // The first check ran between the last batch's count and its pop: the final count next to a queue about to
    // drain. Nothing else is ever applied, but the empty queue is enough.
    EXPECT_CALL(packages(), pendingMirrorWrites()).WillOnce(Return(5)).WillOnce(Return(0));
    EXPECT_CALL(packages(), appliedMirrorWrites()).WillOnce(Return(9)).WillOnce(Return(9));
    EXPECT_CALL(*m_context, syncSessionId()).WillOnce(Return(42)).WillOnce(Return(43));

    EXPECT_FALSE(run());
    EXPECT_TRUE(m_sent.empty());
    EXPECT_FALSE(run());
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, AnyProgressSinceTheDeferralLiftsIt)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 2);
    // Fewer batches applied than writes were pending (an event the queue dropped, a batch counted twice, writes
    // of other agents): the wait is for progress, not for a count, so no mark can be left unreachable.
    EXPECT_CALL(packages(), pendingMirrorWrites()).WillOnce(Return(5));
    EXPECT_CALL(packages(), appliedMirrorWrites()).WillOnce(Return(0)).WillOnce(Return(1));
    EXPECT_CALL(*m_context, syncSessionId()).WillOnce(Return(42)).WillOnce(Return(43));

    EXPECT_FALSE(run());
    EXPECT_TRUE(m_sent.empty());
    EXPECT_FALSE(run());
    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, AfterARequestABusyQueueDefersAgainBeforeARepeat)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(3).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 3);
    EXPECT_CALL(packages(), pendingMirrorWrites()).WillOnce(Return(0)).WillOnce(Return(50));
    EXPECT_CALL(packages(), appliedMirrorWrites()).WillOnce(Return(0)).WillOnce(Return(10)).WillOnce(Return(60));
    EXPECT_CALL(*m_context, syncSessionId()).WillOnce(Return(42)).WillOnce(Return(43)).WillOnce(Return(44));

    EXPECT_FALSE(run()); // requested
    EXPECT_FALSE(run()); // the resend is being applied: deferred, not repeated
    EXPECT_EQ(m_sent.size(), 1);
    EXPECT_FALSE(run()); // still short one session later, the connector advanced: repeated
    EXPECT_EQ(m_sent.size(), 2);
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

    EXPECT_TRUE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, WazuhDBTimeoutPausesTheChecks)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _)).WillOnce(Throw(std::runtime_error("DB query timed out")));

    EXPECT_FALSE(run());
    // Within the cooldown wazuh-db is not queried again and nothing is reconciled.
    EXPECT_FALSE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, TheCooldownIsSharedByEveryComponent)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _)).WillOnce(Throw(std::runtime_error("DB query timed out")));
    EXPECT_FALSE(run());

    // wazuh-db is one for all: the users check of the same pause asks nothing either.
    ON_CALL(*m_context, affectedComponentType()).WillByDefault(Return(Type::User));
    auto& users = connector(Type::User);
    EXPECT_CALL(users, agentDocumentIds("001")).WillOnce(Return(Ids {"001_root"}));
    EXPECT_CALL(m_wdb, query(pageQuery("", "sys_users", "user_name"), _, _)).Times(0);
    EXPECT_FALSE(run());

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

    EXPECT_FALSE(run());

    ASSERT_EQ(timeouts.size(), 2u);
    EXPECT_LE(timeouts[1], timeouts[0] - std::chrono::milliseconds(30));
    EXPECT_EQ(m_sent, (std::vector<std::pair<std::string, std::string>> {{"001", NO_DATA_REQUEST}}));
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

    EXPECT_FALSE(run());
    // The exhausted budget pauses the checks like a timeout: nothing is asked within the cooldown.
    EXPECT_FALSE(run());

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
    EXPECT_CALL(m_wdb, query(pageQuery("", table, column), _, TIMEOUT)).WillOnce(SetArgReferee<1>(rows({"x"})));

    EXPECT_TRUE(run());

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
    EXPECT_CALL(*m_context, syncSessionId()).WillOnce(Return(42)).WillOnce(Return(42)).WillOnce(Return(43));

    EXPECT_FALSE(run());
    EXPECT_FALSE(run());
    EXPECT_FALSE(run());

    // Same session twice: one request. A new session with the mirror still short: the request is repeated.
    EXPECT_EQ(m_sent.size(), 2);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, MirrorFilledAgainAllowsTheIndexSync)
{
    EXPECT_CALL(packages(), agentDocumentIds("001"))
        .WillOnce(Return(Ids {"001_p1"}))
        .WillOnce(Return(Ids {"001_p1", "001_p2"}));
    wdbIds({"p1", "p2"}, 2);

    EXPECT_FALSE(run());
    EXPECT_TRUE(run());

    EXPECT_EQ(m_sent.size(), 1);
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, NoMirrorAllowsTheIndexSyncWithoutQueryingWazuhDB)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(std::nullopt));
    EXPECT_CALL(m_wdb, query(_, _, _)).Times(0);

    EXPECT_TRUE(run());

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

    EXPECT_FALSE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, UnexpectedWazuhDBResponseSkipsTheIndexSync)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).WillOnce(Return(Ids {"001_p1"}));
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, _)).WillOnce(SetArgReferee<1>(nlohmann::json::object()));

    EXPECT_FALSE(run());

    EXPECT_TRUE(m_sent.empty());
}

TEST_F(InventoryHarvesterMirrorCompletenessTest, ClosedWazuhDBClientSkipsWithoutACooldown)
{
    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    // The module is stopping: the client answers nothing. The next check, if any, asks again.
    EXPECT_CALL(m_wdb, query(pageQuery(""), _, TIMEOUT))
        .WillOnce(SetArgReferee<1>(nlohmann::json()))
        .WillOnce(SetArgReferee<1>(rows({"p1"})));

    EXPECT_FALSE(run());
    EXPECT_TRUE(run());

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

    EXPECT_CALL(packages(), agentDocumentIds("001")).Times(2).WillRepeatedly(Return(Ids {"001_p1"}));
    wdbIds({"p1", "p2"}, 2);

    EXPECT_FALSE(run());
    EXPECT_FALSE(run());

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
    // another worker, must find the cooldown instead of waiting for a timeout of its own.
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

    std::thread packagesWorker([&packagesGuard]() { EXPECT_FALSE(packagesGuard("001")); });
    // The users read starts once the packages read holds the client.
    packagesReading.get_future().wait();
    const auto usersStarted = std::chrono::steady_clock::now();
    EXPECT_FALSE(usersGuard("001"));
    const auto usersWaited = std::chrono::steady_clock::now() - usersStarted;
    packagesWorker.join();

    // It waited for the packages read to give up (80 ms), not for a timeout of its own on top.
    EXPECT_LT(usersWaited, std::chrono::milliseconds(150));
    EXPECT_TRUE(m_sent.empty());
}
