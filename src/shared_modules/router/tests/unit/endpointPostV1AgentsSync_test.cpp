/*
 * Wazuh router
 * Copyright (C) 2015, Wazuh Inc.
 * May 5, 2025.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared_modules/router/src/wazuh-db/endpointPostV1AgentsSync.hpp"
#include "shared_modules/utils/mocks/sqlite3WrapperMock.hpp"

#include <external/nlohmann/json.hpp>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

using ::testing::NiceMock;
using ::testing::Return;
using ::testing::Throw;

static std::shared_ptr<NiceMock<MockSQLiteStatement>> mockStmt(std::shared_ptr<std::vector<std::string>> qs)
{
    auto s = std::make_shared<NiceMock<MockSQLiteStatement>>();
    TrampolineSQLiteStatement::inject(s, qs);

    ON_CALL(*s, bindString)
        .WillByDefault(
            [](int, const std::string&)
            {
                // Implement bindString logic here.
            });
    ON_CALL(*s, bindStringView)
        .WillByDefault(
            [](int, std::string_view)
            {
                // Implement bindStringView logic here.
            });
    ON_CALL(*s, bindInt64)
        .WillByDefault(
            [](int, int64_t)
            {
                // Implement bindInt32 logic here.
            });
    ON_CALL(*s, bindInt32)
        .WillByDefault(
            [](int, int32_t)
            {
                // Implement bindInt32 logic here.
            });
    ON_CALL(*s, reset).WillByDefault(
        []
        {
            // Implement reset logic here.
        });
    ON_CALL(*s, step).WillByDefault(Return(SQLITE_DONE));
    return s;
}

/**
 * @brief Tests for the EndpointPostV1AgentsSync class.
 */
class EndpointPostV1AgentsSyncTest : public ::testing::Test
{
public:
    /**
     * @brief Set up the test fixture.
     */
    void SetUp() override
    {
        ON_CALL(db, changes).WillByDefault(Return(1));
    }

    /**
     * @brief Tear down the test fixture.
     */
    void TearDown() override
    {
        TrampolineSQLiteStatement::inject(nullptr, nullptr);
    }

    NiceMock<MockSQLiteConnection> db; ///< SQLite connection mock
    httplib::Request req;              ///< HTTP request mock
    httplib::Response res;             ///< HTTP response mock
    std::shared_ptr<std::vector<std::string>> qdump =
        std::make_shared<std::vector<std::string>>(); ///< SQLite queries mock
};

TEST_F(EndpointPostV1AgentsSyncTest, SyncReqTwoAgents)
{
    auto stmt = mockStmt(qdump);

    EXPECT_CALL(*stmt, bindStringView).Times(20 * 2 + 2); // 20 fields * 2 agents + 2 for labels
    EXPECT_CALL(*stmt, bindInt64).Times(4 * 2 + 2 + 1);   // 18 fields + 2 ids + 1 for labels
    EXPECT_CALL(*stmt, step()).Times(5);                  // 2 updates + 1 delete + 2 inserts
    EXPECT_CALL(*stmt, reset()).Times(5);                 // 2 updates + 1 delete + 2 inserts

    req.body = R"(
    {
        "syncreq": [
            {
            "config_sum": "x",
            "id": 1,
            "merged_sum": "y",
            "name": "Alice",
            "version": "4.7.0"
            },
            {
            "config_sum": "x2",
            "id": 2,
            "labels": [
                {
                "key": "env",
                "value": "test"
                }
            ],
            "merged_sum": "y2",
            "name": "Bob",
            "version": "4.8.0"
            }
        ]
    })";

    TEndpointPostV1AgentsSync<MockSQLiteConnection, TrampolineSQLiteStatement>::call(db, req, res);

    ASSERT_EQ(qdump->size(), 3);
    EXPECT_EQ((*qdump)[0],
              "UPDATE agent SET config_sum = ?, ip = ?, manager_host = ?, merged_sum = ?, name = ?, node_name = ?, "
              "os_arch = ?, os_build = ?, os_codename = ?, os_major = ?, os_minor = ?, os_name = ?, os_platform = ?, "
              "os_uname = ?, os_version = ?, version = ?, last_keepalive = ?, connection_status = ?, "
              "disconnection_time = ?, group_config_status = ?, status_code= ?, sync_status = 'synced' WHERE id = ? "
              "AND (? = 'active' OR connection_status <> 'active' OR node_name IS NULL OR node_name = '' OR "
              "node_name = ?);");
    EXPECT_EQ((*qdump)[1], "DELETE FROM labels WHERE id = ?;");
    EXPECT_EQ((*qdump)[2], "INSERT INTO labels (id, key, value) VALUES (?, ?, ?);");
}

TEST_F(EndpointPostV1AgentsSyncTest, SyncReqNotAppliedKeepsLabels)
{
    auto stmt = mockStmt(qdump);

    EXPECT_CALL(*stmt, bindStringView).Times(testing::AnyNumber());
    EXPECT_CALL(*stmt, bindStringView(23, std::string_view("disconnected"))).Times(1);
    EXPECT_CALL(*stmt, bindStringView(24, std::string_view("worker2"))).Times(1);
    EXPECT_CALL(*stmt, bindInt64).Times(4); // last_keepalive + disconnection_time + status_code + id
    EXPECT_CALL(*stmt, step()).Times(1);    // UPDATE only, labels are not touched
    EXPECT_CALL(*stmt, reset()).Times(1);
    EXPECT_CALL(db, changes()).WillOnce(Return(0));

    req.body = R"(
    {
        "syncreq": [
            {
            "id": 1,
            "name": "Alice",
            "node_name": "worker2",
            "connection_status": "disconnected",
            "last_keepalive": 1000,
            "labels": [
                {
                "key": "_node_name",
                "value": "worker2"
                }
            ]
            }
        ]
    })";

    TEndpointPostV1AgentsSync<MockSQLiteConnection, TrampolineSQLiteStatement>::call(db, req, res);

    ASSERT_EQ(qdump->size(), 3);
}

TEST_F(EndpointPostV1AgentsSyncTest, KeepAliveThreeAgents)
{
    auto stmt = mockStmt(qdump);

    EXPECT_CALL(*stmt, bindStringView).Times(3);
    EXPECT_CALL(*stmt, bindInt64).Times(3);
    EXPECT_CALL(*stmt, step()).Times(3);
    EXPECT_CALL(*stmt, reset()).Times(3);

    nlohmann::json body =
        R"({"syncreq_keepalive":[{"id":10,"version":"v4.10.0"},{"id":11,"version":"v4.11.0"},{"id":12,"version":"v4.12.0"}]})"_json;
    req.body = body.dump();

    TEndpointPostV1AgentsSync<MockSQLiteConnection, TrampolineSQLiteStatement>::call(db, req, res);

    ASSERT_EQ(qdump->size(), 1);
    EXPECT_EQ((*qdump)[0],
              "UPDATE agent SET last_keepalive = STRFTIME('%s', 'NOW'),sync_status = 'synced',connection_status = "
              "'active',disconnection_time = 0,status_code = 0, version = ? WHERE id = ?;");
}

TEST_F(EndpointPostV1AgentsSyncTest, StatusSingleAgent)
{
    auto stmt = mockStmt(qdump);

    EXPECT_CALL(*stmt, bindStringView).Times(2); // connection_status + version
    EXPECT_CALL(*stmt, bindInt64).Times(3);      // disconnection_time + status_code + id
    EXPECT_CALL(*stmt, step()).Times(1);

    nlohmann::json body = {
        {"syncreq_status",
         {{{"id", 99}, {"connection_status", "disconnected"}, {"disconnection_time", 12345}, {"status_code", 500}}}}};
    req.body = body.dump();

    TEndpointPostV1AgentsSync<MockSQLiteConnection, TrampolineSQLiteStatement>::call(db, req, res);

    ASSERT_EQ(qdump->size(), 1);
    EXPECT_EQ(
        (*qdump)[0],
        "UPDATE agent SET connection_status = ?, sync_status = 'synced', disconnection_time = ?, status_code = ?, "
        "version = ? WHERE id = ?;");
}

TEST_F(EndpointPostV1AgentsSyncTest, LabelsSynchronizationError)
{
    auto stmt = mockStmt(qdump);

    // Mock the step() method to throw an exception on the first call for labels insertion
    EXPECT_CALL(*stmt, bindStringView).Times(testing::AtLeast(0));
    EXPECT_CALL(*stmt, bindInt64).Times(testing::AtLeast(0));
    EXPECT_CALL(*stmt, step())
        .Times(3)                      // 1 for UPDATE, 1 for DELETE, 1 for INSERT (will throw)
        .WillOnce(Return(SQLITE_DONE)) // UPDATE agent
        .WillOnce(Return(SQLITE_DONE)) // DELETE labels
        .WillOnce(testing::Throw(std::runtime_error("Database constraint violation"))); // INSERT labels (throws)
    EXPECT_CALL(*stmt, reset()).Times(3); // Only for UPDATE and DELETE, not for INSERT due to exception

    req.body = R"(
    {
        "syncreq": [
            {
            "config_sum": "x",
            "id": 1,
            "merged_sum": "y",
            "name": "Alice",
            "version": "4.7.0",
            "labels": [
                {
                "key": "env",
                "value": "test"
                }
            ]
            }
        ]
    })";

    // The call should not throw an exception, but should handle the error gracefully
    try
    {
        TEndpointPostV1AgentsSync<MockSQLiteConnection, TrampolineSQLiteStatement>::call(db, req, res);
    }
    catch (const std::exception& e)
    {
        FAIL() << "Unexpected exception: " << e.what();
    }

    // Verify that the queries were executed up to the point of failure
    ASSERT_EQ(qdump->size(), 3);
    EXPECT_EQ((*qdump)[0],
              "UPDATE agent SET config_sum = ?, ip = ?, manager_host = ?, merged_sum = ?, name = ?, node_name = ?, "
              "os_arch = ?, os_build = ?, os_codename = ?, os_major = ?, os_minor = ?, os_name = ?, os_platform = ?, "
              "os_uname = ?, os_version = ?, version = ?, last_keepalive = ?, connection_status = ?, "
              "disconnection_time = ?, group_config_status = ?, status_code= ?, sync_status = 'synced' WHERE id = ? "
              "AND (? = 'active' OR connection_status <> 'active' OR node_name IS NULL OR node_name = '' OR "
              "node_name = ?);");
    EXPECT_EQ((*qdump)[1], "DELETE FROM labels WHERE id = ?;");
    EXPECT_EQ((*qdump)[2], "INSERT INTO labels (id, key, value) VALUES (?, ?, ?);");
}

TEST_F(EndpointPostV1AgentsSyncTest, MultipleLabelsWithErrorBreaksLoop)
{
    auto stmt = mockStmt(qdump);

    // Mock the step() method to throw an exception on the second label insertion
    EXPECT_CALL(*stmt, bindStringView).Times(testing::AtLeast(0));
    EXPECT_CALL(*stmt, bindInt64).Times(testing::AtLeast(0));
    EXPECT_CALL(*stmt, step())
        .Times(4)                      // 1 for UPDATE, 1 for DELETE, 2 for INSERT (second will throw)
        .WillOnce(Return(SQLITE_DONE)) // UPDATE agent
        .WillOnce(Return(SQLITE_DONE)) // DELETE labels
        .WillOnce(Return(SQLITE_DONE)) // INSERT first label
        .WillOnce(testing::Throw(std::runtime_error("Database constraint violation"))); // INSERT second label (throws)
    EXPECT_CALL(*stmt, reset()).Times(4); // UPDATE, DELETE, and first INSERT

    req.body = R"(
    {
        "syncreq": [
            {
            "config_sum": "x",
            "id": 1,
            "merged_sum": "y",
            "name": "Alice",
            "version": "4.7.0",
            "labels": [
                {
                "key": "env",
                "value": "test"
                },
                {
                "key": "role",
                "value": "server"
                }
            ]
            }
        ]
    })";

    // The call should not throw an exception, but should handle the error gracefully
    try
    {
        TEndpointPostV1AgentsSync<MockSQLiteConnection, TrampolineSQLiteStatement>::call(db, req, res);
    }
    catch (const std::exception& e)
    {
        FAIL() << "Unexpected exception: " << e.what();
    }

    // Verify that the queries were executed up to the point of failure
    ASSERT_EQ(qdump->size(), 3);
    EXPECT_EQ((*qdump)[0],
              "UPDATE agent SET config_sum = ?, ip = ?, manager_host = ?, merged_sum = ?, name = ?, node_name = ?, "
              "os_arch = ?, os_build = ?, os_codename = ?, os_major = ?, os_minor = ?, os_name = ?, os_platform = ?, "
              "os_uname = ?, os_version = ?, version = ?, last_keepalive = ?, connection_status = ?, "
              "disconnection_time = ?, group_config_status = ?, status_code= ?, sync_status = 'synced' WHERE id = ? "
              "AND (? = 'active' OR connection_status <> 'active' OR node_name IS NULL OR node_name = '' OR "
              "node_name = ?);");
    EXPECT_EQ((*qdump)[1], "DELETE FROM labels WHERE id = ?;");
    EXPECT_EQ((*qdump)[2], "INSERT INTO labels (id, key, value) VALUES (?, ?, ?);");
}

TEST_F(EndpointPostV1AgentsSyncTest, LabelsSynchronizationSuccess)
{
    auto stmt = mockStmt(qdump);

    // Mock successful execution for all operations including labels
    EXPECT_CALL(*stmt, bindStringView).Times(testing::AtLeast(0));
    EXPECT_CALL(*stmt, bindInt64).Times(testing::AtLeast(0));
    EXPECT_CALL(*stmt, step()).Times(3);  // UPDATE + DELETE + INSERT
    EXPECT_CALL(*stmt, reset()).Times(3); // All operations succeed

    req.body = R"(
    {
        "syncreq": [
            {
            "config_sum": "x",
            "id": 1,
            "merged_sum": "y",
            "name": "Alice",
            "version": "4.7.0",
            "labels": [
                {
                "key": "env",
                "value": "test"
                }
            ]
            }
        ]
    })";

    TEndpointPostV1AgentsSync<MockSQLiteConnection, TrampolineSQLiteStatement>::call(db, req, res);

    // Verify that all queries were executed successfully
    ASSERT_EQ(qdump->size(), 3);
    EXPECT_EQ((*qdump)[0],
              "UPDATE agent SET config_sum = ?, ip = ?, manager_host = ?, merged_sum = ?, name = ?, node_name = ?, "
              "os_arch = ?, os_build = ?, os_codename = ?, os_major = ?, os_minor = ?, os_name = ?, os_platform = ?, "
              "os_uname = ?, os_version = ?, version = ?, last_keepalive = ?, connection_status = ?, "
              "disconnection_time = ?, group_config_status = ?, status_code= ?, sync_status = 'synced' WHERE id = ? "
              "AND (? = 'active' OR connection_status <> 'active' OR node_name IS NULL OR node_name = '' OR "
              "node_name = ?);");
    EXPECT_EQ((*qdump)[1], "DELETE FROM labels WHERE id = ?;");
    EXPECT_EQ((*qdump)[2], "INSERT INTO labels (id, key, value) VALUES (?, ?, ?);");
}
