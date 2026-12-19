/*
 * Wazuh - Shared Modules utils tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "rocksDBWrapper_test.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <vector>
#ifndef _WIN32
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/**
 * @brief Tests the put function
 */
TEST_F(RocksDBWrapperTest, TestPut)
{
    EXPECT_NO_THROW(db_wrapper->put("key1", "value1"));
}

/**
 * @brief Tests the put function with an empty key
 */
TEST_F(RocksDBWrapperTest, TestPutEmptyKey)
{
    EXPECT_THROW(db_wrapper->put("", "value1"), std::invalid_argument);
}

/**
 * @brief Tests the put function with an empty value
 */
TEST_F(RocksDBWrapperTest, TestPutEmptyValue)
{
    EXPECT_NO_THROW(db_wrapper->put("key2", ""));
}

/**
 * @brief Tests the put function with a key that already exists
 */
TEST_F(RocksDBWrapperTest, TestPutExistingKey)
{
    EXPECT_NO_THROW(db_wrapper->put("key3", "value3"));
    EXPECT_NO_THROW(db_wrapper->put("key3", "value3"));
}

/**
 * @brief Tests that the value is updated when the put function is called with an existing key
 */
TEST_F(RocksDBWrapperTest, TestPutExistingKeyUpdateValue)
{
    const std::string value3 {"value3"};
    EXPECT_NO_THROW(db_wrapper->put("key3", value3));
    std::string value {};
    db_wrapper->get("key3", value);
    EXPECT_EQ(value, value3);

    const std::string newValue {"newValue"};
    value = {};
    EXPECT_NO_THROW(db_wrapper->put("key3", newValue)); // The value should be updated
    db_wrapper->get("key3", value);
    EXPECT_EQ(value, newValue);
}

/**
 * @brief Tests the get function
 */
TEST_F(RocksDBWrapperTest, TestGet)
{
    db_wrapper->put("key2", "value2");
    std::string value {};
    EXPECT_TRUE(db_wrapper->get("key2", value));
    EXPECT_EQ(value, "value2");
}

/**
 * @brief Tests the get function with pinnable slice
 */
TEST_F(RocksDBWrapperTest, TestGetPinnableSlice)
{
    db_wrapper->put("key2", "value2");
    rocksdb::PinnableSlice value;
    EXPECT_TRUE(db_wrapper->get("key2", value));
    EXPECT_EQ(value, "value2");

    value.Reset();
    EXPECT_TRUE(value.empty());
    EXPECT_TRUE(db_wrapper->get("key2", value));
    EXPECT_EQ(value.ToString(), "value2");
}

/**
 * @brief Tests the get function with a non-existent key
 */
TEST_F(RocksDBWrapperTest, TestGetNonExistentKey)
{
    std::string value {};
    EXPECT_FALSE(db_wrapper->get("non_existent_key", value));
}

/**
 * @brief Tests the get function with an empty key
 */
TEST_F(RocksDBWrapperTest, TestGetEmptyKey)
{
    std::string value {};
    EXPECT_THROW(db_wrapper->get("", value), std::invalid_argument);
}

/**
 * @brief Tests the get function with an empty database
 */
TEST_F(RocksDBWrapperTest, TestGetEmptyDB)
{
    Utils::RocksDBWrapper new_db_wrapper("new_test.db");
    std::string value {};
    EXPECT_FALSE(new_db_wrapper.get("key1", value));
}

/**
 * @brief Tests the delete_ function
 */
TEST_F(RocksDBWrapperTest, TestDelete)
{
    db_wrapper->put("key3", "value3");
    EXPECT_NO_THROW(db_wrapper->delete_("key3"));
    std::string value {};
    EXPECT_FALSE(db_wrapper->get("key3", value)); // The key should have been deleted
}

/**
 * @brief Tests the delete_ function with a non-existent key
 */
TEST_F(RocksDBWrapperTest, TestDeleteNonExistentKey)
{
    EXPECT_NO_THROW(db_wrapper->delete_("non_existent_key"));
}

/**
 * @brief Tests the delete_ function with an empty key
 */
TEST_F(RocksDBWrapperTest, TestDeleteEmptyKey)
{
    EXPECT_THROW(db_wrapper->delete_(""), std::invalid_argument);
}

/**
 * @brief Tests the delete_ function with an empty database
 */
TEST_F(RocksDBWrapperTest, TestDeleteEmptyDB)
{
    Utils::RocksDBWrapper new_db_wrapper("new_test.db");
    EXPECT_NO_THROW(new_db_wrapper.delete_("key1"));
}

/**
 * @brief Tests the deleteAll function
 */
TEST_F(RocksDBWrapperTest, TestGetLastKeyValue)
{
    db_wrapper->put("key4", "value4");
    db_wrapper->put("key5", "value5");

    const auto [lastKey, lastValue] = db_wrapper->getLastKeyValue();
    EXPECT_EQ(lastKey, "key5");
    EXPECT_EQ(lastValue, "value5");
}

/**
 * @brief Tests the getLastKeyValue function with an empty database
 */
TEST_F(RocksDBWrapperTest, TestGetLastKeyValueEmptyDB)
{
    Utils::RocksDBWrapper new_db_wrapper("new_test.db");
    EXPECT_THROW(new_db_wrapper.getLastKeyValue(), std::runtime_error);
}

/**
 * @brief Tests the deleteAll function
 */
TEST_F(RocksDBWrapperTest, TestDeleteAll)
{
    db_wrapper->put("key6", "value6");
    db_wrapper->put("key7", "value7");
    EXPECT_NO_THROW(db_wrapper->deleteAll());
    std::string value {};
    EXPECT_FALSE(db_wrapper->get("key6", value)); // The key should have been deleted
    EXPECT_FALSE(db_wrapper->get("key7", value)); // The key should have been deleted
}

/**
 * @brief Tests the deleteAll function with column family
 */
TEST_F(RocksDBWrapperTest, TestDeleteAllColumnFamily)
{
    db_wrapper->createColumn("column_A");
    db_wrapper->put("key6", "value6", "column_A");
    db_wrapper->put("key7", "value7", "column_A");
    EXPECT_NO_THROW(db_wrapper->deleteAll());
    std::string value {};
    EXPECT_FALSE(db_wrapper->get("key6", value, "column_A")); // The key should have been deleted
    EXPECT_FALSE(db_wrapper->get("key7", value, "column_A")); // The key should have been deleted
}

/**
 * @brief Tests the deleteAll function with multiple (more than one) non-default column families.
 *
 * This exercises the swap-with-last-element removal path in the internal column instances list: with 3+
 * columns, at least one removal brings a previously-unvisited element into the currently examined slot, which
 * must still be processed correctly by the loop.
 */
TEST_F(RocksDBWrapperTest, TestDeleteAllMultipleColumnFamilies)
{
    db_wrapper->createColumn("column_A");
    db_wrapper->createColumn("column_B");
    db_wrapper->createColumn("column_C");

    db_wrapper->put("key1", "value1", "column_A");
    db_wrapper->put("key2", "value2", "column_B");
    db_wrapper->put("key3", "value3", "column_C");
    db_wrapper->put("keyDefault", "valueDefault");

    EXPECT_NO_THROW(db_wrapper->deleteAll());

    std::string value {};
    EXPECT_FALSE(db_wrapper->get("key1", value, "column_A"));
    EXPECT_FALSE(db_wrapper->get("key2", value, "column_B"));
    EXPECT_FALSE(db_wrapper->get("key3", value, "column_C"));
    EXPECT_FALSE(db_wrapper->get("keyDefault", value));

    // The columns must still exist (re-created empty) and the internal name->index map must be consistent
    // regardless of the physical order left by the swap-remove loop.
    const auto columns = db_wrapper->getAllColumns();
    EXPECT_TRUE(std::find(columns.begin(), columns.end(), "column_A") != columns.end());
    EXPECT_TRUE(std::find(columns.begin(), columns.end(), "column_B") != columns.end());
    EXPECT_TRUE(std::find(columns.begin(), columns.end(), "column_C") != columns.end());

    // Subsequent put/get by column name must still work correctly for every column.
    EXPECT_NO_THROW(db_wrapper->put("newKey1", "newValue1", "column_A"));
    EXPECT_NO_THROW(db_wrapper->put("newKey2", "newValue2", "column_B"));
    EXPECT_NO_THROW(db_wrapper->put("newKey3", "newValue3", "column_C"));

    EXPECT_TRUE(db_wrapper->get("newKey1", value, "column_A"));
    EXPECT_EQ(value, "newValue1");
    EXPECT_TRUE(db_wrapper->get("newKey2", value, "column_B"));
    EXPECT_EQ(value, "newValue2");
    EXPECT_TRUE(db_wrapper->get("newKey3", value, "column_C"));
    EXPECT_EQ(value, "newValue3");
}

/**
 * @brief Regression test: deleteAll() must correctly handle the case where the last visited element in the
 * internal column instances list is itself the last element of the vector (self-swap must be a safe no-op).
 */
TEST_F(RocksDBWrapperTest, TestDeleteAllLastColumnIsLastElement)
{
    db_wrapper->createColumn("column_A");
    db_wrapper->createColumn("column_B");

    db_wrapper->put("key1", "value1", "column_A");
    db_wrapper->put("key2", "value2", "column_B");

    EXPECT_NO_THROW(db_wrapper->deleteAll());

    std::string value {};
    EXPECT_FALSE(db_wrapper->get("key1", value, "column_A"));
    EXPECT_FALSE(db_wrapper->get("key2", value, "column_B"));

    // State must remain consistent: both columns still usable after the self-swap-safe removal.
    EXPECT_NO_THROW(db_wrapper->put("key1", "value1again", "column_A"));
    EXPECT_TRUE(db_wrapper->get("key1", value, "column_A"));
    EXPECT_EQ(value, "value1again");
}

/**
 * @brief Tests the deleteAll(columnName) overload with multiple columns present: only the targeted column
 * should be removed, the others must be untouched.
 */
TEST_F(RocksDBWrapperTest, TestDeleteAllSpecificColumnFamilyMultipleColumns)
{
    db_wrapper->createColumn("column_A");
    db_wrapper->createColumn("column_B");
    db_wrapper->createColumn("column_C");

    db_wrapper->put("key1", "value1", "column_A");
    db_wrapper->put("key2", "value2", "column_B");
    db_wrapper->put("key3", "value3", "column_C");

    EXPECT_NO_THROW(db_wrapper->deleteAll("column_B"));

    std::string value {};
    // column_B was dropped and recreated empty.
    EXPECT_FALSE(db_wrapper->get("key2", value, "column_B"));

    // Other columns must be untouched.
    EXPECT_TRUE(db_wrapper->get("key1", value, "column_A"));
    EXPECT_EQ(value, "value1");
    EXPECT_TRUE(db_wrapper->get("key3", value, "column_C"));
    EXPECT_EQ(value, "value3");

    const auto columns = db_wrapper->getAllColumns();
    EXPECT_TRUE(std::find(columns.begin(), columns.end(), "column_A") != columns.end());
    EXPECT_TRUE(std::find(columns.begin(), columns.end(), "column_B") != columns.end());
    EXPECT_TRUE(std::find(columns.begin(), columns.end(), "column_C") != columns.end());

    // The internal index must remain consistent: put/get by name must still work for every column.
    EXPECT_NO_THROW(db_wrapper->put("newKey", "newValue", "column_B"));
    EXPECT_TRUE(db_wrapper->get("newKey", value, "column_B"));
    EXPECT_EQ(value, "newValue");
}

/**
 * @brief Regression test: deleteAll(columnName) targeting the last column in the internal list must not
 * corrupt state (self-swap must be a safe no-op).
 */
TEST_F(RocksDBWrapperTest, TestDeleteAllSpecificColumnFamilyLastElement)
{
    db_wrapper->createColumn("column_A");
    db_wrapper->createColumn("column_B");

    db_wrapper->put("key1", "value1", "column_A");
    db_wrapper->put("key2", "value2", "column_B");

    // column_B is the last element added to the internal columns list.
    EXPECT_NO_THROW(db_wrapper->deleteAll("column_B"));

    std::string value {};
    EXPECT_FALSE(db_wrapper->get("key2", value, "column_B"));
    EXPECT_TRUE(db_wrapper->get("key1", value, "column_A"));
    EXPECT_EQ(value, "value1");

    EXPECT_NO_THROW(db_wrapper->put("key2", "value2again", "column_B"));
    EXPECT_TRUE(db_wrapper->get("key2", value, "column_B"));
    EXPECT_EQ(value, "value2again");
}

/**
 * @brief Tests the deleteAll function with an empty database
 */
TEST_F(RocksDBWrapperTest, TestDeleteAllEmptyDB)
{
    Utils::RocksDBWrapper new_db_wrapper("new_test.db");
    EXPECT_NO_THROW(db_wrapper->deleteAll());
}

/**
 * @brief Tests the range for loop
 */
TEST_F(RocksDBWrapperTest, TestRangeForLoop)
{
    constexpr auto NUM_ELEMENTS {4};
    constexpr auto NUM_ELEMENTS_ONE_MATCH {1};
    const std::array<std::pair<std::string, std::string>, NUM_ELEMENTS> elements {std::make_pair("key1", "value1"),
                                                                                  std::make_pair("key2", "value2"),
                                                                                  std::make_pair("key3", "value3"),
                                                                                  std::make_pair("key4", "value4")};
    for (const auto& [key, value] : elements)
    {
        db_wrapper->put(key, value);
    }

    auto counter {0};

    for (const auto& [key, value] : db_wrapper->seek("k"))
    {
        EXPECT_EQ(key, elements[counter].first);
        EXPECT_EQ(value, elements[counter].second);
        ++counter;
    }

    EXPECT_EQ(counter, NUM_ELEMENTS);

    counter = 0;

    for (const auto& [key, value] : db_wrapper->seek("key2"))
    {
        EXPECT_EQ(key, elements[counter + NUM_ELEMENTS_ONE_MATCH].first);
        EXPECT_EQ(value, elements[counter + NUM_ELEMENTS_ONE_MATCH].second);
        ++counter;
    }

    EXPECT_EQ(counter, NUM_ELEMENTS_ONE_MATCH);

    counter = 0;

    for (const auto& [key, value] : db_wrapper->seek("key5"))
    {
        ++counter;
    }

    EXPECT_EQ(counter, 0);

    counter = 0;

    for (const auto& [key, value] : *db_wrapper)
    {
        EXPECT_EQ(key, elements[counter].first);
        EXPECT_EQ(value, elements[counter].second);
        ++counter;
    }

    EXPECT_EQ(counter, NUM_ELEMENTS);
}

/**
 * @brief Tests the range for loop with buffers
 */
TEST_F(RocksDBWrapperTest, TestRangeForLoopWithBinaryBuffers)
{
    constexpr auto NUM_ELEMENTS {4};
    constexpr auto NUM_ELEMENTS_ONE_MATCH {1};
    constexpr char BINARY_BUFFER[] {0x01, 0x02, 0x00, 0x04, 0x05};
    constexpr auto BINARY_BUFFER_SIZE {sizeof(BINARY_BUFFER)};
    const std::array<std::pair<std::string, const char*>, NUM_ELEMENTS> elements {
        std::make_pair("key1", BINARY_BUFFER),
        std::make_pair("key2", BINARY_BUFFER),
        std::make_pair("key3", BINARY_BUFFER),
        std::make_pair("key4", BINARY_BUFFER)};
    for (const auto& [key, value] : elements)
    {
        db_wrapper->put(key, {value, BINARY_BUFFER_SIZE});
    }

    auto counter {0};

    for (const auto& [key, value] : db_wrapper->seek("k"))
    {
        EXPECT_EQ(key, elements[counter].first);
        EXPECT_EQ(value.size(), BINARY_BUFFER_SIZE);
        EXPECT_EQ(std::memcmp(value.data(), elements[counter].second, BINARY_BUFFER_SIZE), 0);
        ++counter;
    }

    EXPECT_EQ(counter, NUM_ELEMENTS);

    counter = 0;

    for (const auto& [key, value] : db_wrapper->seek("key2"))
    {
        EXPECT_EQ(key, elements[counter + NUM_ELEMENTS_ONE_MATCH].first);
        EXPECT_EQ(value.size(), BINARY_BUFFER_SIZE);
        EXPECT_EQ(std::memcmp(value.data(), elements[counter + NUM_ELEMENTS_ONE_MATCH].second, BINARY_BUFFER_SIZE), 0);
        ++counter;
    }

    EXPECT_EQ(counter, NUM_ELEMENTS_ONE_MATCH);

    counter = 0;

    for (const auto& [key, value] : db_wrapper->seek("key5"))
    {
        ++counter;
    }

    EXPECT_EQ(counter, 0);

    counter = 0;

    for (const auto& [key, value] : *db_wrapper)
    {
        EXPECT_EQ(key, elements[counter].first);
        EXPECT_EQ(value.size(), BINARY_BUFFER_SIZE);
        EXPECT_EQ(std::memcmp(value.data(), elements[counter].second, BINARY_BUFFER_SIZE), 0);
        ++counter;
    }

    EXPECT_EQ(counter, NUM_ELEMENTS);
}

/**
 * @brief Tests create folders and directories recursively based
 * on the provided path argument when initializing RocksDB instances
 */
TEST_F(RocksDBWrapperTest, TestCreateFolderRecursively)
{
    const auto databaseFolder {OUTPUT_FOLDER / "folder1" / "folder2" / "test_db"};
    EXPECT_NO_THROW(std::make_unique<Utils::RocksDBWrapper>(databaseFolder));
}

/**
 * @brief Tests the creation of one column.
 *
 */
TEST_F(RocksDBWrapperTest, CreateColumn)
{
    constexpr auto COLUMN_NAME {"column_A"};

    EXPECT_NO_THROW(db_wrapper->createColumn(COLUMN_NAME));
}

/**
 * @brief Tests the creation of one column twice.
 *
 */
TEST_F(RocksDBWrapperTest, CreateColumnTwiceThrows)
{
    constexpr auto COLUMN_NAME {"column_A"};

    db_wrapper->createColumn(COLUMN_NAME);
    EXPECT_THROW(db_wrapper->createColumn(COLUMN_NAME), std::runtime_error);
}

/**
 * @brief Tests the column existence for a column that does exist.
 *
 */
TEST_F(RocksDBWrapperTest, ColumnExistPositive)
{
    constexpr auto COLUMN_NAME {"column_A"};

    db_wrapper->createColumn(COLUMN_NAME);
    EXPECT_TRUE(db_wrapper->columnExists(COLUMN_NAME));
}

/**
 * @brief Tests the column load when there are already created columns.
 *
 */
TEST_F(RocksDBWrapperTest, ColumnsSetup)
{
    constexpr auto COLUMN_NAME_A {"column_A"};
    constexpr auto COLUMN_NAME_B {"column_B"};
    constexpr auto KEY_A {"key_A"};
    constexpr auto VALUE_A {"value_A"};
    constexpr auto KEY_B {"key_B"};
    constexpr auto VALUE_B {"value_B"};

    db_wrapper->createColumn(COLUMN_NAME_A);
    db_wrapper->createColumn(COLUMN_NAME_B);
    db_wrapper->put(KEY_A, VALUE_A, COLUMN_NAME_A);
    db_wrapper->put(KEY_B, VALUE_B, COLUMN_NAME_B);

    // Reset wrapper. This will call the destructor and then the constructor again.
    db_wrapper.reset();
    ASSERT_NO_THROW({ db_wrapper = std::make_unique<Utils::RocksDBWrapper>(m_databaseFolder); });

    EXPECT_TRUE(db_wrapper->columnExists(COLUMN_NAME_A));
    EXPECT_TRUE(db_wrapper->columnExists(COLUMN_NAME_B));

    std::string readValue;
    EXPECT_TRUE(db_wrapper->get(KEY_A, readValue, COLUMN_NAME_A));
    EXPECT_TRUE(db_wrapper->get(KEY_B, readValue, COLUMN_NAME_B));
}

/**
 * @brief Tests the column existence for a column that doesn't exist.
 *
 */
TEST_F(RocksDBWrapperTest, ColumnExistNegative)
{
    constexpr auto COLUMN_NAME {"column_A"};

    EXPECT_FALSE(db_wrapper->columnExists(COLUMN_NAME));
}

/**
 * @brief Tests the column existence for a empty column name.
 *
 */
TEST_F(RocksDBWrapperTest, ColumnExistEmptyThrows)
{
    constexpr auto COLUMN_NAME {""};

    EXPECT_THROW(db_wrapper->columnExists(COLUMN_NAME), std::invalid_argument);
}

/**
 * @brief Tests the creation of various columns.
 *
 */
TEST_F(RocksDBWrapperTest, CreateMultipleColumns)
{
    constexpr auto COLUMN_NAME_A {"column_A"};
    constexpr auto COLUMN_NAME_B {"column_B"};
    constexpr auto COLUMN_NAME_C {"column_C"};

    EXPECT_NO_THROW(db_wrapper->createColumn(COLUMN_NAME_C));
}

/**
 * @brief Tests the creation of a column with empty name.
 *
 */
TEST_F(RocksDBWrapperTest, CreateColumnEmptyNameThrows)
{
    constexpr auto COLUMN_NAME {""};
    EXPECT_THROW(db_wrapper->createColumn(COLUMN_NAME), std::invalid_argument);
}

/**
 * @brief Test put data into a created column.
 *
 */
TEST_F(RocksDBWrapperTest, PutIntoColumn)
{
    constexpr auto COLUMN_NAME {"column_A"};
    constexpr auto KEY {"key_A"};
    constexpr auto VALUE {"value_A"};

    db_wrapper->createColumn(COLUMN_NAME);

    EXPECT_NO_THROW(db_wrapper->put(KEY, VALUE, COLUMN_NAME));
}

/**
 * @brief Test put data into an inexistent column.
 *
 */
TEST_F(RocksDBWrapperTest, PutIntoInexistentColumnThrows)
{
    constexpr auto COLUMN_NAME {"column_A"};
    constexpr auto KEY {"key_A"};
    constexpr auto VALUE {"value_A"};

    EXPECT_THROW(db_wrapper->put(KEY, VALUE, COLUMN_NAME), std::runtime_error);
}

/**
 * @brief Test get data into an inexistent column.
 *
 */
TEST_F(RocksDBWrapperTest, GetFromInexistentColumnThrows)
{
    constexpr auto COLUMN_NAME {"column_A"};
    constexpr auto KEY {"key_A"};
    std::string readValue;

    EXPECT_THROW(db_wrapper->get(KEY, readValue, COLUMN_NAME), std::runtime_error);
}

/**
 * @brief Test put and get data from a created column.
 *
 */
TEST_F(RocksDBWrapperTest, PutAndGetFromColumn)
{
    constexpr auto COLUMN_NAME {"column_A"};
    constexpr auto KEY {"key_A"};
    constexpr auto VALUE {"value_A"};
    std::string readValue;

    db_wrapper->createColumn(COLUMN_NAME);

    ASSERT_NO_THROW(db_wrapper->put(KEY, VALUE, COLUMN_NAME));
    ASSERT_TRUE(db_wrapper->get(KEY, readValue, COLUMN_NAME));
    EXPECT_EQ(readValue, VALUE);
}

/**
 * @brief Test put and get data from various created columns.
 *
 */
TEST_F(RocksDBWrapperTest, PutAndGetFromMultipleColumns)
{
    constexpr auto COLUMN_NAME_A {"column_A"};
    constexpr auto KEY_A {"key_A"};
    constexpr auto VALUE_A {"value_A"};
    constexpr auto COLUMN_NAME_B {"column_B"};
    constexpr auto KEY_B {"key_B"};
    constexpr auto VALUE_B {"value_B"};
    std::string readValue;

    db_wrapper->createColumn(COLUMN_NAME_A);
    db_wrapper->createColumn(COLUMN_NAME_B);

    ASSERT_NO_THROW(db_wrapper->put(KEY_A, VALUE_A, COLUMN_NAME_A));
    ASSERT_NO_THROW(db_wrapper->put(KEY_B, VALUE_B, COLUMN_NAME_B));

    ASSERT_TRUE(db_wrapper->get(KEY_A, readValue, COLUMN_NAME_A));
    EXPECT_EQ(readValue, VALUE_A);

    ASSERT_TRUE(db_wrapper->get(KEY_B, readValue, COLUMN_NAME_B));
    EXPECT_EQ(readValue, VALUE_B);
}

/**
 * @brief Test put and get last key value from a created column.
 *
 */
TEST_F(RocksDBWrapperTest, PutAndGetLastKeyValueFromColumn)
{
    constexpr auto COLUMN_NAME {"column_A"};
    constexpr auto KEY_A {"key_A"};
    constexpr auto VALUE_A {"value_A"};
    constexpr auto KEY_B {"key_B"};
    constexpr auto VALUE_B {"value_B"};

    db_wrapper->createColumn(COLUMN_NAME);
    db_wrapper->put(KEY_A, VALUE_A, COLUMN_NAME);
    db_wrapper->put(KEY_B, VALUE_B, COLUMN_NAME);

    const auto lastPair {db_wrapper->getLastKeyValue(COLUMN_NAME)};
    EXPECT_EQ(lastPair.first, KEY_B);
    EXPECT_EQ(lastPair.second, VALUE_B);
}

TEST_F(RocksDBWrapperTest, GetAllColumnFamiliesTest)
{
    constexpr auto COLUMN_NAME_A {"column_A"};
    constexpr auto COLUMN_NAME_B {"column_B"};
    constexpr auto COLUMN_NAME_C {"column_C"};

    db_wrapper->createColumn(COLUMN_NAME_A);
    db_wrapper->createColumn(COLUMN_NAME_B);
    db_wrapper->createColumn(COLUMN_NAME_C);

    const auto columnFamilies {db_wrapper->getAllColumns()};
    EXPECT_EQ(columnFamilies.size(), 4);
    EXPECT_EQ(columnFamilies[0], rocksdb::kDefaultColumnFamilyName);
    EXPECT_EQ(columnFamilies[1], COLUMN_NAME_A);
    EXPECT_EQ(columnFamilies[2], COLUMN_NAME_B);
    EXPECT_EQ(columnFamilies[3], COLUMN_NAME_C);
}

TEST_F(RocksDBWrapperTest, CorruptAndRepairTest)
{
    db_wrapper.reset();

    db_wrapper = std::make_unique<Utils::RocksDBWrapper>(m_databaseFolder, false);

    for (int i = 0; i < 10; i++)
    {
        db_wrapper->put("key" + std::to_string(i), "value" + std::to_string(i));
    }

    db_wrapper.reset();

    bool corrupted {false};
    for (const auto& entry : std::filesystem::directory_iterator(m_databaseFolder))
    {
        if (entry.path().extension() == ".sst")
        {
            std::filesystem::remove(entry.path());
            corrupted = true;
            break;
        }
    }
    EXPECT_TRUE(corrupted);

    EXPECT_ANY_THROW({ db_wrapper = std::make_unique<Utils::RocksDBWrapper>(m_databaseFolder, false, false); });
    EXPECT_NO_THROW({ db_wrapper = std::make_unique<Utils::RocksDBWrapper>(m_databaseFolder, false, true); });
}

/**
 * @brief A second handle of the same process waits for the lock instead of repairing the live database.
 */
TEST_F(RocksDBWrapperTest, LockHeldByAnotherHandleIsRetriedUntilReleased)
{
    db_wrapper->put("key", "value");

    std::thread releaser(
        [this]()
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            db_wrapper.reset();
        });

    std::unique_ptr<Utils::RocksDBWrapper> second;
    EXPECT_NO_THROW({
        second = std::make_unique<Utils::RocksDBWrapper>(
            m_databaseFolder, true, true, false, 16 * 1024 * 1024, std::chrono::milliseconds(5000));
    });
    releaser.join();

    ASSERT_NE(second, nullptr);
    std::string value;
    EXPECT_TRUE(second->get("key", value));
    EXPECT_EQ(value, "value");
    EXPECT_FALSE(std::filesystem::exists(m_databaseFolder / "lost"));

    db_wrapper = std::move(second);
}

/**
 * @brief A lock that outlives the retry window fails with a lock message and never repairs the database.
 */
TEST_F(RocksDBWrapperTest, LockHeldPersistentlyFailsWithoutRepair)
{
    db_wrapper->put("key", "value");

    const auto start {std::chrono::steady_clock::now()};
    try
    {
        Utils::RocksDBWrapper second(
            m_databaseFolder, true, true, false, 16 * 1024 * 1024, std::chrono::milliseconds(200));
        FAIL() << "Opening a locked database must throw";
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_NE(std::string(e.what()).find("locked by another handle or process"), std::string::npos) << e.what();
        EXPECT_EQ(std::string(e.what()).find("repair"), std::string::npos) << e.what();
    }
    EXPECT_GE(std::chrono::steady_clock::now() - start, std::chrono::milliseconds(200));

    // The live handle is untouched and no repair ran.
    EXPECT_FALSE(std::filesystem::exists(m_databaseFolder / "lost"));
    std::string value;
    EXPECT_TRUE(db_wrapper->get("key", value));
    EXPECT_EQ(value, "value");
}

/**
 * @brief A zero retry window tries once.
 */
TEST_F(RocksDBWrapperTest, LockHeldWithZeroTimeoutFailsImmediately)
{
    EXPECT_THROW(
        {
            Utils::RocksDBWrapper second(
                m_databaseFolder, true, true, false, 16 * 1024 * 1024, std::chrono::milliseconds(0));
        },
        std::runtime_error);
    EXPECT_FALSE(std::filesystem::exists(m_databaseFolder / "lost"));
}

/**
 * @brief An error that is not corruption is never repaired, even when repair is allowed.
 */
TEST_F(RocksDBWrapperTest, NonCorruptionErrorIsNotRepaired)
{
    db_wrapper->put("key", "value");
    db_wrapper.reset();

    // CURRENT names a MANIFEST that does not exist: a missing file, not a corruption status.
    {
        std::ofstream current(m_databaseFolder / "CURRENT", std::ios::trunc);
        current << "MANIFEST-999999\n";
    }

    EXPECT_THROW(
        {
            Utils::RocksDBWrapper second(
                m_databaseFolder, true, true, false, 16 * 1024 * 1024, std::chrono::milliseconds(50));
        },
        std::runtime_error);
    EXPECT_FALSE(std::filesystem::exists(m_databaseFolder / "lost"));

    // Let the fixture tear down on a fresh database.
    std::filesystem::remove_all(m_databaseFolder);
    db_wrapper = std::make_unique<Utils::RocksDBWrapper>(m_databaseFolder);
}

#ifndef _WIN32
namespace
{
    /**
     * @brief Forks a child that holds the RocksDB LOCK file the way another process would, with no RocksDB code
     *        in the child.
     *
     * @param lockFile Path to the LOCK file.
     * @param holdFor How long the child keeps the lock.
     * @return pid_t Child pid, after it holds the lock; -1 on failure.
     */
    pid_t holdLockInChild(const std::filesystem::path& lockFile, const std::chrono::milliseconds holdFor)
    {
        int ready[2];
        if (pipe(ready) != 0)
        {
            return -1;
        }

        const auto pid {fork()};
        if (pid == 0)
        {
            close(ready[0]);
            const int fd {open(lockFile.c_str(), O_RDWR | O_CREAT, 0644)};
            struct flock lock {};
            lock.l_type = F_WRLCK;
            lock.l_whence = SEEK_SET;
            const char status {(fd >= 0 && fcntl(fd, F_SETLK, &lock) == 0) ? '1' : '0'};
            if (write(ready[1], &status, 1) != 1)
            {
                _exit(1);
            }
            usleep(static_cast<useconds_t>(holdFor.count() * 1000));
            _exit(0);
        }

        close(ready[1]);
        char status {'0'};
        const auto readBytes {read(ready[0], &status, 1)};
        close(ready[0]);
        if (pid < 0 || readBytes != 1 || status != '1')
        {
            if (pid > 0)
            {
                kill(pid, SIGKILL);
                waitpid(pid, nullptr, 0);
            }
            return -1;
        }
        return pid;
    }
} // namespace

/**
 * @brief A lock held by another process is waited for, then the database opens with its data.
 */
TEST_F(RocksDBWrapperTest, LockHeldByAnotherProcessIsRetriedUntilReleased)
{
    db_wrapper->put("key", "value");
    db_wrapper.reset();

    const auto child {holdLockInChild(m_databaseFolder / "LOCK", std::chrono::milliseconds(300))};
    ASSERT_GT(child, 0);

    EXPECT_NO_THROW({
        db_wrapper = std::make_unique<Utils::RocksDBWrapper>(
            m_databaseFolder, true, true, false, 16 * 1024 * 1024, std::chrono::milliseconds(5000));
    });
    waitpid(child, nullptr, 0);

    ASSERT_NE(db_wrapper, nullptr);
    std::string value;
    EXPECT_TRUE(db_wrapper->get("key", value));
    EXPECT_EQ(value, "value");
    EXPECT_FALSE(std::filesystem::exists(m_databaseFolder / "lost"));
}

/**
 * @brief A lock held by another process past the retry window fails with a lock message, no repair.
 */
TEST_F(RocksDBWrapperTest, LockHeldByAnotherProcessPersistentlyFailsWithoutRepair)
{
    db_wrapper->put("key", "value");
    db_wrapper.reset();

    const auto child {holdLockInChild(m_databaseFolder / "LOCK", std::chrono::milliseconds(5000))};
    ASSERT_GT(child, 0);

    try
    {
        Utils::RocksDBWrapper second(
            m_databaseFolder, true, true, false, 16 * 1024 * 1024, std::chrono::milliseconds(200));
        FAIL() << "Opening a database locked by another process must throw";
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_NE(std::string(e.what()).find("locked by another handle or process"), std::string::npos) << e.what();
    }

    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);

    EXPECT_FALSE(std::filesystem::exists(m_databaseFolder / "lost"));
    db_wrapper = std::make_unique<Utils::RocksDBWrapper>(m_databaseFolder);
    std::string value;
    EXPECT_TRUE(db_wrapper->get("key", value));
    EXPECT_EQ(value, "value");
}
#endif

/**
 * @brief Giving up on a held lock is its own exception type, so a caller can tell "busy, retry"
 *        from a real failure without matching the message.
 */
TEST_F(RocksDBWrapperTest, LockTimeoutIsReportedAsItsOwnType)
{
    EXPECT_THROW(
        {
            Utils::RocksDBWrapper second(
                m_databaseFolder, true, true, false, 16 * 1024 * 1024, std::chrono::milliseconds(50));
        },
        Utils::RocksDBLockTimeout);
}

/**
 * @brief The backoff step is jittered within [delay/2, delay]: openers that lost the same race must
 *        not all wake together and collide again.
 */
TEST(RocksDBWrapperJitterTest, RetryDelayIsJitteredWithinHalfToFullStep)
{
    const std::chrono::milliseconds step {200};
    std::vector<std::chrono::milliseconds::rep> seen;
    for (int i = 0; i < 200; ++i)
    {
        const auto delay {Utils::jitteredLockRetryDelay(step)};
        EXPECT_GE(delay.count(), step.count() / 2);
        EXPECT_LE(delay.count(), step.count());
        seen.push_back(delay.count());
    }
    std::sort(seen.begin(), seen.end());
    EXPECT_NE(seen.front(), seen.back()) << "200 draws over 101 values must not all be equal";

    EXPECT_EQ(Utils::jitteredLockRetryDelay(std::chrono::milliseconds(1)).count(), 1);
    EXPECT_EQ(Utils::jitteredLockRetryDelay(std::chrono::milliseconds(0)).count(), 0);
}

namespace
{
    /**
     * @brief Opens a closed database read-only and visits its SST files.
     *
     * @param path Database path.
     * @param visit Called with the column name, the file path and the table properties of each SST file.
     */
    void forEachTable(
        const std::filesystem::path& path,
        const std::function<void(const std::string&, const std::string&, const rocksdb::TableProperties&)>& visit)
    {
        const rocksdb::Options options;
        std::vector<std::string> names;
        if (const auto status {rocksdb::DB::ListColumnFamilies(options, path.string(), &names)}; !status.ok())
        {
            throw std::runtime_error("Failed to list columns: " + status.ToString());
        }

        std::vector<rocksdb::ColumnFamilyDescriptor> descriptors;
        for (const auto& name : names)
        {
            descriptors.emplace_back(name, rocksdb::ColumnFamilyOptions());
        }

        std::vector<rocksdb::ColumnFamilyHandle*> handles;
        rocksdb::DB* rawDb {nullptr};
        if (const auto status {rocksdb::DB::OpenForReadOnly(options, path.string(), descriptors, &handles, &rawDb)};
            !status.ok())
        {
            throw std::runtime_error("Failed to open read-only: " + status.ToString());
        }
        const std::unique_ptr<rocksdb::DB> db {rawDb};

        for (auto* handle : handles)
        {
            rocksdb::TablePropertiesCollection properties;
            db->GetPropertiesOfAllTables(handle, &properties);
            for (const auto& [file, table] : properties)
            {
                visit(handle->GetName(), file, *table);
            }
            db->DestroyColumnFamilyHandle(handle);
        }
    }

    /**
     * @brief Returns the compression names of the SST files of a closed database, per column.
     *
     * @param path Database path.
     * @return std::map<std::string, std::set<std::string>> Column name to the compression names of its files.
     */
    std::map<std::string, std::set<std::string>> tableCompressions(const std::filesystem::path& path)
    {
        std::map<std::string, std::set<std::string>> result;
        forEachTable(path,
                     [&result](const std::string& column, const std::string&, const rocksdb::TableProperties& table)
                     { result[column].insert(table.compression_name); });
        return result;
    }

    /**
     * @brief Returns the SST files of a closed database, per column.
     *
     * @param path Database path.
     * @return std::map<std::string, std::set<std::string>> Column name to the paths of its files.
     */
    std::map<std::string, std::set<std::string>> tableFiles(const std::filesystem::path& path)
    {
        std::map<std::string, std::set<std::string>> result;
        forEachTable(path,
                     [&result](const std::string& column, const std::string& file, const rocksdb::TableProperties&)
                     { result[column].insert(file); });
        return result;
    }

    /**
     * @brief Returns the compression names of every SST file of a closed database.
     *
     * @param path Database path.
     * @return std::set<std::string> Compression names.
     */
    std::set<std::string> allCompressions(const std::filesystem::path& path)
    {
        std::set<std::string> result;
        for (const auto& [column, compressions] : tableCompressions(path))
        {
            result.insert(compressions.begin(), compressions.end());
        }
        return result;
    }

    /**
     * @brief Opens a database with the given compression and the other constructor defaults.
     */
    std::unique_ptr<Utils::RocksDBWrapper> openDatabase(const std::filesystem::path& path,
                                                        const Utils::RocksDBCompression compression)
    {
        return std::make_unique<Utils::RocksDBWrapper>(path,
                                                       true,
                                                       true,
                                                       false,
                                                       Utils::ROCKSDB_BLOCK_CACHE_SIZE,
                                                       Utils::ROCKSDB_DEFAULT_LOCK_RETRY_TIMEOUT,
                                                       compression);
    }

    const std::set<std::string> NO_COMPRESSION {"NoCompression"};
    const std::set<std::string> ZSTD {"ZSTD"};
    constexpr auto COLUMN_A {"a"};

    /**
     * @brief Writes keys "<prefix>0".."<prefix><count-1>" into the default column and column "a".
     */
    void writeKeys(Utils::RocksDBWrapper& db, const std::string& prefix, const int count)
    {
        for (int i = 0; i < count; ++i)
        {
            db.put(prefix + std::to_string(i), "value_" + prefix + std::to_string(i));
            db.put(prefix + std::to_string(i), "value_" + prefix + std::to_string(i), COLUMN_A);
        }
    }

    /**
     * @brief Creates a database with two columns written without compression.
     */
    void createOldDatabase(const std::filesystem::path& path)
    {
        Utils::RocksDBWrapper db {path};
        db.createColumn(COLUMN_A);
        writeKeys(db, "old", 10);
        db.flush();
    }
} // namespace

/**
 * @brief The RocksDB library in use must support zstd; a library built without it makes a database opened with zstd
 * fall back to no compression.
 */
TEST_F(RocksDBWrapperTest, ZstdIsSupported)
{
    EXPECT_TRUE(Utils::RocksDBOptions::isCompressionSupported(Utils::RocksDBCompression::ZSTD));
}

TEST_F(RocksDBWrapperTest, NoneIsAlwaysSupported)
{
    EXPECT_TRUE(Utils::RocksDBOptions::isCompressionSupported(Utils::RocksDBCompression::NONE));
}

/**
 * @brief A database opened with a compression the library does not support is written without compression, with
 * one warning naming it.
 */
TEST_F(RocksDBWrapperTest, UnsupportedCompressionFallsBackToNone)
{
    std::vector<std::string> warnings;
    Log::deassignLogFunction();
    Log::assignLogFunction(
        [&warnings](const int, const char*, const char*, const int, const char*, const char* message, va_list args)
        {
            char buffer[1024] {};
            vsnprintf(buffer, sizeof(buffer), message, args);
            if (std::string {buffer}.find("is stored without compression") != std::string::npos)
            {
                warnings.emplace_back(buffer);
            }
        });

    const auto path {OUTPUT_FOLDER / "unsupported"};
    {
        Utils::RocksDBWrapper db {path,
                                  true,
                                  true,
                                  false,
                                  Utils::ROCKSDB_BLOCK_CACHE_SIZE,
                                  Utils::ROCKSDB_DEFAULT_LOCK_RETRY_TIMEOUT,
                                  Utils::RocksDBCompression::ZSTD,
                                  [](Utils::RocksDBCompression) { return false; }};
        db.createColumn(COLUMN_A);
        db.put("key", "value");
        db.put("key", "value", COLUMN_A);
        db.flush();
    }
    Log::deassignLogFunction();

    const auto compressions {tableCompressions(path)};
    ASSERT_EQ(compressions.size(), 2);
    EXPECT_EQ(compressions.at(rocksdb::kDefaultColumnFamilyName), NO_COMPRESSION);
    EXPECT_EQ(compressions.at(COLUMN_A), NO_COMPRESSION);
    ASSERT_EQ(warnings.size(), 1);
    EXPECT_NE(warnings.front().find("'" + path.string() + "'"), std::string::npos);
}

TEST_F(RocksDBWrapperTest, DefaultWritesWithoutCompression)
{
    const auto path {OUTPUT_FOLDER / "default"};
    {
        Utils::RocksDBWrapper db {path};
        db.put("key", "value");
        db.flush();
    }

    EXPECT_EQ(allCompressions(path), NO_COMPRESSION);
}

TEST_F(RocksDBWrapperTest, ZstdAppliedToEveryColumn)
{
    const auto path {OUTPUT_FOLDER / "zstd"};
    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        db->createColumn(COLUMN_A);
        db->put("key", "value");
        db->put("key", "value", COLUMN_A);
        db->flush();
    }

    const auto compressions {tableCompressions(path)};
    ASSERT_EQ(compressions.size(), 2);
    EXPECT_EQ(compressions.at(rocksdb::kDefaultColumnFamilyName), ZSTD);
    EXPECT_EQ(compressions.at(COLUMN_A), ZSTD);
}

TEST_F(RocksDBWrapperTest, CompressionKeptAfterDeleteAll)
{
    const auto path {OUTPUT_FOLDER / "delete_all"};
    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        db->createColumn(COLUMN_A);
        db->deleteAll();
        db->put("key", "value", COLUMN_A);
        db->flush();
    }

    EXPECT_EQ(tableCompressions(path).at(COLUMN_A), ZSTD);
}

TEST_F(RocksDBWrapperTest, OldDatabaseOpensWithCompression)
{
    const auto path {OUTPUT_FOLDER / "old"};
    createOldDatabase(path);

    {
        std::unique_ptr<Utils::RocksDBWrapper> db;
        ASSERT_NO_THROW(db = openDatabase(path, Utils::RocksDBCompression::ZSTD));

        std::string value;
        for (int i = 0; i < 10; ++i)
        {
            const auto key {"old" + std::to_string(i)};
            ASSERT_TRUE(db->get(key, value));
            EXPECT_EQ(value, "value_" + key);
            ASSERT_TRUE(db->get(key, value, COLUMN_A));
            EXPECT_EQ(value, "value_" + key);
        }

        auto count {0};
        for (const auto& [key, read] : db->seek("old", COLUMN_A))
        {
            EXPECT_EQ(read, "value_" + key);
            ++count;
        }
        EXPECT_EQ(count, 10);
    }

    EXPECT_EQ(allCompressions(path), NO_COMPRESSION);
}

TEST_F(RocksDBWrapperTest, OldDatabaseAcceptsNewWrites)
{
    const auto path {OUTPUT_FOLDER / "old"};
    createOldDatabase(path);

    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        writeKeys(*db, "new", 5);
        db->put("old0", "overwritten", COLUMN_A);
        db->flush();
    }

    EXPECT_EQ(allCompressions(path), (std::set<std::string> {"NoCompression", "ZSTD"}));

    const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
    std::string value;
    ASSERT_TRUE(db->get("old0", value, COLUMN_A));
    EXPECT_EQ(value, "overwritten");
    ASSERT_TRUE(db->get("old1", value, COLUMN_A));
    EXPECT_EQ(value, "value_old1");
    ASSERT_TRUE(db->get("new4", value, COLUMN_A));
    EXPECT_EQ(value, "value_new4");
    ASSERT_TRUE(db->get("old0", value));
    EXPECT_EQ(value, "value_old0");
}

TEST_F(RocksDBWrapperTest, ReadsAcrossFormats)
{
    const auto path {OUTPUT_FOLDER / "mixed"};
    const std::vector<std::pair<Utils::RocksDBCompression, std::string>> phases {
        {Utils::RocksDBCompression::NONE, "k1_"}, {Utils::RocksDBCompression::ZSTD, "k2_"}};

    for (const auto& [compression, prefix] : phases)
    {
        const auto db {openDatabase(path, compression)};
        db->put(prefix + "key", "value_" + prefix);
        db->flush();
    }

    EXPECT_EQ(allCompressions(path), (std::set<std::string> {"NoCompression", "ZSTD"}));

    const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
    std::vector<std::string> keys;
    for (const auto& [key, value] : db->seek("k"))
    {
        EXPECT_EQ(value, "value_" + key.substr(0, 3));
        keys.push_back(key);
    }
    EXPECT_EQ(keys, (std::vector<std::string> {"k1_key", "k2_key"}));

    std::string value;
    EXPECT_TRUE(db->get("k2_key", value));
    EXPECT_EQ(value, "value_k2_");
}

TEST_F(RocksDBWrapperTest, DeleteAllOnOldDatabase)
{
    const auto path {OUTPUT_FOLDER / "old"};
    createOldDatabase(path);

    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        db->deleteAll();
        db->put("fresh", "value", COLUMN_A);
        db->flush();

        std::string value;
        EXPECT_FALSE(db->get("old0", value, COLUMN_A));
        EXPECT_TRUE(db->get("fresh", value, COLUMN_A));
    }

    EXPECT_EQ(tableCompressions(path).at(COLUMN_A), ZSTD);
}

namespace
{
    constexpr auto COLUMN_B {"b"};

    /**
     * @brief Checks that every key written by createOldDatabase() can still be read.
     */
    void expectOldKeysReadable(const std::filesystem::path& path)
    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        std::string value;
        for (int i = 0; i < 10; ++i)
        {
            const auto key {"old" + std::to_string(i)};
            ASSERT_TRUE(db->get(key, value));
            EXPECT_EQ(value, "value_" + key);
            ASSERT_TRUE(db->get(key, value, COLUMN_A));
            EXPECT_EQ(value, "value_" + key);
        }
    }

    /**
     * @brief Creates an uncompressed database whose default column holds three files on level 1 ("a", "m" and "z"
     * keys) and, on level 0, one file that overlaps only the middle one.
     */
    void createOldDatabaseWithLevels(const std::filesystem::path& path)
    {
        rocksdb::Options options;
        options.create_if_missing = true;
        options.num_levels = Utils::ROCKSDB_NUM_LEVELS;
        rocksdb::DB* rawDb {nullptr};
        ASSERT_TRUE(rocksdb::DB::Open(options, path.string(), &rawDb).ok());
        const std::unique_ptr<rocksdb::DB> db {rawDb};

        // With the default options a level 0 file that overlaps nothing below is moved down as it is, and the files
        // already on level 1 are left alone.
        for (const std::string prefix : {"a", "m", "z"})
        {
            ASSERT_TRUE(db->Put(rocksdb::WriteOptions(), prefix + "1", "value_" + prefix + "1").ok());
            ASSERT_TRUE(db->Flush(rocksdb::FlushOptions()).ok());
            ASSERT_TRUE(db->CompactRange(rocksdb::CompactRangeOptions(), nullptr, nullptr).ok());
        }
        ASSERT_TRUE(db->Put(rocksdb::WriteOptions(), "m1", "overwritten").ok());
        ASSERT_TRUE(db->Flush(rocksdb::FlushOptions()).ok());

        rocksdb::ColumnFamilyMetaData metadata;
        db->GetColumnFamilyMetaData(&metadata);
        ASSERT_EQ(metadata.levels.at(0).files.size(), 1u);
        ASSERT_EQ(metadata.levels.at(1).files.size(), 3u);
    }
} // namespace

TEST_F(RocksDBWrapperTest, RecompressSkipsColumnsAlreadyCompressed)
{
    const auto path {OUTPUT_FOLDER / "old"};
    createOldDatabase(path);

    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        db->createColumn(COLUMN_B);
        db->put("new", "value_new", COLUMN_B);
        db->flush();
    }
    const auto filesBefore {tableFiles(path)};
    ASSERT_EQ(tableCompressions(path).at(COLUMN_B), ZSTD);

    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        EXPECT_TRUE(db->recompress());
    }

    const auto filesAfter {tableFiles(path)};
    EXPECT_EQ(filesAfter.at(COLUMN_B), filesBefore.at(COLUMN_B));
    EXPECT_NE(filesAfter.at(COLUMN_A), filesBefore.at(COLUMN_A));
    EXPECT_EQ(allCompressions(path), ZSTD);
}

/**
 * @brief An old file that sorts after the data level 0 brings down is rewritten too.
 */
TEST_F(RocksDBWrapperTest, RecompressRewritesOldFilesBehindNewOnes)
{
    const auto path {OUTPUT_FOLDER / "levels"};
    createOldDatabaseWithLevels(path);
    ASSERT_EQ(allCompressions(path), NO_COMPRESSION);

    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        EXPECT_TRUE(db->recompress());
        EXPECT_EQ(db->sizeWithOtherCompression(), 0u);

        std::string value;
        ASSERT_TRUE(db->get("a1", value));
        EXPECT_EQ(value, "value_a1");
        ASSERT_TRUE(db->get("m1", value));
        EXPECT_EQ(value, "overwritten");
        ASSERT_TRUE(db->get("z1", value));
        EXPECT_EQ(value, "value_z1");
    }

    EXPECT_EQ(allCompressions(path), ZSTD);
}

TEST_F(RocksDBWrapperTest, RecompressCanceledThenResumed)
{
    const auto path {OUTPUT_FOLDER / "old"};
    createOldDatabase(path);
    ASSERT_EQ(allCompressions(path), NO_COMPRESSION);

    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        std::atomic<bool> canceled {true};
        auto completed {true};
        EXPECT_NO_THROW(completed = db->recompress(&canceled));
        EXPECT_FALSE(completed);
    }

    EXPECT_EQ(allCompressions(path), NO_COMPRESSION);
    expectOldKeysReadable(path);

    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        EXPECT_GT(db->sizeWithOtherCompression(), 0u);
        EXPECT_TRUE(db->recompress());
        EXPECT_EQ(db->sizeWithOtherCompression(), 0u);
    }

    EXPECT_EQ(tableCompressions(path).size(), 2u);
    EXPECT_EQ(allCompressions(path), ZSTD);
    expectOldKeysReadable(path);
}

namespace
{
    /**
     * @brief Overwrites the start of the SST files of a column of a closed database, where their first data block
     * is. The footer and the index stay valid, so the database opens and the damage shows when the block is read.
     */
    void corruptDataBlocks(const std::filesystem::path& path, const std::string& column)
    {
        const auto files {tableFiles(path)};
        for (const auto& name : files.at(column))
        {
            std::fstream file {name, std::ios::in | std::ios::out | std::ios::binary};
            file.seekp(16);
            file << "corrupted data block";
        }
    }
} // namespace

/**
 * @brief A recompress() that fails in one column rewrites the others, reports the error and leaves the database
 * taking writes. A compaction that fails afterwards still makes RocksDB refuse writes.
 */
TEST_F(RocksDBWrapperTest, FailedRecompressLeavesTheDatabaseWritable)
{
    const auto path {OUTPUT_FOLDER / "old"};
    createOldDatabase(path);
    corruptDataBlocks(path, rocksdb::kDefaultColumnFamilyName);

    {
        // The damage is in data blocks only: the database opens without a repair.
        const auto db {openDatabase(path, Utils::RocksDBCompression::ZSTD)};
        try
        {
            db->recompress();
            ADD_FAILURE() << "recompress() did not throw";
        }
        catch (const std::runtime_error& e)
        {
            // The error of the compaction, not one of the checks that come before it.
            EXPECT_NE(std::string {e.what()}.find("Failed to compact column"), std::string::npos) << e.what();
        }

        EXPECT_NO_THROW(db->put("after", "value", COLUMN_A));
        EXPECT_NO_THROW(db->flush());
        std::string value;
        ASSERT_TRUE(db->get("after", value, COLUMN_A));
        EXPECT_EQ(value, "value");

        db->compactDatabase();
        EXPECT_THROW(db->put("later", "value"), std::runtime_error);
    }

    // The column that could not be rewritten stays as it was; the one after it was rewritten.
    const auto compressions {tableCompressions(path)};
    EXPECT_EQ(compressions.at(rocksdb::kDefaultColumnFamilyName), NO_COMPRESSION);
    EXPECT_EQ(compressions.at(COLUMN_A), ZSTD);
}

/**
 * @brief An empty database has nothing to rewrite, and a handle opened without compression, as with a library
 * lacking zstd, leaves an uncompressed database as it is.
 */
TEST_F(RocksDBWrapperTest, RecompressDoesNothingWithoutCompression)
{
    {
        const auto db {openDatabase(OUTPUT_FOLDER / "empty", Utils::RocksDBCompression::ZSTD)};
        EXPECT_EQ(db->sizeWithOtherCompression(), 0u);
        EXPECT_TRUE(db->recompress());
    }

    const auto path {OUTPUT_FOLDER / "old"};
    createOldDatabase(path);
    const auto filesBefore {tableFiles(path)};

    {
        const auto db {openDatabase(path, Utils::RocksDBCompression::NONE)};
        EXPECT_EQ(db->sizeWithOtherCompression(), 0u);
        EXPECT_TRUE(db->recompress());
    }

    EXPECT_EQ(tableFiles(path), filesBefore);
}
