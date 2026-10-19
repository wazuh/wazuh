/*
 * Wazuh DB
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _DB_HPP
#define _DB_HPP
#include "commonDefs.h"
#include "logging_helper.h"
#include <cstdint>
#include <exception>
#include <functional>
#include <json.hpp>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

// Define EXPORTED for any platform
#ifdef _WIN32
#ifdef WIN_EXPORT
#define EXPORTED __declspec(dllexport)
#else
#define EXPORTED __declspec(dllimport)
#endif
#elif __GNUC__ >= 4
#define EXPORTED __attribute__((visibility("default")))
#else
#define EXPORTED
#endif

typedef enum COUNT_SELECT_TYPE
{
    COUNT_ALL,
    COUNT_INODE,
} COUNT_SELECT_TYPE;

typedef enum FILE_SEARCH_TYPE
{
    SEARCH_TYPE_PATH,
    SEARCH_TYPE_INODE
} FILE_SEARCH_TYPE;

using SearchData = std::tuple<FILE_SEARCH_TYPE, std::string, std::string, std::string>;

class no_entry_found : public std::exception
{
    public:
        [[nodiscard]] const char* what() const noexcept override
        {
            return m_error.what();
        }

        explicit no_entry_found(const std::string& whatArg)
            : m_error {whatArg}
        {
        }

    private:
        /// an exception object as storage for error messages
        std::runtime_error m_error;
};

class EXPORTED DB final
{
    public:
        static DB& instance()
        {
            static DB s_instance;
            return s_instance;
        }

        /**
         * @brief Init facade with database connection
         *
         * @param storage Storage type.
         * @param callbackLogWrapper Callback to log lines.
         * @param fileLimit File limit.
         * @param valueLimit Registry value limit.
         */
        static void init(int storage,
                         std::function<void(modules_log_level_t, const std::string&)> callbackLogWrapper,
                         int fileLimit,
                         int valueLimit);

        /**
         * @brief DBSyncHandle return the dbsync handle, for operations with the database.
         *
         * @return dbsync handle.
         */
        static DBSYNC_HANDLE DBSyncHandle();

        /**
         * @brief removeFile Remove a file from the database.
         *
         * @param path File to remove.
         */
        void removeFile(const std::string& path);

        /**
         * @brief removeFile Remove ONE container-scoped file row.
         *
         * removeFile(path) alone is ambiguous now that container_id is part of
         * file_entry's primary key: the same in-container path exists
         * in every container that has the file, and on the host as
         * container_id="". Filtering on both key columns is what stops deleting
         * one container's file from removing another's, or the host's.
         *
         * @param path The logical (in-container) path of the row to remove.
         * @param containerId The container the row belongs to.
         */
        void removeFile(const std::string& path, const std::string& containerId);

        /**
         * @brief getFile Get ONE container-scoped file row from the database.
         *
         * Unlike getFile(path), this filters on both file_entry primary-key
         * columns and returns container_id with the row, so a caller can look
         * up that container's context and build the enriched event for it.
         *
         * @param path The logical (in-container) path of the row.
         * @param containerId The container the row belongs to.
         * @param callback Invoked with the row, exactly once.
         * @throw no_entry_found when that container has no such row.
         */
        void getFile(const std::string& path,
                     const std::string& containerId,
                     std::function<void(const nlohmann::json&)> callback);

        /**
         * @brief getFile Get a file from the database.
         *
         * @param path File to get.
         * @param callback Callback return the file data.
         */
        void getFile(const std::string& path, std::function<void(const nlohmann::json&)> callback);

        /**
         * @brief countEntries Count files in the database.
         *
         * @param tableName Table name.
         * @param selectType Type of count.
         * @return Number of files.
         */
        static int countEntries(const std::string& tableName, COUNT_SELECT_TYPE selectType);

        /**
         * @brief maxVersion Get the maximum version from a table.
         *
         * @param tableName Table name.
         * @return Maximum version value, 0 if no entries exist.
         */
        static int maxVersion(const std::string& tableName);

        /**
         * @brief updateVersion Update the version column for all entries in a table.
         *
         * @param tableName Table name.
         * @param version New version value to set.
         * @return 0 on success, -1 on error.
         */
        static int updateVersion(const std::string& tableName, int version);

        /**
         * @brief updateFile Update/insert a file in the database.
         *
         * @param file File entry/data to update/insert.
         * @param callback Callback to send the fim message.
         */
        void updateFile(const nlohmann::json& file, std::function<void(int, const nlohmann::json&)> callback);

        /**
         * @brief searchFiles Search files in the database.
         *
         * @param searchData parameter to search information. A path search takes a literal path prefix ending in '/' or '\\',
         * followed by '%', matched byte for byte; any other value matches nothing.
         * @param callback Callback return the file data.
         */
        void searchFile(const SearchData& data, std::function<void(const std::string&)> callback);

        /**
         * @brief teardown Close the fimdb instances.
         */
        static void teardown();

        /**
         * @brief closeAndDeleteDatabase Closes the database connection and deletes the database file.
         */
        static void closeAndDeleteDatabase();

        /**
         * @brief Update the last_sync_time for a given table.
         *
         * @param tableName Name of the table to update.
         * @param timestamp The sync timestamp to set (UNIX format).
         */
        static void updateLastSyncTime(const std::string& tableName, int64_t timestamp);

        /**
         * @brief Get the last_sync_time for a given table.
         *
         * @param tableName Name of the table to query.
         * @return int64_t The last sync timestamp (UNIX format), or 0 if not found.
         */
        static int64_t getLastSyncTime(const std::string& tableName);

        static int countSyncedDocs(const std::string& tableName);

        static std::vector<nlohmann::json> getDocumentsToPromote(const std::string& tableName,
                                                                 int numberOfDocumentsToPromote);

        static std::vector<nlohmann::json> getDocumentsToDemote(const std::string& tableName,
                                                                int numberOfDocumentsToDemote);
        DB(const DB&) = delete;
        DB& operator=(const DB&) = delete;

    private:
        DB() = default;
        ~DB() = default;
};

#endif //_IFIMDB_HPP
