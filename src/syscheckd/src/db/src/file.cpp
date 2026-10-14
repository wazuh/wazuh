/*
 * Wazuh Syscheck
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "cJSON.h"
#include "cjsonSmartDeleter.hpp"
#include "db.h"
#include "db.hpp"
#include "dbFileItem.hpp"
#include "fimCommonDefs.h"
#include "fimDB.hpp"
#include "json.hpp"
#include "syscheck.h"
#include <cstring>

enum SEARCH_FIELDS
{
    SEARCH_FIELD_TYPE,
    SEARCH_FIELD_PATH,
    SEARCH_FIELD_INODE,
    SEARCH_FIELD_DEV
};

void DB::removeFile(const std::string& path)
{
    // The host's own row, which is the one this overload has always meant --
    // fim_db_file_delete() is the host API, fim_db_container_file_delete() the
    // container one. Spelling the scope out is not optional: container_id joined
    // path in file_entry's primary key (#37532), so deleting on path alone is a
    // partial key, and dbsync refuses to build a statement for it rather than
    // guessing which container's row was meant.
    removeFile(path, "");
}

void DB::removeFile(const std::string& path, const std::string& containerId)
{
    std::string encodedPath = path;
    FIMDBCreator<OS_TYPE>::encodeString(encodedPath);

    auto deleteQuery
    {
        DeleteQuery::builder()
            .table(FIMDB_FILE_TABLE_NAME)
            .data({{"path", encodedPath}, {"container_id", containerId}})
            .rowFilter("")
            .build()
    };

    FIMDB::instance().removeItem(deleteQuery.query());
}

void DB::getFile(const std::string& path, std::function<void(const nlohmann::json&)> callback)
{
    std::string encodedPath = path;
    FIMDBCreator<OS_TYPE>::encodeString(encodedPath);

    auto selectQuery {SelectQuery::builder()
                      .table(FIMDB_FILE_TABLE_NAME)
                      .columnList({"path",
                                   "checksum",
                                   "device",
                                   "inode",
                                   "size",
                                   "permissions",
                                   "attributes",
                                   "uid",
                                   "gid",
                                   "owner",
                                   "group_",
                                   "hash_md5",
                                   "hash_sha1",
                                   "hash_sha256",
                                   "mtime",
                                   "version",
                                   "sync"})
                      .rowFilter("WHERE path=?")
                      .rowFilterBindText(encodedPath)
                      .orderByOpt(FILE_PRIMARY_KEY)
                      .distinctOpt(false)
                      .countOpt(100)
                      .build()};

    std::vector<nlohmann::json> entryFromPath;
    const auto internalCallback {[&entryFromPath](ReturnTypeCallback type, const nlohmann::json & jsonResult)
    {
        if (ReturnTypeCallback::SELECTED == type)
        {
            entryFromPath.push_back(jsonResult);
        }
    }};

    FIMDB::instance().executeQuery(selectQuery.query(), internalCallback);

    if (entryFromPath.size() == 1)
    {
        callback(entryFromPath.front());
    }
    else
    {
        throw no_entry_found {"No entry found for " + path};
    }
}

void DB::getFile(const std::string& path,
                 const std::string& containerId,
                 std::function<void(const nlohmann::json&)> callback)
{
    std::string encodedPath = path;
    FIMDBCreator<OS_TYPE>::encodeString(encodedPath);

    /* container_id and container_json are in the column list — unlike the
     * path-only overload — because the caller builds a container-enriched FIM
     * event out of this row, and the container blocks come from that blob. */
    auto selectQuery {SelectQuery::builder()
                      .table(FIMDB_FILE_TABLE_NAME)
                      .columnList({"path",
                                   "container_id",
                                   "container_json",
                                   "checksum",
                                   "device",
                                   "inode",
                                   "size",
                                   "permissions",
                                   "attributes",
                                   "uid",
                                   "gid",
                                   "owner",
                                   "group_",
                                   "hash_md5",
                                   "hash_sha1",
                                   "hash_sha256",
                                   "mtime",
                                   "version",
                                   "sync"})
                      .rowFilter("WHERE path=? AND container_id=?")
                      .rowFilterBindText(encodedPath)
                      .rowFilterBindText(containerId)
                      .orderByOpt(FILE_PRIMARY_KEY)
                      .distinctOpt(false)
                      .countOpt(100)
                      .build()};

    std::vector<nlohmann::json> entryFromPath;
    const auto internalCallback {[&entryFromPath](ReturnTypeCallback type, const nlohmann::json & jsonResult)
    {
        if (ReturnTypeCallback::SELECTED == type)
        {
            entryFromPath.push_back(jsonResult);
        }
    }};

    FIMDB::instance().executeQuery(selectQuery.query(), internalCallback);

    if (entryFromPath.size() == 1)
    {
        callback(entryFromPath.front());
    }
    else
    {
        throw no_entry_found {"No entry found for " + path + " in container " + containerId};
    }
}

void DB::updateFile(const nlohmann::json& file, std::function<void(int, const nlohmann::json&)> callback)
{
    const auto internalCallback {[file, callback = std::move(callback), this](ReturnTypeCallback type, const nlohmann::json & resultJson)
    {
        callback(type, resultJson);
    }};

    FIMDB::instance().updateItem(file, internalCallback);

    return;
}

void DB::searchFile(const SearchData& data, std::function<void(const std::string&)> callback)
{
    const auto searchType {std::get<SEARCH_FIELD_TYPE>(data)};

    auto queryBuilder {SelectQuery::builder()
                       .table(FIMDB_FILE_TABLE_NAME)
                       .columnList({"path"})};

    if (SEARCH_TYPE_INODE == searchType)
    {
        queryBuilder.rowFilter("WHERE inode=? AND device=?")
        .rowFilterBindInt(std::stoll(std::get<SEARCH_FIELD_INODE>(data)))
        .rowFilterBindInt(std::stoll(std::get<SEARCH_FIELD_DEV>(data)));
    }
    else if (SEARCH_TYPE_PATH == searchType)
    {
        std::string encodedPath = std::get<SEARCH_FIELD_PATH>(data);
        FIMDBCreator<OS_TYPE>::encodeString(encodedPath);

        // Callers pass "<path><separator>%": select every path that starts with "<path><separator>".
        // The separator check keeps the range inside one directory and the incremented byte below 0xFF.
        const auto size {encodedPath.size()};

        if (size < 3 || '%' != encodedPath[size - 1] || ('/' != encodedPath[size - 2] && '\\' != encodedPath[size - 2]))
        {
            FIMDB::instance().logFunction(LOG_DEBUG, "Path search ignored, the value does not end in a separator and '%': " + std::get<SEARCH_FIELD_PATH>(data));
            return;
        }

        encodedPath.pop_back();

        // Range scan: the upper bound is the prefix with its last byte (the separator) incremented.
        auto upperBound { encodedPath };
        ++upperBound.back();

        queryBuilder.rowFilter("WHERE path >= ? AND path < ?")
        .rowFilterBindText(encodedPath)
        .rowFilterBindText(upperBound);
    }
    else
    {
        throw std::runtime_error {"Invalid search type"};
    }

    auto selectQuery
    {
        queryBuilder
        .orderByOpt(FILE_PRIMARY_KEY)
        .distinctOpt(false)
        .build()
    };

    const auto localCallback {[callback](ReturnTypeCallback type, const nlohmann::json & jsonResult)
    {
        if (ReturnTypeCallback::SELECTED == type)
        {
            callback(jsonResult.at("path"));
        }
    }};

    FIMDB::instance().executeQuery(selectQuery.query(), localCallback);
}

#ifdef __cplusplus
extern "C"
{
#endif

FIMDBErrorCode fim_db_get_path(const char* file_path, callback_context_t callback, bool to_delete)
{
    auto retVal {FIMDB_ERR};

    if (!file_path || !callback.callback)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
    }
    else
    {
        try
        {
            DB::instance().getFile(
                file_path,
                [callback, to_delete](const nlohmann::json & resultJson)
            {
                if (to_delete)
                {
                    DB::instance().removeFile(resultJson.at("path").get<std::string>());

                    nlohmann::json patchedJson = resultJson;

                    if (patchedJson.contains("inode") && patchedJson["inode"].is_number())
                    {
                        patchedJson["inode"] = std::to_string(patchedJson["inode"].get<uint64_t>());
                    }

                    const std::unique_ptr<cJSON, CJsonSmartDeleter> spJson
                    {
                        cJSON_Parse(patchedJson.dump().c_str())};
                    callback.callback_txn(ReturnTypeCallback::DELETED, spJson.get(), callback.context);
                }
                else
                {
                    const auto file {std::make_unique<FileItem>(resultJson)};
                    callback.callback(file->toFimEntry(), callback.context);
                }
            });
            retVal = FIMDB_OK;
        }
        catch (const no_entry_found& err)
        {
            FIMDB::instance().logFunction(LOG_DEBUG_VERBOSE, err.what());
        }
        // LCOV_EXCL_START
        catch (const std::exception& err)
        {
            FIMDB::instance().logFunction(LOG_ERROR, err.what());
        }

        // LCOV_EXCL_STOP
    }

    return retVal;
}

FIMDBErrorCode fim_db_container_get_path(const char* file_path,
                                         const char* container_id,
                                         callback_context_t callback,
                                         bool to_delete)
{
    auto retVal {FIMDB_ERR};

    if (!file_path || !container_id || !callback.callback_txn)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return retVal;
    }

    const std::string containerId {container_id};

    try
    {
        DB::instance().getFile(
            file_path,
            containerId,
            [callback, to_delete, &containerId](const nlohmann::json & resultJson)
        {
            if (to_delete)
            {
                DB::instance().removeFile(resultJson.at("path").get<std::string>(), containerId);
            }

            nlohmann::json patchedJson = resultJson;

            /* inode is an integer column but a string in the event schema, the
             * same patch fim_db_get_path() applies. */
            if (patchedJson.contains("inode") && patchedJson["inode"].is_number())
            {
                patchedJson["inode"] = std::to_string(patchedJson["inode"].get<uint64_t>());
            }

            const std::unique_ptr<cJSON, CJsonSmartDeleter> spJson
            {
                cJSON_Parse(patchedJson.dump().c_str())};
            callback.callback_txn(ReturnTypeCallback::DELETED, spJson.get(), callback.context);
        });
        retVal = FIMDB_OK;
    }
    catch (const no_entry_found& err)
    {
        /* Nothing stored for that path in that container, so there is nothing
         * to report and certainly nothing to delete. The ordinary case for an
         * unlink of a file that was never baselined — a temporary file, or one
         * outside the configured roots. */
        FIMDB::instance().logFunction(LOG_DEBUG_VERBOSE, err.what());
    }
    // LCOV_EXCL_START
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    // LCOV_EXCL_STOP

    return retVal;
}

int fim_db_get_count_file_inode()
{
    auto count {0};

    try
    {
        count = DB::countEntries(FIMDB_FILE_TABLE_NAME, COUNT_SELECT_TYPE::COUNT_INODE);
    }
    // LCOV_EXCL_START
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    // LCOV_EXCL_STOP

    return count;
}

int fim_db_get_count_file_entry()
{
    auto count {0};

    try
    {
        count = DB::countEntries(FIMDB_FILE_TABLE_NAME, COUNT_SELECT_TYPE::COUNT_ALL);
    }
    // LCOV_EXCL_START
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    // LCOV_EXCL_STOP

    return count;
}

FIMDBErrorCode fim_db_file_update(fim_entry* data, callback_context_t callback)
{
    auto retVal {FIMDB_ERR};

    if (!data || !callback.callback_txn)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
    }
    else
    {
        try
        {
            const auto file {std::make_unique<FileItem>(data, true)};
            DB::instance().updateFile(*file->toJSON(),
                                      [callback](int resultType, const nlohmann::json & resultJson)
            {
                nlohmann::json patchedJson = resultJson;
                auto convert_inode = [](nlohmann::json & obj)
                {
                    if (obj.contains("inode") && obj["inode"].is_number())
                    {
                        obj["inode"] = std::to_string(obj["inode"].get<uint64_t>());
                    }
                };

                if (patchedJson.contains("data"))
                {
                    if (patchedJson["data"].contains("attributes"))
                    {
                        convert_inode(patchedJson["data"]["attributes"]);
                    }

                    if (patchedJson["data"].contains("old_attributes"))
                    {
                        convert_inode(patchedJson["data"]["old_attributes"]);
                    }
                }

                if (patchedJson.contains("new"))
                {
                    convert_inode(patchedJson["new"]);
                }

                if (patchedJson.contains("old"))
                {
                    convert_inode(patchedJson["old"]);
                }

                const std::unique_ptr<cJSON, CJsonSmartDeleter> spJson
                {
                    cJSON_Parse(patchedJson.dump().c_str())};
                callback.callback_txn(static_cast<ReturnTypeCallback>(resultType),
                                      spJson.get(),
                                      callback.context);
            });
            retVal = FIMDB_OK;
        }
        // LCOV_EXCL_START
        catch (DbSync::max_rows_error& max_row)
        {
            FIMDB::instance().logFunction(
                LOG_WARNING,
                "Reached maximum files limit monitored, due to db_entry_limit configuration for files.");
        }
        catch (std::exception& err)
        {
            FIMDB::instance().logFunction(LOG_ERROR, err.what());
        }

        // LCOV_EXCL_STOP
    }

    return retVal;
}

FIMDBErrorCode fim_db_file_delete(const char* file_path)
{
    auto retVal {FIMDB_ERR};

    if (!file_path)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
    }
    else
    {
        try
        {
            DB::instance().removeFile(file_path);
            retVal = FIMDB_OK;
        }
        catch (const std::exception& err)
        {
            FIMDB::instance().logFunction(LOG_ERROR, err.what());
        }
    }

    return retVal;
}

FIMDBErrorCode fim_db_container_file_delete(const char* file_path, const char* container_id)
{
    auto retVal {FIMDB_ERR};

    if (!file_path || !container_id)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
    }
    else
    {
        try
        {
            DB::instance().removeFile(file_path, container_id);
            retVal = FIMDB_OK;
        }
        catch (const std::exception& err)
        {
            FIMDB::instance().logFunction(LOG_ERROR, err.what());
        }
    }

    return retVal;
}

FIMDBErrorCode fim_db_container_file_sync(const char* row_json, result_callback_t res_callback, void* user_data)
{
    auto retVal {FIMDB_ERR};

    if (!row_json || !res_callback)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return retVal;
    }

    const auto row = nlohmann::json::parse(row_json, nullptr, false);

    if (row.is_discarded() || !row.is_object())
    {
        FIMDB::instance().logFunction(LOG_ERROR, "fim_db_container_file_sync: invalid row JSON");
        return retVal;
    }

    try
    {
        nlohmann::json input;
        input["table"] = FIMDB_FILE_TABLE_NAME;
        input["data"] = nlohmann::json::array({row});

        // Same reason dbFileItem.cpp sets it: the container reconcile callback
        // reads the changed columns out of DBSync's "old" object to build
        // changed_fields, and without this option DBSync hands it a bare
        // updated row, whereupon it finds no "new" member and returns.
        input["options"]["return_old_data"] = true;

        DB::instance().updateFile(input,
                                  [res_callback, user_data](int resultType, const nlohmann::json & resultJson)
        {
            const std::unique_ptr<cJSON, CJsonSmartDeleter> spJson {cJSON_Parse(resultJson.dump().c_str())};
            res_callback(static_cast<ReturnTypeCallback>(resultType), spJson.get(), user_data);
        });
        retVal = FIMDB_OK;
    }
    catch (const DbSync::max_rows_error& max_row)
    {
        FIMDB::instance().logFunction(
            LOG_WARNING,
            "Reached maximum files limit monitored, due to db_entry_limit configuration for files.");
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    return retVal;
}

FIMDBErrorCode fim_db_file_inode_search(const unsigned long long int inode,
                                        const unsigned long device,
                                        callback_context_t callback)
{
    auto retVal {FIMDB_ERR};

    if (!callback.callback)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
    }
    else
    {
        try
        {
            DB::instance().searchFile(
                std::make_tuple(SEARCH_TYPE_INODE, "", std::to_string(inode), std::to_string(device)),
                [callback](const std::string & path)
            {
                char* entry = const_cast<char*>(path.c_str());
                callback.callback(entry, callback.context);
            });
            retVal = FIMDB_OK;
        }
        // LCOV_EXCL_START
        catch (const std::exception& err)
        {
            FIMDB::instance().logFunction(LOG_ERROR, err.what());
        }

        // LCOV_EXCL_STOP
    }

    return retVal;
}

FIMDBErrorCode fim_db_file_pattern_search(const char* pattern, callback_context_t callback)
{
    auto retVal {FIMDB_ERR};

    if (!pattern || !callback.callback)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
    }
    else
    {
        try
        {
            DB::instance().searchFile(std::make_tuple(SEARCH_TYPE_PATH, pattern, "", ""),
                                      [callback](const std::string & path)
            {
                char* entry = const_cast<char*>(path.c_str());
                callback.callback(entry, callback.context);
            });
            retVal = FIMDB_OK;
        }
        // LCOV_EXCL_START
        catch (const std::exception& err)
        {
            FIMDB::instance().logFunction(LOG_ERROR, err.what());
        }

        // LCOV_EXCL_STOP
    }

    return retVal;
}

int fim_db_get_max_version_file()
{
    auto maxVersion {0};

    try
    {
        maxVersion = DB::maxVersion(FIMDB_FILE_TABLE_NAME);
    }
    // LCOV_EXCL_START
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    // LCOV_EXCL_STOP

    return maxVersion;
}

int fim_db_set_version_file(int version)
{
    auto retval {-1};

    try
    {
        retval = DB::updateVersion(FIMDB_FILE_TABLE_NAME, version);
    }
    // LCOV_EXCL_START
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
        retval = -1;
    }

    // LCOV_EXCL_STOP

    return retval;
}

void fim_db_clean_file_table()
{
    try
    {
        // Delete all file entries
        auto deleteQuery
        {
            DeleteQuery::builder()
            .table(FIMDB_FILE_TABLE_NAME)
            .rowFilter("1=1")
            .build()
        };
        FIMDB::instance().removeItem(deleteQuery.query());

        FIMDB::instance().logFunction(LOG_DEBUG, "File table cleaned successfully");
    }
    // LCOV_EXCL_START
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    // LCOV_EXCL_STOP
}


int fim_db_set_sync_flag(char* table_name, pending_sync_item_t* item, int sync_value)
{
    if (!item)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid item provided to fim_db_set_sync_flag");
        return -1;
    }

    if (sync_value != 0 && sync_value != 1)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid sync value provided to fim_db_set_sync_flag");
        return -1;
    }

    try
    {
        const cJSON* json_path = cJSON_GetObjectItem(item->json, "path");
        char* path = cJSON_GetStringValue(json_path);
        std::string encodedPath = path;
        FIMDBCreator<OS_TYPE>::encodeString(encodedPath);

        const cJSON* json_version = cJSON_GetObjectItem(item->json, "version");
        int version = cJSON_GetNumberValue(json_version);

        // Build log message with table-specific fields
        std::string log_msg = "Setting sync flag to " + std::to_string(sync_value) + " for path: " + std::string(path);

#ifdef WIN32

        if (strcmp(table_name, FIMDB_FILE_TABLE_NAME) != 0)
        {
            const cJSON* json_architecture = cJSON_GetObjectItem(item->json, "architecture");

            if (json_architecture)
            {
                char* architecture = cJSON_GetStringValue(json_architecture);

                if (architecture)
                {
                    log_msg += ", architecture: " + std::string(architecture);
                }
            }
        }

        if (strcmp(table_name, FIMDB_REGISTRY_VALUE_TABLENAME) == 0)
        {
            const cJSON* json_value = cJSON_GetObjectItem(item->json, "value");

            if (json_value)
            {
                char* value = cJSON_GetStringValue(json_value);

                if (value)
                {
                    log_msg += ", value: " + std::string(value);
                }
            }
        }

#endif

        log_msg += " (version: " + std::to_string(version) + ")";
        FIMDB::instance().logFunction(LOG_DEBUG_VERBOSE, log_msg);

        // Build update JSON with path, sync field, and version
        nlohmann::json rowData;
        rowData["path"] = encodedPath;
        rowData["sync"] = sync_value;
        rowData["version"] = version;

        if (strcmp(table_name, FIMDB_FILE_TABLE_NAME) == 0)
        {
            // container_id is part of the file_entry PK; default to host scope.
            const cJSON* json_container = cJSON_GetObjectItem(item->json, FIMDB_FILE_CONTAINER_ID_COLUMN);
            char* container_id = cJSON_GetStringValue(json_container);
            rowData[FIMDB_FILE_CONTAINER_ID_COLUMN] = container_id ? container_id : "";
        }

        if (strcmp(table_name, FIMDB_FILE_TABLE_NAME) != 0)
        {
            const cJSON* json_architecture = cJSON_GetObjectItem(item->json, "architecture");
            char* architecture = cJSON_GetStringValue(json_architecture);
            rowData["architecture"] = architecture;
        }

        if (strcmp(table_name, FIMDB_REGISTRY_VALUE_TABLENAME) == 0)
        {
            const cJSON* json_value = cJSON_GetObjectItem(item->json, "value");
            char* value = cJSON_GetStringValue(json_value);
            rowData["value"] = value;
        }

        nlohmann::json updateData;
        updateData["table"] = table_name;
        updateData["data"] = nlohmann::json::array();
        updateData["data"].push_back(rowData);
        // Partial row: primary key, sync and version only. These updates are flushed after
        // the scan transaction closes, so the entry may be gone by now; without this the
        // upsert would insert it and fail the checksum NOT NULL constraint.
        updateData["options"]["update_only"] = true;

        // Execute update
        bool updateSucceeded = false;
        ReturnTypeCallback receivedType = ReturnTypeCallback::SELECTED; // Default value
        const bool executed = FIMDB::instance().updateItem(updateData,
                                                           [&updateSucceeded, &receivedType](ReturnTypeCallback type, const nlohmann::json&)
        {
            receivedType = type;

            if (type == ReturnTypeCallback::MODIFIED)
            {
                updateSucceeded = true;
            }
        });

        if (updateSucceeded)
        {
            FIMDB::instance().logFunction(LOG_DEBUG_VERBOSE,
                                          std::string("Successfully updated sync flag to ") + std::to_string(sync_value) + " for path: " + path);
        }
        else if (!executed)
        {
            // Realtime/whodata events flush their sync flags without fim_scan_mutex, so a shutdown can land here.
            FIMDB::instance().logFunction(LOG_DEBUG,
                                          std::string("Sync flag not updated for path: ") + path +
                                          ": FIMDB is not initialized or is shutting down");
        }
        else
        {
            FIMDB::instance().logFunction(LOG_WARNING,
                                          std::string("Failed to update sync flag for path: ") + path +
                                          ", received callback type: " + std::to_string(static_cast<int>(receivedType)));
        }

        return updateSucceeded ? 0 : -1;
    }
    catch (const no_entry_found& err)
    {
        FIMDB::instance().logFunction(LOG_INFO, std::string("Entry not found: ") + err.what());
        return -1;
    }
    // LCOV_EXCL_START
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
        return -1;
    }

    // LCOV_EXCL_STOP
}

#ifdef __cplusplus
}
#endif
