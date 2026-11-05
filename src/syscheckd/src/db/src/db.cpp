/*
 * Wazuh Syscheck
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "db.h"
#include "cJSON.h"
#include "cjsonSmartDeleter.hpp"
#include "commonDefs.h"
#include "db.hpp"
#include "dbFileItem.hpp"
#include "dbItem.hpp"
#include "dbRegistryKey.hpp"
#include "dbRegistryValue.hpp"
#include "dbsync.h"
#include "dbsync.hpp"
#include "fimCommonDefs.h"
#include "fimDB.hpp"
#include "fimDBSpecialization.h"
#include "json.hpp"
#include "logging_helper.h"
#include "syscheck-config.h"
#include "timeHelper.h"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <functional>
#include <hashHelper.h>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

void DB::init(const int storage,
              std::function<void(modules_log_level_t, const std::string&)> callbackLogWrapper,
              const int fileLimit,
              const int valueLimit)
{
    const auto* path {storage == FIM_DB_MEMORY ? FIM_DB_MEMORY_PATH : FIM_DB_DISK_PATH};

    // Without an upgrade list, CreateStatement() is only ever reached by a
    // database being created from nothing, and every upgraded agent silently
    // keeps the schema it already had. The list itself lives beside the DDL it
    // mirrors, in fimDB.hpp.
    auto dbsyncHandler {std::make_shared<DBSync>(HostType::AGENT,
                                                 DbEngineType::SQLITE3,
                                                 path,
                                                 FIMDBCreator<OS_TYPE>::CreateStatement(),
                                                 DbManagement::PERSISTENT,
                                                 fimDbUpgradeStatements())};

    // A recreated database is why the next sync resends every file, so say so.
    if (const auto recreateReason {dbsyncHandler->recreateReason()}; !recreateReason.empty() && callbackLogWrapper)
    {
        callbackLogWrapper(LOG_WARNING, recreateReason);
    }

    FIMDB::instance().init(std::move(callbackLogWrapper), std::move(dbsyncHandler), fileLimit, valueLimit);
}

DBSYNC_HANDLE DB::DBSyncHandle()
{
    return FIMDB::instance().DBSyncHandler()->handle();
}

void DB::teardown()
{
    // The cached contexts describe the contents of THIS database. Keeping them
    // across a teardown would let a re-init against a different database serve
    // a container block the new one never stored.
    fim_db_clear_container_contexts();
    FIMDB::instance().teardown();
}

void DB::closeAndDeleteDatabase()
{
    fim_db_clear_container_contexts();
    FIMDB::instance().closeAndDeleteDatabase();
}

const std::map<COUNT_SELECT_TYPE, std::vector<std::string>> COUNT_SELECT_TYPE_MAP
{
    {COUNT_SELECT_TYPE::COUNT_ALL, {"count(*) AS count"}},
    {COUNT_SELECT_TYPE::COUNT_INODE, {"count(DISTINCT (inode || ',' || device)) AS count"}},
};

int DB::countEntries(const std::string& tableName, const COUNT_SELECT_TYPE selectType)
{
    auto count {0};
    auto callback {[&count](ReturnTypeCallback type, const nlohmann::json & jsonResult)
    {
        if (ReturnTypeCallback::SELECTED == type)
        {
            count = jsonResult.at("count");
        }
    }};

    auto selectQuery {SelectQuery::builder()
                      .table(tableName)
                      .columnList(COUNT_SELECT_TYPE_MAP.at(selectType))
                      .rowFilter("")
                      .orderByOpt("")
                      .distinctOpt(false)
                      .build()};

    FIMDB::instance().executeQuery(selectQuery.query(), callback);

    return count;
}

void DB::updateLastSyncTime(const std::string& tableName, int64_t timestamp)
{
    auto emptyCallback = [](ReturnTypeCallback, const nlohmann::json&) {};

    auto syncQuery = SyncRowQuery::builder()
                     .table("table_metadata")
    .data(nlohmann::json {{"table_name", tableName}, {"last_sync_time", timestamp}})
    .build();

    FIMDB::instance().updateItem(syncQuery.query(), emptyCallback);
}

int64_t DB::getLastSyncTime(const std::string& tableName)
{
    int64_t lastSyncTime = 0;

    auto callback = [&lastSyncTime](ReturnTypeCallback result, const nlohmann::json & data)
    {
        if (result == ReturnTypeCallback::SELECTED && data.contains("last_sync_time"))
        {
            lastSyncTime = data.at("last_sync_time").get<int64_t>();
        }
    };

    auto selectQuery = SelectQuery::builder()
                       .table("table_metadata")
                       .columnList({"last_sync_time"})
                       .rowFilter("WHERE table_name = '" + tableName + "'")
                       .build();

    FIMDB::instance().executeQuery(selectQuery.query(), callback);

    return lastSyncTime;
}

int DB::maxVersion(const std::string& tableName)
{
    auto maxVer {0};
    auto callback {[&maxVer](ReturnTypeCallback type, const nlohmann::json & jsonResult)
    {
        if (ReturnTypeCallback::SELECTED == type)
        {
            if (jsonResult.contains("max_version") && !jsonResult.at("max_version").is_null())
            {
                maxVer = jsonResult.at("max_version");
            }
        }
    }};

    auto selectQuery {SelectQuery::builder()
                      .table(tableName)
                      .columnList({"MAX(version) AS max_version"})
                      .rowFilter("")
                      .orderByOpt("")
                      .distinctOpt(false)
                      .build()};

    FIMDB::instance().executeQuery(selectQuery.query(), callback);

    return maxVer;
}

int DB::updateVersion(const std::string& tableName, int version)
{
    // Use dbsync to update all rows by setting version field
    // We'll select all primary keys and update each row

    int retval {0};
    std::vector<nlohmann::json> rows;
    auto callback {[&rows](ReturnTypeCallback type, const nlohmann::json & jsonResult)
    {
        if (ReturnTypeCallback::SELECTED == type)
        {
            rows.push_back(jsonResult);
        }
    }};

    try
    {
        // Select all rows (only primary keys and version column)
        auto selectQuery {SelectQuery::builder()
                          .table(tableName)
                          .columnList({"*"}) // Get all columns to properly identify rows
                          .rowFilter("")
                          .orderByOpt("")
                          .distinctOpt(false)
                          .build()};

        FIMDB::instance().executeQuery(selectQuery.query(), callback);
    }
    catch (const std::exception& ex)
    {
        FIMDB::instance().logFunction(LOG_ERROR, std::string("Error selecting rows for version update: ") + ex.what());
        return -1;
    }

    // Update version for each row
    for (auto& row : rows)
    {
        row["version"] = version;

        // Use syncRow to update the entry
        auto updateCallback {[](ReturnTypeCallback, const nlohmann::json&) {}};

        auto syncQuery {SyncRowQuery::builder().table(tableName).data(row).build()};

        try
        {
            FIMDB::instance().updateItem(syncQuery.query(), updateCallback);
        }
        catch (const std::exception& ex)
        {
            FIMDB::instance().logFunction(LOG_ERROR, std::string("Error updating version: ") + ex.what());
            retval = -1;
        }
    }

    return retval;
}

int DB::countSyncedDocs(const std::string& tableName)
{
    int syncedRows = 0;
    auto callback {[&syncedRows](ReturnTypeCallback type, const nlohmann::json & jsonResult)
    {
        if (ReturnTypeCallback::SELECTED == type)
        {
            syncedRows = jsonResult.at("count");
        }
    }};

    const std::string filter =
        "WHERE sync = 1" + std::string(tableName == FIMDB_FILE_TABLE_NAME ? " AND container_id = ''" : "");
    auto selectQuery {SelectQuery::builder()
                      .table(tableName)
                      .columnList(COUNT_SELECT_TYPE_MAP.at(COUNT_SELECT_TYPE::COUNT_ALL))
                      .rowFilter(filter)
                      .orderByOpt("")
                      .distinctOpt(false)
                      .build()};

    FIMDB::instance().executeQuery(selectQuery.query(), callback);

    return syncedRows;
}

std::vector<nlohmann::json> DB::getDocumentsToPromote(const std::string& tableName, int numberOfDocumentsToPromote)
{
    std::vector<nlohmann::json> documents;

    // Select all columns so we can build full stateful events for promoted documents
    auto callback {[&documents](ReturnTypeCallback type, const nlohmann::json & jsonResult)
    {
        if (ReturnTypeCallback::SELECTED == type)
        {
            documents.push_back(jsonResult);
        }
    }};

    // Determine ORDER BY based on table primary keys for deterministic results
    std::string orderBy;
    std::string filter = "WHERE sync = 0";

    if (tableName == FIMDB_FILE_TABLE_NAME)
    {
        orderBy = "container_id, path, version";
        // Container-baselined rows are persisted directly by the baseline flow;
        // the promote machinery builds host-config stateful events, so keep it
        // host-only.
        filter += " AND container_id = ''";
    }
    else if (tableName == FIMDB_REGISTRY_KEY_TABLENAME)
    {
        orderBy = "path, architecture, version";
    }
    else if (tableName == FIMDB_REGISTRY_VALUE_TABLENAME)
    {
        orderBy = "path, architecture, value, version";
    }

    auto selectQuery {SelectQuery::builder()
                      .table(tableName)
                      .columnList({"*"})
                      .rowFilter(filter)
                      .orderByOpt(orderBy)
                      .countOpt(numberOfDocumentsToPromote)
                      .distinctOpt(false)
                      .build()};

    FIMDB::instance().executeQuery(selectQuery.query(), callback);
    return documents;
}

std::vector<nlohmann::json> DB::getDocumentsToDemote(const std::string& tableName, int numberOfDocumentsToDemote)
{
    std::vector<nlohmann::json> documents;

    // Note: we include the version in the query since we'll pass it to the sync flag update so that it doesn't get
    // increased with the update. We want the version value to stay the same after a sync flag update.
    std::string primaryKeys;
    std::string orderBy;
    std::string filter = "WHERE sync = 1";

    if (tableName == FIMDB_FILE_TABLE_NAME)
    {
        primaryKeys = "container_id, path, version";
        orderBy = "container_id, path, version";
        filter += " AND container_id = ''";
    }
    else if (tableName == FIMDB_REGISTRY_KEY_TABLENAME)
    {
        primaryKeys = "architecture, path, version";
        orderBy = "path, architecture, version";
    }
    else if (tableName == FIMDB_REGISTRY_VALUE_TABLENAME)
    {
        primaryKeys = "path, architecture, value, version";
        orderBy = "path, architecture, value, version";
    }

    auto callback {[&documents](ReturnTypeCallback type, const nlohmann::json & jsonResult)
    {
        if (ReturnTypeCallback::SELECTED == type)
        {
            documents.push_back(jsonResult);
        }
    }};

    auto selectQuery {SelectQuery::builder()
                      .table(tableName)
                      .columnList({primaryKeys})
                      .rowFilter(filter)
                      .orderByOpt(orderBy)
                      .countOpt(numberOfDocumentsToDemote)
                      .distinctOpt(false)
                      .build()};

    FIMDB::instance().executeQuery(selectQuery.query(), callback);
    return documents;
}

#ifdef __cplusplus
extern "C"
{
#endif
FIMDBErrorCode fim_db_init(
    int storage, logging_callback_t log_callback, int file_limit, int value_limit, log_fnc_t dbsync_log_function)
{
    auto retVal {FIMDBErrorCode::FIMDB_ERR};

    try
    {
        std::function<void(modules_log_level_t, const std::string&)> callbackLogWrapper
        {
            [log_callback](modules_log_level_t level, const std::string & log)
            {
                if (log_callback)
                {
                    log_callback(level, log.c_str());
                }
            }};

        if (dbsync_log_function)
        {
            dbsync_initialize(dbsync_log_function);
        }

        DB::init(storage, callbackLogWrapper, file_limit, value_limit);
        retVal = FIMDBErrorCode::FIMDB_OK;
    }
    // LCOV_EXCL_START
    catch (const std::exception& ex)
    {
        auto errorMessage {std::string("Error, id: ") + ex.what()};
        log_callback(LOG_ERROR, errorMessage.c_str());
        retVal = FIMDBErrorCode::FIMDB_ERR;
    }

    // LCOV_EXCL_STOP
    return retVal;
}

TXN_HANDLE fim_db_transaction_start(const char* table, result_callback_t row_callback, void* user_data)
{
    try
    {
        const std::unique_ptr<cJSON, CJsonSmartDeleter> jsInput {cJSON_Parse(table)};

        callback_data_t cb_data = {.callback = row_callback, .user_data = user_data};

        TXN_HANDLE dbsyncTxnHandle = dbsync_create_txn(DB::DBSyncHandle(), jsInput.get(), 0, QUEUE_SIZE, cb_data);

        return dbsyncTxnHandle;
    }
    // LCOV_EXCL_START
    catch (const std::exception& ex)
    {
        // DBSyncHandle() throws once the handler has been torn down; this is the only
        // extern "C" entry in this file that let the exception escape into C callers
        // (std::terminate). Callers already handle a NULL transaction handle.
        FIMDB::instance().logFunction(LOG_ERROR, ex.what());
        return nullptr;
    }

    // LCOV_EXCL_STOP
}

FIMDBErrorCode fim_db_transaction_sync_row(TXN_HANDLE txn_handler, const fim_entry* entry)
{
    auto retval {FIMDB_ERR};

    if (entry)
    {
        std::unique_ptr<DBItem> syncItem;

        if (entry->type == FIM_TYPE_FILE)
        {
            syncItem = std::make_unique<FileItem>(entry, true);
        }
        else
        {
            if (entry->registry_entry.key == nullptr)
            {
                syncItem = std::make_unique<RegistryValue>(entry, true);
            }
            else
            {
                syncItem = std::make_unique<RegistryKey>(entry, true);
            }
        }

        try
        {
            DBSyncTxn txn(txn_handler);
            txn.syncTxnRow(*syncItem->toJSON());
            retval = FIMDB_OK;
        }
        catch (std::exception& err)
        {
            FIMDB::instance().logFunction(LOG_ERROR, err.what());
        }
    }

    return retval;
}

FIMDBErrorCode
fim_db_transaction_sync_row_json(TXN_HANDLE txn_handler, const char* table, const char* row_json)
{
    auto retval {FIMDB_ERR};

    if (table == nullptr || row_json == nullptr)
    {
        return retval;
    }

    const auto row = nlohmann::json::parse(row_json, nullptr, false);

    if (row.is_discarded() || !row.is_object())
    {
        FIMDB::instance().logFunction(LOG_ERROR, "fim_db_transaction_sync_row_json: invalid row JSON");
        return retval;
    }

    try
    {
        nlohmann::json input;
        input["table"] = table;
        input["data"] = nlohmann::json::array({row});

        // MODIFIED must arrive as {"old":..., "new":...}: the container txn
        // callback reads the changed columns out of DBSync's "old" object to
        // build the alert's changed_fields, and without this option DBSync
        // hands it the bare updated row instead. The callback then finds no
        // "new" member and returns, so EVERY modification to an
        // already-known container file is dropped -- and dropped invisibly,
        // because the row itself still converges in file_entry. Host FIM sets
        // the same option for the same reason (dbFileItem.cpp).
        input["options"]["return_old_data"] = true;

        DBSyncTxn txn(txn_handler);
        txn.syncTxnRow(input);
        retval = FIMDB_OK;
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    return retval;
}

FIMDBErrorCode
fim_db_transaction_deleted_rows(TXN_HANDLE txn_handler, result_callback_t res_callback, void* txn_ctx)
{
    auto retval {FIMDB_OK};
    callback_data_t cb_data = {.callback = res_callback, .user_data = txn_ctx};

    if (dbsync_get_deleted_rows(txn_handler, cb_data) != 0)
    {
        retval = FIMDB_ERR;
    }

    if (dbsync_close_txn(txn_handler) != 0)
    {
        retval = FIMDB_ERR;
    }

    return retval;
}

FIMDBErrorCode fim_db_transaction_close(TXN_HANDLE txn_handler)
{
    return dbsync_close_txn_keep_rows(txn_handler) == 0 ? FIMDB_OK : FIMDB_ERR;
}

static std::atomic<bool (*)()> g_teardown_hook {nullptr};

void fim_db_set_teardown_hook(bool (*hook)())
{
    g_teardown_hook.store(hook);
}

void fim_db_teardown()
{
    // The hook owns the decision: it knows whether a scan transaction is in flight, and
    // DB::teardown() would release the context that transaction is running against.
    if (const auto hook {g_teardown_hook.load()}; hook != nullptr && !hook())
    {
        return;
    }

    try
    {
        DB::teardown();
    }
    // LCOV_EXCL_START
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    // LCOV_EXCL_STOP
}

void fim_db_close_and_delete_database()
{
    try
    {
        DB::closeAndDeleteDatabase();
    }
    // LCOV_EXCL_START
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    // LCOV_EXCL_STOP
}

int fim_db_increase_each_entry_version(const char* table_name)
{
    if (!table_name)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return -1;
    }

    try
    {
        FIMDB::instance().DBSyncHandler()->increaseEachEntryVersion(table_name);
        return 0;
    }
    // LCOV_EXCL_START
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
        return -1;
    }

    // LCOV_EXCL_STOP
}
cJSON* fim_db_get_every_element(const char* table_name, const char* row_filter)
{
    if (!table_name)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return nullptr;
    }

    cJSON* result_array = nullptr;

    try
    {
        std::string filter = (row_filter && row_filter[0] != '\0') ? row_filter : "";
        std::vector<nlohmann::json> items;

        // Use SelectQuery to get elements with optional filter
        auto callback = [&items](ReturnTypeCallback result, const nlohmann::json & data)
        {
            if (ReturnTypeCallback::SELECTED == result)
            {
                items.push_back(data);
            }
        };

        auto selectQuery = SelectQuery::builder()
                           .table(table_name)
                           .columnList({"*"})
                           .rowFilter(filter)
                           .orderByOpt("")
                           .distinctOpt(false)
                           .build();

        FIMDB::instance().executeQuery(selectQuery.query(), callback);

        result_array = cJSON_CreateArray();

        if (!result_array)
        {
            FIMDB::instance().logFunction(LOG_ERROR, "Failed to create cJSON array");
            return nullptr;
        }

        size_t processed = 0;

        for (const auto& item : items)
        {
            // Convert nlohmann::json to cJSON for C compatibility
            std::string json_str = item.dump();
            cJSON* c_json = cJSON_Parse(json_str.c_str());

            if (c_json)
            {
                cJSON_AddItemToArray(result_array, c_json);
                processed++;
            }
            else
            {
                // Critical: If ANY item fails to parse, the entire result is invalid
                // Returning partial data could cause incomplete sync/recovery operations
                FIMDB::instance().logFunction(LOG_ERROR,
                                              std::string("Failed to parse JSON item ") +
                                              std::to_string(processed) + "/" + std::to_string(items.size()) +
                                              " from table " + table_name + ". Aborting to prevent data loss.");
                cJSON_Delete(result_array);
                return nullptr;
            }
        }
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());

        if (result_array)
        {
            cJSON_Delete(result_array);
        }

        return nullptr;
    }

    return result_array;
}

/* --- container context -------------------------------------------------- *
 *
 * A container's context is stored once, in container_context, instead of being
 * copied onto every file row that container owns. The rows reference it by
 * container_id.
 *
 * The parsed form is cached because the alternative is worse than what it
 * replaced: the context is needed once per emitted row, and querying the
 * database per row would be far more expensive than the per-row parse this
 * exists to remove. The cache holds the "container" block already parsed and
 * hands out duplicates, so a caller that attaches it to a message owns what it
 * attaches.
 *
 * Cleared on teardown and on database recreation, because the entries describe
 * the contents of a particular database and must not outlive it.
 */
namespace
{
    class ContainerContextCache final
    {
        public:
            static ContainerContextCache& instance()
            {
                static ContainerContextCache s_instance;
                return s_instance;
            }

            /// An owned duplicate of the container's block, or nullptr on a miss.
            cJSON* duplicate(const std::string& containerId) const
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                const auto it = m_blocks.find(containerId);
                return it == m_blocks.end() ? nullptr : cJSON_Duplicate(it->second, 1);
            }

            bool hasContext(const std::string& containerId, const std::string& context) const
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                const auto it = m_contexts.find(containerId);
                return it != m_contexts.end() && it->second == context;
            }

            /// Takes ownership of @p block, freeing whatever it replaces.
            void store(const std::string& containerId, cJSON* block, const std::string& context)
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                m_contexts[containerId] = context;
                cJSON*& slot = m_blocks[containerId];
                cJSON_Delete(slot);
                slot = block;
                ++m_generation;
            }

            /// Read before a database lookup that may end in fill().
            std::uint64_t generation() const
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                return m_generation;
            }

            /// Caches a block read from the database and returns an owned
            /// duplicate of it, both under the lock: once the lock is released,
            /// a store(), erase() or clear() on another thread may free the
            /// cached object.
            ///
            /// The block is cached only if nothing changed the cache since
            /// @p generation was read. Otherwise the database read may predate
            /// a newer write or a delete, and caching it would serve that stale
            /// block until the next write. The caller still gets its duplicate:
            /// it describes the database as it was read.
            ///
            /// Takes ownership of @p block.
            cJSON* fill(const std::string& containerId,
                        cJSON* block,
                        const std::string& context,
                        std::uint64_t generation)
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                cJSON* copy = cJSON_Duplicate(block, 1);

                if (generation == m_generation && m_blocks.find(containerId) == m_blocks.end())
                {
                    m_blocks.emplace(containerId, block);
                    m_contexts.emplace(containerId, context);
                }
                else
                {
                    cJSON_Delete(block);
                }

                return copy;
            }

            void erase(const std::string& containerId)
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                const auto it = m_blocks.find(containerId);

                if (it != m_blocks.end())
                {
                    cJSON_Delete(it->second);
                    m_blocks.erase(it);
                }

                m_contexts.erase(containerId);
                ++m_generation;
            }

            void clear()
            {
                std::lock_guard<std::mutex> lock {m_mutex};

                for (auto& entry : m_blocks)
                {
                    cJSON_Delete(entry.second);
                }

                m_blocks.clear();
                m_contexts.clear();
                ++m_generation;
            }

        private:
            ContainerContextCache() = default;
            ~ContainerContextCache()
            {
                clear();
            }

            mutable std::mutex m_mutex;
            std::map<std::string, cJSON*> m_blocks;
            std::map<std::string, std::string> m_contexts;
            std::uint64_t m_generation {0};
    };

    std::recursive_mutex& ContainerContextWriteMutex()
    {
        static std::recursive_mutex mutex;
        return mutex;
    }

    /// Lifts the "container" block out of a stored context document. Returns an
    /// owned object, or nullptr if the document is not one.
    cJSON* ExtractContainerBlock(const char* contextJson)
    {
        if (contextJson == nullptr || *contextJson == '\0')
        {
            return nullptr;
        }

        cJSON* parsed = cJSON_Parse(contextJson);

        if (parsed == nullptr)
        {
            return nullptr;
        }

        cJSON* block = cJSON_DetachItemFromObject(parsed, "container");
        cJSON_Delete(parsed);
        return block;
    }
}

void fim_db_clear_container_contexts()
{
    std::lock_guard<std::recursive_mutex> writeLock {ContainerContextWriteMutex()};
    ContainerContextCache::instance().clear();
}

int fim_db_set_container_context(const char* container_id, const char* context_json)
{
    if (container_id == nullptr || *container_id == '\0' || context_json == nullptr)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return FIMDB_ERR;
    }

    try
    {
        const std::string context {context_json};
        std::lock_guard<std::recursive_mutex> writeLock {ContainerContextWriteMutex()};
        const bool unchanged = ContainerContextCache::instance().hasContext(container_id, context);

        nlohmann::json row;
        row["container_id"] = container_id;
        row["context"] = context;

        nlohmann::json input;
        input["table"] = FIMDB_CONTAINER_CONTEXT_TABLE_NAME;
        input["data"] = nlohmann::json::array({row});

        // A no-op callback: writes to this table are not events. Nothing
        // downstream should be told that a container's labels moved, which is
        // the point of keeping the context out of the file rows.
        ResultCallbackData callback {[](ReturnTypeCallback, const nlohmann::json&) {}};

        if (!FIMDB::instance().updateItemIfNeeded(input, callback, unchanged))
        {
            // Stopping, or no database: nothing was written, so caching the
            // block would make the context look stored when it is not.
            FIMDB::instance().logFunction(LOG_DEBUG, "Container context not stored: FIMDB is not available.");
            ContainerContextCache::instance().erase(container_id);
            return FIMDB_ERR;
        }

        if (!unchanged)
        {
            // Only cached once the write succeeded, so a cache hit always describes
            // something the database holds.
            std::unique_ptr<cJSON, decltype(&cJSON_Delete)> block {ExtractContainerBlock(context.c_str()), cJSON_Delete};
            ContainerContextCache::instance().store(container_id, block.get(), context);
            block.release();
        }
    }
    catch (const std::exception& e)
    {
        FIMDB::instance().logFunction(LOG_ERROR, std::string("Could not store container context: ") + e.what());
        ContainerContextCache::instance().erase(container_id);
        return FIMDB_ERR;
    }

    return FIMDB_OK;
}

cJSON* fim_db_get_container_context(const char* container_id)
{
    if (container_id == nullptr || *container_id == '\0')
    {
        return nullptr;
    }

    if (cJSON* cached = ContainerContextCache::instance().duplicate(container_id))
    {
        return cached;
    }

    // A miss is expected once per container per process -- after a restart the
    // cache is cold while the database is not.
    const auto generation = ContainerContextCache::instance().generation();

    try
    {
        std::string context;

        auto callback = [&context](ReturnTypeCallback result, const nlohmann::json & data)
        {
            if (ReturnTypeCallback::SELECTED != result)
            {
                return;
            }

            const auto it = data.find("context");

            if (it != data.end() && it->is_string())
            {
                context = it->get<std::string>();
            }
        };

        auto selectQuery = SelectQuery::builder()
                           .table(FIMDB_CONTAINER_CONTEXT_TABLE_NAME)
                           .columnList({"context"})
                           .rowFilter("WHERE container_id=?")
                           .rowFilterBindText(container_id)
                           .orderByOpt("")
                           .build();

        FIMDB::instance().executeQuery(selectQuery.query(), callback);

        if (context.empty())
        {
            return nullptr;
        }

        cJSON* block = ExtractContainerBlock(context.c_str());

        if (block == nullptr)
        {
            return nullptr;
        }

        return ContainerContextCache::instance().fill(container_id, block, context, generation);
    }
    catch (const std::exception& e)
    {
        FIMDB::instance().logFunction(LOG_ERROR, std::string("Could not read container context: ") + e.what());
        return nullptr;
    }
}

int fim_db_delete_container_context(const char* container_id)
{
    if (container_id == nullptr || *container_id == '\0')
    {
        return FIMDB_ERR;
    }

    std::lock_guard<std::recursive_mutex> writeLock {ContainerContextWriteMutex()};

    try
    {
        // Bound through the query's data rather than spliced into a filter
        // string: container ids come from a runtime that this code does not
        // own, and a primary key is exactly what this builder binds.
        auto deleteQuery
        {
            DeleteQuery::builder()
            .table(FIMDB_CONTAINER_CONTEXT_TABLE_NAME)
            .data({{"container_id", container_id}})
            .rowFilter("")
            .build()
        };

        const bool removed = FIMDB::instance().removeItem(deleteQuery.query());
        ContainerContextCache::instance().erase(container_id);

        if (!removed)
        {
            FIMDB::instance().logFunction(LOG_DEBUG, "Container context not deleted: FIMDB is not available.");
            return FIMDB_ERR;
        }
    }
    catch (const std::exception& e)
    {
        FIMDB::instance().logFunction(LOG_ERROR, std::string("Could not delete container context: ") + e.what());
        return FIMDB_ERR;
    }

    return FIMDB_OK;
}

int fim_db_prune_container_contexts(const char* const* keep, int keep_count)
{
    // A null list with a positive count is a caller bug, and the damage it
    // would do is deleting every context. Refuse rather than interpret.
    if (keep == nullptr && keep_count > 0)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return FIMDB_ERR;
    }

    std::lock_guard<std::recursive_mutex> writeLock {ContainerContextWriteMutex()};

    try
    {
        std::set<std::string> live;

        for (int i = 0; i < keep_count; ++i)
        {
            if (keep[i] != nullptr && *keep[i] != '\0')
            {
                live.insert(keep[i]);
            }
        }

        std::vector<std::string> stored;

        auto callback = [&stored](ReturnTypeCallback result, const nlohmann::json & data)
        {
            if (ReturnTypeCallback::SELECTED != result)
            {
                return;
            }

            const auto it = data.find("container_id");

            if (it != data.end() && it->is_string())
            {
                auto id = it->get<std::string>();

                if (!id.empty())
                {
                    stored.push_back(std::move(id));
                }
            }
        };

        auto selectQuery = SelectQuery::builder()
                           .table(FIMDB_CONTAINER_CONTEXT_TABLE_NAME)
                           .columnList({"container_id"})
                           .rowFilter("")
                           .orderByOpt("")
                           .build();

        FIMDB::instance().executeQuery(selectQuery.query(), callback);

        for (const auto& id : stored)
        {
            if (live.find(id) == live.end())
            {
                fim_db_delete_container_context(id.c_str());
            }
        }
    }
    catch (const std::exception& e)
    {
        FIMDB::instance().logFunction(LOG_ERROR, std::string("Could not prune container contexts: ") + e.what());
        return FIMDB_ERR;
    }

    return FIMDB_OK;
}

cJSON* fim_db_get_distinct_container_ids(const char* table_name)
{
    if (!table_name)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return nullptr;
    }

    cJSON* result_array = nullptr;

    try
    {
        std::vector<std::string> ids;

        auto callback = [&ids](ReturnTypeCallback result, const nlohmann::json & data)
        {
            if (ReturnTypeCallback::SELECTED != result)
            {
                return;
            }

            const auto it = data.find(FIMDB_FILE_CONTAINER_ID_COLUMN);

            if (it != data.end() && it->is_string())
            {
                auto id = it->get<std::string>();

                if (!id.empty())
                {
                    ids.push_back(std::move(id));
                }
            }
        };

        // One projected column with DISTINCT, so the engine returns at most one
        // row per container instead of one row per file.
        auto selectQuery = SelectQuery::builder()
                           .table(table_name)
                           .columnList({FIMDB_FILE_CONTAINER_ID_COLUMN})
                           .rowFilter(std::string("WHERE ") + FIMDB_FILE_CONTAINER_ID_COLUMN + " != ''")
                           .orderByOpt("")
                           .distinctOpt(true)
                           .build();

        FIMDB::instance().executeQuery(selectQuery.query(), callback);

        result_array = cJSON_CreateArray();

        if (!result_array)
        {
            FIMDB::instance().logFunction(LOG_ERROR, "Failed to create cJSON array");
            return nullptr;
        }

        for (const auto& id : ids)
        {
            cJSON* item = cJSON_CreateString(id.c_str());

            if (!item)
            {
                FIMDB::instance().logFunction(LOG_ERROR, "Failed to create cJSON string");
                cJSON_Delete(result_array);
                return nullptr;
            }

            cJSON_AddItemToArray(result_array, item);
        }
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());

        if (result_array)
        {
            cJSON_Delete(result_array);
        }

        return nullptr;
    }

    return result_array;
}

char* fim_db_calculate_table_checksum(const char* table_name)
{
    char* result = nullptr;

    if (!table_name)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return nullptr;
    }

    try
    {
        DBSync dbSync(DB::DBSyncHandle());
        std::string checksum = dbSync.calculateTableChecksum(table_name, "WHERE sync = 1");
        result = strdup(checksum.c_str());
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    return result;
}

bool fim_db_try_get_last_sync_time(const char* table_name, int64_t* out_value)
{
    if (!table_name || !out_value)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return false;
    }

    try
    {
        *out_value = DB::getLastSyncTime(table_name);
        return true;
    }
    catch (const std::exception& err)
    {
        // Reported rather than folded into a zero: a caller that adopts an id on "absent" must
        // not do so because the database was momentarily unreadable.
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
        return false;
    }
}

int64_t fim_db_get_last_sync_time(const char* table_name)
{
    int64_t result = 0;

    if (!table_name)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return 0;
    }

    try
    {
        result = DB::getLastSyncTime(table_name);
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }

    return result;
}

void fim_db_update_last_sync_time_value(const char* table_name, int64_t timestamp)
{
    if (!table_name)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return;
    }

    try
    {
        DB::updateLastSyncTime(table_name, timestamp);
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
    }
}

bool fim_db_try_update_last_sync_time_value(const char* table_name, int64_t value)
{
    if (!table_name)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return false;
    }

    try
    {
        DB::updateLastSyncTime(table_name, value);
        return true;
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
        return false;
    }
}

/// Quotes a value spliced into a row filter.
///
/// The SelectQuery builder takes a filter string rather than bound parameters, so
/// values are spliced in and their quotes are doubled here. Every caller that scopes a
/// query to a single container goes through this, so there is one escaping rule in
/// the file rather than one per call site.
static std::string sqlQuoted(const std::string& value)
{
    std::string quoted {"'"};

    for (const char c : value)
    {
        quoted += c;

        if (c == '\'')
        {
            quoted += c;
        }
    }

    return quoted + "'";
}

static std::string containerScopeFilter(const std::string& containerId, int sync)
{
    return "WHERE sync=" + std::to_string(sync) + " AND container_id=" + sqlQuoted(containerId);
}

int fim_db_count_container_rows(const char* container_id, const char* path)
{
    if (!container_id || !*container_id)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Missing container id when counting stored rows");
        return -1;
    }

    std::string filter = "WHERE container_id=" + sqlQuoted(container_id);

    if (path)
    {
        filter += " AND path=" + sqlQuoted(path);
    }

    try
    {
        // An unavailable database never calls back; keep that distinct from a confirmed empty container.
        int count = -1;
        auto query = SelectQuery::builder()
                     .table(FIMDB_FILE_TABLE_NAME)
                     .columnList({"COUNT(*) AS count"})
                     .rowFilter(filter)
                     .build();
        FIMDB::instance().executeQuery(query.query(),
                                       [&count](ReturnTypeCallback type, const nlohmann::json & row)
        {
            if (type == SELECTED)
            {
                count = row.at("count").get<int>();
            }
        });
        return count;
    }
    catch (const std::exception& ex)
    {
        FIMDB::instance().logFunction(LOG_ERROR, ex.what());
        return -1;
    }
}

cJSON* fim_db_get_container_paths(const char* container_id)
{
    if (!container_id || !*container_id)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Missing container id when reading stored paths");
        return nullptr;
    }

    try
    {
        std::vector<std::string> paths;
        auto query = SelectQuery::builder()
                     .table(FIMDB_FILE_TABLE_NAME)
                     .columnList({"path"})
                     .rowFilter("WHERE container_id=" + sqlQuoted(container_id))
                     .build();
        FIMDB::instance().executeQuery(query.query(),
                                       [&paths](ReturnTypeCallback type, const nlohmann::json & row)
        {
            const auto it = row.find("path");

            if (type == SELECTED && it != row.end() && it->is_string())
            {
                paths.push_back(it->get<std::string>());
            }
        });

        std::unique_ptr<cJSON, decltype(&cJSON_Delete)> result {cJSON_CreateArray(), cJSON_Delete};

        for (const auto& path : paths)
        {
            cJSON* item = result ? cJSON_CreateString(path.c_str()) : nullptr;

            if (!item)
            {
                FIMDB::instance().logFunction(LOG_ERROR, "Failed to build the stored path list");
                return nullptr;
            }

            cJSON_AddItemToArray(result.get(), item);
        }

        return result.release();
    }
    catch (const std::exception& ex)
    {
        FIMDB::instance().logFunction(LOG_ERROR, ex.what());
        return nullptr;
    }
}

int fim_db_count_synced_container_docs(const char* container_id)
{
    if (!container_id || !*container_id)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Missing container id when counting synced documents");
        return -1;
    }

    try
    {
        int count = 0;
        auto query = SelectQuery::builder()
                     .table(FIMDB_FILE_TABLE_NAME)
                     .columnList({"COUNT(*) AS count"})
                     .rowFilter(containerScopeFilter(container_id, 1))
                     .build();
        FIMDB::instance().executeQuery(query.query(),
                                       [&count](ReturnTypeCallback type, const nlohmann::json & row)
        {
            if (type == SELECTED)
            {
                count = row.at("count").get<int>();
            }
        });
        return count;
    }
    catch (const std::exception& ex)
    {
        FIMDB::instance().logFunction(LOG_ERROR, ex.what());
        return -1;
    }
}

cJSON* fim_db_get_container_rows(const char* container_id, int sync)
{
    if (!container_id || !*container_id || (sync != 0 && sync != 1))
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters when reading a container's rows");
        return nullptr;
    }

    const auto filter = containerScopeFilter(container_id, sync);
    return fim_db_get_every_element(FIMDB_FILE_TABLE_NAME, filter.c_str());
}

int fim_db_count_synced_docs(const char* table_name)
{
    if (!table_name)
    {
        FIMDB::instance().logFunction(LOG_ERROR, "Invalid parameters");
        return 0;
    }

    try
    {
        return DB::countSyncedDocs(table_name);
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());
        return 0;
    }
}

cJSON* fim_db_get_documents_to_promote(char* table_name, int documents)
{
    cJSON* result_array = NULL;

    try
    {
        std::vector<nlohmann::json> items = DB::getDocumentsToPromote(table_name, documents);

        result_array = cJSON_CreateArray();

        if (!result_array)
        {
            FIMDB::instance().logFunction(LOG_ERROR, "Failed to create cJSON array");
            return NULL;
        }

        // Convert each nlohmann::json to cJSON and add to array
        for (const auto& item : items)
        {
            // Convert nlohmann::json to string, then parse as cJSON
            std::string json_str = item.dump();
            cJSON* c_json = cJSON_Parse(json_str.c_str());

            if (c_json)
            {
                cJSON_AddItemToArray(result_array, c_json);
            }
            else
            {
                FIMDB::instance().logFunction(LOG_ERROR, "Failed to parse JSON item");
                cJSON_Delete(result_array);
                return NULL;
            }
        }

        return result_array;
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());

        if (result_array)
        {
            cJSON_Delete(result_array);
        }

        return NULL;
    }
}

cJSON* fim_db_get_documents_to_demote(char* table_name, int documents)
{
    cJSON* result_array = NULL;

    try
    {
        std::vector<nlohmann::json> items = DB::getDocumentsToDemote(table_name, documents);

        result_array = cJSON_CreateArray();

        if (!result_array)
        {
            FIMDB::instance().logFunction(LOG_ERROR, "Failed to create cJSON array");
            return NULL;
        }

        // Convert each nlohmann::json to cJSON and add to array
        for (const auto& item : items)
        {
            // Convert nlohmann::json to string, then parse as cJSON
            std::string json_str = item.dump();
            cJSON* c_json = cJSON_Parse(json_str.c_str());

            if (c_json)
            {
                cJSON_AddItemToArray(result_array, c_json);
            }
            else
            {
                FIMDB::instance().logFunction(LOG_ERROR, "Failed to parse JSON item");
                cJSON_Delete(result_array);
                return NULL;
            }
        }

        return result_array;
    }
    catch (const std::exception& err)
    {
        FIMDB::instance().logFunction(LOG_ERROR, err.what());

        if (result_array)
        {
            cJSON_Delete(result_array);
        }

        return NULL;
    }
}
#ifdef __cplusplus
}
#endif
