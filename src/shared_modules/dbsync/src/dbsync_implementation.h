/*
 * Wazuh DBSYNC
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _DBSYNC_IMPLEMENTATION_H
#define _DBSYNC_IMPLEMENTATION_H

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include "dbengine_factory.h"
#include "commonDefs.h"
#include "json.hpp"

namespace DbSync
{
    class DBSyncImplementation final
    {
        public:
            static DBSyncImplementation& instance()
            {
                static DBSyncImplementation s_instance;
                return s_instance;
            }

            void insertBulkData(const DBSYNC_HANDLE     handle,
                                const nlohmann::json&   json);

            void syncRowData(const DBSYNC_HANDLE    handle,
                             const nlohmann::json&  json,
                             const ResultCallback   callback);

            void syncRowData(const DBSYNC_HANDLE    handle,
                             const TXN_HANDLE       txnHandle,
                             const nlohmann::json&  json,
                             const ResultCallback   callback);

            void deleteRowsData(const DBSYNC_HANDLE     handle,
                                const nlohmann::json&   json);

            void updateSnapshotData(const DBSYNC_HANDLE     handle,
                                    const nlohmann::json&   json,
                                    const ResultCallback    callback);

            DBSYNC_HANDLE initialize(const HostType                  hostType,
                                     const DbEngineType              dbType,
                                     const std::string&              path,
                                     const std::string&              sqlStatement,
                                     const DbManagement              dbManagement,
                                     const std::vector<std::string>& upgradeStatements);

            void setMaxRows(const DBSYNC_HANDLE handle,
                            const std::string& table,
                            const long long maxRows);

            TXN_HANDLE createTransaction(const DBSYNC_HANDLE    handle,
                                         const nlohmann::json&  json);

            void closeTransaction(const DBSYNC_HANDLE handle,
                                  const TXN_HANDLE txnHandle,
                                  const bool deleteUnsynced = true);

            void getDeleted(const DBSYNC_HANDLE   handle,
                            const TXN_HANDLE      txnHandle,
                            const ResultCallback  callback);

            void selectData(const DBSYNC_HANDLE    handle,
                            const nlohmann::json&  json,
                            const ResultCallback&  callback);

            void addTableRelationship(const DBSYNC_HANDLE   handle,
                                      const nlohmann::json& json);

            void release();

            void releaseContext(const DBSYNC_HANDLE handle);

            void closeAndDeleteDatabase(const DBSYNC_HANDLE handle, const std::string& path);

            std::string recreateReason(const DBSYNC_HANDLE handle);

            static bool isShuttingDown()
            {
                return s_shuttingDown.load(std::memory_order_acquire);
            }

        private:

            struct TransactionContext final
            {
                // Accepts either the legacy forms (a plain array of table names, or
                // an object whose values are table names, e.g. FIM's {"table": "file_entry"})
                // or the scoped form: {"tables": [...], "scope": {"column": c, "value": v}}.
                // A scoped transaction restricts status-field initialization and
                // delete detection to rows where `column` == `value`, so a partial
                // sync (e.g. one container's rows) cannot delete rows outside its scope.
                explicit TransactionContext(const nlohmann::json& input)
                {
                    if (input.is_object() && input.contains("tables"))
                    {
                        m_tables = input.at("tables");

                        if (input.contains("scope"))
                        {
                            m_scope = input.at("scope");
                        }
                    }
                    else
                    {
                        m_tables = input;
                    }
                }
                nlohmann::json m_tables;
                nlohmann::json m_scope;
            };
            class DbEngineContext final
            {
                public:
                    DbEngineContext(std::unique_ptr<IDbEngine>& dbEngine,
                                    const HostType hostType,
                                    const DbEngineType dbType)
                        : m_dbEngine{std::move(dbEngine)}
                        , m_hostType{hostType}
                        , m_dbEngineType{dbType}
                    {}
                    const std::unique_ptr<IDbEngine> m_dbEngine;
                    const HostType m_hostType;
                    const DbEngineType m_dbEngineType;
                    const std::shared_ptr<DBSyncImplementation::TransactionContext> transactionContext(const TXN_HANDLE handle)
                    {
                        std::lock_guard<std::mutex> lock{m_mutex};
                        const auto it{ m_transactionContexts.find(handle) };

                        if (m_transactionContexts.end() == it)
                        {
                            throw dbsync_error { INVALID_TRANSACTION };
                        }

                        return it->second;
                    }
                    void addTransactionContext(const std::shared_ptr<DbSync::DBSyncImplementation::TransactionContext>& spTransactionContext)
                    {
                        std::lock_guard<std::mutex> lock{m_mutex};
                        m_transactionContexts[spTransactionContext.get()] = spTransactionContext;
                    }
                    void deleteTransactionContext(const TXN_HANDLE txnHandle)
                    {
                        std::lock_guard<std::mutex> lock{m_mutex};
                        m_transactionContexts.erase(txnHandle);
                    }

                    std::shared_timed_mutex m_syncMutex;
                private:
                    std::map<TXN_HANDLE, std::shared_ptr<TransactionContext>> m_transactionContexts;
                    std::mutex m_mutex;
            };

            std::shared_ptr<DbEngineContext> dbEngineContext(const DBSYNC_HANDLE handle);

            DBSyncImplementation() = default;
            ~DBSyncImplementation();
            DBSyncImplementation(const DBSyncImplementation&) = delete;
            DBSyncImplementation& operator=(const DBSyncImplementation&) = delete;

            std::map<DBSYNC_HANDLE, std::shared_ptr<DbEngineContext>> m_dbSyncContexts;
            std::mutex m_mutex;
            static std::atomic<bool> s_shuttingDown;
    };
}

#endif // _DBSYNC_IMPLEMENTATION_H
