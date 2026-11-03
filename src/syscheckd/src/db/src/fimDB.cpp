/*
 * Wazuh Syscheck
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "fimDB.hpp"
#include "fimDBSpecialization.h"
#include <future>

void FIMDB::init(std::function<void(modules_log_level_t, const std::string&)> callbackLogWrapper,
                 std::shared_ptr<DBSync> dbsyncHandler,
                 const int fileLimit,
                 const int registryLimit)
{
    std::lock_guard<std::shared_timed_mutex> lock(m_handlersMutex);
    m_dbsyncHandler = std::move(dbsyncHandler);
    m_loggingFunction = std::move(callbackLogWrapper);
    m_stopping = false;
    FIMDBCreator<OS_TYPE>::setLimits(m_dbsyncHandler, fileLimit, registryLimit);
}

bool FIMDB::removeItem(const nlohmann::json& item)
{
    std::shared_lock<std::shared_timed_mutex> lock(m_handlersMutex);

    if (!m_stopping && m_dbsyncHandler)
    {
        m_dbsyncHandler->deleteRows(item);
        return true;
    }

    return false;
}

bool FIMDB::updateItem(const nlohmann::json& item, ResultCallbackData& callbackData)
{
    return updateItemIfNeeded(item, callbackData, false);
}

bool FIMDB::updateItemIfNeeded(const nlohmann::json& item,
                               ResultCallbackData& callbackData,
                               bool unchanged)
{
    std::shared_lock<std::shared_timed_mutex> lock(m_handlersMutex);

    if (!m_stopping && m_dbsyncHandler)
    {
        if (!unchanged)
        {
            m_dbsyncHandler->syncRow(item, callbackData);
        }

        return true;
    }

    return false;
}

void FIMDB::executeQuery(const nlohmann::json& item, ResultCallbackData& callbackData)
{
    std::shared_ptr<DBSync> dbsyncHandler;

    {
        std::shared_lock<std::shared_timed_mutex> lock(m_handlersMutex);

        if (!m_stopping)
        {
            dbsyncHandler = m_dbsyncHandler;
        }
    }

    // The callbacks may query or update FIMDB again, so the lock is not held while they run
    if (dbsyncHandler)
    {
        dbsyncHandler->selectRows(item, callbackData);
    }
    else if (m_loggingFunction)
    {
        m_loggingFunction(LOG_DEBUG, "Query not executed: FIMDB is not initialized or is shutting down");
    }
}

void FIMDB::teardown()
{

    try
    {
        m_stopping = true;
        std::lock_guard<std::shared_timed_mutex> lock(m_handlersMutex);
        m_dbsyncHandler = nullptr;
    }
    // LCOV_EXCL_START
    catch (const std::exception& ex)
    {
        auto errmsg {"There is a problem to close FIMDB " + std::string(ex.what())};
        m_loggingFunction(LOG_ERROR, errmsg);
    }

    // LCOV_EXCL_STOP
}

void FIMDB::closeAndDeleteDatabase()
{
    try
    {
        m_stopping = true;
        std::lock_guard<std::shared_timed_mutex> lock(m_handlersMutex);

        if (m_dbsyncHandler)
        {
            m_dbsyncHandler->closeAndDeleteDatabase();
            m_dbsyncHandler = nullptr;
        }
    }
    // LCOV_EXCL_START
    catch (const std::exception& ex)
    {
        auto errmsg {"There is a problem to close and delete FIMDB " + std::string(ex.what())};
        m_loggingFunction(LOG_ERROR, errmsg);
    }

    // LCOV_EXCL_STOP
}
