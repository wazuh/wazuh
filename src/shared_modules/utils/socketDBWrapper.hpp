/*
 * Socket DB Wrapper
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#ifndef _SOCKET_DB_WRAPPER_HPP
#define _SOCKET_DB_WRAPPER_HPP

#include "json.hpp"
#include "singleton.hpp"
#include "socketClient.hpp"
#include "socketDBWrapperException.hpp"
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

auto constexpr WDB_SOCKET {"queue/sockets/wdb.sock"};

char constexpr DB_WRAPPER_OK[] = {"ok"};
char constexpr DB_WRAPPER_ERROR[] = {"err"};
char constexpr DB_WRAPPER_UNKNOWN[] {"unk"};
char constexpr DB_WRAPPER_IGNORE[] {"ign"};
char constexpr DB_WRAPPER_DUE[] {"due"};

enum class DbQueryStatus : uint8_t
{
    UNKNOWN,
    JSON_PARSING,
    EMPTY_RESPONSE,
    QUERY_ERROR,
    QUERY_IGNORE,
    QUERY_UNKNOWN,
    QUERY_NOT_SYNCED,
    INVALID_RESPONSE
};

class SocketDBWrapper final : public Singleton<SocketDBWrapper>
{
private:
    std::unique_ptr<SocketClient<Socket<OSPrimitives, SizeHeaderProtocol>, EpollWrapper>> m_dbSocket;
    nlohmann::json m_response;
    nlohmann::json m_responsePartial;
    std::string m_exceptionStr;
    DbQueryStatus m_queryStatus {DbQueryStatus::UNKNOWN};
    std::mutex m_mutexMessage;
    std::mutex m_mutexResponse;
    // Guards m_dbSocket between a reconnection and the teardown.
    std::mutex m_mutexSocket;
    std::condition_variable m_conditionVariable;
    std::string m_socketPath;
    bool m_teardown {false};
    bool m_dataReady {false};

    // Caller holds m_mutexSocket and not m_mutexResponse: destroying the client joins its reader thread, which
    // may be inside the response callback.
    void connect()
    {
        m_dbSocket.reset();
        m_dbSocket =
            std::make_unique<SocketClient<Socket<OSPrimitives, SizeHeaderProtocol>, EpollWrapper>>(m_socketPath);
        m_dbSocket->connect(
            [&](const char* body, uint32_t bodySize, const char*, uint32_t)
            {
                std::scoped_lock lock {m_mutexResponse};
                std::string responsePacket(body, bodySize);

                if (0 == responsePacket.compare(0, sizeof(DB_WRAPPER_DUE) - 1, DB_WRAPPER_DUE))
                {
                    try
                    {
                        m_responsePartial.push_back(nlohmann::json::parse(responsePacket.substr(4)));
                    }
                    catch (const nlohmann::detail::exception& ex)
                    {
                        m_queryStatus = DbQueryStatus::JSON_PARSING;
                        m_exceptionStr = "Error parsing JSON response: " + responsePacket.substr(4) +
                                         ". Exception id: " + std::to_string(ex.id) + ". " + ex.what();
                    }
                }
                else
                {
                    if (responsePacket.empty())
                    {
                        m_queryStatus = DbQueryStatus::EMPTY_RESPONSE;
                        m_exceptionStr = "Empty DB response";
                    }
                    else if (0 == responsePacket.compare(0, sizeof(DB_WRAPPER_ERROR) - 1, DB_WRAPPER_ERROR))
                    {
                        m_queryStatus = DbQueryStatus::QUERY_ERROR;
                        m_exceptionStr = "DB query error: " + responsePacket.substr(sizeof(DB_WRAPPER_ERROR));
                    }
                    else if (0 == responsePacket.compare(0, sizeof(DB_WRAPPER_IGNORE) - 1, DB_WRAPPER_IGNORE))
                    {
                        m_queryStatus = DbQueryStatus::QUERY_IGNORE;
                        m_exceptionStr = "DB query ignored: " + responsePacket.substr(sizeof(DB_WRAPPER_IGNORE));
                    }
                    else if (0 == responsePacket.compare(0, sizeof(DB_WRAPPER_UNKNOWN) - 1, DB_WRAPPER_UNKNOWN))
                    {
                        m_queryStatus = DbQueryStatus::QUERY_UNKNOWN;
                        m_exceptionStr =
                            "DB query unknown response: " + responsePacket.substr(sizeof(DB_WRAPPER_UNKNOWN));
                    }
                    else if (0 == responsePacket.compare(0, sizeof(DB_WRAPPER_OK) - 1, DB_WRAPPER_OK))
                    {
                        if (!m_responsePartial.empty())
                        {
                            m_response = m_responsePartial;
                        }
                        else
                        {
                            try
                            {
                                nlohmann::json responseParsed =
                                    nlohmann::json::parse(responsePacket.substr(sizeof(DB_WRAPPER_OK) - 1));
                                if (responseParsed.type() == nlohmann::json::value_t::array)
                                {
                                    m_response = std::move(responseParsed);
                                }
                                else
                                {
                                    if (responseParsed.contains("status") &&
                                        responseParsed.at("status") == "NOT_SYNCED")
                                    {
                                        m_queryStatus = DbQueryStatus::QUERY_NOT_SYNCED;
                                        m_exceptionStr = "DB query not synced";
                                    }
                                    else
                                    {
                                        m_response.push_back(responseParsed);
                                    }
                                }
                            }
                            catch (const nlohmann::detail::exception& ex)
                            {
                                m_queryStatus = DbQueryStatus::JSON_PARSING;
                                m_exceptionStr =
                                    "Error parsing JSON response: " + responsePacket.substr(sizeof(DB_WRAPPER_OK) - 1) +
                                    ". Exception id: " + std::to_string(ex.id) + ". " + ex.what();
                            }
                        }
                    }
                    else
                    {
                        m_queryStatus = DbQueryStatus::INVALID_RESPONSE;
                        m_exceptionStr = "DB query invalid response: " + responsePacket;
                    }
                    m_dataReady = true;
                    m_conditionVariable.notify_one();
                }
            });
    }

public:
    void init(const std::string& socketPath = WDB_SOCKET)
    {
        std::scoped_lock lockSocket {m_mutexSocket};
        m_socketPath = socketPath;
        m_teardown = false;
        connect();
    }

    /**
     * @brief Send a query to wazuh-db and wait for its answer.
     *
     * @param query Query.
     * @param response Parsed answer.
     * @param timeout Maximum wait for the answer; without it the wait only ends with the answer or the teardown.
     */
    void query(const std::string& query,
               nlohmann::json& response,
               const std::optional<std::chrono::milliseconds>& timeout = std::nullopt)
    {
        // Acquire lock to avoid multiple threads sending queries at the same time
        std::scoped_lock lockMessage {m_mutexMessage};

        if (m_teardown)
        {
            return;
        }

        if (!m_dbSocket)
        {
            if (m_socketPath.empty())
            {
                throw std::runtime_error("Socket DB Wrapper not initialized");
            }
            // A reconnection after a timeout failed to build its client: try again now rather than fail every
            // query until the module restarts.
            std::scoped_lock lockSocket {m_mutexSocket};
            if (m_teardown)
            {
                return;
            }
            connect();
        }

        // The state is cleared under the response lock, but the send happens outside it: the client's reader
        // holds the socket lock while it runs the response callback, which takes the response lock, so sending
        // under the response lock inverts that order.
        std::unique_lock lockResponse {m_mutexResponse};
        m_dataReady = false;
        m_response.clear();
        m_responsePartial.clear();
        // coverity[missing_lock]
        m_exceptionStr.clear();
        lockResponse.unlock();

        m_dbSocket->send(query.c_str(), query.size());

        lockResponse.lock();
        const auto answered = [this]
        {
            return m_dataReady || m_teardown;
        };
        if (timeout.has_value())
        {
            if (!m_conditionVariable.wait_for(lockResponse, *timeout, answered))
            {
                // The answer may still arrive and would be taken for the next query's: drop the connection.
                lockResponse.unlock();
                std::scoped_lock lockSocket {m_mutexSocket};
                if (!m_teardown)
                {
                    connect();
                }
                throw std::runtime_error("DB query timed out");
            }
        }
        else
        {
            m_conditionVariable.wait(lockResponse, answered);
        }

        // Woken by teardown(), not by an answer: the response stays untouched, as when the client was already closed
        // on entry, instead of handing out the emptied previous answer.
        if (m_teardown)
        {
            return;
        }

        if (!m_exceptionStr.empty())
        {
            // coverity[missing_lock]
            switch (m_queryStatus)
            {
                case DbQueryStatus::QUERY_NOT_SYNCED: throw SocketDbWrapperException(m_exceptionStr); break;
                case DbQueryStatus::EMPTY_RESPONSE:
                case DbQueryStatus::UNKNOWN:
                case DbQueryStatus::QUERY_ERROR:
                case DbQueryStatus::QUERY_UNKNOWN:
                case DbQueryStatus::QUERY_IGNORE:
                case DbQueryStatus::JSON_PARSING:
                case DbQueryStatus::INVALID_RESPONSE:
                default: throw std::runtime_error(m_exceptionStr); break;
            }
        }

        response = m_response;
    }

    /**
     * @brief Teardown the Socket DB Wrapper object
     *
     */
    void teardown()
    {
        {
            // Under the lock the waiter checks its predicate with, so the wake-up cannot slip between its
            // check and its wait.
            std::scoped_lock lockResponse {m_mutexResponse};
            m_teardown = true;
        }
        m_conditionVariable.notify_all();
        std::scoped_lock lockSocket {m_mutexSocket};
        if (m_dbSocket)
        {
            m_dbSocket->stop();
            m_dbSocket.reset();
        }
    }
};

#endif // _SOCKET_DB_WRAPPER_HPP
