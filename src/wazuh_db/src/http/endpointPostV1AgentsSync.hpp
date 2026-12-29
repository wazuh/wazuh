/*
 * Wazuh Database Daemon
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _ENDPOINT_POST_V1_AGENTS_SYNC_HPP
#define _ENDPOINT_POST_V1_AGENTS_SYNC_HPP

#include "external/nlohmann/json.hpp"
#include "sqlite3Wrapper.hpp"
#include <stdexcept>
#include <uds_http_server/IUdsHttpServer.hpp>
#include <uds_http_server/jsonNestingDepth.hpp>

/**
 * @brief EndpointPostV1AgentsSync class.
 *
 */
template<typename DBConnection = SQLite3Wrapper::Connection, typename DBStatement = SQLite3Wrapper::Statement>
class TEndpointPostV1AgentsSync final
{
    template<typename T>
    static T value(const nlohmann::json& json, std::string_view key)
    {
        if (json.contains(key))
        {
            return json.at(key).get<T>();
        }

        if constexpr (std::is_same_v<T, std::string_view>)
        {
            return std::string_view {""};
        }
        else
        {
            return T {};
        }
    }

    template<typename T>
    static T id(const nlohmann::json& json, std::string_view key)
    {
        if (json.contains(key))
        {
            return json.at(key).get<T>();
        }

        throw std::invalid_argument("Missing required key.");
    }

    /// The connection status of an entry that sets one. The column takes only these four values and has
    /// no usable "absent" one, so an entry without it, or with any other text, is a malformed request and
    /// not a failed write.
    static std::string_view connectionStatus(const nlohmann::json& json)
    {
        const auto status = id<std::string_view>(json, "connection_status");
        if (status != "pending" && status != "never_connected" && status != "active" && status != "disconnected")
        {
            throw std::invalid_argument("Invalid connection_status.");
        }
        return status;
    }

public:
    virtual ~TEndpointPostV1AgentsSync() = default; // LCOV_EXCL_LINE
    /**
     * @brief Call the endpoint implementation. This function write the data to the database with the received
     * request body. Basically this function is used to update the agent status.
     *
     * @param db The database connection.
     * @param req The HTTP request.
     * @return The HTTP response.
     */
    static wazuh::uds_http::HttpResponse call(const DBConnection& db, const wazuh::uds_http::HttpRequest& req)
    {
        // On the raw bytes, before a DOM exists: the cap every route that parses a JSON body owes.
        if (wazuh::uds_http::exceedsNestingDepth(req.body))
        {
            throw std::invalid_argument("Body nests deeper than the allowed limit.");
        }

        nlohmann::json jsonBody = nlohmann::json::parse(req.body);

        {
            if (jsonBody.contains("syncreq"))
            {
                DBStatement stmt(db, // LCOV_EXCL_LINE
                                 "UPDATE agent SET ip = ?, name = ?, "
                                 "os_arch = ?, os_major = ?, os_minor = ?, os_name = ?, os_type = ?, "
                                 "os_platform = ?, os_version = ?, version = ?, last_keepalive = ?, "
                                 "connection_status = ?, disconnection_time = ?, status_code= ?, "
                                 "sync_status = 'synced' WHERE id = ?;");

                const auto& syncReq = jsonBody.at("syncreq");
                for (const auto& agent : syncReq)
                {
                    const auto idAgent = id<int64_t>(agent, "id");
                    stmt.bind(1, value<std::string_view>(agent, "ip"));
                    stmt.bind(2, value<std::string_view>(agent, "name"));
                    stmt.bind(3, value<std::string_view>(agent, "os_arch"));
                    stmt.bind(4, value<std::string_view>(agent, "os_major"));
                    stmt.bind(5, value<std::string_view>(agent, "os_minor"));
                    stmt.bind(6, value<std::string_view>(agent, "os_name"));
                    stmt.bind(7, value<std::string_view>(agent, "os_type"));
                    stmt.bind(8, value<std::string_view>(agent, "os_platform"));
                    stmt.bind(9, value<std::string_view>(agent, "os_version"));
                    stmt.bind(10, value<std::string_view>(agent, "version"));
                    stmt.bind(11, value<int64_t>(agent, "last_keepalive"));
                    stmt.bind(12, connectionStatus(agent));
                    stmt.bind(13, value<int64_t>(agent, "disconnection_time"));
                    stmt.bind(14, value<int64_t>(agent, "status_code"));
                    stmt.bind(15, idAgent);
                    stmt.step();
                    stmt.reset();
                }
            }
        }

        {
            if (jsonBody.contains("syncreq_keepalive"))
            {
                DBStatement stmt(db, // LCOV_EXCL_LINE
                                 "UPDATE agent SET last_keepalive = STRFTIME('%s', 'NOW'),sync_status = 'synced',"
                                 "connection_status = 'active',disconnection_time = 0,"
                                 "status_code = 0, version = ? WHERE id = ?;");

                for (const auto& agent : jsonBody.at("syncreq_keepalive"))
                {
                    stmt.bind(1, value<std::string_view>(agent, "version"));
                    stmt.bind(2, id<int64_t>(agent, "id"));
                    stmt.step();
                    stmt.reset();
                }
            }
        }

        {
            if (jsonBody.contains("syncreq_status"))
            {
                DBStatement stmt( // LCOV_EXCL_LINE
                    db,
                    "UPDATE agent SET connection_status = ?, sync_status = 'synced', disconnection_time = ?, "
                    "status_code = ?, version = ? WHERE id = ?;");

                for (const auto& agent : jsonBody.at("syncreq_status"))
                {
                    stmt.bind(1, connectionStatus(agent));
                    stmt.bind(2, value<int64_t>(agent, "disconnection_time"));
                    stmt.bind(3, value<int64_t>(agent, "status_code"));
                    stmt.bind(4, value<std::string_view>(agent, "version"));
                    stmt.bind(5, id<int64_t>(agent, "id"));
                    stmt.step();
                    stmt.reset();
                }
            }
        }

        return wazuh::uds_http::HttpResponse {};
    }
};

// LCOV_EXCL_START
using EndpointPostV1AgentsSync = TEndpointPostV1AgentsSync<>;
// LCOV_EXCL_STOP

#endif /* _ENDPOINT_POST_V1_AGENTS_SYNC_HPP */
