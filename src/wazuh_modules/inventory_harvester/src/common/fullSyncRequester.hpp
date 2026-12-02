/*
 * Wazuh Inventory Harvester - Full sync requester
 * Copyright (C) 2015, Wazuh Inc.
 * November 30, 2026.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _FULL_SYNC_REQUESTER_HPP
#define _FULL_SYNC_REQUESTER_HPP

#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

/**
 * @brief Sends a dbsync request to an agent through the same channels analysisd uses to answer an integrity check
 * (src/analysisd/decoders/dbsync.c): remoted's request queue for remote agents, the local modules socket for the
 * manager's own agent.
 */
class FullSyncRequester final
{
    static constexpr auto REMOTED_REQUEST_QUEUE {"queue/alerts/ar"};
    static constexpr auto LOCAL_MODULES_SOCKET {"queue/sockets/wmodules"};

    static void sendUnix(const char* path, const int type, const std::string& payload)
    {
        sockaddr_un address {};
        address.sun_family = AF_UNIX;
        std::strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);

        const auto sock = ::socket(AF_UNIX, type, 0);
        if (sock < 0)
        {
            throw std::runtime_error(std::string("Unable to create socket for ") + path);
        }

        // Runs on the sync worker of the component's indexer connector: a full remoted queue or backlog must fail
        // the request, which a later check repeats, not hold the component's reconciliations. The limit bounds both
        // connect() and send().
        const timeval sendTimeout {.tv_sec = 1, .tv_usec = 0};
        ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout, sizeof(sendTimeout));

        const auto sent =
            ::connect(sock, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
            ::send(sock, payload.data(), payload.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(payload.size());
        ::close(sock);

        if (!sent)
        {
            throw std::runtime_error(std::string("Unable to send the request to ") + path);
        }
    }

public:
    /**
     * @brief Send "<component> dbsync <request>" to an agent.
     *
     * @param agentId Agent ID.
     * @param message Message for the agent's sync module, e.g. "syscollector_packages dbsync no_data {...}".
     */
    static void send(std::string_view agentId, const std::string& message)
    {
        if (agentId == "000")
        {
            // wazuh-modulesd serves one request per connection, framed with a little-endian 32-bit size.
            const auto size = static_cast<uint32_t>(message.size());
            std::string framed {static_cast<char>(size & 0xFF),
                                static_cast<char>((size >> 8) & 0xFF),
                                static_cast<char>((size >> 16) & 0xFF),
                                static_cast<char>((size >> 24) & 0xFF)};
            framed += message;
            sendUnix(LOCAL_MODULES_SOCKET, SOCK_STREAM, framed);
        }
        else
        {
            // Same header send_msg_to_agent() builds for a message to one agent (src/shared/read-agents.c).
            std::string request {"(msg_to_agent) [] N!S "};
            request.append(agentId);
            request += ' ';
            request += message;
            sendUnix(REMOTED_REQUEST_QUEUE, SOCK_DGRAM, request);
        }
    }
};

#endif // _FULL_SYNC_REQUESTER_HPP
