/*
 * Wazuh shared UDS HTTP server library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "httpWire.hpp"

#include <uds_http_server/IUdsHttpServer.hpp>

#include <array>
#include <ctime>
#include <string>
#include <utility>

namespace
{
    const char* reasonPhrase(int status)
    {
        switch (status)
        {
            case 200: return "OK";
            case 202: return "Accepted";
            case 400: return "Bad Request";
            case 403: return "Forbidden";
            case 404: return "Not Found";
            case 405: return "Method Not Allowed";
            case 409: return "Conflict";
            case 411: return "Length Required";
            case 413: return "Content Too Large";
            case 414: return "URI Too Long";
            case 431: return "Request Header Fields Too Large";
            case 500: return "Internal Server Error";
            case 503: return "Service Unavailable";
            case 504: return "Gateway Timeout";
            default: return "OK";
        }
    }

    /// IMF-fixdate, cached per whole second so a burst of responses does not re-run strftime.
    std::string httpDate()
    {
        thread_local std::time_t cachedSecond {0};
        thread_local std::string cachedValue;

        const auto now = std::time(nullptr);
        if (now != cachedSecond || cachedValue.empty())
        {
            std::tm tm {};
            ::gmtime_r(&now, &tm);
            std::array<char, 40> buffer {};
            const auto written = std::strftime(buffer.data(), buffer.size(), "%a, %d %b %Y %H:%M:%S GMT", &tm);
            cachedValue.assign(buffer.data(), written);
            cachedSecond = now;
        }
        return cachedValue;
    }
} // namespace

namespace wazuh::uds_http::detail
{
    std::string serializeHead(const wazuh::uds_http::HttpResponse& response, const std::string& serverHeader)
    {
        std::string head {"HTTP/1.1 "};
        head += std::to_string(response.status);
        head += ' ';
        head += reasonPhrase(response.status);
        head += "\r\nServer: ";
        head += serverHeader;
        head += "\r\nDate: ";
        head += httpDate();
        head += "\r\nContent-Length: ";
        head += std::to_string(response.body.size());
        head += "\r\n";
        for (const auto& [name, value] : response.headers)
        {
            head += name;
            head += ": ";
            head += value;
            head += "\r\n";
        }
        head += "Connection: close\r\n\r\n";
        return head;
    }

    wazuh::uds_http::HttpResponse errorResponse(int status, const char* message)
    {
        std::string body {R"({"error":")"};
        body += message;
        body += R"(","code":)";
        body += std::to_string(status);
        body += "}";
        return wazuh::uds_http::HttpResponse::json(status, std::move(body));
    }
} // namespace wazuh::uds_http::detail
