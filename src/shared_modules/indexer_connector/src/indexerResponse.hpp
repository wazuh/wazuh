/*
 * Wazuh - Indexer connector implementation.
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#ifndef _INDEXER_RESPONSE_HPP
#define _INDEXER_RESPONSE_HPP

/**
 * @file indexerResponse.hpp
 * @brief What the connector accepts from an indexer host, in one place.
 *
 * The indexer is a network peer: its answers are bounded in size before they are kept in memory, in
 * nesting depth before a DOM is built from them, and in length and content before any of their text
 * reaches a log line. Every request of the connector, synchronous, asynchronous or the health probe,
 * takes its limits and its parser from here.
 */

#include "IURLRequest.hpp"
#include "external/nlohmann/json.hpp"
#include "jsonNestingLimit.hpp"
#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>

namespace IndexerResponseLimits
{
    /// Largest answer kept from a request whose answer is a short acknowledgement or summary: the health
    /// probe, point in time creation and deletion, `_refresh`, `_delete_by_query` and `_update_by_query`.
    constexpr std::size_t MAX_CONTROL_RESPONSE_BYTES {std::size_t {1} << 20};

    /// Largest `_bulk` answer kept. An answer carries one item per action, a few hundred bytes each when
    /// the item reports an error, so this is far above what the largest bulk the connector sends can earn.
    constexpr std::size_t MAX_BULK_RESPONSE_BYTES {std::size_t {64} << 20};

    /// Largest `_search` answer kept: one page of documents.
    constexpr std::size_t MAX_SEARCH_RESPONSE_BYTES {std::size_t {128} << 20};
} // namespace IndexerResponseLimits

/// Longest part of an event or of an indexer-supplied error string quoted in one log line.
constexpr std::size_t LOGGED_TEXT_MAX {512};

/**
 * @brief Render event or indexer text safe to quote in a single log line.
 *
 * Trailing newlines (the NDJSON entry terminator) are dropped, every other control byte is escaped
 * (`\n`, `\r`, `\t`, else `\xNN`) so the text cannot break the line or start a forged one, and only
 * the first @p maxBytes bytes are kept (cut on a UTF-8 boundary), followed by the original size.
 */
inline std::string printableForLog(std::string_view text, std::size_t maxBytes = LOGGED_TEXT_MAX)
{
    static constexpr char HEX[] = "0123456789abcdef";

    while (!text.empty() && (text.back() == '\n' || text.back() == '\r'))
    {
        text.remove_suffix(1);
    }

    auto kept = std::min(text.size(), maxBytes);
    while (kept > 0 && kept < text.size() && (static_cast<unsigned char>(text[kept]) & 0xC0) == 0x80)
    {
        --kept;
    }

    std::string out;
    out.reserve(kept + 32);
    for (std::size_t i = 0; i < kept; ++i)
    {
        const auto byte = static_cast<unsigned char>(text[i]);
        switch (byte)
        {
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (byte < 0x20 || byte == 0x7f)
                {
                    out += "\\x";
                    out += HEX[byte >> 4];
                    out += HEX[byte & 0x0f];
                }
                else
                {
                    out += static_cast<char>(byte);
                }
        }
    }
    if (kept < text.size())
    {
        out += "... (" + std::to_string(text.size()) + " bytes)";
    }
    return out;
}

/**
 * @brief Whether a transport error reports an answer larger than the limit set on the request.
 *
 * The transfer is aborted when the limit is crossed, so the status code handed to the error callback is
 * the one of a connection failure. The request did reach the indexer and may have been applied, which a
 * connection failure does not imply: callers that would resend after a connection failure must not
 * resend after this.
 *
 * @param error Error text handed to the request's error callback.
 */
inline bool isResponseTooLarge(std::string_view error)
{
    return error.starts_with(RESPONSE_TOO_LARGE_MESSAGE_PREFIX);
}

/**
 * @brief Whether an indexer answer nests deeper than the connector builds a DOM for.
 *
 * Checked on the raw text: nlohmann parses iteratively, but copying or serialising the resulting DOM
 * recurses once per level, and callers of the connector do both.
 */
inline bool exceedsIndexerNestingDepth(std::string_view body) noexcept
{
    return Utils::exceedsJsonNestingDepth(body, Utils::MAX_JSON_NESTING_DEPTH);
}

/**
 * @brief Parse an indexer answer, refusing one that nests too deep before a DOM exists.
 *
 * @param body Raw response body.
 * @return The parsed document.
 * @throws nlohmann::json::exception When the body is not JSON, or (`other_error`) nests deeper than
 * Utils::MAX_JSON_NESTING_DEPTH levels. One exception family for both, so a caller that already handles
 * an unparseable answer handles a hostile one the same way.
 */
inline nlohmann::json parseIndexerJson(std::string_view body)
{
    if (exceedsIndexerNestingDepth(body))
    {
        throw nlohmann::json::other_error::create(
            600, "response nested deeper than " + std::to_string(Utils::MAX_JSON_NESTING_DEPTH) + " levels", nullptr);
    }
    return nlohmann::json::parse(body);
}

/**
 * @brief Same as parseIndexerJson(), reporting a refused or malformed body as a discarded value.
 *
 * @param body Raw response body.
 * @return The parsed document, or a value whose `is_discarded()` is true.
 */
inline nlohmann::json parseIndexerJsonNoThrow(std::string_view body)
{
    if (exceedsIndexerNestingDepth(body))
    {
        return nlohmann::json(nlohmann::json::value_t::discarded);
    }
    return nlohmann::json::parse(body, nullptr, false);
}

/**
 * @brief What an exception or a log line may carry of an indexer error body.
 *
 * An OpenSearch error body repeats its root cause and can run to kilobytes. When the body is a JSON
 * object with an `error` member, only `error.type` and `error.reason` (or `error` itself when it is a
 * string) are kept, re-serialised as compact JSON so that a caller can still read them back; any other
 * body is quoted through printableForLog(). Either way the result is one line, free of control bytes
 * and bounded.
 *
 * @param body Raw response body of a failed request.
 * @return The bounded text, empty when the body is empty.
 */
inline std::string indexerErrorBodyForLog(std::string_view body)
{
    /// Bodies above this size are not worth a parse to summarise.
    constexpr std::size_t MAX_PARSED_ERROR_BODY {64 * 1024};
    constexpr std::size_t MAX_ERROR_TYPE {128};
    constexpr std::size_t MAX_ERROR_REASON {256};

    if (body.empty())
    {
        return {};
    }

    const auto cut = [](const std::string& text, const std::size_t maxBytes)
    {
        auto kept = std::min(text.size(), maxBytes);
        while (kept > 0 && kept < text.size() && (static_cast<unsigned char>(text[kept]) & 0xC0) == 0x80)
        {
            --kept;
        }
        return text.substr(0, kept);
    };

    if (body.size() <= MAX_PARSED_ERROR_BODY)
    {
        const auto parsed = parseIndexerJsonNoThrow(body);
        if (parsed.is_object())
        {
            const auto error = parsed.find("error");
            nlohmann::json summary;
            if (error != parsed.end() && error->is_string())
            {
                summary["error"] = cut(error->get_ref<const std::string&>(), MAX_ERROR_REASON);
            }
            else if (error != parsed.end() && error->is_object())
            {
                summary["error"] = nlohmann::json::object();
                if (const auto type = error->find("type"); type != error->end() && type->is_string())
                {
                    summary["error"]["type"] = cut(type->get_ref<const std::string&>(), MAX_ERROR_TYPE);
                }
                if (const auto reason = error->find("reason"); reason != error->end() && reason->is_string())
                {
                    summary["error"]["reason"] = cut(reason->get_ref<const std::string&>(), MAX_ERROR_REASON);
                }
            }

            if (!summary.is_null())
            {
                // dump() escapes every control byte; 'replace' keeps it from throwing on invalid UTF-8.
                return summary.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
            }
        }
    }

    return printableForLog(body);
}

#endif // _INDEXER_RESPONSE_HPP
