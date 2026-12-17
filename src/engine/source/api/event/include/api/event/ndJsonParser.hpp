// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _API_EVENT_NDJSONPARSER_HPP
#define _API_EVENT_NDJSONPARSER_HPP

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string_view>

#include <fmt/format.h>

#include <agentcache/agentMetadataCache.hpp>
#include <base/json.hpp>
#include <base/utils/timeUtils.hpp>
#include <router/iapi.hpp>

namespace api::event::protocol
{
using IngestEvent = router::IngestEvent; // {header, rawEvent, receivedAtNs}
using EventHook = std::function<void(IngestEvent&&)>;

/**
 * @brief Default reception stamp: the process-wide strictly increasing clock (ns since the epoch).
 *
 * A single static callable, so the default argument of parseNDJson() does not build a std::function per batch.
 */
inline const std::function<int64_t()>& defaultReceptionStamp()
{
    static const std::function<int64_t()> stamp = []
    {
        return base::utils::time::receptionClock().next();
    };
    return stamp;
}

constexpr auto PARSER_ERROR_MSG = "NDJson parser error, {}";

/**
 * @brief Limits of one batch. Zero means unlimited.
 */
struct BatchLimits
{
    std::size_t maxEvents {0};     ///< Events (`E ` lines) a batch may carry; a batch over it is refused whole.
    std::size_t maxEventBytes {0}; ///< Bytes of one event as received; a larger event is skipped.
};

/**
 * @brief A batch with more events than BatchLimits::maxEvents: the producer must split it.
 *
 * Its own type because the answer differs from a malformed batch: 413, which producers split and resend, instead
 * of 400, which they do not retry.
 */
class BatchTooLarge : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

/**
 * @brief What parseNDJson() did with the events of a batch.
 */
struct ParseStats
{
    std::size_t queued {0};    ///< Events handed to the hook.
    std::size_t empty {0};     ///< `E ` lines without an event, skipped.
    std::size_t oversized {0}; ///< Events over BatchLimits::maxEventBytes, skipped.
};

/**
 * @brief Strip continuation-line indentation from raw event text.
 *
 * The wire format indents every continuation line (line after the first within
 * a multi-line event) with a single space character to prevent false "\nE "
 * delimiter matches inside event content.  This function removes exactly one
 * leading space from each continuation line, restoring the original payload.
 */
inline std::string unindentContinuation(std::string_view indented)
{
    // Fast path: no newlines means nothing to unindent
    if (indented.find('\n') == std::string_view::npos)
    {
        return std::string(indented);
    }

    std::string result;
    result.reserve(indented.size());

    std::size_t pos = 0;
    while (pos < indented.size())
    {
        auto nl = indented.find('\n', pos);
        if (nl == std::string_view::npos)
        {
            result.append(indented.data() + pos, indented.size() - pos);
            break;
        }
        // Append up to and including the newline
        result.append(indented.data() + pos, nl - pos + 1);
        pos = nl + 1;
        // Strip exactly one leading space (the continuation indent)
        if (pos < indented.size() && indented[pos] == ' ')
        {
            ++pos;
        }
    }
    return result;
}

/**
 * @brief Parse an "H {json}\nE event\n..." batch and hand every event to the hook, stamped in batch order.
 *
 * @param batch Wire-format batch.
 * @param hook Receives each IngestEvent; when empty, nothing is stamped.
 * @param agentMetadataCache Header cache (required).
 * @param stamp Called once per event, inside the hook branch, to obtain receivedAtNs; defaults to the shared
 * reception clock. Tests inject a controlled value.
 * @param limits Events per batch and bytes per event. A batch with more events than allowed throws before the hook
 * sees any of them (BatchTooLarge), so nothing of it is queued; an event over the byte limit and an `E ` line without
 * an event are skipped and counted, and the rest of the batch is processed.
 * @param registryMetadata What the producer's agent registry holds for the agent (see
 * agentcache::AgentMetadataCache::getOrParse()), or nullopt when the producer authored the header itself.
 * @return How many events went to the hook and how many were skipped, by reason.
 */
inline ParseStats parseNDJson(std::string_view batch,
                              std::string_view trustedAgentId,
                              const EventHook& hook,
                              const std::shared_ptr<agentcache::AgentMetadataCache>& agentMetadataCache,
                              const std::function<int64_t()>& stamp = defaultReceptionStamp(),
                              const BatchLimits& limits = {},
                              std::optional<std::string_view> registryMetadata = std::nullopt)
{
    ParseStats stats;
    if (!agentMetadataCache)
    {
        throw std::runtime_error {"Agent metadata cache is not initialized"};
    }
    try
    {
        constexpr std::string_view NEWLINE_TOKEN = "\n";
        constexpr std::size_t NEWLINE_SIZE = NEWLINE_TOKEN.size();
        constexpr std::string_view EVENT_MARKER = "\nE ";

        // ---- Extract header: first line must be "H {json}" ----
        auto firstNewline = batch.find(NEWLINE_TOKEN);
        if (firstNewline == std::string_view::npos)
        {
            throw std::runtime_error {"Missing newline after header"};
        }

        std::string_view headerLine = batch.substr(0, firstNewline);
        if (headerLine.size() < 2 || headerLine[0] != 'H' || headerLine[1] != ' ')
        {
            throw std::runtime_error {"Invalid header format, expected 'H {json}'"};
        }

        std::string_view headerJson = headerLine.substr(2);

        // The events are counted before the header is parsed or anything is queued. Every event starts at a
        // "\nE " marker (the first one included: its newline is the header's or a blank line's), so the markers
        // bound the events from above.
        if (limits.maxEvents != 0)
        {
            std::size_t events = 0;
            for (auto marker = batch.find(EVENT_MARKER, firstNewline); marker != std::string_view::npos;
                 marker = batch.find(EVENT_MARKER, marker + EVENT_MARKER.size()))
            {
                if (++events > limits.maxEvents)
                {
                    throw BatchTooLarge {fmt::format(
                        PARSER_ERROR_MSG, fmt::format("the batch carries more than {} events", limits.maxEvents))};
                }
            }
        }

        auto header = agentMetadataCache->getOrParse(trustedAgentId, headerJson, registryMetadata).first;
        // What every event of the batch is charged for the header it keeps alive.
        const auto headerBytes =
            static_cast<uint32_t>(std::min<std::size_t>(headerJson.size(), std::numeric_limits<uint32_t>::max()));

        // ---- Parse events using "\nE " as delimiter ----
        std::size_t pos = firstNewline + NEWLINE_SIZE;

        while (pos < batch.size())
        {
            // Skip empty lines
            while (pos < batch.size() && batch[pos] == '\n')
            {
                pos += NEWLINE_SIZE;
            }

            if (pos >= batch.size())
            {
                break;
            }

            // Expect "E " at event start
            if (pos + 1 >= batch.size() || batch[pos] != 'E' || batch[pos + 1] != ' ')
            {
                throw std::runtime_error {"Expected 'E ' at event start"};
            }

            std::size_t eventStart = pos + 2; // Skip "E "

            // Find next "\nE " or end of batch
            std::size_t nextEventPos = batch.find(EVENT_MARKER, eventStart);
            std::size_t eventEnd = (nextEventPos != std::string_view::npos) ? nextEventPos : batch.size();

            // Trim trailing newlines from event (multilines are preserved inside)
            while (eventEnd > eventStart && batch[eventEnd - 1] == '\n')
            {
                eventEnd -= NEWLINE_SIZE;
            }

            std::string_view rawEvent = batch.substr(eventStart, eventEnd - eventStart);

            if (rawEvent.empty())
            {
                // Nothing to process: it must not take a place in the queue.
                ++stats.empty;
            }
            else if (limits.maxEventBytes != 0 && rawEvent.size() > limits.maxEventBytes)
            {
                ++stats.oversized;
            }
            else if (hook)
            {
                // Remove continuation-line indentation added by the sender; stamp once per event, in batch order
                IngestEvent ingestEvent {header, unindentContinuation(rawEvent), stamp(), headerBytes};
                hook(std::move(ingestEvent));
                ++stats.queued;
            }

            // Move to next event position
            pos = (nextEventPos != std::string_view::npos) ? (nextEventPos + NEWLINE_SIZE) : batch.size();
        }
    }
    catch (const BatchTooLarge&)
    {
        throw;
    }
    catch (const agentcache::IdentityError& ex)
    {
        throw agentcache::IdentityError {fmt::format(PARSER_ERROR_MSG, ex.what())};
    }
    catch (const std::exception& ex)
    {
        throw std::runtime_error {fmt::format(PARSER_ERROR_MSG, ex.what())};
    }
    return stats;
}

} // namespace api::event::protocol

#endif // _API_EVENT_NDJSONPARSER_HPP
