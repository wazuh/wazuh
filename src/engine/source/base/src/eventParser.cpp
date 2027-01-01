// SPDX-License-Identifier: AGPL-3.0-or-later
#include <base/eventParser.hpp>

#include <mutex>
#include <stdexcept>
#include <string>

#include <unistd.h>

#include <fmt/format.h>

#include <base/logging.hpp>

namespace base::eventParsers
{

namespace
{

constexpr size_t LOCATION_OFFSET = 2; // Given the "q:" prefix.

} // namespace

Event parseLegacyEvent(std::string_view rawEvent, const json::Json& agentMetadata)
{
    auto parseEvent = std::make_shared<json::Json>();

    // "<byte>:a:b" is at least 5 bytes.
    if (rawEvent.size() < 5)
    {
        throw std::runtime_error("Invalid format: event must be at least 5 bytes (\"<byte>:<location>:<message>\")");
    }
    if (rawEvent[1] != ':')
    {
        throw std::runtime_error(
            "Invalid format: missing ':' after the one-byte queue identifier (\"<byte>:<location>:<message>\")");
    }

    // Extract the queue identifier. The indexer stores it as a signed byte, so a value above 0x7F would be decoded and
    // then refused at indexing time, lost uncounted: refuse it here, where the drop is counted as malformed. 0x00 is
    // no queue, refused as /logtest refuses queue 0, so both entry points accept the same range.
    const int queue = static_cast<unsigned char>(rawEvent[0]);
    if (queue < MIN_QUEUE_ID || queue > MAX_QUEUE_ID)
    {
        throw std::runtime_error(fmt::format("Invalid format: queue identifier 0x{:02X} is outside 0x{:02X}..0x{:02X}",
                                             queue,
                                             MIN_QUEUE_ID,
                                             MAX_QUEUE_ID));
    }

    // In the location the sender escapes ':' as "|:" and '|' as "||". Each pair counts as a whole: in "a||:b" the ':'
    // is the separator. A '|' before any other character is kept as it is.
    const auto isEscapedPair = [rawEvent](std::size_t pos)
    {
        return rawEvent[pos] == '|' && pos + 1 < rawEvent.size()
               && (rawEvent[pos + 1] == ':' || rawEvent[pos + 1] == '|');
    };

    // Find the first unescaped ':', start searching at index 2 (first character of location).
    std::size_t separatorPos = LOCATION_OFFSET;
    while (separatorPos < rawEvent.size() && rawEvent[separatorPos] != ':')
    {
        separatorPos += isEscapedPair(separatorPos) ? 2 : 1;
    }

    if (separatorPos >= rawEvent.size())
    {
        throw std::runtime_error("Invalid format: missing unescaped ':' between location and message");
    }

    if (separatorPos == LOCATION_OFFSET)
    {
        throw std::runtime_error("Invalid format: location cannot be empty");
    }

    std::string location;
    location.reserve(separatorPos - LOCATION_OFFSET);
    for (std::size_t i = LOCATION_OFFSET; i < separatorPos; ++i)
    {
        if (isEscapedPair(i))
        {
            ++i;
        }
        location.push_back(rawEvent[i]);
    }

    // The metadata goes in first and the fields of the event after it, so whatever the metadata carries can never
    // replace the queue, the location or the message of the event.
    try
    {
        parseEvent->setObject();
        parseEvent->merge(true, agentMetadata);
    }
    catch (const std::exception& ex)
    {
        throw std::runtime_error(fmt::format("Agent metadata merge failed: {}", ex.what()));
    }

    parseEvent->setInt(queue, EVENT_QUEUE_ID);
    parseEvent->setString(location, EVENT_LOCATION_ID);

    // Set the original event message.
    auto msgView = rawEvent.substr(separatorPos + 1);
    parseEvent->setString(msgView, EVENT_MESSAGE_ID);

    return parseEvent;
}

Event parsePublicEvent(uint8_t queue, std::string& location, std::string_view message, const json::Json& agentMetadata)
{
    auto parseEvent = std::make_shared<json::Json>();

    if (location.empty())
    {
        throw std::runtime_error("Invalid format: location cannot be empty");
    }

    // The metadata goes in first, as in parseLegacyEvent(): it can never replace the fields of the event.
    try
    {
        parseEvent->setObject();
        parseEvent->merge(true, agentMetadata);
    }
    catch (const std::exception& ex)
    {
        throw std::runtime_error(fmt::format("merge failed: {}", ex.what()));
    }

    // Queue comes already parsed.
    parseEvent->setInt(static_cast<int>(queue), EVENT_QUEUE_ID);
    parseEvent->setString(location, EVENT_LOCATION_ID);

    // Raw message/payload.
    parseEvent->setString(message, EVENT_MESSAGE_ID);

    return parseEvent;
}

} // namespace base::eventParsers
