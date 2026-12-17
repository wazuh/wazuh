// SPDX-License-Identifier: AGPL-3.0-or-later
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <base/jsonPathWriter.hpp>
#include <fmt/format.h>

#include "hlp.hpp"
#include "parse_field.hpp"
#include "syntax.hpp"

namespace
{
using namespace hlp;
using namespace hlp::parser;

Mapper getMapper(const json::Json& doc, std::string_view targetField)
{
    return [doc, targetField](json::Json& event)
    {
        event.set(targetField, doc);
    };
}

// The tokens and characters of a key-value parser.
struct KvSyntax
{
    std::string sep;
    std::string delim;
    char quote;
    char esc;

    // Length of what the escape character at text[pos] escapes: the quote, the escape character, the separator
    // or the delimiter. 0 if none of them follows, and the escape character is then plain data.
    size_t escapedLen(std::string_view text, size_t pos) const
    {
        return escapedTokenLen(text, pos, {std::string_view {&esc, 1}, std::string_view {&quote, 1}, sep, delim});
    }

    void unescape(std::string& value) const
    {
        unescapeTokens(value, esc, {std::string_view {&esc, 1}, std::string_view {&quote, 1}, sep, delim});
    }
};

// Position of the first target at or after pos that is neither escaped nor inside quotes, npos if there is none.
// The text is read left to right and an escape character is skipped together with what it escapes, so an escaped
// escape character never escapes what follows it. inQuotes is the quoting state at pos and is left as it is at
// the position returned, or at the end of the text.
size_t findToken(std::string_view text, size_t pos, std::string_view target, const KvSyntax& kv, bool& inQuotes)
{
    // When the quote is also the escape character, only a doubled quote is an escape
    const bool quoteIsEscape = kv.quote == kv.esc;

    for (size_t i = pos; i < text.size(); ++i)
    {
        if (!quoteIsEscape && text[i] == kv.esc)
        {
            if (const auto escaped = kv.escapedLen(text, i); escaped > 0)
            {
                i += escaped;
                continue;
            }
        }

        if (text[i] == kv.quote)
        {
            if (quoteIsEscape && i + 1 < text.size() && text[i + 1] == kv.quote)
            {
                ++i;
            }
            else
            {
                inQuotes = !inQuotes;
            }
        }
        else if (!inQuotes && text.compare(i, target.size(), target) == 0)
        {
            return i;
        }
    }
    return std::string_view::npos;
}

// Whether the quote that ends value is escaped. value ends with the quote and has at least two characters.
bool endsWithEscapedQuote(std::string_view value, const KvSyntax& kv)
{
    if (kv.quote == kv.esc)
    {
        return value[value.size() - 2] == kv.esc;
    }

    // Read left to right, as findToken does: the quote is escaped when an escape character before it takes it
    const size_t last = value.size() - 1;
    size_t i = 1;
    while (i < last)
    {
        i += 1 + (value[i] == kv.esc ? kv.escapedLen(value, i) : 0);
    }
    return i > last;
}

SemParser getSemParser(const std::string& targetField, const KvSyntax& kv)
{
    return [targetField, kv](std::string_view input, bool enableTrace) -> std::variant<Mapper, base::Error>
    {
        const auto& sep = kv.sep;
        const auto& delim = kv.delim;
        const char quote = kv.quote;
        const char esc = kv.esc;
        json::Json doc {};
        json::PathWriter writer(doc);
        size_t start = 0;
        // Set when a key would be written to a path deeper than json::Json::MAX_DEPTH
        bool tooDeep = false;
        // Set to the first key that is not a valid JSON Pointer token sequence
        std::optional<std::string_view> invalidKey;

        // Process and normalize key/value before inserting into JSON
        auto processKeyValue = [&](std::string_view rawKey, std::string_view rawValue)
        {
            // Strip outer quotes if they exist
            bool quoted = rawValue.size() >= 2 && rawValue.front() == quote && rawValue.back() == quote
                          && !endsWithEscapedQuote(rawValue, kv);
            if (quoted)
            {
                rawValue.remove_prefix(1), rawValue.remove_suffix(1);
            }

            if (rawKey.size() >= 2 && rawKey.front() == quote && rawKey.back() == quote)
            {
                rawKey.remove_prefix(1), rawKey.remove_suffix(1);
            }

            // With a quote that is also the escape character, updateDoc removes the escape characters if one of
            // them escapes something. Otherwise only the ones that escape something are removed, here.
            bool hasEscape = false;
            std::string unescaped;
            if (quote != esc && rawValue.find(esc) != std::string_view::npos)
            {
                unescaped = rawValue;
                kv.unescape(unescaped);
                rawValue = unescaped;
            }

            for (size_t i = 0; quote == esc && i + 1 < rawValue.size(); ++i)
            {
                if (rawValue[i] != esc)
                {
                    continue;
                }

                const size_t j = i + 1;

                const bool nextIsQuote = (rawValue[j] == quote);
                const bool nextIsEsc = (rawValue[j] == esc);
                const bool nextIsSep = (j + sep.size() <= rawValue.size() && rawValue.compare(j, sep.size(), sep) == 0);
                const bool nextIsDelim =
                    (j + delim.size() <= rawValue.size() && rawValue.compare(j, delim.size(), delim) == 0);

                if (nextIsQuote || nextIsEsc || nextIsSep || nextIsDelim)
                {
                    hasEscape = true;
                    break;
                }
            }

            if (hasInvalidPointerEscape(rawKey))
            {
                invalidKey = rawKey;
                return;
            }

            if (!updateDoc(writer, fmt::format("/{}", rawKey), rawValue, hasEscape, std::string(1, esc), quoted))
            {
                tooDeep = true;
            }
        };

        while (start < input.size())
        {
            // key–value separation is sought
            bool inQuotes = false;
            size_t sepPos = findToken(input, start, sep, kv, inQuotes);
            if (sepPos == std::string_view::npos)
                break;

            std::string_view key = input.substr(start, sepPos - start);
            size_t valStart = sepPos + sep.size();

            // The end of the value is sought
            inQuotes = false;
            size_t delimPos = findToken(input, valStart, delim, kv, inQuotes);
            std::string_view value = (delimPos == std::string_view::npos) ? input.substr(valStart)
                                                                          : input.substr(valStart, delimPos - valStart);

            processKeyValue(key, value);

            if (tooDeep || invalidKey || delimPos == std::string_view::npos)
            {
                break;
            }
            start = delimPos + delim.size();
        }

        if (tooDeep)
        {
            if (enableTrace)
            {
                return base::Error {
                    fmt::format("parse_kv: key {} ({})", json::Json::DEPTH_ERROR_MSG, json::Json::MAX_DEPTH)};
            }
            return base::Error {};
        }

        if (invalidKey)
        {
            if (enableTrace)
            {
                return base::Error {fmt::format("parse_kv: key '{}' has an invalid JSON Pointer escape ('~' "
                                                "must be followed by '0' or '1')",
                                                *invalidKey)};
            }
            return base::Error {};
        }

        return targetField.empty() ? noMapper() : getMapper(doc, targetField);
    };
}

syntax::Parser getSynParser(const KvSyntax& kv)
{
    return [kv](std::string_view input) -> syntax::Result
    {
        const auto& sep = kv.sep;
        const auto& delim = kv.delim;

        if (input.empty())
            return abs::makeFailure<syntax::ResultT>(input, {});

        size_t pos = 0;
        size_t lastValidPos = 0;
        bool parsedAny = false;
        std::string_view key, value;
        bool inQuotes = false;

        // Validates a key=value pair. Both searches share the quoting state
        auto validateKeyValue =
            [&](std::string_view text, size_t& pos, std::string_view& key, std::string_view& value) -> bool
        {
            size_t sepPos = findToken(text, pos, sep, kv, inQuotes);
            size_t delimPos = findToken(text, pos, delim, kv, inQuotes);
            if (delimPos != std::string_view::npos && (sepPos == std::string_view::npos || delimPos < sepPos))
            {
                return false;
            }

            if (sepPos == std::string_view::npos || sepPos == pos)
            {
                return false;
            }

            key = text.substr(pos, sepPos - pos);
            pos = sepPos + sep.size();

            if (delimPos == std::string_view::npos)
            {
                // If the quotes were not closed, it fails
                if (inQuotes)
                {
                    return false;
                }
                value = text.substr(pos);
                pos = text.size();
            }
            else
            {
                value = text.substr(pos, delimPos - pos);
                pos = delimPos + delim.size();
            }

            return true;
        };

        while (pos < input.size() && validateKeyValue(input, pos, key, value))
        {
            lastValidPos = pos;
            parsedAny = true;
        }

        if (!parsedAny)
        {
            return abs::makeFailure<syntax::ResultT>(input.substr(pos), {});
        }

        return abs::makeSuccess<syntax::ResultT>(std::move(input), input.substr(lastValidPos));
    };
}

} // namespace

namespace hlp::parsers
{

Parser getKVParser(const Params& params)
{
    if (params.options.size() != 4)
    {
        throw std::runtime_error(fmt::format("KV parser requires four parameters: separator, delimiter, quote "
                                             "character and escape character"));
    }

    const std::string sep = params.options[0];   // separator between key and value
    const std::string delim = params.options[1]; // delimiter between key-value pairs

    if (sep.empty() || delim.empty())
    {
        throw std::runtime_error("KV parser: separator and delimiter must be non-empty");
    }

    if (params.options[2].size() != 1 || params.options[3].size() != 1)
    {
        throw std::runtime_error("KV parser: quote and escape must be single characters");
    }

    const char quote = params.options[2][0]; // quote character
    const char esc = params.options[3][0];   // escape character

    if (sep == delim)
    {
        throw std::runtime_error("KV parser: separator and delimiter must be different");
    }

    // A separator that ends with the escape character is ambiguous: its last character would be read as escaping
    // the first character of the value, so a quoted or empty value would be taken as part of its key
    if (sep.back() == esc)
    {
        throw std::runtime_error("KV parser: separator must not end with the escape character");
    }

    // A separator or a delimiter that starts with the escape character is ambiguous: when what follows is
    // something the escape character escapes, it would be read as an escape and never be found
    if (sep.front() == esc)
    {
        throw std::runtime_error("KV parser: separator must not start with the escape character");
    }

    if (delim.front() == esc)
    {
        throw std::runtime_error("KV parser: delimiter must not start with the escape character");
    }

    const auto targetField = params.targetField;

    const KvSyntax kv {sep, delim, quote, esc};
    const auto synP = getSynParser(kv);
    const auto semP = getSemParser(targetField, kv);

    return [name = params.name, synP, semP](std::string_view txt)
    {
        auto synR = synP(txt);
        if (synR.failure())
        {
            return abs::makeFailure<ResultT>(synR.remaining(), name);
        }

        auto parsed = syntax::parsed(synR, txt);
        return abs::makeSuccess<ResultT>(SemToken {parsed, semP}, synR.remaining());
    };
}

} // namespace hlp::parsers
