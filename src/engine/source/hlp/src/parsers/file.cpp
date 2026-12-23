// SPDX-License-Identifier: AGPL-3.0-or-later
#include <algorithm>
#include <cctype>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include <fmt/format.h>

#include "hlp.hpp"
#include "syntax.hpp"

namespace
{
using namespace hlp;
using namespace hlp::parser;

Mapper getMapper(std::map<std::string, std::string>&& fileAttrs, std::string_view targetField)
{
    return [fileAttrs = std::move(fileAttrs), targetField](json::Json& event)
    {
        for (const auto& [attr, value] : fileAttrs)
        {
            const auto attrPath = std::string(targetField) + attr;
            event.setString(value, attrPath);
        }
    };
}

/**
 * @brief Get the drive letter of a Windows path.
 *
 * @param in Path with backslash separators.
 * @return The uppercase letter when the path starts with a letter followed by a colon, std::nullopt otherwise.
 */
std::optional<char> driveLetter(std::string_view in)
{
    if (in.size() > 1 && in[1] == ':' && std::isalpha(static_cast<unsigned char>(in[0])) != 0)
    {
        return static_cast<char>(std::toupper(static_cast<unsigned char>(in[0])));
    }

    return std::nullopt;
}

/**
 * @brief The parts a file path is split into.
 */
struct PathParts
{
    std::string_view directory;      ///< Text before the last separator, the separator itself when it is the first
                                     ///< character, empty when there is no separator.
    std::string_view name;           ///< Text after the last separator, the whole input when there is none.
    std::string extension;           ///< Lowercased text after the last dot of the name, empty when there is none.
    std::optional<char> driveLetter; ///< Only with backslash separators.
    bool hasSeparator;               ///< The input contains the separator.
};

PathParts splitPath(char slash, std::string_view in)
{
    PathParts parts {};

    if (slash == '\\')
    {
        parts.driveLetter = driveLetter(in);
    }

    const auto indexPathEnd = in.find_last_of(slash);
    parts.hasSeparator = indexPathEnd != std::string_view::npos;
    if (parts.hasSeparator)
    {
        parts.directory = in.substr(0, indexPathEnd == 0 ? 1 : indexPathEnd);
    }

    parts.name = in.substr(parts.hasSeparator ? indexPathEnd + 1 : 0);

    const auto indexExtStart = parts.name.find_last_of('.');
    if (indexExtStart != std::string_view::npos)
    {
        parts.extension = std::string {parts.name.substr(indexExtStart + 1)};
        std::transform(parts.extension.begin(),
                       parts.extension.end(),
                       parts.extension.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    }

    return parts;
}

// The members a temporary target gets: assets read them by these names
std::map<std::string, std::string> legacyMembers(std::string_view in, const PathParts& parts)
{
    std::map<std::string, std::string> out {};

    // Without a separator the whole input is the path
    out["/path"] = std::string {parts.hasSeparator ? parts.directory : in};
    out["/name"] = std::string {parts.name};
    out["/ext"] = parts.extension;
    if (parts.driveLetter.has_value())
    {
        out["/drive_letter"] = std::string {parts.driveLetter.value()};
    }

    return out;
}

// The members the schema declares for a file: the whole path, and only the parts the path has
std::map<std::string, std::string> fileFieldMembers(std::string_view in, const PathParts& parts)
{
    std::map<std::string, std::string> out {};

    out["/path"] = std::string {in};
    if (!parts.directory.empty())
    {
        out["/directory"] = std::string {parts.directory};
    }
    if (!parts.name.empty())
    {
        out["/name"] = std::string {parts.name};
    }
    if (!parts.extension.empty())
    {
        out["/extension"] = parts.extension;
    }
    if (parts.driveLetter.has_value())
    {
        out["/drive_letter"] = std::string {parts.driveLetter.value()};
    }

    return out;
}

using MembersFn = std::map<std::string, std::string> (*)(std::string_view, const PathParts&);

SemParser getSemParser(const std::string& targetField, MembersFn members)
{
    return [targetField, members](std::string_view parsed, bool)
    {
        const auto slash = parsed.find('\\') != std::string_view::npos ? '\\' : '/';

        return getMapper(members(parsed, splitPath(slash, parsed)), targetField);
    };
}

Parser getParser(const Params& params, MembersFn members)
{
    if (params.stop.empty())
    {
        throw std::runtime_error("File parser needs a stop string");
    }

    if (!params.options.empty())
    {
        throw std::runtime_error("File parser does not support any options");
    }

    const auto synP = syntax::parsers::toEnd(params.stop);
    const auto semP = params.targetField.empty() ? noSemParser() : getSemParser(params.targetField, members);

    return [name = params.name, synP, semP](std::string_view txt)
    {
        auto synR = synP(txt);
        if (synR.failure())
        {
            return abs::makeFailure<ResultT>(txt, name);
        }

        const auto parsed = syntax::parsed(synR, txt);
        return abs::makeSuccess<ResultT>(SemToken {parsed, semP}, synR.remaining());
    };
}

} // namespace

namespace hlp::parsers
{

Parser getFilePathParser(const Params& params)
{
    return getParser(params, legacyMembers);
}

Parser getFileFieldParser(const Params& params)
{
    return getParser(params, fileFieldMembers);
}

} // namespace hlp::parsers
