/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "osinfo/sysOsParsers.h"
#include "json.hpp"
#include "stringHelper.h"
#include <cstddef>
#include <istream>
#include <iterator>
#include <map>
#include <regex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

static bool parseUnixFile(const std::vector<std::pair<std::string, std::string>>& keyMapping,
                          const char separator,
                          std::istream& in,
                          nlohmann::json& info)
{
    bool ret{false};
    std::string fileContent(std::istreambuf_iterator<char>(in), {});
    std::map<std::string, std::string> fileKeyValueMap;
    std::map<std::string, std::string>::iterator itFileKeyValue;

    Utils::splitMapKeyValue(fileContent, separator, fileKeyValueMap);

    for (const auto& keyMappingEntry : keyMapping)
    {
        if (!info.contains(keyMappingEntry.second))
        {
            if ((itFileKeyValue = fileKeyValueMap.find(keyMappingEntry.first)) != fileKeyValueMap.end())
            {
                info[keyMappingEntry.second] = itFileKeyValue->second;
                ret = true;
            }
        }
    }

    return ret;
}


static bool findCodeNameInString(const std::string& in,
                                 std::string& output)
{
    const auto end{in.rfind(')')};
    const auto start{in.rfind('(')};
    const bool ret
    {
        start != std::string::npos&& end != std::string::npos
    };

    if (ret)
    {
        output = Utils::trim(in.substr(start + 1, end - (start + 1)));
    }

    return ret;
}

static void findMajorMinorVersionInString(const std::string& in,
                                          nlohmann::json& output)
{
    static const std::regex MAJOR_VERSION_PATTERN{"^([0-9]+)\\.*"};
    static const std::regex MINOR_VERSION_PATTERN{"^[0-9]+\\.([0-9]+)\\.*"};
    static const std::regex PATCH_VERSION_PATTERN{"^[0-9]+\\.[0-9]+\\.([0-9]+)\\.*"};
    // std::regex recurses once per character: a long enough value overflows the stack.
    constexpr size_t MAX_VERSION_LENGTH {256};
    std::string version;

    if (in.size() > MAX_VERSION_LENGTH)
    {
        return;
    }

    if (Utils::findRegexInString(in, version, MAJOR_VERSION_PATTERN, 1))
    {
        output["os_major"] = version;
    }

    if (Utils::findRegexInString(in, version, MINOR_VERSION_PATTERN, 1))
    {
        output["os_minor"] = version;
    }

    if (Utils::findRegexInString(in, version, PATCH_VERSION_PATTERN, 1))
    {
        output["os_patch"] = version;
    }
}


static bool findVersionInStream(std::istream& in,
                                nlohmann::json& output,
                                const std::string& regex,
                                const size_t matchIndex = 0,
                                const std::string& start = "")
{
    bool ret{false};
    std::string line;
    std::string data;
    std::regex pattern{regex};

    while (std::getline(in, line))
    {
        line = Utils::trim(line);
        ret |= Utils::findRegexInString(line, data, pattern, matchIndex, start);

        if (ret && !output.contains("os_version"))
        {
            output["os_version"] = data;
            findMajorMinorVersionInString(data, output);
        }

        if (findCodeNameInString(line, data))
        {
            output["os_codename"] = data;
        }
    }

    return ret;
}

bool UnixOsParser::parseLine(const std::string& line, std::string& key, std::string& value)
{
    static const std::string BLANKS{" \t\r"};
    static const std::string ESCAPABLE{"\"\\$`"};
    const std::string entry {Utils::trim(line, BLANKS)};
    const size_t separator {entry.find('=')};

    if (separator == std::string::npos || separator == 0 || entry.front() == '#')
    {
        return false;
    }

    key = Utils::trim(entry.substr(0, separator), BLANKS);
    value = Utils::trim(entry.substr(separator + 1), BLANKS);

    const char quote {value.empty() ? '\0' : value.front()};

    if (quote == '"' || quote == '\'')
    {
        std::string unquoted;

        for (size_t i = 1; i < value.size(); ++i)
        {
            if (value[i] == quote)
            {
                // Anything after the closing quote, such as a comment, is ignored.
                value = Utils::trim(unquoted, BLANKS);
                return true;
            }

            if (quote == '"' && value[i] == '\\' && i + 1 < value.size() && ESCAPABLE.find(value[i + 1]) != std::string::npos)
            {
                ++i;
            }

            unquoted.push_back(value[i]);
        }
    }

    value = Utils::trim(value, BLANKS + '"');
    return true;
}

bool UnixOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    static const std::vector<std::pair<std::string, std::string>> KEY_MAPPING
    {
        {"NAME",             "os_name"},
        {"VERSION",          "os_version"},
        {"VERSION_ID",       "version_id"},
        {"ID",               "os_platform"},
        {"BUILD_ID",         "os_build"},
        {"VERSION_CODENAME", "os_codename"},
        {"RHEL_VERSION",     "rhel_version"}
    };
    std::map<std::string, std::string> fields;
    std::string line;
    std::string key;
    std::string value;
    bool ret {false};

    while (std::getline(in, line))
    {
        if (parseLine(line, key, value))
        {
            fields[key] = value;
        }
    }

    for (const auto& mapping : KEY_MAPPING)
    {
        const auto field {fields.find(mapping.first)};

        if (field != fields.end() && !output.contains(mapping.second))
        {
            output[mapping.second] = field->second;
            ret = true;
        }
    }

    if (ret)
    {
        if (output.find("os_version") != output.end())
        {
            findMajorMinorVersionInString(output["os_version"], output);

            // If VERSION doesn't have major.minor, try VERSION_ID as fallback
            if ((!output.contains("os_major") || !output.contains("os_minor")) && output.find("version_id") != output.end())
            {
                findMajorMinorVersionInString(output["version_id"], output);
            }
        }
        else if (output.find("version_id") != output.end())
        {
            // If VERSION is not found, use VERSION_ID as os_version
            output["os_version"] = output["version_id"];
            findMajorMinorVersionInString(output["os_version"], output);
        }

        // RHCOS up to OpenShift 4.19 reports the OpenShift release in VERSION/VERSION_ID; the RHEL base is only in RHEL_VERSION.
        if (output.contains("os_platform") && output.at("os_platform") == "rhcos" && output.contains("rhel_version"))
        {
            nlohmann::json rhelVersion;
            findMajorMinorVersionInString(output["rhel_version"], rhelVersion);

            if (rhelVersion.contains("os_major"))
            {
                output.erase("os_major");
                output.erase("os_minor");
                output.erase("os_patch");
                output["os_version"] = output["rhel_version"];
                output.update(rhelVersion);
            }
        }

        // Clean up temporary fields
        output.erase("version_id");
        output.erase("rhel_version");
    }

    return ret;
}

bool UbuntuOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    constexpr auto PATTERN_MATCH{R"([0-9].*\.[0-9]*)"};
    constexpr auto DISTRIB_FIELD{"DISTRIB_DESCRIPTION"};
    static const std::string CODENAME_FIELD{"DISTRIB_CODENAME"};
    static const std::regex pattern{PATTERN_MATCH};
    bool ret{false};
    std::string line;

    while (std::getline(in, line))
    {
        line = Utils::trim(line);
        std::string match;

        if (Utils::findRegexInString(line, match, pattern, 0, DISTRIB_FIELD))
        {
            output["os_version"] = match;
            findMajorMinorVersionInString(match, output);
            ret = true;
        }
        else if (Utils::startsWith(line, CODENAME_FIELD))
        {
            output["os_codename"] = Utils::trim(line.substr(CODENAME_FIELD.size()), " =");
            ret = true;
        }
    }

    output["os_name"] = "Ubuntu";
    output["os_platform"] = "ubuntu";
    return ret;
}

bool CentosOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    // Matches "major.minor[.patch]" optionally followed by " (Codename)", e.g.
    // "8.10 (Cerulean Leopard)" or "8.2.2004 (Core)".
    // The dot is required so CentOS Stream versions like "9" are not matched.
    constexpr auto PATTERN_MATCH{R"([0-9][0-9]*\.[0-9.]*(?:\s+\([^)]+\))?)"};

    if (!output.contains("os_name")) output["os_name"] = "Centos Linux";

    if (!output.contains("os_platform")) output["os_platform"] = "centos";

    return findVersionInStream(in, output, PATTERN_MATCH);
}

bool BSDOsParser::parseUname(const std::string& in, nlohmann::json& output)
{
    constexpr auto PATTERN_MATCH{R"([0-9].*\.[0-9]*)"};
    static const std::regex pattern{PATTERN_MATCH};
    std::string match;
    const auto ret {Utils::findRegexInString(in, match, pattern)};

    if (ret)
    {
        output["os_version"] = match;
        findMajorMinorVersionInString(match, output);
    }

    output["os_name"] = "BSD";
    output["os_platform"] = "bsd";
    return ret;
}

bool RedHatOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    static const std::string FIRST_DELIMITER{"release"};
    static const std::string SECOND_DELIMITER{"("};
    bool ret{false};
    std::string data;

    if (std::getline(in, data))
    {
        //format is: OSNAME release VERSION (CODENAME)
        auto pos{data.find(FIRST_DELIMITER)};

        if (pos != std::string::npos)
        {
            output["os_name"] = Utils::trim(data.substr(0, pos));
            data = data.substr(pos + FIRST_DELIMITER.size());
            pos = data.find(SECOND_DELIMITER);
            ret = true;
        }

        if (pos != std::string::npos)
        {
            const auto fullVersion{Utils::trim(data.substr(0, pos))};
            const auto versions{Utils::split(fullVersion, '.')};
            output["os_version"] = fullVersion;
            output["os_major"] = versions[0];

            if (versions.size() > 1)
            {
                output["os_minor"] = versions[1];
            }

            output["os_codename"] = Utils::trim(data.substr(pos), " ()");
        }

        output["os_platform"] = "rhel";

    }

    return ret;
}

bool DebianOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    constexpr auto PATTERN_MATCH{R"([0-9].*\.[0-9]*)"};
    output["os_name"] = "Debian GNU/Linux";
    output["os_platform"] = "debian";
    return findVersionInStream(in, output, PATTERN_MATCH);
}

bool ArchOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    constexpr auto PATTERN_MATCH{R"([0-9].*\.[0-9]*)"};
    output["os_name"] = "Arch Linux";
    output["os_platform"] = "arch";
    return findVersionInStream(in, output, PATTERN_MATCH);
}

bool SlackwareOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    constexpr auto PATTERN_MATCH{R"([0-9].*\.[0-9]*)"};
    output["os_name"] = "Slackware";
    output["os_platform"] = "slackware";
    return findVersionInStream(in, output, PATTERN_MATCH);
}

bool GentooOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    constexpr auto PATTERN_MATCH{R"([0-9].*\.[0-9]*)"};
    output["os_name"] = "Gentoo";
    output["os_platform"] = "gentoo";
    return findVersionInStream(in, output, PATTERN_MATCH);
}

bool SuSEOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    constexpr auto SEPARATOR{'='};
    static const std::vector<std::pair<std::string, std::string>> KEY_MAPPING
    {
        {"VERSION",          "os_version"},
        {"CODENAME",         "os_codename"},
    };
    output["os_name"] = "SuSE Linux";
    output["os_platform"] = "suse";
    const auto ret{ parseUnixFile(KEY_MAPPING, SEPARATOR, in, output) };

    if (ret)
    {
        findMajorMinorVersionInString(output["os_version"], output);
    }

    return ret;
}

bool FedoraOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    constexpr auto PATTERN_MATCH{R"([0-9]+\.*)"};
    output["os_name"] = "Fedora";
    output["os_platform"] = "fedora";
    const auto ret{ findVersionInStream(in, output, PATTERN_MATCH) };

    if (ret)
    {
        findMajorMinorVersionInString(output["os_version"], output);
    }

    return ret;
}

bool AlpineOsParser::parseFile(std::istream& in, nlohmann::json& output)
{
    constexpr auto PATTERN_MATCH{R"((?:[0-9]+\.)?(?:[0-9]+\.)?(?:[0-9]+))"};
    output["os_name"] = "Alpine Linux";
    output["os_platform"] = "alpine";
    return findVersionInStream(in, output, PATTERN_MATCH);
}

bool MacOsParser::parseSwVersion(const std::string& in, nlohmann::json& output)
{
    constexpr auto SEPARATOR{':'};
    static const std::vector<std::pair<std::string, std::string>> KEY_MAPPING
    {
        {"ProductVersion",  "os_version"},
        {"BuildVersion",    "os_build"},
    };
    output["os_platform"] = "darwin";
    std::stringstream data{in};
    const auto ret{ parseUnixFile(KEY_MAPPING, SEPARATOR, data, output) };

    if (ret)
    {
        findMajorMinorVersionInString(output["os_version"], output);
    }

    return ret;
}

bool MacOsParser::parseSystemProfiler(const std::string& in, nlohmann::json& output)
{
    constexpr auto SEPARATOR{':'};
    static const std::vector<std::pair<std::string, std::string>> KEY_MAPPING
    {
        {"System Version", "os_name"},
    };
    std::stringstream data{in};
    nlohmann::json info;
    auto ret{ parseUnixFile(KEY_MAPPING, SEPARATOR, data, info) };

    if (ret)
    {
        constexpr auto PATTERN_MATCH{R"(^([^\s]+) [^\s]+ [^\s]+$)"};
        static const std::regex pattern{PATTERN_MATCH};
        std::string match;

        if (Utils::findRegexInString(info["os_name"], match, pattern, 1))
        {
            output["os_name"] = std::move(match);
            // The whole line, e.g. "macOS 26.6.2 (25G83)": setOsFull() keeps it.
            output["os_full"] = Utils::trim(info["os_name"].get<std::string>());
        }
        else
        {
            ret = false;
        }
    }

    return ret;
}

bool MacOsParser::parseUname(const std::string& in, nlohmann::json& output)
{
    static const std::map<std::string, std::string> MAC_CODENAME_MAP
    {
        {"10", "Snow Leopard"},
        {"11", "Lion"},
        {"12", "Mountain Lion"},
        {"13", "Mavericks"},
        {"14", "Yosemite"},
        {"15", "El Capitan"},
        {"16", "Sierra"},
        {"17", "High Sierra"},
        {"18", "Mojave"},
        {"19", "Catalina"},
        {"20", "Big Sur"},
        {"21", "Monterey"},
        {"22", "Ventura"},
        {"23", "Sonoma"},
        {"24", "Sequoia"},
        {"25", "Tahoe"},
        {"27", "Golden Gate"},
    };
    constexpr auto PATTERN_MATCH{"[0-9]+"};
    static const std::regex pattern{PATTERN_MATCH};
    std::string match;
    const auto ret {Utils::findRegexInString(in, match, pattern, 0)};

    if (ret)
    {
        const auto it{MAC_CODENAME_MAP.find(match)};
        output["os_codename"] = it != MAC_CODENAME_MAP.end() ? it->second : "";
    }

    return ret;
}
