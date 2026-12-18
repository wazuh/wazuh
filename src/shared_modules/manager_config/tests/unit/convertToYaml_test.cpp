/*
 * Copyright (C) Wazuh Inc.
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#include <gtest/gtest.h>

#include <rapidjson/document.h>

#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "jsonToYaml.hpp"
#include "manager_config/manager_config.hpp"
#include "yamlToJson.hpp"
#include "yamlTwins.hpp"

namespace
{

    const std::filesystem::path VECTORS {MANAGER_CONFIG_TEST_VECTORS};

    const std::string KEY = "0123456789abcdef0123456789abcdef";

    std::string header(const std::string& source)
    {
        return "# Converted from " + source +
               " by wazuh-manager-conf migrate-to-yml.\n"
               "# Comments in the original file are not carried over.\n";
    }

    std::string slurp(const std::filesystem::path& file)
    {
        std::ifstream in(file, std::ios::binary);
        std::stringstream buffer;
        buffer << in.rdbuf();
        return buffer.str();
    }

    // The converter's input: XML, the previous version's language.
    manager_config::LoadOptions noFiles()
    {
        manager_config::LoadOptions options;
        options.checkFiles = false;
        options.format = manager_config::Format::Xml;
        return options;
    }

    rapidjson::Document json(const std::string& text)
    {
        rapidjson::Document doc;
        doc.Parse(text.c_str());
        EXPECT_FALSE(doc.HasParseError()) << text;
        return doc;
    }

    /// The YAML step's reading of `text`, which must succeed without problems.
    rapidjson::Document readBack(const std::string& text)
    {
        rapidjson::Document out;
        std::vector<manager_config::Error> problems;
        const auto error = manager_config::detail::yamlToJson(text, out, problems);
        EXPECT_FALSE(error.has_value()) << error->what() << "\n" << text;
        EXPECT_TRUE(problems.empty()) << text;
        return out;
    }

    std::string emit(const rapidjson::Value& root, const std::string& source = "s")
    {
        auto result = manager_config::detail::jsonToYaml(root, source);
        if (const auto* error = std::get_if<manager_config::Error>(&result))
        {
            ADD_FAILURE() << "unexpected error: " << error->what();
            return {};
        }
        return std::get<std::string>(result);
    }

    std::string convertOk(const std::string& xml, const std::string& source = "/etc/x.conf")
    {
        auto result = manager_config::convertToYaml(xml, source, noFiles());
        if (const auto* errors = std::get_if<std::vector<manager_config::Error>>(&result))
        {
            ADD_FAILURE() << "unexpected error: " << (errors->empty() ? "" : errors->front().what());
            return {};
        }
        return std::get<std::string>(result);
    }

    std::vector<manager_config::Error> convertKo(const std::string& xml)
    {
        auto result = manager_config::convertToYaml(xml, "/etc/x.conf", noFiles());
        if (std::holds_alternative<std::string>(result))
        {
            ADD_FAILURE() << "expected errors\n" << xml;
            return {};
        }
        return std::get<std::vector<manager_config::Error>>(result);
    }

    /// The converted text without its two header lines.
    std::string body(const std::string& yaml)
    {
        const auto first = yaml.find('\n');
        const auto second = first == std::string::npos ? first : yaml.find('\n', first + 1);
        return second == std::string::npos ? std::string {} : yaml.substr(second + 1);
    }

    std::string effective(const std::string& text, manager_config::Format format)
    {
        auto options = noFiles();
        options.format = format;
        auto result = manager_config::Document::parse(text, options);
        if (const auto* error = std::get_if<manager_config::Error>(&result))
        {
            ADD_FAILURE() << "unexpected error: " << error->what() << "\n" << text;
            return {};
        }
        return std::get<manager_config::Document>(result).documentJson();
    }

} // namespace

// ---------------------------------------------------------------------------------------------------
// The writer
// ---------------------------------------------------------------------------------------------------

TEST(JsonToYaml, ScalarsAndEmptyCollections)
{
    const auto doc = json(R"({"a":{},"b":[],"c":"","d":true,"e":-5,"f":{"g":["x","y"],"h":false}})");
    const auto yaml = emit(doc);
    EXPECT_EQ(yaml,
              header("s") + "a: {}\nb: []\nc: \"\"\nd: true\ne: -5\nf:\n  g:\n    - \"x\"\n    - \"y\"\n  h: false\n");
    EXPECT_EQ(manager_config::detail::firstDifference(doc, readBack(yaml)), std::nullopt);
}

TEST(JsonToYaml, EscapesKeepEveryCharacter)
{
    // Quote, backslash, tab, line feed, carriage return, DEL, a C0 control, a letter outside ASCII, and the
    // characters libyaml would read as line breaks (NEL, LS) or drop (the byte-order mark).
    const std::string value = "q\"b\\t\tn\nr\rdel\x7f"
                              "c\x01"
                              "\xc3\xa9"
                              "\xc2\x85"
                              "\xe2\x80\xa8"
                              "\xef\xbb\xbf";
    rapidjson::Document doc;
    doc.SetObject();
    doc.AddMember("s",
                  rapidjson::Value(value.c_str(), static_cast<rapidjson::SizeType>(value.size()), doc.GetAllocator()),
                  doc.GetAllocator());
    const auto yaml = emit(doc);
    EXPECT_EQ(body(yaml), "s: \"q\\\"b\\\\t\\tn\\nr\\rdel\\x7Fc\\x01\xc3\xa9\\x85\\u2028\\uFEFF\"\n");
    const auto reread = readBack(yaml);
    EXPECT_EQ(std::string(reread["s"].GetString(), reread["s"].GetStringLength()), value);
}

TEST(JsonToYaml, KeysThatAreNotPlainNamesAreQuoted)
{
    const auto doc = json(R"({"plain_key-1":1,"true":2,"Null":3,"1515":4,"a b":5,"x/y":6,"-dash":7})");
    const auto yaml = emit(doc);
    EXPECT_EQ(body(yaml),
              "plain_key-1: 1\n\"true\": 2\n\"Null\": 3\n\"1515\": 4\n\"a b\": 5\n\"x/y\": 6\n\"-dash\": 7\n");
    EXPECT_EQ(manager_config::detail::firstDifference(doc, readBack(yaml)), std::nullopt);
}

TEST(JsonToYaml, UnsupportedValuesAreRefused)
{
    const std::vector<std::pair<std::string, std::string>> cases {
        {R"({"a":1.5})", "/a"},
        {R"({"a":null})", "/a"},
        {R"({"a":[{}]})", "/a/0"},
        {R"({"a":{"b":["x",[1]]}})", "/a/b/1"},
        {R"([])", ""},
    };
    for (const auto& [text, pointer] : cases)
    {
        auto result = manager_config::detail::jsonToYaml(json(text), "s");
        ASSERT_TRUE(std::holds_alternative<manager_config::Error>(result)) << text;
        const auto& error = std::get<manager_config::Error>(result);
        EXPECT_EQ(error.pointer, pointer) << text;
        EXPECT_EQ(error.message.rfind("internal error: ", 0), 0u) << error.what();
        EXPECT_EQ(error.message.find("1.5"), std::string::npos) << error.what();
    }
    rapidjson::Document doc;
    doc.SetObject();
    doc.AddMember("a", rapidjson::Value("\xff", 1, doc.GetAllocator()), doc.GetAllocator());
    auto result = manager_config::detail::jsonToYaml(doc, "s");
    ASSERT_TRUE(std::holds_alternative<manager_config::Error>(result));
    EXPECT_EQ(std::get<manager_config::Error>(result).pointer, "/a");
    EXPECT_EQ(std::get<manager_config::Error>(result).message.rfind("the value is not valid UTF-8", 0), 0u);
}

TEST(JsonToYaml, HeaderNamesTheSourceSafely)
{
    const auto yaml = emit(json(R"({"k":"v"})"),
                           "/tmp/a\nb: 1\xe2\x80\xa8"
                           "c\xff");
    EXPECT_EQ(yaml.substr(0, yaml.find('\n')), "# Converted from /tmp/a?b: 1?c? by wazuh-manager-conf migrate-to-yml.");
    const auto reread = readBack(yaml);
    EXPECT_EQ(reread.MemberCount(), 1u);
    EXPECT_TRUE(reread.HasMember("k"));
}

TEST(JsonToYaml, FirstDifferenceFindsEachKind)
{
    struct Case
    {
        const char* a;
        const char* b;
        std::optional<std::string> expected;
    };
    const std::vector<Case> cases {
        {R"({"a":1,"b":[1,2]})", R"({"a":1,"b":[1,2]})", std::nullopt},
        {R"({"a":1,"b":2})", R"({"b":2,"a":1})", "/a"},
        {R"({"a":1})", R"({"a":"1"})", "/a"},
        {R"({"a":{"b":true}})", R"({"a":{"b":false}})", "/a/b"},
        {R"({"a":1})", R"({"a":1,"z":0})", "/z"},
        {R"({"a":1,"z":0})", R"({"a":1})", "/z"},
        {R"({"a":[1,2]})", R"({"a":[1]})", "/a/1"},
        {R"({"x/y~":1})", R"({"x/y~":2})", "/x~1y~0"},
    };
    for (const auto& [a, b, expected] : cases)
    {
        EXPECT_EQ(manager_config::detail::firstDifference(json(a), json(b)), expected) << a << " vs " << b;
    }
}

// ---------------------------------------------------------------------------------------------------
// The conversion
// ---------------------------------------------------------------------------------------------------

TEST(ConvertToYaml, MinimalFileExactText)
{
    EXPECT_EQ(convertOk(slurp(VECTORS / "valid" / "minimal-valid.conf")),
              header("/etc/x.conf") + "cluster:\n  key: \"" + KEY +
                  "\"\nindexer:\n  hosts:\n    - \"https://127.0.0.1:9200\"\n");
}

TEST(ConvertToYaml, EveryValidVectorRoundTrips)
{
    std::size_t vectors = 0;
    for (const auto& entry : std::filesystem::directory_iterator(VECTORS / "valid"))
    {
        ++vectors;
        auto result = manager_config::convertFileToYaml(entry.path(), noFiles());
        ASSERT_TRUE(std::holds_alternative<std::string>(result)) << entry.path().filename();
        const auto& yaml = std::get<std::string>(result);
        EXPECT_EQ(yaml.rfind(header(std::filesystem::absolute(entry.path()).lexically_normal().string()), 0), 0u)
            << yaml;
        EXPECT_EQ(effective(yaml, manager_config::Format::Yaml),
                  effective(slurp(entry.path()), manager_config::Format::Xml))
            << entry.path().filename();
    }
    EXPECT_GE(vectors, 9u);
}

TEST(ConvertToYaml, EveryTwinIsTheConverterOutput)
{
    for (const auto& [name, text] : yaml_twins::twins())
    {
        const auto expected = text.substr(text.find_first_not_of('\n'));
        EXPECT_EQ(body(convertOk(slurp(VECTORS / "valid" / (name + ".conf")))), expected) << name;
    }
}

TEST(ConvertToYaml, RiskyValuesAreQuoted)
{
    const auto yaml = convertOk(R"(<wazuh_config>
  <global><agents_disconnection_time>0030</agents_disconnection_time></global>
  <remote><https><bind_addr>::</bind_addr><ca></ca></https><agents></agents></remote>
  <cluster><name>no</name><key>01234567890123456789012345678901</key></cluster>
  <indexer><hosts><host>https://127.0.0.1:9200</host></hosts>
    <ssl><certificate_authorities></certificate_authorities></ssl></indexer>
</wazuh_config>)");
    EXPECT_EQ(body(yaml),
              "global:\n  agents_disconnection_time: \"0030\"\n"
              "remote:\n  https:\n    bind_addr: \"::\"\n    ca: \"\"\n  agents: {}\n"
              "cluster:\n  name: \"no\"\n  key: \"01234567890123456789012345678901\"\n"
              "indexer:\n  hosts:\n    - \"https://127.0.0.1:9200\"\n  ssl:\n    certificate_authorities: []\n");
    // The YAML loader accepts what the converter wrote.
    effective(yaml, manager_config::Format::Yaml);
}

TEST(ConvertToYaml, InvalidFileGivesEveryError)
{
    const std::vector<std::string> texts {
        "<wazuh_config>\n"
        "  <auth><port>1515</port><port>1516</port><use_password>true</use_password></auth>\n"
        "  <global><jsonout_output>yes</jsonout_output></global>\n"
        "  <cluster><node_type>master</node_type></cluster>\n"
        "  <indexer><hosts><host>https://127.0.0.1:9200</host></hosts></indexer>\n"
        "</wazuh_config>\n",
        slurp(VECTORS / "invalid" / "raw-ampersand.conf"),
    };
    for (const auto& text : texts)
    {
        const auto errors = convertKo(text);
        const auto expected = manager_config::validateAll(text, noFiles());
        ASSERT_EQ(errors.size(), expected.size()) << text;
        for (std::size_t i = 0; i < errors.size(); ++i)
        {
            EXPECT_EQ(errors[i].what(), expected[i].what());
        }
    }
    EXPECT_GE(convertKo(texts[0]).size(), 3u);
}

TEST(ConvertToYaml, NoValueInAnyError)
{
    const auto text = slurp(VECTORS / "invalid" / "cluster-key-length.conf");
    const auto start = text.find("<key>") + 5;
    const auto key = text.substr(start, text.find("</key>") - start);
    ASSERT_FALSE(key.empty());
    for (const auto& error : convertKo(text))
    {
        EXPECT_EQ(error.what().find(key), std::string::npos) << error.what();
    }
    auto missing = manager_config::convertFileToYaml(VECTORS / "valid" / "no-such-file.conf", noFiles());
    ASSERT_TRUE(std::holds_alternative<std::vector<manager_config::Error>>(missing));
    EXPECT_NE(std::get<std::vector<manager_config::Error>>(missing).front().message.find("not found"),
              std::string::npos);
}

TEST(ConvertToYaml, ValueNotInUtf8IsAProblemOfTheFile)
{
    // A Latin-1 byte passes the XML reader and the schema, but YAML text is UTF-8: the file must be re-encoded.
    const auto errors = convertKo("<wazuh_config><cluster><key>" + KEY +
                                  "</key><name>caf\xe9</name></cluster>"
                                  "<indexer><hosts><host>https://127.0.0.1:9200</host></hosts></indexer>"
                                  "</wazuh_config>");
    ASSERT_EQ(errors.size(), 1u);
    EXPECT_EQ(errors.front().pointer, "/cluster/name");
    EXPECT_EQ(errors.front().message,
              "the value is not valid UTF-8, which YAML cannot carry: re-encode the file as UTF-8");
}

TEST(ConvertToYaml, FormatOptionIsIgnored)
{
    auto options = noFiles();
    options.format = manager_config::Format::Yaml;
    auto result = manager_config::convertToYaml(slurp(VECTORS / "valid" / "minimal-valid.conf"), "x", options);
    ASSERT_TRUE(std::holds_alternative<std::string>(result));
    EXPECT_NE(std::get<std::string>(result).find("cluster:\n"), std::string::npos);
}
