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
#include <sstream>
#include <string>
#include <vector>

#include "manager_config/manager_config.hpp"
#include "yamlToJson.hpp"
#include "yamlTwins.hpp"

namespace
{

    const std::filesystem::path VECTORS {MANAGER_CONFIG_TEST_VECTORS};

    const std::string KEY = "\"0123456789abcdef0123456789abcdef\"";
    const std::string CLUSTER = "cluster:\n  key: " + KEY + "\n";
    const std::string INDEXER = "indexer:\n  hosts:\n    - \"https://127.0.0.1:9200\"\n";

    std::string slurp(const std::filesystem::path& file)
    {
        std::ifstream in(file, std::ios::binary);
        std::stringstream buffer;
        buffer << in.rdbuf();
        return buffer.str();
    }

    manager_config::LoadOptions yaml()
    {
        manager_config::LoadOptions options;
        options.checkFiles = false;
        options.format = manager_config::Format::Yaml;
        return options;
    }

    manager_config::Document parseOk(const std::string& text)
    {
        auto result = manager_config::Document::parse(text, yaml());
        if (auto* error = std::get_if<manager_config::Error>(&result))
        {
            ADD_FAILURE() << "unexpected error: " << error->what() << "\n" << text;
        }
        return std::move(std::get<manager_config::Document>(result));
    }

    manager_config::Error parseKo(const std::string& text)
    {
        auto result = manager_config::Document::parse(text, yaml());
        if (std::holds_alternative<manager_config::Document>(result))
        {
            ADD_FAILURE() << "expected an error\n" << text;
            return {};
        }
        return std::get<manager_config::Error>(result);
    }

    rapidjson::Document json(const std::string& text)
    {
        rapidjson::Document doc;
        doc.Parse(text.c_str());
        EXPECT_FALSE(doc.HasParseError()) << text;
        return doc;
    }

    /// The raw document the YAML step builds, before the schema sees it.
    rapidjson::Document converted(const std::string& text)
    {
        rapidjson::Document out;
        std::vector<manager_config::Error> problems;
        const auto error = manager_config::detail::yamlToJson(text, out, problems);
        EXPECT_FALSE(error.has_value()) << error->what();
        EXPECT_TRUE(problems.empty());
        return out;
    }

    bool isDocumentLevel(const manager_config::Error& error)
    {
        return error.pointer.empty() && error.message.rfind("invalid YAML: line ", 0) == 0 &&
               error.message.find(", column ") != std::string::npos;
    }

    /// `keys` mappings nested one inside the other under the root, so `keys + 1` collections are open at the leaf.
    std::string nested(int keys)
    {
        std::string text;
        for (int i = 0; i < keys; ++i)
        {
            text += std::string(2 * static_cast<std::size_t>(i), ' ') + "k" + std::to_string(i) + ":\n";
        }
        return text + std::string(2 * static_cast<std::size_t>(keys), ' ') + "leaf: 1\n";
    }

    /// A text the YAML loader rejects: the pointer of its first error, and a word that error's message contains.
    /// An empty word stands for a document-level rejection ("invalid YAML: line L, column C: ...").
    struct Rejected
    {
        std::string name;
        std::string text;
        std::string pointer;
        std::string keyword;
    };

    std::vector<Rejected> rejected()
    {
        const std::string base = CLUSTER + INDEXER;
        return {
            // Document-level rejections.
            {"anchor", CLUSTER + "indexer: &idx\n  hosts:\n    - \"https://127.0.0.1:9200\"\n", "", ""},
            {"alias", base + "auth:\n  port: *p\n", "", ""},
            {"merge key", base + "auth:\n  <<: {port: 1515}\n", "", ""},
            {"explicit tag", "cluster:\n  key: !!str 0123456789abcdef0123456789abcdef\n" + INDEXER, "", ""},
            {"non-specific tag", "cluster:\n  key: ! 0123456789abcdef0123456789abcdef\n" + INDEXER, "", ""},
            {"YAML 1.1 directive", "%YAML 1.1\n---\n" + base, "", ""},
            {"TAG directive", "%TAG !w! tag:wazuh.com,2026:\n---\n" + base, "", ""},
            {"two documents", base + "---\n" + base, "", ""},
            {"nested too deep", nested(manager_config::detail::MAX_YAML_DEPTH) + base, "", ""},
            {"plain IPv6", base + "remote:\n  https:\n    bind_addr: ::\n", "", ""},
            {"bad indentation", base + "auth:\n  port: 1515\n    disabled: false\n", "", ""},
            // Element-level problems: the pointer of the duplicate, or of the mapping that holds the bad key.
            {"duplicate key",
             "cluster:\n  name: \"a\"\n  key: " + KEY + "\n  name: \"b\"\n" + INDEXER,
             "/cluster/name",
             "duplicate key"},
            {"integer key", base + "auth:\n  1515: true\n", "/auth", "not a string"},
            {"sequence key", base + "auth:\n  ? [port]\n  : 1515\n", "/auth", "must be a string"},
            // YAML 1.2 core typing, judged by the unchanged schema.
            {"yes is a string", base + "auth:\n  use_password: yes\n", "/auth/use_password", "type"},
            {"unquoted digit key",
             "cluster:\n  key: 01234567890123456789012345678901\n" + INDEXER,
             "/cluster/key",
             "type"},
            {"integer name", "cluster:\n  name: 123\n  key: " + KEY + "\n" + INDEXER, "/cluster/name", "type"},
            {"empty value", base + "remote:\n  https:\n    ca:\n", "/remote/https/ca", "type"},
            {"enum case kept",
             "cluster:\n  node_type: Master\n  key: " + KEY + "\n" + INDEXER,
             "/cluster/node_type",
             "enum"},
            {"empty file", "", "", "required"},
            {"comment only", "# nothing configured\n", "", "required"},
            {"root sequence", "- cluster\n- indexer\n", "", "type"},
        };
    }

} // namespace

// ---------------------------------------------------------------------------------------------------
// Vectors
// ---------------------------------------------------------------------------------------------------

TEST(YamlLoad, EveryTwinMatchesItsXmlVector)
{
    for (const auto& [name, text] : yaml_twins::twins())
    {
        manager_config::LoadOptions xml;
        xml.checkFiles = false;
        xml.format = manager_config::Format::Xml;
        auto fromXml = manager_config::Document::parse(slurp(VECTORS / "valid" / (name + ".conf")), xml);
        ASSERT_TRUE(std::holds_alternative<manager_config::Document>(fromXml)) << name;
        const auto fromYaml = parseOk(text);
        EXPECT_EQ(fromYaml.documentJson(), std::get<manager_config::Document>(fromXml).documentJson()) << name;
    }
}

TEST(YamlLoad, EveryRejectedTextFailsAsExpected)
{
    for (const auto& [name, text, pointer, keyword] : rejected())
    {
        const auto error = parseKo(text);
        EXPECT_EQ(error.pointer, pointer) << name << ": " << error.what();
        if (keyword.empty())
        {
            EXPECT_TRUE(isDocumentLevel(error)) << name << ": " << error.what();
        }
        else
        {
            EXPECT_NE(error.message.find(keyword), std::string::npos) << name << ": " << error.what();
        }
    }
}

TEST(YamlLoad, ValidateAllAgreesWithTheLoader)
{
    std::vector<std::pair<std::string, std::string>> texts;
    for (const auto& twin : yaml_twins::twins())
    {
        texts.emplace_back(twin.name, twin.text);
    }
    for (const auto& text : rejected())
    {
        texts.emplace_back(text.name, text.text);
    }
    for (const auto& [name, text] : texts)
    {
        const auto all = manager_config::validateAll(text, yaml());
        auto result = manager_config::Document::parse(text, yaml());
        if (auto* error = std::get_if<manager_config::Error>(&result))
        {
            ASSERT_FALSE(all.empty()) << name;
            EXPECT_EQ(all.front().what(), error->what()) << name;
        }
        else
        {
            EXPECT_TRUE(all.empty()) << name << ": " << all.front().what();
        }
    }
}

TEST(YamlLoad, YamlIsTheDefault)
{
    manager_config::LoadOptions defaults;
    defaults.checkFiles = false;
    EXPECT_TRUE(
        std::holds_alternative<manager_config::Document>(manager_config::Document::parse(CLUSTER + INDEXER, defaults)));
    // The previous version's XML is not a configuration in YAML: it fails on the whole document.
    const auto result = manager_config::Document::parse(slurp(VECTORS / "valid" / "minimal-valid.conf"), defaults);
    ASSERT_TRUE(std::holds_alternative<manager_config::Error>(result));
    EXPECT_EQ(std::get<manager_config::Error>(result).pointer, "");
}

// ---------------------------------------------------------------------------------------------------
// Typing: the YAML 1.2 core schema, judged by the unchanged JSON Schema
// ---------------------------------------------------------------------------------------------------

TEST(YamlTyping, OnlyCoreBooleans)
{
    for (const char* spelling : {"true", "True", "TRUE"})
    {
        const auto doc = parseOk(CLUSTER + INDEXER + "auth:\n  use_password: " + spelling + "\n");
        EXPECT_TRUE(json(doc.sectionJson("auth"))["use_password"].GetBool()) << spelling;
    }
    const auto error = parseKo(CLUSTER + INDEXER + "auth:\n  use_password: yes\n");
    EXPECT_EQ(error.pointer, "/auth/use_password");
    EXPECT_NE(error.message.find("booleans are true/false"), std::string::npos) << error.what();
    EXPECT_EQ(error.message.find("yes/no"), std::string::npos) << error.what();
}

TEST(YamlTyping, NamesFollowCoreRules)
{
    const auto name = [](const std::string& value)
    {
        return "cluster:\n  name: " + value + "\n  key: \"0123456789abcdef0123456789abcdef\"\n" + INDEXER;
    };
    EXPECT_EQ(std::string {json(parseOk(name("no")).sectionJson("cluster"))["name"].GetString()}, "no");
    EXPECT_EQ(parseKo(name("123")).pointer, "/cluster/name");
    EXPECT_EQ(std::string {json(parseOk(name("\"123\"")).sectionJson("cluster"))["name"].GetString()}, "123");
}

TEST(YamlTyping, KeyOfDigitsMustBeQuoted)
{
    const std::string digits = "01234567890123456789012345678901";
    const auto error = parseKo("cluster:\n  key: " + digits + "\n" + INDEXER);
    EXPECT_EQ(error.pointer, "/cluster/key");
    EXPECT_NE(error.message.find("type"), std::string::npos) << error.what();
    const auto doc = parseOk("cluster:\n  key: \"" + digits + "\"\n" + INDEXER);
    EXPECT_EQ(std::string {json(doc.sectionJson("cluster"))["key"].GetString()}, digits);
}

TEST(YamlTyping, LeadingZerosAndRadix)
{
    const auto doc = converted("a: 0030\nb: '0030'\nc: 0o17\nd: 0x1F\ne: +5\nf: -0\ng: 1.5\nh: 1e3\n");
    EXPECT_EQ(doc["a"].GetInt64(), 30);
    EXPECT_EQ(std::string {doc["b"].GetString()}, "0030");
    EXPECT_EQ(doc["c"].GetInt64(), 15);
    EXPECT_EQ(doc["d"].GetInt64(), 31);
    EXPECT_EQ(doc["e"].GetInt64(), 5);
    EXPECT_EQ(doc["f"].GetInt64(), 0);
    EXPECT_DOUBLE_EQ(doc["g"].GetDouble(), 1.5);
    EXPECT_DOUBLE_EQ(doc["h"].GetDouble(), 1000.0);
    // A quoted duration with leading zeros is a string the duration pattern accepts.
    const auto quoted = parseOk(CLUSTER + INDEXER + "global:\n  agents_disconnection_time: \"0030\"\n");
    EXPECT_EQ(std::string {json(quoted.sectionJson("global"))["agents_disconnection_time"].GetString()}, "0030");
}

TEST(YamlTyping, NullAndNonFiniteValues)
{
    const auto empty = parseKo(CLUSTER + INDEXER + "remote:\n  https:\n    ca:\n");
    EXPECT_EQ(empty.pointer, "/remote/https/ca");
    EXPECT_NE(empty.message.find("empty value"), std::string::npos) << empty.what();
    for (const char* value : {".inf", "-.inf", ".nan"})
    {
        const auto error = parseKo(CLUSTER + INDEXER + "auth:\n  port: " + value + "\n");
        EXPECT_EQ(error.pointer, "/auth/port") << value;
        EXPECT_NE(error.what().find("type"), std::string::npos) << value << ": " << error.what();
    }
    const auto doc = converted("a: ~\nb: null\nc:\nd: \"\"\n");
    EXPECT_TRUE(doc["a"].IsNull());
    EXPECT_TRUE(doc["b"].IsNull());
    EXPECT_TRUE(doc["c"].IsNull());
    EXPECT_EQ(std::string {doc["d"].GetString()}, "");
}

TEST(YamlTyping, Ipv6NeedsQuoting)
{
    const auto doc = parseOk(CLUSTER + INDEXER + "remote:\n  https:\n    bind_addr: \"::\"\n");
    EXPECT_EQ(std::string {json(doc.sectionJson("remote"))["https"]["bind_addr"].GetString()}, "::");
    const auto error = parseKo(CLUSTER + INDEXER + "remote:\n  https:\n    bind_addr: ::\n");
    EXPECT_TRUE(isDocumentLevel(error)) << error.what();
    EXPECT_NE(error.message.find("line 8,"), std::string::npos) << error.what();
}

// ---------------------------------------------------------------------------------------------------
// Rules of the file
// ---------------------------------------------------------------------------------------------------

TEST(YamlRules, DocumentLevelRejections)
{
    const std::string base = CLUSTER + INDEXER;
    const std::vector<std::pair<std::string, std::string>> cases {
        {"anchor", base + "auth: &a\n  port: 1515\n"},
        {"alias", base + "auth:\n  port: *p\n"},
        {"merge key with an alias", base + "auth:\n  <<: *p\n"},
        {"merge key with a mapping", base + "auth:\n  <<: {port: 1515}\n"},
        {"core tag", base + "auth:\n  port: !!int 1515\n"},
        {"non-specific tag", base + "auth:\n  port: ! 1515\n"},
        {"tag on a mapping", base + "auth: !!map\n  port: 1515\n"},
        {"YAML 1.1 directive", "%YAML 1.1\n---\n" + base},
        {"TAG directive", "%TAG !w! tag:wazuh.com,2026:\n---\n" + base},
        {"two documents", base + "---\n" + base},
        {"seventeen levels", nested(manager_config::detail::MAX_YAML_DEPTH) + base},
        {"syntax error", base + "auth: [1, 2\n"},
        {"invalid UTF-8", base + "auth:\n  ciphers: \"\xc3\x28\"\n"},
        {"control character",
         base + "auth:\n  ciphers: a\x01"
                "b\n"},
        {"UTF-16 text",
         std::string("\xff\xfe"
                     "c\0l\0",
                     6)},
    };
    for (const auto& [name, text] : cases)
    {
        const auto error = parseKo(text);
        EXPECT_TRUE(isDocumentLevel(error)) << name << ": " << error.what();
        EXPECT_EQ(manager_config::validateAll(text, yaml()).size(), 1u) << name;
    }
    std::string big = base + "# ";
    big.append(manager_config::detail::MAX_YAML_BYTES, 'x');
    const auto size = parseKo(big);
    EXPECT_TRUE(size.pointer.empty());
    EXPECT_NE(size.message.find("larger than"), std::string::npos) << size.what();
}

TEST(YamlRules, AcceptedForms)
{
    const std::string base = CLUSTER + INDEXER;
    // Sixteen levels pass the YAML step; the schema then rejects the unknown option, by its pointer.
    EXPECT_EQ(parseKo(nested(manager_config::detail::MAX_YAML_DEPTH - 1) + base).pointer, "/k0");
    parseOk("%YAML 1.2\n---\n" + base);
    parseOk("---\n" + base + "...\n");
    parseOk(CLUSTER + "indexer:\n  hosts: [https://127.0.0.1:9200]\n");
    parseOk("cluster: {key: \"0123456789abcdef0123456789abcdef\"}\n" + INDEXER);
    parseOk("cluster:\r\n  key: \"0123456789abcdef0123456789abcdef\"\r\nindexer:\r\n  hosts:\r\n    - "
            "\"https://127.0.0.1:9200\"\r\n");
    parseOk("\xef\xbb\xbf" + base);
    parseOk("# comment\n" + CLUSTER + "# another\n" + INDEXER + "# trailing\n");
}

TEST(YamlRules, DuplicateKeyIsElementLevel)
{
    const std::string text = "cluster:\n  name: \"a\"\n  key: \"0123456789abcdef0123456789abcdef\"\n  name: \"b\"\n" +
                             INDEXER + "auth:\n  port: 99999\n";
    const auto error = parseKo(text);
    EXPECT_EQ(error.pointer, "/cluster/name");
    EXPECT_NE(error.message.find("lines 2 and 4"), std::string::npos) << error.what();
    const auto all = manager_config::validateAll(text, yaml());
    ASSERT_EQ(all.size(), 2u);
    EXPECT_EQ(all[0].pointer, "/cluster/name");
    EXPECT_EQ(all[1].pointer, "/auth/port");
    // The first occurrence is the one kept.
    rapidjson::Document out;
    std::vector<manager_config::Error> problems;
    ASSERT_FALSE(manager_config::detail::yamlToJson(text, out, problems).has_value());
    EXPECT_EQ(std::string {out["cluster"]["name"].GetString()}, "a");
}

TEST(YamlRules, NonStringKeysAreElementLevel)
{
    for (const char* key : {"1515", "true", "~", "null", "1.5"})
    {
        const auto error = parseKo(CLUSTER + INDEXER + "auth:\n  " + key + ": 1\n");
        EXPECT_EQ(error.pointer, "/auth") << key;
        EXPECT_NE(error.message.find("not a string"), std::string::npos) << key << ": " << error.what();
    }
    for (const char* key : {"? [port]\n  : 1", "? {port: 1}\n  : 1"})
    {
        const auto error = parseKo(CLUSTER + INDEXER + "auth:\n  " + key + "\n");
        EXPECT_EQ(error.pointer, "/auth") << key;
        EXPECT_NE(error.message.find("must be a string"), std::string::npos) << key << ": " << error.what();
    }
    // A quoted key is a string: an unknown option for the schema, pointed at by name.
    EXPECT_EQ(parseKo(CLUSTER + INDEXER + "auth:\n  \"1515\": 1\n").pointer, "/auth/1515");
    // The bad pair is left out, so the rest of the mapping is still converted.
    rapidjson::Document out;
    std::vector<manager_config::Error> problems;
    ASSERT_FALSE(manager_config::detail::yamlToJson("auth:\n  1: x\n  port: 1515\n", out, problems).has_value());
    ASSERT_EQ(problems.size(), 1u);
    EXPECT_EQ(out["auth"].MemberCount(), 1u);
    EXPECT_EQ(out["auth"]["port"].GetInt64(), 1515);
}

TEST(YamlRules, KeyLongerThanTheLimitIsDocumentLevel)
{
    const std::string base = CLUSTER + INDEXER;
    const std::string atLimit(manager_config::detail::MAX_YAML_KEY_BYTES, 'k');
    // At the limit the key is read: the schema then refuses the unknown option, by its pointer.
    EXPECT_EQ(parseKo(base + "auth:\n  " + atLimit + ": 1\n").pointer, "/auth/" + atLimit);
    std::string multibyte;
    while (multibyte.size() <= manager_config::detail::MAX_YAML_KEY_BYTES)
    {
        multibyte += "\xe2\x82\xac"; // the limit counts bytes, not characters
    }
    const std::vector<std::pair<std::string, std::string>> cases {
        {"plain key", base + "auth:\n  " + atLimit + "k: 1\n"},
        {"quoted key", base + "auth:\n  \"" + atLimit + "k\": 1\n"},
        {"multi-byte key", base + "auth:\n  " + multibyte + ": 1\n"},
        {"explicit key", base + "auth:\n  ? " + atLimit + "k\n  : 1\n"},
        {"inside a key that is not a string", base + "auth:\n  [x]: {" + atLimit + "k: 1}\n"},
    };
    for (const auto& [name, text] : cases)
    {
        const auto error = parseKo(text);
        EXPECT_TRUE(isDocumentLevel(error)) << name << ": " << error.what();
        EXPECT_NE(error.message.find("key longer than 256 bytes"), std::string::npos) << name << ": " << error.what();
        EXPECT_EQ(manager_config::validateAll(text, yaml()).size(), 1u) << name;
    }
}

TEST(YamlRules, ProblemsPastTheLimitAreCounted)
{
    const auto keys = [](std::size_t count)
    {
        std::string text = "{";
        for (std::size_t i = 1; i <= count; ++i)
        {
            text += std::to_string(i) + (i < count ? ", " : "}\n");
        }
        return text;
    };
    const std::size_t limit = manager_config::detail::MAX_YAML_PROBLEMS;

    // Every key that is not a string is a problem: the first ones are kept, the rest counted in one more entry.
    rapidjson::Document out;
    std::vector<manager_config::Error> problems;
    ASSERT_FALSE(manager_config::detail::yamlToJson("auth: " + keys(limit + 50), out, problems).has_value());
    ASSERT_EQ(problems.size(), limit + 1);
    EXPECT_EQ(problems[limit - 1].pointer, "/auth");
    EXPECT_NE(problems[limit - 1].message.find("key '100' is not a string"), std::string::npos)
        << problems[limit - 1].message;
    EXPECT_EQ(problems[limit].pointer, "");
    EXPECT_EQ(problems[limit].message, "50 more problems in the YAML text are not listed");

    // Exactly the limit: no closing entry.
    problems.clear();
    ASSERT_FALSE(manager_config::detail::yamlToJson("auth: " + keys(limit), out, problems).has_value());
    EXPECT_EQ(problems.size(), limit);

    // What is wrong inside a node left out of the document is neither kept nor counted.
    problems.clear();
    ASSERT_FALSE(manager_config::detail::yamlToJson("auth:\n  [x]: " + keys(limit + 50), out, problems).has_value());
    ASSERT_EQ(problems.size(), 1u);
    EXPECT_NE(problems[0].message.find("must be a string"), std::string::npos) << problems[0].message;

    // The deepest pointers the limits allow, under every problem: still the first ones and a count.
    std::string deep = "cluster:\n";
    for (int level = 0; level < manager_config::detail::MAX_YAML_DEPTH - 3; ++level)
    {
        deep += std::string((level + 1) * 2, ' ') +
                std::string(manager_config::detail::MAX_YAML_KEY_BYTES, static_cast<char>('a' + level)) + ":\n";
    }
    deep += std::string((manager_config::detail::MAX_YAML_DEPTH - 2) * 2, ' ') + "x: " + keys(10000);
    problems.clear();
    ASSERT_FALSE(manager_config::detail::yamlToJson(deep, out, problems).has_value());
    ASSERT_EQ(problems.size(), limit + 1);
    EXPECT_EQ(problems[limit].message, "9900 more problems in the YAML text are not listed");

    // validateAll() reports the same entries, then the schema's.
    const auto all = manager_config::validateAll(CLUSTER + INDEXER + "auth: " + keys(limit + 50), yaml());
    ASSERT_EQ(all.size(), limit + 1);
    EXPECT_EQ(all[limit].pointer, "");
    EXPECT_EQ(all[limit].message, "50 more problems in the YAML text are not listed");
}

TEST(YamlRules, NulIsRefusedInValuesAndKeys)
{
    // Every escape that yields U+0000; the consumers read values as C strings and would see only "a".
    for (const char* escape : {"\\0", "\\x00", "\\u0000"})
    {
        const auto error = parseKo(CLUSTER + INDEXER + "auth:\n  ssl_manager_cert: \"a" + escape + "b\"\n");
        EXPECT_EQ(error.pointer, "/auth/ssl_manager_cert") << escape;
        EXPECT_NE(error.message.find("NUL character (line 7)"), std::string::npos) << escape << ": " << error.what();
    }
    const auto error = parseKo(CLUSTER + INDEXER + "auth:\n  \"po\\0rt\": 1515\n");
    EXPECT_EQ(error.pointer, "/auth");
    EXPECT_NE(error.message.find("key may not contain the NUL character"), std::string::npos) << error.what();
    // Other control characters are values like any other: the schema judges them.
    rapidjson::Document out;
    std::vector<manager_config::Error> problems;
    ASSERT_FALSE(manager_config::detail::yamlToJson("auth:\n  ciphers: \"a\\x01b\"\n", out, problems).has_value());
    EXPECT_TRUE(problems.empty());
    EXPECT_EQ(std::string(out["auth"]["ciphers"].GetString()),
              "a\x01"
              "b");
}

TEST(YamlRules, EmptyAndCommentOnlyFiles)
{
    for (const char* text : {"", "# nothing\n", "\n\n"})
    {
        const auto error = parseKo(text);
        EXPECT_TRUE(error.pointer.empty()) << error.what();
        EXPECT_NE(error.message.find("required"), std::string::npos) << error.what();
    }
    // A view with no data at all is the empty text too, for every entry point.
    const std::string_view none;
    const auto error = std::get<manager_config::Error>(manager_config::Document::parse(none, yaml()));
    EXPECT_NE(error.message.find("required"), std::string::npos) << error.what();
    EXPECT_FALSE(manager_config::validateAll(none, yaml()).empty());
    const auto ranges = manager_config::yamlValueRanges(none, {"/cluster/key"});
    ASSERT_TRUE(std::holds_alternative<std::vector<manager_config::ValueRange>>(ranges));
    EXPECT_TRUE(std::get<std::vector<manager_config::ValueRange>>(ranges).empty());
}

TEST(YamlRules, RootMustBeAMapping)
{
    for (const char* text : {"- cluster\n", "just text\n", "---\n", "42\n"})
    {
        const auto error = parseKo(text);
        EXPECT_TRUE(error.pointer.empty()) << text << ": " << error.what();
        EXPECT_NE(error.message.find("type"), std::string::npos) << text << ": " << error.what();
    }
}

TEST(YamlRules, SchemaErrorsInFileOrder)
{
    // The schema declares `remote` before `auth`; written the other way round, the errors follow the file.
    const auto all = manager_config::validateAll(
        "auth:\n  port: 99999\n" + CLUSTER + INDEXER + "remote:\n  https:\n    port: 0\n", yaml());
    ASSERT_EQ(all.size(), 2u);
    EXPECT_EQ(all[0].pointer, "/auth/port");
    EXPECT_EQ(all[1].pointer, "/remote/https/port");
}
