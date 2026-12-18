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
#include <rapidjson/pointer.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include "manager_config/manager_config.hpp"
#include "manager_config/manager_config_c.h"
#include "semantics.hpp"
#include "systemCaBundle.hpp"
#include "xmlToJson.hpp"
#include "yamlTwins.hpp"

namespace
{

    const std::filesystem::path VECTORS {MANAGER_CONFIG_TEST_VECTORS};

    std::string slurp(const std::filesystem::path& file)
    {
        std::ifstream in(file);
        std::stringstream buffer;
        buffer << in.rdbuf();
        return buffer.str();
    }

    // The vectors and the texts of this file are XML, the previous version's language.
    manager_config::LoadOptions noFiles()
    {
        manager_config::LoadOptions options;
        options.checkFiles = false;
        options.format = manager_config::Format::Xml;
        return options;
    }

    manager_config::Document parseOk(const std::string& xml)
    {
        auto result = manager_config::Document::parse(xml, noFiles());
        if (auto* error = std::get_if<manager_config::Error>(&result))
        {
            ADD_FAILURE() << "unexpected error: " << error->what();
        }
        return std::move(std::get<manager_config::Document>(result));
    }

    manager_config::Error parseKo(const std::string& xml)
    {
        auto result = manager_config::Document::parse(xml, noFiles());
        if (std::holds_alternative<manager_config::Document>(result))
        {
            ADD_FAILURE() << "expected an error";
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

    // The two schema-mandatory sections, spelled out once for tests that only care about some other part
    // of the document.
    const char* const CLUSTER_SECTION = "<cluster><key>0123456789abcdef0123456789abcdef</key></cluster>";
    const char* const INDEXER_SECTION = "<indexer><hosts><host>https://127.0.0.1:9200</host></hosts></indexer>";

    std::string wrap(const std::string& body)
    {
        return "<wazuh_config>" + body + CLUSTER_SECTION + INDEXER_SECTION + "</wazuh_config>";
    }

    /// The five checked certificate/key options, spelled out under `dir`. The defaults are absolute
    /// (/etc/wazuh-manager/certs/...), so a file-checking test that relied on them would look at the build
    /// host's real configuration directory.
    std::string certificates(const std::string& dir,
                             const std::string& certificate = "remoted.pem",
                             const std::string& caCertificate = "root-ca.pem")
    {
        return "<remote><https><certificate>" + dir + "/" + certificate + "</certificate><key>" + dir +
               "/remoted-key.pem</key><ca_certificate>" + dir + "/" + caCertificate +
               "</ca_certificate></https></remote><auth><ssl_manager_cert>" + dir +
               "/remoted.pem</ssl_manager_cert><ssl_manager_key>" + dir + "/remoted-key.pem</ssl_manager_key></auth>";
    }

} // namespace

// ---------------------------------------------------------------------------------------------------
// Load / defaults
// ---------------------------------------------------------------------------------------------------

TEST(Load, EffectiveDefaultsFromMinimalDocument)
{
    const auto doc = parseOk(slurp(VECTORS / "valid" / "minimal-valid.conf"));
    const auto effective = json(doc.documentJson());
    for (const char* section : {"global",
                                "logging",
                                "remote",
                                "auth",
                                "wdb",
                                "vulnerability-detection",
                                "indexer",
                                "task-manager",
                                "cluster"})
    {
        EXPECT_TRUE(effective.HasMember(section)) << section;
    }
    EXPECT_STREQ(rapidjson::Pointer("/global/agents_disconnection_time").Get(effective)->GetString(), "15m");
    EXPECT_EQ(rapidjson::Pointer("/global/agents_disconnection_alert_time").Get(effective), nullptr);
    EXPECT_STREQ(rapidjson::Pointer("/logging/log_format/0").Get(effective)->GetString(), "plain");
    // absent legacy block = disabled listener, but every option still has a value
    EXPECT_FALSE(rapidjson::Pointer("/remote/legacy/enabled").Get(effective)->GetBool());
    EXPECT_EQ(rapidjson::Pointer("/remote/legacy/port").Get(effective)->GetInt(), 1514);
    EXPECT_EQ(rapidjson::Pointer("/remote/https/port").Get(effective)->GetInt(), 1517);
    EXPECT_STREQ(rapidjson::Pointer("/remote/https/global_prefix").Get(effective)->GetString(), "/wazuh-manager/");
    EXPECT_STREQ(rapidjson::Pointer("/remote/https/ca_certificate").Get(effective)->GetString(),
                 "/etc/wazuh-manager/certs/root-ca.pem");
    EXPECT_STREQ(rapidjson::Pointer("/remote/https/certificate").Get(effective)->GetString(),
                 "/etc/wazuh-manager/certs/remoted.pem");
    EXPECT_STREQ(rapidjson::Pointer("/remote/https/key").Get(effective)->GetString(),
                 "/etc/wazuh-manager/certs/remoted-key.pem");
    EXPECT_STREQ(rapidjson::Pointer("/auth/ssl_manager_cert").Get(effective)->GetString(),
                 "/etc/wazuh-manager/certs/remoted.pem");
    EXPECT_STREQ(rapidjson::Pointer("/auth/ssl_manager_key").Get(effective)->GetString(),
                 "/etc/wazuh-manager/certs/remoted-key.pem");
    EXPECT_EQ(rapidjson::Pointer("/remote/https/verification_mode").Get(effective), nullptr) << "no default: absent";
    // The rate limits are NOT written into the shipped file, but they do have defaults: an absent
    // option must arrive at remoted as a real value, never as "unlimited".
    EXPECT_EQ(rapidjson::Pointer("/remote/https/enroll_rate_limit").Get(effective)->GetInt(), 100);
    EXPECT_EQ(rapidjson::Pointer("/remote/https/cacerts_rate_limit").Get(effective)->GetInt(), 50);
    // The values remoted_module applies anyway, declared so the effective document shows them.
    EXPECT_STREQ(rapidjson::Pointer("/remote/https/ciphers").Get(effective)->GetString(),
                 "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256");
    EXPECT_STREQ(rapidjson::Pointer("/remote/https/max_body_size").Get(effective)->GetString(), "10M");
    EXPECT_FALSE(rapidjson::Pointer("/remote/https/dual_stack").Get(effective)->GetBool());
    EXPECT_EQ(rapidjson::Pointer("/auth/port").Get(effective)->GetInt(), 1515);
    EXPECT_EQ(rapidjson::Pointer("/auth/legacy_enrollment").Get(effective), nullptr)
        << "no default: authd follows remote.legacy.enabled when unset";
    EXPECT_TRUE(rapidjson::Pointer("/auth/force/disconnected_time/enabled").Get(effective)->GetBool());
    EXPECT_STREQ(rapidjson::Pointer("/wdb/backup/global/interval").Get(effective)->GetString(), "1d");
    EXPECT_EQ(rapidjson::Pointer("/vulnerability-detection/pageSize").Get(effective)->GetInt(), 100);
    EXPECT_EQ(rapidjson::Pointer("/indexer/hosts").Get(effective)->Size(), 1u);
    EXPECT_STREQ(rapidjson::Pointer("/indexer/hosts/0").Get(effective)->GetString(), "https://127.0.0.1:9200");
    EXPECT_EQ(rapidjson::Pointer("/task-manager/task_ttl").Get(effective)->GetInt(), 3600);
    // Agent upgrades are the task manager's on a manager; there is no `agent-upgrade` section.
    EXPECT_FALSE(effective.HasMember("agent-upgrade"));
    EXPECT_TRUE(rapidjson::Pointer("/task-manager/upgrade_enabled").Get(effective)->GetBool());
    EXPECT_EQ(rapidjson::Pointer("/task-manager/wpk_repository").Get(effective), nullptr)
        << "no default: the repository is picked from the target agent version";
    EXPECT_STREQ(rapidjson::Pointer("/cluster/node_type").Get(effective)->GetString(), "master");
    EXPECT_EQ(rapidjson::Pointer("/cluster/nodes").Get(effective)->Size(), 1u);
}

TEST(Load, PresentLegacyBlockIsEnabledByDefault)
{
    const auto doc = parseOk(wrap("<remote><legacy><port>1514</port></legacy></remote>"));
    const auto remote = json(doc.sectionJson("remote"));
    EXPECT_TRUE(rapidjson::Pointer("/legacy/enabled").Get(remote)->GetBool());
    EXPECT_STREQ(rapidjson::Pointer("/legacy/protocol/0").Get(remote)->GetString(), "tcp");
}

TEST(Load, GeneratedManagerFileKeepsUserValuesAndFillsTheRest)
{
    const auto doc = parseOk(slurp(VECTORS / "valid" / "generated-manager.conf"));
    const auto remote = json(doc.sectionJson("remote"));
    EXPECT_TRUE(rapidjson::Pointer("/legacy/enabled").Get(remote)->GetBool());
    EXPECT_EQ(rapidjson::Pointer("/legacy/queue_size").Get(remote)->GetInt(), 131072) << "written by the installer";
    EXPECT_EQ(rapidjson::Pointer("/legacy/connection_overtake_time").Get(remote)->GetInt(), 60) << "filled default";
    EXPECT_STREQ(rapidjson::Pointer("/https/certificate").Get(remote)->GetString(),
                 "/etc/wazuh-manager/certs/remoted.pem");
    EXPECT_STREQ(rapidjson::Pointer("/https/ca_certificate").Get(remote)->GetString(),
                 "/etc/wazuh-manager/certs/root-ca.pem");
    EXPECT_EQ(remote["https"].MemberCount(), 12u) << "port, bind_addr, global_prefix, certificate, key, ca, "
                                                     "ca_certificate, ciphers, max_body_size, dual_stack and the "
                                                     "two rate limits (verification_mode has no default and "
                                                     "stays absent)";
    const auto auth = json(doc.sectionJson("auth"));
    EXPECT_TRUE(auth["purge"].GetBool());
    EXPECT_TRUE(auth["use_password"].GetBool());
    EXPECT_EQ(auth.MemberCount(), 14u) << "12 defaulted leaves + force + agents objects (18 inventory options; "
                                          "legacy_enrollment has no default)";
    const auto indexer = json(doc.sectionJson("indexer"));
    EXPECT_STREQ(rapidjson::Pointer("/hosts/0").Get(indexer)->GetString(), "https://127.0.0.1:9200");
    EXPECT_STREQ(rapidjson::Pointer("/ssl/certificate_authorities/0").Get(indexer)->GetString(),
                 "/etc/wazuh-manager/certs/indexer-ca.pem");
    EXPECT_STREQ(rapidjson::Pointer("/ssl/certificate").Get(indexer)->GetString(), "") << "no client certificate";
    EXPECT_STREQ(rapidjson::Pointer("/ssl/key").Get(indexer)->GetString(), "");
}

TEST(Load, EveryValidVectorLoads)
{
    for (const auto& entry : std::filesystem::directory_iterator(VECTORS / "valid"))
    {
        auto result = manager_config::Document::parse(slurp(entry.path()), noFiles());
        EXPECT_TRUE(std::holds_alternative<manager_config::Document>(result))
            << entry.path().filename() << ": " << std::get<manager_config::Error>(result).what();
    }
}

TEST(Load, DurationsAcceptIntegersAndStrings)
{
    const auto doc = parseOk(slurp(VECTORS / "valid" / "durations-as-integers.conf"));
    const auto global = json(doc.sectionJson("global"));
    EXPECT_EQ(global["agents_disconnection_time"].GetInt(), 900);
    EXPECT_EQ(rapidjson::Pointer("/backup/global/interval").Get(json(doc.sectionJson("wdb")))->GetInt(), 3600);
}

TEST(Load, UnknownSectionQueryIsEmpty)
{
    const auto doc = parseOk(wrap(""));
    EXPECT_TRUE(doc.sectionJson("syscheck").empty());
    EXPECT_FALSE(doc.hasSection("wodle"));
    EXPECT_TRUE(doc.hasSection("cluster"));
}

TEST(Load, MissingFileIsAnError)
{
    auto error = manager_config::validateFile(VECTORS / "does-not-exist.conf", noFiles());
    ASSERT_TRUE(error.has_value());
    EXPECT_NE(error->message.find("not found"), std::string::npos);
}

TEST(Load, UnreadablePathReportsTheSystemErrorNotNotFound)
{
    // A directory stands in for every access error that is not ENOENT (a permission error cannot be produced
    // reliably when the suite runs as root).
    auto error = manager_config::validateFile(VECTORS, noFiles());
    ASSERT_TRUE(error.has_value());
    EXPECT_EQ(error->message.find("not found"), std::string::npos) << error->what();
    EXPECT_NE(error->message.find("cannot be read: " + VECTORS.string() + ": "), std::string::npos) << error->what();
}

TEST(Load, UnopenableFileNamesTheReason)
{
    // A regular file the caller may not open: the message carries open()'s reason, as for every other access error.
    if (::geteuid() == 0)
    {
        GTEST_SKIP() << "root opens a file whatever its mode";
    }
    const auto file =
        std::filesystem::temp_directory_path() / ("manager_config_unopenable_" + std::to_string(::getpid()));
    std::ofstream(file) << "<wazuh_config/>";
    std::filesystem::permissions(file, std::filesystem::perms::none);
    auto error = manager_config::validateFile(file, noFiles());
    std::filesystem::remove(file);
    ASSERT_TRUE(error.has_value());
    EXPECT_NE(error->message.find("cannot be read: " + file.string() + ": Permission denied"), std::string::npos)
        << error->what();
}

// ---------------------------------------------------------------------------------------------------
// The configuration file: YAML by default, and the previous version's XML file named when it is all there is
// ---------------------------------------------------------------------------------------------------

namespace
{
    /// A fresh directory under the system's temporary one, removed with the object.
    struct TempDir
    {
        std::filesystem::path path;

        explicit TempDir(const std::string& name)
            : path(std::filesystem::temp_directory_path() /
                   ("manager_config_" + name + "_" + std::to_string(::getpid())))
        {
            std::filesystem::remove_all(path);
            std::filesystem::create_directories(path);
        }
        ~TempDir()
        {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    };

    manager_config::LoadOptions defaultsWithoutFileChecks()
    {
        manager_config::LoadOptions options;
        options.checkFiles = false;
        return options;
    }
} // namespace

TEST(FileLoad, DefaultFormatIsYaml)
{
    const TempDir dir("default_format");
    const auto file = dir.path / manager_config::CONFIG_FILE_NAME;
    for (const auto& [name, text] : yaml_twins::twins())
    {
        std::ofstream(file, std::ios::trunc) << text;
        const auto expected = parseOk(slurp(VECTORS / "valid" / (name + ".conf"))).documentJson();

        auto loaded = manager_config::Document::load(file, defaultsWithoutFileChecks());
        ASSERT_TRUE(std::holds_alternative<manager_config::Document>(loaded))
            << name << ": " << std::get<manager_config::Error>(loaded).what();
        EXPECT_EQ(std::get<manager_config::Document>(loaded).documentJson(), expected) << name;
        EXPECT_FALSE(manager_config::validateFile(file, defaultsWithoutFileChecks()).has_value()) << name;
        EXPECT_TRUE(manager_config::validateFileAll(file, defaultsWithoutFileChecks()).empty()) << name;
    }
}

TEST(FileLoad, XmlFileUnderTheDefaultsFailsOnTheWholeDocument)
{
    auto error = manager_config::validateFile(VECTORS / "valid" / "minimal-valid.conf", defaultsWithoutFileChecks());
    ASSERT_TRUE(error.has_value());
    EXPECT_EQ(error->pointer, "");
}

TEST(FileLoad, MissingYamlNamesTheLegacyFileBesideIt)
{
    const TempDir dir("legacy_hint");
    std::ofstream(dir.path / manager_config::LEGACY_CONFIG_FILE_NAME)
        << slurp(VECTORS / "valid" / "minimal-valid.conf");
    const auto yaml = dir.path / manager_config::CONFIG_FILE_NAME;
    const auto legacy = (dir.path / manager_config::LEGACY_CONFIG_FILE_NAME).string();

    // No wazuh-manager-conf sits beside this test binary, so the hint names the default installation's CLI.
    const auto hint = manager_config::legacyConfigHint(yaml);
    ASSERT_TRUE(hint.has_value());
    EXPECT_EQ(*hint,
              legacy +
                  " is the previous version's configuration: convert it with "
                  "'/var/wazuh-manager/bin/wazuh-manager-conf -f " +
                  legacy + " migrate-to-yml --replace'");

    // Every file loader carries it after its not-found error, so a daemon's message says it too.
    const auto expected = "configuration file not found: " + yaml.string() + "; " + *hint;
    auto loaded = manager_config::Document::load(yaml, defaultsWithoutFileChecks());
    ASSERT_TRUE(std::holds_alternative<manager_config::Error>(loaded));
    EXPECT_EQ(std::get<manager_config::Error>(loaded).message, expected);
    const auto all = manager_config::validateFileAll(yaml, defaultsWithoutFileChecks());
    ASSERT_EQ(all.size(), 1u);
    EXPECT_EQ(all.front().message, expected);
}

TEST(FileLoad, MissingYamlWithoutLegacyFileHasNoHint)
{
    const TempDir dir("no_legacy");
    const auto yaml = dir.path / manager_config::CONFIG_FILE_NAME;
    EXPECT_FALSE(manager_config::legacyConfigHint(yaml).has_value());
    auto error = manager_config::validateFile(yaml, defaultsWithoutFileChecks());
    ASSERT_TRUE(error.has_value());
    EXPECT_EQ(error->message, "configuration file not found: " + yaml.string());
}

TEST(FileLoad, OnlyTheConfigurationFileNameGetsTheHint)
{
    // Another missing file, even beside the legacy one, is just missing: the hint is about the manager's own file.
    const TempDir dir("other_name");
    std::ofstream(dir.path / manager_config::LEGACY_CONFIG_FILE_NAME) << "<wazuh_config/>";
    EXPECT_FALSE(manager_config::legacyConfigHint(dir.path / "other.yml").has_value());
    // A legacy name that is a directory is not a file to convert.
    const TempDir nested("legacy_is_a_directory");
    std::filesystem::create_directory(nested.path / manager_config::LEGACY_CONFIG_FILE_NAME);
    EXPECT_FALSE(manager_config::legacyConfigHint(nested.path / manager_config::CONFIG_FILE_NAME).has_value());
}

// ---------------------------------------------------------------------------------------------------
// Schema and XML-level rejections, driven by the shared vectors
// ---------------------------------------------------------------------------------------------------

TEST(Schema, EveryInvalidVectorFailsWithTheExpectedPointerAndKeyword)
{
    std::size_t vectors = 0;
    for (const auto& entry : std::filesystem::directory_iterator(VECTORS / "invalid"))
    {
        ++vectors;
        const auto name = entry.path().stem().string();
        const auto expected = json(slurp(VECTORS / "expected" / (name + ".json")));
        const auto error = parseKo(slurp(entry.path()));
        EXPECT_EQ(error.pointer, std::string {expected["pointer"].GetString()}) << name << ": " << error.what();
        const std::string keyword = expected["keyword"].GetString();
        if (keyword != "xml" && keyword != "semantics")
        {
            EXPECT_NE(error.message.find(keyword), std::string::npos) << name << ": " << error.what();
        }
    }
    EXPECT_GE(vectors, 24u);
}

TEST(Schema, YesNoIsBooleanAndTrueFalseIsRejected)
{
    const auto doc = parseOk(wrap("<auth><use_password>yes</use_password></auth>"));
    EXPECT_TRUE(json(doc.sectionJson("auth"))["use_password"].GetBool());
    const auto error = parseKo(wrap("<auth><use_password>true</use_password></auth>"));
    EXPECT_EQ(error.pointer, "/auth/use_password");
    EXPECT_NE(error.message.find("type"), std::string::npos) << error.what();
    EXPECT_NE(error.message.find("booleans are yes/no"), std::string::npos) << error.what();
}

TEST(Schema, UnknownTopLevelOptionNamesTheSchemaRoot)
{
    // The rule broken is the root's additionalProperties, whose schema pointer is empty: never "[schema ]".
    const auto error = parseKo(wrap("<github><enabled>yes</enabled></github>"));
    EXPECT_EQ(error.pointer, "/github");
    EXPECT_NE(error.message.find("[schema /]"), std::string::npos) << error.what();
    EXPECT_EQ(error.message.find("[schema ]"), std::string::npos) << error.what();
}

TEST(Schema, BooleanHintOnlyForBooleanOptions)
{
    // An integer option given text is a type error too, but not a boolean one.
    const auto error = parseKo(wrap("<remote><https><port>abc</port></https></remote>"));
    EXPECT_EQ(error.pointer, "/remote/https/port");
    EXPECT_NE(error.message.find("does not satisfy 'type'"), std::string::npos) << error.what();
    EXPECT_EQ(error.message.find("yes/no"), std::string::npos) << error.what();
}

TEST(Schema, CiphersAcceptOnlyTheSuitesTheDaemonsAccept)
{
    // remoted and authd accept exactly these five TLS 1.3 suites; a well-formed name outside them must fail
    // here, not at a daemon's configuration test.
    parseOk(wrap("<auth><ciphers>TLS_AES_128_CCM_8_SHA256:TLS_AES_128_CCM_SHA256</ciphers></auth>"
                 "<remote><https><ciphers>TLS_AES_128_GCM_SHA256</ciphers></https></remote>"));
    for (const char* ciphers : {"TLS_SM4_GCM_SM3", "TLS_AES_128_GCM_SHA256:", "TLS_AES_128_GCM_SHA256X"})
    {
        const auto auth = parseKo(wrap(std::string("<auth><ciphers>") + ciphers + "</ciphers></auth>"));
        EXPECT_EQ(auth.pointer, "/auth/ciphers") << ciphers;
        EXPECT_NE(auth.message.find("pattern"), std::string::npos) << auth.what();
        const auto remote =
            parseKo(wrap(std::string("<remote><https><ciphers>") + ciphers + "</ciphers></https></remote>"));
        EXPECT_EQ(remote.pointer, "/remote/https/ciphers") << ciphers;
    }
}

TEST(Schema, IpOptionsAcceptOnlyWhatRemotedAccepts)
{
    // The addresses remoted's reader takes for remote.legacy.local_ip and remote.https.bind_addr: one IPv4 or
    // IPv6 address, no CIDR prefix, netmask, host name or 'any'. Anything else used to pass validate and stop
    // remoted at its configuration test.
    for (const char* address : {"0.0.0.0",
                                "127.0.0.1",
                                "255.255.255.255",
                                "::",
                                "::1",
                                "fe80::1",
                                "2001:db8::",
                                "1:2:3:4:5:6:7:8",
                                "1:2:3:4:5:6::8",
                                "::ffff:10.0.0.1",
                                "::FFFF:10.0.0.1"})
    {
        parseOk(wrap(std::string("<remote><https><bind_addr>") + address + "</bind_addr></https><legacy><local_ip>" +
                     address + "</local_ip></legacy></remote>"));
    }
    for (const char* address : {"not-an-ip",
                                "999.1.1.1",
                                "256.0.0.1",
                                "01.2.3.4",
                                "1.2.3",
                                "1.2.3.4.5",
                                "10.0.0.0/8",
                                "10.0.0.1/255.0.0.0",
                                "::1/128",
                                "1::2::3",
                                ":::",
                                "12345::",
                                "1:2:3:4:5:6:7:8:9",
                                "any",
                                "localhost",
                                "!10.0.0.1"})
    {
        const auto https =
            parseKo(wrap(std::string("<remote><https><bind_addr>") + address + "</bind_addr></https></remote>"));
        EXPECT_EQ(https.pointer, "/remote/https/bind_addr") << address;
        EXPECT_NE(https.message.find("pattern"), std::string::npos) << https.what();
        const auto legacy =
            parseKo(wrap(std::string("<remote><legacy><local_ip>") + address + "</local_ip></legacy></remote>"));
        EXPECT_EQ(legacy.pointer, "/remote/legacy/local_ip") << address;
    }
    // clusterd binds through Python's asyncio, which also resolves a host name: cluster.bind_addr takes one
    // (Schema.ClusterBindAddrIsAHostAndIndexerHostsNameOne).
    parseOk("<wazuh_config><cluster><key>0123456789abcdef0123456789abcdef</key><bind_addr>localhost</bind_addr>"
            "</cluster>" +
            std::string(INDEXER_SECTION) + "</wazuh_config>");
}

TEST(Schema, ClusterBindAddrIsAHostAndIndexerHostsNameOne)
{
    const auto cluster = [](const std::string& address)
    {
        return "<wazuh_config><cluster><key>0123456789abcdef0123456789abcdef</key><bind_addr>" + address +
               "</bind_addr></cluster>" + std::string(INDEXER_SECTION) + "</wazuh_config>";
    };
    for (const char* address :
         {"0.0.0.0", "127.0.0.1", "::", "fe80::1", "localhost", "wazuh_master", "node-1.example.com", "a.b."})
    {
        parseOk(cluster(address));
    }
    for (const char* address : {"not a host!", "-leading-dash", "host:1516", "a..b", "10.0.0.0/8"})
    {
        const auto error = parseKo(cluster(address));
        EXPECT_EQ(error.pointer, "/cluster/bind_addr") << address;
        EXPECT_NE(error.message.find("pattern"), std::string::npos) << error.what();
    }

    const auto indexer = [](const std::string& host)
    {
        return "<wazuh_config>" + std::string(CLUSTER_SECTION) + "<indexer><hosts><host>" + host +
               "</host></hosts></indexer></wazuh_config>";
    };
    for (const char* host : {"https://127.0.0.1:9200",
                             "http://localhost",
                             "https://indexer-1.example.com:9200/",
                             "https://[::1]:9200",
                             "https://[fd00::5]/prefix"})
    {
        parseOk(indexer(host));
    }
    for (const char* host : {"https://", "http://:9200", "https://not a host", "https://host:", "localhost:9200"})
    {
        const auto error = parseKo(indexer(host));
        EXPECT_EQ(error.pointer, "/indexer/hosts/0") << host;
    }
}

TEST(Schema, DurationsAndSizesStopWhereTheReadersWould)
{
    // w_parse_time() and w_parse_size() overflow, and their consumers keep an int, past these spellings; a zero
    // with a unit is still zero, which every reader below refuses.
    parseOk(wrap("<global><agents_disconnection_time>999w</agents_disconnection_time></global>"
                 "<remote><legacy><rids_closing_time>999999999</rids_closing_time></legacy>"
                 "<https><max_body_size>1G</max_body_size></https></remote>"
                 "<wdb><backup database=\"global\"><interval>9999d</interval></backup></wdb>"));
    const struct
    {
        const char* body;
        const char* pointer;
    } rejected[] = {
        {"<global><agents_disconnection_time>15250284452472w</agents_disconnection_time></global>",
         "/global/agents_disconnection_time"},
        {"<global><agents_disconnection_time>1000w</agents_disconnection_time></global>",
         "/global/agents_disconnection_time"},
        {"<global><agents_disconnection_time>1000000000</agents_disconnection_time></global>",
         "/global/agents_disconnection_time"},
        {"<remote><legacy><rids_closing_time>0m</rids_closing_time></legacy></remote>",
         "/remote/legacy/rids_closing_time"},
        {"<remote><legacy><rids_closing_time>0</rids_closing_time></legacy></remote>",
         "/remote/legacy/rids_closing_time"},
        {"<remote><https><max_body_size>0K</max_body_size></https></remote>", "/remote/https/max_body_size"},
        {"<remote><https><max_body_size>1000000G</max_body_size></https></remote>", "/remote/https/max_body_size"},
        {"<remote><https><max_body_size>2G</max_body_size></https></remote>", "/remote/https/max_body_size"},
        {"<wdb><backup database=\"global\"><interval>99999999999999999999</interval></backup></wdb>",
         "/wdb/backup/global/interval"},
        {"<vulnerability-detection><feed-update-interval>99999999m</feed-update-interval></vulnerability-detection>",
         "/vulnerability-detection/feed-update-interval"},
        {"<auth><force><after_registration_time>100000d</after_registration_time></force></auth>",
         "/auth/force/after_registration_time"},
    };
    for (const auto& item : rejected)
    {
        EXPECT_EQ(parseKo(wrap(item.body)).pointer, item.pointer) << item.body;
    }
}

TEST(Schema, AnIntegerIsAnOptionalSignAndDigitsWithoutALeadingZero)
{
    // What becomes a JSON integer: anything else is kept as text, which the schema of an integer-only
    // option then refuses.
    const auto port = [](const std::string& text)
    {
        return wrap("<remote><https><port>" + text + "</port></https></remote>");
    };

    for (const char* text : {"1517", "+1517"})
    {
        const auto doc = parseOk(port(text));
        EXPECT_EQ(rapidjson::Pointer("/https/port").Get(json(doc.sectionJson("remote")))->GetInt(), 1517) << text;
    }

    // Integers the option's range refuses: typed, then out of range.
    for (const char* text : {"0", "-0", "+0", "-1517", "65536"})
    {
        EXPECT_EQ(parseKo(port(text)).pointer, "/remote/https/port") << text;
    }

    // Not integers: a leading zero, whitespace, a lone or repeated sign, anything that is not a digit.
    for (const char* text : {"01517",
                             "00",
                             " 1517",
                             "1517 ",
                             "+",
                             "-",
                             "--1517",
                             "+-1517",
                             "1517-",
                             "15 17",
                             "1_517",
                             "0x5ED",
                             "1517.0",
                             "1e3"})
    {
        EXPECT_EQ(parseKo(port(text)).pointer, "/remote/https/port") << "'" << text << "'";
    }
}

TEST(Schema, AVeryLongRunOfDigitsIsRefusedLikeAnyOtherText)
{
    // One scalar may be nearly as long as the whole document: it is scanned in one pass, and a number
    // that does not fit 64 bits stays text.
    const std::string digits(512 * 1024, '9');
    EXPECT_EQ(parseKo(wrap("<remote><https><port>" + digits + "</port></https></remote>")).pointer,
              "/remote/https/port");
    EXPECT_EQ(parseKo(wrap("<remote><https><port>-" + digits + "</port></https></remote>")).pointer,
              "/remote/https/port");
}

TEST(Schema, HttpsMaxBodySizeIsCappedAtOneGibibyte)
{
    // The read phase buffers up to one body per connection, so the cap bounds that peak; 1G in every spelling.
    for (const char* size : {"1G", "1g", "1024M", "1048576K", "1073741824", "1073741824B", "0001G", "1"})
    {
        parseOk(wrap(std::string("<remote><https><max_body_size>") + size + "</max_body_size></https></remote>"));
    }
    for (const char* size : {"2G", "1025M", "1048577K", "1073741825", "1073741825B", "10737418240", "0G"})
    {
        const auto error =
            parseKo(wrap(std::string("<remote><https><max_body_size>") + size + "</max_body_size></https></remote>"));
        EXPECT_EQ(error.pointer, "/remote/https/max_body_size") << size;
    }
}

TEST(Schema, HttpsStringsAreCappedAtRemotedBufferSizes)
{
    // remote-config.h caps these at 255 and 511 characters (one less than remoted_module's C buffers).
    const std::string prefix = "/" + std::string(254, 'a');
    parseOk(wrap("<remote><https><global_prefix>" + prefix + "</global_prefix></https></remote>"));
    const auto longPrefix =
        parseKo(wrap("<remote><https><global_prefix>" + prefix + "a</global_prefix></https></remote>"));
    EXPECT_EQ(longPrefix.pointer, "/remote/https/global_prefix");
    EXPECT_NE(longPrefix.message.find("maxLength"), std::string::npos) << longPrefix.what();

    const std::string path = "/" + std::string(510, 'p');
    for (const char* option : {"ca", "ca_certificate"})
    {
        parseOk(wrap(std::string("<remote><https><") + option + ">" + path + "</" + option + "></https></remote>"));
        const auto error = parseKo(
            wrap(std::string("<remote><https><") + option + ">" + path + "p</" + option + "></https></remote>"));
        EXPECT_EQ(error.pointer, std::string("/remote/https/") + option);
        EXPECT_NE(error.message.find("maxLength"), std::string::npos) << error.what();
    }
    const auto key =
        parseKo(wrap("<remote><https><certificate>/c.pem</certificate><key>" + path + "p</key></https></remote>"));
    EXPECT_EQ(key.pointer, "/remote/https/key");

    std::string ciphers = "TLS_AES_128_GCM_SHA256";
    while (ciphers.size() <= 255)
    {
        ciphers += ":TLS_AES_128_GCM_SHA256";
    }
    const auto longCiphers = parseKo(wrap("<remote><https><ciphers>" + ciphers + "</ciphers></https></remote>"));
    EXPECT_EQ(longCiphers.pointer, "/remote/https/ciphers");
    EXPECT_NE(longCiphers.message.find("maxLength"), std::string::npos) << longCiphers.what();
}

TEST(Schema, FeedUpdateIntervalRejectsZeroInAnyUnit)
{
    EXPECT_EQ(parseKo(wrap("<vulnerability-detection><feed-update-interval>0m</feed-update-interval>"
                           "</vulnerability-detection>"))
                  .pointer,
              "/vulnerability-detection/feed-update-interval");
    EXPECT_EQ(parseKo(wrap("<vulnerability-detection><feed-update-interval>0</feed-update-interval>"
                           "</vulnerability-detection>"))
                  .pointer,
              "/vulnerability-detection/feed-update-interval");
    parseOk(wrap("<vulnerability-detection><feed-update-interval>1</feed-update-interval></vulnerability-detection>"));
}

TEST(Schema, RejectsUnknownKeyPointingAtTheKey)
{
    EXPECT_EQ(parseKo("<wazuh_config><remote><https><foo>1</foo></https></remote></wazuh_config>").pointer,
              "/remote/https/foo");
    EXPECT_EQ(parseKo("<wazuh_config><syscheck></syscheck></wazuh_config>").pointer, "/syscheck");
}

// ---------------------------------------------------------------------------------------------------
// XML dialect: typing, attribute forms, lists
// ---------------------------------------------------------------------------------------------------

TEST(Xml, CsvAndRepeatedElementsBecomeArrays)
{
    const auto csv = parseOk(wrap("<logging><log_format>plain, json</log_format></logging>"));
    const auto logging = json(csv.sectionJson("logging"));
    ASSERT_EQ(logging["log_format"].Size(), 2u);
    EXPECT_STREQ(logging["log_format"][1].GetString(), "json");
    const auto repeated =
        parseOk(wrap("<logging><log_format>plain</log_format><log_format>json</log_format></logging>"));
    EXPECT_EQ(json(repeated.sectionJson("logging"))["log_format"].Size(), 2u);
    const auto wrapper = parseOk(std::string("<wazuh_config><indexer><hosts><host>https://a:9200</host>"
                                             "<host>https://b:9200</host></hosts></indexer>") +
                                 CLUSTER_SECTION + "</wazuh_config>");
    const auto indexer = json(wrapper.sectionJson("indexer"));
    ASSERT_EQ(indexer["hosts"].Size(), 2u);
    EXPECT_STREQ(indexer["hosts"][1].GetString(), "https://b:9200");
}

TEST(Xml, AttributeFormsBecomeNestedObjects)
{
    const auto doc = parseOk(wrap("<wdb><backup database=\"global\"><enabled>no</enabled>"
                                  "<interval>1d</interval><max_files>3</max_files></backup></wdb>"
                                  "<auth><force><disconnected_time enabled=\"yes\">1h</disconnected_time>"
                                  "</force></auth>"));
    const auto wdb = json(doc.sectionJson("wdb"));
    EXPECT_FALSE(rapidjson::Pointer("/backup/global/enabled").Get(wdb)->GetBool());
    EXPECT_STREQ(rapidjson::Pointer("/backup/global/interval").Get(wdb)->GetString(), "1d");
    const auto auth = json(doc.sectionJson("auth"));
    EXPECT_TRUE(rapidjson::Pointer("/force/disconnected_time/enabled").Get(auth)->GetBool());
    EXPECT_STREQ(rapidjson::Pointer("/force/disconnected_time/value").Get(auth)->GetString(), "1h");
}

TEST(Xml, EntitiesAreDecodedAndEnumsNormalized)
{
    const auto doc = parseOk(std::string("<wazuh_config><cluster><name>a&amp;b</name>"
                                         "<key>0123456789abcdef0123456789abcdef</key></cluster>"
                                         "<remote><legacy><protocol>TCP,UDP</protocol></legacy>"
                                         "<https><verification_mode>Full</verification_mode></https></remote>") +
                             INDEXER_SECTION + "</wazuh_config>");
    EXPECT_STREQ(json(doc.sectionJson("cluster"))["name"].GetString(), "a&b");
    const auto remote = json(doc.sectionJson("remote"));
    EXPECT_STREQ(rapidjson::Pointer("/legacy/protocol/0").Get(remote)->GetString(), "tcp");
    EXPECT_STREQ(rapidjson::Pointer("/legacy/protocol/1").Get(remote)->GetString(), "udp");
    EXPECT_STREQ(rapidjson::Pointer("/https/verification_mode").Get(remote)->GetString(), "full");
}

TEST(Xml, RejectsRawAmpersandSecondRootLegacyCommentAndWrongRoot)
{
    const auto amp = parseKo("<wazuh_config><cluster><name>a & b</name></cluster></wazuh_config>");
    EXPECT_TRUE(amp.pointer.empty());
    EXPECT_NE(amp.message.find("raw '&'"), std::string::npos) << amp.what();
    EXPECT_NE(amp.message.find("line 1"), std::string::npos) << amp.what();
    const auto second = parseKo("<wazuh_config></wazuh_config>\n<wazuh_config></wazuh_config>");
    EXPECT_NE(second.message.find("exactly one <wazuh_config>"), std::string::npos) << second.what();
    EXPECT_NE(second.message.find("line 2"), std::string::npos) << second.what();
    EXPECT_NE(parseKo("<wazuh_config><! legacy comment !></wazuh_config>").message.find("invalid XML"),
              std::string::npos);
    EXPECT_NE(parseKo("<wazuh_config><!-- a -- b --></wazuh_config>").message.find("'--'"), std::string::npos);
    EXPECT_NE(parseKo("<ossec_config></ossec_config>").message.find("must be <wazuh_config>"), std::string::npos);
    EXPECT_NE(parseKo("").message.find("invalid XML"), std::string::npos) << "an empty file has no root";
}

TEST(Xml, EveryDocumentLevelRejectionIsMarkedAsInvalidXml)
{
    // A document-level rejection has no JSON pointer, so the "invalid XML" prefix is the only thing that
    // tells a consumer it is a syntax problem and not a schema violation: the framework reports the former
    // as 1131 and the latter as 1130, whose remediation names a pointer these errors do not have.
    for (const char* document : {"<wazuh_config><cluster><name>a & b</name></cluster></wazuh_config>",
                                 "<wazuh_config><!-- a -- b --></wazuh_config>",
                                 "<wazuh_config></wazuh_config>\n<wazuh_config></wazuh_config>",
                                 "<ossec_config></ossec_config>",
                                 "<wazuh_config version=\"5.0\"></wazuh_config>",
                                 "<!-- only a comment -->",
                                 "not xml at all",
                                 ""})
    {
        const auto error = parseKo(document);
        EXPECT_TRUE(error.pointer.empty()) << document << ": " << error.what();
        EXPECT_EQ(error.message.rfind("invalid XML: ", 0), 0u) << document << ": " << error.what();
    }
}

TEST(Xml, RejectsDuplicatesStrayTextAndWrongListItems)
{
    const auto duplicate = parseKo("<wazuh_config><auth><port>1515</port><port>1516</port></auth></wazuh_config>");
    EXPECT_EQ(duplicate.pointer, "/auth/port");
    EXPECT_NE(duplicate.message.find("duplicate"), std::string::npos) << duplicate.what();
    const auto text = parseKo("<wazuh_config><auth>stray<port>1515</port></auth></wazuh_config>");
    EXPECT_EQ(text.pointer, "/auth");
    EXPECT_NE(text.message.find("unexpected text"), std::string::npos) << text.what();
    const auto item =
        parseKo("<wazuh_config><indexer><hosts><url>https://a:9200</url></hosts></indexer></wazuh_config>");
    EXPECT_EQ(item.pointer, "/indexer/hosts");
    EXPECT_NE(item.message.find("expected <host>"), std::string::npos) << item.what();
}

TEST(Xml, RejectsOversizeAndDepth)
{
    std::string big = "<wazuh_config>";
    big.append(manager_config::detail::MAX_XML_BYTES + 1, ' ');
    big += "</wazuh_config>";
    EXPECT_NE(parseKo(big).message.find("larger than"), std::string::npos);
    std::string deep;
    std::string closers;
    for (int i = 0; i < manager_config::detail::MAX_XML_DEPTH + 1; ++i)
    {
        deep += "<k" + std::to_string(i) + ">";
        closers = "</k" + std::to_string(i) + ">" + closers;
    }
    EXPECT_NE(parseKo("<wazuh_config>" + deep + "v" + closers + "</wazuh_config>").message.find("deeper"),
              std::string::npos);
}

// ---------------------------------------------------------------------------------------------------
// Semantics
// ---------------------------------------------------------------------------------------------------

TEST(Semantics, CertificateWithoutKeyAndPortCollisionsAndDotSegments)
{
    EXPECT_EQ(parseKo(wrap("<remote><https><certificate>a.pem</certificate><key></key></https></remote>")).pointer,
              "/remote/https/key");
    EXPECT_EQ(
        parseKo(wrap("<remote><legacy><port>1515</port></legacy></remote><auth><port>1515</port></auth>")).pointer,
        "/auth/port");
    EXPECT_EQ(parseKo(std::string("<wazuh_config><cluster><key>0123456789abcdef0123456789abcdef</key>"
                                  "<port>1517</port></cluster>") +
                      INDEXER_SECTION + "</wazuh_config>")
                  .pointer,
              "/cluster/port")
        << "collides with remote.https.port default";
    EXPECT_EQ(parseKo(wrap("<remote><https><global_prefix>/a/../b/</global_prefix></https></remote>")).pointer,
              "/remote/https/global_prefix");
    // a disabled listener does not reserve its port
    parseOk(wrap("<remote><legacy><enabled>no</enabled><port>1515</port></legacy></remote>"));
    parseOk(wrap("<auth><disabled>yes</disabled><port>1517</port></auth>"));
}

TEST(Semantics, AuthPortIsReservedOnlyWhileAuthdBindsIt)
{
    // authd binds auth.port only for legacy enrollment, which follows remote.legacy.enabled when unset.
    parseOk(wrap("<auth><port>1517</port></auth>")); // no <legacy> block: legacy enrollment is off
    parseOk(wrap("<remote><legacy><enabled>no</enabled></legacy></remote><auth><port>1517</port></auth>"));
    EXPECT_EQ(
        parseKo(wrap("<remote><legacy><port>1514</port></legacy></remote><auth><port>1517</port></auth>")).pointer,
        "/auth/port")
        << "legacy enabled: legacy enrollment follows it";
    EXPECT_EQ(parseKo(wrap("<auth><legacy_enrollment>yes</legacy_enrollment><port>1517</port></auth>")).pointer,
              "/auth/port")
        << "an explicit legacy_enrollment wins over the absent <legacy> block";
    parseOk(wrap("<remote><legacy><port>1514</port></legacy></remote>"
                 "<auth><legacy_enrollment>no</legacy_enrollment><port>1517</port></auth>"));
    parseOk(wrap("<remote><legacy><port>1514</port></legacy></remote>"
                 "<auth><remote_enrollment>no</remote_enrollment><port>1517</port></auth>"));
    parseOk(wrap("<auth><disabled>yes</disabled><legacy_enrollment>yes</legacy_enrollment><port>1517</port></auth>"));
}

TEST(Semantics, CheckFilesResolvesRelativeToHome)
{
    const auto dir = std::filesystem::temp_directory_path() / "manager_config_utest_home";
    std::filesystem::create_directories(dir / "etc" / "certs");
    for (const char* name : {"remoted.pem", "remoted-key.pem", "root-ca.pem"})
    {
        std::ofstream(dir / "etc" / "certs" / name) << "x";
    }
    manager_config::LoadOptions options;
    options.home = dir;
    options.format = manager_config::Format::Xml;
    auto ok = manager_config::Document::parse(wrap(certificates("etc/certs")), options);
    EXPECT_TRUE(std::holds_alternative<manager_config::Document>(ok)) << std::get<manager_config::Error>(ok).what();
    auto ko = manager_config::Document::parse(wrap(certificates("etc/certs", "missing.pem")), options);
    ASSERT_TRUE(std::holds_alternative<manager_config::Error>(ko));
    EXPECT_EQ(std::get<manager_config::Error>(ko).pointer, "/remote/https/certificate");
    // An absolute path is used as is, never joined with the home.
    manager_config::LoadOptions elsewhere;
    elsewhere.format = manager_config::Format::Xml;
    elsewhere.home = dir / "elsewhere";
    auto absoluteOk = manager_config::Document::parse(wrap(certificates((dir / "etc" / "certs").string())), elsewhere);
    EXPECT_TRUE(std::holds_alternative<manager_config::Document>(absoluteOk))
        << std::get<manager_config::Error>(absoluteOk).what();
    // indexer.ssl.* is never checked for existence: the credential resolver imports those files at --prestart.
    auto indexerOk = manager_config::Document::parse(
        std::string("<wazuh_config><indexer><hosts><host>https://h:9200</host></hosts>"
                    "<ssl><certificate>/etc/wazuh-manager/certs/missing.pem</certificate>"
                    "<key>/etc/wazuh-manager/certs/missing-key.pem</key></ssl>"
                    "</indexer>") +
            certificates("etc/certs") + CLUSTER_SECTION + "</wazuh_config>",
        options);
    EXPECT_TRUE(std::holds_alternative<manager_config::Document>(indexerOk))
        << std::get<manager_config::Error>(indexerOk).what();
    std::filesystem::remove_all(dir);
}

namespace
{
    std::string indexerSsl(const std::string& ssl)
    {
        // The remoted/authd files are existence-checked: they come from the test's home, so only indexer.ssl.*
        // can fail.
        return "<wazuh_config><indexer><hosts><host>https://h:9200</host></hosts><ssl>" + ssl + "</ssl></indexer>" +
               certificates("etc/certs") + CLUSTER_SECTION + "</wazuh_config>";
    }

    std::vector<std::string> pointersOf(const std::vector<manager_config::Error>& errors)
    {
        std::vector<std::string> pointers;
        for (const auto& error : errors)
        {
            pointers.push_back(error.pointer);
        }
        return pointers;
    }
} // namespace

TEST(Semantics, IndexerSslPathsMustBeDirectlyInTheCertsDirectory)
{
    // The 4.x paths: the credential resolver refuses each one at start (error 22), so validate must too.
    const std::string filebeat {"<certificate_authorities><ca>/etc/filebeat/certs/root-ca.pem</ca>"
                                "</certificate_authorities>"
                                "<certificate>/etc/filebeat/certs/wazuh-server.pem</certificate>"
                                "<key>/etc/filebeat/certs/wazuh-server-key.pem</key>"};
    const auto dir = std::filesystem::temp_directory_path() / "manager_config_utest_indexer_ssl";
    std::filesystem::create_directories(dir / "etc" / "certs");
    for (const char* name : {"remoted.pem", "remoted-key.pem", "root-ca.pem"})
    {
        std::ofstream(dir / "etc" / "certs" / name) << "x";
    }
    manager_config::LoadOptions options;
    options.home = dir;
    options.format = manager_config::Format::Xml;
    const auto errors = manager_config::validateAll(indexerSsl(filebeat), options);
    EXPECT_EQ(pointersOf(errors),
              (std::vector<std::string> {
                  "/indexer/ssl/certificate_authorities/0", "/indexer/ssl/certificate", "/indexer/ssl/key"}));
    ASSERT_FALSE(errors.empty());
    EXPECT_NE(errors[0].message.find("/etc/filebeat/certs/root-ca.pem is outside /etc/wazuh-manager/certs"),
              std::string::npos)
        << errors[0].what();
    auto ko = manager_config::Document::parse(indexerSsl(filebeat), options);
    ASSERT_TRUE(std::holds_alternative<manager_config::Error>(ko));
    EXPECT_EQ(std::get<manager_config::Error>(ko).pointer, "/indexer/ssl/certificate_authorities/0");

    // Each CA is judged on its own, by index.
    EXPECT_EQ(pointersOf(manager_config::validateAll(
                  indexerSsl("<certificate_authorities><ca>/etc/wazuh-manager/certs/indexer-ca.pem</ca>"
                             "<ca>/etc/ssl/certs/ca.pem</ca></certificate_authorities>"),
                  options)),
              (std::vector<std::string> {"/indexer/ssl/certificate_authorities/1"}));

    // Not directly inside, or through an empty, "." or ".." component: refused like the resolver does.
    for (const char* path : {"/etc/wazuh-manager/certs/sub/indexer-ca.pem",
                             "/etc/wazuh-manager/certs/../certs/indexer-ca.pem",
                             "/etc/wazuh-manager/./certs/indexer-ca.pem",
                             "/etc//wazuh-manager/certs/indexer-ca.pem",
                             "/etc/wazuh-manager/certs/..",
                             "/etc/wazuh-manager/certs/",
                             "/etc/wazuh-manager/certs",
                             // Relative paths resolve against the home, never against the configuration directory.
                             "certs/indexer-ca.pem",
                             "etc/certs/indexer-ca.pem"})
    {
        const auto ssl = std::string {"<certificate_authorities><ca>"} + path + "</ca></certificate_authorities>";
        EXPECT_EQ(pointersOf(manager_config::validateAll(indexerSsl(ssl), options)),
                  (std::vector<std::string> {"/indexer/ssl/certificate_authorities/0"}))
            << path;
    }

    // Accepted without the file: whether it exists is the resolver's verdict (it may import it at --prestart).
    const std::string installed {"<certificate_authorities><ca>/etc/wazuh-manager/certs/indexer-ca.pem</ca>"
                                 "</certificate_authorities>"
                                 "<certificate>/etc/wazuh-manager/certs/indexer-connector.pem</certificate>"
                                 "<key>/etc/wazuh-manager/certs/indexer-connector-key.pem</key>"};
    EXPECT_TRUE(manager_config::validateAll(indexerSsl(installed), options).empty());

    // Like every file check, skipped by --skip-file-checks: the daemons, the engine and the resolver's own dump
    // load without it.
    EXPECT_TRUE(manager_config::validateAll(indexerSsl(filebeat), noFiles()).empty());
    std::filesystem::remove_all(dir);
}

namespace
{
    rapidjson::Document indexerDocument(const char* hosts, const char* ssl)
    {
        rapidjson::Document doc;
        doc.Parse((std::string {R"({"indexer":{"hosts":)"} + hosts + R"(,"ssl":)" + ssl + "}}").c_str());
        return doc;
    }
} // namespace

TEST(Semantics, HttpsIndexerWithoutAnyBundleIsRefused)
{
    const auto noCa = indexerDocument(R"(["https://h:9200"])", R"({"certificate_authorities":[]})");

    const auto error = manager_config::detail::checkIndexerSystemCa(noCa, "");
    ASSERT_TRUE(error.has_value());
    EXPECT_EQ(error->pointer, "/indexer/ssl/certificate_authorities");
    EXPECT_NE(error->message.find("no certificate authority to verify the indexer with"), std::string::npos);

    // The bundle the client will also find, a configured CA, or no https host: nothing to refuse.
    EXPECT_FALSE(manager_config::detail::checkIndexerSystemCa(noCa, "/etc/ssl/cert.pem").has_value());
    EXPECT_FALSE(manager_config::detail::checkIndexerSystemCa(
                     indexerDocument(R"(["https://h:9200"])", R"({"certificate_authorities":["/c/ca.pem"]})"), "")
                     .has_value());
    EXPECT_FALSE(manager_config::detail::checkIndexerSystemCa(
                     indexerDocument(R"(["http://h:9200"])", R"({"certificate_authorities":[]})"), "")
                     .has_value());
}

TEST(Semantics, VerifyOffNeedsNoBundle)
{
    // verify_certificates false: the client verifies nothing and connects without a trust anchor, so a check
    // that refused this configuration would refuse one that works.
    EXPECT_FALSE(
        manager_config::detail::checkIndexerSystemCa(
            indexerDocument(R"(["https://h:9200"])", R"({"certificate_authorities":[],"verify_certificates":false})"),
            "")
            .has_value());
    EXPECT_TRUE(
        manager_config::detail::checkIndexerSystemCa(
            indexerDocument(R"(["https://h:9200"])", R"({"certificate_authorities":[],"verify_certificates":true})"),
            "")
            .has_value());
}

TEST(Semantics, HttpsIndexerWithoutCaNeedsTheSystemBundle)
{
    // The indexer client falls back to the system CA bundle and, without one, fails every handshake: the file
    // checks refuse that configuration first. Whether the host has a bundle is not this test's to arrange, so
    // it pins that the verdict follows the host; the rule itself is pinned below with a bundle it chooses.
    const auto dir = std::filesystem::temp_directory_path() / "manager_config_utest_indexer_no_ca";
    std::filesystem::create_directories(dir / "etc" / "certs");
    for (const char* name : {"remoted.pem", "remoted-key.pem", "root-ca.pem"})
    {
        std::ofstream(dir / "etc" / "certs" / name) << "x";
    }
    manager_config::LoadOptions options;
    options.home = dir;
    options.format = manager_config::Format::Xml;

    const auto errors = manager_config::validateAll(indexerSsl(""), options);
    if (Utils::systemCaBundle().empty())
    {
        EXPECT_EQ(pointersOf(errors), (std::vector<std::string> {"/indexer/ssl/certificate_authorities"}));
    }
    else
    {
        EXPECT_TRUE(errors.empty());
    }

    // A configured CA or a plain http host never needs the bundle, and neither does a load without file checks.
    EXPECT_TRUE(manager_config::validateAll(
                    indexerSsl("<certificate_authorities><ca>/etc/wazuh-manager/certs/indexer-ca.pem</ca>"
                               "</certificate_authorities>"),
                    options)
                    .empty());
    EXPECT_TRUE(manager_config::validateAll("<wazuh_config><indexer><hosts><host>http://h:9200</host></hosts>"
                                            "</indexer>" +
                                                certificates("etc/certs") + CLUSTER_SECTION + "</wazuh_config>",
                                            options)
                    .empty());
    EXPECT_TRUE(manager_config::validateAll(indexerSsl(""), noFiles()).empty());
    std::filesystem::remove_all(dir);
}

TEST(Semantics, CaCertificateFileValidation)
{
    const auto dir = std::filesystem::temp_directory_path() / "manager_config_utest_ca_cert";
    std::filesystem::create_directories(dir / "etc" / "certs");
    for (const char* name : {"remoted.pem", "remoted-key.pem", "root-ca.pem"})
    {
        std::ofstream(dir / "etc" / "certs" / name) << "x";
    }
    manager_config::LoadOptions options;
    options.home = dir;
    options.format = manager_config::Format::Xml;
    auto ko =
        manager_config::Document::parse(wrap(certificates("etc/certs", "remoted.pem", "missing-ca.pem")), options);
    ASSERT_TRUE(std::holds_alternative<manager_config::Error>(ko));
    EXPECT_EQ(std::get<manager_config::Error>(ko).pointer, "/remote/https/ca_certificate");
    EXPECT_NE(std::get<manager_config::Error>(ko).message.find("file not found"), std::string::npos);
    std::filesystem::remove_all(dir);
}

// ---------------------------------------------------------------------------------------------------
// validateAll: every problem in one run (wazuh-manager-conf validate)
// ---------------------------------------------------------------------------------------------------

namespace
{
    std::vector<std::string> pointers(const std::vector<manager_config::Error>& errors)
    {
        std::vector<std::string> result;
        for (const auto& error : errors)
        {
            result.push_back(error.pointer);
        }
        return result;
    }

    std::string render(const std::vector<manager_config::Error>& errors)
    {
        std::string text;
        for (const auto& error : errors)
        {
            text += error.what() + "\n";
        }
        return text;
    }
} // namespace

TEST(ValidateAll, ReportsEveryProblemInTheOrderOfTheFile)
{
    // A 4.x leftover in miniature: a duplicate, a wrong type, an unknown option inside a section, an unknown
    // section and a section missing its mandatory option. One run reports all five, in the order of the file,
    // the missing option after the problems of the object it is missing from.
    const std::string xml = "<wazuh_config>"
                            "<auth><port>1515</port><port>1516</port><use_password>true</use_password></auth>"
                            "<global><jsonout_output>yes</jsonout_output></global>"
                            "<alerts><log_alert_level>3</log_alert_level></alerts>"
                            "<cluster><node_type>master</node_type></cluster>" +
                            std::string {INDEXER_SECTION} + "</wazuh_config>";
    const auto errors = manager_config::validateAll(xml, noFiles());
    const std::vector<std::string> expected {
        "/auth/port", "/auth/use_password", "/global/jsonout_output", "/alerts", "/cluster"};
    ASSERT_EQ(pointers(errors), expected) << render(errors);
    EXPECT_NE(errors[0].message.find("duplicate element <port>"), std::string::npos) << errors[0].what();
    EXPECT_NE(errors[1].message.find("booleans are yes/no"), std::string::npos) << errors[1].what();
    EXPECT_NE(errors[2].message.find("unknown option"), std::string::npos) << errors[2].what();
    EXPECT_NE(errors[2].message.find("[schema /properties/global]"), std::string::npos) << errors[2].what();
    EXPECT_NE(errors[3].message.find("[schema /]"), std::string::npos) << errors[3].what();
    EXPECT_NE(errors[4].message.find("'required'): key"), std::string::npos) << errors[4].what();
    // The fail-fast loader the daemons use stops at the first of them.
    EXPECT_EQ(parseKo(xml).pointer, "/auth/port");
}

TEST(ValidateAll, SchemaErrorsAreWordedAsTheFailFastLoaderWordsThem)
{
    for (const std::string body : {"<auth><use_password>true</use_password></auth>",
                                   "<remote><https><port>70000</port></https></remote>",
                                   "<github><enabled>yes</enabled></github>",
                                   "<remote><https><bind_addr>any</bind_addr></https></remote>"})
    {
        const auto errors = manager_config::validateAll(wrap(body), noFiles());
        ASSERT_EQ(errors.size(), 1u) << body << "\n" << render(errors);
        const auto single = parseKo(wrap(body));
        EXPECT_EQ(errors[0].pointer, single.pointer) << body;
        EXPECT_EQ(errors[0].message, single.message) << body;
    }
}

TEST(ValidateAll, SemanticsRunAlongsideSchemaErrors)
{
    const auto errors = manager_config::validateAll(wrap("<remote><https><port>1516</port><foo>1</foo></https></remote>"
                                                         "<auth><ssl_manager_cert>x.pem</ssl_manager_cert></auth>"),
                                                    noFiles());
    const std::vector<std::string> expected {"/remote/https/foo", "/auth/ssl_manager_key", "/cluster/port"};
    EXPECT_EQ(pointers(errors), expected) << render(errors);
}

TEST(ValidateAll, StructuralProblemsDoNotHideTheRest)
{
    const auto errors = manager_config::validateAll(
        wrap("<auth>stray<port>1515</port></auth>"
             "<indexer><hosts><url>https://a:9200</url><host>https://b:9200</host></hosts></indexer>"
             "<remote><https><port>0</port></https></remote>"),
        noFiles());
    // wrap() appends a second <indexer>: reported as a duplicate, after the problems of the first one.
    const std::vector<std::string> expected {"/auth", "/indexer/hosts", "/indexer", "/remote/https/port"};
    EXPECT_EQ(pointers(errors), expected) << render(errors);
}

TEST(ValidateAll, AnUnknownElementIsReportedOnceWhateverItHolds)
{
    // 4.x blocks repeat (<localfile>) and repeat their children (<ignore>): the operator removes the block, so
    // it is reported once, not once per repeat or per problem inside it. A known option still reports its own
    // duplicate.
    const auto errors = manager_config::validateAll(
        wrap("<syscheck><ignore>/a</ignore><ignore>/b</ignore>stray<x><y>1</y><y>2</y></x></syscheck>"
             "<localfile><location>a</location></localfile><localfile><location>b</location></localfile>"
             "<auth><port>1515</port><port>1516</port><port>1517</port><bogus>1</bogus><bogus>2</bogus></auth>"),
        noFiles());
    const std::vector<std::string> expected {"/auth/port", "/auth/port", "/syscheck", "/localfile", "/auth/bogus"};
    EXPECT_EQ(pointers(errors), expected) << render(errors);
}

TEST(ValidateAll, MalformedXmlIsTheOnlyError)
{
    const auto errors = manager_config::validateAll(wrap("<global>a & b</global>"), noFiles());
    ASSERT_EQ(errors.size(), 1u) << render(errors);
    EXPECT_EQ(errors[0].message.rfind("invalid XML: ", 0), 0u) << errors[0].what();
}

TEST(ValidateAll, AgreesWithTheLoaderOnEveryVector)
{
    for (const auto& entry : std::filesystem::directory_iterator(VECTORS / "valid"))
    {
        if (entry.path().extension() == ".conf")
        {
            EXPECT_TRUE(manager_config::validateAll(slurp(entry.path()), noFiles()).empty()) << entry.path();
        }
    }
    for (const auto& entry : std::filesystem::directory_iterator(VECTORS / "invalid"))
    {
        const auto name = entry.path().stem().string();
        const auto expected = json(slurp(VECTORS / "expected" / (name + ".json")));
        const auto errors = manager_config::validateAll(slurp(entry.path()), noFiles());
        // The first problem of the file is the one the fail-fast loader stops at, worded the same way (a vector
        // may break more than one rule: duplicate-element also omits the mandatory sections).
        ASSERT_FALSE(errors.empty()) << name;
        EXPECT_EQ(errors[0].pointer, std::string {expected["pointer"].GetString()}) << name;
        EXPECT_EQ(errors[0].what(), parseKo(slurp(entry.path())).what()) << name;
    }
}

TEST(ValidateAll, FileErrorsAreTheOnlyError)
{
    const auto errors = manager_config::validateFileAll(VECTORS / "does-not-exist.conf", noFiles());
    ASSERT_EQ(errors.size(), 1u);
    EXPECT_NE(errors[0].message.find("not found"), std::string::npos) << errors[0].what();
}

// ---------------------------------------------------------------------------------------------------
// C API
// ---------------------------------------------------------------------------------------------------

TEST(CApi, LoadSectionDocumentValidateFree)
{
    const auto home = std::filesystem::temp_directory_path() / "manager_config_utest_capi";
    std::filesystem::create_directories(home / "etc" / "certs");
    const std::vector<std::string> checked {"remoted.pem", "remoted-key.pem", "root-ca.pem"};
    for (const auto& name : checked)
    {
        std::ofstream(home / "etc" / "certs" / name) << "x";
    }
    // The installer writes absolute /etc/wazuh-manager/certs/... paths; a copy with relative ones resolves
    // against `home` instead of the build host's real configuration directory. Only the files checked for
    // existence move: indexer.ssl.* must stay in /etc/wazuh-manager/certs, which is checked without the files.
    std::string generated;
    for (const auto& [name, text] : yaml_twins::twins())
    {
        if (name == "generated-manager")
        {
            generated = text;
        }
    }
    ASSERT_FALSE(generated.empty());
    for (const auto& name : checked)
    {
        const std::string absolute {"/etc/wazuh-manager/certs/" + name + "\""};
        for (auto at = generated.find(absolute); at != std::string::npos; at = generated.find(absolute, at))
        {
            generated.replace(at, absolute.size(), "etc/certs/" + name + "\"");
        }
    }
    const auto file = (home / "generated-manager.yml").string();
    std::ofstream(file) << generated;
    char err[512] = {0};
    mconf_t* conf = nullptr;
    // check_files == 0: the daemons load without requiring the certificate files (`-t` checks them)
    mconf_t* unchecked = nullptr;
    const auto emptyHome = std::filesystem::temp_directory_path() / "manager_config_utest_capi_empty";
    std::filesystem::create_directories(emptyHome);
    EXPECT_EQ(mconf_load(file.c_str(), emptyHome.c_str(), &unchecked, err, sizeof err), -1);
    EXPECT_EQ(unchecked, nullptr);
    ASSERT_EQ(mconf_load_ex(file.c_str(), emptyHome.c_str(), 0, &unchecked, err, sizeof err), 0) << err;
    mconf_free(unchecked);
    std::filesystem::remove_all(emptyHome);
    ASSERT_EQ(mconf_load(file.c_str(), home.c_str(), &conf, err, sizeof err), 0) << err;
    ASSERT_NE(conf, nullptr);
    char* remote = mconf_section_json(conf, "remote");
    ASSERT_NE(remote, nullptr);
    EXPECT_EQ(rapidjson::Pointer("/https/port").Get(json(remote))->GetInt(), 1517);
    std::free(remote);
    EXPECT_EQ(mconf_section_json(conf, "syscheck"), nullptr);
    char* whole = mconf_document_json(conf);
    ASSERT_NE(whole, nullptr);
    EXPECT_TRUE(json(whole).HasMember("cluster"));
    std::free(whole);
    mconf_free(conf);

    EXPECT_EQ(mconf_validate(file.c_str(), home.c_str(), err, sizeof err), 0) << err;
    const auto invalid = (home / "invalid.yml").string();
    std::ofstream(invalid) << "auth:\n  use_password: \"yes\"\n";
    EXPECT_EQ(mconf_validate(invalid.c_str(), nullptr, err, sizeof err), -1);
    EXPECT_STREQ(std::string(err).substr(0, 18).c_str(), "/auth/use_password");
    EXPECT_EQ(mconf_load("/nonexistent.yml", nullptr, &conf, err, sizeof err), -1);
    EXPECT_EQ(conf, nullptr);
    mconf_free(nullptr); // no-op
    std::filesystem::remove_all(home);
}

TEST(Schema, EmbeddedSchemaPinsTheLeafCount)
{
    const auto schema = json(std::string {manager_config::schemaJson()});
    std::size_t leaves = 0;
    const std::function<void(const rapidjson::Value&)> walk = [&](const rapidjson::Value& node)
    {
        const auto props = node.FindMember("properties");
        if (props == node.MemberEnd())
        {
            return;
        }
        for (auto it = props->value.MemberBegin(); it != props->value.MemberEnd(); ++it)
        {
            if (it->value.HasMember("properties"))
            {
                walk(it->value);
            }
            else
            {
                ++leaves;
            }
        }
    };
    walk(schema);
    // Bump this deliberately, never to make the test pass: it is the guard that a schema option was
    // added or removed on purpose. Last changed by remote.https.groups and indexer.ssl.verify_certificates
    // (69 -> 71).
    EXPECT_EQ(leaves, 71u);
}
