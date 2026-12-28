/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "mockFsProbe.hpp"
#include "moduleConfig.hpp"
#include "moduleLogCapture.hpp"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <cstring>

using ::testing::NiceMock;
using ::testing::Return;

namespace
{
    hc_config_t minimalConfig()
    {
        hc_config_t config {};
        std::strncpy(config.server_host, "manager.example", sizeof(config.server_host) - 1);
        std::strncpy(config.agent_id, "001", sizeof(config.agent_id) - 1);
        config.verify_mode = HC_VERIFY_NONE;
        return config;
    }

    const LogFn TEST_LOG {"https-client-test"}; // Sink unset: LOGFN_* are no-ops.
} // namespace

TEST(ModuleConfigTest, DefaultsAppliedOnZeroFields)
{
    const auto typed = ModuleConfig::fromC(minimalConfig());
    EXPECT_EQ(443, typed.serverPort);
    EXPECT_EQ(1024u * 1024u, typed.batchSizeBytes);
    EXPECT_EQ(10000u, typed.batchIntervalMs);
    EXPECT_EQ(4u, typed.bufferCapMultiplier);
    EXPECT_EQ(10u, typed.notifyIntervalS);
    EXPECT_EQ(60u, typed.rejectedRetryIntervalS);
    EXPECT_EQ(10000u, typed.requestTimeoutMs);
    EXPECT_EQ(HC_DEFAULT_ENROLL_TIMEOUT_MS, typed.enrollTimeoutMs);
    EXPECT_EQ(90000u, typed.statefulTimeoutMs);
    EXPECT_EQ(1000u, typed.backoffBaseMs);
    EXPECT_EQ(60000u, typed.backoffCapMs);
    EXPECT_EQ(5000u, typed.drainTimeoutMs);
    EXPECT_EQ(200ULL * 1024 * 1024, typed.wpkMaxDownloadBytes);
    EXPECT_EQ(1024ULL * 1024 * 1024, typed.configMaxDownloadBytes);
    EXPECT_EQ(4u, typed.controlMaxAttempts);
    EXPECT_EQ(5u, typed.statelessMaxAttempts);
    EXPECT_EQ(5u, typed.statefulMaxAttempts);
    EXPECT_EQ(2u, typed.downloadMaxAttempts);
    EXPECT_EQ(2u, typed.producerPauseThreshold);
    EXPECT_EQ(300u, typed.configDeferMaxS);
    EXPECT_FALSE(typed.statsEnabled);
    EXPECT_EQ(60u, typed.statsIntervalS);
    EXPECT_FALSE(typed.configReportEnabled);
    EXPECT_EQ(3600u, typed.configReportIntervalS);
    EXPECT_FALSE(typed.httpsCompressionEnabled);
}

TEST(ModuleConfigTest, ZeroedVerifyModeIsFullFailClosed)
{
    hc_config_t config {};
    EXPECT_EQ(HC_VERIFY_FULL, ModuleConfig::fromC(config).verifyMode);
}

TEST(ModuleConfigTest, ExplicitValuesAreKept)
{
    auto config = minimalConfig();
    config.server_port = 27840;
    config.batch_size_bytes = 2048;
    config.notify_interval_s = 5;
    config.request_timeout_ms = 25000;
    config.enroll_timeout_ms = 45000;
    config.stateful_timeout_ms = 300000;
    config.backoff_base_ms = 500;
    config.backoff_cap_ms = 30000;
    config.control_max_attempts = 2;
    config.stateless_max_attempts = 3;
    config.stateful_max_attempts = 3;
    config.download_max_attempts = 1;
    config.producer_pause_threshold = 5;
    config.config_defer_max_s = 60;
    const auto typed = ModuleConfig::fromC(config);
    EXPECT_EQ(27840, typed.serverPort);
    EXPECT_EQ(2048u, typed.batchSizeBytes);
    EXPECT_EQ(5u, typed.notifyIntervalS);
    EXPECT_EQ(25000u, typed.requestTimeoutMs);
    EXPECT_EQ(45000u, typed.enrollTimeoutMs);
    EXPECT_EQ(300000u, typed.statefulTimeoutMs);
    EXPECT_EQ(500u, typed.backoffBaseMs);
    EXPECT_EQ(30000u, typed.backoffCapMs);
    EXPECT_EQ(2u, typed.controlMaxAttempts);
    EXPECT_EQ(3u, typed.statelessMaxAttempts);
    EXPECT_EQ(3u, typed.statefulMaxAttempts);
    EXPECT_EQ(1u, typed.downloadMaxAttempts);
    EXPECT_EQ(5u, typed.producerPauseThreshold);
    EXPECT_EQ(60u, typed.configDeferMaxS);
}

TEST(ModuleConfigTest, UnterminatedFixedFieldIsBounded)
{
    auto config = minimalConfig();
    std::memset(config.agent_id, 'A', sizeof(config.agent_id)); // No NUL at all.
    const auto typed = ModuleConfig::fromC(config);
    EXPECT_EQ(sizeof(config.agent_id), typed.agentId.size());
    EXPECT_EQ(std::string(sizeof(config.agent_id), 'A'), typed.agentId);
}

TEST(ModuleConfigTest, BaseUrlFormat)
{
    auto config = minimalConfig();
    config.server_port = 27840;
    EXPECT_EQ("https://manager.example:27840", ModuleConfig::fromC(config).baseUrl());
}

TEST(ModuleConfigTest, BaseUrlBracketsIpv6Literals)
{
    auto config = minimalConfig();
    std::strncpy(config.server_host, "2001:db8::1", sizeof(config.server_host) - 1);
    config.server_port = 443;
    // The IPv6 literal must be bracketed so the last group is not read as a port.
    EXPECT_EQ("https://[2001:db8::1]:443", ModuleConfig::fromC(config).baseUrl());
}

TEST(ModuleConfigTest, BaseUrlLeavesIpv4AndHostnamesUnbracketed)
{
    auto ipv4 = minimalConfig();
    std::strncpy(ipv4.server_host, "10.0.0.1", sizeof(ipv4.server_host) - 1);
    ipv4.server_port = 8443;
    EXPECT_EQ("https://10.0.0.1:8443", ModuleConfig::fromC(ipv4).baseUrl());
}

// #38492/#38491: reverse-proxy path segment, <endpoint>. baseUrl() stays
// deliberately unaware of it (BaseUrlFormat etc. above already pin that) --
// the manager routes on the literal wire request-target (prefix included;
// the bearer does not bind it), so the prefix is folded into
// HttpRequestSpec::target instead (RetrySender::attemptOnce, EnrollClient::performOnce),
// not into the authority baseUrl() builds. See retrySender_test.cpp for the
// URL/signature composition tests.

TEST(ModuleConfigTest, ServerEndpointIsEmptyByDefault)
{
    EXPECT_EQ("", ModuleConfig::fromC(minimalConfig()).serverEndpoint);
}

TEST(ModuleConfigTest, ServerEndpointIsKeptVerbatimWhenConfigured)
{
    auto config = minimalConfig();
    std::strncpy(config.server_endpoint, "wazuh-manager", sizeof(config.server_endpoint) - 1);
    EXPECT_EQ("wazuh-manager", ModuleConfig::fromC(config).serverEndpoint);
}

TEST(ModuleConfigTest, ValidateRejectsMissingHostOrId)
{
    NiceMock<MockFsProbe> fsProbe;
    auto noHost = minimalConfig();
    noHost.server_host[0] = '\0';
    EXPECT_FALSE(ModuleConfig::fromC(noHost).validate(fsProbe, TEST_LOG));

    auto noId = minimalConfig();
    noId.agent_id[0] = '\0';
    EXPECT_FALSE(ModuleConfig::fromC(noId).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, ValidateRejectsUnknownVerifyMode)
{
    NiceMock<MockFsProbe> fsProbe;
    auto config = minimalConfig();
    config.verify_mode = 7;
    EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, FullModeFailsClosedWithoutCa)
{
    ::testing::StrictMock<MockFsProbe> fsProbe; // Probe must not even be asked.
    auto config = minimalConfig();
    config.verify_mode = HC_VERIFY_FULL;
    EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, FullModeFailsClosedWhenCaUnreadable)
{
    MockFsProbe fsProbe;
    auto config = minimalConfig();
    config.verify_mode = HC_VERIFY_FULL;
    std::strncpy(config.ca_path, "/etc/ca.pem", sizeof(config.ca_path) - 1);
    EXPECT_CALL(fsProbe, isReadableFile("/etc/ca.pem")).WillOnce(Return(false));
    EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, FullModeValidWithReadableCa)
{
    MockFsProbe fsProbe;
    auto config = minimalConfig();
    config.verify_mode = HC_VERIFY_FULL;
    std::strncpy(config.ca_path, "/etc/ca.pem", sizeof(config.ca_path) - 1);
    EXPECT_CALL(fsProbe, isReadableFile("/etc/ca.pem")).WillOnce(Return(true));
    EXPECT_TRUE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, CertModeAlsoRequiresCa)
{
    NiceMock<MockFsProbe> fsProbe;
    auto config = minimalConfig();
    config.verify_mode = HC_VERIFY_CERT;
    EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, NoneModeIsValidWithoutCa)
{
    NiceMock<MockFsProbe> fsProbe;
    EXPECT_TRUE(ModuleConfig::fromC(minimalConfig()).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, SystemModeValidWithoutCaWhenBundleFound)
{
    MockFsProbe fsProbe;
    auto config = minimalConfig();
    config.verify_mode = HC_VERIFY_SYSTEM;
#if !defined(WIN32) && !defined(__APPLE__)
    EXPECT_CALL(fsProbe, findSystemCaBundle()).WillOnce(Return("/etc/ssl/certs/ca-certificates.crt"));
#endif
    EXPECT_TRUE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, SystemModeFailsClosedWhenCaIsSet)
{
    ::testing::StrictMock<MockFsProbe> fsProbe; // Probe must not even be asked.
    auto config = minimalConfig();
    config.verify_mode = HC_VERIFY_SYSTEM;
    std::strncpy(config.ca_path, "/etc/ca.pem", sizeof(config.ca_path) - 1);
    EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

// Symmetric with the generic fallthrough's readability check on caPath (see the CA-not-
// readable test above): config.c/w_agent_validate_ssl_ca additionally parses the anchor as an
// X.509 certificate before the module ever starts, but this module's own validation should
// not silently accept a fallback path that vanished or lost read permission since then either.
// Not platform-gated: on Windows/macOS findSystemCaBundle() is never called at all (no
// expectation is set on it here), and the readability check itself is not Linux-only.
TEST(ModuleConfigTest, SystemModeFailsClosedWhenFallbackAnchorIsUnreadable)
{
    MockFsProbe fsProbe;
    auto config = minimalConfig();
    config.verify_mode = HC_VERIFY_SYSTEM;
    std::strncpy(config.system_fallback_ca_path, "/var/ossec/etc/certs/root-ca.pem",
                 sizeof(config.system_fallback_ca_path) - 1);
    EXPECT_CALL(fsProbe, isReadableFile("/var/ossec/etc/certs/root-ca.pem")).WillOnce(Return(false));
    EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

#if !defined(WIN32) && !defined(__APPLE__)
TEST(ModuleConfigTest, SystemModeFailsClosedWhenNoBundleFound)
{
    MockFsProbe fsProbe;
    auto config = minimalConfig();
    config.verify_mode = HC_VERIFY_SYSTEM;
    EXPECT_CALL(fsProbe, findSystemCaBundle()).WillOnce(Return(""));
    EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

// #39123: no OS bundle alone no longer fails closed here -- CurlPerformer's fallback still
// gets a chance to try system_fallback_ca_path at the first handshake. Both absent (the
// test above) is the one combination this static check can already rule out.
TEST(ModuleConfigTest, SystemModeValidWithoutBundleWhenFallbackAnchorConfigured)
{
    MockFsProbe fsProbe;
    auto config = minimalConfig();
    config.verify_mode = HC_VERIFY_SYSTEM;
    std::strncpy(config.system_fallback_ca_path, "/var/ossec/etc/certs/root-ca.pem",
                 sizeof(config.system_fallback_ca_path) - 1);
    EXPECT_CALL(fsProbe, findSystemCaBundle()).WillOnce(Return(""));
    EXPECT_CALL(fsProbe, isReadableFile("/var/ossec/etc/certs/root-ca.pem")).WillOnce(Return(true));
    EXPECT_TRUE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

// An OS bundle IS found, so systemFallbackCaPath is not load-bearing for startup to
// succeed -- but it is still readable-checked whenever it is configured (the runtime fallback
// in curlPerformer.cpp can still reach it, since an OS bundle existing does not mean it will
// vouch for this particular manager), so an unreadable one fails closed here too.
TEST(ModuleConfigTest, SystemModeFailsClosedWhenFallbackAnchorIsUnreadableEvenWithBundleFound)
{
    MockFsProbe fsProbe;
    auto config = minimalConfig();
    config.verify_mode = HC_VERIFY_SYSTEM;
    std::strncpy(config.system_fallback_ca_path, "/var/ossec/etc/certs/root-ca.pem",
                 sizeof(config.system_fallback_ca_path) - 1);
    EXPECT_CALL(fsProbe, findSystemCaBundle()).WillOnce(Return("/etc/ssl/certs/ca-certificates.crt"));
    EXPECT_CALL(fsProbe, isReadableFile("/var/ossec/etc/certs/root-ca.pem")).WillOnce(Return(false));
    EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}
#endif

// -----------------------------------------------------------------------------
// Paired timing options. getDefine_Int_default() range-checks each option on its
// own, so an inverted pair is reachable from two individually valid values --
// nothing else relates them.
// -----------------------------------------------------------------------------

TEST(ModuleConfigTest, ValidateRejectsInvertedBackoffBounds)
{
    NiceMock<MockFsProbe> fsProbe;
    auto config = minimalConfig();
    config.backoff_base_ms = 60000;
    config.backoff_cap_ms = 1000;
    EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, ValidateAcceptsEqualPairedBounds)
{
    NiceMock<MockFsProbe> fsProbe;
    auto config = minimalConfig();
    config.backoff_base_ms = 2000;
    config.backoff_cap_ms = 2000;
    EXPECT_TRUE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, ClientCertRequiresBothHalves)
{
    NiceMock<MockFsProbe> fsProbe;
    ON_CALL(fsProbe, isReadableFile(::testing::_)).WillByDefault(Return(true));

    auto certOnly = minimalConfig();
    std::strncpy(certOnly.client_cert, "/etc/agent.pem", sizeof(certOnly.client_cert) - 1);
    EXPECT_FALSE(ModuleConfig::fromC(certOnly).validate(fsProbe, TEST_LOG));

    auto keyOnly = minimalConfig();
    std::strncpy(keyOnly.client_key, "/etc/agent.key", sizeof(keyOnly.client_key) - 1);
    EXPECT_FALSE(ModuleConfig::fromC(keyOnly).validate(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, ClientCertFilesMustBeReadable)
{
    MockFsProbe fsProbe;
    auto config = minimalConfig();
    std::strncpy(config.client_cert, "/etc/agent.pem", sizeof(config.client_cert) - 1);
    std::strncpy(config.client_key, "/etc/agent.key", sizeof(config.client_key) - 1);
    EXPECT_CALL(fsProbe, isReadableFile("/etc/agent.pem")).WillOnce(Return(false));
    EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

// The rejection names which of the two files is missing, and where it was looked for.
TEST(ModuleConfigTest, UnreadableClientCertOrKeyIsNamedWithItsPath)
{
    captureTheModuleLog();

    {
        MockFsProbe fsProbe;
        auto config = minimalConfig();
        std::strncpy(config.client_cert, "/etc/agent.pem", sizeof(config.client_cert) - 1);
        std::strncpy(config.client_key, "/etc/agent.key", sizeof(config.client_key) - 1);
        EXPECT_CALL(fsProbe, isReadableFile("/etc/agent.pem")).WillOnce(Return(false));
        EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
    }

    {
        MockFsProbe fsProbe;
        auto config = minimalConfig();
        std::strncpy(config.client_cert, "/etc/agent.pem", sizeof(config.client_cert) - 1);
        std::strncpy(config.client_key, "/etc/agent.key", sizeof(config.client_key) - 1);
        EXPECT_CALL(fsProbe, isReadableFile("/etc/agent.pem")).WillOnce(Return(true));
        EXPECT_CALL(fsProbe, isReadableFile("/etc/agent.key")).WillOnce(Return(false));
        EXPECT_FALSE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
    }

    const auto cert = loggedAt(ERROR_LEVEL, "client certificate");
    const auto key = loggedAt(ERROR_LEVEL, "client key");
    stopCapturingTheModuleLog();

    ASSERT_EQ(cert.size(), 1U);
    EXPECT_EQ(cert[0], "Config rejected: the client certificate '/etc/agent.pem' is missing or not readable.");
    ASSERT_EQ(key.size(), 1U);
    EXPECT_EQ(key[0], "Config rejected: the client key '/etc/agent.key' is missing or not readable.");
}

TEST(ModuleConfigTest, ClientCertValidWhenBothReadable)
{
    MockFsProbe fsProbe;
    auto config = minimalConfig();
    std::strncpy(config.client_cert, "/etc/agent.pem", sizeof(config.client_cert) - 1);
    std::strncpy(config.client_key, "/etc/agent.key", sizeof(config.client_key) - 1);
    EXPECT_CALL(fsProbe, isReadableFile("/etc/agent.pem")).WillOnce(Return(true));
    EXPECT_CALL(fsProbe, isReadableFile("/etc/agent.key")).WillOnce(Return(true));
    EXPECT_TRUE(ModuleConfig::fromC(config).validate(fsProbe, TEST_LOG));
}

// validateTransport() (#38465): the same TLS/client-cert matrix as validate(),
// but callable with no agent_id -- an enrolling agent has none yet.

TEST(ModuleConfigTest, ValidateTransportIgnoresMissingAgentId)
{
    NiceMock<MockFsProbe> fsProbe;
    auto config = minimalConfig();
    config.agent_id[0] = '\0';
    config.server_host[0] = '\0';
    EXPECT_TRUE(ModuleConfig::fromC(config).validateTransport(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, ValidateTransportStillFailsClosedWithoutCa)
{
    ::testing::StrictMock<MockFsProbe> fsProbe; // Probe must not even be asked.
    auto config = minimalConfig();
    config.agent_id[0] = '\0';
    config.verify_mode = HC_VERIFY_FULL;
    EXPECT_FALSE(ModuleConfig::fromC(config).validateTransport(fsProbe, TEST_LOG));
}

TEST(ModuleConfigTest, ValidateTransportStillRequiresBothClientCertHalves)
{
    NiceMock<MockFsProbe> fsProbe;
    ON_CALL(fsProbe, isReadableFile(::testing::_)).WillByDefault(Return(true));
    auto config = minimalConfig();
    config.agent_id[0] = '\0';
    std::strncpy(config.client_cert, "/etc/agent.pem", sizeof(config.client_cert) - 1);
    EXPECT_FALSE(ModuleConfig::fromC(config).validateTransport(fsProbe, TEST_LOG));
}
