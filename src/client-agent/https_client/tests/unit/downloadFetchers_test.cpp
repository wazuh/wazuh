/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/*
 * What the two /download fetchers ask for (#38514): the config download offers zstd and the WPK
 * download offers nothing. A WPK is already compressed, and #40900's manager never encodes one,
 * so the offer would only buy decoding nobody needs. What curl does with the offer is covered by
 * configDownload_component_test.cpp.
 */

#include "configFetcher.hpp"
#include "digest.hpp"
#include "fakeSysSeams.hpp"
#include "https_client.h"
#include "jwtSigner.hpp"
#include "keyProvider.hpp"
#include "mockCallbackSink.hpp"
#include "mockHttpPerformer.hpp"
#include "moduleLogCapture.hpp"
#include "wpkFetcher.hpp"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <cerrno>
#include <system_error>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <functional>
#include <string>
#include <utility>

using ::testing::_;
using ::testing::DoAll;
using ::testing::Invoke;
using ::testing::NiceMock;
using ::testing::Return;
using ::testing::SaveArg;

namespace
{
    /// A 404: not retried, so each fetch() hands exactly one spec to the performer.
    HttpResponse notFound()
    {
        HttpResponse response;
        response.status = TransportStatus::Ok;
        response.httpCode = 404;
        return response;
    }

    class DownloadFetchersTest : public ::testing::Test
    {
        protected:
            DownloadFetchersTest()
                : m_signer("001", m_keyProvider)
                , m_config(makeConfig())
                , m_spoolFactory(::testing::TempDir())
                , m_authGate(m_sink, [] {})
            , m_configFetcher(m_config, m_performer, m_signer, m_clock, m_random, m_spoolFactory, m_authGate,
                              m_compressionGate)
            , m_wpkFetcher(m_config, m_performer, m_signer, m_clock, m_random, m_spoolFactory, m_authGate,
                           m_compressionGate)
            {
            }

            static ModuleConfig makeConfig()
            {
                hc_config_t config {};
                std::strncpy(config.server_host, "127.0.0.1", sizeof(config.server_host) - 1);
                std::strncpy(config.agent_id, "001", sizeof(config.agent_id) - 1);
                config.verify_mode = HC_VERIFY_NONE;
                return ModuleConfig::fromC(config);
            }

            /// The spec the performer received for the one attempt `fetch` makes.
            template<typename Fetch>
            HttpRequestSpec sentBy(Fetch fetch)
            {
                HttpRequestSpec sent;
                EXPECT_CALL(m_performer, perform(_)).WillOnce(DoAll(SaveArg<0>(&sent), Return(notFound())));
                EXPECT_EQ(nullptr, fetch());
                return sent;
            }

            ConfigKeyProvider m_keyProvider {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"};
            JwtSigner m_signer;
            ModuleConfig m_config;
            FakeClock m_clock;
            ScriptedRandom m_random {{0.0}};
            NiceMock<MockCallbackSink> m_sink;
            MockHttpPerformer m_performer;
            TempSpoolFactory m_spoolFactory;
            AuthGate m_authGate;
            CompressionGate m_compressionGate;
            FakeWaiter m_waiter;
            ConfigFetcher m_configFetcher;
            WpkFetcher m_wpkFetcher;
    };
} // namespace

TEST_F(DownloadFetchersTest, TheConfigDownloadOffersZstd)
{
    const auto sent = sentBy([this]
    {
        return m_configFetcher.fetch("0123abcd", "cfg-token", m_waiter).file;
    });

    EXPECT_EQ("/download", sent.target);
    EXPECT_EQ("zstd", sent.acceptEncoding);
}

TEST_F(DownloadFetchersTest, TheConfigDownloadIsCappedByItsOwnOption)
{
    m_config.configMaxDownloadBytes = 12345;

    const auto sent = sentBy([this]
    {
        return m_configFetcher.fetch("0123abcd", "cfg-token", m_waiter).file;
    });

    EXPECT_EQ(12345u, sent.maxResponseBytes);
}

TEST_F(DownloadFetchersTest, TheWpkDownloadOffersNoEncoding)
{
    const auto sent = sentBy([this]
    {
        return m_wpkFetcher.fetch("wazuh_agent.wpk", "0123abcd", m_waiter);
    });

    EXPECT_EQ("/download", sent.target);
    EXPECT_TRUE(sent.acceptEncoding.empty());
}

namespace
{
    HttpResponse failedAttempt(TransportStatus status, std::string curlError, bool decodingFailed)
    {
        HttpResponse response;
        response.status = status;
        response.curlError = std::move(curlError);
        response.contentDecodingFailed = decodingFailed;
        return response;
    }

    const HttpResponse UNDECODABLE = failedAttempt(TransportStatus::OtherError, "(61) Unrecognized content encoding type", true);

    constexpr auto UNDECODABLE_WARNING = "could not be decoded";

    /// What ConfigFetcher logs about failed config downloads.
    class ConfigDownloadLogTest : public DownloadFetchersTest
    {
        protected:
            void SetUp() override
            {
                captureTheModuleLog();
                EXPECT_CALL(m_performer, perform(_)).WillRepeatedly(Invoke([this](const HttpRequestSpec & spec)
                {
                    return m_reply(spec);
                }));
            }

            void TearDown() override
            {
                stopCapturingTheModuleLog();
            }

            void answer(const HttpResponse& response)
            {
                m_reply = [response](const HttpRequestSpec&)
                {
                    return response;
                };
            }

            /// A 200 that writes `merged` where the fetcher spools the download.
            void deliver(const std::string& merged)
            {
                m_reply = [merged](const HttpRequestSpec & spec)
                {
                    std::ofstream {spec.responseFilePath, std::ios::binary} << merged;
                    HttpResponse response;
                    response.status = TransportStatus::Ok;
                    response.httpCode = 200;
                    return response;
                };
            }

            /// One fetch() that runs its retry, as the control thread does when it isn't stopping.
            std::shared_ptr<SpoolFile> fetch(const std::string& expectedHash = "0123abcd")
            {
                m_waiter.script({true});
                return m_configFetcher.fetch(expectedHash, "cfg-token", m_waiter).file;
            }

            std::function<HttpResponse(const HttpRequestSpec&)> m_reply;
    };
} // namespace

// It comes back the same on every notify, so one line per window, counting the ones it stands for.
TEST_F(ConfigDownloadLogTest, AnUndecodableDownloadWarnsOncePerWindow)
{
    answer(UNDECODABLE);

    fetch();
    fetch();
    EXPECT_EQ(1u, loggedAt(WARNING_LEVEL, UNDECODABLE_WARNING).size());

    m_clock.advance(std::chrono::seconds {91});
    fetch();
    const auto warnings = loggedAt(WARNING_LEVEL, UNDECODABLE_WARNING);
    ASSERT_EQ(2u, warnings.size());
    EXPECT_NE(std::string::npos, warnings.back().find("(1 more suppressed in the last 90s)")) << warnings.back();
}

// After a download that worked, a decoding failure is a new incident, reported at once.
TEST_F(ConfigDownloadLogTest, ADeliveredDownloadReArmsTheWarning)
{
    const std::string merged = "#merged.mg\n";

    answer(UNDECODABLE);
    fetch();
    deliver(merged);
    EXPECT_NE(nullptr, fetch(sha256Hex(merged.data(), merged.size())));
    answer(UNDECODABLE);
    fetch();

    EXPECT_EQ(2u, loggedAt(WARNING_LEVEL, UNDECODABLE_WARNING).size());
}

TEST_F(ConfigDownloadLogTest, ARefusedCodingIsWarnedAboutWithTheRefusal)
{
    answer(failedAttempt(TransportStatus::OtherError,
                         "(23) Failed writing header; refused Content-Encoding 'zstd, zstd': more than one coding", true));

    fetch();

    const auto warnings = loggedAt(WARNING_LEVEL, UNDECODABLE_WARNING);
    ASSERT_EQ(1u, warnings.size());
    EXPECT_NE(std::string::npos, warnings.front().find("refused Content-Encoding 'zstd, zstd'")) << warnings.front();
}

// Stopping during the wait before the retry isn't a decoding problem to warn about.
TEST_F(ConfigDownloadLogTest, AShutdownBeforeTheRetryIsNotWarnedAbout)
{
    answer(UNDECODABLE);

    m_configFetcher.fetch("0123abcd", "cfg-token", m_waiter); // The waiter says stop.

    EXPECT_TRUE(loggedAt(WARNING_LEVEL, UNDECODABLE_WARNING).empty());
    EXPECT_FALSE(loggedAt(DEBUG_LEVEL, "failed (Interrupted)").empty());
}

// A gzip error page on Windows, whose curl has no zlib: the 404 is what happened, not the coding.
TEST_F(ConfigDownloadLogTest, AnUndecodableErrorReplyIsLoggedByItsStatus)
{
    auto notFound = UNDECODABLE;
    notFound.httpCode = 404;
    answer(notFound);

    fetch();

    EXPECT_TRUE(loggedAt(WARNING_LEVEL, UNDECODABLE_WARNING).empty());
    EXPECT_FALSE(loggedAt(DEBUG_LEVEL, "failed (RouteNotFound)").empty());
}

TEST_F(ConfigDownloadLogTest, AnUndecodable503StillDefersTheRetryByItsRetryAfter)
{
    auto unavailable = UNDECODABLE;
    unavailable.httpCode = 503;
    unavailable.retryAfterSeconds = 120;
    answer(unavailable);

    fetch();

    ASSERT_FALSE(m_waiter.requestedDelays().empty());
    EXPECT_EQ(std::chrono::milliseconds {120000}, m_waiter.requestedDelays().front());
}

TEST_F(ConfigDownloadLogTest, AnOversizedDownloadIsNotRetriedAndSaysSo)
{
    auto oversized = failedAttempt(TransportStatus::OtherError, "(63) Maximum file size exceeded", false);
    oversized.sizeLimitExceeded = true;
    answer(oversized);

    EXPECT_EQ(ConfigDownloadFailure::TooLarge, m_configFetcher.fetch("0123abcd", "cfg-token", m_waiter).failure);

    EXPECT_TRUE(m_waiter.requestedDelays().empty()); // No wait: no second attempt.
    EXPECT_FALSE(loggedAt(DEBUG_LEVEL, "stopped at 1073741824 bytes").empty());
}

TEST_F(ConfigDownloadLogTest, ADownloadThatCannotBeWrittenIsNotRetriedAndNamesTheFile)
{
    auto full = failedAttempt(TransportStatus::OtherError, "(23) Failure writing output to destination", false);
    full.fileWriteError = ENOSPC;
    answer(full);

    const auto download = m_configFetcher.fetch("0123abcd", "cfg-token", m_waiter);

    EXPECT_EQ(ConfigDownloadFailure::NotWritten, download.failure);
    EXPECT_EQ(0u, download.detail.find(::testing::TempDir())) << download.detail;
    EXPECT_NE(std::string::npos, download.detail.find(std::generic_category().message(ENOSPC))) << download.detail;
    EXPECT_TRUE(m_waiter.requestedDelays().empty());
}

// An error page over the cap says nothing about the size of the configuration.
TEST_F(ConfigDownloadLogTest, AnOversizedErrorReplyIsNotAnOversizedConfiguration)
{
    HttpResponse oversized = notFound();
    oversized.sizeLimitExceeded = true;
    answer(oversized);

    EXPECT_EQ(ConfigDownloadFailure::Other, m_configFetcher.fetch("0123abcd", "cfg-token", m_waiter).failure);
}

// Nor does a stalled one about how long it takes. It gets its second attempt, as before.
TEST_F(ConfigDownloadLogTest, AStalledErrorReplyIsNotASlowConfiguration)
{
    auto stalled = failedAttempt(TransportStatus::Timeout, "(28) Operation timed out", false);
    stalled.httpCode = 503;
    stalled.requestSent = true;
    answer(stalled);
    m_waiter.script({true});

    EXPECT_EQ(ConfigDownloadFailure::Other, m_configFetcher.fetch("0123abcd", "cfg-token", m_waiter).failure);
    EXPECT_EQ(1u, m_waiter.requestedDelays().size());
}

// Only once the manager has the request does a timeout say the configuration took too long.
TEST_F(ConfigDownloadLogTest, ATimeoutCountsOnlyAfterTheRequestWasSent)
{
    auto timeout = failedAttempt(TransportStatus::Timeout, "(28) Operation timed out", false);
    answer(timeout);
    m_waiter.script({true, true});
    EXPECT_EQ(ConfigDownloadFailure::Other, m_configFetcher.fetch("0123abcd", "cfg-token", m_waiter).failure);

    timeout.requestSent = true;
    answer(timeout);
    EXPECT_EQ(ConfigDownloadFailure::TimedOut, m_configFetcher.fetch("0123abcd", "cfg-token", m_waiter).failure);
}

// The next notify usually fixes these, so they stay out of the default log level.
TEST_F(ConfigDownloadLogTest, OtherFailedDownloadsStayAtDebugLevel)
{
    answer(failedAttempt(TransportStatus::Timeout, "(28) Operation timed out", false));

    fetch();

    EXPECT_TRUE(loggedAt(WARNING_LEVEL, UNDECODABLE_WARNING).empty());
    EXPECT_FALSE(loggedAt(DEBUG_LEVEL, "Config download for resource 'cfg-token' failed").empty());
}

