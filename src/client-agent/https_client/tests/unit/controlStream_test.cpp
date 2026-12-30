/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "controlStream.hpp"
#include "digest.hpp"
#include "fakeSysSeams.hpp"
#include "fakeTaskIdStore.hpp"
#include "fakeTaskReadiness.hpp"
#include "fakeVdOffsetStore.hpp"
#include "jwtSigner.hpp"
#include "mockCallbackSink.hpp"
#include "mockHttpPerformer.hpp"
#include "moduleLogCapture.hpp"

#include "external/nlohmann/json.hpp"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <memory>

using ::testing::_;
using ::testing::Invoke;
using ::testing::NiceMock;
using ::testing::Return;

namespace
{
    HttpResponse response(TransportStatus status, long code, const std::string& body = {},
                          const std::string& localIp = {}, const std::string& curlError = {})
    {
        HttpResponse value;
        value.status = status;
        value.httpCode = code;
        value.body = body;
        value.localIp = localIp;
        value.curlError = curlError;
        return value;
    }

    /// A 401 that names its failure class, as remoted renders it. Since #39064 only
    /// `unknown_agent` latches the AuthGate, so a test about the latch has to say which 401 it
    /// means -- a classless 401 is deliberately retried without ever touching the identity.
    HttpResponse authFail(const std::string& code = "unknown_agent")
    {
        return response(TransportStatus::Ok,
                        401,
                        R"({"error":"Invalid client authentication","code":")" + code + R"("})");
    }

    std::string bodyOf(const HttpRequestSpec& spec)
    {
        return std::string {reinterpret_cast<const char*>(spec.body), spec.bodyLength};
    }

    // Mirrors the manager's HashCache::getSettingsHash() (limits + cluster only,
    // agent.groups excluded) and ControlStream::computeSettingsHash() -- NOT a raw
    // hash of startupBody's bytes, since nlohmann::json always dumps object keys
    // alphabetically regardless of the literal source order.
    std::string managerSettingsHash(const std::string& startupBody)
    {
        const auto parsed = nlohmann::json::parse(startupBody);
        nlohmann::json envelope;

        if (parsed.contains("limits"))
        {
            envelope["limits"] = parsed.at("limits");
        }

        if (parsed.contains("cluster"))
        {
            envelope["cluster"] = parsed.at("cluster");
        }

        const std::string body = envelope.dump();
        return sha256Hex(body.data(), body.size());
    }

    class ControlStreamTest : public ::testing::Test
    {
        protected:
            ControlStreamTest()
                : m_signer("001", m_keyProvider)
                , m_config(makeConfig())
                , m_spoolFactory(::testing::TempDir())
                , m_configHash("abc")
                , m_caPublication(1789000010)
                , m_authGate(m_sink, [] {})
            , m_stream(m_config,
                       m_performer,
                       m_signer,
                       m_clock,
                       m_random,
                       m_sink,
                       m_spoolFactory,
                       m_configHash,
                       m_caPublication,
                       m_cluster,
                       m_authGate,
                       m_compressionGate,
                       m_taskStore,
                       m_vdOffsetStore,
                       [this] { return m_hostJson; },
                       &m_readiness)
            {
            }

            static ModuleConfig makeConfig()
            {
                hc_config_t config {};
                std::strncpy(config.server_host, "127.0.0.1", sizeof(config.server_host) - 1);
                std::strncpy(config.agent_id, "001", sizeof(config.agent_id) - 1);
                std::strncpy(config.version, "5.1.0", sizeof(config.version) - 1);
                std::strncpy(config.config_checksum, "abc", sizeof(config.config_checksum) - 1);
                config.verify_mode = HC_VERIFY_NONE;
                auto typed = ModuleConfig::fromC(config);
                // Disable the unknown_agent retries so the latch is hit directly.
                typed.unknownAgentRetryBound = std::chrono::milliseconds {0};
                return typed;
            }

            ConfigKeyProvider m_keyProvider {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"};
            JwtSigner m_signer;
            ModuleConfig m_config;
            FakeClock m_clock;
            ScriptedRandom m_random {{0.0}};
            NiceMock<MockCallbackSink> m_sink;
            MockHttpPerformer m_performer;
            TempSpoolFactory m_spoolFactory;
            ConfigHashState m_configHash;
            CaPublicationState m_caPublication;
            ClusterIdentity m_cluster;
            AuthGate m_authGate;
            CompressionGate m_compressionGate;
            FakeWaiter m_waiter;
            FakeTaskIdStore m_taskStore;
            FakeVdOffsetStore m_vdOffsetStore;
            FakeTaskReadiness m_readiness;
            std::string m_hostJson; ///< Injected Notify host block ("" -> omitted).
            ControlStream m_stream;
    };
} // namespace

TEST_F(ControlStreamTest, StartupBodyCarriesTypeAndVersionOnly)
{
    std::string sent;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        sent = bodyOf(spec);
        EXPECT_EQ("/control", spec.target);
        return response(TransportStatus::Ok, 200, R"({"limits":{}})");
    }));

    EXPECT_TRUE(m_stream.step(m_waiter));
    EXPECT_NE(std::string::npos, sent.find("\"type\":\"startup\""));
    EXPECT_NE(std::string::npos, sent.find("\"version\":\"5.1.0\""));
    // C.1: the config hash travels in Notify, never in the startup request.
    EXPECT_EQ(std::string::npos, sent.find("config_hash"));
    EXPECT_EQ(std::string::npos, sent.find("config_checksum"));
}

TEST_F(ControlStreamTest, FastFollowupArmedOnceAfterStartupAccepted)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, R"({"limits":{}})")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, R"({})")));

    m_stream.step(m_waiter); // Startup accepted: hashes/tasks only arrive on the
    // Notify that follows, so the caller shouldn't idle a
    // full notify cycle before sending one.
    EXPECT_TRUE(m_stream.consumeFastFollowup());
    EXPECT_FALSE(m_stream.consumeFastFollowup()); // Consume-once: not re-armed on read.

    m_stream.step(m_waiter); // Notify: no Startup accepted this cycle.
    EXPECT_FALSE(m_stream.consumeFastFollowup());
}

TEST_F(ControlStreamTest, FastFollowupAlsoArmedWhenASettingsRefreshIsQueued)
{
    // Arming the refresh (SettingsChanged) is a separate event from StartupAccepted:
    // without its own fast-followup, the refresh Startup itself would sit queued for
    // a full notify_interval_s before ever being sent.
    const std::string startupV1 = R"({"limits":{"eps":0}})";
    const std::string notifyMismatch =
        R"({"settings_hash":")" + managerSettingsHash(R"({"limits":{"eps":9}})") + R"("})";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, startupV1)))       // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyMismatch))); // Notify: arms refresh.

    m_stream.step(m_waiter);                     // Startup accepted.
    EXPECT_TRUE(m_stream.consumeFastFollowup()); // Consumed here, not left for the assertion below.

    m_stream.step(m_waiter); // Notify: settings_hash mismatch -> arms a refresh Startup.
    EXPECT_TRUE(m_stream.consumeFastFollowup());
}

TEST_F(ControlStreamTest, StartupStoresManagerAuthoritativeClusterIdentity)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, R"({"cluster":{"name":"prod"}})")));
    m_stream.step(m_waiter);
    EXPECT_EQ("prod", m_cluster.get().name);
}

TEST_F(ControlStreamTest, StartupWithoutClusterOverwritesToEmpty)
{
    // A prior identity must not linger when the manager reports none.
    m_cluster.set("stale");
    EXPECT_CALL(m_performer, perform(_)).WillOnce(Return(response(TransportStatus::Ok, 200, R"({"limits":{}})")));
    m_stream.step(m_waiter);
    EXPECT_TRUE(m_cluster.get().name.empty());
}

TEST_F(ControlStreamTest, SettingsRefreshStartupAlsoOverwritesCluster)
{
    const std::string startupV1 = R"({"limits":{"eps":0},"cluster":{"name":"c1"}})";
    const std::string startupV2 = R"({"limits":{"eps":9},"cluster":{"name":"c2"}})";
    const std::string notifyV2 = R"({"settings_hash":")" + managerSettingsHash(startupV2) + R"("})";

    int calls = 0;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        const bool startup = bodyOf(spec).find("startup") != std::string::npos;
        calls++;

        if (calls == 1)
        {
            return response(TransportStatus::Ok, 200, startupV1);
        }

        return response(TransportStatus::Ok, 200, startup ? startupV2 : notifyV2);
    }));

    m_stream.step(m_waiter); // Startup v1.
    EXPECT_EQ("c1", m_cluster.get().name);
    m_stream.step(m_waiter); // Notify: settings mismatch -> arm refresh.
    m_stream.step(m_waiter); // Refresh startup v2.
    EXPECT_EQ("c2", m_cluster.get().name);
}

TEST_F(ControlStreamTest, StartupAcceptedRegistersAndDeliversHandshake)
{
    EXPECT_CALL(m_sink, onStateChange(HC_STATE_REGISTERED));
    EXPECT_CALL(m_sink, onStartupResult(true, R"({"limits":{"eps":0}})"));
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, R"({"limits":{"eps":0}})")));

    EXPECT_TRUE(m_stream.step(m_waiter));
    EXPECT_TRUE(m_stream.isRegistered());
    EXPECT_EQ(HC_STATE_REGISTERED, m_stream.connState());
}

TEST_F(ControlStreamTest, VersionRejectionGoesRejected)
{
    EXPECT_CALL(m_sink, onStateChange(HC_STATE_REJECTED));
    EXPECT_CALL(m_sink, onStartupResult(false, _)); // A rejected startup is reported to the consumer.
    EXPECT_CALL(m_performer, perform(_)).WillOnce(Return(response(TransportStatus::Ok, 409)));

    EXPECT_FALSE(m_stream.step(m_waiter));
    EXPECT_EQ(HC_STATE_REJECTED, m_stream.connState());
}

TEST_F(ControlStreamTest, RetryableAuthFailureDoesNotGoAuthError)
{
    // A 401 the AuthGate did not latch must not reach AUTH_ERROR (#39064). AUTH_ERROR sends
    // nothing (nextAction() is Idle), slows the cadence, drops an armed settings refresh, and can
    // only be left through CredentialRenewed -- "a new key is in place" -- which would be false
    // here, since nothing was renewed. Going there and self-healing back cost a full
    // re-registration and an AUTH_ERROR -> REGISTERED flap on every retryable 401, which is the
    // disruption this issue set out to remove for the seven non-`unknown_agent` classes.
    //
    // Deliberately a CLASSLESS 401 (no body): the fail-safe reading. A manager that will not say
    // why it refused us has not told us to throw the identity away.
    EXPECT_CALL(m_sink, onStateChange(HC_STATE_AUTH_ERROR)).Times(0);
    // A 401 gets one fresh-timestamp retry; the second is what would have escalated.
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(response(TransportStatus::Ok, 401)));

    EXPECT_FALSE(m_stream.step(m_waiter));
    // Still Starting: the retry loop owns this, and the session is kept.
    EXPECT_EQ(HC_STATE_STARTING, m_stream.connState());
    EXPECT_FALSE(m_authGate.paused());
}

TEST_F(ControlStreamTest, UnknownAgentAuthFailureStillGoesAuthError)
{
    // The other half of the rule: the one class that DOES cost the agent its identity still
    // latches the gate and still converges the machine to AUTH_ERROR.
    EXPECT_CALL(m_sink, onStateChange(HC_STATE_AUTH_ERROR));
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(authFail()));

    EXPECT_FALSE(m_stream.step(m_waiter));
    EXPECT_EQ(HC_STATE_AUTH_ERROR, m_stream.connState());
    EXPECT_TRUE(m_authGate.paused());
}

TEST_F(ControlStreamTest, UnescalatedAuthFailureReportsABackoffOverrideInsteadOfTheFixedCadence)
{
    // A 401 the AuthGate did not latch must not keep retrying on the plain notify cadence
    // forever: RetrySender returns it unescalated on every call (#39064), and useSlowCadence()/
    // rejectedRetryIntervalS stays reserved for the genuine unknown_agent/AUTH_ERROR path (see
    // UnknownAgentAuthFailureStillGoesAuthError above) -- so this stream's own Backoff has to
    // govern the cadence instead (#39601).
    ScriptedRandom random {{1.0}}; // Jitter always hits the window ceiling.
    ControlStream stream {m_config,          m_performer,     m_signer,        m_clock,
                          random,            m_sink,          m_spoolFactory,  m_configHash,
                          m_caPublication,   m_cluster,       m_authGate,      m_compressionGate,
                          m_taskStore,       m_vdOffsetStore, [this] { return m_hostJson; }};

    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(response(TransportStatus::Ok, 401)));
    EXPECT_FALSE(stream.step(m_waiter));
    EXPECT_FALSE(stream.useSlowCadence());

    const auto backoff = stream.unescalatedAuthFailBackoff();
    ASSERT_TRUE(backoff.has_value());
    EXPECT_EQ(std::chrono::milliseconds {m_config.backoffBaseMs}, *backoff); // First window.
}

TEST_F(ControlStreamTest, EscalatedAuthFailureReportsNoBackoffOverride)
{
    // unknown_agent already gets its own fixed slow cadence through useSlowCadence(); it must
    // not also start ramping this stream's Backoff on top of that.
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(authFail()));
    EXPECT_FALSE(m_stream.step(m_waiter));
    EXPECT_TRUE(m_stream.useSlowCadence());

    EXPECT_FALSE(m_stream.unescalatedAuthFailBackoff().has_value());
}

TEST_F(ControlStreamTest, SuccessReportsNoBackoffOverride)
{
    EXPECT_CALL(m_sink, onStateChange(HC_STATE_REGISTERED));
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, R"({"limits":{"eps":0}})")));

    EXPECT_TRUE(m_stream.step(m_waiter));
    EXPECT_FALSE(m_stream.unescalatedAuthFailBackoff().has_value());
}

TEST_F(ControlStreamTest, PausedGateSkipsHttpAndReleaseResumesWithAFreshStartup)
{
    // First step: 401 startup engages the gate (via RetrySender) -> AUTH_ERROR.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFail()))                        // Startup -> 401 unknown_agent.
    .WillOnce(Return(authFail()))                        // One-shot auth retry -> 401 -> pause.
    .WillOnce(Invoke(                                     // Post-release startup.
                  [&](const HttpRequestSpec & spec)
    {
        EXPECT_NE(std::string::npos, bodyOf(spec).find("\"type\":\"startup\""));
        return response(TransportStatus::Ok, 200, R"({"limits":{}})");
    }));

    m_stream.step(m_waiter);
    EXPECT_TRUE(m_authGate.paused());
    EXPECT_EQ(HC_STATE_AUTH_ERROR, m_stream.connState());

    // While paused, a step performs NO HTTP and stays AUTH_ERROR.
    m_stream.step(m_waiter);
    EXPECT_EQ(HC_STATE_AUTH_ERROR, m_stream.connState());

    // A new key releases the gate; the next step re-registers.
    m_authGate.release();
    EXPECT_TRUE(m_stream.step(m_waiter));
    EXPECT_EQ(HC_STATE_REGISTERED, m_stream.connState());
}

TEST_F(ControlStreamTest, AKeyRenewedInsideTheReenrollCallbackStillReRegisters)
{
    // hc_set_agent_identity() may run inside on_reenroll_required, so the gate can be released
    // before the step that latched it classifies its own 401. That 401 still named
    // unknown_agent: it must reach AUTH_ERROR and re-register, not pass as retryable (#38329).
    EXPECT_CALL(m_sink, onReenrollRequired()).WillOnce(Invoke([this] { m_authGate.release(); }));
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, R"({"limits":{}})"))) // Startup accepted.
    .WillOnce(Return(authFail()))                                             // Notify -> 401 unknown_agent.
    .WillOnce(Return(authFail()))                                             // Auth retry -> latch + release.
    .WillOnce(Invoke(                                                          // The renewed key re-registers.
                  [&](const HttpRequestSpec & spec)
    {
        EXPECT_NE(std::string::npos, bodyOf(spec).find("\"type\":\"startup\""));
        return response(TransportStatus::Ok, 200, R"({"limits":{}})");
    }));

    EXPECT_TRUE(m_stream.step(m_waiter));
    EXPECT_FALSE(m_stream.step(m_waiter));
    EXPECT_FALSE(m_authGate.paused()); // Already renewed by the callback.
    EXPECT_EQ(HC_STATE_AUTH_ERROR, m_stream.connState());

    EXPECT_TRUE(m_stream.step(m_waiter));
    EXPECT_EQ(HC_STATE_REGISTERED, m_stream.connState());
}

TEST_F(ControlStreamTest, AKeyRenewedInsideTheReenrollCallbackDuringStartupStillGoesAuthError)
{
    // The same early renewal on the Startup path: the dead credential still converges to
    // AUTH_ERROR before the renewed key registers.
    EXPECT_CALL(m_sink, onReenrollRequired()).WillOnce(Invoke([this] { m_authGate.release(); }));
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFail()))                                              // Startup -> 401 unknown_agent.
    .WillOnce(Return(authFail()))                                              // Auth retry -> latch + release.
    .WillOnce(Return(response(TransportStatus::Ok, 200, R"({"limits":{}})"))); // The renewed key registers.

    EXPECT_FALSE(m_stream.step(m_waiter));
    EXPECT_FALSE(m_authGate.paused());
    EXPECT_EQ(HC_STATE_AUTH_ERROR, m_stream.connState());

    EXPECT_TRUE(m_stream.step(m_waiter));
    EXPECT_EQ(HC_STATE_REGISTERED, m_stream.connState());
}

TEST_F(ControlStreamTest, AnotherSendersRenewedIncidentStillReRegisters)
{
    // A 401 latched by another sender sharing the gate -- here the config fetcher's /download,
    // run from this very Notify -- can be renewed before the next step polls the gate. That
    // incident must still go through AUTH_ERROR and re-register (#38329).
    const std::string notify =
        R"({"status":"ok","agent":{"config_token":"web-servers","config_hash":"0123456789abcdef"}})";
    std::vector<hc_conn_state_t> states;
    EXPECT_CALL(m_sink, onStateChange(_)).WillRepeatedly(Invoke([&](hc_conn_state_t state)
    {
        states.push_back(state);
    }));
    EXPECT_CALL(m_sink, onReenrollRequired()).WillOnce(Invoke([this] { m_authGate.release(); }));
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))   // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify))) // Notify advertising a new config.
    .WillOnce(Return(authFail()))                                 // /download -> 401 unknown_agent.
    .WillOnce(Return(authFail()))                                 // Auth retry -> latch + release.
    .WillOnce(Invoke(                                              // The renewed key re-registers.
                  [&](const HttpRequestSpec & spec)
    {
        EXPECT_NE(std::string::npos, bodyOf(spec).find("\"type\":\"startup\""));
        return response(TransportStatus::Ok, 200, R"({"limits":{}})");
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> /download 401 -> latched and already renewed.
    EXPECT_FALSE(m_authGate.paused());

    EXPECT_TRUE(m_stream.step(m_waiter));
    const std::vector<hc_conn_state_t> expected {HC_STATE_REGISTERED, HC_STATE_AUTH_ERROR, HC_STATE_STARTING, HC_STATE_REGISTERED};
    EXPECT_EQ(expected, states);
}

TEST_F(ControlStreamTest, AReleaseWithoutAnIncidentDoesNotReRegister)
{
    // hc_set_agent_identity() also runs outside any incident (e.g. after the first enrollment):
    // a release() with nothing latched must not cost an AUTH_ERROR and a re-registration.
    std::vector<hc_conn_state_t> states;
    EXPECT_CALL(m_sink, onStateChange(_)).WillRepeatedly(Invoke([&](hc_conn_state_t state)
    {
        states.push_back(state);
    }));
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}"))) // Startup.
    .WillOnce(Invoke(                                            // Still a plain notify.
                  [&](const HttpRequestSpec & spec)
    {
        EXPECT_NE(std::string::npos, bodyOf(spec).find("\"type\":\"notify\""));
        return response(TransportStatus::Ok, 200, "{}");
    }));

    m_stream.step(m_waiter);
    m_authGate.release();
    EXPECT_TRUE(m_stream.step(m_waiter));
    EXPECT_EQ(std::vector<hc_conn_state_t> {HC_STATE_REGISTERED}, states);
}

TEST_F(ControlStreamTest, ARetryable401WhileAnotherSenderLatchedTheGateStillGoesAuthError)
{
    // The gate decides, not this 401's class: a stale_token on /control, which #39064 retries,
    // still means AUTH_ERROR when another sender latched the gate while it was in flight.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}"))) // Startup.
    .WillOnce(Invoke([this](const HttpRequestSpec&)           // Notify: another sender latches mid-flight.
    {
        m_authGate.reportAuthFailure();
        return authFail("stale_token");
    }))
    .WillOnce(Return(authFail("stale_token")));                 // Fresh-timestamp retry.

    EXPECT_TRUE(m_stream.step(m_waiter));
    EXPECT_FALSE(m_stream.step(m_waiter));
    EXPECT_EQ(HC_STATE_AUTH_ERROR, m_stream.connState());
}

TEST_F(ControlStreamTest, NotifyCarriesTypeVersionAndHost)
{
    // The collector supplies hostname/architecture/os; host.ip is injected by
    // the module from the connection's local IP (CURLINFO_LOCAL_IP), captured
    // on the preceding Startup response.
    m_hostJson = R"({"hostname":"ubuntu-test","architecture":"x86_64",)"
                 R"("os":{"name":"Ubuntu","version":"20.04","platform":"ubuntu","type":"linux"}})";

    std::string sent;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}", "192.168.1.100"))) // Startup: local IP.
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        sent = bodyOf(spec);
        return response(TransportStatus::Ok, 200, "{}");
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify.

    const auto body = nlohmann::json::parse(sent);
    EXPECT_EQ("notify", body.at("type"));
    EXPECT_EQ("5.1.0", body.at("agent").at("version"));
    EXPECT_EQ("ubuntu-test", body.at("host").at("hostname"));
    EXPECT_EQ("x86_64", body.at("host").at("architecture"));
    EXPECT_EQ("192.168.1.100", body.at("host").at("ip")); // From CURLINFO_LOCAL_IP.
    EXPECT_EQ("linux", body.at("host").at("os").at("type"));
}

TEST_F(ControlStreamTest, NotifyHostOmitsIpWhenLocalIpUnknown)
{
    // Host metadata is available but no connection has reported a local IP yet:
    // the host block is sent without the ip key rather than an empty one.
    m_hostJson = R"({"hostname":"h","os":{"type":"linux"}})";

    std::string sent;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}"))) // Startup: no local IP.
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        sent = bodyOf(spec);
        return response(TransportStatus::Ok, 200, "{}");
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify.

    const auto body = nlohmann::json::parse(sent);
    EXPECT_TRUE(body.at("host").is_object());
    EXPECT_FALSE(body.at("host").contains("ip"));
}

TEST_F(ControlStreamTest, NotifyOmitsHostWhenMetadataUnavailable)
{
    m_hostJson.clear(); // metadata_provider not ready yet.

    std::string sent;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        sent = bodyOf(spec);
        return response(TransportStatus::Ok, 200, "{}");
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify.

    const auto body = nlohmann::json::parse(sent);
    EXPECT_EQ("notify", body.at("type"));
    EXPECT_EQ("5.1.0", body.at("agent").at("version"));
    EXPECT_FALSE(body.contains("host"));
}

TEST_F(ControlStreamTest, SettingsMismatchTriggersOneStartupRefresh)
{
    const std::string startupV1 = R"({"limits":{"eps":0}})";
    const std::string startupV2 = R"({"limits":{"eps":100}})";
    const std::string hashV2 = managerSettingsHash(startupV2);
    const std::string notifyWithV2 = R"({"status":"ok","settings_hash":")" + hashV2 + R"("})";

    std::vector<std::string> requestTypes;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        const std::string body = bodyOf(spec);
        requestTypes.push_back(body.find("startup") != std::string::npos ? "startup" : "notify");

        if (requestTypes.size() == 1)
        {
            return response(TransportStatus::Ok, 200, startupV1);
        }

        if (requestTypes.back() == "startup")
        {
            return response(TransportStatus::Ok, 200, startupV2);
        }

        return response(TransportStatus::Ok, 200, notifyWithV2);
    }));

    m_stream.step(m_waiter); // Startup (v1 baseline).
    m_stream.step(m_waiter); // Notify: settings_hash(v2) != sha256(v1) -> arm.
    m_stream.step(m_waiter); // Refresh Startup (returns v2, new baseline).
    m_stream.step(m_waiter); // Notify again: hash matches now, no re-arm.
    m_stream.step(m_waiter); // Still Notify.

    EXPECT_EQ((std::vector<std::string> {"startup", "notify", "startup", "notify", "notify"}), requestTypes);
}

TEST_F(ControlStreamTest, StaleSettingsHashDoesNotLoopStartups)
{
    // The refresh returns the SAME startup body, yet the manager keeps
    // reporting a different settings_hash (non-deterministic serialization).
    // The latch holds after one refresh: no startup storm.
    const std::string startupBody = R"({"limits":{"eps":0}})";
    const std::string staleNotify = R"({"status":"ok","settings_hash":"never-matching"})";

    std::vector<std::string> requestTypes;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        const bool isStartup = bodyOf(spec).find("startup") != std::string::npos;
        requestTypes.push_back(isStartup ? "startup" : "notify");
        return response(TransportStatus::Ok, 200, isStartup ? startupBody : staleNotify);
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: mismatch -> arm (first and only refresh).
    m_stream.step(m_waiter); // Refresh Startup (same body).
    m_stream.step(m_waiter); // Notify: same stale hash -> latched, no re-arm.
    m_stream.step(m_waiter); // Notify.
    m_stream.step(m_waiter); // Notify.

    EXPECT_EQ((std::vector<std::string> {"startup", "notify", "startup", "notify", "notify", "notify"}), requestTypes);
}

TEST_F(ControlStreamTest, ConfigMismatchDownloadsVerifiesAndDelivers)
{
    // The manager reports a config_hash != local ("abc"): the client POSTs
    // /download with the reported config_token, the body lands in the response
    // file, its SHA-256 matches, the local hash updates and the file is delivered.
    const std::string blob = "merged-config-bytes";
    const std::string blobHash = sha256Hex(blob.data(), blob.size());
    const std::string notify =
        R"({"status":"ok","agent":{"groups":["web-servers"],"config_token":"web-servers",)"
        R"("config_hash":")" + blobHash + R"("}})";

    std::string downloadBody;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))   // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify))) // Notify.
    .WillOnce(Invoke(                                             // /download.
                  [&](const HttpRequestSpec & spec)
    {
        EXPECT_EQ("/download", spec.target);
        EXPECT_EQ(m_config.statefulTimeoutMs, spec.timeoutMs);
        downloadBody = bodyOf(spec);
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << blob;
        return response(TransportStatus::Ok, 200);
    }));

    std::shared_ptr<SpoolFile> delivered;
    EXPECT_CALL(m_sink, onConfigDownloaded(blobHash, _))
    .WillOnce(Invoke([&](const std::string&, std::shared_ptr<SpoolFile> file)
    {
        delivered = std::move(file);
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> download -> deliver.

    EXPECT_EQ(R"({"resource_type":"config","resource_id":"web-servers"})", downloadBody);
    EXPECT_EQ(blobHash, m_configHash.get()); // Optimistic update.
    ASSERT_NE(nullptr, delivered);
    std::ifstream file {delivered->path(), std::ios::binary};
    const std::string content {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    EXPECT_EQ(blob, content);
}

TEST_F(ControlStreamTest, UsesConfigTokenVerbatimAsTheDownloadResourceId)
{
    // A manager that publishes config_token may require it back (every 5.0.x one does), so
    // the agent relays it. The token here deliberately bears no relation to the reported
    // groups: the agent passes it through and never derives a selector of its own.
    const std::string notify = R"({"status":"ok","agent":{"groups":["default","test"],)"
                               R"("config_token":"opaque-token-42","config_hash":"multi-hash"}})";

    std::string downloadBody;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))   // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify))) // Notify.
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        downloadBody = bodyOf(spec);
        return response(TransportStatus::Ok, 404); // Content irrelevant to this test.
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> download attempt.

    EXPECT_EQ(R"({"resource_type":"config","resource_id":"opaque-token-42"})", downloadBody);
}

TEST_F(ControlStreamTest, MultiGroupTokenIsSentUnchanged)
{
    // The 5.0 manager's token IS the group selector: every group, comma-joined, in the
    // manager's own order (controlHandler.cpp's makeConfigToken over toGroupsCsv). The agent
    // must relay it byte-for-byte -- re-sorting or truncating it would name a selector that is
    // not the agent's own, and the manager refuses it.
    const std::string notify =
        R"({"status":"ok","agent":{"groups":["default","test"],)"
        R"("config_token":"default,test","config_hash":"multi-hash"}})";

    std::string downloadBody;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))    // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify))) // Notify.
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        downloadBody = bodyOf(spec);
        return response(TransportStatus::Ok, 404);
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> download attempt.

    EXPECT_EQ(R"({"resource_type":"config","resource_id":"default,test"})", downloadBody);
}

TEST_F(ControlStreamTest, ConfigTokenIsJsonEscapedInTheDownloadBody)
{
    // The token is the manager's, so it is serialized rather than spliced into the body.
    const std::string notify =
        R"({"status":"ok","agent":{"groups":["default"],"config_token":"a\"b","config_hash":"h"}})";

    std::string downloadBody;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))    // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify))) // Notify.
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        downloadBody = bodyOf(spec);
        return response(TransportStatus::Ok, 404);
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> download attempt.

    EXPECT_EQ(R"({"resource_type":"config","resource_id":"a\"b"})", downloadBody);
}

TEST_F(ControlStreamTest, MissingConfigTokenSendsNoResourceId)
{
    // A manager that reports no config_token derives the selector itself, so the request
    // names no resource: the agent never rebuilds one from agent.groups.
    const std::string notify =
        R"({"status":"ok","agent":{"groups":["default","test"],"config_hash":"multi-hash"}})";

    std::string downloadBody;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))    // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify))) // Notify.
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        downloadBody = bodyOf(spec);
        return response(TransportStatus::Ok, 404);
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> download attempt.

    EXPECT_EQ(R"({"resource_type":"config"})", downloadBody);
}

TEST_F(ControlStreamTest, MissingConfigTokenAndNoGroupsSendsNoResourceId)
{
    // With no token and no groups nothing is substituted either: no "default" selector.
    const std::string notify =
        R"({"status":"ok","agent":{"groups":[],"config_hash":"some-hash"}})";

    std::string downloadBody;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))    // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify))) // Notify.
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        downloadBody = bodyOf(spec);
        return response(TransportStatus::Ok, 404);
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> download attempt.

    EXPECT_EQ(R"({"resource_type":"config"})", downloadBody);
}

TEST_F(ControlStreamTest, AgentGroupsReportedOnFirstNotifyThenOnlyOnChange)
{
    // A group-only change never re-triggers a Startup (settings_hash excludes
    // groups by design), so onAgentGroups is the only thing that keeps a
    // consumer's group set from going stale -- it must fire once for the first
    // report and again only when the manager-reported set actually changes.
    const std::string notifyDefault = R"({"agent":{"groups":["default"]}})";
    const std::string notifySame = R"({"agent":{"groups":["default"]}})";
    const std::string notifyChanged = R"({"agent":{"groups":["default","test"]}})";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))           // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyDefault)))  // First report.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifySame)))     // Unchanged: no re-fire.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyChanged))); // Changed: re-fires.

    {
        // Scoped so only the two reports are ordered: an InSequence covering the
        // transport too would demand every perform() happen after them.
        testing::InSequence seq;
        EXPECT_CALL(m_sink, onAgentGroups("default"));
        EXPECT_CALL(m_sink, onAgentGroups("default,test"));
    }

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: first report.
    m_stream.step(m_waiter); // Notify: same groups, no call.
    m_stream.step(m_waiter); // Notify: groups changed, re-fires.
}

TEST_F(ControlStreamTest, AgentGroupsReReportedAfterARefreshStartupEvenWhenUnchanged)
{
    // bridge_apply_agent_groups() (https_client_bridge.c) overwrites the C-side agent_agent_groups
    // unconditionally on every accepted Startup -- including a settings-refresh one, whose own
    // body may carry a different group snapshot than the last Notify reported. If the dedupe
    // latch survives that Startup, a Notify reporting the SAME groups as before the refresh would
    // be wrongly deduped, leaving the C side pointed at whatever the refresh Startup wrote. The
    // latch must therefore be cleared on every accepted Startup, not just group changes.
    const std::string startupV1 = R"({"limits":{"eps":0}})";
    const std::string startupV2 = R"({"limits":{"eps":100}})";
    const std::string hashV2 = managerSettingsHash(startupV2);
    const std::string notifyArmsRefresh =
        R"({"status":"ok","agent":{"groups":["default"]},"settings_hash":")" + hashV2 + R"("})";
    const std::string notifyAfterRefresh = R"({"status":"ok","agent":{"groups":["default"]}})";

    std::vector<std::string> requestTypes;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        const std::string body = bodyOf(spec);
        requestTypes.push_back(body.find("startup") != std::string::npos ? "startup" : "notify");

        if (requestTypes.size() == 1)
        {
            return response(TransportStatus::Ok, 200, startupV1);
        }

        if (requestTypes.back() == "startup")
        {
            return response(TransportStatus::Ok, 200, startupV2);
        }

        return response(
                   TransportStatus::Ok, 200, requestTypes.size() == 2 ? notifyArmsRefresh : notifyAfterRefresh);
    }));

    EXPECT_CALL(m_sink, onAgentGroups("default")).Times(2);

    m_stream.step(m_waiter); // Startup (v1 baseline).
    m_stream.step(m_waiter); // Notify: reports "default" (1st fire), arms a settings refresh.
    m_stream.step(m_waiter); // Refresh Startup (v2) -- must clear the groups-reported latch.
    m_stream.step(m_waiter); // Notify: "default" again -- re-fires despite being unchanged.
}

TEST_F(ControlStreamTest, AgentGroupsReportsEmptyRatherThanDefaultFallback)
{
    // This is group IDENTITY, not the download selector (config_token, relayed as is). An
    // empty group set must stay empty here: agcom.c treats it as a distinct, meaningful value
    // ("Empty agent_groups is allowed - fallback to merge.mg will be used"), not a synonym
    // for being in "default" -- so no fallback is substituted.
    const std::string notifyNoGroups = R"({"agent":{"groups":[]}})";

    EXPECT_CALL(m_sink, onAgentGroups(std::string {}));

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyNoGroups)));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: no groups -> reports empty, not "default".
}

TEST_F(ControlStreamTest, MatchingConfigHashDoesNotDownload)
{
    // Local hash is "abc": a notify reporting "abc" triggers nothing, and
    // after a successful download+update, the same hash stays quiet (the
    // optimistic update prevents a re-download every notify).
    const std::string notify = R"({"status":"ok","agent":{"groups":["default"],"config_hash":"abc"}})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)));
    EXPECT_CALL(m_sink, onConfigDownloaded(_, _)).Times(0);

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: in sync, no download.
    m_stream.step(m_waiter); // Still in sync.
}

TEST_F(ControlStreamTest, ManagerConfigHashIsReportedEvenWhenItMatches)
{
    // The agent's startup hash gate waits on the manager-validated config, and
    // an agent already in sync never downloads, so the hash has to reach the
    // consumer on the notify itself or the gate never releases.
    const std::string notify = R"({"status":"ok","agent":{"groups":["default"],"config_hash":"abc"}})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)));
    EXPECT_CALL(m_sink, onConfigDownloaded(_, _)).Times(0);
    EXPECT_CALL(m_sink, onManagerConfigHash("abc")).Times(1);

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: in sync, still reported.
}

TEST_F(ControlStreamTest, ManagerConfigHashIsReportedBeforeADownload)
{
    // The diverging case reports too, so the gate can record what it is
    // waiting for before /download lands it.
    const std::string blob = "new-config-bytes";
    const std::string blobHash = sha256Hex(blob.data(), blob.size());
    const std::string notify = R"({"status":"ok","agent":{"groups":["default"],"config_token":"default",)"
                               R"("config_hash":")" + blobHash + R"("}})";
    EXPECT_CALL(m_sink, onManagerConfigHash(blobHash)).Times(1);
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 500)));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: reports, then attempts the download.
}

TEST_F(ControlStreamTest, HashMismatchOnTheDownloadedFileDiscardsIt)
{
    // The downloaded bytes do not match the advertised MD5: no delivery, no
    // local-hash update; the next notify triggers a fresh download attempt.
    const std::string notify = R"({"status":"ok","agent":{"groups":["default"],"config_token":"default",)"
                               R"("config_hash":"11111111111111111111111111111111"}})";

    int downloads = 0;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        if (spec.target == "/download")
        {
            downloads++;
            std::ofstream file {spec.responseFilePath, std::ios::binary};
            file << "bytes-with-a-different-hash";
            return response(TransportStatus::Ok, 200);
        }

        if (bodyOf(spec).find("startup") != std::string::npos)
        {
            return response(TransportStatus::Ok, 200, "{}");
        }

        return response(TransportStatus::Ok, 200, notify);
    }));
    EXPECT_CALL(m_sink, onConfigDownloaded(_, _)).Times(0);

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> download (discarded).
    m_stream.step(m_waiter); // Notify -> retried (still mismatching).

    EXPECT_EQ(2, downloads);
    EXPECT_EQ("abc", m_configHash.get()); // Never updated.
}

TEST_F(ControlStreamTest, FailedDownloadRetriesOnTheNextNotify)
{
    const std::string notify =
        R"({"status":"ok","agent":{"groups":["default"],"config_token":"default","config_hash":"ffff"}})";

    int downloads = 0;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        if (spec.target == "/download")
        {
            downloads++;
            return response(TransportStatus::ConnectFail, 0); // Transport down.
        }

        if (bodyOf(spec).find("startup") != std::string::npos)
        {
            return response(TransportStatus::Ok, 200, "{}");
        }

        return response(TransportStatus::Ok, 200, notify);
    }));
    EXPECT_CALL(m_sink, onConfigDownloaded(_, _)).Times(0);

    // One backoff wait happens between the two attempts of each failed
    // download; let both proceed (an unscripted FakeWaiter reads as stop).
    m_waiter.script({true, true});

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> download fails (2 attempts).
    m_stream.step(m_waiter); // Notify -> re-armed, fails again.

    EXPECT_EQ(4, downloads); // 2 notifies x DOWNLOAD_MAX_ATTEMPTS(2).
    EXPECT_EQ("abc", m_configHash.get());
}

TEST_F(ControlStreamTest, PermanentDownloadRejectionIsNotRetriedWithinANotify)
{
    // A 400 is Permanent: the same request would get the same answer, so the fetcher gives up
    // after one attempt instead of spending DOWNLOAD_MAX_ATTEMPTS, and the next notify (same hash,
    // nothing delivered) tries again. The WARN it raises once per advertised hash goes to the
    // library's own log sink, which this executable cannot observe.
    std::string notify = R"({"status":"ok","agent":{"groups":["default"],"config_hash":"ffff"}})";

    int downloads = 0;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        if (spec.target == "/download")
        {
            downloads++;
            return response(TransportStatus::Ok, 400, R"({"error":"Invalid request format","code":400})");
        }

        if (bodyOf(spec).find("startup") != std::string::npos)
        {
            return response(TransportStatus::Ok, 200, "{}");
        }

        return response(TransportStatus::Ok, 200, notify);
    }));
    EXPECT_CALL(m_sink, onConfigDownloaded(_, _)).Times(0);

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> 400, one attempt.
    EXPECT_EQ(1, downloads);

    m_stream.step(m_waiter); // Notify, same hash -> tried again, still rejected.
    EXPECT_EQ(2, downloads);

    notify = R"({"status":"ok","agent":{"groups":["default"],"config_hash":"eeee"}})";
    m_stream.step(m_waiter); // Notify, new hash -> tried again.
    EXPECT_EQ(3, downloads);
    EXPECT_EQ("abc", m_configHash.get()); // Never updated.
}

namespace
{
    /// Notifies that report m_managerHash, and a /download answered by m_download.
    class ConfigRetryTest : public ControlStreamTest
    {
        protected:
            void SetUp() override
            {
                EXPECT_CALL(m_performer, perform(_)).WillRepeatedly(Invoke([this](const HttpRequestSpec & spec)
                {
                    if (spec.target == "/download")
                    {
                        m_downloads++;
                        return m_download(spec);
                    }

                    return response(TransportStatus::Ok, 200,
                                    bodyOf(spec).find("startup") != std::string::npos ? "{}" :
                                    R"({"status":"ok","agent":{"config_token":"default","config_hash":")" +
                                    m_managerHash + R"("}})");
                }));
                m_stream.step(m_waiter); // Startup.
            }

            static HttpResponse oversized(const HttpRequestSpec&)
            {
                auto reply = response(TransportStatus::OtherError, 200);
                reply.sizeLimitExceeded = true;
                return reply;
            }

            static HttpResponse timedOut(const HttpRequestSpec&)
            {
                auto reply = response(TransportStatus::Timeout, 200);
                reply.requestSent = true;
                return reply;
            }

            /// Downloads made by one notify that reports `hash`.
            int downloadsOnNotify(const std::string& hash)
            {
                m_managerHash = hash;
                m_downloads = 0;
                m_stream.step(m_waiter);
                return m_downloads;
            }

            std::string m_managerHash {"ffff"};
            std::function<HttpResponse(const HttpRequestSpec&)> m_download {oversized};
            int m_downloads {0};
    };
} // namespace

TEST_F(ConfigRetryTest, AnOversizedConfigIsTriedAgainAfterAGrowingWait)
{
    EXPECT_CALL(m_sink, onConfigDownloadFailed("ffff", HC_CONFIG_DOWNLOAD_TOO_LARGE, "")).Times(3);

    EXPECT_EQ(1, downloadsOnNotify("ffff")); // One attempt.
    m_clock.advance(std::chrono::minutes {10} - std::chrono::seconds {1});
    EXPECT_EQ(0, downloadsOnNotify("ffff"));
    m_clock.advance(std::chrono::seconds {1});
    EXPECT_EQ(1, downloadsOnNotify("ffff"));

    m_clock.advance(std::chrono::minutes {10});
    EXPECT_EQ(0, downloadsOnNotify("ffff"));
    m_clock.advance(std::chrono::minutes {10});
    EXPECT_EQ(1, downloadsOnNotify("ffff"));
    EXPECT_EQ("abc", m_configHash.get());
}

// Two nodes of a cluster that hold different bundles answer the notifies in turn.
TEST_F(ConfigRetryTest, AnotherHashDoesNotCancelTheWait)
{
    EXPECT_CALL(m_sink, onConfigDownloadFailed("ffff", HC_CONFIG_DOWNLOAD_TOO_LARGE, "")).Times(1);
    EXPECT_CALL(m_sink, onConfigDownloadFailed("eeee", HC_CONFIG_DOWNLOAD_TOO_LARGE, "")).Times(1);

    EXPECT_EQ(1, downloadsOnNotify("ffff"));
    EXPECT_EQ(0, downloadsOnNotify("abc")); // The local one.
    EXPECT_EQ(0, downloadsOnNotify("ffff"));
    EXPECT_EQ(1, downloadsOnNotify("eeee"));
    EXPECT_EQ(0, downloadsOnNotify("ffff"));
}

// The node that reported the hash was not the one that served the oversized bundle.
TEST_F(ConfigRetryTest, AGoodConfigMarkedOversizedByAnotherNodeEndsUpApplied)
{
    const std::string merged = "#default\n!4 agent.conf\ntest";
    const std::string hash = sha256Hex(merged.data(), merged.size());
    EXPECT_CALL(m_sink, onConfigDownloadFailed(hash, HC_CONFIG_DOWNLOAD_TOO_LARGE, "")).Times(1);
    EXPECT_CALL(m_sink, onConfigDownloaded(hash, _)).Times(1);

    EXPECT_EQ(1, downloadsOnNotify(hash));

    m_download = [&merged](const HttpRequestSpec & spec)
    {
        std::ofstream {spec.responseFilePath, std::ios::binary} << merged;
        return response(TransportStatus::Ok, 200);
    };
    m_clock.advance(std::chrono::minutes {10});
    EXPECT_EQ(1, downloadsOnNotify(hash));
    EXPECT_EQ(hash, m_configHash.get());
}

TEST_F(ConfigRetryTest, AConfigThatCannotBeWrittenIsReportedAndTriedAgainAfterAWait)
{
    m_download = [](const HttpRequestSpec&)
    {
        auto reply = response(TransportStatus::OtherError, 200);
        reply.fileWriteError = ENOSPC;
        return reply;
    };
    EXPECT_CALL(m_sink, onConfigDownloadFailed("ffff", HC_CONFIG_DOWNLOAD_NOT_WRITTEN, ::testing::Ne(""))).Times(2);

    EXPECT_EQ(1, downloadsOnNotify("ffff"));
    EXPECT_EQ(0, downloadsOnNotify("ffff"));
    m_clock.advance(std::chrono::seconds {30});
    EXPECT_EQ(1, downloadsOnNotify("ffff"));
}

TEST_F(ConfigRetryTest, AConfigThatCouldNotBeAppliedIsDownloadedAgainAfterAWait)
{
    m_configHash.set("ffff"); // Adopted on download, before the apply failed.
    m_stream.configApplyFailed("ffff");

    EXPECT_EQ("", m_configHash.get());
    EXPECT_EQ(0, downloadsOnNotify("ffff"));
    m_clock.advance(std::chrono::seconds {30});
    EXPECT_EQ(1, downloadsOnNotify("ffff"));
}

TEST_F(ConfigRetryTest, AFailedApplyLeavesANewerConfigAlone)
{
    m_configHash.set("eeee");
    m_stream.configApplyFailed("ffff");

    EXPECT_EQ("eeee", m_configHash.get());
    EXPECT_EQ(0, downloadsOnNotify("eeee"));
}

TEST_F(ConfigRetryTest, ATimedOutConfigIsTriedOnceAndAgainAfterAShortWait)
{
    m_download = timedOut;
    EXPECT_CALL(m_sink, onConfigDownloadFailed("ffff", HC_CONFIG_DOWNLOAD_TIMED_OUT, "")).Times(2);

    EXPECT_EQ(1, downloadsOnNotify("ffff"));
    EXPECT_EQ(0, downloadsOnNotify("ffff"));
    m_clock.advance(std::chrono::seconds {30});
    EXPECT_EQ(1, downloadsOnNotify("ffff"));
}

TEST_F(ControlStreamTest, DrainStepSendsBareShutdown)
{
    // Even with a settings refresh armed and a task-bearing response, the
    // drain sends exactly {"type":"shutdown"}, dispatches nothing and
    // downloads nothing.
    const std::string armingNotify = R"({"status":"ok","settings_hash":"different"})";
    const std::string shutdownResponse = R"({"agent":{"groups":["default"],"config_hash":"drain-mismatch"},"tasks":[)"
                                         R"({"task_id":"late","task_type":"active_response","payload":{}}]})";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))         // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, armingNotify))) // Arms refresh.
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        EXPECT_EQ(R"({"type":"shutdown"})", bodyOf(spec));
        EXPECT_EQ(m_config.drainTimeoutMs,
                  spec.timeoutMs); // Shutdown uses the drain window, not the request timeout.
        return response(TransportStatus::Ok, 200, shutdownResponse);
    }));
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);
    EXPECT_CALL(m_sink, onConfigDownloaded(_, _)).Times(0);

    m_stream.step(m_waiter);      // Startup.
    m_stream.step(m_waiter);      // Notify arms the refresh.
    m_stream.drainStep(m_waiter); // Drain: bare shutdown, no side actions.
}

TEST_F(ControlStreamTest, NotifyTasksAreDispatchedAndDeduped)
{
    const std::string notifyResponse = R"({"status":"ok","tasks":[)"
                                       R"({"task_id":"t1","task_type":"active_response","payload":{"cmd":"x"}},)"
                                       R"({"task_id":"t2","task_type":"agent_restart","payload":{}}]})";
    const std::string repeatResponse = R"({"status":"ok","tasks":[)"
                                       R"({"task_id":"t1","task_type":"active_response","payload":{"cmd":"x"}}]})";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}"))) // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyResponse)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, repeatResponse)));

    // t1 and t2 dispatched once; the repeated t1 is dropped (at-least-once),
    // per the injected durable store -- not an in-memory TTL anymore.
    EXPECT_CALL(m_sink, onTask("t1", "active_response", R"({"cmd":"x"})"));
    EXPECT_CALL(m_sink, onTask("t2", "agent_restart", "{}"));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> t1, t2.
    m_stream.step(m_waiter); // Notify -> t1 duplicate dropped.

    EXPECT_THAT(m_taskStore.calls(), ::testing::ElementsAre("t1", "t2", "t1"));
}

TEST_F(ControlStreamTest, DurableStoreIsCheckedBeforeDispatchSoARejectionDropsTheTask)
{
    // Simulates the durable registry already holding this task_id: the
    // duplicate must be dropped before any handler runs, never after.
    const std::string body = R"({"status":"ok","tasks":[)"
                             R"({"task_id":"blocked","task_type":"active_response","payload":{}}]})";
    m_taskStore.forceDuplicate("blocked");

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)));
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);

    m_stream.step(m_waiter);
    m_stream.step(m_waiter);
}

TEST_F(ControlStreamTest, TaskDispatchesAgainOnceTheDurableStoreForgetsIt)
{
    // From ControlStream's point of view, a restart (or a TTL expiry inside
    // agent-info) is opaque: it just asks the store again. This exercises
    // that a store reporting "new" again re-dispatches, matching the
    // at-least-once contract without ControlStream needing its own clock
    // logic (that lives in the durable registry now, tested separately).
    const std::string body = R"({"status":"ok","tasks":[)"
                             R"({"task_id":"t-restart-sim","task_type":"active_response","payload":{}}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)));
    EXPECT_CALL(m_sink, onTask("t-restart-sim", "active_response", "{}")).Times(2);

    m_stream.step(m_waiter);             // Startup.
    m_stream.step(m_waiter);             // Dispatch #1.
    m_taskStore.forget("t-restart-sim"); // Simulated restart / TTL expiry.
    m_stream.step(m_waiter);             // Dispatch #2 (store reports "new" again).
    m_stream.step(m_waiter);             // Duplicate again: dropped.
}

TEST_F(ControlStreamTest, NotifyBatchIsPrioritizedAndCollapsedBeforeDispatch)
{
    // A shuffled batch: dispatch order is AR -> reload; the restart and the
    // upgrade (empty/malformed payload here, so it aborts without calling
    // the sink either way) are dropped by the planner as covered by the
    // upgrade. Because the durable check runs before the planner, the
    // dropped restart is recorded and its at-least-once redelivery on the
    // next Notify stays dropped.
    const std::string batch = R"({"status":"ok","tasks":[)"
                              R"({"task_id":"t-restart","task_type":"agent_restart","payload":{}},)"
                              R"({"task_id":"t-reload","task_type":"agent_reload","payload":{}},)"
                              R"({"task_id":"t-up","task_type":"remote_upgrade","payload":{}},)"
                              R"({"task_id":"t-ar","task_type":"active_response","payload":{}}]})";
    const std::string redelivery = R"({"status":"ok","tasks":[)"
                                   R"({"task_id":"t-restart","task_type":"agent_restart","payload":{}}]})";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}"))) // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, batch)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, redelivery)));

    // restart + reload dropped (both covered by the upgrade); the upgrade
    // itself never reaches onTask (routed to onUpgradeReady instead) and its
    // malformed payload here means neither fires.
    EXPECT_CALL(m_sink, onTask("t-restart", _, _)).Times(0);
    EXPECT_CALL(m_sink, onTask("t-reload", _, _)).Times(0);
    EXPECT_CALL(m_sink, onTask("t-up", _, _)).Times(0);
    EXPECT_CALL(m_sink, onUpgradeReady(_, _, _, _)).Times(0);
    EXPECT_CALL(m_sink, onTaskFailed("t-up", "remote_upgrade", _)); // Empty payload: missing fields.
    EXPECT_CALL(m_sink, onTask("t-ar", "active_response", "{}"));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: planned dispatch in priority order.
    m_stream.step(m_waiter); // Redelivered restart: still dropped.
}

TEST_F(ControlStreamTest, RemoteUpgradeDownloadsVerifiesAndDeliversInsteadOfOnTask)
{
    // A remote_upgrade task is intercepted before the generic on_task
    // callback -- its WPK is downloaded via /download and sha1-verified here,
    // and only onUpgradeReady (never onTask) is called for it. The task_id is
    // already durably recorded by this point (checked in drainPendingTasks,
    // before planning/dispatch), so this is what makes the eventual installer
    // run idempotent across the restart it triggers.
    const std::string wpkBytes = "fake-wpk-bytes";
    const std::string wpkSha1 = sha1Hex(wpkBytes.data(), wpkBytes.size());
    const std::string notify = R"({"status":"ok","tasks":[{"task_id":"up-1","task_type":"remote_upgrade",)"
                               R"("payload":{"wpk_file":"agent.wpk","wpk_sha1":")" +
                               wpkSha1 + R"(","installer":"upgrade.sh"}}]})";

    std::string downloadBody;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}"))) // Startup.
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillOnce(Invoke( // /download.
                  [&](const HttpRequestSpec & spec)
    {
        EXPECT_EQ("/download", spec.target);
        downloadBody = bodyOf(spec);
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << wpkBytes;
        return response(TransportStatus::Ok, 200);
    }));
    EXPECT_CALL(m_sink, onTask("up-1", _, _)).Times(0);

    std::shared_ptr<SpoolFile> delivered;
    std::string deliveredInstaller;
    EXPECT_CALL(m_sink, onUpgradeReady("up-1", "agent.wpk", _, "upgrade.sh"))
    .WillOnce(Invoke(
                  [&](const std::string&, const std::string&, std::shared_ptr<SpoolFile> file, const std::string & installer)
    {
        delivered = std::move(file);
        deliveredInstaller = installer;
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> spawns the download/verify/deliver worker thread.
    // The download/verify/deliver chain runs off the control thread (see
    // ControlStream::dispatchUpgradeTask()), so it must be explicitly waited for before
    // asserting on its side effects below -- step() itself returns as soon as the thread is
    // spawned.
    m_stream.joinUpgradeWork();

    EXPECT_EQ(R"({"resource_type":"wpk","resource_id":"agent.wpk"})", downloadBody);
    ASSERT_NE(nullptr, delivered);
    EXPECT_EQ("upgrade.sh", deliveredInstaller);
    std::ifstream file {delivered->path(), std::ios::binary};
    const std::string content {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    EXPECT_EQ(wpkBytes, content);
}

TEST_F(ControlStreamTest, RemoteUpgradeSha1MismatchAbortsWithoutDeliveringOrDispatching)
{
    // A sha1 mismatch aborts the upgrade
    // without installing (and, per the fire-and-forget contract, without any
    // /control response either -- there is nothing to send).
    const std::string wpkBytes = "fake-wpk-bytes";
    const std::string notify =
        R"({"status":"ok","tasks":[{"task_id":"up-bad","task_type":"remote_upgrade",)"
        R"("payload":{"wpk_file":"agent.wpk","wpk_sha1":"0000000000000000000000000000000000000",)"
        R"("installer":"upgrade.sh"}}]})";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << wpkBytes; // Downloaded bytes' real sha1 will not match.
        return response(TransportStatus::Ok, 200);
    }));
    EXPECT_CALL(m_sink, onUpgradeReady(_, _, _, _)).Times(0);
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);
    EXPECT_CALL(m_sink, onTaskFailed("up-bad", "remote_upgrade", _));

    m_stream.step(m_waiter);
    m_stream.step(m_waiter); // Spawns the download/verify worker thread.
    // Wait for the worker thread (download/verify happens off the control
    // thread) before the fixture tears down and gmock verifies the EXPECT_CALLs above.
    m_stream.joinUpgradeWork();
}

TEST_F(ControlStreamTest, RemoteUpgradeMissingPayloadFieldsAbortsWithoutDownloading)
{
    const std::string notify = R"({"status":"ok","tasks":[{"task_id":"up-missing","task_type":"remote_upgrade",)"
                               R"("payload":{"wpk_file":"agent.wpk"}}]})"; // wpk_sha1/installer missing.

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify))); // No /download call follows.
    EXPECT_CALL(m_sink, onUpgradeReady(_, _, _, _)).Times(0);
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);
    EXPECT_CALL(m_sink, onTaskFailed("up-missing", "remote_upgrade", _));

    m_stream.step(m_waiter);
    m_stream.step(m_waiter); // Aborts synchronously (no thread spawned): missing fields are
    // caught before the worker thread would start.
}

TEST_F(ControlStreamTest, EmptyNotifyBodyIsIgnored)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, ""))); // Empty body.
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);

    m_stream.step(m_waiter);
    m_stream.step(m_waiter); // No dispatch, no crash.
}

TEST_F(ControlStreamTest, TaskMissingOptionalFieldsStillDispatches)
{
    // A task with only task_id: type/payload resolve to empty strings.
    const std::string body = R"({"tasks":[{"task_id":"only-id"}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)));
    EXPECT_CALL(m_sink, onTask("only-id", "", ""));

    m_stream.step(m_waiter);
    m_stream.step(m_waiter);
}

TEST_F(ControlStreamTest, TaskWithoutATaskIdIsSkippedAndTheRestOfTheBatchSurvives)
{
    // A task with no task_id cannot be deduped or identified, so it is
    // dropped (traced at debug). It must not take its batch-mates with it.
    const std::string body = R"({"tasks":[)"
                             R"({"task_type":"active_response","payload":{}},)"
                             R"({"task_id":"good","task_type":"active_response","payload":{}}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)));
    EXPECT_CALL(m_sink, onTask("good", "active_response", "{}"));

    m_stream.step(m_waiter);
    m_stream.step(m_waiter);
}

TEST_F(ControlStreamTest, TaskWaitsUntilTheConsumerIsReadyInsteadOfBeingDropped)
{
    // The manager marks a task delivered as soon as a Notify carries it, so a
    // task the consumer is not ready for yet (its daemons are still starting)
    // has to wait here: dropping it would lose it for good. It is not even
    // recorded until it can run.
    const std::string body = R"({"tasks":[{"task_id":"t1","task_type":"active_response","payload":{}}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")));
    m_readiness.ready = false;

    m_stream.step(m_waiter); // Startup.
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);
    m_stream.step(m_waiter); // Notify: t1 queued.
    ::testing::Mock::VerifyAndClearExpectations(&m_sink);
    EXPECT_TRUE(m_taskStore.calls().empty());

    m_readiness.ready = true;
    EXPECT_CALL(m_sink, onTask("t1", "active_response", "{}"));
    m_stream.step(m_waiter); // Dispatched before this step's Notify goes out.
    EXPECT_THAT(m_taskStore.calls(), ::testing::ElementsAre("t1"));
}

TEST_F(ControlStreamTest, RegistryNotAnsweringKeepsTheTasksAndIsAskedOncePerStep)
{
    // A registry that does not answer (agent-info still starting) is neither a
    // duplicate nor a reason to drop the task: it stays pending, and the rest
    // of the queue is not asked about this step, so the control thread pays the
    // registry's bounded wait once, not once per task.
    const std::string body = R"({"tasks":[)"
                             R"({"task_id":"t1","task_type":"active_response","payload":{}},)"
                             R"({"task_id":"t2","task_type":"active_response","payload":{}}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")));
    m_taskStore.setUnavailable(true);

    m_stream.step(m_waiter); // Startup.
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);
    EXPECT_CALL(m_sink, onTaskFailed(_, _, _)).Times(0);
    m_stream.step(m_waiter); // Notify: t1 asked, t2 not.
    ::testing::Mock::VerifyAndClearExpectations(&m_sink);
    EXPECT_THAT(m_taskStore.calls(), ::testing::ElementsAre("t1"));

    m_taskStore.setUnavailable(false);
    EXPECT_CALL(m_sink, onTask("t1", "active_response", "{}"));
    EXPECT_CALL(m_sink, onTask("t2", "active_response", "{}"));
    m_stream.step(m_waiter);
    EXPECT_THAT(m_taskStore.calls(), ::testing::ElementsAre("t1", "t1", "t2"));
}

TEST_F(ControlStreamTest, ATaskIdAlreadyPendingIsQueuedOnce)
{
    const std::string body = R"({"tasks":[{"task_id":"t1","task_type":"active_response","payload":{}}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")));
    m_readiness.ready = false;

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: t1 queued.
    m_stream.step(m_waiter); // Notify: t1 again, already queued.

    m_readiness.ready = true;
    EXPECT_CALL(m_sink, onTask("t1", "active_response", "{}")).Times(1);
    m_stream.step(m_waiter);
    EXPECT_THAT(m_taskStore.calls(), ::testing::ElementsAre("t1"));
}

TEST_F(ControlStreamTest, PendingTaskIsGivenUpAsFailedAfterConfigDeferMax)
{
    const std::string body = R"({"tasks":[{"task_id":"t1","task_type":"agent_restart","payload":{}}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));
    m_readiness.ready = false;
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: t1 queued.

    m_clock.advance(std::chrono::seconds {m_config.configDeferMaxS - 1});
    EXPECT_CALL(m_sink, onTaskFailed(_, _, _)).Times(0);
    m_stream.step(m_waiter); // Still within the limit.
    ::testing::Mock::VerifyAndClearExpectations(&m_sink);

    m_clock.advance(std::chrono::seconds {1});
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);
    EXPECT_CALL(m_sink, onTaskFailed("t1", "agent_restart", _));
    m_stream.step(m_waiter);

    m_readiness.ready = true;
    m_stream.step(m_waiter); // Nothing left to dispatch.
    EXPECT_TRUE(m_taskStore.calls().empty());
}

TEST_F(ControlStreamTest, ConfigChangeWaitsForThePendingTasksAndFollowsThem)
{
    // A Notify bringing both tasks and a configuration change: the tasks go
    // first, with the configuration on disk (the consumer opens its gate for
    // them), and the new configuration is downloaded once they are dispatched --
    // its reload would otherwise restart the daemons they are handed to.
    const std::string blob = "new-config-bytes";
    const std::string blobHash = sha256Hex(blob.data(), blob.size());
    const std::string agent = R"("agent":{"groups":["default"],"config_token":"default","config_hash":")" +
                              blobHash + R"("})";
    const std::string withTasks =
        R"({"tasks":[{"task_id":"t1","task_type":"active_response","payload":{}}],)" + agent + "}";
    const std::string withoutTasks = "{" + agent + "}";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, withTasks)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, withoutTasks)))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        EXPECT_EQ("/download", spec.target);
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << blob;
        return response(TransportStatus::Ok, 200);
    }));
    m_readiness.ready = false;

    m_stream.step(m_waiter); // Startup.
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);
    EXPECT_CALL(m_sink, onConfigDownloaded(_, _)).Times(0);
    m_stream.step(m_waiter); // Notify: t1 queued, gate opened for it, download deferred.
    ::testing::Mock::VerifyAndClearExpectations(&m_sink);
    EXPECT_THAT(m_readiness.releaseCalls, ::testing::ElementsAre(blobHash));
    EXPECT_EQ("abc", m_configHash.get());

    m_readiness.ready = true;
    {
        ::testing::InSequence order;
        EXPECT_CALL(m_sink, onTask("t1", "active_response", "{}"));
        EXPECT_CALL(m_sink, onConfigDownloaded(blobHash, _));
    }
    m_stream.step(m_waiter); // t1 dispatched, then this step's Notify downloads.
    EXPECT_EQ(blobHash, m_configHash.get());
}

TEST_F(ControlStreamTest, ConfigGoesFirstWhenTheGateCannotOpenForTheTasks)
{
    // A consumer that cannot start with what is on disk (nothing validated
    // there yet, or a downloaded configuration already being applied) keeps its
    // gate closed: the configuration is downloaded at once, and the tasks wait
    // for the gate its apply opens.
    const std::string blob = "new-config-bytes";
    const std::string blobHash = sha256Hex(blob.data(), blob.size());
    const std::string notify =
        R"({"tasks":[{"task_id":"t1","task_type":"active_response","payload":{}}],)"
        R"("agent":{"groups":["default"],"config_token":"default","config_hash":")" + blobHash + R"("}})";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << blob;
        return response(TransportStatus::Ok, 200);
    }));
    m_readiness.ready = false;
    m_readiness.releaseResult = false;
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);
    EXPECT_CALL(m_sink, onConfigDownloaded(blobHash, _));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: download now, t1 stays queued.
    EXPECT_TRUE(m_taskStore.calls().empty());
}

TEST_F(ControlStreamTest, ConfigWaitsForRunningTaskWorkUpToConfigDeferMax)
{
    // Nothing queued, but the consumer still runs work for dispatched tasks (a
    // restart being dispatched, say): the configuration waits for it, bounded.
    const std::string blob = "new-config-bytes";
    const std::string blobHash = sha256Hex(blob.data(), blob.size());
    const std::string notify =
        R"({"agent":{"groups":["default"],"config_token":"default","config_hash":")" + blobHash + R"("}})";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        EXPECT_EQ("/download", spec.target);
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << blob;
        return response(TransportStatus::Ok, 200);
    }));
    m_readiness.blocker = ConfigApplyBlocker::Tasks;

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: deferred.
    EXPECT_EQ("abc", m_configHash.get());

    m_clock.advance(std::chrono::seconds {m_config.configDeferMaxS});
    EXPECT_CALL(m_sink, onConfigDownloaded(blobHash, _));
    m_stream.step(m_waiter); // Notify: waited long enough, downloads.
}

TEST_F(ControlStreamTest, ConfigWaitsANotifyForARestartDispatchedWithIt)
{
    // The consumer starts a restart's work on its dispatcher thread, after this
    // Notify's own checks: the configuration that came with it waits for the next
    // Notify, by when the consumer reports that work itself.
    const std::string blob = "new-config-bytes";
    const std::string blobHash = sha256Hex(blob.data(), blob.size());
    const std::string agent = R"("agent":{"groups":["default"],"config_token":"default","config_hash":")" +
                              blobHash + R"("})";
    const std::string withTask =
        R"({"tasks":[{"task_id":"t1","task_type":"agent_restart","payload":{}}],)" + agent + "}";
    const std::string withoutTask = "{" + agent + "}";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, withTask)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, withoutTask)))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << blob;
        return response(TransportStatus::Ok, 200);
    }));
    EXPECT_CALL(m_sink, onTask("t1", "agent_restart", "{}"));

    m_stream.step(m_waiter); // Startup.
    EXPECT_CALL(m_sink, onConfigDownloaded(_, _)).Times(0);
    m_stream.step(m_waiter); // Notify: t1 dispatched, configuration deferred.
    ::testing::Mock::VerifyAndClearExpectations(&m_sink);

    EXPECT_CALL(m_sink, onConfigDownloaded(blobHash, _));
    m_stream.step(m_waiter); // Nothing reported as running: downloads.
}

TEST_F(ControlStreamTest, ConfigWaitsForAnUpgradeInProgressBeyondConfigDeferMax)
{
    // Restarting the agent in the middle of an upgrade could leave it half
    // upgraded, so an upgrade holds the configuration for as long as it lasts.
    const std::string notify =
        R"({"agent":{"groups":["default"],"config_token":"default","config_hash":"def"}})";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, notify)));
    m_readiness.blocker = ConfigApplyBlocker::Upgrade;
    EXPECT_CALL(m_sink, onConfigDownloaded(_, _)).Times(0);

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: deferred.
    m_clock.advance(std::chrono::seconds {m_config.configDeferMaxS + 1});
    m_stream.step(m_waiter); // Still deferred.
    EXPECT_EQ("abc", m_configHash.get());
}

TEST_F(ControlStreamTest, ConfigDeferMaxGivesUpOnThePendingTasksBeforeApplying)
{
    const std::string blob = "new-config-bytes";
    const std::string blobHash = sha256Hex(blob.data(), blob.size());
    const std::string agent = R"("agent":{"groups":["default"],"config_token":"default","config_hash":")" +
                              blobHash + R"("})";
    const std::string withTasks =
        R"({"tasks":[{"task_id":"t1","task_type":"agent_reload","payload":{}}],)" + agent + "}";
    const std::string withoutTasks = "{" + agent + "}";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, withTasks)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, withoutTasks)))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << blob;
        return response(TransportStatus::Ok, 200);
    }));
    m_readiness.ready = false;
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: t1 queued, download deferred.

    m_clock.advance(std::chrono::seconds {m_config.configDeferMaxS});
    {
        ::testing::InSequence order;
        EXPECT_CALL(m_sink, onTaskFailed("t1", "agent_reload", _));
        EXPECT_CALL(m_sink, onConfigDownloaded(blobHash, _));
    }
    m_stream.step(m_waiter);
}

TEST_F(ControlStreamTest, OnlyActiveResponsesRunRightAfterAWpkHandOff)
{
    // Once a WPK is handed over, the consumer's installer is about to run. A
    // restart, a reload or another upgrade would interrupt it, so they wait;
    // an active response restarts nothing and goes ahead.
    const std::string wpkBytes = "fake-wpk-bytes";
    const std::string wpkSha1 = sha1Hex(wpkBytes.data(), wpkBytes.size());
    const std::string upgrade = R"({"tasks":[{"task_id":"up-1","task_type":"remote_upgrade",)"
                                R"("payload":{"wpk_file":"agent.wpk","wpk_sha1":")" +
                                wpkSha1 + R"(","installer":"upgrade.sh"}}]})";
    const std::string followUps = R"({"tasks":[)"
                                  R"({"task_id":"t-restart","task_type":"agent_restart","payload":{}},)"
                                  R"({"task_id":"t-ar","task_type":"active_response","payload":{}}]})";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, upgrade)))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << wpkBytes;
        return response(TransportStatus::Ok, 200);
    }))
    .WillOnce(Return(response(TransportStatus::Ok, 200, followUps)))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));
    EXPECT_CALL(m_sink, onUpgradeReady("up-1", _, _, _));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: WPK fetched and handed over off the control thread.
    m_stream.joinUpgradeWork();

    EXPECT_CALL(m_sink, onTask("t-ar", "active_response", "{}"));
    EXPECT_CALL(m_sink, onTask("t-restart", _, _)).Times(0);
    m_stream.step(m_waiter); // Notify: the active response runs, the restart waits.
    ::testing::Mock::VerifyAndClearExpectations(&m_sink);

    m_clock.advance(std::chrono::seconds {30});
    EXPECT_CALL(m_sink, onTask("t-restart", "agent_restart", "{}"));
    m_stream.step(m_waiter);
}

TEST_F(ControlStreamTest, RegistryIsAskedOnceAcrossBothDrainsOfAStep)
{
    // A step drains the queue twice: before its own request and after the Notify it
    // receives. A registry that did not answer the first is not asked again by the second.
    const std::string first = R"({"tasks":[{"task_id":"t1","task_type":"active_response","payload":{}}]})";
    const std::string second = R"({"tasks":[{"task_id":"t2","task_type":"active_response","payload":{}}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, first)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, second)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")));
    m_taskStore.setUnavailable(true);

    m_stream.step(m_waiter); // Startup.
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);
    m_stream.step(m_waiter); // Notify: t1 asked after it.
    m_stream.step(m_waiter); // t1 asked before the Notify; t2 queued after it, not asked.
    ::testing::Mock::VerifyAndClearExpectations(&m_sink);
    EXPECT_THAT(m_taskStore.calls(), ::testing::ElementsAre("t1", "t1"));

    m_taskStore.setUnavailable(false);
    EXPECT_CALL(m_sink, onTask("t1", "active_response", "{}"));
    EXPECT_CALL(m_sink, onTask("t2", "active_response", "{}"));
    m_stream.step(m_waiter);
}

TEST_F(ControlStreamTest, ATaskIdTheRegistryCannotBeAskedAboutFailsAtOnce)
{
    // The id goes verbatim into the registry's query: one that would malform it would get
    // an error on every attempt, and hold every task queued behind it until it expired.
    const std::string longId(129, 'a');
    const std::string body = R"({"tasks":[)"
                             R"({"task_id":"bad\"id","task_type":"active_response","payload":{}},)"
                             R"({"task_id":")" + longId + R"(","task_type":"active_response","payload":{}},)"
                             R"({"task_id":"t1","task_type":"active_response","payload":{}}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)));
    EXPECT_CALL(m_sink, onTaskFailed("bad\"id", "active_response", "invalid task_id"));
    EXPECT_CALL(m_sink, onTaskFailed(std::string(64, 'a') + "...", "active_response", "invalid task_id"));
    EXPECT_CALL(m_sink, onTask("t1", "active_response", "{}"));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify.
    EXPECT_THAT(m_taskStore.calls(), ::testing::ElementsAre("t1"));
}

TEST_F(ControlStreamTest, PendingTasksAreCappedAndAnIdAlreadyQueuedDoesNotCount)
{
    std::string tasks;

    for (int i = 0; i < 512; ++i)
    {
        tasks += R"({"task_id":"t)" + std::to_string(i) + R"(","task_type":"active_response","payload":{}},)";
    }

    tasks += R"({"task_id":"t0","task_type":"active_response","payload":{}},)";
    tasks += R"({"task_id":"t512","task_type":"active_response","payload":{}})";
    const std::string body = R"({"tasks":[)" + tasks + "]}";

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")));
    m_readiness.ready = false;
    EXPECT_CALL(m_sink, onTaskFailed(_, _, _)).Times(0);
    EXPECT_CALL(m_sink, onTaskFailed("t512", "active_response", "too many tasks waiting to be dispatched"));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: 512 queued, t0 again ignored, t512 refused.
    ::testing::Mock::VerifyAndClearExpectations(&m_sink);

    m_readiness.ready = true;
    EXPECT_CALL(m_sink, onTask(_, "active_response", "{}")).Times(512);
    m_stream.step(m_waiter);
    EXPECT_EQ(512U, m_taskStore.calls().size());
}

namespace
{
    /// A Notify carrying @p taskId (an agent_reload) and the configuration @p configHash.
    std::string notifyWith(const std::string& taskId, const std::string& configHash)
    {
        const std::string agent = R"("agent":{"groups":["default"],"config_token":"default","config_hash":")" +
                                  configHash + R"("})";

        if (taskId.empty())
        {
            return "{" + agent + "}";
        }

        return R"({"tasks":[{"task_id":")" + taskId + R"(","task_type":"agent_reload","payload":{}}],)" + agent +
               "}";
    }
} // namespace

TEST_F(ControlStreamTest, ConfigDeferMaxKeepsTheYoungerTasksWhereTheApplyOnlyReloadsTheDaemons)
{
    // Linux and macOS: applying the configuration reloads the other daemons and this process
    // keeps its queue. A task received after the configuration started waiting has not had
    // its own time yet: it waits for that reload and runs after it.
    const std::string blob = "new-config-bytes";
    const std::string blobHash = sha256Hex(blob.data(), blob.size());
    m_config.configApplyRestartsProcess = false;

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyWith("t1", blobHash))))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyWith("t2", blobHash))))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyWith("", blobHash))))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << blob;
        return response(TransportStatus::Ok, 200);
    }))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));
    m_readiness.ready = false;
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: t1 queued, download deferred.
    m_clock.advance(std::chrono::seconds {m_config.configDeferMaxS - 100});
    m_stream.step(m_waiter); // Notify: t2 queued.

    m_clock.advance(std::chrono::seconds {100});
    EXPECT_CALL(m_sink, onTaskFailed("t1", "agent_reload", _)); // Its own time is up.
    EXPECT_CALL(m_sink, onTaskFailed("t2", _, _)).Times(0);
    EXPECT_CALL(m_sink, onConfigDownloaded(blobHash, _));
    m_stream.step(m_waiter);
    ::testing::Mock::VerifyAndClearExpectations(&m_sink);

    m_readiness.ready = true;
    EXPECT_CALL(m_sink, onTask("t2", "agent_reload", "{}"));
    m_stream.step(m_waiter);
}

TEST_F(ControlStreamTest, ConfigDeferMaxGivesUpOnTheTasksWhereTheApplyRestartsTheProcess)
{
    // Windows: applying the configuration restarts the whole service, and the queue would
    // go with it unreported.
    const std::string blob = "new-config-bytes";
    const std::string blobHash = sha256Hex(blob.data(), blob.size());
    m_config.configApplyRestartsProcess = true;

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyWith("t1", blobHash))))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyWith("t2", blobHash))))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyWith("", blobHash))))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << blob;
        return response(TransportStatus::Ok, 200);
    }));
    m_readiness.ready = false;
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: t1 queued, download deferred.
    m_clock.advance(std::chrono::seconds {m_config.configDeferMaxS - 100});
    m_stream.step(m_waiter); // Notify: t2 queued.

    m_clock.advance(std::chrono::seconds {100});
    {
        ::testing::InSequence order;
        EXPECT_CALL(m_sink, onTaskFailed("t1", "agent_reload", _));
        EXPECT_CALL(m_sink, onTaskFailed("t2", "agent_reload",
                                         "the shared configuration could not wait any longer for it"));
        EXPECT_CALL(m_sink, onConfigDownloaded(blobHash, _));
    }
    m_stream.step(m_waiter);
}

TEST_F(ControlStreamTest, TheTimeAnUpgradeTakesDoesNotCountAgainstTheTasks)
{
    // The configuration waits for an upgrade without a limit, and only then for the tasks,
    // up to configDeferMax from the moment the upgrade is over.
    const std::string blob = "new-config-bytes";
    const std::string blobHash = sha256Hex(blob.data(), blob.size());

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyWith("", blobHash))))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyWith("", blobHash))))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyWith("", blobHash))))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notifyWith("", blobHash))))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        std::ofstream file {spec.responseFilePath, std::ios::binary};
        file << blob;
        return response(TransportStatus::Ok, 200);
    }));
    m_readiness.blocker = ConfigApplyBlocker::Upgrade;

    m_stream.step(m_waiter); // Startup.
    EXPECT_CALL(m_sink, onConfigDownloaded(_, _)).Times(0);
    m_stream.step(m_waiter); // Notify: deferred for the upgrade.
    m_clock.advance(std::chrono::seconds {m_config.configDeferMaxS * 3});
    m_stream.step(m_waiter); // Still upgrading.

    m_readiness.blocker = ConfigApplyBlocker::Tasks; // Upgrade over; a restart's work runs.
    m_clock.advance(std::chrono::seconds {m_config.configDeferMaxS - 1});
    m_stream.step(m_waiter); // Not yet configDeferMax since the upgrade ended.
    ::testing::Mock::VerifyAndClearExpectations(&m_sink);

    m_clock.advance(std::chrono::seconds {1});
    EXPECT_CALL(m_sink, onConfigDownloaded(blobHash, _));
    m_stream.step(m_waiter);
}

TEST_F(ControlStreamTest, MalformedNotifyBodyIsIgnored)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "not-json{{")));
    EXPECT_CALL(m_sink, onTask(_, _, _)).Times(0);

    m_stream.step(m_waiter);
    m_stream.step(m_waiter); // No crash, no dispatch.
}

TEST_F(ControlStreamTest, ASingleUnreachableStepDoesNotPauseProducers)
{
    // One transport failure is a blip. The threshold is deliberately above 1.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(response(TransportStatus::Timeout, 0)));
    EXPECT_CALL(m_sink, onProducerPause(_, _, _)).Times(0);
    m_waiter.script({true, true, true});

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // 1/2: counted, no pause.
}

TEST_F(ControlStreamTest, ThresholdPausesOnceAndRecoveryReleasesWithoutAStateChange)
{
    // The whole lifecycle, and the reason this callback has to exist: losing the
    // manager while Registered changes no state, so both the arm and the release
    // are invisible to onStateChange -- only the initial registration emits one.
    int attempt = 0;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec&)
    {
        attempt++;

        if (attempt == 1)
        {
            return response(TransportStatus::Ok, 200, "{}"); // Startup.
        }

        // Attempts 2-13: three failing steps of four attempts each.
        return attempt <= 13 ? response(TransportStatus::Timeout, 0) : response(TransportStatus::Ok, 200, "{}");
    }));

    // Counted through the expectations as well as by gmock, so the assertions
    // between steps can pin WHICH step causes each transition. Totals and order
    // alone would not: a threshold that regressed to 1 would arm on the step
    // before and still satisfy them.
    int pauses = 0;
    int resumes = 0;

    ::testing::InSequence sequence;
    EXPECT_CALL(m_sink, onStateChange(HC_STATE_REGISTERED)).Times(1);
    EXPECT_CALL(m_sink, onProducerPause(true, _, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string&)
    {
        pauses++;
    }));
    EXPECT_CALL(m_sink, onProducerPause(false, _, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string&)
    {
        resumes++;
    }));
    m_waiter.script({true, true, true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup -> REGISTERED: the only state change.

    m_stream.step(m_waiter);
    EXPECT_EQ(0, pauses); // 1/2: counted, not armed yet.

    m_stream.step(m_waiter);
    EXPECT_EQ(1, pauses); // 2/2: armed here, and not before.

    m_stream.step(m_waiter);
    EXPECT_EQ(1, pauses); // Still unreachable: no second announcement.
    EXPECT_EQ(0, resumes);

    m_stream.step(m_waiter);
    EXPECT_EQ(1, resumes); // The successful notify releases it.
}

TEST_F(ControlStreamTest, SelfClearingFailuresNeverPauseProducers)
{
    // A 500 is answered and clears on its own, so it breaks the run rather than
    // counting toward it. ServerError IS retryable, so each step spends four
    // attempts and three waiter answers; unscripted they would come back
    // Interrupted and the test would pass having proved nothing.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 500)));
    EXPECT_CALL(m_sink, onProducerPause(_, _, _)).Times(0);
    m_waiter.script({true, true, true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter);
    m_stream.step(m_waiter);
    m_stream.step(m_waiter); // Three answered failures, still no pause.
}

TEST_F(ControlStreamTest, VersionRejectionPausesProducers)
{
    // Beyond what the issue asks for: 409 cannot succeed until one side is
    // upgraded, so events would drop for the whole duration. Not retryable, so a
    // step is one attempt and no script is needed.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 409)));
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_VERSION_REJECTED, _)).Times(1);
    EXPECT_CALL(m_sink, onProducerPause(false, _, _)).Times(0);

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter); // 409: 1/2.
    m_stream.step(m_waiter); // 409: 2/2 -> pause.
    m_stream.step(m_waiter); // Still rejected: announced once only.
}

TEST_F(ControlStreamTest, PauseCarriesTheTransportReasonToTheConsumer)
{
    // Unreachable covers timeout/connect/DNS/TLS alike, so the consumer's own
    // warning can only name the cause if the reason travels with the callback.
    const std::string curlError = "(60) SSL peer certificate or SSH remote key was not OK";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(response(TransportStatus::TlsFail, 0, {}, {}, curlError)));

    std::string reported;
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_UNREACHABLE, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string & reason)
    {
        reported = reason;
    }));
    m_waiter.script({true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter); // 1/2.
    m_stream.step(m_waiter); // 2/2 -> pause.

    // Verbatim: the reason crosses as plain data, and each consumer decides how
    // to word it into its own message.
    EXPECT_EQ(curlError, reported);
}

TEST_F(ControlStreamTest, CertVerificationFailureStillPausesProducersAfterThreshold)
{
    // Same shape as PauseCarriesTheTransportReasonToTheConsumer, but with the tlsFailure
    // fields a real chain/CA-trust rejection carries (isCertificateVerificationFailure()'s
    // own predicate is unit-tested directly in outcomeClassifier_test.cpp). The new,
    // independent WARNING this also drives (updateProducerPause(), logged straight through
    // LOGFN_WARN -- not through the mock sink, so this test doesn't assert its text) must
    // coexist with the pre-existing threshold/latch bookkeeping below without disturbing it:
    // this is what this test actually asserts.
    const std::string curlError = "(60) SSL certificate problem: unable to get local issuer certificate";
    HttpResponse certFailure = response(TransportStatus::TlsFail, 0, {}, {}, curlError);
    certFailure.tlsFailure.depth0VerificationFailed = true;

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(certFailure));

    std::string reported;
    EXPECT_CALL(m_sink, onProducerPause(true, _, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string & reason)
    {
        reported = reason;
    }));
    m_waiter.script({true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter); // 1/2.
    m_stream.step(m_waiter); // 2/2 -> pause.

    EXPECT_EQ(curlError, reported);
}

TEST_F(ControlStreamTest, CertVerificationFailureRecoveryStillResumesProducers)
{
    // The recovery half of the same coexistence claim: once the manager's certificate
    // verifies again, the pre-existing resume path still fires. Internally this also clears
    // m_certVerificationReported and resets the new limiter -- not directly observable here,
    // but what that reset actually buys (an immediate report on a LATER, separate incident,
    // rather than a suppressed one landing in the old incident's tail window) is exercised on
    // its own in LogRateLimiterTest.ResetMakesTheNextOccurrenceEmitImmediately.
    const std::string curlError = "(60) SSL certificate problem: self-signed certificate";
    HttpResponse certFailure = response(TransportStatus::TlsFail, 0, {}, {}, curlError);
    certFailure.tlsFailure.chainTrustRejectedAboveDepth0 = true;

    int attempt = 0;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec&)
    {
        attempt++;

        if (attempt == 1)
        {
            return response(TransportStatus::Ok, 200, "{}"); // Startup.
        }

        // Attempts 2-13: three failing steps of four attempts each (mirrors
        // ThresholdPausesOnceAndRecoveryReleasesWithoutAStateChange).
        return attempt <= 13 ? certFailure : response(TransportStatus::Ok, 200, "{}");
    }));

    int pauses = 0;
    int resumes = 0;

    ::testing::InSequence sequence;
    EXPECT_CALL(m_sink, onProducerPause(true, _, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string&)
    {
        pauses++;
    }));
    EXPECT_CALL(m_sink, onProducerPause(false, _, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string&)
    {
        resumes++;
    }));
    m_waiter.script({true, true, true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.

    m_stream.step(m_waiter);
    EXPECT_EQ(0, pauses); // 1/2: counted, not armed yet.

    m_stream.step(m_waiter);
    EXPECT_EQ(1, pauses); // 2/2: armed here.

    m_stream.step(m_waiter);
    EXPECT_EQ(1, pauses); // Still unreachable: no second announcement.
    EXPECT_EQ(0, resumes);

    m_stream.step(m_waiter);
    EXPECT_EQ(1, resumes); // The successful notify releases it.
}

TEST_F(ControlStreamTest, PauseFromAnAnsweredRejectionCarriesNoTransportReason)
{
    // A 409 means the manager answered, so any curl error still on the response
    // is from an earlier, unrelated attempt -- quoting it would misattribute the
    // pause to a transport problem that is not happening.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 409, {}, {}, "(7) Couldn't connect")));

    std::string reported {"unset"};
    EXPECT_CALL(m_sink, onProducerPause(true, _, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string & reason)
    {
        reported = reason;
    }));

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter); // 409: 1/2.
    m_stream.step(m_waiter); // 409: 2/2 -> pause.

    EXPECT_TRUE(reported.empty());
}

TEST_F(ControlStreamTest, RouteNotFoundNeverPausesProducers)
{
    // A 404 is reported and then deliberately left alone: unlike the other answered
    // rejections it does not arm the producer lock, so the batches it rejects stay
    // buffered and the buffer's own cap is what bounds a long outage. Not retryable,
    // so a step is one attempt and no script is needed.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 404)));
    EXPECT_CALL(m_sink, onProducerPause(_, _, _)).Times(0);

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter);
    m_stream.step(m_waiter);
    m_stream.step(m_waiter); // Well past producer_pause_threshold, still no pause.
}

/* A 403 on /control: what the manager's transport answers on every route when it refuses the
 * connection itself (verification_mode "full", client certificate without the peer's address).
 * These tests read the module's own log lines, so they record it for their duration. */
class ControlStreamForbiddenTest : public ControlStreamTest
{
    protected:
        void SetUp() override
        {
            captureTheModuleLog();
        }

        void TearDown() override
        {
            stopCapturingTheModuleLog();
        }

        static HttpResponse forbidden(const std::string& body = MANAGER_FORBIDDEN_BODY)
        {
            return response(TransportStatus::Ok, 403, body);
        }

        static constexpr const char* MANAGER_FORBIDDEN_BODY =
            R"({"error":"Client certificate does not match the peer address","code":403})";
        static constexpr const char* MANAGER_FORBIDDEN_WARNING =
            "refuses this agent's connections (HTTP 403: Client certificate does not match the peer address)";
        static constexpr const char* FORBIDDEN_RECOVERY = "accepting this agent's connections again";
};

TEST_F(ControlStreamForbiddenTest, ForbiddenIsReportedAtOnceThenPausesProducersWithItsCause)
{
    // The silence this replaces: a 403 is ServerError, retried and kept like a 5xx, and it
    // neither logged anything nor touched the producer pause, so the agent looked connected.
    // ServerError is retryable, so each failing step spends four attempts and three waiter
    // answers.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(forbidden()));

    int pauses = 0;
    hc_pause_cause_t cause = HC_PAUSE_NONE;
    std::string reason {"unset"};
    EXPECT_CALL(m_sink, onProducerPause(true, _, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t pauseCause, const std::string & pauseReason)
    {
        pauses++;
        cause = pauseCause;
        reason = pauseReason;
    }));
    EXPECT_CALL(m_sink, onProducerPause(false, _, _)).Times(0);
    m_waiter.script({true, true, true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.

    m_stream.step(m_waiter); // 403: reported now, not after the threshold; 1/2.
    const auto warnings = loggedAt(WARNING_LEVEL, MANAGER_FORBIDDEN_WARNING);
    ASSERT_EQ(1u, warnings.size());
    EXPECT_NE(std::string::npos, warnings.front().find("verification_mode 'full'"));
    EXPECT_NE(std::string::npos, warnings.front().find("Events are kept and retried."));
    EXPECT_EQ(0, pauses);

    m_stream.step(m_waiter); // 2/2 -> pause, as for an unreachable manager.
    EXPECT_EQ(1, pauses);
    EXPECT_EQ(HC_PAUSE_FORBIDDEN, cause);
    EXPECT_EQ("Client certificate does not match the peer address", reason);

    m_stream.step(m_waiter); // Still refused: no second pause, and no second line in the window.
    EXPECT_EQ(1, pauses);
    EXPECT_EQ(1u, loggedAt(WARNING_LEVEL, MANAGER_FORBIDDEN_WARNING).size());
}

TEST_F(ControlStreamForbiddenTest, ForbiddenBeforeRegistrationIsReportedAndPausesToo)
{
    // An agent that starts against a manager already refusing it never gets its Startup
    // accepted, so it stays STARTING; that must not keep the refusal out of the log either.
    EXPECT_CALL(m_performer, perform(_)).WillRepeatedly(Return(forbidden()));
    EXPECT_CALL(m_sink, onStateChange(_)).Times(0);
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_FORBIDDEN, _)).Times(1);
    m_waiter.script({true, true, true, true, true, true});

    EXPECT_FALSE(m_stream.step(m_waiter)); // Startup refused: 1/2.
    EXPECT_EQ(1u, loggedAt(WARNING_LEVEL, MANAGER_FORBIDDEN_WARNING).size());

    EXPECT_FALSE(m_stream.step(m_waiter)); // 2/2 -> pause.
}

TEST_F(ControlStreamForbiddenTest, ForbiddenIsRemindedOncePerHourWithWhatWasSuppressed)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(forbidden()));
    // Four refused steps, three waiter answers each.
    m_waiter.script({true, true, true, true, true, true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter); // Reported.
    m_stream.step(m_waiter); // Inside the window: counted, not logged.
    EXPECT_EQ(1u, loggedAt(WARNING_LEVEL, MANAGER_FORBIDDEN_WARNING).size());

    m_clock.advance(std::chrono::minutes {59});
    m_stream.step(m_waiter); // Still inside it.
    EXPECT_EQ(1u, loggedAt(WARNING_LEVEL, MANAGER_FORBIDDEN_WARNING).size());

    m_clock.advance(std::chrono::minutes {1});
    m_stream.step(m_waiter); // An hour after the first line: the reminder.
    const auto warnings = loggedAt(WARNING_LEVEL, MANAGER_FORBIDDEN_WARNING);
    ASSERT_EQ(2u, warnings.size());
    EXPECT_NE(std::string::npos, warnings.back().find("(2 more suppressed in the last 3600s)"));
}

TEST_F(ControlStreamForbiddenTest, RecoveryFromForbiddenIsLoggedAndReleasesThePause)
{
    // Attempt 1 is the Startup, 2-9 two refused steps of four attempts, 10 the Notify that gets
    // through, 11 onwards a fresh refusal -- which must be reported at once again, not swallowed
    // by the window the first incident opened.
    int attempt = 0;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec&)
    {
        attempt++;
        return (attempt == 1 || attempt == 10) ? response(TransportStatus::Ok, 200, "{}") : forbidden();
    }));

    ::testing::InSequence sequence;
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_FORBIDDEN, _)).Times(1);
    EXPECT_CALL(m_sink, onProducerPause(false, HC_PAUSE_NONE, std::string())).Times(1);
    m_waiter.script({true, true, true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter); // 1/2, reported.
    m_stream.step(m_waiter); // 2/2 -> pause.
    EXPECT_TRUE(loggedAt(INFO_LEVEL, FORBIDDEN_RECOVERY).empty());

    m_stream.step(m_waiter); // Accepted again: released, and said so.
    EXPECT_EQ(1u, loggedAt(INFO_LEVEL, FORBIDDEN_RECOVERY).size());

    m_stream.step(m_waiter); // Refused again: a new incident, reported straight away.
    EXPECT_EQ(2u, loggedAt(WARNING_LEVEL, MANAGER_FORBIDDEN_WARNING).size());
    EXPECT_EQ(1u, loggedAt(INFO_LEVEL, FORBIDDEN_RECOVERY).size());
}

TEST_F(ControlStreamForbiddenTest, ForbiddenWithoutAReadableReasonBlamesTheManagerOrAProxy)
{
    // A proxy's own 403 page is not the manager's JSON: nothing of it is quoted, and the
    // verification_mode advice, which only fits the manager's own refusal, is left out.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(forbidden("<html><body>403 Forbidden</body></html>")));

    std::string reason {"unset"};
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_FORBIDDEN, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string & pauseReason)
    {
        reason = pauseReason;
    }));
    m_waiter.script({true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter);
    m_stream.step(m_waiter);

    const auto warnings = loggedAt(WARNING_LEVEL, "or a proxy in between, refuses this agent's connections "
                                   "(HTTP 403). Events are kept and retried.");
    ASSERT_EQ(1u, warnings.size());
    EXPECT_EQ(std::string::npos, warnings.front().find("verification_mode"));
    EXPECT_EQ(std::string::npos, warnings.front().find("<html>"));
    EXPECT_TRUE(reason.empty());
}

TEST_F(ControlStreamForbiddenTest, AnotherForbiddenReasonIsQuotedSanitizedAndCut)
{
    // Whatever answered may put terminal escapes or a whole page into "error": control bytes
    // are shown escaped and the text is cut, both in the line and in the pause's reason.
    const std::string longTail(300, 'x');
    const std::string body = R"({"error":"denied\u001b[2J)" + longTail + R"(","code":403})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(forbidden(body)));

    std::string reason;
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_FORBIDDEN, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string & pauseReason)
    {
        reason = pauseReason;
    }));
    m_waiter.script({true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter);
    m_stream.step(m_waiter);

    const auto warnings = loggedAt(WARNING_LEVEL, "or a proxy in between, refuses this agent's connections "
                                   "(HTTP 403: denied\\x1b[2J");
    ASSERT_EQ(1u, warnings.size());
    EXPECT_EQ(std::string::npos, warnings.front().find('\x1b'));

    // 200 bytes of "error" ("denied" + ESC + "[2J" + 190 x), the ESC shown as four characters.
    EXPECT_EQ("denied\\x1b[2J" + std::string(190, 'x') + "...", reason);
}

TEST_F(ControlStreamForbiddenTest, AServerErrorThatIsNotAForbiddenStaysSilentAndNeverPauses)
{
    // The 403 is told apart by its status alone: the 5xx sharing its class keep clearing on
    // their own, unreported and without the producer lock.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 500, MANAGER_FORBIDDEN_BODY)));
    EXPECT_CALL(m_sink, onProducerPause(_, _, _)).Times(0);
    m_waiter.script({true, true, true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter);
    m_stream.step(m_waiter);
    m_stream.step(m_waiter);

    EXPECT_TRUE(loggedAt(WARNING_LEVEL, "HTTP 403").empty());
}

TEST_F(ControlStreamForbiddenTest, AServerErrorBetweenTwoForbiddenStepsRestartsTheCount)
{
    // A 5xx is not a pause condition, so it breaks the run like any other answer that is not:
    // a 403 on either side of it counts from 1 again.
    HttpResponse current = response(TransportStatus::Ok, 200, "{}");
    EXPECT_CALL(m_performer, perform(_)).WillRepeatedly(Invoke([&](const HttpRequestSpec&)
    {
        return current;
    }));
    EXPECT_CALL(m_sink, onProducerPause(_, _, _)).Times(0);
    m_waiter.script({true, true, true, true, true, true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    current = forbidden();
    m_stream.step(m_waiter); // 1/2.
    current = response(TransportStatus::Ok, 500);
    m_stream.step(m_waiter); // Breaks the run.
    current = forbidden();
    m_stream.step(m_waiter); // 1/2 again: no pause.

    // Each 403 is still reported, from the first; the second is inside the hour.
    EXPECT_EQ(1u, loggedAt(WARNING_LEVEL, MANAGER_FORBIDDEN_WARNING).size());
}

TEST_F(ControlStreamForbiddenTest, TheOutcomeThatCrossesTheThresholdNamesThePause)
{
    // A run of pause conditions of different kinds pauses at the threshold like one of a single
    // kind, and the pause is named after the outcome that crossed it, with that outcome's reason.
    const std::string curlError = "(7) Failed to connect to manager port 27000";
    HttpResponse current = response(TransportStatus::Ok, 200, "{}");
    EXPECT_CALL(m_performer, perform(_)).WillRepeatedly(Invoke([&](const HttpRequestSpec&)
    {
        return current;
    }));
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_UNREACHABLE, curlError)).Times(1);
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_FORBIDDEN, _)).Times(0);
    m_waiter.script({true, true, true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    current = forbidden();
    m_stream.step(m_waiter); // 1/2.
    current = response(TransportStatus::ConnectFail, 0, {}, {}, curlError);
    m_stream.step(m_waiter); // 2/2 -> pause, as unreachable.
}

TEST_F(ControlStreamForbiddenTest, ACauseThatChangesWhilePausedIsReportedAgain)
{
    // The consumer's pause line names the cause; a 403 pause whose manager then goes down must
    // not keep saying 403. Reported once per change, not once per step.
    const std::string curlError = "(28) Connection timed out";
    HttpResponse current = response(TransportStatus::Ok, 200, "{}");
    EXPECT_CALL(m_performer, perform(_)).WillRepeatedly(Invoke([&](const HttpRequestSpec&)
    {
        return current;
    }));

    ::testing::InSequence sequence;
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_FORBIDDEN, _)).Times(1);
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_UNREACHABLE, curlError)).Times(1);
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_FORBIDDEN, _)).Times(1);
    EXPECT_CALL(m_sink, onProducerPause(false, HC_PAUSE_NONE, std::string())).Times(1);
    m_waiter.script({true, true, true, true, true, true, true, true, true, true, true, true,
                     true, true, true, true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    current = forbidden();
    m_stream.step(m_waiter); // 1/2.
    m_stream.step(m_waiter); // 2/2 -> pause, as 403.
    current = response(TransportStatus::Timeout, 0, {}, {}, curlError);
    m_stream.step(m_waiter); // Now unreachable: reported again.
    m_stream.step(m_waiter); // Same cause: nothing new.
    current = forbidden();
    m_stream.step(m_waiter); // Refused again: reported again.
    current = response(TransportStatus::Ok, 200, "{}");
    m_stream.step(m_waiter); // Released.
}

TEST_F(ControlStreamForbiddenTest, ARefusalThatClearsBeforeTheThresholdLogsItsRecoveryWithoutAPause)
{
    // The WARNING comes at the first 403, before any pause, so its recovery line must not wait
    // for one either: an operator who read the WARNING needs to see it cleared.
    HttpResponse current = response(TransportStatus::Ok, 200, "{}");
    EXPECT_CALL(m_performer, perform(_)).WillRepeatedly(Invoke([&](const HttpRequestSpec&)
    {
        return current;
    }));
    EXPECT_CALL(m_sink, onProducerPause(_, _, _)).Times(0);
    m_waiter.script({true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    current = forbidden();
    m_stream.step(m_waiter); // 1/2, reported.
    current = response(TransportStatus::Ok, 200, "{}");
    m_stream.step(m_waiter); // Accepted: recovery logged, nothing to release.

    EXPECT_EQ(1u, loggedAt(WARNING_LEVEL, MANAGER_FORBIDDEN_WARNING).size());
    EXPECT_EQ(1u, loggedAt(INFO_LEVEL, FORBIDDEN_RECOVERY).size());
}

TEST_F(ControlStreamForbiddenTest, AnOversizedForbiddenBodyIsNotParsedOrQuoted)
{
    // The manager's body is under 100 bytes. A far larger one is not read for a reason: the
    // refusal is still reported and counted, just without the quote.
    const std::string body = R"({"error":"Client certificate does not match the peer address","pad":")" +
                             std::string(8192, 'x') + R"("})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(forbidden(body)));
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_FORBIDDEN, std::string())).Times(1);
    m_waiter.script({true, true, true, true, true, true});

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter); // 1/2, reported without a quote.
    m_stream.step(m_waiter); // 2/2 -> pause, with no reason.

    EXPECT_TRUE(loggedAt(WARNING_LEVEL, MANAGER_FORBIDDEN_WARNING).empty());
    EXPECT_EQ(1u, loggedAt(WARNING_LEVEL, "or a proxy in between, refuses this agent's connections (HTTP 403).").size());
}

TEST_F(ControlStreamTest, LatchedAuthFailurePausesProducersAcrossGatedCycles)
{
    // WillRepeatedly, so the one-shot fresh-timestamp retry gets a 401 too and
    // escalates. That is the only AuthFail ever observed through a send: from the
    // next cycle on nothing is sent at all, and runStep() reports the gated cycle
    // as AuthFail so the condition keeps being counted while it lasts.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(authFail()));
    // Counted so the assertions below can pin the pause to the GATED cycle. That
    // is the whole claim: without counting gated cycles the streak would freeze
    // at 1 and never arm, and a total of one would not distinguish the two.
    int pauses = 0;
    EXPECT_CALL(m_sink, onProducerPause(true, HC_PAUSE_CREDENTIAL_REJECTED, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string&)
    {
        pauses++;
    }));
    EXPECT_CALL(m_sink, onProducerPause(false, _, _)).Times(0);

    m_stream.step(m_waiter); // Startup accepted.

    m_stream.step(m_waiter); // 401 twice -> gate latches, 1/2.
    EXPECT_TRUE(m_authGate.paused());
    EXPECT_EQ(0, pauses); // The 401 itself does not arm.

    m_stream.step(m_waiter);
    EXPECT_EQ(1, pauses); // The gated cycle, sending nothing, is what arms it.

    m_stream.step(m_waiter);
    EXPECT_EQ(1, pauses); // Still gated: announced once only.
}

TEST_F(ControlStreamTest, ANewKeyClearsTheAuthPauseAndResumesProducers)
{
    // The grace period matters because of this path: re-enrollment supplies a new
    // key, the gate clears and producers resume.
    //
    // TWO 401s, not one: a 401 gets a one-shot retry with a fresh timestamp, so a
    // single one is absorbed by the sender and never surfaces as AuthFail. Only
    // the second escalates, which is what latches the gate.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(authFail()))
    .WillOnce(Return(authFail()))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));

    int resumes = 0;

    ::testing::InSequence sequence;
    EXPECT_CALL(m_sink, onProducerPause(true, _, _)).Times(1);
    EXPECT_CALL(m_sink, onProducerPause(false, _, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string&)
    {
        resumes++;
    }));

    m_stream.step(m_waiter); // Startup accepted.
    m_stream.step(m_waiter); // 401, retried, 401 again -> gate latches, 1/2.
    m_stream.step(m_waiter); // Gated cycle -> 2/2 -> pause.

    m_authGate.release();  // What hc_set_agent_identity() does after re-enrolling.
    EXPECT_EQ(0, resumes); // Clearing the gate alone does not resume.

    m_stream.step(m_waiter);
    EXPECT_EQ(1, resumes); // The successful startup that follows does.
}

TEST_F(ControlStreamTest, AnInterruptedAttemptIsNotAConfirmedDisconnect)
{
    // Shutdown cut the attempt short, so it proves nothing -- and the response
    // still carries the PREVIOUS attempt's transport status, which is why the
    // Interrupted check has to come before anything reads that field. No script:
    // the waiter answers false, which is what makes the outcome Interrupted.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(response(TransportStatus::Timeout, 0)));
    EXPECT_CALL(m_sink, onProducerPause(_, _, _)).Times(0);

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Interrupted.
    m_stream.step(m_waiter); // Interrupted again: two would have been enough.
}

TEST_F(ControlStreamTest, AFailingShutdownDoesNotCountTowardTheThreshold)
{
    // drainStep is excluded on purpose: one best-effort attempt at a possibly
    // dead manager, and arming there would leave WAIT_FILE on disk after a clean
    // stop, blocking the next boot's producers. Only a successful registration
    // clears it, so an agent whose manager is still down when it restarts would
    // come up with its modules parked.
    //
    // One shutdown, which is all a real drain does, then two real failing steps.
    // Had the shutdown been counted the arm would land on the first of them
    // instead of the second, which is what the assertions below pin down.
    int pauses = 0;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Return(response(TransportStatus::Timeout, 0)));
    EXPECT_CALL(m_sink, onProducerPause(true, _, _)).Times(1)
    .WillOnce(Invoke([&](bool, hc_pause_cause_t, const std::string&)
    {
        pauses++;
    }));
    EXPECT_CALL(m_sink, onProducerPause(false, _, _)).Times(0);
    m_waiter.script({true, true, true, true, true, true});

    m_stream.step(m_waiter);      // Startup accepted.
    m_stream.drainStep(m_waiter); // Fails, and must contribute nothing.

    m_stream.step(m_waiter);
    EXPECT_EQ(0, pauses); // 1/2, not 2/2: the shutdown was not counted.

    m_stream.step(m_waiter);
    EXPECT_EQ(1, pauses); // Two real steps are still what arms it.
}

/* The fixture's agent holds publication 1789000010, so a higher one is a refresh to arm. */
TEST_F(ControlStreamTest, NotifyWithAHigherCaGenerationArmsARefresh)
{
    const std::string notify = R"({"status":"ok","ca_generation":1789000012})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify.

    EXPECT_EQ(1789000012, m_caPublication.pending());
    EXPECT_EQ(1789000010, m_caPublication.local()); // Nothing is installed by observing.
}

/* What the agent logs when a Notify arms a CA refresh. */
class ControlStreamCaLogTest : public ControlStreamTest
{
    protected:
        void SetUp() override
        {
            captureTheModuleLog();
        }

        void TearDown() override
        {
            stopCapturingTheModuleLog();
        }

        void armRefresh()
        {
            const std::string notify = R"({"status":"ok","ca_generation":1789000012})";
            EXPECT_CALL(m_performer, perform(_))
            .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
            .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
            .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));

            m_stream.step(m_waiter); // Startup.
            m_stream.step(m_waiter); // Notify.
        }
};

TEST_F(ControlStreamCaLogTest, ArmedRefreshIsLoggedInPlainWordsWithBothVersions)
{
    armRefresh();

    const auto lines = loggedAt(INFO_LEVEL, "newer CA bundle");
    ASSERT_EQ(1U, lines.size());
    EXPECT_EQ("The manager has a newer CA bundle than this agent; downloading it (manager's version 1789000012, "
              "this agent's 1789000010).",
              lines[0]);
}

/* An agent that records no publication says "none", not the -1 that stands for it internally. */
TEST_F(ControlStreamCaLogTest, ArmedRefreshWithoutALocalPublicationSaysNone)
{
    m_caPublication.setLocal(CA_PUBLICATION_UNKNOWN);
    armRefresh();

    const auto lines = loggedAt(INFO_LEVEL, "newer CA bundle");
    ASSERT_EQ(1U, lines.size());
    EXPECT_EQ("The manager has a newer CA bundle than this agent; downloading it (manager's version 1789000012, "
              "this agent's none).",
              lines[0]);
}

TEST_F(ControlStreamTest, NotifyWithALowerCaGenerationIsIgnored)
{
    const std::string notify = R"({"status":"ok","ca_generation":1789000009})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));

    m_stream.step(m_waiter);
    m_stream.step(m_waiter);

    EXPECT_EQ(0, m_caPublication.pending());
}

/* A manager predating #39321 says nothing about CA bundles, which is not the same as a manager
 * reporting that nobody has published one -- but both leave the trust store alone. */
TEST_F(ControlStreamTest, NotifyWithoutCaGenerationArmsNothing)
{
    const std::string notify = R"({"status":"ok"})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));

    m_stream.step(m_waiter);
    m_stream.step(m_waiter);

    EXPECT_EQ(0, m_caPublication.pending());
}

TEST_F(ControlStreamTest, NotifyWithAZeroOrNullCaGenerationArmsNothing)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, R"({"status":"ok","ca_generation":0})")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, R"({"status":"ok","ca_generation":null})")))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));

    m_stream.step(m_waiter);
    m_stream.step(m_waiter); // 0: a bundle nobody published.
    m_stream.step(m_waiter); // null: no servable bundle at all.

    EXPECT_EQ(0, m_caPublication.pending());
}

/* Tolerant like the rest of the Notify body: a field of the wrong type is the absence it
 * effectively is, and must not stop the agent reading the tasks alongside it. */
TEST_F(ControlStreamTest, NotifyWithANonIntegerCaGenerationArmsNothing)
{
    const std::string notify = R"({"status":"ok","ca_generation":"latest"})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));

    m_stream.step(m_waiter);
    m_stream.step(m_waiter);

    EXPECT_EQ(0, m_caPublication.pending());
}

TEST_F(ControlStreamTest, NotifyWithVdFeedOffsetObservesIt)
{
    // FakeVdOffsetStore defaults VDFirst-done to true, so this advancing offset also marks
    // pending and triggers an inline /scan/vd request (see PendingRescanTriggersScanVdRequest
    // AndClearsOnSuccess below for that behavior specifically) -- accept it here with a
    // WillRepeatedly rather than pinning an exact call count this test isn't about.
    const std::string notify = R"({"status":"ok","vd_feed_offset":100})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)))
    .WillRepeatedly(Return(response(TransportStatus::Ok, 200, "{}")));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: carries vd_feed_offset.

    ASSERT_EQ(1u, m_vdOffsetStore.observeCalls().size());
    EXPECT_EQ(100u, m_vdOffsetStore.observeCalls()[0]);
}

TEST_F(ControlStreamTest, NotifyWithoutVdFeedOffsetFieldDoesNotObserve)
{
    // Absent must NOT be treated as an observed 0 -- see maybeRequestVdRescan's contract.
    const std::string notify = R"({"status":"ok","agent":{"groups":["default"]}})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: no vd_feed_offset field.

    EXPECT_TRUE(m_vdOffsetStore.observeCalls().empty());
}

TEST_F(ControlStreamTest, PendingRescanTriggersScanVdRequestAndClearsOnSuccess)
{
    // FakeVdOffsetStore defaults VDFirst-done to true, so an advancing offset marks pending
    // and the very next perform() call (still within the same Notify cycle) must target
    // /scan/vd with the pending offset; a 200 must clear the pending flag.
    const std::string notify = R"({"status":"ok","vd_feed_offset":100})";
    std::vector<std::string> targetsSeen;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        targetsSeen.push_back(spec.target);

        if (spec.target == "/control")
        {
            EXPECT_EQ(CONTROL_MAX_RESPONSE_BYTES, spec.maxResponseBytes);
            return response(TransportStatus::Ok, 200, notify);
        }

        EXPECT_EQ(SHORT_REPLY_MAX_RESPONSE_BYTES, spec.maxResponseBytes);
        return response(TransportStatus::Ok, 200, "{}"); // /scan/vd accepted.
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> observe() marks pending -> /scan/vd sent inline.

    ASSERT_EQ(2u, targetsSeen.size());
    EXPECT_EQ("/control", targetsSeen[0]);
    EXPECT_EQ("/scan/vd", targetsSeen[1]);
    EXPECT_THAT(m_vdOffsetStore.clearPendingCalls(), ::testing::ElementsAre(100u));
}

// D5/Case 6: a 409 on /scan/vd reporting a newer current_version must re-observe (which
// advances the store and re-runs the VDFirst-done gate for the new offset) and retry with
// it -- all within the same RescanRequester::requestRescan() call, bounded to a few rounds.
TEST_F(ControlStreamTest, PendingRescanAdvancesOffsetAndRetriesOn409WithNewerVersion)
{
    const std::string notify = R"({"status":"ok","vd_feed_offset":100})";
    std::vector<std::string> scanVdBodies;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}"))) // Startup.
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        if (spec.target == "/control")
        {
            return response(TransportStatus::Ok, 200, notify);
        }

        // /scan/vd.
        const std::string body {reinterpret_cast<const char*>(spec.body), spec.bodyLength};
        scanVdBodies.push_back(body);

        if (body.find("\"feed_offset\":100") != std::string::npos)
        {
            return response(TransportStatus::Ok, 409, R"({"error":"version_mismatch","current_version":150})");
        }

        return response(TransportStatus::Ok, 200, "{}"); // Accepts feed_offset=150.
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> pending(100) -> /scan/vd(100) 409 -> retry /scan/vd(150) 200.

    ASSERT_EQ(2u, scanVdBodies.size());
    EXPECT_THAT(scanVdBodies[0], ::testing::HasSubstr("\"feed_offset\":100"));
    EXPECT_THAT(scanVdBodies[1], ::testing::HasSubstr("\"feed_offset\":150"));
    EXPECT_THAT(m_vdOffsetStore.observeCalls(), ::testing::ElementsAre(100u, 150u));
    EXPECT_THAT(m_vdOffsetStore.clearPendingCalls(), ::testing::ElementsAre(150u));
    EXPECT_FALSE(m_vdOffsetStore.pending());
}

// The invariant the manager side leans on for every /scan/vd 503 (scan_queue_full,
// indexer_unavailable, shutting_down): shedding at admission loses no work, because the pending
// flag survives anything but a 200 and the next notify re-requests it. One attempt per cycle
// here -- the fixture's FakeWaiter interrupts in-request backoff waits; the in-request retry
// ladder is RetrySender's own contract.
TEST_F(ControlStreamTest, PendingRescanSurvivesA503AndReRequestsOnTheNextNotify)
{
    const std::string notify = R"({"status":"ok","vd_feed_offset":100})";
    int scanVdCalls = 0;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}"))) // Startup.
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        if (spec.target == "/control")
        {
            return response(TransportStatus::Ok, 200, notify);
        }

        // /scan/vd: the first request cycle fails, as it would during an indexer outage;
        // the re-request on the next notify succeeds.
        ++scanVdCalls;

        if (scanVdCalls == 1)
        {
            return response(TransportStatus::Ok, 503, R"({"error":"indexer_unavailable","retryable":true})");
        }

        return response(TransportStatus::Ok, 200, "{}");
    }));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify -> pending(100) -> /scan/vd 503.

    EXPECT_EQ(1, scanVdCalls);
    EXPECT_TRUE(m_vdOffsetStore.pending()) << "a 503 must NOT clear the pending flag";
    EXPECT_TRUE(m_vdOffsetStore.clearPendingCalls().empty());

    m_stream.step(m_waiter); // Same-offset notify: observe() re-reports pending -> re-request -> 200.

    EXPECT_EQ(2, scanVdCalls) << "the next notify re-fires the request without any new offset";
    EXPECT_FALSE(m_vdOffsetStore.pending());
    EXPECT_THAT(m_vdOffsetStore.clearPendingCalls(), ::testing::ElementsAre(100u));
}

TEST_F(ControlStreamTest, NoPendingRescanMeansNoScanVdRequest)
{
    // VDFirst not done: observe() persists the offset but never marks pending, so no
    // /scan/vd request should ever be sent.
    m_vdOffsetStore.setVDFirstDone(false);

    const std::string notify = R"({"status":"ok","vd_feed_offset":100})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, notify)));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify: offset observed, but not pending.

    EXPECT_FALSE(m_vdOffsetStore.pending());
}

/* What becomes of a /control task is told in the module's own log. */
class ControlStreamTaskLogTest : public ControlStreamTest
{
    protected:
        void SetUp() override
        {
            captureTheModuleLog();
        }

        void TearDown() override
        {
            stopCapturingTheModuleLog();
        }
};

TEST_F(ControlStreamTaskLogTest, TasksStillQueuedWhenTheStreamStopsAreLogged)
{
    // The manager already marked them delivered and does not send them again.
    const std::string body = R"({"tasks":[{"task_id":"t1","task_type":"agent_restart","payload":{}}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)));
    m_readiness.ready = false;

    {
        ControlStream stream {m_config,          m_performer,     m_signer,        m_clock,
                              m_random,          m_sink,          m_spoolFactory,  m_configHash,
                              m_caPublication,   m_cluster,       m_authGate,      m_compressionGate,
                              m_taskStore,       m_vdOffsetStore, [this] { return m_hostJson; },
                              &m_readiness};
        stream.step(m_waiter); // Startup.
        stream.step(m_waiter); // Notify: t1 queued.
        EXPECT_TRUE(loggedAt(WARNING_LEVEL, "the agent stopped").empty());
    }

    const auto lines = loggedAt(WARNING_LEVEL, "the agent stopped");
    ASSERT_EQ(1U, lines.size());
    EXPECT_EQ("1 /control task(s) not dispatched: the agent stopped before it was ready to run them.", lines[0]);
}

TEST_F(ControlStreamTaskLogTest, AnInvalidTaskIdIsLoggedPrintableAndBounded)
{
    const std::string body = R"({"tasks":[{"task_id":"a\nb","task_type":"active_response","payload":{}}]})";
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 200, "{}")))
    .WillOnce(Return(response(TransportStatus::Ok, 200, body)));

    m_stream.step(m_waiter); // Startup.
    m_stream.step(m_waiter); // Notify.

    const auto lines = loggedAt(WARNING_LEVEL, "not a valid identifier");
    ASSERT_EQ(1U, lines.size());
    EXPECT_EQ("Dropping /control task 'a?b' (active_response): its task_id is not a valid identifier.", lines[0]);
}
