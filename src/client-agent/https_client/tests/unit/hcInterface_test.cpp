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
 * Black-box tests over the C ABI (include/https_client.h), the
 * remoted_module_test style: only the public header is included. The client
 * points at a closed local port with tiny timeouts, so Startup never
 * succeeds and every test stops quickly. State-change callbacks are
 * asynchronous (serialized on the dispatcher and fully drained by hc_stop),
 * so the lifecycle is asserted on the drained record after destroy.
 */

#include "https_client.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace
{
    std::atomic<int> g_logCalls {0};
    std::atomic<int> g_criticalLogs {0};
    std::atomic<int> g_errorLogs {0};

    // LOGLEVEL_CRITICAL / LOGLEVEL_ERROR as the agent defines them (loggerHelper.h).
    constexpr int CRITICAL_LEVEL {4};
    constexpr int ERROR_LEVEL {3};

    void testLogCallback(const int level, const char*, const char*, const int, const char*, const char*, va_list)
    {
        g_logCalls++;

        if (level == CRITICAL_LEVEL)
        {
            g_criticalLogs++;
        }
        else if (level == ERROR_LEVEL)
        {
            g_errorLogs++;
        }
    }

    std::mutex g_fatalMutex;
    int g_fatalCalls {0};
    std::string g_fatalReason;

    void onFatal(const char* reason, void*)
    {
        std::lock_guard<std::mutex> lock(g_fatalMutex);
        g_fatalCalls++;
        g_fatalReason = reason;
    }

    // An hc_enroll() call validateTransport() rejects at critical level, before any network I/O.
    void logCriticalThroughTheModule()
    {
        hc_config_t config {};
        std::strncpy(config.server_host, "127.0.0.1", sizeof(config.server_host) - 1);
        config.server_port = 9;
        config.verify_mode = HC_VERIFY_FULL;

        hc_enroll_request_t request {};
        hc_enroll_result_t result {};
        hc_enroll(&config, &request, &result);
    }

    struct Recorder
    {
        std::mutex mutex;
        std::vector<int> states;
    };

    void onStateChange(int state, void* userData)
    {
        auto* recorder = static_cast<Recorder*>(userData);
        std::lock_guard<std::mutex> lock(recorder->mutex);
        recorder->states.push_back(state);
    }

    // Points at a closed localhost port with tiny timeouts and backoff so the
    // control loop churns quickly and stop is near-instant.
    hc_config_t makeConfig()
    {
        hc_config_t config {};
        std::strncpy(config.server_host, "127.0.0.1", sizeof(config.server_host) - 1);
        config.server_port = 9; // discard; nothing listens for HTTPS.
        std::strncpy(config.agent_id, "001", sizeof(config.agent_id) - 1);
        std::strncpy(config.agent_key, "000102030405060708090a0b0c0d0e0f", sizeof(config.agent_key) - 1);
        config.verify_mode = HC_VERIFY_NONE;
        config.request_timeout_ms = 200;
        config.backoff_base_ms = 1;
        config.backoff_cap_ms = 5;
        config.notify_interval_s = 1;
        config.rejected_retry_interval_s = 1;
        config.drain_timeout_ms = 100;
        std::strncpy(config.version, "5.1.0", sizeof(config.version) - 1);
        return config;
    }

    hc_callbacks_t makeCallbacks(Recorder* recorder)
    {
        hc_callbacks_t callbacks {};
        callbacks.log = testLogCallback;
        callbacks.on_state_change = onStateChange;
        callbacks.user_data = recorder;
        return callbacks;
    }

    bool contains(const std::vector<int>& values, int value)
    {
        return std::find(values.begin(), values.end(), value) != values.end();
    }
} // namespace

class HcInterfaceTest : public ::testing::Test
{
    protected:
        Recorder m_recorder;
        hc_config_t m_config {makeConfig()};
        hc_callbacks_t m_callbacks {makeCallbacks(&m_recorder)};
};

class HcFatalTest : public HcInterfaceTest
{
    protected:
        struct Counts
        {
            int critical;
            int error;
            int fatal;
        };

        void SetUp() override
        {
            m_callbacks.on_fatal = onFatal;
        }

        static Counts counts()
        {
            std::lock_guard<std::mutex> lock(g_fatalMutex);
            return {g_criticalLogs.load(), g_errorLogs.load(), g_fatalCalls};
        }

        // What one module CRITICAL turned into: the levels the agent received and on_fatal calls.
        template<typename Action>
        static Counts delta(Action action)
        {
            const Counts before = counts();
            action();
            const Counts after = counts();
            return {after.critical - before.critical, after.error - before.error, after.fatal - before.fatal};
        }

        static std::string fatalReason()
        {
            std::lock_guard<std::mutex> lock(g_fatalMutex);
            return g_fatalReason;
        }
};

TEST_F(HcFatalTest, CriticalBeforeStartReachesTheAgentUnchanged)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);

    const Counts change = delta(logCriticalThroughTheModule);

    EXPECT_EQ(1, change.critical);
    EXPECT_EQ(0, change.error);
    EXPECT_EQ(0, change.fatal);
    hc_destroy(handle);
}

TEST_F(HcFatalTest, CriticalWhileRunningIsReportedOnceAndLoggedAsError)
{
    hc_config_t failClosed = m_config;
    failClosed.verify_mode = HC_VERIFY_FULL;
    hc_handle* handle = hc_create(&failClosed, &m_callbacks);
    ASSERT_NE(nullptr, handle);

    const Counts first = delta([handle]()
    {
        EXPECT_FALSE(hc_start(handle));
    });
    const Counts second = delta(logCriticalThroughTheModule);

    EXPECT_EQ(0, first.critical);
    EXPECT_EQ(1, first.error);
    EXPECT_EQ(1, first.fatal);
    EXPECT_NE(std::string::npos, fatalReason().find("requires a readable CA file"));
    EXPECT_EQ(0, second.critical);
    EXPECT_EQ(1, second.error);
    EXPECT_EQ(0, second.fatal);
    hc_destroy(handle);
}

TEST_F(HcFatalTest, CriticalWhileStoppingIsOnlyLoggedAsError)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    ASSERT_TRUE(hc_start(handle));
    hc_stop(handle);

    const Counts change = delta(logCriticalThroughTheModule);

    EXPECT_EQ(0, change.critical);
    EXPECT_EQ(1, change.error);
    EXPECT_EQ(0, change.fatal);
    hc_destroy(handle);
}

TEST_F(HcFatalTest, WithoutOnFatalCriticalReachesTheAgentUnchanged)
{
    m_callbacks.on_fatal = nullptr;
    hc_config_t failClosed = m_config;
    failClosed.verify_mode = HC_VERIFY_FULL;
    hc_handle* handle = hc_create(&failClosed, &m_callbacks);
    ASSERT_NE(nullptr, handle);

    const Counts change = delta([handle]()
    {
        EXPECT_FALSE(hc_start(handle));
    });

    EXPECT_EQ(1, change.critical);
    EXPECT_EQ(0, change.fatal);
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, CreateWithNullArgsReturnsNull)
{
    EXPECT_EQ(nullptr, hc_create(nullptr, &m_callbacks));
    EXPECT_EQ(nullptr, hc_create(&m_config, nullptr));
    EXPECT_EQ(nullptr, hc_create(nullptr, nullptr));
}

TEST_F(HcInterfaceTest, StartAndStopRecordsStartingThenStopped)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    EXPECT_EQ(HC_STATE_STOPPED, hc_get_state(handle));

    EXPECT_TRUE(hc_start(handle));
    hc_stop(handle);
    EXPECT_EQ(HC_STATE_STOPPED, hc_get_state(handle));
    hc_destroy(handle); // Drains the dispatcher.

    ASSERT_FALSE(m_recorder.states.empty());
    EXPECT_EQ(HC_STATE_STARTING, m_recorder.states.front());
    EXPECT_EQ(HC_STATE_STOPPED, m_recorder.states.back());
    EXPECT_GT(g_logCalls.load(), 0);
}

TEST_F(HcInterfaceTest, StopWithoutStartIsSafe)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    hc_stop(handle);
    EXPECT_EQ(HC_STATE_STOPPED, hc_get_state(handle));
    EXPECT_TRUE(m_recorder.states.empty());
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, DoubleStartIsIgnored)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    EXPECT_TRUE(hc_start(handle));
    EXPECT_TRUE(hc_start(handle)); // Ignored.
    hc_destroy(handle);
    // STARTING recorded exactly once despite two start calls.
    EXPECT_EQ(1, std::count(m_recorder.states.begin(), m_recorder.states.end(), HC_STATE_STARTING));
}

TEST_F(HcInterfaceTest, DestroyImpliesStop)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    EXPECT_TRUE(hc_start(handle));
    hc_destroy(handle); // No explicit stop; destroy must stop and drain.
    EXPECT_TRUE(contains(m_recorder.states, HC_STATE_STARTING));
    EXPECT_EQ(HC_STATE_STOPPED, m_recorder.states.back());
}

TEST_F(HcInterfaceTest, DrainReturnsWithinDeadlineAgainstADeadServer)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    ASSERT_TRUE(hc_start(handle));

    const auto begin = std::chrono::steady_clock::now();
    hc_stop(handle); // Must not hang despite the unreachable server.
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - begin).count();
    EXPECT_LT(elapsed, 5);
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, SubmitBeforeStartIsRejected)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    const uint8_t frame[] = "1:/var/log/syslog:hello";
    EXPECT_FALSE(hc_submit_event(handle, frame, sizeof(frame) - 1));
    EXPECT_FALSE(hc_submit_sync_session(handle, "sess-0001", nullptr, nullptr, frame, sizeof(frame) - 1));
    hc_notify_now(handle);
    EXPECT_EQ(HC_STATE_STOPPED, hc_get_state(handle));
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, SubmitAfterStartAcceptsIntoQueues)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    ASSERT_TRUE(hc_start(handle));
    const uint8_t frame[] = "1:/var/log/syslog:hello";
    EXPECT_TRUE(hc_submit_event(handle, frame, sizeof(frame) - 1));
    EXPECT_TRUE(hc_submit_sync_session(handle, "sess-0001", nullptr, nullptr, frame, sizeof(frame) - 1));
    hc_notify_now(handle);
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, SyncSubmitAfterStopIsRejected)
{
    // Both sync entry points read the lifecycle flag under the same lock stop()
    // writes it with, so a session can never be queued behind the sender's exit.
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    ASSERT_TRUE(hc_start(handle));
    hc_stop(handle);

    const uint8_t frame[] = "1:/var/log/syslog:hello";
    EXPECT_FALSE(hc_submit_sync_session(handle, "sess-0001", nullptr, nullptr, frame, sizeof(frame) - 1));
    EXPECT_FALSE(hc_submit_sync_session_file(handle, "sess-0002", nullptr, nullptr, "/tmp/hc_never_read", 1));
    EXPECT_FALSE(hc_submit_event(handle, frame, sizeof(frame) - 1));
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, SubmitNullArgumentsAreRejected)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    ASSERT_TRUE(hc_start(handle));
    const uint8_t frame[] = "x";
    EXPECT_FALSE(hc_submit_event(handle, nullptr, 1));
    EXPECT_FALSE(hc_submit_event(handle, frame, 0));
    EXPECT_FALSE(hc_submit_sync_session(handle, nullptr, nullptr, nullptr, frame, 1));
    EXPECT_FALSE(hc_submit_sync_session(handle, "sess", nullptr, nullptr, nullptr, 1));
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, StartRejectsMissingMandatoryFields)
{
    hc_config_t badConfig = m_config;
    badConfig.server_host[0] = '\0';
    hc_handle* handle = hc_create(&badConfig, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    EXPECT_FALSE(hc_start(handle));
    EXPECT_EQ(HC_STATE_STOPPED, hc_get_state(handle));
    EXPECT_TRUE(m_recorder.states.empty());
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, StartFailsClosedWithoutCaInFullMode)
{
    hc_config_t failClosed = m_config;
    failClosed.verify_mode = HC_VERIFY_FULL; // No CA -> must refuse to start.
    hc_handle* handle = hc_create(&failClosed, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    EXPECT_FALSE(hc_start(handle));
    EXPECT_EQ(HC_STATE_STOPPED, hc_get_state(handle));
    EXPECT_TRUE(m_recorder.states.empty());
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, SyncIntakeBindFailureIsNonFatal)
{
    // A sync socket in a nonexistent directory cannot bind; the client must
    // still start (the intake is best-effort) and stop cleanly.
    hc_config_t config = m_config;
    std::strncpy(config.sync_socket_path, "/nonexistent_dir_xyz/hc_sync.sock", sizeof(config.sync_socket_path) - 1);
    hc_handle* handle = hc_create(&config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    EXPECT_TRUE(hc_start(handle)); // Bind fails, but start succeeds.
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, LifecycleChurn)
{
    // The designated ThreadSanitizer workload: a fresh handle each cycle (the
    // client is single-shot) with concurrent submits from another thread,
    // exercising the full create/start/stop/destroy race surface.
    //
    constexpr int CYCLES = 20;
    constexpr int MAX_SUBMITS = 500;
    constexpr int SUBMITS_BEFORE_STOP = 50;

    for (int cycle = 0; cycle < CYCLES; cycle++)
    {
        hc_handle* handle = hc_create(&m_config, &m_callbacks);
        ASSERT_NE(nullptr, handle);
        ASSERT_TRUE(hc_start(handle));
        std::atomic<bool> submitting {true};
        std::atomic<int> submitted {0};
        std::thread producer(
            [&]
        {
            const uint8_t frame[] = "1:/var/log/syslog:churn";

            for (int n = 0; n < MAX_SUBMITS && submitting.load(); n++)
            {
                hc_submit_event(handle, frame, sizeof(frame) - 1);
                submitted.fetch_add(1, std::memory_order_relaxed);
            }
        });

        // Stop only once submits are demonstrably in flight, so the race the
        // test exists for still happens without depending on the wall clock.
        while (submitted.load(std::memory_order_relaxed) < SUBMITS_BEFORE_STOP)
        {
            std::this_thread::yield();
        }

        hc_stop(handle);
        submitting = false;
        producer.join();
        hc_destroy(handle);
    }
}

TEST_F(HcInterfaceTest, StartAfterStopIsRejected)
{
    // Single-shot: once stopped, start() fails closed rather than returning a
    // misleading success on a client that would sit dead.
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    ASSERT_TRUE(hc_start(handle));
    hc_stop(handle);
    EXPECT_FALSE(hc_start(handle));
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, NullHandleIsSafeEverywhere)
{
    EXPECT_FALSE(hc_start(nullptr));
    hc_stop(nullptr);
    hc_destroy(nullptr);
    const uint8_t frame[] = "x";
    EXPECT_FALSE(hc_submit_event(nullptr, frame, 1));
    EXPECT_FALSE(hc_submit_sync_session(nullptr, "s", nullptr, nullptr, frame, 1));
    hc_notify_now(nullptr);
    EXPECT_FALSE(hc_set_config_hash(nullptr, "abc"));
    EXPECT_FALSE(hc_config_apply_failed(nullptr, "abc"));
    EXPECT_EQ(HC_STATE_STOPPED, hc_get_state(nullptr));
}

TEST_F(HcInterfaceTest, SetConfigHashAcceptsAValidHashAndRejectsNull)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    EXPECT_TRUE(hc_set_config_hash(handle, "d41d8cd98f00b204e9800998ecf8427e"));
    EXPECT_FALSE(hc_set_config_hash(handle, nullptr));
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, ConfigApplyFailedAcceptsAValidHashAndRejectsNull)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    EXPECT_TRUE(hc_config_apply_failed(handle, "d41d8cd98f00b204e9800998ecf8427e"));
    EXPECT_FALSE(hc_config_apply_failed(handle, nullptr));
    hc_destroy(handle);
}

TEST_F(HcInterfaceTest, SetAgentIdentityValidatesTheMaterial)
{
    hc_handle* handle = hc_create(&m_config, &m_callbacks);
    ASSERT_NE(nullptr, handle);
    const char* key64 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    EXPECT_TRUE(hc_set_agent_identity(handle, "002", key64)); // 64 hex = the 32-byte HS256 key.
    EXPECT_FALSE(
        hc_set_agent_identity(handle, "002", "000102030405060708090a0b0c0d0e0f")); // 16 bytes: no longer a key.
    EXPECT_FALSE(hc_set_agent_identity(handle, "002", "abcd"));
    EXPECT_FALSE(hc_set_agent_identity(handle, "002", nullptr));
    EXPECT_FALSE(hc_set_agent_identity(handle, nullptr, key64));
    EXPECT_FALSE(hc_set_agent_identity(nullptr, "002", key64));
    hc_destroy(handle);
}

// hc_enroll() (#38465): handle-less and synchronous, so no hc_create() ever
// runs in these tests -- the whole point is that it works without one.

TEST(HcEnrollTest, NullArgumentsAreRejected)
{
    hc_config_t config {};
    hc_enroll_request_t request {};
    hc_enroll_result_t result {};
    EXPECT_FALSE(hc_enroll(nullptr, &request, &result));
    EXPECT_FALSE(hc_enroll(&config, nullptr, &result));
    EXPECT_FALSE(hc_enroll(&config, &request, nullptr));
}

TEST(HcEnrollTest, UnreachableServerReturnsFalseWithZeroHttpCode)
{
    hc_config_t config {};
    std::strncpy(config.server_host, "127.0.0.1", sizeof(config.server_host) - 1);
    config.server_port = 9; // discard; nothing listens for HTTPS.
    config.verify_mode = HC_VERIFY_NONE;
    config.request_timeout_ms = 200;

    hc_enroll_request_t request {};
    std::strncpy(request.body_json, R"({"name":"agent01"})", sizeof(request.body_json) - 1);

    hc_enroll_result_t result {};
    EXPECT_FALSE(hc_enroll(&config, &request, &result));
    EXPECT_EQ(0, result.http_code);
    // Refused before any request went out, so the manager cannot have acted on it.
    EXPECT_FALSE(result.request_sent);
    // http_code == 0 says only "nothing answered", which an operator cannot act
    // on: the reason is what separates a down manager from a rejected
    // certificate. Not matched exactly -- libcurl and OpenSSL reword these
    // between versions and platforms.
    EXPECT_STRNE("", result.transport_error);
}

TEST(HcEnrollTest, InvalidTransportConfigIsRejectedBeforeSending)
{
    hc_config_t config {};
    std::strncpy(config.server_host, "127.0.0.1", sizeof(config.server_host) - 1);
    config.server_port = 9;
    config.verify_mode = HC_VERIFY_FULL; // No CA configured: fail-closed.

    hc_enroll_request_t request {};
    hc_enroll_result_t result {};
    EXPECT_FALSE(hc_enroll(&config, &request, &result));
    EXPECT_EQ(0, result.http_code);
    EXPECT_FALSE(result.request_sent);
    // libcurl never ran, so it has no opinion to report; validateTransport()
    // logged the real reason itself, and the caller falls back to its own
    // wording rather than printing an empty one.
    EXPECT_STREQ("", result.transport_error);
}
