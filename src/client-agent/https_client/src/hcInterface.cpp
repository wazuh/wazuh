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
 * The C ABI of the HTTPS client. This file is the entire C<->C++ boundary,
 * the same contract shape remoted_module uses on the manager side: the C
 * caller includes only include/https_client.h, and every exported function
 * catches all exceptions so nothing ever throws into C.
 */

#include "https_client.h"
#include "httpsClientFacade.hpp"
#include "syncIntake.hpp"

#include "cacertsClient.hpp"
#include "curlHandle.hpp"
#include "curlPerformer.hpp"
#include "enrollClient.hpp"
#include "moduleConfig.hpp"
#include "moduleLog.hpp"
#include "spkiPin.hpp"
#include "sysSeams.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

namespace Log
{
    // Single definition of the DSO-global log sink used by loggerHelper.h.
    std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>
    GLOBAL_LOG_FUNCTION;
} // namespace Log

struct hc_handle
{
    HttpsClientFacade impl;

    hc_handle(const hc_config_t& config, const hc_callbacks_t& callbacks)
        : impl(config, callbacks)
    {
    }
};

namespace
{
    // Process-wide, like the log sink itself: one client per process.
    enum class Lifecycle
    {
        Idle,     ///< Not started: a critical message exits through the agent's callback.
        Running,  ///< Started: a critical message is reported through on_fatal instead.
        Stopping, ///< Stopping: the agent is already exiting, so it is only logged.
    };

    SyncSessionIdentity sessionIdentity(const char* agentId, const char* clusterName)
    {
        return {agentId != nullptr ? agentId : "", clusterName != nullptr ? clusterName : ""};
    }

    std::atomic<Lifecycle> g_lifecycle {Lifecycle::Idle};
    std::atomic<bool> g_fatalReported {false};
    std::atomic<full_log_fnc_t> g_agentLog {nullptr};
    // Written by hc_create() before any module thread exists, read only by those threads.
    void (*g_onFatal)(const char*, void*) = nullptr;
    void* g_onFatalUserData = nullptr;

    void forwardLog(int level, const char* tag, const char* file, int line, const char* func,
                    const char* logMessage, va_list args)
    {
        const auto lifecycle = g_lifecycle.load();

        if (level == Log::LOGLEVEL_CRITICAL && lifecycle != Lifecycle::Idle)
        {
            if (lifecycle == Lifecycle::Running && !g_fatalReported.exchange(true))
            {
                char reason[1024];
                va_list reasonArgs;
                va_copy(reasonArgs, args);
                std::vsnprintf(reason, sizeof(reason), logMessage, reasonArgs);
                va_end(reasonArgs);
                g_onFatal(reason, g_onFatalUserData);
            }

            level = Log::LOGLEVEL_ERROR;
        }

        if (const auto agentLog = g_agentLog.load())
        {
            agentLog(level, tag, file, line, func, logMessage, args);
        }
    }

    // Route the module's LOGFN_* calls back through the agent's logger. The module keeps the
    // first sink it is given for the whole process, so the sink installed is always
    // forwardLog(), and each call only updates which agent callback it forwards to. A null
    // callback (a caller with no logger yet) keeps the previous one.
    void assignModuleLogSink(full_log_fnc_t callbackLog)
    {
        if (callbackLog)
        {
            g_agentLog.store(callbackLog);
        }

        Log::assignLogFunction(forwardLog);
    }

    // Fixed-size C buffers are not guaranteed NUL-terminated when the caller
    // filled them completely; bound every read (same idiom as
    // moduleConfig.cpp's boundedString()).
    std::string boundedField(const char* field, size_t capacity)
    {
        return std::string(field, strnlen(field, capacity));
    }
} // namespace

extern "C"
{

    hc_handle* hc_create(const hc_config_t* config, const hc_callbacks_t* callbacks)
    {
        if (config == nullptr || callbacks == nullptr)
        {
            return nullptr;
        }

        try
        {
            assignModuleLogSink(callbacks->log);
            g_onFatal = callbacks->on_fatal;
            g_onFatalUserData = callbacks->user_data;
            g_fatalReported = false;
            g_lifecycle = Lifecycle::Idle;
            return new hc_handle(*config, *callbacks);
        }
        catch (...)
        {
            return nullptr; // LCOV_EXCL_LINE: only reachable on allocation failure.
        }
    }

    bool hc_start(hc_handle* handle)
    {
        if (handle == nullptr)
        {
            return false;
        }

        // Before start(), not after: it starts the module threads, and one of them can hit a
        // fatal condition before start() returns. A configuration start() rejects on this
        // thread is reported too, and start() still returns false.
        if (g_onFatal != nullptr)
        {
            g_lifecycle = Lifecycle::Running;
        }

        try
        {
            return handle->impl.start();
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    void hc_stop(hc_handle* handle)
    {
        if (handle == nullptr)
        {
            return;
        }

        g_lifecycle = Lifecycle::Stopping;

        try
        {
            handle->impl.stop();
        }
        catch (...)
        {
            // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    void hc_destroy(hc_handle* handle)
    {
        if (handle != nullptr)
        {
            g_lifecycle = Lifecycle::Stopping;
        }

        try
        {
            delete handle; // Destructor stops the client first.
        }
        catch (...)
        {
            // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    bool hc_submit_event(hc_handle* handle, const uint8_t* frame, size_t length)
    {
        if (handle == nullptr)
        {
            return false;
        }

        try
        {
            return handle->impl.submitEvent(frame, length);
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    bool hc_submit_sync_session(hc_handle* handle, const char* session_id, const char* agent_id,
                                const char* cluster_name, const uint8_t* buffer, size_t length)
    {
        if (handle == nullptr)
        {
            return false;
        }

        try
        {
            return handle->impl.submitSyncSession(session_id, sessionIdentity(agent_id, cluster_name), buffer, length);
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    bool hc_submit_sync_session_file(hc_handle* handle, const char* session_id, const char* agent_id,
                                     const char* cluster_name, const char* file_path, uint64_t size)
    {
        if (handle == nullptr)
        {
            return false;
        }

        try
        {
            return handle->impl.submitSyncSessionFile(session_id, sessionIdentity(agent_id, cluster_name), file_path,
                                                      size);
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    bool hc_send_sync_session(const char* socket_path, const char* session_id, const char* agent_id,
                              const char* cluster_name, const uint8_t* body, size_t length)
    {
        if (socket_path == nullptr || session_id == nullptr)
        {
            return false;
        }

        try
        {
            return sendSyncSession(socket_path, session_id, sessionIdentity(agent_id, cluster_name), body, length);
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    void hc_notify_now(hc_handle* handle)
    {
        if (handle == nullptr)
        {
            return;
        }

        try
        {
            handle->impl.notifyNow();
        }
        catch (...)
        {
            // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    bool hc_set_config_hash(hc_handle* handle, const char* config_hash)
    {
        if (handle == nullptr || config_hash == nullptr)
        {
            return false;
        }

        try
        {
            handle->impl.setConfigHash(config_hash);
            return true;
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    bool hc_config_apply_failed(hc_handle* handle, const char* config_hash)
    {
        if (handle == nullptr || config_hash == nullptr)
        {
            return false;
        }

        try
        {
            handle->impl.configApplyFailed(config_hash);
            return true;
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    bool hc_set_agent_identity(hc_handle* handle, const char* agent_id, const char* key_hex)
    {
        if (handle == nullptr)
        {
            return false;
        }

        try
        {
            return handle->impl.setAgentIdentity(agent_id, key_hex);
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    int hc_get_state(const hc_handle* handle)
    {
        if (handle == nullptr)
        {
            return HC_STATE_STOPPED;
        }

        try
        {
            return handle->impl.state();
        }
        catch (...)
        {
            return HC_STATE_STOPPED; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    bool hc_enroll(const hc_config_t* config, const hc_enroll_request_t* request,
                   hc_enroll_result_t* result)
    {
        if (config == nullptr || request == nullptr || result == nullptr)
        {
            return false;
        }

        // Zeroed before anything that could throw: a caller reading *result
        // after a false return (e.g. an exception below) must never see
        // uninitialized memory. http_code stays 0, correctly signaling
        // "nothing was sent" either way.
        *result = {};

        try
        {
            // hc_enroll() may run before hc_create() ever does (first-boot
            // enrollment has no handle yet), so it cannot rely on a sink
            // already being assigned -- it assigns its own, exactly like
            // hc_create() does for the handle-based path.
            assignModuleLogSink(request->log);

            const auto typedConfig = ModuleConfig::fromC(*config);
            FsProbe fsProbe;
            // SkewCorrectedClock, not a bare SystemClock: EnrollClient's own
            // 401 grace-retry (#38440, extended to /enroll) calls
            // correctToServerTime() on a skewed clock reading, which is a
            // silent no-op on SystemClock. This instance is local to one
            // hc_enroll() call (no handle/facade exists yet on first boot to
            // share one with), so it does not persist a learned correction
            // past this call -- a re-enroll that hits skew again just pays
            // one extra round trip to relearn it, same one-shot-retry cost as
            // every other 401 here.
            SystemClock systemClock;
            SkewCorrectedClock clock {systemClock};
            CurlPerformer performer(typedConfig, defaultCurlHandleFactory());
            EnrollClient client(typedConfig, performer, fsProbe, clock, HTTPS_CLIENT_LOGTAG);

            const std::string bodyJson = boundedField(request->body_json, sizeof(request->body_json));
            const std::string password = boundedField(request->password, sizeof(request->password));
            const std::string enrollKid = boundedField(request->enroll_kid, sizeof(request->enroll_kid));
            const std::string enrollKeyHex = boundedField(request->enroll_key_hex, sizeof(request->enroll_key_hex));
            const HttpResponse response = client.enroll(bodyJson, password, enrollKid, enrollKeyHex);

            result->http_code = response.httpCode;
            result->retry_after_seconds = response.retryAfterSeconds;
            result->request_sent = response.requestSent;
            std::strncpy(result->body, response.body.c_str(), sizeof(result->body) - 1);
            std::strncpy(result->transport_error, response.curlError.c_str(),
                         sizeof(result->transport_error) - 1);

            return response.httpCode != 0;
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    bool hc_fetch_cacerts(const hc_config_t* config, const hc_cacerts_request_t* request,
                          hc_cacerts_result_t* result)
    {
        if (config == nullptr || request == nullptr || result == nullptr)
        {
            return false;
        }

        // Zeroed before anything that could throw -- same contract as hc_enroll().
        *result = {};

        try
        {
            // hc_fetch_cacerts() may run before hc_create() ever does (same
            // first-boot bootstrap moment as hc_enroll()), so it assigns its
            // own log sink rather than relying on one already being set.
            assignModuleLogSink(request->log);

            auto typedConfig = ModuleConfig::fromC(*config);
            // Forced regardless of what the caller's config carries: GET /cacerts is the
            // unverified bootstrap leg by definition -- there is no trust anchor yet to
            // verify against.
            typedConfig.verifyMode = HC_VERIFY_NONE;

            FsProbe fsProbe;
            CurlPerformer performer(typedConfig, defaultCurlHandleFactory(), fsProbe);
            CacertsClient client(typedConfig, performer, fsProbe, HTTPS_CLIENT_LOGTAG, /*unverifiedByDesign=*/true);

            const HttpResponse response = client.fetch();

            result->http_code = response.httpCode;
            // Flagged before the copy silently drops the tail. What gets cut is arbitrary --
            // the pinned certificate may be exactly what is missing -- so the caller has to be
            // able to tell "this is not the CA I expected" from "I could not read all of it".
            result->body_truncated = response.body.size() >= sizeof(result->body);
            std::strncpy(result->body, response.body.c_str(), sizeof(result->body) - 1);
            std::strncpy(result->transport_error, response.curlError.c_str(),
                         sizeof(result->transport_error) - 1);

            return response.httpCode != 0;
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

    bool hc_spki_pinned_certificate(const char* cacerts_body, size_t body_len, const char* pin_b64url,
                                    char* matched_pem, size_t matched_pem_size)
    {
        if (cacerts_body == nullptr || pin_b64url == nullptr || matched_pem == nullptr || matched_pem_size == 0)
        {
            return false;
        }

        try
        {
            const auto matched = spkiPinnedCertificatePem(std::string_view(cacerts_body, body_len), pin_b64url);

            // A destination that cannot hold the whole certificate fails closed rather than
            // writing a truncated one: a half-written PEM is not a trust anchor, and silently
            // installing one would be worse than refusing the bootstrap.
            if (!matched || matched->size() >= matched_pem_size)
            {
                return false;
            }

            std::memcpy(matched_pem, matched->c_str(), matched->size() + 1);
            return true;
        }
        catch (...)
        {
            return false; // LCOV_EXCL_LINE: nothing throws into C.
        }
    }

} /* extern "C" */
