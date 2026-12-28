/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _HC_MODULE_CONFIG_HPP
#define _HC_MODULE_CONFIG_HPP

#include "caPublicationState.hpp"
#include "https_client.h"
#include "loggerHelper.h"
#include "sysSeams.hpp"

#include <chrono>
#include <cstdint>
#include <string>

/**
 * @brief Typed, deep-copied configuration with the module defaults applied.
 *
 * Built once from the C POD at creation; the caller's struct is never
 * retained. validate() implements the fail-closed TLS policy: when the
 * verification mode requires a CA and none is configured or readable, the
 * client refuses to start and no request ever leaves the agent.
 */
struct ModuleConfig
{
        std::string serverHost;
        uint16_t serverPort {443};
        /// IPv6 zone id resolved from <endpoint> by the C-side parser (#38624).
        /// baseUrl() appends it to the bracketed host as "%25<id>" so libcurl
        /// scopes the connection to that interface. 0 -> no zone.
        uint32_t serverScopeId {0};
        /// Optional reverse-proxy path segment, <endpoint> (#38492), already
        /// normalized (no leading/trailing '/') by the C-side parser. Empty ->
        /// today's unprefixed behavior. baseUrl() does NOT insert it: callers
        /// fold it into HttpRequestSpec::target (via prefixedTarget(),
        /// retrySender.cpp/enrollClient.cpp) and baseUrl() only ever sees that
        /// already-prefixed target appended to it afterward. Routing only: the
        /// bearer token does not bind the target.
        std::string serverEndpoint;
        std::string agentId;
        std::string agentKeyHex;
        hc_verify_mode_t verifyMode {HC_VERIFY_FULL};
        std::string caPath;
        /// verify_mode=system only: the agent's own trust anchor (AGENT_ANCHOR_CA,
        /// bridged from the bootstrap/upgrade paths), tried only after the OS trust
        /// store has actually failed to verify the manager's certificate
        /// (CurlPerformer's fallback, #39123) -- never a substitute for the OS store,
        /// which is still tried first on every connection. Empty when no such file
        /// exists; the fallback then never engages, exactly like today.
        std::string systemFallbackCaPath;
        std::string clientCert;
        std::string clientKey;
        std::string ciphers;

        uint64_t batchSizeBytes {1024 * 1024};
        uint32_t batchIntervalMs {10000};
        uint32_t bufferCapMultiplier {4};

        // Legacy client-buffer ladder defaults (etc/internal_options.conf).
        uint32_t bufferWarnLevel {90};
        uint32_t bufferNormalLevel {70};
        uint32_t bufferFloodToleranceS {15};

        uint32_t notifyIntervalS {10};
        uint32_t rejectedRetryIntervalS {60};

        /// Safety bound for a remote_upgrade WPK download: stops a
        /// hostile or faulty manager exhausting disk. WPKs are tens of MB.
        uint64_t wpkMaxDownloadBytes {200ULL * 1024 * 1024};

        /// Same bound for the shared configuration: merged.mg carries every file of the
        /// agent's groups.
        uint64_t configMaxDownloadBytes {1024ULL * 1024 * 1024};

        std::string version;
        std::string configChecksum;
        std::int64_t caPublication {CA_PUBLICATION_UNKNOWN};

        uint32_t requestTimeoutMs {10000};
        /// /enroll outlasts remoted's 30 s request cap, so the agent gets the manager's real answer
        /// instead of abandoning an enrollment authd goes on to apply.
        uint32_t enrollTimeoutMs {HC_DEFAULT_ENROLL_TIMEOUT_MS};
        uint32_t statefulTimeoutMs {90000};
        uint32_t backoffBaseMs {1000};
        uint32_t backoffCapMs {60000};

        /// How long the held credential is retried on a `401 unknown_agent` before the AuthGate
        /// latches and re-enrollment starts. A worker learns a new key through the cluster sync
        /// 8.4-13.0 s after /enroll answers, so the window outlasts that. An attempt started just
        /// before the deadline still runs to its request timeout. hc_config maps 0 to the default,
        /// so only a typed config (tests) can set zero, which latches at once.
        std::chrono::milliseconds unknownAgentRetryBound {30000};

        /// Whether a published CA bundle may replace the trust store this agent verifies
        /// against. False when <certificate_authorities> names a file the agent did not install
        /// and does not own -- an operator's own CA is theirs to manage, and writing to it would
        /// be both a surprise and, for the usual root-owned path, an install that never succeeds.
        bool caRefreshAllowed {false};
        uint32_t drainTimeoutMs {5000};

        // Per-stream retry budgets (total tries, not retries-after-the-first).
        // Consumed only by Retryable/BackPressure outcomes.
        uint32_t controlMaxAttempts {4};
        uint32_t statelessMaxAttempts {5};
        uint32_t statefulMaxAttempts {5};
        uint32_t downloadMaxAttempts {2};

        /// Consecutive undeliverable /control steps before producers pause.
        uint32_t producerPauseThreshold {2};

        /// Longest a /control task waits to be dispatched, and longest a new shared
        /// configuration waits for pending or running tasks (see hc_config_t).
        uint32_t configDeferMaxS {300};

        /// Whether applying a new shared configuration restarts this process (Windows: the
        /// whole service restarts) rather than only the agent's other daemons. Tasks still
        /// queued when that apply can no longer wait would be lost with the process, so they
        /// are reported as failed first. Platform-defined, not configurable.
#ifdef WIN32
        bool configApplyRestartsProcess {true};
#else
        bool configApplyRestartsProcess {false};
#endif

        std::string spoolDir;

        // #37843 periodic reporters. Struct defaults only; fromC() always overrides
        // both from the agent config, where <config_report> ships on and
        // <stats_report> stays off (see ClientConf() in client-agent/src/config.c).
        bool statsEnabled {false};
        uint32_t statsIntervalS {60};
        bool configReportEnabled {false};
        uint32_t configReportIntervalS {3600};
        std::string syncSocketPath; ///< Stateful sync-intake STREAM socket; empty = disabled.

        // zstd-compress in-memory request bodies before signing/sending.
        // internal_options.conf (agent.https_compression_enabled), on by default.
        bool httpsCompressionEnabled {true};

        // Always "https" in production (fromC never changes it); the component
        // test overrides it to "http" to drive the real curl path against a
        // plaintext fake manager.
        std::string scheme {"https"};

        static ModuleConfig fromC(const hc_config_t& config);

        bool validate(const IFsProbe& fsProbe, const LogFn& logFn) const;

        /// The TLS half of validate() alone (fail-closed CA check + client-cert
        /// pairing), without the serverHost/agentId precondition -- an
        /// enrolling agent has no agentId yet, but the same TLS matrix still
        /// has to hold before its /enroll request goes out (#38465).
        /// @param unverifiedByDesign Set only by the enrollment-token bootstrap's GET /cacerts
        ///        leg, which forces verify_mode=none because the anchor it is about to fetch is
        ///        the very thing there would be to verify against. Reported as what it is rather
        ///        than as the "verification is DISABLED" warning, which on that one request
        ///        describes the design instead of a problem.
        bool validateTransport(const IFsProbe& fsProbe, const LogFn& logFn,
                               bool unverifiedByDesign = false) const;

        std::string baseUrl() const;

    private:
        bool validateTiming(const LogFn& logFn) const;
        bool validateTls(const IFsProbe& fsProbe, const LogFn& logFn,
                         bool unverifiedByDesign = false) const;
        bool validateClientCert(const IFsProbe& fsProbe, const LogFn& logFn) const;
};

#endif // _HC_MODULE_CONFIG_HPP
