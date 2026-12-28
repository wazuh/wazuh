/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _HC_CONFIG_FETCHER_HPP
#define _HC_CONFIG_FETCHER_HPP

#include "backoff.hpp"
#include "iHttpPerformer.hpp"
#include "iSigner.hpp"
#include "logRateLimiter.hpp"
#include "moduleConfig.hpp"
#include "moduleLog.hpp"
#include "retrySender.hpp"
#include "spoolFile.hpp"
#include "stopToken.hpp"
#include "sysSeams.hpp"

#include <memory>
#include <string>

/// Why a config download brought no file, as far as the caller has to tell failures apart.
enum class ConfigDownloadFailure
{
    None,
    TooLarge, ///< Over agent.https_config_max_download_bytes.
    NotWritten, ///< The temporary file could not be written, on a full disk for example.
    TimedOut, ///< The manager took the request, but agent.https_stateful_timeout ran out.
    Other     ///< The next notify downloads it again.
};

struct ConfigDownload
{
    std::shared_ptr<SpoolFile> file; ///< Null on any failure.
    ConfigDownloadFailure failure {ConfigDownloadFailure::None};
    std::string detail; ///< For NotWritten: the file and the reason.
};

/**
 * @brief Pulls a new merged configuration through POST /download (#37733
 *        5.2): a signed request streamed into a spool file, verified against
 *        the manager-advertised SHA-256 before it is handed anywhere.
 *
 * Runs blocking on the control thread with few attempts: a failed fetch
 * re-arms itself for free, because the next Notify still reports the
 * mismatch. ControlStream waits longer after a config that was too large or
 * too slow, so that it doesn't hold back every Notify. If config blobs ever
 * grow past that, lift this onto its own thread with a single-flight latch
 * keyed by the expected hash.
 */
class ConfigFetcher final
{
    public:
        ConfigFetcher(const ModuleConfig& config,
                      IHttpPerformer& performer,
                      const ISigner& signer,
                      IClock& clock,
                      IRandom& random,
                      ISpoolFileFactory& spoolFactory,
                      AuthGate& authGate,
                      CompressionGate& compressionGate);

        /// Downloads this agent's configuration, expecting the given SHA-256.
        /// A non-empty `configToken` (the manager's agent.config_token, never
        /// interpreted here) is sent as resource_id; an empty one sends
        /// {"resource_type":"config"} and the manager derives the resource from
        /// the authenticated agent. Returns the verified spool file (deleted on
        /// drop), or no file and the kind of failure, already logged.
        ConfigDownload fetch(const std::string& expectedHash, const std::string& configToken, Waiter& waiter);

    private:
        void logFailedDownload(const std::string& expectedHash, const RetrySender::Result& result);
        void warnUndecodable(const HttpResponse& response);

        const ModuleConfig& m_config;
        Backoff m_backoff;
        RetrySender m_sender;
        ISpoolFileFactory& m_spoolFactory;
        LogRateLimiter m_undecodableLimiter;
        const LogFn m_logFn {HTTPS_CLIENT_LOGTAG};
        std::string m_lastRejectedHash; ///< Last advertised hash whose download the manager rejected for good.
};

#endif // _HC_CONFIG_FETCHER_HPP
