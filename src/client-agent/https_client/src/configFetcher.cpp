/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "configFetcher.hpp"

#include "digest.hpp"

#include <algorithm>
#include <cctype>
#include <system_error>

namespace
{
    std::string lowered(std::string value)
    {
        std::transform(value.begin(), value.end(), value.begin(),
                       [](unsigned char character)
        {
            return std::tolower(character);
        });
        return value;
    }

    ConfigDownloadFailure failureOf(const RetrySender::Result& result)
    {
        if (result.outcome != OutcomeClass::Unreachable || !stoppedByAgent(result.response))
        {
            return ConfigDownloadFailure::Other;
        }

        if (result.response.fileWriteError != 0)
        {
            return ConfigDownloadFailure::NotWritten;
        }

        return result.response.sizeLimitExceeded ? ConfigDownloadFailure::TooLarge : ConfigDownloadFailure::TimedOut;
    }

    std::string writeErrorDetail(const std::string& path, int error)
    {
        return error == 0 ? std::string {} :
               path + ": " + std::generic_category().message(error);
    }
} // namespace

ConfigFetcher::ConfigFetcher(const ModuleConfig& config, IHttpPerformer& performer,
                             const ISigner& signer, IClock& clock, IRandom& random,
                             ISpoolFileFactory& spoolFactory, AuthGate& authGate,
                             CompressionGate& compressionGate)
    : m_config(config)
    , m_backoff(config.backoffBaseMs, config.backoffCapMs, random)
    , m_sender(performer, signer, clock, m_backoff, config.httpsCompressionEnabled, &compressionGate, &authGate,
               config.serverEndpoint,
               config.unknownAgentRetryBound)
    , m_spoolFactory(spoolFactory)
    , m_undecodableLimiter(clock)
{
}

ConfigDownload ConfigFetcher::fetch(const std::string& expectedHash, const std::string& resourceId, Waiter& waiter)
{
    std::shared_ptr<SpoolFile> spool = m_spoolFactory.spool(nullptr, 0); // Empty target file.

    if (!spool)
    {
        LOGFN_WARN(m_logFn, "Config download skipped: no spool file available.");
        return {nullptr, ConfigDownloadFailure::Other, {}};
    }

    const std::string body =
        R"({"resource_type":"config","resource_id":")" + resourceId + R"("})";
    HttpRequestSpec spec;
    spec.target = "/download";
    spec.body = reinterpret_cast<const uint8_t*>(body.data());
    spec.bodyLength = body.size();
    spec.responseFilePath = spool->path();
    spec.maxResponseBytes = m_config.configMaxDownloadBytes;
    spec.retryStoppedReply = false; // ControlStream waits before it tries the same configuration again.
    spec.timeoutMs = m_config.statefulTimeoutMs; // The large-transfer class.
    // Offer zstd (#38514): libcurl decodes the reply, so the cap above and the hash check below
    // both see the plain bytes. A manager that doesn't compress just answers plain.
    spec.acceptEncoding = "zstd";

    // Operational visibility (send-time debug log, mirroring controlStream.cpp's
    // sendStartup()/sendNotify()/sendShutdown()): confirms the download was
    // actually attempted and for which resource, so a log reader can tell
    // "never attempted" from "attempted and failed" without source-level
    // reasoning.
    LOGFN_DEBUG2(m_logFn, "Sending /download (resource_type=config, resource_id='%s').",
                 resourceId.c_str());

    const auto result = m_sender.send(spec, waiter, m_config.downloadMaxAttempts);

    if (result.outcome != OutcomeClass::Ok)
    {
        logFailedDownload(resourceId, result);
        return {nullptr, failureOf(result), writeErrorDetail(spool->path(), result.response.fileWriteError)};
    }

    m_undecodableLimiter.reset(); // A later decoding failure is a new incident, reported at once.
    LOGFN_DEBUG2(m_logFn, "Config download (resource_id='%s') delivered by the manager.",
                 resourceId.c_str());

    const auto actualHash = sha256FileHex(spool->path());

    if (!actualHash || lowered(*actualHash) != lowered(expectedHash))
    {
        LOGFN_WARN(m_logFn, "Downloaded config hash %s does not match the advertised %s; "
                   "discarding it.", actualHash ? actualHash->c_str() : "(unreadable)",
                   expectedHash.c_str());
        return {nullptr, ConfigDownloadFailure::Other, {}}; // RAII deletes the file.
    }

    return {spool, ConfigDownloadFailure::None, {}};
}

void ConfigFetcher::logFailedDownload(const std::string& resourceId, const RetrySender::Result& result)
{
    // Only a 2xx that couldn't be decoded ends here as Unreachable: an error reply is judged by its
    // status (classifyOutcome()), and a stop during the wait before the retry is Interrupted.
    if (result.outcome == OutcomeClass::Unreachable && result.response.contentDecodingFailed)
    {
        warnUndecodable(resourceId, result.response);
        return;
    }

    if (failureOf(result) == ConfigDownloadFailure::TooLarge)
    {
        LOGFN_DEBUG1(m_logFn, "Config download for resource '%s' stopped at %llu bytes "
                     "(agent.https_config_max_download_bytes).", resourceId.c_str(),
                     static_cast<unsigned long long>(m_config.configMaxDownloadBytes));
        return;
    }

    // Any other failed download is expected, self-correcting noise, not an operator-actionable
    // event: it can legitimately happen whenever the manager's config_hash doesn't (yet)
    // resolve to real content -- e.g. its "0" sentinel for "nothing resolved yet for this
    // group set" right after a group membership change (confirmed with the manager team)
    // -- and a later notify simply re-triggers it either way.
    LOGFN_DEBUG1(m_logFn, "Config download for resource '%s' failed (%s)%s; "
                 "a later notify re-triggers it.", resourceId.c_str(),
                 outcomeName(result.outcome),
                 transportReason(result.response.curlError).c_str());
}

/// Not noise like the failures above: a reply this agent can't decode comes back the same on the
/// next notify, and an agent still waiting for its first config keeps its modules waiting too.
void ConfigFetcher::warnUndecodable(const std::string& resourceId, const HttpResponse& response)
{
    const auto decision = m_undecodableLimiter.record();

    if (!decision)
    {
        return;
    }

    LOGFN_WARN(m_logFn, "Config download for resource '%s' could not be decoded%s; "
               "the next notify retries it%s.", resourceId.c_str(),
               transportReason(response.curlError).c_str(), m_undecodableLimiter.suppressedNote(decision).c_str());
}
