/*
 * Wazuh task manager module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "httpWpkRepository.hpp"

#include "os_cert_bundle.h"
#include "taskManagerLog.hpp"

#include <HTTPRequest.hpp>
#include <IURLRequest.hpp>
#include <secureCommunication.hpp>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <system_error>
#include <utility>

namespace
{
    /// @brief Ceiling for a `versions` body, counted after content decoding. The real files are a few KiB.
    constexpr size_t MAX_VERSIONS_SIZE {1024 * 1024};

    /**
     * @brief The cancellation flag handed to the library, with PROCESS lifetime.
     *
     * It has to outlive everything, and a member would not. cURLMultiHandler stores this reference
     * at construction, and cURLHandlerCache -- a singleton keyed only on (thread id, handler type),
     * shared with vulnerability_scanner and indexer_connector -- keeps that handler and reuses it
     * without rebinding. A flag with any shorter life would be read after its owner was gone, by
     * requests belonging to other modules.
     *
     * Function-local rather than a namespace-scope object so it is constructed on first use and
     * never destroyed, which also makes a stop/start cycle of the module safe: start() resets it.
     */
    std::atomic<bool>& shouldRunFlag()
    {
        static std::atomic<bool> flag {true};
        return flag;
    }
} // namespace

namespace task_manager::upgrade
{
    HttpWpkRepository::HttpWpkRepository()
        : HttpWpkRepository {Options {}}
    {
    }

    HttpWpkRepository::HttpWpkRepository(Options options)
        : m_options {std::move(options)}
    {
        // A previous module lifecycle may have stopped it; this one is starting.
        shouldRunFlag().store(true);

        if (!m_options.caBundlePath.empty())
        {
            m_caBundle = m_options.caBundlePath;
        }
        else if (const char* found {os_find_ca_bundle(nullptr)}; found != nullptr)
        {
            // os_cert_bundle.c is compiled straight into this shared object rather than linked from
            // libwazuh -- its own header records that it is dependency-free for exactly this reason,
            // and the https_client module already does the same. Sharing it keeps ONE list of
            // candidate paths in the tree rather than a second copy that drifts.
            m_caBundle = found;
        }
    }

    std::string HttpWpkRepository::userAgentFor(std::string_view managerVersion)
    {
        if (!managerVersion.empty() && managerVersion.front() == 'v')
        {
            managerVersion.remove_prefix(1);
        }

        std::string userAgent {"wazuh-manager"};
        if (!managerVersion.empty())
        {
            userAgent.append("/").append(managerVersion);
        }
        return userAgent;
    }

    std::string
    HttpWpkRepository::describeFailure(const std::string& url, const std::string& reason, const long httpStatus)
    {
        std::string text {"Request to the WPK repository failed for '" + url + "'"};
        if (httpStatus >= 100)
        {
            text.append(": HTTP ").append(std::to_string(httpStatus));
        }
        else if (!reason.empty())
        {
            text.append(": ").append(reason);
        }
        else
        {
            text.append(": no answer");
        }
        return text.append(".");
    }

    bool HttpWpkRepository::mayReportFailure(std::atomic<std::int64_t>& nextLog)
    {
        const auto now {
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch())
                .count()};
        auto next {nextLog.load()};
        return now >= next && nextLog.compare_exchange_strong(next, now + FAILURE_LOG_INTERVAL.count());
    }

    void HttpWpkRepository::reportFailure(FailureThrottle& throttle,
                                          const std::string& url,
                                          const std::string& reason,
                                          const long httpStatus)
    {
        const auto text {describeFailure(url, reason, httpStatus)};
        if (mayReportFailure(throttle))
        {
            LOGFN_WARN(upgradeLogFn(),
                       "%s Further failures of this kind are not reported for %jd seconds.",
                       text.c_str(),
                       static_cast<std::intmax_t>(FAILURE_LOG_INTERVAL.count()));
        }
        else
        {
            LOGFN_DEBUG1(upgradeLogFn(), "%s", text.c_str());
        }
    }

    bool HttpWpkRepository::hasCaBundle() const
    {
        return !m_caBundle.empty();
    }

    void HttpWpkRepository::requestStop()
    {
        shouldRunFlag().store(false);
    }

    RepoResult HttpWpkRepository::fetchVersions(const std::string& url, std::string& body)
    {
        RepoResult result;

        if (m_caBundle.empty())
        {
            // Refused rather than sent unverified. See the header: the digest this file carries is
            // the only thing standing between us and an attacker-supplied WPK.
            reportFailure(
                m_nextVersionsFailureLog, url, "no CA bundle was found on this host to verify the repository with", 0);
            return result;
        }

        const auto secure {SecureCommunication::builder().caRootCertificate(m_caBundle)};
        const HttpURL target {url};

        std::string received;
        std::string reason;
        bool failed {false};

        HTTPRequest::instance().get(
            RequestParameters {.url = target, .secureCommunication = secure},
            PostRequestParameters {
                .onSuccess = [&received](const std::string& response) { received = response; },
                .onError =
                    [&failed, &result, &reason](const std::string& cause, const long responseCode, const std::string&)
                {
                    failed = true;
                    reason = cause;
                    result.httpStatus = static_cast<int>(responseCode);
                }},
            ConfigurationParameters {.timeout = static_cast<long>(m_options.versionsTimeout.count()),
                                     .handlerType = CurlHandlerTypeEnum::MULTI,
                                     .shouldRun = shouldRunFlag(),
                                     .userAgent = m_options.userAgent,
                                     .maxResponseSize = MAX_VERSIONS_SIZE});

        if (!failed)
        {
            result.ok = true;
            result.httpStatus = 200;
            body = std::move(received);
        }
        else if (!shouldRunFlag().load())
        {
            // The library reports a cancelled transfer as an ordinary failure, so the flag is what
            // distinguishes "shutting down" from "the repository is broken" -- and the caller must
            // not spend a retry, or log an error, for the former.
            result.aborted = true;
        }
        else
        {
            reportFailure(m_nextVersionsFailureLog, url, reason, result.httpStatus);
        }

        return result;
    }

    RepoResult HttpWpkRepository::download(const std::string& url, const std::string& destPath, const StopToken& stop)
    {
        RepoResult result;

        if (stop.stopRequested() || !shouldRunFlag().load())
        {
            result.aborted = true;
            return result;
        }

        if (m_caBundle.empty())
        {
            reportFailure(
                m_nextDownloadFailureLog, url, "no CA bundle was found on this host to verify the repository with", 0);
            return result;
        }

        const auto secure {SecureCommunication::builder().caRootCertificate(m_caBundle)};
        const HttpURL target {url};

        std::string reason;
        bool failed {false};

        // download() writes straight to outputFile and reports nothing on success, so "no error was
        // raised" is the success signal. WpkCache hands it a STAGING path, never the served one.
        HTTPRequest::instance().download(
            RequestParameters {.url = target, .secureCommunication = secure},
            PostRequestParameters {
                .onError =
                    [&failed, &result, &reason](const std::string& cause, const long responseCode, const std::string&)
                {
                    failed = true;
                    reason = cause;
                    result.httpStatus = static_cast<int>(responseCode);
                },
                .outputFile = destPath},
            ConfigurationParameters {.timeout = static_cast<long>(m_options.downloadTimeout.count()),
                                     .handlerType = CurlHandlerTypeEnum::MULTI,
                                     .shouldRun = shouldRunFlag(),
                                     .userAgent = m_options.userAgent,
                                     .maxResponseSize = static_cast<size_t>(m_options.maxWpkSize)});

        if (!failed)
        {
            // The limit above does not reach a body written to a file (see Options::maxWpkSize), so the
            // size is judged here. A file whose size cannot be read is refused like an oversized one.
            std::error_code ec;
            const auto size {std::filesystem::file_size(destPath, ec)};
            if (ec || size > m_options.maxWpkSize)
            {
                if (!ec)
                {
                    result.tooLarge = true;
                    LOGFN_WARN(upgradeLogFn(),
                               "Discarding the WPK downloaded from '%s': its size (%ju bytes) exceeds the limit "
                               "(%ju bytes).",
                               url.c_str(),
                               static_cast<std::uintmax_t>(size),
                               m_options.maxWpkSize);
                }
                std::filesystem::remove(destPath, ec);
                return result;
            }

            result.ok = true;
            result.httpStatus = 200;
        }
        else if (!shouldRunFlag().load() || stop.stopRequested())
        {
            result.aborted = true;
        }
        else
        {
            reportFailure(m_nextDownloadFailureLog, url, reason, result.httpStatus);
        }

        return result;
    }
} // namespace task_manager::upgrade
