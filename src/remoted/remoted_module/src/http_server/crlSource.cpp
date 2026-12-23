/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "crlSource.hpp"

#include "caCertificateSource.hpp"
#include "certificateDescriptor.hpp"

#include "ca_bundle/ca_bundle.hpp"

#include "loggerHelper.h"

#include <openssl/err.h>

#include <cerrno>
#include <mutex>
#include <utility>
#include <vector>

namespace remoted::http
{
    namespace
    {
        constexpr auto CRL_LOGTAG {"wazuh-manager-remoted:http-server"};

        const LogFn& logFn()
        {
            static const LogFn instance {LogFn {CRL_LOGTAG}.compose("crl")};
            return instance;
        }

        constexpr auto KEEPING_PREFIX {"CRL: keeping the last good CRL set: "};
        constexpr auto NOTHING_SERVED_PREFIX {"CRL: no CRL is served: "};
    } // namespace

    struct CrlSource::State
    {
        State(std::string path,
              FileReader fileReader,
              Clock steadyClock,
              WarningSink sink,
              std::chrono::nanoseconds window)
            : bundlePath {std::move(path)}
            , reader {fileReader ? std::move(fileReader) : FileReader {readFileBounded}}
            , clock {steadyClock ? std::move(steadyClock) : Clock {std::chrono::steady_clock::now}}
            , warn {std::move(sink)}
            , crlReadThrottle {window}
            , crlMalformedThrottle {window}
            , bundleReadThrottle {window}
            , bundleMalformedThrottle {window}
        {
            // Derived only for a configured bundle: crlPathFor("") would name a `crl.pem` relative
            // to whatever the working directory happens to be.
            if (!bundlePath.empty())
            {
                crlPath = ca_bundle::crlPathFor(bundlePath).string();
            }
        }

        const std::string bundlePath;
        std::string crlPath;
        const FileReader reader;
        const Clock clock;
        const WarningSink warn;

        mutable std::mutex mutex;

        /// What the last reread left. Its droppedPending is never used: the pending count lives in
        /// `pending` and is only copied out by snapshot().
        CrlSnapshot current;
        std::uint64_t pending {0};

        /// (SHA-256 of crl.pem, SHA-256 of the bundle) of the last evaluation done.
        bool hasKey {false};
        std::string keyCrlHash;
        std::string keyBundleHash;

        std::uint64_t crlConsecutive {0};
        std::uint64_t bundleConsecutive {0};

        bool hasDescriptor {false};
        std::chrono::steady_clock::time_point lastDescriptorRead {};

        std::uint64_t evaluations {0};

        /// The last evaluation dropped CRLs and its warning has not been handed out yet. Per
        /// evaluation, not per reread: the drop lasts until crl.pem or the bundle is rewritten,
        /// and a cache hit has nothing new to say about it.
        bool dropWarningDue {false};

        // One throttle per cause, so one cause never hides behind another's silence.
        common::LogThrottle crlReadThrottle;
        common::LogThrottle crlMalformedThrottle;
        common::LogThrottle bundleReadThrottle;
        common::LogThrottle bundleMalformedThrottle;

        /// The served set and everything about it is forgotten: no CRL file is the normal state.
        void clearLocked()
        {
            current.pem.clear();
            current.digest.reset();
            current.droppedNow = 0;
            dropWarningDue = false;
            hasKey = false;
            keyCrlHash.clear();
            keyBundleHash.clear();
            crlConsecutive = 0;
            bundleConsecutive = 0;
        }

        /// Recomputes the served set from @p crls (consumed) and the parsed bundle.
        void evaluateLocked(std::vector<ca_bundle::X509CrlPtr> crls, const ca_bundle::ParsedBundle& bundle)
        {
            ++evaluations;

            std::vector<ca_bundle::X509CrlPtr> valid;
            valid.reserve(crls.size());
            std::uint64_t dropped {0};
            for (auto& crl : crls)
            {
                bool signedByBundle {false};
                for (const auto& certificate : bundle.certificates)
                {
                    if (ca_bundle::crlSignedBy(crl.get(), certificate.get()))
                    {
                        signedByBundle = true;
                        break;
                    }
                    // A failed verification may queue errors; they say nothing about the next pair.
                    ERR_clear_error();
                }
                if (signedByBundle)
                {
                    valid.push_back(std::move(crl));
                }
                else
                {
                    ++dropped;
                }
            }

            if (valid.empty())
            {
                // Never the digest of the empty set: no CRL served is `null`, not a fingerprint.
                current.pem.clear();
                current.digest.reset();
            }
            else
            {
                auto pem = ca_bundle::serializeCrls(valid);
                auto digest = ca_bundle::crlContentSha256(valid);
                if (pem.empty() || digest.empty())
                {
                    // Nothing new can be published; the last good set stays. The key still
                    // advances (the caller sets it), so signatures are not re-verified per request.
                    return;
                }
                current.pem = std::move(pem);
                current.digest = std::move(digest);
            }

            current.droppedNow = dropped;
            dropWarningDue = dropped > 0;
            pending += dropped;
        }

        /// One reread: at most one read of crl.pem and one of the bundle (see the header's table).
        void rereadLocked()
        {
            current.crlReadFailure.reset();
            current.crlMalformed = false;
            current.bundleReadFailure.reset();
            current.bundleMalformed = false;

            std::string crlBytes;
            const ReadResult crlRead = reader(crlPath, ca_bundle::kMaxCrlBytes, crlBytes);
            if (crlRead.status == ReadStatus::CannotOpen && crlRead.error == ENOENT)
            {
                clearLocked(); // row 1
                return;
            }
            if (crlRead.status != ReadStatus::Ok)
            {
                ++crlConsecutive; // row 3
                current.crlReadFailure = ReadFailure {crlRead.status, crlRead.error, crlConsecutive};
                return;
            }
            crlConsecutive = 0;

            if (crlBytes.empty())
            {
                clearLocked(); // row 2
                return;
            }

            auto crlHash = sha256Hex(crlBytes);
            std::optional<ca_bundle::ParsedCrlFile> parsedCrls;
            // The bytes of the last evaluation were well formed with >= 1 CRL; anything else is judged.
            if (!(hasKey && crlHash == keyCrlHash))
            {
                parsedCrls = ca_bundle::parseCrlFile(crlBytes);
                if (!parsedCrls->wellFormed || parsedCrls->crls.empty())
                {
                    // Not well formed (a non-empty well-formed file always carries a CRL).
                    current.crlMalformed = true; // row 4
                    return;
                }
            }

            std::string bundleBytes;
            const ReadResult bundleRead = reader(bundlePath, CaCertificateSource::kMaxBytes, bundleBytes);
            if (bundleRead.status != ReadStatus::Ok)
            {
                ++bundleConsecutive; // row 5
                current.bundleReadFailure = ReadFailure {bundleRead.status, bundleRead.error, bundleConsecutive};
                return;
            }
            bundleConsecutive = 0;

            auto bundleHash = sha256Hex(bundleBytes);
            if (hasKey && crlHash == keyCrlHash && bundleHash == keyBundleHash)
            {
                return; // row 8
            }

            const auto bundle = ca_bundle::parseBundle(bundleBytes);
            if (!bundle.wellFormed)
            {
                current.bundleMalformed = true; // row 6
                return;
            }

            if (!parsedCrls)
            {
                // Same crl.pem as the last evaluation, new bundle: its CRLs are needed again.
                parsedCrls = ca_bundle::parseCrlFile(crlBytes);
            }

            evaluateLocked(std::move(parsedCrls->crls), bundle); // row 7
            hasKey = true;
            keyCrlHash = std::move(crlHash);
            keyBundleHash = std::move(bundleHash);
        }

        /// The warning lines of a reread: the drops of a new evaluation, and what the state it left
        /// lets through its throttles.
        std::vector<std::string> warningsLocked()
        {
            std::vector<std::string> lines;
            const std::string prefix {current.digest ? KEEPING_PREFIX : NOTHING_SERVED_PREFIX};
            const auto consider = [&lines](common::LogThrottle& throttle, const auto& text)
            {
                if (throttle.record())
                {
                    lines.push_back(text());
                }
            };

            if (dropWarningDue)
            {
                dropWarningDue = false;
                lines.push_back("CRL: " + std::to_string(current.droppedNow) +
                                " CRL(s) of crl.pem are not being served: not signed by any certificate of the CA "
                                "bundle");
            }
            if (current.crlReadFailure)
            {
                consider(crlReadThrottle,
                         [this, &prefix]
                         {
                             return prefix + "crl.pem " +
                                    describeReadFailure(*current.crlReadFailure, ca_bundle::kMaxCrlBytes);
                         });
            }
            if (current.crlMalformed)
            {
                consider(crlMalformedThrottle, [&prefix] { return prefix + "crl.pem is not a canonical CRL file"; });
            }
            if (current.bundleReadFailure)
            {
                consider(bundleReadThrottle,
                         [this, &prefix]
                         {
                             return prefix + "the CA bundle " +
                                    describeReadFailure(*current.bundleReadFailure, CaCertificateSource::kMaxBytes);
                         });
            }
            if (current.bundleMalformed)
            {
                consider(bundleMalformedThrottle, [&prefix] { return prefix + "the CA bundle is not well formed"; });
            }
            return lines;
        }

        /// Outside the mutex: the sink may be slow, and it must never run under the source's lock.
        void emit(const std::vector<std::string>& lines) const
        {
            for (const auto& line : lines)
            {
                if (warn)
                {
                    warn(line);
                }
                else
                {
                    LOGFN_WARN(logFn(), "%s", line.c_str());
                }
            }
        }
    };

    CrlSource::CrlSource(
        std::string bundlePath, FileReader reader, Clock clock, WarningSink warn, std::chrono::nanoseconds warnWindow)
        : m_state {std::make_unique<State>(
              std::move(bundlePath), std::move(reader), std::move(clock), std::move(warn), warnWindow)}
    {
    }

    CrlSource::~CrlSource() = default;

    CrlSnapshot CrlSource::snapshot()
    {
        if (m_state->bundlePath.empty())
        {
            return {};
        }

        CrlSnapshot result;
        std::vector<std::string> lines;
        {
            std::lock_guard<std::mutex> lock {m_state->mutex};
            m_state->rereadLocked();
            lines = m_state->warningsLocked();
            result = m_state->current;
            // Consumed here, under the same lock: each drop reaches exactly one snapshot().
            result.droppedPending = m_state->pending;
            m_state->pending = 0;
        }
        m_state->emit(lines);
        return result;
    }

    CrlSource::CrlDescriptor CrlSource::descriptor()
    {
        if (m_state->bundlePath.empty())
        {
            return {};
        }

        CrlDescriptor result;
        std::vector<std::string> lines;
        {
            std::lock_guard<std::mutex> lock {m_state->mutex};
            const auto now = m_state->clock();
            if (!m_state->hasDescriptor || now - m_state->lastDescriptorRead >= kDescriptorRefresh)
            {
                // Past the window the files are read again (and warned about); inside it the last
                // state stands, so a notify storm costs one reread a second, not one per agent.
                m_state->rereadLocked();
                lines = m_state->warningsLocked();
                m_state->lastDescriptorRead = now;
                m_state->hasDescriptor = true;
            }
            result.digest = m_state->current.digest;
        }
        m_state->emit(lines);
        return result;
    }

    std::uint64_t CrlSource::evaluations() const
    {
        std::lock_guard<std::mutex> lock {m_state->mutex};
        return m_state->evaluations;
    }
} // namespace remoted::http
