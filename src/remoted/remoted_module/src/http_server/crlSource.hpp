/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_HTTP_SERVER_CRL_SOURCE_HPP
#define _REMOTED_HTTP_SERVER_CRL_SOURCE_HPP

/**
 * @file crlSource.hpp
 * @brief The `crl.pem` next to the CA bundle as what `GET /crl` serves and the control notify
 *        announces (`crl_generation`): only the CRLs some certificate of the CURRENT bundle signed,
 *        re-serialised by this process, and the content digest of exactly that set.
 *
 * Paths: the bundle is `remote.https.ca_certificate`; the CRL file is
 * `ca_bundle::crlPathFor(bundlePath)`. Caps: `crl.pem` is read with `ca_bundle::kMaxCrlBytes`, the
 * bundle with `CaCertificateSource::kMaxBytes` (1 MiB).
 *
 * General rules:
 *   - An EMPTY bundle path makes snapshot() and descriptor() return `{}` without ever calling the
 *     reader (not even for a relative `crl.pem`), without moving the descriptor() window and
 *     without warning. Otherwise the CRL path is `ca_bundle::crlPathFor(bundlePath)`.
 *   - Everything, the reads included, runs under ONE mutex of this source. The source takes no
 *     metrics counters; it DOES warn (see "Warnings" below).
 *   - Reads: `reader(crlPath, ca_bundle::kMaxCrlBytes, ...)` and
 *     `reader(bundlePath, CaCertificateSource::kMaxBytes, ...)`. An empty reader or clock falls
 *     back to the default instead of being called. At most ONE read of `crl.pem` and ONE read of
 *     the bundle per reread.
 *   - Reread: one private procedure shared by snapshot() (always) and descriptor() (on its first
 *     call, or once at least kDescriptorRefresh has passed, by `clock`, since descriptor()'s own
 *     previous reread; inside the window descriptor() does 0 reads and emits 0 warnings).
 *   - The bundle is read ONLY when `crl.pem` was read Ok, is `wellFormed` and carries >= 1 CRL.
 *   - Evaluation key: the pair (SHA-256 of the `crl.pem` bytes, SHA-256 of the bundle bytes) of the
 *     last evaluation actually DONE. The served set is recomputed if and only if the current pair
 *     differs; only then does evaluations() grow. The two hashes are not independent caches: a new
 *     `crl.pem` seen while the bundle was unreadable is evaluated as soon as the bundle comes back,
 *     even when the bundle brings back the very same bytes as before.
 *   - Evaluation: a CRL is valid when `ca_bundle::crlSignedBy(crl, cert)` holds for SOME certificate
 *     of the parsed bundle (a well-formed bundle with no certificate validates none);
 *     `pem = ca_bundle::serializeCrls(valid)`, `digest = ca_bundle::crlContentSha256(valid)`. No
 *     valid CRL => `pem = ""` and `digest = nullopt`, never the digest of the empty set. Counters,
 *     under the mutex: `droppedNow = dropped`, internal pending `+= dropped`.
 *   - Failed evaluation: when, with a NON-empty valid set, serializeCrls() or crlContentSha256()
 *     returns "": "keep" (below), and the evaluation key ADVANCES anyway (signatures are not
 *     re-verified on every request); no counter moves and nothing is warned.
 *   - Pending drops: snapshot() copies the internal pending count to `droppedPending` and resets it
 *     to 0 under the mutex, so each drop reaches exactly ONE snapshot(), also with concurrent
 *     callers; descriptor() only accumulates it.
 *   - "Keep" = `pem`, `digest` and `droppedNow` unchanged; only the flags change.
 *   - The four read flags describe the LAST reread: a read not made leaves its flag clear.
 *     `ReadFailure::consecutive` counts that file's failures in a row and returns to 0 with its
 *     first Ok read; rows 1 and 2 reset BOTH files' counts to 0.
 *
 * Situation -> result of a reread (row number, read of `crl.pem`, bundle -> result, reads of the bundle):
 *   1. `crl.pem` CannotOpen with ENOENT -> EMPTY AT ONCE (`pem` "", `digest` nullopt, `droppedNow` 0),
 *      forgets the CRLs and the evaluation key, all flags clear; the pending count is KEPT.
 *      0 bundle reads.
 *   2. `crl.pem` Ok with 0 bytes -> same as row 1. 0 bundle reads.
 *   3. `crl.pem` any other CannotOpen, ReadError or TooLarge -> keep;
 *      `crlReadFailure = {status, errno, consecutive}`. 0 bundle reads.
 *   4. `crl.pem` Ok, not wellFormed -> keep; `crlMalformed = true`. 0 bundle reads.
 *   5. `crl.pem` Ok, wellFormed, >= 1 CRL; bundle read failed (any status, ENOENT included) -> keep;
 *      `bundleReadFailure` set. 1 bundle read.
 *   6. Same `crl.pem`; bundle Ok, not wellFormed -> keep; `bundleMalformed = true`. 1 bundle read.
 *   7. Same `crl.pem`; bundle Ok, wellFormed (with 0 certificates too), pair != key -> EVALUATE.
 *      1 bundle read.
 *   8. Same `crl.pem`; bundle Ok, pair == key -> cache hit: same state, evaluations() unchanged.
 *      1 bundle read.
 *
 * Warnings (emitted by this source, never by the `GET /crl` handler):
 *   - On EVERY reread, whether snapshot() or descriptor() triggered it, for each read cause still
 *     PRESENT after it: `LogThrottle::record()` on that cause's own throttle (four of them, window
 *     `warnWindow`) under the mutex; the lines it lets through are emitted AFTER the mutex is
 *     released, through `warn` when it is not empty, otherwise as a WARNING of the module's log.
 *   - The read causes warn per STATE, not per event: repeated (throttled) for as long as the cause
 *     lasts, silent as soon as it is gone. A missing or emptied `crl.pem` (rows 1-2) is the normal
 *     state and warns nothing.
 *   - Dropped CRLs warn per EVALUATION: one line, unthrottled, from the reread that evaluated (row
 *     7) with `droppedNow > 0`. The drop lasts until `crl.pem` or the bundle is rewritten, so a
 *     cache hit or a "keep" says nothing more about it.
 *   - One read cause per flag of CrlSnapshot (`crlReadFailure`, `crlMalformed`,
 *     `bundleReadFailure`, `bundleMalformed`); each line is a prefix plus the
 *     cause's text (the wording is the tests' to pin). The `dropped` line has no prefix; every
 *     other one says whether the last good set is kept (`digest` present after the reread) or no
 *     CRL is served (nullopt).
 */

#include "fileRead.hpp"

#include "common/logThrottle.hpp" // Safe in a header: LogThrottle deliberately does not log.

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace remoted::http
{
    /// What one reread of `crl.pem` (and, when needed, the bundle) leaves behind. See the file
    /// comment for the rules and the situation -> result table.
    struct CrlSnapshot
    {
        /// ca_bundle::serializeCrls() of the valid CRLs: the body of a 200. "" when none is served.
        std::string pem;
        /// ca_bundle::crlContentSha256() of the valid CRLs when there is at least one, otherwise
        /// nullopt (never the digest of the empty set). What `Wazuh-CRL-Digest` and `crl_generation`
        /// carry.
        std::optional<std::string> digest;
        /// CRLs dropped by the evaluations done since the previous snapshot(). snapshot() CONSUMES
        /// it (each drop reaches exactly one snapshot()); descriptor() only accumulates it.
        std::uint64_t droppedPending {0};
        /// CRLs of the evaluated `crl.pem` that are not served today (no bundle certificate signed them).
        std::uint64_t droppedNow {0};
        /// The last read of `crl.pem` failed (row 3); never set for ENOENT, which empties instead.
        std::optional<ReadFailure> crlReadFailure;
        /// `crl.pem` was read and is not wellFormed (row 4).
        bool crlMalformed {false};
        /// The last read of the bundle failed, ENOENT included (row 5).
        std::optional<ReadFailure> bundleReadFailure;
        /// The bundle was read and is not wellFormed (row 6).
        bool bundleMalformed {false};
    };

    /**
     * @brief Reader, validator and cache of the `crl.pem` that sits next to the CA bundle.
     *
     * Thread-safe: `GET /crl` calls snapshot() from the transport's threads and the control notify
     * calls descriptor() from its own. One instance per RestinioHttpServer::start().
     */
    class CrlSource final
    {
    public:
        /// How descriptor() reads the clock. A test hands it a time it moves by hand.
        using Clock = std::function<std::chrono::steady_clock::time_point()>;

        /// Where a warning line goes. Empty means a WARNING in the module's log (production).
        /// It may be called from several threads at once (it is called outside the source's mutex
        /// from every caller of snapshot()/descriptor()), and it must NOT call back into the source.
        using WarningSink = std::function<void(const std::string& line)>;

        /// How long descriptor() may answer without rereading: at most one reread per second per
        /// node is what the notify path is allowed to cost, however many agents ask.
        static constexpr std::chrono::seconds kDescriptorRefresh {1};

        /// What the notify path needs: the digest to announce as `crl_generation`, nullopt when no
        /// CRL is served (`null` on the wire).
        struct CrlDescriptor
        {
            std::optional<std::string> digest;
        };

        /**
         * @param bundlePath Configured CA bundle path; an empty one yields `{}` forever, with no read.
         * @param reader     How the bytes are read: readFileBounded() unless a test says otherwise. An
         *                   empty function falls back to the default rather than being called.
         * @param clock      What descriptor() measures kDescriptorRefresh with. An empty function
         *                   falls back to the default rather than being called.
         * @param warn       Where the warning lines go (see WarningSink); empty = the module's log.
         * @param warnWindow The window of each of the four read-cause throttles. A zero window lets
         *                   every reread with a present read cause emit its line.
         */
        explicit CrlSource(std::string bundlePath,
                           FileReader reader = readFileBounded,
                           Clock clock = std::chrono::steady_clock::now,
                           WarningSink warn = {},
                           std::chrono::nanoseconds warnWindow = common::LogThrottle::kDefaultWindow);
        ~CrlSource();

        CrlSource(const CrlSource&) = delete;
        CrlSource& operator=(const CrlSource&) = delete;

        /**
         * @brief Rereads (always) and returns the whole state it leaves, consuming the pending drops.
         *
         * `droppedPending` carries every drop of the evaluations done since the previous snapshot()
         * (by this call or by descriptor() in between) and is reset to 0 under the mutex. Its only
         * production caller is the `GET /crl` handler, through IHttpServer::crlSnapshot().
         */
        CrlSnapshot snapshot();

        /**
         * @brief `{digest}` of the state left by a reread done at most once every kDescriptorRefresh.
         *
         * The first call always rereads; later calls reread when at least kDescriptorRefresh has
         * passed since descriptor()'s own previous reread (snapshot() does not move this window).
         * Inside the window: 0 reads, 0 warnings, the current state's digest. Accumulates pending
         * drops but never consumes them.
         */
        CrlDescriptor descriptor();

        /// Tests only: how many times the served set was recomputed (row 7 and failed evaluations).
        std::uint64_t evaluations() const;

    private:
        struct State;
        std::unique_ptr<State> m_state;
    };
} // namespace remoted::http

#endif // _REMOTED_HTTP_SERVER_CRL_SOURCE_HPP
