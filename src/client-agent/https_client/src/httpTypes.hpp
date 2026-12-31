/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _HC_HTTP_TYPES_HPP
#define _HC_HTTP_TYPES_HPP

#include "https_client.h"
#include "tlsCertDiagnostics.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <ostream>
#include <string>
#include <vector>

/// Transport-level result of one HTTP attempt, already curl-free.
enum class TransportStatus
{
    Ok,          ///< The request completed and an HTTP status is available.
    Timeout,     ///< The request timed out.
    ConnectFail, ///< DNS/connect failure.
    TlsFail,     ///< TLS handshake/verification failure. HttpResponse::tlsFailure narrows
    ///< this further (#39062) when the cause is a hostname mismatch or a certificate-date
    ///< problem; verify_mode=system's local-anchor fallback (curlPerformer.cpp, #39123)
    ///< acts only when tlsFailure.kind is still None -- a genuine chain/CA-trust failure,
    ///< the one cause a different anchor could plausibly fix.
    Aborted,     ///< Interrupted through the abort flag (shutdown).
    OtherError   ///< Any other transport error.
};

/// D9 outcome classes for a completed attempt.
///
/// Each value names what was OBSERVED, not what policy applies to it: three of
/// them are retried (Unreachable, ServerError, BackPressure).

enum class OutcomeClass
{
    Ok,
    Unreachable,     ///< Transport failed; no HTTP status ever arrived.
    ServerError,     ///< Answered, unhappily, and worth retrying: 5xx other than
    ///< 503, plus the 403/426 an intermediary can inject.
    BackPressure,    ///< 503 + Retry-After / 429: server delay wins when longer.
    AuthFail,        ///< 401: one fresh-timestamp retry, then re-enrollment.
    Permanent,       ///< 400/...: retrying identical bytes cannot succeed.
    RouteNotFound,   ///< 404: the target names no route the manager serves (an
    ///< endpoint/global_prefix mismatch), or -- on /download alone -- no such
    ///< resource. Which one it is depends on the endpoint, so the consumer decides.
    PayloadTooLarge, ///< 413: /stateless splits + resends smaller (#37835).
    VersionRejected, ///< 409 at Startup: REJECTED state, slow re-Startup.
    CompressionRejected, ///< 415: manager doesn't accept Content-Encoding: zstd;
    ///< RetrySender retries once, uncompressed.
    Interrupted      ///< Aborted by shutdown: never a silent success.
};

/// Name of an OutcomeClass, for logs: the class is the reason a request
/// failed, and an ordinal does not carry it to the reader.
inline const char* outcomeName(OutcomeClass outcome)
{
    switch (outcome)
    {
        case OutcomeClass::Ok:
            return "Ok";

        case OutcomeClass::Unreachable:
            return "Unreachable";

        case OutcomeClass::ServerError:
            return "ServerError";

        case OutcomeClass::BackPressure:
            return "BackPressure";

        case OutcomeClass::AuthFail:
            return "AuthFail";

        case OutcomeClass::Permanent:
            return "Permanent";

        case OutcomeClass::RouteNotFound:
            return "RouteNotFound";

        case OutcomeClass::PayloadTooLarge:
            return "PayloadTooLarge";

        case OutcomeClass::VersionRejected:
            return "VersionRejected";

        case OutcomeClass::CompressionRejected:
            return "CompressionRejected";

        case OutcomeClass::Interrupted:
            return "Interrupted";

        default:
            return "Unknown";
    }
}

/// Suffix quoting libcurl's reason in a failure log, or nothing when there is
/// none: an attempt the manager answered, or one that failed before libcurl ran.
inline std::string transportReason(const std::string& curlError)
{
    return curlError.empty() ? std::string() : ": " + curlError;
}

/// Maps an OutcomeClass onto the hc_result_t that crosses the C ABI.
inline int toHcResult(OutcomeClass outcome)
{
    switch (outcome)
    {
        case OutcomeClass::Ok:
            return HC_RESULT_OK;

        // Both cross the ABI as RETRYABLE: the C core only needs the policy,
        // and the arm/disarm decision that needs the finer fact never leaves
        // the module (ControlStream owns it), so hc_result_t is unchanged.
        case OutcomeClass::Unreachable:
        case OutcomeClass::ServerError:
            return HC_RESULT_RETRYABLE;

        case OutcomeClass::BackPressure:
            return HC_RESULT_BACKPRESSURE;

        case OutcomeClass::AuthFail:
            return HC_RESULT_AUTH_FAIL;

        case OutcomeClass::Permanent:
            return HC_RESULT_PERMANENT;

        case OutcomeClass::RouteNotFound:
            return HC_RESULT_PERMANENT;

        case OutcomeClass::PayloadTooLarge:
            return HC_RESULT_PERMANENT;

        case OutcomeClass::VersionRejected:
            return HC_RESULT_PERMANENT;

        // Reached here only if RetrySender's one-shot uncompressed retry was
        // itself rejected too (unexpected -- the manager should never 415 an
        // uncompressed body) -- same terminal treatment as Permanent.
        case OutcomeClass::CompressionRejected:
            return HC_RESULT_PERMANENT;

        default:
            return HC_RESULT_ERROR;
    }
}

/// HTTP verb for one HttpRequestSpec. Every endpoint so far has been a POST,
/// so this stays a minimal two-value switch rather than a full verb set.
enum class HttpMethod
{
    Post, ///< The long-standing default: a fixed-size or streamed body.
    Get   ///< No body; CurlPerformer sends CURLOPT_HTTPGET instead.
};

/// Caps on the responses read into memory. Each sits far above the largest answer a manager
/// sends, because a transfer cut at its cap is retried like a network failure, unless the request
/// says otherwise (HttpRequestSpec::retryStoppedReply).
/// /control carries the task batch, which remoted's task client reads with an 11 MiB limit, plus
/// the groups and hashes. 65 MiB also covers remoted.downstream_max_response_body_size (64 MiB at
/// most), should the task client ever take that option.
constexpr uint64_t CONTROL_MAX_RESPONSE_BYTES = 65ULL * 1024 * 1024;
/// A /stateful answer is relayed to its module as one local frame, which must fit OS_MAXSTR.
constexpr uint64_t STATEFUL_MAX_RESPONSE_BYTES = HC_MAX_STATEFUL_RESPONSE_BODY;
/// /stateless, /stats, /config and /scan/vd answer with a short status document.
constexpr uint64_t SHORT_REPLY_MAX_RESPONSE_BYTES = 64ULL * 1024;

/// One signed HTTP attempt, as handed to the performer. TLS settings and the
/// base URL are the performer's own configuration; the spec carries only the
/// per-request data.
struct HttpRequestSpec
{
    std::string target;                ///< e.g. "/stateless" (also the MAC'd target).
    HttpMethod method {HttpMethod::Post}; ///< Defaults to POST so every pre-existing caller
    ///< (which never sets this) keeps behaving unchanged.
    std::string contentType;           ///< Emitted as Content-Type when non-empty; empty
    ///< leaves libcurl's default (non-JSON endpoints).
    std::vector<std::string> headers;  ///< Extra headers (auth headers included).
    std::string acceptEncoding;        ///< One coding to offer. Sent as Accept-Encoding only when
    ///< the agent's libcurl decodes it, and libcurl then decodes a
    ///< reply in one coding, any it was built with; one
    ///< naming more is refused (contentDecodingFailed). A reply cut
    ///< short in a properly ended body decodes to a prefix without
    ///< error, so the caller verifies what it got. Empty sends no
    ///< header and decodes nothing.
    const uint8_t* body {nullptr};     ///< In-memory body (nullptr when file-backed).
    size_t bodyLength {0};
    std::string bodyFilePath;          ///< When non-empty: stream the body from this file.
    uint64_t bodyFileSize {0};
    std::string precompressedBodyFilePath; ///< Optional zstd-compressed sibling of
    ///< bodyFilePath, precomputed once by the caller (only /stateful today).
    ///< attemptOnce() swaps it in when compression is enabled/allowed; empty
    ///< means no such sibling exists, so bodyFilePath is sent as-is.
    uint64_t precompressedBodyFileSize {0};
    std::string responseFilePath;      ///< When non-empty: stream the response body to this
    ///< file (truncated per attempt) instead of
    ///< HttpResponse::body.
    uint64_t maxResponseBytes {0};     ///< Cap on the response body, streamed or in memory (0 = unlimited);
    ///< exceeding it aborts the transfer.
    bool retryStoppedReply {true};     ///< Whether a reply this agent stopped (stoppedByAgent()) is worth
    ///< another attempt.
    uint32_t timeoutMs {0};
    const std::atomic<bool>* abortFlag {nullptr}; ///< Optional cooperative abort.
    std::string agentId; ///< When non-empty: the agent the body was built for; not signed as any other.
    std::string clusterName; ///< When non-empty: the cluster the body was built for; not sent to any other.
};

/// Result of one HTTP attempt.
struct HttpResponse
{
    TransportStatus status {TransportStatus::OtherError};
    long httpCode {0};
    long retryAfterSeconds {0}; ///< Parsed Retry-After header (0 = absent).
    std::int64_t caGeneration {0}; ///< Parsed Wazuh-CA-Generation header (0 = absent or
    ///< not a positive integer). Only ever set on GET /cacerts.
    std::time_t serverDateSeconds {0}; ///< Parsed Date header, manager's clock at
    ///< response time (0 = absent/unparsed). Every response the manager's
    ///< transport builds carries one, including every 401 -- RetrySender's
    ///< one-shot auth retry uses it to detect and correct clock skew before
    ///< assuming a 401 means a dead credential (#37828 follow-up).
    std::string localIp;        ///< Local IP of the connection (CURLINFO_LOCAL_IP);
    ///< the agent's own address toward the manager.
    std::string body;
    bool requestSent {false};   ///< See ICurlHandle::requestSent().
    std::string curlError;      ///< libcurl's own wording for a failed attempt, empty
    ///< otherwise (success, or a failure that never reached libcurl).
    TlsFailureDetail tlsFailure; ///< Populated (kind != None) only when status == TlsFail
    ///< AND the failure was classified as a hostname mismatch or a certificate-date
    ///< problem; default-constructed (kind == None) otherwise, including for every
    ///< other TlsFail cause (chain/CA trust), which stays generic. See
    ///< tlsCertDiagnostics.hpp.

    /// Whether libcurl could not even LOAD the CA file configured for this attempt
    /// (CURLE_SSL_CACERT_BADFILE -- missing, unreadable, or not a certificate it can
    /// parse), as opposed to loading it fine and then failing to verify the peer
    /// against it. Deliberately separate from tlsFailure: a bad local CA file is a
    /// permanent local misconfiguration, not a verification outcome, and (unlike a
    /// hostname mismatch or a chain/CA-trust failure) OpenSSL's verify callback never
    /// runs at all when the CA file itself fails to load -- sawDepth0 stays false,
    /// which is exactly what makes this indistinguishable from a pure transport
    /// failure (a cipher-negotiation failure, a reset mid-handshake) without this
    /// field. verify_mode=system's local-anchor fallback (curlPerformer.cpp) checks this
    /// before its normal sawDepth0/depth0VerificationFailed gate, so an anchor that breaks
    /// after startup (config.c parses it only once) stops the agent with a named reason
    /// instead of being retried forever as if it were a network failure.
    bool caFileLoadFailed {false};
    /// The reply's Content-Encoding couldn't be decoded, or named more than one coding (#38514).
    /// It usually comes back the same on the next attempt, so callers can tell it apart from a
    /// network failure in what they log. On a 2xx, RetrySender still retries it like any transport
    /// failure: a manager short of memory for its encoder answers the retry plain. An error reply
    /// is judged by its status instead (classifyOutcome()).
    bool contentDecodingFailed {false};
    /// The reply was larger than HttpRequestSpec::maxResponseBytes and the transfer was stopped.
    bool sizeLimitExceeded {false};
    /// errno of the write to HttpRequestSpec::responseFilePath that stopped the transfer, or of
    /// closing that file (ENOSPC on a full disk), 0 if none failed.
    int fileWriteError {0};
};

/// Whether this agent gave up on a reply the manager was sending: over the size cap, impossible to
/// write to its file, or still not complete when the timeout ran out. An error reply is judged by its status instead, and without
/// a request sent it was the connection that timed out.
inline bool stoppedByAgent(const HttpResponse& response)
{
    const bool timedOut = response.status == TransportStatus::Timeout && response.requestSent;
    return response.httpCode < 300 && (response.sizeLimitExceeded || response.fileWriteError != 0 || timedOut);
}

/// Name of a TransportStatus, for the printer below and for logs, on the same reasoning as
/// outcomeName(): an ordinal does not carry the reason to the reader.
inline const char* transportStatusName(TransportStatus status)
{
    switch (status)
    {
        case TransportStatus::Ok:
            return "Ok";

        case TransportStatus::Timeout:
            return "Timeout";

        case TransportStatus::ConnectFail:
            return "ConnectFail";

        case TransportStatus::TlsFail:
            return "TlsFail";

        case TransportStatus::Aborted:
            return "Aborted";

        case TransportStatus::OtherError:
            return "OtherError";

        default:
            return "unknown";
    }
}

/**
 * @brief Renders an HttpResponse for gtest, found by argument-dependent lookup.
 *
 * Without it gtest has no way to print this type and falls back to dumping the object's raw
 * bytes. That is worse than unreadable: sizeof(HttpResponse) spans the padding the compiler
 * inserts after `status` to align `httpCode`, those bytes are never written by any constructor,
 * and reading them is a genuine use of uninitialised memory -- which valgrind reports as an
 * error, failing the RTR job.
 *
 * The dump is not confined to a failing assertion either. INSTANTIATE_TEST_SUITE_P records
 * PrintToString(param) for every parameter while registering the suite, so a suite parameterised
 * on HttpResponse trips this during InitGoogleMock(), before a single test runs and however many
 * of them pass.
 *
 * The body is summarised by length rather than printed: it can be as large as the client's
 * 8 KiB cap, and its bytes are never what the reader of a failure message is after.
 */
inline void PrintTo(const HttpResponse& response, std::ostream* os)
{
    *os << "HttpResponse{status=" << transportStatusName(response.status)
        << ", httpCode=" << response.httpCode
        << ", retryAfterSeconds=" << response.retryAfterSeconds
        << ", caGeneration=" << response.caGeneration
        << ", serverDateSeconds=" << static_cast<long long>(response.serverDateSeconds)
        << ", localIp='" << response.localIp << "'"
        << ", body=" << response.body.size() << " byte(s)"
        << ", curlError='" << response.curlError << "'"
        << ", tlsFailureKind=" << static_cast<int>(response.tlsFailure.kind) << "}";
}

#endif // _HC_HTTP_TYPES_HPP
