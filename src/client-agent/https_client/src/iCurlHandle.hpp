/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _HC_I_CURL_HANDLE_HPP
#define _HC_I_CURL_HANDLE_HPP

#include "httpTypes.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <functional>
#include <memory>
#include <string>

class ContentCodingGuard;

/// Abstract option ids, deliberately curl-agnostic (the http-request
/// IRequestImplementator idiom). The concrete adapter maps them to CURLOPT_*.
enum class CurlOption
{
    Url,
    Post,           ///< long 1
    PostFields,     ///< ptr to the in-memory body
    PostFieldSize,  ///< long body length
    Get,            ///< long 1: CURLOPT_HTTPGET. Also clears any prior POST state, but
    ///< that's moot -- every handle is built fresh per request (CurlHandleFactory).
    TimeoutMs,      ///< long per-request timeout
    VerifyPeer,     ///< long 0/1
    VerifyHost,     ///< long 0/2
    CaInfo,         ///< string CA file path
    SslCert,        ///< string client certificate path
    SslKey,         ///< string client key path
    SslVersion,     ///< long, the minimum TLS version to negotiate
    SslCiphers,     ///< string TLS 1.3 ciphersuite list
    SslOptions,     ///< long, the TLS behaviour bitmask
    FollowLocation, ///< long, always 0 (H4: no redirects)
    NoSignal,       ///< long, always 1 (H6)
    /// long, always 1: never deliver a forward-proxy's CONNECT-tunnel
    /// response headers to the header callback. Without this, a proxy's own
    /// Date could be captured as if it were the manager's (headerTrampoline
    /// in curlHandle.cpp does not distinguish which hop a header block came
    /// from), undermining the clock-skew correction's premise of trusting
    /// only whoever completed the TLS handshake to the manager.
    SuppressConnectHeaders,
    AcceptEncoding, ///< string, offered codings; libcurl then decodes the reply body
    HttpVersion     ///< long, always HTTP_VERSION_1_1
};

/// Value for CurlOption::SslVersion: refuse to negotiate below TLS 1.3.
///
/// Numerically libcurl's CURL_SSLVERSION_TLSv1_3, repeated here so this header
/// stays curl-agnostic like the ids above. curlHandle.cpp static_asserts the two
/// against each other, so the literal cannot drift from what curl expects.
inline constexpr long TLS_MIN_VERSION_1_3 {7};

/// Value for CurlOption::HttpVersion: HTTP/1.1 only, whatever protocols curl was built with.
///
/// Numerically libcurl's CURL_HTTP_VERSION_1_1, static_asserted in curlHandle.cpp
/// like the TLS version below.
inline constexpr long HTTP_VERSION_1_1 {2};

/// Value for CurlOption::SslOptions: trust the platform's own certificate store.
///
/// Numerically libcurl's CURLSSLOPT_NATIVE_CA, static_asserted in curlHandle.cpp
/// like the version above.
inline constexpr long TLS_NATIVE_CA_STORE {1L << 4};

/// Output slots for captureResponseHeaders(): libcurl allows only one
/// HEADERFUNCTION/HEADERDATA pair per handle, so both captured headers live
/// behind one struct instead of two separate parameters.
struct HeaderCapture
{
    long* retryAfter {nullptr};
    std::time_t* serverDate {nullptr};
    /// Wazuh-CA-Generation on a GET /cacerts: the publication the answering node vouches for.
    /// Left at 0 when the header is absent, which is what a manager predating #39321 sends and
    /// is never adopted either way.
    std::int64_t* caGeneration {nullptr};
    /// When set, every header line goes through it, and a reply it refuses is aborted before any
    /// of the body arrives (#38514). Left unset when nothing was offered.
    ContentCodingGuard* contentCoding {nullptr};
};

/**
 * @brief One HTTP transfer, at the option level.
 *
 * The low seam of the transport: CurlPerformer's spec-to-options mapping is
 * unit-tested by asserting calls on a mock of this interface; the concrete
 * CurlHandle (the only file including <curl/curl.h>) is exercised by the
 * component test. Response-body/Retry-After capture, file streaming and the
 * abort wiring are semantic methods so the C trampolines stay inside the
 * adapter.
 */
class ICurlHandle
{
    public:
        virtual ~ICurlHandle() = default;

        virtual bool setOptionLong(CurlOption option, long value) = 0;
        virtual bool setOptionString(CurlOption option, const std::string& value) = 0;
        virtual bool setOptionPtr(CurlOption option, const void* value) = 0;
        virtual void appendHeader(const std::string& header) = 0;

        /// Sets X509_V_FLAG_PARTIAL_CHAIN so a self-signed CaInfo root echoed back
        /// in the peer's own chain verifies instead of failing with
        /// X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN. Trusts nothing beyond CaInfo.
        /// @return false if the underlying option was rejected by libcurl.
        virtual bool trustSelfSignedRoot() = 0;

        /// @return false if the underlying option(s) were rejected by libcurl;
        ///         the caller must not proceed to perform() in that case, since
        ///         the requested behavior (e.g. capturing the response) would
        ///         silently not be in effect.
        virtual bool captureResponseBody(std::string* output, uint64_t maxBytes) = 0;
        virtual bool captureResponseToFile(std::FILE* file, uint64_t maxBytes) = 0;

        /// Installs the one HEADERFUNCTION/HEADERDATA pair libcurl allows per
        /// handle: capture.retryAfter receives the parsed Retry-After header
        /// (0 = absent), capture.serverDate receives the parsed Date header
        /// (0 = absent/unparsed) -- the manager's own transport stamps Date
        /// on every response it builds, including every 401, which is what
        /// lets the agent detect and correct clock skew instead of assuming
        /// a 401 always means a dead credential.
        /// @return false if the underlying option(s) were rejected by libcurl;
        ///         the caller must not proceed to perform() in that case.
        virtual bool captureResponseHeaders(HeaderCapture capture) = 0;

        virtual bool streamBodyFromFile(std::FILE* file, uint64_t size) = 0;
        virtual bool wireAbort(const std::atomic<bool>* abortFlag) = 0;

        virtual TransportStatus perform() = 0;
        virtual long responseCode() = 0;
        virtual std::string localIp() = 0; ///< CURLINFO_LOCAL_IP after perform().
        /// True when the last perform() sent the request on an established connection
        /// (CURLINFO_REQUEST_SIZE > 0), so the manager may have acted on it.
        virtual bool requestSent() = 0;
        /// libcurl's own reason for the last perform(), empty when it succeeded.
        /// The error class plus, when libcurl supplied one, the TLS/OpenSSL detail
        /// behind it -- the part TransportStatus cannot carry.
        virtual std::string curlError() = 0;

        /// The classified cause behind the last perform(), when it failed with
        /// TransportStatus::TlsFail and the OpenSSL verify callback identified it as a
        /// hostname mismatch or a certificate-date problem (see tlsCertDiagnostics.hpp).
        /// Default-constructed (kind == None) after a success, after any other failure,
        /// and after an ordinary chain/CA-trust TlsFail, which stays generic.
        virtual TlsFailureDetail tlsFailureDetail() = 0;

        /// Whether the last perform() failed because libcurl could not LOAD the CA file
        /// set via CurlOption::CaInfo (CURLE_SSL_CACERT_BADFILE) -- missing, unreadable,
        /// or not a certificate it can parse -- as opposed to loading it fine and then
        /// failing to verify the peer against it. False after a success and after any
        /// other failure. See HttpResponse::caFileLoadFailed (httpTypes.hpp) for why this
        /// is kept separate from tlsFailureDetail().
        virtual bool caFileLoadFailed() = 0;

        /// Whether the last perform() failed because libcurl couldn't decode the reply's
        /// Content-Encoding (CURLE_BAD_CONTENT_ENCODING): a corrupt frame, or a coding it wasn't
        /// built with. False after a success and after any other failure.
        virtual bool contentDecodingFailed() = 0;

        /// Whether the last perform() stopped at the response cap (CURLE_FILESIZE_EXCEEDED).
        virtual bool sizeLimitExceeded() = 0;

        /// errno of the write to the response file that stopped the last perform(), 0 if none did.
        virtual int fileWriteError() = 0;

        /// Whether the libcurl behind this handle was built to decode `coding` ("zstd", "br", "gzip"
        /// or "deflate"). curl sends an Accept-Encoding offer for any coding, then fails every
        /// reply in one it can't decode.
        virtual bool decodes(const std::string& coding) = 0;
};

using CurlHandleFactory = std::function<std::unique_ptr<ICurlHandle>()>;

#endif // _HC_I_CURL_HANDLE_HPP
