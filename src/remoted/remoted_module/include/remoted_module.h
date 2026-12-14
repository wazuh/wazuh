/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_MODULE_H
#define _REMOTED_MODULE_H

/*
 * C-ABI bridge for the remoted C++ module.
 *
 * This is the ONLY header shared between remoted's C code and the C++ module.
 * It exposes a POD configuration struct plus start/stop entry points, so the
 * C daemon can launch and configure the C++ worker without ever seeing any C++
 * type. remoted links the module directly (see src/remoted/CMakeLists.txt).
 */

// Define EXPORTED for any platform
#if __GNUC__ >= 4
#define EXPORTED __attribute__((visibility("default")))
#else
#define EXPORTED
#endif

#include <stdbool.h>
#include <stddef.h> // size_t, for the CA export below

#ifdef __cplusplus
extern "C"
{
#endif

#include "commonDefs.h" // full_log_fnc_t

    /**
     * @brief The CA files the module loads when ca_path / ca_certificate_path are left empty.
     *
     * Absolute, under the manager's fixed configuration directory (WAZUH_MANAGER_CONF_DIR in defs.h,
     * Utils::MANAGER_CONF_DIR in C++; httpServerConfig.cpp static_asserts the prefix). Defined here, once,
     * because remoted's TLS preflight (w_remoted_check_tls_files(), src/remoted/src/secure.c) must probe the
     * very files the module opens (httpServerConfig.cpp).
     */
#define REMOTED_MODULE_DEFAULT_CA_PATH "/etc/wazuh-manager/certs/root-ca.pem"
#define REMOTED_MODULE_DEFAULT_CA_CERTIFICATE_PATH "/etc/wazuh-manager/certs/root-ca.pem"

    /**
     * @brief remote.https.verification_mode values.
     *
     * Kept in sync by hand with the config-parser mirror in
     * src/config/include/remote-config.h (REMOTED_HTTPS_VERIFY_*), since the value
     * crosses the C-ABI boundary as a plain int.
     */
    enum
    {
        REMOTED_MODULE_HTTPS_VERIFY_UNSET = -1,
        REMOTED_MODULE_HTTPS_VERIFY_NONE = 0,
        REMOTED_MODULE_HTTPS_VERIFY_CERTIFICATE = 1,
        REMOTED_MODULE_HTTPS_VERIFY_FULL = 2
    };

    /**
     * @brief remote.https.dual_stack values.
     *
     * Only meaningful when the listener binds to an IPv6 address: controls the
     * IPV6_V6ONLY socket option, i.e. whether the same socket also accepts IPv4
     * clients. Kept in sync by hand with the config-parser mirror in
     * src/config/include/remote-config.h (REMOTED_HTTPS_DUAL_STACK_*).
     */
    enum
    {
        REMOTED_MODULE_HTTPS_DUAL_STACK_UNSET = 0, ///< Not configured -> module defaults to IPv6-only. Kept distinct
                                                   ///< from _NO so the "dual_stack only applies to an IPv6
                                                   ///< bind_addr" warning doesn't fire when unconfigured
                                                   ///< (see resolveDualStackMode()/RestinioHttpServer.cpp).
        REMOTED_MODULE_HTTPS_DUAL_STACK_YES = 1,   ///< Force dual-stack on (also accept IPv4).
        REMOTED_MODULE_HTTPS_DUAL_STACK_NO = 2     ///< Force IPv6-only.
    };

    /**
     * @brief remote.https.<endpoint>_rate_limit "not configured" sentinel.
     *
     * Kept in sync by hand with the config-parser mirror in src/config/include/remote-config.h
     * (REMOTED_HTTPS_RATE_LIMIT_UNSET). Negative because 0 is a meaningful value here ("no rate
     * limit"), exactly like REMOTED_MODULE_HTTPS_VERIFY_UNSET vs _NONE.
     */
    enum
    {
        REMOTED_MODULE_RATE_LIMIT_UNSET = -1
    };

    /**
     * @brief Configuration passed from remoted (C) to the C++ module.
     *
     * POD struct with fixed-size buffers so the ABI is stable and it compiles
     * cleanly both as C99 (remoted) and C++17 (the module). The struct is owned
     * by the caller; the module copies whatever it needs during start().
     */
    typedef struct remoted_module_config_t
    {
        int port;                        ///< HTTPS listening port. Regular remote setting (wazuh-manager.conf),
                                         ///< not an internal option. <=0 -> module default.
        bool worker_node;                ///< true if this manager is a cluster worker node.
        char cluster_name[256];          ///< Cluster name.
        char certificate_path[512];      ///< TLS certificate chain (PEM) path (empty -> module default).
        char private_key_path[512];      ///< TLS private key (PEM) path (empty -> module default).
        int io_threads;                  ///< HTTPS I/O threads. <=0 -> module default (see remoted.http_io_threads).
        int http_worker_threads;         ///< HTTPS handler worker-pool size. <=0 -> module default
                                         ///< (see remoted.http_worker_threads).
        long http_max_body_size;         ///< Transport body cap, bytes. Regular remote.https setting
                                         ///< (wazuh-manager.conf), not an internal option. <=0 -> module
                                         ///< default.
        int http_read_timeout;           ///< Seconds to wait for a full request on a connection (also covers
                                         ///< the TLS handshake window). <=0 -> module default
                                         ///< (see remoted.http_read_timeout).
        int http_write_timeout;          ///< Seconds to wait for a response write to complete. <=0 -> module
                                         ///< default (see remoted.http_write_timeout).
        int http_request_timeout;        ///< Seconds a request may take to be handled end-to-end. <=0 ->
                                         ///< module default (see remoted.http_request_timeout).
        int http_max_url_size;           ///< Max URL size, bytes. <=0 -> module default
                                         ///< (see remoted.http_max_url_size).
        int http_max_header_name_size;   ///< Max HTTP header name size, bytes. <=0 -> module default
                                         ///< (see remoted.http_max_header_name_size).
        int http_max_header_value_size;  ///< Max HTTP header value size, bytes. <=0 -> module default
                                         ///< (see remoted.http_max_header_value_size).
        int http_max_header_count;       ///< Max number of HTTP headers per request. <=0 -> module default
                                         ///< (see remoted.http_max_header_count).
        int http_max_pipelined_requests; ///< Max in-flight unanswered requests per connection. <=0 ->
                                         ///< module default (see remoted.http_max_pipelined_requests).
        int http_concurrent_accepts;     ///< Max concurrent in-progress TCP accepts. <=0 -> module
                                         ///< default (see remoted.http_concurrent_accepts).
        int http_buffer_size;            ///< Socket read buffer size, bytes. <=0 -> module default
                                         ///< (see remoted.http_buffer_size).
        int http_stream_chunk_size;      ///< Bytes per chunk when streaming a response body
                                         ///< (POST /download). <=0 -> module default, 64 KiB
                                         ///< (see remoted.http_stream_chunk_size). Larger chunks
                                         ///< trade memory per in-flight transfer for fewer
                                         ///< read/write round trips, which is where the CPU per
                                         ///< byte goes.
        /// Whether `Content-Encoding: zstd` request bodies are accepted
        /// (see remoted.http_content_encoding_enabled). Unlike the int fields here, this and the
        /// next field have no "unset" sentinel: getDefine_Int_default() always resolves the final
        /// 0/1 value (defaulting to enabled) on the C side, so they always carry the real value.
        bool http_content_encoding_enabled;
        /// Whether a response to a client that offers zstd may be compressed
        /// (see remoted.http_response_content_encoding_enabled).
        bool http_response_content_encoding_enabled;
        long long max_inflight_bytes; ///< Max in-flight request payload bytes; 503 over it (<=0 -> module default).
        int max_parallel_connections; ///< HTTPS max simultaneous connections (<=0 -> module default).
        int max_handshakes_per_source; ///< Max connections from one address still in the TLS handshake; one more
                                       ///< is closed at once. remoted.max_handshakes_per_source, 0..65536 (default
                                       ///< 32). Zero is a VALID setting ("no cap"), so this field is only read when
                                       ///< max_handshakes_per_source_set is non-zero; otherwise the module default.
        int max_handshakes_per_source_set; ///< Non-zero when max_handshakes_per_source carries a configured value.
        int max_deferred_requests; ///< Max requests parked awaiting a downstream service; 503 over it (<=0 -> default).
        int max_requests_per_agent; ///< Max requests one authenticated agent may have open; 503 over it (<=0 -> default).
        long long max_inflight_bytes_per_agent; ///< Max decoded-body bytes one agent may hold at once; 503 over it
                                                ///< (<=0 -> half of max_inflight_bytes).

        // Downstream (async UDS client to the engine's event ingress) tunables. <=0 -> module default
        // (see remoted.downstream_*).
        int downstream_connect_timeout;              ///< Seconds to wait for the UDS connect to complete.
        int downstream_write_timeout;                ///< Seconds to wait for the request body write to complete.
        int downstream_response_timeout;             ///< Seconds to wait for the downstream response after the write.
        int downstream_stateful_response_timeout;    ///< Seconds to wait for the /stateful downstream response. A
                                                     ///< dedicated (longer) deadline: inventory sync sessions are
                                                     ///< validated, indexed and flushed WITHIN the request, unlike
                                                     ///< the enqueue-and-answer endpoints the global default serves.
        int downstream_stateful_retry_after;         ///< Retry-After (seconds) of the 503 answered when that deadline
                                                     ///< elapses; 0 = no header, <0 -> module default (20).
        int downstream_io_threads;                   ///< Threads running the downstream client's io_context. <=0 ->
                                                     ///< cpp_get_nproc() (see shared_modules/utils/proc.hpp).
        int downstream_post_process_threads;         ///< Threads running the per-endpoint post-processors. <=0 ->
                                                     ///< cpp_get_nproc().
        long long downstream_max_response_body_size; ///< Cap on a downstream response body, bytes (<=0 -> default).

        // Auth middleware (wazuh-agent+jwt bearer verification) tunables.
        int jwt_max_age;              ///< Max accepted token age, seconds: now - iat <= jwt_max_age + jwt_clock_skew.
                                      ///< remoted.jwt_max_age, 1..43200 (profile ceiling; default 60); <=0 -> module
                                      ///< default. The token's declared lifetime (exp - iat) is a fixed 60 s, NOT
                                      ///< configurable.
        int jwt_clock_skew;           ///< Tolerated agent/manager clock difference, seconds, both directions.
                                      ///< remoted.jwt_clock_skew, 0..43200 (profile ceiling; default 30). Zero is a
                                      ///< VALID setting ("no tolerance"), so this field is only read when
                                      ///< jwt_clock_skew_set is non-zero; otherwise the module default applies.
        int jwt_clock_skew_set;       ///< Non-zero when jwt_clock_skew carries a configured value (remoted always
                                      ///< sets it). A zeroed struct therefore still means "module defaults".
        long long auth_max_body_size; ///< Hard cap on the authenticated request body, bytes (<=0 -> default).
        long long auth_max_decoded_body_size; ///< Hard cap on that body once zstd-decoded, bytes (<=0 -> default).

        int keystore_refresh_interval; ///< Seconds between client.keys change checks (hot-reload).
                                       ///< <=0 -> module default (10 s)
        char bind_address[256];        ///< HTTPS listen address (empty -> module default).
        char global_prefix[256];       ///< URL path prefix every route is registered under
                                       ///< (empty -> "/", endpoints served unprefixed).
        char ca_path[512];             ///< CA bundle (PEM) for client-certificate verification, used when
                                       ///< verification_mode is certificate or full (empty -> module default).
        char ca_certificate_path[512]; ///< CA that signs the listener certificate (PEM), served on GET /cacerts
                                       ///< (empty -> module default).
        char ciphers[256];             ///< TLS 1.3 ciphersuite override (SSL_CTX_set_ciphersuites() naming scheme;
                                       ///< empty -> library default).
        char groups[256];              ///< TLS key exchange groups (SSL_CTX_set1_groups_list() naming scheme;
                                       ///< empty -> library default, or what OPENSSL_CONF sets).
        int verification_mode;         ///< REMOTED_MODULE_HTTPS_VERIFY_* (client-certificate verification).
        int dual_stack;                ///< REMOTED_MODULE_HTTPS_DUAL_STACK_*; only applies to an IPv6 bind address.

        // Rate limits of the UNAUTHENTICATED routes. Regular remote.https settings
        // (wazuh-manager.conf), not internal options: an enrolling agent has no client.keys entry,
        // a trust-bootstrapping one has no anchor yet, and the revocation lists are for anyone
        // checking a certificate, so none of these routes can sit behind the bearer-token gateway
        // that bounds every other one. What they bound is the WORK BEHIND the
        // route (an authd round trip, and on a worker a cluster round trip to the master), not the
        // transport: the in-flight byte budget and max_parallel_connections remain the memory
        // bounds.
        //
        // The bucket is per ENDPOINT, not per caller: one ceiling for the route as a whole, so
        // these are fleet-wide budgets -- a single noisy client can spend the route's whole
        // allowance, and a mass enrollment is paced by the same number. Size them for the fleet.
        //
        // Read only when rate_limit_set is non-zero -- 0 is a VALID setting here ("no limit"),
        // which a zeroed struct could not express, the same problem jwt_clock_skew_set solves.
        // remoted always sets it, so a zeroed struct (or a NULL configuration) still means "module
        // defaults" and never an accidental "unlimited".
        int rate_limit_set;     ///< Non-zero when the two fields below carry configured values.
        int enroll_rate_limit;  ///< POST /enroll sustained requests/second, whole endpoint.
                                ///< REMOTED_MODULE_RATE_LIMIT_UNSET -> module default, 0 -> no limit.
        int cacerts_rate_limit; ///< GET /cacerts sustained requests/second, whole endpoint.
                                ///< GET /crl has its own bucket of this rate.
                                ///< UNSET -> module default, 0 -> no limit.
                                ///< The bucket depth is NOT part of this ABI: the module derives it
                                ///< from the rate, so a short burst is absorbed without giving an
                                ///< operator a second number to reason about.

        // Control endpoint configuration. Defaults apply when <=0 or empty.
        char manager_version[64];        ///< Manager version string.
        bool allow_higher_versions;      ///< Allow agents with version > manager version.
        char limits_json[4096];          ///< Limits JSON (rendered from remote.limits in manager conf).
        int groups_refresh_interval_sec; ///< Group refresh interval in seconds (<=0 -> 1).
        int wdb_request_connections;     ///< Wazuh-DB request connection pool size (<=0 -> 4).
        int wdb_roundtrip_deadline_ms;   ///< Wazuh-DB roundtrip deadline in milliseconds (<=0 -> 5000).
        int wdb_request_deadline_ms;     ///< Wazuh-DB end-to-end request deadline from enqueue, in
                                         ///< milliseconds: queue wait + reconnection + round trip (<=0 -> 5000).
        int wdb_max_queue_size;          ///< Wazuh-DB request queue high-water mark; QueueFull over it (<=0 -> 10000).
        int tm_concurrency;              ///< Task Manager concurrency limit (<=0 -> 4).
        int tm_deadline_ms;              ///< Task Manager per-request deadline in milliseconds (<=0 -> 2000).
        int tm_max_queue_size;      ///< Task Manager request queue high-water mark; QueueFull over it (<=0 -> 10000).
        int keepalive_throttle_sec; ///< Minimum seconds between two wazuh-db keepalive writes for the same agent;
                                    ///< notifies arriving faster are absorbed in memory (<=0 -> 60).

        int vd_scan_read_timeout_sec;  ///< /scan/vd's inline round trip to VD's dispatch queue: read
                                       ///< timeout in seconds (<=0 -> 5).
        int vd_scan_write_timeout_sec; ///< Same round trip, write timeout in seconds (<=0 -> 5).

        // Enrollment (POST /enroll bridging to authd) configuration. Unlike every other group
        // above, the behavioral flags here are NOT sourced from remote.https or a dedicated
        // key of their own: they are copied verbatim from authd's own auth section, so /enroll and
        // legacy port 1515 can never disagree on whether password auth is required or which
        // agent versions are acceptable. Only the operational knobs are remoted-owned internal
        // options.
        bool enrollment_enabled;              ///< !authd's <disabled> && authd's <remote_enrollment>.
                                              ///< Gates only the /enroll response (403 when false) --
                                              ///< the route itself is always registered.
        bool enroll_use_password;             ///< authd's <use_password>: Password mode requires this.
        bool enroll_use_source_ip;            ///< authd's <use_source_ip>: governs /enroll's IP resolution.
        bool enroll_allow_higher_versions;    ///< authd's OWN <agents><allow_higher_versions> --
                                              ///< deliberately NOT the allow_higher_versions field
                                              ///< above, which is a separate, independently
                                              ///< configured remote setting used by /control.
        int enroll_password_refresh_interval; ///< Seconds between /etc/wazuh-manager/authd.pass change checks
                                              ///< (hot-reload poll fallback). <=0 -> module default.
        int authd_connect_timeout;            ///< Seconds to wait for the authd local-socket connect. <=0 -> default.
        int authd_response_timeout;           ///< Seconds to wait for authd's reply to an enrollment request.
                                              ///< <=0 -> module default, which is worker-aware (longer on a
                                              ///< cluster worker, to outlast authd's own internal
                                              ///< worker-to-master retry budget).
        int authd_max_queue_size;             ///< AuthdClient request queue high-water mark; QueueFull over it
                                              ///< (<=0 -> default).
        int authd_worker_threads;             ///< Number of concurrent connect-per-request workers bridging to
                                              ///< authd's local socket. <=0 -> default. authd's own accept loop
                                              ///< is single-threaded, so this does not raise authd's processing
                                              ///< rate -- it overlaps remoted's own connect+send latency with
                                              ///< authd's turnaround so authd is never left idle waiting on
                                              ///< remoted for the next request.
    } remoted_module_config_t;

    /**
     * @brief Start the C++ module: brings up the HTTPS transport synchronously
     *        and, only on success, launches the worker thread that owns its
     *        lifecycle.
     *
     * @param callbackLog   Logging callback (remoted passes mtLoggingFunctionsWrapper).
     * @param configuration Module configuration (may be NULL -> defaults are used).
     */
    EXPORTED void remoted_module_start(full_log_fnc_t callbackLog, const remoted_module_config_t* configuration);

    /**
     * @brief Stop the C++ module. Signals the worker thread and joins it.
     *        Safe to call even if the module was never started.
     */
    EXPORTED void remoted_module_stop(void);

    /**
     * @brief Whether the certificate the HTTPS listener serves CHAINS to `remote.https.ca_certificate`.
     *
     * The same judgement `GET /cacerts` makes before handing that CA to a v5.0.0+ agent, read off
     * the same periodically-refreshed snapshot rather than recomputed -- so a rotated CA is seen
     * here too, and the two paths can never disagree about the same file.
     *
     * Exists for remoted's legacy task poller, which sends the CA to a pre-v5.0.0 agent over the
     * WPK transfer channel during an upgrade: an agent that pins an anchor which cannot chain to
     * this listener fails every handshake afterwards, which is worse than having no anchor at all.
     *
     * @return 1 the served certificate chains to a CA of that file, 0 it explicitly does not (a CA
     *         that merely signs it does not count -- the chain, its validity windows and the CA
     *         bits are all validated, issue #39319 C33), -1 unknown (the
     *         listener is down, no evaluation has run yet, or the CA file was unreadable at the
     *         last one).
     *
     * @note -1 means PROCEED, not refuse -- matching the /cacerts route, which serves on unknown
     *       and refuses only on an explicit 0. Refusing on unknown would turn one transient read
     *       failure into a fleet-wide loss of the trust bootstrap.
     */
    EXPORTED int remoted_module_tls_ca_matches_leaf(void);

    /**
     * @brief Write the ONE certificate of `remote.https.ca_certificate` that the certificate the
     *        HTTPS listener serves CHAINS to, re-serialised, into @p buffer.
     *
     * Exists for remoted's legacy task poller, which drops this file on a pre-v5.0.0 agent as
     * `etc/certs/root-ca.pem` ahead of the WPK upgrade. That agent's installer
     * (src/init/pkg_installer.sh) REFUSES a drop-in carrying more than one
     * `-----BEGIN CERTIFICATE-----`, so during the overlap of a CA rotation -- when the bundle
     * legitimately holds two, plus the tool's `##` publication block -- handing over the file as it
     * is on disk would leave every upgrading agent with no anchor at all. What comes out of here is
     * therefore a single certificate, written back out by this process from the parsed X.509 object:
     * the first one of the bundle the served leaf builds a valid chain to -- not merely one whose
     * signature is on it -- with no block and nothing else around it (issue #39319, C33).
     *
     * Read off the same snapshot `GET /cacerts` answers from, so a rotation is seen here too and
     * the two paths can never hand out certificates from different reads of the same file.
     *
     * @param buffer Destination. NOT NUL-terminated on return: the return value is the length.
     * @param capacity Bytes available at @p buffer.
     * @return Bytes written (> 0); 0 when the served certificate chains to no certificate of the
     *         bundle (or the one it chains to is not an anchor the agent's installer keeps), when
     *         there is no servable bundle, or when the listener is down; -1 when @p capacity is too
     *         small for the certificate, or on an internal error. Nothing is written unless the
     *         return value is positive.
     *
     * @note Unlike remoted_module_tls_ca_matches_leaf(), there is no "unknown that means proceed"
     *       here: anything other than a positive length is "nothing to deliver", and the caller
     *       continues the upgrade without a CA rather than shipping bytes it could not produce.
     */
    EXPORTED int remoted_module_tls_leaf_signer_pem(char* buffer, size_t capacity);

    /**
     * @brief Load the HTTPS listener's TLS material the way remoted_module_start() would, without
     *        starting anything: the certificate and private key (and that they match), and the CA
     *        that verifies agent client certificates when `remote.https.verification_mode` loads it.
     *
     * For remoted's configuration test (`-t`, run by `wazuh-manager-control check` and before every
     * start): a file that exists but does not hold what the listener loads -- a private key given as
     * the CA, a text file -- is refused there instead of leaving remoted down after a restart.
     *
     * @param configuration Module configuration, as remoted builds it for the start (NULL -> defaults).
     * @param error Receives a NUL-terminated reason on failure (truncated to @p capacity); may be NULL.
     * @param capacity Bytes available at @p error.
     * @return 0 when everything loads, -1 otherwise.
     */
    EXPORTED int remoted_module_validate_tls(const remoted_module_config_t* configuration, char* error, size_t capacity);

    /**
     * @brief Initialise the OpenSSL the HTTPS listener uses, loading its configuration file (OPENSSL_CONF, or the
     *        library's default file) now.
     *
     * OpenSSL reads that file once, when the process first uses it. remoted calls this before it drops to the
     * service account, so the file only has to be readable by root, as for the other components; left to the
     * listener's start, the file would be read as the service account and silently skipped when that account
     * cannot read it. Called from inside the module so that it initialises the same OpenSSL the listener's
     * contexts are built with. Idempotent; a missing file is not an error (the library defaults apply).
     *
     * @return 0 on success, -1 when OpenSSL could not be initialised.
     */
    EXPORTED int remoted_module_init_tls_library(void);

#ifdef __cplusplus
}
#endif

// Function-pointer typedefs, useful if the module is ever loaded via dlopen/dlsym.
typedef void (*remoted_module_start_func)(full_log_fnc_t callbackLog, const remoted_module_config_t* configuration);
typedef void (*remoted_module_stop_func)(void);
typedef int (*remoted_module_tls_ca_matches_leaf_func)(void);
typedef int (*remoted_module_tls_leaf_signer_pem_func)(char* buffer, size_t capacity);
typedef int (*remoted_module_validate_tls_func)(const remoted_module_config_t* configuration, char* error, size_t capacity);

#endif // _REMOTED_MODULE_H
