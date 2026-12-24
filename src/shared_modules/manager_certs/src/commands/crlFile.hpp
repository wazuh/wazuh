/*
 * Wazuh manager certs tool - reading the CRL file
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _MANAGER_CERTS_CRL_FILE_HPP
#define _MANAGER_CERTS_CRL_FILE_HPP

/**
 * @file crlFile.hpp
 * @brief The one way `crl.pem` is read: by `revoke` and `--from-master` before they write it, and
 *        by `inspect`/`check` to report on it; plus the re-read of the CA bundle both writers prune by.
 *
 * All four must agree on what a usable CRL file is -- `inspect` must never present as fine a file
 * that `revoke` or `--from-master` would refuse to overwrite -- so the read lives here once: opened
 * O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC (a symlink is refused, a FIFO planted at the name never
 * blocks), a regular file owned by root, at most ca_bundle::kMaxCrlBytes, and canonical
 * (ca_bundle::parseCrlFile()). Each command words the refusal in its own message.
 */

#include "manager_certs/commands.hpp" // DestinationImage

#include <ca_bundle/ca_bundle.hpp>

#include <sys/types.h>

#include <filesystem>
#include <string>

namespace manager_certs
{
    /// What readCrlFile() found.
    struct CrlFileRead
    {
        enum class State
        {
            absent,   ///< ENOENT: there is no CRL file, which is not an error.
            unusable, ///< Present but not usable; `reason` says why.
            read      ///< Read whole and canonical.
        };

        State state {State::absent};
        std::string reason;            ///< Operator-facing cause, only for `unusable`.
        std::string bytes;             ///< The file's bytes, only for `read`.
        ca_bundle::ParsedCrlFile file; ///< parseCrlFile(bytes), only for `read`; always well formed.
        /// The file as read, for writeCrlFile()'s REPLACE re-check. `sha256` is empty if the digest
        /// itself failed: a caller that is about to replace the file must refuse then.
        DestinationImage image {};
    };

    /**
     * @brief Reads the CRL file @p name inside @p directoryFd (AT_FDCWD resolves a path).
     *
     * Never follows a symlink at @p name, never blocks, never reads past kMaxCrlBytes. The OpenSSL
     * error queue is left empty.
     */
    CrlFileRead readCrlFile(int directoryFd, const std::string& name);

    /// readCrlFile() of a whole path, for `inspect` and `check`.
    CrlFileRead readCrlFile(const std::filesystem::path& path);

    /// The issuer DN of @p crl on one line (X509_NAME_print_ex, XN_FLAG_ONELINE), the form every
    /// CRL message of this tool names an issuer in.
    std::string crlIssuerText(const X509_CRL* crl);

    /// "<issuer> (keyid <hex>)": how every CRL message of this tool names a CRL.
    std::string crlNamed(const X509_CRL* crl);

    /// The warning for a CRL left out of `crl.pem` because its CA is no longer in the bundle.
    std::string droppedCrlWarning(const X509_CRL* crl);

    /// Lower-case hex of the key identifier of @p crl's Authority Key Identifier; empty without one.
    std::string crlKeyIdHex(const X509_CRL* crl);

    /// What readBundleNow() found: the CA bundle as it is now, under the bundle lock.
    struct BundleNow
    {
        std::string bytes;              ///< The whole file, only when `failure` is empty.
        ca_bundle::ParsedBundle parsed; ///< parseBundle(bytes); well formed and not empty when `failure` is empty.
        gid_t group {0};                ///< The bundle's group; set once it was opened as a regular file.
        std::string failure;            ///< Non-empty: why it cannot be used.
        /// The failure came before anything was read (the open, fstat() or the file type), so
        /// `group` is not known either.
        bool failedBeforeReading {false};
    };

    /**
     * @brief Re-reads the CA bundle @p name inside @p directoryFd, with the same 1 MiB cap every
     *        other read of it has.
     *
     * The writers of `crl.pem` call it under the bundle lock: the CA set they prune by has to be the
     * one this node serves now, not one read before the lock. Never follows a symlink, never
     * blocks; the OpenSSL error queue is left empty.
     */
    BundleNow readBundleNow(int directoryFd, const std::string& name);

    /// Whether some CA of @p bundle issued @p crl (name, key and signature): a CRL remoted would
    /// serve. The OpenSSL errors the failed verifications queue are answers, not failures, and
    /// are cleared.
    bool isLive(const X509_CRL* crl, const ca_bundle::ParsedBundle& bundle);

    /// Whether some entry of @p crl has a negative serial number: ca_bundle::serialHexOf() gives
    /// every one of them the same empty string, so a comparison of serial sets takes two CRLs
    /// that revoke different negative serials for the same set.
    bool listsANegativeSerial(const X509_CRL* crl);

    /**
     * @brief Why @p crl is not one the merge of `crl.pem` may take from outside this node.
     *
     * Refused: no AKI key identifier; no usable CRL number, or the largest one (`revoke` numbers its
     * CRL above the stored one); a negative serial; any critical extension; and the extensions of
     * delta, partitioned and indirect CRLs even when they are not marked critical.
     *
     * @return The refusal, worded to follow the CRL's name ("has no ..."); empty when there is
     *         none. The OpenSSL error queue is left empty.
     */
    std::string crlProfileRefusal(const X509_CRL* crl);

} // namespace manager_certs

#endif // _MANAGER_CERTS_CRL_FILE_HPP
