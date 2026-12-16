/*
 * Wazuh manager certs tool - reading the CRL file, and its sections of `inspect` and `check`
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "crlFile.hpp"

#include "atomicWrite.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509.h>

#include <fcntl.h>
#include <sys/stat.h>

#include <cerrno>
#include <cstddef>
#include <ctime>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <utility>

namespace manager_certs
{
    namespace
    {
        using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

        CrlFileRead unusable(std::string reason)
        {
            CrlFileRead result;
            result.state = CrlFileRead::State::unusable;
            result.reason = std::move(reason);
            return result;
        }

        std::string lowerHex(const std::string& bytes)
        {
            static constexpr char kDigits[] = "0123456789abcdef";
            std::string hex;
            hex.reserve(bytes.size() * 2);
            for (const unsigned char byte : bytes)
            {
                hex.push_back(kDigits[byte >> 4]);
                hex.push_back(kDigits[byte & 0x0F]);
            }
            return hex;
        }

        /// An ASN.1 time of a CRL in fsio::formatUtc()'s shape, the one `inspect` prints certificate
        /// dates in; "none" when the CRL has no such field (nextUpdate is optional in RFC 5280),
        /// "unknown" when it does not convert.
        std::string formatAsn1Utc(const ASN1_TIME* time)
        {
            if (time == nullptr)
            {
                return "none";
            }
            struct tm parts {};
            if (ASN1_TIME_to_tm(time, &parts) != 1)
            {
                ERR_clear_error();
                return "unknown";
            }
            return fsio::formatUtc(timegm(&parts));
        }

    } // namespace

    CrlFileRead readCrlFile(int directoryFd, const std::string& name)
    {
        // Only root writes this file, always atomically; one owned by anybody else was put there
        // by somebody else, and its revocations are not ones this tool may take as its own.
        const fsio::OpenedFile opened = fsio::openRegular(directoryFd, name, true);
        if (opened.fd.get() < 0 && opened.error == ENOENT)
        {
            return CrlFileRead {};
        }
        if (!opened.reason.empty())
        {
            return unusable(opened.reason);
        }
        const struct stat& attributes = opened.attributes;
        CappedRead read = readAtMost(opened.fd.get(), ca_bundle::kMaxCrlBytes);
        if (read.error != 0)
        {
            return unusable(fsio::errnoText(read.error));
        }
        if (read.tooLarge)
        {
            return unusable("larger than " + std::to_string(ca_bundle::kMaxCrlBytes) + " bytes");
        }
        ca_bundle::ParsedCrlFile parsed = ca_bundle::parseCrlFile(read.bytes);
        ERR_clear_error();
        if (!parsed.wellFormed)
        {
            return unusable("not a canonical CRL file");
        }

        CrlFileRead result;
        result.state = CrlFileRead::State::read;
        result.image.device = attributes.st_dev;
        result.image.inode = attributes.st_ino;
        result.image.sha256 = bytesSha256(read.bytes);
        result.image.owner = attributes.st_uid;
        result.image.group = attributes.st_gid;
        result.image.mode = attributes.st_mode & 07777;
        result.bytes = std::move(read.bytes);
        result.file = std::move(parsed);
        return result;
    }

    CrlFileRead readCrlFile(const std::filesystem::path& path)
    {
        return readCrlFile(AT_FDCWD, path.string());
    }

    std::string crlIssuerText(const X509_CRL* crl)
    {
        const X509_NAME* name = crl != nullptr ? X509_CRL_get_issuer(crl) : nullptr;
        BioPtr bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (name == nullptr || !bio || X509_NAME_print_ex(bio.get(), name, 0, XN_FLAG_ONELINE) < 0)
        {
            ERR_clear_error();
            return "unknown issuer";
        }
        char* data = nullptr;
        const long length = BIO_get_mem_data(bio.get(), &data);
        if (length <= 0 || data == nullptr)
        {
            ERR_clear_error();
            return "unknown issuer";
        }
        return std::string {data, static_cast<std::size_t>(length)};
    }

    std::string crlNamed(const X509_CRL* crl)
    {
        return crlIssuerText(crl) + " (keyid " + crlKeyIdHex(crl) + ")";
    }

    std::string droppedCrlWarning(const X509_CRL* crl)
    {
        return "dropped the CRL of " + crlNamed(crl) + ": its CA is no longer in the CA bundle";
    }

    std::string crlKeyIdHex(const X509_CRL* crl)
    {
        const std::optional<ca_bundle::IssuerId> issuer = ca_bundle::issuerIdOf(crl);
        return issuer ? lowerHex(issuer->keyId) : std::string {};
    }

    BundleNow readBundleNow(int directoryFd, const std::string& name)
    {
        BundleNow now;
        const fsio::OpenedFile opened = fsio::openRegular(directoryFd, name, false);
        if (!opened.reason.empty())
        {
            now.failure = opened.reason;
            now.failedBeforeReading = true;
            return now;
        }
        now.group = opened.attributes.st_gid;

        CappedRead read = readAtMost(opened.fd.get(), fsio::kMaxPemBytes);
        if (read.error != 0)
        {
            now.failure = fsio::errnoText(read.error);
            return now;
        }
        if (read.tooLarge)
        {
            now.failure = "larger than the 1 MiB cap";
            return now;
        }
        now.parsed = ca_bundle::parseBundle(read.bytes);
        ERR_clear_error();
        if (!now.parsed.wellFormed)
        {
            now.failure = "not well formed";
            return now;
        }
        if (now.parsed.certificates.empty())
        {
            now.failure = "it holds no certificate";
            return now;
        }
        now.bytes = std::move(read.bytes);
        return now;
    }

    bool isLive(const X509_CRL* crl, const ca_bundle::ParsedBundle& bundle)
    {
        bool live = false;
        for (std::size_t i = 0; !live && i < bundle.certificates.size(); ++i)
        {
            live = ca_bundle::crlSignedBy(crl, bundle.certificates[i].get());
        }
        ERR_clear_error();
        return live;
    }

    void runInspectCrl(const std::filesystem::path& crlPath, std::ostream& out, std::ostream& err)
    {
        const CrlFileRead read = readCrlFile(crlPath);
        if (read.state == CrlFileRead::State::absent)
        {
            // No CRL file is the state of every node that never revoked: inspect stays exactly
            // what it was without one.
            return;
        }
        if (read.state == CrlFileRead::State::unusable)
        {
            err << "wazuh-manager-certs: inspect: warning: " << crlPath.string() << " cannot be read as a CRL file ("
                << read.reason << ")\n";
            return;
        }

        for (const auto& crl : read.file.crls)
        {
            out << '\n';
            out << "crl issuer: " << crlIssuerText(crl.get()) << '\n';
            out << "crl keyid: " << crlKeyIdHex(crl.get()) << '\n';
            const std::optional<std::int64_t> number = ca_bundle::crlNumberOf(crl.get());
            out << "crl number: " << (number ? std::to_string(*number) : std::string {"none"}) << '\n';
            out << "crl thisUpdate: " << formatAsn1Utc(X509_CRL_get0_lastUpdate(crl.get())) << '\n';
            out << "crl nextUpdate: " << formatAsn1Utc(X509_CRL_get0_nextUpdate(crl.get())) << '\n';
            for (const std::string& serial : ca_bundle::revokedSerialsOf(crl.get()))
            {
                out << "crl revoked serial: " << serial << '\n';
            }
        }
        // The fingerprint of the whole set, the one remoted announces: a per-CRL one has no
        // definition anybody else computes.
        out << '\n';
        out << "crl digest: " << ca_bundle::crlContentSha256(read.file.crls) << '\n';
        ERR_clear_error();
    }

    void runCheckCrl(const std::filesystem::path& crlPath, const ca_bundle::ParsedBundle& bundle, std::ostream& err)
    {
        const CrlFileRead read = readCrlFile(crlPath);
        if (read.state == CrlFileRead::State::absent)
        {
            return;
        }
        const std::string prefix = "wazuh-manager-certs: check: warning: ";
        if (read.state == CrlFileRead::State::unusable)
        {
            err << prefix << crlPath.string() << " cannot be read as a CRL file (" << read.reason << ")\n";
            return;
        }

        for (const auto& crl : read.file.crls)
        {
            // The issuer is told apart by name AND key, as remoted does: a CA with the same subject
            // and another key is a different issuer, and its CRL is not this one's.
            const std::optional<ca_bundle::IssuerId> issuer = ca_bundle::issuerIdOf(crl.get());
            bool issuerInBundle = false;
            bool verifies = false;
            for (const auto& certificate : bundle.certificates)
            {
                if (!issuer || ca_bundle::issuerIdOf(certificate.get()) != *issuer)
                {
                    continue;
                }
                issuerInBundle = true;
                if (ca_bundle::crlSignedBy(crl.get(), certificate.get()))
                {
                    verifies = true;
                    break;
                }
            }
            // A failed verification is an answer here, not an error of this command.
            ERR_clear_error();

            if (!issuerInBundle)
            {
                err << prefix << "the issuer of the CRL of " << crlNamed(crl.get())
                    << " is not in the CA bundle; remoted will not serve it\n";
            }
            else if (!verifies)
            {
                err << prefix << "the signature of the CRL of " << crlNamed(crl.get())
                    << " does not verify; remoted will not serve it\n";
            }
        }
    }

} // namespace manager_certs
