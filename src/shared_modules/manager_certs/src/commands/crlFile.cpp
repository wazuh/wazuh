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
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <fcntl.h>
#include <sys/stat.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <initializer_list>
#include <limits>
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

        /// The name of @p extension as OBJ_obj2txt() gives it: the long name of a known one, the
        /// dotted OID of any other.
        std::string extensionName(X509_EXTENSION* extension)
        {
            char name[128] = {};
            OBJ_obj2txt(name, sizeof(name), X509_EXTENSION_get_object(extension), 0);
            ERR_clear_error();
            return name;
        }

        /// Whether @p extension says something this tool does not model: any critical extension,
        /// and those of delta, partitioned and indirect CRLs (@p refusedNids) even when a
        /// non-conforming CA leaves them non-critical.
        bool unsupported(X509_EXTENSION* extension, std::initializer_list<int> refusedNids)
        {
            if (X509_EXTENSION_get_critical(extension) != 0)
            {
                return true;
            }
            const int nid = OBJ_obj2nid(X509_EXTENSION_get_object(extension));
            return std::find(refusedNids.begin(), refusedNids.end(), nid) != refusedNids.end();
        }

        /// The first extension of @p crl, or of one of its entries, that unsupported() refuses;
        /// empty when there is none.
        std::string unsupportedExtensionOf(const X509_CRL* crl)
        {
            for (int i = 0; i < X509_CRL_get_ext_count(crl); ++i)
            {
                X509_EXTENSION* extension = X509_CRL_get_ext(crl, i);
                if (unsupported(extension, {NID_issuing_distribution_point, NID_delta_crl}))
                {
                    return extensionName(extension);
                }
            }
            const STACK_OF(X509_REVOKED)* entries = X509_CRL_get_REVOKED(const_cast<X509_CRL*>(crl));
            for (int i = 0; i < sk_X509_REVOKED_num(entries); ++i)
            {
                const X509_REVOKED* entry = sk_X509_REVOKED_value(entries, i);
                for (int j = 0; j < X509_REVOKED_get_ext_count(entry); ++j)
                {
                    X509_EXTENSION* extension = X509_REVOKED_get_ext(entry, j);
                    if (unsupported(extension, {NID_certificate_issuer}))
                    {
                        return extensionName(extension);
                    }
                }
            }
            return {};
        }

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

    bool listsANegativeSerial(const X509_CRL* crl)
    {
        const STACK_OF(X509_REVOKED)* entries = X509_CRL_get_REVOKED(const_cast<X509_CRL*>(crl));
        for (int i = 0; i < sk_X509_REVOKED_num(entries); ++i)
        {
            const ASN1_INTEGER* serial = X509_REVOKED_get0_serialNumber(sk_X509_REVOKED_value(entries, i));
            if (serial == nullptr || (ASN1_STRING_type(serial) & V_ASN1_NEG) != 0)
            {
                return true;
            }
        }
        return false;
    }

    std::string crlProfileRefusal(const X509_CRL* crl)
    {
        std::string refusal;
        const std::optional<std::int64_t> number = ca_bundle::crlNumberOf(crl);
        if (!ca_bundle::issuerIdOf(crl))
        {
            refusal = "has no authority key identifier (a version 1 CRL has none); issue it with "
                      "authorityKeyIdentifier and crlNumber";
        }
        else if (!number)
        {
            refusal = "has no usable CRL number (absent, negative or larger than 63 bits)";
        }
        else if (*number == std::numeric_limits<std::int64_t>::max())
        {
            // revoke numbers its CRL above the stored one: this one would leave it nowhere to go.
            refusal = "has the largest CRL number there is; revoke could never write a later one";
        }
        else if (listsANegativeSerial(crl))
        {
            refusal = "lists a negative serial number";
        }
        else if (const std::string extension = unsupportedExtensionOf(crl); !extension.empty())
        {
            refusal = "carries the extension " + extension +
                      "; critical extensions and delta, partitioned and indirect CRLs are not supported";
        }
        ERR_clear_error();
        return refusal;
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
                // A negative serial has no hex form; an empty line would hide that it is there.
                out << "crl revoked serial: " << (serial.empty() ? std::string {"(negative)"} : serial) << '\n';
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

            // What the merge refuses: remoted still serves such a CRL, and every worker's
            // --from-master then refuses the whole answer.
            const std::string refusal = crlProfileRefusal(crl.get());
            if (!refusal.empty())
            {
                err << prefix << "the CRL of " << crlNamed(crl.get()) << ' ' << refusal
                    << "; --from-master and import-crl will not merge it\n";
            }
        }
    }

} // namespace manager_certs
