/*
 * Wazuh remoted module (C++ worker bridge) - shared test CRL builders
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_MODULE_TEST_CRLS_HPP
#define _REMOTED_MODULE_TEST_CRLS_HPP

// In-memory CRL builders and the file helpers every `crl.pem` test needs.
//
// Provenance: asn1IntegerOfDecimal(), makeCrl(), pemOfCrl() and withSubjectKeyId() are a bounded
// COPY of src/shared_modules/ca_bundle/test/testPki.hpp (a module never includes another module's
// test headers). The CAs are built on testCertificates.hpp's makeTestKey()/makeCertificate().
//
// Rules the tests rely on:
//   - `crl.pem` is only ever written with ca_bundle::serializeCrls() and replaced through a
//     sibling temporary and rename(2), the way `wazuh-manager-certs` writes it. Deliberately broken
//     contents go through the same rename.
//   - Digests are recomputed HERE, independently of ca_bundle::crlContentSha256(): the DER of
//     every block of a PEM body (i2d_X509_CRL), sorted byte-wise, concatenated with no separator,
//     SHA-256 in lower-case hex.

#include "ca_bundle/ca_bundle.hpp"
#include "testCertificates.hpp"

#include <gtest/gtest.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace remoted::test::crls
{
    using ca_bundle::X509CrlPtr;

    /// An ASN.1 INTEGER from a decimal string, which may be negative or wider than 64 bits.
    inline std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)> asn1IntegerOfDecimal(const std::string& decimal)
    {
        BIGNUM* raw = nullptr;
        if (BN_dec2bn(&raw, decimal.c_str()) != static_cast<int>(decimal.size()))
        {
            BN_free(raw);
            throw std::runtime_error("Failed to parse a test decimal integer: " + decimal);
        }
        std::unique_ptr<BIGNUM, decltype(&BN_free)> bignum {raw, &BN_free};

        std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)> integer {BN_to_ASN1_INTEGER(bignum.get(), nullptr),
                                                                             &ASN1_INTEGER_free};
        if (!integer)
        {
            throw std::runtime_error("Failed to convert a test decimal integer to ASN.1: " + decimal);
        }
        return integer;
    }

    /**
     * @brief Builds a v2 CRL in memory: issuer name CN @p issuerName, thisUpdate now, nextUpdate
     *        one day ahead, signed (SHA-256) with @p signerKey.
     *
     * The issuer name, the Authority Key Identifier and the signing key are independent on
     * purpose, so a test can build a CRL that names one CA, claims another's key and is signed by
     * a third. @p akiKeyId holds raw key identifier bytes; std::nullopt leaves the AKI extension
     * out. @p serialsDecimal are the revoked serials as decimal strings, written in the order
     * given. @p crlNumberDecimal is the CRL Number; std::nullopt leaves it out.
     */
    inline X509CrlPtr makeCrl(const char* issuerName,
                              EVP_PKEY* signerKey,
                              const std::optional<std::string>& akiKeyId,
                              const std::vector<std::string>& serialsDecimal,
                              const std::optional<std::string>& crlNumberDecimal)
    {
        X509CrlPtr crl {X509_CRL_new()};
        if (!crl || X509_CRL_set_version(crl.get(), 1) != 1) // v2
        {
            throw std::runtime_error("Failed to allocate test X509 CRL");
        }

        std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name {X509_NAME_new(), &X509_NAME_free};
        if (!name ||
            X509_NAME_add_entry_by_txt(
                name.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(issuerName), -1, -1, 0) != 1 ||
            X509_CRL_set_issuer_name(crl.get(), name.get()) != 1)
        {
            throw std::runtime_error("Failed to set a test CRL issuer name");
        }

        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> thisUpdate {X509_gmtime_adj(nullptr, 0), &ASN1_TIME_free};
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> nextUpdate {X509_gmtime_adj(nullptr, 24L * 60L * 60L),
                                                                          &ASN1_TIME_free};
        if (!thisUpdate || !nextUpdate || X509_CRL_set1_lastUpdate(crl.get(), thisUpdate.get()) != 1 ||
            X509_CRL_set1_nextUpdate(crl.get(), nextUpdate.get()) != 1)
        {
            throw std::runtime_error("Failed to set test CRL update times");
        }

        for (const auto& serial : serialsDecimal)
        {
            const auto integer = asn1IntegerOfDecimal(serial);
            X509_REVOKED* revoked = X509_REVOKED_new();
            if (revoked == nullptr || X509_REVOKED_set_serialNumber(revoked, integer.get()) != 1 ||
                X509_REVOKED_set_revocationDate(revoked, thisUpdate.get()) != 1 ||
                X509_CRL_add0_revoked(crl.get(), revoked) != 1)
            {
                X509_REVOKED_free(revoked);
                throw std::runtime_error("Failed to add a revoked serial to a test CRL");
            }
        }

        if (akiKeyId.has_value())
        {
            std::unique_ptr<AUTHORITY_KEYID, decltype(&AUTHORITY_KEYID_free)> aki {AUTHORITY_KEYID_new(),
                                                                                   &AUTHORITY_KEYID_free};
            if (!aki || (aki->keyid = ASN1_OCTET_STRING_new()) == nullptr ||
                ASN1_OCTET_STRING_set(aki->keyid,
                                      reinterpret_cast<const unsigned char*>(akiKeyId->data()),
                                      static_cast<int>(akiKeyId->size())) != 1 ||
                X509_CRL_add1_ext_i2d(crl.get(), NID_authority_key_identifier, aki.get(), 0, X509V3_ADD_DEFAULT) != 1)
            {
                throw std::runtime_error("Failed to add a test CRL Authority Key Identifier");
            }
        }

        if (crlNumberDecimal.has_value())
        {
            const auto number = asn1IntegerOfDecimal(*crlNumberDecimal);
            if (X509_CRL_add1_ext_i2d(crl.get(), NID_crl_number, number.get(), 0, X509V3_ADD_DEFAULT) != 1)
            {
                throw std::runtime_error("Failed to add a test CRL Number");
            }
        }

        if (X509_CRL_sign(crl.get(), signerKey, EVP_sha256()) == 0)
        {
            throw std::runtime_error("Failed to sign test CRL");
        }

        return crl;
    }

    /// PEM text of @p crl (one `X509 CRL` block).
    inline std::string pemOfCrl(const X509_CRL* crl)
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio || PEM_write_bio_X509_CRL(bio.get(), const_cast<X509_CRL*>(crl)) != 1)
        {
            throw std::runtime_error("Failed to write a test CRL as PEM");
        }
        char* data = nullptr;
        const long length = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(length));
    }

    /**
     * @brief Adds an explicit Subject Key Identifier holding the raw bytes @p keyId to
     *        @p certificate and re-signs it with @p signerKey.
     *
     * Apply it right after makeCertificate(), before any other query on the certificate: OpenSSL
     * caches a certificate's extensions the first time they are looked at.
     */
    inline void withSubjectKeyId(X509* certificate, const std::string& keyId, EVP_PKEY* signerKey)
    {
        std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> ski {ASN1_OCTET_STRING_new(),
                                                                                   &ASN1_OCTET_STRING_free};
        if (!ski ||
            ASN1_OCTET_STRING_set(
                ski.get(), reinterpret_cast<const unsigned char*>(keyId.data()), static_cast<int>(keyId.size())) != 1 ||
            X509_add1_ext_i2d(certificate, NID_subject_key_identifier, ski.get(), 0, X509V3_ADD_DEFAULT) != 1)
        {
            throw std::runtime_error("Failed to add a Subject Key Identifier to a test certificate");
        }
        if (X509_sign(certificate, signerKey, EVP_sha256()) == 0)
        {
            throw std::runtime_error("Failed to re-sign a test certificate after adding a Subject Key Identifier");
        }
    }

    /// A self-signed CA (CA:TRUE, keyCertSign/cRLSign) with an explicit Subject Key Identifier.
    struct TestCa
    {
        std::string name;
        std::string keyId;
        EvpPkeyPtr key {nullptr, &EVP_PKEY_free};
        X509Ptr certificate;
    };

    /// Builds a TestCa named CN @p name whose key identifier is exactly @p keyId.
    inline TestCa makeTestCa(const std::string& name, const std::string& keyId)
    {
        TestCa ca;
        ca.name = name;
        ca.keyId = keyId;
        ca.key = makeTestKey();
        ca.certificate =
            makeCertificate(name.c_str(), -60, 24L * 60L * 60L, ca.key.get(), ca.key.get(), nullptr, nullptr, true);
        withSubjectKeyId(ca.certificate.get(), keyId, ca.key.get());
        if (ca_bundle::keyIdOf(ca.certificate.get()) != keyId)
        {
            throw std::runtime_error("The test CA does not carry the key identifier it was built with");
        }
        return ca;
    }

    /// A CRL that @p ca really issued: its name, its key identifier as AKI, signed with its key.
    inline X509CrlPtr makeCrlOf(const TestCa& ca,
                                const std::vector<std::string>& serialsDecimal = {"1"},
                                const std::string& crlNumberDecimal = "1")
    {
        return makeCrl(ca.name.c_str(), ca.key.get(), ca.keyId, serialsDecimal, crlNumberDecimal);
    }

    /// Another owning handle on the same CRL (X509CrlPtr is not copyable).
    inline X509CrlPtr share(const X509CrlPtr& crl)
    {
        if (!crl || X509_CRL_up_ref(crl.get()) != 1)
        {
            throw std::runtime_error("Failed to share a test CRL");
        }
        return X509CrlPtr {crl.get()};
    }

    /// A vector holding a shared handle on each of @p crls, in the order given.
    inline std::vector<X509CrlPtr> setOf(std::initializer_list<const X509CrlPtr*> crls)
    {
        std::vector<X509CrlPtr> set;
        for (const auto* crl : crls)
        {
            set.push_back(share(*crl));
        }
        return set;
    }

    /// PEM of @p certificates in the order given: a CA bundle.
    inline std::string bundleOf(std::initializer_list<const X509*> certificates)
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio)
        {
            throw std::runtime_error("Failed to allocate a memory BIO");
        }
        for (const auto* certificate : certificates)
        {
            if (PEM_write_bio_X509(bio.get(), const_cast<X509*>(certificate)) != 1)
            {
                throw std::runtime_error("Failed to write a test certificate as PEM");
            }
        }
        char* data = nullptr;
        const long length = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(length));
    }

    /// A bundle whose last block cannot be decoded: ca_bundle::parseBundle() says not well formed.
    inline std::string malformedBundleOf(const X509* certificate)
    {
        return bundleOf({certificate}) +
               "-----BEGIN CERTIFICATE-----\nnot base64 at all!!\n-----END CERTIFICATE-----\n";
    }

    /// The canonical `crl.pem` of @p crls (ca_bundle::serializeCrls()).
    inline std::string canonicalOf(const std::vector<X509CrlPtr>& crls)
    {
        const auto pem = ca_bundle::serializeCrls(crls);
        if (!crls.empty() && pem.empty())
        {
            throw std::runtime_error("ca_bundle::serializeCrls() refused a test CRL set");
        }
        return pem;
    }

    /// The same CRLs with stray text in front: still readable PEM, no longer canonical.
    inline std::string nonCanonicalOf(const std::vector<X509CrlPtr>& crls)
    {
        return "edited by hand\n" + canonicalOf(crls);
    }

    /// DER encoding of @p crl.
    inline std::string derOf(const X509_CRL* crl)
    {
        unsigned char* buffer = nullptr;
        const int length = i2d_X509_CRL(const_cast<X509_CRL*>(crl), &buffer);
        if (length <= 0 || buffer == nullptr)
        {
            throw std::runtime_error("Failed to DER-encode a test CRL");
        }
        std::string der(reinterpret_cast<const char*>(buffer), static_cast<std::size_t>(length));
        OPENSSL_free(buffer);
        return der;
    }

    /// Lower-case hex SHA-256 of @p bytes.
    inline std::string sha256Hex(const std::string& bytes)
    {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int length = 0;
        if (EVP_Digest(bytes.data(), bytes.size(), digest, &length, EVP_sha256(), nullptr) != 1)
        {
            throw std::runtime_error("Failed to hash test bytes");
        }
        static constexpr char kHex[] = "0123456789abcdef";
        std::string hex;
        for (unsigned int i = 0; i < length; ++i)
        {
            hex.push_back(kHex[digest[i] >> 4U]);
            hex.push_back(kHex[digest[i] & 0x0FU]);
        }
        return hex;
    }

    /// The DER of every `X509 CRL` block of @p pem, in the order of the text.
    inline std::vector<std::string> dersOfPem(const std::string& pem)
    {
        std::vector<std::string> ders;
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())),
                                                       &BIO_free};
        if (!bio)
        {
            throw std::runtime_error("Failed to allocate a memory BIO");
        }
        while (X509_CRL* crl = PEM_read_bio_X509_CRL(bio.get(), nullptr, nullptr, nullptr))
        {
            ders.push_back(derOf(crl));
            X509_CRL_free(crl);
        }
        ERR_clear_error();
        return ders;
    }

    /// The digest of the CRLs in @p pem as an agent recomputes it: DER sorted byte-wise
    /// (std::string compares as unsigned char, the shorter first on a common prefix), no separator.
    inline std::string recomputedDigestOfPem(const std::string& pem)
    {
        auto ders = dersOfPem(pem);
        std::sort(ders.begin(), ders.end());
        std::string concatenated;
        for (const auto& der : ders)
        {
            concatenated += der;
        }
        return sha256Hex(concatenated);
    }

    /// The WRONG digest: the DER of @p pem's blocks hashed in the order of the text.
    inline std::string digestInTextOrder(const std::string& pem)
    {
        std::string concatenated;
        for (const auto& der : dersOfPem(pem))
        {
            concatenated += der;
        }
        return sha256Hex(concatenated);
    }

    /// Two CAs whose CRLs sort one way by IssuerId (the order of the served body) and the other
    /// way by DER (the order of the digest).
    struct InvertedPair
    {
        TestCa first;  ///< Lower IssuerId.
        TestCa second; ///< Higher IssuerId.
        X509CrlPtr firstCrl;
        X509CrlPtr secondCrl;
    };

    /**
     * @brief Builds an InvertedPair: same-length names that order "first" before "second" by
     *        IssuerId, and a CRL of "first" that revokes more serials, so its DER is longer and
     *        sorts after the other's (the SEQUENCE length is its first differing byte).
     *
     * Retries with more serials when a signature length happens to even the sizes out; the caller
     * still ASSERTs the inversion through pairIsInverted().
     */
    inline InvertedPair makeInvertedPair(const std::string& prefix)
    {
        InvertedPair pair {makeTestCa(prefix + "-alpha", "\x01key-alpha"),
                           makeTestCa(prefix + "-bravo", "\x02key-bravo"),
                           nullptr,
                           nullptr};
        for (int extra = 4; extra < 64; extra += 4)
        {
            std::vector<std::string> serials;
            for (int serial = 1; serial <= 1 + extra; ++serial)
            {
                serials.push_back(std::to_string(1000 + serial));
            }
            pair.firstCrl = makeCrlOf(pair.first, serials, "7");
            pair.secondCrl = makeCrlOf(pair.second, {"1"}, "7");
            const auto firstId = ca_bundle::issuerIdOf(pair.firstCrl.get());
            const auto secondId = ca_bundle::issuerIdOf(pair.secondCrl.get());
            if (firstId && secondId && *firstId < *secondId && derOf(pair.secondCrl.get()) < derOf(pair.firstCrl.get()))
            {
                break;
            }
        }
        return pair;
    }

    /// Whether @p pair really is inverted: IssuerId order first < second, DER order second < first.
    inline bool pairIsInverted(const InvertedPair& pair)
    {
        const auto firstId = ca_bundle::issuerIdOf(pair.firstCrl.get());
        const auto secondId = ca_bundle::issuerIdOf(pair.secondCrl.get());
        return firstId && secondId && *firstId < *secondId && derOf(pair.secondCrl.get()) < derOf(pair.firstCrl.get());
    }

    /// Replaces @p path atomically with @p contents (sibling temporary, then rename(2)).
    inline void replaceFile(const std::string& path, const std::string& contents)
    {
        const auto temporary = path + ".tmp";
        {
            std::ofstream out {temporary, std::ios::binary | std::ios::trunc};
            out << contents;
            out.close();
            if (out.fail())
            {
                throw std::runtime_error("Failed to write " + temporary);
            }
        }
        if (std::rename(temporary.c_str(), path.c_str()) != 0)
        {
            throw std::runtime_error("Failed to rename " + temporary + " over " + path);
        }
    }

    /// Writes @p crls as the canonical `crl.pem` at @p path (an empty set writes 0 bytes).
    inline void writeCrlFile(const std::string& path, const std::vector<X509CrlPtr>& crls)
    {
        replaceFile(path, canonicalOf(crls));
    }

    /// Throwaway directory (mkdtemp), removed with everything under it on scope exit.
    class TempDir
    {
    public:
        explicit TempDir(const std::string& prefix = "wazuh-crl-test")
        {
            std::string pattern = "/tmp/" + prefix + "-XXXXXX";
            std::vector<char> buffer(pattern.begin(), pattern.end());
            buffer.push_back('\0');
            const char* created = ::mkdtemp(buffer.data());
            if (created == nullptr)
            {
                throw std::runtime_error("mkdtemp failed for " + pattern);
            }
            m_path = created;
        }

        ~TempDir()
        {
            std::error_code ignored;
            std::filesystem::remove_all(m_path, ignored);
        }

        TempDir(const TempDir&) = delete;
        TempDir& operator=(const TempDir&) = delete;

        const std::string& path() const
        {
            return m_path;
        }

        std::string file(const std::string& name) const
        {
            return m_path + "/" + name;
        }

    private:
        std::string m_path;
    };
} // namespace remoted::test::crls

#endif // _REMOTED_MODULE_TEST_CRLS_HPP
