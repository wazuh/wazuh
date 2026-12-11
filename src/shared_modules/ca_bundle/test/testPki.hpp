/*
 * Wazuh CA bundle library - test certificate builders
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _CA_BUNDLE_TEST_PKI_HPP
#define _CA_BUNDLE_TEST_PKI_HPP

// In-memory X.509 builders, so the bundle functions can be exercised over a throwaway PKI with no
// `openssl` CLI round trip and no on-disk fixture. A bounded COPY of remoted_module's
// test/unit/testCertificates.hpp (a shared module never includes another module's test headers,
// and no other shared module does): the subjectAltName shapes and the private-key writer that
// file carries for the listener tests have no question to answer here.

#include "ca_bundle/ca_bundle.hpp"

#include <gtest/gtest.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <ctime>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace ca_bundle::test
{
    using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

    inline EvpPkeyPtr makeTestKey()
    {
        EvpPkeyPtr pkey {EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), &EVP_PKEY_free};
        if (!pkey)
        {
            throw std::runtime_error("Failed to generate test EC key pair");
        }
        return pkey;
    }

    /// An RSA-2048 key pair, for the tests that need a key of another type than makeTestKey()'s EC one.
    inline EvpPkeyPtr makeTestRsaKey()
    {
        EvpPkeyPtr pkey {EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(2048)), &EVP_PKEY_free};
        if (!pkey)
        {
            throw std::runtime_error("Failed to generate test RSA key pair");
        }
        return pkey;
    }

    /**
     * @brief Builds a minimal X509v3 certificate in memory: CN @p commonName, valid from
     *        @p notBeforeSeconds to @p notAfterSeconds relative to now (either may be negative, for
     *        an expired one), public key @p subjectKey, signed with @p signerKey and naming
     *        @p issuer (null = self-signed), with an optional CA shape (basicConstraints CA:TRUE +
     *        keyUsage keyCertSign/cRLSign) and an optional @p serial so two otherwise identical
     *        certificates differ in their DER encoding.
     */
    inline X509Ptr makeCertificate(const char* commonName,
                                   long notBeforeSeconds,
                                   long notAfterSeconds,
                                   EVP_PKEY* subjectKey,
                                   EVP_PKEY* signerKey,
                                   const X509* issuer,
                                   bool isCa = false,
                                   long serial = 1)
    {
        X509Ptr certificate {X509_new()};
        if (!certificate)
        {
            throw std::runtime_error("Failed to allocate test X509 certificate");
        }

        X509_set_version(certificate.get(), 2); // X509v3
        ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), serial);
        X509_gmtime_adj(X509_get_notBefore(certificate.get()), notBeforeSeconds);
        X509_gmtime_adj(X509_get_notAfter(certificate.get()), notAfterSeconds);

        X509_NAME* name = X509_get_subject_name(certificate.get());
        X509_NAME_add_entry_by_txt(
            name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(commonName), -1, -1, 0);
        X509_set_issuer_name(certificate.get(), issuer != nullptr ? X509_get_subject_name(issuer) : name);

        X509_set_pubkey(certificate.get(), subjectKey);

        if (isCa)
        {
            X509V3_CTX ctx;
            X509V3_set_ctx_nodb(&ctx);
            X509V3_set_ctx(&ctx, certificate.get(), certificate.get(), nullptr, nullptr, 0);

            // Both extensions matter to a real verifier of the published bundle (`openssl verify`,
            // Python's ssl): a certificate with no CA extensions at all is not a trust anchor any
            // of them will accept past depth 0.
            X509_EXTENSION* basicConstraints =
                X509V3_EXT_conf_nid(nullptr, &ctx, NID_basic_constraints, "critical,CA:TRUE");
            if (basicConstraints == nullptr)
            {
                throw std::runtime_error("Failed to build test basicConstraints extension");
            }
            X509_add_ext(certificate.get(), basicConstraints, -1);
            X509_EXTENSION_free(basicConstraints);

            X509_EXTENSION* keyUsage =
                X509V3_EXT_conf_nid(nullptr, &ctx, NID_key_usage, "critical,keyCertSign,cRLSign");
            if (keyUsage == nullptr)
            {
                throw std::runtime_error("Failed to build test keyUsage extension");
            }
            X509_add_ext(certificate.get(), keyUsage, -1);
            X509_EXTENSION_free(keyUsage);
        }

        if (X509_sign(certificate.get(), signerKey, EVP_sha256()) == 0)
        {
            throw std::runtime_error("Failed to sign test certificate");
        }

        return certificate;
    }

    /**
     * @brief Rewrites @p certificate's notBefore to the exact @p absoluteEpochSeconds -- which may
     *        be negative, for a calendar date before 1970 -- and re-signs it with @p signerKey.
     *
     * `makeCertificate()`'s notBefore/notAfter are offsets from "now" (`X509_gmtime_adj()`), which
     * cannot reach an exact fixed date independent of when the test runs. `ASN1_TIME_set()` sets
     * the field directly, no offset involved, so a test that needs to pin a specific pre-1970
     * calendar date (describe()'s date conversion, not "is expired") uses this instead. Signing has
     * to happen again afterwards: it hashes the certificate's current fields.
     */
    inline void setAbsoluteNotBeforeAndResign(X509* certificate, std::time_t absoluteEpochSeconds, EVP_PKEY* signerKey)
    {
        if (ASN1_TIME_set(X509_getm_notBefore(certificate), absoluteEpochSeconds) == nullptr)
        {
            throw std::runtime_error("Failed to set an absolute notBefore on a test certificate");
        }
        if (X509_sign(certificate, signerKey, EVP_sha256()) == 0)
        {
            throw std::runtime_error("Failed to re-sign a test certificate after setting an absolute notBefore");
        }
    }

    /// A reference of our own on @p certificate, so the same one can sit in two vectors at once.
    inline X509Ptr retain(const X509* certificate)
    {
        if (certificate == nullptr || X509_up_ref(const_cast<X509*>(certificate)) != 1)
        {
            return {};
        }
        return X509Ptr {const_cast<X509*>(certificate)};
    }

    /// Writes certificates to a PEM file (in order), for the tests that hand one to another tool.
    inline void writePemFile(const std::string& path, const std::vector<const X509*>& certificates)
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new_file(path.c_str(), "w"), &BIO_free};
        ASSERT_TRUE(bio) << "cannot create " << path;
        for (const auto* certificate : certificates)
        {
            ASSERT_EQ(PEM_write_bio_X509(bio.get(), const_cast<X509*>(certificate)), 1);
        }
    }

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
     * out. @p serialsDecimal are the revoked serials as decimal strings (negative allowed),
     * written in the order given, repeats included. @p crlNumberDecimal is the CRL Number as a
     * decimal string (negative or wider than 64 bits allowed); std::nullopt leaves it out.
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
     * caches a certificate's extensions the first time they are looked at, and a cache filled
     * before the SKI was added would not see it.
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

    /**
     * @brief Appends ANOTHER Subject Key Identifier holding @p keyId to @p certificate, even when
     *        it already carries one, and re-signs it with @p signerKey.
     *
     * A certificate with two SKI extensions is malformed (RFC 5280 4.2: an extension appears at
     * most once); this builds one on purpose so the code reading the SKI can be shown to refuse it.
     * Same caching caveat as withSubjectKeyId().
     */
    inline void appendSubjectKeyId(X509* certificate, const std::string& keyId, EVP_PKEY* signerKey)
    {
        std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> ski {ASN1_OCTET_STRING_new(),
                                                                                   &ASN1_OCTET_STRING_free};
        if (!ski ||
            ASN1_OCTET_STRING_set(
                ski.get(), reinterpret_cast<const unsigned char*>(keyId.data()), static_cast<int>(keyId.size())) != 1 ||
            X509_add1_ext_i2d(certificate, NID_subject_key_identifier, ski.get(), 0, X509V3_ADD_APPEND) != 1)
        {
            throw std::runtime_error("Failed to append a Subject Key Identifier to a test certificate");
        }
        if (X509_sign(certificate, signerKey, EVP_sha256()) == 0)
        {
            throw std::runtime_error("Failed to re-sign a test certificate after appending a Subject Key Identifier");
        }
    }

} // namespace ca_bundle::test

#endif // _CA_BUNDLE_TEST_PKI_HPP
