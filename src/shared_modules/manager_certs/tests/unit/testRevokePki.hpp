/*
 * Wazuh manager certs tool - test PKI builders for `revoke`
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _MANAGER_CERTS_TEST_REVOKE_PKI_HPP
#define _MANAGER_CERTS_TEST_REVOKE_PKI_HPP

// In-memory PKI for managerCertsRevoke_test.cpp: CAs shaped like the ones the credential resolver
// issues (Subject Key Identifier, keyUsage keyCertSign + cRLSign) and the variants `revoke` has to
// refuse or handle (no cRLSign, no SKI, Ed25519 signing without a digest, expired), leaves with an
// Authority Key Identifier, private keys as PEM (plain and encrypted) and CRLs.
//
// makeCrl() and asn1IntegerOfDecimal() are a bounded COPY of ca_bundle/test/testPki.hpp, under the
// same precedent ../testPki.hpp documents: a shared module never includes another module's test
// headers. The copy is adapted in one place only -- makeCrl() takes the issuer as an X509_NAME
// instead of a bare commonName, so a CRL can carry exactly the subject DER of a CA built here
// (IssuerId compares raw DER) -- and keeps nothing else from that header. ../testPki.hpp is not
// reused either: its makeCertificate() always signs with SHA-256 (no Ed25519) and never writes a
// key identifier, which are the two things this suite is about.

#include "ca_bundle/ca_bundle.hpp"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace manager_certs::test::revoke
{
    using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

    constexpr long kDay = 24L * 60L * 60L;

    enum class KeyType
    {
        ec,
        rsa,
        ed25519,
        rsaPssSha384, ///< RSA-PSS restricted to SHA-384: the key refuses any other digest.
        mlDsa65       ///< Signs the message itself, like Ed25519, and is neither Ed25519 nor Ed448.
    };

    /// An RSA-PSS key whose parameters fix SHA-384 as its only digest.
    inline EVP_PKEY* makeRestrictedPssKey()
    {
        EVP_PKEY* raw = nullptr;
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx {
            EVP_PKEY_CTX_new_from_name(nullptr, "RSA-PSS", nullptr), &EVP_PKEY_CTX_free};
        if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 2048) <= 0 ||
            EVP_PKEY_CTX_set_rsa_pss_keygen_md(ctx.get(), EVP_sha384()) <= 0 || EVP_PKEY_keygen(ctx.get(), &raw) <= 0)
        {
            return nullptr;
        }
        return raw;
    }

    inline EvpPkeyPtr makeKey(KeyType type = KeyType::ec)
    {
        EVP_PKEY* raw = nullptr;
        switch (type)
        {
            case KeyType::ec: raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"); break;
            case KeyType::rsa: raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048)); break;
            case KeyType::ed25519: raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"); break;
            case KeyType::rsaPssSha384: raw = makeRestrictedPssKey(); break;
            case KeyType::mlDsa65: raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65"); break;
        }
        EvpPkeyPtr key {raw, &EVP_PKEY_free};
        if (!key)
        {
            throw std::runtime_error("Failed to generate a test key pair");
        }
        return key;
    }

    /// The digest a certificate or CRL is signed with: none for Ed25519/Ed448 and ML-DSA, SHA-384
    /// for the restricted RSA-PSS key of makeKey(), SHA-256 otherwise.
    inline const EVP_MD* digestFor(EVP_PKEY* key)
    {
        const int type = EVP_PKEY_get_base_id(key);
        if (type == EVP_PKEY_RSA_PSS)
        {
            return EVP_sha384();
        }
        if (EVP_PKEY_is_a(key, "ML-DSA-65") == 1)
        {
            return nullptr;
        }
        return (type == EVP_PKEY_ED25519 || type == EVP_PKEY_ED448) ? nullptr : EVP_sha256();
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

    namespace detail
    {
        inline void addExtension(X509* certificate, X509V3_CTX* ctx, int nid, const char* value)
        {
            X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, ctx, nid, value);
            if (extension == nullptr || X509_add_ext(certificate, extension, -1) != 1)
            {
                X509_EXTENSION_free(extension);
                throw std::runtime_error(std::string {"Failed to add a test extension: "} + value);
            }
            X509_EXTENSION_free(extension);
        }

        inline ca_bundle::X509Ptr newCertificate(const char* commonName,
                                                 const std::string& serialDecimal,
                                                 long notBeforeSeconds,
                                                 long notAfterSeconds,
                                                 EVP_PKEY* subjectKey,
                                                 const X509* issuer)
        {
            ca_bundle::X509Ptr certificate {X509_new()};
            if (!certificate || X509_set_version(certificate.get(), 2) != 1) // X509v3
            {
                throw std::runtime_error("Failed to allocate a test certificate");
            }
            const auto serial = asn1IntegerOfDecimal(serialDecimal);
            if (X509_set_serialNumber(certificate.get(), serial.get()) != 1 ||
                X509_gmtime_adj(X509_getm_notBefore(certificate.get()), notBeforeSeconds) == nullptr ||
                X509_gmtime_adj(X509_getm_notAfter(certificate.get()), notAfterSeconds) == nullptr)
            {
                throw std::runtime_error("Failed to set a test certificate's serial or dates");
            }

            X509_NAME* name = X509_get_subject_name(certificate.get());
            if (X509_NAME_add_entry_by_txt(
                    name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(commonName), -1, -1, 0) != 1 ||
                X509_set_issuer_name(certificate.get(), issuer != nullptr ? X509_get_subject_name(issuer) : name) !=
                    1 ||
                X509_set_pubkey(certificate.get(), subjectKey) != 1)
            {
                throw std::runtime_error("Failed to set a test certificate's names or key");
            }
            return certificate;
        }

        inline void sign(X509* certificate, EVP_PKEY* signerKey)
        {
            if (X509_sign(certificate, signerKey, digestFor(signerKey)) <= 0)
            {
                throw std::runtime_error("Failed to sign a test certificate");
            }
        }
    } // namespace detail

    /// How a CA built by makeCa() differs from the resolver's shape.
    struct CaShape
    {
        bool subjectKeyId {true}; ///< Subject Key Identifier (hash method); false leaves it out.
        bool crlSign {true};      ///< keyUsage carries cRLSign besides keyCertSign.
        long notBeforeSeconds {-kDay};
        long notAfterSeconds {365L * kDay};
        std::string serialDecimal {"1"};
    };

    /// A self-signed CA: CN @p commonName, basicConstraints CA:TRUE, keyUsage keyCertSign[,cRLSign],
    /// SKI unless the shape says otherwise; signed with @p key (no digest for Ed25519).
    inline ca_bundle::X509Ptr makeCa(const char* commonName, EVP_PKEY* key, const CaShape& shape = {})
    {
        auto certificate = detail::newCertificate(
            commonName, shape.serialDecimal, shape.notBeforeSeconds, shape.notAfterSeconds, key, nullptr);

        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, certificate.get(), certificate.get(), nullptr, nullptr, 0);
        detail::addExtension(certificate.get(), &ctx, NID_basic_constraints, "critical,CA:TRUE");
        detail::addExtension(certificate.get(),
                             &ctx,
                             NID_key_usage,
                             shape.crlSign ? "critical,keyCertSign,cRLSign" : "critical,keyCertSign");
        if (shape.subjectKeyId)
        {
            detail::addExtension(certificate.get(), &ctx, NID_subject_key_identifier, "hash");
        }

        detail::sign(certificate.get(), key);
        return certificate;
    }

    /**
     * @brief A leaf: CN @p commonName, serial @p serialDecimal (negative allowed), issuer name taken
     *        from @p issuer, signed with @p signerKey -- which is normally @p issuer's key, and a
     *        different one to build a leaf that names the CA but was not signed by it.
     *
     * @p withAuthorityKeyId writes an Authority Key Identifier holding `ca_bundle::keyIdOf(issuer)`
     * (the resolver's leaves carry one); false leaves the extension out.
     */
    inline ca_bundle::X509Ptr makeLeaf(const char* commonName,
                                       EVP_PKEY* subjectKey,
                                       const X509* issuer,
                                       EVP_PKEY* signerKey,
                                       const std::string& serialDecimal,
                                       bool withAuthorityKeyId = true)
    {
        auto certificate = detail::newCertificate(commonName, serialDecimal, -kDay, 90L * kDay, subjectKey, issuer);

        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, const_cast<X509*>(issuer), certificate.get(), nullptr, nullptr, 0);
        detail::addExtension(certificate.get(), &ctx, NID_basic_constraints, "critical,CA:FALSE");
        detail::addExtension(certificate.get(), &ctx, NID_key_usage, "critical,digitalSignature");

        if (withAuthorityKeyId)
        {
            const std::string keyId = ca_bundle::keyIdOf(issuer);
            std::unique_ptr<AUTHORITY_KEYID, decltype(&AUTHORITY_KEYID_free)> aki {AUTHORITY_KEYID_new(),
                                                                                   &AUTHORITY_KEYID_free};
            if (keyId.empty() || !aki || (aki->keyid = ASN1_OCTET_STRING_new()) == nullptr ||
                ASN1_OCTET_STRING_set(aki->keyid,
                                      reinterpret_cast<const unsigned char*>(keyId.data()),
                                      static_cast<int>(keyId.size())) != 1 ||
                X509_add1_ext_i2d(certificate.get(), NID_authority_key_identifier, aki.get(), 0, X509V3_ADD_DEFAULT) !=
                    1)
            {
                throw std::runtime_error("Failed to add a test Authority Key Identifier");
            }
        }

        detail::sign(certificate.get(), signerKey);
        return certificate;
    }

    /// PEM text of @p certificate (one `CERTIFICATE` block).
    inline std::string pemOfCertificate(const X509* certificate)
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio || PEM_write_bio_X509(bio.get(), const_cast<X509*>(certificate)) != 1)
        {
            throw std::runtime_error("Failed to write a test certificate as PEM");
        }
        char* data = nullptr;
        const long size = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(size));
    }

    /**
     * @brief PEM text of @p certificate as a traditional encrypted `CERTIFICATE` block
     *        (`Proc-Type: 4,ENCRYPTED`, DES-EDE3-CBC under @p passphrase): a block that only decodes
     *        through a passphrase callback.
     */
    inline std::string pemOfEncryptedCertificate(const X509* certificate, const std::string& passphrase)
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio || PEM_ASN1_write_bio(reinterpret_cast<i2d_of_void*>(i2d_X509),
                                       PEM_STRING_X509,
                                       bio.get(),
                                       certificate,
                                       EVP_des_ede3_cbc(),
                                       reinterpret_cast<const unsigned char*>(passphrase.data()),
                                       static_cast<int>(passphrase.size()),
                                       nullptr,
                                       nullptr) != 1)
        {
            throw std::runtime_error("Failed to write a test certificate as encrypted PEM");
        }
        char* data = nullptr;
        const long size = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(size));
    }

    /**
     * @brief A leaf like makeLeaf() without its own AKI, whose Authority Key Identifier holds
     *        @p keyId instead of the issuer's key id, signed with @p signerKey: a leaf with the CA's
     *        name and signature that still names another key as its issuer's.
     */
    inline ca_bundle::X509Ptr makeLeafWithAuthorityKeyId(const char* commonName,
                                                         EVP_PKEY* subjectKey,
                                                         const X509* issuer,
                                                         EVP_PKEY* signerKey,
                                                         const std::string& serialDecimal,
                                                         const std::string& keyId)
    {
        auto certificate = makeLeaf(commonName, subjectKey, issuer, signerKey, serialDecimal, false);
        std::unique_ptr<AUTHORITY_KEYID, decltype(&AUTHORITY_KEYID_free)> aki {AUTHORITY_KEYID_new(),
                                                                               &AUTHORITY_KEYID_free};
        if (keyId.empty() || !aki || (aki->keyid = ASN1_OCTET_STRING_new()) == nullptr ||
            ASN1_OCTET_STRING_set(aki->keyid,
                                  reinterpret_cast<const unsigned char*>(keyId.data()),
                                  static_cast<int>(keyId.size())) != 1 ||
            X509_add1_ext_i2d(certificate.get(), NID_authority_key_identifier, aki.get(), 0, X509V3_ADD_DEFAULT) != 1)
        {
            throw std::runtime_error("Failed to add a test Authority Key Identifier");
        }
        // Signed again: the extension changed the TBS part.
        detail::sign(certificate.get(), signerKey);
        return certificate;
    }

    /**
     * @brief PKCS#8 PEM of @p key: plain (`PRIVATE KEY`) without @p passphrase, encrypted
     *        (`ENCRYPTED PRIVATE KEY`, AES-256-CBC) with one -- an empty passphrase included, which
     *        still produces an encrypted block.
     */
    inline std::string pemOfKey(EVP_PKEY* key, const std::optional<std::string>& passphrase = std::nullopt)
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio)
        {
            throw std::runtime_error("Failed to allocate a BIO for a test key");
        }
        int written = 0;
        if (passphrase.has_value())
        {
            written = PEM_write_bio_PKCS8PrivateKey(bio.get(),
                                                    key,
                                                    EVP_aes_256_cbc(),
                                                    passphrase->data(),
                                                    static_cast<int>(passphrase->size()),
                                                    nullptr,
                                                    nullptr);
        }
        else
        {
            written = PEM_write_bio_PKCS8PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr);
        }
        if (written != 1)
        {
            throw std::runtime_error("Failed to write a test key as PEM");
        }
        char* data = nullptr;
        const long size = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(size));
    }

    /**
     * @brief Builds a v2 CRL in memory: issuer @p issuerName, thisUpdate now, nextUpdate one day
     *        ahead, signed with @p signerKey (SHA-256, or no digest for Ed25519).
     *
     * Bounded copy of ca_bundle/test/testPki.hpp's makeCrl(); see the header comment for the one
     * change. The issuer name, the Authority Key Identifier and the signing key are independent on
     * purpose, so a test can build a CRL that names one CA and is signed by another key. @p akiKeyId
     * holds raw key identifier bytes; std::nullopt leaves the AKI extension out. @p serialsDecimal
     * are the revoked serials as decimal strings. @p crlNumberDecimal is the CRL Number;
     * std::nullopt leaves it out.
     */
    inline ca_bundle::X509CrlPtr makeCrl(const X509_NAME* issuerName,
                                         EVP_PKEY* signerKey,
                                         const std::optional<std::string>& akiKeyId,
                                         const std::vector<std::string>& serialsDecimal,
                                         const std::optional<std::string>& crlNumberDecimal)
    {
        ca_bundle::X509CrlPtr crl {X509_CRL_new()};
        if (!crl || X509_CRL_set_version(crl.get(), 1) != 1) // v2
        {
            throw std::runtime_error("Failed to allocate test X509 CRL");
        }

        if (X509_CRL_set_issuer_name(crl.get(), issuerName) != 1)
        {
            throw std::runtime_error("Failed to set a test CRL issuer name");
        }

        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> thisUpdate {X509_gmtime_adj(nullptr, 0), &ASN1_TIME_free};
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> nextUpdate {X509_gmtime_adj(nullptr, kDay),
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

        if (X509_CRL_sign(crl.get(), signerKey, digestFor(signerKey)) <= 0)
        {
            throw std::runtime_error("Failed to sign test CRL");
        }

        return crl;
    }

    /// The CRL @p ca would publish: issued under its subject, AKI keyIdOf(@p ca), signed with
    /// @p signerKey (normally @p ca's own key).
    inline ca_bundle::X509CrlPtr makeCrlOf(const X509* ca,
                                           EVP_PKEY* signerKey,
                                           const std::vector<std::string>& serialsDecimal,
                                           const std::string& crlNumberDecimal)
    {
        return makeCrl(X509_get_subject_name(ca), signerKey, ca_bundle::keyIdOf(ca), serialsDecimal, crlNumberDecimal);
    }

} // namespace manager_certs::test::revoke

#endif // _MANAGER_CERTS_TEST_REVOKE_PKI_HPP
