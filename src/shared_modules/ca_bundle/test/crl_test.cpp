/*
 * Wazuh CA bundle library - CRL model unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "ca_bundle/ca_bundle.hpp"
#include "testPki.hpp"

#include <gtest/gtest.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using ca_bundle::crlContentSha256;
using ca_bundle::crlNumberOf;
using ca_bundle::crlPathFor;
using ca_bundle::crlSignedBy;
using ca_bundle::IssuerId;
using ca_bundle::issuerIdOf;
using ca_bundle::keyIdOf;
using ca_bundle::parseBundle;
using ca_bundle::parseCrlFile;
using ca_bundle::readPemCrls;
using ca_bundle::revokedSerialsOf;
using ca_bundle::serialHexOf;
using ca_bundle::serializeCertificates;
using ca_bundle::serializeCrls;
using ca_bundle::serialLess;
using ca_bundle::X509CrlPtr;
using ca_bundle::X509Ptr;
using ca_bundle::test::appendSubjectKeyId;
using ca_bundle::test::asn1IntegerOfDecimal;
using ca_bundle::test::EvpPkeyPtr;
using ca_bundle::test::makeCertificate;
using ca_bundle::test::makeCrl;
using ca_bundle::test::makeTestKey;
using ca_bundle::test::pemOfCrl;
using ca_bundle::test::retain;
using ca_bundle::test::withSubjectKeyId;

namespace
{
    constexpr long kDay = 24L * 60L * 60L;
    constexpr const char* kCrlBegin = "-----BEGIN X509 CRL-----\n";
    const std::string kSkiS {"\x01\x02\x03\x04\x05", 5};

    /// SHA-1 of the subjectPublicKey BIT STRING contents, computed here rather than by keyIdOf().
    std::string publicKeySha1(const X509* certificate)
    {
        unsigned char digest[EVP_MAX_MD_SIZE] {};
        unsigned int length = 0;
        if (X509_pubkey_digest(certificate, EVP_sha1(), digest, &length) != 1)
        {
            ADD_FAILURE() << "X509_pubkey_digest failed";
            return {};
        }
        return std::string(reinterpret_cast<const char*>(digest), length);
    }

    /// The private key as a PEM block: the test PKI header leaves this writer out on purpose.
    std::string pemOfKey(EVP_PKEY* key)
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio || PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1)
        {
            throw std::runtime_error("Failed to write a test private key as PEM");
        }
        char* data = nullptr;
        const long length = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(length));
    }

    std::string pemOfCertificate(const X509* certificate)
    {
        std::vector<X509Ptr> certificates;
        certificates.push_back(retain(certificate));
        return serializeCertificates(certificates);
    }

    /// Base64 of @p bytes on a single line.
    std::string base64Of(const std::string& bytes)
    {
        std::string base64(4 * ((bytes.size() + 2) / 3) + 1, '\0');
        const int written = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(base64.data()),
                                            reinterpret_cast<const unsigned char*>(bytes.data()),
                                            static_cast<int>(bytes.size()));
        base64.resize(static_cast<std::size_t>(written));
        return base64;
    }

    /// A PEM block of @p type whose base64 is valid and whose payload is not DER of anything.
    std::string blockWithInvalidDer(const std::string& type)
    {
        return "-----BEGIN " + type + "-----\n" + base64Of("this is valid base64 but not DER") + "\n-----END " + type +
               "-----\n";
    }

    /// A PEM block of @p type whose body is not base64 at all.
    std::string blockWithGarbageBase64(const std::string& type)
    {
        return "-----BEGIN " + type + "-----\n!!!! not base64 at all ****\n-----END " + type + "-----\n";
    }

    /// @p pem cut after its complete BEGIN line, in the middle of the base64: no END line follows.
    /// Throws when the cut would not land inside the first base64 line, so the case cannot silently
    /// turn into "complete block" or "no block".
    std::string truncatedCrl(const std::string& pem)
    {
        static constexpr std::size_t kCutInsideBase64 = 30;
        const auto begin = pem.find(kCrlBegin);
        if (begin == std::string::npos)
        {
            throw std::runtime_error("truncatedCrl: no X509 CRL BEGIN line");
        }
        const auto body = begin + std::string {kCrlBegin}.size();
        const auto cut = body + kCutInsideBase64;
        const auto firstLineEnd = pem.find('\n', body);
        if (firstLineEnd == std::string::npos || cut >= firstLineEnd ||
            pem.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", body) < cut)
        {
            throw std::runtime_error("truncatedCrl: the cut does not fall inside the base64");
        }
        return pem.substr(0, cut);
    }

    /// An `X509 CRL` block in the legacy encrypted PEM form: reading it needs a passphrase.
    std::string encryptedCrlBlock()
    {
        // Two AES blocks of ciphertext: decryption would need a key, which nobody may ask for.
        const std::string ciphertext(32, '\x5A');
        return "-----BEGIN X509 CRL-----\n"
               "Proc-Type: 4,ENCRYPTED\n"
               "DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n"
               "\n" +
               base64Of(ciphertext) + "\n-----END X509 CRL-----\n";
    }

    std::string derOf(const X509_CRL* crl)
    {
        unsigned char* raw = nullptr;
        const int length = i2d_X509_CRL(const_cast<X509_CRL*>(crl), &raw);
        EXPECT_GT(length, 0);
        if (length <= 0 || raw == nullptr)
        {
            return {};
        }
        std::string der(reinterpret_cast<const char*>(raw), static_cast<std::size_t>(length));
        OPENSSL_free(raw);
        return der;
    }

    /// The wire fingerprint computed independently: DERs sorted byte-wise, concatenated, SHA-256.
    std::string referenceSha256(const std::vector<const X509_CRL*>& crls)
    {
        std::vector<std::string> ders;
        for (const auto* crl : crls)
        {
            ders.push_back(derOf(crl));
        }
        std::sort(ders.begin(), ders.end());
        std::string concatenated;
        for (const auto& der : ders)
        {
            concatenated += der;
        }

        unsigned char digest[EVP_MAX_MD_SIZE] {};
        unsigned int length = 0;
        EXPECT_EQ(EVP_Digest(concatenated.data(), concatenated.size(), digest, &length, EVP_sha256(), nullptr), 1);

        static constexpr char kHex[] = "0123456789abcdef";
        std::string hex;
        for (unsigned int index = 0; index < length; ++index)
        {
            hex.push_back(kHex[digest[index] >> 4]);
            hex.push_back(kHex[digest[index] & 0x0F]);
        }
        return hex;
    }

    X509CrlPtr retainCrl(const X509_CRL* crl)
    {
        if (crl == nullptr || X509_CRL_up_ref(const_cast<X509_CRL*>(crl)) != 1)
        {
            return {};
        }
        return X509CrlPtr {const_cast<X509_CRL*>(crl)};
    }

    std::vector<X509CrlPtr> crlsOf(const std::vector<const X509_CRL*>& crls)
    {
        std::vector<X509CrlPtr> owned;
        for (const auto* crl : crls)
        {
            owned.push_back(retainCrl(crl));
        }
        return owned;
    }

    /**
     * The CAs of the CRL tests. A and B have no SKI (key identifier by the SHA-1 fallback); A' has
     * A's subject under another key; S carries the explicit SKI 0102030405. B's CN is "BB" so that
     * A's CRL (two serials) and B's (none) are the inverse pair: ordered by IssuerId A comes first,
     * ordered by DER B does.
     */
    struct CrlPki
    {
        EvpPkeyPtr keyA {makeTestKey()};
        EvpPkeyPtr keyAPrime {makeTestKey()};
        EvpPkeyPtr keyB {makeTestKey()};
        EvpPkeyPtr keyS {makeTestKey()};
        X509Ptr caA {makeCertificate("A", -kDay, 30 * kDay, keyA.get(), keyA.get(), nullptr, true)};
        X509Ptr caAPrime {makeCertificate("A", -kDay, 30 * kDay, keyAPrime.get(), keyAPrime.get(), nullptr, true)};
        X509Ptr caB {makeCertificate("BB", -kDay, 30 * kDay, keyB.get(), keyB.get(), nullptr, true)};
        X509Ptr caS {makeSki()};

        X509Ptr makeSki()
        {
            auto ca = makeCertificate("S", -kDay, 30 * kDay, keyS.get(), keyS.get(), nullptr, true);
            withSubjectKeyId(ca.get(), kSkiS, keyS.get());
            return ca;
        }

        /// A#1: two serials, CRL Number 1.
        X509CrlPtr crlA1() const
        {
            return makeCrl("A", keyA.get(), publicKeySha1(caA.get()), {"1", "2"}, std::string {"1"});
        }

        /// A#2: same issuer, another content and CRL Number.
        X509CrlPtr crlA2() const
        {
            return makeCrl("A", keyA.get(), publicKeySha1(caA.get()), {"1", "2", "3"}, std::string {"2"});
        }

        X509CrlPtr crlAPrime() const
        {
            return makeCrl("A", keyAPrime.get(), publicKeySha1(caAPrime.get()), {"7"}, std::string {"1"});
        }

        /// B: no serials.
        X509CrlPtr crlB() const
        {
            return makeCrl("BB", keyB.get(), publicKeySha1(caB.get()), {}, std::string {"1"});
        }
    };

    /// The inverse pair really is inverse: IssuerId puts A first, DER puts B first.
    void assertInversePair(const X509_CRL* crlA, const X509_CRL* crlB)
    {
        const auto idA = issuerIdOf(crlA);
        const auto idB = issuerIdOf(crlB);
        ASSERT_TRUE(idA.has_value());
        ASSERT_TRUE(idB.has_value());
        ASSERT_TRUE(*idA < *idB);
        ASSERT_LT(derOf(crlB), derOf(crlA));
    }

    /// Bytes of one `X509 CRL` PEM block whose DER is @p der bytes long: BEGIN and END lines, and
    /// the base64 in 64-character lines, each ended by a newline.
    std::size_t pemSizeOfDer(std::size_t der)
    {
        static const std::size_t kMarkers =
            std::string {kCrlBegin}.size() + std::string {"-----END X509 CRL-----\n"}.size();
        const auto base64 = 4 * ((der + 2) / 3);
        return kMarkers + base64 + (base64 + 63) / 64;
    }

    /// A DER length whose PEM block is exactly @p pemBytes long; std::nullopt when none is. Every
    /// 3 DER bytes are 4 base64 characters plus 1/16 of a newline, so the answer, if any, is within
    /// a few bytes of (pemBytes - markers) * 48 / 65; pemSizeOfDer() is monotonic.
    std::optional<std::size_t> derLengthForPemSize(std::size_t pemBytes)
    {
        const auto markers = pemSizeOfDer(0);
        const auto estimate = pemBytes > markers ? (pemBytes - markers) * 48 / 65 : 0;
        for (std::size_t der = estimate > 8 ? estimate - 8 : 1; der <= estimate + 8; ++der)
        {
            if (pemSizeOfDer(der) == pemBytes)
            {
                return der;
            }
        }
        return std::nullopt;
    }

    /// Decimal string of 2^(8 * @p bytes - 2) + @p offset: a positive integer whose DER content is
    /// exactly @p bytes long while @p offset stays small.
    std::string decimalOfBytes(std::size_t bytes, unsigned long offset)
    {
        std::unique_ptr<BIGNUM, decltype(&BN_free)> value {BN_new(), &BN_free};
        if (!value || BN_set_bit(value.get(), static_cast<int>(8 * bytes - 2)) != 1 ||
            BN_add_word(value.get(), offset) != 1)
        {
            throw std::runtime_error("decimalOfBytes: cannot build the integer");
        }
        char* decimal = BN_bn2dec(value.get());
        if (decimal == nullptr)
        {
            throw std::runtime_error("decimalOfBytes: cannot print the integer");
        }
        std::string result {decimal};
        OPENSSL_free(decimal);
        return result;
    }

    /**
     * A CRL named @p issuerName, signed by the RSA @p key, whose PEM is exactly @p pemBytes long:
     * 8-byte revoked serials fill it and the length of one last serial absorbs the remainder. An
     * RSA PKCS#1 v1.5 signature always has the modulus length, so the DER length is a function of
     * the content alone and the tuning converges in a few deterministic rounds. Throws when no DER
     * length gives that PEM size or the tuning does not converge.
     */
    X509CrlPtr crlWithPemSize(const char* issuerName, EVP_PKEY* key, std::size_t pemBytes)
    {
        static constexpr long kSerialBytes = 8;
        // A revoked entry is its serial plus SEQUENCE and INTEGER headers and a UTCTime revocation date.
        static constexpr long kEntryBytes = kSerialBytes + 19;
        static constexpr long kMaxLastSerialBytes = 40;

        const auto targetDer = derLengthForPemSize(pemBytes);
        if (!targetDer)
        {
            throw std::runtime_error("crlWithPemSize: no CRL PEM has that size");
        }

        const std::string aki(20, '\x11');
        std::vector<std::string> serials;
        long lastSerialBytes = kSerialBytes;
        for (int attempt = 0; attempt < 32; ++attempt)
        {
            auto all = serials;
            all.push_back(decimalOfBytes(static_cast<std::size_t>(lastSerialBytes), 0));
            auto crl = makeCrl(issuerName, key, aki, all, std::string {"1"});
            if (pemOfCrl(crl.get()).size() == pemBytes)
            {
                return crl;
            }

            lastSerialBytes += static_cast<long>(*targetDer) - static_cast<long>(derOf(crl.get()).size());
            while (lastSerialBytes > kMaxLastSerialBytes)
            {
                serials.push_back(decimalOfBytes(kSerialBytes, serials.size() + 1));
                lastSerialBytes -= kEntryBytes;
            }
            while (lastSerialBytes < 1)
            {
                if (serials.empty())
                {
                    throw std::runtime_error("crlWithPemSize: the target is smaller than an empty CRL");
                }
                serials.pop_back();
                lastSerialBytes += kEntryBytes;
            }
        }
        throw std::runtime_error("crlWithPemSize: the size did not converge");
    }

    /**
     * A canonical CRL file -- serializeCrls() of @p crlCount CRLs of distinct issuers, all signed
     * by the RSA @p key -- exactly @p bytes long: @p crlCount - 1 small CRLs of one size and one
     * large CRL with the rest.
     *
     * Not every byte count is reachable. A PEM block of k base64 quads is 48 + 4k + ceil(k/16)
     * bytes, so a file of N blocks is 48N + 4K + L bytes with K the quads and L the base64 lines
     * in total, and ceil(K/16) <= L <= ceil(K/16) + N - 1. Solving that near 64 KiB, one or two
     * CRLs can make 65536 bytes, but no file of one to three CRLs is 65537 bytes long (with N <= 3
     * the window for L never holds the value the total needs); four CRLs can. Throws when no split
     * is found.
     */
    std::string canonicalDocumentOfSize(EVP_PKEY* key, std::size_t bytes, std::size_t crlCount)
    {
        static constexpr const char* kIssuers[] = {"C1", "C2", "C3", "C4"};
        if (crlCount < 2 || crlCount > std::size(kIssuers))
        {
            throw std::runtime_error("canonicalDocumentOfSize: between 2 and 4 CRLs");
        }

        for (std::size_t smallDer = 700; smallDer <= 1500; ++smallDer)
        {
            const auto smallPem = pemSizeOfDer(smallDer);
            if (smallPem * (crlCount - 1) >= bytes)
            {
                break;
            }
            const auto largePem = bytes - smallPem * (crlCount - 1);
            if (!derLengthForPemSize(largePem))
            {
                continue;
            }

            std::vector<X509CrlPtr> crls;
            for (std::size_t index = 0; index + 1 < crlCount; ++index)
            {
                crls.push_back(crlWithPemSize(kIssuers[index], key, smallPem));
            }
            crls.push_back(crlWithPemSize(kIssuers[crlCount - 1], key, largePem));

            auto document = serializeCrls(crls);
            if (document.size() != bytes)
            {
                throw std::runtime_error("canonicalDocumentOfSize: the serialized file has another size");
            }
            return document;
        }
        throw std::runtime_error("canonicalDocumentOfSize: no split of the size into CRL blocks");
    }
} // namespace

// CA-E1-1
TEST(CrlPathFor, DerivesFromBundleDirectory)
{
    EXPECT_EQ(crlPathFor("/etc/wazuh-manager/certs/root-ca.pem"),
              std::filesystem::path("/etc/wazuh-manager/certs/crl.pem"));
    EXPECT_EQ(crlPathFor("/x/y/custom.pem"), std::filesystem::path("/x/y/crl.pem"));
    EXPECT_EQ(crlPathFor("root-ca.pem"), std::filesystem::path("crl.pem"));
    EXPECT_EQ(ca_bundle::kMaxCrlBytes, 65536u);
}

// CA-E1-2, R28: the file is exactly serializeCrls() of its CRLs, so only the canonical order reads.
TEST(ParseCrlFile, AcceptsOnlyCanonicalOrder)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();
    const auto crlB = pki.crlB();
    ASSERT_NO_FATAL_FAILURE(assertInversePair(crlA.get(), crlB.get()));

    const auto aThenB = pemOfCrl(crlA.get()) + pemOfCrl(crlB.get());
    const auto bThenA = pemOfCrl(crlB.get()) + pemOfCrl(crlA.get());

    {
        SCOPED_TRACE("A + B, canonical");
        const auto parsed = parseCrlFile(aThenB);
        ASSERT_TRUE(parsed.wellFormed);
        ASSERT_EQ(parsed.crls.size(), 2u);
        // Canonical order is IssuerId, not DER: A comes first though its DER sorts after B's.
        EXPECT_EQ(derOf(parsed.crls[0].get()), derOf(crlA.get()));
        EXPECT_EQ(derOf(parsed.crls[1].get()), derOf(crlB.get()));
        EXPECT_EQ(serializeCrls(parsed.crls), aThenB);
    }
    {
        SCOPED_TRACE("B + A, same CRLs out of order");
        const auto parsed = parseCrlFile(bThenA);
        EXPECT_FALSE(parsed.wellFormed);
        EXPECT_TRUE(parsed.crls.empty());
        EXPECT_EQ(ERR_peek_error(), 0UL);
    }
}

// CA-E1-3
TEST(SerializeCrls, SortsHandBuiltVector)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();
    const auto crlB = pki.crlB();
    ASSERT_NO_FATAL_FAILURE(assertInversePair(crlA.get(), crlB.get()));

    const auto reversed = serializeCrls(crlsOf({crlB.get(), crlA.get()}));
    const auto ordered = serializeCrls(crlsOf({crlA.get(), crlB.get()}));
    EXPECT_FALSE(ordered.empty());
    EXPECT_EQ(reversed, ordered);
    EXPECT_EQ(ordered, pemOfCrl(crlA.get()) + pemOfCrl(crlB.get()));
}

// CA-E1-4, R28: a block of another type is not part of a canonical file, however well formed it is.
TEST(ParseCrlFile, RejectsForeignBlocksAcceptsEmpty)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();

    const std::vector<std::pair<const char*, std::string>> documents {
        {"certificate + key + CRL", pemOfCertificate(pki.caA.get()) + pemOfKey(pki.keyA.get()) + pemOfCrl(crlA.get())},
        {"CRL + certificate block with valid base64 and invalid DER",
         pemOfCrl(crlA.get()) + blockWithInvalidDer("CERTIFICATE")}};

    for (const auto& [what, document] : documents)
    {
        SCOPED_TRACE(what);
        const auto parsed = parseCrlFile(document);
        EXPECT_FALSE(parsed.wellFormed);
        EXPECT_TRUE(parsed.crls.empty());
        EXPECT_EQ(ERR_peek_error(), 0UL);
    }
    {
        SCOPED_TRACE("empty");
        const auto parsed = parseCrlFile("");
        EXPECT_TRUE(parsed.wellFormed);
        EXPECT_TRUE(parsed.crls.empty());
    }
}

// R28: one byte added, removed or changed anywhere outside serializeCrls()'s output is not well formed.
TEST(ParseCrlFile, RejectsAnyByteOutsideCanonicalForm)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();
    const auto crlB = pki.crlB();
    const auto pemA = pemOfCrl(crlA.get());
    const auto pemB = pemOfCrl(crlB.get());
    ASSERT_EQ(serializeCrls(crlsOf({crlB.get(), crlA.get()})), pemA + pemB) << "A + B must be the canonical order";

    std::string indentedB;
    for (std::size_t start = 0; start < pemB.size();)
    {
        const auto end = pemB.find('\n', start);
        const auto next = end == std::string::npos ? pemB.size() : end + 1;
        indentedB += "\t" + pemB.substr(start, next - start);
        start = next;
    }

    std::string crlfAB;
    for (const char character : pemA + pemB)
    {
        crlfAB += character == '\n' ? std::string {"\r\n"} : std::string(1, character);
    }

    auto fourDashB = pemB;
    ASSERT_EQ(fourDashB.rfind("-----BEGIN X509 CRL-----\n", 0), 0u);
    fourDashB.erase(0, 1);

    const std::vector<std::pair<const char*, std::string>> documents {
        {"A + space + B", pemA + " " + pemB},
        {"A + B indented with a tab", pemA + indentedB},
        {"A + junk + B", pemA + "junk " + pemB},
        {"A + NUL + B", pemA + std::string(1, '\0') + pemB},
        {"A + 300 '#' + B on the same line", pemA + std::string(300, '#') + pemB},
        {"A + garbage line", pemA + "garbage\n"},
        {"A + B with CRLF line ends", crlfAB},
        {"A without its final newline", pemA.substr(0, pemA.size() - 1)},
        {"A + B whose BEGIN has four dashes", pemA + fourDashB},
        {"A + 8 bytes of DER", pemA + derOf(crlA.get()).substr(0, 8)}};

    for (const auto& [what, document] : documents)
    {
        SCOPED_TRACE(what);
        ERR_clear_error();
        const auto parsed = parseCrlFile(document);
        EXPECT_FALSE(parsed.wellFormed);
        EXPECT_TRUE(parsed.crls.empty());
        EXPECT_EQ(ERR_peek_error(), 0UL);
    }

    {
        SCOPED_TRACE("control: A + B, canonical");
        const auto parsed = parseCrlFile(pemA + pemB);
        EXPECT_TRUE(parsed.wellFormed);
        EXPECT_EQ(parsed.crls.size(), 2u);
    }
}

// CA-E1-5
TEST(ParseCrlFile, AnyPemOrAsn1ErrorIsNotWellFormed)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();
    const auto crlB = pki.crlB();

    const std::vector<std::pair<const char*, std::string>> documents {
        {"CRL with garbage base64", blockWithGarbageBase64("X509 CRL")},
        {"CRL + certificate with garbage base64", pemOfCrl(crlA.get()) + blockWithGarbageBase64("CERTIFICATE")},
        {"truncated CRL", truncatedCrl(pemOfCrl(crlA.get()))},
        {"CRL with valid base64 and invalid DER", blockWithInvalidDer("X509 CRL")},
        {"valid CRL + truncated CRL", pemOfCrl(crlA.get()) + truncatedCrl(pemOfCrl(crlB.get()))}};

    for (const auto& [what, document] : documents)
    {
        SCOPED_TRACE(what);
        const auto parsed = parseCrlFile(document);
        EXPECT_FALSE(parsed.wellFormed);
        EXPECT_TRUE(parsed.crls.empty());
        EXPECT_EQ(ERR_peek_error(), 0UL) << "parseCrlFile left the OpenSSL error queue dirty";
    }
}

// CA-E1-6
TEST(ParseCrlFile, DuplicateIssuerIdIsNotWellFormed)
{
    const CrlPki pki;
    const auto crlA1 = pki.crlA1();
    const auto crlA2 = pki.crlA2();
    const auto crlAPrime = pki.crlAPrime();

    const auto duplicate = parseCrlFile(pemOfCrl(crlA1.get()) + pemOfCrl(crlA2.get()));
    EXPECT_FALSE(duplicate.wellFormed);
    EXPECT_TRUE(duplicate.crls.empty());

    // Same subject, another key: another issuer. Written in canonical order, whichever key sorts first.
    const auto canonical = serializeCrls(crlsOf({crlA1.get(), crlAPrime.get()}));
    ASSERT_FALSE(canonical.empty());
    const auto sameNameOtherKey = parseCrlFile(canonical);
    EXPECT_TRUE(sameNameOtherKey.wellFormed);
    EXPECT_EQ(sameNameOtherKey.crls.size(), 2u);
}

// CA-E1-7
TEST(ParseCrlFile, RequiresAkiAndCrlNumber)
{
    const CrlPki pki;
    const auto aki = publicKeySha1(pki.caA.get());
    const auto withoutAki = makeCrl("A", pki.keyA.get(), std::nullopt, {"1"}, std::string {"1"});
    const auto withoutNumber = makeCrl("A", pki.keyA.get(), aki, {"1"}, std::nullopt);
    const auto negativeNumber = makeCrl("A", pki.keyA.get(), aki, {"1"}, std::string {"-1"});

    EXPECT_FALSE(issuerIdOf(withoutAki.get()).has_value());

    const std::vector<std::pair<const char*, const X509_CRL*>> crls {{"without AKI", withoutAki.get()},
                                                                     {"without crlNumber", withoutNumber.get()},
                                                                     {"crlNumber -1", negativeNumber.get()}};
    for (const auto& [what, crl] : crls)
    {
        SCOPED_TRACE(what);
        const auto parsed = parseCrlFile(pemOfCrl(crl));
        EXPECT_FALSE(parsed.wellFormed);
        EXPECT_TRUE(parsed.crls.empty());
    }
}

// CA-E1-8
TEST(CrlNumberOf, ReadsAbsentNegativeAndOversized)
{
    const CrlPki pki;
    const auto aki = publicKeySha1(pki.caA.get());
    const auto numbered = [&](const std::optional<std::string>& number)
    {
        return crlNumberOf(makeCrl("A", pki.keyA.get(), aki, {}, number).get());
    };

    EXPECT_EQ(numbered(std::string {"1"}), std::optional<std::int64_t> {1});
    EXPECT_EQ(numbered(std::string {"1700000000"}), std::optional<std::int64_t> {1700000000});
    EXPECT_EQ(numbered(std::string {"9223372036854775807"}),
              std::optional<std::int64_t> {std::numeric_limits<std::int64_t>::max()});
    EXPECT_EQ(numbered(std::nullopt), std::nullopt);
    EXPECT_EQ(numbered(std::string {"-1"}), std::nullopt);
    EXPECT_EQ(numbered(std::string {"9223372036854775808"}), std::nullopt);    // 2^63
    EXPECT_EQ(numbered(std::string {"1180591620717411303424"}), std::nullopt); // 2^70
}

// CA-E1-9
TEST(CrlSignedBy, RequiresNameKeyIdAndSignature)
{
    const CrlPki pki;
    const auto akiA = publicKeySha1(pki.caA.get());
    const auto crlA = pki.crlA1();

    EXPECT_TRUE(crlSignedBy(crlA.get(), pki.caA.get()));
    EXPECT_FALSE(crlSignedBy(crlA.get(), pki.caB.get()));
    EXPECT_FALSE(crlSignedBy(crlA.get(), pki.caAPrime.get()));

    const auto issuerB = makeCrl("BB", pki.keyA.get(), akiA, {}, std::string {"1"});
    EXPECT_FALSE(crlSignedBy(issuerB.get(), pki.caA.get())) << "issuer B, AKI and signature of A";

    const auto foreignSignature = makeCrl("A", pki.keyB.get(), akiA, {}, std::string {"1"});
    ERR_clear_error();
    EXPECT_FALSE(crlSignedBy(foreignSignature.get(), pki.caA.get())) << "issuer and AKI of A, foreign signature";
    EXPECT_EQ(ERR_peek_error(), 0UL) << "a failed signature check left the OpenSSL error queue dirty";

    const auto akiOfAPrime = makeCrl("A", pki.keyA.get(), publicKeySha1(pki.caAPrime.get()), {}, std::string {"1"});
    EXPECT_FALSE(crlSignedBy(akiOfAPrime.get(), pki.caA.get())) << "issuer A, AKI of A', signed by A";

    const auto withoutAki = makeCrl("A", pki.keyA.get(), std::nullopt, {}, std::string {"1"});
    EXPECT_FALSE(crlSignedBy(withoutAki.get(), pki.caA.get())) << "CRL of A without AKI";

    const auto crlS = makeCrl("S", pki.keyS.get(), kSkiS, {}, std::string {"1"});
    EXPECT_TRUE(crlSignedBy(crlS.get(), pki.caS.get()));

    const auto crlSBySha1 = makeCrl("S", pki.keyS.get(), publicKeySha1(pki.caS.get()), {}, std::string {"1"});
    EXPECT_FALSE(crlSignedBy(crlSBySha1.get(), pki.caS.get())) << "S's CRL with the public key SHA-1 as AKI";

    // A key of another type than the CA's: name and AKI of the CA, signature by an EC key over an
    // RSA CA and by an RSA key over an EC CA.
    const auto keyR = ca_bundle::test::makeTestRsaKey();
    const auto caR = makeCertificate("R", -kDay, 30 * kDay, keyR.get(), keyR.get(), nullptr, true);
    const auto akiR = publicKeySha1(caR.get());

    const auto crlR = makeCrl("R", keyR.get(), akiR, {}, std::string {"1"});
    EXPECT_TRUE(crlSignedBy(crlR.get(), caR.get())) << "RSA CA, its own RSA signature";

    const auto rsaCaEcSignature = makeCrl("R", pki.keyA.get(), akiR, {}, std::string {"1"});
    ERR_clear_error();
    EXPECT_FALSE(crlSignedBy(rsaCaEcSignature.get(), caR.get())) << "issuer and AKI of an RSA CA, EC signature";
    EXPECT_EQ(ERR_peek_error(), 0UL);

    const auto ecCaRsaSignature = makeCrl("A", keyR.get(), akiA, {}, std::string {"1"});
    ERR_clear_error();
    EXPECT_FALSE(crlSignedBy(ecCaRsaSignature.get(), pki.caA.get())) << "issuer and AKI of an EC CA, RSA signature";
    EXPECT_EQ(ERR_peek_error(), 0UL);

    EXPECT_FALSE(crlSignedBy(nullptr, pki.caA.get()));
    EXPECT_FALSE(crlSignedBy(crlA.get(), nullptr));
    EXPECT_FALSE(crlSignedBy(nullptr, nullptr));
}

TEST(CrlSignedBy, RequiresCrlSignWhenTheCaHasAKeyUsage)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();

    // The same subject and key as caA: only the keyUsage differs.
    const auto withKeyUsage = [&pki](const char* usage)
    {
        auto ca = makeCertificate("A", -kDay, 30 * kDay, pki.keyA.get(), pki.keyA.get(), nullptr, false);
        if (usage != nullptr)
        {
            X509V3_CTX ctx;
            X509V3_set_ctx_nodb(&ctx);
            X509V3_set_ctx(&ctx, ca.get(), ca.get(), nullptr, nullptr, 0);
            X509_EXTENSION* keyUsage = X509V3_EXT_conf_nid(nullptr, &ctx, NID_key_usage, usage);
            if (keyUsage == nullptr || X509_add_ext(ca.get(), keyUsage, -1) != 1 ||
                X509_sign(ca.get(), pki.keyA.get(), EVP_sha256()) == 0)
            {
                X509_EXTENSION_free(keyUsage);
                throw std::runtime_error("cannot build the test CA's keyUsage");
            }
            X509_EXTENSION_free(keyUsage);
        }
        return ca;
    };

    const auto noKeyUsage = withKeyUsage(nullptr);
    EXPECT_TRUE(crlSignedBy(crlA.get(), noKeyUsage.get())) << "no keyUsage: every usage";

    const auto certSignOnly = withKeyUsage("critical,keyCertSign");
    ERR_clear_error();
    EXPECT_FALSE(crlSignedBy(crlA.get(), certSignOnly.get())) << "keyUsage without cRLSign";
    EXPECT_EQ(ERR_peek_error(), 0UL);

    const auto withCrlSign = withKeyUsage("critical,keyCertSign,cRLSign");
    EXPECT_TRUE(crlSignedBy(crlA.get(), withCrlSign.get()));
}

// CA-E1-10
TEST(CrlContentSha256, WireDefinition)
{
    const CrlPki pki;
    const auto crlA1 = pki.crlA1();
    const auto crlA2 = pki.crlA2();
    const auto crlB = pki.crlB();
    ASSERT_NO_FATAL_FAILURE(assertInversePair(crlA1.get(), crlB.get()));

    const auto pair = crlContentSha256(crlsOf({crlA1.get(), crlB.get()}));
    EXPECT_EQ(pair, crlContentSha256(crlsOf({crlB.get(), crlA1.get()})));

    const auto onlyA1 = crlContentSha256(crlsOf({crlA1.get()}));
    EXPECT_NE(onlyA1, crlContentSha256(crlsOf({crlA2.get()})));
    EXPECT_NE(onlyA1, pair);

    EXPECT_EQ(onlyA1, referenceSha256({crlA1.get()}));
    EXPECT_EQ(pair, referenceSha256({crlA1.get(), crlB.get()}));
    for (const auto& hex : {onlyA1, pair})
    {
        EXPECT_EQ(hex.size(), 64u);
        EXPECT_EQ(hex.find_first_not_of("0123456789abcdef"), std::string::npos) << hex;
    }

    EXPECT_EQ(crlContentSha256({}), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

// CA-E1-11
TEST(KeyIdOf, UsesSkiBytesOrPublicKeySha1)
{
    const CrlPki pki;

    EXPECT_EQ(keyIdOf(pki.caS.get()), kSkiS);
    EXPECT_NE(keyIdOf(pki.caS.get()), publicKeySha1(pki.caS.get()));

    const auto sha1A = publicKeySha1(pki.caA.get());
    EXPECT_EQ(sha1A.size(), 20u);
    EXPECT_EQ(keyIdOf(pki.caA.get()), sha1A);

    EXPECT_EQ(keyIdOf(nullptr), "");
}

// CA-E1-12
TEST(IssuerIdOf, CrlAndCaAgree)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();

    const auto fromCrl = issuerIdOf(crlA.get());
    ASSERT_TRUE(fromCrl.has_value());
    EXPECT_EQ(*fromCrl, issuerIdOf(pki.caA.get()));
    EXPECT_NE(*fromCrl, issuerIdOf(pki.caAPrime.get()));
    EXPECT_NE(*fromCrl, issuerIdOf(pki.caB.get()));

    // An intermediate CA signed by A is an issuer of its own: its name and key, not A's.
    const auto keyI = makeTestKey();
    const auto intermediate =
        makeCertificate("I", -kDay, 30 * kDay, keyI.get(), pki.keyA.get(), pki.caA.get(), true, 2);
    const auto crlI = makeCrl("I", keyI.get(), publicKeySha1(intermediate.get()), {"5"}, std::string {"1"});

    const auto fromCrlI = issuerIdOf(crlI.get());
    ASSERT_TRUE(fromCrlI.has_value());
    EXPECT_EQ(*fromCrlI, issuerIdOf(intermediate.get()));
    EXPECT_NE(*fromCrlI, issuerIdOf(pki.caA.get()));
    EXPECT_TRUE(crlSignedBy(crlI.get(), intermediate.get()));
    EXPECT_FALSE(crlSignedBy(crlI.get(), pki.caA.get()));

    EXPECT_FALSE(issuerIdOf(static_cast<const X509_CRL*>(nullptr)).has_value());
}

// CA-E1-13
TEST(RevokedSerialsOf, FormatAndOrder)
{
    const CrlPki pki;
    // 0x0100, 0xFF, 0x0A, 0x01, 0x00 and 0x0A again.
    const auto crl = makeCrl(
        "A", pki.keyA.get(), publicKeySha1(pki.caA.get()), {"256", "255", "10", "1", "0", "10"}, std::string {"1"});

    const std::vector<std::string> expected {"00", "01", "0A", "FF", "0100"};
    EXPECT_EQ(revokedSerialsOf(crl.get()), expected);
}

// CA-E1-13
TEST(SerialHexOf, MatchesCertificate)
{
    auto key = makeTestKey();
    const auto certificate = makeCertificate("serial", -kDay, kDay, key.get(), key.get(), nullptr, false, 0x0A);

    EXPECT_EQ(serialHexOf(certificate.get()), "0A");
    EXPECT_EQ(serialHexOf(X509_get0_serialNumber(certificate.get())), "0A");
    EXPECT_EQ(serialHexOf(static_cast<const X509*>(nullptr)), "");
}

// CA-E1-14
TEST(ParseBundle, StillSkipsCrlBlocks)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();

    const auto parsed = parseBundle(pemOfCertificate(pki.caA.get()) + pemOfCrl(crlA.get()));
    EXPECT_TRUE(parsed.wellFormed);
    ASSERT_EQ(parsed.certificates.size(), 1u);
    EXPECT_EQ(X509_cmp(parsed.certificates[0].get(), pki.caA.get()), 0);
}

// P2-1: the passphrase callback refuses, so an encrypted block is a read failure and never a prompt.
TEST(ParseCrlFile, NeverPromptsAndRejectsEncryptedBlocks)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();

    const std::vector<std::pair<const char*, std::string>> documents {
        {"encrypted CRL", encryptedCrlBlock()},
        {"valid CRL + encrypted CRL", pemOfCrl(crlA.get()) + encryptedCrlBlock()}};

    for (const auto& [what, document] : documents)
    {
        SCOPED_TRACE(what);
        const auto parsed = parseCrlFile(document);
        EXPECT_FALSE(parsed.wellFormed);
        EXPECT_TRUE(parsed.crls.empty());
        EXPECT_EQ(ERR_peek_error(), 0UL);
    }
}

// P2-2: only the empty input is well formed without a CRL; size is bounded.
TEST(ParseCrlFile, NonEmptyInputWithoutCrlIsNotWellFormed)
{
    const CrlPki pki;
    // RSA signatures have a fixed length, so the exact-size files below are built deterministically.
    const auto rsaKey = ca_bundle::test::makeTestRsaKey();
    const auto crlA = pki.crlA1();
    const auto pemA = pemOfCrl(crlA.get());

    auto otherLabel = pemA;
    for (const std::string from : {"BEGIN X509 CRL", "END X509 CRL"})
    {
        const auto at = otherLabel.find(from);
        ASSERT_NE(at, std::string::npos);
        otherLabel.replace(at, from.size(), from.substr(0, from.find(' ')) + " CRL");
    }
    ASSERT_NE(otherLabel.find("-----BEGIN CRL-----\n"), std::string::npos);
    ASSERT_NE(otherLabel.find("-----END CRL-----\n"), std::string::npos);

    const std::vector<std::pair<const char*, std::string>> documents {
        {"plain text", "this is not a CRL file\nat all\n"},
        {"whitespace only", " \n\t\n\n   \n"},
        {"raw DER", derOf(crlA.get())},
        {"CRL under the label CRL", otherLabel},
        {"valid CRL + cut BEGIN marker", pemA + "-----BEGIN X509 CR"},
        {"canonical file of kMaxCrlBytes + 1 (four CRLs)",
         canonicalDocumentOfSize(rsaKey.get(), ca_bundle::kMaxCrlBytes + 1, 4)}};

    for (const auto& [what, document] : documents)
    {
        SCOPED_TRACE(what);
        ASSERT_FALSE(document.empty());
        const auto parsed = parseCrlFile(document);
        EXPECT_FALSE(parsed.wellFormed);
        EXPECT_TRUE(parsed.crls.empty());
        EXPECT_EQ(ERR_peek_error(), 0UL);
    }

    {
        SCOPED_TRACE("canonical file of exactly kMaxCrlBytes");
        const auto document = canonicalDocumentOfSize(rsaKey.get(), ca_bundle::kMaxCrlBytes, 2);
        ASSERT_EQ(document.size(), ca_bundle::kMaxCrlBytes);
        const auto parsed = parseCrlFile(document);
        EXPECT_TRUE(parsed.wellFormed);
        ASSERT_EQ(parsed.crls.size(), 2u);
        EXPECT_EQ(serializeCrls(parsed.crls), document);
    }
    {
        SCOPED_TRACE("empty");
        const auto parsed = parseCrlFile("");
        EXPECT_TRUE(parsed.wellFormed);
        EXPECT_TRUE(parsed.crls.empty());
    }
}

// P2-3: null and degenerate arguments.
TEST(CrlModel, NullAndDegenerateArguments)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();
    const auto withoutAki = makeCrl("A", pki.keyA.get(), std::nullopt, {"1"}, std::string {"1"});

    EXPECT_EQ(crlNumberOf(static_cast<const X509_CRL*>(nullptr)), std::nullopt);
    EXPECT_TRUE(revokedSerialsOf(nullptr).empty());
    EXPECT_EQ(issuerIdOf(static_cast<const X509*>(nullptr)), IssuerId {});

    std::vector<X509CrlPtr> withNull;
    withNull.push_back(retainCrl(crlA.get()));
    withNull.emplace_back();
    EXPECT_EQ(serializeCrls(withNull), "");
    EXPECT_EQ(crlContentSha256(withNull), "");

    EXPECT_EQ(serializeCrls(crlsOf({withoutAki.get()})), "");
    EXPECT_EQ(serializeCrls(crlsOf({crlA.get(), withoutAki.get()})), "");
    EXPECT_EQ(serializeCrls({}), "");
}

// P2-3, P3-4: negative serials stay apart from positive ones; leading zero bytes are dropped.
TEST(SerialHexOf, NegativeAndLeadingZeros)
{
    const CrlPki pki;
    const auto crl = makeCrl("A", pki.keyA.get(), publicKeySha1(pki.caA.get()), {"-1", "1"}, std::string {"1"});
    const std::vector<std::string> expected {"", "01"};
    EXPECT_EQ(revokedSerialsOf(crl.get()), expected);

    const auto negative = asn1IntegerOfDecimal("-1");
    EXPECT_EQ(serialHexOf(negative.get()), "");

    std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)> padded {ASN1_INTEGER_new(), &ASN1_INTEGER_free};
    ASSERT_TRUE(padded);
    static constexpr unsigned char kPadded[] = {0x00, 0x00, 0x0A};
    ASSERT_EQ(ASN1_STRING_set(padded.get(), kPadded, sizeof(kPadded)), 1);
    EXPECT_EQ(serialHexOf(padded.get()), "0A");
}

// P2-3: numeric order, not string order.
TEST(SerialLess, NumericOrder)
{
    EXPECT_TRUE(serialLess("FF", "0100"));
    EXPECT_TRUE(serialLess("0A", "FF"));
    EXPECT_FALSE(serialLess("0100", "FF"));
    EXPECT_FALSE(serialLess("0A", "0A"));
    EXPECT_FALSE(serialLess("0100", "0100"));
}

// P2-3: two issuers with the same name are ordered by key identifier, whatever the input order.
TEST(SerializeCrls, SameNameIssuersHaveOneOrder)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();
    const auto crlAPrime = pki.crlAPrime();

    const auto aFirst = serializeCrls(crlsOf({crlA.get(), crlAPrime.get()}));
    EXPECT_FALSE(aFirst.empty());
    EXPECT_EQ(aFirst, serializeCrls(crlsOf({crlAPrime.get(), crlA.get()})));

    // The key identifiers are random, so which order is canonical is found out, not assumed.
    const auto aThenAPrime = pemOfCrl(crlA.get()) + pemOfCrl(crlAPrime.get());
    const auto aPrimeThenA = pemOfCrl(crlAPrime.get()) + pemOfCrl(crlA.get());
    ASSERT_TRUE(aFirst == aThenAPrime || aFirst == aPrimeThenA);
    const auto& other = aFirst == aThenAPrime ? aPrimeThenA : aThenAPrime;

    const auto canonical = parseCrlFile(aFirst);
    ASSERT_TRUE(canonical.wellFormed);
    ASSERT_EQ(canonical.crls.size(), 2u);
    EXPECT_EQ(serializeCrls(canonical.crls), aFirst);

    const auto reversed = parseCrlFile(other);
    EXPECT_FALSE(reversed.wellFormed);
    EXPECT_TRUE(reversed.crls.empty());
}

// P3-4: an empty or duplicated SKI and an empty AKI key identifier identify nobody.
TEST(KeyIdOf, DegenerateKeyIdentifiers)
{
    const CrlPki pki;

    auto emptySki = makeCertificate("E", -kDay, 30 * kDay, pki.keyA.get(), pki.keyA.get(), nullptr, true);
    withSubjectKeyId(emptySki.get(), "", pki.keyA.get());
    EXPECT_EQ(keyIdOf(emptySki.get()), "");
    const auto crlOfEmptySki = makeCrl("E", pki.keyA.get(), publicKeySha1(emptySki.get()), {}, std::string {"1"});
    EXPECT_FALSE(crlSignedBy(crlOfEmptySki.get(), emptySki.get())) << "the SHA-1 fallback must not stand in";

    auto duplicateSki = makeCertificate("D", -kDay, 30 * kDay, pki.keyA.get(), pki.keyA.get(), nullptr, true);
    withSubjectKeyId(duplicateSki.get(), kSkiS, pki.keyA.get());
    appendSubjectKeyId(duplicateSki.get(), kSkiS, pki.keyA.get());
    ASSERT_EQ(X509_get_ext_count(duplicateSki.get()), 4) << "basicConstraints, keyUsage and two SKIs";
    EXPECT_EQ(keyIdOf(duplicateSki.get()), "");

    const auto emptyAki = makeCrl("A", pki.keyA.get(), std::string {}, {}, std::string {"1"});
    EXPECT_FALSE(issuerIdOf(emptyAki.get()).has_value());
}

// Every CRL block, in the order of the input: text and blocks of other types are skipped.
TEST(ReadPemCrls, ReadsEveryCrlBlockInInputOrder)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();
    const auto crlB = pki.crlB();
    ASSERT_NO_FATAL_FAILURE(assertInversePair(crlA.get(), crlB.get()));

    const auto document = "leading text\n" + pemOfCrl(crlB.get()) + "between\n" + pemOfCertificate(pki.caA.get()) +
                          pemOfCrl(crlA.get()) + "trailing text\n";
    const auto read = readPemCrls(document);
    ASSERT_TRUE(read.readToEnd);
    ASSERT_EQ(read.crls.size(), 2u);
    EXPECT_EQ(derOf(read.crls[0].get()), derOf(crlB.get()));
    EXPECT_EQ(derOf(read.crls[1].get()), derOf(crlA.get()));
    EXPECT_EQ(ERR_peek_error(), 0UL);
}

// A block it cannot decode, or one that asks for a passphrase, ends the read with nothing kept.
TEST(ReadPemCrls, UndecodableOrEncryptedBlockIsNotReadToEnd)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();

    const std::vector<std::pair<const char*, std::string>> documents {
        {"good CRL + CRL with garbage base64", pemOfCrl(crlA.get()) + blockWithGarbageBase64("X509 CRL")},
        {"encrypted CRL", encryptedCrlBlock()},
        {"good CRL + encrypted CRL", pemOfCrl(crlA.get()) + encryptedCrlBlock()}};

    for (const auto& [what, document] : documents)
    {
        SCOPED_TRACE(what);
        const auto read = readPemCrls(document);
        EXPECT_FALSE(read.readToEnd);
        EXPECT_TRUE(read.crls.empty());
        EXPECT_EQ(ERR_peek_error(), 0UL) << "readPemCrls left the OpenSSL error queue dirty";
    }
}

// Input without a CRL block reads to the end and yields none.
TEST(ReadPemCrls, NoCrlReadsToEndWithNone)
{
    const CrlPki pki;
    const auto crlA = pki.crlA1();

    const std::string der = derOf(crlA.get());

    const std::vector<std::pair<const char*, std::string_view>> documents {
        {"empty view, null data", std::string_view {}},
        {"empty", ""},
        {"text only", "no PEM block here\n"},
        {"raw DER", der}};

    for (const auto& [what, document] : documents)
    {
        SCOPED_TRACE(what);
        const auto read = readPemCrls(document);
        EXPECT_TRUE(read.readToEnd);
        EXPECT_TRUE(read.crls.empty());
        EXPECT_EQ(ERR_peek_error(), 0UL);
    }
}
