/*
 * Wazuh CA bundle library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "ca_bundle/ca_bundle.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h> // X509_check_ca

#include <algorithm>
#include <array>
#include <charconv>
#include <climits>
#include <tuple>
#include <utility>

namespace ca_bundle
{
    namespace
    {
        using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
        using StorePtr = std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)>;
        using StoreCtxPtr = std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)>;

        // OPENSSL_free() is a function-like MACRO (it forwards __FILE__/__LINE__ to CRYPTO_free()),
        // so `&OPENSSL_free` does not name a function pointer -- this thin wrapper is what
        // std::unique_ptr's deleter binds to instead.
        void freeOpensslBuffer(unsigned char* buffer) noexcept
        {
            OPENSSL_free(buffer);
        }

        /// The publication block's fixed shape: a fence, the title, a fence, four fields, a fence.
        constexpr std::string_view kFence = "##";
        constexpr std::string_view kTitle = "## Wazuh CA bundle";
        constexpr std::string_view kPublicationField = "## Publication:";
        constexpr std::string_view kContentField = "## Content-SHA256:";
        constexpr std::string_view kUpdatedField = "## Updated:";
        constexpr std::string_view kWrittenByField = "## Written by:";
        constexpr std::size_t kBlockLines = 8;

        /// Hex SHA-256 of the bytes, lowercase.
        std::string sha256Hex(std::string_view bytes)
        {
            std::array<unsigned char, SHA256_DIGEST_LENGTH> digest {};
            SHA256(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), digest.data());

            static constexpr char kHex[] = "0123456789abcdef";
            std::string hex;
            hex.reserve(digest.size() * 2);
            for (const auto byte : digest)
            {
                hex.push_back(kHex[byte >> 4]);
                hex.push_back(kHex[byte & 0x0F]);
            }
            return hex;
        }

        /// The certificate's DER encoding, or nullopt when OpenSSL cannot produce it.
        std::optional<std::string> derOf(const X509* certificate)
        {
            if (certificate == nullptr)
            {
                return std::nullopt;
            }

            // i2d_X509 allocates when handed a null pointer-to-buffer, and takes a non-const X509*
            // because it may cache the encoding in it; it does not modify the certificate in any
            // observable way.
            unsigned char* raw = nullptr;
            const int length = i2d_X509(const_cast<X509*>(certificate), &raw);
            if (length <= 0 || raw == nullptr)
            {
                ERR_clear_error();
                OPENSSL_free(raw);
                return std::nullopt;
            }

            // RAII over the buffer i2d_X509 allocated: if the std::string construction below
            // throws std::bad_alloc, the buffer is still freed instead of leaking.
            const std::unique_ptr<unsigned char, decltype(&freeOpensslBuffer)> buffer {raw, &freeOpensslBuffer};
            return std::string {reinterpret_cast<const char*>(buffer.get()), static_cast<std::size_t>(length)};
        }

        /// Whether @p ca signed @p leaf: one signature check, and nothing more -- what describe()
        /// reports as `signsLeaf`. NOT what decides a publication: leafChainsToAnyCa() does, and a
        /// signature is only one of the things it needs (C33).
        bool caSignsLeaf(const X509* ca, const X509* leaf)
        {
            if (ca == nullptr || leaf == nullptr)
            {
                return false;
            }

            EVP_PKEY* key = X509_get0_pubkey(ca);
            // X509_verify takes a non-const X509* (it may cache the encoding) but does not modify
            // the certificate in any observable way.
            return key != nullptr && X509_verify(const_cast<X509*>(leaf), key) == 1;
        }

        /// One-line form of a name, for logs and the tool's output. Empty when unavailable.
        std::string oneline(const X509_NAME* name)
        {
            if (name == nullptr)
            {
                return {};
            }
            // X509_NAME_oneline's fixed buffer is fine here: the value is for a log line, not for
            // matching, and a name longer than this is truncated rather than lost.
            char buffer[256];
            const char* text = X509_NAME_oneline(name, buffer, sizeof(buffer));
            return text != nullptr ? std::string {text} : std::string {};
        }

        /// An ASN.1 time as a UTC Unix timestamp, negative for a date before 1970; 0 only when it
        /// cannot be converted at all (ASN1_TIME_to_tm failed), never as a clamp on a real date.
        std::time_t asUnixTime(const ASN1_TIME* time)
        {
            if (time == nullptr)
            {
                return 0;
            }

            struct tm parts {};
            if (ASN1_TIME_to_tm(time, &parts) != 1)
            {
                ERR_clear_error();
                return 0;
            }

            // timegm() returned as-is: a certificate notBefore/notAfter before 1970 is a real date
            // (an operator's test fixture, a re-issued root backdated on purpose), not an error.
            return ::timegm(&parts);
        }

        /// @p line without its trailing whitespace (including the CR of a CRLF document).
        std::string_view withoutTrailingSpace(std::string_view line)
        {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            {
                line.remove_suffix(1);
            }
            return line;
        }

        /// The document's lines, trailing whitespace already off. A last line without '\n' counts.
        std::vector<std::string_view> linesOf(std::string_view text)
        {
            std::vector<std::string_view> lines;
            while (!text.empty())
            {
                const auto end = text.find('\n');
                if (end == std::string_view::npos)
                {
                    lines.push_back(withoutTrailingSpace(text));
                    break;
                }
                lines.push_back(withoutTrailingSpace(text.substr(0, end)));
                text.remove_prefix(end + 1);
            }
            return lines;
        }

        /// The value of `<prefix> <value>`, or nullopt when @p line is not that field.
        std::optional<std::string_view> fieldValue(std::string_view line, std::string_view prefix)
        {
            if (line.size() < prefix.size() || line.compare(0, prefix.size(), prefix) != 0)
            {
                return std::nullopt;
            }

            auto value = line.substr(prefix.size());
            while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
            {
                value.remove_prefix(1);
            }
            return value;
        }

        /// @p text as a non-negative decimal integer, or nullopt unless ALL of it converts.
        ///
        /// std::from_chars, not strtoll: the field comes from a std::string_view that may hold an
        /// embedded NUL (a document built with one), and strtoll's C-string reading stops at the
        /// first one, silently accepting whatever garbage follows as "the rest of the string" --
        /// exactly the bug this guards against. std::from_chars stops at the first non-digit
        /// (embedded NUL included) and hands back where it stopped, so trailing bytes of ANY kind
        /// -- a letter, an embedded NUL, more digits after one -- fail the `ptr == end` check
        /// below. A negative value is also refused: a publication timestamp is never one.
        std::optional<std::int64_t> asInt64(std::string_view text)
        {
            if (text.empty())
            {
                return std::nullopt;
            }

            std::int64_t value = 0;
            const char* const begin = text.data();
            const char* const end = text.data() + text.size();
            const auto result = std::from_chars(begin, end, value, 10);
            if (result.ec != std::errc {} || result.ptr != end || value < 0)
            {
                return std::nullopt;
            }
            return value;
        }

        /**
         * @brief The publication block starting at @p index, if a complete one starts there.
         *
         * All eight lines have to be in place and the publication has to be a number: half a block,
         * or one whose stamp cannot be read, is not a stamp, and the document reads as unpublished
         * rather than as broken. A hash that does not describe the certificates IS a block --
         * vouch() is what refuses it, as hash_mismatch.
         */
        std::optional<PublicationBlock> blockAt(const std::vector<std::string_view>& lines, std::size_t index)
        {
            if (index >= lines.size() || lines.size() - index < kBlockLines)
            {
                return std::nullopt;
            }
            if (lines[index] != kFence || lines[index + 1] != kTitle || lines[index + 2] != kFence ||
                lines[index + 7] != kFence)
            {
                return std::nullopt;
            }

            const auto publication = fieldValue(lines[index + 3], kPublicationField);
            const auto content = fieldValue(lines[index + 4], kContentField);
            const auto updated = fieldValue(lines[index + 5], kUpdatedField);
            const auto writtenBy = fieldValue(lines[index + 6], kWrittenByField);
            if (!publication || !content || !updated || !writtenBy)
            {
                return std::nullopt;
            }

            const auto stamped = asInt64(*publication);
            if (!stamped)
            {
                return std::nullopt;
            }

            PublicationBlock block;
            block.publication = *stamped;
            block.contentSha256 = std::string {*content};
            block.updated = std::string {*updated};
            block.writtenBy = std::string {*writtenBy};
            return block;
        }

        /// The first complete publication block of the document, wherever it sits.
        std::optional<PublicationBlock> findBlock(std::string_view pem)
        {
            const auto lines = linesOf(pem);
            for (std::size_t index = 0; index < lines.size(); ++index)
            {
                if (lines[index] != kFence)
                {
                    continue;
                }
                if (auto block = blockAt(lines, index))
                {
                    return block;
                }
            }
            return std::nullopt;
        }
    } // namespace

    void X509Deleter::operator()(X509* certificate) const noexcept
    {
        X509_free(certificate);
    }

    ParsedBundle parseBundle(std::string_view pem)
    {
        ParsedBundle result;
        if (pem.empty())
        {
            // Nothing to misunderstand: an empty document is well formed and carries nothing.
            result.wellFormed = true;
            return result;
        }

        BioPtr bio {BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free};
        if (!bio)
        {
            ERR_clear_error();
            return result;
        }

        // PEM_read_bio_X509 skips blocks that are not a CERTIFICATE, so a combined key+cert file
        // or a bundle yields exactly its certificates. It fails at end of input with a "no start
        // line" error; any other reason means a block it could not decode.
        for (X509Ptr certificate {PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)}; certificate;
             certificate.reset(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)))
        {
            result.certificates.push_back(std::move(certificate));
        }

        // The only clean way out of the loop. Anything else (bad base64, a truncated block, a
        // header the decoder chokes on) means we do not understand the whole input, and a document
        // we do not fully understand is not one to publish from.
        result.wellFormed = ERR_GET_REASON(ERR_peek_last_error()) == PEM_R_NO_START_LINE;
        ERR_clear_error();

        if (!result.wellFormed)
        {
            result.certificates.clear();
            return result;
        }

        // The `##` lines are comments to every PEM reader, so the block can sit anywhere the tool
        // or an operator left it -- and only a document we understood whole gets read for one.
        result.block = findBlock(pem);

        return result;
    }

    std::string serializeCertificates(const std::vector<X509Ptr>& certificates)
    {
        BioPtr bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio)
        {
            ERR_clear_error();
            return {};
        }

        for (const auto& certificate : certificates)
        {
            if (PEM_write_bio_X509(bio.get(), certificate.get()) != 1)
            {
                ERR_clear_error();
                return {};
            }
        }

        char* data = nullptr;
        const long length = BIO_get_mem_data(bio.get(), &data);
        return (data != nullptr && length > 0) ? std::string {data, static_cast<std::size_t>(length)} : std::string {};
    }

    std::string contentSha256(const std::vector<X509Ptr>& certificates)
    {
        std::vector<std::string> encodings;
        encodings.reserve(certificates.size());
        for (const auto& certificate : certificates)
        {
            auto der = derOf(certificate.get());
            if (!der)
            {
                // One certificate we cannot encode makes the whole answer meaningless: an empty
                // hash matches no block, so the bundle is never vouched for on a half content.
                return {};
            }
            encodings.push_back(std::move(*der));
        }

        // Sorted by the DER bytes themselves: the hash names the SET of certificates, so neither
        // the order they were written in nor the PEM wrapping around them can change it.
        std::sort(encodings.begin(), encodings.end());

        std::string content;
        for (const auto& der : encodings)
        {
            content += der;
        }
        return sha256Hex(content);
    }

    std::string identityOf(const X509* certificate)
    {
        auto der = derOf(certificate);
        if (!der)
        {
            return {};
        }
        return "x509-sha256:" + sha256Hex(*der);
    }

    namespace
    {
        /// leafChainsToAnyCa()'s verification, with @p flags added to OpenSSL's defaults (0 for none).
        bool chainsToAnyCa(const X509* leaf,
                           const std::vector<X509Ptr>& cas,
                           std::optional<std::time_t> at,
                           unsigned long flags)
        {
            if (leaf == nullptr || cas.empty())
            {
                return false;
            }

            StorePtr store {X509_STORE_new(), &X509_STORE_free};
            StoreCtxPtr ctx {X509_STORE_CTX_new(), &X509_STORE_CTX_free};
            if (!store || !ctx)
            {
                // Out of memory building the verifier. "Does not chain" is the only answer that fails
                // closed, and the caller's guard reads it as "nothing to publish".
                ERR_clear_error();
                return false;
            }

            for (const auto& ca : cas)
            {
                if (!ca)
                {
                    // A null entry is no anchor; the rest of the bundle still gets its chance, exactly
                    // as the signature loop this replaced skipped it.
                    continue;
                }
                // OpenSSL 1.1+ accepts a certificate already in the store and returns 1; the only
                // failures left are allocation and locking, which no verdict about the bundle can
                // absorb -- a store missing one of its anchors would answer a different question.
                if (X509_STORE_add_cert(store.get(), ca.get()) != 1)
                {
                    ERR_clear_error();
                    return false;
                }
            }

            // No untrusted chain and no flags: the bundle has to suffice on its own, because it is all
            // an agent bootstrapping from `GET /cacerts` will ever hold, and the anchor has to be a
            // self-signed root, because that is what such an agent's OpenSSL trusts by default (no
            // X509_V_FLAG_PARTIAL_CHAIN here on purpose -- see the header). X509_STORE_CTX_init takes a
            // non-const X509*; verification does not modify the certificate observably.
            if (X509_STORE_CTX_init(ctx.get(), store.get(), const_cast<X509*>(leaf), nullptr) != 1)
            {
                ERR_clear_error();
                return false;
            }

            if (at.has_value())
            {
                X509_STORE_CTX_set_time(ctx.get(), 0, *at);
            }
            if (flags != 0)
            {
                X509_STORE_CTX_set_flags(ctx.get(), flags);
            }

            const bool chains = X509_verify_cert(ctx.get()) == 1;
            // Both the store and the context go back with the unique_ptrs above, on every path.
            ERR_clear_error(); // a refused chain queues the reason; nothing here reports it
            return chains;
        }

        /// vouch()'s guards in their fixed order, with the chain guard asked through @p leafChains
        /// only once the three before it have passed.
        template<typename ChainGuard>
        Vouch vouchWith(const ParsedBundle& bundle, std::size_t serializedBytes, ChainGuard&& leafChains)
        {
            // Fixed order, first failure wins -- the caller's logs and the tool's exit codes name the
            // cause, so which guard answers has to be the same everywhere.
            if (bundle.certificates.empty())
            {
                return {0, GuardFailure::no_certificates};
            }
            if (!bundle.block)
            {
                return {0, GuardFailure::no_block};
            }
            // An empty computed hash (i2d_X509 failed on one certificate -- a null X509Ptr among
            // them, say) never avails a block, even one whose own Content-SHA256 is also empty: two
            // empty strings comparing equal would let a bundle we could not even hash through.
            const auto computedHash = contentSha256(bundle.certificates);
            if (computedHash.empty() || bundle.block->contentSha256 != computedHash)
            {
                return {0, GuardFailure::hash_mismatch};
            }
            // Named no_ca_signs_leaf for the callers already written against it, but the question is
            // leafChainsToAnyCa()'s since C33: a CA that merely signs the leaf is not one an agent can
            // use, so it must not decide which generation this manager announces.
            if (!leafChains())
            {
                return {0, GuardFailure::no_ca_signs_leaf};
            }
            if (bundle.certificates.size() > kMaxCertificates)
            {
                return {0, GuardFailure::too_many_certificates};
            }
            if (serializedBytes > kMaxSerializedBytes)
            {
                return {0, GuardFailure::too_many_bytes};
            }
            return {bundle.block->publication, GuardFailure::none};
        }
    } // namespace

    bool leafChainsToAnyCa(const X509* leaf, const std::vector<X509Ptr>& cas, std::optional<std::time_t> at)
    {
        return chainsToAnyCa(leaf, cas, at, 0);
    }

    bool leafChainsToAnyCaIgnoringDates(const X509* leaf, const std::vector<X509Ptr>& cas)
    {
        return chainsToAnyCa(leaf, cas, std::nullopt, X509_V_FLAG_NO_CHECK_TIME);
    }

    Vouch
    vouch(const ParsedBundle& bundle, const X509* leaf, std::size_t serializedBytes, std::optional<std::time_t> at)
    {
        return vouchWith(bundle, serializedBytes, [&] { return leafChainsToAnyCa(leaf, bundle.certificates, at); });
    }

    Vouch vouchGivenChain(const ParsedBundle& bundle, bool leafChains, std::size_t serializedBytes)
    {
        return vouchWith(bundle, serializedBytes, [leafChains] { return leafChains; });
    }

    std::string renderBlock(const PublicationBlock& block)
    {
        std::string text;
        text += std::string {kFence} + "\n";
        text += std::string {kTitle} + "\n";
        text += std::string {kFence} + "\n";
        text += std::string {kPublicationField} + " " + std::to_string(block.publication) + "\n";
        text += std::string {kContentField} + " " + block.contentSha256 + "\n";
        text += std::string {kUpdatedField} + " " + block.updated + "\n";
        text += std::string {kWrittenByField} + " " + block.writtenBy + "\n";
        text += std::string {kFence} + "\n";
        return text;
    }

    namespace
    {
        using OctetStringPtr = std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)>;
        using AuthorityKeyIdPtr = std::unique_ptr<AUTHORITY_KEYID, decltype(&AUTHORITY_KEYID_free)>;
        using IntegerPtr = std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)>;

        /// The bytes of an ASN.1 string, as-is.
        std::string bytesOf(const ASN1_STRING* value)
        {
            if (value == nullptr)
            {
                return {};
            }
            const unsigned char* data = ASN1_STRING_get0_data(value);
            const int length = ASN1_STRING_length(value);
            if (data == nullptr || length <= 0)
            {
                return {};
            }
            return std::string {reinterpret_cast<const char*>(data), static_cast<std::size_t>(length)};
        }

        /// The DER encoding of @p name, or nullopt when OpenSSL cannot produce it.
        std::optional<std::string> nameDerOf(const X509_NAME* name)
        {
            if (name == nullptr)
            {
                return std::nullopt;
            }

            unsigned char* raw = nullptr;
            const int length = i2d_X509_NAME(name, &raw);
            if (length <= 0 || raw == nullptr)
            {
                ERR_clear_error();
                OPENSSL_free(raw);
                return std::nullopt;
            }
            const std::unique_ptr<unsigned char, decltype(&freeOpensslBuffer)> buffer {raw, &freeOpensslBuffer};
            return std::string {reinterpret_cast<const char*>(buffer.get()), static_cast<std::size_t>(length)};
        }

        /// The CRL's DER encoding, or nullopt when OpenSSL cannot produce it -- derOf() for a CRL.
        std::optional<std::string> crlDerOf(const X509_CRL* crl)
        {
            if (crl == nullptr)
            {
                return std::nullopt;
            }

            unsigned char* raw = nullptr;
            const int length = i2d_X509_CRL(crl, &raw);
            if (length <= 0 || raw == nullptr)
            {
                ERR_clear_error();
                OPENSSL_free(raw);
                return std::nullopt;
            }
            const std::unique_ptr<unsigned char, decltype(&freeOpensslBuffer)> buffer {raw, &freeOpensslBuffer};
            return std::string {reinterpret_cast<const char*>(buffer.get()), static_cast<std::size_t>(length)};
        }

        /// A CRL paired with the identity it is ordered by.
        struct KeyedCrl
        {
            IssuerId issuer;
            const X509_CRL* crl;
        };

        /// @p crls keyed by issuerIdOf() and sorted by it, or nullopt when one is null or has none.
        ///
        /// Stable, so two CRLs that claim the same issuer (which parseCrlFile() never produces)
        /// still come out in a deterministic order: the one they were given in.
        std::optional<std::vector<KeyedCrl>> canonicalOrder(const std::vector<X509CrlPtr>& crls)
        {
            std::vector<KeyedCrl> keyed;
            keyed.reserve(crls.size());
            for (const auto& crl : crls)
            {
                auto issuer = issuerIdOf(crl.get());
                if (!issuer)
                {
                    return std::nullopt;
                }
                keyed.push_back({std::move(*issuer), crl.get()});
            }
            std::stable_sort(keyed.begin(),
                             keyed.end(),
                             [](const KeyedCrl& left, const KeyedCrl& right) { return left.issuer < right.issuer; });
            return keyed;
        }

        /// Passphrase callback that never answers: with OpenSSL's default one, an encrypted PEM
        /// block would stop the reader to ask for a passphrase on the controlling terminal.
        int refusePassphrase(char* /*buffer*/, int /*size*/, int /*rwflag*/, void* /*userdata*/)
        {
            return 0;
        }
    } // namespace

    void X509CrlDeleter::operator()(X509_CRL* crl) const noexcept
    {
        X509_CRL_free(crl);
    }

    bool IssuerId::operator==(const IssuerId& other) const
    {
        return std::tie(nameDer, keyId) == std::tie(other.nameDer, other.keyId);
    }

    bool IssuerId::operator!=(const IssuerId& other) const
    {
        return !(*this == other);
    }

    bool IssuerId::operator<(const IssuerId& other) const
    {
        // std::string compares through char_traits<char>, which orders as unsigned char: byte-wise.
        return std::tie(nameDer, keyId) < std::tie(other.nameDer, other.keyId);
    }

    std::string keyIdOf(const X509* ca)
    {
        if (ca == nullptr)
        {
            return {};
        }

        // Decoded from the extension itself rather than read through X509_get0_subject_key_id():
        // that accessor answers from the flags OpenSSL caches on the object, and the identity an
        // issuer is matched by must be what the certificate says now, not what was cached.
        int critical = 0;
        OctetStringPtr subjectKeyId {
            static_cast<ASN1_OCTET_STRING*>(X509_get_ext_d2i(ca, NID_subject_key_identifier, &critical, nullptr)),
            &ASN1_OCTET_STRING_free};
        if (subjectKeyId)
        {
            return bytesOf(subjectKeyId.get());
        }
        ERR_clear_error();

        // -1 is "absent". Anything else here is an extension that is present but repeated (-2) or
        // undecodable: falling back to the key digest would give this CA an identity its own
        // certificate does not claim, so it gets none, and no CRL can name it.
        if (critical != -1)
        {
            return {};
        }

        // RFC 5280 4.2.1.2 method 1: SHA-1 over the subjectPublicKey BIT STRING contents, which is
        // what X509_pubkey_digest hashes (not the whole SubjectPublicKeyInfo).
        std::array<unsigned char, EVP_MAX_MD_SIZE> digest {};
        unsigned int length = 0;
        if (X509_pubkey_digest(ca, EVP_sha1(), digest.data(), &length) != 1 || length == 0)
        {
            ERR_clear_error();
            return {};
        }
        return std::string {reinterpret_cast<const char*>(digest.data()), length};
    }

    std::optional<IssuerId> issuerIdOf(const X509_CRL* crl)
    {
        if (crl == nullptr)
        {
            return std::nullopt;
        }

        int critical = 0;
        AuthorityKeyIdPtr authorityKeyId {
            static_cast<AUTHORITY_KEYID*>(X509_CRL_get_ext_d2i(crl, NID_authority_key_identifier, &critical, nullptr)),
            &AUTHORITY_KEYID_free};
        // An AKI without a keyIdentifier (issuer name + serial only), or with an empty one, says
        // nothing a CA's key identifier could be matched against: the CRL has no usable issuer.
        if (!authorityKeyId || authorityKeyId->keyid == nullptr || ASN1_STRING_length(authorityKeyId->keyid) <= 0)
        {
            ERR_clear_error();
            return std::nullopt;
        }

        auto nameDer = nameDerOf(X509_CRL_get_issuer(crl));
        if (!nameDer)
        {
            return std::nullopt;
        }

        IssuerId issuer;
        issuer.nameDer = std::move(*nameDer);
        issuer.keyId = bytesOf(authorityKeyId->keyid);
        return issuer;
    }

    IssuerId issuerIdOf(const X509* ca)
    {
        IssuerId issuer;
        if (ca == nullptr)
        {
            return issuer;
        }

        // A subject that cannot be encoded leaves nameDer empty; a CRL's issuer never is (its
        // issuerIdOf() gives nullopt instead), so such a CA matches no CRL.
        issuer.nameDer = nameDerOf(X509_get_subject_name(ca)).value_or(std::string {});
        issuer.keyId = keyIdOf(ca);
        return issuer;
    }

    bool crlSignedBy(const X509_CRL* crl, const X509* ca)
    {
        if (crl == nullptr || ca == nullptr)
        {
            return false;
        }

        // The identity first: a signature only proves which key signed, and a CRL that names
        // another issuer verifies just as well under that key.
        const auto crlIssuer = issuerIdOf(crl);
        if (!crlIssuer || *crlIssuer != issuerIdOf(ca))
        {
            return false;
        }
        // A CA whose keyUsage leaves out cRLSign cannot issue CRLs (RFC 5280 4.2.1.3): a validator
        // that sees one fails every leaf of that CA. No keyUsage at all reads as every usage.
        if ((X509_get_key_usage(const_cast<X509*>(ca)) & KU_CRL_SIGN) == 0)
        {
            ERR_clear_error();
            return false;
        }

        EVP_PKEY* key = X509_get0_pubkey(ca);
        // X509_CRL_verify takes a non-const X509_CRL* (it may cache the encoding) but does not
        // modify the CRL in any observable way.
        const bool verifies = key != nullptr && X509_CRL_verify(const_cast<X509_CRL*>(crl), key) == 1;
        ERR_clear_error(); // a failed verification queues the reason; nothing here reports it
        return verifies;
    }

    std::string serialHexOf(const ASN1_INTEGER* serial)
    {
        // Never the absolute value: a negative serial is not the positive one with the same
        // digits, so it gets no representation at all rather than one that could collide.
        if (serial == nullptr || (ASN1_STRING_type(serial) & V_ASN1_NEG) != 0)
        {
            return {};
        }

        // The magnitude, big-endian. OpenSSL keeps it minimal when it decodes, but an INTEGER
        // built by hand can carry leading zero bytes, and the format has exactly one spelling per
        // value.
        const unsigned char* data = ASN1_STRING_get0_data(serial);
        const int length = ASN1_STRING_length(serial);
        std::size_t begin = 0;
        const auto size = (data != nullptr && length > 0) ? static_cast<std::size_t>(length) : 0U;
        while (begin < size && data[begin] == 0)
        {
            ++begin;
        }
        if (begin == size)
        {
            return "00";
        }

        static constexpr char kHex[] = "0123456789ABCDEF";
        std::string hex;
        hex.reserve((size - begin) * 2);
        for (std::size_t index = begin; index < size; ++index)
        {
            hex.push_back(kHex[data[index] >> 4]);
            hex.push_back(kHex[data[index] & 0x0F]);
        }
        return hex;
    }

    std::string serialHexOf(const X509* certificate)
    {
        if (certificate == nullptr)
        {
            return {};
        }
        return serialHexOf(X509_get0_serialNumber(certificate));
    }

    bool serialLess(const std::string& left, const std::string& right)
    {
        // Whole bytes without leading zeros: a longer string is a larger number, and among equal
        // lengths upper-case hex orders the same as the values it spells.
        if (left.size() != right.size())
        {
            return left.size() < right.size();
        }
        return left < right;
    }

    std::vector<std::string> revokedSerialsOf(const X509_CRL* crl)
    {
        std::vector<std::string> serials;
        if (crl == nullptr)
        {
            return serials;
        }

        // X509_CRL_get_REVOKED takes a non-const X509_CRL* but only returns the stack it holds.
        const STACK_OF(X509_REVOKED)* revoked = X509_CRL_get_REVOKED(const_cast<X509_CRL*>(crl));
        const int count = revoked != nullptr ? sk_X509_REVOKED_num(revoked) : 0;
        serials.reserve(count > 0 ? static_cast<std::size_t>(count) : 0U);
        for (int index = 0; index < count; ++index)
        {
            const X509_REVOKED* entry = sk_X509_REVOKED_value(revoked, index);
            if (entry != nullptr)
            {
                serials.push_back(serialHexOf(X509_REVOKED_get0_serialNumber(entry)));
            }
        }

        // Sorted with serialLess() so the set algorithms callers run over two of these agree with
        // the order they were built in.
        std::sort(serials.begin(), serials.end(), serialLess);
        serials.erase(std::unique(serials.begin(), serials.end()), serials.end());
        return serials;
    }

    std::optional<std::int64_t> crlNumberOf(const X509_CRL* crl)
    {
        if (crl == nullptr)
        {
            return std::nullopt;
        }

        int critical = 0;
        IntegerPtr number {static_cast<ASN1_INTEGER*>(X509_CRL_get_ext_d2i(crl, NID_crl_number, &critical, nullptr)),
                           &ASN1_INTEGER_free};
        if (!number)
        {
            ERR_clear_error();
            return std::nullopt;
        }
        if ((ASN1_STRING_type(number.get()) & V_ASN1_NEG) != 0)
        {
            return std::nullopt;
        }

        std::int64_t value = 0;
        if (ASN1_INTEGER_get_int64(&value, number.get()) != 1 || value < 0)
        {
            // Larger than int64: the CRL Number goes up to 20 octets, this model does not.
            ERR_clear_error();
            return std::nullopt;
        }
        return value;
    }

    std::filesystem::path crlPathFor(const std::filesystem::path& bundlePath)
    {
        const auto directory = bundlePath.parent_path();
        if (directory.empty())
        {
            return std::filesystem::path {"crl.pem"};
        }
        return directory / "crl.pem";
    }

    PemCrls readPemCrls(std::string_view pem)
    {
        PemCrls result;

        // Checked before the BIO exists, so the size handed to it always fits in an int.
        if (pem.size() > static_cast<std::size_t>(INT_MAX))
        {
            return result;
        }

        // Errors left over from an unrelated call must not decide how this read ended.
        ERR_clear_error();

        // An empty view may carry a null data(), which BIO_new_mem_buf() refuses: nothing to read.
        if (pem.empty())
        {
            result.readToEnd = true;
            return result;
        }

        BioPtr bio {BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free};
        if (!bio)
        {
            ERR_clear_error();
            return result;
        }

        // PEM_read_bio_X509_CRL skips blocks of other types without decoding their DER (it does
        // decode their base64, so corrupt base64 in a foreign block still stops it). It fails at
        // end of input with a "no start line" error; any other reason means a block it could not
        // decode. An encrypted block asks the passphrase callback, which refuses: that is a read
        // failure, never a prompt on the terminal.
        std::vector<X509CrlPtr> crls;
        for (X509CrlPtr crl {PEM_read_bio_X509_CRL(bio.get(), nullptr, &refusePassphrase, nullptr)}; crl;
             crl.reset(PEM_read_bio_X509_CRL(bio.get(), nullptr, &refusePassphrase, nullptr)))
        {
            crls.push_back(std::move(crl));
        }

        // Only the LAST error decides, as in parseBundle(): a CRL that decoded can leave ASN.1
        // complaints about a non-critical extension behind it, and those do not make the input
        // unreadable -- the caller judges what it needs from each CRL. The library is checked
        // along with the reason, since reason codes are only unique within one library.
        const unsigned long last = ERR_peek_last_error();
        const bool readToEnd = ERR_GET_LIB(last) == ERR_LIB_PEM && ERR_GET_REASON(last) == PEM_R_NO_START_LINE;
        ERR_clear_error();
        if (!readToEnd)
        {
            return result;
        }

        result.crls = std::move(crls);
        result.readToEnd = true;
        return result;
    }

    ParsedCrlFile parseCrlFile(std::string_view pem)
    {
        ParsedCrlFile result;
        if (pem.empty())
        {
            // Nothing to misunderstand: an empty document is well formed and carries no CRL. It is
            // the only input that is: anything else that yields no CRL is a damaged file, and a
            // caller must never read a damaged file as "nothing revoked".
            result.wellFormed = true;
            return result;
        }

        // Checked before anything is read: a CRL file is never that large.
        if (pem.size() > kMaxCrlBytes)
        {
            return result;
        }

        // The reader skips blocks of other types; the canonical comparison below rejects any file
        // that had one.
        auto [crls, readToEnd] = readPemCrls(pem);
        if (!readToEnd)
        {
            return result;
        }

        // Non-empty input without a single CRL (text, whitespace, raw DER, a CRL under another
        // label) is not an empty revocation list: it is a file we do not understand.
        if (crls.empty())
        {
            return result;
        }

        // Every CRL has to be attributable to exactly one issuer and carry a number to be ordered
        // by; one that does not, or a second CRL for the same issuer, makes the whole file one
        // we do not understand, and nothing is taken from it.
        std::vector<std::pair<IssuerId, X509CrlPtr>> keyed;
        keyed.reserve(crls.size());
        for (auto& crl : crls)
        {
            auto issuer = issuerIdOf(crl.get());
            if (!issuer || !crlNumberOf(crl.get()))
            {
                ERR_clear_error();
                return result;
            }
            keyed.emplace_back(std::move(*issuer), std::move(crl));
        }
        ERR_clear_error();

        std::sort(
            keyed.begin(), keyed.end(), [](const auto& left, const auto& right) { return left.first < right.first; });
        const auto duplicate = std::adjacent_find(
            keyed.begin(), keyed.end(), [](const auto& left, const auto& right) { return left.first == right.first; });
        if (duplicate != keyed.end())
        {
            return result;
        }

        std::vector<X509CrlPtr> ordered;
        ordered.reserve(keyed.size());
        for (auto& entry : keyed)
        {
            ordered.push_back(std::move(entry.second));
        }

        // The file must be exactly what serializeCrls() writes for the CRLs read from it, byte for
        // byte. The PEM reader skips as plain text anything it does not recognize as a block --
        // stray text, a block of another type, and also a CRL whose header line was shifted,
        // indented or cut -- so a damaged file can read as a smaller, perfectly valid set. No
        // heuristic over the markers closes every such case; the comparison does, because every
        // lost block, every extra byte and every out-of-order CRL changes the output. Legitimate
        // input always passes: only serializeCrls() ever produces a CRL file.
        const auto canonical = serializeCrls(ordered);
        ERR_clear_error();
        if (canonical != pem)
        {
            return result;
        }

        result.crls = std::move(ordered);
        result.wellFormed = true;
        return result;
    }

    std::string serializeCrls(const std::vector<X509CrlPtr>& crls)
    {
        const auto ordered = canonicalOrder(crls);
        if (!ordered)
        {
            ERR_clear_error();
            return {};
        }

        BioPtr bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio)
        {
            ERR_clear_error();
            return {};
        }

        for (const auto& entry : *ordered)
        {
            // PEM_write_bio_X509_CRL takes a non-const X509_CRL* but only encodes it.
            if (PEM_write_bio_X509_CRL(bio.get(), const_cast<X509_CRL*>(entry.crl)) != 1)
            {
                ERR_clear_error();
                return {};
            }
        }

        char* data = nullptr;
        const long length = BIO_get_mem_data(bio.get(), &data);
        return (data != nullptr && length > 0) ? std::string {data, static_cast<std::size_t>(length)} : std::string {};
    }

    std::string crlContentSha256(const std::vector<X509CrlPtr>& crls)
    {
        std::vector<std::string> encodings;
        encodings.reserve(crls.size());
        for (const auto& crl : crls)
        {
            auto der = crlDerOf(crl.get());
            if (!der)
            {
                // Same rule as contentSha256(): a fingerprint over part of the set is worse than
                // none, because it would name a set nobody holds.
                return {};
            }
            encodings.push_back(std::move(*der));
        }

        // Byte-wise order of the encodings (std::string compares as unsigned char, a prefix
        // first), deliberately not serializeCrls()'s issuer order: anyone holding the served PEM
        // recomputes this from the DER alone, without having to rebuild issuer identities.
        std::sort(encodings.begin(), encodings.end());

        std::string content;
        for (const auto& der : encodings)
        {
            content += der;
        }
        return sha256Hex(content);
    }

    CertificateFacts describe(const X509* certificate, const X509* leaf)
    {
        CertificateFacts facts;
        if (certificate == nullptr)
        {
            return facts;
        }

        facts.subject = oneline(X509_get_subject_name(certificate));
        facts.issuer = oneline(X509_get_issuer_name(certificate));
        facts.identity = identityOf(certificate);
        facts.notBefore = asUnixTime(X509_get0_notBefore(certificate));
        facts.notAfter = asUnixTime(X509_get0_notAfter(certificate));
        // X509_check_ca takes a non-const X509* (it caches the extension flags it decodes).
        facts.isCa = X509_check_ca(const_cast<X509*>(certificate)) > 0;
        facts.signsLeaf = caSignsLeaf(certificate, leaf);
        ERR_clear_error(); // a failed X509_verify queues a signature error
        return facts;
    }

} // namespace ca_bundle
