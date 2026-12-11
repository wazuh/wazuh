/*
 * Wazuh CA bundle library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _CA_BUNDLE_HPP
#define _CA_BUNDLE_HPP

/**
 * @file ca_bundle.hpp
 * @brief The CA bundle (`/etc/wazuh-manager/certs/root-ca.pem`) as a value: its certificates, its publication
 *        block, and the guards that decide whether it may be vouched for.
 *
 * One library so the manager and the `wazuh-manager-certs` tool answer the questions about that
 * file with the same code instead of two implementations that drift: what certificates does it
 * carry, what content do they hash to, does the certificate the listener serves CHAIN to any of
 * them, and was it stamped by the tool. Extracted from remoted's tlsCertificateStatus.{hpp,cpp},
 * which had every one of these but the block (issue #39319).
 *
 * Pure functions over bytes and X509 objects: no file reads, no logging, no configuration. The
 * caller reads the file (remoted through its bounded, injectable reader), decides what to do with
 * the verdict, and -- only in the tool -- writes it back.
 *
 * Only <openssl/types.h> is pulled in here, so X509 stays an incomplete type for this header's
 * includers and the OpenSSL API does not leak into every consumer.
 */

#include <openssl/types.h>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ca_bundle
{
    /// Deleter kept out of line so X509 can stay incomplete for the header's includers.
    struct X509Deleter
    {
        void operator()(X509* certificate) const noexcept;
    };

    /// Owning X509 handle.
    using X509Ptr = std::unique_ptr<X509, X509Deleter>;

    /**
     * @brief The publication block `wazuh-manager-certs` stamps into the bundle, as `##` comment
     *        lines -- the only writer there is.
     *
     * `publication` is the Unix timestamp the tool assigned (the generation an agent is told
     * about); `contentSha256` is contentSha256() over the certificates the block describes, which
     * is what makes the stamp non-transferable between bundles; `updated` is the RFC 3339 time of
     * the write and `writtenBy` names the writer. The last two are for the operator reading the
     * file: nothing is decided from them.
     */
    struct PublicationBlock
    {
        std::int64_t publication {0};
        std::string contentSha256;
        std::string updated;
        std::string writtenBy;
    };

    /**
     * @brief Outcome of parsing bundle bytes: the certificates found, whether the input ended
     *        cleanly, and the publication block if the document carries one.
     *
     * `wellFormed` is false when the reader stopped on something it could not decode instead of at
     * end of input. The distinction matters for what we publish: a file we do not fully understand
     * is refused whole rather than served up to its first bad block (issue #39078, H01), so a
     * document that is not well formed comes back with no certificates at all.
     *
     * `block` absent means "not published" -- an ordinary CA file, the state every bundle is in
     * before the tool ever stamps it -- which is a different thing from a bundle whose block does
     * not describe its certificates. vouch() keeps them apart.
     */
    struct ParsedBundle
    {
        std::vector<X509Ptr> certificates;
        bool wellFormed {false};
        std::optional<PublicationBlock> block;
    };

    /**
     * @brief Read every CERTIFICATE block, and the publication block, out of PEM bytes in memory.
     *
     * Non-certificate blocks (a key, a CRL) are skipped by OpenSSL's PEM reader, so a bundle or a
     * combined file yields exactly its certificates -- and, because the caller serialises these
     * objects back instead of forwarding the bytes, nothing else can ever leave through them.
     *
     * The publication block is looked for in ANY position: before the certificates, between two of
     * them or after the last one, because `##` lines are comments to every PEM reader and an
     * operator may have appended a certificate after the stamp. The first complete block wins; a
     * `##` line that does not begin one is a comment like any other. An empty document is well
     * formed and carries nothing.
     */
    ParsedBundle parseBundle(std::string_view pem);

    /**
     * @brief PEM text containing @p certificates and nothing else.
     *
     * What `GET /cacerts` and the tool publish: a document this process built from parsed X.509
     * objects, not a file it forwarded. Certificates come out in the order given. Empty when any
     * of them cannot be serialised -- a partial document is never worth publishing.
     */
    std::string serializeCertificates(const std::vector<X509Ptr>& certificates);

    /**
     * @brief Hex SHA-256 of what @p certificates ARE, independent of how they were written down.
     *
     * The DER encoding of each certificate, sorted by those bytes, concatenated, hashed: two
     * bundles that carry the same certificates in another order, with other line wrapping or with
     * comments in between hash the same, and changing one byte of one certificate changes the hash
     * (RF-1). That is what lets the publication block be checked against the certificates it
     * claims to describe, and what makes re-stamping an unchanged bundle a no-op.
     *
     * Lowercase hex. Empty when a certificate cannot be encoded, which no block can ever match.
     */
    std::string contentSha256(const std::vector<X509Ptr>& certificates);

    /**
     * @brief `"x509-sha256:<hex>"` -- SHA-256 of @p certificate's DER encoding, for logs, registry
     *        entries and the tool's `inspect` output.
     *
     * The same string an operator gets from `openssl x509 -outform der | sha256sum`, prefixed with
     * the algorithm so a future one can be told apart. Empty for a null certificate.
     */
    std::string identityOf(const X509* certificate);

    /**
     * @brief Whether @p leaf CHAINS to one of @p cas: a real validation (`X509_STORE` with the
     *        bundle as its trust anchors, `X509_STORE_CTX`, `X509_verify_cert()`), not a signature
     *        check.
     *
     * The question `GET /cacerts` and the publication need answered is "would the PEM I am about to
     * hand out let an agent trust the certificate I am serving", and only a chain validation answers
     * it. A signature check does not: a certificate carrying the SAME public key under ANOTHER
     * subject verifies the leaf's signature while the leaf names the other one as its issuer, so it
     * never chains and no agent can use it -- and remoted would have announced it as published all
     * the same (issue #39319, C33).
     *
     * Verified with OpenSSL's DEFAULT flags -- deliberately WITHOUT `X509_V_FLAG_PARTIAL_CHAIN`, so
     * a trust anchor has to be a self-signed root. That is how the OpenSSL of an agent that
     * bootstrapped from this bundle verifies: with no trust settings of its own, only a self-signed
     * certificate of its CA file is trusted, so a bundle holding just a (non-self-signed)
     * intermediate would fail that agent's handshake and must not be announced as publishable here.
     * A self-signed leaf listed as its own CA still chains: it is its own anchor, at depth 0.
     *
     * Default flags also mean the validity WINDOW and `basicConstraints` of everything on the path
     * are checked, which is a behaviour change from the signature check this replaced: an EXPIRED
     * CA, a not-yet-valid one and a signer without `CA:TRUE` no longer count, and neither does a
     * bundle whose served leaf has itself expired. All of them are anchors an agent could not use,
     * so the stricter answer is the correct one -- but a bundle that was publishable yesterday can
     * stop being publishable today with no file having changed, so a caller that caches this answer
     * has to judge it again on the clock. @p at pins the instant the validity windows are judged
     * at (such a caller, and the tests); empty means OpenSSL's own clock.
     *
     * What this does NOT check is the certificate's PURPOSE (`serverAuth` EKU): remoted's
     * chainValidates() is the operator-facing verdict that adds it, and relaxes the anchor rule with
     * `X509_V_FLAG_PARTIAL_CHAIN` at the same time, so neither verdict subsumes the other.
     * describe()'s `signsLeaf` stays the plain signature fact, for the tool's diagnostics.
     */
    bool
    leafChainsToAnyCa(const X509* leaf, const std::vector<X509Ptr>& cas, std::optional<std::time_t> at = std::nullopt);

    /**
     * @brief leafChainsToAnyCa() with every validity window left out (`X509_V_FLAG_NO_CHECK_TIME`).
     *
     * Tells a bundle the clock is holding back from one that is wrong: when leafChainsToAnyCa()
     * says no and this says yes, only a date stands between the leaf and an anchor of @p cas, so
     * the same bytes chain once that window opens (or chained until it closed).
     */
    bool leafChainsToAnyCaIgnoringDates(const X509* leaf, const std::vector<X509Ptr>& cas);

    /// How many certificates a bundle may carry to be vouched for (spike #39277, D5).
    constexpr std::size_t kMaxCertificates = 6;

    /// How many bytes the serialised bundle may take to be vouched for (spike #39277, D5).
    constexpr std::size_t kMaxSerializedBytes = 8191;

    /// Why vouch() refused, in the order it evaluates them. `none` means it did not.
    ///
    /// `no_ca_signs_leaf` keeps its name from when the guard was a signature check: what it means
    /// since C33 is leafChainsToAnyCa()'s answer -- the served leaf does not CHAIN to any CA of the
    /// bundle -- which also covers an expired or non-CA signer. The spelling is what callers'
    /// switches, logs and exit codes are written against, so it was not renamed with the function.
    enum class GuardFailure
    {
        none,
        no_certificates,
        no_block,
        hash_mismatch,
        no_ca_signs_leaf,
        too_many_certificates,
        too_many_bytes
    };

    /// vouch()'s verdict: the publication to tell agents about, or 0 and the guard that refused.
    struct Vouch
    {
        std::int64_t publication {0};
        GuardFailure failure {GuardFailure::none};
    };

    /**
     * @brief Whether this bundle may be published as @p leaf's trust anchor, and under which
     *        generation (RF-2).
     *
     * Evaluates in this order and stops at the first guard that fails: `no_certificates` →
     * `no_block` → `hash_mismatch` (the block's hash against contentSha256() of the certificates
     * parsed) → `no_ca_signs_leaf` (leafChainsToAnyCa(); with @p leaf null the guard FAILS -- with
     * no served certificate to check against, nothing is vouched for) → `too_many_certificates` →
     * `too_many_bytes` (@p serializedBytes, what the caller would actually hand out).
     *
     * Only a bundle that passes all of them gets its block's publication; anything else is 0 plus
     * the cause, and 0 is what an agent reads as "this manager has no published bundle". The
     * `no_block` case is the one that means "not published yet" rather than "broken", which is
     * what separates an INFO from a WARN in the caller's logs. @p at is handed to the chain guard:
     * it is the only guard with a date term.
     */
    Vouch vouch(const ParsedBundle& bundle,
                const X509* leaf,
                std::size_t serializedBytes,
                std::optional<std::time_t> at = std::nullopt);

    /**
     * @brief vouch() with the chain guard's answer already known: @p leafChains stands in for
     *        leafChainsToAnyCa(), and every other guard and the order are the same.
     *
     * For a caller that needs that answer anyway -- remoted decides its `503` from it -- so the
     * chain is verified once per judgement instead of twice. vouch() is this with the
     * verification done for it; a caller that passes an answer about other certificates or
     * another instant gets a verdict about those.
     */
    Vouch vouchGivenChain(const ParsedBundle& bundle, bool leafChains, std::size_t serializedBytes);

    /**
     * @brief The block's eight `##` lines, ready to be written above the certificates.
     *
     * Only `wazuh-manager-certs` writes these: neither remoted nor any other daemon stamps a
     * bundle (README, "Public API"). Round-trips through parseBundle().
     */
    std::string renderBlock(const PublicationBlock& block);

    // ---------------------------------------------------------------------------------------
    // CRL model: the revocation lists `wazuh-manager-certs revoke` writes next to the bundle
    // (`crl.pem`) and remoted serves on GET /crl. Same rules as above: pure functions over bytes
    // and OpenSSL objects, no file reads, no logging. Null pointers never crash: every function
    // documents what it returns for one.
    // ---------------------------------------------------------------------------------------

    /// Largest serialized CRL set the tool writes and remoted reads or serves, in bytes.
    constexpr std::size_t kMaxCrlBytes = 64 * 1024;

    /// Deleter kept out of line so X509_CRL can stay incomplete for the header's includers.
    struct X509CrlDeleter
    {
        void operator()(X509_CRL* crl) const noexcept;
    };

    /// Owning X509_CRL handle.
    using X509CrlPtr = std::unique_ptr<X509_CRL, X509CrlDeleter>;

    /**
     * @brief Who issued a CRL, or who a CA is, as one comparable value.
     *
     * `nameDer` is the raw `i2d_X509_NAME` encoding of the name (never a canonical comparison such
     * as `X509_NAME_cmp`), `keyId` the raw key identifier bytes (not hex). Two CAs with the same
     * subject and different keys are different issuers. Ordered byte-wise on (`nameDer`, `keyId`).
     */
    struct IssuerId
    {
        std::string nameDer;
        std::string keyId;

        bool operator==(const IssuerId& other) const;
        bool operator!=(const IssuerId& other) const;
        bool operator<(const IssuerId& other) const;
    };

    /**
     * @brief The key identifier of @p ca, as raw bytes.
     *
     * The octets of its Subject Key Identifier extension, read with
     * `X509_get_ext_d2i(NID_subject_key_identifier)` (never through OpenSSL's cached accessor);
     * without that extension, the SHA-1 of the subjectPublicKey BIT STRING contents
     * (`X509_pubkey_digest`, RFC 5280 4.2.1.2 method 1). An extension that is present but empty,
     * repeated or undecodable gives an empty string -- never the fallback -- so no CRL can match that
     * CA. Null gives an empty string.
     */
    std::string keyIdOf(const X509* ca);

    /// The issuer of @p crl: its issuer name and the key identifier of its Authority Key
    /// Identifier extension. std::nullopt for a null CRL or one without an AKI key identifier.
    std::optional<IssuerId> issuerIdOf(const X509_CRL* crl);

    /// @p ca as an issuer: its subject name and keyIdOf(). Null gives a default IssuerId.
    IssuerId issuerIdOf(const X509* ca);

    /**
     * @brief Whether @p ca issued @p crl: issuerIdOf(crl) == issuerIdOf(ca), @p ca may sign CRLs
     *        (its keyUsage, when it has one, includes cRLSign) AND the CRL's signature verifies
     *        with @p ca's public key.
     *
     * The signature alone is not enough: a CRL naming another issuer verifies under any key that
     * signed it. False for any null argument.
     */
    bool crlSignedBy(const X509_CRL* crl, const X509* ca);

    /**
     * @brief A serial number in the one format every CRL comparison uses.
     *
     * Upper-case hex of the value in whole bytes, without extra leading zero bytes ("0A", "0100");
     * zero is "00". A negative or null serial gives an empty string, which sorts first under
     * serialLess(); callers that revoke a certificate refuse one whose serial is empty.
     */
    std::string serialHexOf(const ASN1_INTEGER* serial);

    /// serialHexOf() of @p certificate's serial number. Null gives an empty string.
    std::string serialHexOf(const X509* certificate);

    /**
     * @brief Numeric order of serialHexOf() strings: shorter first, then lexicographic.
     *
     * This is NOT std::string's operator<, so set algorithms over revokedSerialsOf() results
     * (std::includes, std::set_difference) must be given this comparator.
     */
    bool serialLess(const std::string& left, const std::string& right);

    /// Every revoked serial of @p crl in serialHexOf() format, sorted with serialLess() and
    /// without duplicates. Null gives an empty vector.
    std::vector<std::string> revokedSerialsOf(const X509_CRL* crl);

    /// The CRL Number extension of @p crl. std::nullopt when it is absent, negative, does not fit
    /// in int64, or @p crl is null.
    std::optional<std::int64_t> crlNumberOf(const X509_CRL* crl);

    /// The CRL file that belongs to @p bundlePath: `crl.pem` in the bundle's own directory
    /// (`crl.pem` alone when the bundle path has no directory).
    std::filesystem::path crlPathFor(const std::filesystem::path& bundlePath);

    /// What readPemCrls() read.
    struct PemCrls
    {
        std::vector<X509CrlPtr> crls; ///< Every `X509 CRL` block, in the order of the input.
        bool readToEnd {false}; ///< False: a block could not be decoded (or asked for a passphrase); `crls` is empty.
    };

    /// Every `X509 CRL` block of @p pem. Text and blocks of other types are skipped, so this is NOT
    /// the reader of crl.pem (parseCrlFile() is, and it stays exact). Never prompts; clears the
    /// OpenSSL error queue before and after. Input larger than INT_MAX bytes is not read.
    PemCrls readPemCrls(std::string_view pem);

    /// What parseCrlFile() read.
    struct ParsedCrlFile
    {
        std::vector<X509CrlPtr> crls; ///< In canonical order (IssuerId ascending); empty unless wellFormed.
        bool wellFormed {false};
    };

    /**
     * @brief Read a CRL file: the X509 CRL blocks of a document that must be canonical.
     *
     * Canonical means EXACTLY serializeCrls() of the CRLs it contains, byte for byte: only
     * `wazuh-manager-certs` writes `crl.pem` and only serializeCrls() produces the body of GET /crl,
     * so legitimate input always is. Anything else -- an edit, stray text, a block of another type,
     * indentation, CRLs out of order -- is not well formed. Rejecting by exact bytes is what keeps a
     * damaged file from ever reading as a smaller set: a caller that keeps its last good set
     * (remoted) or refuses to overwrite revocations (the tool) must never take a damaged file for
     * "fewer revocations". The only input that is well formed and carries no CRL is the EMPTY one.
     * What exact bytes cannot see: a file missing a WHOLE block is canonical for the blocks left,
     * and a file truncated to zero bytes is the empty set; the tool only ever replaces the file
     * atomically, so neither is a way it gets damaged.
     *
     * Also not well formed: input larger than kMaxCrlBytes (never read); a read that does not end
     * cleanly (the LAST queued error must be the PEM library's PEM_R_NO_START_LINE), which covers an
     * encrypted block -- the passphrase callback refuses, so reading never prompts on a terminal;
     * a CRL without an AKI key identifier; a CRL without a usable crlNumberOf(); two CRLs with the
     * same IssuerId. When the input is read, the OpenSSL error queue is cleared before and after. When not well
     * formed, `crls` is empty.
     */
    ParsedCrlFile parseCrlFile(std::string_view pem);

    /// PEM of @p crls in canonical order (IssuerId ascending), whatever order they come in.
    /// Empty if any element is null or has no issuerIdOf() -- and also for an empty set, so a
    /// caller that may hold none checks `crls.empty()` first instead of reading "" as a failure.
    std::string serializeCrls(const std::vector<X509CrlPtr>& crls);

    /**
     * @brief The CRL fingerprint published as `crl_generation` and `Wazuh-CRL-Digest`.
     *
     * Lower-case hex SHA-256 of the DER encodings of @p crls, sorted byte-wise (unsigned, the
     * shorter first on a common prefix) and concatenated without a separator -- the order of the
     * hash is NOT the order of serializeCrls(). Anyone holding the served PEM recomputes it. An
     * empty set gives the SHA-256 of the empty string; an element that is null or cannot be
     * encoded gives an empty string.
     */
    std::string crlContentSha256(const std::vector<X509CrlPtr>& crls);

    /// What describe() found about one certificate of a bundle.
    struct CertificateFacts
    {
        std::string subject;
        std::string issuer;
        std::string identity;
        std::time_t notBefore {0};
        std::time_t notAfter {0};
        bool isCa {false};
        bool signsLeaf {false};
    };

    /**
     * @brief The facts an operator needs about @p certificate, for the tool's inspect/check/add.
     *
     * `signsLeaf` is the plain SIGNATURE fact for this certificate alone (`X509_verify` against its
     * public key), so a bundle's facts say which of its CAs holds the listener's signature up. It
     * is deliberately NOT leafChainsToAnyCa()'s question: a certificate can sign the leaf and not
     * be an anchor it chains to (another subject, an expired window, no `CA:TRUE`), and telling an
     * operator those two apart is the whole value of the tool's `inspect`/`check` output. Null
     * @p leaf leaves it false. Dates are UTC seconds since the epoch, negative for a
     * date before 1970 -- kept as-is, never clamped -- and 0 only when the underlying ASN.1 time
     * could not be converted at all, not as a stand-in for "before 1970" or "midnight 1970-01-01".
     * A null @p certificate gives default-constructed facts.
     */
    CertificateFacts describe(const X509* certificate, const X509* leaf);

} // namespace ca_bundle

#endif // _CA_BUNDLE_HPP
