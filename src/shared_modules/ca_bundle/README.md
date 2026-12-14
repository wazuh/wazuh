# ca_bundle — the CA bundle as a value

Static C++17 library over the manager's CA bundle (`/etc/wazuh-manager/certs/root-ca.pem`): what certificates it
carries, what content they hash to, whether the certificate the HTTPS listener serves **chains** to
any of them, and whether the bundle was stamped by `wazuh-manager-certs`. It also models the revocation lists kept next to the
bundle (`crl.pem`, see "CRL file model"). Pure functions over bytes and
`X509` objects — **no file reads, no logging, no configuration, no OpenSSL API in its public
header** (`X509` stays an incomplete type, as in remoted's `tlsCertificateStatus.hpp`).

It is not a certificate store and it never writes a file: the caller reads the bundle — remoted
through its own bounded, injectable reader — and at runtime only `wazuh-manager-certs` writes one
back (the credential resolver creates the initial, unstamped `root-ca.pem` from the manager's CA, only
at `--install` and only when it is absent, without this library — `check_bundle()` in
`src/init/credentials/wazuh-manager-resolve-credentials.py`). It does
verify one thing, because the publication depends on it: whether the served leaf chains to the bundle
(`leafChainsToAnyCa()`, C33). The operator-facing chain verdict, which also weighs the server
purpose, stays in remoted's `chainValidates()`.

Consumers: `remoted_module` (linked inside `libremoted_module.so`, see
[its README](../../remoted/remoted_module/README.md)) and `manager_certs_core`, the library behind
the `wazuh-manager-certs` tool (it links `ca_bundle` PUBLIC, see
[its README](../manager_certs/README.md)). It exists because those two must answer the same questions with the
same code: the tool stamps a publication the manager then has to agree with, and two
implementations of "is this bundle publishable" would drift into an agent trusting a CA the
manager never vouched for.

The library has no operator surface of its own (no configuration, no log line, no command). What an
operator sees of it is documented with its consumers: the stamped bundle, the guards and their WARN
lines in the [CA Rotation Runbook](../../../docs/ref/modules/remoted/ca-rotation.md), and the
publication, content hash, limits and chain verdicts the listener reports in
[Certificate validity](../../../docs/ref/modules/remoted/certificate-validity.md).

## Requirements

### Functional

| ID | Requirement | Status |
|----|-------------|--------|
| RF-1 | `contentSha256()` identifies the SET of certificates: independent of their order in the document and of the PEM wrapping, sensitive to one changed byte | kept |
| RF-2 | `vouch()` returns a publication only when every guard passes, and otherwise 0 plus the first guard that failed, in a fixed order | kept |
| RF-3 | `parseBundle()` finds the publication block in any position of the document (the first complete one wins) and reports its absence as `nullopt` | kept |
| RF-4 | A document that is not well formed yields NO certificates at all (parity with the `parseCertificates()` this was extracted from) | kept |
| RF-5 | `renderBlock()` output round-trips through `parseBundle()`, and is loadable by OpenSSL and Python's `ssl` as an ordinary CA file | kept |

### Non-functional

| ID | Requirement | Status |
|----|-------------|--------|
| RNF-1 | OpenSSL only (the vendored `src/external/openssl`), no logging and no I/O: usable from a daemon thread and from a CLI alike | kept |
| RNF-2 | The public header pulls in `<openssl/types.h>` and nothing else of OpenSSL | kept |

## Design decisions

| ID | Decision | Why |
|----|----------|-----|
| D-1 | The hash covers the DER encodings **sorted by their own bytes**, concatenated | The publication has to survive an operator reordering or rewrapping the file; only the certificates themselves may change it (RF-1) |
| D-2 | The publication block is `##` comment lines, scanned in any position | `##` is a comment to every PEM reader, so a stamped bundle stays a valid CA file, and an operator may have appended a certificate after the stamp |
| D-3 | A block that is incomplete, or whose publication is not a number, is **no block** | Half a stamp is not a stamp: the bundle then reads as "never published" (INFO for the caller) rather than as broken (WARN), which is the distinction `no_block` vs the other guards carries |
| D-4 | `vouch()` fails with `no_ca_signs_leaf` when `leaf == nullptr` | With no served certificate to check against, nothing is vouched for — fail closed |
| D-5 | `serializedBytes` is a **parameter** of `vouch()`, not something it computes | The cap is about what the caller would actually hand out over HTTP, which only the caller knows (it may add nothing, or a legacy wrapper) |
| D-6 | `chainValidates()` stayed in remoted | It answers an operator-facing question — since C33 the difference is narrow but real: it adds the server **purpose** and relaxes the anchor rule with `X509_V_FLAG_PARTIAL_CHAIN`, so neither verdict subsumes the other, and no decision of this library or of the tool depends on it |
| D-7 | The library is STATIC and has no state | Two very different consumers (a long-lived daemon and a short-lived CLI); nothing here is worth a shared object or a singleton |
| D-8 (C33) | The guard is a real chain validation (`X509_STORE` + `X509_verify_cert()`), with OpenSSL's **default flags**: no `X509_V_FLAG_PARTIAL_CHAIN`, so the anchor must be a self-signed root | A signature check passed a certificate holding the issuer's key under another subject, which no agent can chain to — remoted announced an unusable anchor as published. Default flags are what an agent's own OpenSSL applies (with no trust settings of its own, only a self-signed certificate of its CA file is trusted), so the verdict here is the verdict there |

## Layout

```
src/shared_modules/ca_bundle/
├── include/ca_bundle/ca_bundle.hpp  # the whole public API (see below)
├── src/ca_bundle.cpp                # implementation; the PEM/DER/OpenSSL details live only here
├── test/
│   ├── ca_bundle_test.cpp           # ca_bundle_utest (GTest), suite CaBundleTest
│   ├── crl_test.cpp                 # ca_bundle_utest (GTest), the CRL model's suites (see Tests)
│   ├── testPki.hpp                  # in-memory throwaway PKI (bounded copy, see Tests)
│   └── CMakeLists.txt               # ctest labels: ca_bundle_utest;ca_bundle
└── CMakeLists.txt                   # STATIC + `crypto` (vendored OpenSSL) PUBLIC
```

## Public API

| Symbol | What it answers |
|---|---|
| `X509Deleter` / `X509Ptr` | Owning `X509` handle; the type every bundle is a `std::vector` of |
| `parseBundle(pem) -> ParsedBundle` | The certificates, whether the document was understood whole (`wellFormed`), and the publication block if there is one |
| `serializeCertificates(certs) -> string` | The PEM document to publish: built from parsed objects, never forwarded bytes |
| `contentSha256(certs) -> string` | Lowercase hex SHA-256 of the sorted DER encodings (RF-1) |
| `identityOf(cert) -> string` | `"x509-sha256:<hex>"` of one certificate's DER, for logs and the registry |
| `leafChainsToAnyCa(leaf, cas, at?) -> bool` | Whether the served certificate CHAINS to a certificate of the bundle — `X509_verify_cert()` with default flags, so dates, `basicConstraints` and a self-signed anchor are all required (what decides `GET /cacerts`' 503 and the published generation). `at` pins the instant the validity windows are judged at; omitted, OpenSSL uses the current time |
| `leafChainsToAnyCaIgnoringDates(leaf, cas) -> bool` | The same verification with `X509_V_FLAG_NO_CHECK_TIME`: when it says yes and `leafChainsToAnyCa()` says no, only a validity window stands between the leaf and an anchor (remoted records a clock-held bundle's generation from this) |
| `vouch(bundle, leaf, bytes, at?) -> Vouch` | The publication to advertise, or 0 and the `GuardFailure` that refused (RF-2); `at` reaches the chain guard, the only one with a date term |
| `vouchGivenChain(bundle, leafChains, bytes) -> Vouch` | `vouch()` with the chain guard's answer handed in, for a caller that verified the chain anyway (remoted's `503`); same guards, same order, one verification instead of two |
| `renderBlock(block) -> string` | The eight `##` lines; only `wazuh-manager-certs` writes them |
| `describe(cert, leaf) -> CertificateFacts` | Subject, issuer, identity, validity window, `isCa`, `signsLeaf` (the plain **signature** fact, deliberately not the chain verdict) — the tool's `inspect`/`check` |
| `kMaxCertificates` (6), `kMaxSerializedBytes` (8191) | The caps `vouch()` enforces |
| `kMaxCrlBytes` (64 KiB) | Largest serialized CRL set the tool writes and remoted reads or serves |
| `X509CrlDeleter` / `X509CrlPtr` | Owning `X509_CRL` handle (the deleter is out of line so `X509_CRL` stays incomplete in the header) |
| `IssuerId` | Who issued a CRL, or who a CA is: raw `nameDer` + raw `keyId`; `==`, `!=` and `<` are byte-wise on (`nameDer`, `keyId`) |
| `keyIdOf(ca) -> string` | The CA's key identifier as raw bytes: its Subject Key Identifier octets, else (no such extension) the SHA-1 of the subjectPublicKey BIT STRING; empty when the extension is present but empty, repeated or undecodable, and for null |
| `issuerIdOf(crl) -> optional<IssuerId>` | The CRL's issuer name plus its Authority Key Identifier key id; `nullopt` for a null CRL or one without an AKI key id |
| `issuerIdOf(ca) -> IssuerId` | The CA as an issuer: subject name plus `keyIdOf()`; default `IssuerId` for null |
| `crlSignedBy(crl, ca) -> bool` | Whether `ca` issued `crl`: same `IssuerId`, `ca` may sign CRLs (no `keyUsage`, or one with `cRLSign`) AND the signature verifies with `ca`'s key; false for any null |
| `serialHexOf(serial \| cert) -> string` | A serial in the one format every CRL comparison uses (upper-case hex, whole bytes); empty for negative or null |
| `serialLess(left, right) -> bool` | Numeric order of `serialHexOf()` strings (shorter first, then lexicographic) |
| `revokedSerialsOf(crl) -> vector<string>` | The CRL's revoked serials, `serialHexOf()` format, sorted with `serialLess()`, no duplicates; empty for null |
| `crlNumberOf(crl) -> optional<int64_t>` | The CRL Number extension; `nullopt` when absent, negative, not fitting int64, or `crl` is null |
| `crlPathFor(bundlePath) -> path` | The `crl.pem` that belongs to a bundle path |
| `parseCrlFile(pem) -> ParsedCrlFile` | Every X509 CRL block of a document, in canonical order, and whether the file was understood whole (`wellFormed`) |
| `readPemCrls(pem) -> PemCrls` | Every `X509 CRL` block of an arbitrary input, in input order, and whether every block could be decoded (`readToEnd`); skips text and other block types, never prompts. It is the reader of the tool's `import-crl`, NOT of `crl.pem` (see [CRL file model](#crl-file-model)) |
| `serializeCrls(crls) -> string` | The PEM of a CRL set in canonical order; empty if any element is null or has no `issuerIdOf()` |
| `crlContentSha256(crls) -> string` | Lower-case hex SHA-256 of the byte-sorted DER encodings: the `crl_generation` / `Wazuh-CRL-Digest` fingerprint |

### Publication block

`renderBlock()` writes, and `parseBundle()` recognises, exactly these eight lines (literals in
`src/ca_bundle.cpp`); `wazuh-manager-certs` puts the block before the certificates:

```
##
## Wazuh CA bundle
##
## Publication: 1789840456
## Content-SHA256: <contentSha256() of the certificates, 64 lowercase hex>
## Updated: 2026-09-19T17:54:16Z
## Written by: wazuh-manager-certs <version>
##
```

`Publication` is the generation (Unix seconds) and must parse as a non-negative 64-bit integer; all four fields
must be present on their own lines, in this order, between the fences, or the block is no block
(D-3). `Updated` and `Written by` are for the operator reading the file; nothing is decided from
them.

`vouch()` evaluates in exactly this order and stops at the first failure:
`no_certificates` → `no_block` → `hash_mismatch` → `no_ca_signs_leaf` → `too_many_certificates` →
`too_many_bytes`. Callers name the cause in their logs and exit codes, so the order is part of the
contract, not an implementation detail. `no_ca_signs_leaf` keeps its spelling from before C33 for
exactly that reason; what it means is `leafChainsToAnyCa()` — the leaf does not chain to any CA of
the bundle.

### CRL file model

Besides the bundle, the library defines the file that carries revocations. It is `crl.pem`, in the
same directory as the bundle (`crlPathFor(bundlePath)`; just `crl.pem` when the bundle path has no
directory). `wazuh-manager-certs revoke` and `wazuh-manager-certs --from-master` write it; remoted
reads it and serves it on `GET /crl`. Like the bundle functions, everything here is pure
over bytes and OpenSSL objects: no file reads, no logging, and a null pointer never crashes (each
function says what it returns for one).

**One CRL per issuer.** The file holds at most one CRL for each issuer, identified by an `IssuerId`: the
raw DER of the issuer name (`i2d_X509_NAME`, never a canonical name comparison) plus the raw key
identifier. Two CAs with the same subject and different keys are different issuers. For a CA the key
identifier is `keyIdOf()` (its Subject Key Identifier octets, else the SHA-1 of the subjectPublicKey BIT
STRING); for a CRL it is the key identifier of its Authority Key Identifier extension. `IssuerId` is
ordered byte-wise on (`nameDer`, `keyId`).

**`parseCrlFile()`** reads a CRL file held in memory and clears the OpenSSL error queue before and after.
The file must be **canonical**: exactly what `serializeCrls()` writes for the CRLs it contains, byte for
byte. Only `wazuh-manager-certs` writes `crl.pem` and only `serializeCrls()` produces the body of
`GET /crl`, so legitimate input always is. Rejecting by exact bytes, instead of skipping what the PEM reader
does not recognise, is what keeps a damaged file from ever reading as a *smaller* set: OpenSSL skips as text
anything that is not a header line it knows, so a shifted, indented or cut header would otherwise drop a
CRL silently, and a caller that keeps its last good set (remoted) or refuses to overwrite revocations (the
tool) must never take a damaged file for "fewer revocations". The only input that is well formed and
carries no CRL is the empty one (zero bytes). What exact bytes cannot see: a file missing a *whole* block is
canonical for the blocks left, and a file truncated to zero bytes reads as the empty set; the tool only ever
replaces the file atomically, so neither is a way it gets damaged. The file is **not** well formed, and `crls` is then empty,
when any of these holds:

- it is larger than `kMaxCrlBytes` (it is not read);
- the read does not end cleanly (the last queued error must be the PEM library's `PEM_R_NO_START_LINE`):
  corrupt base64, a cut block, an encrypted block (the passphrase callback refuses, so an encrypted block is
  a read failure rather than a passphrase request);
- it is not empty and yields no CRL;
- a CRL has no AKI key identifier, or no usable `crlNumberOf()` (absent, negative, or not fitting int64);
- two CRLs have the same `IssuerId`;
- it differs in any byte from `serializeCrls()` of the CRLs it holds: another block type (a certificate, a
  key), text, whitespace, CRLF line endings, indentation, or CRLs out of canonical order.

**`readPemCrls()`** is the tolerant counterpart, for a file made by someone else (`wazuh-manager-certs import-crl`): it returns every `X509 CRL` block in input order and skips text and blocks of other types, which an `openssl crl -text` output is full of. It is not the reader of `crl.pem`, whose exactness is the point of `parseCrlFile()`: it takes no position on a missing block, so the caller judges what it got (profile, issuer, signature). A block it cannot decode, or one that is encrypted, sets `readToEnd` to false and empties `crls`, so a damaged file never reads as a smaller one.

**Canonical order.** `parseCrlFile()` returns `crls` in `IssuerId` ascending order, and `serializeCrls()`
writes them in that order whatever order they come in; it returns an empty string if any element is null
or has no `issuerIdOf()`, and also for an empty set, so a caller that may hold none checks `crls.empty()`
first. The PEM therefore depends only on the set.

**`crlContentSha256()`** is the fingerprint published as `crl_generation` and `Wazuh-CRL-Digest`: the
lower-case hex SHA-256 of the DER encodings of the CRLs, **sorted byte-wise** (unsigned; the shorter
first on a common prefix) and concatenated with no separator. That order is **not** the order of
`serializeCrls()`, so the hash cannot be taken from the served body's block order; anyone holding the
served PEM re-parses it and recomputes it. The empty set gives the SHA-256 of the empty string; a null
element, or one that cannot be encoded, gives an empty string.

**Serials.** `serialHexOf()` is the one format every CRL comparison uses: upper-case hex of the value in
whole bytes, without extra leading zero bytes (`"0A"`, `"0100"`), zero being `"00"`. A negative or null
serial gives an empty string, which sorts first; a caller that revokes a certificate must refuse one whose
serial is empty. `serialLess()` orders those strings numerically (shorter first, then lexicographic).
It is **not** `std::string`'s `operator<`, so set algorithms over `revokedSerialsOf()` results must be
given it: use `serialLess` in `std::includes` and `std::set_difference`.

**`crlNumberOf()`** returns the CRL Number extension, or `nullopt` when it is absent, negative, does not
fit in int64, or the CRL is null.

**`crlSignedBy(crl, ca)`** is true only when `issuerIdOf(crl) == issuerIdOf(ca)`, `ca` may sign CRLs (it has
no `keyUsage` extension, or one that includes `cRLSign`: RFC 5280 §4.2.1.3) AND the CRL's signature verifies
with `ca`'s public key. A validator fails every leaf of a CA whose CRL it cannot accept, so a CRL of a CA
without `cRLSign` is never imported or served. The signature alone is not enough: a CRL naming another issuer verifies
under any key that signed it, so a signature check would accept a list about the wrong CA. False for any
null argument.

**`kMaxCrlBytes`** (64 KiB) is the largest serialized CRL set the tool writes and remoted reads or serves.

### Behaviour change in C33

The guard was a signature check (`X509_verify` against each CA's public key) until C33. Replacing it
with a chain validation makes several previously "matching" bundles unpublishable — every one of them
an anchor an agent could not have used, so the stricter answer is the correct one, but the change is
visible:

| Bundle | Before | Now |
|---|---|---|
| A CA with the issuer's public key under **another subject** (the P1 that motivated C33) | vouched, `GET /cacerts` 200 | refused: nothing chains to it |
| The only signer is **expired** (or not yet valid) — a rotation's leftover re-issue | vouched | refused |
| The only signer has **no `CA:TRUE`** | vouched | refused |
| Only a **non-self-signed intermediate**, which did sign the leaf | vouched | refused: without `PARTIAL_CHAIN` an anchor must be self-signed, exactly as on the agent |
| The **served leaf itself** has expired | vouched | refused: the whole path's validity is checked |

Two consequences worth stating. First, the verdict depends on the clock, so a bundle publishable
yesterday can stop being publishable today with no file having changed — which is why both functions
take an optional instant `at`, and why remoted's `CaCertificateSource` judges them again on every read
instead of caching them with the bytes: a CA that expires in place is refused from the
next read on, and one whose `notBefore` was ahead of the node's clock is served once its window opens.
Second, remoted's `caMatchesLeaf`, `remoted.server.tls.ca_matches_leaf` and the `ca_mismatch` 503 all
mean "does not chain" now, which is what their log lines say.

## Consumer contract

- Link the CMake target `ca_bundle` (`target_link_libraries(<consumer> PRIVATE ca_bundle)`); its
  `PUBLIC` include directory propagates, so `#include "ca_bundle/ca_bundle.hpp"` needs nothing else.
  It brings the vendored OpenSSL (`crypto`) with it.
- `remoted::http` re-exports `X509Ptr`, `serializeCertificates` and `leafChainsToAnyCa` from
  `tlsCertificateStatus.hpp`, so remoted code keeps spelling them without a namespace change;
  `parseBundle()` is always called by its own name.
- Nothing here throws exceptions of its own: failures come back as empty strings, `nullopt`,
  `false` or a `GuardFailure`. The one exception that CAN escape is `std::bad_alloc`, from an
  allocation any of these functions may need to make (e.g. copying a certificate's DER encoding, or
  a hex digest, into a `std::string`) -- nothing here catches or works around that.

## Tests

`ca_bundle_utest` (`cmake --build $WAZUH_REPO/src/build -j --target ca_bundle_utest` in a
`UNIT_TEST=ON` tree, then the binary in `src/build/shared_modules/ca_bundle/test/`, or
`ctest -L ca_bundle`; labels `ca_bundle_utest;ca_bundle`), 60 cases: suite `CaBundleTest`
(`ca_bundle_test.cpp`) plus the CRL model's suites (`crl_test.cpp`). CI:
`.github/workflows/5_testunit_cabundle.yml` (coverage and ASAN; Valgrind off):

| Area | Cases |
|---|---|
| `contentSha256` (RF-1) | Order- and PEM-format-independence; one changed DER byte changes the hash |
| `parseBundle` (RF-3, RF-4) | Block at the top / between certificates / after the last one; two blocks (the first wins); no block; five near-miss `##` shapes; truncated and non-base64 documents clear the certificates |
| `vouch` (RF-2) | One case per `GuardFailure` in its evaluation order, including `leaf == nullptr`, seven certificates and one byte over the size cap; and the success that returns the block's publication |
| `renderBlock` (RF-5) | The eight lines verbatim, and the round trip through `parseBundle()` |
| `leafChainsToAnyCa` (C33) | The regression case — same public key, another subject: signs the leaf, does not anchor it; the root alone and among foreign CAs; an expired signer; a signer without `CA:TRUE`; an intermediate alone (default flags); an expired served LEAF; a self-signed leaf as its own anchor; null leaf, empty bundle, a null entry among the anchors; the instant given (`at`) honoured here and by `vouch()`'s chain guard; the same impostor through `vouch()`; `leafChainsToAnyCaIgnoringDates()` saying yes to an expired and a not-yet-valid CA and no to the impostor; `vouchGivenChain()` answering every guard as `vouch()` does, in the same order |
| `identityOf` / `describe` | The identity against an independently computed SHA-256; subject/issuer/dates/`isCa`/`signsLeaf`, and where `signsLeaf` and `leafChainsToAnyCa()` deliberately disagree |
| `CrlPathFor` | `DerivesFromBundleDirectory`: `crl.pem` next to the bundle, alone when the path has no directory; `kMaxCrlBytes` is 65536 |
| `ParseCrlFile` | `AcceptsOnlyCanonicalOrder` (A+B accepted and round-trips; B+A rejected), `RejectsForeignBlocksAcceptsEmpty`, `RejectsAnyByteOutsideCanonicalForm` (a space, a tab-indented block, text or a NUL before a header, a header mid-line, trailing text, CRLF, a missing final newline, a 4-dash header, trailing DER), `AnyPemOrAsn1ErrorIsNotWellFormed` (empty error queue after each), `DuplicateIssuerIdIsNotWellFormed`, `RequiresAkiAndCrlNumber`, `NeverPromptsAndRejectsEncryptedBlocks` (an encrypted block is rejected; that it never prompts is guaranteed by the refusing callback, not observable without a terminal), `NonEmptyInputWithoutCrlIsNotWellFormed` (text, whitespace, raw DER, another label, a cut header; a canonical file of exactly `kMaxCrlBytes` is read and one byte more is not) |
| `SerializeCrls` | `SortsHandBuiltVector`, `SameNameIssuersHaveOneOrder` (two CAs with the same subject and different keys serialize the same whatever the input order; only that order parses) |
| `CrlNumberOf` | `ReadsAbsentNegativeAndOversized`: 1, 1700000000, INT64_MAX; `nullopt` when absent, negative, 2^63 or 2^70 |
| `CrlSignedBy` | `RequiresNameKeyIdAndSignature`: true for the issuing CA (also with an explicit SKI); false for another CA, a same-subject CA with another key, a CRL naming another issuer with this CA's AKI and signature, a forged signature under this CA's name and AKI, an AKI of a same-subject CA, a CRL without AKI, an AKI that is the key hash when the CA declares another SKI, and null; empty error queue after a failed signature; false for a CRL carrying an RSA CA's name and AKI signed with an EC key, and the reverse |
| `CrlContentSha256` | `WireDefinition`: independent of the input order, distinct per content, equal to a SHA-256 computed in the test over the byte-sorted DER (including a pair whose DER order is the inverse of its `IssuerId` order), and the SHA-256 of `""` for an empty set |
| `KeyIdOf` | `UsesSkiBytesOrPublicKeySha1` (SKI octets, the SHA-1 fallback, empty for null); `DegenerateKeyIdentifiers` (an empty or repeated SKI gives no key identifier and matches no CRL; an AKI with an empty key identifier gives no `issuerIdOf()`) |
| `IssuerIdOf` | `CrlAndCaAgree`: the CRL and CA forms agree for the issuing CA, also for an intermediate CA (its subject, not its issuer), and differ for a same-subject CA and another CA; `nullopt` for a null CRL |
| `RevokedSerialsOf` | `FormatAndOrder`: `serialHexOf()` format, sorted with `serialLess()`, deduplicated |
| `SerialHexOf` | `MatchesCertificate` (a certificate's serial, an `ASN1_INTEGER`, null); `NegativeAndLeadingZeros` (a negative serial gives `""` and never collides with its positive; leading zero bytes are dropped) |
| `SerialLess` | `NumericOrder`: shorter first, then lexicographic; irreflexive |
| `CrlModel` | `NullAndDegenerateArguments`: null arguments of `crlNumberOf()`, `revokedSerialsOf()`, `issuerIdOf()`; `serializeCrls()` over a null element, a CRL without AKI, or an empty set; `crlContentSha256()` over a null element |
| `ParseBundle` | `StillSkipsCrlBlocks`: `parseBundle()` over a certificate followed by a CRL block is well formed and yields only the certificate |

`test/testPki.hpp` builds its certificates in memory (EC P-256, `X509_sign`) — a bounded copy of
`remoted_module/test/unit/testCertificates.hpp`, deliberately not a cross-module include: no shared
module includes another module's test headers. The SAN shapes and the private-key writer that file
carries are the listener's tests' business, not this library's.

RF-5's external half — that a stamped bundle is still a CA file to everyone else — cannot be
answered by a unit test, so it is checked against the real consumers: with `CA_BUNDLE_SEALED_DIR`
set to a directory, `CaBundleTest.RenderBlockRoundTripsThroughParseBundle` writes the sealed
`bundle.pem` and the `leaf.pem` it signs there, and that pair is then loaded with
`openssl storeutl -noout -certs`, verified with `openssl verify -CAfile bundle.pem leaf.pem` and
handed to Python's `ssl.create_default_context(cafile=...)`. That external check is manual: no
script in this repository and no CI job sets `CA_BUNDLE_SEALED_DIR`.
