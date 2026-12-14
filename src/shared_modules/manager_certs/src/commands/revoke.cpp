/*
 * Wazuh manager certs tool - `revoke`
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "manager_certs/commands.hpp"

#include "atomicWrite.hpp"
#include "crlLocks.hpp"
#include "writeLock.hpp"

#include <ca_bundle/ca_bundle.hpp>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <ctime>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace manager_certs
{
    namespace
    {
        /// The CA key is a few hundred bytes to a few KiB; anything past this is not a key the
        /// resolver wrote, and the cap bounds the one buffer that ever holds key material.
        constexpr off_t kMaxKeyBytes = 64 * 1024;

        /// Same cap main.cpp and prepareWrite() apply to the bundle and the leaf: the bundle is
        /// read here only to decide what to prune, and must never be read larger than it would be
        /// anywhere else.
        constexpr std::size_t kMaxPemBytes = 1024U * 1024U;

        /// Where to go when this node cannot sign: the CA's own node, or its CRL brought here.
        constexpr const char* kElsewhere =
            "revoke on the node that issued the leaf, or import the CA's CRL with import-crl";

        using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
        using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
        using RevokedPtr = std::unique_ptr<X509_REVOKED, decltype(&X509_REVOKED_free)>;
        using Asn1TimePtr = std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)>;
        using Asn1IntegerPtr = std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)>;
        using AuthorityKeyIdPtr = std::unique_ptr<AUTHORITY_KEYID, decltype(&AUTHORITY_KEYID_free)>;

        /// The buffer the CA key is read into: allocated once, and wiped on every way out of the
        /// scope -- an early return, an exception, or the explicit release() right after signing.
        class SecretBuffer
        {
        public:
            explicit SecretBuffer(std::size_t size)
                : m_data {new char[size]}
                , m_size {size}
            {
            }
            ~SecretBuffer()
            {
                release();
            }
            SecretBuffer(const SecretBuffer&) = delete;
            SecretBuffer& operator=(const SecretBuffer&) = delete;

            char* data() noexcept
            {
                return m_data.get();
            }
            std::size_t size() const noexcept
            {
                return m_size;
            }
            void release() noexcept
            {
                if (m_data)
                {
                    OPENSSL_cleanse(m_data.get(), m_size);
                    m_data.reset();
                }
            }

        private:
            std::unique_ptr<char[]> m_data;
            std::size_t m_size;
        };

        /// Passphrase callback that never answers and records that it was asked. With OpenSSL's
        /// default one an encrypted key would stop the command to prompt on the terminal while it
        /// holds both locks. The flag, not the parse result, is what tells "encrypted" apart: in
        /// OpenSSL 3 returning 0 is an empty passphrase, which a key encrypted with one accepts.
        /// A copy of ca_bundle's refusePassphrase, which lives in that library's anonymous namespace.
        int recordPassphraseRequest(char* /*buffer*/, int /*size*/, int /*rwflag*/, void* userdata)
        {
            *static_cast<bool*>(userdata) = true;
            return 0;
        }

        /// Whether the OpenSSL error queue ends the way a PEM read loop ends on clean input: the end
        /// of the input always leaves PEM_R_NO_START_LINE. An empty queue is not clean -- an empty
        /// block decodes to nothing without queueing an error, and would hide what follows it.
        bool pemLoopEndedCleanly()
        {
            const unsigned long last = ERR_peek_last_error();
            return ERR_GET_LIB(last) == ERR_LIB_PEM && ERR_GET_REASON(last) == PEM_R_NO_START_LINE;
        }

        /// What readCertificates() found.
        struct CertificateList
        {
            std::vector<ca_bundle::X509Ptr> certificates;
            bool clean {false}; ///< The loop stopped at end of input, not at a block it could not decode.
        };

        /// Every CERTIFICATE block of @p pem, in order, up to the first one that cannot be decoded
        /// (an encrypted one included: nothing here ever prompts). Other block types are skipped by
        /// the PEM reader. Reads from memory: the bytes are already in hand and bounded.
        CertificateList readCertificates(const std::string& pem)
        {
            CertificateList result;
            ERR_clear_error();
            BioPtr bio {BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free};
            if (!bio)
            {
                ERR_clear_error();
                return result;
            }
            // An encrypted CERTIFICATE block would make OpenSSL's default callback prompt on the
            // terminal -- for root-ca.pem while ca/ is locked. The refusing callback turns it into
            // a block we cannot decode instead.
            bool passphraseRequested = false;
            for (;;)
            {
                ca_bundle::X509Ptr certificate {
                    PEM_read_bio_X509(bio.get(), nullptr, &recordPassphraseRequest, &passphraseRequested)};
                if (!certificate)
                {
                    break;
                }
                result.certificates.push_back(std::move(certificate));
            }
            result.clean = !passphraseRequested && pemLoopEndedCleanly();
            ERR_clear_error();
            return result;
        }

        /// The CA's subject commonName, which is how an operator names their CA; the one-line
        /// subject when it has none (or it cannot be converted).
        std::string commonNameOf(const X509* certificate)
        {
            const X509_NAME* name = X509_get_subject_name(certificate);
            const int index = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
            if (index >= 0)
            {
                const ASN1_STRING* data = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, index));
                unsigned char* utf8 = nullptr;
                const int length = ASN1_STRING_to_UTF8(&utf8, data);
                if (length > 0)
                {
                    std::string text {reinterpret_cast<const char*>(utf8), static_cast<std::size_t>(length)};
                    OPENSSL_free(utf8);
                    return text;
                }
                OPENSSL_free(utf8);
                ERR_clear_error();
            }
            return ca_bundle::describe(certificate, nullptr).subject;
        }

        /// One-line issuer of @p crl, for the "dropped" warning.
        std::string issuerOneline(const X509_CRL* crl)
        {
            char* text = X509_NAME_oneline(X509_CRL_get_issuer(crl), nullptr, 0);
            if (text == nullptr)
            {
                ERR_clear_error();
                return "unknown issuer";
            }
            std::string result {text};
            OPENSSL_free(text);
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

        /// Whether @p leaf names @p ca as its issuer and carries its signature. The AKI key id is
        /// compared only when the leaf has a readable one: a leaf without it is still identified by
        /// name and signature, while a leaf whose AKI names another key is not this CA's even if a CA with
        /// the same subject and key once signed it under another identifier.
        bool issuedBy(X509* leaf, const X509* ca)
        {
            if (X509_NAME_cmp(X509_get_issuer_name(leaf), X509_get_subject_name(ca)) != 0)
            {
                return false;
            }

            AuthorityKeyIdPtr aki {
                static_cast<AUTHORITY_KEYID*>(X509_get_ext_d2i(leaf, NID_authority_key_identifier, nullptr, nullptr)),
                &AUTHORITY_KEYID_free};
            if (!aki)
            {
                // Absent, undecodable or repeated: the name and the signature below decide.
                ERR_clear_error();
            }
            else if (aki->keyid != nullptr)
            {
                const std::string leafKeyId {reinterpret_cast<const char*>(ASN1_STRING_get0_data(aki->keyid)),
                                             static_cast<std::size_t>(ASN1_STRING_length(aki->keyid))};
                if (leafKeyId != ca_bundle::keyIdOf(ca))
                {
                    return false;
                }
            }

            EVP_PKEY* publicKey = X509_get0_pubkey(ca);
            const bool verifies = publicKey != nullptr && X509_verify(leaf, publicKey) == 1;
            if (!verifies)
            {
                ERR_clear_error();
            }
            return verifies;
        }

        /// The CA as revoke uses it: certificate, operator-facing name and private key, plus the
        /// buffer the key was read from, wiped when it is released.
        struct LoadedCa
        {
            ca_bundle::X509Ptr certificate;
            std::string name;
            EvpPkeyPtr key {nullptr, &EVP_PKEY_free};
            std::optional<SecretBuffer> keyBuffer;
        };

        using Refuse = std::function<int(int, const std::string&)>;
        using RefuseWith = std::function<int(const std::string&)>;

        /// Reads root-ca.pem and root-ca.key from @p caDirectoryFd (ca/, held shared by the caller)
        /// and checks they are a pair. 0 with @p loaded filled, or the exit code of the refusal
        /// @p refuse already printed.
        int loadCa(const std::filesystem::path& caDirectory, int caDirectoryFd, const Refuse& refuse, LoadedCa& loaded)
        {
            // Step 5: the CA certificate.
            const std::string caPath = (caDirectory / "root-ca.pem").string();
            const auto caUnusable = [&refuse, &caPath](const std::string& reason)
            {
                return refuse(2, "the CA certificate is not usable on this node (" + caPath + ": " + reason + ")");
            };
            ca_bundle::X509Ptr& ca = loaded.certificate;
            {
                const fsio::OpenedFile caFile = fsio::openRegular(caDirectoryFd, "root-ca.pem", true);
                if (!caFile.reason.empty())
                {
                    return caUnusable(caFile.reason);
                }
                const CappedRead read = readAtMost(caFile.fd.get(), kMaxPemBytes);
                if (read.error != 0)
                {
                    return caUnusable(fsio::errnoText(read.error));
                }
                if (read.tooLarge)
                {
                    return caUnusable("larger than the 1 MiB cap");
                }
                CertificateList caCertificates = readCertificates(read.bytes);
                if (caCertificates.certificates.size() != 1 || !caCertificates.clean)
                {
                    return refuse(2, caPath + " must hold exactly one certificate");
                }
                ca = std::move(caCertificates.certificates.front());
            }
            loaded.name = commonNameOf(ca.get());
            const std::string& caName = loaded.name;

            // Step 5: the CA key, read by hand into one buffer that is wiped on every exit -- not
            // through readAtMost(), whose std::string may reallocate and leave copies behind.
            const std::string keyPath = (caDirectory / "root-ca.key").string();
            const auto keyUnusable = [&refuse, &keyPath](const std::string& reason)
            {
                return refuse(2,
                              "the CA key is not usable on this node (" + keyPath + ": " + reason + "); " + kElsewhere);
            };
            EvpPkeyPtr& key = loaded.key;
            std::optional<SecretBuffer>& keyBuffer = loaded.keyBuffer;
            {
                const fsio::OpenedFile keyFile = fsio::openRegular(caDirectoryFd, "root-ca.key", true);
                if (!keyFile.reason.empty())
                {
                    return keyUnusable(keyFile.reason);
                }
                const struct stat& attributes = keyFile.attributes;
                if ((attributes.st_mode & 077) != 0)
                {
                    return keyUnusable("readable or writable by group or others");
                }
                if (attributes.st_size < 0 || attributes.st_size > kMaxKeyBytes)
                {
                    return keyUnusable("larger than " + std::to_string(kMaxKeyBytes) + " bytes");
                }

                // st_size + 1: a read that fills the extra byte means the file grew after fstat(), and
                // the buffer is never resized (a reallocation would leave an unwiped copy behind).
                keyBuffer.emplace(static_cast<std::size_t>(attributes.st_size) + 1);
                std::size_t total = 0;
                while (total < keyBuffer->size())
                {
                    const ssize_t got = ::read(keyFile.fd.get(), keyBuffer->data() + total, keyBuffer->size() - total);
                    if (got < 0)
                    {
                        if (errno == EINTR)
                        {
                            continue;
                        }
                        return keyUnusable(fsio::errnoText(errno));
                    }
                    if (got == 0)
                    {
                        break;
                    }
                    total += static_cast<std::size_t>(got);
                }
                if (total == keyBuffer->size())
                {
                    return keyUnusable("changed size while being read");
                }

                ERR_clear_error();
                BioPtr bio {BIO_new_mem_buf(keyBuffer->data(), static_cast<int>(total)), &BIO_free};
                if (!bio)
                {
                    ERR_clear_error();
                    return keyUnusable("cannot be read");
                }
                bool passphraseRequested = false;
                key.reset(PEM_read_bio_PrivateKey(bio.get(), nullptr, &recordPassphraseRequest, &passphraseRequested));
                // The flag first: a key encrypted with an empty passphrase parses all the same, and
                // is still a key this command must not use.
                if (passphraseRequested)
                {
                    key.reset();
                    ERR_clear_error();
                    return refuse(2, "encrypted CA keys are not supported: " + keyPath);
                }
                if (!key)
                {
                    ERR_clear_error();
                    return keyUnusable("not a PEM private key");
                }
            }

            if (X509_check_private_key(ca.get(), key.get()) != 1)
            {
                ERR_clear_error();
                return refuse(1, keyPath + " does not match " + caName);
            }
            return 0;
        }

        /// Step 10: the new CRL of @p loaded's CA -- @p ownCrl's entries (if any) plus @p leaf's
        /// serial, numbered past @p ownCrl and dated @p now -- and its signature; @p loaded's key
        /// and buffer are released right after signing. 0 with @p newCrl and @p crlNumber set, or
        /// the exit code of the refusal already printed.
        int buildCrl(LoadedCa& loaded,
                     X509* leaf,
                     X509_CRL* ownCrl,
                     std::time_t now,
                     const Refuse& refuse,
                     const RefuseWith& crlUnusable,
                     const RefuseWith& cannotBuild,
                     ca_bundle::X509CrlPtr& newCrl,
                     std::int64_t& crlNumber)
        {
            const ca_bundle::X509Ptr& ca = loaded.certificate;
            const std::string& caName = loaded.name;
            EvpPkeyPtr& key = loaded.key;
            std::optional<SecretBuffer>& keyBuffer = loaded.keyBuffer;
            crlNumber = std::max<std::int64_t>(static_cast<std::int64_t>(now), 0);
            if (ownCrl != nullptr)
            {
                // parseCrlFile() refuses a CRL without a usable number, so it is always present here.
                const std::int64_t previousNumber = ca_bundle::crlNumberOf(ownCrl).value_or(0);
                if (previousNumber == std::numeric_limits<std::int64_t>::max())
                {
                    return refuse(2, "the CRL number of " + caName + " cannot grow");
                }
                crlNumber = std::max(previousNumber + 1, crlNumber);
            }

            const std::string keyId = ca_bundle::keyIdOf(ca.get());
            if (keyId.empty())
            {
                return cannotBuild("the CA has no usable key identifier");
            }

            newCrl.reset(X509_CRL_new());
            Asn1TimePtr thisUpdate {ASN1_TIME_set(nullptr, now), &ASN1_TIME_free};
            if (!newCrl || !thisUpdate || X509_CRL_set_version(newCrl.get(), 1) != 1 ||
                X509_CRL_set_issuer_name(newCrl.get(), X509_get_subject_name(ca.get())) != 1 ||
                X509_CRL_set1_lastUpdate(newCrl.get(), thisUpdate.get()) != 1 ||
                X509_CRL_set1_nextUpdate(newCrl.get(), X509_get0_notAfter(ca.get())) != 1)
            {
                return cannotBuild("cannot set its issuer and dates");
            }

            // The issuer's previous entries keep their own revocation dates (and any extension they
            // carry): re-dating them would tell a relying party they were revoked later than they were.
            if (ownCrl != nullptr)
            {
                const STACK_OF(X509_REVOKED)* previousEntries = X509_CRL_get_REVOKED(ownCrl);
                for (int i = 0; i < sk_X509_REVOKED_num(previousEntries); ++i)
                {
                    RevokedPtr copy {X509_REVOKED_dup(sk_X509_REVOKED_value(previousEntries, i)), &X509_REVOKED_free};
                    if (!copy || X509_CRL_add0_revoked(newCrl.get(), copy.get()) != 1)
                    {
                        return cannotBuild("cannot copy a previous entry");
                    }
                    copy.release(); // Owned by newCrl now.
                }
            }
            {
                RevokedPtr entry {X509_REVOKED_new(), &X509_REVOKED_free};
                Asn1IntegerPtr serialNumber {ASN1_INTEGER_dup(X509_get0_serialNumber(leaf)), &ASN1_INTEGER_free};
                if (!entry || !serialNumber || X509_REVOKED_set_serialNumber(entry.get(), serialNumber.get()) != 1 ||
                    X509_REVOKED_set_revocationDate(entry.get(), thisUpdate.get()) != 1 ||
                    X509_CRL_add0_revoked(newCrl.get(), entry.get()) != 1)
                {
                    return cannotBuild("cannot add the serial");
                }
                entry.release(); // Owned by newCrl now.
            }

            {
                AuthorityKeyIdPtr aki {AUTHORITY_KEYID_new(), &AUTHORITY_KEYID_free};
                if (!aki || (aki->keyid = ASN1_OCTET_STRING_new()) == nullptr ||
                    ASN1_OCTET_STRING_set(aki->keyid,
                                          reinterpret_cast<const unsigned char*>(keyId.data()),
                                          static_cast<int>(keyId.size())) != 1 ||
                    X509_CRL_add1_ext_i2d(
                        newCrl.get(), NID_authority_key_identifier, aki.get(), 0, X509V3_ADD_DEFAULT) != 1)
                {
                    return cannotBuild("cannot add the authority key identifier");
                }
                Asn1IntegerPtr number {ASN1_INTEGER_new(), &ASN1_INTEGER_free};
                if (!number || ASN1_INTEGER_set_int64(number.get(), crlNumber) != 1 ||
                    X509_CRL_add1_ext_i2d(newCrl.get(), NID_crl_number, number.get(), 0, X509V3_ADD_DEFAULT) != 1)
                {
                    return cannotBuild("cannot add the CRL number");
                }
            }

            if (X509_CRL_sort(newCrl.get()) != 1)
            {
                return cannotBuild("cannot sort its entries");
            }

            // Ed25519/Ed448 sign the message itself and refuse a digest; RSA and EC sign SHA-256.
            const int keyType = EVP_PKEY_get_base_id(key.get());
            const EVP_MD* digest = (keyType == EVP_PKEY_ED25519 || keyType == EVP_PKEY_ED448) ? nullptr : EVP_sha256();
            const int signedBytes = X509_CRL_sign(newCrl.get(), key.get(), digest);

            // The key is not needed past this point: freed and its buffer wiped now, before pruning
            // and writing, so no failure below can leave key material in memory longer than signing.
            key.reset();
            keyBuffer.reset();

            if (signedBytes <= 0)
            {
                return cannotBuild("signing failed");
            }
            return 0;
        }
    } // namespace

    int runRevoke(const RevokeRequest& request, std::ostream& out, std::ostream& err)
    {
        const auto refuse = [&err](int code, const std::string& text)
        {
            err << "wazuh-manager-certs: revoke: " << text << '\n';
            return code;
        };
        std::vector<std::string> warnings;
        const auto flushWarnings = [&err, &warnings]()
        {
            for (const auto& warning : warnings)
            {
                err << "wazuh-manager-certs: revoke: warning: " << warning << '\n';
            }
            warnings.clear();
        };
        const bool onWorker = request.nodeType == "worker";
        const std::string workerWarning =
            "with a shared CA, revoke on the master; --from-master refuses to drop this serial";

        const TimeSource time = fsio::effectiveTime(request.time);

        const std::filesystem::path& bundlePath = request.bundlePath;
        const std::string bundleShown = bundlePath.string();
        std::filesystem::path bundleDirectory = bundlePath.parent_path();
        if (bundleDirectory.empty())
        {
            bundleDirectory = ".";
        }
        const std::string bundleName = bundlePath.filename().string();

        // Step 2: the bundle has to exist as a regular file before anything is locked. Only lstat:
        // its contents are read under the bundle lock (step 11), never before it.
        {
            struct stat attributes {};
            if (::lstat(bundleShown.c_str(), &attributes) != 0)
            {
                return refuse(2, bundleShown + " is not usable (" + fsio::errnoText(errno) + ")");
            }
            if (S_ISLNK(attributes.st_mode))
            {
                return refuse(2, bundleShown + " is not usable (a symbolic link)");
            }
            if (!S_ISREG(attributes.st_mode))
            {
                return refuse(2, bundleShown + " is not usable (not a regular file)");
            }
        }

        // Step 3: the leaf is the first certificate. What follows may only be its chain -- the
        // resolver writes remoted.pem as leaf + CA -- so the served file itself can be revoked; a
        // second leaf (or a block we cannot decode) would make "which one did you mean" a guess.
        const std::string& input = request.inputDisplay;
        CertificateList parsedInput = readCertificates(request.input);
        if (parsedInput.certificates.empty())
        {
            return refuse(1, input + " holds no certificate");
        }
        if (!parsedInput.clean)
        {
            return refuse(1, input + ": only CA certificates may follow the leaf");
        }
        for (std::size_t i = 1; i < parsedInput.certificates.size(); ++i)
        {
            if (!ca_bundle::describe(parsedInput.certificates[i].get(), nullptr).isCa)
            {
                return refuse(1, input + ": only CA certificates may follow the leaf");
            }
        }
        X509* leaf = parsedInput.certificates.front().get();

        // One bounded LockIo for both locks: the resolver waits 60 s for ca/, so a revoke that
        // waited without bound while holding it could stall the resolver itself.
        const LockIo bounded = boundedLockIo(request.lockIo, time, request.lockTimeoutSeconds);

        // Step 4: ca/ shared -- the resolver takes it exclusively while it installs or clears the
        // CA, so the certificate and key read below are a matching pair.
        const SharedDirLock caLock = lockDirectoryShared(request.caDirectory, bounded);
        if (caLock.fd < 0)
        {
            // No ca/ at all: an anchor-only node or a PKI of its own, where revoke cannot sign.
            return refuse(2, caLock.error == ENOENT ? caLock.message + "; " + kElsewhere : caLock.message);
        }

        // Step 5: the CA certificate and key.
        LoadedCa loaded;
        if (const int refused = loadCa(request.caDirectory, caLock.fd, refuse, loaded); refused != 0)
        {
            return refused;
        }
        const ca_bundle::X509Ptr& ca = loaded.certificate;
        const std::string& caName = loaded.name;

        // `now` is read once: thisUpdate, the revocation date and the CRL number floor all come
        // from this reading, and it is the one the CA's validity was judged at -- so a CRL signed
        // here never has a nextUpdate (the CA's notAfter) at or before its own thisUpdate.
        std::time_t now = time.now();
        if (X509_cmp_time(X509_get0_notAfter(ca.get()), &now) != 1)
        {
            ERR_clear_error();
            return refuse(1,
                          "the CA " + caName + " expired on " +
                              fsio::formatUtc(ca_bundle::describe(ca.get(), nullptr).notAfter));
        }

        // Step 6: the leaf against the CA.
        if (ca_bundle::describe(leaf, nullptr).isCa)
        {
            return refuse(1, input + " is a CA certificate; revoke takes a leaf");
        }
        if (!issuedBy(leaf, ca.get()))
        {
            return refuse(1, input + " was not issued by this node's CA (" + caName + ")");
        }
        const std::string serial = ca_bundle::serialHexOf(leaf);
        if (serial.empty())
        {
            return refuse(1, input + " has a negative serial number");
        }
        // No keyUsage extension at all reads as "every usage" (UINT32_MAX), as RFC 5280 allows.
        if ((X509_get_key_usage(ca.get()) & KU_CRL_SIGN) == 0)
        {
            return refuse(1, "the CA's keyUsage does not allow signing CRLs");
        }

        // Step 7: the bundle lock, after ca/ and never the other way round.
        const fsio::Fd directoryFd {::open(bundleDirectory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
        if (directoryFd.get() < 0)
        {
            return refuse(2,
                          bundleShown + " is not usable (cannot open its directory " + bundleDirectory.string() + ": " +
                              fsio::errnoText(errno) + ")");
        }
        const std::string lockShown = bundleShown + ".lock";
        LockAcquisition bundleLock =
            BundleWriteLock::acquire(directoryFd.get(), bundleName + ".lock", lockShown, bounded);
        if (!bundleLock.lock)
        {
            if (bundleLock.error == EWOULDBLOCK)
            {
                return refuse(2, lockShown + " is busy; retry");
            }
            return refuse(2, bundleLock.message);
        }

        // Step 8: the existing CRL file. Anything we cannot read whole and exactly is refused: its
        // revocations would otherwise be overwritten by a set that silently lacks them.
        const std::filesystem::path crlPath = ca_bundle::crlPathFor(bundlePath);
        const std::string crlShown = crlPath.string();
        const std::string crlName = crlPath.filename().string();
        const auto crlUnusable = [&refuse, &crlShown](const std::string& reason)
        {
            return refuse(2,
                          crlShown + " cannot be used (" + reason +
                              "); refusing to overwrite existing revocations; restore it from a backup, or move it "
                              "aside and revoke again from the kept leaf PEMs");
        };
        std::optional<DestinationImage> previousImage;
        ca_bundle::ParsedCrlFile existing;
        existing.wellFormed = true;
        {
            const fsio::Fd crlFd {::openat(directoryFd.get(), crlName.c_str(), fsio::kOpenFlags)};
            if (crlFd.get() < 0)
            {
                const int cause = errno;
                if (cause != ENOENT)
                {
                    return crlUnusable(fsio::openFailureText(cause));
                }
            }
            else
            {
                struct stat attributes {};
                if (::fstat(crlFd.get(), &attributes) != 0)
                {
                    return crlUnusable(fsio::errnoText(errno));
                }
                if (!S_ISREG(attributes.st_mode))
                {
                    return crlUnusable("not a regular file");
                }
                if (attributes.st_uid != 0)
                {
                    return crlUnusable("not owned by root");
                }
                const CappedRead read = readAtMost(crlFd.get(), ca_bundle::kMaxCrlBytes);
                if (read.error != 0)
                {
                    return crlUnusable(fsio::errnoText(read.error));
                }
                if (read.tooLarge)
                {
                    return crlUnusable("larger than " + std::to_string(ca_bundle::kMaxCrlBytes) + " bytes");
                }
                existing = ca_bundle::parseCrlFile(read.bytes);
                if (!existing.wellFormed)
                {
                    return crlUnusable("not a canonical CRL file");
                }

                DestinationImage image;
                image.device = attributes.st_dev;
                image.inode = attributes.st_ino;
                image.sha256 = bytesSha256(read.bytes);
                image.owner = attributes.st_uid;
                image.group = attributes.st_gid;
                image.mode = attributes.st_mode & 07777;
                if (image.sha256.empty())
                {
                    return crlUnusable("cannot hash its contents");
                }
                previousImage = std::move(image);
            }
        }

        // This CA's own CRL, if the file has one: it has to be ours, or we would inherit and
        // re-sign entries somebody else put under our name.
        const ca_bundle::IssuerId caIssuer = ca_bundle::issuerIdOf(ca.get());
        X509_CRL* ownCrl = nullptr;
        for (const auto& crl : existing.crls)
        {
            const auto issuer = ca_bundle::issuerIdOf(crl.get());
            if (issuer && *issuer == caIssuer)
            {
                ownCrl = crl.get();
                break;
            }
        }
        if (ownCrl != nullptr && !ca_bundle::crlSignedBy(ownCrl, ca.get()))
        {
            ERR_clear_error();
            return crlUnusable("the CRL of " + caName + " is not signed by its key");
        }

        // Step 9: already revoked is success, and writes nothing -- not even a pruning, which would
        // publish a new CRL digest for a command that changed nothing the operator asked for.
        if (ownCrl != nullptr)
        {
            const std::vector<std::string> listed = ca_bundle::revokedSerialsOf(ownCrl);
            if (std::binary_search(listed.begin(), listed.end(), serial, ca_bundle::serialLess))
            {
                out << "serial " << serial << " is already revoked by " << caName << "; nothing written\n";
                if (onWorker)
                {
                    warnings.push_back(workerWarning);
                }
                flushWarnings();
                return 0;
            }
        }

        // Step 10: the new CRL of this CA.
        const auto cannotBuild = [&refuse](const std::string& reason)
        {
            ERR_clear_error();
            return refuse(2, "cannot build the new CRL (" + reason + ")");
        };
        ca_bundle::X509CrlPtr newCrl;
        std::int64_t crlNumber {0};
        if (const int refused =
                buildCrl(loaded, leaf, ownCrl, now, refuse, crlUnusable, cannotBuild, newCrl, crlNumber);
            refused != 0)
        {
            return refused;
        }

        // Step 11: what to keep of the other issuers' CRLs, decided from the bundle as it is now
        // -- read for the first time under the bundle lock, so a --from-master that installs a CA
        // and its CRL is never judged against the bundle from before it.
        std::vector<ca_bundle::X509CrlPtr> others;
        for (auto& crl : existing.crls)
        {
            const auto issuer = ca_bundle::issuerIdOf(crl.get());
            if (!issuer || *issuer != caIssuer)
            {
                others.push_back(std::move(crl));
            }
        }

        gid_t bundleGroup {0};
        std::optional<ca_bundle::ParsedBundle> bundle;
        {
            const fsio::Fd bundleFd {::openat(directoryFd.get(), bundleName.c_str(), fsio::kOpenFlags)};
            if (bundleFd.get() < 0)
            {
                return refuse(2, bundleShown + " is not usable (" + fsio::openFailureText(errno) + ")");
            }
            struct stat attributes {};
            if (::fstat(bundleFd.get(), &attributes) != 0)
            {
                return refuse(2, bundleShown + " is not usable (" + fsio::errnoText(errno) + ")");
            }
            if (!S_ISREG(attributes.st_mode))
            {
                return refuse(2, bundleShown + " is not usable (not a regular file)");
            }
            bundleGroup = attributes.st_gid;

            // From here on an unreadable bundle is only a reason not to prune: the CRL itself does
            // not depend on it, and refusing would leave the leaf trusted.
            const CappedRead read = readAtMost(bundleFd.get(), kMaxPemBytes);
            std::string reason;
            if (read.error != 0)
            {
                reason = fsio::errnoText(read.error);
            }
            else if (read.tooLarge)
            {
                reason = "larger than the 1 MiB cap";
            }
            else
            {
                ca_bundle::ParsedBundle parsed = ca_bundle::parseBundle(read.bytes);
                if (!parsed.wellFormed)
                {
                    reason = "not well formed";
                }
                else if (parsed.certificates.empty())
                {
                    reason = "it holds no certificate";
                }
                else
                {
                    bundle = std::move(parsed);
                }
            }
            if (!bundle)
            {
                warnings.push_back("cannot read the CA bundle (" + reason + "); no CRL was pruned");
            }
        }

        std::vector<ca_bundle::X509CrlPtr> crlSet;
        crlSet.reserve(others.size() + 1);
        for (auto& crl : others)
        {
            bool live = !bundle; // Without a readable bundle nothing can be judged dead.
            for (std::size_t i = 0; bundle && !live && i < bundle->certificates.size(); ++i)
            {
                live = ca_bundle::crlSignedBy(crl.get(), bundle->certificates[i].get());
            }
            if (live)
            {
                crlSet.push_back(std::move(crl));
                continue;
            }
            const auto issuer = ca_bundle::issuerIdOf(crl.get());
            warnings.push_back("dropped the CRL of " + issuerOneline(crl.get()) + " (keyid " +
                               lowerHex(issuer ? issuer->keyId : std::string {}) +
                               "): its CA is no longer in the CA bundle");
        }

        // The CRL being written is never pruned, even when its CA is not in the bundle: the
        // operator asked for this revocation, and the bundle may be about to get its CA back.
        bool caInBundle = false;
        for (std::size_t i = 0; bundle && !caInBundle && i < bundle->certificates.size(); ++i)
        {
            caInBundle = ca_bundle::crlSignedBy(newCrl.get(), bundle->certificates[i].get());
        }
        // A CRL that does not verify against a certificate is the expected answer for every CA
        // but its own; the failures those checks queued are not errors of this command.
        ERR_clear_error();
        if (!caInBundle)
        {
            warnings.push_back("the CA " + caName + " is not in the CA bundle; remoted will not serve this CRL");
        }

        // Step 11b: check what we built before anything is written.
        if (!ca_bundle::crlSignedBy(newCrl.get(), ca.get()))
        {
            return cannotBuild("it does not verify against the CA");
        }
        crlSet.push_back(std::move(newCrl));
        const std::string contents = ca_bundle::serializeCrls(crlSet);
        if (contents.empty())
        {
            return cannotBuild("serialisation failed");
        }
        if (contents.size() > ca_bundle::kMaxCrlBytes)
        {
            return refuse(1, "the CRL would exceed " + std::to_string(ca_bundle::kMaxCrlBytes) + " bytes");
        }
        const std::string digestHex = ca_bundle::crlContentSha256(crlSet);
        if (digestHex.empty())
        {
            return cannotBuild("cannot compute its digest");
        }

        // Step 12: create, or replace exactly the file read in step 8.
        CrlWriteRequest write;
        write.directoryFd = directoryFd.get();
        write.name = crlName;
        write.displayPath = crlShown;
        write.contents = contents;
        write.group = bundleGroup;
        write.previous = previousImage;
        write.io = request.io;
        const AtomicWriteOutcome written = writeCrlFile(write);
        if (!written.written)
        {
            return refuse(2, written.message);
        }
        if (!written.message.empty())
        {
            warnings.insert(warnings.begin(), written.message);
        }

        // Step 13.
        out << "revoked serial " << serial << " of " << caName << "; CRL number " << crlNumber << "; CRL digest "
            << digestHex << '\n';
        if (onWorker)
        {
            warnings.push_back(workerWarning);
        }
        flushWarnings();
        return 0;
    }

} // namespace manager_certs
