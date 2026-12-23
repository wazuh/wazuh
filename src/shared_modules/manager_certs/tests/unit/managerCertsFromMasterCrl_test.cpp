/*
 * Wazuh manager certs tool - unit tests for the CRL half of `--from-master`
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// In-process tests of the CRL half of runFromMaster(): the contract in the doc-comment of
// runFromMaster() (commands.hpp, steps C1-C7) is the oracle -- exit codes, the exact substrings of
// every diagnostic, the result line, what crl.pem holds afterwards, and that every refusal leaves
// crl.pem exactly as it was (bytes, mtime and inode, or still absent) with no temporary beside it.
//
// The master is a MasterTransport stub that answers by URL: the bundle half asks for `/cacerts`,
// the CRL half for `/crl`, and every request is recorded, so a case can tell "the CRL half never
// ran" from "it ran and refused". A 404 is produced the way the real transport reports one: a
// transfer failure carrying httpStatus 404.
//
// Every case builds its own layout inside a throwaway directory, never a manager home:
//
//   <tmp>/etc/ca/                 root:root 0700 (the resolver's shape; some cases change it)
//   <tmp>/etc/certs/              root:12345 0750, the bundle's directory
//   <tmp>/etc/certs/ca-bundle.pem root:23456 0640 -- a group that is neither the directory's nor
//                                 root's, so a crl.pem that got its group from anywhere but the
//                                 bundle shows
//
// All of it needs root (a root-owned lock file and ca/, chown to other users), which the CI job
// and production both are; without it every case skips. The clock is a TestClock, so a lock
// deadline costs no real time and a sleep is counted.

#include "manager_certs/commands.hpp"
#include "testRevokePki.hpp"
#include "testSandbox.hpp"

#include <ca_bundle/ca_bundle.hpp>

#include <gtest/gtest.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using manager_certs::FromMasterCrlRequest;
using manager_certs::FromMasterRequest;
using manager_certs::IoPort;
using manager_certs::LockIo;
using manager_certs::MasterFetch;
using manager_certs::MasterFetchFailure;
using manager_certs::MasterFetchResult;
using manager_certs::MasterTransport;
using manager_certs::runFromMaster;
using manager_certs::TimeSource;
using manager_certs::WriteRequest;
using manager_certs::test_sandbox::crlOf;
using manager_certs::test_sandbox::derOf;
using manager_certs::test_sandbox::FifoWithWatchdog;
using manager_certs::test_sandbox::FileState;
using manager_certs::test_sandbox::readFile;
using manager_certs::test_sandbox::retain;
using manager_certs::test_sandbox::sourceFor;
using manager_certs::test_sandbox::stateOf;
using manager_certs::test_sandbox::TestClock;
using manager_certs::test_sandbox::writeFileAs;

namespace pki = manager_certs::test::revoke;

namespace
{
    constexpr gid_t kDirectoryGroup = 12345;
    constexpr gid_t kBundleGroup = 23456;
    constexpr uid_t kStranger = 12345;
    constexpr const char* kCaName = "from-master-crl-ca";
    constexpr const char* kCrlName = "crl.pem";
    constexpr const char* kCacertsUrl = "https://127.0.0.1:1517/cacerts";
    constexpr const char* kCrlUrl = "https://127.0.0.1:1517/crl";
    constexpr const char* kPrefix = "wazuh-manager-certs: --from-master: CRL half: ";
    constexpr const char* kWarningPrefix = "wazuh-manager-certs: --from-master: CRL half: warning: ";
    constexpr const char* kNoCrlLine = "the master serves no CRL; crl.pem left as it is";
    constexpr const char* kUpToDateLine = "CRLs already up to date; nothing written";
    constexpr const char* kHostileTail = "; refusing to overwrite existing revocations; restore it from a backup, or "
                                         "move it aside, revoke again from the kept leaf PEMs and repeat --from-master";

/// Every case takes the bundle's write lock (root-owned lock file) and builds a root-owned ca/.
#define SKIP_UNLESS_ROOT()                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        if (::geteuid() != 0)                                                                                          \
        {                                                                                                              \
            GTEST_SKIP() << "--from-master needs a root-owned lock file and ca/ directory (euid 0)";                   \
        }                                                                                                              \
    } while (false)

    /// A temporary directory (mkdtemp), removed recursively when it goes out of scope. A local copy
    /// of the other suites', for the same reason those are copies.
    class TempDir
    {
    public:
        TempDir()
        {
            std::string tmpl = (std::filesystem::temp_directory_path() / "manager_certs_crl_pull_XXXXXX").string();
            std::vector<char> buffer(tmpl.begin(), tmpl.end());
            buffer.push_back('\0');
            if (mkdtemp(buffer.data()) == nullptr)
            {
                throw std::runtime_error("mkdtemp failed for manager_certs_utest --from-master CRL fixtures");
            }
            m_path = buffer.data();
        }
        TempDir(const TempDir&) = delete;
        TempDir& operator=(const TempDir&) = delete;
        ~TempDir()
        {
            std::error_code ec;
            std::filesystem::remove_all(m_path, ec);
        }

        const std::filesystem::path& path() const
        {
            return m_path;
        }

    private:
        std::filesystem::path m_path;
    };

    TestClock clockAtNow()
    {
        TestClock clock;
        clock.wall = std::time(nullptr);
        return clock;
    }

    // ------------------------------------------------------------------------- files ---

    void makeDirectoryAs(const std::filesystem::path& path, uid_t owner, gid_t group, mode_t mode)
    {
        std::filesystem::create_directory(path);
        if (::chown(path.c_str(), owner, group) != 0 || ::chmod(path.c_str(), mode) != 0)
        {
            throw std::runtime_error("cannot prepare the fixture directory " + path.string());
        }
    }

    /// Temporaries left behind in @p directory for the CRL file.
    std::size_t crlTemporaryCount(const std::filesystem::path& directory)
    {
        std::size_t found {0};
        for (const auto& entry : std::filesystem::directory_iterator {directory})
        {
            if (entry.path().filename().string().rfind(std::string {kCrlName} + ".tmp.", 0) == 0)
            {
                ++found;
            }
        }
        return found;
    }

    bool contains(const std::string& text, const std::string& needle)
    {
        return text.find(needle) != std::string::npos;
    }

    std::vector<std::string> linesOf(const std::string& text)
    {
        std::vector<std::string> lines;
        std::istringstream stream {text};
        std::string line;
        while (std::getline(stream, line))
        {
            lines.push_back(line);
        }
        return lines;
    }

    std::string lastLineOf(const std::string& text)
    {
        const auto lines = linesOf(text);
        return lines.empty() ? std::string {} : lines.back();
    }

    // ------------------------------------------------------------------------ OpenSSL ---

    ca_bundle::X509CrlPtr retainCrl(const X509_CRL* crl)
    {
        if (X509_CRL_up_ref(const_cast<X509_CRL*>(crl)) != 1)
        {
            throw std::runtime_error("X509_CRL_up_ref failed");
        }
        return ca_bundle::X509CrlPtr {const_cast<X509_CRL*>(crl)};
    }

    std::vector<ca_bundle::X509Ptr> certificatesOf(const std::vector<const X509*>& certificates)
    {
        std::vector<ca_bundle::X509Ptr> owned;
        for (const auto* certificate : certificates)
        {
            owned.push_back(retain(certificate));
        }
        return owned;
    }

    std::vector<ca_bundle::X509CrlPtr> setOf(std::initializer_list<const X509_CRL*> crls)
    {
        std::vector<ca_bundle::X509CrlPtr> owned;
        for (const auto* crl : crls)
        {
            owned.push_back(retainCrl(crl));
        }
        return owned;
    }

    /// crl.pem bytes for @p crls, exactly as the tool and remoted serialise them ("" for none).
    std::string fileOf(std::initializer_list<const X509_CRL*> crls)
    {
        const auto owned = setOf(crls);
        const std::string text = ca_bundle::serializeCrls(owned);
        if (!owned.empty() && text.empty())
        {
            throw std::runtime_error("cannot serialise the fixture CRLs");
        }
        return text;
    }

    std::string digestOf(std::initializer_list<const X509_CRL*> crls)
    {
        return ca_bundle::crlContentSha256(setOf(crls));
    }

    std::string lowerHex(const std::string& bytes)
    {
        static const char* const digits = "0123456789abcdef";
        std::string hex;
        for (const unsigned char byte : bytes)
        {
            hex.push_back(digits[byte >> 4]);
            hex.push_back(digits[byte & 0x0F]);
        }
        return hex;
    }

    /// The issuer DN on one line, the way the contract prints <issuer> (XN_FLAG_ONELINE: "CN = x").
    std::string onelineOf(const X509_NAME* name)
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio || X509_NAME_print_ex(bio.get(), name, 0, XN_FLAG_ONELINE) < 0)
        {
            throw std::runtime_error("cannot print a test name");
        }
        char* data = nullptr;
        const long size = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(size));
    }

    /// "<issuer> (keyid <keyid>)" for a CRL naming @p ca's subject under key id @p keyId.
    std::string issuerTag(const X509* ca, const std::string& keyId)
    {
        return onelineOf(X509_get_subject_name(ca)) + " (keyid " + lowerHex(keyId) + ")";
    }

    std::string issuerTag(const X509* ca)
    {
        return issuerTag(ca, ca_bundle::keyIdOf(ca));
    }

    // ------------------------------------------------------------------------ master ---

    /// A master that answers by URL suffix and records every request.
    struct RoutedMaster
    {
        MasterFetchResult cacerts;
        MasterFetchResult crl;
        std::vector<MasterFetch> asked;
        std::function<void()> onCacerts {}; ///< Runs while `/cacerts` is being served.
    };

    bool endsWith(const std::string& text, const std::string& suffix)
    {
        return text.size() >= suffix.size() && text.compare(text.size() - suffix.size(), suffix.size(), suffix) == 0;
    }

    MasterTransport transportOf(RoutedMaster& master)
    {
        MasterTransport transport;
        transport.get = [&master](const MasterFetch& request)
        {
            master.asked.push_back(request);
            if (endsWith(request.url, "/cacerts"))
            {
                if (master.onCacerts)
                {
                    master.onCacerts();
                }
                return master.cacerts;
            }
            if (endsWith(request.url, "/crl"))
            {
                return master.crl;
            }
            ADD_FAILURE() << "unexpected request for " << request.url;
            MasterFetchResult refused;
            refused.failure = MasterFetchFailure::transfer;
            refused.message = "unexpected URL";
            return refused;
        };
        return transport;
    }

    MasterFetchResult okAnswer(std::string body, std::optional<std::string> header)
    {
        MasterFetchResult result;
        result.httpStatus = 200;
        result.body = std::move(body);
        result.generation = std::move(header);
        return result;
    }

    /// A valid GET /crl: the canonical file of @p crls and its digest in the header.
    MasterFetchResult crlAnswer(std::initializer_list<const X509_CRL*> crls)
    {
        return okAnswer(fileOf(crls), digestOf(crls));
    }

    /// A master without GET /crl, as the real transport reports it.
    MasterFetchResult notFound()
    {
        MasterFetchResult result;
        result.failure = MasterFetchFailure::transfer;
        result.httpStatus = 404;
        result.message = "the requested URL returned error: 404";
        return result;
    }

    // ----------------------------------------------------------------------- fixture ---

    struct LockRecorder
    {
        std::vector<int> operations;
        std::function<int(int fd, int operation)> answer {}; ///< Empty: the real flock(2).
    };

    LockIo recordingLockIo(LockRecorder& recorder)
    {
        LockIo io;
        io.flock = [&recorder](int fd, int operation)
        {
            recorder.operations.push_back(operation);
            if (recorder.answer)
            {
                return recorder.answer(fd, operation);
            }
            return ::flock(fd, operation);
        };
        return io;
    }

    struct PullOptions
    {
        bool withCrl {true};
        LockIo crlLockIo {};
        IoPort io {};
    };

    struct PullRun
    {
        int exitCode {-1};
        std::string out;
        std::string err;
    };

    /// The worker: CA A in a sealed bundle at a publication an hour ago, the leaf it serves, ca/.
    class CrlFixture
    {
    public:
        CrlFixture()
            : caKey {pki::makeKey()}
            , ca {pki::makeCa(kCaName, caKey.get())}
            , leafKey {pki::makeKey()}
            , leaf {pki::makeLeaf("from-master-crl-leaf", leafKey.get(), ca.get(), caKey.get(), "4096")}
            , etc {dir.path() / "etc"}
            , caDirectory {etc / "ca"}
            , bundleDirectory {etc / "certs"}
            , bundlePath {bundleDirectory / "ca-bundle.pem"}
            , crlPath {bundleDirectory / kCrlName}
            , localPublication {static_cast<std::int64_t>(std::time(nullptr)) - 3600}
            , masterPublication {localPublication + 600}
        {
            makeDirectoryAs(etc, 0, 0, 0755);
            makeDirectoryAs(caDirectory, 0, 0, 0700);
            makeDirectoryAs(bundleDirectory, 0, kDirectoryGroup, 0750);
            writeBundle({ca.get()});
        }
        CrlFixture(const CrlFixture&) = delete;
        CrlFixture& operator=(const CrlFixture&) = delete;

        /// The bundle text the tool writes: the publication block, then the certificates.
        static std::string sealed(const std::vector<const X509*>& certificates, std::int64_t publication)
        {
            const auto owned = certificatesOf(certificates);
            ca_bundle::PublicationBlock block;
            block.publication = publication;
            block.contentSha256 = ca_bundle::contentSha256(owned);
            block.updated = "2026-12-14T00:00:00Z";
            block.writtenBy = "manager_certs_utest fixture";
            return ca_bundle::renderBlock(block) + ca_bundle::serializeCertificates(owned);
        }

        /// The local bundle: @p certificates under localPublication, root:kBundleGroup 0640.
        void writeBundle(const std::vector<const X509*>& certificates)
        {
            local = certificates;
            writeFileAs(bundlePath, sealed(certificates, localPublication), 0, kBundleGroup, 0640);
        }

        /// The bundle half answers "nothing to do": same generation, same certificates.
        void bundleIsCurrent(RoutedMaster& master) const
        {
            master.cacerts =
                okAnswer(ca_bundle::serializeCertificates(certificatesOf(local)), std::to_string(localPublication));
        }

        /// The bundle half writes @p certificates under masterPublication.
        void bundleMoves(RoutedMaster& master, const std::vector<const X509*>& certificates) const
        {
            master.cacerts = okAnswer(ca_bundle::serializeCertificates(certificatesOf(certificates)),
                                      std::to_string(masterPublication));
        }

        /// crl.pem exactly as the tool writes it: canonical, root:<bundle group> 0640.
        void writeCrls(std::initializer_list<const X509_CRL*> crls) const
        {
            writeFileAs(crlPath, fileOf(crls), 0, kBundleGroup, 0640);
        }

        ca_bundle::ParsedCrlFile readCrls() const
        {
            return ca_bundle::parseCrlFile(readFile(crlPath));
        }

        /// The publication the bundle on disk carries now (0 when it has none).
        std::int64_t publicationOnDisk() const
        {
            const auto parsed = ca_bundle::parseBundle(readFile(bundlePath));
            return parsed.block.has_value() ? parsed.block->publication : 0;
        }

        /// A CRL of @p issuer signed by @p signer's key, under @p issuer's own key id.
        static ca_bundle::X509CrlPtr crlBy(const X509* issuer,
                                           EVP_PKEY* signer,
                                           const std::vector<std::string>& serialsDecimal,
                                           const std::string& number = "5")
        {
            return pki::makeCrlOf(issuer, signer, serialsDecimal, number);
        }

        PullRun pull(RoutedMaster& master, TestClock& clock, const PullOptions& options = {}) const
        {
            WriteRequest request;
            request.command = "--from-master";
            request.bundlePath = bundlePath;
            request.leaf = leaf.get();
            request.writtenBy = "manager_certs_utest";
            request.time = sourceFor(clock);
            request.io = options.io;

            FromMasterRequest fetch;
            fetch.host = "127.0.0.1";
            fetch.port = "1517";
            fetch.transport = transportOf(master);
            if (options.withCrl)
            {
                FromMasterCrlRequest crl;
                crl.caDirectory = caDirectory;
                crl.lockIo = options.crlLockIo;
                fetch.crl = crl;
            }

            std::ostringstream out;
            std::ostringstream err;
            PullRun run;
            run.exitCode = runFromMaster(std::move(request), std::move(fetch), out, err);
            run.out = out.str();
            run.err = err.str();
            return run;
        }

        std::string importedLine(int taken, const std::string& digest) const
        {
            return "imported " + std::to_string(taken) + " CRL(s) from " + kCrlUrl + "; CRL digest " + digest;
        }

        TempDir dir;
        pki::EvpPkeyPtr caKey;
        ca_bundle::X509Ptr ca;
        pki::EvpPkeyPtr leafKey;
        ca_bundle::X509Ptr leaf;
        std::filesystem::path etc;
        std::filesystem::path caDirectory;
        std::filesystem::path bundleDirectory;
        std::filesystem::path bundlePath;
        std::filesystem::path crlPath;
        std::int64_t localPublication;
        std::int64_t masterPublication;
        std::vector<const X509*> local;
    };

    /// owner, group and permission bits of @p path.
    struct Ownership
    {
        uid_t owner {0};
        gid_t group {0};
        mode_t mode {0};
    };

    Ownership ownershipOf(const std::filesystem::path& path)
    {
        struct stat attributes {};
        if (::lstat(path.c_str(), &attributes) != 0)
        {
            return {static_cast<uid_t>(-1), static_cast<gid_t>(-1), 0};
        }
        return {attributes.st_uid, attributes.st_gid, static_cast<mode_t>(attributes.st_mode & 07777)};
    }

    /// A second CA (any CN), with its key.
    struct OtherCa
    {
        explicit OtherCa(const char* commonName)
            : key {pki::makeKey()}
            , ca {pki::makeCa(commonName, key.get())}
        {
        }
        pki::EvpPkeyPtr key;
        ca_bundle::X509Ptr ca;
    };

    /**
     * @brief A FIFO (root's 0640) at a path, and a watchdog for it: a reader that blocks opening
     *        it is released after 10 real seconds by a writer that opens and closes it, so a case
     *        whose code under test opens it without O_NONBLOCK fails in bounded time instead of
     *        hanging the suite.
     */
} // namespace

// ========================================================================= when it runs ===

TEST(FromMasterCrl, OnlyRunsWithTheSubRequest)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto crlOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"4096"});
    PullOptions without;
    without.withCrl = false;

    // No-op branch: without the sub-request the command is exactly one request and one line.
    RoutedMaster plain;
    fx.bundleIsCurrent(plain);
    plain.crl = crlAnswer({crlOfA.get()});
    const auto before = fx.pull(plain, clock, without);
    EXPECT_EQ(before.exitCode, 0) << before.err;
    ASSERT_EQ(plain.asked.size(), 1u);
    EXPECT_EQ(plain.asked.front().url, kCacertsUrl);
    EXPECT_EQ(before.err, "");
    EXPECT_EQ(linesOf(before.out).size(), 1u) << before.out;
    EXPECT_TRUE(contains(before.out, "nothing to do")) << before.out;
    EXPECT_FALSE(std::filesystem::exists(fx.crlPath));

    // With it, the bundle half's line comes first and is the same line.
    RoutedMaster withCrl;
    fx.bundleIsCurrent(withCrl);
    withCrl.crl = crlAnswer({crlOfA.get()});
    const auto after = fx.pull(withCrl, clock);
    EXPECT_EQ(after.exitCode, 0) << after.err;
    EXPECT_EQ(withCrl.asked.size(), 2u);
    EXPECT_EQ(after.out.substr(0, before.out.size()), before.out) << after.out;

    // Write branch, same two runs over the same original bundle.
    std::filesystem::remove(fx.crlPath);
    fx.writeBundle({fx.ca.get()});
    RoutedMaster plainWrite;
    fx.bundleMoves(plainWrite, {fx.ca.get()});
    plainWrite.crl = crlAnswer({crlOfA.get()});
    const auto writeBefore = fx.pull(plainWrite, clock, without);
    EXPECT_EQ(writeBefore.exitCode, 0) << writeBefore.err;
    ASSERT_EQ(plainWrite.asked.size(), 1u);
    EXPECT_EQ(writeBefore.err, "");
    EXPECT_EQ(linesOf(writeBefore.out).size(), 1u) << writeBefore.out;
    EXPECT_TRUE(contains(writeBefore.out, std::to_string(fx.masterPublication))) << writeBefore.out;
    EXPECT_FALSE(std::filesystem::exists(fx.crlPath));

    fx.writeBundle({fx.ca.get()});
    RoutedMaster write;
    fx.bundleMoves(write, {fx.ca.get()});
    write.crl = crlAnswer({crlOfA.get()});
    const auto writeAfter = fx.pull(write, clock);
    EXPECT_EQ(writeAfter.exitCode, 0) << writeAfter.err;
    EXPECT_EQ(write.asked.size(), 2u);
    EXPECT_EQ(writeAfter.out.substr(0, writeBefore.out.size()), writeBefore.out) << writeAfter.out;
}

TEST(FromMasterCrl, RefusedBundleHalfSkipsTheCrlHalf)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto crlOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"4096"});

    // A master behind this node: the bundle half refuses (exit 1), and the CRL half is not even asked.
    RoutedMaster master;
    master.cacerts = okAnswer(ca_bundle::serializeCertificates(certificatesOf({fx.ca.get()})),
                              std::to_string(fx.localPublication - 60));
    master.crl = crlAnswer({crlOfA.get()});

    const auto run = fx.pull(master, clock);

    EXPECT_EQ(run.exitCode, 1) << run.err;
    EXPECT_EQ(master.asked.size(), 1u);
    EXPECT_FALSE(contains(run.out, "CRL")) << run.out;
    EXPECT_FALSE(contains(run.err, "CRL half")) << run.err;
    EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
}

TEST(FromMasterCrl, UnreadableBundleAfterTheBundleHalfRefuses)
{
    SKIP_UNLESS_ROOT();

    // C1 re-reads the bundle under the lock instead of trusting what the bundle half held: a bundle
    // that is no longer a bundle by then stops the CRL half before it asks for anything.
    for (const bool removeIt : {false, true})
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto crlOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
        fx.writeCrls({crlOfA.get()});
        const FileState crlBefore = stateOf(fx.crlPath);
        const auto newer = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17", "18"}, "9");

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({newer.get()});
        master.onCacerts = [&]()
        {
            std::filesystem::remove(fx.bundlePath);
            if (!removeIt)
            {
                writeFileAs(fx.bundlePath, "this is not a CA bundle\n", 0, kBundleGroup, 0640);
            }
        };

        const auto run = fx.pull(master, clock);

        const std::string label = removeIt ? "removed" : "garbage";
        EXPECT_EQ(run.exitCode, 2) << label << ": " << run.err;
        EXPECT_TRUE(contains(run.err, std::string {kPrefix} + "cannot read the CA bundle ("))
            << label << ": " << run.err;
        EXPECT_EQ(master.asked.size(), 1u) << label;
        EXPECT_TRUE(stateOf(fx.crlPath) == crlBefore) << label;
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << label;
    }

    // A directory in place of the bundle: not a regular file, refused the same way.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto crlOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
        fx.writeCrls({crlOfA.get()});
        const FileState crlBefore = stateOf(fx.crlPath);
        const auto newer = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17", "18"}, "9");

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({newer.get()});
        master.onCacerts = [&]()
        {
            std::filesystem::remove(fx.bundlePath);
            makeDirectoryAs(fx.bundlePath, 0, kBundleGroup, 0750);
        };

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 2) << run.err;
        EXPECT_TRUE(contains(run.err, std::string {kPrefix} + "cannot read the CA bundle (")) << run.err;
        // The type check itself, not a read error further on, is what refuses it.
        EXPECT_TRUE(contains(run.err, "cannot read the CA bundle (not a regular file)")) << run.err;
        EXPECT_EQ(master.asked.size(), 1u);
        EXPECT_TRUE(stateOf(fx.crlPath) == crlBefore);
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }
}

// ============================================================================== imports ===

TEST(FromMasterCrl, ImportsWhenThereIsNoLocalFile)
{
    SKIP_UNLESS_ROOT();

    // No-op bundle half: the CRL half still runs, and asks with the bundle on disk as its anchor.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto crlOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"4096", "4097"});
        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({crlOfA.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(run.err, "");
        EXPECT_EQ(readFile(fx.crlPath), fileOf({crlOfA.get()}));
        const auto owned = ownershipOf(fx.crlPath);
        EXPECT_EQ(owned.owner, 0u);
        EXPECT_EQ(owned.group, kBundleGroup);
        EXPECT_EQ(owned.mode, static_cast<mode_t>(0640));
        EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({crlOfA.get()}))) << run.out;
        ASSERT_EQ(master.asked.size(), 2u);
        const MasterFetch& asked = master.asked.back();
        EXPECT_EQ(asked.url, kCrlUrl);
        EXPECT_EQ(asked.headerName, "Wazuh-CRL-Digest");
        EXPECT_EQ(asked.maxBodyBytes, ca_bundle::kMaxCrlBytes);
        EXPECT_EQ(asked.timeoutSeconds, MasterFetch {}.timeoutSeconds);
        EXPECT_EQ(asked.trustBundle, readFile(fx.bundlePath));
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }

    // Written bundle half: the master brings CA B, and B's CRL is live only against the NEW bundle,
    // which is also the trust anchor of the second request.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa b {"from-master-crl-ca-b"};
        const std::string original = readFile(fx.bundlePath);
        const auto crlOfB = CrlFixture::crlBy(b.ca.get(), b.key.get(), {"300"});
        RoutedMaster master;
        fx.bundleMoves(master, {fx.ca.get(), b.ca.get()});
        master.crl = crlAnswer({crlOfB.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(run.err, "");
        EXPECT_EQ(fx.publicationOnDisk(), fx.masterPublication);
        ASSERT_FALSE(linesOf(run.out).empty());
        EXPECT_TRUE(contains(linesOf(run.out).front(), std::to_string(fx.masterPublication))) << run.out;
        EXPECT_EQ(readFile(fx.crlPath), fileOf({crlOfB.get()}));
        const auto owned = ownershipOf(fx.crlPath);
        EXPECT_EQ(owned.owner, 0u);
        EXPECT_EQ(owned.group, kBundleGroup);
        EXPECT_EQ(owned.mode, static_cast<mode_t>(0640));
        EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({crlOfB.get()}))) << run.out;
        ASSERT_EQ(master.asked.size(), 2u);
        EXPECT_EQ(master.asked.back().url, kCrlUrl);
        EXPECT_EQ(master.asked.back().trustBundle, readFile(fx.bundlePath));
        EXPECT_NE(master.asked.back().trustBundle, original);
    }
}

TEST(FromMasterCrl, LocalSubsetTakesTheMasters)
{
    SKIP_UNLESS_ROOT();

    // Local {0100}, master {FF, 0100}: the short serial only on the larger side, so a set test that
    // orders hex strings as plain strings sees a conflict instead. The master's CRL number is
    // higher than, equal to and lower than the local one: between different sets it never decides.
    for (const std::string& masterNumber : {std::string {"60"}, std::string {"50"}, std::string {"40"}})
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto local = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"256"}, "50");
        const auto fromMaster = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"255", "256"}, masterNumber);
        ASSERT_EQ(ca_bundle::revokedSerialsOf(fromMaster.get()), (std::vector<std::string> {"FF", "0100"}));
        fx.writeCrls({local.get()});

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({fromMaster.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << masterNumber << ": " << run.err;
        EXPECT_EQ(readFile(fx.crlPath), fileOf({fromMaster.get()})) << masterNumber;
        EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({fromMaster.get()}))) << masterNumber;
        // The stored CRL number went down only with the master's 40, and only that is warned about.
        const std::string loweredWarning = std::string {kWarningPrefix} + "the CRL of " + issuerTag(fx.ca.get()) +
                                           " now has CRL number 40, lower than the 50 it replaces: it revokes more "
                                           "serials, and the serials decide\n";
        EXPECT_EQ(run.err, masterNumber == "40" ? loweredWarning : std::string {}) << masterNumber;
    }
}

TEST(FromMasterCrl, ALoweredNumberIsOnlySaidWhenWritten)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const OtherCa b {"from-master-crl-ca-b"};
    fx.writeBundle({fx.ca.get(), b.ca.get()});

    // A's CRL would be replaced by a superset with a lower number, but B's diverges: nothing is
    // written, so nothing was replaced and the lowered number is not announced.
    const auto localOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"256"}, "50");
    const auto localOfB = CrlFixture::crlBy(b.ca.get(), b.key.get(), {"10", "256"}, "50");
    const auto masterOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"255", "256"}, "40");
    const auto masterOfB = CrlFixture::crlBy(b.ca.get(), b.key.get(), {"255", "256"}, "60");
    fx.writeCrls({localOfA.get(), localOfB.get()});
    const FileState before = stateOf(fx.crlPath);

    RoutedMaster master;
    fx.bundleIsCurrent(master);
    master.crl = crlAnswer({masterOfA.get(), masterOfB.get()});

    const auto run = fx.pull(master, clock);

    EXPECT_EQ(run.exitCode, 1) << run.err;
    EXPECT_TRUE(contains(run.err, "the CRLs of " + issuerTag(b.ca.get()) + " diverge")) << run.err;
    EXPECT_FALSE(contains(run.err, "now has CRL number")) << run.err;
    EXPECT_TRUE(stateOf(fx.crlPath) == before);
}

TEST(FromMasterCrl, SameSerialsInALaterIssueReplaceTheLocal)
{
    SKIP_UNLESS_ROOT();

    // Local {FF, 0100} numbered 50; the master revokes the same serials under number 60: its CRL
    // replaces the local one, so both nodes announce the same digest.
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto local = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"255", "256"}, "50");
    const auto fromMaster = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"255", "256"}, "60");
    fx.writeCrls({local.get()});

    RoutedMaster master;
    fx.bundleIsCurrent(master);
    master.crl = crlAnswer({fromMaster.get()});

    const auto run = fx.pull(master, clock);

    EXPECT_EQ(run.exitCode, 0) << run.err;
    EXPECT_EQ(readFile(fx.crlPath), fileOf({fromMaster.get()}));
    EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({fromMaster.get()}))) << run.out;
}

TEST(FromMasterCrl, MasterSubsetKeepsTheLocal)
{
    SKIP_UNLESS_ROOT();

    struct Row
    {
        std::vector<std::string> masterSerials;
        std::string masterNumber;
    };
    // Local {FF, 0100}; the master holds {0100} (the short serial only on the larger side) with a CRL
    // number above and below the local one, or the same set in an earlier issue.
    const std::vector<Row> rows {{{"256"}, "60"}, {{"256"}, "40"}, {{"255", "256"}, "40"}};
    for (const auto& row : rows)
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto local = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"255", "256"}, "50");
        const auto fromMaster = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), row.masterSerials, row.masterNumber);
        fx.writeCrls({local.get()});
        const FileState before = stateOf(fx.crlPath);
        const std::string label = std::to_string(row.masterSerials.size()) + " serial(s), number " + row.masterNumber;

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({fromMaster.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << label << ": " << run.err;
        EXPECT_EQ(lastLineOf(run.out), kUpToDateLine) << label << ": " << run.out;
        EXPECT_TRUE(stateOf(fx.crlPath) == before) << label;
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << label;
    }
}

TEST(FromMasterCrl, DivergingSetsRefuse)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const OtherCa b {"from-master-crl-ca-b"};
    fx.writeBundle({fx.ca.get(), b.ca.get()});

    // Mixed lengths on both sides: local {0A, 0100}, master {FF, 0100}. Each side only: 0A and FF.
    const auto local = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"10", "256"}, "50");
    const auto fromMaster = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"255", "256"}, "60");
    // In the same answer, a CRL of B that would be importable on its own.
    const auto crlOfB = CrlFixture::crlBy(b.ca.get(), b.key.get(), {"300"});
    fx.writeCrls({local.get()});
    const FileState before = stateOf(fx.crlPath);

    RoutedMaster master;
    fx.bundleIsCurrent(master);
    // And a CRL of a CA this node does not carry: its warning is "always", conflict included.
    const OtherCa foreign {"from-master-crl-ca-foreign"};
    const auto crlOfForeign = CrlFixture::crlBy(foreign.ca.get(), foreign.key.get(), {"77"});
    master.crl = crlAnswer({fromMaster.get(), crlOfB.get(), crlOfForeign.get()});

    const auto run = fx.pull(master, clock);

    EXPECT_EQ(run.exitCode, 1) << run.err;
    EXPECT_TRUE(contains(run.err,
                         std::string {kPrefix} + "the CRLs of " + issuerTag(fx.ca.get()) +
                             " diverge: only this node revokes 0A; only the master revokes FF; revoke on the master "
                             "the serials only this node has, then run --from-master again"))
        << run.err;
    EXPECT_TRUE(contains(run.err,
                         std::string {kWarningPrefix} + "ignored the master's CRL of " + issuerTag(foreign.ca.get()) +
                             ": it is not signed by a CA in the local CA bundle"))
        << run.err;
    EXPECT_TRUE(stateOf(fx.crlPath) == before);
    EXPECT_FALSE(contains(run.out, "imported")) << run.out;
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
}

// ======================================================================== the response ===

TEST(FromMasterCrl, NoCrlOnTheMasterIsNotAnError)
{
    SKIP_UNLESS_ROOT();

    enum class Local
    {
        absent,
        canonical,
        notCanonical,
        symlink
    };
    for (const bool writes : {false, true})
    {
        for (const Local shape : {Local::absent, Local::canonical, Local::notCanonical, Local::symlink})
        {
            CrlFixture fx;
            TestClock clock = clockAtNow();
            // ca/ in a state the lock refuses: a CRL half that touched it before the answer fails.
            ASSERT_EQ(::chmod(fx.caDirectory.c_str(), 0755), 0);
            const auto crlOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
            const std::filesystem::path target = fx.dir.path() / "elsewhere.pem";
            switch (shape)
            {
                case Local::absent: break;
                case Local::canonical: fx.writeCrls({crlOfA.get()}); break;
                case Local::notCanonical:
                    writeFileAs(fx.crlPath, fileOf({crlOfA.get()}) + "trailing junk\n", 0, kBundleGroup, 0640);
                    break;
                case Local::symlink:
                    writeFileAs(target, fileOf({crlOfA.get()}), 0, kBundleGroup, 0640);
                    std::filesystem::create_symlink(target, fx.crlPath);
                    break;
            }
            const FileState before = stateOf(fx.crlPath);
            const std::string label =
                std::string {writes ? "write" : "no-op"} + "/" + std::to_string(static_cast<int>(shape));

            RoutedMaster master;
            if (writes)
            {
                fx.bundleMoves(master, {fx.ca.get()});
            }
            else
            {
                fx.bundleIsCurrent(master);
            }
            master.crl = notFound();
            LockRecorder locks;
            PullOptions options;
            options.crlLockIo = recordingLockIo(locks);

            const auto run = fx.pull(master, clock, options);

            EXPECT_EQ(run.exitCode, 0) << label << ": " << run.err;
            EXPECT_EQ(run.err, "") << label;
            EXPECT_EQ(lastLineOf(run.out), kNoCrlLine) << label << ": " << run.out;
            EXPECT_EQ(master.asked.size(), 2u) << label;
            EXPECT_TRUE(locks.operations.empty()) << label;
            EXPECT_TRUE(stateOf(fx.crlPath) == before) << label;
            EXPECT_EQ(fx.publicationOnDisk(), writes ? fx.masterPublication : fx.localPublication) << label;
        }
    }
}

TEST(FromMasterCrl, ResponseIsJudgedBeforeAnythingIsTouched)
{
    SKIP_UNLESS_ROOT();

    struct Row
    {
        std::string label;
        std::function<MasterFetchResult(const X509_CRL* valid)> answer;
        int exitCode;
        std::string text;
    };
    const std::string url = kCrlUrl;
    const std::vector<Row> rows {
        {"no header",
         [](const X509_CRL* valid) { return okAnswer(fileOf({valid}), std::nullopt); },
         1,
         "the master at " + url + " sent no Wazuh-CRL-Digest header"},
        {"header is not the digest",
         [](const X509_CRL* valid) { return okAnswer(fileOf({valid}), std::string(64, '0')); },
         1,
         "the CRL served by " + url + " does not match its Wazuh-CRL-Digest header"},
        {"body not canonical",
         [](const X509_CRL* valid) { return okAnswer(fileOf({valid}) + "\n", digestOf({valid})); },
         1,
         "the CRL served by " + url + " is not a canonical CRL file"},
        {"500",
         [](const X509_CRL* valid)
         {
             auto result = okAnswer(fileOf({valid}), digestOf({valid}));
             result.failure = MasterFetchFailure::transfer;
             result.httpStatus = 500;
             return result;
         },
         2,
         "the master at " + url + " answered HTTP 500, not 200"},
        {"503",
         [](const X509_CRL* valid)
         {
             auto result = okAnswer(fileOf({valid}), digestOf({valid}));
             result.failure = MasterFetchFailure::transfer;
             result.httpStatus = 503;
             return result;
         },
         2,
         "the master at " + url + " answered HTTP 503, not 200"},
        {"302",
         [](const X509_CRL* valid)
         {
             auto result = okAnswer(fileOf({valid}), digestOf({valid}));
             result.failure = MasterFetchFailure::transfer;
             result.httpStatus = 302;
             return result;
         },
         1,
         "the master at " + url + " answered HTTP 302, not 200"},
        {"429",
         [](const X509_CRL*)
         {
             MasterFetchResult result;
             result.failure = MasterFetchFailure::transfer;
             result.httpStatus = 429;
             result.message = "the requested URL returned error: 429";
             return result;
         },
         2,
         "the master at " + url + " is rate limiting (HTTP 429); retry"},
        {"transfer, no status",
         [](const X509_CRL*)
         {
             MasterFetchResult result;
             result.failure = MasterFetchFailure::transfer;
             result.message = "connection reset by peer";
             return result;
         },
         2,
         "cannot fetch " + url + ": connection reset by peer"},
        {"transfer, status 200",
         [](const X509_CRL* valid)
         {
             auto result = okAnswer(fileOf({valid}), digestOf({valid}));
             result.failure = MasterFetchFailure::transfer;
             result.message = "transfer closed with outstanding read data remaining";
             return result;
         },
         2,
         "cannot fetch " + url + ": transfer closed with outstanding read data remaining"},
        {"preparation",
         [](const X509_CRL*)
         {
             MasterFetchResult result;
             result.failure = MasterFetchFailure::preparation;
             result.message = "CURLOPT_CAINFO_BLOB refused";
             return result;
         },
         2,
         "cannot prepare the request to " + url + ": CURLOPT_CAINFO_BLOB refused"},
    };

    for (const auto& row : rows)
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto local = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"}, "5");
        const auto valid = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17", "18"}, "9");
        fx.writeCrls({local.get()});
        const FileState before = stateOf(fx.crlPath);

        RoutedMaster master;
        fx.bundleMoves(master, {fx.ca.get()});
        master.crl = row.answer(valid.get());
        LockRecorder locks;
        PullOptions options;
        options.crlLockIo = recordingLockIo(locks);

        const auto run = fx.pull(master, clock, options);

        EXPECT_EQ(run.exitCode, row.exitCode) << row.label << ": " << run.err;
        EXPECT_TRUE(contains(run.err, std::string {kPrefix} + row.text)) << row.label << ": " << run.err;
        EXPECT_TRUE(locks.operations.empty()) << row.label;
        EXPECT_TRUE(stateOf(fx.crlPath) == before) << row.label;
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << row.label;
        EXPECT_EQ(fx.publicationOnDisk(), fx.masterPublication) << row.label << ": the new bundle stays published";
        EXPECT_FALSE(contains(run.out, "imported")) << row.label;
    }
}

// =============================================================================== locks ===

TEST(FromMasterCrl, CaDirectoryIsTryLockedOnlyAfterA200)
{
    SKIP_UNLESS_ROOT();

    enum class Shape
    {
        alwaysBusy,
        interruptedOnce,
        absent,
        notPrivate,
        symlink
    };
    for (const Shape shape :
         {Shape::alwaysBusy, Shape::interruptedOnce, Shape::absent, Shape::notPrivate, Shape::symlink})
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        // Every sleep moves the monotonic clock, so a bounded wait that is not zero still ends.
        clock.onSleep = [](TestClock& c)
        {
            ++c.wall;
            ++c.monotonic;
        };
        const auto crlOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"4096"});
        const std::string label = std::to_string(static_cast<int>(shape));

        LockRecorder locks;
        bool interrupted {false};
        switch (shape)
        {
            case Shape::alwaysBusy:
                locks.answer = [](int, int)
                {
                    errno = EWOULDBLOCK;
                    return -1;
                };
                break;
            case Shape::interruptedOnce:
                locks.answer = [&interrupted](int fd, int operation)
                {
                    if (!interrupted)
                    {
                        interrupted = true;
                        errno = EINTR;
                        return -1;
                    }
                    return ::flock(fd, operation);
                };
                break;
            case Shape::absent: std::filesystem::remove(fx.caDirectory); break;
            case Shape::notPrivate: ASSERT_EQ(::chmod(fx.caDirectory.c_str(), 0755), 0); break;
            case Shape::symlink:
            {
                const auto real = fx.etc / "ca-real";
                makeDirectoryAs(real, 0, 0, 0700);
                std::filesystem::remove(fx.caDirectory);
                std::filesystem::create_symlink(real, fx.caDirectory);
                break;
            }
        }

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({crlOfA.get()});
        PullOptions options;
        options.crlLockIo = recordingLockIo(locks);

        const auto run = fx.pull(master, clock, options);

        EXPECT_EQ(clock.sleeps, 0) << label;
        switch (shape)
        {
            case Shape::alwaysBusy:
                EXPECT_EQ(run.exitCode, 2) << label << ": " << run.err;
                EXPECT_TRUE(contains(run.err, std::string {kPrefix} + fx.caDirectory.string() + " is busy; retry"))
                    << run.err;
                ASSERT_EQ(locks.operations.size(), 1u) << label;
                EXPECT_EQ(locks.operations.front(), LOCK_SH | LOCK_NB) << label;
                break;
            case Shape::interruptedOnce:
                EXPECT_EQ(run.exitCode, 0) << label << ": " << run.err;
                EXPECT_EQ(locks.operations.size(), 2u) << label;
                EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({crlOfA.get()}))) << label;
                break;
            case Shape::absent:
                EXPECT_EQ(run.exitCode, 0) << label << ": " << run.err;
                EXPECT_TRUE(locks.operations.empty()) << label;
                EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({crlOfA.get()}))) << label;
                break;
            case Shape::notPrivate:
                EXPECT_EQ(run.exitCode, 2) << label << ": " << run.err;
                EXPECT_TRUE(contains(run.err,
                                     std::string {kPrefix} + fx.caDirectory.string() + " is not root's 0700 directory"))
                    << run.err;
                break;
            case Shape::symlink:
                EXPECT_EQ(run.exitCode, 2) << label << ": " << run.err;
                EXPECT_TRUE(contains(run.err, std::string {kPrefix} + "cannot open " + fx.caDirectory.string()))
                    << run.err;
                break;
        }
        if (run.exitCode != 0)
        {
            EXPECT_FALSE(std::filesystem::exists(fx.crlPath)) << label;
            EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << label;
        }
    }
}

TEST(FromMasterCrl, HoldsTheCaLockWhileWriting)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto crlOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"4096"});

    // The credential resolver takes ca/ exclusively; while crl.pem is being published, it must not
    // be able to.
    int links {0};
    int attempt {0};
    int attemptErrno {0};
    PullOptions options;
    options.io.linkat = [&](int oldDirectoryFd, const char* oldName, int newDirectoryFd, const char* newName, int flags)
    {
        ++links;
        const int other = ::open(fx.caDirectory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (other >= 0)
        {
            attempt = ::flock(other, LOCK_EX | LOCK_NB);
            attemptErrno = errno;
            if (attempt == 0)
            {
                ::flock(other, LOCK_UN);
            }
            ::close(other);
        }
        else
        {
            attempt = 1;
        }
        return ::linkat(oldDirectoryFd, oldName, newDirectoryFd, newName, flags);
    };

    RoutedMaster master;
    fx.bundleIsCurrent(master);
    master.crl = crlAnswer({crlOfA.get()});

    const auto run = fx.pull(master, clock, options);

    EXPECT_EQ(run.exitCode, 0) << run.err;
    EXPECT_EQ(links, 1);
    EXPECT_EQ(attempt, -1) << "ca/ was not locked while crl.pem was published";
    EXPECT_EQ(attemptErrno, EWOULDBLOCK);
    EXPECT_EQ(readFile(fx.crlPath), fileOf({crlOfA.get()}));

    // And nothing holds it afterwards.
    const int caFd = ::open(fx.caDirectory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ASSERT_GE(caFd, 0);
    EXPECT_EQ(::flock(caFd, LOCK_EX | LOCK_NB), 0) << "ca/ is still locked after --from-master returned";
    ::close(caFd);
}

// ============================================================================ who is who ===

TEST(FromMasterCrl, IssuerIdentityIsNameAndKey)
{
    SKIP_UNLESS_ROOT();

    // A homonym A' (A's DN, another key) with its CA in the bundle: A and A' are different issuers,
    // so the local CRL of A and the master's CRL of A' never compete.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa homonym {kCaName};
        fx.writeBundle({fx.ca.get(), homonym.ca.get()});
        const auto localOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
        const auto masterOfHomonym = CrlFixture::crlBy(homonym.ca.get(), homonym.key.get(), {"18"});
        fx.writeCrls({localOfA.get()});
        const std::string localDer = derOf(localOfA.get());

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({masterOfHomonym.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(run.err, "");
        const auto file = fx.readCrls();
        ASSERT_TRUE(file.wellFormed);
        EXPECT_EQ(file.crls.size(), 2u);
        const X509_CRL* ofA = crlOf(file, fx.ca.get());
        ASSERT_NE(ofA, nullptr);
        EXPECT_EQ(derOf(ofA), localDer);
        const X509_CRL* ofHomonym = crlOf(file, homonym.ca.get());
        ASSERT_NE(ofHomonym, nullptr);
        EXPECT_EQ(derOf(ofHomonym), derOf(masterOfHomonym.get()));
        EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({localOfA.get(), masterOfHomonym.get()})));
    }

    // The same homonym without its CA in the bundle: its CRL is ignored, with a warning.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa homonym {kCaName};
        const auto masterOfHomonym = CrlFixture::crlBy(homonym.ca.get(), homonym.key.get(), {"18"});

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({masterOfHomonym.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_TRUE(contains(run.err,
                             std::string {kWarningPrefix} + "ignored the master's CRL of " +
                                 issuerTag(homonym.ca.get()) + ": it is not signed by a CA in the local CA bundle"))
            << run.err;
        EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
        EXPECT_EQ(lastLineOf(run.out), kUpToDateLine) << run.out;
    }

    // A CRL with A's DN and A's key id, signed by another key: ignored with a warning, and the local
    // CRL of A stays as it is even though the forged one lists more serials.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto forger = pki::makeKey();
        const auto localOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
        const auto forged = CrlFixture::crlBy(fx.ca.get(), forger.get(), {"17", "18"}, "9");
        fx.writeCrls({localOfA.get()});
        const FileState before = stateOf(fx.crlPath);

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({forged.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_TRUE(contains(run.err,
                             std::string {kWarningPrefix} + "ignored the master's CRL of " + issuerTag(fx.ca.get()) +
                                 ": it is not signed by a CA in the local CA bundle"))
            << run.err;
        EXPECT_TRUE(stateOf(fx.crlPath) == before);
        EXPECT_EQ(lastLineOf(run.out), kUpToDateLine) << run.out;
    }
}

TEST(FromMasterCrl, PrunesDeadIssuersOnlyWhenWriting)
{
    SKIP_UNLESS_ROOT();

    const auto droppedWarning = [](const X509* ca)
    {
        return std::string {kWarningPrefix} + "dropped the CRL of " + issuerTag(ca) +
               ": its CA is no longer in the CA bundle";
    };

    // A local CRL of a CA no longer in the bundle, and an import: pruned, with its warning.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa dead {"from-master-crl-ca-dead"};
        const auto localOfDead = CrlFixture::crlBy(dead.ca.get(), dead.key.get(), {"5"});
        const auto masterOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
        fx.writeCrls({localOfDead.get()});

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({masterOfA.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(readFile(fx.crlPath), fileOf({masterOfA.get()}));
        EXPECT_TRUE(contains(run.err, droppedWarning(dead.ca.get()))) << run.err;
        EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({masterOfA.get()}))) << run.out;
    }

    // A live issuer only this node has, and an import of another: both, the local one byte for byte.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa b {"from-master-crl-ca-b"};
        fx.writeBundle({fx.ca.get(), b.ca.get()});
        const auto localOfB = CrlFixture::crlBy(b.ca.get(), b.key.get(), {"300"});
        const auto masterOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
        fx.writeCrls({localOfB.get()});
        const std::string localDer = derOf(localOfB.get());

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({masterOfA.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(run.err, "");
        const auto file = fx.readCrls();
        ASSERT_TRUE(file.wellFormed);
        EXPECT_EQ(file.crls.size(), 2u);
        const X509_CRL* ofB = crlOf(file, b.ca.get());
        ASSERT_NE(ofB, nullptr);
        EXPECT_EQ(derOf(ofB), localDer);
        EXPECT_NE(crlOf(file, fx.ca.get()), nullptr);
        EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({localOfB.get(), masterOfA.get()})));
    }

    // A local CRL of A that does not verify is dead: it is not compared, so a master CRL of A that
    // would "diverge" from it is simply taken.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto forger = pki::makeKey();
        const auto badLocal = CrlFixture::crlBy(fx.ca.get(), forger.get(), {"17", "19"}, "50");
        const auto masterOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17", "18"}, "60");
        fx.writeCrls({badLocal.get()});

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({masterOfA.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_FALSE(contains(run.err, "diverge")) << run.err;
        EXPECT_EQ(readFile(fx.crlPath), fileOf({masterOfA.get()}));
        EXPECT_TRUE(contains(run.err, droppedWarning(fx.ca.get()))) << run.err;
        EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({masterOfA.get()}))) << run.out;
    }

    // Only a pruning (the master's set is a subset of the local one): written without the dead CRL,
    // 0 taken, the kept CRL byte for byte.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa dead {"from-master-crl-ca-dead"};
        const auto localOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17", "18"});
        const auto localOfDead = CrlFixture::crlBy(dead.ca.get(), dead.key.get(), {"5"});
        const auto masterOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"}, "9");
        fx.writeCrls({localOfA.get(), localOfDead.get()});

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({masterOfA.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(readFile(fx.crlPath), fileOf({localOfA.get()}));
        EXPECT_TRUE(contains(run.err, droppedWarning(dead.ca.get()))) << run.err;
        EXPECT_EQ(lastLineOf(run.out), fx.importedLine(0, digestOf({localOfA.get()}))) << run.out;
    }

    // Every local CRL is dead and the master has nothing: nothing is written, and the file stays.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa dead {"from-master-crl-ca-dead"};
        const auto localOfDead = CrlFixture::crlBy(dead.ca.get(), dead.key.get(), {"5"});
        fx.writeCrls({localOfDead.get()});
        const FileState before = stateOf(fx.crlPath);

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        const std::string path = fx.crlPath.string();
        EXPECT_TRUE(contains(run.err,
                             std::string {kWarningPrefix} + "every CRL in " + path +
                                 " belongs to a CA that is no longer in the CA bundle; " + path + " left as it is"))
            << run.err;
        EXPECT_FALSE(contains(run.err, "dropped the CRL of")) << run.err;
        EXPECT_EQ(lastLineOf(run.out), kUpToDateLine) << run.out;
        EXPECT_TRUE(stateOf(fx.crlPath) == before);
    }
}

// ============================================================================ refusals ===

TEST(FromMasterCrl, HostileLocalFileRefuses)
{
    SKIP_UNLESS_ROOT();

    enum class Shape
    {
        symlinkToCanonical,
        notCanonical,
        notRoots,
        tooLarge
    };
    for (const Shape shape : {Shape::symlinkToCanonical, Shape::notCanonical, Shape::notRoots, Shape::tooLarge})
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto localOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
        const auto masterOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17", "18"}, "9");
        const std::filesystem::path target = fx.dir.path() / "kept-crl.pem";
        switch (shape)
        {
            case Shape::symlinkToCanonical:
                writeFileAs(target, fileOf({localOfA.get()}), 0, kBundleGroup, 0640);
                std::filesystem::create_symlink(target, fx.crlPath);
                break;
            case Shape::notCanonical:
                writeFileAs(fx.crlPath, "# edited by hand\n" + fileOf({localOfA.get()}), 0, kBundleGroup, 0640);
                break;
            case Shape::notRoots:
                writeFileAs(fx.crlPath, fileOf({localOfA.get()}), kStranger, kBundleGroup, 0640);
                break;
            case Shape::tooLarge:
                writeFileAs(fx.crlPath, std::string(ca_bundle::kMaxCrlBytes + 1, 'A'), 0, kBundleGroup, 0640);
                break;
        }
        const FileState before = stateOf(fx.crlPath);
        const FileState targetBefore = stateOf(target);
        const std::string label = std::to_string(static_cast<int>(shape));

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({masterOfA.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 2) << label << ": " << run.err;
        EXPECT_TRUE(contains(run.err, std::string {kPrefix} + fx.crlPath.string() + " cannot be used ("))
            << label << ": " << run.err;
        EXPECT_TRUE(contains(run.err, kHostileTail)) << label << ": " << run.err;
        EXPECT_TRUE(stateOf(fx.crlPath) == before) << label;
        EXPECT_TRUE(stateOf(target) == targetBefore) << label;
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << label;
    }

    // A FIFO at crl.pem: not a regular file, refused without blocking on the open.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto masterOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17", "18"}, "9");
        const FifoWithWatchdog fifo {fx.crlPath};
        const ino_t inode = fifo.inode();

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({masterOfA.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_FALSE(fifo.releasedAReader()) << "opening the FIFO blocked";
        EXPECT_EQ(run.exitCode, 2) << run.err;
        EXPECT_TRUE(contains(run.err, std::string {kPrefix} + fx.crlPath.string() + " cannot be used (")) << run.err;
        EXPECT_TRUE(contains(run.err, "not a regular file")) << run.err;
        EXPECT_TRUE(contains(run.err, kHostileTail)) << run.err;
        EXPECT_TRUE(fifo.intact(inode));
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }
}

TEST(FromMasterCrl, ExceedingTheCapRefuses)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const OtherCa b {"from-master-crl-ca-b"};
    fx.writeBundle({fx.ca.get(), b.ca.get()});

    // A live local CRL of B and a master CRL of A, each well under the cap, together over it.
    const auto serials = [](std::size_t count, std::size_t base)
    {
        std::vector<std::string> values;
        for (std::size_t index = 0; index < count; ++index)
        {
            values.push_back(std::to_string(base + index));
        }
        return values;
    };
    const auto localOfB = CrlFixture::crlBy(b.ca.get(), b.key.get(), serials(1200, 1000000));
    const auto masterOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), serials(1200, 2000000));
    const std::size_t localSize = fileOf({localOfB.get()}).size();
    const std::size_t masterSize = fileOf({masterOfA.get()}).size();
    ASSERT_LT(localSize, ca_bundle::kMaxCrlBytes);
    ASSERT_LT(masterSize, ca_bundle::kMaxCrlBytes);
    ASSERT_GT(fileOf({localOfB.get(), masterOfA.get()}).size(), ca_bundle::kMaxCrlBytes);
    fx.writeCrls({localOfB.get()});
    const FileState before = stateOf(fx.crlPath);

    RoutedMaster master;
    fx.bundleIsCurrent(master);
    master.crl = crlAnswer({masterOfA.get()});

    const auto run = fx.pull(master, clock);

    EXPECT_EQ(run.exitCode, 1) << run.err;
    EXPECT_TRUE(contains(run.err, std::string {kPrefix} + "the CRL would exceed 65536 bytes")) << run.err;
    EXPECT_TRUE(stateOf(fx.crlPath) == before);
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
}

TEST(FromMasterCrl, RaceAtPublishIsRetryable)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto masterOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});

    // CREATE: no crl.pem when it was read; one appears right before the link.
    const std::string planted = "planted by somebody else\n";
    int links {0};
    PullOptions options;
    options.io.linkat = [&](int oldDirectoryFd, const char* oldName, int newDirectoryFd, const char* newName, int flags)
    {
        ++links;
        writeFileAs(fx.crlPath, planted, 0, kBundleGroup, 0640);
        return ::linkat(oldDirectoryFd, oldName, newDirectoryFd, newName, flags);
    };

    RoutedMaster master;
    fx.bundleIsCurrent(master);
    master.crl = crlAnswer({masterOfA.get()});

    const auto run = fx.pull(master, clock, options);

    EXPECT_EQ(links, 1);
    EXPECT_EQ(run.exitCode, 2) << run.err;
    EXPECT_TRUE(contains(run.err, "changed while writing; retry")) << run.err;
    EXPECT_TRUE(contains(run.err, kPrefix)) << run.err;
    EXPECT_EQ(readFile(fx.crlPath), planted);
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
}

// ============================================================================ import-crl ===
//
// runImportCrl() over the same layout: the file's bytes are handed in (main.cpp reads them), the
// CRL variants a PKI off this host can produce are built here, and the oracle is the contract of
// `import-crl` (situation -> exit -> exact text). Every refusal also proves crl.pem is untouched
// and no temporary is left beside it; a refusal of the file's profile proves nothing was locked.

namespace
{
    constexpr const char* kImportPrefix = "wazuh-manager-certs: import-crl: ";
    constexpr const char* kImportWarningPrefix = "wazuh-manager-certs: import-crl: warning: ";
    constexpr const char* kImportHostileTail =
        "; refusing to overwrite existing revocations; restore it from a backup, "
        "or move it aside, import or revoke again what it held and repeat "
        "import-crl";
    constexpr const char* kCumulativeTail =
        "; import a CRL that also lists the serials only this node has (CRLs must be cumulative)";
    constexpr const char* kUnknownOid = "1.3.6.1.4.1.32473.77.1";

    /// The path `import-crl` was given, as it appears in every message.
    std::string inputDisplayOf(const CrlFixture& fx)
    {
        return (fx.dir.path() / "incoming-crl.pem").string();
    }

    std::string lockPathOf(const CrlFixture& fx)
    {
        return fx.bundlePath.string() + ".lock";
    }

    struct ImportOptions
    {
        LockIo bundleLockIo {};
        LockIo crlLockIo {};
        IoPort io {};
    };

    PullRun
    importCrl(const CrlFixture& fx, TestClock& clock, const std::string& input, const ImportOptions& options = {})
    {
        WriteRequest request;
        request.command = "import-crl";
        request.bundlePath = fx.bundlePath;
        request.writtenBy = "manager_certs_utest";
        request.time = sourceFor(clock);
        request.io = options.io;
        request.lockIo = options.bundleLockIo;

        FromMasterCrlRequest crl;
        crl.caDirectory = fx.caDirectory;
        crl.lockIo = options.crlLockIo;

        std::ostringstream out;
        std::ostringstream err;
        PullRun run;
        run.exitCode = manager_certs::runImportCrl(std::move(request), crl, input, inputDisplayOf(fx), out, err);
        run.out = out.str();
        run.err = err.str();
        return run;
    }

    std::string importedFileLine(const CrlFixture& fx, int taken, const std::string& digest)
    {
        return "imported " + std::to_string(taken) + " CRL(s) from " + inputDisplayOf(fx) + "; CRL digest " + digest;
    }

    std::string pemOfCrl(const X509_CRL* crl)
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio || PEM_write_bio_X509_CRL(bio.get(), const_cast<X509_CRL*>(crl)) != 1)
        {
            throw std::runtime_error("cannot write a test CRL as PEM");
        }
        char* data = nullptr;
        const long size = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(size));
    }

    /// What `openssl crl -text` prints for @p crl (without the PEM block).
    std::string textOfCrl(const X509_CRL* crl)
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio {BIO_new(BIO_s_mem()), &BIO_free};
        if (!bio || X509_CRL_print(bio.get(), const_cast<X509_CRL*>(crl)) != 1)
        {
            throw std::runtime_error("cannot print a test CRL");
        }
        char* data = nullptr;
        const long size = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(size));
    }

    /// The name the contract prints for an extension: OBJ_obj2txt(..., 0).
    std::string extensionNameOf(const ASN1_OBJECT* object)
    {
        char buffer[128] {};
        if (OBJ_obj2txt(buffer, sizeof(buffer), object, 0) <= 0)
        {
            throw std::runtime_error("cannot name a test extension");
        }
        return buffer;
    }

    std::string extensionNameOf(int nid)
    {
        return extensionNameOf(OBJ_nid2obj(nid));
    }

    std::string unknownExtensionName()
    {
        std::unique_ptr<ASN1_OBJECT, decltype(&ASN1_OBJECT_free)> object {OBJ_txt2obj(kUnknownOid, 1),
                                                                          &ASN1_OBJECT_free};
        if (!object)
        {
            throw std::runtime_error("cannot build the unknown test OID");
        }
        return extensionNameOf(object.get());
    }

    /// "CRL #<n> of <file> (issuer <DN>)": the head of every profile refusal.
    std::string profileHead(const CrlFixture& fx, int index, const X509* issuer)
    {
        return std::string {kImportPrefix} + "CRL #" + std::to_string(index) + " of " + inputDisplayOf(fx) +
               " (issuer " + onelineOf(X509_get_subject_name(issuer)) + ")";
    }

    std::string extensionRefusal(const CrlFixture& fx, int index, const X509* issuer, const std::string& name)
    {
        return profileHead(fx, index, issuer) + " carries the extension " + name +
               "; critical extensions and delta, partitioned and indirect CRLs are not supported";
    }

    // ------------------------------------------------------------------ CRL variants ---

    enum class Aki
    {
        keyId,
        none,
        withoutKeyId
    };

    /// Every knob of a CRL a PKI off this host might issue; testRevokePki.hpp's makeCrl() only
    /// builds the well-formed v2 shape.
    struct CrlShape
    {
        const X509* issuer {nullptr}; ///< Its subject is the CRL's issuer, its keyIdOf() the AKI.
        EVP_PKEY* signer {nullptr};
        long version {1}; ///< 0: v1 (no extensions at all), 1: v2.
        Aki aki {Aki::keyId};
        std::vector<std::string> serials;
        std::optional<std::string> number {"5"};
        std::time_t lastUpdate {0};
        std::optional<std::time_t> nextUpdate;
        std::function<void(X509_CRL*)> extend {}; ///< Runs after the entries, before signing.
    };

    CrlShape shapeOf(const X509* issuer, EVP_PKEY* signer, std::vector<std::string> serials, std::time_t now)
    {
        CrlShape shape;
        shape.issuer = issuer;
        shape.signer = signer;
        shape.serials = std::move(serials);
        shape.lastUpdate = now - 3600;
        shape.nextUpdate = now + pki::kDay;
        return shape;
    }

    ca_bundle::X509CrlPtr buildCrl(const CrlShape& shape)
    {
        ca_bundle::X509CrlPtr crl {X509_CRL_new()};
        if (!crl || X509_CRL_set_version(crl.get(), shape.version) != 1 ||
            X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(shape.issuer)) != 1)
        {
            throw std::runtime_error("cannot start a test CRL");
        }
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> lastUpdate {ASN1_TIME_set(nullptr, shape.lastUpdate),
                                                                          &ASN1_TIME_free};
        if (!lastUpdate || X509_CRL_set1_lastUpdate(crl.get(), lastUpdate.get()) != 1)
        {
            throw std::runtime_error("cannot set a test CRL's thisUpdate");
        }
        if (shape.nextUpdate.has_value())
        {
            std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> nextUpdate {ASN1_TIME_set(nullptr, *shape.nextUpdate),
                                                                              &ASN1_TIME_free};
            if (!nextUpdate || X509_CRL_set1_nextUpdate(crl.get(), nextUpdate.get()) != 1)
            {
                throw std::runtime_error("cannot set a test CRL's nextUpdate");
            }
        }
        for (const auto& serial : shape.serials)
        {
            const auto integer = pki::asn1IntegerOfDecimal(serial);
            X509_REVOKED* revoked = X509_REVOKED_new();
            if (revoked == nullptr || X509_REVOKED_set_serialNumber(revoked, integer.get()) != 1 ||
                X509_REVOKED_set_revocationDate(revoked, lastUpdate.get()) != 1 ||
                X509_CRL_add0_revoked(crl.get(), revoked) != 1)
            {
                X509_REVOKED_free(revoked);
                throw std::runtime_error("cannot add a revoked serial to a test CRL");
            }
        }
        if (shape.version >= 1)
        {
            if (shape.aki != Aki::none)
            {
                std::unique_ptr<AUTHORITY_KEYID, decltype(&AUTHORITY_KEYID_free)> aki {AUTHORITY_KEYID_new(),
                                                                                       &AUTHORITY_KEYID_free};
                if (!aki)
                {
                    throw std::runtime_error("cannot allocate a test AKI");
                }
                if (shape.aki == Aki::keyId)
                {
                    const std::string keyId = ca_bundle::keyIdOf(shape.issuer);
                    if (keyId.empty() || (aki->keyid = ASN1_OCTET_STRING_new()) == nullptr ||
                        ASN1_OCTET_STRING_set(aki->keyid,
                                              reinterpret_cast<const unsigned char*>(keyId.data()),
                                              static_cast<int>(keyId.size())) != 1)
                    {
                        throw std::runtime_error("cannot set a test AKI key id");
                    }
                }
                else
                {
                    // Issuer name and serial only: an AKI that names the CA without a key id.
                    aki->serial = pki::asn1IntegerOfDecimal("1").release();
                    aki->issuer = GENERAL_NAMES_new();
                    GENERAL_NAME* name = GENERAL_NAME_new();
                    X509_NAME* directory = X509_NAME_dup(X509_get_subject_name(shape.issuer));
                    if (aki->issuer == nullptr || name == nullptr || directory == nullptr)
                    {
                        GENERAL_NAME_free(name);
                        X509_NAME_free(directory);
                        throw std::runtime_error("cannot build a test AKI without key id");
                    }
                    GENERAL_NAME_set0_value(name, GEN_DIRNAME, directory);
                    if (sk_GENERAL_NAME_push(aki->issuer, name) <= 0)
                    {
                        GENERAL_NAME_free(name);
                        throw std::runtime_error("cannot build a test AKI without key id");
                    }
                }
                if (X509_CRL_add1_ext_i2d(crl.get(), NID_authority_key_identifier, aki.get(), 0, X509V3_ADD_DEFAULT) !=
                    1)
                {
                    throw std::runtime_error("cannot add a test AKI");
                }
            }
            if (shape.number.has_value())
            {
                const auto number = pki::asn1IntegerOfDecimal(*shape.number);
                if (X509_CRL_add1_ext_i2d(crl.get(), NID_crl_number, number.get(), 0, X509V3_ADD_DEFAULT) != 1)
                {
                    throw std::runtime_error("cannot add a test CRL number");
                }
            }
        }
        if (shape.extend)
        {
            shape.extend(crl.get());
        }
        if (X509_CRL_sign(crl.get(), shape.signer, pki::digestFor(shape.signer)) <= 0)
        {
            throw std::runtime_error("cannot sign a test CRL");
        }
        return crl;
    }

    using ExtensionPtr = std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)>;

    /// An extension from its configuration string (as in openssl.cnf), e.g. "critical,onlyuser:TRUE".
    ExtensionPtr configuredExtension(int nid, const char* value)
    {
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, nullptr, nullptr, nullptr, nullptr, 0);
        ExtensionPtr extension {X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char*>(value)),
                                &X509_EXTENSION_free};
        if (!extension)
        {
            throw std::runtime_error(std::string {"cannot build a test extension: "} + value);
        }
        return extension;
    }

    /// An extension of an OID nobody knows, holding an ASN.1 NULL.
    ExtensionPtr unknownExtension(bool critical)
    {
        std::unique_ptr<ASN1_OBJECT, decltype(&ASN1_OBJECT_free)> object {OBJ_txt2obj(kUnknownOid, 1),
                                                                          &ASN1_OBJECT_free};
        std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> value {ASN1_OCTET_STRING_new(),
                                                                                     &ASN1_OCTET_STRING_free};
        static const unsigned char kNull[] = {0x05, 0x00};
        if (!object || !value || ASN1_OCTET_STRING_set(value.get(), kNull, sizeof(kNull)) != 1)
        {
            throw std::runtime_error("cannot build the unknown test extension");
        }
        ExtensionPtr extension {X509_EXTENSION_create_by_OBJ(nullptr, object.get(), critical ? 1 : 0, value.get()),
                                &X509_EXTENSION_free};
        if (!extension)
        {
            throw std::runtime_error("cannot build the unknown test extension");
        }
        return extension;
    }

    /// A certificateIssuer holding one dNSName.
    ExtensionPtr certificateIssuerExtension(bool critical)
    {
        std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)> names {GENERAL_NAMES_new(), &GENERAL_NAMES_free};
        GENERAL_NAME* name = GENERAL_NAME_new();
        ASN1_IA5STRING* dns = ASN1_IA5STRING_new();
        if (!names || name == nullptr || dns == nullptr || ASN1_STRING_set(dns, "issuer.example", -1) != 1)
        {
            GENERAL_NAME_free(name);
            ASN1_IA5STRING_free(dns);
            throw std::runtime_error("cannot build a test certificateIssuer");
        }
        GENERAL_NAME_set0_value(name, GEN_DNS, dns);
        if (sk_GENERAL_NAME_push(names.get(), name) <= 0)
        {
            GENERAL_NAME_free(name);
            throw std::runtime_error("cannot build a test certificateIssuer");
        }
        ExtensionPtr extension {X509V3_EXT_i2d(NID_certificate_issuer, critical ? 1 : 0, names.get()),
                                &X509_EXTENSION_free};
        if (!extension)
        {
            throw std::runtime_error("cannot build a test certificateIssuer");
        }
        return extension;
    }

    /// A deltaCRLIndicator naming base CRL number 4.
    ExtensionPtr deltaExtension(bool critical)
    {
        const auto base = pki::asn1IntegerOfDecimal("4");
        ExtensionPtr extension {X509V3_EXT_i2d(NID_delta_crl, critical ? 1 : 0, base.get()), &X509_EXTENSION_free};
        if (!extension)
        {
            throw std::runtime_error("cannot build a test deltaCRLIndicator");
        }
        return extension;
    }

    ExtensionPtr reasonCodeExtension()
    {
        std::unique_ptr<ASN1_ENUMERATED, decltype(&ASN1_ENUMERATED_free)> reason {ASN1_ENUMERATED_new(),
                                                                                  &ASN1_ENUMERATED_free};
        if (!reason || ASN1_ENUMERATED_set(reason.get(), 1) != 1) // keyCompromise
        {
            throw std::runtime_error("cannot build a test reasonCode");
        }
        ExtensionPtr extension {X509V3_EXT_i2d(NID_crl_reason, 0, reason.get()), &X509_EXTENSION_free};
        if (!extension)
        {
            throw std::runtime_error("cannot build a test reasonCode");
        }
        return extension;
    }

    void addToCrl(X509_CRL* crl, const ExtensionPtr& extension)
    {
        if (X509_CRL_add_ext(crl, extension.get(), -1) != 1)
        {
            throw std::runtime_error("cannot add an extension to a test CRL");
        }
    }

    void addToFirstEntry(X509_CRL* crl, const ExtensionPtr& extension)
    {
        STACK_OF(X509_REVOKED)* entries = X509_CRL_get_REVOKED(crl);
        if (sk_X509_REVOKED_num(entries) < 1 ||
            X509_REVOKED_add_ext(sk_X509_REVOKED_value(entries, 0), extension.get(), -1) != 1)
        {
            throw std::runtime_error("cannot add an extension to a test CRL entry");
        }
    }

    /// An intermediate CA under @p root: basicConstraints CA:TRUE, keyCertSign + cRLSign, SKI, AKI.
    ca_bundle::X509Ptr makeIntermediate(const char* commonName, EVP_PKEY* key, const X509* root, EVP_PKEY* rootKey)
    {
        auto certificate = pki::detail::newCertificate(commonName, "2", -pki::kDay, 365L * pki::kDay, key, root);
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, const_cast<X509*>(root), certificate.get(), nullptr, nullptr, 0);
        pki::detail::addExtension(certificate.get(), &ctx, NID_basic_constraints, "critical,CA:TRUE");
        pki::detail::addExtension(certificate.get(), &ctx, NID_key_usage, "critical,keyCertSign,cRLSign");
        pki::detail::addExtension(certificate.get(), &ctx, NID_subject_key_identifier, "hash");
        pki::detail::addExtension(certificate.get(), &ctx, NID_authority_key_identifier, "keyid:always");
        pki::detail::sign(certificate.get(), rootKey);
        return certificate;
    }

    // ---------------------------------------------------------------------- locks ---

    /// Every flock() of both seams with the path its descriptor names, in call order.
    struct PathLockRecorder
    {
        std::vector<std::pair<std::string, int>> calls;
        std::function<int(const std::string& path, int fd, int operation)> answer {};
    };

    LockIo pathRecordingLockIo(PathLockRecorder& recorder)
    {
        LockIo io;
        io.flock = [&recorder](int fd, int operation)
        {
            std::error_code ec;
            const auto path = std::filesystem::read_symlink("/proc/self/fd/" + std::to_string(fd), ec).string();
            recorder.calls.emplace_back(path, operation);
            if (recorder.answer)
            {
                return recorder.answer(path, fd, operation);
            }
            return ::flock(fd, operation);
        };
        return io;
    }

    ImportOptions recordedBy(PathLockRecorder& recorder)
    {
        ImportOptions options;
        options.bundleLockIo = pathRecordingLockIo(recorder);
        options.crlLockIo = pathRecordingLockIo(recorder);
        return options;
    }

    /// A refusal of the file itself: exit 1, the text, nothing locked, no lock file, crl.pem as it was.
    void expectRefusedBeforeLocking(const CrlFixture& fx,
                                    const PullRun& run,
                                    const PathLockRecorder& locks,
                                    const FileState& before,
                                    const std::string& text,
                                    const std::string& label)
    {
        EXPECT_EQ(run.exitCode, 1) << label << ": " << run.err;
        EXPECT_TRUE(contains(run.err, text)) << label << ": expected '" << text << "' in: " << run.err;
        EXPECT_TRUE(locks.calls.empty()) << label << ": " << locks.calls.size() << " flock call(s)";
        EXPECT_FALSE(std::filesystem::exists(lockPathOf(fx))) << label << ": <bundle>.lock was created";
        EXPECT_TRUE(stateOf(fx.crlPath) == before) << label;
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << label;
        EXPECT_FALSE(contains(run.out, "imported")) << label << ": " << run.out;
    }

    std::vector<std::string> serials(std::size_t count, std::size_t base)
    {
        std::vector<std::string> values;
        for (std::size_t index = 0; index < count; ++index)
        {
            values.push_back(std::to_string(base + index));
        }
        return values;
    }

    bool listsSerial(const X509_CRL* crl, const std::string& serialHex)
    {
        for (const auto& serial : ca_bundle::revokedSerialsOf(crl))
        {
            if (serial == serialHex)
            {
                return true;
            }
        }
        return false;
    }
} // namespace

// ============================================================ import-crl: the file itself ===

TEST(ImportCrl, NoCrlInTheFileRefuses)
{
    SKIP_UNLESS_ROOT();

    const auto keyOfB = pki::makeKey();
    const auto caB = pki::makeCa("import-crl-der-ca", keyOfB.get());
    const auto someCrl = pki::makeCrlOf(caB.get(), keyOfB.get(), {"17"}, "5");
    struct Row
    {
        std::string label;
        std::string input;
    };
    const std::vector<Row> rows {{"empty", ""},
                                 {"text only", "this is not a CRL\nnor anything else\n"},
                                 {"certificate", pki::pemOfCertificate(caB.get())},
                                 {"raw DER", derOf(someCrl.get())}};
    for (const auto& row : rows)
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const FileState before = stateOf(fx.crlPath);
        PathLockRecorder locks;

        const auto run = importCrl(fx, clock, row.input, recordedBy(locks));

        expectRefusedBeforeLocking(fx,
                                   run,
                                   locks,
                                   before,
                                   std::string {kImportPrefix} + inputDisplayOf(fx) +
                                       " holds no PEM CRL (an 'X509 CRL' block); convert a DER one with 'openssl "
                                       "crl -inform DER'",
                                   row.label);
    }
}

TEST(ImportCrl, UndecodableBlockRefuses)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto good = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
    const std::string input =
        pemOfCrl(good.get()) + "-----BEGIN X509 CRL-----\nnot base64 at all !!\n-----END X509 CRL-----\n";
    const FileState before = stateOf(fx.crlPath);
    PathLockRecorder locks;

    const auto run = importCrl(fx, clock, input, recordedBy(locks));

    expectRefusedBeforeLocking(fx,
                               run,
                               locks,
                               before,
                               std::string {kImportPrefix} + inputDisplayOf(fx) +
                                   ": a PEM block cannot be decoded; nothing imported",
                               "broken second block");
    EXPECT_FALSE(std::filesystem::exists(fx.crlPath)) << "the good CRL before the broken block was imported";
}

TEST(ImportCrl, ProfileRefusals)
{
    SKIP_UNLESS_ROOT();

    const std::string noAki = " has no authority key identifier (a version 1 CRL has none); issue it with "
                              "authorityKeyIdentifier and crlNumber";
    const std::string noNumber = " has no usable CRL number (absent, negative or larger than 63 bits)";
    const std::string negativeSerial = " lists a negative serial number";
    const std::string largestNumber = " has the largest CRL number there is; revoke could never write a later one";

    struct Row
    {
        std::string label;
        std::function<void(CrlShape&)> shape;
        bool second; ///< After a good CRL of another CA: the refusal names CRL #2.
        std::string tail;
    };
    const std::vector<Row> rows {
        {"v1 without extensions", [](CrlShape& s) { s.version = 0; }, false, noAki},
        {"v2 without AKI", [](CrlShape& s) { s.aki = Aki::none; }, false, noAki},
        {"AKI without keyid", [](CrlShape& s) { s.aki = Aki::withoutKeyId; }, false, noAki},
        {"no crlNumber", [](CrlShape& s) { s.number.reset(); }, false, noNumber},
        {"negative crlNumber", [](CrlShape& s) { s.number = "-5"; }, false, noNumber},
        {"crlNumber 2^63", [](CrlShape& s) { s.number = "9223372036854775808"; }, false, noNumber},
        {"crlNumber INT64_MAX", [](CrlShape& s) { s.number = "9223372036854775807"; }, false, largestNumber},
        {"serial -01 alone", [](CrlShape& s) { s.serials = {"10", "-1", "255"}; }, false, negativeSerial},
        {"serial -01 second", [](CrlShape& s) { s.serials = {"10", "-1", "255"}; }, true, negativeSerial},
    };
    for (const auto& row : rows)
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        CrlShape shape = shapeOf(fx.ca.get(), fx.caKey.get(), {"10", "255"}, clock.wall);
        row.shape(shape);
        const auto bad = buildCrl(shape);
        std::string input = pemOfCrl(bad.get());
        if (row.second)
        {
            const OtherCa b {"import-crl-ca-b"};
            input = pemOfCrl(CrlFixture::crlBy(b.ca.get(), b.key.get(), {"300"}).get()) + input;
        }
        const FileState before = stateOf(fx.crlPath);
        PathLockRecorder locks;

        const auto run = importCrl(fx, clock, input, recordedBy(locks));

        expectRefusedBeforeLocking(
            fx, run, locks, before, profileHead(fx, row.second ? 2 : 1, fx.ca.get()) + row.tail, row.label);
    }
}

TEST(ImportCrl, CriticalExtensionsRefuse)
{
    SKIP_UNLESS_ROOT();

    struct Row
    {
        std::string label;
        std::function<void(X509_CRL*)> extend;
        std::string name;
    };
    const std::string idp = extensionNameOf(NID_issuing_distribution_point);
    const std::string delta = extensionNameOf(NID_delta_crl);
    const std::string certificateIssuer = extensionNameOf(NID_certificate_issuer);
    const std::string unknown = unknownExtensionName();
    const std::vector<Row> rows {
        {"critical issuingDistributionPoint",
         [](X509_CRL* crl)
         { addToCrl(crl, configuredExtension(NID_issuing_distribution_point, "critical,onlyuser:TRUE")); },
         idp},
        {"critical deltaCRLIndicator", [](X509_CRL* crl) { addToCrl(crl, deltaExtension(true)); }, delta},
        {"entry with critical certificateIssuer",
         [](X509_CRL* crl) { addToFirstEntry(crl, certificateIssuerExtension(true)); },
         certificateIssuer},
        {"issuingDistributionPoint not marked critical",
         [](X509_CRL* crl) { addToCrl(crl, configuredExtension(NID_issuing_distribution_point, "onlyuser:TRUE")); },
         idp},
        {"deltaCRLIndicator not marked critical", [](X509_CRL* crl) { addToCrl(crl, deltaExtension(false)); }, delta},
        {"entry with certificateIssuer not marked critical",
         [](X509_CRL* crl) { addToFirstEntry(crl, certificateIssuerExtension(false)); },
         certificateIssuer},
        {"unknown critical extension in the CRL",
         [](X509_CRL* crl) { addToCrl(crl, unknownExtension(true)); },
         unknown},
        {"unknown critical extension in an entry",
         [](X509_CRL* crl) { addToFirstEntry(crl, unknownExtension(true)); },
         unknown},
    };
    for (const auto& row : rows)
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        CrlShape shape = shapeOf(fx.ca.get(), fx.caKey.get(), {"10", "255"}, clock.wall);
        shape.extend = row.extend;
        const auto bad = buildCrl(shape);
        const FileState before = stateOf(fx.crlPath);
        PathLockRecorder locks;

        const auto run = importCrl(fx, clock, pemOfCrl(bad.get()), recordedBy(locks));

        expectRefusedBeforeLocking(fx, run, locks, before, extensionRefusal(fx, 1, fx.ca.get(), row.name), row.label);
    }

    // Control: an unknown extension that is not critical, and an entry with a reasonCode, import.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        CrlShape shape = shapeOf(fx.ca.get(), fx.caKey.get(), {"10", "255"}, clock.wall);
        shape.extend = [](X509_CRL* crl)
        {
            addToCrl(crl, unknownExtension(false));
            addToFirstEntry(crl, reasonCodeExtension());
        };
        const auto good = buildCrl(shape);

        const auto run = importCrl(fx, clock, pemOfCrl(good.get()));

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(run.err, "");
        EXPECT_EQ(readFile(fx.crlPath), fileOf({good.get()}));
        EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({good.get()}))) << run.out;
    }
}

// ===================================== --from-master: the profile of what the master serves ===

TEST(FromMasterCrl, ServedCrlOutsideTheProfileRefuses)
{
    SKIP_UNLESS_ROOT();

    enum class Served
    {
        alone,
        afterAConformingCrl, ///< Second in the answer, after a good CRL of another CA of the bundle.
        byAForeignCa         ///< Signed by a CA that is not in this node's bundle.
    };
    struct Row
    {
        std::string label;
        std::function<void(CrlShape&)> shape;
        Served served;
        std::string tail;
    };
    const std::string unsupportedTail = "; critical extensions and delta, partitioned and indirect CRLs are not "
                                        "supported";
    const auto extension = [&unsupportedTail](const std::string& name)
    {
        return "carries the extension " + name + unsupportedTail;
    };
    const std::string negativeSerial = "lists a negative serial number";
    const std::vector<Row> rows {
        {"crlNumber INT64_MAX",
         [](CrlShape& s) { s.number = "9223372036854775807"; },
         Served::alone,
         "has the largest CRL number there is; revoke could never write a later one"},
        {"serial -01 alone", [](CrlShape& s) { s.serials = {"10", "-1", "255"}; }, Served::alone, negativeSerial},
        {"serial -01 with another CA's CRL",
         [](CrlShape& s) { s.serials = {"10", "-1", "255"}; },
         Served::afterAConformingCrl,
         negativeSerial},
        {"serial -01 from a CA outside the bundle",
         [](CrlShape& s) { s.serials = {"10", "-1", "255"}; },
         Served::byAForeignCa,
         negativeSerial},
        {"critical deltaCRLIndicator",
         [](CrlShape& s)
         {
             s.extend = [](X509_CRL* crl)
             {
                 addToCrl(crl, deltaExtension(true));
             };
         },
         Served::alone,
         extension(extensionNameOf(NID_delta_crl))},
        {"deltaCRLIndicator not marked critical",
         [](CrlShape& s)
         {
             s.extend = [](X509_CRL* crl)
             {
                 addToCrl(crl, deltaExtension(false));
             };
         },
         Served::alone,
         extension(extensionNameOf(NID_delta_crl))},
        {"issuingDistributionPoint not marked critical",
         [](CrlShape& s)
         {
             s.extend = [](X509_CRL* crl)
             {
                 addToCrl(crl, configuredExtension(NID_issuing_distribution_point, "onlyuser:TRUE"));
             };
         },
         Served::alone,
         extension(extensionNameOf(NID_issuing_distribution_point))},
        {"entry with certificateIssuer not marked critical",
         [](CrlShape& s)
         {
             s.extend = [](X509_CRL* crl)
             {
                 addToFirstEntry(crl, certificateIssuerExtension(false));
             };
         },
         Served::alone,
         extension(extensionNameOf(NID_certificate_issuer))},
        {"unknown critical extension in the CRL",
         [](CrlShape& s)
         {
             s.extend = [](X509_CRL* crl)
             {
                 addToCrl(crl, unknownExtension(true));
             };
         },
         Served::alone,
         extension(unknownExtensionName())},
    };
    for (const auto& row : rows)
    {
        // Local {0A, FF} numbered 50. Each served CRL lists at least those serials under a higher
        // number, so the merge would take it.
        CrlFixture fx;
        TestClock clock = clockAtNow();
        // Same length as the fixture CA's name and before it byte for byte: its CRL is served first.
        const OtherCa b {"aaaa-master-crl-ca"};
        const OtherCa foreign {"from-master-crl-ca-foreign"};
        fx.writeBundle({fx.ca.get(), b.ca.get()});
        const auto local = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"10", "255"}, "50");
        fx.writeCrls({local.get()});
        const FileState before = stateOf(fx.crlPath);
        const bool byForeign = row.served == Served::byAForeignCa;
        const X509* issuer = byForeign ? foreign.ca.get() : fx.ca.get();
        CrlShape shape = shapeOf(issuer, byForeign ? foreign.key.get() : fx.caKey.get(), {"10", "255"}, clock.wall);
        shape.number = "60";
        row.shape(shape);
        const auto bad = buildCrl(shape);
        const auto crlOfB = CrlFixture::crlBy(b.ca.get(), b.key.get(), {"300"});

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        const bool second = row.served == Served::afterAConformingCrl;
        master.crl = second ? crlAnswer({bad.get(), crlOfB.get()}) : crlAnswer({bad.get()});
        // The refusal counts the CRLs in the order the master serves them.
        const auto served = ca_bundle::parseCrlFile(master.crl.body);
        ASSERT_TRUE(served.wellFormed) << row.label;
        std::size_t position = 0;
        for (std::size_t i = 0; i < served.crls.size(); ++i)
        {
            if (X509_NAME_cmp(X509_CRL_get_issuer(served.crls[i].get()), X509_get_subject_name(issuer)) == 0)
            {
                position = i + 1;
            }
        }
        ASSERT_EQ(position, second ? 2u : 1u) << row.label;
        LockRecorder locks;
        PullOptions options;
        options.crlLockIo = recordingLockIo(locks);

        const auto run = fx.pull(master, clock, options);

        EXPECT_EQ(run.exitCode, 1) << row.label << ": " << run.err;
        EXPECT_TRUE(contains(run.err,
                             std::string {kPrefix} + "CRL #" + std::to_string(position) + " served by " + kCrlUrl +
                                 " (issuer " + onelineOf(X509_get_subject_name(issuer)) + ") " + row.tail))
            << row.label << ": " << run.err;
        EXPECT_TRUE(locks.operations.empty()) << row.label;
        EXPECT_TRUE(stateOf(fx.crlPath) == before) << row.label;
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << row.label;
        EXPECT_FALSE(contains(run.out, "imported")) << row.label << ": " << run.out;
    }

    // Control: an unknown extension that is not critical, and an entry with a reasonCode, import.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        CrlShape shape = shapeOf(fx.ca.get(), fx.caKey.get(), {"10", "255"}, clock.wall);
        shape.extend = [](X509_CRL* crl)
        {
            addToCrl(crl, unknownExtension(false));
            addToFirstEntry(crl, reasonCodeExtension());
        };
        const auto good = buildCrl(shape);

        RoutedMaster master;
        fx.bundleIsCurrent(master);
        master.crl = crlAnswer({good.get()});

        const auto run = fx.pull(master, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(readFile(fx.crlPath), fileOf({good.get()}));
        EXPECT_EQ(lastLineOf(run.out), fx.importedLine(1, digestOf({good.get()}))) << run.out;
    }
}

TEST(FromMasterCrl, LocalNegativeSerialRefuses)
{
    SKIP_UNLESS_ROOT();

    // The local CRL lists -05, which the comparison of serial sets cannot tell from any other
    // negative serial: the merge refuses the file instead of deciding with it.
    CrlFixture fx;
    TestClock clock = clockAtNow();
    CrlShape shape = shapeOf(fx.ca.get(), fx.caKey.get(), {"-5"}, clock.wall);
    shape.number = "50";
    const auto local = buildCrl(shape);
    const auto fromMaster = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"}, "60");
    fx.writeCrls({local.get()});
    const FileState before = stateOf(fx.crlPath);

    RoutedMaster master;
    fx.bundleIsCurrent(master);
    master.crl = crlAnswer({fromMaster.get()});

    const auto run = fx.pull(master, clock);

    EXPECT_EQ(run.exitCode, 2) << run.err;
    EXPECT_TRUE(contains(run.err,
                         std::string {kPrefix} + fx.crlPath.string() + " cannot be used (the CRL of " +
                             issuerTag(fx.ca.get()) + " lists a negative serial number)" + kHostileTail))
        << run.err;
    EXPECT_TRUE(stateOf(fx.crlPath) == before);
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    EXPECT_FALSE(contains(run.out, "imported")) << run.out;
}

TEST(FromMasterCrl, LocalNegativeSerialOfADeadIssuerIsDropped)
{
    SKIP_UNLESS_ROOT();

    // The CRL that lists -05 belongs to a CA this node no longer trusts: it is never compared, and
    // is pruned by the write like any other dead CRL.
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const OtherCa gone {"from-master-crl-ca-gone"};
    CrlShape shape = shapeOf(gone.ca.get(), gone.key.get(), {"-5"}, clock.wall);
    const auto dead = buildCrl(shape);
    const auto fromMaster = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"}, "60");
    fx.writeCrls({dead.get()});

    RoutedMaster master;
    fx.bundleIsCurrent(master);
    master.crl = crlAnswer({fromMaster.get()});

    const auto run = fx.pull(master, clock);

    EXPECT_EQ(run.exitCode, 0) << run.err;
    EXPECT_EQ(readFile(fx.crlPath), fileOf({fromMaster.get()}));
}

TEST(ImportCrl, LocalNegativeSerialRefuses)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    CrlShape shape = shapeOf(fx.ca.get(), fx.caKey.get(), {"-5"}, clock.wall);
    shape.number = "50";
    const auto local = buildCrl(shape);
    const auto fileOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"}, "60");
    fx.writeCrls({local.get()});
    const FileState before = stateOf(fx.crlPath);

    const auto run = importCrl(fx, clock, pemOfCrl(fileOfA.get()));

    EXPECT_EQ(run.exitCode, 2) << run.err;
    EXPECT_TRUE(contains(run.err,
                         std::string {kImportPrefix} + fx.crlPath.string() + " cannot be used (the CRL of " +
                             issuerTag(fx.ca.get()) + " lists a negative serial number)" + kImportHostileTail))
        << run.err;
    EXPECT_TRUE(stateOf(fx.crlPath) == before);
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    EXPECT_FALSE(contains(run.out, "imported")) << run.out;
}

TEST(ImportCrl, TwoCrlsOfOneIssuerRefuse)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto first = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"}, "5");
    const auto second = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17", "18"}, "6");
    const FileState before = stateOf(fx.crlPath);
    PathLockRecorder locks;

    const auto run = importCrl(fx, clock, pemOfCrl(first.get()) + pemOfCrl(second.get()), recordedBy(locks));

    expectRefusedBeforeLocking(fx,
                               run,
                               locks,
                               before,
                               std::string {kImportPrefix} + inputDisplayOf(fx) + " holds two CRLs of " +
                                   issuerTag(fx.ca.get()) + "; import one per issuer",
                               "two CRLs of A");
}

TEST(ImportCrl, AcceptsTextAroundAndForeignBlocks)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto crl = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"4096", "255"});

    // `openssl crl -text` output: the dump, then the block; a certificate block in between.
    const std::string input = textOfCrl(crl.get()) + pki::pemOfCertificate(fx.ca.get()) + "some words in between\n" +
                              pemOfCrl(crl.get()) + "and after\n";

    const auto run = importCrl(fx, clock, input);

    EXPECT_EQ(run.exitCode, 0) << run.err;
    EXPECT_EQ(run.err, "");
    EXPECT_EQ(readFile(fx.crlPath), ca_bundle::serializeCrls(setOf({crl.get()})));
    EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({crl.get()}))) << run.out;
}

// ================================================================= import-crl: locks ===

TEST(ImportCrl, LocksTheBundleThenTriesCaOnce)
{
    SKIP_UNLESS_ROOT();

    enum class Shape
    {
        free,
        caBusy,
        caAbsent,
        bundleAbsent,
        bundleMalformed
    };
    for (const Shape shape : {Shape::free, Shape::caBusy, Shape::caAbsent, Shape::bundleAbsent, Shape::bundleMalformed})
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        clock.onSleep = [](TestClock& c)
        {
            ++c.wall;
            ++c.monotonic;
        };
        const auto crl = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"4096"});
        const std::string label = std::to_string(static_cast<int>(shape));
        const std::string caPath = fx.caDirectory.string();
        const std::string lockPath = lockPathOf(fx);

        PathLockRecorder locks;
        switch (shape)
        {
            case Shape::free: break;
            case Shape::caBusy:
                locks.answer = [caPath](const std::string& path, int fd, int operation)
                {
                    if (path == caPath)
                    {
                        errno = EWOULDBLOCK;
                        return -1;
                    }
                    return ::flock(fd, operation);
                };
                break;
            case Shape::caAbsent: std::filesystem::remove(fx.caDirectory); break;
            case Shape::bundleAbsent: std::filesystem::remove(fx.bundlePath); break;
            case Shape::bundleMalformed:
                writeFileAs(fx.bundlePath,
                            "-----BEGIN CERTIFICATE-----\nnot base64 at all !!\n-----END CERTIFICATE-----\n",
                            0,
                            kBundleGroup,
                            0640);
                break;
        }

        const auto run = importCrl(fx, clock, pemOfCrl(crl.get()), recordedBy(locks));

        EXPECT_EQ(clock.sleeps, 0) << label << ": nothing waits for ca/";
        std::vector<int> caOperations;
        std::size_t firstCa = locks.calls.size();
        for (std::size_t index = 0; index < locks.calls.size(); ++index)
        {
            if (locks.calls[index].first == caPath)
            {
                caOperations.push_back(locks.calls[index].second);
                firstCa = std::min(firstCa, index);
            }
        }

        switch (shape)
        {
            case Shape::free:
            case Shape::caBusy:
                ASSERT_FALSE(locks.calls.empty()) << label;
                EXPECT_EQ(locks.calls.front().first, lockPath) << label;
                EXPECT_EQ(locks.calls.front().second, LOCK_EX) << label;
                ASSERT_EQ(caOperations.size(), 1u) << label;
                EXPECT_EQ(caOperations.front(), LOCK_SH | LOCK_NB) << label;
                EXPECT_GT(firstCa, 0u) << label << ": ca/ before the bundle lock";
                if (shape == Shape::free)
                {
                    EXPECT_EQ(run.exitCode, 0) << label << ": " << run.err;
                    EXPECT_EQ(readFile(fx.crlPath), fileOf({crl.get()})) << label;
                }
                else
                {
                    EXPECT_EQ(run.exitCode, 2) << label << ": " << run.err;
                    EXPECT_TRUE(contains(run.err, std::string {kImportPrefix} + caPath + " is busy; retry"))
                        << label << ": " << run.err;
                }
                break;
            case Shape::caAbsent:
                EXPECT_EQ(run.exitCode, 0) << label << ": " << run.err;
                EXPECT_TRUE(caOperations.empty()) << label;
                EXPECT_EQ(readFile(fx.crlPath), fileOf({crl.get()})) << label;
                EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({crl.get()}))) << label;
                break;
            case Shape::bundleAbsent:
                EXPECT_EQ(run.exitCode, 2) << label << ": " << run.err;
                EXPECT_TRUE(contains(run.err,
                                     std::string {kImportPrefix} + "bundle not found at " + fx.bundlePath.string() +
                                         "; provision it and run 'wazuh-manager-certs stamp'"))
                    << label << ": " << run.err;
                EXPECT_TRUE(caOperations.empty()) << label;
                break;
            case Shape::bundleMalformed:
                EXPECT_EQ(run.exitCode, 2) << label << ": " << run.err;
                EXPECT_TRUE(contains(run.err, kImportPrefix)) << label << ": " << run.err;
                EXPECT_TRUE(contains(run.err, "is malformed; refusing to write")) << label << ": " << run.err;
                EXPECT_TRUE(caOperations.empty()) << label;
                break;
        }
        if (run.exitCode != 0)
        {
            EXPECT_FALSE(std::filesystem::exists(fx.crlPath)) << label;
            EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << label;
            EXPECT_FALSE(contains(run.out, "imported")) << label;
        }
    }
}

// ============================================================== import-crl: crl.pem ===

TEST(ImportCrl, HostileLocalFileRefuses)
{
    SKIP_UNLESS_ROOT();

    for (const bool symlink : {true, false})
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto localOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
        const auto fileOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17", "18"}, "9");
        const std::filesystem::path target = fx.dir.path() / "kept-crl.pem";
        if (symlink)
        {
            writeFileAs(target, fileOf({localOfA.get()}), 0, kBundleGroup, 0640);
            std::filesystem::create_symlink(target, fx.crlPath);
        }
        else
        {
            writeFileAs(fx.crlPath, "# edited by hand\n" + fileOf({localOfA.get()}), 0, kBundleGroup, 0640);
        }
        const FileState before = stateOf(fx.crlPath);
        const FileState targetBefore = stateOf(target);
        const std::string label = symlink ? "symlink" : "not canonical";

        const auto run = importCrl(fx, clock, pemOfCrl(fileOfA.get()));

        EXPECT_EQ(run.exitCode, 2) << label << ": " << run.err;
        EXPECT_TRUE(contains(run.err, std::string {kImportPrefix} + fx.crlPath.string() + " cannot be used ("))
            << label << ": " << run.err;
        EXPECT_TRUE(contains(run.err, kImportHostileTail)) << label << ": " << run.err;
        EXPECT_TRUE(stateOf(fx.crlPath) == before) << label;
        EXPECT_TRUE(stateOf(target) == targetBefore) << label;
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << label;
        EXPECT_FALSE(contains(run.out, "imported")) << label;
    }
}

TEST(ImportCrl, CreatesWhenThereIsNoLocalFile)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto crl = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"4096", "4097"});

    const auto run = importCrl(fx, clock, pemOfCrl(crl.get()));

    EXPECT_EQ(run.exitCode, 0) << run.err;
    EXPECT_EQ(run.err, "");
    EXPECT_EQ(readFile(fx.crlPath), fileOf({crl.get()}));
    const auto owned = ownershipOf(fx.crlPath);
    EXPECT_EQ(owned.owner, 0u);
    EXPECT_EQ(owned.group, kBundleGroup);
    EXPECT_EQ(owned.mode, static_cast<mode_t>(0640));
    const auto written = fx.readCrls();
    ASSERT_TRUE(written.wellFormed);
    EXPECT_EQ(run.out, importedFileLine(fx, 1, ca_bundle::crlContentSha256(written.crls)) + "\n");
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
}

TEST(ImportCrl, SupersetReplaces)
{
    SKIP_UNLESS_ROOT();

    // A CRL number above the stored one, and one below it: the serials decide either way, and only
    // the lowered number is warned about.
    for (const std::string& number : {std::string {"60"}, std::string {"40"}})
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto local = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"10"}, "50");
        const auto incoming = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"10", "255"}, number);
        fx.writeCrls({local.get()});

        const auto run = importCrl(fx, clock, pemOfCrl(incoming.get()));

        EXPECT_EQ(run.exitCode, 0) << number << ": " << run.err;
        const std::string loweredWarning = std::string {kImportWarningPrefix} + "the CRL of " + issuerTag(fx.ca.get()) +
                                           " now has CRL number 40, lower than the 50 it replaces: it revokes more "
                                           "serials, and the serials decide\n";
        EXPECT_EQ(run.err, number == "40" ? loweredWarning : std::string {}) << number;
        const auto file = fx.readCrls();
        ASSERT_TRUE(file.wellFormed) << number;
        ASSERT_EQ(file.crls.size(), 1u) << number;
        EXPECT_EQ(derOf(file.crls.front().get()), derOf(incoming.get())) << number;
        EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({incoming.get()})))
            << number << ": " << run.out;
    }
}

TEST(ImportCrl, SubsetOrEqualIsANoOp)
{
    SKIP_UNLESS_ROOT();

    enum class Incoming
    {
        subset,
        identical,
        sameSerialsOlder
    };
    for (const Incoming incoming : {Incoming::subset, Incoming::identical, Incoming::sameSerialsOlder})
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        CrlShape localShape = shapeOf(fx.ca.get(), fx.caKey.get(), {"10", "255"}, clock.wall);
        localShape.number = "50";
        const auto local = buildCrl(localShape);
        fx.writeCrls({local.get()});
        const FileState before = stateOf(fx.crlPath);
        const std::string label = std::to_string(static_cast<int>(incoming));

        std::string input;
        switch (incoming)
        {
            case Incoming::subset:
                input = pemOfCrl(CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"10"}, "60").get());
                break;
            case Incoming::identical: input = pemOfCrl(local.get()); break;
            case Incoming::sameSerialsOlder:
            {
                CrlShape older = localShape;
                older.number = "40";
                older.lastUpdate = clock.wall;
                older.nextUpdate = clock.wall + 7 * pki::kDay;
                input = pemOfCrl(buildCrl(older).get());
                break;
            }
        }

        const auto run = importCrl(fx, clock, input);

        EXPECT_EQ(run.exitCode, 0) << label << ": " << run.err;
        EXPECT_EQ(run.err, "") << label;
        EXPECT_EQ(lastLineOf(run.out), kUpToDateLine) << label << ": " << run.out;
        EXPECT_TRUE(stateOf(fx.crlPath) == before) << label << ": same inode and bytes";
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << label;
    }
}

TEST(ImportCrl, SameSerialsInALaterIssueReplace)
{
    SKIP_UNLESS_ROOT();

    // The same serials as the stored CRL: a higher number, or the same number with a later
    // thisUpdate, replaces it; the same number with the same or an earlier thisUpdate, in other
    // bytes, does not.
    enum class Incoming
    {
        higherNumber,
        sameNumberLaterThisUpdate,
        sameNumberSameThisUpdate,
        sameNumberEarlierThisUpdate
    };
    for (const Incoming incoming : {Incoming::higherNumber,
                                    Incoming::sameNumberLaterThisUpdate,
                                    Incoming::sameNumberSameThisUpdate,
                                    Incoming::sameNumberEarlierThisUpdate})
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        CrlShape localShape = shapeOf(fx.ca.get(), fx.caKey.get(), {"10", "255"}, clock.wall);
        localShape.number = "50";
        const auto local = buildCrl(localShape);
        fx.writeCrls({local.get()});
        const FileState before = stateOf(fx.crlPath);
        const std::string label = std::to_string(static_cast<int>(incoming));

        CrlShape shape = localShape;
        shape.nextUpdate = clock.wall + 7 * pki::kDay;
        switch (incoming)
        {
            case Incoming::higherNumber: shape.number = "60"; break;
            case Incoming::sameNumberLaterThisUpdate: shape.lastUpdate = localShape.lastUpdate + 60; break;
            case Incoming::sameNumberSameThisUpdate: break;
            case Incoming::sameNumberEarlierThisUpdate: shape.lastUpdate = localShape.lastUpdate - 60; break;
        }
        const auto reissued = buildCrl(shape);
        ASSERT_NE(pemOfCrl(reissued.get()), pemOfCrl(local.get())) << label;

        const auto run = importCrl(fx, clock, pemOfCrl(reissued.get()));

        EXPECT_EQ(run.exitCode, 0) << label << ": " << run.err;
        if (incoming == Incoming::sameNumberSameThisUpdate || incoming == Incoming::sameNumberEarlierThisUpdate)
        {
            EXPECT_EQ(lastLineOf(run.out), kUpToDateLine) << label << ": " << run.out;
            EXPECT_TRUE(stateOf(fx.crlPath) == before) << label;
        }
        else
        {
            EXPECT_EQ(readFile(fx.crlPath), fileOf({reissued.get()})) << label;
            EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({reissued.get()})))
                << label << ": " << run.out;
        }
    }
}

TEST(ImportCrl, MissingSerialsRefuse)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto local = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"10", "11"}, "50");
    const auto incoming = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"10", "255"}, "60");
    fx.writeCrls({local.get()});
    const FileState before = stateOf(fx.crlPath);

    const auto run = importCrl(fx, clock, pemOfCrl(incoming.get()));

    EXPECT_EQ(run.exitCode, 1) << run.err;
    EXPECT_TRUE(contains(run.err,
                         std::string {kImportPrefix} + "the CRLs of " + issuerTag(fx.ca.get()) +
                             " diverge: only this node revokes 0B; only the file revokes FF" + kCumulativeTail))
        << run.err;
    EXPECT_TRUE(stateOf(fx.crlPath) == before);
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    EXPECT_FALSE(contains(run.out, "imported")) << run.out;
}

TEST(ImportCrl, OtherIssuersAreKeptByteForByte)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const OtherCa b {"import-crl-ca-b"};
    fx.writeBundle({fx.ca.get(), b.ca.get()});
    const auto localOfB = CrlFixture::crlBy(b.ca.get(), b.key.get(), {"300"});
    const auto incomingOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
    fx.writeCrls({localOfB.get()});
    const std::string localDer = derOf(localOfB.get());

    const auto run = importCrl(fx, clock, pemOfCrl(incomingOfA.get()));

    EXPECT_EQ(run.exitCode, 0) << run.err;
    EXPECT_EQ(run.err, "");
    const auto file = fx.readCrls();
    ASSERT_TRUE(file.wellFormed);
    EXPECT_EQ(file.crls.size(), 2u);
    const X509_CRL* ofB = crlOf(file, b.ca.get());
    ASSERT_NE(ofB, nullptr);
    EXPECT_EQ(derOf(ofB), localDer);
    const X509_CRL* ofA = crlOf(file, fx.ca.get());
    ASSERT_NE(ofA, nullptr);
    EXPECT_EQ(derOf(ofA), derOf(incomingOfA.get()));
    EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({localOfB.get(), incomingOfA.get()}))) << run.out;
}

// ============================================================ import-crl: who signs it ===

TEST(ImportCrl, ForeignCrlsAreIgnoredOrRefused)
{
    SKIP_UNLESS_ROOT();
    const std::string noneLive = "no CRL of ";

    // (a) Only a CRL of a CA outside the bundle.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa foreign {"import-crl-ca-foreign"};
        const auto crlOfForeign = CrlFixture::crlBy(foreign.ca.get(), foreign.key.get(), {"77"});

        const auto run = importCrl(fx, clock, pemOfCrl(crlOfForeign.get()));

        EXPECT_EQ(run.exitCode, 1) << run.err;
        EXPECT_TRUE(contains(run.err,
                             std::string {kImportPrefix} + noneLive + inputDisplayOf(fx) +
                                 " is signed by a CA in the local CA bundle: " + issuerTag(foreign.ca.get())))
            << run.err;
        EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }

    // (b) A's DN and key id, signed with another key.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto forger = pki::makeKey();
        const auto forged = CrlFixture::crlBy(fx.ca.get(), forger.get(), {"17", "18"}, "9");

        const auto run = importCrl(fx, clock, pemOfCrl(forged.get()));

        EXPECT_EQ(run.exitCode, 1) << run.err;
        EXPECT_TRUE(contains(run.err,
                             std::string {kImportPrefix} + noneLive + inputDisplayOf(fx) +
                                 " is signed by a CA in the local CA bundle: " + issuerTag(fx.ca.get())))
            << run.err;
        EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }

    // (d) A CA of the bundle whose keyUsage leaves out cRLSign: it may not issue CRLs, so its CRL is
    // as good as foreign (a validator would fail every leaf of that CA on it).
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto noCrlSignKey = pki::makeKey();
        pki::CaShape shape;
        shape.crlSign = false;
        const auto noCrlSign = pki::makeCa("import-crl-ca-no-crlsign", noCrlSignKey.get(), shape);
        fx.writeBundle({fx.ca.get(), noCrlSign.get()});
        const auto crl = CrlFixture::crlBy(noCrlSign.get(), noCrlSignKey.get(), {"77"});

        const auto run = importCrl(fx, clock, pemOfCrl(crl.get()));

        EXPECT_EQ(run.exitCode, 1) << run.err;
        EXPECT_TRUE(contains(run.err,
                             std::string {kImportPrefix} + noneLive + inputDisplayOf(fx) +
                                 " is signed by a CA in the local CA bundle: " + issuerTag(noCrlSign.get())))
            << run.err;
        EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
    }

    // (c) A live CRL and a foreign one: the foreign one is ignored with a warning.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa foreign {"import-crl-ca-foreign"};
        const auto crlOfForeign = CrlFixture::crlBy(foreign.ca.get(), foreign.key.get(), {"77"});
        const auto crlOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});

        const auto run = importCrl(fx, clock, pemOfCrl(crlOfA.get()) + pemOfCrl(crlOfForeign.get()));

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_TRUE(contains(run.err,
                             std::string {kImportWarningPrefix} + "ignored the file's CRL of " +
                                 issuerTag(foreign.ca.get()) + ": it is not signed by a CA in the local CA bundle"))
            << run.err;
        EXPECT_EQ(readFile(fx.crlPath), fileOf({crlOfA.get()}));
        EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({crlOfA.get()}))) << run.out;
    }
}

TEST(ImportCrl, IntermediateInTheBundleIsAnIssuer)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const auto intermediateKey = pki::makeKey();
    const auto intermediate =
        makeIntermediate("import-crl-intermediate", intermediateKey.get(), fx.ca.get(), fx.caKey.get());
    fx.writeBundle({fx.ca.get(), intermediate.get()});
    const auto crl = CrlFixture::crlBy(intermediate.get(), intermediateKey.get(), {"4096"});

    const auto run = importCrl(fx, clock, pemOfCrl(crl.get()));

    EXPECT_EQ(run.exitCode, 0) << run.err;
    EXPECT_EQ(run.err, "");
    EXPECT_EQ(readFile(fx.crlPath), fileOf({crl.get()}));
    EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({crl.get()}))) << run.out;
}

TEST(ImportCrl, PrunesDeadIssuersWhenWriting)
{
    SKIP_UNLESS_ROOT();

    const auto droppedWarning = [](const X509* ca)
    {
        return std::string {kImportWarningPrefix} + "dropped the CRL of " + issuerTag(ca) +
               ": its CA is no longer in the CA bundle";
    };

    // A write: the dead issuer's CRL goes, with its warning.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa dead {"import-crl-ca-dead"};
        const auto localOfDead = CrlFixture::crlBy(dead.ca.get(), dead.key.get(), {"5"});
        const auto incomingOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"});
        fx.writeCrls({localOfDead.get()});

        const auto run = importCrl(fx, clock, pemOfCrl(incomingOfA.get()));

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(readFile(fx.crlPath), fileOf({incomingOfA.get()}));
        EXPECT_TRUE(contains(run.err, droppedWarning(dead.ca.get()))) << run.err;
        EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({incomingOfA.get()}))) << run.out;
    }

    // No write (the file diverges): no pruning and no warning.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const OtherCa dead {"import-crl-ca-dead"};
        const auto localOfDead = CrlFixture::crlBy(dead.ca.get(), dead.key.get(), {"5"});
        const auto localOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"10", "11"}, "50");
        const auto incomingOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"10", "255"}, "60");
        fx.writeCrls({localOfA.get(), localOfDead.get()});
        const FileState before = stateOf(fx.crlPath);

        const auto run = importCrl(fx, clock, pemOfCrl(incomingOfA.get()));

        EXPECT_EQ(run.exitCode, 1) << run.err;
        EXPECT_FALSE(contains(run.err, "dropped the CRL of")) << run.err;
        EXPECT_TRUE(stateOf(fx.crlPath) == before);
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }
}

TEST(ImportCrl, ExceedingTheCapRefuses)
{
    SKIP_UNLESS_ROOT();
    CrlFixture fx;
    TestClock clock = clockAtNow();
    const OtherCa b {"import-crl-ca-b"};
    fx.writeBundle({fx.ca.get(), b.ca.get()});

    // A live local CRL of B and an incoming CRL of A, each under the cap, together over it.
    const auto localOfB = CrlFixture::crlBy(b.ca.get(), b.key.get(), serials(1200, 1000000));
    const auto incomingOfA = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), serials(1200, 2000000));
    ASSERT_LT(fileOf({localOfB.get()}).size(), ca_bundle::kMaxCrlBytes);
    ASSERT_LT(fileOf({incomingOfA.get()}).size(), ca_bundle::kMaxCrlBytes);
    ASSERT_GT(fileOf({localOfB.get(), incomingOfA.get()}).size(), ca_bundle::kMaxCrlBytes);
    fx.writeCrls({localOfB.get()});
    const FileState before = stateOf(fx.crlPath);

    const auto run = importCrl(fx, clock, pemOfCrl(incomingOfA.get()));

    EXPECT_EQ(run.exitCode, 1) << run.err;
    EXPECT_TRUE(contains(run.err, std::string {kImportPrefix} + "the CRL would exceed 65536 bytes")) << run.err;
    EXPECT_TRUE(stateOf(fx.crlPath) == before);
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
}

TEST(ImportCrl, StaleNextUpdateWarnsAndImports)
{
    SKIP_UNLESS_ROOT();

    const auto staleWarning = [](const X509* ca)
    {
        return std::string {kImportWarningPrefix} + "the CRL of " + issuerTag(ca) +
               " is past its nextUpdate; that does not stop it from being imported or served";
    };

    enum class Next
    {
        oneSecondAgo,
        tomorrow,
        absent
    };
    for (const Next next : {Next::oneSecondAgo, Next::tomorrow, Next::absent})
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        CrlShape shape = shapeOf(fx.ca.get(), fx.caKey.get(), {"17"}, clock.wall);
        shape.lastUpdate = clock.wall - 2 * pki::kDay;
        switch (next)
        {
            case Next::oneSecondAgo: shape.nextUpdate = clock.wall - 1; break;
            case Next::tomorrow: shape.nextUpdate = clock.wall + pki::kDay; break;
            case Next::absent: shape.nextUpdate.reset(); break;
        }
        const auto crl = buildCrl(shape);
        const std::string label = std::to_string(static_cast<int>(next));

        const auto run = importCrl(fx, clock, pemOfCrl(crl.get()));

        EXPECT_EQ(run.exitCode, 0) << label << ": " << run.err;
        EXPECT_EQ(readFile(fx.crlPath), fileOf({crl.get()})) << label;
        EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({crl.get()}))) << label << ": " << run.out;
        if (next == Next::oneSecondAgo)
        {
            const auto lines = linesOf(run.err);
            EXPECT_NE(std::find(lines.begin(), lines.end(), staleWarning(fx.ca.get())), lines.end())
                << label << ": " << run.err;
        }
        else
        {
            EXPECT_EQ(run.err, "") << label;
        }
    }

    // Stale, and the same serials as the stored CRL in a later issue: the warning, and it replaces it.
    {
        CrlFixture fx;
        TestClock clock = clockAtNow();
        const auto local = CrlFixture::crlBy(fx.ca.get(), fx.caKey.get(), {"17"}, "50");
        fx.writeCrls({local.get()});
        CrlShape shape = shapeOf(fx.ca.get(), fx.caKey.get(), {"17"}, clock.wall);
        shape.number = "60";
        shape.lastUpdate = clock.wall - 2 * pki::kDay;
        shape.nextUpdate = clock.wall - 1;
        const auto stale = buildCrl(shape);

        const auto run = importCrl(fx, clock, pemOfCrl(stale.get()));

        EXPECT_EQ(run.exitCode, 0) << run.err;
        const auto lines = linesOf(run.err);
        EXPECT_NE(std::find(lines.begin(), lines.end(), staleWarning(fx.ca.get())), lines.end()) << run.err;
        EXPECT_EQ(readFile(fx.crlPath), fileOf({stale.get()}));
        EXPECT_EQ(lastLineOf(run.out), importedFileLine(fx, 1, digestOf({stale.get()}))) << run.out;
    }
}

// ============================================================ import-crl: two hops ===

TEST(ImportCrl, TwoHopsWorkerToMasterToWorker)
{
    SKIP_UNLESS_ROOT();
    const OtherCa w {"import-crl-ca-of-w"};
    const auto previousOfW = CrlFixture::crlBy(w.ca.get(), w.key.get(), {}, "6");
    const auto crlOfW = CrlFixture::crlBy(w.ca.get(), w.key.get(), {"4242"}, "7");
    const std::string serialOfW = "1092";

    // M imports W's CRL, brought from W.
    CrlFixture master;
    master.writeBundle({master.ca.get(), w.ca.get()});
    TestClock clock = clockAtNow();
    const auto imported = importCrl(master, clock, pemOfCrl(crlOfW.get()));
    EXPECT_EQ(imported.exitCode, 0) << imported.err;
    EXPECT_EQ(lastLineOf(imported.out), importedFileLine(master, 1, digestOf({crlOfW.get()}))) << imported.out;
    {
        const auto file = master.readCrls();
        ASSERT_TRUE(file.wellFormed);
        const X509_CRL* ofW = crlOf(file, w.ca.get());
        ASSERT_NE(ofW, nullptr);
        EXPECT_TRUE(listsSerial(ofW, serialOfW));
    }

    // W's previous CRL (without that serial) on M: a no-op, and the serial stays.
    const FileState onMaster = stateOf(master.crlPath);
    const auto again = importCrl(master, clock, pemOfCrl(previousOfW.get()));
    EXPECT_EQ(again.exitCode, 0) << again.err;
    EXPECT_EQ(lastLineOf(again.out), kUpToDateLine) << again.out;
    EXPECT_TRUE(stateOf(master.crlPath) == onMaster);

    // M's crl.pem, served by GET /crl.
    const std::string served = readFile(master.crlPath);
    const auto servedFile = master.readCrls();
    ASSERT_TRUE(servedFile.wellFormed);
    const std::string servedDigest = ca_bundle::crlContentSha256(servedFile.crls);

    // X carries W's CA: it takes the CRL.
    {
        CrlFixture x;
        x.writeBundle({x.ca.get(), w.ca.get()});
        RoutedMaster routed;
        x.bundleIsCurrent(routed);
        routed.crl = okAnswer(served, servedDigest);

        const auto run = x.pull(routed, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(lastLineOf(run.out), x.importedLine(1, servedDigest)) << run.out;
        const auto file = x.readCrls();
        ASSERT_TRUE(file.wellFormed);
        const X509_CRL* ofW = crlOf(file, w.ca.get());
        ASSERT_NE(ofW, nullptr);
        EXPECT_TRUE(listsSerial(ofW, serialOfW));
    }

    // Y does not: the usual warning, exit 0.
    {
        CrlFixture y;
        RoutedMaster routed;
        y.bundleIsCurrent(routed);
        routed.crl = okAnswer(served, servedDigest);

        const auto run = y.pull(routed, clock);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_TRUE(contains(run.err,
                             std::string {kWarningPrefix} + "ignored the master's CRL of " + issuerTag(w.ca.get()) +
                                 ": it is not signed by a CA in the local CA bundle"))
            << run.err;
    }
}
