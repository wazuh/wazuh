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
#include <openssl/x509.h>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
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
    // orders hex strings as plain strings sees a conflict instead. The master's CRL number is both
    // higher and lower than the local one: between different sets it never decides.
    for (const std::string& masterNumber : {std::string {"60"}, std::string {"40"}})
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
    }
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

        const auto started = std::chrono::steady_clock::now();
        const auto run = fx.pull(master, clock);
        const auto elapsed = std::chrono::steady_clock::now() - started;

        EXPECT_LT(elapsed, std::chrono::seconds {8}) << "opening the FIFO blocked";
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
