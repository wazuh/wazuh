/*
 * Wazuh manager certs tool - unit tests for `revoke`
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// In-process tests of runRevoke(): the contract in its doc-comment (commands.hpp) is the oracle --
// exit codes, the exact substrings of every diagnostic, what the CRL file holds afterwards, and that
// every refusal leaves that file exactly as it was (bytes, mtime and inode, or still absent) with no
// temporary beside it.
//
// Every case builds its own layout inside a throwaway directory, never a manager home:
//
//   <tmp>/ca/                root:root 0700, root-ca.pem 0644 + root-ca.key 0400 (the resolver's shape)
//   <tmp>/certs/             root:12345 0750, the bundle's directory
//   <tmp>/certs/ca-bundle.pem  root:23456 0640 -- a group that is neither the directory's nor ours,
//                            so a CRL file that got its group from anywhere but the bundle shows
//
// All of it needs root (chown to other users, a root-owned lock file and ca/ directory), which the
// CI job and production both are; without it every case skips. The clock is a TestClock everywhere
// except the two cases about the real one, so the 30 s lock deadline costs no real time.

#include "manager_certs/commands.hpp"
#include "testRevokePki.hpp"
#include "testSandbox.hpp"

#include <ca_bundle/ca_bundle.hpp>

#include <gtest/gtest.h>

#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using manager_certs::IoPort;
using manager_certs::LockIo;
using manager_certs::RevokeRequest;
using manager_certs::runRevoke;
using manager_certs::TimeSource;
using manager_certs::test_sandbox::crlOf;
using manager_certs::test_sandbox::derOf;
using manager_certs::test_sandbox::FileState;
using manager_certs::test_sandbox::readFile;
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
    constexpr const char* kCaName = "revoke-test-ca";
    constexpr const char* kCrlName = "crl.pem";
    constexpr const char* kPrefix = "wazuh-manager-certs: revoke: ";
    constexpr const char* kWarningPrefix = "wazuh-manager-certs: revoke: warning: ";
    constexpr const char* kWorkerWarning =
        "with a shared CA, revoke on the master; --from-master refuses to drop this serial";
    constexpr const char* kCrlRefusalTail = "; refusing to overwrite existing revocations; restore it from a backup, "
                                            "or move it aside and revoke again from the kept leaf PEMs";
    constexpr const char* kKeyRefusalTail =
        "; revoke on the node that issued the leaf, or import the CA's CRL with import-crl";

/// Every case chowns files to other users and needs a root-owned ca/ and lock file.
#define SKIP_UNLESS_ROOT()                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        if (::geteuid() != 0)                                                                                          \
        {                                                                                                              \
            GTEST_SKIP() << "revoke needs a root-owned ca/ directory and lock file (euid 0)";                          \
        }                                                                                                              \
    } while (false)

    /// A temporary directory (mkdtemp), removed recursively when it goes out of scope. A local copy
    /// of managerCertsWrite_test.cpp's, for the same reason that one is a copy.
    class TempDir
    {
    public:
        TempDir()
        {
            std::string tmpl = (std::filesystem::temp_directory_path() / "manager_certs_revoke_XXXXXX").string();
            std::vector<char> buffer(tmpl.begin(), tmpl.end());
            buffer.push_back('\0');
            if (mkdtemp(buffer.data()) == nullptr)
            {
                throw std::runtime_error("mkdtemp failed for manager_certs_utest revoke fixtures");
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

    void setOwner(const std::filesystem::path& path, uid_t owner, gid_t group)
    {
        if (::lchown(path.c_str(), owner, group) != 0)
        {
            throw std::runtime_error("cannot chown " + path.string());
        }
    }

    void setMode(const std::filesystem::path& path, mode_t mode)
    {
        if (::chmod(path.c_str(), mode) != 0)
        {
            throw std::runtime_error("cannot chmod " + path.string());
        }
    }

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

    std::set<std::string> namesIn(const std::filesystem::path& directory)
    {
        std::set<std::string> names;
        for (const auto& entry : std::filesystem::directory_iterator {directory})
        {
            names.insert(entry.path().filename().string());
        }
        return names;
    }

    /// The path a descriptor of this process is open on.
    std::string pathOfDescriptor(int fd)
    {
        std::error_code ec;
        const auto target = std::filesystem::read_symlink("/proc/self/fd/" + std::to_string(fd), ec);
        return ec ? std::string {} : target.string();
    }

    std::string canonicalOf(const std::filesystem::path& path)
    {
        return std::filesystem::weakly_canonical(path).string();
    }

    // -------------------------------------------------------------------------- CRLs ---

    std::optional<std::time_t> unixOf(const ASN1_TIME* time)
    {
        struct tm calendar {};
        if (time == nullptr || ASN1_TIME_to_tm(time, &calendar) != 1)
        {
            return std::nullopt;
        }
        return ::timegm(&calendar);
    }

    bool lists(const X509_CRL* crl, const std::string& serialHex)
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

    std::optional<std::time_t> revocationDateOf(const X509_CRL* crl, const std::string& serialHex)
    {
        const STACK_OF(X509_REVOKED)* revoked = X509_CRL_get_REVOKED(const_cast<X509_CRL*>(crl));
        for (int index = 0; index < sk_X509_REVOKED_num(revoked); ++index)
        {
            const X509_REVOKED* entry = sk_X509_REVOKED_value(revoked, index);
            if (ca_bundle::serialHexOf(X509_REVOKED_get0_serialNumber(entry)) == serialHex)
            {
                return unixOf(X509_REVOKED_get0_revocationDate(entry));
            }
        }
        return std::nullopt;
    }

    std::string successLine(const std::string& serialHex, std::int64_t crlNumber, const std::string& digest)
    {
        return "revoked serial " + serialHex + " of " + kCaName + "; CRL number " + std::to_string(crlNumber) +
               "; CRL digest " + digest;
    }

    bool contains(const std::string& text, const std::string& needle)
    {
        return text.find(needle) != std::string::npos;
    }

    // ----------------------------------------------------------------------- fixture ---

    /// Waits until the child that holds the write end of @p readEnd has written its stderr or
    /// exited (either makes the pipe readable or hung up); false after 10 s without either.
    bool childAnswered(int readEnd)
    {
        struct pollfd waited {};
        waited.fd = readEnd;
        waited.events = POLLIN;
        int ready = 0;
        do
        {
            ready = ::poll(&waited, 1, 10000);
        } while (ready < 0 && errno == EINTR);
        return ready > 0;
    }

    struct RevokeRun
    {
        int exitCode {-1};
        std::string out;
        std::string err;
    };

    RevokeRun revoke(const RevokeRequest& request)
    {
        std::ostringstream out;
        std::ostringstream err;
        RevokeRun run;
        run.exitCode = runRevoke(request, out, err);
        run.out = out.str();
        run.err = err.str();
        return run;
    }

    /// The node's CA (ca/root-ca.{pem,key}), a bundle that holds it, and a leaf key to issue from.
    class RevokeFixture
    {
    public:
        explicit RevokeFixture(pki::KeyType caKeyType = pki::KeyType::ec, const pki::CaShape& shape = {})
            : caKey {pki::makeKey(caKeyType)}
            , ca {pki::makeCa(kCaName, caKey.get(), shape)}
            , leafKey {pki::makeKey()}
            , caDirectory {dir.path() / "ca"}
            , bundleDirectory {dir.path() / "certs"}
            , bundlePath {bundleDirectory / "ca-bundle.pem"}
            , crlPath {bundleDirectory / kCrlName}
            , inputPath {dir.path() / "leaf.pem"}
        {
            makeDirectoryAs(caDirectory, 0, 0, 0700);
            writeFileAs(caCertificatePath(), pki::pemOfCertificate(ca.get()), 0, 0, 0644);
            writeFileAs(caKeyPath(), pki::pemOfKey(caKey.get()), 0, 0, 0400);
            makeDirectoryAs(bundleDirectory, 0, kDirectoryGroup, 0750);
            writeBundle({ca.get()});
        }
        RevokeFixture(const RevokeFixture&) = delete;
        RevokeFixture& operator=(const RevokeFixture&) = delete;

        std::filesystem::path caCertificatePath() const
        {
            return caDirectory / "root-ca.pem";
        }
        std::filesystem::path caKeyPath() const
        {
            return caDirectory / "root-ca.key";
        }
        std::filesystem::path lockPath() const
        {
            return bundlePath.string() + ".lock";
        }

        /// A leaf issued (and signed) by this node's CA, with an AKI.
        ca_bundle::X509Ptr leaf(const std::string& serialDecimal = "4096") const
        {
            return pki::makeLeaf("revoke-test-leaf", leafKey.get(), ca.get(), caKey.get(), serialDecimal);
        }
        std::string leafPem(const std::string& serialDecimal = "4096") const
        {
            return pki::pemOfCertificate(leaf(serialDecimal).get());
        }

        void writeBundle(const std::vector<const X509*>& certificates) const
        {
            std::string text;
            for (const auto* certificate : certificates)
            {
                text += pki::pemOfCertificate(certificate);
            }
            writeBundleText(text);
        }
        void writeBundleText(const std::string& text) const
        {
            writeFileAs(bundlePath, text, 0, kBundleGroup, 0640);
        }

        /// crl.pem exactly as the tool would write it: canonical, root:<bundle group> 0640.
        void writeCrls(const std::vector<ca_bundle::X509CrlPtr>& crls) const
        {
            const std::string text = ca_bundle::serializeCrls(crls);
            if (text.empty())
            {
                throw std::runtime_error("cannot serialise the fixture CRLs");
            }
            writeFileAs(crlPath, text, 0, kBundleGroup, 0640);
        }

        ca_bundle::ParsedCrlFile readCrls() const
        {
            return ca_bundle::parseCrlFile(readFile(crlPath));
        }

        RevokeRequest request(TestClock& clock, const std::string& input) const
        {
            RevokeRequest request;
            request.caDirectory = caDirectory;
            request.bundlePath = bundlePath;
            request.input = input;
            request.inputDisplay = inputPath.string();
            request.nodeType = "master";
            request.time = sourceFor(clock);
            request.lockTimeoutSeconds = 30;
            return request;
        }

        TempDir dir;
        pki::EvpPkeyPtr caKey;
        ca_bundle::X509Ptr ca;
        pki::EvpPkeyPtr leafKey;
        std::filesystem::path caDirectory;
        std::filesystem::path bundleDirectory;
        std::filesystem::path bundlePath;
        std::filesystem::path crlPath;
        std::filesystem::path inputPath;
    };

    /**
     * @brief The success postconditions of one `revoke` of @p leaf at @p clock: exit 0, no warning,
     *        the serial listed with the clock as its date, the CRL signed by the CA under its key id,
     *        thisUpdate the clock, nextUpdate the CA's notAfter, a CRL number at least the clock and
     *        above @p previousNumber, and the exact success line with the digest of the file.
     * @return The CRL number written (0 when the file could not be read).
     */
    std::int64_t expectRevokedAt(const RevokeFixture& fx,
                                 const RevokeRun& run,
                                 const X509* leaf,
                                 const TestClock& clock,
                                 std::int64_t previousNumber,
                                 const std::string& label)
    {
        EXPECT_EQ(run.exitCode, 0) << label << ": " << run.err;
        EXPECT_EQ(run.err, "") << label;

        const auto file = fx.readCrls();
        EXPECT_TRUE(file.wellFormed) << label;
        const X509_CRL* crl = crlOf(file, fx.ca.get());
        if (crl == nullptr)
        {
            ADD_FAILURE() << label << ": no CRL of the CA in " << fx.crlPath;
            return 0;
        }

        const std::string serialHex = ca_bundle::serialHexOf(leaf);
        EXPECT_TRUE(lists(crl, serialHex)) << label;
        EXPECT_EQ(revocationDateOf(crl, serialHex), std::optional<std::time_t> {clock.wall}) << label;
        EXPECT_TRUE(ca_bundle::crlSignedBy(crl, fx.ca.get())) << label;
        // A v2 CRL (version field 1): RFC 5280 requires it once the CRL carries extensions.
        EXPECT_EQ(X509_CRL_get_version(crl), 1) << label;
        const auto issuer = ca_bundle::issuerIdOf(crl);
        EXPECT_TRUE(issuer.has_value() && issuer->keyId == ca_bundle::keyIdOf(fx.ca.get())) << label;
        EXPECT_EQ(unixOf(X509_CRL_get0_lastUpdate(crl)), std::optional<std::time_t> {clock.wall}) << label;
        EXPECT_EQ(unixOf(X509_CRL_get0_nextUpdate(crl)), unixOf(X509_get0_notAfter(fx.ca.get()))) << label;

        const auto number = ca_bundle::crlNumberOf(crl);
        EXPECT_TRUE(number.has_value()) << label;
        const std::int64_t written = number.value_or(0);
        EXPECT_GE(written, static_cast<std::int64_t>(clock.wall)) << label << ": the CRL number is floored at now";
        EXPECT_GT(written, previousNumber) << label << ": the CRL number must grow";

        EXPECT_EQ(run.out, successLine(serialHex, written, ca_bundle::crlContentSha256(file.crls)) + "\n") << label;
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u) << label;
        return written;
    }

    /// Releases a lock held by "somebody else" after 10 real seconds, so a mutation that waits
    /// on the real clock fails in bounded time instead of hanging the suite.
    class LockWatchdog
    {
    public:
        explicit LockWatchdog(int fd)
            : m_thread {[this, fd]()
                        {
                            std::unique_lock<std::mutex> lock {m_mutex};
                            if (!m_condition.wait_for(lock, std::chrono::seconds {10}, [this]() { return m_done; }))
                            {
                                ::flock(fd, LOCK_UN);
                                m_fired = true;
                            }
                        }}
        {
        }
        LockWatchdog(const LockWatchdog&) = delete;
        LockWatchdog& operator=(const LockWatchdog&) = delete;
        ~LockWatchdog()
        {
            stop();
        }

        /// Stops the watchdog; true when it had to release the lock.
        bool stop()
        {
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                m_done = true;
            }
            m_condition.notify_all();
            if (m_thread.joinable())
            {
                m_thread.join();
            }
            return m_fired;
        }

    private:
        std::mutex m_mutex;
        std::condition_variable m_condition;
        bool m_done {false};
        std::atomic<bool> m_fired {false};
        std::thread m_thread;
    };
} // namespace

// ============================================================================== success ===

TEST(Revoke, FirstSecondAndAfterDelete)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();
    const auto first = fx.leaf("4096");
    const auto second = fx.leaf("4097");
    const auto third = fx.leaf("4098");

    // First revocation: no crl.pem yet.
    ASSERT_FALSE(std::filesystem::exists(fx.crlPath));
    auto run = revoke(fx.request(clock, pki::pemOfCertificate(first.get())));
    const std::time_t firstDate = clock.wall;
    const std::int64_t firstNumber = expectRevokedAt(fx, run, first.get(), clock, 0, "first");

    // Second, of another leaf, two seconds later: the first entry keeps its own date.
    clock.wall += 2;
    run = revoke(fx.request(clock, pki::pemOfCertificate(second.get())));
    const std::int64_t secondNumber = expectRevokedAt(fx, run, second.get(), clock, firstNumber, "second");
    {
        const auto file = fx.readCrls();
        const X509_CRL* crl = crlOf(file, fx.ca.get());
        ASSERT_NE(crl, nullptr);
        EXPECT_TRUE(lists(crl, ca_bundle::serialHexOf(first.get())));
        EXPECT_EQ(revocationDateOf(crl, ca_bundle::serialHexOf(first.get())), std::optional<std::time_t> {firstDate})
            << "a previous entry must keep its revocation date";
    }

    // Third, after the file was deleted: a fresh CRL, still numbered from the clock.
    std::filesystem::remove(fx.crlPath);
    clock.wall += 2;
    run = revoke(fx.request(clock, pki::pemOfCertificate(third.get())));
    expectRevokedAt(fx, run, third.get(), clock, secondNumber, "after delete");
}

TEST(Revoke, AcceptsResolverLeafFormat)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();
    const auto leaf = fx.leaf("4096");

    // remoted.pem's shape: the leaf, a blank line, then its CA.
    const std::string input = pki::pemOfCertificate(leaf.get()) + "\n" + pki::pemOfCertificate(fx.ca.get());
    const auto run = revoke(fx.request(clock, input));

    expectRevokedAt(fx, run, leaf.get(), clock, 0, "leaf + CA");
    const auto file = fx.readCrls();
    const X509_CRL* crl = crlOf(file, fx.ca.get());
    ASSERT_NE(crl, nullptr);
    EXPECT_FALSE(lists(crl, ca_bundle::serialHexOf(fx.ca.get()))) << "the CA that follows the leaf is not revoked";
    EXPECT_EQ(ca_bundle::revokedSerialsOf(crl).size(), 1u);
}

TEST(Revoke, CrlNumberStaysMonotonicWhenClockGoesBack)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();
    const std::int64_t previous = static_cast<std::int64_t>(clock.wall) + 1000;
    {
        std::vector<ca_bundle::X509CrlPtr> crls;
        crls.push_back(pki::makeCrlOf(fx.ca.get(), fx.caKey.get(), {"17"}, std::to_string(previous)));
        fx.writeCrls(crls);
    }

    const auto leaf = fx.leaf("4096");
    const auto run = revoke(fx.request(clock, pki::pemOfCertificate(leaf.get())));

    const std::int64_t written = expectRevokedAt(fx, run, leaf.get(), clock, previous, "clock behind the CRL number");
    EXPECT_EQ(written, previous + 1);
    const auto file = fx.readCrls();
    const X509_CRL* crl = crlOf(file, fx.ca.get());
    ASSERT_NE(crl, nullptr);
    EXPECT_TRUE(lists(crl, "11")) << "the previous entry (serial 17) is kept";
}

TEST(Revoke, EmptyTimeSourceUsesSystemClock)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock unused;
    RevokeRequest request = fx.request(unused, fx.leafPem("4096"));
    request.time = TimeSource {};

    RevokeRun run;
    const std::time_t before = std::time(nullptr);
    ASSERT_NO_THROW(run = revoke(request));
    const std::time_t after = std::time(nullptr);

    EXPECT_EQ(run.exitCode, 0) << run.err;
    const auto file = fx.readCrls();
    const X509_CRL* crl = crlOf(file, fx.ca.get());
    ASSERT_NE(crl, nullptr);
    const auto thisUpdate = unixOf(X509_CRL_get0_lastUpdate(crl));
    ASSERT_TRUE(thisUpdate.has_value());
    EXPECT_GE(*thisUpdate, before - 5);
    EXPECT_LE(*thisUpdate, after + 5);
}

TEST(Revoke, Ed25519CaSignsWithoutDigest)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx {pki::KeyType::ed25519};
    TestClock clock = clockAtNow();
    const auto leaf = fx.leaf("4096");

    const auto run = revoke(fx.request(clock, pki::pemOfCertificate(leaf.get())));

    expectRevokedAt(fx, run, leaf.get(), clock, 0, "Ed25519 CA");
}

TEST(Revoke, RestrictedPssCaSignsWithItsOwnDigest)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx {pki::KeyType::rsaPssSha384};
    TestClock clock = clockAtNow();
    const auto leaf = fx.leaf("4096");

    const auto run = revoke(fx.request(clock, pki::pemOfCertificate(leaf.get())));

    expectRevokedAt(fx, run, leaf.get(), clock, 0, "RSA-PSS CA bound to SHA-384");
    const auto file = fx.readCrls();
    const X509_CRL* crl = crlOf(file, fx.ca.get());
    ASSERT_NE(crl, nullptr);
    EXPECT_EQ(X509_CRL_get_signature_nid(crl), NID_rsassaPss);

    // The hash is in the signature's PSS parameters.
    const X509_ALGOR* algorithm = nullptr;
    X509_CRL_get0_signature(crl, nullptr, &algorithm);
    ASSERT_NE(algorithm, nullptr);
    const std::unique_ptr<RSA_PSS_PARAMS, decltype(&RSA_PSS_PARAMS_free)> parameters {
        static_cast<RSA_PSS_PARAMS*>(ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(RSA_PSS_PARAMS), algorithm->parameter)),
        &RSA_PSS_PARAMS_free};
    ASSERT_TRUE(parameters);
    ASSERT_NE(parameters->hashAlgorithm, nullptr);
    EXPECT_EQ(OBJ_obj2nid(parameters->hashAlgorithm->algorithm), NID_sha384);
}

TEST(Revoke, SignsWithSha256WhereTheKeyLeavesTheChoice)
{
    SKIP_UNLESS_ROOT();

    struct Row
    {
        const char* label;
        pki::KeyType type;
        int signatureNid;
    };
    for (const Row& row : {Row {"EC CA", pki::KeyType::ec, NID_ecdsa_with_SHA256},
                           Row {"RSA CA", pki::KeyType::rsa, NID_sha256WithRSAEncryption},
                           Row {"Ed25519 CA", pki::KeyType::ed25519, NID_ED25519},
                           Row {"ML-DSA-65 CA", pki::KeyType::mlDsa65, NID_ML_DSA_65}})
    {
        RevokeFixture fx {row.type};
        TestClock clock = clockAtNow();
        const auto leaf = fx.leaf("4096");

        const auto run = revoke(fx.request(clock, pki::pemOfCertificate(leaf.get())));

        expectRevokedAt(fx, run, leaf.get(), clock, 0, row.label);
        const auto file = fx.readCrls();
        const X509_CRL* crl = crlOf(file, fx.ca.get());
        ASSERT_NE(crl, nullptr) << row.label;
        EXPECT_EQ(X509_CRL_get_signature_nid(crl), row.signatureNid) << row.label;
    }
}

TEST(Revoke, CaWithoutSkiLeafWithoutAki)
{
    SKIP_UNLESS_ROOT();
    pki::CaShape shape;
    shape.subjectKeyId = false;
    RevokeFixture fx {pki::KeyType::ec, shape};
    TestClock clock = clockAtNow();
    const auto leaf =
        pki::makeLeaf("revoke-test-leaf", fx.leafKey.get(), fx.ca.get(), fx.caKey.get(), "4096", /*aki*/ false);

    const auto run = revoke(fx.request(clock, pki::pemOfCertificate(leaf.get())));

    expectRevokedAt(fx, run, leaf.get(), clock, 0, "no SKI, no AKI");
    const auto file = fx.readCrls();
    const X509_CRL* crl = crlOf(file, fx.ca.get());
    ASSERT_NE(crl, nullptr);
    const auto issuer = ca_bundle::issuerIdOf(crl);
    ASSERT_TRUE(issuer.has_value());
    EXPECT_FALSE(issuer->keyId.empty());
    EXPECT_EQ(issuer->keyId, ca_bundle::keyIdOf(fx.ca.get())) << "the CRL's AKI is the CA's computed key id";
}

// ============================================================================ refusals ===

namespace
{
    struct RefusalRow
    {
        std::string label;
        pki::CaShape shape;
        /// Damages the fixture; may replace the input. Runs after the default layout is in place.
        std::function<void(RevokeFixture& fx, std::string& input)> arrange;
        int exitCode;
        std::vector<std::string> expected; ///< Substrings of err; paths are filled in by `expectedFor`.
        std::function<std::vector<std::string>(const RevokeFixture& fx)> expectedFor {};
    };

    std::vector<ca_bundle::X509CrlPtr> oneCrl(ca_bundle::X509CrlPtr crl)
    {
        std::vector<ca_bundle::X509CrlPtr> crls;
        crls.push_back(std::move(crl));
        return crls;
    }

    pki::CaShape expiredShape()
    {
        pki::CaShape shape;
        shape.notBeforeSeconds = -10L * pki::kDay;
        shape.notAfterSeconds = -pki::kDay;
        return shape;
    }

    pki::CaShape withoutCrlSign()
    {
        pki::CaShape shape;
        shape.crlSign = false;
        return shape;
    }

    std::vector<RefusalRow> refusalRows()
    {
        std::vector<RefusalRow> rows;
        const auto keyNotUsable = [](const RevokeFixture& fx) -> std::vector<std::string>
        {
            return {std::string {kPrefix} + "the CA key is not usable on this node (" + fx.caKeyPath().string() + ": ",
                    kKeyRefusalTail};
        };
        const auto certificateNotUsable = [](const RevokeFixture& fx) -> std::vector<std::string>
        {
            return {std::string {kPrefix} + "the CA certificate is not usable on this node (" +
                    fx.caCertificatePath().string() + ": "};
        };
        const auto crlNotUsable = [](const RevokeFixture& fx) -> std::vector<std::string>
        {
            return {std::string {kPrefix} + fx.crlPath.string() + " cannot be used (", kCrlRefusalTail};
        };
        const auto notIssued = [](const RevokeFixture& fx) -> std::vector<std::string>
        {
            return {std::string {kPrefix} + fx.inputPath.string() + " was not issued by this node's CA (" + kCaName +
                    ")"};
        };

        // ------------------------------------------------------------------ ca/ (step 4) ---
        rows.push_back({"ca/ absent",
                        {},
                        [](RevokeFixture& fx, std::string&) { std::filesystem::remove_all(fx.caDirectory); },
                        2,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        {
                            return {fx.caDirectory.string() +
                                    " does not exist; revoke on the node that issued the leaf, "
                                    "or import the CA's CRL with import-crl"};
                        }});
        rows.push_back({"ca/ 0750",
                        {},
                        [](RevokeFixture& fx, std::string&) { setMode(fx.caDirectory, 0750); },
                        2,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        { return {fx.caDirectory.string() + " is not root's 0700 directory"}; }});

        // ----------------------------------------------------------- root-ca.key (step 5) ---
        rows.push_back({"root-ca.key absent (anchor-only node)",
                        {},
                        [](RevokeFixture& fx, std::string&) { std::filesystem::remove(fx.caKeyPath()); },
                        2,
                        {},
                        keyNotUsable});
        rows.push_back({"root-ca.key a symlink to a valid root 0400 key of the same CA",
                        {},
                        [](RevokeFixture& fx, std::string&)
                        {
                            writeFileAs(fx.caDirectory / "real.key", pki::pemOfKey(fx.caKey.get()), 0, 0, 0400);
                            std::filesystem::remove(fx.caKeyPath());
                            std::filesystem::create_symlink("real.key", fx.caKeyPath());
                        },
                        2,
                        {},
                        keyNotUsable});
        rows.push_back({"root-ca.key 0440",
                        {},
                        [](RevokeFixture& fx, std::string&) { setMode(fx.caKeyPath(), 0440); },
                        2,
                        {},
                        keyNotUsable});
        rows.push_back({"root-ca.key owned by 12345",
                        {},
                        [](RevokeFixture& fx, std::string&) { setOwner(fx.caKeyPath(), kStranger, 0); },
                        2,
                        {},
                        keyNotUsable});
        rows.push_back(
            {"root-ca.key encrypted with an empty passphrase",
             {},
             [](RevokeFixture& fx, std::string&)
             { writeFileAs(fx.caKeyPath(), pki::pemOfKey(fx.caKey.get(), std::string {}), 0, 0, 0400); },
             2,
             {},
             [](const RevokeFixture& fx) -> std::vector<std::string>
             { return {std::string {kPrefix} + "encrypted CA keys are not supported: " + fx.caKeyPath().string()}; }});
        rows.push_back({"root-ca.key of another CA",
                        {},
                        [](RevokeFixture& fx, std::string&)
                        {
                            const auto other = pki::makeKey();
                            writeFileAs(fx.caKeyPath(), pki::pemOfKey(other.get()), 0, 0, 0400);
                        },
                        1,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        { return {std::string {kPrefix} + fx.caKeyPath().string() + " does not match " + kCaName}; }});
        rows.push_back({"root-ca.key over 64 KiB (the CA's own key, padded)",
                        {},
                        [](RevokeFixture& fx, std::string&)
                        {
                            // A usable key plus padding the PEM reader skips: only the size cap
                            // stands between this file and a signed CRL.
                            std::string text = pki::pemOfKey(fx.caKey.get());
                            while (text.size() <= 64U * 1024U)
                            {
                                text += "padding past the 64 KiB cap on the CA key file\n";
                            }
                            writeFileAs(fx.caKeyPath(), text, 0, 0, 0400);
                        },
                        2,
                        {"larger than 65536 bytes"},
                        keyNotUsable});

        // ----------------------------------------------------------- root-ca.pem (step 5) ---
        rows.push_back({"root-ca.pem with two certificates",
                        {},
                        [](RevokeFixture& fx, std::string&)
                        {
                            const std::string pem = pki::pemOfCertificate(fx.ca.get());
                            writeFileAs(fx.caCertificatePath(), pem + pem, 0, 0, 0644);
                        },
                        2,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        {
                            return {std::string {kPrefix} + fx.caCertificatePath().string() +
                                    " must hold exactly one certificate"};
                        }});
        rows.push_back({"root-ca.pem a symlink",
                        {},
                        [](RevokeFixture& fx, std::string&)
                        {
                            writeFileAs(fx.caDirectory / "real-ca.pem", pki::pemOfCertificate(fx.ca.get()), 0, 0, 0644);
                            std::filesystem::remove(fx.caCertificatePath());
                            std::filesystem::create_symlink("real-ca.pem", fx.caCertificatePath());
                        },
                        2,
                        {},
                        certificateNotUsable});
        rows.push_back({"root-ca.pem owned by 12345",
                        {},
                        [](RevokeFixture& fx, std::string&) { setOwner(fx.caCertificatePath(), kStranger, 0); },
                        2,
                        {},
                        certificateNotUsable});

        // ------------------------------------------------------------ the CA (steps 5-6) ---
        rows.push_back({"expired CA",
                        expiredShape(),
                        [](RevokeFixture&, std::string&) {},
                        1,
                        {std::string {kPrefix} + "the CA " + kCaName + " expired on "}});
        rows.push_back({"CA without cRLSign",
                        withoutCrlSign(),
                        [](RevokeFixture&, std::string&) {},
                        1,
                        {std::string {kPrefix} + "the CA's keyUsage does not allow signing CRLs"}});

        // ------------------------------------------------------------ the input (3, 6) ---
        rows.push_back(
            {"leaf of another CA",
             {},
             [](RevokeFixture& fx, std::string& input)
             {
                 const auto otherKey = pki::makeKey();
                 const auto other = pki::makeCa("revoke-test-other-ca", otherKey.get());
                 input = pki::pemOfCertificate(
                     pki::makeLeaf("revoke-test-leaf", fx.leafKey.get(), other.get(), otherKey.get(), "4096").get());
             },
             1,
             {},
             notIssued});
        rows.push_back(
            {"leaf with the CA's DN and AKI but a foreign signature",
             {},
             [](RevokeFixture& fx, std::string& input)
             {
                 const auto foreignKey = pki::makeKey();
                 input = pki::pemOfCertificate(
                     pki::makeLeaf("revoke-test-leaf", fx.leafKey.get(), fx.ca.get(), foreignKey.get(), "4096").get());
             },
             1,
             {},
             notIssued});
        rows.push_back({"input is a CA",
                        {},
                        [](RevokeFixture& fx, std::string& input) { input = pki::pemOfCertificate(fx.ca.get()); },
                        1,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        {
                            return {std::string {kPrefix} + fx.inputPath.string() +
                                    " is a CA certificate; revoke takes a leaf"};
                        }});
        rows.push_back({"input without certificates",
                        {},
                        [](RevokeFixture&, std::string& input) { input = "this is not a certificate\n"; },
                        1,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        { return {std::string {kPrefix} + fx.inputPath.string() + " holds no certificate"}; }});
        rows.push_back({"a second block that is not a CA",
                        {},
                        [](RevokeFixture& fx, std::string& input) { input = fx.leafPem("4096") + fx.leafPem("4097"); },
                        1,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        {
                            return {std::string {kPrefix} + fx.inputPath.string() +
                                    ": only CA certificates may follow the leaf"};
                        }});
        rows.push_back({"negative serial",
                        {},
                        [](RevokeFixture& fx, std::string& input) { input = fx.leafPem("-4096"); },
                        1,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        { return {std::string {kPrefix} + fx.inputPath.string() + " has a negative serial number"}; }});
        rows.push_back(
            {"leaf signed by the CA whose AKI names another key",
             {},
             [](RevokeFixture& fx, std::string& input)
             {
                 const auto otherKey = pki::makeKey();
                 const auto other = pki::makeCa(kCaName, otherKey.get());
                 const std::string otherKeyId = ca_bundle::keyIdOf(other.get());
                 if (otherKeyId.empty() || otherKeyId == ca_bundle::keyIdOf(fx.ca.get()))
                 {
                     throw std::runtime_error("the other CA's key id must differ from the node CA's");
                 }
                 input = pki::pemOfCertificate(
                     pki::makeLeafWithAuthorityKeyId(
                         "revoke-test-leaf", fx.leafKey.get(), fx.ca.get(), fx.caKey.get(), "4096", otherKeyId)
                         .get());
             },
             1,
             {},
             notIssued});
        rows.push_back({"the leaf followed by a CERTIFICATE block with corrupt base64",
                        {},
                        [](RevokeFixture& fx, std::string& input)
                        {
                            input = fx.leafPem("4096") + "-----BEGIN CERTIFICATE-----\n" +
                                    "MIIB!!!!this-is-not-base64@@@@\n" + "-----END CERTIFICATE-----\n";
                        },
                        1,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        {
                            return {std::string {kPrefix} + fx.inputPath.string() +
                                    ": only CA certificates may follow the leaf"};
                        }});
        // An empty block decodes to nothing without queueing an error: it must not read as the
        // end of the input and hide the second leaf behind it.
        rows.push_back({"the leaf, an empty CERTIFICATE block, then another leaf",
                        {},
                        [](RevokeFixture& fx, std::string& input)
                        {
                            input = fx.leafPem("4096") + "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n" +
                                    fx.leafPem("4097");
                        },
                        1,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        {
                            return {std::string {kPrefix} + fx.inputPath.string() +
                                    ": only CA certificates may follow the leaf"};
                        }});

        // -------------------------------------------------------------- crl.pem (step 8) ---
        rows.push_back(
            {"crl.pem not canonical",
             {},
             [](RevokeFixture& fx, std::string&)
             {
                 const auto crls = oneCrl(pki::makeCrlOf(fx.ca.get(), fx.caKey.get(), {"17"}, "5"));
                 writeFileAs(fx.crlPath, ca_bundle::serializeCrls(crls) + "# edited by hand\n", 0, kBundleGroup, 0640);
             },
             2,
             {},
             crlNotUsable});
        rows.push_back(
            {"crl.pem a symlink",
             {},
             [](RevokeFixture& fx, std::string&)
             {
                 const auto crls = oneCrl(pki::makeCrlOf(fx.ca.get(), fx.caKey.get(), {"17"}, "5"));
                 writeFileAs(
                     fx.bundleDirectory / "crl-real.pem", ca_bundle::serializeCrls(crls), 0, kBundleGroup, 0640);
                 std::filesystem::create_symlink("crl-real.pem", fx.crlPath);
             },
             2,
             {},
             crlNotUsable});
        rows.push_back({"crl.pem owned by 12345",
                        {},
                        [](RevokeFixture& fx, std::string&)
                        {
                            const auto crls = oneCrl(pki::makeCrlOf(fx.ca.get(), fx.caKey.get(), {"17"}, "5"));
                            writeFileAs(fx.crlPath, ca_bundle::serializeCrls(crls), kStranger, kBundleGroup, 0640);
                        },
                        2,
                        {},
                        crlNotUsable});
        rows.push_back(
            {"crl.pem over kMaxCrlBytes",
             {},
             [](RevokeFixture& fx, std::string&)
             { writeFileAs(fx.crlPath, std::string(ca_bundle::kMaxCrlBytes + 1, 'A'), 0, kBundleGroup, 0640); },
             2,
             {},
             crlNotUsable});
        rows.push_back({"the issuer's CRL signed by another key",
                        {},
                        [](RevokeFixture& fx, std::string&)
                        {
                            const auto foreignKey = pki::makeKey();
                            fx.writeCrls(oneCrl(pki::makeCrlOf(fx.ca.get(), foreignKey.get(), {"17"}, "5")));
                        },
                        2,
                        {},
                        crlNotUsable});
        rows.push_back(
            {"previous CRL number INT64_MAX",
             {},
             [](RevokeFixture& fx, std::string&)
             {
                 fx.writeCrls(oneCrl(pki::makeCrlOf(
                     fx.ca.get(), fx.caKey.get(), {"17"}, std::to_string(std::numeric_limits<std::int64_t>::max()))));
             },
             2,
             {std::string {kPrefix} + "the CRL number of " + kCaName + " cannot grow"}});

        // ---------------------------------------------------------------- bundle (step 2) ---
        rows.push_back({"bundle absent",
                        {},
                        [](RevokeFixture& fx, std::string&) { std::filesystem::remove(fx.bundlePath); },
                        2,
                        {},
                        [](const RevokeFixture& fx) -> std::vector<std::string>
                        { return {std::string {kPrefix} + fx.bundlePath.string() + " is not usable ("}; }});
        return rows;
    }
} // namespace

TEST(Revoke, RefusesWithoutWriting)
{
    SKIP_UNLESS_ROOT();
    for (const auto& row : refusalRows())
    {
        SCOPED_TRACE(row.label);
        RevokeFixture fx {pki::KeyType::ec, row.shape};
        std::string input = fx.leafPem("4096");
        row.arrange(fx, input);
        const FileState before = stateOf(fx.crlPath);
        TestClock clock = clockAtNow();

        const auto run = revoke(fx.request(clock, input));

        EXPECT_EQ(run.exitCode, row.exitCode) << run.err;
        auto expected = row.expected;
        if (row.expectedFor)
        {
            const auto more = row.expectedFor(fx);
            expected.insert(expected.end(), more.begin(), more.end());
        }
        for (const auto& needle : expected)
        {
            EXPECT_TRUE(contains(run.err, needle)) << "expected '" << needle << "' in: " << run.err;
        }
        EXPECT_EQ(run.out, "");
        EXPECT_TRUE(stateOf(fx.crlPath) == before) << "crl.pem changed (or appeared)";
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }
}

TEST(Revoke, EncryptedKeyNeverPrompts)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    const std::string passphrase = "correct horse battery staple";
    writeFileAs(fx.caKeyPath(), pki::pemOfKey(fx.caKey.get(), passphrase), 0, 0, 0400);
    TestClock clock = clockAtNow();
    const RevokeRequest request = fx.request(clock, fx.leafPem("4096"));

    // The right passphrase waits on stdin, and the child has no controlling terminal (setsid), so
    // anything that asks for one -- OpenSSL's default callback falls back to stdin without a tty --
    // would decrypt the key and go on instead of refusing.
    int stdinPipe[2];
    int errPipe[2];
    ASSERT_EQ(::pipe(stdinPipe), 0);
    ASSERT_EQ(::pipe(errPipe), 0);
    const std::string typed = passphrase + "\n";
    ASSERT_EQ(::write(stdinPipe[1], typed.data(), typed.size()), static_cast<ssize_t>(typed.size()));

    const pid_t child = ::fork();
    ASSERT_GE(child, 0);
    if (child == 0)
    {
        ::setsid();
        ::dup2(stdinPipe[0], STDIN_FILENO);
        ::close(stdinPipe[0]);
        ::close(stdinPipe[1]);
        ::close(errPipe[0]);
        int code = 99;
        std::string text;
        try
        {
            std::ostringstream out;
            std::ostringstream err;
            code = runRevoke(request, out, err);
            text = err.str();
        }
        catch (...)
        {
            code = 98;
        }
        const ssize_t ignored = ::write(errPipe[1], text.data(), text.size());
        static_cast<void>(ignored);
        ::_exit(code);
    }
    ::close(stdinPipe[0]);
    ::close(stdinPipe[1]);
    ::close(errPipe[1]);

    // Time guard: a prompt that blocks must fail the case, not hang the suite.
    int status = 0;
    const bool exited = childAnswered(errPipe[0]);
    if (!exited)
    {
        ::kill(child, SIGKILL);
    }
    ::waitpid(child, &status, 0);

    std::string err;
    char buffer[4096];
    ssize_t got = 0;
    while ((got = ::read(errPipe[0], buffer, sizeof(buffer))) > 0)
    {
        err.append(buffer, static_cast<std::size_t>(got));
    }
    ::close(errPipe[0]);

    ASSERT_TRUE(exited) << "runRevoke did not return within 10 s: it is waiting for a passphrase";
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 2) << err;
    EXPECT_TRUE(
        contains(err, std::string {kPrefix} + "encrypted CA keys are not supported: " + fx.caKeyPath().string()))
        << err;
    EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
}

namespace
{
    /// What a runRevoke() run in a forked child reported.
    struct DetachedRun
    {
        bool exited {false}; ///< false: still running after 10 s, then killed.
        int status {0};
        std::string err;
    };

    /**
     * @brief Runs @p request in a forked child with no controlling terminal (setsid) and stdin a
     *        pipe that already holds @p typed, so OpenSSL's default passphrase callback -- which
     *        falls back to stdin without a tty -- would read it instead of failing. Returns within
     *        about 10 s: a child that is still running then is killed.
     */
    DetachedRun runDetached(const RevokeRequest& request, const std::string& typed)
    {
        DetachedRun result;
        int stdinPipe[2];
        int errPipe[2];
        if (::pipe(stdinPipe) != 0 || ::pipe(errPipe) != 0)
        {
            throw std::runtime_error("pipe failed");
        }
        if (::write(stdinPipe[1], typed.data(), typed.size()) != static_cast<ssize_t>(typed.size()))
        {
            throw std::runtime_error("cannot fill the child's stdin");
        }

        const pid_t child = ::fork();
        if (child < 0)
        {
            throw std::runtime_error("fork failed");
        }
        if (child == 0)
        {
            ::setsid();
            ::dup2(stdinPipe[0], STDIN_FILENO);
            ::close(stdinPipe[0]);
            ::close(stdinPipe[1]);
            ::close(errPipe[0]);
            int code = 99;
            std::string text;
            try
            {
                std::ostringstream out;
                std::ostringstream err;
                code = runRevoke(request, out, err);
                text = err.str();
            }
            catch (...)
            {
                code = 98;
            }
            const ssize_t ignored = ::write(errPipe[1], text.data(), text.size());
            static_cast<void>(ignored);
            ::_exit(code);
        }
        ::close(stdinPipe[0]);
        ::close(stdinPipe[1]);
        ::close(errPipe[1]);

        result.exited = childAnswered(errPipe[0]);
        if (!result.exited)
        {
            ::kill(child, SIGKILL);
        }
        ::waitpid(child, &result.status, 0);

        char buffer[4096];
        ssize_t got = 0;
        while ((got = ::read(errPipe[0], buffer, sizeof(buffer))) > 0)
        {
            result.err.append(buffer, static_cast<std::size_t>(got));
        }
        ::close(errPipe[0]);
        return result;
    }
} // namespace

TEST(Revoke, EncryptedInputCertificateNeverPrompts)
{
    SKIP_UNLESS_ROOT();
    // The passphrase each block is encrypted with is the one waiting on stdin: a reader that
    // prompted would decrypt the block and revoke instead of refusing.
    const std::string passphrase = "correct horse battery staple";

    // Only the leaf, encrypted.
    {
        SCOPED_TRACE("encrypted leaf");
        RevokeFixture fx;
        TestClock clock = clockAtNow();
        const std::string input = pki::pemOfEncryptedCertificate(fx.leaf("4096").get(), passphrase);
        ASSERT_TRUE(contains(input, "Proc-Type: 4,ENCRYPTED")) << input;

        const auto run = runDetached(fx.request(clock, input), passphrase + "\n");

        ASSERT_TRUE(run.exited) << "runRevoke did not return within 10 s: it is waiting for a passphrase";
        ASSERT_TRUE(WIFEXITED(run.status));
        EXPECT_EQ(WEXITSTATUS(run.status), 1) << run.err;
        EXPECT_TRUE(contains(run.err, std::string {kPrefix} + fx.inputPath.string() + " holds no certificate"))
            << run.err;
        EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }

    // The leaf encrypted with an EMPTY passphrase: the refusing callback's 0 decrypts it, so only
    // the flag the callback sets keeps it from being revoked.
    {
        SCOPED_TRACE("leaf encrypted with an empty passphrase");
        RevokeFixture fx;
        TestClock clock = clockAtNow();
        const std::string input = pki::pemOfEncryptedCertificate(fx.leaf("4096").get(), "");
        ASSERT_TRUE(contains(input, "Proc-Type: 4,ENCRYPTED")) << input;

        const auto run = runDetached(fx.request(clock, input), "\n");

        ASSERT_TRUE(run.exited) << "runRevoke did not return within 10 s: it is waiting for a passphrase";
        ASSERT_TRUE(WIFEXITED(run.status));
        EXPECT_EQ(WEXITSTATUS(run.status), 1) << run.err;
        EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }

    // The leaf in clear, its CA encrypted after it.
    {
        SCOPED_TRACE("clear leaf + encrypted CA");
        RevokeFixture fx;
        TestClock clock = clockAtNow();
        const std::string encryptedCa = pki::pemOfEncryptedCertificate(fx.ca.get(), passphrase);
        ASSERT_TRUE(contains(encryptedCa, "Proc-Type: 4,ENCRYPTED")) << encryptedCa;
        const std::string input = fx.leafPem("4096") + encryptedCa;

        const auto run = runDetached(fx.request(clock, input), passphrase + "\n");

        ASSERT_TRUE(run.exited) << "runRevoke did not return within 10 s: it is waiting for a passphrase";
        ASSERT_TRUE(WIFEXITED(run.status));
        EXPECT_EQ(WEXITSTATUS(run.status), 1) << run.err;
        EXPECT_TRUE(contains(
            run.err, std::string {kPrefix} + fx.inputPath.string() + ": only CA certificates may follow the leaf"))
            << run.err;
        EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }
}

TEST(Revoke, EncryptedCaCertificateNeverPrompts)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    // root-ca.pem is read with ca/ locked: a prompt there would hold the lock against the resolver.
    const std::string passphrase = "correct horse battery staple";
    const std::string encryptedCa = pki::pemOfEncryptedCertificate(fx.ca.get(), passphrase);
    ASSERT_TRUE(contains(encryptedCa, "Proc-Type: 4,ENCRYPTED")) << encryptedCa;
    writeFileAs(fx.caCertificatePath(), encryptedCa, 0, 0, 0644);
    TestClock clock = clockAtNow();

    const auto run = runDetached(fx.request(clock, fx.leafPem("4096")), passphrase + "\n");

    ASSERT_TRUE(run.exited) << "runRevoke did not return within 10 s: it is waiting for a passphrase";
    ASSERT_TRUE(WIFEXITED(run.status));
    EXPECT_EQ(WEXITSTATUS(run.status), 2) << run.err;
    EXPECT_TRUE(contains(
        run.err, std::string {kPrefix} + fx.caCertificatePath().string() + " must hold exactly one certificate"))
        << run.err;
    EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);

    // Nothing is left holding ca/.
    const int caFd = ::open(fx.caDirectory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ASSERT_GE(caFd, 0);
    EXPECT_EQ(::flock(caFd, LOCK_EX | LOCK_NB), 0) << "ca/ is still locked after revoke returned";
    ::close(caFd);
}

// ================================================================================ locks ===

TEST(Revoke, ReadsBundleUnderTheBundleLock)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();
    const auto xKey = pki::makeKey();
    const auto caX = pki::makeCa("revoke-test-ca-x", xKey.get());
    const auto crlsOfX = oneCrl(pki::makeCrlOf(caX.get(), xKey.get(), {"119"}, "7"));
    const std::string crlOfXDer = derOf(crlsOfX.front().get());
    const std::string crlOfXText = ca_bundle::serializeCrls(crlsOfX);
    ASSERT_FALSE(crlOfXText.empty());

    // While the exclusive bundle lock is being taken, CA X joins the bundle and crl.pem gets X's CRL.
    // Read after the lock, X is in the bundle and its CRL is kept; read before it, X's CRL would be
    // pruned as the CRL of a CA that is no longer there.
    const auto leaf = fx.leaf("4096");
    RevokeRequest request = fx.request(clock, pki::pemOfCertificate(leaf.get()));
    bool planted {false};
    request.lockIo.flock = [&](int fd, int operation)
    {
        if (!planted && (operation & LOCK_EX) != 0)
        {
            planted = true;
            fx.writeBundle({fx.ca.get(), caX.get()});
            writeFileAs(fx.crlPath, crlOfXText, 0, kBundleGroup, 0640);
        }
        return ::flock(fd, operation);
    };

    const auto run = revoke(request);

    EXPECT_TRUE(planted) << "the bundle lock never went through the injected LockIo";
    EXPECT_EQ(run.exitCode, 0) << run.err;
    EXPECT_FALSE(contains(run.err, "dropped the CRL of")) << run.err;
    const auto file = fx.readCrls();
    ASSERT_TRUE(file.wellFormed);
    const X509_CRL* ofX = crlOf(file, caX.get());
    ASSERT_NE(ofX, nullptr) << "X's CRL, planted under the lock, is gone";
    EXPECT_EQ(derOf(ofX), crlOfXDer) << "X's CRL must be kept byte for byte";
    const X509_CRL* ofCa = crlOf(file, fx.ca.get());
    ASSERT_NE(ofCa, nullptr);
    EXPECT_TRUE(lists(ofCa, ca_bundle::serialHexOf(leaf.get())));
}

TEST(Revoke, RefusesABundleRemovedUnderTheBundleLock)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();

    // The bundle is there when the run starts and gone by the time the exclusive bundle lock is held:
    // the read under the lock must refuse, and nothing may be written.
    const auto leaf = fx.leaf("4096");
    RevokeRequest request = fx.request(clock, pki::pemOfCertificate(leaf.get()));
    const FileState before = stateOf(fx.crlPath);
    bool removed {false};
    request.lockIo.flock = [&](int fd, int operation)
    {
        if (!removed && (operation & LOCK_EX) != 0)
        {
            removed = true;
            std::filesystem::remove(fx.bundlePath);
        }
        return ::flock(fd, operation);
    };

    const auto run = revoke(request);

    EXPECT_TRUE(removed) << "the bundle lock never went through the injected LockIo";
    EXPECT_EQ(run.exitCode, 2) << run.err;
    EXPECT_TRUE(contains(run.err, fx.bundlePath.string() + " is not usable (")) << run.err;
    EXPECT_EQ(run.out, "");
    EXPECT_TRUE(stateOf(fx.crlPath) == before);
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
}

TEST(Revoke, BusyLocksGiveUpWithoutRealWaits)
{
    SKIP_UNLESS_ROOT();

    struct Busy
    {
        std::string label;
        /// Opens the descriptor "somebody else" holds LOCK_EX on.
        std::function<int(const RevokeFixture& fx)> open;
        std::function<std::string(const RevokeFixture& fx)> busyPath;
        int probedOperation;
    };
    const std::vector<Busy> cases {
        {"ca/ held exclusively (the resolver)",
         [](const RevokeFixture& fx) { return ::open(fx.caDirectory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); },
         [](const RevokeFixture& fx) { return fx.caDirectory.string(); },
         LOCK_SH | LOCK_NB},
        {"<bundle>.lock held exclusively (a bundle writer)",
         [](const RevokeFixture& fx)
         {
             writeFileAs(fx.lockPath(), "", 0, 0, 0600);
             return ::open(fx.lockPath().c_str(), O_RDWR | O_CLOEXEC);
         },
         [](const RevokeFixture& fx) { return fx.lockPath().string(); },
         LOCK_EX | LOCK_NB},
    };

    for (const auto& busy : cases)
    {
        SCOPED_TRACE(busy.label);
        RevokeFixture fx;
        const int foreign = busy.open(fx);
        ASSERT_GE(foreign, 0);
        ASSERT_EQ(::flock(foreign, LOCK_EX | LOCK_NB), 0);

        TestClock clock = clockAtNow();
        RevokeRequest request = fx.request(clock, fx.leafPem("4096"));
        request.lockTimeoutSeconds = 30;
        int probes {0};
        request.lockIo.flock = [&](int fd, int operation)
        {
            if (operation == busy.probedOperation)
            {
                ++probes;
            }
            return ::flock(fd, operation);
        };

        RevokeRun run;
        {
            LockWatchdog watchdog {foreign};
            run = revoke(request);
            EXPECT_FALSE(watchdog.stop()) << "the wait outlived 10 real seconds: it is not on the injected clock";
        }
        ::close(foreign);

        EXPECT_EQ(run.exitCode, 2) << run.err;
        EXPECT_TRUE(contains(run.err, busy.busyPath(fx))) << run.err;
        EXPECT_TRUE(contains(run.err, "is busy; retry")) << run.err;
        EXPECT_GE(clock.sleeps, 30) << "gave up before the 30 s deadline of the injected clock";
        EXPECT_GE(probes, 30);
        EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }
}

TEST(Revoke, BusyLocksHonourTheRequestedTimeout)
{
    SKIP_UNLESS_ROOT();

    // A deadline other than the 30 s default: a wait that ignored lockTimeoutSeconds would sleep
    // about 30 times on the injected clock instead of about 7.
    constexpr std::int64_t kTimeout = 7;
    struct Busy
    {
        std::string label;
        std::function<int(const RevokeFixture& fx)> open;
        std::function<std::string(const RevokeFixture& fx)> busyPath;
    };
    const std::vector<Busy> cases {
        {"ca/ held exclusively (the resolver)",
         [](const RevokeFixture& fx) { return ::open(fx.caDirectory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); },
         [](const RevokeFixture& fx) { return fx.caDirectory.string(); }},
        {"<bundle>.lock held exclusively (a bundle writer)",
         [](const RevokeFixture& fx)
         {
             writeFileAs(fx.lockPath(), "", 0, 0, 0600);
             return ::open(fx.lockPath().c_str(), O_RDWR | O_CLOEXEC);
         },
         [](const RevokeFixture& fx) { return fx.lockPath().string(); }},
    };

    for (const auto& busy : cases)
    {
        SCOPED_TRACE(busy.label);
        RevokeFixture fx;
        const int foreign = busy.open(fx);
        ASSERT_GE(foreign, 0);
        ASSERT_EQ(::flock(foreign, LOCK_EX | LOCK_NB), 0);

        TestClock clock = clockAtNow();
        RevokeRequest request = fx.request(clock, fx.leafPem("4096"));
        request.lockTimeoutSeconds = kTimeout;

        RevokeRun run;
        {
            LockWatchdog watchdog {foreign};
            run = revoke(request);
            EXPECT_FALSE(watchdog.stop()) << "the wait outlived 10 real seconds: it is not on the injected clock";
        }
        ::close(foreign);

        EXPECT_EQ(run.exitCode, 2) << run.err;
        EXPECT_TRUE(contains(run.err, busy.busyPath(fx))) << run.err;
        EXPECT_TRUE(contains(run.err, "is busy; retry")) << run.err;
        EXPECT_GE(clock.sleeps, kTimeout) << "gave up before the requested deadline";
        EXPECT_LE(clock.sleeps, kTimeout + 1) << "waited past the requested deadline";
        EXPECT_FALSE(std::filesystem::exists(fx.crlPath));
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }
}

TEST(Revoke, LocksCaBeforeBundle)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();

    struct LockCall
    {
        std::string path;
        int operation;
    };
    std::vector<LockCall> calls;
    RevokeRequest request = fx.request(clock, fx.leafPem("4096"));
    request.lockIo.flock = [&](int fd, int operation)
    {
        calls.push_back({pathOfDescriptor(fd), operation});
        return ::flock(fd, operation);
    };

    const auto run = revoke(request);
    ASSERT_EQ(run.exitCode, 0) << run.err;

    const std::string caPath = canonicalOf(fx.caDirectory);
    const std::string lockPath = canonicalOf(fx.lockPath());
    std::optional<std::size_t> caAt;
    std::optional<std::size_t> bundleAt;
    for (std::size_t index = 0; index < calls.size(); ++index)
    {
        const auto& call = calls[index];
        if ((call.operation & LOCK_UN) != 0)
        {
            continue;
        }
        // Both locks are bounded: whatever the inner LockIo is asked for never blocks.
        EXPECT_NE(call.operation & LOCK_NB, 0) << "a blocking flock(" << call.operation << ") on " << call.path;
        if (!caAt && call.path == caPath && (call.operation & LOCK_SH) != 0)
        {
            caAt = index;
        }
        if (!bundleAt && call.path == lockPath && (call.operation & LOCK_EX) != 0)
        {
            bundleAt = index;
        }
    }
    ASSERT_TRUE(caAt.has_value()) << "no shared lock on ca/ went through the injected LockIo";
    ASSERT_TRUE(bundleAt.has_value()) << "no exclusive lock on <bundle>.lock went through the injected LockIo";
    EXPECT_LT(*caAt, *bundleAt) << "ca/ must be locked before the bundle";
}

// ============================================================================= publish ===

TEST(Revoke, RaceAtPublishIsRetryable)
{
    SKIP_UNLESS_ROOT();

    // CREATE: no crl.pem when it was read; one appears right before the link.
    {
        RevokeFixture fx;
        TestClock clock = clockAtNow();
        const std::string planted = "planted by somebody else\n";
        int links {0};
        RevokeRequest request = fx.request(clock, fx.leafPem("4096"));
        request.io.linkat =
            [&](int oldDirectoryFd, const char* oldName, int newDirectoryFd, const char* newName, int flags)
        {
            ++links;
            writeFileAs(fx.crlPath, planted, 0, kBundleGroup, 0640);
            return ::linkat(oldDirectoryFd, oldName, newDirectoryFd, newName, flags);
        };

        const auto run = revoke(request);

        EXPECT_EQ(links, 1) << "a new crl.pem is published with linkat()";
        EXPECT_EQ(run.exitCode, 2) << run.err;
        EXPECT_TRUE(contains(run.err, "changed while writing; retry")) << run.err;
        EXPECT_EQ(readFile(fx.crlPath), planted);
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }

    // REPLACE: crl.pem changes after the temporary is closed, before the re-check.
    {
        RevokeFixture fx;
        TestClock clock = clockAtNow();
        fx.writeCrls(oneCrl(pki::makeCrlOf(fx.ca.get(), fx.caKey.get(), {"17"}, "5")));
        const std::string changed = "changed under the writer\n";
        bool closed {false};
        RevokeRequest request = fx.request(clock, fx.leafPem("4096"));
        request.io.close = [&](int fd)
        {
            const int result = ::close(fd);
            writeFileAs(fx.crlPath, changed, 0, kBundleGroup, 0640);
            closed = true;
            return result;
        };

        const auto run = revoke(request);

        EXPECT_TRUE(closed);
        EXPECT_EQ(run.exitCode, 2) << run.err;
        EXPECT_TRUE(contains(run.err, "changed while writing; retry")) << run.err;
        EXPECT_EQ(readFile(fx.crlPath), changed);
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }
}

TEST(Revoke, ExceedingTheCapRefuses)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();

    // A live issuer Y (in the bundle, so its CRL is kept) whose CRL leaves less room than the CA's
    // own new CRL needs: the file is readable as it is, and would not be with the new CRL added.
    const auto yKey = pki::makeKey();
    const auto caY = pki::makeCa("revoke-test-ca-y", yKey.get());
    fx.writeBundle({fx.ca.get(), caY.get()});
    const auto paddingOf = [&](std::size_t entries)
    {
        std::vector<std::string> serials;
        serials.reserve(entries);
        for (std::size_t index = 0; index < entries; ++index)
        {
            serials.push_back(std::to_string(1000000 + index));
        }
        return ca_bundle::serializeCrls(oneCrl(pki::makeCrlOf(caY.get(), yKey.get(), serials, "3")));
    };
    const std::size_t low = ca_bundle::kMaxCrlBytes - 200;
    const std::size_t high = ca_bundle::kMaxCrlBytes;
    const std::size_t small = paddingOf(1000).size();
    const std::size_t large = paddingOf(2000).size();
    std::size_t entries = 1000 + (1000 * (high - 100 - small)) / (large - small);
    std::string padding = paddingOf(entries);
    for (int attempt = 0; attempt < 50 && (padding.size() > high || padding.size() < low); ++attempt)
    {
        entries = padding.size() > high ? entries - 1 : entries + 1;
        padding = paddingOf(entries);
    }
    ASSERT_GE(padding.size(), low);
    ASSERT_LE(padding.size(), high);
    writeFileAs(fx.crlPath, padding, 0, kBundleGroup, 0640);
    const FileState before = stateOf(fx.crlPath);

    const auto run = revoke(fx.request(clock, fx.leafPem("4096")));

    EXPECT_EQ(run.exitCode, 1) << run.err;
    EXPECT_TRUE(contains(run.err, std::string {kPrefix} + "the CRL would exceed 65536 bytes")) << run.err;
    EXPECT_EQ(run.out, "");
    EXPECT_TRUE(stateOf(fx.crlPath) == before);
    EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
}

TEST(Revoke, RepeatedIsIdempotent)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();
    const auto leaf = fx.leaf("4096");
    const std::string input = pki::pemOfCertificate(leaf.get());
    const std::string serialHex = ca_bundle::serialHexOf(leaf.get());

    const auto first = revoke(fx.request(clock, input));
    ASSERT_EQ(first.exitCode, 0) << first.err;

    // A dead issuer's CRL appears after the first revoke (its CA is not in the bundle): a write
    // would prune it, so finding it intact is what proves nothing was written or pruned.
    const auto deadKey = pki::makeKey();
    const auto dead = pki::makeCa("revoke-test-dead-ca", deadKey.get());
    {
        auto file = fx.readCrls();
        ASSERT_TRUE(file.wellFormed);
        ASSERT_EQ(file.crls.size(), 1u);
        file.crls.push_back(pki::makeCrlOf(dead.get(), deadKey.get(), {"9"}, "3"));
        fx.writeCrls(file.crls);
    }
    const FileState before = stateOf(fx.crlPath);

    for (const std::string nodeType : {"master", "worker"})
    {
        SCOPED_TRACE(nodeType);
        clock.wall += 2;
        RevokeRequest request = fx.request(clock, input);
        request.nodeType = nodeType;

        const auto run = revoke(request);

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_TRUE(
            contains(run.out, "serial " + serialHex + " is already revoked by " + kCaName + "; nothing written"))
            << run.out;
        EXPECT_FALSE(contains(run.err, "dropped the CRL of")) << run.err;
        if (nodeType == "worker")
        {
            EXPECT_TRUE(contains(run.err, std::string {kWarningPrefix} + kWorkerWarning)) << run.err;
            EXPECT_EQ(std::count(run.err.begin(), run.err.end(), '\n'), 1) << "only the worker warning: " << run.err;
        }
        else
        {
            EXPECT_EQ(run.err, "");
        }
        EXPECT_TRUE(stateOf(fx.crlPath) == before) << "crl.pem was rewritten";
        EXPECT_EQ(crlTemporaryCount(fx.bundleDirectory), 0u);
    }
}

// ======================================================================= the CRL file ===

TEST(Revoke, CreatesRootBundleGroup0640)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();

    const auto run = revoke(fx.request(clock, fx.leafPem("4096")));

    ASSERT_EQ(run.exitCode, 0) << run.err;
    struct stat attributes {};
    ASSERT_EQ(::lstat(fx.crlPath.c_str(), &attributes), 0);
    EXPECT_TRUE(S_ISREG(attributes.st_mode));
    EXPECT_EQ(attributes.st_uid, 0u);
    EXPECT_EQ(attributes.st_gid, kBundleGroup) << "the group is the bundle's, not the directory's";
    EXPECT_EQ(attributes.st_mode & 07777, 0640u);
}

TEST(Revoke, PrunesOnlyDeadIssuers)
{
    SKIP_UNLESS_ROOT();
    const std::string notInBundle = std::string {kWarningPrefix} + "the CA " + kCaName +
                                    " is not in the CA bundle; remoted will not serve this CRL";

    // Another issuer that is still in the bundle: its CRL is kept byte for byte, silently.
    {
        SCOPED_TRACE("live issuer");
        RevokeFixture fx;
        TestClock clock = clockAtNow();
        const auto yKey = pki::makeKey();
        const auto caY = pki::makeCa("revoke-test-live-ca", yKey.get());
        fx.writeBundle({fx.ca.get(), caY.get()});
        const auto crls = oneCrl(pki::makeCrlOf(caY.get(), yKey.get(), {"33"}, "4"));
        const std::string der = derOf(crls.front().get());
        fx.writeCrls(crls);

        const auto run = revoke(fx.request(clock, fx.leafPem("4096")));

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_EQ(run.err, "");
        const auto file = fx.readCrls();
        const X509_CRL* ofY = crlOf(file, caY.get());
        ASSERT_NE(ofY, nullptr) << "a live issuer's CRL was pruned";
        EXPECT_EQ(derOf(ofY), der);
        EXPECT_NE(crlOf(file, fx.ca.get()), nullptr);
    }

    // Another issuer that left the bundle: its CRL is dropped, with one warning naming it.
    {
        SCOPED_TRACE("dead issuer");
        RevokeFixture fx;
        TestClock clock = clockAtNow();
        const auto zKey = pki::makeKey();
        const auto caZ = pki::makeCa("revoke-test-dead-ca", zKey.get());
        fx.writeCrls(oneCrl(pki::makeCrlOf(caZ.get(), zKey.get(), {"44"}, "4")));

        const auto run = revoke(fx.request(clock, fx.leafPem("4096")));

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_TRUE(contains(run.err, std::string {kWarningPrefix} + "dropped the CRL of ")) << run.err;
        EXPECT_TRUE(contains(run.err, "revoke-test-dead-ca")) << run.err;
        EXPECT_TRUE(contains(run.err, " (keyid ")) << run.err;
        EXPECT_TRUE(contains(run.err, "): its CA is no longer in the CA bundle")) << run.err;
        const auto file = fx.readCrls();
        EXPECT_EQ(crlOf(file, caZ.get()), nullptr) << "a dead issuer's CRL was kept";
        EXPECT_NE(crlOf(file, fx.ca.get()), nullptr);
    }

    // The signing CA itself is not in the bundle: its new CRL is still written, with the warning that
    // it is not in the bundle.
    {
        SCOPED_TRACE("signing CA outside the bundle");
        RevokeFixture fx;
        TestClock clock = clockAtNow();
        const auto yKey = pki::makeKey();
        const auto caY = pki::makeCa("revoke-test-live-ca", yKey.get());
        fx.writeBundle({caY.get()});
        const auto leaf = fx.leaf("4096");

        const auto run = revoke(fx.request(clock, pki::pemOfCertificate(leaf.get())));

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_TRUE(contains(run.err, notInBundle)) << run.err;
        const auto file = fx.readCrls();
        const X509_CRL* ofCa = crlOf(file, fx.ca.get());
        ASSERT_NE(ofCa, nullptr) << "the CRL being written was pruned";
        EXPECT_TRUE(lists(ofCa, ca_bundle::serialHexOf(leaf.get())));
    }

    // A bundle that cannot be read as certificates: nothing is pruned, and both warnings say so.
    const std::vector<std::pair<std::string, std::string>> unreadable {
        {"empty bundle", ""},
        {"bundle that is not well-formed PEM", "-----BEGIN CERTIFICATE-----\nnot base64 at all\n"},
    };
    for (const auto& [label, text] : unreadable)
    {
        SCOPED_TRACE(label);
        RevokeFixture fx;
        TestClock clock = clockAtNow();
        fx.writeBundleText(text);
        const auto zKey = pki::makeKey();
        const auto caZ = pki::makeCa("revoke-test-dead-ca", zKey.get());
        const auto crls = oneCrl(pki::makeCrlOf(caZ.get(), zKey.get(), {"44"}, "4"));
        const std::string der = derOf(crls.front().get());
        fx.writeCrls(crls);

        const auto run = revoke(fx.request(clock, fx.leafPem("4096")));

        EXPECT_EQ(run.exitCode, 0) << run.err;
        EXPECT_TRUE(contains(run.err, std::string {kWarningPrefix} + "cannot read the CA bundle (")) << run.err;
        EXPECT_TRUE(contains(run.err, "); no CRL was pruned")) << run.err;
        EXPECT_TRUE(contains(run.err, notInBundle)) << run.err;
        const auto file = fx.readCrls();
        const X509_CRL* ofZ = crlOf(file, caZ.get());
        ASSERT_NE(ofZ, nullptr) << "a CRL was pruned against a bundle that could not be read";
        EXPECT_EQ(derOf(ofZ), der);
        EXPECT_NE(crlOf(file, fx.ca.get()), nullptr);
        struct stat attributes {};
        ASSERT_EQ(::lstat(fx.crlPath.c_str(), &attributes), 0);
        EXPECT_EQ(attributes.st_gid, kBundleGroup);
    }
}

TEST(Revoke, ConcurrentRevokesKeepBothSerials)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    const auto first = fx.leaf("4096");
    const auto second = fx.leaf("4097");

    // Two revokes that both read "no crl.pem" would lose one serial (or fail the second linkat);
    // with the bundle lock both land. The overlap is made, not hoped for: the first is held inside
    // its publication, with the lock, until the second has been refused that lock once, and the
    // second then waits on its own clock until the first is done.
    std::mutex mutex;
    std::condition_variable changed;
    bool firstPublishing = false;
    bool secondRefused = false;
    bool firstDone = false;
    bool secondDone = false;
    const auto set = [&](bool& flag)
    {
        {
            std::lock_guard<std::mutex> lock {mutex};
            flag = true;
        }
        changed.notify_all();
    };
    const auto waitFor = [&](const std::function<bool()>& ready)
    {
        std::unique_lock<std::mutex> lock {mutex};
        changed.wait(lock, ready);
    };

    TestClock firstClock = clockAtNow();
    TestClock secondClock = clockAtNow();
    RevokeRequest firstRequest = fx.request(firstClock, pki::pemOfCertificate(first.get()));
    RevokeRequest secondRequest = fx.request(secondClock, pki::pemOfCertificate(second.get()));
    firstRequest.io.linkat =
        [&](int oldDirectory, const char* oldName, int newDirectory, const char* newName, int flags)
    {
        set(firstPublishing);
        // Also released if the second finishes without ever being refused: no lock, no deadlock.
        waitFor([&]() { return secondRefused || secondDone; });
        return ::linkat(oldDirectory, oldName, newDirectory, newName, flags);
    };
    secondRequest.lockIo.flock = [&](int fd, int operation)
    {
        const int result = ::flock(fd, operation);
        if (result != 0 && errno == EWOULDBLOCK)
        {
            set(secondRefused);
            errno = EWOULDBLOCK;
        }
        return result;
    };
    secondClock.onSleep = [&](TestClock& clock)
    {
        waitFor([&]() { return firstDone; });
        ++clock.wall;
    };

    RevokeRun firstRun;
    RevokeRun secondRun;
    std::thread one {[&]()
                     {
                         firstRun = revoke(firstRequest);
                         set(firstDone);
                     }};
    waitFor([&]() { return firstPublishing || firstDone; });
    std::thread two {[&]()
                     {
                         secondRun = revoke(secondRequest);
                         set(secondDone);
                     }};
    one.join();
    two.join();

    EXPECT_TRUE(secondRefused) << "the second revoke was never refused the bundle lock the first one held";
    EXPECT_EQ(firstRun.exitCode, 0) << firstRun.err;
    EXPECT_EQ(secondRun.exitCode, 0) << secondRun.err;
    const auto file = fx.readCrls();
    const X509_CRL* crl = crlOf(file, fx.ca.get());
    ASSERT_NE(crl, nullptr);
    EXPECT_TRUE(lists(crl, ca_bundle::serialHexOf(first.get())));
    EXPECT_TRUE(lists(crl, ca_bundle::serialHexOf(second.get())));
}

TEST(Revoke, WorksOnWorkerWithWarning)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();
    const auto leaf = fx.leaf("4096");
    RevokeRequest request = fx.request(clock, pki::pemOfCertificate(leaf.get()));
    request.nodeType = "worker";

    const auto run = revoke(request);

    EXPECT_EQ(run.exitCode, 0) << run.err;
    EXPECT_TRUE(contains(run.out, "revoked serial " + ca_bundle::serialHexOf(leaf.get()) + " of " + kCaName))
        << run.out;
    EXPECT_TRUE(contains(run.err, std::string {kWarningPrefix} + kWorkerWarning)) << run.err;
    const auto file = fx.readCrls();
    const X509_CRL* crl = crlOf(file, fx.ca.get());
    ASSERT_NE(crl, nullptr);
    EXPECT_TRUE(lists(crl, ca_bundle::serialHexOf(leaf.get())));
}

TEST(Revoke, NeverWritesKeyMaterial)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();
    const auto bundleNamesBefore = namesIn(fx.bundleDirectory);
    const auto caNamesBefore = namesIn(fx.caDirectory);

    auto run = revoke(fx.request(clock, fx.leafPem("4096")));
    ASSERT_EQ(run.exitCode, 0) << run.err;
    clock.wall += 2;
    run = revoke(fx.request(clock, fx.leafPem("4097")));
    ASSERT_EQ(run.exitCode, 0) << run.err;

    const std::set<std::string> allowed {kCrlName, fx.lockPath().filename().string()};
    for (const auto& name : namesIn(fx.bundleDirectory))
    {
        if (bundleNamesBefore.count(name) == 0)
        {
            EXPECT_EQ(allowed.count(name), 1u) << "unexpected new file beside the bundle: " << name;
        }
    }
    EXPECT_EQ(namesIn(fx.caDirectory), caNamesBefore) << "revoke must not create anything in ca/";
    const std::string crl = readFile(fx.crlPath);
    EXPECT_FALSE(crl.empty());
    EXPECT_FALSE(contains(crl, "PRIVATE KEY"));
}

// ============================================================ after an import-crl ===

TEST(Revoke, KeepsTheSerialsOfAnImportedCrl)
{
    SKIP_UNLESS_ROOT();
    RevokeFixture fx;
    TestClock clock = clockAtNow();

    // crl.pem holds a CRL of this node's CA that `import-crl` took from elsewhere: {0A}, number 5.
    std::vector<ca_bundle::X509CrlPtr> imported;
    imported.push_back(pki::makeCrlOf(fx.ca.get(), fx.caKey.get(), {"10"}, "5"));
    fx.writeCrls(imported);
    const auto leaf = fx.leaf("4096");

    const auto run = revoke(fx.request(clock, pki::pemOfCertificate(leaf.get())));

    expectRevokedAt(fx, run, leaf.get(), clock, 5, "after import");
    const auto file = fx.readCrls();
    const X509_CRL* crl = crlOf(file, fx.ca.get());
    ASSERT_NE(crl, nullptr);
    EXPECT_TRUE(lists(crl, "0A")) << "the imported serial was lost";
    EXPECT_TRUE(lists(crl, ca_bundle::serialHexOf(leaf.get())));
}
