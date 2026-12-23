/*
 * Wazuh manager certs tool - unit tests for the CRL section of `inspect` and `check`
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// In-process tests of runInspectCrl() and runCheckCrl(): the doc-comments in commands.hpp are the
// oracle -- the exact text `inspect` prints for crl.pem, the exact warnings `check` gives, and that
// an absent file produces not one byte on either stream (so `inspect`/`check` on a node without
// revocations print exactly what they printed before crl.pem existed).
//
// Both functions read the file themselves and refuse one that is not root's, so every case that
// writes a file runs as root; without it they skip.

#include "manager_certs/commands.hpp"
#include "testRevokePki.hpp"
#include "testSandbox.hpp"

#include <ca_bundle/ca_bundle.hpp>

#include <gtest/gtest.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/x509.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <condition_variable>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using manager_certs::runCheckCrl;
using manager_certs::runInspectCrl;
using manager_certs::test_sandbox::FifoWithWatchdog;
using manager_certs::test_sandbox::retain;
using manager_certs::test_sandbox::writeFileAs;

namespace pki = manager_certs::test::revoke;

namespace
{
    constexpr gid_t kBundleGroup = 23456;
    constexpr uid_t kStranger = 12345;
    constexpr const char* kInspectWarning = "wazuh-manager-certs: inspect: warning: ";
    constexpr const char* kCheckWarning = "wazuh-manager-certs: check: warning: ";

/// The CRL file has to be root's to be read at all.
#define SKIP_UNLESS_ROOT()                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        if (::geteuid() != 0)                                                                                          \
        {                                                                                                              \
            GTEST_SKIP() << "crl.pem is only read when it is root's (euid 0)";                                         \
        }                                                                                                              \
    } while (false)

    /// A temporary directory (mkdtemp), removed recursively when it goes out of scope. A local copy
    /// of the other suites', for the same reason those are copies.
    class TempDir
    {
    public:
        TempDir()
        {
            std::string tmpl = (std::filesystem::temp_directory_path() / "manager_certs_crl_report_XXXXXX").string();
            std::vector<char> buffer(tmpl.begin(), tmpl.end());
            buffer.push_back('\0');
            if (mkdtemp(buffer.data()) == nullptr)
            {
                throw std::runtime_error("mkdtemp failed for manager_certs_utest CRL report fixtures");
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

    ca_bundle::X509CrlPtr retainCrl(const X509_CRL* crl)
    {
        if (X509_CRL_up_ref(const_cast<X509_CRL*>(crl)) != 1)
        {
            throw std::runtime_error("X509_CRL_up_ref failed");
        }
        return ca_bundle::X509CrlPtr {const_cast<X509_CRL*>(crl)};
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

    std::string fileOf(std::initializer_list<const X509_CRL*> crls)
    {
        const std::string text = ca_bundle::serializeCrls(setOf(crls));
        if (crls.size() != 0 && text.empty())
        {
            throw std::runtime_error("cannot serialise the fixture CRLs");
        }
        return text;
    }

    /// What main.cpp hands runCheckCrl(): the bundle parsed from its bytes.
    ca_bundle::ParsedBundle bundleOf(std::initializer_list<const X509*> certificates)
    {
        std::vector<ca_bundle::X509Ptr> owned;
        for (const auto* certificate : certificates)
        {
            owned.push_back(retain(certificate));
        }
        return ca_bundle::parseBundle(ca_bundle::serializeCertificates(owned));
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

    /// The DN on one line as the contract prints <issuer> (XN_FLAG_ONELINE: "CN = x").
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

    /// `YYYY-MM-DDTHH:MM:SSZ`, the format `inspect` uses for certificates.
    std::string utcOf(const ASN1_TIME* time)
    {
        struct tm calendar {};
        if (time == nullptr || ASN1_TIME_to_tm(time, &calendar) != 1)
        {
            throw std::runtime_error("cannot read a test CRL date");
        }
        char buffer[32];
        const std::size_t written = std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &calendar);
        return std::string {buffer, written};
    }

    /// The section runInspectCrl() prints for a well-formed file, built from the CRLs it holds.
    std::string expectedSection(const ca_bundle::ParsedCrlFile& file)
    {
        std::string text;
        for (const auto& crl : file.crls)
        {
            const auto issuer = ca_bundle::issuerIdOf(crl.get());
            text += "\n";
            text += "crl issuer: " + onelineOf(X509_CRL_get_issuer(crl.get())) + "\n";
            text += "crl keyid: " + lowerHex(issuer.has_value() ? issuer->keyId : std::string {}) + "\n";
            text += "crl number: " + std::to_string(ca_bundle::crlNumberOf(crl.get()).value_or(-1)) + "\n";
            text += "crl thisUpdate: " + utcOf(X509_CRL_get0_lastUpdate(crl.get())) + "\n";
            text += "crl nextUpdate: " + utcOf(X509_CRL_get0_nextUpdate(crl.get())) + "\n";
            for (const auto& serial : ca_bundle::revokedSerialsOf(crl.get()))
            {
                text += "crl revoked serial: " + serial + "\n";
            }
        }
        text += "\ncrl digest: " + ca_bundle::crlContentSha256(file.crls) + "\n";
        return text;
    }

    struct Report
    {
        std::string out;
        std::string err;
    };

    Report inspect(const std::filesystem::path& path)
    {
        std::ostringstream out;
        std::ostringstream err;
        runInspectCrl(path, out, err);
        return {out.str(), err.str()};
    }

    std::string check(const std::filesystem::path& path, const ca_bundle::ParsedBundle& bundle)
    {
        std::ostringstream err;
        runCheckCrl(path, bundle, err);
        return err.str();
    }

    bool startsWith(const std::string& text, const std::string& prefix)
    {
        return text.compare(0, prefix.size(), prefix) == 0;
    }

    /// A CA with its key.
    struct Ca
    {
        explicit Ca(const char* commonName)
            : key {pki::makeKey()}
            , certificate {pki::makeCa(commonName, key.get())}
        {
        }
        pki::EvpPkeyPtr key;
        ca_bundle::X509Ptr certificate;
    };

    /**
     * @brief A FIFO (root's 0640) at a path, and a watchdog for it: a reader that blocks opening
     *        it is released after 10 real seconds by a writer that opens and closes it, so a case
     *        whose code under test opens it without O_NONBLOCK fails in bounded time instead of
     *        hanging the suite.
     */
} // namespace

TEST(CrlReport, AbsentFileWritesNothing)
{
    const TempDir dir;
    const Ca a {"crl-report-ca-a"};
    const auto path = dir.path() / "crl.pem";

    const auto inspected = inspect(path);
    EXPECT_EQ(inspected.out, "");
    EXPECT_EQ(inspected.err, "");
    EXPECT_EQ(check(path, bundleOf({a.certificate.get()})), "");
}

TEST(CrlReport, InspectListsEveryCrl)
{
    SKIP_UNLESS_ROOT();
    const TempDir dir;
    const Ca a {"crl-report-ca-a"};
    const Ca b {"crl-report-ca-b"};
    const auto path = dir.path() / "crl.pem";

    // Two CRLs: A with two serials (0A, 0100: printed in numeric order), B with none.
    const auto crlOfA = pki::makeCrlOf(a.certificate.get(), a.key.get(), {"256", "10"}, "42");
    const auto crlOfB = pki::makeCrlOf(b.certificate.get(), b.key.get(), {}, "7");
    const std::string text = fileOf({crlOfA.get(), crlOfB.get()});
    writeFileAs(path, text, 0, kBundleGroup, 0640);
    const auto parsed = ca_bundle::parseCrlFile(text);
    ASSERT_TRUE(parsed.wellFormed);

    const auto report = inspect(path);

    EXPECT_EQ(report.err, "");
    EXPECT_EQ(report.out, expectedSection(parsed));
    // The parts of that text that do not depend on how the expectation was built.
    EXPECT_NE(report.out.find("crl issuer: CN = crl-report-ca-a\n"), std::string::npos) << report.out;
    EXPECT_NE(report.out.find("crl keyid: " + lowerHex(ca_bundle::keyIdOf(a.certificate.get())) + "\n"),
              std::string::npos)
        << report.out;
    EXPECT_NE(report.out.find("crl number: 42\ncrl thisUpdate: "), std::string::npos) << report.out;
    EXPECT_NE(report.out.find("crl revoked serial: 0A\ncrl revoked serial: 0100\n"), std::string::npos) << report.out;
    EXPECT_NE(report.out.find("crl issuer: CN = crl-report-ca-b\n"), std::string::npos) << report.out;
    EXPECT_TRUE(startsWith(report.out, "\ncrl issuer: ")) << report.out;
    const std::string digestLine =
        "\n\ncrl digest: " + ca_bundle::crlContentSha256(setOf({crlOfA.get(), crlOfB.get()})) + "\n";
    ASSERT_GE(report.out.size(), digestLine.size());
    EXPECT_EQ(report.out.substr(report.out.size() - digestLine.size()), digestLine) << report.out;

    // A negative serial has no hex form: it is shown as such, not as an empty value.
    const auto negative = pki::makeCrlOf(a.certificate.get(), a.key.get(), {"10", "-7"}, "43");
    writeFileAs(path, fileOf({negative.get()}), 0, kBundleGroup, 0640);
    const auto withNegative = inspect(path);
    EXPECT_EQ(withNegative.err, "");
    EXPECT_NE(withNegative.out.find("crl revoked serial: (negative)\ncrl revoked serial: 0A\n"), std::string::npos)
        << withNegative.out;

    // An empty file is the canonical file without CRLs: just the digest of the empty set.
    writeFileAs(path, "", 0, kBundleGroup, 0640);
    const auto empty = inspect(path);
    EXPECT_EQ(empty.err, "");
    EXPECT_EQ(empty.out, "\ncrl digest: " + ca_bundle::crlContentSha256({}) + "\n");
    EXPECT_EQ(empty.out, "\ncrl digest: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n");
}

TEST(CrlReport, CheckWarnsWithoutFailing)
{
    SKIP_UNLESS_ROOT();
    const TempDir dir;
    const Ca a {"crl-report-ca-a"};
    const Ca outsider {"crl-report-ca-outside"};
    const auto path = dir.path() / "crl.pem";
    const auto bundle = bundleOf({a.certificate.get()});
    const auto tagOf = [](const X509* ca)
    {
        return onelineOf(X509_get_subject_name(ca)) + " (keyid " + lowerHex(ca_bundle::keyIdOf(ca)) + ")";
    };

    // The issuer is in no certificate of the bundle.
    const auto foreign = pki::makeCrlOf(outsider.certificate.get(), outsider.key.get(), {"5"}, "3");
    writeFileAs(path, fileOf({foreign.get()}), 0, kBundleGroup, 0640);
    EXPECT_EQ(check(path, bundle),
              std::string {kCheckWarning} + "the issuer of the CRL of " + tagOf(outsider.certificate.get()) +
                  " is not in the CA bundle; remoted will not serve it\n");

    // A's DN and key id, another key's signature.
    const auto forger = pki::makeKey();
    const auto forged = pki::makeCrlOf(a.certificate.get(), forger.get(), {"5"}, "3");
    writeFileAs(path, fileOf({forged.get()}), 0, kBundleGroup, 0640);
    EXPECT_EQ(check(path, bundle),
              std::string {kCheckWarning} + "the signature of the CRL of " + tagOf(a.certificate.get()) +
                  " does not verify; remoted will not serve it\n");

    // Both in one file: one warning per CRL.
    writeFileAs(path, fileOf({forged.get(), foreign.get()}), 0, kBundleGroup, 0640);
    const std::string both = check(path, bundle);
    EXPECT_NE(both.find("the issuer of the CRL of " + tagOf(outsider.certificate.get())), std::string::npos) << both;
    EXPECT_NE(both.find("the signature of the CRL of " + tagOf(a.certificate.get())), std::string::npos) << both;
    EXPECT_EQ(std::count(both.begin(), both.end(), '\n'), 2) << both;

    // Served by remoted, refused by the merge: a negative serial, and the largest CRL number.
    const auto negative = pki::makeCrlOf(a.certificate.get(), a.key.get(), {"5", "-7"}, "3");
    writeFileAs(path, fileOf({negative.get()}), 0, kBundleGroup, 0640);
    EXPECT_EQ(check(path, bundle),
              std::string {kCheckWarning} + "the CRL of " + tagOf(a.certificate.get()) +
                  " lists a negative serial number; --from-master and import-crl will not merge it\n");
    const auto largest = pki::makeCrlOf(a.certificate.get(), a.key.get(), {"5"}, "9223372036854775807");
    writeFileAs(path, fileOf({largest.get()}), 0, kBundleGroup, 0640);
    EXPECT_EQ(check(path, bundle),
              std::string {kCheckWarning} + "the CRL of " + tagOf(a.certificate.get()) +
                  " has the largest CRL number there is; revoke could never write a later one; --from-master and "
                  "import-crl will not merge it\n");

    // Everything right: nothing at all, and an empty file is not a warning either.
    const auto good = pki::makeCrlOf(a.certificate.get(), a.key.get(), {"5"}, "3");
    writeFileAs(path, fileOf({good.get()}), 0, kBundleGroup, 0640);
    EXPECT_EQ(check(path, bundle), "");
    writeFileAs(path, "", 0, kBundleGroup, 0640);
    EXPECT_EQ(check(path, bundle), "");
}

TEST(CrlReport, UnusableFileIsAWarningInBoth)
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
        const TempDir dir;
        const Ca a {"crl-report-ca-a"};
        const auto path = dir.path() / "crl.pem";
        const auto crlOfA = pki::makeCrlOf(a.certificate.get(), a.key.get(), {"5"}, "3");
        const auto canonical = fileOf({crlOfA.get()});
        switch (shape)
        {
            case Shape::symlinkToCanonical:
            {
                const auto target = dir.path() / "real-crl.pem";
                writeFileAs(target, canonical, 0, kBundleGroup, 0640);
                std::filesystem::create_symlink(target, path);
                break;
            }
            case Shape::notCanonical: writeFileAs(path, canonical + "\n", 0, kBundleGroup, 0640); break;
            case Shape::notRoots: writeFileAs(path, canonical, kStranger, kBundleGroup, 0640); break;
            case Shape::tooLarge:
                writeFileAs(path, std::string(ca_bundle::kMaxCrlBytes + 1, 'A'), 0, kBundleGroup, 0640);
                break;
        }
        const std::string label = std::to_string(static_cast<int>(shape));

        const auto inspected = inspect(path);
        EXPECT_EQ(inspected.out, "") << label;
        EXPECT_TRUE(startsWith(inspected.err,
                               std::string {kInspectWarning} + path.string() + " cannot be read as a CRL file ("))
            << label << ": " << inspected.err;
        EXPECT_EQ(std::count(inspected.err.begin(), inspected.err.end(), '\n'), 1) << label << ": " << inspected.err;

        const std::string checked = check(path, bundleOf({a.certificate.get()}));
        EXPECT_TRUE(
            startsWith(checked, std::string {kCheckWarning} + path.string() + " cannot be read as a CRL file ("))
            << label << ": " << checked;
        EXPECT_EQ(std::count(checked.begin(), checked.end(), '\n'), 1) << label << ": " << checked;
    }

    // A FIFO at crl.pem: a warning naming it as not a regular file, without blocking on the open.
    {
        const TempDir dir;
        const Ca a {"crl-report-ca-a"};
        const auto path = dir.path() / "crl.pem";
        const FifoWithWatchdog fifo {path};

        const auto inspected = inspect(path);
        const std::string checked = check(path, bundleOf({a.certificate.get()}));

        EXPECT_FALSE(fifo.releasedAReader()) << "opening the FIFO blocked";
        EXPECT_EQ(inspected.out, "");
        EXPECT_TRUE(startsWith(inspected.err,
                               std::string {kInspectWarning} + path.string() + " cannot be read as a CRL file ("))
            << inspected.err;
        EXPECT_NE(inspected.err.find("not a regular file"), std::string::npos) << inspected.err;
        EXPECT_TRUE(
            startsWith(checked, std::string {kCheckWarning} + path.string() + " cannot be read as a CRL file ("))
            << checked;
        EXPECT_NE(checked.find("not a regular file"), std::string::npos) << checked;
    }
}
