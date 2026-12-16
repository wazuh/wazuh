/*
 * Wazuh remoted module (C++ worker bridge) - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "remoted_module.h"
#include "testLogRecorder.hpp"
#include "testTlsServer.hpp"
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace
{
    // The process-wide log recorder lives in testLogRecorder.hpp, SHARED with every other test
    // file that starts the module through the C-ABI (adminServer_test.cpp): the module's log
    // sink is first-come for the lifetime of the process, so all such files must install the
    // same callback for anyone's log assertions to hold regardless of suite order.
    using remoted::test::g_logCalls;
    using remoted::test::LogRecorder;
    using remoted::test::testLogCallback;

    // A port the OS says is free, asked for right before the module binds it.
    //
    // This used to be hardcoded, which made every test in this file fail with
    // "bind: Address already in use" whenever anything else on the machine already held that
    // port -- a locally running manager, or another test binding the same number in a parallel
    // ctest run. Nothing here asserts on the port; it only has to be free.
    //
    // NOTE: cfg.port = 0 would NOT work. buildHttpServerConfig() reads a non-positive port as
    // "not configured" and substitutes the module's own default, so the module would go back to
    // binding a fixed, possibly-taken port.
    using remoted::test::findFreePort;

    remoted_module_config_t makeConfig()
    {
        remoted_module_config_t cfg {};
        cfg.port = findFreePort();
        EXPECT_NE(cfg.port, 0) << "could not obtain a free port to bind the module to";
        cfg.worker_node = false;
        std::snprintf(cfg.cluster_name, sizeof(cfg.cluster_name), "%s", "test-cluster");
        return cfg;
    }

    // remoted_module_start() brings up its HTTPS transport synchronously and fails fast (throws)
    // when the configured certificate/key is missing or unreadable -- see
    // RemotedModuleFacade::start(). The tests below that need a module which actually starts must
    // therefore hand it a real, readable self-signed certificate/key pair; the module default,
    // "/etc/wazuh-manager/certs/remoted.pem", is an installed manager's and never a test's.
    void writeSelfSignedTls(const std::string& certificatePath, const std::string& privateKeyPath)
    {
        using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
        using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
        using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

        for (const auto& path : {certificatePath, privateKeyPath})
        {
            const auto parent = std::filesystem::path(path).parent_path();
            if (!parent.empty())
            {
                std::filesystem::create_directories(parent);
            }
        }

        EvpPkeyPtr pkey {EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), &EVP_PKEY_free};
        if (!pkey)
        {
            throw std::runtime_error("Failed to generate test EC key");
        }

        X509Ptr certificate {X509_new(), &X509_free};
        if (!certificate)
        {
            throw std::runtime_error("Failed to allocate test X509 certificate");
        }

        X509_set_version(certificate.get(), 2); // X509v3
        ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 1);
        X509_gmtime_adj(X509_get_notBefore(certificate.get()), 0);
        X509_gmtime_adj(X509_get_notAfter(certificate.get()), 60L * 60L);

        X509_NAME* name = X509_get_subject_name(certificate.get());
        X509_NAME_add_entry_by_txt(
            name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("remoted-module-utest"), -1, -1, 0);
        X509_set_issuer_name(certificate.get(), name);
        X509_set_pubkey(certificate.get(), pkey.get());

        if (X509_sign(certificate.get(), pkey.get(), EVP_sha256()) == 0)
        {
            throw std::runtime_error("Failed to sign test certificate");
        }

        BioPtr certBio {BIO_new_file(certificatePath.c_str(), "w"), &BIO_free};
        if (!certBio || PEM_write_bio_X509(certBio.get(), certificate.get()) == 0)
        {
            throw std::runtime_error("Failed to write test certificate: " + certificatePath);
        }

        BioPtr keyBio {BIO_new_file(privateKeyPath.c_str(), "w"), &BIO_free};
        if (!keyBio || PEM_write_bio_PrivateKey(keyBio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) == 0)
        {
            throw std::runtime_error("Failed to write test private key: " + privateKeyPath);
        }
    }

    std::string makeTempPath(const char* prefix)
    {
        std::string pattern = std::string {"/tmp/"} + prefix + "-XXXXXX";
        const int fd = mkstemp(pattern.data());
        if (fd == -1)
        {
            throw std::runtime_error(std::string {"Failed to create temp file for "} + prefix);
        }
        close(fd);
        return pattern;
    }

    /// RAII throwaway TLS identity under /tmp, for tests that pass an explicit certificate_path/
    /// private_key_path and just need it to exist and be valid.
    class TempTlsFiles
    {
    public:
        TempTlsFiles()
            : m_certificatePath(makeTempPath("rmt-utest-cert"))
            , m_privateKeyPath(makeTempPath("rmt-utest-key"))
        {
            writeSelfSignedTls(m_certificatePath, m_privateKeyPath);
        }

        ~TempTlsFiles()
        {
            std::remove(m_certificatePath.c_str());
            std::remove(m_privateKeyPath.c_str());
        }

        TempTlsFiles(const TempTlsFiles&) = delete;
        TempTlsFiles& operator=(const TempTlsFiles&) = delete;

        const std::string& certificatePath() const
        {
            return m_certificatePath;
        }

        const std::string& privateKeyPath() const
        {
            return m_privateKeyPath;
        }

    private:
        std::string m_certificatePath;
        std::string m_privateKeyPath;
    };

    remoted_module_config_t makeConfig(const TempTlsFiles& tls)
    {
        auto cfg = makeConfig();
        std::snprintf(cfg.certificate_path, sizeof(cfg.certificate_path), "%s", tls.certificatePath().c_str());
        std::snprintf(cfg.private_key_path, sizeof(cfg.private_key_path), "%s", tls.privateKeyPath().c_str());
        return cfg;
    }

    // A "CA" that does NOT carry CA:TRUE, signing the leaf anyway -- same `openssl` CLI recipe as
    // testTlsServer.hpp's generateCaSignedCertificate(), except the CA gets an explicit
    // `basicConstraints=critical,CA:FALSE`. `openssl x509 -req -CA` does not itself check the
    // issuing certificate's own constraints, so this signs cleanly; what refuses it afterwards is
    // the publication/serving guard itself (issue #39319, C33: nothing chains to a certificate that
    // is not a CA) as well as chainValidates() (issue #39318).
    struct NonCaSignedCertificate
    {
        std::string caCertPath;
        std::string caKeyPath;
        std::string certPath;
        std::string keyPath;

        /// Every file to hand to remoted::test::ScratchFileCleanup.
        std::vector<std::string> files() const
        {
            return {caCertPath, caKeyPath, certPath, keyPath};
        }
    };

    std::optional<NonCaSignedCertificate> generateNonCaSignedCertificate(const std::string& prefix)
    {
        const auto base = "/tmp/" + prefix + "_" + std::to_string(::getpid());
        NonCaSignedCertificate pki;
        pki.caCertPath = base + "_ca.crt";
        pki.caKeyPath = base + "_ca.key";
        pki.certPath = base + ".crt";
        pki.keyPath = base + ".key";
        const auto csrPath = base + ".csr";
        const auto serialPath = base + "_ca.srl";

        const auto quiet = [](const std::string& command)
        {
            return std::system((command + " >/dev/null 2>&1").c_str()) == 0;
        };
        const bool ok = quiet("openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=" + prefix +
                              "-ca -addext \"basicConstraints=critical,CA:FALSE\" -keyout " + pki.caKeyPath + " -out " +
                              pki.caCertPath) &&
                        quiet("openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout " + pki.keyPath +
                              " -out " + csrPath) &&
                        quiet("openssl x509 -req -in " + csrPath + " -days 1 -CA " + pki.caCertPath + " -CAkey " +
                              pki.caKeyPath + " -CAcreateserial -CAserial " + serialPath + " -out " + pki.certPath);
        std::remove(csrPath.c_str());
        std::remove(serialPath.c_str());
        if (!ok)
        {
            return std::nullopt;
        }
        return pki;
    }

    // A proper self-signed CA:TRUE CA, and a leaf it signed whose extendedKeyUsage is clientAuth
    // ONLY (`-addext` on the CSR, carried over with `-copy_extensions copy`). The leaf CHAINS to
    // that CA -- `openssl verify -CAfile` says OK, and so does the guard, which sets no purpose --
    // while `openssl verify -purpose sslserver` fails with "unsupported certificate purpose", which
    // is what chainValidates() adds. The one fixture that keeps the "chains but is not a usable
    // SERVER certificate" WARN reachable now that the guard is a chain validation too (C33).
    std::optional<NonCaSignedCertificate> generateClientAuthOnlyCertificate(const std::string& prefix)
    {
        const auto base = "/tmp/" + prefix + "_" + std::to_string(::getpid());
        NonCaSignedCertificate pki;
        pki.caCertPath = base + "_ca.crt";
        pki.caKeyPath = base + "_ca.key";
        pki.certPath = base + ".crt";
        pki.keyPath = base + ".key";
        const auto csrPath = base + ".csr";
        const auto serialPath = base + "_ca.srl";

        const auto quiet = [](const std::string& command)
        {
            return std::system((command + " >/dev/null 2>&1").c_str()) == 0;
        };
        const bool ok =
            quiet("openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=" + prefix + "-ca -keyout " +
                  pki.caKeyPath + " -out " + pki.caCertPath) &&
            quiet("openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -addext "
                  "\"extendedKeyUsage=clientAuth\" -keyout " +
                  pki.keyPath + " -out " + csrPath) &&
            quiet("openssl x509 -req -in " + csrPath + " -days 1 -CA " + pki.caCertPath + " -CAkey " + pki.caKeyPath +
                  " -CAcreateserial -CAserial " + serialPath + " -copy_extensions copy -out " + pki.certPath);
        std::remove(csrPath.c_str());
        std::remove(serialPath.c_str());
        if (!ok)
        {
            return std::nullopt;
        }
        return pki;
    }
} // namespace

class RemotedModuleTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        g_logCalls.store(0, std::memory_order_relaxed);
        LogRecorder::clear();
    }

    void TearDown() override
    {
        // Ensure the module is stopped even if a test asserted early.
        remoted_module_stop();
    }
};

// start() must launch the worker and log, and stop() must return promptly (join succeeds).
TEST_F(RemotedModuleTest, StartAndStop)
{
    TempTlsFiles tls;
    const auto cfg = makeConfig(tls);
    remoted_module_start(testLogCallback, &cfg);
    remoted_module_stop();
    EXPECT_GT(g_logCalls.load(), 0);
}

// With global_prefix set through the C ABI, every public route moves under it: the health
// probe answers at /<prefix>/ and the bare / is gone (404). The transport/E2E suites pin the
// full behavior table; this is the black-box proof that the C-ABI field actually reaches it.
TEST_F(RemotedModuleTest, GlobalPrefixMovesEveryRoute)
{
    TempTlsFiles tls;
    auto cfg = makeConfig(tls);
    std::snprintf(cfg.global_prefix, sizeof(cfg.global_prefix), "/wazuh-manager/");
    remoted_module_start(testLogCallback, &cfg);

    const auto port = static_cast<std::uint16_t>(cfg.port);

    const auto prefixed = remoted::test::sendGetRequest(port, "/wazuh-manager/");
    EXPECT_NE(prefixed.find(" 200 "), std::string::npos) << prefixed;
    EXPECT_NE(prefixed.find("\"status\":\"ok\""), std::string::npos) << prefixed;

    const auto bare = remoted::test::sendGetRequest(port, "/");
    EXPECT_NE(bare.find(" 404 "), std::string::npos) << bare;

    remoted_module_stop();
}

// /enroll is served as an exact route: a path under it is not registered and answers 404, while
// /enroll itself still reaches its handler. The contrast keeps the 404 from passing on a listener
// that answers nothing at all.
TEST_F(RemotedModuleTest, EnrollSubpathsAreNotRoutes)
{
    TempTlsFiles tls;
    const auto cfg = makeConfig(tls);
    remoted_module_start(testLogCallback, &cfg);

    const auto port = static_cast<std::uint16_t>(cfg.port);
    const auto post = [port](const std::string& target)
    {
        return remoted::test::sendRawOverTls(
            port,
            "POST " + target +
                " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: "
                "application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
    };

    const auto enroll = post("/enroll");
    ASSERT_FALSE(enroll.empty());
    EXPECT_EQ(enroll.find(" 404 "), std::string::npos) << enroll;

    const auto subpath = post("/enroll/secret");
    EXPECT_NE(subpath.find(" 404 "), std::string::npos) << subpath;

    remoted_module_stop();
}

// stop() on a module that was never started must be a safe no-op.
TEST_F(RemotedModuleTest, StopWithoutStartIsSafe)
{
    remoted_module_stop();
    SUCCEED();
}

// A NULL configuration must fall back to defaults -- including the default certificate/key
// path -- without crashing.
TEST_F(RemotedModuleTest, StartWithNullConfig)
{
    // A null config means "use the module's own defaults": the default port, and the default
    // certificate under the fixed configuration directory, which a test cannot create. So start()
    // is expected to throw -- on the missing certificate, or, on a host with an installed manager,
    // possibly while binding a port already taken -- and that is tolerated, since it says nothing
    // about the null-config path under test. What must hold either way is that the callback was
    // reached: a null config is accepted and reported instead of crashing. stop() after a failed
    // start is a documented no-op (see MissingCertificateIsReportedAsAnErrorNamingTheFile below).
    // The default paths themselves are pinned by HttpServerConfigTest.
    try
    {
        remoted_module_start(testLogCallback, nullptr);
    }
    catch (const std::exception& e)
    {
        GTEST_LOG_(INFO) << "start() with the built-in defaults did not start: " << e.what();
    }

    remoted_module_stop();
    EXPECT_GT(g_logCalls.load(), 0);
}

// A second start() while running is ignored; a single stop() tears everything down.
TEST_F(RemotedModuleTest, DoubleStartIsIgnored)
{
    TempTlsFiles tls;
    const auto cfg = makeConfig(tls);
    remoted_module_start(testLogCallback, &cfg);
    remoted_module_start(testLogCallback, &cfg);
    remoted_module_stop();
    SUCCEED();
}

// End-to-end proof that a permanent misconfiguration fails fast and loudly: start() rethrows
// (RemotedModuleFacade::start() -- "a missing certificate is fatal to the module, and thus to
// remoted -- it must not start without it") but not before the failure reaches ossec.log naming
// the offending file. Before this work, a missing certificate produced only a generic "not
// started yet, will retry" WARN with an opaque OpenSSL string, repeated every 60 s forever and
// indistinguishable from a bad key, a port clash, or a fresh install that simply hadn't been
// provisioned yet.
TEST_F(RemotedModuleTest, MissingCertificateIsReportedAsAnErrorNamingTheFile)
{
    auto cfg = makeConfig();
    std::snprintf(cfg.certificate_path, sizeof(cfg.certificate_path), "%s", "/tmp/rmt-does-not-exist.crt");
    std::snprintf(cfg.private_key_path, sizeof(cfg.private_key_path), "%s", "/tmp/rmt-does-not-exist.key");

    EXPECT_THROW(remoted_module_start(testLogCallback, &cfg), std::exception);

    // The message must name the actual path, which is what makes it actionable.
    EXPECT_TRUE(LogRecorder::waitForMessageContaining("/tmp/rmt-does-not-exist.crt"))
        << "the startup failure did not name the missing certificate";

    // A failed start must not leave the module wedged: stop() stays a safe no-op...
    remoted_module_stop();

    // ...and a later start() with a valid certificate must still succeed.
    TempTlsFiles tls;
    const auto validCfg = makeConfig(tls);
    remoted_module_start(testLogCallback, &validCfg);
    EXPECT_GT(g_logCalls.load(), 0);
    remoted_module_stop();
}

// The wedge regression: start() used to set m_running BEFORE creating the worker thread, so a
// throwing std::thread constructor left the module claiming to run with nothing running -- and every
// later start() was refused with "already started". This pins the invariant from the reachable
// direction (a clean stop must leave the module startable again).
TEST_F(RemotedModuleTest, StartStopStartAgainWorks)
{
    TempTlsFiles tls;
    const auto cfg = makeConfig(tls);

    remoted_module_start(testLogCallback, &cfg);
    remoted_module_stop();

    LogRecorder::clear();
    remoted_module_start(testLogCallback, &cfg);

    // A second, healthy start must actually run -- not be refused as "already started".
    EXPECT_TRUE(LogRecorder::waitForMessageContaining("worker thread running"))
        << "the module refused to restart after a clean stop";

    remoted_module_stop();
}

// GET /cacerts, end to end through the real module (issue #39318): a read failure is a window,
// not a decision -- the last good bundle keeps being served, and the module names the cause in
// wazuh-manager.log. This is the only place that WARN is observable at all (testLogRecorder.hpp).
// The route's log throttles belong to the handler makeHandler() builds, so the module started here
// has fresh windows: the first degraded request emits the line, whatever ran before in this binary.
TEST_F(RemotedModuleTest, CacertsWarnsWhileServingTheLastGoodBundle)
{
    auto pki = remoted::test::generateCaSignedCertificate("rmt-cacerts-lastgood");
    ASSERT_TRUE(pki.has_value()) << "could not generate the throwaway CA-signed certificate";
    remoted::test::ScratchFileCleanup cleanup {pki->files()};

    auto cfg = makeConfig();
    std::snprintf(cfg.certificate_path, sizeof(cfg.certificate_path), "%s", pki->certPath.c_str());
    std::snprintf(cfg.private_key_path, sizeof(cfg.private_key_path), "%s", pki->keyPath.c_str());
    std::snprintf(cfg.ca_certificate_path, sizeof(cfg.ca_certificate_path), "%s", pki->caCertPath.c_str());

    remoted_module_start(testLogCallback, &cfg);
    const auto port = static_cast<std::uint16_t>(cfg.port);

    const auto first = remoted::test::sendGetRequest(port, "/cacerts");
    ASSERT_NE(first.find(" 200 "), std::string::npos) << first;
    const auto firstBody = remoted::test::splitResponse(first).second;

    // Move the CA file away: the file is read per request, so this is a window, not a decision --
    // the module must keep serving the last good bundle rather than 404 every agent that asks.
    const auto moved = pki->caCertPath + ".off";
    ASSERT_EQ(std::rename(pki->caCertPath.c_str(), moved.c_str()), 0);

    const auto degraded = remoted::test::sendGetRequest(port, "/cacerts");
    ASSERT_NE(degraded.find(" 200 "), std::string::npos) << degraded;
    EXPECT_EQ(remoted::test::splitResponse(degraded).second, firstBody);
    EXPECT_TRUE(LogRecorder::waitForMessageContaining("from the last good read of the configured CA certificate"))
        << "the module never warned while serving the last good CA bundle";

    ASSERT_EQ(std::rename(moved.c_str(), pki->caCertPath.c_str()), 0);
    remoted_module_stop();
}

TEST_F(RemotedModuleTest, CacertsNotFoundNamesTheReadCause)
{
    TempTlsFiles tls;
    auto cfg = makeConfig(tls);

    // A directory at the configured CA path: open(2) succeeds, read(2) refuses it with EISDIR --
    // the same case CaCertificateSource's own tests cover, observed here end to end. Logged
    // unconditionally at start (logCertificateStatus() is not throttled), so this assertion does
    // not race any sibling test's use of the shared cacertsEndpoint.cpp throttles.
    char dirTemplate[] = "/tmp/rmt-cacerts-dirXXXXXX";
    const std::string caDir = ::mkdtemp(dirTemplate);
    ASSERT_FALSE(caDir.empty());
    std::snprintf(cfg.ca_certificate_path, sizeof(cfg.ca_certificate_path), "%s", caDir.c_str());

    remoted_module_start(testLogCallback, &cfg);
    const auto port = static_cast<std::uint16_t>(cfg.port);

    const auto response = remoted::test::sendGetRequest(port, "/cacerts");
    ASSERT_NE(response.find(" 404 "), std::string::npos) << response;

    EXPECT_TRUE(LogRecorder::waitForMessageContaining("cannot be read (Is a directory)"))
        << "the module did not name the CA read failure cause";

    remoted_module_stop();
    ::rmdir(caDir.c_str());
}

// The chain verdict is information for the operator, never the 503 decision (issue #39318): a CA
// that signs the served leaf directly but is not itself a valid CA (no CA:TRUE) still lets
// GET /cacerts serve 200 -- and the module logs the WARN a verifying agent's otherwise-mysterious
// rejected handshake would need. RestinioHttpServer.cpp's logCertificateStatus() is what emits it.
TEST_F(RemotedModuleTest, CacertsRefusesACaWithoutCaTrueThatMerelySignsTheLeaf)
{
    // Before C33 this bundle was SERVED (200) with a WARN: the guard was a signature check, and the
    // "CA" signs the leaf. It is not an anchor any verifying agent could use, so the guard is a
    // chain validation now and the route refuses it -- 503, ca_mismatch, with the ERROR line naming
    // what is wrong. The behaviour change is deliberate and is the point of C33.
    auto pki = generateNonCaSignedCertificate("rmt-cacerts-nonca");
    ASSERT_TRUE(pki.has_value()) << "could not generate the throwaway non-CA-signed certificate";
    remoted::test::ScratchFileCleanup cleanup {pki->files()};

    auto cfg = makeConfig();
    std::snprintf(cfg.certificate_path, sizeof(cfg.certificate_path), "%s", pki->certPath.c_str());
    std::snprintf(cfg.private_key_path, sizeof(cfg.private_key_path), "%s", pki->keyPath.c_str());
    std::snprintf(cfg.ca_certificate_path, sizeof(cfg.ca_certificate_path), "%s", pki->caCertPath.c_str());

    LogRecorder::clear();
    remoted_module_start(testLogCallback, &cfg);
    const auto port = static_cast<std::uint16_t>(cfg.port);

    const auto response = remoted::test::sendGetRequest(port, "/cacerts");
    ASSERT_NE(response.find(" 503 "), std::string::npos) << response;
    EXPECT_NE(response.find("ca_mismatch"), std::string::npos) << response;

    EXPECT_TRUE(LogRecorder::waitForMessageContaining("does not chain to the configured CA"))
        << "the module never said the served certificate does not chain to the configured CA";

    remoted_module_stop();
}

TEST_F(RemotedModuleTest, CacertsWarnsWhenTheChainDoesNotValidate)
{
    // The other side of that coin, and the one case where the two verdicts still disagree in this
    // direction: the leaf CHAINS to the configured CA (so the bundle is served) and yet validating
    // it as a SERVER certificate fails, because its extendedKeyUsage is clientAuth only. An agent
    // that pins this CA will still reject the handshake, so the WARN has to be said -- it is
    // information, never a refusal (issue #39318).
    auto pki = generateClientAuthOnlyCertificate("rmt-cacerts-clientauth");
    ASSERT_TRUE(pki.has_value()) << "could not generate the throwaway clientAuth-only certificate";
    remoted::test::ScratchFileCleanup cleanup {pki->files()};

    auto cfg = makeConfig();
    std::snprintf(cfg.certificate_path, sizeof(cfg.certificate_path), "%s", pki->certPath.c_str());
    std::snprintf(cfg.private_key_path, sizeof(cfg.private_key_path), "%s", pki->keyPath.c_str());
    std::snprintf(cfg.ca_certificate_path, sizeof(cfg.ca_certificate_path), "%s", pki->caCertPath.c_str());

    LogRecorder::clear();
    remoted_module_start(testLogCallback, &cfg);
    const auto port = static_cast<std::uint16_t>(cfg.port);

    const auto response = remoted::test::sendGetRequest(port, "/cacerts");
    ASSERT_NE(response.find(" 200 "), std::string::npos) << response;

    EXPECT_TRUE(LogRecorder::waitForMessageContaining("validating it as a SERVER certificate fails"))
        << "the module never warned that the served certificate chains but is not a server certificate";

    remoted_module_stop();
}

// remoted_module_validate_tls(): what remoted's `-t` loads of the HTTPS listener's TLS material,
// through the same helpers the start uses. Nothing is bound and no log line is written: the reason
// comes back in the caller's buffer.
TEST(RemotedModuleValidateTls, AcceptsAValidPairWithoutVerification)
{
    TempTlsFiles tls;
    auto cfg = makeConfig(tls);

    char error[512] = {0};
    EXPECT_EQ(remoted_module_validate_tls(&cfg, error, sizeof(error)), 0) << error;
}

TEST(RemotedModuleValidateTls, AcceptsACertificateAsTheClientCa)
{
    TempTlsFiles tls;
    auto cfg = makeConfig(tls);
    cfg.verification_mode = REMOTED_MODULE_HTTPS_VERIFY_CERTIFICATE;
    std::snprintf(cfg.ca_path, sizeof(cfg.ca_path), "%s", tls.certificatePath().c_str());

    char error[512] = {0};
    EXPECT_EQ(remoted_module_validate_tls(&cfg, error, sizeof(error)), 0) << error;
}

TEST(RemotedModuleValidateTls, RefusesAPrivateKeyAsTheClientCa)
{
    TempTlsFiles tls;
    auto cfg = makeConfig(tls);
    cfg.verification_mode = REMOTED_MODULE_HTTPS_VERIFY_FULL;
    std::snprintf(cfg.ca_path, sizeof(cfg.ca_path), "%s", tls.privateKeyPath().c_str());

    char error[512] = {0};
    EXPECT_EQ(remoted_module_validate_tls(&cfg, error, sizeof(error)), -1);
    EXPECT_NE(std::string {error}.find(tls.privateKeyPath()), std::string::npos) << error;
}

TEST(RemotedModuleValidateTls, IgnoresTheClientCaWhenVerificationIsOff)
{
    // The start loads the CA only in the certificate and full modes, so the test run must not
    // refuse a file the start would never open.
    TempTlsFiles tls;
    auto cfg = makeConfig(tls);
    cfg.verification_mode = REMOTED_MODULE_HTTPS_VERIFY_NONE;
    std::snprintf(cfg.ca_path, sizeof(cfg.ca_path), "%s", tls.privateKeyPath().c_str());

    char error[512] = {0};
    EXPECT_EQ(remoted_module_validate_tls(&cfg, error, sizeof(error)), 0) << error;
}

TEST(RemotedModuleValidateTls, RefusesATextFileAsTheCertificate)
{
    TempTlsFiles tls;
    const auto text = makeTempPath("rmt-utest-text");
    {
        std::ofstream out {text};
        out << "not a certificate\n";
    }
    auto cfg = makeConfig(tls);
    std::snprintf(cfg.certificate_path, sizeof(cfg.certificate_path), "%s", text.c_str());

    char error[512] = {0};
    EXPECT_EQ(remoted_module_validate_tls(&cfg, error, sizeof(error)), -1);
    // The file, not only the OpenSSL call that refused it
    EXPECT_NE(std::string {error}.find(text), std::string::npos) << error;

    std::remove(text.c_str());
}

TEST(RemotedModuleValidateTls, RefusesATextFileAsThePrivateKeyNamingIt)
{
    TempTlsFiles tls;
    const auto text = makeTempPath("rmt-utest-text-key");
    {
        std::ofstream out {text};
        out << "not a private key\n";
    }
    auto cfg = makeConfig(tls);
    std::snprintf(cfg.private_key_path, sizeof(cfg.private_key_path), "%s", text.c_str());

    char error[512] = {0};
    EXPECT_EQ(remoted_module_validate_tls(&cfg, error, sizeof(error)), -1);
    EXPECT_NE(std::string {error}.find(text), std::string::npos) << error;

    std::remove(text.c_str());
}

TEST(RemotedModuleValidateTls, RefusesAMissingKeyNamingIt)
{
    TempTlsFiles tls;
    auto cfg = makeConfig(tls);
    std::snprintf(cfg.private_key_path, sizeof(cfg.private_key_path), "%s", "/nonexistent/remoted-key.pem");

    char error[512] = {0};
    EXPECT_EQ(remoted_module_validate_tls(&cfg, error, sizeof(error)), -1);
    EXPECT_NE(std::string {error}.find("/nonexistent/remoted-key.pem"), std::string::npos) << error;
}

// -----------------------------------------------------------------------------
// GET /crl through the real module: the facade registers the route, the source's warnings reach
// the module's log, and the route has its own bucket sized like /cacerts'. Every case configures
// ca_certificate_path in a throwaway directory, so crl.pem is that directory's and nothing under
// /etc/wazuh-manager is ever read or written.
// -----------------------------------------------------------------------------

#include "ca_bundle/ca_bundle.hpp"
#include "testCrls.hpp"

namespace
{
    /// A CA that signs the listener's leaf, written with the leaf and its key into a throwaway
    /// directory, plus the module configuration that points at them.
    struct CrlModulePki
    {
        remoted::test::crls::TempDir dir {"rmt-utest-crl"};
        remoted::test::crls::TestCa ca {remoted::test::crls::makeTestCa("rmt-utest-crl-ca", "\x31-key-ca")};
        std::string bundlePath {dir.file("root-ca.pem")};
        std::string crlPath {dir.file("crl.pem")};
        std::string certificatePath {dir.file("leaf.pem")};
        std::string keyPath {dir.file("leaf-key.pem")};

        CrlModulePki()
        {
            const auto leafKey = remoted::test::makeTestKey();
            const auto leaf = remoted::test::makeCertificate(
                "rmt-utest-crl-leaf", -60, 3600, leafKey.get(), ca.key.get(), ca.certificate.get(), "IP:127.0.0.1");
            remoted::test::writePemFile(certificatePath, {leaf.get()});
            if (!remoted::test::writePemKey(keyPath, leafKey.get()))
            {
                throw std::runtime_error("Failed to write the test listener key");
            }
            remoted::test::crls::replaceFile(bundlePath, remoted::test::crls::bundleOf({ca.certificate.get()}));
        }

        remoted_module_config_t config() const
        {
            auto cfg = makeConfig();
            std::snprintf(cfg.certificate_path, sizeof(cfg.certificate_path), "%s", certificatePath.c_str());
            std::snprintf(cfg.private_key_path, sizeof(cfg.private_key_path), "%s", keyPath.c_str());
            std::snprintf(cfg.ca_certificate_path, sizeof(cfg.ca_certificate_path), "%s", bundlePath.c_str());
            return cfg;
        }
    };

    int crlStatusOf(const std::string& raw)
    {
        const auto space = raw.find(' ');
        return space == std::string::npos ? -1 : std::atoi(raw.c_str() + space + 1);
    }
} // namespace

TEST_F(RemotedModuleTest, CrlRouteIsRegisteredByTheFacade)
{
    CrlModulePki pki;
    const auto cfg = pki.config();
    remoted_module_start(testLogCallback, &cfg);
    const auto port = static_cast<std::uint16_t>(cfg.port);

    const auto cacertsBefore = remoted::test::sendGetRequest(port, "/cacerts");
    ASSERT_EQ(crlStatusOf(cacertsBefore), 200) << cacertsBefore;

    const auto missing = remoted::test::sendGetRequest(port, "/crl");
    EXPECT_EQ(crlStatusOf(missing), 404) << missing;
    EXPECT_EQ(remoted::test::splitResponse(missing).first.find("Wazuh-CRL-Digest"), std::string::npos) << missing;

    // The file appears: the registered route serves it on the next request, no restart.
    const auto crl = remoted::test::crls::makeCrlOf(pki.ca);
    remoted::test::crls::writeCrlFile(pki.crlPath, remoted::test::crls::setOf({&crl}));
    const auto present = remoted::test::sendGetRequest(port, "/crl");
    ASSERT_EQ(crlStatusOf(present), 200) << present;
    const auto [head, body] = remoted::test::splitResponse(present);
    EXPECT_EQ(body, remoted::test::crls::canonicalOf(remoted::test::crls::setOf({&crl})));
    EXPECT_NE(head.find("Wazuh-CRL-Digest: " + remoted::test::crls::recomputedDigestOfPem(body)), std::string::npos)
        << head;

    const auto cacertsAfter = remoted::test::sendGetRequest(port, "/cacerts");
    ASSERT_EQ(crlStatusOf(cacertsAfter), 200) << cacertsAfter;
    EXPECT_EQ(remoted::test::splitResponse(cacertsAfter).second, remoted::test::splitResponse(cacertsBefore).second);

    remoted_module_stop();
}

TEST_F(RemotedModuleTest, CrlWarnsAboutADroppedCrl)
{
    CrlModulePki pki;
    const auto foreign = remoted::test::crls::makeTestCa("rmt-utest-crl-foreign", "\x32-key-foreign");
    const auto crl = remoted::test::crls::makeCrlOf(foreign);
    remoted::test::crls::writeCrlFile(pki.crlPath, remoted::test::crls::setOf({&crl}));

    const auto cfg = pki.config();
    remoted_module_start(testLogCallback, &cfg);
    const auto port = static_cast<std::uint16_t>(cfg.port);

    const auto response = remoted::test::sendGetRequest(port, "/crl");
    EXPECT_EQ(crlStatusOf(response), 404) << response;
    EXPECT_TRUE(LogRecorder::waitForMessageContaining("1 CRL(s) of crl.pem are not being served"))
        << "the module did not warn about the CRL no bundle certificate signed";

    remoted_module_stop();
}

TEST_F(RemotedModuleTest, CrlWarnsAboutANonCanonicalFile)
{
    CrlModulePki pki;
    const auto crl = remoted::test::crls::makeCrlOf(pki.ca);
    remoted::test::crls::replaceFile(pki.crlPath,
                                     remoted::test::crls::nonCanonicalOf(remoted::test::crls::setOf({&crl})));

    const auto cfg = pki.config();
    remoted_module_start(testLogCallback, &cfg);
    const auto port = static_cast<std::uint16_t>(cfg.port);

    const auto response = remoted::test::sendGetRequest(port, "/crl");
    EXPECT_EQ(crlStatusOf(response), 404) << response;
    EXPECT_TRUE(LogRecorder::waitForMessageContaining("no CRL is served: crl.pem is not a canonical CRL file"))
        << "the module did not warn about a crl.pem it cannot read as canonical";

    remoted_module_stop();
}

TEST_F(RemotedModuleTest, CrlHasItsOwnBucketSizedByCacertsRateLimit)
{
    CrlModulePki pki;
    const auto crl = remoted::test::crls::makeCrlOf(pki.ca);
    remoted::test::crls::writeCrlFile(pki.crlPath, remoted::test::crls::setOf({&crl}));

    auto cfg = pki.config();
    cfg.rate_limit_set = 1;
    cfg.enroll_rate_limit = REMOTED_MODULE_RATE_LIMIT_UNSET;
    cfg.cacerts_rate_limit = 1;
    remoted_module_start(testLogCallback, &cfg);
    const auto port = static_cast<std::uint16_t>(cfg.port);

    // Spend /cacerts' whole bucket.
    bool cacertsExhausted = false;
    for (int request = 0; request < 50 && !cacertsExhausted; ++request)
    {
        cacertsExhausted = crlStatusOf(remoted::test::sendGetRequest(port, "/cacerts")) == 429;
    }
    ASSERT_TRUE(cacertsExhausted) << "GET /cacerts never answered 429 at 1 request/s";

    // /crl does not share it...
    const auto first = remoted::test::sendGetRequest(port, "/crl");
    EXPECT_NE(crlStatusOf(first), 429) << first;
    EXPECT_EQ(crlStatusOf(first), 200) << first;

    // ...and has one of its own, of the same size.
    std::string refused;
    for (int request = 0; request < 50; ++request)
    {
        const auto response = remoted::test::sendGetRequest(port, "/crl");
        if (crlStatusOf(response) == 429)
        {
            refused = response;
            break;
        }
    }
    ASSERT_EQ(crlStatusOf(refused), 429) << "GET /crl never answered 429 at 1 request/s";
    const auto [head, body] = remoted::test::splitResponse(refused);
    EXPECT_NE(head.find("Retry-After: "), std::string::npos) << head;
    EXPECT_EQ(body, R"({"error":"rate_limited"})");

    remoted_module_stop();
}
