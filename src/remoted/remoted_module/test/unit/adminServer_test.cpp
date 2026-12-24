/*
 * Wazuh remoted module (C++ worker bridge) - local admin socket unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// End-to-end tests of the module's LOCAL admin socket (queue/sockets/remote-admin-http.sock),
// brought up by RemotedModuleFacade::start() through the same C-ABI black-box route
// remotedModule_test.cpp takes, and driven over the UDS socket with remoted's own UDS client --
// the peer the shared uds_http_server is written against. What these tests pin: the fixed socket path and 0660 mode,
// the GET / liveness probe, the GET /metrics dump carrying the module's metric families, exact-match routing (404/405),
// the warn-and-continue policy on a failed admin bind (the module -- and remoted with it --
// must never die for its metrics), and the socket being unlinked by a clean stop() with the
// whole plane coming back on a restart cycle.

#include "downstream/asioUdsHttpClient.hpp"
#include "downstream/blockingCall.hpp"
#include "downstream/downstreamConfig.hpp"
#include "remoted_module.h"
#include "testLogRecorder.hpp" // the SHARED process-wide log sink (first-come; see the header)
#include "testTlsServer.hpp"   // generateTestCertificate + ScratchFileCleanup

#include "json.hpp"

#include <gtest/gtest.h>

#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

using remoted::downstream::DownstreamError;

namespace
{
    // Where the facade binds its admin server: FIXED and RELATIVE (remoted's cwd is the
    // installation directory; here it simply resolves against the test process's cwd). Spelled out
    // literally so a change of the facade's constant is a conscious test change too.
    constexpr auto kAdminSocketPath {"queue/sockets/remote-admin-http.sock"};

    // The module's own defaults for client.keys, authd.pass, enrollment_tokens.json and the CA
    // bundle are absolute, under the manager's fixed configuration directory, and the C ABI has no
    // field to move them. Tests that assert those files are ABSENT therefore only hold on a host
    // without an installed manager (every CI runner); on one with it they are skipped, rather than
    // reading -- or asserting against -- the host's real secrets.
    constexpr auto kManagerConfDir {"/etc/wazuh-manager"};

    bool hostHasManagerConfDir()
    {
        std::error_code ec;
        return std::filesystem::exists(kManagerConfDir, ec);
    }

    // Nothing here asserts on the port; it only has to be free when the module binds it.
    using remoted::test::findFreePort;

    /// Whether the public HTTPS listener answers its unauthenticated liveness endpoint. This keeps
    /// the test on the same TLS/HTTP contract production clients use, so shutdown does not race a
    /// deliberately incomplete TLS connection.
    bool publicLivenessProbeAnswers(std::uint16_t port)
    {
        const auto response = remoted::test::sendGetRequest(port, "/");
        return response.find(" 200 ") != std::string::npos && response.find(R"("status":"ok")") != std::string::npos;
    }
    /// remoted's own UDS client -- the peer uds_http_server is written against -- pointed at the admin
    /// socket, deadlines bounded so a broken server fails the test instead of hanging it.
    class AdminClient
    {
    public:
        AdminClient()
            : m_client(config(), "admin socket test")
        {
            m_client.start();
        }

        ~AdminClient()
        {
            m_client.stop();
        }

        AdminClient(const AdminClient&) = delete;
        AdminClient& operator=(const AdminClient&) = delete;

        remoted::downstream::BlockingResult get(const std::string& path)
        {
            return send(remoted::http::Method::Get, path, {}, {});
        }

        remoted::downstream::BlockingResult
        post(const std::string& path, const std::string& body, const std::string& contentType)
        {
            return send(remoted::http::Method::Post, path, body, contentType);
        }

    private:
        static remoted::downstream::DownstreamConfig config()
        {
            remoted::downstream::DownstreamConfig config;
            config.connectTimeoutMs = 5000;
            config.writeTimeoutMs = 5000;
            config.responseTimeoutMs = 5000;
            config.ioThreads = 1;
            return config;
        }

        remoted::downstream::BlockingResult send(remoted::http::Method method,
                                                 const std::string& path,
                                                 std::string_view body,
                                                 const std::string& contentType)
        {
            remoted::downstream::DownstreamRequest request;
            request.socketPath = kAdminSocketPath;
            request.method = method;
            request.path = path;
            request.contentType = contentType;
            request.body = body;
            // The three deadlines plus a margin, so the client's own answer always comes first.
            return remoted::downstream::sendBlocking(m_client, std::move(request), nullptr, std::chrono::seconds {16});
        }

        remoted::downstream::AsioUdsHttpClient m_client;
    };

    /// First value of a response header, "" when absent; the client hands the names over lower-cased.
    std::string header(const remoted::downstream::DownstreamResponse& response, const std::string& lowerName)
    {
        for (const auto& [name, value] : response.headers)
        {
            if (name == lowerName)
            {
                return value;
            }
        }
        return "";
    }
} // namespace

class AdminServerTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        // Isolate each test in a fresh, unique scratch directory instead of writing relative to
        // the test binary's ambient cwd: SetUp() below creates "queue/sockets" relative to cwd,
        // and if that cwd were ever a real install (e.g. ctest invoked from /var/wazuh-manager),
        // this would scrub a real socket.
        m_originalCwd = std::filesystem::current_path();
        m_scratchDir =
            std::filesystem::temp_directory_path() / ("admin_server_test_" + std::to_string(::getpid()) + "_" +
                                                      std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        std::filesystem::create_directories(m_scratchDir);
        std::filesystem::current_path(m_scratchDir);

        // The facade binds a fixed relative path and the library creates no parent directories
        // (RF-9), so the test provides the installed manager's queue/sockets/ layout under cwd.
        std::filesystem::create_directories("queue/sockets");
        std::error_code ec;
        std::filesystem::remove(kAdminSocketPath, ec);
        remoted::test::LogRecorder::clear();
    }

    void TearDown() override
    {
        // Ensure the module is stopped even if a test asserted early; scrub the socket path so
        // no test inherits another's leftovers.
        remoted_module_stop();
        std::error_code ec;
        std::filesystem::remove(kAdminSocketPath, ec);

        // Restore the original cwd before removing the scratch directory: ctest runs many test
        // binaries from a shared working directory, so a later test/binary must not inherit this
        // one's scratch cwd.
        std::filesystem::current_path(m_originalCwd, ec);
        std::filesystem::remove_all(m_scratchDir, ec);
    }

    /**
     * @brief Starts the module with a throwaway TLS identity.
     *
     * remoted_module_start() is synchronous through startAdminServer(), so when this returns
     * the admin socket is either bound or definitively skipped (warn-and-continue) -- no
     * polling needed.
     *
     * @param enrollUsePassword Mirrors authd's <use_password> (remoted_module_config_t's
     *        enroll_use_password): whether Password-mode enrollment (and, with it,
     *        PasswordKeySource) is constructed for this run. Defaults to false, matching every
     *        other test in this file that doesn't care about the enrollment password.
     * @param enrollmentEnabled Mirrors !authd's <disabled> (remoted_module_config_t's
     *        enrollment_enabled): whether enrollment itself is administratively enabled.
     *        Defaults to true so existing call sites that pass enrollUsePassword=true keep
     *        exercising Password-mode enrollment being active, as before this parameter existed.
     * @param serveOwnCertificateAsCa When true, a copy of the throwaway (self-signed) certificate
     *        is installed at caPath() and configured as remote.https.ca_certificate, so the CA
     *        bundle GET /tls describes has one certificate that signs the leaf and the test can
     *        rewrite that file. Otherwise the module's default path (/etc/wazuh-manager/certs/root-ca.pem)
     *        is left unconfigured and, on a host without an installed manager, never exists.
     * @return The public HTTPS port the module bound (0 when the fixture itself failed).
     */
    std::uint16_t
    startModule(bool enrollUsePassword = false, bool enrollmentEnabled = true, bool serveOwnCertificateAsCa = false)
    {
        // A second cycle regenerates the SAME pid-derived paths, so the previous cleanup must
        // run BEFORE the new files exist -- destroying it after would delete them again.
        m_certificateCleanup.reset();
        const auto certificate = remoted::test::generateTestCertificate("rmt_admin_utest");
        if (!certificate)
        {
            ADD_FAILURE() << "could not generate a throwaway TLS certificate";
            return 0;
        }
        m_certificateCleanup = std::make_unique<remoted::test::ScratchFileCleanup>(
            std::vector<std::string> {certificate->certPath, certificate->keyPath});

        remoted_module_config_t cfg {};
        cfg.port = findFreePort();
        EXPECT_NE(cfg.port, 0) << "could not obtain a free port to bind the module to";
        cfg.worker_node = false;
        cfg.enrollment_enabled = enrollmentEnabled;
        cfg.enroll_use_password = enrollUsePassword;
        std::snprintf(cfg.cluster_name, sizeof(cfg.cluster_name), "%s", "test-cluster");
        std::snprintf(cfg.certificate_path, sizeof(cfg.certificate_path), "%s", certificate->certPath.c_str());
        std::snprintf(cfg.private_key_path, sizeof(cfg.private_key_path), "%s", certificate->keyPath.c_str());
        if (serveOwnCertificateAsCa)
        {
            m_caPath = (m_scratchDir / "root-ca.pem").string();
            std::ifstream in {certificate->certPath, std::ios::binary};
            std::ofstream out {m_caPath, std::ios::binary | std::ios::trunc};
            out << in.rdbuf();
            std::snprintf(cfg.ca_certificate_path, sizeof(cfg.ca_certificate_path), "%s", m_caPath.c_str());
        }

        remoted_module_start(remoted::test::testLogCallback, &cfg);
        return static_cast<std::uint16_t>(cfg.port);
    }

    /// The CA bundle startModule(..., /*serveOwnCertificateAsCa=*/true) configured; empty otherwise.
    const std::string& caPath() const
    {
        return m_caPath;
    }

    /// Replaces the CA bundle atomically (sibling + rename), the way an operator must.
    void replaceCaBundle(const std::string& pem) const
    {
        const auto temporary = m_caPath + ".tmp";
        {
            std::ofstream out {temporary, std::ios::binary | std::ios::trunc};
            out << pem;
        }
        ASSERT_EQ(std::rename(temporary.c_str(), m_caPath.c_str()), 0);
    }

    static std::string contentsOf(const std::string& path)
    {
        std::ifstream in {path, std::ios::binary};
        return std::string {std::istreambuf_iterator<char> {in}, std::istreambuf_iterator<char> {}};
    }

    /// A client for the admin socket (see AdminClient).
    static std::unique_ptr<AdminClient> makeAdminClient()
    {
        return std::make_unique<AdminClient>();
    }

private:
    std::unique_ptr<remoted::test::ScratchFileCleanup> m_certificateCleanup;
    std::filesystem::path m_originalCwd;
    std::filesystem::path m_scratchDir;
    std::string m_caPath;
};

// GET / answers the liveness probe inline, and the socket itself carries the contract: the
// fixed relative path and the explicit 0660 mode (bind applies the umask; the library chmods).
TEST_F(AdminServerTest, GetRootAnswersTheLivenessProbe)
{
    startModule();

    struct stat socketStat {};
    ASSERT_EQ(::stat(kAdminSocketPath, &socketStat), 0) << "admin socket was not bound at the fixed path";
    EXPECT_TRUE(S_ISSOCK(socketStat.st_mode));
    EXPECT_EQ(socketStat.st_mode & 0777U, 0660U);

    const auto client = makeAdminClient();
    const auto response = client->get("/");
    ASSERT_EQ(response.error, DownstreamError::None) << "GET / failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200);
    EXPECT_NE(response.response.body.find(R"("status":"ok")"), std::string::npos) << response.response.body;
    EXPECT_NE(response.response.body.find(R"("module":"remoted_module")"), std::string::npos) << response.response.body;
    EXPECT_EQ(header(response.response, "content-type"), "application/json");
    // The injected identity of a NEW server with no prior wire contract.
    EXPECT_EQ(header(response.response, "server"), "wazuh-manager-remoted");

    // A default start must be warning-free: the facade sets reservedControlConnections to the
    // value the library's quarter-of-the-cap clamp would pick anyway (16 of 64), so the
    // "clamping to" WARNING must never fire on a default install. startModule() is synchronous
    // through startAdminServer(), so by now the warning would already be recorded.
    EXPECT_FALSE(remoted::test::LogRecorder::waitForMessageContaining("clamping to", std::chrono::milliseconds {200}))
        << "the admin server's default sizing must not trip the library's reservation clamp";
}

// GET /metrics dumps the module's whole registry: the E6a families (remoted.control.*,
// remoted.scanvd.*) exist from facade construction -- no traffic needed -- the admin
// server's own transport diagnostics ride along as remoted.admin.server.* pulls (U10), and the
// PUBLIC transport's backpressure state as remoted.server.budget.* / remoted.forwarder.deferred.*
// pulls, live-wired: the deferred capacity must read the actual configured cap, not a quiesced 0.
TEST_F(AdminServerTest, GetMetricsDumpsTheModuleFamilies)
{
    startModule();

    const auto client = makeAdminClient();
    const auto response = client->get("/metrics");
    ASSERT_EQ(response.error, DownstreamError::None) << "GET /metrics failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200);
    EXPECT_EQ(header(response.response, "content-type"), "application/json");
    EXPECT_NE(response.response.body.find(R"("name":"remoted")"), std::string::npos) << response.response.body;
    EXPECT_NE(response.response.body.find("remoted.control.startup"), std::string::npos) << response.response.body;
    EXPECT_NE(response.response.body.find("remoted.scanvd.requests.total"), std::string::npos)
        << response.response.body;
    EXPECT_NE(response.response.body.find("remoted.admin.server.sessions.live"), std::string::npos)
        << response.response.body;
    // The shed counters ride along with the levels.
    EXPECT_NE(response.response.body.find("remoted.admin.server.rejected.budget"), std::string::npos)
        << response.response.body;

    // One representative name per new family (their full member<->name pairings are pinned by
    // metrics_test.cpp and the per-component tests; this asserts they all reach ONE dump).
    for (const auto* name : {"remoted.server.budget.available.bytes",
                             "remoted.server.budget.inflight.bytes",
                             "remoted.server.budget.inflight.requests",
                             "remoted.server.budget.rejected.total",
                             "remoted.forwarder.deferred.inflight",
                             "remoted.forwarder.deferred.capacity",
                             "remoted.forwarder.deferred.rejected.total",
                             "remoted.auth.reject.invalid_signature",
                             "remoted.auth.reject.bad_token",
                             "remoted.auth.reject.identity_mismatch",
                             "remoted.auth.reject.address_not_allowed",
                             "remoted.auth.reject.enrollment_key_unavailable",
                             "remoted.http.enroll.responses.2xx",
                             "remoted.http.enroll.latency",
                             "remoted.enroll.accepted",
                             "remoted.enroll.authd.queue.capacity",
                             "remoted.enroll.authd.queue.rejected.total",
                             "remoted.auth.keystore.agents",
                             "remoted.auth.keystore.entries_skipped",
                             "remoted.http.stateless.responses.2xx",
                             "remoted.http.stateless.latency",
                             "remoted.http.stateful.responses.409",
                             "remoted.http.stats.responses.400",
                             "remoted.http.config.responses.503",
                             "remoted.forwarder.error.connect",
                             "remoted.forwarder.downstream_5xx",
                             "remoted.forwarder.route_mismatch",
                             "remoted.control.rejected",
                             "remoted.control.wdb.latency",
                             "remoted.control.registry.agents",
                             "remoted.download.started",
                             "remoted.download.bytes.total",
                             "remoted.control.no_row",
                             "remoted.download.no_row",
                             "remoted.control.registry.push.invalidated",
                             "remoted.control.registry.push.skipped",
                             "remoted.control.registry.push.rejected"})
    {
        EXPECT_NE(response.response.body.find(name), std::string::npos) << name;
    }
    // A publication only invalidates (only a wazuh-db read establishes a membership): no such outcome.
    EXPECT_EQ(response.response.body.find("remoted.control.registry.push.updated"), std::string::npos);

    // Live value, not a quiesced 0: the config left max_deferred_requests unset, so the limiter
    // runs at (and the pull must report) the module's default cap of 128. Scoped to the entry
    // itself (the dump is sorted by name, one compact object per metric) so a stray "256"
    // elsewhere in the body can't satisfy it.
    const auto capacityAt = response.response.body.find("remoted.forwarder.deferred.capacity");
    ASSERT_NE(capacityAt, std::string::npos);
    const auto capacityEntry = response.response.body.substr(capacityAt, 200);
    EXPECT_NE(capacityEntry.find("\"value\":128"), std::string::npos) << capacityEntry;
}

// Routing is exact-match: an unknown path is a 404, and a known path with the wrong verb is a
// 405 (naming the allowed one) rather than a 404 -- the distinction the library promises.
TEST_F(AdminServerTest, UnknownRouteAnswers404AndWrongVerb405)
{
    startModule();

    const auto client = makeAdminClient();
    const auto unknown = client->get("/stats");
    ASSERT_EQ(unknown.error, DownstreamError::None) << "GET /stats failed: " << toString(unknown.error);
    EXPECT_EQ(unknown.response.status, 404);

    const auto wrongVerb = client->post("/metrics", "", "application/json");
    ASSERT_EQ(wrongVerb.error, DownstreamError::None) << "POST /metrics failed: " << toString(wrongVerb.error);
    EXPECT_EQ(wrongVerb.response.status, 405);
    EXPECT_EQ(header(wrongVerb.response, "allow"), "GET");

    // /status is a GET-only route too, same 405-naming-the-allowed-verb contract as /metrics.
    const auto wrongVerbStatus = client->post("/status", "", "application/json");
    ASSERT_EQ(wrongVerbStatus.error, DownstreamError::None)
        << "POST /status failed: " << toString(wrongVerbStatus.error);
    EXPECT_EQ(wrongVerbStatus.response.status, 405);
    EXPECT_EQ(header(wrongVerbStatus.response, "allow"), "GET");

    // And /tls.
    const auto wrongVerbTls = client->post("/tls", "", "application/json");
    ASSERT_EQ(wrongVerbTls.error, DownstreamError::None) << "POST /tls failed: " << toString(wrongVerbTls.error);
    EXPECT_EQ(wrongVerbTls.response.status, 405);
    EXPECT_EQ(header(wrongVerbTls.response, "allow"), "GET");

    // The membership publication route is POST-only, the other way round.
    const auto wrongVerbGroups = client->get("/_internal/agents/groups");
    ASSERT_EQ(wrongVerbGroups.error, DownstreamError::None)
        << "GET /_internal/agents/groups failed: " << toString(wrongVerbGroups.error);
    EXPECT_EQ(wrongVerbGroups.response.status, 405);
    EXPECT_EQ(header(wrongVerbGroups.response, "allow"), "POST");
}

namespace
{
    /// One metric's value from the admin socket's GET /metrics dump ({"metrics":[{"name":...,
    /// "value":...}]}); 0 when absent. The facade is a process-lifetime singleton whose metrics
    /// manager is never reset (totals survive restart cycles on purpose), so the cases below
    /// assert DELTAS across their own requests, never absolute totals.
    double metricValue(AdminClient& client, const std::string& name)
    {
        const auto response = client.get("/metrics");
        if (response.error != DownstreamError::None || response.response.status != 200)
        {
            ADD_FAILURE() << "GET /metrics failed";
            return -1;
        }
        const auto document = nlohmann::json::parse(response.response.body, nullptr, false);
        if (document.is_object() && document.contains("metrics"))
        {
            for (const auto& metric : document.at("metrics"))
            {
                if (metric.value("name", "") == name && metric.contains("value"))
                {
                    return metric.at("value").get<double>();
                }
            }
        }
        return 0;
    }

    /// Sends only a request HEAD declaring `contentLength` body bytes, never the body, and returns
    /// the status the server answers (0 on a transport failure). The way to observe a 413 decided
    /// at headers-complete: a client that also wrote the body would race the server's close and
    /// take a SIGPIPE, which kills the test binary.
    int postHeadOnly(const std::string& target, std::size_t contentLength)
    {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0)
        {
            return 0;
        }
        sockaddr_un address {};
        address.sun_family = AF_UNIX;
        std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", kAdminSocketPath);
        int status = 0;
        if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0)
        {
            const std::string head = "POST " + target +
                                     " HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                                     "Content-Length: " +
                                     std::to_string(contentLength) + "\r\n\r\n";
            timeval timeout {5, 0};
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            if (::send(fd, head.data(), head.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(head.size()))
            {
                char buffer[256] {};
                const auto n = ::recv(fd, buffer, sizeof(buffer) - 1, 0);
                // "HTTP/1.1 413 ..." -- the status is the second token of the status line.
                if (n > 12 && std::string(buffer, 5) == "HTTP/")
                {
                    status = std::atoi(buffer + 9);
                }
            }
        }
        ::close(fd);
        return status;
    }
} // namespace

// POST /_internal/agents/groups is served over the socket: a freshly started module tracks no agent,
// so a publication is accepted and every agent in it skipped -- nothing is created -- and the dump
// counts them. The per-case contract (invalidations only, validation) is agentGroupsRoute_test.cpp's.
TEST_F(AdminServerTest, PostAgentGroupsSkipsAgentsThisNodeNeverSaw)
{
    startModule();

    const auto client = makeAdminClient();
    const auto skippedBefore = metricValue(*client, "remoted.control.registry.push.skipped");
    const auto response = client->post("/_internal/agents/groups", R"({"invalidate":[1,2]})", "application/json");
    ASSERT_EQ(response.error, DownstreamError::None)
        << "POST /_internal/agents/groups failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200) << response.response.body;
    const auto body = nlohmann::json::parse(response.response.body);
    EXPECT_FALSE(body.contains("updated")) << response.response.body;
    EXPECT_EQ(body.at("invalidated").get<int>(), 0);
    EXPECT_EQ(body.at("skipped").get<int>(), 2);

    EXPECT_EQ(metricValue(*client, "remoted.control.registry.push.skipped") - skippedBefore, 2.0);
    EXPECT_EQ(metricValue(*client, "remoted.control.registry.agents"), 0.0) << "a publication creates no entry";
}

TEST_F(AdminServerTest, PostAgentGroupsRejectsMalformedBodies)
{
    startModule();

    const auto client = makeAdminClient();
    const auto rejectedBefore = metricValue(*client, "remoted.control.registry.push.rejected");
    const auto response = client->post("/_internal/agents/groups", "not json", "application/json");
    ASSERT_EQ(response.error, DownstreamError::None)
        << "POST /_internal/agents/groups failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 400);
    EXPECT_EQ(nlohmann::json::parse(response.response.body).at("code").get<int>(), 400);

    EXPECT_EQ(metricValue(*client, "remoted.control.registry.push.rejected") - rejectedBefore, 1.0);
}

// The route's own body cap (256 KiB, above the Control class's 64 KiB) is the transport's to enforce:
// a larger declared body is a 413 before the handler runs, so the handler never counts it.
TEST_F(AdminServerTest, PostAgentGroupsOverTheBodyCapIs413)
{
    startModule();

    const auto client = makeAdminClient();
    const auto rejectedBefore = metricValue(*client, "remoted.control.registry.push.rejected");
    const auto skippedBefore = metricValue(*client, "remoted.control.registry.push.skipped");

    EXPECT_EQ(postHeadOnly("/_internal/agents/groups", 300U * 1024U), 413);

    // Under the cap but over the Control class default: accepted by the transport, parsed by the route.
    const std::string padded = R"({"invalidate":[1],"pad":")" + std::string(100U * 1024U, 'x') + R"("})";
    const auto accepted = client->post("/_internal/agents/groups", padded, "application/json");
    ASSERT_EQ(accepted.error, DownstreamError::None)
        << "POST /_internal/agents/groups failed: " << toString(accepted.error);
    EXPECT_EQ(accepted.response.status, 200) << accepted.response.body;

    EXPECT_EQ(metricValue(*client, "remoted.control.registry.push.rejected") - rejectedBefore, 0.0);
    EXPECT_EQ(metricValue(*client, "remoted.control.registry.push.skipped") - skippedBefore, 1.0);
}

TEST_F(AdminServerTest, GetTlsDescribesTheListenerAndTheCaBundle)
{
    startModule(/*enrollUsePassword=*/false, /*enrollmentEnabled=*/true, /*serveOwnCertificateAsCa=*/true);

    const auto client = makeAdminClient();
    const auto response = client->get("/tls");
    ASSERT_EQ(response.error, DownstreamError::None) << "GET /tls failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200);
    EXPECT_EQ(header(response.response, "content-type"), "application/json");

    const auto document = nlohmann::json::parse(response.response.body);
    const auto& listener = document.at("listener");
    EXPECT_EQ(listener.at("subject"), "CN=localhost");
    EXPECT_TRUE(listener.at("sans").is_array());
    EXPECT_EQ(listener.at("fingerprint").get<std::string>().rfind("x509-sha256:", 0), 0U);
    EXPECT_EQ(listener.at("fingerprint").get<std::string>().size(), 12U + 64U);
    EXPECT_FALSE(listener.at("path").get<std::string>().empty());
    // One clock for the whole document: evaluated now, loaded at (or before) now, expiring later.
    const auto now = document.at("evaluated_at_ts").get<std::int64_t>();
    EXPECT_LE(listener.at("loaded_at_ts").get<std::int64_t>(), now);
    EXPECT_EQ(listener.at("seconds_until_expiry").get<std::int64_t>(),
              listener.at("not_after_ts").get<std::int64_t>() - now);
    EXPECT_GT(listener.at("seconds_until_expiry").get<std::int64_t>(), 0);

    const auto& bundle = document.at("ca_bundle");
    EXPECT_EQ(bundle.at("path"), caPath());
    EXPECT_EQ(bundle.at("certificates_count"), 1);
    EXPECT_EQ(bundle.at("certificates_limit"), 6);
    EXPECT_EQ(bundle.at("serialized_bytes_limit"), 8191);
    EXPECT_GT(bundle.at("serialized_bytes").get<std::size_t>(), 0U);
    EXPECT_EQ(bundle.at("content_sha256").get<std::string>().size(), 64U);
    EXPECT_EQ(bundle.at("chain_valid"), true); // openssl req -x509 stamps CA:TRUE: its own valid anchor
    EXPECT_FALSE(bundle.contains("last_read_failure"));
    ASSERT_EQ(bundle.at("certificates").size(), 1U);
    EXPECT_EQ(bundle.at("certificates")[0].at("signs_active_leaf"), true);
    EXPECT_EQ(bundle.at("certificates")[0].at("fingerprint"), listener.at("fingerprint")); // self-signed
    EXPECT_EQ(response.response.body.find("\"warning\""), std::string::npos);
    EXPECT_EQ(response.response.body.find("\"critical\""), std::string::npos);
}

// The freshness contract, end to end: the CA half changes with the file between two requests --
// no restart, no monitor tick -- and a bundle that goes missing keeps its last good description
// with `last_read_failure` counting the failed reads; the leaf half never moves.
TEST_F(AdminServerTest, GetTlsFollowsTheCaBundleWithoutARestart)
{
    startModule(/*enrollUsePassword=*/false, /*enrollmentEnabled=*/true, /*serveOwnCertificateAsCa=*/true);
    const auto client = makeAdminClient();

    const auto first = nlohmann::json::parse(client->get("/tls").response.body);
    ASSERT_EQ(first.at("ca_bundle").at("certificates_count"), 1);

    // A second, unrelated CA appended to the bundle.
    const auto other = remoted::test::generateTestCertificate("rmt_admin_tls_other");
    ASSERT_TRUE(other.has_value());
    remoted::test::ScratchFileCleanup otherCleanup {{other->certPath, other->keyPath}};
    replaceCaBundle(contentsOf(caPath()) + contentsOf(other->certPath));

    const auto second = nlohmann::json::parse(client->get("/tls").response.body);
    ASSERT_EQ(second.at("ca_bundle").at("certificates_count"), 2);
    EXPECT_EQ(second.at("ca_bundle").at("certificates")[0].at("signs_active_leaf"), true);
    EXPECT_EQ(second.at("ca_bundle").at("certificates")[1].at("signs_active_leaf"), false);
    EXPECT_NE(second.at("ca_bundle").at("content_sha256"), first.at("ca_bundle").at("content_sha256"));
    EXPECT_EQ(second.at("listener").at("fingerprint"), first.at("listener").at("fingerprint"));
    EXPECT_EQ(second.at("listener").at("loaded_at_ts"), first.at("listener").at("loaded_at_ts"));

    // The bundle moved away (an operator mid-rotation): last good read, plus the cause, counted.
    ASSERT_EQ(std::rename(caPath().c_str(), (caPath() + ".away").c_str()), 0);
    const auto third = nlohmann::json::parse(client->get("/tls").response.body);
    EXPECT_EQ(third.at("ca_bundle").at("certificates_count"), 2);
    ASSERT_TRUE(third.at("ca_bundle").contains("last_read_failure"));
    EXPECT_EQ(third.at("ca_bundle").at("last_read_failure").at("consecutive"), 1);
    EXPECT_EQ(third.at("ca_bundle").at("last_read_failure").at("errno"), ENOENT);
    EXPECT_NE(third.at("ca_bundle").at("last_read_failure").at("cause").get<std::string>().find("cannot be opened"),
              std::string::npos);
    const auto fourth = nlohmann::json::parse(client->get("/tls").response.body);
    EXPECT_EQ(fourth.at("ca_bundle").at("last_read_failure").at("consecutive"), 2);

    // Restored: the failure is gone, the same bytes are a cache hit.
    ASSERT_EQ(std::rename((caPath() + ".away").c_str(), caPath().c_str()), 0);
    const auto fifth = nlohmann::json::parse(client->get("/tls").response.body);
    EXPECT_FALSE(fifth.at("ca_bundle").contains("last_read_failure"));
    EXPECT_EQ(fifth.at("ca_bundle").at("certificates_count"), 2);
}

// No readable bundle at all (the default path never existed here): the listener is still described,
// and the CA half says why it is empty instead of reading as "nothing to worry about".
TEST_F(AdminServerTest, GetTlsWithoutAReadableCaStillDescribesTheListener)
{
    if (hostHasManagerConfDir())
    {
        GTEST_SKIP() << "this host has a real " << kManagerConfDir << ", where the default CA bundle may exist";
    }
    startModule();

    const auto client = makeAdminClient();
    const auto response = client->get("/tls");
    ASSERT_EQ(response.error, DownstreamError::None) << "GET /tls failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200);

    const auto document = nlohmann::json::parse(response.response.body);
    EXPECT_TRUE(document.contains("listener"));
    const auto& bundle = document.at("ca_bundle");
    EXPECT_EQ(bundle.at("path"), "/etc/wazuh-manager/certs/root-ca.pem"); // the module default
    EXPECT_EQ(bundle.at("certificates_count"), 0);
    EXPECT_TRUE(bundle.at("chain_valid").is_null());
    ASSERT_TRUE(bundle.contains("last_read_failure"));
    EXPECT_EQ(bundle.at("last_read_failure").at("errno"), ENOENT);
}

// GET /status reports client.keys (informational, under "readable") and, when Password-mode
// enrollment is enabled, enrollment password readiness (the SOLE gate on top-level "ready"),
// read directly from Keystore/PasswordKeySource's resident state -- no I/O in the handler
// itself. Neither file exists at its fixed default path here, so keystore.readable is false with
// agents_loaded:0 (the empty-but-loaded case lastLoadOk() exists to get right is pinned by
// keystore_test.cpp's EmptyFileIsALoadedStateNotAFailedOne), the enrollment password is
// unavailable, and top-level "ready" must track the password alone.
TEST_F(AdminServerTest, GetStatusReportsKeystoreAndPasswordReadiness)
{
    if (hostHasManagerConfDir())
    {
        GTEST_SKIP() << "this host has a real " << kManagerConfDir << ", where client.keys/authd.pass may exist";
    }
    startModule(/*enrollUsePassword=*/true);

    const auto client = makeAdminClient();
    const auto response = client->get("/status");
    ASSERT_EQ(response.error, DownstreamError::None) << "GET /status failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200);
    EXPECT_EQ(header(response.response, "content-type"), "application/json");

    EXPECT_NE(response.response.body.find("\"ready\""), std::string::npos) << response.response.body;
    EXPECT_NE(response.response.body.find("\"keystore\""), std::string::npos) << response.response.body;
    EXPECT_NE(response.response.body.find("\"agents_loaded\""), std::string::npos) << response.response.body;
    // Password-mode enabled: the key is unreachable in this test (no real authd.pass on disk), so
    // enrollment_password.ready is false and top-level ready must be false too -- it is the sole
    // gate, never coupled to keystore.readable.
    EXPECT_NE(response.response.body.find(R"({"ready":false,"enrollment_password":{"ready":false})"), std::string::npos)
        << response.response.body;
    EXPECT_NE(response.response.body.find(R"("keystore":{"readable":false)"), std::string::npos)
        << response.response.body;
    EXPECT_NE(response.response.body.find(R"("agents_loaded":0)"), std::string::npos) << response.response.body;
}

// Scope decision: Password-mode disabled means `enrollment_password` is OMITTED entirely, not
// reported as a distinct not-applicable state.
TEST_F(AdminServerTest, GetStatusOmitsEnrollmentPasswordWhenPasswordModeDisabled)
{
    startModule(/*enrollUsePassword=*/false);

    const auto client = makeAdminClient();
    const auto response = client->get("/status");
    ASSERT_EQ(response.error, DownstreamError::None) << "GET /status failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200);
    EXPECT_EQ(response.response.body.find("enrollment_password"), std::string::npos) << response.response.body;
}

// Regression test: a healthy, supported config (enrollment administratively disabled, but
// <use_password> left at its installer default of "yes") must not construct a PasswordKeySource
// that waits forever for an authd.pass nothing will ever create -- "ready" must converge
// immediately, with `enrollment_password` omitted entirely, the same as the Password-mode-off
// case above.
TEST_F(AdminServerTest, GetStatusOmitsEnrollmentPasswordWhenEnrollmentDisabled)
{
    startModule(/*enrollUsePassword=*/true, /*enrollmentEnabled=*/false);

    const auto client = makeAdminClient();
    const auto response = client->get("/status");
    ASSERT_EQ(response.error, DownstreamError::None) << "GET /status failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200);
    EXPECT_NE(response.response.body.find(R"({"ready":true)"), std::string::npos) << response.response.body;
    EXPECT_EQ(response.response.body.find("enrollment_password"), std::string::npos) << response.response.body;
}

// Requirement #1's "no false negative" case: a failed client.keys load must never drag "ready"
// down when there is nothing to gate on (Password-mode disabled). "keystore" stays purely
// informational -- it reports the failure under "readable":false, but "ready" is true because
// enrollment_password is absent entirely.
TEST_F(AdminServerTest, GetStatusKeystoreFailureDoesNotAffectReadyWhenPasswordModeDisabled)
{
    // No client.keys at its fixed default path, so the module's initial Keystore load fails
    // (missing file -> Keystore::kReloadUnreadable -> lastLoadOk() == false).
    if (hostHasManagerConfDir())
    {
        GTEST_SKIP() << "this host has a real " << kManagerConfDir << ", where client.keys may exist";
    }
    startModule(/*enrollUsePassword=*/false);

    const auto client = makeAdminClient();
    const auto response = client->get("/status");
    ASSERT_EQ(response.error, DownstreamError::None) << "GET /status failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200);
    EXPECT_NE(response.response.body.find(R"({"ready":true,"keystore":{"readable":false)"), std::string::npos)
        << response.response.body;
    EXPECT_EQ(response.response.body.find("enrollment_password"), std::string::npos) << response.response.body;
    // Enrollment is enabled, so the token store replica reports too -- informational (an empty
    // replica is the normal state of a manager that minted no token), never folded into `ready`.
    EXPECT_NE(response.response.body.find(R"("enrollment_tokens":{"loaded":0,"last_reload_ok":true})"),
              std::string::npos)
        << response.response.body;
}

// The owner's policy on a failed admin bind: WARN and CONTINUE. A regular file squatting the
// fixed path makes the bind fail deterministically (the library refuses to unlink a non-socket:
// a typo'd path must not delete an operator's file), and the module -- public HTTPS listener
// included -- must come up regardless, with the squatter left untouched.
TEST_F(AdminServerTest, AdminBindFailureOnlyWarnsAndTheModuleKeepsServing)
{
    {
        std::ofstream squatter {kAdminSocketPath};
        squatter << "not a socket";
    }

    std::uint16_t port = 0;
    EXPECT_NO_THROW(port = startModule());

    EXPECT_TRUE(std::filesystem::is_regular_file(kAdminSocketPath));
    EXPECT_TRUE(publicLivenessProbeAnswers(port)) << "the public HTTPS listener must be unaffected";
    // The failure must be visible to the operator, as a WARN naming the admin server. (This
    // holds regardless of which suite installed the shared process-wide sink first: they all
    // pass the same testLogCallback -- see testLogRecorder.hpp.)
    EXPECT_TRUE(remoted::test::LogRecorder::waitForMessageContaining("remoted admin server failed to start"));

    // And the clean stop of a module whose admin plane never came up stays a clean stop.
    remoted_module_stop();
    EXPECT_TRUE(std::filesystem::is_regular_file(kAdminSocketPath));
}

// A clean stop() unlinks the socket (inode-guarded teardown) within the module's stop budget,
// and a restart cycle brings the whole admin plane back -- including the transport-diagnostics
// pulls, which are registered exactly once per process and must survive re-registration being
// skipped on the second start.
TEST_F(AdminServerTest, StopUnlinksTheSocketAndARestartBringsItBack)
{
    startModule();
    ASSERT_TRUE(std::filesystem::exists(kAdminSocketPath));

    remoted_module_stop();
    EXPECT_FALSE(std::filesystem::exists(kAdminSocketPath));

    startModule();
    const auto client = makeAdminClient();
    const auto response = client->get("/metrics");
    ASSERT_EQ(response.error, DownstreamError::None)
        << "GET /metrics after restart failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200);
    EXPECT_NE(response.response.body.find("remoted.admin.server.sessions.live"), std::string::npos)
        << response.response.body;
    // The public-transport pulls survive the once-per-process registration being skipped too,
    // and their weak targets were repointed at the SECOND server/limiter: capacity reads the
    // live default again, not the quiesced 0 of the stopped first instance.
    const auto capacityAt = response.response.body.find("remoted.forwarder.deferred.capacity");
    ASSERT_NE(capacityAt, std::string::npos) << response.response.body;
    const auto capacityEntry = response.response.body.substr(capacityAt, 200);
    EXPECT_NE(capacityEntry.find("\"value\":128"), std::string::npos) << capacityEntry;
}

// The GET /crl families reach the same dump as every other endpoint's: the WHY counters, the WHAT
// cells and the route's own rate-limit pulls. The CA bundle is configured in the fixture's scratch
// directory, so nothing under /etc/wazuh-manager is read.
TEST_F(AdminServerTest, GetMetricsListsTheCrlFamilies)
{
    const auto port =
        startModule(/*enrollUsePassword=*/false, /*enrollmentEnabled=*/true, /*serveOwnCertificateAsCa=*/true);
    ASSERT_NE(port, 0);
    ASSERT_FALSE(caPath().empty());

    // One real request with no crl.pem next to the bundle: a 404, counted in both families. The
    // registry outlives restarts, so the counts are deltas across this request.
    const auto client = makeAdminClient();
    const auto notFoundBefore = metricValue(*client, "remoted.crl.not_found");
    const auto otherBefore = metricValue(*client, "remoted.http.crl.responses.other");
    const auto crl = remoted::test::sendGetRequest(port, "/crl");
    ASSERT_NE(crl.find(" 404 "), std::string::npos) << crl;
    EXPECT_EQ(metricValue(*client, "remoted.crl.not_found") - notFoundBefore, 1.0);
    EXPECT_EQ(metricValue(*client, "remoted.http.crl.responses.other") - otherBefore, 1.0);

    const auto response = client->get("/metrics");
    ASSERT_EQ(response.error, DownstreamError::None) << "GET /metrics failed: " << toString(response.error);
    EXPECT_EQ(response.response.status, 200);
    for (const auto* name : {"remoted.crl.served",
                             "remoted.crl.not_found",
                             "remoted.crl.rate_limited",
                             "remoted.crl.invalid_dropped",
                             "remoted.http.crl.responses.2xx",
                             "remoted.crl.rate_limit.limit"})
    {
        EXPECT_NE(response.response.body.find(name), std::string::npos) << name;
    }
}

// A burst on GET /crl with remote.https.cacerts_rate_limit at 1 request/s ends in 429s, counted as
// remoted.crl.rate_limited in the same dump.
TEST_F(AdminServerTest, GetMetricsCountsCrlRateLimitRefusals)
{
    const auto certificate = remoted::test::generateTestCertificate("rmt_admin_crl_utest");
    ASSERT_TRUE(certificate.has_value()) << "could not generate a throwaway TLS certificate";
    remoted::test::ScratchFileCleanup cleanup {{certificate->certPath, certificate->keyPath}};

    // The bundle lives in the fixture's scratch directory (the cwd SetUp() moved into).
    const auto caPathHere = (std::filesystem::current_path() / "root-ca.pem").string();
    {
        std::ifstream in {certificate->certPath, std::ios::binary};
        std::ofstream out {caPathHere, std::ios::binary | std::ios::trunc};
        out << in.rdbuf();
    }

    remoted_module_config_t cfg {};
    cfg.port = findFreePort();
    ASSERT_NE(cfg.port, 0);
    cfg.worker_node = false;
    cfg.enrollment_enabled = true;
    cfg.rate_limit_set = 1;
    cfg.enroll_rate_limit = REMOTED_MODULE_RATE_LIMIT_UNSET;
    cfg.cacerts_rate_limit = 1;
    std::snprintf(cfg.cluster_name, sizeof(cfg.cluster_name), "%s", "test-cluster");
    std::snprintf(cfg.certificate_path, sizeof(cfg.certificate_path), "%s", certificate->certPath.c_str());
    std::snprintf(cfg.private_key_path, sizeof(cfg.private_key_path), "%s", certificate->keyPath.c_str());
    std::snprintf(cfg.ca_certificate_path, sizeof(cfg.ca_certificate_path), "%s", caPathHere.c_str());
    remoted_module_start(remoted::test::testLogCallback, &cfg);
    const auto port = static_cast<std::uint16_t>(cfg.port);

    const auto client = makeAdminClient();
    const auto rateLimitedBefore = metricValue(*client, "remoted.crl.rate_limited");
    const auto c429Before = metricValue(*client, "remoted.http.crl.responses.429");

    // The route's own bucket is sized by the configured value, not by the default.
    EXPECT_EQ(metricValue(*client, "remoted.crl.rate_limit.limit"), 1.0);

    int refused = 0;
    for (int request = 0; request < 50 && refused == 0; ++request)
    {
        if (remoted::test::sendGetRequest(port, "/crl").find(" 429 ") != std::string::npos)
        {
            ++refused;
        }
    }
    ASSERT_GE(refused, 1) << "GET /crl never answered 429 at 1 request/s";
    EXPECT_GE(metricValue(*client, "remoted.crl.rate_limited") - rateLimitedBefore, 1.0);
    EXPECT_GE(metricValue(*client, "remoted.http.crl.responses.429") - c429Before, 1.0);
}
