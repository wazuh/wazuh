/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_TEST_FACADE_WIRE_FIXTURE_HPP
#define _REMOTED_TEST_FACADE_WIRE_FIXTURE_HPP

// The real facade on the wire: the module started through its C ABI (remoted_module_start), with the
// listener the facade itself builds, so a sub-row of the matrix can run against it with the same
// reader as against the harness. Nothing is injected: the facade takes no collaborator, so it is
// configured, started and read from outside only.
//
// The facade resolves some paths relative to the working directory (authd's socket,
// queue/sockets/auth.sock; the CA publication record, var/run/remoted-ca-bundle/record.json; the admin
// socket and the services' sockets under queue/sockets/). An instance therefore moves the process into
// a fresh temporary directory for its whole life, and refuses to start if authd's socket exists
// there: from the home of a running manager, an enrollment would otherwise reach the real authd. Per
// instance, authd's socket then stays absent, or a scripted authd (FakeAuthdServer) is bound at
// queue/sockets/auth.sock inside that directory before the module starts. The working directory is
// restored when the instance stops.
//
// Its fixed configuration: the shared PKI's certificate, key and CA; open enrollment (enabled or not,
// per instance); request content coding on; manager version 5.0.0; auth_max_body_size 1 MiB. The rest
// is what /enroll's sub-rows fix in the harness (EnrollSettings), and GET /cacerts serves the CA
// fixture "published" (the shared PKI's CA with a publication block). An instance may adjust that
// configuration further with a sub-row's own configure step (the /cacerts rate of C3's burst). The facade still reads
// the host's client.keys and, with enrollment enabled, its enrollment token store (fixed absolute paths it takes no
// override for): read-only, and no sub-row run here carries a credential that would consult them.
//
// Only one instance may exist at a time: the module is a process-wide singleton.

#include "fakeAuthdServer.hpp"
#include "remoted_module.h"
#include "testLogRecorder.hpp"
#include "wireCases.hpp"

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace remoted::test::wire
{
    /// Adjusts the facade's fixed configuration before the module starts.
    using FacadeAdjust = std::function<void(remoted_module_config_t&)>;

    /// What a facade instance finds at authd's socket, queue/sockets/auth.sock in its own directory.
    enum class FacadeAuthd
    {
        Absent, ///< Nothing: the socket does not exist.
        Fake,   ///< A FakeAuthdServer bound there before the module starts.
    };

    /// The facade's configuration for an instance on @p port, with @p adjust applied last (before the port).
    inline remoted_module_config_t
    facadeConfig(bool enrollmentEnabled, std::uint16_t port, const FacadeAdjust& adjust = {})
    {
        auto config = baseModuleConfig();
        auto settings = enrollment::openMode();
        settings.enabled = enrollmentEnabled;
        settings.authMaxBody = static_cast<long long>(cases::MiB);
        enrollment::applySettings(settings, config);
        const auto ca = enrollment::CaFixtures::instance().pathOf("published");
        std::snprintf(config.ca_certificate_path, sizeof(config.ca_certificate_path), "%s", ca.c_str());
        if (adjust)
        {
            adjust(config);
        }
        config.port = port;
        config.worker_node = false;
        return config;
    }

    /**
     * @brief One started facade, in a temporary working directory of its own; stop() (or the
     *        destructor) stops the module and restores the working directory. An instance that did
     *        not start (error() not empty) has already been stopped.
     */
    class FacadeInstance
    {
    public:
        /// Never throws: a step that throws is recorded in error(), and what the earlier steps did (the
        /// working directory, the singleton's ownership, the directory, the scripted authd) is undone
        /// by stop() before the constructor returns.
        explicit FacadeInstance(bool enrollmentEnabled,
                                const FacadeAdjust& adjust = {},
                                FacadeAuthd authd = FacadeAuthd::Absent)
        {
            try
            {
                start(enrollmentEnabled, adjust, authd);
            }
            catch (const std::exception& e)
            {
                m_error = std::string("the facade could not be set up: ") + e.what();
            }
            catch (...)
            {
                m_error = "the facade could not be set up: unknown exception";
            }
            if (!m_error.empty() && !stop())
            {
                m_error += " (and the previous working directory could not be restored)";
            }
        }

        FacadeInstance(const FacadeInstance&) = delete;
        FacadeInstance& operator=(const FacadeInstance&) = delete;

        ~FacadeInstance()
        {
            stop();
        }

    private:
        /// The constructor's steps, in order; a step that fails sets m_error and returns.
        void start(bool enrollmentEnabled, const FacadeAdjust& adjust, FacadeAuthd authd)
        {
            if (active().exchange(true))
            {
                m_error = "another facade instance is running (the module is a singleton)";
                return;
            }
            m_owner = true;
            std::error_code ec;
            m_previousDirectory = std::filesystem::current_path(ec);
            if (ec)
            {
                m_error = "cannot read the working directory: " + ec.message();
                return;
            }
            char pattern[] = "/tmp/rmt_wire_facade_XXXXXX";
            const char* created = ::mkdtemp(pattern);
            if (created == nullptr)
            {
                m_error = "cannot create the facade's directory";
                return;
            }
            m_directory = created;
            // The precondition: no authd socket where the facade will look for it.
            if (std::filesystem::exists(std::filesystem::path(m_directory) / "queue/sockets/auth.sock", ec))
            {
                m_error = "precondition: " + m_directory + "/queue/sockets/auth.sock exists";
                return;
            }
            std::filesystem::current_path(m_directory, ec);
            if (ec)
            {
                m_error = "cannot enter " + m_directory + ": " + ec.message();
                return;
            }
            m_moved = true;
            if (std::filesystem::exists("queue/sockets/auth.sock", ec))
            {
                m_error = "precondition: queue/sockets/auth.sock exists in the working directory";
                return;
            }
            m_authdSocketAbsent = true;
            if (authd == FacadeAuthd::Fake)
            {
                const auto socket = std::filesystem::path(m_directory) / "queue/sockets/auth.sock";
                std::filesystem::create_directories(socket.parent_path(), ec);
                if (ec)
                {
                    m_error = "cannot create " + socket.parent_path().string() + ": " + ec.message();
                    return;
                }
                m_authd = std::make_unique<remoted::test::FakeAuthdServer>(socket.string());
                if (!std::filesystem::exists("queue/sockets/auth.sock", ec))
                {
                    m_error = "the scripted authd is not at queue/sockets/auth.sock in the working directory";
                    return;
                }
            }

            std::string lastError = "no free port";
            for (int attempt = 0; attempt < 5; ++attempt)
            {
                const auto port = remoted::test::findFreePort();
                if (port == 0)
                {
                    continue;
                }
                m_config = facadeConfig(enrollmentEnabled, port, adjust);
                try
                {
                    remoted_module_start(remoted::test::testLogCallback, &m_config);
                    m_port = port;
                    m_started = true;
                    return;
                }
                catch (const std::exception& e)
                {
                    lastError = e.what();
                    remoted_module_stop();
                }
            }
            m_error = "the facade did not start: " + lastError;
        }

    public:
        /// Empty once started; otherwise why it did not.
        const std::string& error() const
        {
            return m_error;
        }

        std::uint16_t port() const
        {
            return m_port;
        }

        const remoted_module_config_t& config() const
        {
            return m_config;
        }

        const std::string& directory() const
        {
            return m_directory;
        }

        const std::filesystem::path& previousDirectory() const
        {
            return m_previousDirectory;
        }

        /// Whether authd's socket was found absent, in the new directory and from inside it, before the
        /// module started (and before a scripted authd was bound there).
        bool authdSocketAbsent() const
        {
            return m_authdSocketAbsent;
        }

        /// The scripted authd at queue/sockets/auth.sock; null for an instance without one.
        remoted::test::FakeAuthdServer* authd() const
        {
            return m_authd.get();
        }

        /**
         * @brief Stops the module, returns to the previous working directory and removes the facade's
         *        directory. Idempotent.
         *
         * @return Whether the working directory is the previous one again.
         */
        bool stop()
        {
            if (m_started)
            {
                remoted_module_stop();
                m_started = false;
            }
            if (m_authd)
            {
                m_authd->stop();
                m_authd.reset();
            }
            bool restored = true;
            if (m_moved)
            {
                std::error_code ec;
                std::filesystem::current_path(m_previousDirectory, ec);
                restored = !ec && std::filesystem::current_path(ec) == m_previousDirectory;
                m_moved = false;
            }
            if (!m_directory.empty())
            {
                std::error_code ignored;
                std::filesystem::remove_all(m_directory, ignored);
                m_directory.clear();
            }
            if (m_owner)
            {
                active() = false;
                m_owner = false;
            }
            return restored;
        }

    private:
        static std::atomic<bool>& active()
        {
            static std::atomic<bool> flag {false};
            return flag;
        }

        remoted_module_config_t m_config {};
        std::filesystem::path m_previousDirectory;
        std::string m_directory;
        std::string m_error;
        std::uint16_t m_port {0};
        bool m_owner {false};
        bool m_moved {false};
        bool m_started {false};
        bool m_authdSocketAbsent {false};
        std::unique_ptr<remoted::test::FakeAuthdServer> m_authd;
    };

    /**
     * @brief The facade's own precondition for a sub-row whose harness precondition reads the harness:
     *        the same condition, on the facade's configuration. Empty when it holds or the sub-row has
     *        none.
     */
    inline std::string facadePrecondition(const Subrow& row, const remoted_module_config_t& config)
    {
        if (row.id == "E4.open.over")
        {
            const auto enrollCap = remoted::enrollment::buildEnrollmentConfig(config).maxBodySize;
            const auto transportCap = remoted::http::buildHttpServerConfig(config).maxBodySize;
            return enrollCap == cases::MiB && transportCap > cases::MiB + 1
                       ? std::string {}
                       : std::string {"the enrollment cap is not 1 MiB or the transport cap is not above 1 MiB + 1"};
        }
        if (row.id == "C3.control" || row.id == "C3.probe")
        {
            const auto settings = remoted::endpoints::ratelimit::buildCacertsSettings(config);
            return settings.ratePerSecond == 1.0 && settings.burst == 2.0
                       ? std::string {}
                       : std::string {"the bucket is not 1/s, burst 2"};
        }
        return {};
    }

    /**
     * @brief openSubrow() against the facade: without what needs a harness -- the sub-row's own
     *        precondition (facadePrecondition() instead) and its prepare step -- and with the deadlines
     *        the facade's configuration derives.
     */
    inline detail::OpenedSubrow openOnFacade(const FacadeInstance& facade, const Subrow& row)
    {
        Observation observation;
        observation.id = row.id;
        const auto http = remoted::http::buildHttpServerConfig(facade.config());
        observation.readTimeoutSec = http.readTimeoutSec;
        observation.requestTimeoutSec = http.requestTimeoutSec;
        const auto started = SteadyClock::now();

        if (const auto failed = facadePrecondition(row, facade.config()); !failed.empty())
        {
            observation.failure = "precondition (" + row.precondition + "): " + failed;
            detail::OpenedSubrow opened;
            opened.observation = std::move(observation);
            return opened;
        }
        return detail::openOn(facade.port(), row, std::move(observation), started);
    }

    /**
     * @brief runSubrow() against the facade: the same reader (a fresh connection, its writes, its
     *        responses and the persistence probe), opened by openOnFacade(). Asserts nothing.
     */
    inline Observation runOnFacade(const FacadeInstance& facade, const Subrow& row, PersistenceMode mode)
    {
        auto opened = openOnFacade(facade, row);
        if (opened.ready)
        {
            detail::exchange(opened, row, mode);
        }
        return std::move(opened.observation);
    }

    /// A sub-row run against the facade, and the instance it needs.
    struct FacadeRow
    {
        std::string id;
        bool enrollmentEnabled {true};
        /// Part of C3's burst: runs in that sequence, on an instance of its own configured by the sub-row.
        bool cacertsBurst {false};
        /// Runs on an instance with a scripted authd at queue/sockets/auth.sock.
        FacadeAuthd authd {FacadeAuthd::Absent};
    };

    /**
     * @brief The sub-rows the facade answers without fake services other than a scripted authd, and
     *        without a bearer whose `kid` names an enrollment token (it would be checked against a host
     *        file): what facadePairs() will name. E5.open.grant runs on an instance with a scripted authd;
     *        C3's two run as its burst sequence, with the /cacerts rate their row configures.
     */
    inline const std::vector<FacadeRow>& facadeRows()
    {
        static const std::vector<FacadeRow> rows = []
        {
            std::vector<FacadeRow> out {
                {"T1.get_nope"}, {"T1.get_stateless"}, {"T1.post_percent_encoded"}, {"T2.keep_alive"}, {"T2.close"}};
            for (const auto* route : {"stateless", "stats", "config", "stateful", "download", "control", "scan_vd"})
            {
                out.push_back({std::string("G1.") + route + ".missing"});
            }
            for (const auto* route : {"stateless", "stats", "config", "stateful", "download", "control", "scan_vd"})
            {
                out.push_back({std::string("G2.") + route + ".no_authorization"});
            }
            out.push_back({"C1.published"});
            out.push_back({"E1.version_missing"});
            out.push_back({"E1.zstd_over_16k"});
            out.push_back({"E4.open.over"});
            out.push_back({"E9.authd_stopped"});
            out.push_back({"E1.disabled", false});
            out.push_back({"E5.open.grant", true, false, FacadeAuthd::Fake});
            out.push_back({"C3.control", false, true});
            out.push_back({"C3.probe", false, true});
            return out;
        }();
        return rows;
    }

    /// One method-route pair of F1, sent by the wire to the facade and to the harness.
    struct RouteProbe
    {
        std::string method;
        std::string target;
        bool facadeRoute {false};
    };

    /// F1's list, written by hand: the ten pairs RemotedModuleFacade::startHttpServer() registers and
    /// five it does not.
    inline const std::vector<RouteProbe>& routeProbes()
    {
        static const std::vector<RouteProbe> probes {
            {"GET", "/", true},
            {"GET", "/cacerts", true},
            {"POST", "/stateless", true},
            {"POST", "/stats", true},
            {"POST", "/config", true},
            {"POST", "/stateful", true},
            {"POST", "/download", true},
            {"POST", "/control", true},
            {"POST", "/scan/vd", true},
            {"POST", "/enroll", true},
            {"GET", "/stateless", false},
            {"POST", "/cacerts", false},
            {"POST", "/", false},
            {"POST", "/enroll/secret", false},
            {"GET", "/test/hold", false},
        };
        return probes;
    }

    /// The request of a route probe: a GET without a body; a POST with `{}`. /test/hold carries an
    /// ordinal, so the harness's hold can be answered.
    inline std::string probeRequest(const RouteProbe& probe, long ordinal)
    {
        RequestSpec spec;
        spec.method = probe.method;
        spec.target = probe.target == kHoldRoute ? probe.target + "?ordinal=" + std::to_string(ordinal) : probe.target;
        if (probe.method == "POST")
        {
            spec.body = "{}";
        }
        return renderRequest(spec);
    }

    /// The transport's 404 for a route it does not have (T1): `Connection: close`, no `Server`, no
    /// `Date`, the body `{"error":"not_found"}`. Not the status alone: /cacerts has a 404 of its own.
    inline bool hasTransportNotFoundSignature(const WireResponse& response)
    {
        return response.status() == 404 && response.values("Connection") == std::vector<std::string> {"close"} &&
               response.values("Server").empty() && response.values("Date").empty() &&
               response.body == R"({"error":"not_found"})";
    }
} // namespace remoted::test::wire

#endif // _REMOTED_TEST_FACADE_WIRE_FIXTURE_HPP
