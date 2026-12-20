/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// The harness against the real facade: the listener the module itself builds (remoted_module_start),
// probed by the wire with the same client as the harness.
//
// - Its routes: a hand-written list of method-route pairs (facadeWireFixture.hpp's routeProbes(), each
//   facade route with the line that registers it), sent to the facade and to the harness, with an
//   expectation per pair and per server. "No such route" is the transport's 404 signature, never the
//   status alone (/cacerts has a 404 of its own); two pairs differ by configuration between the two
//   servers (GET /cacerts serves each one's CA, POST /enroll starts disabled in the harness), so they
//   are compared by that signature only.
// - Its answers: the sub-rows the facade can answer without fake services and without a token-bound
//   credential, each run with the same reader and held to the same frozen row -- the very literal its
//   own suite asserts on the harness -- with the same comparator. Each pair is recorded under the
//   manifest's facade name, once. E5.open.grant runs on an instance with a scripted authd bound at
//   authd's socket in its directory, which must have received exactly one `add` of the sub-row's agent.
//   C3's burst runs through the very function its own script uses (enrollment::c3Burst()), on instances
//   with /cacerts at 1 request/s, burst 2, so the facade's own rate gate on that route answers it.
//
// Every facade instance runs in a temporary working directory of its own, where authd's socket must not
// exist before the instance starts (and stays absent unless the instance binds a scripted authd there);
// stopping it restores the working directory and removes that directory.

#include "facadeWireFixture.hpp"
#include "wireCases.hpp"
#include "wireFrozenRows.hpp"
#include "wireManifest.hpp"
#include "wireRow.hpp"
#include "wireTlsClient.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

using namespace remoted::test::wire;

namespace
{
    /// The facade as the record and the comparators see it: the reference backend's documented
    /// behaviour (the facade builds that listener), under the manifest's facade name and with no
    /// exception of its own.
    const BackendProfile& facadeProfile()
    {
        static const BackendProfile profile = []
        {
            auto p = restinioProfile();
            p.name = manifest::facadeRecordName();
            p.exceptions.clear();
            return p;
        }();
        return profile;
    }

    const Subrow& subrowOf(const std::string& id)
    {
        return wireCase(id.substr(0, id.find('.'))).subrow(id);
    }

    /// One pair of F1 and whether each server answers it with the transport's 404 signature.
    struct RouteExpectation
    {
        std::string method;
        std::string target;
        bool facadeSignature {false};
        bool harnessSignature {false};
    };

    /// F1's expectations, pair by pair, in routeProbes()'s order.
    const std::vector<RouteExpectation>& routeExpectations()
    {
        static const std::vector<RouteExpectation> expectations {
            {"GET", "/", false, false},
            {"GET", "/cacerts", false, false},
            {"POST", "/stateless", false, false},
            {"POST", "/stats", false, false},
            {"POST", "/config", false, false},
            {"POST", "/stateful", false, false},
            {"POST", "/download", false, false},
            {"POST", "/control", false, false},
            {"POST", "/scan/vd", false, false},
            {"POST", "/enroll", false, false},
            {"GET", "/stateless", true, true},
            {"POST", "/cacerts", true, true},
            {"POST", "/", true, true},
            {"POST", "/enroll/secret", true, true},
            // The harness's own test route: the facade does not have it.
            {"GET", "/test/hold", true, false},
        };
        return expectations;
    }

    /**
     * @brief One route probe on @p port: the request, its whole response, then persistence as the
     *        expectation gives it -- a connection that answers with the transport's 404 must close, any
     *        other one must answer a second request. @p whileWaiting runs after the request is written.
     */
    Observation probeRoute(std::uint16_t port,
                           const RouteProbe& probe,
                           long ordinal,
                           bool signature,
                           const std::function<void(Observation&)>& whileWaiting = {})
    {
        Observation observation;
        observation.id = probe.method + " " + probe.target;
        const auto started = SteadyClock::now();
        WireTlsClient client {port};
        observation.mark("before.handshake");
        if (!client.connect())
        {
            observation.failure = "connect: " + client.readSide().describe();
            detail::finish(observation, client, started);
            return observation;
        }
        observation.milestones.push_back({"tls.handshake", client.handshakeDoneAt()});
        const auto sentAt = WallClock::now();
        detail::sendRequest(observation, client, {probeRequest(probe, ordinal)});
        if (whileWaiting)
        {
            whileWaiting(observation);
        }
        observation.kind = OutcomeKind::Response;
        if (detail::readOne(observation, client, Millis {5000}, sentAt))
        {
            detail::probePersistence(
                observation, client, signature ? PersistenceMode::Closes : PersistenceMode::Persists, std::nullopt);
        }
        detail::finish(observation, client, started);
        return observation;
    }

    /// Asserts @p observation of one F1 pair on @p server against whether it carries the signature.
    void expectRoute(const std::string& server, const Observation& observation, bool signature)
    {
        const std::string where = "[" + server + "] " + observation.id;
        ASSERT_TRUE(observation.failure.empty()) << where << " field=harness: " << observation.failure;
        ASSERT_EQ(std::string(toString(observation.kind)), "Response") << where << " field=outcome\n"
                                                                       << observation.summary();
        ASSERT_FALSE(observation.responses.empty()) << where << " field=responses";
        const auto& first = observation.responses.front().wire;
        EXPECT_EQ(hasTransportNotFoundSignature(first), signature)
            << where << " field=transport 404 signature: " << first.statusLine << " body '" << first.body << "'";
        EXPECT_EQ(std::string(toString(observation.persistence)), signature ? "Closes" : "Persists")
            << where << " field=persistence\n"
            << observation.summary();
        if (signature)
        {
            EXPECT_EQ(observation.endCause, facadeProfile().closeAfterResponse)
                << where << " field=end-cause " << toString(observation.endCause);
        }
        EXPECT_TRUE(observation.unreadBytes.empty())
            << where << " field=bytes after the last response: '" << observation.unreadBytes << "'";
    }

    std::vector<std::string> milestoneNames(const Observation& observation)
    {
        std::vector<std::string> names;
        for (const auto& milestone : observation.milestones)
        {
            names.push_back(milestone.name);
        }
        return names;
    }

    /**
     * @brief What every facade instance must be while it runs: started, in a temporary working directory
     *        of its own (not the one the test started in), where authd's socket was absent before the
     *        instance prepared it -- and still is, unless the instance bound its scripted authd there.
     */
    void expectIsolated(const FacadeInstance& facade, const std::filesystem::path& startedIn)
    {
        ASSERT_TRUE(facade.error().empty()) << "facade: " << facade.error();
        std::error_code ec;
        const auto cwd = std::filesystem::current_path(ec);
        ASSERT_FALSE(ec) << ec.message();
        EXPECT_EQ(cwd, std::filesystem::path(facade.directory())) << "field=working directory";
        EXPECT_NE(cwd, startedIn) << "field=working directory";
        EXPECT_EQ(facade.directory().rfind("/tmp/rmt_wire_facade_", 0), 0U)
            << "field=working directory " << facade.directory();
        EXPECT_EQ(facade.previousDirectory(), startedIn) << "field=previous directory";
        EXPECT_TRUE(facade.authdSocketAbsent()) << "field=precondition: authd's socket";
        EXPECT_EQ(std::filesystem::exists("queue/sockets/auth.sock", ec), facade.authd() != nullptr)
            << "field=authd's socket (a scripted authd: " << (facade.authd() != nullptr ? "yes" : "no") << ")";
    }

    /// Stops @p facade and checks the working directory is the one the test started in and the
    /// facade's directory is gone.
    void stopAndExpectRestored(FacadeInstance& facade, const std::filesystem::path& startedIn)
    {
        const auto directory = facade.directory();
        EXPECT_TRUE(facade.stop()) << "field=working directory not restored";
        std::error_code ec;
        EXPECT_EQ(std::filesystem::current_path(ec), startedIn) << "field=working directory after stop";
        EXPECT_FALSE(directory.empty()) << "field=facade directory";
        EXPECT_FALSE(std::filesystem::exists(directory, ec)) << "field=facade directory left: " << directory;
    }
} // namespace

TEST(AgentWireFacadeTest, TheHarnessAndTheFacadeRegisterTheSameRoutes)
{
    const auto& probes = routeProbes();
    const auto& expectations = routeExpectations();
    ASSERT_EQ(probes.size(), expectations.size()) << "routeProbes() and the expectations name other pairs";
    for (std::size_t i = 0; i < probes.size(); ++i)
    {
        ASSERT_EQ(probes[i].method + " " + probes[i].target, expectations[i].method + " " + expectations[i].target)
            << "pair " << i;
    }
    std::error_code ec;
    const auto startedIn = std::filesystem::current_path(ec);
    ASSERT_FALSE(ec) << ec.message();

    // The facade, with enrollment enabled.
    {
        FacadeInstance facade {true};
        expectIsolated(facade, startedIn);
        if (HasFatalFailure())
        {
            return;
        }
        long ordinal = 70;
        for (std::size_t i = 0; i < probes.size(); ++i)
        {
            const auto signature = expectations[i].facadeSignature;
            const auto observation = probeRoute(facade.port(), probes[i], ordinal++, signature);
            expectRoute("facade", observation, signature);
            const std::vector<std::string> expected =
                signature ? std::vector<std::string> {"before.handshake",
                                                      "tls.handshake",
                                                      "request.sent",
                                                      "response.0",
                                                      "transport.end"}
                          : std::vector<std::string> {
                                "before.handshake", "tls.handshake", "request.sent", "response.0", "persistence.probe"};
            EXPECT_TRUE(sameMilestones(milestoneNames(observation), expected))
                << "[facade] " << observation.id << " field=milestones: " << joinedNames(milestoneNames(observation))
                << ", expected " << joinedNames(expected);
        }
        stopAndExpectRestored(facade, startedIn);
    }

    // The harness, in its base configuration; GET /test/hold's responder answered once its ordinal is held.
    std::string error;
    auto harness = detail::startHarness(restinioProfile(), baseModuleConfig(), error);
    ASSERT_NE(harness, nullptr) << "harness: " << error;
    const auto guard = harness->releaseOnExit();
    long ordinal = 70;
    for (std::size_t i = 0; i < probes.size(); ++i)
    {
        const auto current = ordinal++;
        const auto signature = expectations[i].harnessSignature;
        const bool held = probes[i].target == kHoldRoute;
        std::function<void(Observation&)> whileWaiting;
        if (held)
        {
            whileWaiting = [&harness, current](Observation& observation)
            {
                if (harness->awaitHeld(TestRoute::Hold, 1, Millis {5000}))
                {
                    observation.mark("route.held");
                    if (harness->sendHeld(current, ordinalResponse(current)))
                    {
                        observation.mark("responder.released");
                    }
                }
            };
        }
        const auto observation = probeRoute(harness->port(), probes[i], current, signature, whileWaiting);
        expectRoute("harness", observation, signature);
        std::vector<std::string> expected {"before.handshake", "tls.handshake", "request.sent"};
        if (held)
        {
            expected.push_back("route.held");
            expected.push_back("responder.released");
        }
        expected.push_back("response.0");
        expected.push_back(signature ? "transport.end" : "persistence.probe");
        EXPECT_TRUE(sameMilestones(milestoneNames(observation), expected))
            << "[harness] " << observation.id << " field=milestones: " << joinedNames(milestoneNames(observation))
            << ", expected " << joinedNames(expected);
    }
}

TEST(AgentWireFacadeTest, TheFacadeAnswersTheFrozenRows)
{
    std::vector<std::string> ids;
    for (const auto& entry : facadeRows())
    {
        ids.push_back(entry.id);
    }
    ASSERT_EQ(ids, manifest::facadePairs()) << "facadeRows() does not run the manifest's facade pairs";

    std::error_code ec;
    const auto startedIn = std::filesystem::current_path(ec);
    ASSERT_FALSE(ec) << ec.message();
    const std::vector<std::pair<bool, FacadeAuthd>> instances {
        {true, FacadeAuthd::Absent}, {false, FacadeAuthd::Absent}, {true, FacadeAuthd::Fake}};
    for (const auto& [enabled, authd] : instances)
    {
        SCOPED_TRACE(std::string(enabled ? "enrollment enabled" : "enrollment disabled") +
                     (authd == FacadeAuthd::Fake ? ", scripted authd" : ", no authd socket"));
        FacadeInstance facade {enabled, {}, authd};
        expectIsolated(facade, startedIn);
        if (HasFatalFailure())
        {
            return;
        }
        // GET /cacerts serves the CA fixture C1.published freezes on the harness.
        EXPECT_EQ(std::string(facade.config().ca_certificate_path),
                  enrollment::CaFixtures::instance().pathOf("published"))
            << "field=ca_certificate_path";
        for (const auto& entry : facadeRows())
        {
            if (entry.enrollmentEnabled != enabled || entry.authd != authd || entry.cacertsBurst)
            {
                continue;
            }
            const auto* expected = frozen::rowOf(entry.id);
            ASSERT_NE(expected, nullptr) << entry.id << " has no frozen row in its suite";
            const auto& row = subrowOf(entry.id);
            const auto name = enrollment::nameOf(entry.id);
            if (facade.authd() != nullptr)
            {
                // As the sub-row's prepare step scripts the harness's authd: a grant of agent 100.
                facade.authd()->script(name, remoted::test::AuthdScript::grant("100", enrollment::kGrantKey));
            }
            const auto before = facade.authd() != nullptr ? facade.authd()->requests().size() : std::size_t {0};
            const auto observation = runOnFacade(facade, row, modeFor(*expected));
            assertFrozen(facadeProfile(), row, observation, *expected, expected);
            if (facade.authd() != nullptr)
            {
                const auto requests = facade.authd()->requests();
                ASSERT_EQ(requests.size(), before + 1) << "[facade] " << entry.id << " field=authd arrivals";
                EXPECT_EQ(requests.back().function, "add") << "[facade] " << entry.id << " field=authd[0] function";
                EXPECT_EQ(requests.back().name, name) << "[facade] " << entry.id << " field=authd[0] name";
            }
        }
        stopAndExpectRestored(facade, startedIn);
    }

    // C3's burst, as its script runs it on the harness, on facade instances configured as its row
    // configures the harness.
    const auto& control = subrowOf("C3.control");
    const auto& probe = subrowOf("C3.probe");
    const auto* controlRow = frozen::rowOf(control.id);
    const auto* probeRow = frozen::rowOf(probe.id);
    ASSERT_NE(controlRow, nullptr) << control.id << " has no frozen row in its suite";
    ASSERT_NE(probeRow, nullptr) << probe.id << " has no frozen row in its suite";
    const ModeOf modeOf = [](const std::string& id)
    {
        return modeFor(*frozen::rowOf(id));
    };
    const auto burst = enrollment::c3Burst(
        facadeProfile(),
        control,
        probe,
        modeOf,
        [&](const std::function<void(const enrollment::BurstTarget&)>& body) -> std::string
        {
            FacadeInstance facade {false, control.configure};
            expectIsolated(facade, startedIn);
            if (!facade.error().empty())
            {
                return "facade: " + facade.error();
            }
            EXPECT_EQ(std::string(facade.config().ca_certificate_path),
                      enrollment::CaFixtures::instance().pathOf("published"))
                << "field=ca_certificate_path";
            body({facade.port(), [&facade](const Subrow& row) { return openOnFacade(facade, row); }});
            stopAndExpectRestored(facade, startedIn);
            return {};
        });
    ASSERT_EQ(burst.size(), 2U) << "the burst sequence produced no observations";
    assertFrozen(facadeProfile(), control, burst[0], *controlRow, controlRow);
    assertFrozen(facadeProfile(), probe, burst[1], *probeRow, probeRow);
}
