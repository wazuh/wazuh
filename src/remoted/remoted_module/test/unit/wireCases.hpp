/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_TEST_WIRE_CASES_HPP
#define _REMOTED_TEST_WIRE_CASES_HPP

// The single table of the agent listener's wire matrix: every sub-row, with its stable ID, the exact
// bytes (or the generator of them), the harness options, the precondition its scenario checks, the
// milestones it goes through and whether it deliberately leaves input in transit. NO expected
// outcome lives here: the suites hold the frozen expectations as literals.
//
// The reader runs a sub-row against a started harness and returns what it produced on the wire,
// without asserting anything. Scripted cases (holds, pipelines, deadlines) expose their sequence as a
// function, the one copy of it; where the backends differ, the profile picks the sequence and the
// other one stays compiled. runAndAssertCase() is what both suites run: the case's sequence, then
// every sub-row against its frozen row (the profile's exception, or the common literal).

#include "agentListenerHarness.hpp"
#include "http_server/RestinioHttpServer.hpp"
#include "wireRow.hpp"
#include "wireTlsClient.hpp"
#include "zstdTestHelper.hpp"

#include <openssl/evp.h>

#ifndef ZSTD_STATIC_LINKING_ONLY
#define ZSTD_STATIC_LINKING_ONLY
#endif
#include <zstd.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace remoted::test::wire
{
    /// The reference backend, built explicitly: it stays the same transport when the default factory
    /// switches to another one.
    inline const BackendProfile& restinioProfile()
    {
        static const BackendProfile profile = []
        {
            BackendProfile p;
            p.name = "Restinio";
            p.factory = []
            {
                return std::shared_ptr<remoted::http::IHttpServer>(
                    std::make_shared<remoted::http::RestinioHttpServer>());
            };
            p.closeAfterResponse = EndCause::Truncated;
            p.closeWithoutResponse = EndCause::Truncated;
            p.effectivePipelineDepth = [](const remoted_module_config_t& config) -> std::size_t
            {
                return config.http_max_pipelined_requests > 0
                           ? static_cast<std::size_t>(config.http_max_pipelined_requests)
                           : 4;
            };
            p.slotCountedAt = SlotCountedAt::BodyReceived;
            p.rejectionAt = RejectionAt::AfterBody;
            p.upgradeReachesTheRoute = true;
            p.workerQueueBound = [](const remoted_module_config_t&) -> std::optional<std::size_t>
            {
                return std::nullopt;
            };
            return p;
        }();
        return profile;
    }

    /**
     * @brief The one list of backend profiles: both suites are instantiated from it
     *        (INSTANTIATE_TEST_SUITE_P(Backend, ..., ValuesIn(backendParams()))) and the manifest's
     *        parametrized names are generated from its names. A backend joins the matrix here.
     */
    inline const std::vector<BackendProfile>& backendProfiles()
    {
        static const std::vector<BackendProfile> profiles {restinioProfile()};
        return profiles;
    }

    inline std::vector<BackendParam> backendParams()
    {
        std::vector<BackendParam> params;
        for (const auto& profile : backendProfiles())
        {
            params.push_back({profile});
        }
        return params;
    }

    inline std::vector<std::string> profileNames()
    {
        std::vector<std::string> names;
        for (const auto& profile : backendProfiles())
        {
            names.push_back(profile.name);
        }
        return names;
    }

    /// How the reader looks at persistence after a Response.
    enum class PersistenceMode
    {
        Skip,     ///< Do not look.
        Persists, ///< The frozen row says it persists: a second request at once, its whole response read.
        Closes,   ///< The frozen row says it does not: the end of the transport, within the client's 5 s.
    };

    /// How the reader looks at persistence for a frozen row: by the row, never by a timer.
    inline PersistenceMode modeFor(const Frozen& frozen)
    {
        switch (frozen.expect.persistence)
        {
            case Persistence::Persists: return PersistenceMode::Persists;
            case Persistence::Closes: return PersistenceMode::Closes;
            case Persistence::NotProbed: return PersistenceMode::Skip;
        }
        return PersistenceMode::Skip;
    }

    /// The persistence mode of each sub-row, by ID, as its frozen row under the profile gives it.
    using ModeOf = std::function<PersistenceMode(const std::string& subrowId)>;

    /// Which client certificate a sub-row presents.
    enum class ClientCertificate
    {
        None,
        Mismatch, ///< SAN IP:203.0.113.5.
        Loopback, ///< SAN IP:127.0.0.1.
    };

    struct ClientSpec
    {
        std::optional<int> maxTlsVersion;
        std::vector<std::string> alpn;
        ClientCertificate certificate {ClientCertificate::None};
    };

    /// A zstd frame whose shape is pinned: generated, then checked against what its header declares.
    struct FrameSpec
    {
        std::string id;
        enum class Shape
        {
            WindowLog16NoSize, ///< zstdCompressWithDeclaredWindowLog(plain, 16): 64 KiB window, no size.
            SingleSegment,     ///< ZSTD_compress(plain): content size declared, one segment.
            Corrupt,           ///< A zstd magic number followed by garbage.
        } shape {Shape::SingleSegment};
        std::function<std::string()> plain;
        std::optional<unsigned long long> expectedWindow;
        std::optional<unsigned long long> expectedContentSize; ///< Empty: no size declared.
    };

    struct FrameHeaderCheck
    {
        bool ok {false};
        unsigned long long window {0};
        unsigned long long contentSize {0};
        bool sizeDeclared {false};
        std::string error;
    };

    /// Reads @p frame's header the way the server's decoder does and compares it with @p spec.
    inline FrameHeaderCheck checkFrame(const FrameSpec& spec, const std::string& frame)
    {
        FrameHeaderCheck check;
        if (spec.shape == FrameSpec::Shape::Corrupt)
        {
            check.ok = frame.size() > 4;
            return check;
        }
        ZSTD_frameHeader header {};
        const auto result = ZSTD_getFrameHeader(&header, frame.data(), frame.size());
        if (result != 0)
        {
            check.error = "ZSTD_getFrameHeader returned " + std::to_string(result);
            return check;
        }
        check.window = header.windowSize;
        check.sizeDeclared = header.frameContentSize != ZSTD_CONTENTSIZE_UNKNOWN;
        check.contentSize = check.sizeDeclared ? header.frameContentSize : 0;
        check.ok = true;
        if (spec.expectedWindow && check.window != *spec.expectedWindow)
        {
            check.ok = false;
            check.error +=
                "window " + std::to_string(check.window) + " != " + std::to_string(*spec.expectedWindow) + "; ";
        }
        if (spec.expectedContentSize.has_value() != check.sizeDeclared ||
            (spec.expectedContentSize && check.contentSize != *spec.expectedContentSize))
        {
            check.ok = false;
            check.error +=
                "content size " + (check.sizeDeclared ? std::to_string(check.contentSize) : std::string("none")) +
                " != " + (spec.expectedContentSize ? std::to_string(*spec.expectedContentSize) : std::string("none"));
        }
        return check;
    }

    /// Thrown by a generator whose output is not what the table pins: a generation failure, never
    /// mistaken for a server's answer.
    struct GenerationError : std::runtime_error
    {
        using std::runtime_error::runtime_error;
    };

    inline std::string makeFrame(const FrameSpec& spec)
    {
        std::string frame;
        switch (spec.shape)
        {
            case FrameSpec::Shape::WindowLog16NoSize:
                frame = remoted::testutil::zstdCompressWithDeclaredWindowLog(spec.plain(), 16);
                break;
            case FrameSpec::Shape::SingleSegment: frame = remoted::testutil::zstdCompress(spec.plain()); break;
            case FrameSpec::Shape::Corrupt:
                frame = std::string("\x28\xb5\x2f\xfd", 4) + std::string("this is not a zstd frame body");
                break;
        }
        const auto check = checkFrame(spec, frame);
        if (!check.ok)
        {
            throw GenerationError("frame " + spec.id + ": " + check.error);
        }
        return frame;
    }

    /// A service behind the listener that a sub-row's request reaches.
    enum class ForwardService
    {
        Engine,        ///< The engine's event ingress.
        InventorySync, ///< The inventory sync server.
    };

    /// The one request a sub-row that is served must make the service receive: its target, the agent
    /// and the body as the agent wrote it before any content coding.
    struct ExpectedForward
    {
        ForwardService service {ForwardService::Engine};
        std::string target;
        std::string agentId;
        std::function<std::string()> plain;
    };

    /// One sub-row.
    struct Subrow
    {
        std::string id;
        std::string input; ///< What is sent, in words.
        /// Harness options: the module configuration, fixed before the harness derives anything.
        std::function<void(remoted_module_config_t&)> configure;
        /// The request bytes, one string per write operation; a cut probe sends its prefix alone.
        std::function<std::vector<std::string>()> request;
        ClientSpec client;
        std::string precondition; ///< What the scenario checks before sending, in words (failure messages).
        std::function<std::string(AgentListenerHarness&)> checkPrecondition; ///< "" when it holds.
        std::function<void(AgentListenerHarness&)> prepare;                  ///< After start, before sending.
        /// The milestones the sub-row goes through, in order: what its script marks, at least.
        std::vector<std::string> milestones;
        /// Declared, never inferred: only such a sub-row may end with {Truncated, Reset}.
        std::optional<PendingInput> mayLeavePendingInput;
        Millis window {5000};                ///< How long the reader waits for an event after sending.
        std::size_t responses {1};           ///< Responses read before persistence is looked at.
        std::optional<std::string> followUp; ///< The persistence probe's request; empty: `GET /`.
        std::string cut; ///< For a cut probe: its last octets and the parser transition (failure messages).
        /// Starts a harness of its own even when its configuration equals the previous sub-row's, so it
        /// inherits no state an earlier sub-row left (the sub-rows after it may share it).
        bool freshHarness {false};
        /// Set for a sub-row whose request must reach a service: what that service must receive.
        std::optional<ExpectedForward> forwards;
        /// What /enroll's password and token sources find on disk when the sub-row's harness starts.
        EnrollmentFiles enrollmentFiles;
    };

    struct WireCase;
    using CaseScript = std::function<std::vector<Observation>(const BackendProfile&, const WireCase&, const ModeOf&)>;

    struct WireCase
    {
        std::string id;       ///< "T6"
        std::string suite;    ///< "AgentWireTransportTest"
        std::string testName; ///< "LimitsAreExactAndSilent"
        std::vector<Subrow> subrows;
        CaseScript script; ///< Empty for a case whose sub-rows run on their own.

        const Subrow& subrow(const std::string& subrowId) const
        {
            for (const auto& row : subrows)
            {
                if (row.id == subrowId)
                {
                    return row;
                }
            }
            throw std::out_of_range("no sub-row " + subrowId + " in " + id);
        }
    };

    // ---------------------------------------------------------------------------------------------
    // The reader
    // ---------------------------------------------------------------------------------------------

    namespace detail
    {
        inline const std::string& probeRequest()
        {
            static const std::string request = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            return request;
        }

        inline WireTlsClient::Options clientOptions(const ClientSpec& spec)
        {
            WireTlsClient::Options options;
            options.maxTlsVersion = spec.maxTlsVersion;
            options.alpn = spec.alpn;
            const auto& pki = sharedWirePki();
            if (spec.certificate == ClientCertificate::Mismatch)
            {
                options.certificatePath = pki.clientMismatchCertPath;
                options.privateKeyPath = pki.clientMismatchKeyPath;
            }
            else if (spec.certificate == ClientCertificate::Loopback)
            {
                options.certificatePath = pki.clientLoopbackCertPath;
                options.privateKeyPath = pki.clientLoopbackKeyPath;
            }
            return options;
        }

        /// Takes the observation's final snapshot of the client. The client only advances inside its own
        /// operations, so what the kernel already holds for the connection (bytes after the last
        /// response, a close that has already arrived) is read in first; nothing is waited for.
        inline void finish(Observation& observation, WireTlsClient& client, SteadyClock::time_point started)
        {
            client.pollUnread();
            observation.endCause = client.endCause();
            observation.read = client.readSide();
            observation.write = client.writeSide();
            observation.alpn = client.selectedAlpn();
            observation.unreadBytes = client.unread();
            if (client.ended())
            {
                observation.milestones.push_back({"transport.end", client.endedAt()});
            }
            observation.duration = std::chrono::duration_cast<Millis>(SteadyClock::now() - started);
        }

        /**
         * @brief Looks at persistence after the responses of a sub-row, as @p mode says.
         *
         * A response to the probe counts only if nothing was waiting before it was sent: bytes already
         * buffered or readable at that point (a server answering the earlier request twice) fail the
         * observation as a harness failure, and so does a probe write that does not complete while the
         * transport is still up. A probe write refused by a transport that has ended is a close.
         */
        inline void probePersistence(Observation& observation,
                                     WireTlsClient& client,
                                     PersistenceMode mode,
                                     const std::optional<std::string>& followUp)
        {
            if (mode == PersistenceMode::Skip)
            {
                return;
            }
            if (mode == PersistenceMode::Closes)
            {
                observation.persistence = client.awaitEnd(Millis {5000}) ? Persistence::Closes : Persistence::NotProbed;
                return;
            }
            observation.mark("persistence.probe");
            if (const auto early = client.pollUnread(); early != 0)
            {
                observation.failure = "persistence probe: " + std::to_string(early) +
                                      " bytes were already waiting before the probe was sent: '" + client.unread() +
                                      "'";
                return;
            }
            const auto sentAt = WallClock::now();
            if (!client.write(followUp.value_or(probeRequest())))
            {
                if (client.awaitEnd(Millis {5000}) && client.unread().empty())
                {
                    observation.persistence = Persistence::Closes;
                    return;
                }
                observation.failure =
                    "persistence probe: the probe write did not complete (write " + client.writeSide().describe() +
                    (client.writeRefusal().empty() ? std::string {} : ", refused: " + client.writeRefusal()) +
                    ", unread '" + client.unread() + "')";
                return;
            }
            const auto second = client.readResponse(Millis {5000});
            if (second.status == ReadStatus::Complete)
            {
                observation.responses.push_back({*second.response, sentAt});
                observation.persistence = Persistence::Persists;
            }
            else if (second.status == ReadStatus::TransportEnd)
            {
                observation.persistence = Persistence::Closes;
            }
            else
            {
                observation.failure =
                    std::string("persistence probe: ") + toString(second.status) + " '" + second.partial + "'";
            }
        }

        /// Reads one response into @p observation; false (with kind and failure set) when there is none.
        inline bool
        readOne(Observation& observation, WireTlsClient& client, Millis window, WallClock::time_point sentAt)
        {
            const auto outcome = client.readResponse(window);
            switch (outcome.status)
            {
                case ReadStatus::Complete:
                    observation.responses.push_back({*outcome.response, sentAt});
                    observation.mark("response." + std::to_string(observation.responses.size() - 1));
                    return true;
                case ReadStatus::TransportEnd:
                    if (observation.responses.empty())
                    {
                        observation.kind = OutcomeKind::TransportEnd;
                    }
                    else
                    {
                        observation.failure =
                            "the transport ended before response " + std::to_string(observation.responses.size());
                    }
                    return false;
                case ReadStatus::Incomplete:
                    observation.kind = OutcomeKind::Failure;
                    observation.failure = "incomplete response: '" + outcome.partial + "'";
                    return false;
                case ReadStatus::Timeout:
                    if (outcome.partial.empty() && observation.responses.empty() && client.readPending())
                    {
                        observation.kind = OutcomeKind::Silence;
                        observation.mark("silence");
                    }
                    else
                    {
                        observation.kind = OutcomeKind::Failure;
                        observation.failure = "no whole response within " + std::to_string(window.count()) + " ms: '" +
                                              outcome.partial + "'";
                    }
                    return false;
            }
            return false;
        }

        /**
         * @brief A window of silence a script needs: marks @p milestone when nothing arrived; otherwise
         *        the observation fails at once, naming the milestone and @p what happened instead.
         */
        inline bool expectSilence(Observation& observation,
                                  WireTlsClient& client,
                                  Millis window,
                                  const std::string& milestone,
                                  const std::string& what)
        {
            if (client.silentFor(window))
            {
                observation.mark(milestone);
                return true;
            }
            observation.kind = OutcomeKind::Failure;
            observation.failure = milestone + ": " + what + " (unread '" + client.unread() +
                                  "', end=" + toString(client.endCause()) + ")";
            return false;
        }

        /// Writes @p bytes and marks `request.sent` only when every byte went out without an error.
        inline void sendRequest(Observation& observation, WireTlsClient& client, const std::vector<std::string>& pieces)
        {
            for (const auto& piece : pieces)
            {
                observation.requestBytes += piece.size();
            }
            if (client.writePieces(pieces) && client.writeSide().bytes == observation.requestBytes)
            {
                observation.mark("request.sent");
            }
        }

        /// The deadlines @p harness's transport runs under, for the frozen rows that name them.
        inline void noteDeadlines(Observation& observation, const AgentListenerHarness& harness)
        {
            observation.readTimeoutSec = harness.httpConfig().readTimeoutSec;
            observation.requestTimeoutSec = harness.httpConfig().requestTimeoutSec;
        }

        inline FakeHttpService& serviceOf(AgentListenerHarness& harness, ForwardService service)
        {
            return service == ForwardService::Engine ? harness.engine() : harness.inventorySync();
        }

        /**
         * @brief Records in @p observation what @p service received after its first @p before requests,
         *        once the sub-row (its persistence probe included) is done. When the sub-row was answered,
         *        the first arrival is awaited with a deadline before the snapshot.
         */
        inline void noteForwarded(Observation& observation,
                                  AgentListenerHarness& harness,
                                  ForwardService service,
                                  std::size_t before)
        {
            auto& fake = serviceOf(harness, service);
            if (!observation.responses.empty())
            {
                fake.awaitArrivals(before + 1, Millis {5000});
            }
            std::vector<ForwardedRequest> forwarded;
            const auto requests = fake.requests();
            for (std::size_t i = before; i < requests.size(); ++i)
            {
                forwarded.push_back({requests[i].target, requests[i].agentId, requests[i].body});
            }
            observation.forwarded = std::move(forwarded);
        }

        /**
         * @brief A sub-row whose request is generated and whose connection is open (TLS handshake done),
         *        with nothing written yet. When it is not ready, its observation is already final (a
         *        generation failure, or a connection that did not complete).
         */
        struct OpenedSubrow
        {
            Observation observation;
            std::unique_ptr<WireTlsClient> client;
            std::vector<std::string> pieces;
            SteadyClock::time_point started {};
            std::size_t forwardedBefore {0};
            bool ready {false};
        };

        /// Generates @p row's request and opens its connection to @p port; @p observation carries what the
        /// caller noted so far, @p started the instant the sub-row began.
        inline OpenedSubrow
        openOn(std::uint16_t port, const Subrow& row, Observation observation, SteadyClock::time_point started)
        {
            OpenedSubrow opened;
            opened.started = started;
            try
            {
                opened.pieces = row.request();
            }
            catch (const std::exception& e)
            {
                observation.failure = std::string("generation: ") + e.what();
                opened.observation = std::move(observation);
                return opened;
            }
            opened.client = std::make_unique<WireTlsClient>(port, clientOptions(row.client));
            observation.mark("before.handshake");
            if (!opened.client->connect())
            {
                observation.kind = opened.client->endCause() == EndCause::HandshakeFailed || opened.client->ended()
                                       ? OutcomeKind::TransportEnd
                                       : OutcomeKind::Failure;
                if (observation.kind == OutcomeKind::Failure)
                {
                    observation.failure = "connect: " + opened.client->readSide().describe();
                }
                finish(observation, *opened.client, started);
                opened.observation = std::move(observation);
                return opened;
            }
            observation.milestones.push_back({"tls.handshake", opened.client->handshakeDoneAt()});
            opened.observation = std::move(observation);
            opened.ready = true;
            return opened;
        }

        /// On a ready @p opened: writes the request, reads its responses, probes persistence as @p mode
        /// says and records how the transport ended.
        inline void exchange(OpenedSubrow& opened, const Subrow& row, PersistenceMode mode)
        {
            auto& observation = opened.observation;
            auto& client = *opened.client;
            const auto sentAt = WallClock::now();
            sendRequest(observation, client, opened.pieces);

            observation.kind = OutcomeKind::Response;
            for (std::size_t i = 0; i < row.responses; ++i)
            {
                if (!readOne(observation, client, row.window, sentAt))
                {
                    break;
                }
            }
            if (observation.kind == OutcomeKind::Response && observation.responses.size() == row.responses &&
                observation.failure.empty())
            {
                probePersistence(observation, client, mode, row.followUp);
            }
            finish(observation, client, opened.started);
        }
    } // namespace detail

    /**
     * @brief The first half of runSubrow(): the sub-row's precondition and prepare step, its request
     *        generated and its connection open, nothing written. completeSubrow() does the rest.
     */
    inline detail::OpenedSubrow openSubrow(AgentListenerHarness& harness, const Subrow& row)
    {
        Observation observation;
        observation.id = row.id;
        detail::noteDeadlines(observation, harness);
        const auto started = SteadyClock::now();

        if (row.checkPrecondition)
        {
            observation.failure = row.checkPrecondition(harness);
            if (!observation.failure.empty())
            {
                observation.failure = "precondition (" + row.precondition + "): " + observation.failure;
                detail::OpenedSubrow opened;
                opened.observation = std::move(observation);
                return opened;
            }
        }
        if (row.prepare)
        {
            row.prepare(harness);
        }
        const auto forwardedBefore =
            row.forwards ? detail::serviceOf(harness, row.forwards->service).requests().size() : std::size_t {0};
        auto opened = detail::openOn(harness.port(), row, std::move(observation), started);
        opened.forwardedBefore = forwardedBefore;
        return opened;
    }

    /// The second half of runSubrow(): on a ready @p opened, the exchange and what the forwarded-to
    /// service received; otherwise the observation as it is.
    inline Observation
    completeSubrow(AgentListenerHarness& harness, const Subrow& row, PersistenceMode mode, detail::OpenedSubrow opened)
    {
        if (!opened.ready)
        {
            return std::move(opened.observation);
        }
        detail::exchange(opened, row, mode);
        if (row.forwards)
        {
            detail::noteForwarded(opened.observation, harness, row.forwards->service, opened.forwardedBefore);
        }
        return std::move(opened.observation);
    }

    /**
     * @brief Runs one sub-row on an already started harness: a fresh connection, its writes, its
     *        responses and the persistence probe. Asserts nothing.
     */
    inline Observation runSubrow(AgentListenerHarness& harness, const Subrow& row, PersistenceMode mode)
    {
        return completeSubrow(harness, row, mode, openSubrow(harness, row));
    }

    namespace detail
    {
        inline remoted_module_config_t configFor(const Subrow& row)
        {
            auto config = baseModuleConfig();
            if (row.configure)
            {
                row.configure(config);
            }
            return config;
        }

        /// A started harness for @p config (and the enrollment files @p files), or the reason it could
        /// not start.
        inline std::unique_ptr<AgentListenerHarness> startHarness(const BackendProfile& profile,
                                                                  const remoted_module_config_t& config,
                                                                  std::string& error,
                                                                  const EnrollmentFiles& files = {})
        {
            try
            {
                auto harness = std::make_unique<AgentListenerHarness>(profile, config, files);
                error = harness->start();
                if (!error.empty())
                {
                    return nullptr;
                }
                return harness;
            }
            catch (const std::exception& e)
            {
                error = e.what();
                return nullptr;
            }
        }

        inline bool sameFiles(const EnrollmentFiles& a, const EnrollmentFiles& b)
        {
            return a.authdPassword == b.authdPassword && a.tokenStore == b.tokenStore;
        }

        inline Observation failed(const std::string& id, const std::string& why)
        {
            Observation observation;
            observation.id = id;
            observation.failure = why;
            return observation;
        }
    } // namespace detail

    /// Runs one sub-row on a harness of its own (built from its options).
    inline Observation observeSubrow(const BackendProfile& profile, const Subrow& row, PersistenceMode mode)
    {
        std::string error;
        auto harness = detail::startHarness(profile, detail::configFor(row), error, row.enrollmentFiles);
        if (!harness)
        {
            return detail::failed(row.id, "harness: " + error);
        }
        const auto guard = harness->releaseOnExit();
        return runSubrow(*harness, row, mode);
    }

    /// Called before a plain sub-row runs; what it returns, if anything, right after.
    using RowHook = std::function<std::function<void()>(AgentListenerHarness&, const Subrow&)>;

    /**
     * @brief Plain sub-rows, each on a fresh connection; consecutive sub-rows whose module
     *        configuration is the same byte for byte, with the same enrollment files, share one started
     *        harness (a harness costs about a second to stop), any other one -- or one marked
     *        freshHarness -- gets its own. Asserts nothing.
     */
    inline std::vector<Observation> runSharingHarness(const BackendProfile& profile,
                                                      const std::vector<Subrow>& rows,
                                                      const ModeOf& modeOf,
                                                      const RowHook& hook = {})
    {
        std::vector<Observation> out;
        std::unique_ptr<AgentListenerHarness> harness;
        std::unique_ptr<ReleaseGuard> guard;
        remoted_module_config_t current {};
        EnrollmentFiles currentFiles;
        std::string error;
        for (const auto& row : rows)
        {
            const auto config = detail::configFor(row);
            if (!harness || row.freshHarness || std::memcmp(&config, &current, sizeof(config)) != 0 ||
                !detail::sameFiles(row.enrollmentFiles, currentFiles))
            {
                guard.reset();
                harness.reset();
                harness = detail::startHarness(profile, config, error, row.enrollmentFiles);
                if (harness)
                {
                    guard = harness->releaseOnExit();
                    current = config;
                    currentFiles = row.enrollmentFiles;
                }
            }
            if (!harness)
            {
                out.push_back(detail::failed(row.id, "harness: " + error));
                continue;
            }
            const auto after = hook ? hook(*harness, row) : std::function<void()> {};
            out.push_back(runSubrow(*harness, row, modeOf(row.id)));
            if (after)
            {
                after();
            }
        }
        guard.reset();
        return out;
    }

    // ---------------------------------------------------------------------------------------------
    // Request builders of the table
    // ---------------------------------------------------------------------------------------------

    namespace cases
    {
        using Headers = std::vector<std::pair<std::string, std::string>>;

        inline std::vector<std::string> one(std::string bytes)
        {
            return {std::move(bytes)};
        }

        inline std::string get(const std::string& target, Headers headers = {}, const std::string& version = "HTTP/1.1")
        {
            RequestSpec spec;
            spec.method = "GET";
            spec.target = target;
            spec.version = version;
            spec.headers = std::move(headers);
            return renderRequest(spec);
        }

        inline std::string post(const std::string& target, Headers headers, std::string body)
        {
            RequestSpec spec;
            spec.target = target;
            spec.headers = std::move(headers);
            spec.body = std::move(body);
            return renderRequest(spec);
        }

        /// A /stateless batch the gateway admits: an `H ` line (carrying the ordinal) and one event.
        inline std::string statelessBody(long ordinal)
        {
            return "H {\"ordinal\":" + std::to_string(ordinal) + "}\nE {\"message\":\"wire\"}\n";
        }

        /// A /stateless batch of exactly @p size bytes (padding in the event line).
        inline std::string statelessBodyOfSize(long ordinal, std::size_t size)
        {
            std::string body = "H {\"ordinal\":" + std::to_string(ordinal) + "}\nE ";
            if (body.size() + 1 > size)
            {
                throw GenerationError("a batch cannot be that small");
            }
            body.append(size - body.size() - 1, 'e');
            body.push_back('\n');
            return body;
        }

        /// Compressible text of exactly @p size bytes carrying the ordinal.
        inline std::string compressibleOfSize(long ordinal, std::size_t size)
        {
            std::string text = "H {\"ordinal\":" + std::to_string(ordinal) + "}\n";
            while (text.size() < size)
            {
                text += "E {\"message\":\"wire compressible line\"}\n";
            }
            text.resize(size);
            return text;
        }

        /// A /control body: startup carries its version at the top level, notify inside `agent`.
        inline std::string controlBody(const std::string& type, const std::string& version)
        {
            if (type == "startup")
            {
                return R"({"type":"startup","version":")" + version + R"("})";
            }
            return R"({"type":")" + type + R"(","agent":{"version":")" + version +
                   R"("},"host":{"hostname":"wire-host","ip":"127.0.0.1","architecture":"x86_64",)"
                   R"("os":{"name":"Ubuntu","version":"24.04","platform":"ubuntu","type":"Linux"}}})";
        }

        /// The seven bearer routes and a minimal valid body for each.
        struct BearerRoute
        {
            std::string name; ///< As it appears in the sub-row IDs.
            std::string target;
            std::function<std::string(long ordinal)> body;
        };

        inline const std::vector<BearerRoute>& bearerRoutes()
        {
            static const std::vector<BearerRoute> routes {
                {"stateless", "/stateless", [](long ordinal) { return statelessBody(ordinal); }},
                {"stats", "/stats", [](long ordinal) { return "{\"ordinal\":" + std::to_string(ordinal) + "}"; }},
                {"config", "/config", [](long ordinal) { return "{\"ordinal\":" + std::to_string(ordinal) + "}"; }},
                {"stateful", "/stateful", [](long ordinal) { return "{\"ordinal\":" + std::to_string(ordinal) + "}"; }},
                {"download", "/download", [](long) { return std::string(R"({"resource_type":"config"})"); }},
                {"control", "/control", [](long) { return controlBody("notify", "5.0.0"); }},
                {"scan_vd",
                 "/scan/vd",
                 [](long) { return R"({"type":"feed_update","feed_offset":)" + std::to_string(kVdFeedOffset) + "}"; }},
            };
            return routes;
        }

        inline Headers withAuthorization(const std::string& token, Headers extra = {})
        {
            Headers headers {{"protocol-version", "1"}, {"Authorization", "Bearer " + token}};
            headers.insert(headers.end(), extra.begin(), extra.end());
            return headers;
        }

        /// A request that bears no credential: answered 401 by every bearer route.
        inline std::string unauthenticatedStateless()
        {
            return post("/stateless", {{"protocol-version", "1"}}, statelessBody(900));
        }

        /// The same request on @p route without its credential: the route's target, a valid body (ordinal
        /// 2, so a forwarded one is told apart) and the version header, no Authorization.
        inline std::string unauthenticatedOn(const BearerRoute& route)
        {
            return post(route.target, {{"protocol-version", "1"}}, route.body(2));
        }

        inline std::function<std::string(AgentListenerHarness&)>
        expectHttp(std::function<bool(const remoted::http::HttpServerConfig&)> holds, std::string what)
        {
            return [holds = std::move(holds), what = std::move(what)](AgentListenerHarness& harness) -> std::string
            {
                return holds(harness.httpConfig()) ? std::string {} : what;
            };
        }

        constexpr std::size_t KiB = 1024;
        constexpr std::size_t MiB = 1024 * 1024;

        // --- Frames ---------------------------------------------------------------------------------

        inline FrameSpec statelessUndeclaredFrame()
        {
            return {"stateless.window16",
                    FrameSpec::Shape::WindowLog16NoSize,
                    [] { return compressibleOfSize(31, 4 * KiB); },
                    64 * KiB,
                    std::nullopt};
        }

        inline FrameSpec statelessDeclaredFrame()
        {
            return {"stateless.single",
                    FrameSpec::Shape::SingleSegment,
                    [] { return compressibleOfSize(32, 4 * KiB); },
                    4 * KiB,
                    4 * KiB};
        }

        inline FrameSpec corruptFrame()
        {
            return {"corrupt", FrameSpec::Shape::Corrupt, [] { return std::string {}; }, std::nullopt, std::nullopt};
        }

        inline FrameSpec overDecodedCapFrame()
        {
            return {"stateless.over_cap",
                    FrameSpec::Shape::WindowLog16NoSize,
                    [] { return compressibleOfSize(33, MiB + 1); },
                    64 * KiB,
                    std::nullopt};
        }

        inline FrameSpec windowReservationFrame()
        {
            return {"stateless.window_reservation",
                    FrameSpec::Shape::WindowLog16NoSize,
                    [] { return compressibleOfSize(34, 2 * KiB); },
                    64 * KiB,
                    std::nullopt};
        }

        inline FrameSpec statefulUndeclaredFrame()
        {
            return {"stateful.window16",
                    FrameSpec::Shape::WindowLog16NoSize,
                    [] { return compressibleOfSize(35, 524288); },
                    64 * KiB,
                    std::nullopt};
        }

        inline FrameSpec statefulSingleSegmentFrame()
        {
            return {"stateful.single",
                    FrameSpec::Shape::SingleSegment,
                    [] { return compressibleOfSize(36, 524288); },
                    524288,
                    524288};
        }

        /// Every frame the table sends, for the frame checks of WireCasesTest.
        inline std::vector<FrameSpec> allFrames()
        {
            return {statelessUndeclaredFrame(),
                    statelessDeclaredFrame(),
                    corruptFrame(),
                    overDecodedCapFrame(),
                    windowReservationFrame(),
                    statefulUndeclaredFrame(),
                    statefulSingleSegmentFrame()};
        }

        /// What a served request of agent A carrying @p frame must make @p service receive at @p target:
        /// one request with the plain text the frame was made from.
        inline ExpectedForward decodedTo(ForwardService service, std::string target, const FrameSpec& frame)
        {
            return {service, std::move(target), agentA().canonical, frame.plain};
        }

        inline std::string zstdStateless(const TestAgent& agent, const FrameSpec& frame, Headers extra = {})
        {
            Headers headers = agentHeaders(agent);
            headers.emplace_back("Content-Encoding", "zstd");
            headers.insert(headers.end(), extra.begin(), extra.end());
            return post("/stateless", std::move(headers), makeFrame(frame));
        }

        // --- Scripted sequences (helpers) -----------------------------------------------------------

        /// Opens a connection and writes @p bytes on it without reading: a holder or an upload in
        /// progress. Null when the handshake or the write failed.
        inline std::unique_ptr<WireTlsClient> openAndWrite(AgentListenerHarness& harness, const std::string& bytes)
        {
            auto client = std::make_unique<WireTlsClient>(harness.port());
            if (!client->connect() || !client->write(bytes))
            {
                return nullptr;
            }
            return client;
        }

        /// A sub-row that only reuses the request of another (scripts send these themselves).
        inline Subrow scripted(std::string id, std::string input, std::function<std::vector<std::string>()> request)
        {
            Subrow row;
            row.id = std::move(id);
            row.input = std::move(input);
            row.request = std::move(request);
            return row;
        }

        /// The per-agent slot's 503, recognised by its status line and body alone: its header fields
        /// are the frozen rows' business, which assert them where the 503 is an outcome.
        inline bool isSlot503(const WireResponse& response)
        {
            return response.statusLine == "HTTP/1.1 503 Service Unavailable" &&
                   response.body == R"({"error":"Service unavailable","code":503})";
        }

        /**
         * @brief A sub-row's plain run, once, after the per-agent limiter has no slot taken (the slot of
         *        an answered request is released just after its response is handed over, so the wait
         *        is on the limiter, not on the wire). Marks `attempts=1`.
         *
         * The probe's ordinal must then have reached the engine exactly once: a request processed
         * twice downstream fails here even when its answer matches.
         */
        inline Observation
        runOnceAfterSlotRelease(AgentListenerHarness& harness, const Subrow& row, PersistenceMode mode)
        {
            if (!harness.awaitAgentSlotsReleased(Millis {3000}))
            {
                return detail::failed(row.id,
                                      "the per-agent limiter still had " +
                                          std::to_string(harness.agentLimiter().trackedAgents()) +
                                          " agent(s) with a slot taken after 3 s");
            }
            std::optional<long> ordinal;
            try
            {
                const auto pieces = row.request();
                ordinal = pieces.empty() ? std::nullopt : ordinalOf(std::string {}, pieces.front());
            }
            catch (const std::exception& e)
            {
                return detail::failed(row.id, std::string("generation: ") + e.what());
            }
            if (!ordinal)
            {
                return detail::failed(row.id, "the probe carries no ordinal");
            }
            auto observation = runSubrow(harness, row, mode);
            observation.mark("attempts=1");
            if (observation.failure.empty())
            {
                const auto requests = harness.engine().requests();
                const auto arrivals =
                    std::count_if(requests.begin(),
                                  requests.end(),
                                  [&](const RecordedRequest& request) { return request.ordinal == ordinal; });
                if (arrivals != 1)
                {
                    observation.failure = "the probe's ordinal " + std::to_string(*ordinal) + " reached the engine " +
                                          std::to_string(arrivals) + " time(s), expected exactly once";
                }
            }
            return observation;
        }

        /**
         * @brief Marks @p milestone only when @p held -- the hold it names, counted after the sub-row ran
         *        -- is still exactly one; otherwise the observation fails, naming the milestone.
         */
        inline void markHeldAfter(Observation& observation, const std::string& milestone, std::size_t held)
        {
            if (held == 1)
            {
                observation.mark(milestone);
                return;
            }
            if (observation.failure.empty())
            {
                observation.failure =
                    milestone + ": " + std::to_string(held) + " request(s) held after the sub-row, expected 1";
            }
        }

        /// Watches the test thread's scheduling: the longest gap between two ticks of a 10 ms timer.
        class PauseWatcher
        {
        public:
            PauseWatcher()
                : m_thread {[this] { run(); }}
            {
            }
            ~PauseWatcher()
            {
                {
                    std::lock_guard<std::mutex> lock {m_mutex};
                    m_stop = true;
                }
                m_cv.notify_all();
                m_thread.join();
            }
            Millis longestPause()
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                return m_longest;
            }

        private:
            void run()
            {
                std::unique_lock<std::mutex> lock {m_mutex};
                auto last = SteadyClock::now();
                // A timed wait on the stop predicate: the watcher's tick, not a synchronisation.
                while (!m_cv.wait_for(lock, Millis {10}, [this] { return m_stop; }))
                {
                    const auto now = SteadyClock::now();
                    m_longest = std::max(m_longest, std::chrono::duration_cast<Millis>(now - last) - Millis {10});
                    last = now;
                }
            }
            std::mutex m_mutex;
            std::condition_variable m_cv;
            bool m_stop {false};
            Millis m_longest {0};
            std::thread m_thread;
        };
    } // namespace cases

    // ---------------------------------------------------------------------------------------------
    // Scripts
    // ---------------------------------------------------------------------------------------------

    namespace scripts
    {
        using namespace cases;

        /// T5 (and T11's 503): a 64 KiB body held by /test/budget fills a 68 KiB budget.
        inline void configureBudget(remoted_module_config_t& config)
        {
            config.http_max_body_size = static_cast<long>(64 * KiB);
            config.max_inflight_bytes = static_cast<long long>(68 * KiB);
        }

        /// Holds a 64 KiB request in /test/budget (with @p headers); null when it was not held in time.
        inline std::unique_ptr<WireTlsClient>
        holdBudget(AgentListenerHarness& harness, std::size_t bodySize, Observation& note, Headers headers = {})
        {
            // The hold takes the whole budget, and the reservation of a request already answered is
            // returned after its response has been written: wait for it before sending the hold.
            harness.awaitCountedRequestsInFlight(0, Millis {3000});
            auto holder = openAndWrite(
                harness,
                post(std::string(kBudgetRoute) + "?ordinal=1", std::move(headers), std::string(bodySize, 'b')));
            if (holder && harness.awaitHeld(TestRoute::Budget, 1, Millis {5000}))
            {
                note.mark("budget.held");
                return holder;
            }
            note.failure = "the budget hold was never admitted";
            return nullptr;
        }

        /// Every sub-row of @p wireCase failed with the same reason (the harness did not start).
        inline std::vector<Observation> allFailed(const WireCase& wireCase, const std::string& why)
        {
            std::vector<Observation> out;
            for (const auto& row : wireCase.subrows)
            {
                out.push_back(detail::failed(row.id, why));
            }
            return out;
        }

        /// T5: the control without a hold; then, with 64 KiB held in the counting route, the shed
        /// request and the exempt probe.
        inline std::vector<Observation>
        t5(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            auto config = baseModuleConfig();
            configureBudget(config);
            std::string error;
            auto harness = detail::startHarness(profile, config, error);
            if (!harness)
            {
                return allFailed(wireCase, "harness: " + error);
            }
            const auto guard = harness->releaseOnExit();
            std::vector<Observation> out;
            out.push_back(runSubrow(*harness, wireCase.subrow("T5.control_no_hold"), modeOf("T5.control_no_hold")));

            // The holder carries an Authorization field no route interprets: what it holds is counted
            // against the budget whatever the request bears.
            Observation holdNote;
            const auto holder =
                holdBudget(*harness, 64 * KiB, holdNote, {{"Authorization", "Inert wire-budget-holder"}});
            for (const auto* id : {"T5.budget_503", "T5.exempt_probe"})
            {
                if (!holder)
                {
                    out.push_back(detail::failed(id, holdNote.failure));
                    continue;
                }
                auto observation = runSubrow(*harness, wireCase.subrow(id), modeOf(id));
                if (harness->heldCount(TestRoute::Budget) == 1)
                {
                    observation.milestones.insert(
                        observation.milestones.begin(), holdNote.milestones.begin(), holdNote.milestones.end());
                }
                else
                {
                    markHeldAfter(observation, "budget.held", harness->heldCount(TestRoute::Budget));
                }
                out.push_back(std::move(observation));
            }
            return out;
        }

        /// T7: one deadline sub-row, measured with two marks and a pause watcher (repeated once when
        /// the measure falls outside the window during a pause; inconclusive the second time).
        inline Observation t7One(const BackendProfile& profile, const Subrow& row)
        {
            for (int attempt = 1; attempt <= 2; ++attempt)
            {
                std::string error;
                auto harness = detail::startHarness(profile, detail::configFor(row), error);
                if (!harness)
                {
                    return detail::failed(row.id, "harness: " + error);
                }
                const auto guard = harness->releaseOnExit();
                PauseWatcher watcher;

                Observation observation;
                observation.id = row.id;
                detail::noteDeadlines(observation, *harness);
                const auto started = SteadyClock::now();
                const auto pieces = row.request();
                WireTlsClient client {harness->port()};
                observation.mark("before.handshake");
                if (!client.connect())
                {
                    observation.failure = "connect: " + client.readSide().describe();
                    return observation;
                }
                observation.milestones.push_back({"tls.handshake", client.handshakeDoneAt()});
                // Every piece but the last goes first; the last completes the request. Split in more than
                // one piece, the request waits before its last one through a window of silence (longer than
                // the request deadline, shorter than the read deadline), and must then reach the deferring
                // route: the request deadline is measured from that last octet.
                const bool split = pieces.size() > 1;
                bool whole = true;
                for (std::size_t i = 0; i < pieces.size(); ++i)
                {
                    if (i + 1 == pieces.size())
                    {
                        if (split && !detail::expectSilence(observation,
                                                            client,
                                                            Millis {2500},
                                                            "silence",
                                                            "bytes arrived or the transport ended before the "
                                                            "final piece was sent"))
                        {
                            detail::finish(observation, client, started);
                            return observation;
                        }
                        observation.mark("before.final.piece");
                    }
                    observation.requestBytes += pieces[i].size();
                    whole = client.write(pieces[i]) && whole;
                }
                if (pieces.empty())
                {
                    observation.mark("before.final.piece");
                }
                if (whole && client.writeSide().bytes == observation.requestBytes)
                {
                    observation.mark("request.sent");
                }
                if (split)
                {
                    if (!harness->awaitHeld(TestRoute::Hold, 1, Millis {5000}))
                    {
                        observation.failure = "the request never reached the deferring route";
                        detail::finish(observation, client, started);
                        return observation;
                    }
                    observation.mark("route.held");
                }
                const auto outcome = client.readResponse(Millis {6000});
                observation.kind = outcome.status == ReadStatus::TransportEnd ? OutcomeKind::TransportEnd
                                   : outcome.status == ReadStatus::Timeout && outcome.partial.empty()
                                       ? OutcomeKind::Silence
                                       : OutcomeKind::Failure;
                if (outcome.status == ReadStatus::Complete)
                {
                    observation.responses.push_back({*outcome.response, WallClock::now()});
                    observation.kind = OutcomeKind::Response;
                }
                detail::finish(observation, client, started);

                if (observation.kind != OutcomeKind::TransportEnd || !observation.reached("request.sent"))
                {
                    return observation;
                }
                // The window: at least 1 s from the mark before the client's milestone, at most 3.5 s
                // from the milestone itself.
                const bool fourth = pieces.size() > 1 || row.id == "T7.request.deferred_route";
                const auto lowerMark = *observation.at(fourth ? "before.final.piece" : "before.handshake");
                const auto upperMark = *observation.at(fourth ? "request.sent" : "tls.handshake");
                const auto end = client.endedAt();
                const bool inWindow = end - lowerMark >= Millis {1000} && end - upperMark <= Millis {3500};
                const auto pause = watcher.longestPause();
                observation.mark("pause.max=" + std::to_string(pause.count()) + "ms");
                if (inWindow || pause < Millis {200})
                {
                    return observation; // in the window, or out of it with no pause to blame
                }
                if (attempt == 2)
                {
                    observation.failure = "inconclusive: outside the window twice with scheduling pauses of " +
                                          std::to_string(pause.count()) + " ms";
                    return observation;
                }
            }
            return detail::failed(row.id, "unreachable");
        }

        inline std::vector<Observation> t7(const BackendProfile& profile, const WireCase& wireCase, const ModeOf&)
        {
            std::vector<Observation> out;
            for (const auto& row : wireCase.subrows)
            {
                out.push_back(t7One(profile, row));
            }
            return out;
        }

        /// T10 with pipelining (d >= 2): batches of n = min(d, pending), the later responses sent first
        /// and the first kept back 300 ms more, during which nothing may reach the reader.
        inline Observation t10Pipelined(AgentListenerHarness& harness, const Subrow& row, std::size_t depth)
        {
            Observation observation;
            observation.id = row.id;
            const auto started = SteadyClock::now();
            WireTlsClient client {harness.port()};
            if (!client.connect())
            {
                observation.failure = "connect: " + client.readSide().describe();
                return observation;
            }
            observation.milestones.push_back({"tls.handshake", client.handshakeDoneAt()});
            const auto sentAt = WallClock::now();
            // Six requests, one write; the read is armed from here on.
            detail::sendRequest(observation, client, row.request());
            observation.kind = OutcomeKind::Response;

            std::vector<long> pending {1, 2, 3, 4, 5, 6};
            int batch = 0;
            while (!pending.empty() && observation.failure.empty())
            {
                const auto n = std::min(depth, pending.size());
                const std::vector<long> expected(pending.begin(), pending.begin() + static_cast<long>(n));
                const auto tag = "batch." + std::to_string(batch);
                if (!harness.awaitHeld(TestRoute::Hold, n, Millis {5000}))
                {
                    observation.failure = tag + ": held " + std::to_string(harness.heldCount(TestRoute::Hold)) +
                                          ", expected " + std::to_string(n);
                    break;
                }
                const auto held = harness.heldOrdinals();
                std::string heldText;
                for (const auto ordinal : held)
                {
                    heldText += std::to_string(ordinal) + ",";
                }
                observation.mark(tag + ".held=" + heldText);
                if (!harness.awaitHeld(TestRoute::Hold, n + 1, Millis {300}))
                {
                    observation.mark(tag + ".no_more_after_300ms");
                }
                for (std::size_t i = n; i-- > 1;)
                {
                    harness.sendHeld(expected[i], ordinalResponse(expected[i] * 100));
                }
                observation.mark(tag + ".later_sent");
                if (!detail::expectSilence(observation,
                                           client,
                                           Millis {300},
                                           tag + ".nothing_before_the_first",
                                           "bytes arrived while the first response was held"))
                {
                    break;
                }
                harness.sendHeld(expected[0], ordinalResponse(expected[0] * 100));
                for (std::size_t i = 0; i < n; ++i)
                {
                    if (!detail::readOne(observation, client, Millis {5000}, sentAt))
                    {
                        break;
                    }
                }
                pending.erase(pending.begin(), pending.begin() + static_cast<long>(n));
                ++batch;
            }
            detail::finish(observation, client, started);
            return observation;
        }

        /// T10 without pipelining (d = 1): one request at a time. Written for a backend that has no
        /// pipelining; not run against the reference backend.
        inline Observation t10Serial(AgentListenerHarness& harness, const Subrow& row)
        {
            Observation observation;
            observation.id = row.id;
            const auto started = SteadyClock::now();
            WireTlsClient client {harness.port()};
            if (!client.connect())
            {
                observation.failure = "connect: " + client.readSide().describe();
                return observation;
            }
            observation.milestones.push_back({"tls.handshake", client.handshakeDoneAt()});
            const auto sentAt = WallClock::now();
            detail::sendRequest(observation, client, row.request());
            observation.kind = OutcomeKind::Response;
            for (long ordinal = 1; ordinal <= 6; ++ordinal)
            {
                if (!harness.awaitHeld(TestRoute::Hold, 1, Millis {5000}) ||
                    harness.heldOrdinals() != std::vector<long> {ordinal})
                {
                    observation.failure = "ordinal " + std::to_string(ordinal) + " was not held alone";
                    break;
                }
                if (!harness.awaitHeld(TestRoute::Hold, 2, Millis {300}))
                {
                    observation.mark("ordinal." + std::to_string(ordinal) + ".alone");
                }
                harness.sendHeld(ordinal, ordinalResponse(ordinal * 100));
                if (!detail::readOne(observation, client, Millis {5000}, sentAt))
                {
                    break;
                }
            }
            detail::finish(observation, client, started);
            return observation;
        }

        inline std::vector<Observation> t10(const BackendProfile& profile, const WireCase& wireCase, const ModeOf&)
        {
            std::vector<Observation> out;
            for (const auto& row : wireCase.subrows)
            {
                const auto config = detail::configFor(row);
                std::string error;
                auto harness = detail::startHarness(profile, config, error);
                if (!harness)
                {
                    out.push_back(detail::failed(row.id, "harness: " + error));
                    continue;
                }
                const auto guard = harness->releaseOnExit();
                const auto depth = profile.effectivePipelineDepth(config);
                out.push_back(depth >= 2 ? t10Pipelined(*harness, row, depth) : t10Serial(*harness, row));
            }
            return out;
        }

        /// T11: a second request after each outcome; the 503 mounted as in T5.
        inline std::vector<Observation>
        t11(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            std::vector<Observation> out;
            std::string error;
            {
                auto harness = detail::startHarness(profile, baseModuleConfig(), error);
                for (const auto* id :
                     {"T11.after_200", "T11.after_202", "T11.after_400", "T11.after_401", "T11.after_404"})
                {
                    out.push_back(harness ? runSubrow(*harness, wireCase.subrow(id), modeOf(id))
                                          : detail::failed(id, "harness: " + error));
                }
            }
            auto config = baseModuleConfig();
            configureBudget(config);
            auto harness = detail::startHarness(profile, config, error);
            if (!harness)
            {
                out.push_back(detail::failed("T11.after_503", "harness: " + error));
                return out;
            }
            const auto guard = harness->releaseOnExit();
            Observation holdNote;
            const auto holder = holdBudget(*harness, 64 * KiB, holdNote);
            out.push_back(holder ? runSubrow(*harness, wireCase.subrow("T11.after_503"), modeOf("T11.after_503"))
                                 : detail::failed("T11.after_503", holdNote.failure));
            return out;
        }

        /// T17: `Upgrade` to the deferring route under a 1 s request deadline.
        inline std::vector<Observation>
        t17(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            const auto& row = wireCase.subrows.front();
            std::string error;
            auto harness = detail::startHarness(profile, detail::configFor(row), error);
            if (!harness)
            {
                return {detail::failed(row.id, "harness: " + error)};
            }
            const auto guard = harness->releaseOnExit();
            Observation observation;
            observation.id = row.id;
            detail::noteDeadlines(observation, *harness);
            const auto started = SteadyClock::now();
            WireTlsClient client {harness->port()};
            if (!client.connect())
            {
                observation.failure = "connect: " + client.readSide().describe();
                return {observation};
            }
            const auto sentAt = WallClock::now();
            detail::sendRequest(observation, client, row.request());
            if (profile.upgradeReachesTheRoute)
            {
                if (!harness->awaitHeld(TestRoute::Hold, 1, Millis {5000}))
                {
                    observation.failure = "the request never reached the deferring route";
                    detail::finish(observation, client, started);
                    return {observation};
                }
                observation.mark("route.held");
                // 3.5 s counted from awaitHeld(1), the responder kept by the guard: a byte in this
                // window fails at once; an end of the transport is an outcome.
                const auto outcome = client.readResponse(Millis {3500});
                if (outcome.status == ReadStatus::Timeout && outcome.partial.empty() && client.readPending())
                {
                    observation.kind = OutcomeKind::Silence;
                }
                else if (outcome.status == ReadStatus::TransportEnd)
                {
                    observation.kind = OutcomeKind::TransportEnd;
                }
                else
                {
                    observation.kind = OutcomeKind::Failure;
                    observation.failure = "route.held: bytes arrived while the route held the request: '" +
                                          (outcome.response ? outcome.response->statusLine : outcome.partial) + "'";
                }
            }
            else
            {
                // Refused before the route: read the answer and the end directly, then prove nobody
                // entered the route.
                observation.kind = OutcomeKind::Response;
                if (detail::readOne(observation, client, Millis {5000}, sentAt))
                {
                    detail::probePersistence(observation, client, modeOf(row.id), row.followUp);
                }
                if (harness->heldCount(TestRoute::Hold) == 0)
                {
                    observation.mark("route.never.entered");
                }
            }
            detail::finish(observation, client, started);
            return {observation};
        }

        /**
         * @brief T18: one worker, busy; 16 requests for the pool on 16 connections that stay connected.
         *
         * One observation per connection goes to `connections` (its response, unread bytes, ALPN and end
         * cause), each compared by assertFrozen() on its own; the sub-row's observation keeps the
         * sequence's milestones and, without a bound, every connection's response in connection order.
         */
        inline std::vector<Observation> t18(const BackendProfile& profile, const WireCase& wireCase, const ModeOf&)
        {
            const auto& row = wireCase.subrows.front();
            const auto config = detail::configFor(row);
            std::string error;
            auto harness = detail::startHarness(profile, config, error);
            if (!harness)
            {
                return {detail::failed(row.id, "harness: " + error)};
            }
            const auto guard = harness->releaseOnExit();
            Observation observation;
            observation.id = row.id;
            const auto started = SteadyClock::now();

            auto blocker = openAndWrite(*harness, post(kBlockRoute, {}, R"({"ordinal":0})"));
            if (!blocker || !harness->awaitHeld(TestRoute::Block, 1, Millis {5000}))
            {
                observation.failure = "the worker was never blocked";
                return {observation};
            }
            observation.mark("worker.blocked");

            std::vector<std::unique_ptr<WireTlsClient>> clients;
            const auto sentAt = WallClock::now();
            for (long ordinal = 1; ordinal <= 16; ++ordinal)
            {
                auto client =
                    openAndWrite(*harness, post(kPoolRoute, {}, "{\"ordinal\":" + std::to_string(ordinal) + "}"));
                if (!client)
                {
                    observation.failure = "connection " + std::to_string(ordinal) + " failed";
                    return {observation};
                }
                clients.push_back(std::move(client));
            }
            observation.mark("requests.sent");
            std::vector<Observation> connections(clients.size());
            for (std::size_t i = 0; i < connections.size(); ++i)
            {
                connections[i].id = row.id;
                connections[i].kind = OutcomeKind::Response;
            }
            const auto finishAll = [&]
            {
                for (std::size_t i = 0; i < clients.size(); ++i)
                {
                    detail::finish(connections[i], *clients[i], started);
                }
                detail::finish(observation, *clients.front(), started);
                observation.connections = std::move(connections);
            };

            const auto bound = profile.workerQueueBound(config);
            if (!bound)
            {
                // Nothing may come back while the worker is busy: one 300 ms window for the first
                // connection, then a short look at each of the others (their bytes would be buffered).
                bool silent = clients.front()->silentFor(Millis {300});
                for (std::size_t i = 1; i < clients.size(); ++i)
                {
                    silent = clients[i]->silentFor(Millis {20}) && silent;
                }
                if (!silent)
                {
                    observation.failure = "silence.while.blocked: bytes arrived while the worker was blocked";
                    finishAll();
                    return {observation};
                }
                // The silence above is checked connection by connection; what closes the gap between
                // those checks and the release is the pool route itself: none of its handlers may have
                // been entered before the blocked worker was let go.
                if (const auto early = harness->releaseBlocked(); early != 0)
                {
                    observation.failure = "pool.entered.before.release: " + std::to_string(early) +
                                          " /test/pool handler(s) ran while the worker was blocked";
                    finishAll();
                    return {observation};
                }
                observation.mark("silence.while.blocked");
                observation.kind = OutcomeKind::Response;
                for (std::size_t i = 0; i < clients.size(); ++i)
                {
                    auto& connection = connections[i];
                    if (!detail::readOne(connection, *clients[i], Millis {5000}, sentAt))
                    {
                        // As readOne() judges a single connection: an end before any response is an
                        // outcome, anything else a failure naming the connection.
                        if (observation.responses.empty() && connection.kind == OutcomeKind::TransportEnd)
                        {
                            observation.kind = OutcomeKind::TransportEnd;
                        }
                        else
                        {
                            observation.failure = "connection " + std::to_string(i + 1) + ": " +
                                                  toString(connection.kind) +
                                                  (connection.failure.empty() ? "" : " " + connection.failure);
                        }
                        break;
                    }
                    observation.responses.push_back(connection.responses.back());
                    observation.mark("response." + std::to_string(observation.responses.size() - 1));
                }
            }
            else
            {
                // With a bound q: the worker stays blocked until the refusals were read. Only the refusals,
                // all alike, go to `responses`; how many were refused and served goes to the milestones
                // (`refused=<n>`, `served=<m>`) and each connection is marked `refused` or `served`, so
                // assertFrozen() checks the counts across the connections, never which connection won.
                // Written for a bounded backend; not run against the reference one. A refusal is a
                // response with the status line and body of the frozen row the profile gives for this
                // sub-row (its responses are the refusals).
                std::optional<ExpectedResponse> refusal;
                if (const auto it = profile.exceptions.find(row.id);
                    it != profile.exceptions.end() && !it->second.expected.expect.responses.empty())
                {
                    refusal = it->second.expected.expect.responses.front();
                }
                const auto isRefusal = [&refusal](const WireResponse& wire)
                {
                    return refusal && wire.statusLine == refusal->statusLine && wire.body == refusal->body;
                };
                observation.kind = OutcomeKind::Response;
                std::size_t refused = 0;
                for (std::size_t i = 0; i < clients.size() && observation.failure.empty(); ++i)
                {
                    const auto outcome = clients[i]->readResponse(Millis {500});
                    if (outcome.status != ReadStatus::Complete)
                    {
                        continue;
                    }
                    if (!isRefusal(*outcome.response))
                    {
                        observation.failure = "connection " + std::to_string(i + 1) +
                                              ": an answer while the worker was blocked that is not a refusal: " +
                                              outcome.response->statusLine + " " + outcome.response->body;
                        break;
                    }
                    connections[i].responses.push_back({*outcome.response, sentAt});
                    connections[i].mark("refused");
                    observation.responses.push_back({*outcome.response, sentAt});
                    ++refused;
                }
                observation.mark("refused=" + std::to_string(refused));
                if (const auto early = harness->releaseBlocked(); early != 0 && observation.failure.empty())
                {
                    observation.failure = "pool.entered.before.release: " + std::to_string(early) +
                                          " /test/pool handler(s) ran while the worker was blocked";
                }
                std::size_t servedCount = 0;
                for (std::size_t i = 0; i < clients.size() && observation.failure.empty(); ++i)
                {
                    auto& connection = connections[i];
                    if (connection.reached("refused"))
                    {
                        continue;
                    }
                    if (!detail::readOne(connection, *clients[i], Millis {5000}, sentAt))
                    {
                        observation.failure = "connection " + std::to_string(i + 1) + ": not served (" +
                                              toString(connection.kind) + " " + connection.failure + ")";
                        break;
                    }
                    connection.mark("served");
                    ++servedCount;
                }
                observation.mark("served=" + std::to_string(servedCount));
            }
            finishAll();
            return {observation};
        }

        /// Selects agent A's requests whose ordinal is below 100: probes use ordinals from 100 up,
        /// outside every hold.
        inline FakeHttpService::Predicate agentAHeld(std::optional<long> ordinal = std::nullopt)
        {
            return [ordinal](const RecordedRequest& request)
            {
                return request.agentId == agentA().canonical && request.ordinal &&
                       (ordinal ? *request.ordinal == *ordinal : *request.ordinal < 100);
            };
        }

        /**
         * @brief Holds a /stateless of agent A (ordinal @p ordinal) in the engine: once the per-agent
         *        limiter has no slot taken (the slot of A's previous request is released just after its
         *        response is handed over), one request, held by the engine within a deadline. Null when
         *        it was never held.
         */
        inline std::unique_ptr<WireTlsClient> holdAgentA(AgentListenerHarness& harness, long ordinal)
        {
            harness.engine().holdWhere(agentAHeld(ordinal));
            if (!harness.awaitAgentSlotsReleased(Millis {3000}))
            {
                return nullptr;
            }
            auto holder = openAndWrite(harness, agentRequest(agentA(), "/stateless", statelessBody(ordinal)));
            if (!holder || !harness.engine().awaitHeldCount(1, Millis {4000}))
            {
                return nullptr;
            }
            return holder;
        }

        /// G4: agent A at its cap of 1.
        inline std::vector<Observation>
        g4(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            const auto config = detail::configFor(wireCase.subrows.front());
            std::string error;
            auto harness = detail::startHarness(profile, config, error);
            if (!harness)
            {
                return allFailed(wireCase, "harness: " + error);
            }
            const auto guard = harness->releaseOnExit();
            std::vector<Observation> out;
            out.push_back(runSubrow(*harness, wireCase.subrow("G4.control_no_hold"), modeOf("G4.control_no_hold")));

            auto holder = holdAgentA(*harness, 1);
            for (const auto* id : {"G4.second_of_a", "G4.one_of_b"})
            {
                if (!holder)
                {
                    out.push_back(detail::failed(id, "agent A's request was never held by the engine"));
                    continue;
                }
                auto observation = runSubrow(*harness, wireCase.subrow(id), modeOf(id));
                markHeldAfter(observation, "service.held", harness->engine().heldCount());
                out.push_back(std::move(observation));
            }
            harness->engine().releaseWhere(agentAHeld());
            if (holder)
            {
                holder->readResponse(Millis {5000});
            }
            return out;
        }

        /// G5: every coding outcome; the window reservation against a budget a held request shrinks.
        inline std::vector<Observation>
        g5(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            std::vector<Subrow> plain;
            for (const auto& row : wireCase.subrows)
            {
                if (row.id.rfind("G5.window_reservation", 0) != 0)
                {
                    plain.push_back(row);
                }
            }
            auto out = runSharingHarness(profile, plain, modeOf);

            const auto& control = wireCase.subrow("G5.window_reservation.control");
            const auto& held = wireCase.subrow("G5.window_reservation.held");
            std::string error;
            auto harness = detail::startHarness(profile, detail::configFor(control), error);
            if (!harness)
            {
                out.push_back(detail::failed(control.id, "harness: " + error));
                out.push_back(detail::failed(held.id, "harness: " + error));
                return out;
            }
            const auto guard = harness->releaseOnExit();
            out.push_back(runSubrow(*harness, control, modeOf(control.id)));
            Observation holdNote;
            const auto holder = holdBudget(*harness, 256 * KiB, holdNote);
            auto observation =
                holder ? runSubrow(*harness, held, modeOf(held.id)) : detail::failed(held.id, holdNote.failure);
            if (!holder || harness->heldCount(TestRoute::Budget) == 1)
            {
                observation.milestones.insert(
                    observation.milestones.begin(), holdNote.milestones.begin(), holdNote.milestones.end());
            }
            else
            {
                markHeldAfter(observation, "budget.held", harness->heldCount(TestRoute::Budget));
            }
            out.push_back(std::move(observation));
            return out;
        }

        /// G6: agent A's byte share across its requests.
        inline std::vector<Observation>
        g6(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            const auto config = detail::configFor(wireCase.subrows.front());
            std::string error;
            auto harness = detail::startHarness(profile, config, error);
            if (!harness)
            {
                return allFailed(wireCase, "harness: " + error);
            }
            const auto guard = harness->releaseOnExit();
            std::vector<Observation> out;
            for (const auto* id : {"G6.stateful_alone", "G6.single_segment_alone"})
            {
                out.push_back(runSubrow(*harness, wireCase.subrow(id), modeOf(id)));
            }

            const auto holder = holdAgentA(*harness, 1);
            if (holder)
            {
                const auto* id = "G6.stateful_with_held_stateless";
                auto observation = runSubrow(*harness, wireCase.subrow(id), modeOf(id));
                markHeldAfter(observation, "service.held", harness->engine().heldCount());
                out.push_back(std::move(observation));
            }
            else
            {
                out.push_back(detail::failed("G6.stateful_with_held_stateless", "agent A's /stateless was never held"));
            }
            harness->engine().releaseWhere(agentAHeld());
            return out;
        }

        /// G7: two failures at once, in the gateway's order; the slot state proven by its own probe.
        inline std::vector<Observation>
        g7(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            const auto config = detail::configFor(wireCase.subrows.front());
            std::string error;
            auto harness = detail::startHarness(profile, config, error);
            if (!harness)
            {
                return allFailed(wireCase, "harness: " + error);
            }
            const auto guard = harness->releaseOnExit();
            std::vector<Observation> out;
            for (const auto* id : {"G7.version_and_credential", "G7.credential_and_size"})
            {
                out.push_back(runSubrow(*harness, wireCase.subrow(id), modeOf(id)));
            }

            auto holder = holdAgentA(*harness, 1);
            for (const auto* id : {"G7.size_and_slot", "G7.slot_and_encoding", "G7.slot_probe.held"})
            {
                if (!holder)
                {
                    out.push_back(detail::failed(id, "agent A's request was never held by the engine"));
                    continue;
                }
                auto observation = runSubrow(*harness, wireCase.subrow(id), modeOf(id));
                markHeldAfter(observation, "service.held", harness->engine().heldCount());
                out.push_back(std::move(observation));
            }
            harness->engine().releaseWhere(agentAHeld());
            if (holder)
            {
                holder->readResponse(Millis {5000});
            }
            const auto* released = "G7.slot_probe.released";
            out.push_back(runOnceAfterSlotRelease(*harness, wireCase.subrow(released), modeOf(released)));
            return out;
        }

        /// G10: a rejection that waits for the declared body (or not), and the read deadline variant.
        inline std::vector<Observation>
        g10(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            std::vector<Observation> out;
            const auto& silence = wireCase.subrow("G10.headers_without_body");
            const auto& completed = wireCase.subrow("G10.body_completed");
            const auto& deadline = wireCase.subrow("G10.read_deadline");
            std::string error;
            if (auto harness = detail::startHarness(profile, detail::configFor(silence), error); !harness)
            {
                out.push_back(detail::failed(silence.id, "harness: " + error));
                out.push_back(detail::failed(completed.id, "harness: " + error));
            }
            else
            {
                const auto started = SteadyClock::now();
                WireTlsClient client {harness->port()};
                Observation first;
                first.id = silence.id;
                detail::noteDeadlines(first, *harness);
                Observation second;
                second.id = completed.id;
                detail::noteDeadlines(second, *harness);
                // Each write marked only once it went out whole.
                const auto writeMarked = [&client](Observation& observation, const std::string& bytes, const char* name)
                {
                    observation.requestBytes = bytes.size();
                    const auto before = client.writeSide().bytes;
                    if (client.write(bytes) && client.writeSide().bytes - before == bytes.size())
                    {
                        observation.mark(name);
                    }
                };
                if (!client.connect())
                {
                    first.failure = "connect: " + client.readSide().describe();
                    second.failure = first.failure;
                }
                else if (profile.rejectionAt == RejectionAt::AfterBody)
                {
                    writeMarked(first, silence.request().front(), "headers.sent");
                    if (detail::expectSilence(first,
                                              client,
                                              silence.window,
                                              "silence",
                                              "bytes arrived before the declared body was sent"))
                    {
                        first.kind = OutcomeKind::Silence;
                    }
                    detail::finish(first, client, started);
                    if (!first.failure.empty())
                    {
                        second.failure = "the silence before the body did not hold";
                    }
                    else
                    {
                        const auto bodySentAt = WallClock::now();
                        writeMarked(second, completed.request().front(), "body.sent");
                        second.kind = OutcomeKind::Response;
                        if (detail::readOne(second, client, Millis {5000}, bodySentAt))
                        {
                            detail::probePersistence(second, client, modeOf(completed.id), completed.followUp);
                        }
                        detail::finish(second, client, started);
                    }
                }
                else
                {
                    // Rejected by the head: the answer comes without the body. The first sub-row reads it
                    // within its window; the second is the rest of that sequence -- the body never sent,
                    // the same answer, and then the end of the connection.
                    const auto sentAt = WallClock::now();
                    writeMarked(first, silence.request().front(), "headers.sent");
                    first.kind = OutcomeKind::Response;
                    detail::readOne(first, client, silence.window, sentAt);
                    detail::finish(first, client, started);
                    second.mark("body.withheld");
                    second.kind = first.kind;
                    second.responses = first.responses;
                    second.persistence = client.awaitEnd(Millis {5000}) ? Persistence::Closes : Persistence::NotProbed;
                    detail::finish(second, client, started);
                }
                out.push_back(std::move(first));
                out.push_back(std::move(second));
            }

            auto variant = observeSubrow(profile, deadline, modeOf(deadline.id));
            if (profile.rejectionAt == RejectionAt::Headers && variant.failure.empty())
            {
                // Rejected by the head, the answer must arrive before the read deadline: an answer only
                // a deadline would explain is not the rejection.
                const auto sent = variant.at("request.sent");
                const auto limit = static_cast<long long>(variant.readTimeoutSec.value_or(0)) * 1000;
                if (variant.responses.empty() || !sent || variant.responses.front().wire.status() != 401 ||
                    millisBetween(*sent, variant.responses.front().wire.completedAt) >= limit)
                {
                    variant.failure = "read_deadline: no 401 before the read deadline";
                }
            }
            out.push_back(std::move(variant));
            return out;
        }

        /// G11: an upload in progress holds no slot of its agent (cap 1).
        inline std::vector<Observation>
        g11(const BackendProfile& profile, const WireCase& wireCase, const ModeOf& modeOf)
        {
            const auto config = detail::configFor(wireCase.subrows.front());
            std::string error;
            auto harness = detail::startHarness(profile, config, error);
            if (!harness)
            {
                return allFailed(wireCase, "harness: " + error);
            }
            const auto guard = harness->releaseOnExit();
            const auto started = SteadyClock::now();
            const auto body1 = statelessBody(1);
            RequestSpec headOnly;
            headOnly.target = "/stateless";
            headOnly.headers = agentHeaders(agentA());
            headOnly.contentLength = std::to_string(body1.size());
            const auto head1 = renderRequest(headOnly);

            Observation upload;
            upload.id = "G11.held_upload_503";
            Observation second;
            second.id = "G11.second_served";

            harness->engine().holdWhere(agentAHeld(2));
            auto connection1 = openAndWrite(*harness, head1);
            if (!connection1)
            {
                upload.failure = "connection 1 failed";
                return {upload,
                        detail::failed(second.id, upload.failure),
                        detail::failed("G11.probe_after_release", upload.failure)};
            }
            upload.mark("upload.headers.sent");

            std::unique_ptr<WireTlsClient> connection2;
            if (profile.slotCountedAt == SlotCountedAt::BodyReceived)
            {
                connection2 = openAndWrite(*harness, agentRequest(agentA(), "/stateless", statelessBody(2)));
                if (!connection2 || !harness->engine().awaitHeldCount(1, Millis {4000}))
                {
                    upload.failure = "connection 2 never reached the engine";
                }
                else
                {
                    const auto requests = harness->engine().requests();
                    upload.mark("service.held.ordinal=" + std::to_string(requests.empty() || !requests.back().ordinal
                                                                             ? -1
                                                                             : *requests.back().ordinal));
                    // Connection 1 must still be waiting for its body, unanswered, while connection 2 is
                    // held: a backend that took the slot at connection 2's head first would refuse
                    // connection 1 here, before its body, with the same 503 it gets afterwards.
                    const bool waiting = connection1->silentFor(Millis {300});
                    const auto sentAt = WallClock::now();
                    if (!waiting)
                    {
                        upload.failure = "connection 1 was answered or ended before its body was sent, with connection "
                                         "2 held (unread '" +
                                         connection1->unread() + "', end=" + toString(connection1->endCause()) + ")";
                    }
                    else
                    {
                        if (connection1->write(body1))
                        {
                            upload.mark("upload.body.sent");
                        }
                        upload.kind = OutcomeKind::Response;
                        detail::readOne(upload, *connection1, Millis {4000}, sentAt);
                    }
                    harness->engine().releaseWhere(agentAHeld());
                    second.kind = OutcomeKind::Response;
                    detail::readOne(second, *connection2, Millis {5000}, sentAt);
                }
            }
            else
            {
                // Slot taken at the head (written for such a backend; not run against the reference one):
                // the head of connection 1 is admitted once the per-agent limiter counts a slot of A while
                // connection 1, still without its body, is A's only request -- a read-only signal, polled
                // against a deadline -- and only then is connection 2 sent, once: it must be refused.
                const auto deadline = SteadyClock::now() + Millis {3000};
                bool admitted = harness->agentLimiter().openRequests(agentA().canonical) == 1;
                while (!admitted && SteadyClock::now() < deadline)
                {
                    std::this_thread::yield();
                    admitted = harness->agentLimiter().openRequests(agentA().canonical) == 1;
                }
                if (admitted)
                {
                    upload.mark("upload.head.admitted");
                }
                connection2 = openAndWrite(*harness, agentRequest(agentA(), "/stateless", statelessBody(2)));
                second.kind = OutcomeKind::Response;
                if (connection2)
                {
                    detail::readOne(second, *connection2, Millis {5000}, WallClock::now());
                }
                const auto sentAt = WallClock::now();
                if (connection1->write(body1))
                {
                    upload.mark("upload.body.sent");
                }
                upload.kind = OutcomeKind::Response;
                harness->engine().awaitArrivals(1, Millis {4000});
                harness->engine().releaseWhere(agentAHeld());
                detail::readOne(upload, *connection1, Millis {5000}, sentAt);
            }
            detail::finish(upload, *connection1, started);
            if (connection2)
            {
                detail::finish(second, *connection2, started);
            }
            std::vector<Observation> out;
            out.push_back(std::move(upload));
            out.push_back(std::move(second));
            const auto* probe = "G11.probe_after_release";
            out.push_back(runOnceAfterSlotRelease(*harness, wireCase.subrow(probe), modeOf(probe)));
            return out;
        }
    } // namespace scripts

    // ---------------------------------------------------------------------------------------------
    // The table
    // ---------------------------------------------------------------------------------------------

    namespace detail
    {
        using namespace cases;

        inline Subrow row(std::string id, std::string input, std::function<std::vector<std::string>()> request)
        {
            Subrow r;
            r.id = std::move(id);
            r.input = std::move(input);
            r.request = std::move(request);
            r.milestones = {"before.handshake", "tls.handshake", "request.sent", "response.0"};
            return r;
        }

        /// A probe sent only up to the byte that triggers the rejection.
        inline Subrow cutRow(std::string id,
                             std::string input,
                             std::function<std::string()> prefix,
                             std::string cut,
                             std::function<void(remoted_module_config_t&)> configure = {})
        {
            Subrow r = row(std::move(id), std::move(input), [prefix] { return one(prefix()); });
            r.cut = std::move(cut);
            r.configure = std::move(configure);
            r.milestones = {"before.handshake", "tls.handshake", "request.sent", "transport.end"};
            return r;
        }

        /// The control of a cut probe: the same prefix one octet shorter, still valid: stays open through the same
        /// reader window as its cut probe (the default), so a close the last octet did not cause shows on both.
        inline Subrow shorterRow(std::string id,
                                 std::function<std::string()> prefix,
                                 std::function<void(remoted_module_config_t&)> configure = {})
        {
            Subrow r = row(std::move(id), "the cut prefix one octet shorter", [prefix] { return one(prefix()); });
            r.configure = std::move(configure);
            r.milestones = {"before.handshake", "tls.handshake", "request.sent", "silence"};
            return r;
        }

        inline void readTimeout10(remoted_module_config_t& config)
        {
            config.http_read_timeout = 10;
        }

        /**
         * @brief The head alone of a request declaring a body one byte over maxBodySize (64 KiB), the body
         *        never sent: nothing is left in transit, so the end is the profile's close without a
         *        response. The reader's 5 s window, half the 10 s read deadline, is what tells the rejection
         *        of the declared length from the deadline: an end only the deadline would explain comes
         *        after it, as a Silence.
         */
        inline Subrow headOnlyOverCap(std::string id, std::function<void(remoted_module_config_t&)> configure)
        {
            auto r = row(std::move(id),
                         "GET / declaring Content-Length: 65537 (maxBodySize 64 KiB), the body never sent",
                         [] { return one(renderRequest({"GET", "/", "HTTP/1.1", {}, "", "65537"})); });
            r.configure = std::move(configure);
            r.checkPrecondition = expectHttp([](const remoted::http::HttpServerConfig& c)
                                             { return c.maxBodySize == 64 * KiB && c.readTimeoutSec == 10; },
                                             "maxBodySize is not 64 KiB or readTimeoutSec is not 10");
            r.window = Millis {5000};
            r.milestones = {"before.handshake", "tls.handshake", "request.sent", "transport.end"};
            return r;
        }

        inline std::vector<Subrow> t6Rows()
        {
            std::vector<Subrow> rows;
            const auto http =
                [](std::size_t remoted::http::HttpServerConfig::* field, std::size_t value, std::string what)
            {
                return expectHttp([field, value](const remoted::http::HttpServerConfig& c)
                                  { return c.*field == value; },
                                  std::move(what));
            };
            // URL: the target, query included.
            const auto target = [](std::size_t size)
            {
                return "/?p=" + std::string(size - 4, 'u');
            };
            for (const std::size_t size : {2047U, 2048U})
            {
                auto r = row("T6.url." + std::to_string(size),
                             "GET with a " + std::to_string(size) + "-byte target",
                             [target, size] { return one(get(target(size))); });
                r.configure = readTimeout10;
                r.checkPrecondition =
                    http(&remoted::http::HttpServerConfig::maxUrlSize, 2048, "maxUrlSize is not 2048");
                rows.push_back(std::move(r));
            }
            {
                auto r = cutRow(
                    "T6.url.2049",
                    "the request line up to the 2049th byte of the target",
                    [target] { return "GET " + target(2049); },
                    "last octet: target byte 2049 ('u'); on_url accumulates 2049 > 2048",
                    readTimeout10);
                r.checkPrecondition =
                    http(&remoted::http::HttpServerConfig::maxUrlSize, 2048, "maxUrlSize is not 2048");
                rows.push_back(std::move(r));
                rows.push_back(
                    shorterRow("T6.url.2049.shorter", [target] { return "GET " + target(2048); }, readTimeout10));
            }
            // Header name.
            const auto name = [](std::size_t size)
            {
                return "x-" + std::string(size - 2, 'n');
            };
            for (const std::size_t size : {255U, 256U})
            {
                auto r = row("T6.name." + std::to_string(size),
                             "GET / with a field name of " + std::to_string(size) + " bytes",
                             [name, size] { return one(get("/", {{name(size), "v"}})); });
                r.configure = readTimeout10;
                r.checkPrecondition =
                    http(&remoted::http::HttpServerConfig::maxHeaderNameSize, 256, "maxHeaderNameSize is not 256");
                rows.push_back(std::move(r));
            }
            const auto headPrefix = std::string("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n");
            {
                auto r = cutRow(
                    "T6.name.257",
                    "the head up to the 257th byte of a field name",
                    [headPrefix, name] { return headPrefix + name(257); },
                    "last octet: name byte 257 ('n'); on_header_field 257 > 256",
                    readTimeout10);
                r.checkPrecondition =
                    http(&remoted::http::HttpServerConfig::maxHeaderNameSize, 256, "maxHeaderNameSize is not 256");
                rows.push_back(std::move(r));
                rows.push_back(shorterRow(
                    "T6.name.257.shorter", [headPrefix, name] { return headPrefix + name(256); }, readTimeout10));
            }
            // Header value (inclusive limit, like the URL and the field name).
            for (const std::size_t size : {8191U, 8192U})
            {
                auto r = row("T6.value." + std::to_string(size),
                             "GET / with a field value of " + std::to_string(size) + " bytes",
                             [size] { return one(get("/", {{"x-probe", std::string(size, 'v')}})); });
                r.configure = readTimeout10;
                r.checkPrecondition =
                    http(&remoted::http::HttpServerConfig::maxHeaderValueSize, 8192, "maxHeaderValueSize is not 8192");
                rows.push_back(std::move(r));
            }
            {
                auto r = cutRow(
                    "T6.value.8193",
                    "the head up to the 8193rd byte of a field value",
                    [headPrefix] { return headPrefix + "x-probe: " + std::string(8193, 'v'); },
                    "last octet: value byte 8193 ('v'); on_header_value 8193 > 8192",
                    readTimeout10);
                r.checkPrecondition =
                    http(&remoted::http::HttpServerConfig::maxHeaderValueSize, 8192, "maxHeaderValueSize is not 8192");
                rows.push_back(std::move(r));
                rows.push_back(shorterRow(
                    "T6.value.8193.shorter",
                    [headPrefix] { return headPrefix + "x-probe: " + std::string(8192, 'v'); },
                    readTimeout10));
            }
            // Number of fields, Host included (the field the client always sends).
            const auto fields = [](std::size_t total)
            {
                Headers headers;
                for (std::size_t i = 1; i < total; ++i)
                {
                    headers.emplace_back("x-h" + std::to_string(i), "v");
                }
                return headers;
            };
            for (const std::size_t total : {63U, 64U})
            {
                auto r = row("T6.count." + std::to_string(total),
                             "GET / with " + std::to_string(total) + " fields, Host included",
                             [fields, total] { return one(get("/", fields(total))); });
                r.configure = readTimeout10;
                r.checkPrecondition =
                    http(&remoted::http::HttpServerConfig::maxHeaderCount, 64, "maxHeaderCount is not 64");
                rows.push_back(std::move(r));
            }
            const auto fieldLines = [fields](std::size_t total)
            {
                std::string out = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n";
                for (const auto& [n, v] : fields(total))
                {
                    out += n + ": " + v + "\r\n";
                }
                return out;
            };
            {
                auto r = cutRow(
                    "T6.count.65",
                    "64 whole fields, then the first byte of the 65th name",
                    [fieldLines] { return fieldLines(64) + "x"; },
                    "last octet: first byte of field 65 ('x'); on_header_field with 64 fields counted",
                    readTimeout10);
                r.checkPrecondition =
                    http(&remoted::http::HttpServerConfig::maxHeaderCount, 64, "maxHeaderCount is not 64");
                rows.push_back(std::move(r));
                rows.push_back(
                    shorterRow("T6.count.65.shorter", [fieldLines] { return fieldLines(64); }, readTimeout10));
            }
            // Body, with maxBodySize 64 KiB.
            const auto body64 = [](remoted_module_config_t& config)
            {
                readTimeout10(config);
                config.http_max_body_size = static_cast<long>(64 * KiB);
            };
            for (const std::size_t size : {65535U, 65536U, 65537U})
            {
                auto r = row("T6.body." + std::to_string(size),
                             "GET / declaring and sending a " + std::to_string(size) + "-byte body",
                             [size]
                             { return one(renderRequest({"GET", "/", "HTTP/1.1", {}, std::string(size, 'b'), ""})); });
                r.configure = body64;
                r.checkPrecondition =
                    http(&remoted::http::HttpServerConfig::maxBodySize, 64 * KiB, "maxBodySize is not 64 KiB");
                if (size == 65537U)
                {
                    r.mayLeavePendingInput = PendingInput {"headers complete (Content-Length 65537 > 65536)",
                                                           "the whole request, in one write",
                                                           "the body bytes not yet read by the server"};
                    r.milestones = {"before.handshake", "tls.handshake", "request.sent", "transport.end"};
                }
                rows.push_back(std::move(r));
            }
            rows.push_back(headOnlyOverCap("T6.body.65537.head_only", body64));
            return rows;
        }

        inline void configureFull(remoted_module_config_t& config)
        {
            config.verification_mode = REMOTED_MODULE_HTTPS_VERIFY_FULL;
        }

        inline std::vector<Subrow> t14Rows()
        {
            std::vector<Subrow> rows;
            const std::vector<std::pair<std::string, std::string>> probes {{"T14.probe.root", "/"},
                                                                           {"T14.probe.double_slash", "//"},
                                                                           {"T14.probe.triple_slash", "///"},
                                                                           {"T14.probe.query", "/?q=1"}};
            for (const auto& [id, target] : probes)
            {
                rows.push_back(row(id, "GET " + target, [target = target] { return one(get(target)); }));
            }
            const std::vector<std::pair<std::string, std::string>> letters {
                {"T14.letters.exact", "/stateless"},
                {"T14.letters.trailing_slash", "/stateless/"},
                {"T14.letters.empty_segment", "//stateless"},
                {"T14.letters.query", "/stateless?q=1"},
                {"T14.letters.uppercase", "/STATELESS"}};
            for (const auto& [id, target] : letters)
            {
                rows.push_back(row(id,
                                   "POST " + target + " without credentials",
                                   [target = target] { return one(post(target, {}, statelessBody(1))); }));
            }
            rows.push_back(
                row("T14.get_root_body_1k",
                    "GET / with a 1 KiB body",
                    [] { return one(renderRequest({"GET", "/", "HTTP/1.1", {}, std::string(KiB, 'b'), ""})); }));
            {
                auto r = row(
                    "T14.get_root_body_over_cap",
                    "GET / with a body one byte over maxBodySize (64 KiB)",
                    []
                    { return one(renderRequest({"GET", "/", "HTTP/1.1", {}, std::string(64 * KiB + 1, 'b'), ""})); });
                r.configure = [](remoted_module_config_t& config)
                {
                    config.http_max_body_size = static_cast<long>(64 * KiB);
                };
                r.mayLeavePendingInput = PendingInput {"headers complete (Content-Length over maxBodySize)",
                                                       "the whole request, in one write",
                                                       "the body bytes not yet read by the server"};
                r.milestones = {"before.handshake", "tls.handshake", "request.sent", "transport.end"};
                rows.push_back(std::move(r));
            }
            rows.push_back(headOnlyOverCap("T14.get_root_body_over_cap.head_only",
                                           [](remoted_module_config_t& config)
                                           {
                                               readTimeout10(config);
                                               config.http_max_body_size = static_cast<long>(64 * KiB);
                                           }));
            const auto prefixed = [](remoted_module_config_t& config)
            {
                std::snprintf(config.global_prefix, sizeof(config.global_prefix), "%s", "/wazuh-manager");
            };
            const std::vector<std::tuple<std::string, std::string, std::string>> prefixRows {
                {"T14.prefix.bare", "GET", "/wazuh-manager"},
                {"T14.prefix.bare_slash", "GET", "/wazuh-manager/"},
                {"T14.prefix.unprefixed_route", "POST", "/stateless"},
                {"T14.prefix.encoded_slash", "POST", "/wazuh-manager%2Fstateless"},
                {"T14.prefix.encoded_letter", "POST", "/wazuh-manager/%63onfig"},
                {"T14.prefix.double_slash", "POST", "/wazuh-manager//stateless"},
                {"T14.prefix.bare_query", "GET", "/wazuh-manager?q=1"}};
            for (const auto& [id, method, target] : prefixRows)
            {
                auto r = row(id,
                             method + " " + target + " with globalPrefix /wazuh-manager",
                             [method = method, target = target]
                             { return one(method == "GET" ? get(target) : post(target, {}, statelessBody(1))); });
                r.configure = prefixed;
                // The persistence probe under the prefix: the bare `GET /` would be one more 404.
                r.followUp = get("/wazuh-manager");
                rows.push_back(std::move(r));
            }
            return rows;
        }

        inline std::vector<WireCase> transportCases()
        {
            using namespace scripts;
            std::vector<WireCase> cases;
            const std::string suite = "AgentWireTransportTest";

            cases.push_back({"T1",
                             suite,
                             "NotFoundIsByteExact",
                             {row("T1.get_nope", "GET /nope", [] { return one(get("/nope")); }),
                              row("T1.get_stateless",
                                  "GET /stateless (method not registered)",
                                  [] { return one(get("/stateless")); }),
                              row("T1.post_percent_encoded",
                                  "POST /state%6Cess (decoded, it would match)",
                                  [] { return one(post("/state%6Cess", agentHeaders(agentA()), statelessBody(1))); })},
                             {}});

            cases.push_back({"T2",
                             suite,
                             "SuccessHeadIsByteExact",
                             {row("T2.keep_alive", "GET / without Connection", [] { return one(get("/")); }),
                              row("T2.close",
                                  "GET / with Connection: close",
                                  [] { return one(get("/", {{"Connection", "close"}})); })},
                             {}});

            cases.push_back({"T3",
                             suite,
                             "HandlerExceptionAnswers500",
                             {row("T3.throwing_route", "GET /test/throw", [] { return one(get(kThrowRoute)); })},
                             {}});

            {
                auto root = row(
                    "T4.get_root", "GET / with a client certificate for another address", [] { return one(get("/")); });
                auto stateless = row("T4.post_stateless",
                                     "a valid POST /stateless with that certificate",
                                     [] { return one(agentRequest(agentA(), "/stateless", statelessBody(1))); });
                for (auto* r : {&root, &stateless})
                {
                    r->configure = configureFull;
                    r->client.certificate = ClientCertificate::Mismatch;
                    r->precondition = "verificationMode is Full";
                    r->checkPrecondition =
                        expectHttp([](const remoted::http::HttpServerConfig& c)
                                   { return c.verificationMode == remoted::http::ClientVerificationMode::Full; },
                                   "verificationMode is not Full");
                }
                cases.push_back({"T4", suite, "FullModeMismatchIsByteExact", {root, stateless}, {}});
            }

            {
                auto control = row("T5.control_no_hold",
                                   "a valid POST /stateless with nothing held",
                                   [] { return one(agentRequest(agentA(), "/stateless", statelessBody(2))); });
                auto shed = row("T5.budget_503",
                                "a valid POST /stateless while 64 KiB are held in /test/budget",
                                [] { return one(agentRequest(agentA(), "/stateless", statelessBody(3))); });
                auto probe = row("T5.exempt_probe", "GET / with the hold alive", [] { return one(get("/")); });
                for (auto* r : {&control, &shed, &probe})
                {
                    r->configure = configureBudget;
                    r->precondition = "maxBodySize 64 KiB, budget 68 KiB; the hold admitted (awaitHeld(Budget, 1))";
                    r->checkPrecondition =
                        expectHttp([](const remoted::http::HttpServerConfig& c)
                                   { return c.maxBodySize == 64 * KiB && c.maxInFlightBytes == 68 * KiB; },
                                   "maxBodySize/maxInFlightBytes are not 64/68 KiB");
                }
                cases.push_back({"T5", suite, "BudgetExhaustionIsByteExact", {control, shed, probe}, &scripts::t5});
            }

            cases.push_back({"T6", suite, "LimitsAreExactAndSilent", t6Rows(), {}});

            {
                const auto readTimeout1 = [](remoted_module_config_t& config)
                {
                    config.http_read_timeout = 1;
                };
                auto idle = row("T7.read.idle",
                                "a silent connection (readTimeoutSec 1)",
                                [] { return std::vector<std::string> {}; });
                auto head = row("T7.read.partial_head",
                                "half a head (readTimeoutSec 1)",
                                [] { return one("GET / HTTP/1.1\r\nHost: 127"); });
                auto body = row(
                    "T7.read.partial_body",
                    "a head declaring 10 bytes and 5 of them (readTimeoutSec 1)",
                    []
                    { return one("POST /test/hold HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\n12345"); });
                for (auto* r : {&idle, &head, &body})
                {
                    r->configure = readTimeout1;
                    r->milestones = {"before.handshake", "tls.handshake", "request.sent", "transport.end"};
                }
                auto request = row("T7.request.deferred_route",
                                   "a whole request to the deferring route (requestTimeoutSec 1)",
                                   [] { return one(get(std::string(kHoldRoute) + "?ordinal=1")); });
                request.configure = [](remoted_module_config_t& config)
                {
                    config.http_request_timeout = 1;
                };
                request.milestones = {
                    "before.handshake", "tls.handshake", "before.final.piece", "request.sent", "transport.end"};
                // The same request to the deferring route, its last octet held back for 2.5 s: the request
                // deadline must be counted from that octet, not from the connection.
                auto split = row("T7.request.split_final_octet",
                                 "the request to the deferring route without its last octet, 2.5 s of silence, "
                                 "then the last octet (requestTimeoutSec 1)",
                                 []
                                 {
                                     const auto whole = get(std::string(kHoldRoute) + "?ordinal=1");
                                     return std::vector<std::string> {whole.substr(0, whole.size() - 1),
                                                                      whole.substr(whole.size() - 1)};
                                 });
                split.configure = request.configure;
                split.milestones = {"before.handshake",
                                    "tls.handshake",
                                    "silence",
                                    "before.final.piece",
                                    "request.sent",
                                    "route.held",
                                    "transport.end"};
                cases.push_back({"T7",
                                 suite,
                                 "ReadAndRequestDeadlinesCloseSilently",
                                 {idle, head, body, request, split},
                                 &scripts::t7});
            }

            cases.push_back({"T8",
                             suite,
                             "HttpVersionsOnTheRequestLine",
                             {row("T8.http10", "GET / HTTP/1.0", [] { return one(get("/", {}, "HTTP/1.0")); }),
                              row("T8.http10_keep_alive",
                                  "GET / HTTP/1.0 with Connection: keep-alive",
                                  [] { return one(get("/", {{"Connection", "keep-alive"}}, "HTTP/1.0")); }),
                              row("T8.http20", "GET / HTTP/2.0", [] { return one(get("/", {}, "HTTP/2.0")); }),
                              row("T8.http09", "GET / with no version (HTTP/0.9)", [] { return one("GET /\r\n\r\n"); }),
                              []
                              {
                                  auto preface = row("T8.h2_preface",
                                                     "the whole HTTP/2 connection preface",
                                                     [] { return one("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"); });
                                  preface.milestones = {
                                      "before.handshake", "tls.handshake", "request.sent", "transport.end"};
                                  return preface;
                              }()},
                             {}});

            {
                const Headers upgrade {{"Connection", "Upgrade"}, {"Upgrade", "websocket"}};
                cases.push_back(
                    {"T9",
                     suite,
                     "AnUpgradeRequestIsAnsweredAndTheConnectionEnds",
                     {row("T9.get_root",
                          "GET / with Connection: Upgrade and Upgrade: websocket",
                          [upgrade] { return one(get("/", upgrade)); }),
                      row("T9.post_stateless",
                          "a valid POST /stateless with Connection: Upgrade and Upgrade: websocket",
                          [upgrade] { return one(agentRequest(agentA(), "/stateless", statelessBody(1), upgrade)); })},
                     {}});
            }

            {
                const auto six = []
                {
                    std::string bytes;
                    for (long ordinal = 1; ordinal <= 6; ++ordinal)
                    {
                        bytes += post(kHoldRoute, {}, "{\"ordinal\":" + std::to_string(ordinal) + "}");
                    }
                    return one(bytes);
                };
                auto depth = row("T10.depth_default", "6 POSTs to /test/hold in one write (pipelining cap 4)", six);
                auto control = row("T10.control_cap8", "the same with http_max_pipelined_requests 8", six);
                control.configure = [](remoted_module_config_t& config)
                {
                    config.http_max_pipelined_requests = 8;
                };
                for (auto* r : {&depth, &control})
                {
                    r->milestones = {"tls.handshake", "request.sent", "batch.0.nothing_before_the_first", "response.0"};
                }
                cases.push_back(
                    {"T10", suite, "PipelinedRequestsAreServedInOrderUpToTheCap", {depth, control}, &scripts::t10});
            }

            cases.push_back({"T11",
                             suite,
                             "PersistenceAfterEachOutcome",
                             {row("T11.after_200", "GET /", [] { return one(get("/")); }),
                              row("T11.after_202",
                                  "a valid POST /stateless",
                                  [] { return one(agentRequest(agentA(), "/stateless", statelessBody(1))); }),
                              row("T11.after_400",
                                  "POST /stateless without protocol-version",
                                  [] { return one(post("/stateless", {}, statelessBody(1))); }),
                              row("T11.after_401",
                                  "POST /stateless without Authorization",
                                  [] { return one(unauthenticatedStateless()); }),
                              row("T11.after_404", "GET /nope", [] { return one(get("/nope")); }),
                              row("T11.after_503",
                                  "a valid POST /stateless with the budget held (as T5)",
                                  [] { return one(agentRequest(agentA(), "/stateless", statelessBody(2))); })},
                             &scripts::t11});

            {
                auto http11 = row("T12.offer_http11", "ALPN offer http/1.1, then GET /", [] { return one(get("/")); });
                http11.client.alpn = {"http/1.1"};
                auto h2 = row("T12.offer_h2", "ALPN offer h2 only, then GET /", [] { return one(get("/")); });
                h2.client.alpn = {"h2"};
                cases.push_back({"T12", suite, "AlpnIsNotSelected", {http11, h2}, {}});
            }

            {
                auto tls12 = row("T13.tls12", "a client limited to TLS 1.2", [] { return one(get("/")); });
                tls12.client.maxTlsVersion = TLS1_2_VERSION;
                tls12.milestones = {"before.handshake", "transport.end"};
                cases.push_back({"T13", suite, "Tls12IsRefused", {tls12}, {}});
            }

            cases.push_back({"T14", suite, "RouteSpellings", t14Rows(), {}});

            {
                const std::string head = "POST /stateless HTTP/1.1\r\nHost: 127.0.0.1\r\n";
                auto repeated = cutRow(
                    "T15.content_length_repeated_distinct",
                    "Content-Length: 4, then a second Content-Length up to its first value byte",
                    [head] { return head + "Content-Length: 4\r\nContent-Length: 5"; },
                    "last octet: '5', the second field's first value byte; header_value_start with "
                    "F_CONTENT_LENGTH set: Duplicate Content-Length");
                auto chunked = cutRow(
                    "T15.content_length_and_chunked",
                    "Content-Length: 4, then Transfer-Encoding up to its colon",
                    [head] { return head + "Content-Length: 4\r\nTransfer-Encoding:"; },
                    "last octet: ':' closing the second field's NAME; on_header_field_complete with "
                    "F_CONTENT_LENGTH set: Transfer-Encoding can't be present with Content-Length");
                const auto encoded = [](const std::string& first, const std::string& second)
                {
                    return [first, second]
                    {
                        Headers headers = agentHeaders(agentA());
                        headers.emplace_back("Content-Encoding", first);
                        headers.emplace_back("Content-Encoding", second);
                        return one(post("/stateless", headers, makeFrame(statelessDeclaredFrame())));
                    };
                };
                // The batch split in two nonempty data chunks, the cut inside its event line: the engine
                // must receive the two joined, byte for byte, in one request.
                auto chunkedStateless =
                    row("T15.chunked_stateless",
                        "a valid POST /stateless with Transfer-Encoding: chunked, the batch in "
                        "two data chunks",
                        []
                        {
                            Headers headers = agentHeaders(agentA());
                            headers.emplace_back("Transfer-Encoding", "chunked");
                            const auto body = statelessBody(1);
                            const auto cut = body.size() - 8;
                            const auto chunk = [](const std::string& data)
                            {
                                char size[16];
                                std::snprintf(size, sizeof(size), "%zx", data.size());
                                return std::string(size) + "\r\n" + data + "\r\n";
                            };
                            RequestSpec spec {"POST",
                                              "/stateless",
                                              "HTTP/1.1",
                                              headers,
                                              chunk(body.substr(0, cut)) + chunk(body.substr(cut)) + "0\r\n\r\n",
                                              "-"};
                            return one(renderRequest(spec));
                        });
                chunkedStateless.forwards = ExpectedForward {
                    ForwardService::Engine, "/events/enriched", agentA().canonical, [] { return statelessBody(1); }};
                cases.push_back({"T15",
                                 suite,
                                 "RepeatedAndChunkedFraming",
                                 {repeated,
                                  shorterRow("T15.content_length_repeated_distinct.shorter",
                                             [head] { return head + "Content-Length: 4\r\nContent-Length: "; }),
                                  chunked,
                                  shorterRow("T15.content_length_and_chunked.shorter",
                                             [head] { return head + "Content-Length: 4\r\nTransfer-Encoding"; }),
                                  row("T15.content_encoding_repeated.zstd_first",
                                      "Content-Encoding zstd, then gzip; a zstd body",
                                      encoded("zstd", "gzip")),
                                  row("T15.content_encoding_repeated.gzip_first",
                                      "Content-Encoding gzip, then zstd; a zstd body",
                                      encoded("gzip", "zstd")),
                                  chunkedStateless},
                                 {}});
            }

            {
                auto dual = row(
                    "T16.ipv4_peer_dual_stack",
                    "Full mode on a dual-stack :: listener; a client from 127.0.0.1 whose certificate lists 127.0.0.1",
                    [] { return one(get("/")); });
                dual.configure = [](remoted_module_config_t& config)
                {
                    configureFull(config);
                    std::snprintf(config.bind_address, sizeof(config.bind_address), "%s", "::");
                    config.dual_stack = REMOTED_MODULE_HTTPS_DUAL_STACK_YES;
                };
                dual.client.certificate = ClientCertificate::Loopback;
                dual.precondition =
                    "the listener binds :: with dual-stack (no IPv6: the harness fails to start, with its message)";
                cases.push_back({"T16", suite, "FullModeOnDualStackRejectsAnIpv4Peer", {dual}, {}});
            }

            {
                auto upgrade = row("T17.upgrade_deferred_route",
                                   "Connection: Upgrade + Upgrade: websocket to /test/hold (requestTimeoutSec 1)",
                                   []
                                   {
                                       return one(get(std::string(kHoldRoute) + "?ordinal=1",
                                                      {{"Connection", "Upgrade"}, {"Upgrade", "websocket"}}));
                                   });
                upgrade.configure = [](remoted_module_config_t& config)
                {
                    config.http_request_timeout = 1;
                };
                upgrade.milestones = {"request.sent", "route.held"};
                cases.push_back(
                    {"T17", suite, "AnUpgradeRequestLeavesTheConnectionWithoutADeadline", {upgrade}, &scripts::t17});
            }

            {
                auto queued = row("T18.queued_work",
                                  "1 worker blocked by /test/block; 16 POSTs to /test/pool on 16 connections",
                                  [] { return std::vector<std::string> {}; });
                queued.configure = [](remoted_module_config_t& config)
                {
                    config.http_worker_threads = 1;
                };
                queued.milestones = {"worker.blocked", "requests.sent", "silence.while.blocked"};
                cases.push_back({"T18", suite, "QueuedWorkIsServedNotRefused", {queued}, &scripts::t18});
            }
            return cases;
        }

        inline std::vector<WireCase> gatewayCases()
        {
            using namespace scripts;
            std::vector<WireCase> cases;
            const std::string suite = "AgentWireGatewayTest";

            {
                std::vector<Subrow> rows;
                for (const auto& route : bearerRoutes())
                {
                    rows.push_back(row("G1." + route.name + ".missing",
                                       "POST " + route.target + " without protocol-version",
                                       [route]
                                       {
                                           return one(post(route.target,
                                                           {{"Authorization", "Bearer " + bearerFor(agentA())}},
                                                           route.body(1)));
                                       }));
                    rows.push_back(row("G1." + route.name + ".v2",
                                       "POST " + route.target + " with protocol-version: 2",
                                       [route]
                                       {
                                           return one(post(route.target,
                                                           {{"protocol-version", "2"},
                                                            {"Authorization", "Bearer " + bearerFor(agentA())}},
                                                           route.body(1)));
                                       }));
                }
                cases.push_back({"G1", suite, "ProtocolVersionRejections", rows, {}});
            }

            {
                const std::vector<std::pair<std::string, std::function<Headers()>>> credentials {
                    {"no_authorization", [] { return Headers {{"protocol-version", "1"}}; }},
                    {"no_bearer",
                     [] { return Headers {{"protocol-version", "1"}, {"Authorization", "Basic d2lyZTp3aXJl"}}; }},
                    {"kid_unreadable", [] { return withAuthorization(bearerWithUnreadableKid()); }},
                    {"unknown_agent", [] { return withAuthorization(bearerFor(kUnknownAgentId, agentA().key)); }},
                    {"foreign_signature", [] { return withAuthorization(bearerFor(agentA().id, agentB().key)); }},
                    {"address_mismatch", [] { return withAuthorization(bearerFor(agentC())); }},
                    {"expired", [] { return withAuthorization(bearerFor(agentA(), 3600)); }},
                    {"future", [] { return withAuthorization(bearerFor(agentA(), -3600)); }}};
                std::vector<Subrow> rows;
                for (const auto& route : bearerRoutes())
                {
                    for (const auto& [name, headers] : credentials)
                    {
                        rows.push_back(row("G2." + route.name + "." + name,
                                           "POST " + route.target + ": " + name,
                                           [route, headers = headers]
                                           { return one(post(route.target, headers(), route.body(1))); }));
                    }
                }
                cases.push_back({"G2", suite, "CredentialRejectionsCarryTheirClassAndChallenge", rows, {}});
            }

            {
                const auto cap = [](remoted_module_config_t& config)
                {
                    config.auth_max_body_size = static_cast<long long>(MiB);
                };
                auto exact = row("G3.body_1mib",
                                 "a valid /stateless body of exactly 1 MiB",
                                 [] { return one(agentRequest(agentA(), "/stateless", statelessBodyOfSize(1, MiB))); });
                auto over =
                    row("G3.body_1mib_plus_1",
                        "a valid /stateless body of 1 MiB + 1",
                        [] { return one(agentRequest(agentA(), "/stateless", statelessBodyOfSize(1, MiB + 1))); });
                for (auto* r : {&exact, &over})
                {
                    r->configure = cap;
                    r->precondition = "auth_max_body_size resolves to 1 MiB";
                    r->checkPrecondition = [](AgentListenerHarness& harness) -> std::string
                    {
                        return harness.authConfig().maxBodySize == MiB ? "" : "auth maxBodySize is not 1 MiB";
                    };
                }
                cases.push_back({"G3", suite, "AuthenticatedBodyCapIsExact", {exact, over}, {}});
            }

            {
                const auto cap1 = [](remoted_module_config_t& config)
                {
                    config.max_requests_per_agent = 1;
                };
                auto control = row("G4.control_no_hold",
                                   "a second request of A with nothing held",
                                   [] { return one(agentRequest(agentA(), "/stateless", statelessBody(100))); });
                auto second = row("G4.second_of_a",
                                  "a second request of A while its first is held by the engine",
                                  [] { return one(agentRequest(agentA(), "/stateless", statelessBody(101))); });
                auto other = row("G4.one_of_b",
                                 "a request of B meanwhile",
                                 [] { return one(agentRequest(agentB(), "/stateless", statelessBody(102))); });
                for (auto* r : {&control, &second, &other})
                {
                    r->configure = cap1;
                    r->precondition = "max_requests_per_agent 1; A's first request held (awaitHeldCount(1))";
                    r->checkPrecondition = [](AgentListenerHarness& harness) -> std::string
                    {
                        return harness.maxRequestsPerAgent() == 1 ? "" : "the per-agent cap is not 1";
                    };
                }
                cases.push_back({"G4", suite, "AgentSlotExhaustionAnswers503", {control, second, other}, &scripts::g4});
            }

            {
                const auto coded = [](const std::string& coding, std::function<std::string()> body)
                {
                    return [coding, body]
                    {
                        Headers headers = agentHeaders(agentA());
                        headers.emplace_back("Content-Encoding", coding);
                        return one(post("/stateless", headers, body()));
                    };
                };
                std::vector<Subrow> rows {
                    row("G5.gzip", "Content-Encoding: gzip", coded("gzip", [] { return statelessBody(1); })),
                    row("G5.identity",
                        "Content-Encoding: identity",
                        coded("identity", [] { return statelessBody(1); })),
                    row("G5.zstd_gzip",
                        "Content-Encoding: zstd, gzip",
                        coded("zstd, gzip", [] { return makeFrame(statelessDeclaredFrame()); })),
                    row("G5.zstd_corrupt",
                        "a corrupt zstd frame",
                        coded("zstd", [] { return makeFrame(corruptFrame()); })),
                    row("G5.zstd_declared_size",
                        "a zstd frame declaring its size",
                        coded("zstd", [] { return makeFrame(statelessDeclaredFrame()); })),
                    row("G5.zstd_undeclared_size",
                        "a zstd frame without a declared size (64 KiB window)",
                        coded("zstd", [] { return makeFrame(statelessUndeclaredFrame()); }))};
                // The accepted frames reach the engine decoded: the plain text each frame was made from.
                for (auto& r : rows)
                {
                    if (r.id == "G5.zstd_declared_size")
                    {
                        r.forwards = decodedTo(ForwardService::Engine, "/events/enriched", statelessDeclaredFrame());
                    }
                    else if (r.id == "G5.zstd_undeclared_size")
                    {
                        r.forwards = decodedTo(ForwardService::Engine, "/events/enriched", statelessUndeclaredFrame());
                    }
                }
                {
                    auto over = row("G5.zstd_over_cap",
                                    "a zstd frame decoding to 1 MiB + 1 with the decoded cap at 1 MiB",
                                    coded("zstd", [] { return makeFrame(overDecodedCapFrame()); }));
                    over.configure = [](remoted_module_config_t& config)
                    {
                        // Lowering the decoded cap lowers the wire cap too (buildAuthConfig keeps decoded >= wire).
                        config.auth_max_decoded_body_size = static_cast<long long>(MiB);
                        config.auth_max_body_size = static_cast<long long>(MiB);
                    };
                    over.precondition = "decoded cap 1 MiB";
                    over.checkPrecondition = [](AgentListenerHarness& harness) -> std::string
                    {
                        return harness.authConfig().maxDecodedBodySize == MiB ? "" : "the decoded cap is not 1 MiB";
                    };
                    rows.push_back(std::move(over));
                }
                const auto reservation = [](remoted_module_config_t& config)
                {
                    config.http_max_body_size = static_cast<long>(256 * KiB);
                    config.max_inflight_bytes = static_cast<long long>(448 * KiB);
                };
                for (const auto* id : {"G5.window_reservation.control", "G5.window_reservation.held"})
                {
                    auto r = row(
                        id,
                        std::string("a small zstd frame without a declared size, 64 KiB window (reserves 196 672 B)") +
                            (std::string(id).find("held") != std::string::npos ? " with 256 KiB held in /test/budget"
                                                                               : " alone"),
                        [] { return one(zstdStateless(agentA(), windowReservationFrame())); });
                    r.configure = reservation;
                    if (std::string(id) == "G5.window_reservation.control")
                    {
                        r.forwards = decodedTo(ForwardService::Engine, "/events/enriched", windowReservationFrame());
                    }
                    r.precondition = "maxBodySize 256 KiB, budget 448 KiB";
                    r.checkPrecondition =
                        expectHttp([](const remoted::http::HttpServerConfig& c)
                                   { return c.maxBodySize == 256 * KiB && c.maxInFlightBytes == 448 * KiB; },
                                   "maxBodySize/maxInFlightBytes are not 256/448 KiB");
                    rows.push_back(std::move(r));
                }
                cases.push_back({"G5", suite, "ContentEncodingOutcomes", rows, &scripts::g5});
            }

            {
                const auto quota = [](remoted_module_config_t& config)
                {
                    config.max_requests_per_agent = 2;
                    config.max_inflight_bytes = static_cast<long long>(MiB);
                    config.http_max_body_size = static_cast<long>(256 * KiB);
                    config.auth_max_body_size = static_cast<long long>(256 * KiB);
                    config.auth_max_decoded_body_size = static_cast<long long>(512 * KiB);
                };
                const auto stateful = [](FrameSpec frame)
                {
                    return [frame]
                    {
                        Headers headers = agentHeaders(agentA());
                        headers.emplace_back("Content-Encoding", "zstd");
                        const auto bytes = makeFrame(frame);
                        if (bytes.size() > 256 * KiB)
                        {
                            throw GenerationError("the /stateful frame is over 256 KiB on the wire");
                        }
                        return one(post("/stateful", headers, bytes));
                    };
                };
                auto alone = row("G6.stateful_alone",
                                 "/stateful, a 64 KiB-window frame decoding to 524 288 B, alone",
                                 stateful(statefulUndeclaredFrame()));
                alone.forwards = decodedTo(ForwardService::InventorySync, "/stateful", statefulUndeclaredFrame());
                auto held = row("G6.stateful_with_held_stateless",
                                "the same while a /stateless of A is held by the engine",
                                stateful(statefulUndeclaredFrame()));
                auto single = row("G6.single_segment_alone",
                                  "/stateful, a single-segment frame decoding to 524 288 B, alone",
                                  stateful(statefulSingleSegmentFrame()));
                for (auto* r : {&alone, &held, &single})
                {
                    r->configure = quota;
                    r->precondition = "budget 1 MiB, derived share 512 KiB, per-agent cap 2";
                    r->checkPrecondition = [](AgentListenerHarness& harness) -> std::string
                    {
                        return harness.httpConfig().maxInFlightBytes == MiB && harness.agentByteShare() == 512 * KiB &&
                                       harness.maxRequestsPerAgent() == 2
                                   ? ""
                                   : "budget/share/cap are not 1 MiB/512 KiB/2";
                    };
                }
                cases.push_back({"G6", suite, "AgentByteQuota", {alone, held, single}, &scripts::g6});
            }

            {
                const auto settings = [](remoted_module_config_t& config)
                {
                    config.max_requests_per_agent = 1;
                    config.auth_max_body_size = static_cast<long long>(MiB);
                };
                std::vector<Subrow> rows {
                    row("G7.version_and_credential",
                        "no protocol-version and no Authorization",
                        [] { return one(post("/stateless", {}, statelessBody(100))); }),
                    row("G7.credential_and_size",
                        "no Authorization and a body over auth_max_body_size",
                        []
                        {
                            return one(
                                post("/stateless", {{"protocol-version", "1"}}, statelessBodyOfSize(100, MiB + 1)));
                        }),
                    row("G7.size_and_slot",
                        "A held; a body of A over auth_max_body_size",
                        [] { return one(agentRequest(agentA(), "/stateless", statelessBodyOfSize(101, MiB + 1))); }),
                    row("G7.slot_and_encoding",
                        "A held; a request of A with Content-Encoding: gzip",
                        []
                        {
                            return one(agentRequest(
                                agentA(), "/stateless", statelessBody(102), {{"Content-Encoding", "gzip"}}));
                        }),
                    row("G7.slot_probe.held",
                        "A held; a small valid body of A (the slot state, proven)",
                        [] { return one(agentRequest(agentA(), "/stateless", statelessBody(103))); }),
                    row("G7.slot_probe.released",
                        "after the release, the same probe",
                        [] { return one(agentRequest(agentA(), "/stateless", statelessBody(104))); })};
                for (auto& r : rows)
                {
                    r.configure = settings;
                    r.precondition = "per-agent cap 1, auth_max_body_size 1 MiB";
                }
                cases.push_back({"G7", suite, "SimultaneousFailuresFollowTheGatewayOrder", rows, &scripts::g7});
            }

            {
                std::vector<Subrow> rows;
                for (const auto& route : bearerRoutes())
                {
                    auto r = row("G8." + route.name,
                                 "a minimal valid POST " + route.target +
                                     ", then the same route without credentials on the same connection",
                                 [route] { return one(agentRequest(agentA(), route.target, route.body(1))); });
                    // The credential of the first request must not carry over to the next one on the
                    // connection: the same route, a valid body and the version header, no Authorization.
                    r.followUp = unauthenticatedOn(route);
                    if (route.name == "config")
                    {
                        r.prepare = [](AgentListenerHarness& harness)
                        {
                            harness.inventorySync().setResponseForOrdinal(1, {200, R"({"config":"wire"})"});
                        };
                    }
                    if (route.name == "stateful")
                    {
                        r.prepare = [](AgentListenerHarness& harness)
                        {
                            harness.inventorySync().setResponseForOrdinal(1, {200, R"({"status":"ok"})"});
                        };
                    }
                    if (route.name == "control")
                    {
                        // A freshly started harness, its agent registry empty: /control finds no groups
                        // left by /download and always looks them up.
                        r.freshHarness = true;
                    }
                    if (route.name == "scan_vd")
                    {
                        // A freshly started harness: /scan/vd inherits no feed offset cached by /control and
                        // asks the vulnerability detector for it.
                        r.freshHarness = true;
                    }
                    r.milestones = {
                        "before.handshake", "tls.handshake", "request.sent", "response.0", "persistence.probe"};
                    rows.push_back(std::move(r));
                }
                cases.push_back({"G8", suite, "SuccessRowsPerRoute", rows, {}});
            }

            cases.push_back(
                {"G9",
                 suite,
                 "ControlVersionOutcomes",
                 {row("G9.startup_malformed",
                      "startup with a malformed version",
                      [] { return one(agentRequest(agentA(), "/control", controlBody("startup", "5.x"))); }),
                  row("G9.startup_too_high",
                      "startup with a version above the manager's (allow_higher_versions false)",
                      [] { return one(agentRequest(agentA(), "/control", controlBody("startup", "6.0.0"))); }),
                  row("G9.notify_malformed",
                      "notify with a malformed version",
                      [] { return one(agentRequest(agentA(), "/control", controlBody("notify", "5.x"))); })},
                 {}});

            {
                const auto head = []
                {
                    RequestSpec spec;
                    spec.target = "/stateless";
                    spec.headers = {{"protocol-version", "1"}};
                    spec.contentLength = "1024";
                    return one(renderRequest(spec));
                };
                auto silence = row("G10.headers_without_body",
                                   "valid protocol-version, no Authorization, Content-Length: 1024, no body",
                                   head);
                silence.window = Millis {1000};
                silence.configure = readTimeout10;
                silence.milestones = {"headers.sent", "silence"};
                auto completed = row("G10.body_completed",
                                     "the 1024 bytes, on the same connection",
                                     [] { return one(std::string(1024, 'b')); });
                completed.configure = readTimeout10;
                completed.milestones = {"body.sent", "response.0"};
                auto deadline = row("G10.read_deadline", "the same head with readTimeoutSec 1, never completed", head);
                deadline.configure = [](remoted_module_config_t& config)
                {
                    config.http_read_timeout = 1;
                };
                deadline.milestones = {"before.handshake", "tls.handshake", "request.sent", "transport.end"};
                cases.push_back(
                    {"G10", suite, "RejectionWaitsForTheDeclaredBody", {silence, completed, deadline}, &scripts::g10});
            }

            {
                const auto cap1 = [](remoted_module_config_t& config)
                {
                    config.max_requests_per_agent = 1;
                };
                auto upload = scripted(
                    "G11.held_upload_503",
                    "connection 1 of A: its head and Content-Length, the body only after connection 2 was held",
                    [] { return one(statelessBody(1)); });
                auto second = scripted("G11.second_served",
                                       "connection 2 of A: a whole request, held by the engine",
                                       [] { return one(agentRequest(agentA(), "/stateless", statelessBody(2))); });
                auto probe = row("G11.probe_after_release",
                                 "a probe of A outside the hold, after the release",
                                 [] { return one(agentRequest(agentA(), "/stateless", statelessBody(103))); });
                for (auto* r : {&upload, &second, &probe})
                {
                    r->configure = cap1;
                    r->precondition = "per-agent cap 1; holdWhere(A, ordinal 2)";
                }
                upload.milestones = {"upload.headers.sent", "service.held.ordinal=2", "upload.body.sent", "response.0"};
                second.milestones = {"response.0"};
                cases.push_back(
                    {"G11", suite, "AnUploadInProgressHoldsNoAgentSlot", {upload, second, probe}, &scripts::g11});
            }
            return cases;
        }
    } // namespace detail

    namespace detail
    {
        /// E1-E9 (POST /enroll) and C1-C4 (GET /cacerts): wireCasesEnroll.hpp.
        inline std::vector<WireCase> enrollmentCases();
        /// O1-O4 (outcomes): wireCasesOutcomes.hpp.
        inline std::vector<WireCase> outcomeCases();
        /// The sub-rows only the facade's checks need, each filed under its own case: wireCasesOutcomes.hpp.
        inline void addFacadeRows(std::vector<WireCase>& table);
    } // namespace detail

    /// The whole table: T1-T18, then G1-G11, then E1-E9 and C1-C4, then O1-O4.
    inline const std::vector<WireCase>& wireCases()
    {
        static const std::vector<WireCase> table = []
        {
            auto all = detail::transportCases();
            auto gateway = detail::gatewayCases();
            all.insert(all.end(), gateway.begin(), gateway.end());
            auto enrollment = detail::enrollmentCases();
            all.insert(all.end(), enrollment.begin(), enrollment.end());
            auto outcomes = detail::outcomeCases();
            all.insert(all.end(), outcomes.begin(), outcomes.end());
            detail::addFacadeRows(all);
            return all;
        }();
        return table;
    }

    inline const WireCase& wireCase(const std::string& id)
    {
        for (const auto& entry : wireCases())
        {
            if (entry.id == id)
            {
                return entry;
            }
        }
        throw std::out_of_range("no case " + id);
    }

    // ---------------------------------------------------------------------------------------------
    // What both suites run: a case's sequence, then every sub-row against its frozen row
    // ---------------------------------------------------------------------------------------------

    inline std::string sha256Hex(const std::string& data)
    {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int length = 0;
        if (EVP_Digest(data.data(), data.size(), digest, &length, EVP_sha256(), nullptr) != 1)
        {
            return {};
        }
        static const char* kDigits = "0123456789abcdef";
        std::string out;
        for (unsigned int i = 0; i < length; ++i)
        {
            out.push_back(kDigits[digest[i] >> 4]);
            out.push_back(kDigits[digest[i] & 0x0F]);
        }
        return out;
    }

    /// The frozen row of @p id under @p profile: the profile's exception when it names the sub-row, the
    /// common literal otherwise; null when there is neither.
    inline const Frozen*
    frozenFor(const BackendProfile& profile, const std::map<std::string, Frozen>& common, const std::string& id)
    {
        if (const auto it = profile.exceptions.find(id); it != profile.exceptions.end())
        {
            return &it->second.expected;
        }
        const auto it = common.find(id);
        return it == common.end() ? nullptr : &it->second;
    }

    /**
     * @brief One observation per connection (Observation::connections), each compared on its own: its one
     *        response with the response comparator, no bytes after it, the ALPN and -- for a served one --
     *        the end the row gives.
     *
     * Connection i, served, must carry the response @p served lists at i (the common frozen row's, which
     * a profile's exception cannot reorder); a connection marked `refused` carries the refusal, the first
     * response of @p f. When the sub-row counted refusals (a `refused=<n>` milestone) or any connection
     * was refused, the counts across the connections must be its `refused=<n>` and `served=<m>`
     * milestones, and add up to every connection.
     */
    inline void assertConnections(const BackendProfile& profile,
                                  const Observation& observation,
                                  const Frozen& f,
                                  const Frozen& served)
    {
        const std::string where = "[" + profile.name + "] " + observation.id;
        ASSERT_EQ(observation.connections.size(), served.expect.responses.size()) << where << " field=connections";
        std::size_t refused = 0;
        std::size_t servedCount = 0;
        for (std::size_t i = 0; i < observation.connections.size(); ++i)
        {
            const auto& connection = observation.connections[i];
            const auto at = where + " connection[" + std::to_string(i) + "]";
            EXPECT_TRUE(connection.failure.empty()) << at << " field=harness: " << connection.failure;
            EXPECT_EQ(std::string(toString(connection.kind)), "Response") << at << " field=outcome";
            if (connection.responses.size() != 1)
            {
                ADD_FAILURE() << at << " field=responses: " << connection.responses.size() << ", expected 1\n"
                              << connection.summary();
                continue;
            }
            const bool isRefused = connection.reached("refused");
            if (isRefused && f.expect.responses.empty())
            {
                ADD_FAILURE() << at << " field=refusal: the frozen row names no refusal";
                continue;
            }
            detail::expectOneResponse(
                at, connection.responses.front(), isRefused ? f.expect.responses.front() : served.expect.responses[i]);
            EXPECT_TRUE(connection.unreadBytes.empty())
                << at << " field=bytes after the response: '" << connection.unreadBytes << "'";
            EXPECT_EQ(connection.alpn, f.alpn) << at << " field=alpn";
            if (isRefused)
            {
                ++refused;
                continue;
            }
            ++servedCount;
            if (f.end == End::Open)
            {
                EXPECT_EQ(connection.endCause, EndCause::None)
                    << at << " field=end-cause " << toString(connection.endCause);
            }
            else if (f.end == End::AfterResponse)
            {
                EXPECT_EQ(connection.endCause, profile.closeAfterResponse)
                    << at << " field=end-cause " << toString(connection.endCause);
            }
        }
        const bool counted =
            std::any_of(observation.milestones.begin(),
                        observation.milestones.end(),
                        [](const Milestone& milestone) { return milestone.name.rfind("refused=", 0) == 0; });
        if (refused > 0 || counted)
        {
            EXPECT_TRUE(observation.reached("refused=" + std::to_string(refused)))
                << where << " field=refused: " << refused << " connection(s) refused, not the sub-row's count\n"
                << observation.summary();
            EXPECT_TRUE(observation.reached("served=" + std::to_string(servedCount)))
                << where << " field=served: " << servedCount << " connection(s) served, not the sub-row's count\n"
                << observation.summary();
            EXPECT_EQ(refused + servedCount, observation.connections.size()) << where << " field=refused+served";
        }
    }

    /**
     * @brief The frozen row @p f of @p observation: assertSubrow() first, then what the row adds.
     *
     * @p common is the common frozen row of the sub-row when there is one (it lists the answers of a
     * sub-row spread over several connections, connection by connection, even when @p f is a profile's
     * exception).
     */
    inline void assertFrozen(const BackendProfile& profile,
                             const Subrow& row,
                             const Observation& observation,
                             const Frozen& f,
                             const Frozen* common = nullptr)
    {
        const std::string where = "[" + profile.name + "] " + observation.id;
        SCOPED_TRACE(row.id + ": " + row.input);

        // {Truncated, Reset}, and optional milestones, only for a sub-row that declares input left in
        // transit.
        if (f.end == End::InputInTransit || f.expect.endCauses.count(EndCause::Reset) == 1 ||
            !f.optionalMilestones.empty())
        {
            ASSERT_TRUE(row.mayLeavePendingInput.has_value())
                << where
                << " field=end-cause: the frozen row accepts a reset, the sub-row declares no input in transit";
        }
        // The only milestone that may be absent is `request.sent`: a write cut short by the server's end.
        for (const auto& optional : f.optionalMilestones)
        {
            ASSERT_EQ(optional, "request.sent") << where << " field=optional milestones: only request.sent may be";
        }

        assertSubrow(profile, observation, f.expect);
        if (!observation.failure.empty() || observation.kind != f.expect.kind)
        {
            return; // already reported by assertSubrow
        }

        // Milestones, in order; and, under the common frozen row, every milestone the table declares for
        // the sub-row among them. A profile's exception carries the one ordered list that applies under
        // that backend (its script may take another branch, with other milestones), so the sub-row's
        // declaration is not required on top of it.
        std::vector<std::string> names;
        for (const auto& milestone : observation.milestones)
        {
            names.push_back(milestone.name);
        }
        EXPECT_TRUE(sameMilestones(names, f.milestones, f.optionalMilestones))
            << where << " field=milestones: " << joinedNames(names) << ", expected " << joinedNames(f.milestones)
            << "\n"
            << observation.summary();
        // frozenFor() picks the exception whenever the profile names the sub-row.
        const bool fromException = profile.exceptions.count(row.id) == 1;
        const std::vector<std::string> noDeclared;
        auto next = names.begin();
        for (const auto& declared : fromException ? noDeclared : row.milestones)
        {
            if (std::find(f.optionalMilestones.begin(), f.optionalMilestones.end(), declared) !=
                    f.optionalMilestones.end() &&
                std::find(names.begin(), names.end(), declared) == names.end())
            {
                continue; // optional, and absent
            }
            next = std::find(next, names.end(), declared);
            if (next == names.end())
            {
                ADD_FAILURE() << where << " field=declared milestones: " << joinedNames(row.milestones)
                              << " are not all marked, in order, in " << joinedNames(names);
                break;
            }
            ++next;
        }

        // A write the server's end cut short: the client's write failed, a non-empty prefix of the request
        // went out, nothing came back.
        if (!f.optionalMilestones.empty() && !observation.reached("request.sent"))
        {
            EXPECT_TRUE(observation.write.error)
                << where << " field=write: request.sent is absent but the write reported no error ("
                << observation.write.describe() << ")";
        }
        if (f.end == End::InputInTransit && !observation.reached("request.sent"))
        {
            EXPECT_GT(observation.write.bytes, 0U) << where << " field=bytes written " << observation.write.describe();
            EXPECT_LE(observation.write.bytes, observation.requestBytes)
                << where << " field=bytes written " << observation.write.describe();
            EXPECT_EQ(observation.read.bytes, 0U) << where << " field=http-bytes (zero expected)";
        }

        // The end of the transport, as the profile gives it.
        switch (f.end)
        {
            case End::Open:
                EXPECT_EQ(observation.endCause, EndCause::None)
                    << where << " field=end-cause " << toString(observation.endCause);
                break;
            case End::AfterResponse:
                EXPECT_EQ(observation.endCause, profile.closeAfterResponse)
                    << where << " field=end-cause " << toString(observation.endCause);
                break;
            case End::WithoutResponse:
                EXPECT_EQ(observation.endCause, profile.closeWithoutResponse)
                    << where << " field=end-cause " << toString(observation.endCause);
                break;
            case End::InputInTransit:
                EXPECT_TRUE(observation.endCause == EndCause::Truncated || observation.endCause == EndCause::Reset)
                    << where << " field=end-cause " << toString(observation.endCause)
                    << " (input in transit: " << row.mayLeavePendingInput->detectedAt << "; "
                    << row.mayLeavePendingInput->mayStillArrive << ")";
                break;
            case End::HandshakeFailed:
                EXPECT_EQ(observation.endCause, EndCause::HandshakeFailed)
                    << where << " field=end-cause " << toString(observation.endCause);
                break;
        }

        EXPECT_EQ(observation.alpn, f.alpn) << where << " field=alpn";

        if (f.readAlert)
        {
            EXPECT_EQ(observation.read.alert, *f.readAlert)
                << where << " field=alert(read) " << observation.read.describe();
            EXPECT_LT(observation.write.alert, 0) << where << " field=alert(write) " << observation.write.describe();
        }

        // The deadlines the row ran under, as the harness's transport configuration had them.
        if (f.readTimeoutSec)
        {
            ASSERT_TRUE(observation.readTimeoutSec.has_value()) << where << " field=readTimeoutSec not noted";
            EXPECT_EQ(*observation.readTimeoutSec, *f.readTimeoutSec) << where << " field=readTimeoutSec";
        }
        if (f.requestTimeoutSec)
        {
            ASSERT_TRUE(observation.requestTimeoutSec.has_value()) << where << " field=requestTimeoutSec not noted";
            EXPECT_EQ(*observation.requestTimeoutSec, *f.requestTimeoutSec) << where << " field=requestTimeoutSec";
        }

        // The octets a cut probe (or a body left in transit) ends with.
        if (f.lastOctets)
        {
            const auto pieces = row.request();
            ASSERT_FALSE(pieces.empty()) << where << " field=last-octets: nothing was sent";
            const auto& last = pieces.back();
            EXPECT_EQ(last.size(), f.lastOctets->first) << where << " field=last-octets length (" << row.cut << ")";
            const auto& tail = f.lastOctets->second;
            EXPECT_EQ(last.size() >= tail.size() ? last.substr(last.size() - tail.size()) : last, tail)
                << where << " field=last-octets tail (" << row.cut << ")";
        }

        // A deadline: at least 1 s from the lower mark (so an immediate close fails too), at most 3.5 s
        // from the upper one (the deadline of 1 s, the backend's periodic check of 1 s and scheduling
        // slack). In T7 the pause watcher's verdict is the script's: an inconclusive second measure
        // arrives as an inconclusive failure (runAndAssertCase()).
        if (f.deadlineWindow)
        {
            const auto lower = observation.at(f.deadlineWindow->lower);
            const auto upper = observation.at(f.deadlineWindow->upper);
            const auto end = observation.at("transport.end");
            ASSERT_TRUE(lower && upper && end) << where << " field=milestones (deadline marks)";
            EXPECT_GE(millisBetween(*lower, *end), 1000) << where << " field=deadline lower bound";
            EXPECT_LE(millisBetween(*upper, *end), 3500) << where << " field=deadline upper bound";
        }

        // A served request that must reach a service: exactly one arrival, at its target, under the agent,
        // with the plain text the agent coded (so a decoder that corrupts the bytes fails here even when
        // the byte accounting holds).
        if (row.forwards)
        {
            const auto field = std::string(" field=forwarded(") +
                               (row.forwards->service == ForwardService::Engine ? "engine" : "inventory sync") + ")";
            ASSERT_TRUE(observation.forwarded.has_value()) << where << field << " not recorded";
            const auto& forwarded = *observation.forwarded;
            ASSERT_EQ(forwarded.size(), 1U) << where << field << " arrivals";
            const auto& request = forwarded.front();
            EXPECT_EQ(request.target, row.forwards->target) << where << field << " target";
            EXPECT_EQ(request.agentId, row.forwards->agentId) << where << field << " X-Wazuh-Agent-Id";
            const auto plain = row.forwards->plain();
            if (request.body != plain)
            {
                const auto common = static_cast<std::ptrdiff_t>(std::min(request.body.size(), plain.size()));
                const auto mismatch = std::mismatch(request.body.begin(), request.body.begin() + common, plain.begin());
                ADD_FAILURE() << where << field << " body: " << request.body.size() << " bytes, expected the "
                              << plain.size() << " plain bytes of the frame; first difference at offset "
                              << (mismatch.first - request.body.begin());
            }
        }

        // A sub-row spread over several connections: every connection, not only the first.
        if (!observation.connections.empty())
        {
            assertConnections(profile, observation, f, common != nullptr ? *common : f);
        }

        // A streamed body: identical to the frozen digest, length and chunks.
        if (f.streamed)
        {
            ASSERT_FALSE(observation.responses.empty()) << where << " field=responses";
            const auto& wire = observation.responses.front().wire;
            EXPECT_TRUE(wire.values("Content-Length").empty()) << where << " field=Content-Length on a stream";
            EXPECT_EQ(wire.body.size(), f.streamed->length) << where << " field=body length";
            EXPECT_EQ(sha256Hex(wire.body), f.streamed->sha256) << where << " field=body sha256";
            EXPECT_EQ(wire.chunkSizes, f.streamed->chunkSizes) << where << " field=chunk sizes";
            EXPECT_EQ(wire.raw.substr(wire.raw.size() >= 5 ? wire.raw.size() - 5 : 0), "0\r\n\r\n")
                << where << " field=chunked terminator";
        }
    }

    /// What a suite adds to runAndAssertCase() for one case; every member is optional.
    struct CaseChecks
    {
        /// The case must run through its script (never through the shared harnesses).
        bool scripted {false};
        /// When set, the sub-rows whose scenario checks a precondition before sending: every sub-row's
        /// checker must be present exactly when its ID is here.
        const std::set<std::string>* preconditions {nullptr};
        /// Compares one observation with its frozen row in place of assertFrozen() (same arguments).
        std::function<void(const Subrow&, const Observation&, const Frozen&, const Frozen* common)> compare;
        /// Runs after the frozen row was asserted, for an observation the script reported no failure for:
        /// what the sub-row caused besides the wire. Gets the failure prefix and the observation.
        std::function<void(const std::string& where, const Observation&)> after;
    };

    /// A measure the script could not make in time: a failure under that name, never a wire outcome.
    inline bool inconclusive(const Observation& observation)
    {
        return observation.failure.rfind("inconclusive", 0) == 0;
    }

    /**
     * @brief Runs the case @p caseId under @p profile -- its script, or its plain sub-rows on shared
     *        harnesses (@p hook around each) -- and asserts every sub-row against its frozen row: the
     *        profile's exception when it names the sub-row, the literal of @p common otherwise. A sub-row
     *        whose script reports an inconclusive measure is recorded once and fails under that name,
     *        without being compared as wire. @p checks adds the suite's own checks (CaseChecks).
     */
    inline void runAndAssertCase(const BackendProfile& profile,
                                 const std::string& caseId,
                                 const std::map<std::string, Frozen>& common,
                                 const RowHook& hook = {},
                                 const CaseChecks& checks = {})
    {
        const auto& entry = wireCase(caseId);
        ASSERT_FALSE(hook && entry.script) << caseId << " runs a script: its hook would never be called";
        if (checks.scripted)
        {
            ASSERT_TRUE(static_cast<bool>(entry.script)) << caseId << " has no script";
        }
        std::map<std::string, const Frozen*> rows;
        for (const auto& row : entry.subrows)
        {
            const auto* frozen = frozenFor(profile, common, row.id);
            ASSERT_NE(frozen, nullptr) << "[" << profile.name << "] " << row.id << " has no frozen row";
            rows[row.id] = frozen;
            if (checks.preconditions != nullptr)
            {
                EXPECT_EQ(static_cast<bool>(row.checkPrecondition), checks.preconditions->count(row.id) == 1)
                    << "[" << profile.name << "] " << row.id << " field=precondition checker";
            }
        }
        const ModeOf modeOf = [&rows](const std::string& id)
        {
            const auto it = rows.find(id);
            return it == rows.end() ? PersistenceMode::Skip : modeFor(*it->second);
        };
        const auto observations = entry.script ? entry.script(profile, entry, modeOf)
                                               : runSharingHarness(profile, entry.subrows, modeOf, hook);

        std::multiset<std::string> observedIds;
        for (const auto& observation : observations)
        {
            observedIds.insert(observation.id);
        }
        std::multiset<std::string> expectedIds;
        for (const auto& row : entry.subrows)
        {
            expectedIds.insert(row.id);
        }
        ASSERT_EQ(observedIds, expectedIds) << caseId << ": the sub-rows observed are not the case's";

        for (const auto& observation : observations)
        {
            const std::string where = "[" + profile.name + "] " + observation.id;
            if (inconclusive(observation))
            {
                AssertedSubrows::instance().record(profile.name, observation.id);
                ADD_FAILURE() << where << " INCONCLUSIVE (not a wire outcome): " << observation.failure;
                continue;
            }
            const auto& row = entry.subrow(observation.id);
            const auto& f = *rows.at(observation.id);
            const auto commonRow = common.find(observation.id);
            const auto* commonFrozen = commonRow == common.end() ? nullptr : &commonRow->second;
            if (checks.compare)
            {
                checks.compare(row, observation, f, commonFrozen);
            }
            else
            {
                assertFrozen(profile, row, observation, f, commonFrozen);
            }
            if (checks.after && observation.failure.empty())
            {
                checks.after(where, observation);
            }
        }
    }

} // namespace remoted::test::wire

// The /enroll and /cacerts sub-rows, with their scripts and generators: they build on everything above.
#include "wireCasesEnroll.hpp"
// The outcome sub-rows (O1-O4), with their scripts: they build on everything above and on the /enroll ones.
#include "wireCasesOutcomes.hpp"

#endif // _REMOTED_TEST_WIRE_CASES_HPP
