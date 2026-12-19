/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_TEST_WIRE_ROW_HPP
#define _REMOTED_TEST_WIRE_ROW_HPP

// The row format of the agent listener's wire matrix: what one sub-row observed on the wire, what a
// frozen row expects of it, and the comparison between the two -- plus the backend profile a
// parametrized suite runs under and the process-wide record of which sub-rows were asserted.
//
// Three outcome kinds, and only three:
//  - Response: a whole HTTP response (status line, header fields in their order and spelling,
//    framing, body), and with it whether the connection persisted.
//  - TransportEnd: the transport ended before any HTTP byte, with its cause.
//  - Silence: no event at all during a window, with the read still pending when it closed. It says
//    nothing about how long the silence would have lasted.
// Anything else -- a response cut short by the end of the transport, a precondition that did not
// hold, a request that could not be generated -- is a Failure of the harness, never an outcome.

#include "http_server/IHttpServer.hpp"
#include "remoted_module.h"
#include "wireTlsClient.hpp"

#include <gtest/gtest.h>

#include <json.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace remoted::test::wire
{
    enum class OutcomeKind
    {
        Response,
        TransportEnd,
        Silence,
        Failure,
    };

    inline const char* toString(OutcomeKind kind)
    {
        switch (kind)
        {
            case OutcomeKind::Response: return "Response";
            case OutcomeKind::TransportEnd: return "TransportEnd";
            case OutcomeKind::Silence: return "Silence";
            case OutcomeKind::Failure: return "Failure";
        }
        return "Failure";
    }

    enum class Persistence
    {
        NotProbed, ///< The sub-row did not look (no Response, or the probe was skipped).
        Persists,  ///< A second request on the same connection got its whole response.
        Closes,    ///< The transport ended after the response.
    };

    inline const char* toString(Persistence persistence)
    {
        switch (persistence)
        {
            case Persistence::NotProbed: return "NotProbed";
            case Persistence::Persists: return "Persists";
            case Persistence::Closes: return "Closes";
        }
        return "NotProbed";
    }

    /**
     * @brief A sub-row that deliberately leaves input in transit: the server rejects before the client
     *        finished writing, so the end may surface as a reset instead of a truncation. Declared, never
     *        inferred: only such a sub-row may accept {Truncated, Reset}, and always with zero HTTP bytes.
     */
    struct PendingInput
    {
        std::string detectedAt;     ///< Where the server detects the rejection.
        std::string writtenUntil;   ///< What the client had written by then.
        std::string mayStillArrive; ///< What may still be arriving at the server after it.
    };

    /// One response of a sub-row, with the wall-clock instant its request was sent (for `Date`).
    struct ObservedResponse
    {
        WireResponse wire;
        WallClock::time_point requestSentAt {};
    };

    /// A point a sub-row's script reached, on the monotonic clock.
    struct Milestone
    {
        std::string name;
        SteadyClock::time_point at {};
    };

    /// One request a service behind the listener received while a sub-row ran.
    struct ForwardedRequest
    {
        std::string target;
        std::string agentId; ///< X-Wazuh-Agent-Id.
        std::string body;
    };

    /// Everything one sub-row produced on the wire. Raw: nothing here is asserted.
    struct Observation
    {
        std::string id;
        OutcomeKind kind {OutcomeKind::Failure};
        /// The sub-row's response first; then a persistence probe's, a follow-up's, or the later ones of a
        /// pipeline, in the order they were read.
        std::vector<ObservedResponse> responses;
        Persistence persistence {Persistence::NotProbed};
        EndCause endCause {EndCause::None};
        DirectionRecord read;
        DirectionRecord write;
        std::string alpn; ///< The TLS milestone: the protocol the server selected ("" for none).
        std::vector<Milestone> milestones;
        Millis duration {0};
        std::string unreadBytes;      ///< Bytes received but not part of any response read.
        std::string failure;          ///< Why kind is Failure (or which precondition did not hold).
        std::size_t requestBytes {0}; ///< Bytes the sub-row's request meant to write (all its pieces).
        /// The deadlines the harness's transport configuration ran the sub-row under.
        std::optional<std::size_t> readTimeoutSec;
        std::optional<std::size_t> requestTimeoutSec;
        /// For a sub-row that names the service it forwards to: what that service received while the
        /// sub-row ran, in arrival order.
        std::optional<std::vector<ForwardedRequest>> forwarded;
        /// For a sub-row that spreads its requests over several connections: one observation per
        /// connection, in the order they were opened (each with its own responses, unread bytes, ALPN
        /// and end cause). This observation keeps what the sub-row saw as a whole.
        std::vector<Observation> connections;

        bool reached(const std::string& name) const
        {
            for (const auto& milestone : milestones)
            {
                if (milestone.name == name)
                {
                    return true;
                }
            }
            return false;
        }

        std::optional<SteadyClock::time_point> at(const std::string& name) const
        {
            for (const auto& milestone : milestones)
            {
                if (milestone.name == name)
                {
                    return milestone.at;
                }
            }
            return std::nullopt;
        }

        void mark(std::string name)
        {
            milestones.push_back({std::move(name), SteadyClock::now()});
        }

        /// One line, for failure messages and the observation dump.
        std::string summary() const
        {
            std::string out = id + " kind=" + toString(kind) + " end=" + toString(endCause) +
                              " persistence=" + toString(persistence) + " read=" + read.describe() +
                              " write=" + write.describe() + " alpn='" + alpn +
                              "' duration=" + std::to_string(duration.count()) + "ms";
            for (std::size_t i = 0; i < responses.size(); ++i)
            {
                out += " response[" + std::to_string(i) + "]=" + responses[i].wire.statusLine;
            }
            if (!failure.empty())
            {
                out += " failure=" + failure;
            }
            return out;
        }
    };

    /**
     * @brief Which (profile, sub-row ID) pairs were asserted in this process, and how many times.
     *
     * Every assertion of a sub-row goes through assertSubrow(), which counts here; the global
     * environment of wireCases_test.cpp compares the counts with the manifest at the end of an
     * unfiltered run (each pair exactly once) and writes them to the XML report.
     */
    class AssertedSubrows
    {
    public:
        static AssertedSubrows& instance()
        {
            static AssertedSubrows registry;
            return registry;
        }

        void record(const std::string& profile, const std::string& id)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            ++m_counts[{profile, id}];
        }

        /// Forgets every count: called at the start of each iteration of the run.
        void clear()
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            m_counts.clear();
        }

        std::map<std::pair<std::string, std::string>, int> snapshot() const
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            return m_counts;
        }

    private:
        mutable std::mutex m_mutex;
        std::map<std::pair<std::string, std::string>, int> m_counts;
    };

    // ---------------------------------------------------------------------------------------------
    // Expectations and comparators. Every message names the sub-row and the field.
    // ---------------------------------------------------------------------------------------------

    /// One expected header field. `imfDate` checks the value as an IMF-fixdate within the request's
    /// window instead of comparing it.
    struct ExpectedHeader
    {
        std::string name;
        std::string value;
        bool imfDate {false};
    };

    struct ExpectedResponse
    {
        std::string statusLine;
        /// Every header field, in order and spelling: no field may be missing or extra.
        std::vector<ExpectedHeader> headers;
        Framing framing {Framing::ContentLength};
        /// Exact body; or, with `json`, compared as JSON (names, types and fixed values).
        std::string body;
        std::optional<nlohmann::json> json;
        /// Set when the request offered a coding the response may use; otherwise a `Content-Encoding`
        /// on the response is a failure.
        bool encodingOffered {false};
    };

    struct Expectation
    {
        OutcomeKind kind {OutcomeKind::Response};
        /// Response: the sub-row's response(s), in the order observed.
        std::vector<ExpectedResponse> responses;
        Persistence persistence {Persistence::NotProbed};
        /// TransportEnd: the accepted causes. Empty means the profile's closeWithoutResponse.
        std::set<EndCause> endCauses;
    };

    // ---------------------------------------------------------------------------------------------
    // Frozen rows: the expectation assertSubrow() checks, and what a row adds on top of it.
    // ---------------------------------------------------------------------------------------------

    /// How the transport must have ended when the sub-row was done.
    enum class End
    {
        Open,            ///< No end seen up to the final snapshot (None): what had arrived by then, not a wait.
        AfterResponse,   ///< The profile's closeAfterResponse.
        WithoutResponse, ///< The profile's closeWithoutResponse.
        InputInTransit,  ///< {Truncated, Reset}: only for a sub-row that declares input left in transit.
        HandshakeFailed, ///< The TLS handshake did not complete.
    };

    /// A streamed (chunked) body, beyond its bytes.
    struct StreamedBody
    {
        std::string sha256;
        std::size_t length {0};
        std::vector<std::size_t> chunkSizes;
    };

    /// A deadline measured with two marks: the end at least 1 s after @p lower (so an immediate close
    /// fails too) and at most 3.5 s after @p upper (the deadline, a periodic check and scheduling slack).
    struct DeadlineMarks
    {
        std::string lower;
        std::string upper;
    };

    struct Frozen
    {
        Expectation expect;
        /// In order; "pause.max=" and "attempts=" match any measured value.
        std::vector<std::string> milestones;
        /// Names of @p milestones that may be absent: only `request.sent`, and only for a sub-row that
        /// declares input in transit (a write the server's end cut short, with its error, marks none).
        std::vector<std::string> optionalMilestones;
        End end {End::Open};
        std::string alpn; ///< The protocol the server selects by ALPN ("" for none).
        std::optional<std::size_t> readTimeoutSec;
        std::optional<std::size_t> requestTimeoutSec;
        /// A cut probe or a sub-row with input in transit: the length of its last write and its tail.
        std::optional<std::pair<std::size_t, std::string>> lastOctets;
        std::optional<int> readAlert; ///< The alert the client received, when the row names one.
        std::optional<DeadlineMarks> deadlineWindow;
        std::optional<StreamedBody> streamed;
    };

    inline ExpectedHeader field(std::string name, std::string value)
    {
        return {std::move(name), std::move(value), false};
    }

    inline ExpectedHeader imfDate()
    {
        return {"Date", "", true};
    }

    inline std::string joinedNames(const std::vector<std::string>& names)
    {
        std::string out;
        for (const auto& name : names)
        {
            out += (out.empty() ? "" : ",") + name;
        }
        return out;
    }

    inline long long millisBetween(SteadyClock::time_point from, SteadyClock::time_point to)
    {
        return std::chrono::duration_cast<Millis>(to - from).count();
    }

    /// Milestones in order. Two expected names are patterns: "pause.max=" matches "pause.max=<n>ms" and
    /// "attempts=" matches "attempts=<n>" with n >= 1. An expected name listed in @p optional may be
    /// absent at its position; every other one is required.
    inline bool sameMilestones(const std::vector<std::string>& observed,
                               const std::vector<std::string>& expected,
                               const std::vector<std::string>& optional = {})
    {
        std::vector<std::string> required;
        std::size_t j = 0;
        for (const auto& name : expected)
        {
            const bool isOptional = std::find(optional.begin(), optional.end(), name) != optional.end();
            if (isOptional && (j >= observed.size() || observed[j] != name))
            {
                continue; // absent at its position
            }
            required.push_back(name);
            ++j;
        }
        if (observed.size() != required.size())
        {
            return false;
        }
        const auto digits = [](const std::string& text, std::size_t from, std::size_t to)
        {
            return to > from && text.find_first_not_of("0123456789", from) >= to;
        };
        for (std::size_t i = 0; i < required.size(); ++i)
        {
            static const std::string kPause = "pause.max=";
            static const std::string kAttempts = "attempts=";
            const auto& name = observed[i];
            if (required[i] == kPause)
            {
                if (name.rfind(kPause, 0) != 0 || name.size() < kPause.size() + 3 ||
                    name.compare(name.size() - 2, 2, "ms") != 0 || !digits(name, kPause.size(), name.size() - 2))
                {
                    return false;
                }
                continue;
            }
            if (required[i] == kAttempts)
            {
                if (name.rfind(kAttempts, 0) != 0 || !digits(name, kAttempts.size(), name.size()) ||
                    name.find_first_not_of('0', kAttempts.size()) == std::string::npos)
                {
                    return false;
                }
                continue;
            }
            if (name != required[i])
            {
                return false;
            }
        }
        return true;
    }

    enum class SlotCountedAt
    {
        Headers,      ///< An agent's slot is taken once its request head is admitted.
        BodyReceived, ///< Only once the whole request has been received.
    };

    enum class RejectionAt
    {
        Headers,   ///< A request rejected by its head is answered without waiting for the body.
        AfterBody, ///< Only once the declared body has arrived.
    };

    /// A sub-row whose frozen expectation differs under one backend, and the documented reason for the
    /// difference.
    struct ProfileException
    {
        Frozen expected;
        std::string documentedDifference;
    };

    /**
     * @brief What a backend of the agent listener is, as far as the wire matrix is concerned: how to
     *        build it, and the documented differences the scenarios branch on.
     */
    struct BackendProfile
    {
        std::string name;
        std::function<std::shared_ptr<remoted::http::IHttpServer>()> factory;
        /// How the transport ends after a response that does not persist.
        EndCause closeAfterResponse {EndCause::Truncated};
        /// How the transport ends when the server closes without answering.
        EndCause closeWithoutResponse {EndCause::Truncated};
        /// Requests one connection may have unanswered at once, under @p config (1 without pipelining).
        std::function<std::size_t(const remoted_module_config_t& config)> effectivePipelineDepth;
        SlotCountedAt slotCountedAt {SlotCountedAt::BodyReceived};
        RejectionAt rejectionAt {RejectionAt::AfterBody};
        /// Whether a request carrying `Upgrade` reaches its route.
        bool upgradeReachesTheRoute {true};
        /// Requests that may wait for a worker before the next is refused; empty for no bound.
        std::function<std::optional<std::size_t>(const remoted_module_config_t& config)> workerQueueBound;
        /// Sub-row ID -> its frozen row under this backend (it replaces the common literal); empty for the
        /// reference backend.
        std::map<std::string, ProfileException> exceptions;
    };

    /// The parameter of the wire suites (INSTANTIATE_TEST_SUITE_P(Backend, ...)).
    struct BackendParam
    {
        BackendProfile profile;
    };

    inline void PrintTo(const BackendParam& param, std::ostream* os)
    {
        *os << param.profile.name;
    }

    /// Names a parametrized case after its backend: `Backend/<Suite>.<Case>/<Profile>`.
    inline std::string backendName(const ::testing::TestParamInfo<BackendParam>& info)
    {
        return info.param.profile.name;
    }

    namespace detail
    {
        /// Parses an IMF-fixdate (RFC 9110 §5.6.7) into seconds since the epoch; nullopt when malformed.
        inline std::optional<std::time_t> parseImfFixdate(const std::string& text)
        {
            static const std::regex kFormat {
                R"(^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$)"};
            std::smatch match;
            if (!std::regex_match(text, match, kFormat))
            {
                return std::nullopt;
            }
            static const std::vector<std::string> kDays {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
            static const std::vector<std::string> kMonths {
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
            std::tm tm {};
            tm.tm_mday = std::stoi(match[2]);
            tm.tm_mon = static_cast<int>(std::find(kMonths.begin(), kMonths.end(), match[3].str()) - kMonths.begin());
            tm.tm_year = std::stoi(match[4]) - 1900;
            tm.tm_hour = std::stoi(match[5]);
            tm.tm_min = std::stoi(match[6]);
            tm.tm_sec = std::stoi(match[7]);
            const int weekday = static_cast<int>(std::find(kDays.begin(), kDays.end(), match[1].str()) - kDays.begin());
            // timegm() normalizes out-of-range fields (31 Feb becomes 3 Mar): the date is valid only if
            // every field survives the round trip, and its day of the week is the one the date falls on.
            const std::tm given = tm;
            const std::time_t seconds = ::timegm(&tm);
            std::tm back {};
            if (::gmtime_r(&seconds, &back) == nullptr || back.tm_year != given.tm_year ||
                back.tm_mon != given.tm_mon || back.tm_mday != given.tm_mday || back.tm_hour != given.tm_hour ||
                back.tm_min != given.tm_min || back.tm_sec != given.tm_sec || back.tm_wday != weekday)
            {
                return std::nullopt;
            }
            return seconds;
        }

        inline void compareJson(const nlohmann::json& actual,
                                const nlohmann::json& expected,
                                const std::string& pointer,
                                std::vector<std::string>& errors)
        {
            if (actual.type() != expected.type())
            {
                errors.push_back(pointer + ": type " + actual.type_name() + ", expected " + expected.type_name());
                return;
            }
            if (expected.is_object())
            {
                for (auto it = expected.begin(); it != expected.end(); ++it)
                {
                    if (!actual.contains(it.key()))
                    {
                        errors.push_back(pointer + "/" + it.key() + ": missing");
                        continue;
                    }
                    compareJson(actual.at(it.key()), it.value(), pointer + "/" + it.key(), errors);
                }
                for (auto it = actual.begin(); it != actual.end(); ++it)
                {
                    if (!expected.contains(it.key()))
                    {
                        errors.push_back(pointer + "/" + it.key() + ": unexpected field");
                    }
                }
                return;
            }
            if (expected.is_array())
            {
                if (actual.size() != expected.size())
                {
                    errors.push_back(pointer + ": " + std::to_string(actual.size()) + " elements, expected " +
                                     std::to_string(expected.size()));
                    return;
                }
                for (std::size_t i = 0; i < expected.size(); ++i)
                {
                    compareJson(actual.at(i), expected.at(i), pointer + "/" + std::to_string(i), errors);
                }
                return;
            }
            if (actual != expected)
            {
                errors.push_back(pointer + ": " + actual.dump() + ", expected " + expected.dump());
            }
        }

        inline void
        expectOneResponse(const std::string& where, const ObservedResponse& observed, const ExpectedResponse& expected)
        {
            const auto& wire = observed.wire;
            EXPECT_EQ(wire.statusLine, expected.statusLine) << where << " field=status-line";

            // Header fields, in order and spelling.
            const auto count = std::max(wire.headers.size(), expected.headers.size());
            for (std::size_t i = 0; i < count; ++i)
            {
                if (i >= wire.headers.size())
                {
                    ADD_FAILURE() << where << " field=header[" << i << "] missing: " << expected.headers[i].name;
                    continue;
                }
                if (i >= expected.headers.size())
                {
                    ADD_FAILURE() << where << " field=header[" << i << "] unexpected: " << wire.headers[i].first << ": "
                                  << wire.headers[i].second;
                    continue;
                }
                const auto& [name, value] = wire.headers[i];
                EXPECT_EQ(name, expected.headers[i].name) << where << " field=header[" << i << "].name";
                if (expected.headers[i].imfDate)
                {
                    const auto parsed = parseImfFixdate(value);
                    if (!parsed)
                    {
                        ADD_FAILURE() << where << " field=header[" << i << "] " << name << " is not an IMF-fixdate: '"
                                      << value << "'";
                        continue;
                    }
                    // One-second precision on both ends, and +-2 s of slack.
                    const auto lower = WallClock::to_time_t(observed.requestSentAt) - 2;
                    const auto upper = WallClock::to_time_t(wire.completedAtWall) + 2;
                    EXPECT_GE(*parsed, lower) << where << " field=header[" << i << "] " << name << " '" << value
                                              << "' is before the request was sent";
                    EXPECT_LE(*parsed, upper) << where << " field=header[" << i << "] " << name << " '" << value
                                              << "' is after the response was read";
                }
                else
                {
                    EXPECT_EQ(value, expected.headers[i].value) << where << " field=header[" << i << "]." << name;
                }
            }

            // The head byte for byte: the fields above are compared without the whitespace around each
            // value, so the raw head must also equal the expected one serialized (status line, every
            // field as `Name: value` in order, the blank line). Only Date's value is taken from the
            // response, as it is validated above.
            {
                std::string serialized = expected.statusLine + "\r\n";
                for (std::size_t i = 0; i < expected.headers.size(); ++i)
                {
                    const auto& header = expected.headers[i];
                    const bool observedDate =
                        header.imfDate && i < wire.headers.size() && wire.headers[i].first == header.name;
                    serialized += header.name + ": " +
                                  (header.imfDate ? (observedDate ? wire.headers[i].second : std::string("<Date>"))
                                                  : header.value) +
                                  "\r\n";
                }
                serialized += "\r\n";
                const auto headEnd = wire.raw.find("\r\n\r\n");
                const auto head = headEnd == std::string::npos ? wire.raw : wire.raw.substr(0, headEnd + 4);
                EXPECT_EQ(head, serialized) << where << " field=raw-head";
            }

            if (!expected.encodingOffered)
            {
                EXPECT_TRUE(wire.values("Content-Encoding").empty())
                    << where << " field=Content-Encoding present without an offer";
            }
            EXPECT_EQ(toString(wire.framing), std::string(toString(expected.framing))) << where << " field=framing";

            if (expected.json)
            {
                nlohmann::json actual;
                try
                {
                    actual = nlohmann::json::parse(wire.body);
                }
                catch (const std::exception& e)
                {
                    ADD_FAILURE() << where << " field=body is not JSON: " << e.what() << " body='" << wire.body << "'";
                    return;
                }
                std::vector<std::string> errors;
                compareJson(actual, *expected.json, "", errors);
                for (const auto& error : errors)
                {
                    ADD_FAILURE() << where << " field=body" << error << " (body " << wire.body << ")";
                }
            }
            else
            {
                EXPECT_EQ(wire.body, expected.body) << where << " field=body";
            }
        }
    } // namespace detail

    /**
     * @brief Asserts one sub-row against its frozen expectation and records the (profile, ID) pair.
     *
     * The caller passes the frozen expectation that applies under the profile (its exception, when it
     * names the sub-row); this function only checks the observation against what it is given.
     */
    inline void assertSubrow(const BackendProfile& profile, const Observation& observation, const Expectation& expected)
    {
        AssertedSubrows::instance().record(profile.name, observation.id);
        const std::string where = "[" + profile.name + "] " + observation.id;

        ASSERT_TRUE(observation.failure.empty()) << where << " field=harness: " << observation.failure << "\n"
                                                 << observation.summary();
        ASSERT_EQ(std::string(toString(observation.kind)), std::string(toString(expected.kind)))
            << where << " field=outcome\n"
            << observation.summary();

        switch (expected.kind)
        {
            case OutcomeKind::Response:
            {
                // The first response before the count, so a failure names the field that differs.
                if (!observation.responses.empty() && !expected.responses.empty())
                {
                    detail::expectOneResponse(
                        where + " response[0]", observation.responses.front(), expected.responses.front());
                }
                ASSERT_EQ(observation.responses.size(), expected.responses.size()) << where << " field=responses\n"
                                                                                   << observation.summary();
                for (std::size_t i = 1; i < expected.responses.size(); ++i)
                {
                    detail::expectOneResponse(where + " response[" + std::to_string(i) + "]",
                                              observation.responses[i],
                                              expected.responses[i]);
                }
                // Nothing after the last response: no extra bytes, not even before the end of a transport
                // that closes.
                EXPECT_TRUE(observation.unreadBytes.empty())
                    << where << " field=bytes after the last response: '" << observation.unreadBytes << "'";
                if (expected.persistence != Persistence::NotProbed)
                {
                    EXPECT_EQ(std::string(toString(observation.persistence)),
                              std::string(toString(expected.persistence)))
                        << where << " field=persistence\n"
                        << observation.summary();
                    // The Connection field itself is the frozen row's, compared with every other header
                    // by expectOneResponse() above.
                    if (expected.persistence == Persistence::Closes)
                    {
                        EXPECT_EQ(observation.endCause, profile.closeAfterResponse)
                            << where << " field=end-cause " << toString(observation.endCause);
                    }
                }
                break;
            }
            case OutcomeKind::TransportEnd:
            {
                EXPECT_TRUE(observation.responses.empty()) << where << " field=responses";
                EXPECT_EQ(observation.read.bytes, 0U) << where << " field=http-bytes (zero expected)";
                const auto causes =
                    expected.endCauses.empty() ? std::set<EndCause> {profile.closeWithoutResponse} : expected.endCauses;
                EXPECT_TRUE(causes.count(observation.endCause) == 1)
                    << where << " field=end-cause " << toString(observation.endCause) << "\n"
                    << observation.summary();
                break;
            }
            case OutcomeKind::Silence:
            {
                EXPECT_TRUE(observation.responses.empty()) << where << " field=responses";
                // The window may follow earlier responses of the same connection: what counts is that
                // nothing arrived in it.
                EXPECT_TRUE(observation.unreadBytes.empty()) << where << " field=bytes during the silence";
                EXPECT_EQ(observation.endCause, EndCause::None) << where << " field=end-cause";
                // A silence says something only about a request that was written whole.
                EXPECT_FALSE(observation.write.error) << where << " field=write " << observation.write.describe();
                EXPECT_EQ(observation.write.bytes, observation.requestBytes)
                    << where << " field=bytes written (" << observation.write.describe() << ")";
                break;
            }
            case OutcomeKind::Failure: ADD_FAILURE() << where << " a Failure is never an expectation"; break;
        }
    }

} // namespace remoted::test::wire

#endif // _REMOTED_TEST_WIRE_ROW_HPP
