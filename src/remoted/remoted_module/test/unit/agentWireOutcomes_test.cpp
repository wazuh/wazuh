/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// The agent listener's outcomes under load and downstream failures, characterised on the wire: every O
// sub-row of wireCasesOutcomes.hpp run through its script and asserted against its frozen row. The
// expectations are literals -- status line, header fields in order and spelling (Date by format and wall
// clock), body, persistence, the profile's end cause, milestones -- and they describe what the server does
// today, nothing more. The in-flight budget's refusal is T5's own frozen 503, reused as it is.
//
// On top of the wire, each sub-row asserts what its script measured: how many times each service
// received the sub-row's request, what authd received for an enrollment, whether the slot and deferred
// counters returned to zero within their deadline (the verdict, not the milliseconds), and which
// ordinals a test route held when another was answered. A client that leaves on its own ends by a local
// action: its end is the client's, not the server's.

#include "wireCases.hpp"
#include "wireFrozenRows.hpp"
#include "wireRow.hpp"
#include "wireTlsClient.hpp"

#include <gtest/gtest.h>

#include <json.hpp>

#include <algorithm>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace remoted::test::wire;

namespace
{
    // ---------------------------------------------------------------------------------------------
    // Frozen rows
    // ---------------------------------------------------------------------------------------------

    /// An answer of a route behind the listener: keep-alive, length, Server, Date and, when there is a
    /// body, its Content-Type.
    ExpectedResponse keptAlive(std::string statusLine,
                               std::string contentLength,
                               std::string body,
                               std::vector<ExpectedHeader> extra = {})
    {
        ExpectedResponse r;
        r.statusLine = std::move(statusLine);
        r.headers = {field("Connection", "keep-alive"),
                     field("Content-Length", std::move(contentLength)),
                     field("Server", "wazuh-manager-remoted"),
                     imfDate()};
        if (!body.empty())
        {
            r.headers.push_back(field("Content-Type", "application/json"));
        }
        r.headers.insert(r.headers.end(), extra.begin(), extra.end());
        r.framing = Framing::ContentLength;
        r.body = std::move(body);
        return r;
    }

    ExpectedResponse rootOk()
    {
        return keptAlive("HTTP/1.1 200 OK", "34", R"({"status":"ok","module":"remoted"})");
    }

    ExpectedResponse accepted()
    {
        return keptAlive("HTTP/1.1 202 Accepted", "0", "");
    }

    /// The listener's own 503, with the connection kept alive (not the transport's budget refusal).
    ExpectedResponse unavailable(std::vector<ExpectedHeader> extra = {})
    {
        return keptAlive("HTTP/1.1 503 Service Unavailable",
                         "42",
                         R"({"error":"Service unavailable","code":503})",
                         std::move(extra));
    }

    /// The body of every scripted downstream answer with status @p status.
    std::string downstream(const std::string& status)
    {
        return R"({"error":"wire downstream )" + status + R"("})";
    }

    ExpectedResponse ordinal(const std::string& body)
    {
        return keptAlive("HTTP/1.1 200 OK", "13", body);
    }

    const std::vector<std::string> kPersistsMilestones {
        "before.handshake", "tls.handshake", "request.sent", "response.0", "persistence.probe"};

    std::vector<std::string> before(const std::string& first, std::vector<std::string> milestones)
    {
        milestones.insert(milestones.begin(), first);
        return milestones;
    }

    std::vector<std::string> then(std::vector<std::string> milestones, const std::string& last)
    {
        milestones.push_back(last);
        return milestones;
    }

    /// A response, then a second request on the same connection answered by `GET /`'s 200.
    Frozen persists(ExpectedResponse first, std::vector<std::string> milestones = kPersistsMilestones)
    {
        Frozen f;
        f.expect.kind = OutcomeKind::Response;
        f.expect.responses = {std::move(first), rootOk()};
        f.expect.persistence = Persistence::Persists;
        f.milestones = std::move(milestones);
        f.end = End::Open;
        return f;
    }

    using frozen::budgetRefusal;

    /// One response on a connection left open, nothing probed after it.
    Frozen answeredOnce(ExpectedResponse response, std::vector<std::string> milestones)
    {
        Frozen f;
        f.expect.kind = OutcomeKind::Response;
        f.expect.responses = {std::move(response)};
        f.expect.persistence = Persistence::NotProbed;
        f.milestones = std::move(milestones);
        f.end = End::Open;
        return f;
    }

    /// The client itself leaves while its request is held: the end is its own action.
    Frozen clientLeaves(const std::string& how)
    {
        Frozen f;
        f.expect.kind = OutcomeKind::TransportEnd;
        f.expect.endCauses = {EndCause::ClientClosed};
        f.milestones = {"before.handshake", "tls.handshake", "request.sent", "service.held", how};
        f.end = End::Open;
        return f;
    }

    bool endsByTheClient(const Frozen& f)
    {
        return f.expect.kind == OutcomeKind::TransportEnd &&
               f.expect.endCauses == std::set<EndCause> {EndCause::ClientClosed};
    }

    /// The Retry-After of O2.download.wpk_authorizer_unusable: compared by predicate, one integer from 20
    /// to 40; the rest of its row is literal.
    constexpr auto kRetryAfterWindow = "<20..40>";

    /// The expected O rows, one per sub-row ID.
    const std::map<std::string, Frozen>& frozenRows()
    {
        static const std::map<std::string, Frozen> rows = []
        {
            std::map<std::string, Frozen> m;

            // O1 BudgetExhaustionWinsOverEveryAdmissionFailure
            m["O1.stateless.version_missing.control"] =
                persists(keptAlive("HTTP/1.1 400 Bad Request",
                                   "64",
                                   R"({"error":"Missing required header: protocol-version","code":400})"));
            m["O1.stateless.version_2.control"] = persists(
                keptAlive("HTTP/1.1 400 Bad Request", "51", R"({"error":"Unsupported protocol-version","code":400})"));
            m["O1.stateless.no_authorization.control"] =
                persists(keptAlive("HTTP/1.1 401 Unauthorized",
                                   "66",
                                   R"({"error":"Invalid client authentication","code":"invalid_request"})",
                                   {field("WWW-Authenticate", R"(Bearer error="invalid_request")")}));
            m["O1.stateless.foreign_signature.control"] = persists(keptAlive(
                "HTTP/1.1 401 Unauthorized",
                "68",
                R"({"error":"Invalid client authentication","code":"invalid_signature"})",
                {field("WWW-Authenticate", R"(Bearer error="invalid_token", error_description="invalid_signature")")}));
            m["O1.stateless.gzip.control"] = persists(
                keptAlive("HTTP/1.1 415 Status", "51", R"({"error":"Unsupported Content-Encoding","code":415})"));
            for (const auto* probe : {"version_missing", "version_2", "no_authorization", "foreign_signature", "gzip"})
            {
                m[std::string("O1.stateless.") + probe + ".held"] = budgetRefusal();
            }
            m["O1.stateless.slot_taken.control"] = persists(unavailable(), then(kPersistsMilestones, "service.held"));
            m["O1.stateless.slot_taken.held"] = budgetRefusal(then(budgetRefusal().milestones, "service.held"));
            m["O1.stateless.over_auth_cap_at_scale.control"] = persists(keptAlive(
                "HTTP/1.1 413 Payload Too Large", "51", R"({"error":"Request payload is too large","code":413})"));
            m["O1.stateless.over_auth_cap_at_scale.held"] = budgetRefusal();
            m["O1.enroll.version_missing.control"] =
                persists(keptAlive("HTTP/1.1 400 Bad Request",
                                   "74",
                                   R"({"error":{"code":0,"message":"Missing required header: protocol-version"}})"));
            m["O1.enroll.token_unknown.control"] = persists(keptAlive(
                "HTTP/1.1 401 Unauthorized",
                "76",
                R"({"error":{"code":"token_unknown","message":"Invalid client authentication"}})",
                {field("WWW-Authenticate", R"(Bearer error="invalid_token", error_description="token_unknown")")}));
            m["O1.enroll.valid.control"] = persists(keptAlive(
                "HTTP/1.1 200 OK",
                "134",
                R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-O1.enroll.valid.control"})"));
            m["O1.enroll.disabled.control"] =
                persists(keptAlive("HTTP/1.1 403 Forbidden",
                                   "71",
                                   R"({"error":{"code":0,"message":"Enrollment is disabled on this manager"}})"));
            for (const auto* probe : {"version_missing", "token_unknown", "valid", "disabled"})
            {
                m[std::string("O1.enroll.") + probe + ".held"] = budgetRefusal();
            }

            // O2 DownstreamFailuresAreByteExact
            m["O2.deferred_full.b_refused"] = persists(unavailable(), then(kPersistsMilestones, "service.held"));
            m["O2.deferred_full.control"] = persists(accepted(), then(kPersistsMilestones, "service.held"));
            m["O2.engine_stopped.stateless"] = persists(unavailable(), before("engine.stopped", kPersistsMilestones));
            m["O2.engine_stopped.stats_control"] =
                persists(keptAlive("HTTP/1.1 200 OK", "2", "{}"), before("engine.stopped", kPersistsMilestones));
            for (const auto* route : {"stats", "config", "stateful"})
            {
                m[std::string("O2.inventory_stopped.") + route] =
                    persists(unavailable(), before("inventory_sync.stopped", kPersistsMilestones));
            }
            m["O2.status_500.stateless"] = persists(unavailable());
            m["O2.status_500.stats"] = persists(unavailable());
            m["O2.status_500.config"] = persists(unavailable());
            m["O2.status_500.stateful"] =
                persists(keptAlive("HTTP/1.1 500 Internal Server Error", "31", downstream("500")));
            m["O2.status_404.stateful"] = persists(unavailable());
            m["O2.status_400.stateless"] =
                persists(keptAlive("HTTP/1.1 400 Bad Request", "42", R"({"error":"Invalid event batch","code":400})"));
            m["O2.status_400.stats"] = persists(
                keptAlive("HTTP/1.1 400 Bad Request", "45", R"({"error":"Invalid stats document","code":400})"));
            m["O2.status_400.config"] = persists(
                keptAlive("HTTP/1.1 400 Bad Request", "46", R"({"error":"Invalid config document","code":400})"));
            for (const auto* route : {"stateless", "stats", "config"})
            {
                m[std::string("O2.status_413.") + route] = persists(keptAlive(
                    "HTTP/1.1 413 Payload Too Large", "51", R"({"error":"Request payload is too large","code":413})"));
            }
            m["O2.stateful_409"] = persists(keptAlive("HTTP/1.1 409 Status", "31", downstream("409")));
            m["O2.stateful_503.retry_after_30"] = persists(
                keptAlive("HTTP/1.1 503 Service Unavailable", "31", downstream("503"), {field("Retry-After", "30")}));
            m["O2.stateful_503.retry_after_abc"] =
                persists(keptAlive("HTTP/1.1 503 Service Unavailable", "31", downstream("503")));
            m["O2.download.wpk_authorizer_unusable"] = persists(unavailable({field("Retry-After", kRetryAfterWindow)}));
            m["O2.stateful_timeout.retry_after_20"] = persists(unavailable({field("Retry-After", "20")}));
            m["O2.stateful_timeout.retry_after_0"] = persists(unavailable());

            // O3 AClientLeavingDuringADeferredResponse
            m["O3.reset.held_client"] = clientLeaves("client.reset");
            m["O3.clean_close.held_client"] = clientLeaves("client.closed");
            for (const auto* variant : {"reset", "clean_close"})
            {
                m[std::string("O3.") + variant + ".b_refused"] =
                    persists(unavailable(), before("listener.a_closed", then(kPersistsMilestones, "service.held")));
                m[std::string("O3.") + variant + ".a_after_release"] =
                    persists(accepted(), before("counters.zero", kPersistsMilestones));
            }

            // O4 ARequestWhoseClientResetWhileQueuedStillRuns
            for (const auto* variant : {"reset", "no_reset"})
            {
                m[std::string("O4.") + variant + ".stateless_probe"] =
                    budgetRefusal(std::vector<std::string> {"worker.blocked",
                                                            "counted.in_flight=1",
                                                            "before.handshake",
                                                            "tls.handshake",
                                                            "request.sent",
                                                            "response.0",
                                                            "transport.end"});
            }
            m["O4.reset.pool_ordinal_2"] = answeredOnce(
                ordinal(R"({"ordinal":2})"), {"ordinal_1.reset", "ordinal_2.sent", "worker.released", "response.0"});
            m["O4.no_reset.pool_ordinal_2"] =
                answeredOnce(ordinal(R"({"ordinal":2})"), {"ordinal_2.sent", "worker.released", "response.0"});
            m["O4.no_reset.budget_ordinal_1"] =
                answeredOnce(ordinal(R"({"ordinal":1})"), {"ordinal_1.sent_by_test", "response.0"});
            return m;
        }();
        return rows;
    }

    /// The sub-rows whose scenario checks a precondition before sending (every other one checks none).
    const std::set<std::string>& checkedPreconditions()
    {
        static const std::set<std::string> ids = []
        {
            std::set<std::string> s {"O2.deferred_full.b_refused",
                                     "O2.deferred_full.control",
                                     "O4.reset.stateless_probe",
                                     "O4.no_reset.stateless_probe"};
            for (const auto& [id, frozen] : frozenRows())
            {
                if (id.rfind("O1.", 0) == 0)
                {
                    s.insert(id);
                }
            }
            return s;
        }();
        return ids;
    }

    // ---------------------------------------------------------------------------------------------
    // What the scripts measured
    // ---------------------------------------------------------------------------------------------

    /// Per sub-row: the values its script noted, each compared verbatim. A sub-row not named here is
    /// asserted by the wire alone.
    const std::map<std::string, std::vector<std::pair<std::string, std::string>>>& expectedNotes()
    {
        static const std::map<std::string, std::vector<std::pair<std::string, std::string>>> notes = []
        {
            std::map<std::string, std::vector<std::pair<std::string, std::string>>> m;
            // The second request of A, refused by its slot, never reached the engine.
            m["O1.stateless.slot_taken.control"] = {{"engine.arrivals.this_ordinal", "0"}};
            m["O1.stateless.slot_taken.held"] = {{"engine.arrivals.this_ordinal", "0"}};

            m["O2.deferred_full.b_refused"] = {{"engine.arrivals.b", "0"}, {"engine.arrivals.a_held", "1"}};
            m["O2.deferred_full.control"] = {{"engine.arrivals.b", "1"}, {"engine.arrivals.a_held", "1"}};
            const auto services = [](const std::string& engine, const std::string& inventory)
            {
                return std::vector<std::pair<std::string, std::string>> {{"engine.arrivals", engine},
                                                                         {"inventory.arrivals", inventory}};
            };
            m["O2.engine_stopped.stateless"] = services("0", "0");
            m["O2.engine_stopped.stats_control"] = services("0", "1");
            m["O2.inventory_stopped.stats"] = services("0", "0");
            m["O2.inventory_stopped.config"] = services("0", "0");
            m["O2.inventory_stopped.stateful"] = services("0", "0");
            m["O2.status_500.stateless"] = services("1", "0");
            m["O2.status_500.stats"] = services("0", "1");
            m["O2.status_500.config"] = services("0", "1");
            m["O2.status_500.stateful"] = services("0", "1");
            m["O2.status_404.stateful"] = services("0", "1");
            m["O2.status_400.stateless"] = services("1", "0");
            m["O2.status_400.stats"] = services("0", "1");
            m["O2.status_400.config"] = services("0", "1");
            m["O2.status_413.stateless"] = services("1", "0");
            m["O2.status_413.stats"] = services("0", "1");
            m["O2.status_413.config"] = services("0", "1");
            m["O2.stateful_409"] = services("0", "1");
            m["O2.stateful_503.retry_after_30"] = services("0", "1");
            m["O2.stateful_503.retry_after_abc"] = services("0", "1");
            m["O2.stateful_timeout.retry_after_20"] = services("0", "1");
            m["O2.stateful_timeout.retry_after_0"] = services("0", "1");
            // The scripted task manager answered the WPK authorization of agent A's file, once.
            m["O2.download.wpk_authorizer_unusable"] = {
                {"task_manager.new_requests", "1"},
                {"task_manager.last_path", "/v1/tasks/wpk-authorization"},
                {"task_manager.wpk_authorization_body", R"({"agent_id":"001","wpk_file":"wire-agent.wpk"})"}};

            // The engine received the held request once; B's never reached it; once the engine let go,
            // both counters reached zero within their deadline and A's next request was received once.
            for (const auto* variant : {"reset", "clean_close"})
            {
                const std::string prefix = std::string("O3.") + variant;
                m[prefix + ".held_client"] = {{"engine.arrivals.held_ordinal", "1"}};
                m[prefix + ".b_refused"] = {{"engine.arrivals.b", "0"}};
                m[prefix + ".a_after_release"] = {{"open_requests_before_release", "a=1 b=0"},
                                                  {"counters_zero", "yes"},
                                                  {"engine.arrivals.this_ordinal", "1"}};
            }

            // Ordinal 1's handler ran: it is held by the counting route when ordinal 2 is answered.
            m["O4.reset.pool_ordinal_2"] = {{"budget_held_at_ordinal_2_response", "[1]"},
                                            {"ordinal_1_handler_ran", "yes"},
                                            {"pool_entered_before_release", "0"},
                                            {"send_to_reset_ordinal_1", "sent"}};
            m["O4.no_reset.pool_ordinal_2"] = {{"budget_held_at_ordinal_2_response", "[1]"},
                                               {"ordinal_1_handler_ran", "yes"},
                                               {"pool_entered_before_release", "0"}};
            return m;
        }();
        return notes;
    }

    void expectNotes(const std::string& where, const std::string& id)
    {
        const auto it = expectedNotes().find(id);
        if (it == expectedNotes().end())
        {
            return;
        }
        for (const auto& [key, value] : it->second)
        {
            EXPECT_EQ(notedText(id, key), value) << where << " field=" << key;
        }
    }

    /// What authd received because of an O1 enrollment: one `add` for the served one, nothing for the
    /// others (refused before authd, or by the budget before the route).
    void expectAuthd(const std::string& where, const Observation& observation)
    {
        if (observation.id.rfind("O1.enroll.", 0) != 0)
        {
            return;
        }
        ASSERT_TRUE(observation.forwarded.has_value()) << where << " field=authd: not recorded";
        const auto& received = *observation.forwarded;
        if (observation.id != "O1.enroll.valid.control")
        {
            EXPECT_TRUE(received.empty()) << where << " field=authd arrivals: " << received.size() << ", expected none";
            return;
        }
        ASSERT_EQ(received.size(), 1U) << where << " field=authd arrivals";
        EXPECT_EQ(received.front().target, "add") << where << " field=authd[0] function";
        EXPECT_EQ(received.front().agentId, "wire-O1.enroll.valid.control") << where << " field=authd[0] name";
        EXPECT_EQ(
            nlohmann::json::parse(received.front().body, nullptr, false),
            nlohmann::json::parse(
                R"({"deadline_ms":"<present>","ip":"any","name":"wire-O1.enroll.valid.control","source":"127.0.0.1","token_id":"AAECAwQFBgcICQoLDA0ODw"})"))
            << where << " field=authd[0] arguments " << received.front().body;
    }

    /**
     * @brief @p f with the Retry-After it compares by predicate replaced by the observed value, when that
     *        value is one integer from 20 to 40; otherwise @p f as it is (its placeholder then fails the
     *        comparison) and a failure naming the bytes.
     */
    Frozen withRetryAfterWindow(const std::string& where, const Observation& observation, Frozen f)
    {
        if (observation.responses.empty())
        {
            return f;
        }
        const auto values = observation.responses.front().wire.values("Retry-After");
        bool holds = values.size() == 1 && !values.front().empty() && values.front().size() <= 3 &&
                     values.front().find_first_not_of("0123456789") == std::string::npos;
        if (holds)
        {
            const auto seconds = std::stoi(values.front());
            holds = seconds >= 20 && seconds <= 40;
        }
        if (!holds)
        {
            std::string joined;
            for (const auto& value : values)
            {
                joined += "'" + value + "' ";
            }
            ADD_FAILURE() << where << " field=Retry-After: " << values.size() << " value(s) " << joined
                          << "-- expected one integer from 20 to 40";
            return f;
        }
        for (auto& header : f.expect.responses.front().headers)
        {
            if (header.name == "Retry-After" && header.value == kRetryAfterWindow)
            {
                header.value = values.front();
            }
        }
        return f;
    }

    /**
     * @brief A sub-row whose client leaves on its own while its request is held: no HTTP byte, the
     *        client's own end, the milestones in order (no `transport.end`: the server did not end it).
     */
    void
    assertClientEnd(const BackendProfile& profile, const Subrow& row, const Observation& observation, const Frozen& f)
    {
        const std::string where = "[" + profile.name + "] " + observation.id;
        SCOPED_TRACE(row.id + ": " + row.input);
        assertSubrow(profile, observation, f.expect);
        if (!observation.failure.empty() || observation.kind != f.expect.kind)
        {
            return;
        }
        std::vector<std::string> names;
        for (const auto& milestone : observation.milestones)
        {
            names.push_back(milestone.name);
        }
        EXPECT_TRUE(sameMilestones(names, f.milestones)) << where << " field=milestones: " << joinedNames(names)
                                                         << ", expected " << joinedNames(f.milestones) << "\n"
                                                         << observation.summary();
        auto next = names.begin();
        for (const auto& declared : row.milestones)
        {
            next = std::find(next, names.end(), declared);
            if (next == names.end())
            {
                ADD_FAILURE() << where << " field=declared milestones: " << joinedNames(row.milestones)
                              << " are not all marked, in order, in " << joinedNames(names);
                break;
            }
            ++next;
        }
        EXPECT_TRUE(observation.unreadBytes.empty())
            << where << " field=bytes received: '" << observation.unreadBytes << "'";
        EXPECT_EQ(observation.alpn, f.alpn) << where << " field=alpn";
    }

} // namespace

class AgentWireOutcomesTest : public ::testing::TestWithParam<BackendParam>
{
protected:
    const BackendProfile& profile() const
    {
        return GetParam().profile;
    }

    /**
     * @brief Runs the O case @p caseId under the profile and asserts every sub-row: its frozen row (the
     *        profile's exception, or the literal), whether its scenario checks a precondition, what authd
     *        received and what its script measured. A measure the script could not make in time arrives
     *        as an inconclusive failure, recorded once and reported under that name, never compared as
     *        wire.
     */
    void runAndAssert(const std::string& caseId)
    {
        const auto& backend = profile();
        CaseChecks checks;
        checks.scripted = true;
        checks.preconditions = &checkedPreconditions();
        checks.compare =
            [&backend](const Subrow& row, const Observation& observation, const Frozen& f, const Frozen* common)
        {
            if (endsByTheClient(f))
            {
                assertClientEnd(backend, row, observation, f);
            }
            else if (observation.id == "O2.download.wpk_authorizer_unusable")
            {
                const std::string where = "[" + backend.name + "] " + observation.id;
                assertFrozen(backend, row, observation, withRetryAfterWindow(where, observation, f), common);
            }
            else
            {
                assertFrozen(backend, row, observation, f, common);
            }
        };
        checks.after = [](const std::string& where, const Observation& observation)
        {
            expectAuthd(where, observation);
            expectNotes(where, observation.id);
        };
        runAndAssertCase(backend, caseId, frozenRows(), {}, checks);
    }
};

TEST_P(AgentWireOutcomesTest, BudgetExhaustionWinsOverEveryAdmissionFailure)
{
    runAndAssert("O1");
}

TEST_P(AgentWireOutcomesTest, DownstreamFailuresAreByteExact)
{
    runAndAssert("O2");
}

TEST_P(AgentWireOutcomesTest, AClientLeavingDuringADeferredResponse)
{
    runAndAssert("O3");
}

TEST_P(AgentWireOutcomesTest, ARequestWhoseClientResetWhileQueuedStillRuns)
{
    runAndAssert("O4");
}

INSTANTIATE_TEST_SUITE_P(Backend, AgentWireOutcomesTest, ::testing::ValuesIn(backendParams()), backendName);
