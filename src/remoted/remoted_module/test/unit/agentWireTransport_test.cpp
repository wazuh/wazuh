/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// The agent listener's transport, characterised on the wire: every T sub-row of wireCases.hpp run
// through the shared reader and asserted against its frozen row (runAndAssertCase()). The
// expectations are literals -- status line, header fields in order and spelling (Date by format and
// wall clock), framing, body, persistence, the profile's end cause, milestones, ALPN and alerts --
// and they describe what the server does today, nothing more. A backend whose row differs brings its
// own frozen row in its profile's exceptions; these literals stay.
//
// Persistence is asserted by the row, not by a timer: a row that persists sends its second request
// at once and reads the whole response; a row that closes reads `Connection: close`, the whole
// response and then the end of the transport within the client's 5 s.

#include "wireCases.hpp"
#include "wireFrozenRows.hpp"
#include "wireRow.hpp"
#include "wireTlsClient.hpp"

#include <gtest/gtest.h>

#include <map>
#include <string>
#include <utility>
#include <vector>

using namespace remoted::test::wire;

namespace
{
    // ---------------------------------------------------------------------------------------------
    // Frozen rows
    // ---------------------------------------------------------------------------------------------

    ExpectedResponse response(std::string statusLine, std::vector<ExpectedHeader> headers, std::string body)
    {
        ExpectedResponse r;
        r.statusLine = std::move(statusLine);
        r.headers = std::move(headers);
        r.framing = Framing::ContentLength;
        r.body = std::move(body);
        return r;
    }

    ExpectedResponse rootOk(const std::string& connection)
    {
        return response("HTTP/1.1 200 OK",
                        {field("Connection", connection),
                         field("Content-Length", "34"),
                         field("Server", "wazuh-manager-remoted"),
                         imfDate(),
                         field("Content-Type", "application/json")},
                        R"({"status":"ok","module":"remoted"})");
    }

    ExpectedResponse notFound()
    {
        return response(
            "HTTP/1.1 404 Not Found",
            {field("Connection", "close"), field("Content-Length", "21"), field("Content-Type", "application/json")},
            R"({"error":"not_found"})");
    }

    ExpectedResponse serverError()
    {
        return response("HTTP/1.1 500 Internal Server Error",
                        {field("Connection", "keep-alive"),
                         field("Content-Length", "44"),
                         field("Server", "wazuh-manager-remoted"),
                         imfDate(),
                         field("Content-Type", "application/json")},
                        R"({"error":"Internal server error","code":500})");
    }

    ExpectedResponse fullModeForbidden()
    {
        return response(
            "HTTP/1.1 403 Forbidden",
            {field("Connection", "close"), field("Content-Length", "73"), field("Content-Type", "application/json")},
            R"({"error":"Client certificate does not match the peer address","code":403})");
    }

    ExpectedResponse accepted(const std::string& connection)
    {
        return response("HTTP/1.1 202 Accepted",
                        {field("Connection", connection),
                         field("Content-Length", "0"),
                         field("Server", "wazuh-manager-remoted"),
                         imfDate()},
                        "");
    }

    ExpectedResponse budgetUnavailable()
    {
        return response(
            "HTTP/1.1 503 Service Unavailable",
            {field("Connection", "close"), field("Content-Length", "42"), field("Content-Type", "application/json")},
            R"({"error":"Service unavailable","code":503})");
    }

    ExpectedResponse missingVersion()
    {
        return response("HTTP/1.1 400 Bad Request",
                        {field("Connection", "keep-alive"),
                         field("Content-Length", "64"),
                         field("Server", "wazuh-manager-remoted"),
                         imfDate(),
                         field("Content-Type", "application/json")},
                        R"({"error":"Missing required header: protocol-version","code":400})");
    }

    ExpectedResponse invalidRequest()
    {
        return response("HTTP/1.1 401 Unauthorized",
                        {field("Connection", "keep-alive"),
                         field("Content-Length", "66"),
                         field("Server", "wazuh-manager-remoted"),
                         imfDate(),
                         field("Content-Type", "application/json"),
                         field("WWW-Authenticate", R"(Bearer error="invalid_request")")},
                        R"({"error":"Invalid client authentication","code":"invalid_request"})");
    }

    ExpectedResponse unsupportedEncoding()
    {
        return response("HTTP/1.1 415 Status",
                        {field("Connection", "keep-alive"),
                         field("Content-Length", "51"),
                         field("Server", "wazuh-manager-remoted"),
                         imfDate(),
                         field("Content-Type", "application/json")},
                        R"({"error":"Unsupported Content-Encoding","code":415})");
    }

    /// The answer of a test route that echoes an ordinal: `{"ordinal":<n>}`.
    ExpectedResponse ordinal(const std::string& contentLength, const std::string& body)
    {
        return response("HTTP/1.1 200 OK",
                        {field("Connection", "keep-alive"),
                         field("Content-Length", contentLength),
                         field("Server", "wazuh-manager-remoted"),
                         imfDate(),
                         field("Content-Type", "application/json")},
                        body);
    }

    const std::vector<std::string> kPersistsMilestones {
        "before.handshake", "tls.handshake", "request.sent", "response.0", "persistence.probe"};
    const std::vector<std::string> kClosesMilestones {
        "before.handshake", "tls.handshake", "request.sent", "response.0", "transport.end"};
    const std::vector<std::string> kEndMilestones {
        "before.handshake", "tls.handshake", "request.sent", "transport.end"};
    const std::vector<std::string> kSilenceMilestones {"before.handshake", "tls.handshake", "request.sent", "silence"};

    /// A response, then a second request on the same connection answered by `GET /`'s 200.
    Frozen persists(ExpectedResponse first)
    {
        Frozen f;
        f.expect.kind = OutcomeKind::Response;
        f.expect.responses = {std::move(first), rootOk("keep-alive")};
        f.expect.persistence = Persistence::Persists;
        f.milestones = kPersistsMilestones;
        f.end = End::Open;
        return f;
    }

    /// A response with `Connection: close`, then the end of the transport.
    Frozen closes(ExpectedResponse first)
    {
        Frozen f;
        f.expect.kind = OutcomeKind::Response;
        f.expect.responses = {std::move(first)};
        f.expect.persistence = Persistence::Closes;
        f.milestones = kClosesMilestones;
        f.end = End::AfterResponse;
        return f;
    }

    /// A probe sent up to the octet that triggers the rejection: a silent close within the reader's 5 s,
    /// well inside the 10 s read deadline; the control one octet shorter stays open.
    Frozen cut(std::size_t length, std::string tail)
    {
        Frozen f;
        f.expect.kind = OutcomeKind::TransportEnd;
        f.milestones = kEndMilestones;
        f.end = End::WithoutResponse;
        f.readTimeoutSec = 10;
        f.lastOctets = std::make_pair(length, std::move(tail));
        return f;
    }

    /// The control of a cut probe: one octet shorter, still valid, the connection open.
    Frozen shorter()
    {
        Frozen f;
        f.expect.kind = OutcomeKind::Silence;
        f.milestones = kSilenceMilestones;
        f.end = End::Open;
        f.readTimeoutSec = 10;
        return f;
    }

    /// A body over maxBodySize declared and sent whole: a silent close with input in transit.
    Frozen inTransit(std::size_t length, std::string tail)
    {
        Frozen f;
        f.expect.kind = OutcomeKind::TransportEnd;
        f.expect.endCauses = {EndCause::Truncated, EndCause::Reset};
        f.milestones = kEndMilestones;
        f.end = End::InputInTransit;
        f.readTimeoutSec = 10;
        f.lastOctets = std::make_pair(length, std::move(tail));
        // The server may close before the write completes: then `request.sent` is not marked.
        f.optionalMilestones = {"request.sent"};
        return f;
    }

    /// A head declaring a body over maxBodySize, the body never sent: nothing in transit, so the profile's
    /// close without a response, every milestone required; within the reader's 5 s (half the read deadline).
    Frozen headOnly()
    {
        Frozen f;
        f.expect.kind = OutcomeKind::TransportEnd;
        f.milestones = kEndMilestones;
        f.end = End::WithoutResponse;
        f.readTimeoutSec = 10;
        return f;
    }

    /// T7: a deadline closes the connection without a byte.
    Frozen deadline(std::size_t readTimeoutSec)
    {
        Frozen f;
        f.expect.kind = OutcomeKind::TransportEnd;
        f.milestones = {
            "before.handshake", "tls.handshake", "before.final.piece", "request.sent", "transport.end", "pause.max="};
        f.end = End::WithoutResponse;
        f.readTimeoutSec = readTimeoutSec;
        f.deadlineWindow = DeadlineMarks {"before.handshake", "tls.handshake"};
        return f;
    }

    Frozen withReadTimeout(Frozen f, std::size_t seconds)
    {
        f.readTimeoutSec = seconds;
        return f;
    }

    /// The expected T rows, one per sub-row ID.
    const std::map<std::string, Frozen>& frozenRows()
    {
        static const std::map<std::string, Frozen> rows = []
        {
            std::map<std::string, Frozen> m;

            // T1 NotFoundIsByteExact
            m["T1.get_nope"] = closes(notFound());
            m["T1.get_stateless"] = closes(notFound());
            m["T1.post_percent_encoded"] = closes(notFound());

            // T2 SuccessHeadIsByteExact
            m["T2.keep_alive"] = persists(rootOk("keep-alive"));
            m["T2.close"] = closes(rootOk("close"));

            // T3 HandlerExceptionAnswers500
            m["T3.throwing_route"] = persists(serverError());

            // T4 FullModeMismatchIsByteExact
            m["T4.get_root"] = closes(fullModeForbidden());
            m["T4.post_stateless"] = closes(fullModeForbidden());

            // T5 BudgetExhaustionIsByteExact
            m["T5.control_no_hold"] = persists(accepted("keep-alive"));
            {
                auto shed = closes(budgetUnavailable());
                shed.milestones.insert(shed.milestones.begin(), "budget.held");
                m["T5.budget_503"] = shed;
                auto probe = persists(rootOk("keep-alive"));
                probe.milestones.insert(probe.milestones.begin(), "budget.held");
                m["T5.exempt_probe"] = probe;
            }

            // T6 LimitsAreExactAndSilent
            for (const auto* id : {"T6.url.2047",
                                   "T6.url.2048",
                                   "T6.name.255",
                                   "T6.name.256",
                                   "T6.value.8190",
                                   "T6.value.8191",
                                   "T6.count.63",
                                   "T6.count.64",
                                   "T6.body.65535",
                                   "T6.body.65536"})
            {
                m[id] = withReadTimeout(persists(rootOk("keep-alive")), 10);
            }
            m["T6.url.2049"] = cut(2053, "uuuuuuuuuuuuuuuuuuuuuuuu");
            m["T6.url.2049.shorter"] = shorter();
            m["T6.name.257"] = cut(290, "nnnnnnnnnnnnnnnnnnnnnnnn");
            m["T6.name.257.shorter"] = shorter();
            m["T6.value.8192"] = cut(8234, "vvvvvvvvvvvvvvvvvvvvvvvv");
            m["T6.value.8192.shorter"] = shorter();
            m["T6.count.65"] = cut(655, "v\r\nx-h62: v\r\nx-h63: v\r\nx");
            m["T6.count.65.shorter"] = shorter();
            m["T6.body.65537"] = inTransit(65595, "bbbbbbbbbbbbbbbbbbbbbbbb");
            m["T6.body.65537.head_only"] = headOnly();

            // T7 ReadAndRequestDeadlinesCloseSilently
            m["T7.read.idle"] = deadline(1);
            m["T7.read.partial_head"] = deadline(1);
            m["T7.read.partial_body"] = deadline(1);
            {
                auto request = deadline(10);
                request.requestTimeoutSec = 1;
                request.deadlineWindow = DeadlineMarks {"before.final.piece", "request.sent"};
                m["T7.request.deferred_route"] = request;
                // The last octet held back through 2.5 s of silence: the deadline counted from that octet.
                auto split = request;
                split.milestones = {"before.handshake",
                                    "tls.handshake",
                                    "silence",
                                    "before.final.piece",
                                    "request.sent",
                                    "route.held",
                                    "transport.end",
                                    "pause.max="};
                m["T7.request.split_final_octet"] = split;
            }

            // T8 HttpVersionsOnTheRequestLine
            m["T8.http10"] = closes(rootOk("close"));
            m["T8.http10_keep_alive"] = persists(rootOk("keep-alive"));
            m["T8.http20"] = closes(rootOk("close"));
            m["T8.http09"] = closes(rootOk("close"));
            {
                Frozen preface;
                preface.expect.kind = OutcomeKind::TransportEnd;
                preface.milestones = kEndMilestones;
                preface.end = End::WithoutResponse;
                preface.readTimeoutSec = 10;
                m["T8.h2_preface"] = preface;
            }

            // T9 AnUpgradeRequestIsAnsweredAndTheConnectionEnds
            m["T9.get_root"] = closes(rootOk("close"));
            m["T9.post_stateless"] = closes(accepted("close"));

            // T10 PipelinedRequestsAreServedInOrderUpToTheCap
            {
                Frozen depth;
                depth.expect.kind = OutcomeKind::Response;
                depth.expect.responses = {ordinal("15", R"({"ordinal":100})"),
                                          ordinal("15", R"({"ordinal":200})"),
                                          ordinal("15", R"({"ordinal":300})"),
                                          ordinal("15", R"({"ordinal":400})"),
                                          ordinal("15", R"({"ordinal":500})"),
                                          ordinal("15", R"({"ordinal":600})")};
                depth.expect.persistence = Persistence::NotProbed;
                depth.end = End::Open;
                auto control = depth;
                depth.milestones = {"tls.handshake",
                                    "request.sent",
                                    "batch.0.held=1,2,3,4,",
                                    "batch.0.no_more_after_300ms",
                                    "batch.0.later_sent",
                                    "batch.0.nothing_before_the_first",
                                    "response.0",
                                    "response.1",
                                    "response.2",
                                    "response.3",
                                    "batch.1.held=5,6,",
                                    "batch.1.no_more_after_300ms",
                                    "batch.1.later_sent",
                                    "batch.1.nothing_before_the_first",
                                    "response.4",
                                    "response.5"};
                control.milestones = {"tls.handshake",
                                      "request.sent",
                                      "batch.0.held=1,2,3,4,5,6,",
                                      "batch.0.no_more_after_300ms",
                                      "batch.0.later_sent",
                                      "batch.0.nothing_before_the_first",
                                      "response.0",
                                      "response.1",
                                      "response.2",
                                      "response.3",
                                      "response.4",
                                      "response.5"};
                m["T10.depth_default"] = depth;
                m["T10.control_cap8"] = control;
            }

            // T11 PersistenceAfterEachOutcome
            m["T11.after_200"] = persists(rootOk("keep-alive"));
            m["T11.after_202"] = persists(accepted("keep-alive"));
            m["T11.after_400"] = persists(missingVersion());
            m["T11.after_401"] = persists(invalidRequest());
            m["T11.after_404"] = closes(notFound());
            m["T11.after_503"] = closes(budgetUnavailable());

            // T12 AlpnIsNotSelected (every frozen row expects no selected protocol)
            m["T12.offer_http11"] = persists(rootOk("keep-alive"));
            m["T12.offer_h2"] = persists(rootOk("keep-alive"));

            // T13 Tls12IsRefused
            {
                Frozen tls12;
                tls12.expect.kind = OutcomeKind::TransportEnd;
                tls12.expect.endCauses = {EndCause::HandshakeFailed};
                tls12.milestones = {"before.handshake", "transport.end"};
                tls12.end = End::HandshakeFailed;
                tls12.readTimeoutSec = 10;
                tls12.readAlert = 70; // protocol_version
                m["T13.tls12"] = tls12;
            }

            // T14 RouteSpellings
            m["T14.probe.root"] = persists(rootOk("keep-alive"));
            m["T14.probe.double_slash"] = persists(rootOk("keep-alive"));
            m["T14.probe.triple_slash"] = closes(notFound());
            m["T14.probe.query"] = persists(rootOk("keep-alive"));
            m["T14.letters.exact"] = persists(missingVersion());
            m["T14.letters.trailing_slash"] = persists(missingVersion());
            m["T14.letters.empty_segment"] = closes(notFound());
            m["T14.letters.query"] = persists(missingVersion());
            m["T14.letters.uppercase"] = closes(notFound());
            m["T14.get_root_body_1k"] = persists(rootOk("keep-alive"));
            m["T14.get_root_body_over_cap"] = inTransit(65595, "bbbbbbbbbbbbbbbbbbbbbbbb");
            m["T14.get_root_body_over_cap.head_only"] = headOnly();
            m["T14.prefix.bare"] = persists(rootOk("keep-alive"));
            m["T14.prefix.bare_slash"] = persists(rootOk("keep-alive"));
            m["T14.prefix.unprefixed_route"] = closes(notFound());
            m["T14.prefix.encoded_slash"] = closes(notFound());
            m["T14.prefix.encoded_letter"] = closes(notFound());
            m["T14.prefix.double_slash"] = closes(notFound());
            m["T14.prefix.bare_query"] = persists(rootOk("keep-alive"));

            // T15 RepeatedAndChunkedFraming
            m["T15.content_length_repeated_distinct"] = cut(79, "th: 4\r\nContent-Length: 5");
            m["T15.content_length_repeated_distinct.shorter"] = shorter();
            m["T15.content_length_and_chunked"] = cut(80, "h: 4\r\nTransfer-Encoding:");
            m["T15.content_length_and_chunked.shorter"] = shorter();
            m["T15.content_encoding_repeated.zstd_first"] = persists(accepted("keep-alive"));
            m["T15.content_encoding_repeated.gzip_first"] = persists(unsupportedEncoding());
            m["T15.chunked_stateless"] = persists(accepted("keep-alive"));

            // T16 FullModeOnDualStackRejectsAnIpv4Peer
            m["T16.ipv4_peer_dual_stack"] = closes(fullModeForbidden());

            // T17 AnUpgradeRequestLeavesTheConnectionWithoutADeadline
            {
                Frozen upgrade;
                upgrade.expect.kind = OutcomeKind::Silence;
                upgrade.milestones = {"request.sent", "route.held"};
                upgrade.end = End::Open;
                upgrade.readTimeoutSec = 10;
                upgrade.requestTimeoutSec = 1;
                m["T17.upgrade_deferred_route"] = upgrade;
            }

            // T18 QueuedWorkIsServedNotRefused
            {
                Frozen queued;
                queued.expect.kind = OutcomeKind::Response;
                queued.expect.responses = {ordinal("13", R"({"ordinal":1})"),
                                           ordinal("13", R"({"ordinal":2})"),
                                           ordinal("13", R"({"ordinal":3})"),
                                           ordinal("13", R"({"ordinal":4})"),
                                           ordinal("13", R"({"ordinal":5})"),
                                           ordinal("13", R"({"ordinal":6})"),
                                           ordinal("13", R"({"ordinal":7})"),
                                           ordinal("13", R"({"ordinal":8})"),
                                           ordinal("13", R"({"ordinal":9})"),
                                           ordinal("14", R"({"ordinal":10})"),
                                           ordinal("14", R"({"ordinal":11})"),
                                           ordinal("14", R"({"ordinal":12})"),
                                           ordinal("14", R"({"ordinal":13})"),
                                           ordinal("14", R"({"ordinal":14})"),
                                           ordinal("14", R"({"ordinal":15})"),
                                           ordinal("14", R"({"ordinal":16})")};
                queued.expect.persistence = Persistence::NotProbed;
                queued.milestones = {"worker.blocked", "requests.sent", "silence.while.blocked"};
                for (int i = 0; i < 16; ++i)
                {
                    queued.milestones.push_back("response." + std::to_string(i));
                }
                queued.end = End::Open;
                m["T18.queued_work"] = queued;
            }
            return m;
        }();
        return rows;
    }
} // namespace

const std::map<std::string, Frozen>& remoted::test::wire::frozen::transportRows()
{
    return frozenRows();
}

class AgentWireTransportTest : public ::testing::TestWithParam<BackendParam>
{
protected:
    /// Runs the T case @p caseId (its own sequence where the table scripts one) and asserts every
    /// sub-row against its frozen row under the profile.
    void runAndAssert(const std::string& caseId)
    {
        runAndAssertCase(GetParam().profile, caseId, frozenRows());
    }
};

TEST_P(AgentWireTransportTest, NotFoundIsByteExact)
{
    runAndAssert("T1");
}

TEST_P(AgentWireTransportTest, SuccessHeadIsByteExact)
{
    runAndAssert("T2");
}

TEST_P(AgentWireTransportTest, HandlerExceptionAnswers500)
{
    runAndAssert("T3");
}

TEST_P(AgentWireTransportTest, FullModeMismatchIsByteExact)
{
    runAndAssert("T4");
}

TEST_P(AgentWireTransportTest, BudgetExhaustionIsByteExact)
{
    runAndAssert("T5");
}

TEST_P(AgentWireTransportTest, LimitsAreExactAndSilent)
{
    runAndAssert("T6");
}

TEST_P(AgentWireTransportTest, ReadAndRequestDeadlinesCloseSilently)
{
    runAndAssert("T7");
}

TEST_P(AgentWireTransportTest, HttpVersionsOnTheRequestLine)
{
    runAndAssert("T8");
}

TEST_P(AgentWireTransportTest, AnUpgradeRequestIsAnsweredAndTheConnectionEnds)
{
    runAndAssert("T9");
}

TEST_P(AgentWireTransportTest, PipelinedRequestsAreServedInOrderUpToTheCap)
{
    runAndAssert("T10");
}

TEST_P(AgentWireTransportTest, PersistenceAfterEachOutcome)
{
    runAndAssert("T11");
}

TEST_P(AgentWireTransportTest, AlpnIsNotSelected)
{
    runAndAssert("T12");
}

TEST_P(AgentWireTransportTest, Tls12IsRefused)
{
    runAndAssert("T13");
}

TEST_P(AgentWireTransportTest, RouteSpellings)
{
    runAndAssert("T14");
}

TEST_P(AgentWireTransportTest, RepeatedAndChunkedFraming)
{
    runAndAssert("T15");
}

TEST_P(AgentWireTransportTest, FullModeOnDualStackRejectsAnIpv4Peer)
{
    runAndAssert("T16");
}

TEST_P(AgentWireTransportTest, AnUpgradeRequestLeavesTheConnectionWithoutADeadline)
{
    runAndAssert("T17");
}

TEST_P(AgentWireTransportTest, QueuedWorkIsServedNotRefused)
{
    runAndAssert("T18");
}

INSTANTIATE_TEST_SUITE_P(Backend, AgentWireTransportTest, ::testing::ValuesIn(backendParams()), backendName);
