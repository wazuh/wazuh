/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// The agent listener's POST /enroll, characterised on the wire: every E sub-row of wireCasesEnroll.hpp run
// through its script and asserted against its frozen row. The expectations are literals -- status line,
// header fields in order and spelling (Date by format and wall clock), body, persistence, milestones --
// and they describe what the server does today, nothing more. On top of the wire, each sub-row asserts
// what the fake authd received because of it: nothing at all, or one `add` with the exact fields of the
// row and a deadline; the deadline rows (E6-E8) also bound that deadline by the wall-clock marks their
// scripts took. A measure the script could not make in time (a rate bucket's window, a late set-up) is
// an inconclusive failure, reported as such and never as a wire outcome.

#include "wireCases.hpp"
#include "wireFrozenRows.hpp"
#include "wireRow.hpp"
#include "wireTlsClient.hpp"

#include <gtest/gtest.h>

#include <json.hpp>

#include <cstdint>
#include <functional>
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

    /// An answer of /enroll or of a route behind the listener: keep-alive, length, Server, Date and,
    /// when there is a body, its Content-Type.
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

    ExpectedResponse disabled()
    {
        return keptAlive("HTTP/1.1 403 Forbidden",
                         "71",
                         R"({"error":{"code":0,"message":"Enrollment is disabled on this manager"}})");
    }

    ExpectedResponse missingVersion()
    {
        return keptAlive("HTTP/1.1 400 Bad Request",
                         "74",
                         R"({"error":{"code":0,"message":"Missing required header: protocol-version"}})");
    }

    ExpectedResponse unsupportedVersion()
    {
        return keptAlive(
            "HTTP/1.1 400 Bad Request", "61", R"({"error":{"code":0,"message":"Unsupported protocol-version"}})");
    }

    ExpectedResponse payloadTooLarge()
    {
        return keptAlive(
            "HTTP/1.1 413 Payload Too Large", "61", R"({"error":{"code":0,"message":"Request payload is too large"}})");
    }

    ExpectedResponse unsupportedEncoding()
    {
        return keptAlive(
            "HTTP/1.1 415 Status", "61", R"({"error":{"code":0,"message":"Unsupported Content-Encoding"}})");
    }

    ExpectedResponse malformedCompressedBody()
    {
        return keptAlive(
            "HTTP/1.1 400 Bad Request", "58", R"({"error":{"code":0,"message":"Malformed compressed body"}})");
    }

    ExpectedResponse missingBody()
    {
        return keptAlive(
            "HTTP/1.1 400 Bad Request", "64", R"({"error":{"code":0,"message":"Missing or invalid request body"}})");
    }

    ExpectedResponse malformedJson()
    {
        return keptAlive("HTTP/1.1 400 Bad Request", "52", R"({"error":{"code":0,"message":"Malformed JSON body"}})");
    }

    ExpectedResponse missingName()
    {
        return keptAlive(
            "HTTP/1.1 400 Bad Request", "63", R"({"error":{"code":0,"message":"Missing or invalid field: name"}})");
    }

    ExpectedResponse versionTooHigh()
    {
        return keptAlive("HTTP/1.1 400 Bad Request",
                         "80",
                         R"({"error":{"code":0,"message":"Agent version is newer than this manager allows"}})");
    }

    /// A 401 of /enroll: the class in `code` and its challenge.
    ExpectedResponse unauthorized(std::string contentLength, std::string body, std::string challenge)
    {
        return keptAlive("HTTP/1.1 401 Unauthorized",
                         std::move(contentLength),
                         std::move(body),
                         {field("WWW-Authenticate", std::move(challenge))});
    }

    ExpectedResponse tokenUnknown()
    {
        return unauthorized("76",
                            R"({"error":{"code":"token_unknown","message":"Invalid client authentication"}})",
                            R"(Bearer error="invalid_token", error_description="token_unknown")");
    }

    ExpectedResponse tokenExpired()
    {
        return unauthorized("76",
                            R"({"error":{"code":"token_expired","message":"Invalid client authentication"}})",
                            R"(Bearer error="invalid_token", error_description="token_expired")");
    }

    ExpectedResponse tokenRevoked()
    {
        return unauthorized("76",
                            R"({"error":{"code":"token_revoked","message":"Invalid client authentication"}})",
                            R"(Bearer error="invalid_token", error_description="token_revoked")");
    }

    ExpectedResponse invalidRequest()
    {
        return unauthorized("78",
                            R"({"error":{"code":"invalid_request","message":"Invalid client authentication"}})",
                            R"(Bearer error="invalid_request")");
    }

    ExpectedResponse invalidSignature()
    {
        return unauthorized("80",
                            R"({"error":{"code":"invalid_signature","message":"Invalid client authentication"}})",
                            R"(Bearer error="invalid_token", error_description="invalid_signature")");
    }

    ExpectedResponse staleToken()
    {
        return unauthorized("74",
                            R"({"error":{"code":"stale_token","message":"Invalid client authentication"}})",
                            R"(Bearer error="invalid_token", error_description="stale_token")");
    }

    ExpectedResponse keyUnavailable()
    {
        return unauthorized(
            "89",
            R"({"error":{"code":"enrollment_key_unavailable","message":"Invalid client authentication"}})",
            "Bearer");
    }

    ExpectedResponse unknownAgent()
    {
        return unauthorized("76",
                            R"({"error":{"code":"unknown_agent","message":"Invalid client authentication"}})",
                            R"(Bearer error="invalid_token", error_description="unknown_agent")");
    }

    ExpectedResponse rateLimited()
    {
        return keptAlive("HTTP/1.1 429 Too Many Requests",
                         "88",
                         R"({"error":{"code":0,"message":"Enrollment is rate limited on this manager, retry later"}})",
                         {field("Retry-After", "1")});
    }

    ExpectedResponse granted(std::string contentLength, std::string body)
    {
        return keptAlive("HTTP/1.1 200 OK", std::move(contentLength), std::move(body));
    }

    ExpectedResponse accepted()
    {
        return keptAlive("HTTP/1.1 202 Accepted", "0", "");
    }

    ExpectedResponse authdUnavailable(std::string contentLength, std::string body)
    {
        return keptAlive("HTTP/1.1 503 Service Unavailable", std::move(contentLength), std::move(body));
    }

    const std::vector<std::string> kPersistsMilestones {
        "before.handshake", "tls.handshake", "request.sent", "response.0", "persistence.probe"};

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

    /// A sub-row behind a drained rate bucket: the start of its window, each drain with its status,
    /// the sub-row's own milestones and the attempt that measured the window.
    Frozen behindBucket(ExpectedResponse first, std::vector<std::string> drains)
    {
        std::vector<std::string> milestones {"bucket.start"};
        milestones.insert(milestones.end(), drains.begin(), drains.end());
        milestones.insert(milestones.end(), kPersistsMilestones.begin(), kPersistsMilestones.end());
        milestones.push_back("attempts=");
        return persists(std::move(first), milestones);
    }

    const std::vector<std::string> kTwoDrains {"drain.1=200", "drain.2=200"};
    const std::vector<std::string> kThreeDrains {"drain.1=200", "drain.2=200", "drain.3=429"};

    /// The expected E rows, one per sub-row ID.
    const std::map<std::string, Frozen>& frozenRows()
    {
        static const std::map<std::string, Frozen> rows = []
        {
            std::map<std::string, Frozen> m;

            // E1 EachRejectionIsByteExact
            m["E1.disabled"] = persists(disabled());
            m["E1.version_missing"] = persists(missingVersion());
            m["E1.version_2"] = persists(unsupportedVersion());
            m["E1.body_over_cap"] = persists(payloadTooLarge());
            m["E1.gzip"] = persists(unsupportedEncoding());
            m["E1.zstd_corrupt"] = persists(malformedCompressedBody());
            m["E1.zstd_over_16k"] = persists(payloadTooLarge());
            m["E1.body_empty"] = persists(missingBody());
            m["E1.json_unreadable"] = persists(malformedJson());
            m["E1.name_missing"] = persists(missingName());
            m["E1.version_too_high"] = persists(versionTooHigh());
            m["E1.token_unknown"] = persists(tokenUnknown());
            m["E1.token_expired"] = persists(tokenExpired());
            m["E1.token_revoked"] = persists(tokenRevoked());
            m["E1.password.no_authorization"] = persists(invalidRequest());
            m["E1.password.no_bearer"] = persists(invalidRequest());
            m["E1.password.foreign_signature"] = persists(invalidSignature());
            m["E1.password.stale_token"] = persists(staleToken());
            m["E1.password.key_unavailable"] = persists(keyUnavailable());
            m["E1.open.unverified_bucket_exhausted"] = behindBucket(rateLimited(), kTwoDrains);
            m["E1.verified_bucket_exhausted"] = behindBucket(rateLimited(), kTwoDrains);
            m["E1.buckets.unverified_then_verified"] = behindBucket(
                granted(
                    "146",
                    R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E1.buckets.unverified_then_verified"})"),
                kThreeDrains);
            m["E1.buckets.verified_then_unverified"] = behindBucket(
                granted(
                    "146",
                    R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E1.buckets.verified_then_unverified"})"),
                kThreeDrains);

            // E2 SimultaneousFailuresFollowTheEnrollOrder
            m["E2.disabled_and_version"] = persists(disabled());
            m["E2.version_and_size"] = persists(missingVersion());
            m["E2.size_and_credential"] = persists(payloadTooLarge());
            m["E2.credential_and_unverified_bucket"] = behindBucket(tokenUnknown(), kTwoDrains);
            m["E2.unverified_bucket_and_gzip"] = behindBucket(rateLimited(), kTwoDrains);
            m["E2.gzip_and_agent_version"] = persists(unsupportedEncoding());

            // E3 WireCellsAboveTheNewProfileCap
            m["E3.plain.accepted"] = persists(missingBody());
            m["E3.plain.invalid_credential"] = persists(invalidSignature());
            m["E3.plain.bucket_exhausted"] = behindBucket(rateLimited(), kTwoDrains);
            m["E3.gzip.accepted"] = persists(unsupportedEncoding());
            m["E3.gzip.invalid_credential"] = persists(invalidSignature());
            m["E3.gzip.bucket_exhausted"] = behindBucket(rateLimited(), kTwoDrains);
            m["E3.zstd_corrupt.accepted"] = persists(malformedCompressedBody());
            m["E3.zstd_corrupt.invalid_credential"] = persists(invalidSignature());
            m["E3.zstd_corrupt.bucket_exhausted"] = behindBucket(rateLimited(), kTwoDrains);
            m["E3.zstd_over_16k.accepted"] = persists(payloadTooLarge());
            m["E3.zstd_over_16k.invalid_credential"] = persists(invalidSignature());
            m["E3.zstd_over_16k.bucket_exhausted"] = behindBucket(rateLimited(), kTwoDrains);
            m["E3.zstd_stored.accepted"] = persists(granted(
                "134",
                R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E3.zstd_stored.accepted"})"));
            m["E3.zstd_stored.invalid_credential"] = persists(invalidSignature());
            m["E3.zstd_stored.bucket_exhausted"] = behindBucket(rateLimited(), kTwoDrains);
            m["E3.window_64k"] = persists(granted(
                "124",
                R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E3.window_64k"})"));
            m["E3.zstd_stored_skippable"] = persists(malformedCompressedBody());
            m["E3.boundary.plain_16384"] = persists(granted(
                "134",
                R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E3.boundary.plain_16384"})"));
            m["E3.boundary.plain_16385"] = persists(missingBody());

            // E4 AnAuthBodyCapOtherThanTheDefault
            m["E4.exact.accepted"] = persists(missingBody());
            m["E4.exact.invalid_credential"] = persists(invalidSignature());
            m["E4.over.accepted"] = persists(payloadTooLarge());
            m["E4.over.invalid_credential"] = persists(payloadTooLarge());
            m["E4.open.over"] = persists(payloadTooLarge());

            // E5 SuccessIsByteExact
            m["E5.open.grant"] = persists(granted(
                "124",
                R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E5.open.grant"})"));
            m["E5.open.grant_with_secret"] = persists(granted(
                "221",
                R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E5.open.grant_with_secret","reenroll_secret":"5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7"})"));
            m["E5.password.grant"] = persists(granted(
                "128",
                R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E5.password.grant"})"));
            m["E5.password.grant_with_secret"] = persists(granted(
                "225",
                R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E5.password.grant_with_secret","reenroll_secret":"5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7"})"));
            m["E5.token.grant"] = persists(granted(
                "125",
                R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E5.token.grant"})"));
            m["E5.token.grant_with_secret"] = persists(granted(
                "222",
                R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E5.token.grant_with_secret","reenroll_secret":"5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7"})"));
            m["E5.reenroll.unknown_agent"] = persists(unknownAgent());

            // E6 ASlowValidUploadStillEnrolls
            m["E6.slow_upload"] = persists(
                granted(
                    "125",
                    R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E6.slow_upload"})"),
                {"before.handshake",
                 "tls.handshake",
                 "headers.sent",
                 "pause.3s",
                 "body.sent",
                 "response.0",
                 "persistence.probe"});

            // E7 WaitingForAnHttpWorkerDoesNotConsumeTheAuthdDeadline
            m["E7.control_probe"] = persists(accepted());
            m["E7.budget_probe"] = frozen::budgetRefusal(std::vector<std::string> {"enrollment.counted",
                                                                                   "before.handshake",
                                                                                   "tls.handshake",
                                                                                   "request.sent",
                                                                                   "response.0",
                                                                                   "transport.end"});
            m["E7.enrollment"] = persists(
                granted(
                    "124",
                    R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E7.enrollment"})"),
                {"worker.blocked",
                 "before.handshake",
                 "tls.handshake",
                 "request.sent",
                 "enrollment.counted",
                 "window.blocked",
                 "worker.released",
                 "response.0",
                 "persistence.probe",
                 "attempts="});

            // E8 WaitingForAuthdRunsAgainstTheDeadline
            m["E8.first"] = persists(
                granted(
                    "119",
                    R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E8.first"})"),
                {"request.sent", "authd.held", "authd.reply.closed", "response.0", "persistence.probe", "attempts="});
            m["E8.second"] = persists(
                granted(
                    "120",
                    R"({"id":"100","ip":"any","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"wire-E8.second"})"),
                {"request.sent",
                 "authd.queue=1",
                 "window.authd_quiet",
                 "response.0",
                 "persistence.probe",
                 "attempts="});

            // E9 AuthdOutcomesOnTheWire
            m["E9.discarded_9032"] = persists(authdUnavailable(
                "109",
                R"({"error":{"code":9032,"message":"Enrollment request discarded: its deadline passed before authd applied it"}})"));
            m["E9.authd_stopped"] = persists(authdUnavailable(
                "76", R"({"error":{"code":-1,"message":"Enrollment service temporarily unavailable"}})"));
            m["E9.authd_silent"] = persists(authdUnavailable(
                "157",
                R"({"error":{"code":-2,"message":"Enrollment outcome unknown: the request reached authd but no answer came back in time -- it may have already been processed"}})"));
            return m;
        }();
        return rows;
    }

    /// The sub-rows whose scenario checks a precondition before sending (every other one checks none).
    const std::set<std::string>& checkedPreconditions()
    {
        static const std::set<std::string> ids {"E1.open.unverified_bucket_exhausted",
                                                "E1.verified_bucket_exhausted",
                                                "E1.buckets.unverified_then_verified",
                                                "E1.buckets.verified_then_unverified",
                                                "E2.credential_and_unverified_bucket",
                                                "E2.unverified_bucket_and_gzip",
                                                "E3.plain.bucket_exhausted",
                                                "E3.gzip.bucket_exhausted",
                                                "E3.zstd_corrupt.bucket_exhausted",
                                                "E3.zstd_over_16k.bucket_exhausted",
                                                "E3.zstd_stored.bucket_exhausted",
                                                "E4.exact.accepted",
                                                "E4.exact.invalid_credential",
                                                "E4.over.accepted",
                                                "E4.over.invalid_credential",
                                                "E4.open.over"};
        return ids;
    }

    // ---------------------------------------------------------------------------------------------
    // What authd received
    // ---------------------------------------------------------------------------------------------

    /// One request authd must have received: its function, the agent name and its arguments (a
    /// non-zero `deadline_ms` reduced to "<present>").
    struct AuthdArrival
    {
        std::string function;
        std::string name;
        std::string arguments;
    };

    /// An `add` of the sub-row's own agent, from 127.0.0.1, `ip` any, with @p extra fields.
    AuthdArrival add(const std::string& name, const std::string& extra = "")
    {
        return {"add",
                name,
                R"({"deadline_ms":"<present>","ip":"any","name":")" + name + R"(")" + extra +
                    R"(,"source":"127.0.0.1"})"};
    }

    constexpr auto kLiveTokenId = R"(,"token_id":"AAECAwQFBgcICQoLDA0ODw")";

    /// Per sub-row: what authd received because of it. Every E sub-row is named; an empty list means
    /// authd received nothing.
    const std::map<std::string, std::vector<AuthdArrival>>& expectedAuthd()
    {
        static const std::map<std::string, std::vector<AuthdArrival>> arrivals = []
        {
            std::map<std::string, std::vector<AuthdArrival>> m;
            for (const auto& [id, frozen] : frozenRows())
            {
                m[id] = {};
            }
            m["E1.buckets.unverified_then_verified"] = {add("wire-E1.buckets.unverified_then_verified", kLiveTokenId)};
            m["E1.buckets.verified_then_unverified"] = {add("wire-E1.buckets.verified_then_unverified")};
            m["E3.zstd_stored.accepted"] = {add("wire-E3.zstd_stored.accepted")};
            m["E3.window_64k"] = {add("wire-E3.window_64k")};
            m["E3.boundary.plain_16384"] = {add("wire-E3.boundary.plain_16384")};
            m["E5.open.grant"] = {add("wire-E5.open.grant")};
            m["E5.open.grant_with_secret"] = {add("wire-E5.open.grant_with_secret")};
            m["E5.password.grant"] = {add("wire-E5.password.grant")};
            m["E5.password.grant_with_secret"] = {add("wire-E5.password.grant_with_secret")};
            m["E5.token.grant"] = {add("wire-E5.token.grant", kLiveTokenId)};
            m["E5.token.grant_with_secret"] = {add("wire-E5.token.grant_with_secret", kLiveTokenId)};
            // The re-enrollment: the agent's kid and its bearer, verbatim (remoted never verifies it).
            m["E5.reenroll.unknown_agent"] = {
                {"add",
                 "wire-E5.reenroll.unknown_agent",
                 R"({"deadline_ms":"<present>","ip":"any","name":"wire-E5.reenroll.unknown_agent","reenroll":{"bearer":"eyJhbGciOiJIUzI1NiIsImtpZCI6IjAwMSIsInR5cCI6IndhenVoLWVucm9sbCtqd3QifQ.eyJleHAiOjE3MDAwMDAwNjAsImlhdCI6MTcwMDAwMDAwMCwianRpIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EdyIsIm5iZiI6MTcwMDAwMDAwMH0.waWOzsJ3GP5kj1tOAEdpWNBzjqbjGPSqE039h8irCKc","kid":"001"},"source":"127.0.0.1"})"}};
            m["E6.slow_upload"] = {add("wire-E6.slow_upload")};
            m["E7.enrollment"] = {add("wire-E7.enrollment")};
            m["E8.first"] = {add("wire-E8.first")};
            m["E8.second"] = {add("wire-E8.second")};
            m["E9.discarded_9032"] = {add("wire-E9.discarded_9032")};
            m["E9.authd_silent"] = {add("wire-E9.authd_silent")};
            return m;
        }();
        return arrivals;
    }

    void expectAuthd(const std::string& where, const Observation& observation)
    {
        const auto it = expectedAuthd().find(observation.id);
        ASSERT_NE(it, expectedAuthd().end()) << where << " field=authd: no expectation";
        const auto& expected = it->second;
        ASSERT_TRUE(observation.forwarded.has_value()) << where << " field=authd: not recorded";
        const auto& received = *observation.forwarded;
        ASSERT_EQ(received.size(), expected.size()) << where << " field=authd arrivals";
        for (std::size_t i = 0; i < expected.size(); ++i)
        {
            const auto at = where + " field=authd[" + std::to_string(i) + "]";
            EXPECT_EQ(received[i].target, expected[i].function) << at << " function";
            EXPECT_EQ(received[i].agentId, expected[i].name) << at << " name";
            // The exact set of fields, with their values.
            EXPECT_EQ(nlohmann::json::parse(received[i].body, nullptr, false),
                      nlohmann::json::parse(expected[i].arguments))
                << at << " arguments " << received[i].body;
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Script measures
    // ---------------------------------------------------------------------------------------------

    /// The value the script noted for @p id under @p key, as a number; nullopt when absent or not one.
    std::optional<std::int64_t> noted(const std::string& id, const std::string& key)
    {
        for (const auto& [name, value] : SubrowNotes::instance().of(id))
        {
            if (name != key)
            {
                continue;
            }
            try
            {
                std::size_t used = 0;
                const auto number = std::stoll(value, &used);
                return used == value.size() ? std::optional<std::int64_t> {number} : std::nullopt;
            }
            catch (const std::exception&)
            {
                return std::nullopt;
            }
        }
        return std::nullopt;
    }

    /// `lower + lowerSlack <= deadline_ms <= upper + upperSlack`, on the values the script noted.
    void expectDeadlineWithin(const std::string& where,
                              const std::string& id,
                              const std::string& lowerKey,
                              std::int64_t lowerSlack,
                              const std::string& upperKey,
                              std::int64_t upperSlack)
    {
        const auto deadline = noted(id, "deadline_ms");
        const auto lower = noted(id, lowerKey);
        const auto upper = noted(id, upperKey);
        ASSERT_TRUE(deadline && lower && upper)
            << where << " field=deadline marks: deadline_ms='" << notedText(id, "deadline_ms") << "' " << lowerKey
            << "='" << notedText(id, lowerKey) << "' " << upperKey << "='" << notedText(id, upperKey) << "'";
        EXPECT_NE(*deadline, 0) << where << " field=deadline_ms is zero";
        EXPECT_GE(*deadline, *lower + lowerSlack) << where << " field=deadline lower bound: deadline_ms " << *deadline
                                                  << " < " << lowerKey << " " << *lower << " + " << lowerSlack;
        EXPECT_LE(*deadline, *upper + upperSlack) << where << " field=deadline upper bound: deadline_ms " << *deadline
                                                  << " > " << upperKey << " " << *upper << " + " << upperSlack;
    }

} // namespace

const std::map<std::string, Frozen>& remoted::test::wire::frozen::enrollRows()
{
    return frozenRows();
}

class AgentWireEnrollTest : public ::testing::TestWithParam<BackendParam>
{
protected:
    const BackendProfile& profile() const
    {
        return GetParam().profile;
    }

    /**
     * @brief Runs the E case @p caseId under the profile and asserts every sub-row: its frozen row (the
     *        profile's exception, or the literal), what authd received because of it, and whether its
     *        scenario checks a precondition. A measure the script could not make in time arrives as an
     *        inconclusive failure, recorded once and reported under that name, never compared as wire.
     */
    void runAndAssert(const std::string& caseId)
    {
        CaseChecks checks;
        checks.scripted = true;
        checks.preconditions = &checkedPreconditions();
        checks.after = &expectAuthd;
        runAndAssertCase(profile(), caseId, frozenRows(), {}, checks);
    }

    /// E3: the lengths each sub-row pins -- on the wire, decoded and, for the 64 KiB window, the window
    /// its frame declares -- checked on its generated request before anything is sent.
    void expectE3Lengths()
    {
        struct Lengths
        {
            std::string wire;
            std::string decoded;
        };
        const std::map<std::string, Lengths> expected {
            {"E3.plain.accepted", {"20480", "20480"}},
            {"E3.plain.invalid_credential", {"20480", "20480"}},
            {"E3.plain.bucket_exhausted", {"20480", "20480"}},
            {"E3.gzip.accepted", {"20508", "-"}},
            {"E3.gzip.invalid_credential", {"20508", "-"}},
            {"E3.gzip.bucket_exhausted", {"20508", "-"}},
            {"E3.zstd_corrupt.accepted", {"20484", "-"}},
            {"E3.zstd_corrupt.invalid_credential", {"20484", "-"}},
            {"E3.zstd_corrupt.bucket_exhausted", {"20484", "-"}},
            {"E3.zstd_over_16k.accepted", {"16395", "16385"}},
            {"E3.zstd_over_16k.invalid_credential", {"16395", "16385"}},
            {"E3.zstd_over_16k.bucket_exhausted", {"16395", "16385"}},
            {"E3.zstd_stored.accepted", {"16393", "16383"}},
            {"E3.zstd_stored.invalid_credential", {"16393", "16383"}},
            {"E3.zstd_stored.bucket_exhausted", {"16393", "16383"}},
            {"E3.window_64k", {"56", "47"}},
            {"E3.zstd_stored_skippable", {"16409", "16383"}},
            {"E3.boundary.plain_16384", {"16384", "16384"}},
            {"E3.boundary.plain_16385", {"16385", "16385"}},
        };
        const auto& e3 = wireCase("E3");
        ASSERT_EQ(e3.subrows.size(), expected.size()) << "E3 sub-rows";
        for (const auto& row : e3.subrows)
        {
            const std::string where = "[" + profile().name + "] " + row.id;
            const auto it = expected.find(row.id);
            ASSERT_NE(it, expected.end()) << where << " field=lengths: not pinned";
            SubrowNotes::instance().clear(row.id);
            std::vector<std::string> pieces;
            ASSERT_NO_THROW(pieces = row.request()) << where << " field=generation";
            ASSERT_EQ(pieces.size(), 1U) << where << " field=request pieces";
            const auto headEnd = pieces.front().find("\r\n\r\n");
            ASSERT_NE(headEnd, std::string::npos) << where << " field=request head";
            EXPECT_EQ(std::to_string(pieces.front().size() - headEnd - 4), it->second.wire)
                << where << " field=wire bytes of the body";
            EXPECT_EQ(notedText(row.id, "wire_bytes"), it->second.wire) << where << " field=wire_bytes";
            EXPECT_EQ(notedText(row.id, "decoded_bytes"), it->second.decoded) << where << " field=decoded_bytes";
            if (row.id == "E3.window_64k")
            {
                EXPECT_EQ(notedText(row.id, "declared_window"), "65536") << where << " field=declared_window";
            }
        }
    }
};

TEST_P(AgentWireEnrollTest, EachRejectionIsByteExact)
{
    runAndAssert("E1");
}

TEST_P(AgentWireEnrollTest, SimultaneousFailuresFollowTheEnrollOrder)
{
    runAndAssert("E2");
}

TEST_P(AgentWireEnrollTest, WireCellsAboveTheNewProfileCap)
{
    expectE3Lengths();
    if (HasFatalFailure())
    {
        return;
    }
    runAndAssert("E3");
}

TEST_P(AgentWireEnrollTest, AnAuthBodyCapOtherThanTheDefault)
{
    runAndAssert("E4");
}

TEST_P(AgentWireEnrollTest, SuccessIsByteExact)
{
    runAndAssert("E5");
}

TEST_P(AgentWireEnrollTest, ASlowValidUploadStillEnrolls)
{
    runAndAssert("E6");
    // a = before the body was sent, b = its arrival at authd: a + 2000 <= deadline_ms <= b + 2000.
    expectDeadlineWithin(
        "[" + profile().name + "] E6.slow_upload", "E6.slow_upload", "a_wall_ms", 2000, "b_wall_ms", 2000);
}

TEST_P(AgentWireEnrollTest, WaitingForAnHttpWorkerDoesNotConsumeTheAuthdDeadline)
{
    runAndAssert("E7");
    // r = the worker released, b = the arrival at authd: r + 4000 <= deadline_ms <= b + 4000.
    expectDeadlineWithin(
        "[" + profile().name + "] E7.enrollment", "E7.enrollment", "r_wall_ms", 4000, "b_wall_ms", 4000);
}

TEST_P(AgentWireEnrollTest, WaitingForAuthdRunsAgainstTheDeadline)
{
    runAndAssert("E8");
    // s = before the second was sent, r = authd answered the first: s + 4000 <= deadline_ms <= r + 3001.
    // The upper bound carries 1 ms for the drift between the wall clock, on which r and the stamp are
    // taken, and the monotonic clock, on which the 1 s window between them is measured. A wall-clock step
    // while the case runs fails this bound without the server being at fault.
    expectDeadlineWithin("[" + profile().name + "] E8.second", "E8.second", "s_wall_ms", 4000, "r_wall_ms", 3001);
}

TEST_P(AgentWireEnrollTest, AuthdOutcomesOnTheWire)
{
    runAndAssert("E9");
}

INSTANTIATE_TEST_SUITE_P(Backend, AgentWireEnrollTest, ::testing::ValuesIn(backendParams()), backendName);
