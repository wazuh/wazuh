/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// The agent listener's bearer gateway, characterised on the wire: every G sub-row of wireCases.hpp
// run through the shared reader and asserted against its frozen row (runAndAssertCase()). The expectations are literals
// -- status line, header fields in order and spelling (Date by format and wall clock), framing, body, persistence,
// milestones -- and they describe what the server does today, nothing more. The success rows also check what each
// service behind the listener received, and the served compressed rows that the service got the plain text the
// agent coded.
//
// Persistence is asserted by the row, not by a timer: a row that persists sends its second request
// at once and reads the whole response.

#include "wireCases.hpp"
#include "wireFrozenRows.hpp"
#include "wireRow.hpp"
#include "wireTlsClient.hpp"

#include <gtest/gtest.h>

#include <json.hpp>

#include <algorithm>
#include <functional>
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

    /// A buffered answer of the gateway or a handler: keep-alive, length, Server, Date and, when there is
    /// a body, its Content-Type.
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

    ExpectedResponse missingVersion()
    {
        return keptAlive(
            "HTTP/1.1 400 Bad Request", "64", R"({"error":"Missing required header: protocol-version","code":400})");
    }

    ExpectedResponse unsupportedVersion()
    {
        return keptAlive("HTTP/1.1 400 Bad Request", "51", R"({"error":"Unsupported protocol-version","code":400})");
    }

    ExpectedResponse invalidRequest()
    {
        return keptAlive("HTTP/1.1 401 Unauthorized",
                         "66",
                         R"({"error":"Invalid client authentication","code":"invalid_request"})",
                         {field("WWW-Authenticate", R"(Bearer error="invalid_request")")});
    }

    ExpectedResponse invalidSignature()
    {
        return keptAlive(
            "HTTP/1.1 401 Unauthorized",
            "68",
            R"({"error":"Invalid client authentication","code":"invalid_signature"})",
            {field("WWW-Authenticate", R"(Bearer error="invalid_token", error_description="invalid_signature")")});
    }

    ExpectedResponse unknownAgent()
    {
        return keptAlive(
            "HTTP/1.1 401 Unauthorized",
            "64",
            R"({"error":"Invalid client authentication","code":"unknown_agent"})",
            {field("WWW-Authenticate", R"(Bearer error="invalid_token", error_description="unknown_agent")")});
    }

    ExpectedResponse staleToken()
    {
        return keptAlive(
            "HTTP/1.1 401 Unauthorized",
            "62",
            R"({"error":"Invalid client authentication","code":"stale_token"})",
            {field("WWW-Authenticate", R"(Bearer error="invalid_token", error_description="stale_token")")});
    }

    ExpectedResponse payloadTooLarge()
    {
        return keptAlive(
            "HTTP/1.1 413 Payload Too Large", "51", R"({"error":"Request payload is too large","code":413})");
    }

    ExpectedResponse slotUnavailable()
    {
        return keptAlive("HTTP/1.1 503 Service Unavailable", "42", R"({"error":"Service unavailable","code":503})");
    }

    ExpectedResponse unsupportedEncoding()
    {
        return keptAlive("HTTP/1.1 415 Status", "51", R"({"error":"Unsupported Content-Encoding","code":415})");
    }

    ExpectedResponse malformedCompressedBody()
    {
        return keptAlive("HTTP/1.1 400 Bad Request", "48", R"({"error":"Malformed compressed body","code":400})");
    }

    ExpectedResponse emptyObject()
    {
        return keptAlive("HTTP/1.1 200 OK", "2", "{}");
    }

    ExpectedResponse invalidVersion(std::string statusLine)
    {
        return keptAlive(std::move(statusLine), "27", R"({"error":"invalid_version"})");
    }

    const std::vector<std::string> kPersistsMilestones {
        "before.handshake", "tls.handshake", "request.sent", "response.0", "persistence.probe"};

    /// A response, then a second request on the same connection answered by @p next.
    Frozen persists(ExpectedResponse first, ExpectedResponse next = rootOk())
    {
        Frozen f;
        f.expect.kind = OutcomeKind::Response;
        f.expect.responses = {std::move(first), std::move(next)};
        f.expect.persistence = Persistence::Persists;
        f.milestones = kPersistsMilestones;
        f.end = End::Open;
        return f;
    }

    /// The same, with a milestone of the scenario before or after the reader's.
    Frozen persistsWith(ExpectedResponse first, const std::string& milestone, bool atTheEnd)
    {
        auto f = persists(std::move(first));
        if (atTheEnd)
        {
            f.milestones.push_back(milestone);
        }
        else
        {
            f.milestones.insert(f.milestones.begin(), milestone);
        }
        return f;
    }

    /// A response read by the scenario itself, persistence not looked at.
    Frozen answered(ExpectedResponse response, std::vector<std::string> milestones)
    {
        Frozen f;
        f.expect.kind = OutcomeKind::Response;
        f.expect.responses = {std::move(response)};
        f.expect.persistence = Persistence::NotProbed;
        f.milestones = std::move(milestones);
        f.end = End::Open;
        return f;
    }

    /// The bearer routes, as the sub-row IDs spell them.
    const std::vector<std::string> kRoutes {
        "stateless", "stats", "config", "stateful", "download", "control", "scan_vd"};

    /// The expected G rows, one per sub-row ID.
    const std::map<std::string, Frozen>& frozenRows()
    {
        static const std::map<std::string, Frozen> rows = []
        {
            std::map<std::string, Frozen> m;

            // G1 ProtocolVersionRejections
            for (const auto& route : kRoutes)
            {
                m["G1." + route + ".missing"] = persists(missingVersion());
                m["G1." + route + ".v2"] = persists(unsupportedVersion());
            }

            // G2 CredentialRejectionsCarryTheirClassAndChallenge
            for (const auto& route : kRoutes)
            {
                m["G2." + route + ".no_authorization"] = persists(invalidRequest());
                m["G2." + route + ".no_bearer"] = persists(invalidRequest());
                m["G2." + route + ".kid_unreadable"] = persists(invalidSignature());
                m["G2." + route + ".unknown_agent"] = persists(unknownAgent());
                m["G2." + route + ".foreign_signature"] = persists(invalidSignature());
                m["G2." + route + ".address_mismatch"] = persists(invalidSignature());
                m["G2." + route + ".expired"] = persists(staleToken());
                m["G2." + route + ".future"] = persists(staleToken());
            }

            // G3 AuthenticatedBodyCapIsExact
            m["G3.body_1mib"] = persists(accepted());
            m["G3.body_1mib_plus_1"] = persists(payloadTooLarge());

            // G4 AgentSlotExhaustionAnswers503
            m["G4.control_no_hold"] = persists(accepted());
            m["G4.second_of_a"] = persistsWith(slotUnavailable(), "service.held", true);
            m["G4.one_of_b"] = persistsWith(accepted(), "service.held", true);

            // G5 ContentEncodingOutcomes
            m["G5.gzip"] = persists(unsupportedEncoding());
            m["G5.identity"] = persists(unsupportedEncoding());
            m["G5.zstd_gzip"] = persists(unsupportedEncoding());
            m["G5.zstd_corrupt"] = persists(malformedCompressedBody());
            m["G5.zstd_declared_size"] = persists(accepted());
            m["G5.zstd_undeclared_size"] = persists(accepted());
            m["G5.zstd_over_cap"] = persists(payloadTooLarge());
            m["G5.window_reservation.control"] = persists(accepted());
            m["G5.window_reservation.held"] = persistsWith(payloadTooLarge(), "budget.held", false);

            // G6 AgentByteQuota
            m["G6.stateful_alone"] = persists(emptyObject());
            m["G6.stateful_with_held_stateless"] = persistsWith(slotUnavailable(), "service.held", true);
            m["G6.single_segment_alone"] = persists(payloadTooLarge());

            // G7 SimultaneousFailuresFollowTheGatewayOrder
            m["G7.version_and_credential"] = persists(missingVersion());
            m["G7.credential_and_size"] = persists(invalidRequest());
            m["G7.size_and_slot"] = persistsWith(payloadTooLarge(), "service.held", true);
            m["G7.slot_and_encoding"] = persistsWith(slotUnavailable(), "service.held", true);
            m["G7.slot_probe.held"] = persistsWith(slotUnavailable(), "service.held", true);
            m["G7.slot_probe.released"] = persistsWith(accepted(), "attempts=", true);

            // G8 SuccessRowsPerRoute: the second request, without a credential, answered 401.
            m["G8.stateless"] = persists(accepted(), invalidRequest());
            m["G8.stats"] = persists(emptyObject(), invalidRequest());
            m["G8.config"] = persists(keptAlive("HTTP/1.1 200 OK", "17", R"({"config":"wire"})"), invalidRequest());
            m["G8.stateful"] = persists(keptAlive("HTTP/1.1 200 OK", "15", R"({"status":"ok"})"), invalidRequest());
            {
                ExpectedResponse download;
                download.statusLine = "HTTP/1.1 200 OK";
                download.headers = {field("Connection", "keep-alive"),
                                    field("Server", "wazuh-manager-remoted"),
                                    imfDate(),
                                    field("Content-Type", "application/octet-stream"),
                                    field("Transfer-Encoding", "chunked")};
                download.framing = Framing::Chunked;
                // The resource the harness serves to agent A, byte for byte.
                download.body = downloadResourceContent();
                auto row = persists(download, invalidRequest());
                row.streamed = StreamedBody {
                    "f96a97a36ab5865781d318cc7f33c06828ef5cb7eca6dc73913714c2e061cb69", 153618, {65536, 65536, 22546}};
                m["G8.download"] = row;
            }
            {
                auto control = keptAlive("HTTP/1.1 200 OK", "282", "");
                control.headers.push_back(field("Content-Type", "application/json"));
                // Compared as JSON, every value a literal: settings_hash is the digest of the fixture's
                // limits and cluster name, as deterministic as the rest.
                control.json = nlohmann::json::parse(
                    R"({"agent":{"config_hash":"f96a97a36ab5865781d318cc7f33c06828ef5cb7eca6dc73913714c2e061cb69",)"
                    R"("config_token":"default","groups":["default"]},"ca_generation":1789000000,)"
                    R"("settings_hash":"b31b03d508d2bb2382535e30365ce4609a0607111e84579f09a85e7d96097bb4",)"
                    R"("tasks":[],"vd_feed_offset":12345})");
                m["G8.control"] = persists(control, invalidRequest());
            }
            m["G8.scan_vd"] = persists(emptyObject(), invalidRequest());

            // G9 ControlVersionOutcomes
            m["G9.startup_malformed"] = persists(invalidVersion("HTTP/1.1 400 Bad Request"));
            m["G9.startup_too_high"] = persists(invalidVersion("HTTP/1.1 409 Status"));
            m["G9.notify_malformed"] = persists(invalidVersion("HTTP/1.1 400 Bad Request"));

            // G10 RejectionWaitsForTheDeclaredBody (the rejection comes after the body)
            {
                Frozen silence;
                silence.expect.kind = OutcomeKind::Silence;
                silence.milestones = {"headers.sent", "silence"};
                silence.end = End::Open;
                silence.readTimeoutSec = 10;
                m["G10.headers_without_body"] = silence;

                auto completed = persists(invalidRequest());
                completed.milestones = {"body.sent", "response.0", "persistence.probe"};
                completed.readTimeoutSec = 10;
                m["G10.body_completed"] = completed;

                Frozen deadline;
                deadline.expect.kind = OutcomeKind::TransportEnd;
                deadline.milestones = {"before.handshake", "tls.handshake", "request.sent", "transport.end"};
                deadline.end = End::WithoutResponse;
                deadline.readTimeoutSec = 1;
                // At most 3.5 s from the head that rearmed the read deadline.
                deadline.deadlineWindow = DeadlineMarks {"before.handshake", "request.sent"};
                m["G10.read_deadline"] = deadline;
            }

            // G11 AnUploadInProgressHoldsNoAgentSlot (the slot is counted once the body is received)
            m["G11.held_upload_503"] = answered(
                slotUnavailable(), {"upload.headers.sent", "service.held.ordinal=2", "upload.body.sent", "response.0"});
            m["G11.second_served"] = answered(accepted(), {"response.0"});
            m["G11.probe_after_release"] = persistsWith(accepted(), "attempts=", true);
            return m;
        }();
        return rows;
    }

    // ---------------------------------------------------------------------------------------------
    // What the services behind the listener received (G8)
    // ---------------------------------------------------------------------------------------------

    struct ServiceCounts
    {
        std::size_t engine {0};
        std::size_t inventory {0};
        std::size_t wazuhDb {0};
        std::size_t taskManager {0};
        std::size_t vdOffset {0};
        std::size_t vdScan {0};
    };

    /// The requests one sub-row caused, per service.
    struct ServiceTraffic
    {
        std::vector<RecordedRequest> engine;
        std::vector<RecordedRequest> inventory;
        std::vector<std::string> wazuhDb;
        std::size_t taskManager {0};
        std::string taskPath;
        std::string taskBody;
        std::size_t vdOffset {0};
        std::vector<std::string> vdScan;
    };

    ServiceCounts countsOf(AgentListenerHarness& harness)
    {
        ServiceCounts counts;
        counts.engine = harness.engine().requests().size();
        counts.inventory = harness.inventorySync().requests().size();
        counts.wazuhDb = harness.wazuhDbRequests().size();
        counts.taskManager = harness.taskManager().requestCount();
        counts.vdOffset = harness.vulnerabilityDetector().offsetRequestCount();
        counts.vdScan = harness.vdScanRequests().size();
        return counts;
    }

    template<typename T>
    std::vector<T> after(const std::vector<T>& all, std::size_t from)
    {
        return from < all.size() ? std::vector<T>(all.begin() + static_cast<long>(from), all.end()) : std::vector<T> {};
    }

    bool hasPrefix(const std::vector<std::string>& commands, const std::string& prefix)
    {
        for (const auto& command : commands)
        {
            if (command.rfind(prefix, 0) == 0)
            {
                return true;
            }
        }
        return false;
    }

    ServiceTraffic trafficSince(AgentListenerHarness& harness, const ServiceCounts& before)
    {
        ServiceTraffic traffic;
        traffic.engine = after(harness.engine().requests(), before.engine);
        traffic.inventory = after(harness.inventorySync().requests(), before.inventory);
        traffic.wazuhDb = after(harness.wazuhDbRequests(), before.wazuhDb);
        traffic.taskManager = harness.taskManager().requestCount() - before.taskManager;
        traffic.taskPath = harness.taskManager().lastPath();
        traffic.taskBody = harness.taskManager().lastBody();
        traffic.vdOffset = harness.vulnerabilityDetector().offsetRequestCount() - before.vdOffset;
        traffic.vdScan = after(harness.vdScanRequests(), before.vdScan);
        return traffic;
    }

    /// One request a service must have received: its target, Content-Type and body.
    struct Forwarded
    {
        std::string target;
        std::string contentType;
        std::string body;
        std::string metadata {"<none>"}; ///< X-Wazuh-Agent-Metadata, or "<none>" when the request has no such field.
    };

    /// What every service behind the listener must have received for one sub-row; empty means nothing.
    struct ExpectedTraffic
    {
        std::vector<Forwarded> engine;
        std::vector<Forwarded> inventory;
        /// wazuh-db's commands, in order; an `update-agent-data` one is compared as JSON.
        std::vector<std::string> wazuhDb;
        std::size_t taskManager {0};
        std::string taskPath;
        std::string taskBody;
        std::size_t vdOffset {0};
        std::vector<std::string> vdScan;
    };

    /// G8: each service received the request its endpoint sends, and nothing else. The traffic is taken
    /// after the sub-row's second request -- the same route without a credential, answered 401 -- so
    /// these exact counts also prove that request caused no second operation.
    const std::map<std::string, ExpectedTraffic>& expectedTraffic()
    {
        static const std::map<std::string, ExpectedTraffic> traffic = []
        {
            std::map<std::string, ExpectedTraffic> m;
            // /stateless: the batch to the engine's event ingress, as NDJSON, under the agent's id, with its
            // client.keys name and no groups (none is held yet in a freshly started harness); the membership
            // is then read from wazuh-db in the background.
            m["G8.stateless"].engine = {{"/events/enriched",
                                         "application/x-ndjson",
                                         "H {\"ordinal\":1}\nE {\"message\":\"wire\"}\n",
                                         R"({"name":"agent-001"})"}};
            // /stats, /config, /stateful: the document to inventory sync.
            m["G8.stats"].inventory = {{"/stats", "application/json", R"({"ordinal":1})"}};
            m["G8.config"].inventory = {{"/config", "application/json", R"({"ordinal":1})"}};
            m["G8.stateful"].inventory = {{"/stateful", "application/octet-stream", R"({"ordinal":1})"}};
            m["G8.stateless"].wazuhDb = {"global select-agent-group 1"};
            // /download: agent A's groups, already held since the /stateless row read them; no new read,
            // and no request to any other service either.
            m["G8.download"] = {};
            // /control notify, on a freshly started harness: agent A's groups looked up in wazuh-db
            // (nothing cached yet), then the agent's data to wazuh-db, its pending tasks from the task manager and
            // the feed offset from the vulnerability detector.
            {
                auto& control = m["G8.control"];
                control.wazuhDb = {
                    "global select-agent-group 1",
                    R"(global update-agent-data {"id":1,"version":"v5.0.0","connection_status":"active",)"
                    R"("sync_status":"synced","os_name":"Ubuntu","os_version":"24.04","os_major":"24",)"
                    R"("os_minor":"04","os_platform":"ubuntu","os_arch":"x86_64","agent_ip":"127.0.0.1",)"
                    R"("os_type":"Linux"})"};
                control.taskManager = 1;
                control.taskPath = "/v1/tasks/pending";
                control.taskBody = R"({"agent_id":"001"})";
                control.vdOffset = 1;
            }
            // /scan/vd, on a freshly started harness: the feed offset from the vulnerability detector (no
            // offset cached yet), then the scan of agent A.
            m["G8.scan_vd"].vdOffset = 1;
            m["G8.scan_vd"].vdScan = {R"({"agent_id":"1"})"};
            return m;
        }();
        return traffic;
    }

    void expectForwarded(const std::string& where,
                         const std::string& service,
                         const std::vector<RecordedRequest>& requests,
                         const std::vector<Forwarded>& expected)
    {
        ASSERT_EQ(requests.size(), expected.size()) << where << " field=" << service << " requests";
        for (std::size_t i = 0; i < expected.size(); ++i)
        {
            const auto& request = requests[i];
            const auto field = " field=" + service + "[" + std::to_string(i) + "]";
            EXPECT_EQ(request.target, expected[i].target) << where << field << " target";
            const auto type = request.headers.find("content-type");
            EXPECT_EQ(type == request.headers.end() ? std::string("<none>") : type->second, expected[i].contentType)
                << where << field << " Content-Type";
            EXPECT_EQ(request.agentId, "001") << where << field << " X-Wazuh-Agent-Id";
            // Only /stateless carries it: the agent's name and groups as the manager holds them.
            const auto metadata = request.headers.find("x-wazuh-agent-metadata");
            EXPECT_EQ(metadata == request.headers.end() ? std::string("<none>") : metadata->second,
                      expected[i].metadata)
                << where << field << " X-Wazuh-Agent-Metadata";
            EXPECT_EQ(request.body, expected[i].body) << where << field << " body";
        }
    }

    void expectWazuhDb(const std::string& where,
                       const std::vector<std::string>& commands,
                       const std::vector<std::string>& expected)
    {
        static const std::string kUpdate = "global update-agent-data ";
        ASSERT_EQ(commands.size(), expected.size()) << where << " field=wazuh-db commands: " << joinedNames(commands);
        for (std::size_t i = 0; i < expected.size(); ++i)
        {
            if (expected[i].rfind(kUpdate, 0) == 0 && commands[i].rfind(kUpdate, 0) == 0)
            {
                EXPECT_EQ(nlohmann::json::parse(commands[i].substr(kUpdate.size()), nullptr, false),
                          nlohmann::json::parse(expected[i].substr(kUpdate.size())))
                    << where << " field=wazuh-db[" << i << "] " << commands[i];
                continue;
            }
            EXPECT_EQ(commands[i], expected[i]) << where << " field=wazuh-db[" << i << "]";
        }
    }
} // namespace

const std::map<std::string, Frozen>& remoted::test::wire::frozen::gatewayRows()
{
    return frozenRows();
}

class AgentWireGatewayTest : public ::testing::TestWithParam<BackendParam>
{
protected:
    const BackendProfile& profile() const
    {
        return GetParam().profile;
    }

    /// Runs the G case @p caseId (its own sequence where the table scripts one) and asserts every
    /// sub-row against its frozen row under the profile.
    void runAndAssert(const std::string& caseId)
    {
        runAndAssertCase(profile(), caseId, frozenRows());
    }

    /// G8: the success rows, with what every service received around each sub-row recorded and then
    /// asserted (nothing for the services a route does not use).
    void runAndAssertSuccessRows()
    {
        std::map<std::string, ServiceTraffic> recorded;
        const RowHook record = [&recorded](AgentListenerHarness& harness, const Subrow& row) -> std::function<void()>
        {
            const auto before = countsOf(harness);
            return [&recorded, &harness, before, id = row.id]
            {
                if (id == "G8.control")
                {
                    // wazuh-db's agent update is fire-and-forget: wait for it, with a deadline.
                    harness.awaitWazuhDbRequests(
                        [&before](const std::vector<std::string>& commands)
                        { return hasPrefix(after(commands, before.wazuhDb), "global update-agent-data "); },
                        Millis {5000});
                }
                if (id == "G8.stateless")
                {
                    // The batch goes on with what memory holds; the membership is read from wazuh-db
                    // off the request's thread. Wait for that read and for its result to be held, with
                    // a deadline, so the rows after this one start from an established membership.
                    harness.awaitWazuhDbRequests(
                        [&before](const std::vector<std::string>& commands)
                        { return hasPrefix(after(commands, before.wazuhDb), "global select-agent-group "); },
                        Millis {5000});
                    harness.awaitGroupsEstablished(agentA().id, Millis {5000});
                }
                recorded[id] = trafficSince(harness, before);
            };
        };
        runAndAssertCase(profile(), "G8", frozenRows(), record);

        // Every recorded sub-row has an expectation and every expectation a recorded sub-row: a sub-row
        // missing from the table would otherwise have its traffic go unchecked.
        std::vector<std::string> recordedIds;
        std::vector<std::string> expectedIds;
        for (const auto& entry : recorded)
        {
            recordedIds.push_back(entry.first);
        }
        for (const auto& entry : expectedTraffic())
        {
            expectedIds.push_back(entry.first);
        }
        EXPECT_EQ(recordedIds, expectedIds)
            << "[" << profile().name << "] G8 field=services: recorded sub-rows (" << joinedNames(recordedIds)
            << ") vs expected traffic (" << joinedNames(expectedIds) << ")";

        for (const auto& [id, expected] : expectedTraffic())
        {
            const std::string where = "[" + profile().name + "] " + id;
            const auto it = recorded.find(id);
            if (it == recorded.end())
            {
                ADD_FAILURE() << where << " field=services: not recorded";
                continue;
            }
            const auto& traffic = it->second;
            expectForwarded(where, "engine", traffic.engine, expected.engine);
            expectForwarded(where, "inventory sync", traffic.inventory, expected.inventory);
            expectWazuhDb(where, traffic.wazuhDb, expected.wazuhDb);
            EXPECT_EQ(traffic.taskManager, expected.taskManager) << where << " field=task manager requests";
            if (expected.taskManager > 0)
            {
                EXPECT_EQ(traffic.taskPath, expected.taskPath) << where << " field=task manager path";
                EXPECT_EQ(traffic.taskBody, expected.taskBody) << where << " field=task manager body";
            }
            EXPECT_EQ(traffic.vdOffset, expected.vdOffset) << where << " field=vulnerability detector offset requests";
            EXPECT_EQ(traffic.vdScan, expected.vdScan) << where << " field=vulnerability detector scans";
        }
    }
};

TEST_P(AgentWireGatewayTest, ProtocolVersionRejections)
{
    runAndAssert("G1");
}

TEST_P(AgentWireGatewayTest, CredentialRejectionsCarryTheirClassAndChallenge)
{
    runAndAssert("G2");
}

TEST_P(AgentWireGatewayTest, AuthenticatedBodyCapIsExact)
{
    runAndAssert("G3");
}

TEST_P(AgentWireGatewayTest, AgentSlotExhaustionAnswers503)
{
    runAndAssert("G4");
}

TEST_P(AgentWireGatewayTest, ContentEncodingOutcomes)
{
    runAndAssert("G5");
}

TEST_P(AgentWireGatewayTest, AgentByteQuota)
{
    runAndAssert("G6");
}

TEST_P(AgentWireGatewayTest, SimultaneousFailuresFollowTheGatewayOrder)
{
    runAndAssert("G7");
}

TEST_P(AgentWireGatewayTest, SuccessRowsPerRoute)
{
    runAndAssertSuccessRows();
}

TEST_P(AgentWireGatewayTest, ControlVersionOutcomes)
{
    runAndAssert("G9");
}

TEST_P(AgentWireGatewayTest, RejectionWaitsForTheDeclaredBody)
{
    runAndAssert("G10");
}

TEST_P(AgentWireGatewayTest, AnUploadInProgressHoldsNoAgentSlot)
{
    runAndAssert("G11");
}

INSTANTIATE_TEST_SUITE_P(Backend, AgentWireGatewayTest, ::testing::ValuesIn(backendParams()), backendName);
