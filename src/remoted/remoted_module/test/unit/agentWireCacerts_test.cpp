/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// The agent listener's GET /cacerts, characterised on the wire: every C sub-row of wireCasesEnroll.hpp run
// through its script and asserted against its frozen row (runAndAssertCase()). The expectations are
// literals -- status line, header fields in order and spelling (Date by format and wall clock), body,
// persistence, milestones -- except for one thing: a PEM body. The PKI is generated per process, so a
// served bundle is compared with the canonical bytes of this run's fixture (all of them), its
// Content-Length with their number and its Wazuh-CA-Generation with the row's literal. What each fixture
// must be -- its certificates, its publication and, at the 8 KiB boundary, its exact size -- is checked
// before anything is sent.

#include "wireCases.hpp"
#include "wireFrozenRows.hpp"
#include "wireRow.hpp"
#include "wireTlsClient.hpp"

#include <gtest/gtest.h>

#include <cstdint>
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

    ExpectedResponse keptAlive(std::string statusLine,
                               std::string contentLength,
                               std::string contentType,
                               std::string body,
                               std::vector<ExpectedHeader> extra = {})
    {
        ExpectedResponse r;
        r.statusLine = std::move(statusLine);
        r.headers = {field("Connection", "keep-alive"),
                     field("Content-Length", std::move(contentLength)),
                     field("Server", "wazuh-manager-remoted"),
                     imfDate(),
                     field("Content-Type", std::move(contentType))};
        r.headers.insert(r.headers.end(), extra.begin(), extra.end());
        r.framing = Framing::ContentLength;
        r.body = std::move(body);
        return r;
    }

    ExpectedResponse rootOk()
    {
        return keptAlive("HTTP/1.1 200 OK", "34", "application/json", R"({"status":"ok","module":"remoted"})");
    }

    ExpectedResponse notFound()
    {
        return keptAlive("HTTP/1.1 404 Not Found", "21", "application/json", R"({"error":"not_found"})");
    }

    ExpectedResponse caMismatch()
    {
        return keptAlive("HTTP/1.1 503 Service Unavailable", "23", "application/json", R"({"error":"ca_mismatch"})");
    }

    ExpectedResponse rateLimited()
    {
        return keptAlive("HTTP/1.1 429 Too Many Requests",
                         "24",
                         "application/json",
                         R"({"error":"rate_limited"})",
                         {field("Retry-After", "1")});
    }

    /// The canonical bytes of this run's fixture @p name (its certificates as PEM, written by the test
    /// with OpenSSL, without the publication block): what GET /cacerts serves for it. Empty when the
    /// fixture was not built.
    std::string canonicalOf(const std::string& name)
    {
        const auto* bundle = enrollment::CaFixtures::instance().find(name);
        return bundle == nullptr ? std::string {} : bundle->canonical;
    }

    /// A PEM answer: the fixture's canonical bytes, Content-Length = their number (or the fixed
    /// @p contentLength of a boundary row), and the generation the row freezes.
    ExpectedResponse pem(const std::string& fixture,
                         const std::string& generation,
                         std::optional<std::string> contentLength = std::nullopt)
    {
        auto body = canonicalOf(fixture);
        const auto length = contentLength.value_or(std::to_string(body.size()));
        return keptAlive("HTTP/1.1 200 OK",
                         length,
                         "application/x-pem-file",
                         std::move(body),
                         {field("Wazuh-CA-Generation", generation)});
    }

    const std::vector<std::string> kPersistsMilestones {
        "before.handshake", "tls.handshake", "request.sent", "response.0", "persistence.probe"};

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

    std::vector<std::string> withAttempts(std::vector<std::string> milestones)
    {
        milestones.push_back("attempts=");
        return milestones;
    }

    std::vector<std::string> after(const std::string& first, std::vector<std::string> milestones)
    {
        milestones.insert(milestones.begin(), first);
        return milestones;
    }

    /// The expected C rows, one per sub-row ID. Built when first asked, once this run's fixtures exist.
    const std::map<std::string, Frozen>& frozenRows()
    {
        static const std::map<std::string, Frozen> rows = []
        {
            std::map<std::string, Frozen> m;

            // C1 OutcomesAreByteExact
            m["C1.empty"] = persists(notFound());
            m["C1.foreign_ca"] = persists(caMismatch());
            m["C1.published"] = persists(pem("published", "1791000001"));
            m["C1.trailing_slash"] = persists(pem("published", "1791000001"));
            m["C1.get_with_body"] = persists(pem("published", "1791000001"));
            m["C1.unpublished"] = persists(pem("unpublished", "0"));

            // C2 ABundleOverTheAgentLimitIsServedWhole
            m["C2.bundle_8191"] = persists(pem("bundle_8191", "1791000002", std::string {"8191"}));
            m["C2.bundle_8192"] = persists(pem("bundle_8192", "0", std::string {"8192"}));
            m["C2.bundle_64k"] = persists(pem("bundle_64k", "0"));
            m["C2.compact_6"] = persists(pem("compact_6", "1791000005"));
            m["C2.compact_7"] = persists(pem("compact_7", "0"));
            m["C2.bundle_64k_without_leaf_ca"] = persists(caMismatch());

            // C3 TheRateLimiterAnswers429
            m["C3.control"] = persists(pem("published", "1791000001"), withAttempts(kPersistsMilestones));
            m["C3.probe"] = persists(rateLimited(), after("drain.2=200", withAttempts(kPersistsMilestones)));

            // C4 IsExemptFromTheBudget
            // The budget's refusal, as T5 freezes it (its milestones included: the budget held first).
            m["C4.control"] = frozen::budgetRefusal();
            m["C4.probe"] = persists(pem("published", "1791000001"), after("budget.held", kPersistsMilestones));
            return m;
        }();
        return rows;
    }

    // ---------------------------------------------------------------------------------------------
    // The fixtures
    // ---------------------------------------------------------------------------------------------

    /// What a sub-row's CA file must be: its fixture, certificates, publication and, for a boundary
    /// bundle, its exact size.
    struct FixtureIdentity
    {
        std::string name;
        std::size_t certificates {0};
        std::optional<std::int64_t> publication;
        std::optional<std::size_t> bytes;
    };

    const std::map<std::string, FixtureIdentity>& fixtureOfRow()
    {
        static const std::map<std::string, FixtureIdentity> rows {
            {"C1.empty", {"empty", 0, std::nullopt, std::nullopt}},
            {"C1.foreign_ca", {"foreign_ca", 1, std::nullopt, std::nullopt}},
            {"C1.published", {"published", 1, 1791000001, std::nullopt}},
            {"C1.trailing_slash", {"published", 1, 1791000001, std::nullopt}},
            {"C1.get_with_body", {"published", 1, 1791000001, std::nullopt}},
            {"C1.unpublished", {"unpublished", 1, std::nullopt, std::nullopt}},
            {"C2.bundle_8191", {"bundle_8191", 6, 1791000002, 8191}},
            {"C2.bundle_8192", {"bundle_8192", 6, 1791000003, 8192}},
            {"C2.bundle_64k", {"bundle_64k", 16, 1791000004, std::nullopt}},
            {"C2.compact_6", {"compact_6", 6, 1791000005, std::nullopt}},
            {"C2.compact_7", {"compact_7", 7, 1791000006, std::nullopt}},
            {"C2.bundle_64k_without_leaf_ca", {"bundle_64k_without_leaf_ca", 15, std::nullopt, std::nullopt}},
            {"C3.control", {"published", 1, 1791000001, std::nullopt}},
            {"C3.probe", {"published", 1, 1791000001, std::nullopt}},
            {"C4.control", {"published", 1, 1791000001, std::nullopt}},
            {"C4.probe", {"published", 1, 1791000001, std::nullopt}},
        };
        return rows;
    }
} // namespace

const std::map<std::string, Frozen>& remoted::test::wire::frozen::cacertsRows()
{
    return frozenRows();
}

class AgentWireCacertsTest : public ::testing::TestWithParam<BackendParam>
{
protected:
    const BackendProfile& profile() const
    {
        return GetParam().profile;
    }

    /// Every sub-row of @p caseId serves the fixture its row names, and that fixture is what the row
    /// freezes: checked before anything is sent.
    void expectFixtures(const std::string& caseId)
    {
        const auto& fixtures = enrollment::CaFixtures::instance();
        ASSERT_TRUE(fixtures.error().empty()) << "CA fixtures: " << fixtures.error();
        for (const auto& row : wireCase(caseId).subrows)
        {
            const std::string where = "[" + profile().name + "] " + row.id;
            const auto identity = fixtureOfRow().find(row.id);
            ASSERT_NE(identity, fixtureOfRow().end()) << where << " field=fixture: not pinned";
            const auto served = enrollment::bundleOfRow().find(row.id);
            ASSERT_NE(served, enrollment::bundleOfRow().end()) << where << " field=fixture: the row serves none";
            EXPECT_EQ(served->second, identity->second.name) << where << " field=fixture.name";
            const auto* bundle = fixtures.find(identity->second.name);
            ASSERT_NE(bundle, nullptr) << where << " field=fixture: " << identity->second.name << " was not built";
            EXPECT_EQ(bundle->certificates, identity->second.certificates) << where << " field=fixture.certificates";
            EXPECT_EQ(bundle->publication, identity->second.publication) << where << " field=fixture.publication";
            if (identity->second.bytes)
            {
                EXPECT_EQ(bundle->canonical.size(), *identity->second.bytes) << where << " field=fixture.bytes";
            }
        }
    }

    void runAndAssert(const std::string& caseId)
    {
        expectFixtures(caseId);
        if (HasFatalFailure())
        {
            return;
        }
        // Only C3's rows check a precondition (their bucket) before sending.
        static const std::set<std::string> checked {"C3.control", "C3.probe"};
        CaseChecks checks;
        checks.preconditions = &checked;
        runAndAssertCase(profile(), caseId, frozenRows(), {}, checks);
    }
};

TEST_P(AgentWireCacertsTest, OutcomesAreByteExact)
{
    runAndAssert("C1");
}

TEST_P(AgentWireCacertsTest, ABundleOverTheAgentLimitIsServedWhole)
{
    // The guards the bundles straddle, checked on this run's fixtures before anything is sent: the two
    // boundary bundles at 8 191 and 8 192 bytes in 6 certificates or fewer, the compact ones at 6 and 7
    // certificates in 8 191 bytes or fewer.
    const auto& fixtures = enrollment::CaFixtures::instance();
    ASSERT_TRUE(fixtures.error().empty()) << "CA fixtures: " << fixtures.error();
    for (const auto& [name, bytes] :
         std::vector<std::pair<std::string, std::size_t>> {{"bundle_8191", 8191}, {"bundle_8192", 8192}})
    {
        const auto* bundle = fixtures.find(name);
        ASSERT_NE(bundle, nullptr) << name;
        ASSERT_EQ(bundle->canonical.size(), bytes) << name << " field=bytes";
        ASSERT_LE(bundle->certificates, 6U) << name << " field=certificates";
    }
    for (const auto& [name, count] :
         std::vector<std::pair<std::string, std::size_t>> {{"compact_6", 6}, {"compact_7", 7}})
    {
        const auto* bundle = fixtures.find(name);
        ASSERT_NE(bundle, nullptr) << name;
        ASSERT_EQ(bundle->certificates, count) << name << " field=certificates";
        ASSERT_LE(bundle->canonical.size(), 8191U) << name << " field=bytes";
    }
    runAndAssert("C2");
}

TEST_P(AgentWireCacertsTest, TheRateLimiterAnswers429)
{
    runAndAssert("C3");
}

TEST_P(AgentWireCacertsTest, IsExemptFromTheBudget)
{
    runAndAssert("C4");
}

INSTANTIATE_TEST_SUITE_P(Backend, AgentWireCacertsTest, ::testing::ValuesIn(backendParams()), backendName);
