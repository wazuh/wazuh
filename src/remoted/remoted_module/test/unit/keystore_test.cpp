/*
 * Wazuh auth middleware (framework-agnostic) - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <cstdio>
#include <fstream>
#include <unistd.h>
#include <utility>
#include <vector>

#include <atomic>
#include <chrono>
#include <functional>
#include <thread>

#include <gtest/gtest.h>

#include "auth/keystore.hpp"
#include "inotifyTestHelper.hpp"

using namespace remoted::auth;

namespace
{

    class KeystoreTest : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            const auto* testInfo = ::testing::UnitTest::GetInstance()->current_test_info();
            m_path = "/tmp/" + std::string(testInfo->test_suite_name()) + "_" + testInfo->name() + "_" +
                     std::to_string(getpid()) + ".keys";
        }

        void TearDown() override
        {
            std::remove(m_path.c_str());
        }

        // The interface resolves key and address together; these keep the assertions below focused on
        // one property at a time.
        static std::optional<std::vector<std::uint8_t>> keyOf(const Keystore& keystore, AgentId id)
        {
            const auto found = keystore.lookup(id, "127.0.0.1");
            return found ? std::optional {found->key} : std::nullopt;
        }

        static bool allowed(const Keystore& keystore, AgentId id, std::string_view peerIp)
        {
            const auto found = keystore.lookup(id, peerIp);
            return found && found->addressAllowed;
        }

        void writeFile(const std::string& contents)
        {
            std::ofstream file(m_path);
            file << contents;
        }

        // Polls `predicate` until it's true or `timeout` elapses. The hot-reload tests below are
        // driven by a real background thread (inotify + a short fallback poll), so they can't
        // assert synchronously the way the manual-reload() tests above do.
        static bool waitFor(const std::function<bool()>& predicate,
                            std::chrono::milliseconds timeout = std::chrono::seconds(2))
        {
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            while (std::chrono::steady_clock::now() < deadline)
            {
                if (predicate())
                {
                    return true;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return predicate();
        }

        std::string m_path;
    };

    TEST_F(KeystoreTest, LoadsAValidEntry)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        const auto key = keyOf(keystore, 3824);
        ASSERT_TRUE(key.has_value());
        EXPECT_EQ(key->size(), 32u);
    }

    // The name column is the manager's record of what the agent is called: it is returned as
    // written, follows a reload, and an id the table does not hold has none.
    TEST_F(KeystoreTest, NameIsTheRegisteredOneAndFollowsAReload)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n"
                  "3825 short-key any abcd\n"
                  "3826 !removed any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.name(3824), std::optional<std::string> {"debian10"});
        EXPECT_EQ(keystore.name(3825), std::optional<std::string> {"short-key"}); // same entries as lookup()
        EXPECT_EQ(keystore.name(3826), std::nullopt);
        EXPECT_EQ(keystore.name(1), std::nullopt);

        writeFile("3824 renamed any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        ASSERT_GE(keystore.reload(), 0);
        EXPECT_EQ(keystore.name(3824), std::optional<std::string> {"renamed"});
    }

    // The health counters behind the remoted.auth.keystore.* pulls: the LEVEL follows each
    // successful load, the totals accumulate successes and failures separately, and a failed
    // reload keeps the previous level (the table is untouched). GE where the background watcher
    // could legitimately add reloads of its own.
    TEST_F(KeystoreTest, HealthCountersTrackLoadsAndFailures)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.agentsLoaded(), 1U); // the startup load
        EXPECT_GE(keystore.reloadsTotal(), 1U);
        EXPECT_EQ(keystore.reloadFailuresTotal(), 0U);

        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n"
                  "3825 debian11 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        EXPECT_EQ(keystore.reload(), 2);
        EXPECT_EQ(keystore.agentsLoaded(), 2U);
        EXPECT_GE(keystore.reloadsTotal(), 2U);

        std::remove(m_path.c_str());
        EXPECT_EQ(keystore.reload(), Keystore::kReloadUnreadable);
        EXPECT_GE(keystore.reloadFailuresTotal(), 1U);
        EXPECT_EQ(keystore.agentsLoaded(), 2U); // previous table (and its level) kept
    }

    // lastLoadOk() is the flag that resolves agentsLoaded()==0's ambiguity between "empty file,
    // loaded fine" and "never successfully loaded" -- GET /status uses it, not agentsLoaded(), to
    // decide client.keys readiness.
    TEST_F(KeystoreTest, LastLoadOkTracksSuccessAndFailure)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);
        EXPECT_TRUE(keystore.lastLoadOk());

        std::remove(m_path.c_str());
        EXPECT_EQ(keystore.reload(), Keystore::kReloadUnreadable);
        EXPECT_FALSE(keystore.lastLoadOk());

        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        EXPECT_EQ(keystore.reload(), 1);
        EXPECT_TRUE(keystore.lastLoadOk());
    }

    // The exact ambiguity lastLoadOk() exists to resolve: an empty (but readable) client.keys is a
    // valid, successfully-loaded state -- agentsLoaded()==0 alone can't tell that apart from a
    // keystore that has never loaded at all.
    TEST_F(KeystoreTest, EmptyFileIsALoadedStateNotAFailedOne)
    {
        writeFile("");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.agentsLoaded(), 0U);
        EXPECT_TRUE(keystore.lastLoadOk());
    }

    // entries_skipped is the companion level to `agents`: it counts the client.keys lines the
    // adopted load could NOT use, which is what tells an operator "that agent is silently
    // unauthenticable, go fix line N". Comments, blanks and deliberately removed entries are
    // normal states and must never inflate it.
    TEST_F(KeystoreTest, SkippedEntriesLevelCountsOnlyUnusableLines)
    {
        const std::string goodKey {"ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751"};
        // One well-formed line per call, so each fixture line below stays short enough to read
        // (and to survive clang-format) while only the field under test varies.
        const auto entry = [&goodKey](const std::string& id, const std::string& name, const std::string& ip)
        {
            return id + " " + name + " " + ip + " " + goodKey + "\n";
        };

        writeFile("# a comment\n"
                  "\n" +
                  entry("3824", "debian10", "any") +            // usable
                  entry("3825", "debian11", "192.168.0.0/33") + // ip column does not parse
                  "3826 debian12 any nothexatall\n" +           // key does not decode
                  entry("notanid", "debian13", "any") +         // id column is not numeric
                  "3827 onlythreefields\n" +                    // fewer than 4 fields
                  entry("3828", "!removed", "any"));            // deliberately removed entry
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.agentsLoaded(), 1U);   // only the usable entry
        EXPECT_EQ(keystore.entriesSkipped(), 4U); // the four unusable lines, and nothing else

        // A file with nothing wrong clears the level: it describes the file as it stands now,
        // not a running total across loads.
        writeFile(entry("3824", "debian10", "any"));
        EXPECT_EQ(keystore.reload(), 1);
        EXPECT_EQ(keystore.agentsLoaded(), 1U);
        EXPECT_EQ(keystore.entriesSkipped(), 0U);

        // An unreadable file is a failed load: the previous level survives untouched, exactly
        // like agentsLoaded().
        writeFile(entry("3824", "debian10", "any") + entry("3825", "debian11", "999.1.1.1"));
        EXPECT_EQ(keystore.reload(), 1);
        EXPECT_EQ(keystore.entriesSkipped(), 1U);
        std::remove(m_path.c_str());
        EXPECT_EQ(keystore.reload(), Keystore::kReloadUnreadable);
        EXPECT_EQ(keystore.entriesSkipped(), 1U);
    }

    TEST_F(KeystoreTest, UnknownAgentIsNullopt)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_FALSE(keyOf(keystore, 9999).has_value());
    }

    TEST_F(KeystoreTest, NonNumericIdLineIsSkipped)
    {
        writeFile("abc debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.reload(), 0);
    }

    TEST_F(KeystoreTest, NonNumericIdLineDoesNotBlockOtherEntries)
    {
        writeFile("abc debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n"
                  "3824 debian11 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.reload(), 1);
        EXPECT_TRUE(keyOf(keystore, 3824).has_value());
    }

    TEST_F(KeystoreTest, CommentAndBlankLinesAreSkipped)
    {
        writeFile("# a comment\n"
                  " # another, indented\n"
                  "3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_TRUE(keyOf(keystore, 3824).has_value());
    }

    TEST_F(KeystoreTest, RemovedEntryIsSkipped)
    {
        writeFile("3824 !debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_FALSE(keyOf(keystore, 3824).has_value());
    }

    TEST_F(KeystoreTest, MalformedLineIsSkipped)
    {
        writeFile("3824 debian10 any\n"); // missing key column
        Keystore keystore(m_path);

        EXPECT_FALSE(keyOf(keystore, 3824).has_value());
    }

    // The bearer profile's HS256 key is exactly the 32 bytes of a 64-hex secret. A shorter key is
    // PRESENT but unusable (-> MissingKey, "re-enroll"), and is not counted as loaded.
    TEST_F(KeystoreTest, ShortKeysResolveToAnEmptyKey)
    {
        writeFile("1 agent-16 any 2b7e151628aed2a6abf7158809cf4f3c\n"
                  "2 agent-24 any 2b7e151628aed2a6abf7158809cf4f3c2b7e151628aed2a6\n"
                  "3 agent-32 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n"
                  "4 agent-UP any AB3193E717865907FC0D347FE49F854699D497E441DD7F4D4C48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.reload(), 1); // only the 32-byte lowercase one
        for (const AgentId id : {1u, 2u, 4u})
        {
            const auto key = keyOf(keystore, id);
            ASSERT_TRUE(key.has_value()) << id;
            EXPECT_TRUE(key->empty()) << id;
        }
        const auto usable = keyOf(keystore, 3);
        ASSERT_TRUE(usable.has_value());
        EXPECT_EQ(usable->size(), 32u);
    }

    TEST_F(KeystoreTest, NonHexKeyResolvesToAnEmptyKey)
    {
        writeFile("3824 debian10 any not-hex-at-all\n");
        Keystore keystore(m_path);

        // The entry is still PRESENT (an empty key, not nullopt): that is what lets the auth
        // middleware answer the precise MissingKey rather than the vaguer UnknownAgent.
        const auto key = keyOf(keystore, 3824);
        ASSERT_TRUE(key.has_value());
        EXPECT_TRUE(key->empty());
    }

    // ...but it must not be COUNTED as loaded. Previously a file containing nothing but corrupted
    // keys reported "1 key loaded" while rejecting every request from that agent, which read as a
    // healthy keystore. The count is now what an operator can trust: keys that can authenticate.
    TEST_F(KeystoreTest, CorruptKeyIsNotCountedAsLoaded)
    {
        writeFile("3824 debian10 any not-hex-at-all\n");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.reload(), 0);
        const auto key = keyOf(keystore, 3824);
        ASSERT_TRUE(key.has_value());
        EXPECT_TRUE(key->empty());
    }

    TEST_F(KeystoreTest, ValidAndCorruptKeysAreCountedSeparately)
    {
        writeFile("1 agent-a any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n"
                  "2 agent-b any not-hex-at-all\n");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.reload(), 1); // only the usable one
        EXPECT_FALSE(keyOf(keystore, 1)->empty());
        EXPECT_TRUE(keyOf(keystore, 2)->empty());
    }

    TEST_F(KeystoreTest, AnyRegistrationAllowsEveryAddress)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_TRUE(allowed(keystore, 3824, "10.0.0.7"));
        EXPECT_TRUE(allowed(keystore, 3824, "203.0.113.9"));
        EXPECT_TRUE(allowed(keystore, 3824, "2001:db8::1"));
    }

    TEST_F(KeystoreTest, FixedRegistrationAllowsOnlyThatAddress)
    {
        writeFile("3824 debian10 10.0.0.5 ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_TRUE(allowed(keystore, 3824, "10.0.0.5"));
        EXPECT_FALSE(allowed(keystore, 3824, "10.0.0.6"));
    }

    TEST_F(KeystoreTest, RangeRegistrationAllowsTheWholeRange)
    {
        writeFile("3824 debian10 10.0.0.0/24 ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_TRUE(allowed(keystore, 3824, "10.0.0.7"));
        EXPECT_FALSE(allowed(keystore, 3824, "10.0.1.7"));
    }

    TEST_F(KeystoreTest, UnknownAgentIsNotAllowedFromAnywhere)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_FALSE(allowed(keystore, 9999, "10.0.0.7"));
    }

    TEST_F(KeystoreTest, UnparseableAddressSkipsTheLine)
    {
        // The entry is dropped rather than loaded without a restriction, so the agent is unknown and
        // no address is allowed for it.
        writeFile("3824 debian10 10.0.0.256 ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.reload(), 0);
        EXPECT_FALSE(keyOf(keystore, 3824).has_value());
        EXPECT_FALSE(allowed(keystore, 3824, "10.0.0.256"));
    }

    TEST_F(KeystoreTest, UnparseableAddressDoesNotBlockOtherEntries)
    {
        // One mistyped address costs that agent only. The C keystore calls merror_exit() here, which
        // would take the whole daemon down over this same file.
        writeFile("1 agent-a bogus-address ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n"
                  "2 agent-b any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.reload(), 1);
        EXPECT_FALSE(keyOf(keystore, 1).has_value());
        EXPECT_TRUE(keyOf(keystore, 2).has_value());
    }

    TEST_F(KeystoreTest, AddressRestrictionFollowsAReload)
    {
        writeFile("3824 debian10 10.0.0.5 ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);
        ASSERT_TRUE(allowed(keystore, 3824, "10.0.0.5"));

        writeFile("3824 debian10 10.0.0.9 ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        ASSERT_EQ(keystore.reload(), 1);

        EXPECT_FALSE(allowed(keystore, 3824, "10.0.0.5"));
        EXPECT_TRUE(allowed(keystore, 3824, "10.0.0.9"));
    }

    TEST_F(KeystoreTest, MissingFileLeavesKeystoreEmpty)
    {
        Keystore keystore(m_path + "-does-not-exist");
        EXPECT_FALSE(keyOf(keystore, 3824).has_value());
    }

    // An unreadable file must be distinguishable from an empty one by the return value, so the
    // caller can tell the operator "every request will be rejected" instead of staying silent.
    TEST_F(KeystoreTest, MissingFileReloadReportsUnreadable)
    {
        Keystore keystore(m_path + "-does-not-exist");
        EXPECT_EQ(keystore.reload(), Keystore::kReloadUnreadable);
    }

    // A line whose id column is not numeric is skipped, and skipping it must not be mistaken for a
    // load failure: the rest of the file is still usable.
    TEST_F(KeystoreTest, NonNumericAgentIdIsSkippedWithoutFailingTheReload)
    {
        writeFile("not-a-number agent-x any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n"
                  "7 agent-y any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        EXPECT_EQ(keystore.reload(), 1);
        EXPECT_TRUE(keyOf(keystore, 7).has_value());
    }

    TEST_F(KeystoreTest, ReloadPicksUpChanges)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);
        ASSERT_TRUE(keyOf(keystore, 3824).has_value());

        writeFile("3824 !debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        EXPECT_EQ(keystore.reload(), 0);
        EXPECT_FALSE(keyOf(keystore, 3824).has_value());
    }

    // ---------------------------------------------------------------------------
    // Agent instances
    // ---------------------------------------------------------------------------

    using remoted::auth::AgentInstances;
    using remoted::auth::kInstanceReportIntervalSec;
    using remoted::auth::kInstanceReturnLimit;
    using remoted::auth::kInstanceWindowSec;
    using remoted::auth::kNoAgentInstance;
    using remoted::auth::parseAgentInstance;
    using remoted::auth::recordInstance;

    // Feeds `instances` in a cycle, one request per second from `start`, and returns the second
    // of the first report (-1 if none in `requests` requests).
    std::int64_t
    firstReport(AgentInstances& entry, const std::vector<std::uint64_t>& instances, std::int64_t start, int requests)
    {
        for (int i = 0; i < requests; ++i)
        {
            if (recordInstance(entry, instances[static_cast<std::size_t>(i) % instances.size()], start + i))
            {
                return start + i;
            }
        }
        return -1;
    }

    TEST(AgentInstances, HeaderIsEightCanonicalBytesOrNoInstance)
    {
        EXPECT_EQ(parseAgentInstance("AAECAwQFBgc"), 0x0001020304050607ull);
        for (const char* bad :
             {"", "AAECAwQFBg", "AAECAwQFBgcI", "AAECAwQFBgd", "AAECAwQFBg+", "AAECAwQFBgc=", "AAAAAAAAAAA"})
        {
            EXPECT_EQ(parseAgentInstance(bad), kNoAgentInstance) << bad;
        }
    }

    TEST(AgentInstances, ARestartIsNeverAReturn)
    {
        AgentInstances entry;
        for (std::uint64_t instance = 2; instance <= 60; ++instance)
        {
            EXPECT_FALSE(recordInstance(entry, instance, 1000));
            EXPECT_FALSE(recordInstance(entry, instance, 1001));
        }
    }

    TEST(AgentInstances, TwoAlternatingInstancesAreReportedOnTheFifthReturn)
    {
        AgentInstances entry;
        // Requests 0 and 1 introduce the instances; requests 2..6 are returns 1..5.
        EXPECT_EQ(firstReport(entry, {10, 20}, 1000, 20), 1006);
    }

    TEST(AgentInstances, AnAgentWithoutTheHeaderAndOneWithItAlternateToo)
    {
        AgentInstances entry;
        EXPECT_EQ(firstReport(entry, {kNoAgentInstance, 20}, 1000, 20), 1006);
    }

    TEST(AgentInstances, RequestsWithoutTheHeaderAloneAreNeverReported)
    {
        AgentInstances entry;
        EXPECT_EQ(firstReport(entry, {kNoAgentInstance}, 1000, 500), -1);
    }

    TEST(AgentInstances, EightInstancesInRotationAreReported)
    {
        AgentInstances entry;
        EXPECT_NE(firstReport(entry, {11, 12, 13, 14, 15, 16, 17, 18}, 1000, 40), -1);
    }

    // A request of the stopped process that arrives after the first one of its successor costs two
    // returns. Two restarts like that inside one window are four, below the limit.
    TEST(AgentInstances, LateRequestsOfTwoRestartsAreNotReported)
    {
        AgentInstances entry;
        EXPECT_EQ(firstReport(entry, {10, 20, 10, 20}, 1000, 4), -1); // restart 1, late request of 10
        EXPECT_EQ(firstReport(entry, {20, 30, 20, 30}, 1060, 4), -1); // restart 2, late request of 20
        EXPECT_EQ(firstReport(entry, {30}, 1100, 400), -1);
    }

    TEST(AgentInstances, ReturnsOutsideTheWindowDoNotAddUp)
    {
        AgentInstances entry;
        std::uint64_t instance = 10;
        for (std::int64_t now = 1000; now < 1000 + 20 * (kInstanceWindowSec + 1); now += kInstanceWindowSec / 4 + 1)
        {
            EXPECT_FALSE(recordInstance(entry, instance, now)) << now;
            instance = 30 - instance;
        }
    }

    // Over all agent ids: the first reports of an interval get a line, the rest are counted and the
    // count reaches the first report of a later interval.
    TEST(AgentInstances, LinesOverAllAgentIdsAreBoundedPerInterval)
    {
        using remoted::auth::InstanceReportBudget;
        using remoted::auth::kInstanceReportLinesPerInterval;
        using remoted::auth::takeReportSlot;

        InstanceReportBudget budget;
        for (std::uint32_t i = 0; i < kInstanceReportLinesPerInterval; ++i)
        {
            const auto slot = takeReportSlot(budget, 1000);
            EXPECT_TRUE(slot.listed && !slot.limitReached && slot.unlistedPrevious == 0) << i;
        }
        auto slot = takeReportSlot(budget, 1001);
        EXPECT_TRUE(!slot.listed && slot.limitReached);
        for (int i = 0; i < 6; ++i)
        {
            slot = takeReportSlot(budget, 1000 + kInstanceReportIntervalSec - 1);
            EXPECT_TRUE(!slot.listed && !slot.limitReached);
        }

        slot = takeReportSlot(budget, 1000 + kInstanceReportIntervalSec);
        EXPECT_TRUE(slot.listed);
        EXPECT_EQ(slot.unlistedPrevious, 7u);
        EXPECT_EQ(takeReportSlot(budget, 1001 + kInstanceReportIntervalSec).unlistedPrevious, 0u);

        // A clock that steps back starts a new interval.
        EXPECT_TRUE(takeReportSlot(budget, 500).listed);
    }

    // One line per agent id and interval, and consecutive lines come from different instances.
    TEST(AgentInstances, ReportsArePacedAndAlternateBetweenInstances)
    {
        AgentInstances entry;
        std::vector<std::pair<std::int64_t, std::uint64_t>> reports;
        for (std::int64_t now = 1000; now < 1000 + 4 * kInstanceReportIntervalSec; ++now)
        {
            const std::uint64_t instance = now % 2 == 0 ? 10 : 20;
            if (recordInstance(entry, instance, now))
            {
                reports.emplace_back(now, instance);
            }
        }
        ASSERT_EQ(reports.size(), 4u);
        for (std::size_t i = 1; i < reports.size(); ++i)
        {
            EXPECT_GE(reports[i].first - reports[i - 1].first, kInstanceReportIntervalSec);
            EXPECT_LE(reports[i].first - reports[i - 1].first, kInstanceReportIntervalSec + 2);
            EXPECT_NE(reports[i].second, reports[i - 1].second);
        }
    }

    TEST_F(KeystoreTest, RecordInstanceReportsASharedKeyAndIgnoresUnknownAgents)
    {
        writeFile("001 a any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path);

        for (int i = 0; i < 20; ++i)
        {
            EXPECT_FALSE(keystore.recordInstance(2, 10 + i % 2, 1000 + i));
        }
        bool reported = false;
        for (int i = 0; i < 7; ++i)
        {
            reported = keystore.recordInstance(1, 10 + i % 2, 1000 + i);
        }
        EXPECT_TRUE(reported);
    }

    // Two duplicated agents are reported each on its own.
    TEST_F(KeystoreTest, EachDuplicatedAgentIsReported)
    {
        const std::string key = "ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751";
        writeFile("001 a any " + key + "\n002 b any " + key + "\n");
        Keystore keystore(m_path);

        int reportsOfOne = 0;
        int reportsOfTwo = 0;
        for (int i = 0; i < 40; ++i)
        {
            reportsOfOne += keystore.recordInstance(1, 10 + i % 2, 1000 + i) ? 1 : 0;
            if (i % 4 == 0) // a much quieter pair
            {
                reportsOfTwo += keystore.recordInstance(2, 30 + (i / 4) % 2, 1000 + i) ? 1 : 0;
            }
        }
        EXPECT_EQ(reportsOfOne, 1);
        EXPECT_EQ(reportsOfTwo, 1);
    }

    TEST_F(KeystoreTest, InstancesSurviveAReloadUnlessTheKeyChanges)
    {
        const std::string keyA = "ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751";
        const std::string keyB = "cd3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751";
        writeFile("001 a any " + keyA + "\n");
        Keystore keystore(m_path);

        for (int i = 0; i < 6; ++i) // four returns
        {
            EXPECT_FALSE(keystore.recordInstance(1, 10 + i % 2, 1000 + i));
        }

        // Another agent enrolls: the state of 001 is kept, so the next return is the fifth.
        writeFile("001 a any " + keyA + "\n002 b any " + keyB + "\n");
        ASSERT_EQ(keystore.reload(), 2);
        EXPECT_TRUE(keystore.recordInstance(1, 10, 1006));

        // 001 enrolls again with a new key: what was seen with the old one is dropped.
        writeFile("001 a any " + keyB + "\n");
        ASSERT_EQ(keystore.reload(), 1);
        for (int i = 0; i < 6; ++i)
        {
            EXPECT_FALSE(keystore.recordInstance(1, 10 + i % 2, 2000 + i));
        }
    }

    // ---------------------------------------------------------------------------
    // Hot-reload: background watcher (inotify + fallback poll)
    // ---------------------------------------------------------------------------

    TEST_F(KeystoreTest, HotReloadPicksUpRewriteAutomatically)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path, /*refreshIntervalSeconds=*/1);
        ASSERT_TRUE(keyOf(keystore, 3824).has_value());

        // Rewrite in place -- no manual reload() call. The watcher must pick this up on its own.
        writeFile("9999 debian11 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");

        EXPECT_TRUE(waitFor([&] { return keyOf(keystore, 9999).has_value(); }));
        EXPECT_FALSE(keyOf(keystore, 3824).has_value());
    }

    TEST_F(KeystoreTest, HotReloadSurvivesAtomicReplace)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        Keystore keystore(m_path, /*refreshIntervalSeconds=*/1);
        ASSERT_TRUE(keyOf(keystore, 3824).has_value());

        // Simulate authd/enrollment tooling replacing the file atomically (write to a temp file,
        // then rename() it over the watched path) -- this invalidates the original inotify watch,
        // exercising the re-arm path in drainInotifyEvents().
        const std::string tmpPath = m_path + ".tmp";
        {
            std::ofstream file(tmpPath);
            file << "9999 debian11 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n";
        }
        ASSERT_EQ(rename(tmpPath.c_str(), m_path.c_str()), 0);

        EXPECT_TRUE(waitFor([&] { return keyOf(keystore, 9999).has_value(); }));
        EXPECT_FALSE(keyOf(keystore, 3824).has_value());
    }

    TEST_F(KeystoreTest, WatcherRestsAfterARearm)
    {
        writeFile("3824 debian10 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        // An interval longer than the test: only a working watch can pick up the rewrite.
        Keystore keystore(m_path, /*refreshIntervalSeconds=*/60);

        ASSERT_NO_FATAL_FAILURE(remoted::test::expectSingleRearmAfterMoveSelf(m_path));

        writeFile("9999 debian11 any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n");
        EXPECT_TRUE(waitFor([&] { return keyOf(keystore, 9999).has_value(); }));
    }

    // Races a background writer (repeatedly rewriting the file between two fully-valid but
    // mutually-exclusive contents) against repeated reload() calls, and asserts the in-memory
    // table is never a mix of both -- i.e. reload() never adopts a torn/mid-write snapshot. Each
    // content is internally consistent (agent 111 XOR agent 222); seeing both at once could only
    // happen if a parse read part of one content and part of the other.
    TEST_F(KeystoreTest, ReloadNeverAdoptsATornMixOfTwoValidContents)
    {
        const std::string contentA = "111 hostA any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n";
        const std::string contentB = "222 hostB any ab3193e717865907fc0d347fe49f854699d497e441dd7f4d4c48052334363751\n";
        writeFile(contentA);
        Keystore keystore(m_path);

        std::atomic_bool stop {false};
        std::thread writer(
            [&]
            {
                bool useA = false;
                while (!stop.load())
                {
                    writeFile(useA ? contentA : contentB);
                    useA = !useA;
                }
            });

        const auto raceDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(300);
        while (std::chrono::steady_clock::now() < raceDeadline)
        {
            keystore.reload();
            const bool has111 = keyOf(keystore, 111).has_value();
            const bool has222 = keyOf(keystore, 222).has_value();
            EXPECT_FALSE(has111 && has222) << "keystore adopted a torn read mixing both contents";
        }

        stop.store(true);
        writer.join();
    }

} // namespace
