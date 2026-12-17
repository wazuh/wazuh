/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// The wire matrix keeping itself honest inside the binary: the table of sub-rows against the
// hand-written manifest, the registered test cases against the expected names, the zstd frames
// against the window and size the table pins -- and, at the end of an unfiltered run (or of the
// matrix's own CTest run, which sets WIRE_MATRIX_GATE), a global environment that checks every
// (profile, sub-row) pair was asserted exactly once and every expected case really ran and passed,
// and writes the pairs to the XML report. With WIRE_MATRIX_GATE, the selection itself is checked when
// the run starts: the filter must select every case the manifest names and nothing else (a shard of a
// sharded run checks that it selects nothing else and that every name is registered).

#include "wireCases.hpp"
#include "wireManifest.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdlib>
#include <ctime>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace remoted::test::wire;

namespace
{
    std::set<std::string> registeredTestNames()
    {
        std::set<std::string> names;
        const auto* unit = ::testing::UnitTest::GetInstance();
        for (int i = 0; i < unit->total_test_suite_count(); ++i)
        {
            const auto* suite = unit->GetTestSuite(i);
            for (int j = 0; j < suite->total_test_count(); ++j)
            {
                names.insert(std::string(suite->name()) + "." + suite->GetTestInfo(j)->name());
            }
        }
        return names;
    }

    /// The matrix's CTest run sets WIRE_MATRIX_GATE (to anything but empty or "0").
    bool matrixGate()
    {
        const char* gate = std::getenv("WIRE_MATRIX_GATE");
        return gate != nullptr && *gate != '\0' && std::string(gate) != "0";
    }

    /// GoogleTest's own rule: sharding is on when GTEST_TOTAL_SHARDS is set to more than 1.
    bool sharded()
    {
        const char* total = std::getenv("GTEST_TOTAL_SHARDS");
        if (total == nullptr || *total == '\0')
        {
            return false;
        }
        return std::strtol(total, nullptr, 10) > 1;
    }

    template<typename Container>
    std::string joined(const Container& items)
    {
        std::string out;
        for (const auto& item : items)
        {
            out += "\n  " + item;
        }
        return out;
    }

    /**
     * @brief Runs after an UNFILTERED run (a filtered one is a partial run by definition, so it stays out
     *        of the way), or after any run with WIRE_MATRIX_GATE: every manifest pair asserted exactly
     *        once, every facade pair exactly once, nothing asserted that the manifest does not name, and
     *        every expected case registered, run and passed. Its findings are failures of the run; the
     *        pairs go to the XML report as properties keyed by profile and ID.
     *
     * Without WIRE_MATRIX_GATE it acts only when the filter is the default `*`: any other filter -- a
     * negative one, or one set through GTEST_FILTER -- turns it off. With the gate, the filter is the
     * matrix's own, and WireSelectionGate has checked it selects exactly the manifest's cases. Either
     * way GTEST_TOTAL_SHARDS above 1 turns it off (each shard runs only part of the cases under the
     * same filter). With --gtest_repeat it judges each iteration on its own: the record is emptied when
     * an iteration starts (RecordPerIteration).
     */
    class WireManifestEnvironment final : public ::testing::Environment
    {
    public:
        void TearDown() override
        {
            if ((!matrixGate() && ::testing::GTEST_FLAG(filter) != "*") || sharded())
            {
                return;
            }

            const auto asserted = AssertedSubrows::instance().snapshot();
            const auto profileList = profileNames();
            std::vector<std::string> missing;
            std::vector<std::string> repeated;
            for (const auto& profile : profileList)
            {
                for (const auto& id : manifest::subrowIds())
                {
                    const auto it = asserted.find({profile, id});
                    const int count = it == asserted.end() ? 0 : it->second;
                    if (count == 0)
                    {
                        missing.push_back(profile + "/" + id);
                    }
                    else if (count > 1)
                    {
                        repeated.push_back(profile + "/" + id + " x" + std::to_string(count));
                    }
                }
            }
            // The facade pairs, outside the profiles: each ID once under facadeRecordName().
            const auto& facade = manifest::facadeRecordName();
            for (const auto& id : manifest::facadePairs())
            {
                const auto it = asserted.find({facade, id});
                const int count = it == asserted.end() ? 0 : it->second;
                if (count == 0)
                {
                    missing.push_back(facade + "/" + id);
                }
                else if (count > 1)
                {
                    repeated.push_back(facade + "/" + id + " x" + std::to_string(count));
                }
            }
            std::vector<std::string> unexpected;
            const std::set<std::string> ids(manifest::subrowIds().begin(), manifest::subrowIds().end());
            const std::set<std::string> facadeIds(manifest::facadePairs().begin(), manifest::facadePairs().end());
            const std::set<std::string> profiles(profileList.begin(), profileList.end());
            for (const auto& [pair, count] : asserted)
            {
                const bool facadePair = pair.first == facade && facadeIds.count(pair.second) == 1;
                if (!facadePair && (ids.count(pair.second) == 0 || profiles.count(pair.first) == 0))
                {
                    unexpected.push_back(pair.first + "/" + pair.second);
                }
                ::testing::Test::RecordProperty("wire." + pair.first + "." + pair.second, std::to_string(count));
            }

            EXPECT_TRUE(missing.empty()) << missing.size()
                                         << " sub-row(s) of the manifest were never asserted:" << joined(missing);
            EXPECT_TRUE(repeated.empty()) << "sub-row(s) asserted more than once:" << joined(repeated);
            EXPECT_TRUE(unexpected.empty())
                << "sub-row(s) asserted that the manifest does not name:" << joined(unexpected);

            // The effective result of every expected case: an omitted, skipped or failed one fails here.
            std::map<std::string, const ::testing::TestInfo*> infos;
            const auto* unit = ::testing::UnitTest::GetInstance();
            for (int i = 0; i < unit->total_test_suite_count(); ++i)
            {
                const auto* suite = unit->GetTestSuite(i);
                for (int j = 0; j < suite->total_test_count(); ++j)
                {
                    const auto* info = suite->GetTestInfo(j);
                    infos[std::string(suite->name()) + "." + info->name()] = info;
                }
            }
            std::vector<std::string> notPassed;
            for (const auto& name : manifest::testNames(profileList))
            {
                const auto it = infos.find(name);
                if (it == infos.end())
                {
                    notPassed.push_back(name + " (not registered)");
                }
                else if (!it->second->should_run() || !it->second->is_reportable())
                {
                    notPassed.push_back(name + " (not run)");
                }
                else if (it->second->result()->Skipped())
                {
                    notPassed.push_back(name + " (skipped)");
                }
                else if (!it->second->result()->Passed())
                {
                    notPassed.push_back(name + " (failed)");
                }
            }
            EXPECT_TRUE(notPassed.empty()) << "expected case(s) without a passing run:" << joined(notPassed);
        }
    };

    /// Empties the record of asserted sub-rows when an iteration starts, so a repeated run does not
    /// count the earlier iterations' assertions.
    class RecordPerIteration final : public ::testing::EmptyTestEventListener
    {
    public:
        void OnTestIterationStart(const ::testing::UnitTest&, int) override
        {
            AssertedSubrows::instance().clear();
        }
    };

    /**
     * @brief With WIRE_MATRIX_GATE, checks the selection when an iteration starts: every case the
     *        manifest names is registered and every selected case is one of them, on every shard; on an
     *        unsharded run (sharded(), the rule the environment's teardown follows), also that every case
     *        the manifest names is selected and that the filter selects at least one -- a shard runs only
     *        its part of the selection. Its findings are failures of the run.
     *
     * A listener, not the environment: GoogleTest skips the global environments when the filter selects
     * no case, but still starts the iteration -- so a filter that selects nothing fails here too.
     * Without the variable it does nothing.
     */
    class WireSelectionGate final : public ::testing::EmptyTestEventListener
    {
    public:
        void OnTestIterationStart(const ::testing::UnitTest& unit, int) override
        {
            if (!matrixGate())
            {
                return;
            }
            const auto names = manifest::testNames(profileNames());
            const std::set<std::string> expected(names.begin(), names.end());
            std::set<std::string> registered;
            std::set<std::string> selected;
            for (int i = 0; i < unit.total_test_suite_count(); ++i)
            {
                const auto* suite = unit.GetTestSuite(i);
                for (int j = 0; j < suite->total_test_count(); ++j)
                {
                    const auto* info = suite->GetTestInfo(j);
                    const auto name = std::string(suite->name()) + "." + info->name();
                    registered.insert(name);
                    if (info->should_run())
                    {
                        selected.insert(name);
                    }
                }
            }
            std::vector<std::string> notRegistered;
            std::vector<std::string> notSelected;
            for (const auto& name : names)
            {
                if (registered.count(name) == 0)
                {
                    notRegistered.push_back(name);
                }
                else if (selected.count(name) == 0)
                {
                    notSelected.push_back(name);
                }
            }
            std::vector<std::string> foreign;
            for (const auto& name : selected)
            {
                if (expected.count(name) == 0)
                {
                    foreign.push_back(name);
                }
            }
            EXPECT_TRUE(notRegistered.empty()) << "WIRE_MATRIX_GATE: " << notRegistered.size()
                                               << " case(s) of the manifest not registered:" << joined(notRegistered);
            if (!sharded())
            {
                EXPECT_FALSE(selected.empty())
                    << "WIRE_MATRIX_GATE: the filter '" << ::testing::GTEST_FLAG(filter) << "' selects no case";
                EXPECT_TRUE(notSelected.empty()) << "WIRE_MATRIX_GATE: " << notSelected.size()
                                                 << " case(s) of the manifest not selected by the filter '"
                                                 << ::testing::GTEST_FLAG(filter) << "':" << joined(notSelected);
            }
            EXPECT_TRUE(foreign.empty()) << "WIRE_MATRIX_GATE: case(s) selected that the manifest does not name:"
                                         << joined(foreign);
        }
    };

    // Registered by static initializers: the binary links gtest_main, which owns main().
    ::testing::Environment* const kWireManifestEnvironment =
        ::testing::AddGlobalTestEnvironment(new WireManifestEnvironment);
    const bool kRecordPerIteration = []
    {
        ::testing::UnitTest::GetInstance()->listeners().Append(new RecordPerIteration);
        ::testing::UnitTest::GetInstance()->listeners().Append(new WireSelectionGate);
        return true;
    }();
} // namespace

TEST(WireCasesTest, TheTableMatchesTheManifest)
{
    std::vector<std::string> tableIds;
    for (const auto& wireCase : wireCases())
    {
        ASSERT_FALSE(wireCase.subrows.empty()) << wireCase.id << " has no sub-row";
        for (const auto& row : wireCase.subrows)
        {
            EXPECT_EQ(row.id.rfind(wireCase.id + ".", 0), 0U) << row.id << " is filed under " << wireCase.id;
            EXPECT_TRUE(static_cast<bool>(row.request)) << row.id << " has no request";
            tableIds.push_back(row.id);
        }
    }
    std::vector<std::string> duplicated;
    std::set<std::string> table;
    for (const auto& id : tableIds)
    {
        if (!table.insert(id).second)
        {
            duplicated.push_back(id);
        }
    }
    EXPECT_TRUE(duplicated.empty()) << "IDs repeated in the table:" << joined(duplicated);

    std::set<std::string> manifestIds;
    std::vector<std::string> manifestDuplicated;
    for (const auto& id : manifest::subrowIds())
    {
        if (!manifestIds.insert(id).second)
        {
            manifestDuplicated.push_back(id);
        }
    }
    EXPECT_TRUE(manifestDuplicated.empty()) << "IDs repeated in the manifest:" << joined(manifestDuplicated);

    std::vector<std::string> onlyInTable;
    std::vector<std::string> onlyInManifest;
    std::set_difference(
        table.begin(), table.end(), manifestIds.begin(), manifestIds.end(), std::back_inserter(onlyInTable));
    std::set_difference(
        manifestIds.begin(), manifestIds.end(), table.begin(), table.end(), std::back_inserter(onlyInManifest));
    EXPECT_TRUE(onlyInTable.empty()) << "in the table but not in the manifest:" << joined(onlyInTable);
    EXPECT_TRUE(onlyInManifest.empty()) << "in the manifest but not in the table:" << joined(onlyInManifest);

    // Each case of the table names a test case the manifest expects.
    const auto names = manifest::testNames(profileNames());
    const std::set<std::string> expected(names.begin(), names.end());
    for (const auto& wireCase : wireCases())
    {
        for (const auto& profile : profileNames())
        {
            const auto name = "Backend/" + wireCase.suite + "." + wireCase.testName + "/" + profile;
            EXPECT_EQ(expected.count(name), 1U)
                << wireCase.id << " names " << name << ", which the manifest does not expect";
        }
    }
}

TEST(WireCasesTest, TheExpectedCasesAreRegistered)
{
    const auto registered = registeredTestNames();
    std::vector<std::string> missing;
    for (const auto& name : manifest::testNames(profileNames()))
    {
        if (registered.count(name) == 0)
        {
            missing.push_back(name);
        }
    }
    EXPECT_TRUE(missing.empty()) << missing.size()
                                 << " expected case(s) not registered in this binary:" << joined(missing);
}

TEST(WireCasesTest, TheZstdFramesDeclareTheirWindowAndSize)
{
    for (const auto& frame : cases::allFrames())
    {
        std::string bytes;
        ASSERT_NO_THROW(bytes = makeFrame(frame)) << frame.id;
        const auto check = checkFrame(frame, bytes);
        EXPECT_TRUE(check.ok) << frame.id << ": " << check.error;
        if (frame.shape == FrameSpec::Shape::Corrupt)
        {
            continue;
        }
        EXPECT_EQ(check.window, *frame.expectedWindow) << frame.id;
        EXPECT_EQ(check.sizeDeclared, frame.expectedContentSize.has_value()) << frame.id;
        if (frame.expectedContentSize)
        {
            EXPECT_EQ(check.contentSize, *frame.expectedContentSize) << frame.id;
        }
        // Compressible content: what goes on the wire is far smaller than what it decodes to.
        EXPECT_LT(bytes.size(), frame.plain().size()) << frame.id;
    }

    // The 64 KiB-window frame without a declared size is the one whose reservation G5 relies on.
    EXPECT_EQ(ZSTD_decodingBufferSize_min(64 * 1024, ZSTD_CONTENTSIZE_UNKNOWN), 196672U);

    // A frame that does not match what the table pins is a generation failure, not a server answer.
    auto wrong = cases::statelessDeclaredFrame();
    wrong.expectedWindow = 1024;
    EXPECT_THROW(makeFrame(wrong), GenerationError);
    const auto undeclared = cases::statelessUndeclaredFrame();
    auto claimsSize = undeclared;
    claimsSize.expectedContentSize = 4096;
    EXPECT_FALSE(checkFrame(claimsSize, makeFrame(undeclared)).ok);
}

TEST(WireCasesTest, TheImfFixdateParserRejectsWhatDoesNotRoundTrip)
{
    // A real date, with the day of the week it falls on.
    const auto valid = detail::parseImfFixdate("Thu, 17 Dec 2026 10:20:30 GMT");
    ASSERT_TRUE(valid.has_value());
    EXPECT_EQ(*valid, static_cast<std::time_t>(1797502830));
    EXPECT_TRUE(detail::parseImfFixdate("Sun, 06 Nov 1994 08:49:37 GMT").has_value());
    EXPECT_TRUE(detail::parseImfFixdate("Thu, 29 Feb 2024 23:59:59 GMT").has_value());

    // The wrong day of the week for an otherwise valid date.
    EXPECT_FALSE(detail::parseImfFixdate("Mon, 17 Dec 2026 10:20:30 GMT").has_value());
    // Fields timegm() would normalize into another date.
    EXPECT_FALSE(detail::parseImfFixdate("Wed, 31 Feb 2026 10:20:30 GMT").has_value());
    EXPECT_FALSE(detail::parseImfFixdate("Thu, 17 Dec 2026 25:00:00 GMT").has_value());
    EXPECT_FALSE(detail::parseImfFixdate("Thu, 17 Dec 2026 10:60:00 GMT").has_value());
    EXPECT_FALSE(detail::parseImfFixdate("Thu, 00 Dec 2026 10:20:30 GMT").has_value());
    EXPECT_FALSE(detail::parseImfFixdate("Thu, 29 Feb 2025 10:20:30 GMT").has_value());
    // Not the format at all.
    EXPECT_FALSE(detail::parseImfFixdate("Thu, 17 Dec 2026 10:20:30 UTC").has_value());
}
