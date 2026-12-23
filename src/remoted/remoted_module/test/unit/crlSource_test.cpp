/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/**
 * @file crlSource_test.cpp
 * @brief What `crl.pem` turns into: only the CRLs a certificate of the CURRENT bundle signed,
 *        re-serialised, with their content digest; the last good set kept through a damaged file
 *        or an unusable bundle; a missing or emptied file serving nothing at once; drops reaching
 *        exactly one snapshot(); a warning per present cause on every reread, whoever asked.
 *
 * Real CRLs and certificates throughout (testCrls.hpp), real files under a mkdtemp directory: the
 * point of the class is what ca_bundle makes of the bytes. The reader wraps readFileBounded() to
 * count reads per path and to inject failures that root would otherwise ignore; the clock is moved
 * by hand; the warnings go to a recording sink.
 */

#include <gtest/gtest.h>

#include "ca_bundle/ca_bundle.hpp"
#include "common/logThrottle.hpp"
#include "http_server/caCertificateSource.hpp"
#include "http_server/crlSource.hpp"
#include "http_server/fileRead.hpp"
#include "testCrls.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using remoted::common::LogThrottle;
using remoted::http::CaCertificateSource;
using remoted::http::CrlSnapshot;
using remoted::http::CrlSource;
using remoted::http::describeReadFailure;
using remoted::http::ReadFailure;
using remoted::http::readFileBounded;
using remoted::http::ReadResult;
using remoted::http::ReadStatus;
using remoted::test::crls::canonicalOf;
using remoted::test::crls::makeCrl;
using remoted::test::crls::makeCrlOf;
using remoted::test::crls::makeInvertedPair;
using remoted::test::crls::makeTestCa;
using remoted::test::crls::pairIsInverted;
using remoted::test::crls::recomputedDigestOfPem;
using remoted::test::crls::replaceFile;
using remoted::test::crls::setOf;
using remoted::test::crls::TempDir;
using remoted::test::crls::TestCa;
using remoted::test::crls::writeCrlFile;
using remoted::test::crls::X509CrlPtr;
using namespace std::chrono_literals;

namespace
{
    constexpr auto kKeepPrefix = "CRL: keeping the last good CRL set: ";
    constexpr auto kNonePrefix = "CRL: no CRL is served: ";

    std::string droppedLine(std::uint64_t count)
    {
        return "CRL: " + std::to_string(count) +
               " CRL(s) of crl.pem are not being served: not signed by any certificate of the CA bundle";
    }

    /**
     * @brief A FileReader over readFileBounded() that records every call (path and cap) and fails
     *        a path on demand. The state is shared, so the copy the source holds and the test's
     *        see the same calls; a mutex makes it safe for the concurrent tests.
     */
    struct RecordingReader
    {
        struct Call
        {
            std::string path;
            std::size_t maxBytes;
        };

        struct State
        {
            std::mutex mutex;
            std::vector<Call> calls;
            std::map<std::string, ReadResult> forced;
        };

        std::shared_ptr<State> state {std::make_shared<State>()};

        ReadResult operator()(const std::string& path, std::size_t maxBytes, std::string& contents) const
        {
            {
                std::lock_guard<std::mutex> lock {state->mutex};
                state->calls.push_back({path, maxBytes});
                const auto forced = state->forced.find(path);
                if (forced != state->forced.end())
                {
                    contents.clear();
                    return forced->second;
                }
            }
            return readFileBounded(path, maxBytes, contents);
        }

        void fail(const std::string& path, ReadStatus status, int error) const
        {
            std::lock_guard<std::mutex> lock {state->mutex};
            state->forced[path] = ReadResult {status, error};
        }

        void heal(const std::string& path) const
        {
            std::lock_guard<std::mutex> lock {state->mutex};
            state->forced.erase(path);
        }

        std::vector<Call> calls() const
        {
            std::lock_guard<std::mutex> lock {state->mutex};
            return state->calls;
        }

        std::size_t callsFor(const std::string& path) const
        {
            std::lock_guard<std::mutex> lock {state->mutex};
            return static_cast<std::size_t>(std::count_if(
                state->calls.begin(), state->calls.end(), [&](const Call& call) { return call.path == path; }));
        }

        std::size_t total() const
        {
            std::lock_guard<std::mutex> lock {state->mutex};
            return state->calls.size();
        }
    };

    /// A clock the test moves by hand.
    struct ManualClock
    {
        std::shared_ptr<std::atomic<std::int64_t>> offsetNs {std::make_shared<std::atomic<std::int64_t>>(0)};
        std::chrono::steady_clock::time_point base {std::chrono::steady_clock::now()};

        std::chrono::steady_clock::time_point operator()() const
        {
            return base + std::chrono::nanoseconds {offsetNs->load()};
        }

        void advance(std::chrono::nanoseconds by) const
        {
            offsetNs->fetch_add(by.count());
        }
    };

    /// The WarningSink of the tests: every line, in order, behind its own mutex (it may be called
    /// from several threads at once).
    struct WarningRecorder
    {
        struct State
        {
            std::mutex mutex;
            std::vector<std::string> lines;
        };

        std::shared_ptr<State> state {std::make_shared<State>()};

        void operator()(const std::string& line) const
        {
            std::lock_guard<std::mutex> lock {state->mutex};
            state->lines.push_back(line);
        }

        std::vector<std::string> lines() const
        {
            std::lock_guard<std::mutex> lock {state->mutex};
            return state->lines;
        }

        std::size_t count() const
        {
            return lines().size();
        }

        /// The lines recorded after the first @p from.
        std::vector<std::string> since(std::size_t from) const
        {
            const auto all = lines();
            return {all.begin() + static_cast<std::ptrdiff_t>(std::min(from, all.size())), all.end()};
        }
    };

    /// A throwaway bundle directory with its reader, clock and sink, and a source over it.
    struct Env
    {
        TempDir dir {"wazuh-crlsource-test"};
        std::string bundlePath {dir.file("root-ca.pem")};
        std::string crlPath {dir.file("crl.pem")};
        RecordingReader reader;
        ManualClock clock;
        WarningRecorder warnings;

        std::unique_ptr<CrlSource> makeSource(std::chrono::nanoseconds warnWindow = LogThrottle::kDefaultWindow) const
        {
            return std::make_unique<CrlSource>(bundlePath, reader, clock, warnings, warnWindow);
        }

        void writeBundle(std::initializer_list<const X509*> certificates) const
        {
            replaceFile(bundlePath, remoted::test::crls::bundleOf(certificates));
        }

        void writeCrls(std::initializer_list<const X509CrlPtr*> crls) const
        {
            writeCrlFile(crlPath, setOf(crls));
        }
    };

    std::string servedPem(std::initializer_list<const X509CrlPtr*> crls)
    {
        return canonicalOf(setOf(crls));
    }

    std::string digestOf(std::initializer_list<const X509CrlPtr*> crls)
    {
        return ca_bundle::crlContentSha256(setOf(crls));
    }

    void expectNoFlags(const CrlSnapshot& snapshot)
    {
        EXPECT_FALSE(snapshot.crlReadFailure.has_value());
        EXPECT_FALSE(snapshot.crlMalformed);
        EXPECT_FALSE(snapshot.bundleReadFailure.has_value());
        EXPECT_FALSE(snapshot.bundleMalformed);
    }

    void expectEmpty(const CrlSnapshot& snapshot)
    {
        EXPECT_TRUE(snapshot.pem.empty());
        EXPECT_FALSE(snapshot.digest.has_value());
        EXPECT_EQ(snapshot.droppedNow, 0U);
    }

    /// Two CAs that go in the bundle (A and C) and two that never do (B and a homonym of A).
    struct Pki
    {
        TestCa a {makeTestCa("crl-test-ca-a", "\x0a-key-a")};
        TestCa c {makeTestCa("crl-test-ca-c", "\x0c-key-c")};
        TestCa b {makeTestCa("crl-test-ca-b", "\x0b-key-b")};
        TestCa aHomonym {makeTestCa("crl-test-ca-a", "\x0a-key-a-other")};
        X509CrlPtr crlA {makeCrlOf(a)};
        X509CrlPtr crlC {makeCrlOf(c)};
        X509CrlPtr crlB {makeCrlOf(b)};
    };
} // namespace

TEST(CrlSource, NoFileMeansEmptyAndNoBundleRead)
{
    Pki pki;
    Env env;
    env.writeBundle({pki.a.certificate.get()});
    auto source = env.makeSource();

    // The CRL file is the one next to the bundle, whatever the bundle is called.
    ASSERT_EQ(ca_bundle::crlPathFor(env.bundlePath).string(), env.crlPath);

    for (int call = 0; call < 5; ++call)
    {
        const auto snapshot = source->snapshot();
        expectEmpty(snapshot);
        expectNoFlags(snapshot);
        EXPECT_EQ(snapshot.droppedPending, 0U);
    }
    for (int call = 0; call < 5; ++call)
    {
        env.clock.advance(CrlSource::kDescriptorRefresh);
        EXPECT_FALSE(source->descriptor().digest.has_value()) << "call " << call;
    }

    // The point of the row: no crl.pem costs the bundle nothing, however often it is asked.
    EXPECT_EQ(env.reader.callsFor(env.bundlePath), 0U);
    const auto calls = env.reader.calls();
    ASSERT_EQ(calls.size(), 10U);
    for (const auto& call : calls)
    {
        EXPECT_EQ(call.path, env.crlPath);
        EXPECT_EQ(call.maxBytes, ca_bundle::kMaxCrlBytes);
    }
    EXPECT_TRUE(env.warnings.lines().empty());
}

TEST(CrlSource, EmptyBundlePathNeverReads)
{
    RecordingReader reader;
    ManualClock clock;
    WarningRecorder warnings;
    CrlSource source {"", reader, clock, warnings, std::chrono::nanoseconds {0}};

    for (int call = 0; call < 3; ++call)
    {
        const auto snapshot = source.snapshot();
        expectEmpty(snapshot);
        expectNoFlags(snapshot);
        EXPECT_EQ(snapshot.droppedPending, 0U);
        clock.advance(CrlSource::kDescriptorRefresh);
        EXPECT_FALSE(source.descriptor().digest.has_value());
    }

    // Not even a relative "crl.pem" in the working directory.
    EXPECT_EQ(reader.total(), 0U);
    EXPECT_TRUE(warnings.lines().empty());
}

TEST(CrlSource, ServesWhatTheBundleSigned)
{
    Pki pki;
    Env env;
    env.writeBundle({pki.a.certificate.get()});
    env.writeCrls({&pki.crlA});
    auto source = env.makeSource();

    const auto first = source->snapshot();
    EXPECT_EQ(first.pem, servedPem({&pki.crlA}));
    ASSERT_TRUE(first.digest.has_value());
    EXPECT_EQ(*first.digest, digestOf({&pki.crlA}));
    EXPECT_EQ(*first.digest, recomputedDigestOfPem(first.pem));
    EXPECT_EQ(first.droppedNow, 0U);
    expectNoFlags(first);

    // Both files were read, each with its own cap: 64 KiB for crl.pem, 1 MiB for the bundle.
    std::size_t bundleReads = 0;
    for (const auto& call : env.reader.calls())
    {
        if (call.path == env.bundlePath)
        {
            ++bundleReads;
            EXPECT_EQ(call.maxBytes, CaCertificateSource::kMaxBytes);
            EXPECT_EQ(call.maxBytes, 1024U * 1024U);
        }
        else
        {
            EXPECT_EQ(call.path, env.crlPath);
            EXPECT_EQ(call.maxBytes, ca_bundle::kMaxCrlBytes);
        }
    }
    EXPECT_EQ(bundleReads, 1U);

    // Same bytes on both sides: the same answer.
    const auto second = source->snapshot();
    EXPECT_EQ(second.pem, first.pem);
    EXPECT_EQ(second.digest, first.digest);
    EXPECT_TRUE(env.warnings.lines().empty());
}

TEST(CrlSource, DropsWhatNoBundleCertificateSigned)
{
    Pki pki;
    // (iii) names A and claims A's key identifier, but another key signed it.
    const auto forgedKey = remoted::test::makeTestKey();
    const auto forged = makeCrl(pki.a.name.c_str(), forgedKey.get(), pki.a.keyId, {"9"}, std::string {"1"});
    const auto homonym = makeCrlOf(pki.aHomonym);

    struct Scenario
    {
        const char* name;
        const X509CrlPtr* invalid;
        // The forged CRL has A's IssuerId, and a canonical file cannot hold two CRLs of one issuer:
        // its valid companion comes from C, the bundle's other CA.
        const X509CrlPtr* companion;
    };
    const Scenario scenarios[] = {{"foreign CA", &pki.crlB, &pki.crlA},
                                  {"homonym of A", &homonym, &pki.crlA},
                                  {"A's name and AKI, another key", &forged, &pki.crlC}};

    for (const auto& scenario : scenarios)
    {
        SCOPED_TRACE(scenario.name);
        Env env;
        env.writeBundle({pki.a.certificate.get(), pki.c.certificate.get()});
        env.writeCrls({scenario.companion, scenario.invalid});
        auto source = env.makeSource();

        const auto withValid = source->snapshot();
        EXPECT_EQ(withValid.pem, servedPem({scenario.companion}));
        ASSERT_TRUE(withValid.digest.has_value());
        EXPECT_EQ(*withValid.digest, digestOf({scenario.companion}));
        EXPECT_EQ(withValid.droppedNow, 1U);
        EXPECT_EQ(withValid.droppedPending, 1U);

        // Per evaluation, not per call: the same files are a cache hit, which drops nothing again.
        const auto again = source->snapshot();
        EXPECT_EQ(again.droppedNow, 1U);
        EXPECT_EQ(again.droppedPending, 0U);

        // Alone: nothing is served, and that is not the digest of an empty set.
        env.writeCrls({scenario.invalid});
        const auto alone = source->snapshot();
        EXPECT_TRUE(alone.pem.empty());
        EXPECT_FALSE(alone.digest.has_value());
        EXPECT_EQ(alone.droppedNow, 1U);
        EXPECT_EQ(alone.droppedPending, 1U);
        EXPECT_EQ(source->snapshot().droppedPending, 0U);
    }
}

TEST(CrlSource, KeepsTheLastGoodSet)
{
    Pki pki;
    Env env;
    env.writeBundle({pki.a.certificate.get()});
    env.writeCrls({&pki.crlA, &pki.crlB});
    const auto good = canonicalOf(setOf({&pki.crlA, &pki.crlB}));
    auto source = env.makeSource();

    const auto served = source->snapshot();
    ASSERT_TRUE(served.digest.has_value());
    ASSERT_EQ(served.droppedNow, 1U);
    ASSERT_EQ(served.droppedPending, 1U);

    const auto expectKept = [&](const CrlSnapshot& snapshot)
    {
        EXPECT_EQ(snapshot.pem, served.pem);
        EXPECT_EQ(snapshot.digest, served.digest);
        EXPECT_EQ(snapshot.droppedNow, served.droppedNow);
        EXPECT_EQ(snapshot.droppedPending, 0U);
        EXPECT_FALSE(snapshot.bundleReadFailure.has_value());
        EXPECT_FALSE(snapshot.bundleMalformed);
    };
    const auto bundleReadsDuring = [&](const std::function<CrlSnapshot()>& call)
    {
        const auto before = env.reader.callsFor(env.bundlePath);
        auto snapshot = call();
        EXPECT_EQ(env.reader.callsFor(env.bundlePath), before) << "the bundle was read for a crl.pem it never needed";
        return snapshot;
    };

    {
        SCOPED_TRACE("not canonical");
        replaceFile(env.crlPath, remoted::test::crls::nonCanonicalOf(setOf({&pki.crlA, &pki.crlB})));
        const auto snapshot = bundleReadsDuring([&] { return source->snapshot(); });
        expectKept(snapshot);
        EXPECT_TRUE(snapshot.crlMalformed);
        EXPECT_FALSE(snapshot.crlReadFailure.has_value());

        replaceFile(env.crlPath, good);
        const auto restored = source->snapshot();
        expectKept(restored);
        expectNoFlags(restored);
    }
    {
        SCOPED_TRACE("over kMaxCrlBytes");
        replaceFile(env.crlPath, std::string(ca_bundle::kMaxCrlBytes + 1, '\n'));
        const auto snapshot = bundleReadsDuring([&] { return source->snapshot(); });
        expectKept(snapshot);
        ASSERT_TRUE(snapshot.crlReadFailure.has_value());
        EXPECT_EQ(snapshot.crlReadFailure->status, ReadStatus::TooLarge);
        EXPECT_EQ(snapshot.crlReadFailure->consecutive, 1U);
        EXPECT_FALSE(snapshot.crlMalformed);

        replaceFile(env.crlPath, good);
        expectNoFlags(source->snapshot());
    }
    {
        SCOPED_TRACE("a directory in its place");
        ASSERT_EQ(::unlink(env.crlPath.c_str()), 0);
        ASSERT_EQ(::mkdir(env.crlPath.c_str(), 0755), 0);
        const auto snapshot = bundleReadsDuring([&] { return source->snapshot(); });
        expectKept(snapshot);
        ASSERT_TRUE(snapshot.crlReadFailure.has_value());
        EXPECT_EQ(snapshot.crlReadFailure->status, ReadStatus::ReadError);
        EXPECT_EQ(snapshot.crlReadFailure->error, EISDIR);
        EXPECT_EQ(snapshot.crlReadFailure->consecutive, 1U);

        ASSERT_EQ(::rmdir(env.crlPath.c_str()), 0);
        replaceFile(env.crlPath, good);
        expectNoFlags(source->snapshot());
    }
    {
        SCOPED_TRACE("EACCES twice, then healed, then again");
        env.reader.fail(env.crlPath, ReadStatus::CannotOpen, EACCES);
        const auto once = bundleReadsDuring([&] { return source->snapshot(); });
        expectKept(once);
        ASSERT_TRUE(once.crlReadFailure.has_value());
        EXPECT_EQ(once.crlReadFailure->status, ReadStatus::CannotOpen);
        EXPECT_EQ(once.crlReadFailure->error, EACCES);
        EXPECT_EQ(once.crlReadFailure->consecutive, 1U);

        const auto twice = bundleReadsDuring([&] { return source->snapshot(); });
        expectKept(twice);
        ASSERT_TRUE(twice.crlReadFailure.has_value());
        EXPECT_EQ(twice.crlReadFailure->consecutive, 2U);

        env.reader.heal(env.crlPath);
        const auto healed = source->snapshot();
        expectKept(healed);
        expectNoFlags(healed);

        env.reader.fail(env.crlPath, ReadStatus::CannotOpen, EACCES);
        const auto again = source->snapshot();
        ASSERT_TRUE(again.crlReadFailure.has_value());
        EXPECT_EQ(again.crlReadFailure->consecutive, 1U);
        env.reader.heal(env.crlPath);
    }
}

TEST(CrlSource, AMissingFileClearsAtOnce)
{
    Pki pki;
    Env env;
    env.writeBundle({pki.a.certificate.get()});
    env.writeCrls({&pki.crlA, &pki.crlB});
    auto source = env.makeSource();

    const auto served = source->snapshot();
    ASSERT_TRUE(served.digest.has_value());
    ASSERT_EQ(served.droppedPending, 1U);

    ASSERT_EQ(::unlink(env.crlPath.c_str()), 0);
    const auto bundleReads = env.reader.callsFor(env.bundlePath);
    const auto gone = source->snapshot();
    expectEmpty(gone);
    expectNoFlags(gone);
    EXPECT_EQ(gone.droppedPending, 0U);
    EXPECT_EQ(env.reader.callsFor(env.bundlePath), bundleReads);

    // The file comes back: served again (the forgotten key means it is evaluated again).
    env.writeCrls({&pki.crlA, &pki.crlB});
    const auto back = source->snapshot();
    EXPECT_EQ(back.pem, served.pem);
    EXPECT_EQ(back.digest, served.digest);
    EXPECT_EQ(back.droppedNow, 1U);
    EXPECT_EQ(back.droppedPending, 1U);

    // After an EACCES, a missing file still clears at once, and both failure counts restart.
    env.reader.fail(env.crlPath, ReadStatus::CannotOpen, EACCES);
    const auto denied = source->snapshot();
    ASSERT_TRUE(denied.crlReadFailure.has_value());
    EXPECT_EQ(denied.crlReadFailure->consecutive, 1U);
    EXPECT_EQ(denied.digest, served.digest);
    env.reader.heal(env.crlPath);
    ASSERT_EQ(::unlink(env.crlPath.c_str()), 0);
    const auto clearedAfterDenial = source->snapshot();
    expectEmpty(clearedAfterDenial);
    expectNoFlags(clearedAfterDenial);
    EXPECT_EQ(clearedAfterDenial.droppedPending, 0U);

    env.reader.fail(env.crlPath, ReadStatus::CannotOpen, EACCES);
    const auto deniedAgain = source->snapshot();
    ASSERT_TRUE(deniedAgain.crlReadFailure.has_value());
    EXPECT_EQ(deniedAgain.crlReadFailure->consecutive, 1U);
    env.reader.heal(env.crlPath);

    // The bundle's count restarts too.
    env.writeCrls({&pki.crlA});
    ASSERT_EQ(::unlink(env.bundlePath.c_str()), 0);
    const auto noBundle = source->snapshot();
    ASSERT_TRUE(noBundle.bundleReadFailure.has_value());
    EXPECT_EQ(noBundle.bundleReadFailure->consecutive, 1U);
    ASSERT_EQ(::unlink(env.crlPath.c_str()), 0);
    expectNoFlags(source->snapshot());
    env.writeCrls({&pki.crlA});
    const auto noBundleAgain = source->snapshot();
    ASSERT_TRUE(noBundleAgain.bundleReadFailure.has_value());
    EXPECT_EQ(noBundleAgain.bundleReadFailure->status, ReadStatus::CannotOpen);
    EXPECT_EQ(noBundleAgain.bundleReadFailure->error, ENOENT);
    EXPECT_EQ(noBundleAgain.bundleReadFailure->consecutive, 1U);

    // A missing crl.pem is the normal state: it warns nothing.
    for (const auto& line : env.warnings.lines())
    {
        EXPECT_EQ(line.find("crl.pem cannot be opened (No such file"), std::string::npos) << line;
    }
}

TEST(CrlSource, AnEmptiedFileClearsAtOnce)
{
    Pki pki;
    Env env;
    env.writeBundle({pki.a.certificate.get()});
    env.writeCrls({&pki.crlA, &pki.crlB});
    auto source = env.makeSource();

    const auto served = source->snapshot();
    ASSERT_TRUE(served.digest.has_value());
    ASSERT_EQ(served.droppedPending, 1U);

    // Zero bytes, written the way the tool writes it: serializeCrls() of the empty set.
    env.writeCrls({});
    const auto bundleReads = env.reader.callsFor(env.bundlePath);
    const auto emptied = source->snapshot();
    expectEmpty(emptied);
    expectNoFlags(emptied);
    EXPECT_EQ(emptied.droppedPending, 0U);
    EXPECT_EQ(env.reader.callsFor(env.bundlePath), bundleReads);

    env.writeCrls({&pki.crlA, &pki.crlB});
    const auto back = source->snapshot();
    EXPECT_EQ(back.pem, served.pem);
    EXPECT_EQ(back.digest, served.digest);
    EXPECT_EQ(back.droppedPending, 1U);

    env.reader.fail(env.crlPath, ReadStatus::CannotOpen, EACCES);
    const auto denied = source->snapshot();
    ASSERT_TRUE(denied.crlReadFailure.has_value());
    EXPECT_EQ(denied.crlReadFailure->consecutive, 1U);
    env.reader.heal(env.crlPath);
    env.writeCrls({});
    const auto clearedAfterDenial = source->snapshot();
    expectEmpty(clearedAfterDenial);
    expectNoFlags(clearedAfterDenial);
    EXPECT_EQ(clearedAfterDenial.droppedPending, 0U);

    env.reader.fail(env.crlPath, ReadStatus::CannotOpen, EACCES);
    const auto deniedAgain = source->snapshot();
    ASSERT_TRUE(deniedAgain.crlReadFailure.has_value());
    EXPECT_EQ(deniedAgain.crlReadFailure->consecutive, 1U);
    env.reader.heal(env.crlPath);

    env.writeCrls({&pki.crlA});
    const auto servedAgain = source->snapshot();
    EXPECT_EQ(servedAgain.pem, servedPem({&pki.crlA}));
    EXPECT_EQ(servedAgain.digest, digestOf({&pki.crlA}));
}

TEST(CrlSource, FollowsTheBundle)
{
    const auto pair = makeInvertedPair("crl-follow");
    ASSERT_TRUE(pairIsInverted(pair)) << "could not build two CRLs whose DER order inverts their IssuerId order";
    const auto* caA = pair.first.certificate.get();
    const auto* caB = pair.second.certificate.get();

    Env env;
    env.writeBundle({caA, caB});
    env.writeCrls({&pair.firstCrl});
    auto source = env.makeSource();

    const auto single = source->snapshot();
    ASSERT_TRUE(single.digest.has_value());
    EXPECT_EQ(*single.digest, recomputedDigestOfPem(single.pem));
    EXPECT_EQ(single.droppedPending, 0U);

    // The bundle loses A: same crl.pem, but nothing signs it any more.
    env.writeBundle({caB});
    const auto lost = source->snapshot();
    EXPECT_TRUE(lost.pem.empty());
    EXPECT_FALSE(lost.digest.has_value());
    EXPECT_EQ(lost.droppedNow, 1U);
    EXPECT_EQ(lost.droppedPending, 1U);

    // ...and gets it back.
    env.writeBundle({caA, caB});
    const auto regained = source->snapshot();
    EXPECT_EQ(regained.pem, single.pem);
    EXPECT_EQ(regained.digest, single.digest);

    // Two CRLs: the body is in IssuerId order, the digest in DER order -- not the same order.
    env.writeCrls({&pair.secondCrl, &pair.firstCrl});
    const auto both = source->snapshot();
    ASSERT_TRUE(both.digest.has_value());
    EXPECT_EQ(both.pem, servedPem({&pair.firstCrl, &pair.secondCrl}));
    EXPECT_EQ(*both.digest, recomputedDigestOfPem(both.pem));
    EXPECT_NE(*both.digest, remoted::test::crls::digestInTextOrder(both.pem));

    // The bundle loses B: same crl.pem bytes, a different served set, a different digest.
    env.writeBundle({caA});
    const auto onlyA = source->snapshot();
    ASSERT_TRUE(onlyA.digest.has_value());
    EXPECT_NE(*onlyA.digest, *both.digest);
    EXPECT_EQ(onlyA.pem, servedPem({&pair.firstCrl}));
    EXPECT_EQ(*onlyA.digest, recomputedDigestOfPem(servedPem({&pair.firstCrl})));
    EXPECT_EQ(*onlyA.digest, *single.digest);
    EXPECT_EQ(onlyA.droppedNow, 1U);
}

TEST(CrlSource, KeepsTheLastValidatedSetWhenTheBundleIsUnusable)
{
    Pki pki;
    Env env;
    env.writeBundle({pki.a.certificate.get()});
    env.writeCrls({&pki.crlA});
    const auto goodBundle = remoted::test::crls::bundleOf({pki.a.certificate.get()});
    auto source = env.makeSource();

    const auto served = source->snapshot();
    ASSERT_TRUE(served.digest.has_value());

    const auto expectKept = [&](const CrlSnapshot& snapshot)
    {
        EXPECT_EQ(snapshot.pem, served.pem);
        EXPECT_EQ(snapshot.digest, served.digest);
        EXPECT_FALSE(snapshot.crlReadFailure.has_value());
        EXPECT_FALSE(snapshot.crlMalformed);
    };

    {
        SCOPED_TRACE("bundle removed");
        ASSERT_EQ(::unlink(env.bundlePath.c_str()), 0);
        const auto snapshot = source->snapshot();
        expectKept(snapshot);
        ASSERT_TRUE(snapshot.bundleReadFailure.has_value());
        EXPECT_EQ(snapshot.bundleReadFailure->status, ReadStatus::CannotOpen);
        EXPECT_EQ(snapshot.bundleReadFailure->error, ENOENT);
        EXPECT_EQ(snapshot.bundleReadFailure->consecutive, 1U);
        EXPECT_FALSE(snapshot.bundleMalformed);
        const auto again = source->snapshot();
        expectKept(again);
        ASSERT_TRUE(again.bundleReadFailure.has_value());
        EXPECT_EQ(again.bundleReadFailure->consecutive, 2U);
        replaceFile(env.bundlePath, goodBundle);
        expectNoFlags(source->snapshot());
    }
    {
        SCOPED_TRACE("bundle over 1 MiB");
        replaceFile(env.bundlePath, std::string(CaCertificateSource::kMaxBytes + 1, '\n'));
        const auto snapshot = source->snapshot();
        expectKept(snapshot);
        ASSERT_TRUE(snapshot.bundleReadFailure.has_value());
        EXPECT_EQ(snapshot.bundleReadFailure->status, ReadStatus::TooLarge);
        // The Ok read after the restore reset the count: this failure is the first in a row.
        EXPECT_EQ(snapshot.bundleReadFailure->consecutive, 1U);
        EXPECT_FALSE(snapshot.bundleMalformed);
        replaceFile(env.bundlePath, goodBundle);
        expectNoFlags(source->snapshot());
    }
    {
        SCOPED_TRACE("bundle not well formed");
        replaceFile(env.bundlePath, remoted::test::crls::malformedBundleOf(pki.a.certificate.get()));
        const auto snapshot = source->snapshot();
        expectKept(snapshot);
        EXPECT_TRUE(snapshot.bundleMalformed);
        EXPECT_FALSE(snapshot.bundleReadFailure.has_value());
        replaceFile(env.bundlePath, goodBundle);
        expectNoFlags(source->snapshot());
    }
}

TEST(CrlSource, ANewFileSeenWhileTheBundleWasUnreadableIsEvaluatedLater)
{
    Pki pki;
    Env env;
    env.writeBundle({pki.a.certificate.get()});
    env.writeCrls({&pki.crlA});
    auto source = env.makeSource();

    const auto old = source->snapshot();
    ASSERT_TRUE(old.digest.has_value());

    const auto aside = env.bundlePath + ".aside";
    ASSERT_EQ(std::rename(env.bundlePath.c_str(), aside.c_str()), 0);
    const auto newer = makeCrlOf(pki.a, {"1", "2"}, "2");
    env.writeCrls({&newer});

    const auto during = source->snapshot();
    EXPECT_EQ(during.pem, old.pem);
    EXPECT_EQ(during.digest, old.digest);
    ASSERT_TRUE(during.bundleReadFailure.has_value());

    // The bundle comes back with the very same bytes it had when the old file was evaluated.
    ASSERT_EQ(std::rename(aside.c_str(), env.bundlePath.c_str()), 0);
    const auto after = source->snapshot();
    EXPECT_EQ(after.pem, servedPem({&newer}));
    ASSERT_TRUE(after.digest.has_value());
    EXPECT_EQ(*after.digest, digestOf({&newer}));
    EXPECT_NE(*after.digest, *old.digest);
    expectNoFlags(after);
}

TEST(CrlSource, PendingDropsAddUpAcrossEvaluations)
{
    Pki pki;
    const auto foreign1 = makeTestCa("crl-test-foreign-1", "\x21-key-f1");
    const auto foreign2 = makeTestCa("crl-test-foreign-2", "\x22-key-f2");
    const auto f1 = makeCrlOf(foreign1);
    const auto f2 = makeCrlOf(foreign2);

    Env env;
    env.writeBundle({pki.a.certificate.get()});
    env.writeCrls({&pki.crlA, &f1});
    auto source = env.makeSource();
    ASSERT_TRUE(source->descriptor().digest.has_value());

    // A second evaluation before any snapshot() took the count: its drops add to the first one's.
    env.writeCrls({&pki.crlA, &f1, &f2});
    env.clock.advance(CrlSource::kDescriptorRefresh);
    ASSERT_TRUE(source->descriptor().digest.has_value());

    EXPECT_EQ(source->snapshot().droppedPending, 3U);
}

TEST(CrlSource, PendingDropsReachOneSnapshotOnly)
{
    Pki pki;
    const auto foreign1 = makeTestCa("crl-test-foreign-1", "\x21-key-f1");
    const auto foreign2 = makeTestCa("crl-test-foreign-2", "\x22-key-f2");
    const auto foreign3 = makeTestCa("crl-test-foreign-3", "\x23-key-f3");
    const auto f1 = makeCrlOf(foreign1);
    const auto f2 = makeCrlOf(foreign2);
    const auto f1b = makeCrlOf(foreign1, {"5"}, "2");
    const auto f2b = makeCrlOf(foreign2, {"5"}, "2");
    const auto f3 = makeCrlOf(foreign3);

    Env env;
    env.writeBundle({pki.a.certificate.get()});
    env.writeCrls({&pki.crlA, &f1, &f2});
    auto source = env.makeSource();

    // descriptor() does the evaluation and only accumulates the pending count...
    ASSERT_TRUE(source->descriptor().digest.has_value());
    env.clock.advance(CrlSource::kDescriptorRefresh);
    ASSERT_TRUE(source->descriptor().digest.has_value());

    // ...which the next snapshot() consumes, and only that one: 2, the drops of one evaluation.
    EXPECT_EQ(source->snapshot().droppedPending, 2U);
    EXPECT_EQ(source->snapshot().droppedPending, 0U);

    env.writeCrls({&pki.crlA, &f1b, &f2b, &f3});
    constexpr int kThreads = 8;
    std::atomic<int> ready {0};
    std::atomic<bool> go {false};
    std::vector<std::uint64_t> pending(kThreads, 0);
    std::vector<std::thread> threads;
    for (int i = 0; i < kThreads; ++i)
    {
        threads.emplace_back(
            [&, i]
            {
                ++ready;
                while (!go.load())
                {
                    std::this_thread::yield();
                }
                pending[static_cast<std::size_t>(i)] = source->snapshot().droppedPending;
            });
    }
    while (ready.load() < kThreads)
    {
        std::this_thread::yield();
    }
    go = true;
    for (auto& thread : threads)
    {
        thread.join();
    }

    std::uint64_t sum = 0;
    for (const auto value : pending)
    {
        sum += value;
    }
    EXPECT_EQ(sum, 3U);
    const auto last = source->snapshot();
    EXPECT_EQ(last.droppedPending, 0U);
    EXPECT_EQ(last.droppedNow, 3U);
}

TEST(CrlSource, WarnsOnEveryRereadWhoeverAsks)
{
    Pki pki;
    const auto goodBundle = remoted::test::crls::bundleOf({pki.a.certificate.get()});

    struct Cause
    {
        const char* name;
        bool withLastGood;
        std::function<void(const Env&)> apply;
        std::function<void(const Env&)> remove;
        std::string expected;
        bool perEvaluation {false}; ///< Warned once by the reread that evaluated, whatever the window.
    };

    const auto eaccesText =
        "crl.pem " + describeReadFailure(ReadFailure {ReadStatus::CannotOpen, EACCES, 1}, ca_bundle::kMaxCrlBytes);
    const auto noBundleText = "the CA bundle " + describeReadFailure(ReadFailure {ReadStatus::CannotOpen, ENOENT, 1},
                                                                     CaCertificateSource::kMaxBytes);
    const auto writeA = [&](const Env& env)
    {
        env.writeCrls({&pki.crlA});
    };
    const auto restoreBundle = [&](const Env& env)
    {
        replaceFile(env.bundlePath, goodBundle);
    };

    std::vector<Cause> causes;
    for (const bool withLastGood : {true, false})
    {
        const std::string prefix = withLastGood ? kKeepPrefix : kNonePrefix;
        causes.push_back({"dropped",
                          withLastGood,
                          [&, withLastGood](const Env& env)
                          {
                              if (withLastGood)
                              {
                                  env.writeCrls({&pki.crlA, &pki.crlB});
                              }
                              else
                              {
                                  env.writeCrls({&pki.crlB});
                              }
                          },
                          writeA,
                          droppedLine(1),
                          true});
        causes.push_back({"crl.pem unreadable",
                          withLastGood,
                          [](const Env& env) { env.reader.fail(env.crlPath, ReadStatus::CannotOpen, EACCES); },
                          [](const Env& env) { env.reader.heal(env.crlPath); },
                          prefix + eaccesText});
        causes.push_back({"crl.pem not canonical",
                          withLastGood,
                          [&](const Env& env)
                          { replaceFile(env.crlPath, remoted::test::crls::nonCanonicalOf(setOf({&pki.crlA}))); },
                          writeA,
                          prefix + "crl.pem is not a canonical CRL file"});
        causes.push_back({"bundle missing",
                          withLastGood,
                          [](const Env& env) { ASSERT_EQ(::unlink(env.bundlePath.c_str()), 0); },
                          restoreBundle,
                          prefix + noBundleText});
        causes.push_back(
            {"bundle not well formed",
             withLastGood,
             [&](const Env& env)
             { replaceFile(env.bundlePath, remoted::test::crls::malformedBundleOf(pki.a.certificate.get())); },
             restoreBundle,
             prefix + "the CA bundle is not well formed"});
    }

    enum class Trigger
    {
        Descriptor,
        Snapshot
    };

    for (const auto& cause : causes)
    {
        for (const auto trigger : {Trigger::Descriptor, Trigger::Snapshot})
        {
            for (const bool zeroWindow : {false, true})
            {
                SCOPED_TRACE(std::string {cause.name} + (cause.withLastGood ? ", with a last good set" : ", none yet") +
                             (trigger == Trigger::Descriptor ? ", descriptor() only" : ", snapshot() only") +
                             (zeroWindow ? ", zero window" : ", default window"));

                // A fresh source per sub-scenario: the throttles are the source's own.
                Env env;
                env.writeBundle({pki.a.certificate.get()});
                env.writeCrls({&pki.crlA});
                auto source = env.makeSource(zeroWindow ? std::chrono::nanoseconds {0} : LogThrottle::kDefaultWindow);
                const auto reread = [&]
                {
                    if (trigger == Trigger::Descriptor)
                    {
                        env.clock.advance(CrlSource::kDescriptorRefresh);
                        source->descriptor();
                    }
                    else
                    {
                        source->snapshot();
                    }
                };

                if (cause.withLastGood)
                {
                    reread();
                    ASSERT_EQ(env.warnings.count(), 0U) << "a served set with nothing wrong warned";
                }

                cause.apply(env);
                reread();
                const auto first = env.warnings.lines();
                ASSERT_EQ(first.size(), 1U);
                EXPECT_EQ(first.front(), cause.expected);

                if (trigger == Trigger::Descriptor)
                {
                    // Inside descriptor()'s own window: no reread, so no warning either.
                    source->descriptor();
                    EXPECT_EQ(env.warnings.count(), 1U);
                }

                reread();
                if (cause.perEvaluation)
                {
                    // Per evaluation: the rereads that find the same files say nothing more.
                    reread();
                    EXPECT_EQ(env.warnings.count(), 1U);
                }
                else if (zeroWindow)
                {
                    // Per state, not per event: every reread with the cause still present warns.
                    reread();
                    const auto lines = env.warnings.lines();
                    ASSERT_EQ(lines.size(), 3U);
                    for (const auto& line : lines)
                    {
                        EXPECT_EQ(line, cause.expected);
                    }
                }
                else
                {
                    // The second reread falls inside the cause's 90 s window.
                    EXPECT_EQ(env.warnings.count(), 1U);
                }

                // Gone: silent at once, even with a zero window.
                const auto before = env.warnings.count();
                cause.remove(env);
                reread();
                reread();
                EXPECT_EQ(env.warnings.since(before), std::vector<std::string> {});
            }
        }
    }

    // No crl.pem, and no bundle path at all: the normal states, never a warning.
    for (const auto trigger : {Trigger::Descriptor, Trigger::Snapshot})
    {
        Env env;
        env.writeBundle({pki.a.certificate.get()});
        auto source = env.makeSource(std::chrono::nanoseconds {0});
        CrlSource unconfigured {"", env.reader, env.clock, env.warnings, std::chrono::nanoseconds {0}};
        for (int call = 0; call < 3; ++call)
        {
            env.clock.advance(CrlSource::kDescriptorRefresh);
            if (trigger == Trigger::Descriptor)
            {
                source->descriptor();
                unconfigured.descriptor();
            }
            else
            {
                source->snapshot();
                unconfigured.snapshot();
            }
        }
        EXPECT_EQ(env.warnings.count(), 0U);
    }

    // A drop, then a read cause on top of it: the drop was said by its evaluation, and only the
    // new cause speaks.
    for (const auto trigger : {Trigger::Descriptor, Trigger::Snapshot})
    {
        SCOPED_TRACE(trigger == Trigger::Descriptor ? "two causes, descriptor()" : "two causes, snapshot()");
        Env env;
        env.writeBundle({pki.a.certificate.get()});
        env.writeCrls({&pki.crlA, &pki.crlB});
        auto source = env.makeSource(std::chrono::nanoseconds {0});
        const auto reread = [&]
        {
            env.clock.advance(CrlSource::kDescriptorRefresh);
            if (trigger == Trigger::Descriptor)
            {
                source->descriptor();
            }
            else
            {
                source->snapshot();
            }
        };
        reread();
        ASSERT_EQ(env.warnings.lines(), std::vector<std::string> {droppedLine(1)});

        replaceFile(env.crlPath, remoted::test::crls::nonCanonicalOf(setOf({&pki.crlA, &pki.crlB})));
        reread();
        EXPECT_EQ(env.warnings.since(1),
                  std::vector<std::string> {std::string {kKeepPrefix} + "crl.pem is not a canonical CRL file"});
    }

    // A second, different drop is a new evaluation: it warns again, inside the default window too.
    {
        SCOPED_TRACE("a second drop");
        const auto otherForeign = makeTestCa("crl-test-ca-d", "\x0d-key-d");
        const auto crlD = makeCrlOf(otherForeign);
        Env env;
        env.writeBundle({pki.a.certificate.get()});
        env.writeCrls({&pki.crlA, &pki.crlB});
        auto source = env.makeSource();
        source->snapshot();
        ASSERT_EQ(env.warnings.count(), 1U);

        env.writeCrls({&pki.crlA, &crlD});
        const auto snapshot = source->snapshot();
        EXPECT_EQ(snapshot.droppedNow, 1U);
        EXPECT_EQ(env.warnings.lines(), (std::vector<std::string> {droppedLine(1), droppedLine(1)}));

        // And the cache hits after it stay silent.
        source->snapshot();
        env.clock.advance(CrlSource::kDescriptorRefresh);
        source->descriptor();
        EXPECT_EQ(env.warnings.count(), 2U);
    }
}

// CrlSource.KeepsAndMovesOnWhenTheValidSetCannotBeSerialized is not written: serializeCrls() and
// crlContentSha256() only return "" for a null CRL, one without an AKI key identifier or one that
// cannot be DER-encoded, and none of those survives parseCrlFile() -- the failure is unreachable
// without touching ca_bundle.

TEST(CrlSource, DescriptorReadsOncePerSecond)
{
    Pki pki;
    Env env;
    env.writeBundle({pki.a.certificate.get()});
    env.writeCrls({&pki.crlA});
    auto source = env.makeSource();

    const auto first = source->descriptor();
    ASSERT_TRUE(first.digest.has_value());
    EXPECT_EQ(*first.digest, digestOf({&pki.crlA}));
    EXPECT_EQ(env.reader.callsFor(env.crlPath), 1U);
    EXPECT_EQ(env.reader.callsFor(env.bundlePath), 1U);

    // A new crl.pem inside the window is not seen yet: no read at all until a full second passed.
    const auto newer = makeCrlOf(pki.a, {"1", "2"}, "2");
    env.writeCrls({&newer});
    for (int call = 0; call < 999; ++call)
    {
        env.clock.advance(1ms);
        const auto inside = source->descriptor();
        ASSERT_EQ(inside.digest, first.digest) << "call " << call;
    }
    EXPECT_EQ(env.reader.total(), 2U);

    env.clock.advance(1ms); // exactly kDescriptorRefresh since the last reread
    const auto refreshed = source->descriptor();
    ASSERT_TRUE(refreshed.digest.has_value());
    EXPECT_EQ(*refreshed.digest, digestOf({&newer}));
    EXPECT_EQ(env.reader.callsFor(env.crlPath), 2U);

    // snapshot() rereads on its own and does not move descriptor()'s window.
    env.clock.advance(500ms);
    EXPECT_EQ(source->snapshot().digest, refreshed.digest);
    const auto third = makeCrlOf(pki.a, {"1", "2", "3"}, "3");
    env.writeCrls({&third});
    env.clock.advance(500ms);
    const auto afterSnapshot = source->descriptor();
    ASSERT_TRUE(afterSnapshot.digest.has_value());
    EXPECT_EQ(*afterSnapshot.digest, digestOf({&third}));
    EXPECT_EQ(source->snapshot().digest, afterSnapshot.digest);
}

TEST(CrlSource, ConcurrentCallersSeeWholeSnapshots)
{
    Pki pki;
    TempDir dir {"wazuh-crlsource-concurrent"};
    const auto bundlePath = dir.file("root-ca.pem");
    const auto crlPath = dir.file("crl.pem");
    replaceFile(bundlePath, remoted::test::crls::bundleOf({pki.a.certificate.get(), pki.c.certificate.get()}));

    const auto a2 = makeCrlOf(pki.a, {"1", "2"}, "2");
    const auto fileX = canonicalOf(setOf({&pki.crlA}));
    const auto fileY = canonicalOf(setOf({&a2, &pki.crlC}));
    const auto digestX = recomputedDigestOfPem(fileX);
    const auto digestY = recomputedDigestOfPem(fileY);
    replaceFile(crlPath, fileX);

    // A hand-moved clock, pushed past descriptor()'s window by the writer on every round, so
    // descriptor() rereads while the file changes instead of answering from its last state.
    ManualClock clock;
    WarningRecorder warnings;
    CrlSource source {bundlePath, readFileBounded, clock, warnings};

    std::atomic<bool> stop {false};
    std::atomic<int> failures {0};
    std::atomic<std::uint64_t> iterations {0};
    std::atomic<bool> sawX {false};
    std::atomic<bool> sawY {false};
    std::vector<std::thread> callers;
    for (int i = 0; i < 4; ++i)
    {
        callers.emplace_back(
            [&]
            {
                while (!stop.load())
                {
                    const auto snapshot = source.snapshot();
                    if (!snapshot.digest || *snapshot.digest != recomputedDigestOfPem(snapshot.pem) ||
                        (snapshot.pem != fileX && snapshot.pem != fileY))
                    {
                        ++failures;
                    }
                    const auto descriptor = source.descriptor();
                    if (!descriptor.digest || (*descriptor.digest != digestX && *descriptor.digest != digestY))
                    {
                        ++failures;
                    }
                    if (snapshot.pem == fileX)
                    {
                        sawX = true;
                    }
                    if (snapshot.pem == fileY)
                    {
                        sawY = true;
                    }
                    ++iterations;
                }
            });
    }
    std::thread writer {[&]
                        {
                            for (int round = 0; round < 200; ++round)
                            {
                                replaceFile(crlPath, round % 2 == 0 ? fileY : fileX);
                                clock.advance(CrlSource::kDescriptorRefresh);
                                // The next write waits for the callers to have gone round again,
                                // so every content is read while it is the current one.
                                const auto seen = iterations.load();
                                while (iterations.load() < seen + 4)
                                {
                                    std::this_thread::yield();
                                }
                            }
                            stop = true;
                        }};
    writer.join();
    for (auto& caller : callers)
    {
        caller.join();
    }

    EXPECT_EQ(failures.load(), 0);
    EXPECT_TRUE(sawX.load()) << "no caller ever saw the first content";
    EXPECT_TRUE(sawY.load()) << "no caller ever saw the second content";
    EXPECT_TRUE(warnings.lines().empty());
}
