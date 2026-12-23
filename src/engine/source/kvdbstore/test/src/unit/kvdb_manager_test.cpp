// SPDX-License-Identifier: AGPL-3.0-or-later
#include <atomic>
#include <functional>
#include <future>
#include <memory>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include <gtest/gtest.h>

#include <base/json.hpp>
#include <base/utils/hash.hpp>
#include <cmstore/datakvdb.hpp>
#include <cmstore/icmstore.hpp>
#include <cmstore/mockcmstore.hpp>

#include <kvdbstore/kvdbManager.hpp>

class KVDB_Manager_Unit : public ::testing::Test
{
protected:
    static void SetUpTestSuite() { [[maybe_unused]] volatile auto warmup = base::utils::hash::sha256("openssl_init"); }
};

namespace
{
// Helper: run N parallel reads to the same (ns, db, key) and collect references.
inline std::vector<std::reference_wrapper<const json::Json>> parallelReadRefs(kvdbstore::KVDBManager& mgr,
                                                                              const cm::store::ICMStoreNSReader& ns,
                                                                              const std::string& db,
                                                                              const std::string& key,
                                                                              int threads)
{
    std::atomic<bool> start {false};
    static const json::Json kDummy {"null"};
    std::vector<std::reference_wrapper<const json::Json>> refs(threads, std::cref(kDummy));
    std::vector<std::thread> ths;
    ths.reserve(threads);

    for (int i = 0; i < threads; ++i)
    {
        ths.emplace_back(
            [&, i]
            {
                while (!start.load(std::memory_order_acquire))
                { /* spin */
                }
                auto h = mgr.getKVDBHandler(ns, db);
                ASSERT_NE(h, nullptr);
                const json::Json& v = h->get(key);
                refs[i] = std::cref(v);
            });
    }

    start.store(true, std::memory_order_release);
    for (auto& t : ths) t.join();
    return refs;
}

// A KVDB called `name` whose only entry is "k" -> `value`.
inline cm::store::dataType::KVDB kvdbWith(const std::string& name, const std::string& value)
{
    const std::string content = R"({"k":")" + value + R"("})";
    return cm::store::dataType::KVDB {"85853f26-5779-469b-86c4-c47ee7d400b4", name, json::Json {content.c_str()}, true};
}
} // namespace

TEST_F(KVDB_Manager_Unit, CacheHitDoesNotFetchAgain)
{
    kvdbstore::KVDBManager mgr;

    cm::store::NamespaceId nsId {"ns"};
    cm::store::MockICMStoreNSReader seed, again;

    ON_CALL(seed, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    ON_CALL(again, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));

    EXPECT_CALL(seed, getKVDBByName("db"))
        .Times(::testing::Exactly(1))
        .WillOnce(::testing::Return(cm::store::dataType::KVDB {
            "85853f26-5779-469b-86c4-c47ee7d400b4", "db", json::Json {R"({"k":"v1"})"}, true}));

    auto h1 = mgr.getKVDBHandler(seed, "db");
    ASSERT_NE(h1, nullptr);
    const json::Json& r1 = h1->get("k");
    EXPECT_EQ(r1, json::Json {"\"v1\""});

    EXPECT_CALL(again, getKVDBByName("db")).Times(0); // cache hit

    auto h2 = mgr.getKVDBHandler(again, "db");
    ASSERT_NE(h2, nullptr);
    const json::Json& r2 = h2->get("k");
    EXPECT_EQ(r2, json::Json {"\"v1\""});
    EXPECT_EQ(std::addressof(r1), std::addressof(r2));
}

// Cache hit reuses the existing map (same underlying buffer) and does not rebuild.
TEST_F(KVDB_Manager_Unit, CacheHitReusesExistingMap)
{
    kvdbstore::KVDBManager mgr;

    cm::store::NamespaceId nsId {"ns"};
    cm::store::MockICMStoreNSReader r1, r2;

    ON_CALL(r1, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    ON_CALL(r2, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));

    EXPECT_CALL(r1, getKVDBByName("db"))
        .Times(::testing::Exactly(1))
        .WillOnce(::testing::Return(cm::store::dataType::KVDB {
            "85853f26-5779-469b-86c4-c47ee7d400b4", "db", json::Json {R"({"k":"v1"})"}, true}));
    EXPECT_CALL(r2, getKVDBByName("db")).Times(0); // cache hit → no fetch

    auto hA = mgr.getKVDBHandler(r1, "db");
    ASSERT_NE(hA, nullptr);
    const json::Json& a = hA->get("k");

    auto hB = mgr.getKVDBHandler(r2, "db");
    ASSERT_NE(hB, nullptr);
    const json::Json& b = hB->get("k");

    EXPECT_EQ(std::addressof(a), std::addressof(b));
}

// After all handlers expire, the manager rebuilds with the new content.
TEST_F(KVDB_Manager_Unit, RebuildsAfterAllHandlersExpire)
{
    kvdbstore::KVDBManager mgr;

    cm::store::NamespaceId nsId {"ns"};
    cm::store::MockICMStoreNSReader r1, r2;

    ON_CALL(r1, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    ON_CALL(r2, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));

    EXPECT_CALL(r1, getKVDBByName("db"))
        .Times(::testing::Exactly(1))
        .WillOnce(::testing::Return(cm::store::dataType::KVDB {
            "85853f26-5779-469b-86c4-c47ee7d400b4", "db", json::Json {R"({"k":"v1"})"}, true}));

    auto h1 = mgr.getKVDBHandler(r1, "db");
    ASSERT_NE(h1, nullptr);
    h1.reset(); // drop the only handler to allow cache eviction

    EXPECT_CALL(r2, getKVDBByName("db"))
        .Times(::testing::Exactly(1))
        .WillOnce(::testing::Return(cm::store::dataType::KVDB {
            "4aa06596-5ba9-488c-8354-2475705e1257", "db", json::Json {R"({"k":"v2"})"}, true}));

    auto h2 = mgr.getKVDBHandler(r2, "db");
    ASSERT_NE(h2, nullptr);
    const json::Json& v2 = h2->get("k");
    EXPECT_EQ(v2, json::Json {"\"v2\""});
}

// Same namespace but different dbName entries must use different cached maps.
TEST_F(KVDB_Manager_Unit, DifferentDbNamesUseDifferentCachedMaps)
{
    kvdbstore::KVDBManager mgr;

    cm::store::NamespaceId nsId {"ns"};
    cm::store::MockICMStoreNSReader r;

    ON_CALL(r, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));

    EXPECT_CALL(r, getKVDBByName("countries"))
        .Times(::testing::Exactly(1))
        .WillOnce(::testing::Return(cm::store::dataType::KVDB {
            "85853f26-5779-469b-86c4-c47ee7d400b4", "countries", json::Json {R"({"k":"v"})"}, true}));
    EXPECT_CALL(r, getKVDBByName("cities"))
        .Times(::testing::Exactly(1))
        .WillOnce(::testing::Return(cm::store::dataType::KVDB {
            "4aa06596-5ba9-488c-8354-2475705e1257", "cities", json::Json {R"({"k":"v"})"}, true}));
    auto hA = mgr.getKVDBHandler(r, "countries");
    auto hB = mgr.getKVDBHandler(r, "cities");
    ASSERT_NE(hA, nullptr);
    ASSERT_NE(hB, nullptr);

    const json::Json& a = hA->get("k");
    const json::Json& b = hB->get("k");

    EXPECT_EQ(a, json::Json {"\"v\""});
    EXPECT_EQ(b, json::Json {"\"v\""});
    EXPECT_NE(std::addressof(a), std::addressof(b)); // different maps → different addresses
}

// Parallel requests for the same namespace and dbName must return the same pointer.
TEST_F(KVDB_Manager_Unit, ParallelWarm_NoRefetch_SamePointer)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsId {"ns"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> ns;

    // Same namespace for all calls
    ON_CALL(ns, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    // Provide a single payload; only the warm-up should fetch
    ON_CALL(ns, getKVDBByName("db"))
        .WillByDefault(::testing::Invoke(
            [&](const std::string&)
            {
                return cm::store::dataType::KVDB {
                    "85853f26-5779-469b-86c4-c47ee7d400b4", "db", json::Json {R"({"k":"v"})"}, true};
            }));

    // Warm the cache so concurrent calls hit the same cached map
    auto warm = mgr.getKVDBHandler(ns, "db");
    ASSERT_NE(warm, nullptr);
    const json::Json& winner = warm->get("k");

    // No further fetches are expected after warm-up
    ::testing::Mock::VerifyAndClearExpectations(&ns);
    EXPECT_CALL(ns, getKVDBByName("db")).Times(0);

    // Fan-out many threads reading the same entry at the same time
    constexpr int kThreads = 12;
    auto refs = parallelReadRefs(mgr, ns, "db", "k", kThreads);

    // Every reference must match the pre-warmed one
    for (int i = 0; i < kThreads; ++i) EXPECT_EQ(std::addressof(refs[i].get()), std::addressof(winner));
}

// Cold race where multiple threads request the same namespace and dbName
TEST_F(KVDB_Manager_Unit, ParallelColdRace_EventualConvergence)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsId {"ns"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> ns;

    // All calls refer to the same namespace
    ON_CALL(ns, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));

    // Cold start: allow fetch during the race; we count how many happened
    std::atomic<int> fetches {0};
    ON_CALL(ns, getKVDBByName("db"))
        .WillByDefault(::testing::Invoke(
            [&](const std::string&)
            {
                fetches.fetch_add(1, std::memory_order_relaxed);
                return cm::store::dataType::KVDB {
                    "85853f26-5779-469b-86c4-c47ee7d400b4", "db", json::Json {R"({"k":"v"})"}, true};
            }));

    // Launch threads without pre-warming (true cold race)
    constexpr int kThreads = 12;
    auto refs = parallelReadRefs(mgr, ns, "db", "k", kThreads);

    // There may be multiple underlying buffers if multiple threads built before publishing
    std::unordered_set<const json::Json*> uniq;
    uniq.reserve(kThreads);
    for (const auto& rr : refs) uniq.insert(std::addressof(rr.get()));
    EXPECT_GE(uniq.size(), 1u);
    EXPECT_LE(uniq.size(), static_cast<size_t>(kThreads));
    EXPECT_GE(fetches.load(), 1);

    // After the dust settles, querying again should either reuse the last map
    // or, if everything expired, rebuild once. Both paths are valid.
    const auto before = fetches.load();

    auto after = mgr.getKVDBHandler(ns, "db");
    ASSERT_NE(after, nullptr);
    const json::Json& asv = after->get("k");
    EXPECT_EQ(asv, json::Json {"\"v\""});

    const auto after_fetches = fetches.load();
    if (after_fetches == before)
    {
        // Cache still alive: the address must belong to the set seen by the threads.
        EXPECT_EQ(uniq.count(std::addressof(asv)), 1u);
    }
    else
    {
        // Cache expired: a refetch/rebuild occurred, address can differ.
        EXPECT_GT(after_fetches, before);
    }
}

// Parallel requests for the same namespace and dbName must share the cached map.
TEST_F(KVDB_Manager_Unit, ParallelSameNsSameDb_SharedCachedMap)
{
    kvdbstore::KVDBManager mgr;

    cm::store::NamespaceId nsId {"ns"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> ns;

    // All threads use identical namespace
    ON_CALL(ns, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));

    // Allow a single fetch during warm-up; block any later fetches
    std::atomic<int> fetches {0};
    ON_CALL(ns, getKVDBByName("db"))
        .WillByDefault(::testing::Invoke(
            [&](const std::string&)
            {
                fetches.fetch_add(1, std::memory_order_relaxed);
                return cm::store::dataType::KVDB {
                    "85853f26-5779-469b-86c4-c47ee7d400b4", "db", json::Json {R"({"k":"v"})"}, true};
            }));

    // Warm the cache once and capture the “winner” buffer
    auto warm = mgr.getKVDBHandler(ns, "db");
    ASSERT_NE(warm, nullptr);
    const json::Json& winner = warm->get("k");

    ::testing::Mock::VerifyAndClearExpectations(&ns);
    EXPECT_CALL(ns, getKVDBByName("db")).Times(0);

    // Many parallel reads, all should point to the same buffer
    constexpr int kThreads = 12;
    auto refs = parallelReadRefs(mgr, ns, "db", "k", kThreads);

    // Unblock and ensure everyone sees the same address
    for (int i = 0; i < kThreads; ++i)
    {
        EXPECT_EQ(std::addressof(refs[i].get()), std::addressof(winner));
    }

    EXPECT_GE(fetches.load(), 1);
}

// Parallel requests for different namespaces must be isolated.
TEST_F(KVDB_Manager_Unit, ParallelTwoNamespaces_Isolated)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsA {"A"}, nsB {"B"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> rA, rB;

    // Distinct namespaces to distinct cache buckets
    ON_CALL(rA, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsA));
    ON_CALL(rB, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsB));
    ON_CALL(rA, getKVDBByName("db"))
        .WillByDefault(::testing::Invoke(
            [&](const std::string&)
            {
                return cm::store::dataType::KVDB {
                    "85853f26-5779-469b-86c4-c47ee7d400b4", "db", json::Json {R"({"k":"a"})"}, true};
            }));
    ON_CALL(rB, getKVDBByName("db"))
        .WillByDefault(::testing::Invoke(
            [&](const std::string&)
            {
                return cm::store::dataType::KVDB {
                    "4aa06596-5ba9-488c-8354-2475705e1257", "db", json::Json {R"({"k":"b"})"}, true};
            }));
    // Seed both caches and record their buffer pointers
    auto hA0 = mgr.getKVDBHandler(rA, "db");
    auto hB0 = mgr.getKVDBHandler(rB, "db");
    ASSERT_NE(hA0, nullptr);
    ASSERT_NE(hB0, nullptr);
    const json::Json& a = hA0->get("k");
    const json::Json& b = hB0->get("k");

    // Freeze fetches; subsequent reads must be cache-only
    ::testing::Mock::VerifyAndClearExpectations(&rA);
    ::testing::Mock::VerifyAndClearExpectations(&rB);
    EXPECT_CALL(rA, getKVDBByName("db")).Times(0);
    EXPECT_CALL(rB, getKVDBByName("db")).Times(0);

    // Blast parallel reads into each namespace independently
    constexpr int kThreads = 8;
    auto refsA = parallelReadRefs(mgr, rA, "db", "k", kThreads);
    auto refsB = parallelReadRefs(mgr, rB, "db", "k", kThreads);

    // Verify independence: all A addresses equal &a, all B addresses equal &b, and &a != &b
    for (int i = 0; i < kThreads; ++i) EXPECT_EQ(std::addressof(refsA[i].get()), std::addressof(a));
    for (int i = 0; i < kThreads; ++i) EXPECT_EQ(std::addressof(refsB[i].get()), std::addressof(b));
    EXPECT_NE(std::addressof(a), std::addressof(b));
}

// Same namespace but different dbName entries must be isolated.
TEST_F(KVDB_Manager_Unit, ParallelSameNs_DifferentDb_Isolated)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsId {"ns"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> r;

    // One namespace, two logical DBs → two independent cached maps
    ON_CALL(r, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    ON_CALL(r, getKVDBByName("countries"))
        .WillByDefault(::testing::Invoke(
            [&](const std::string&)
            {
                return cm::store::dataType::KVDB {
                    "85853f26-5779-469b-86c4-c47ee7d400b4", "countries", json::Json {R"({"k":"v"})"}, true};
            }));
    ON_CALL(r, getKVDBByName("cities"))
        .WillByDefault(::testing::Invoke(
            [&](const std::string&)
            {
                return cm::store::dataType::KVDB {
                    "4aa06596-5ba9-488c-8354-2475705e1257", "cities", json::Json {R"({"k":"v"})"}, true};
            }));
    // Seed both DBs and capture distinct buffer pointers
    auto hC = mgr.getKVDBHandler(r, "countries");
    auto hT = mgr.getKVDBHandler(r, "cities");
    ASSERT_NE(hC, nullptr);
    ASSERT_NE(hT, nullptr);
    const json::Json& c = hC->get("k");
    const json::Json& t = hT->get("k");

    // Further fetches are disallowed; reads must hit the cache
    ::testing::Mock::VerifyAndClearExpectations(&r);
    EXPECT_CALL(r, getKVDBByName("countries")).Times(0);
    EXPECT_CALL(r, getKVDBByName("cities")).Times(0);

    // Parallel reads for each DB name
    constexpr int kThreads = 8;
    auto refsC = parallelReadRefs(mgr, r, "countries", "k", kThreads);
    auto refsT = parallelReadRefs(mgr, r, "cities", "k", kThreads);

    // Verify isolation: each group matches its own address, and both groups differ
    for (int i = 0; i < kThreads; ++i) EXPECT_EQ(std::addressof(refsC[i].get()), std::addressof(c));
    for (int i = 0; i < kThreads; ++i) EXPECT_EQ(std::addressof(refsT[i].get()), std::addressof(t));
    EXPECT_NE(std::addressof(c), std::addressof(t));
}

// An invalidated KVDB is read again from the store even while a handler of the old copy is alive.
TEST_F(KVDB_Manager_Unit, InvalidateMakesTheNextRequestReadTheStore)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsId {"ns"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> reader;

    ON_CALL(reader, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    EXPECT_CALL(reader, getKVDBByName("db"))
        .WillOnce(::testing::Return(kvdbWith("db", "v1")))
        .WillOnce(::testing::Return(kvdbWith("db", "v2")));

    auto before = mgr.getKVDBHandler(reader, "db");
    mgr.invalidate(nsId, "db");
    auto after = mgr.getKVDBHandler(reader, "db");

    EXPECT_EQ(after->get("k"), json::Json {"\"v2\""});
    // A handler keeps the copy it was created with
    EXPECT_EQ(before->get("k"), json::Json {"\"v1\""});

    // The new copy is the cached one from here on: a third read of the store would fail the expectation above
    auto again = mgr.getKVDBHandler(reader, "db");
    EXPECT_EQ(std::addressof(again->get("k")), std::addressof(after->get("k")));
}

// Invalidating one KVDB leaves the other KVDBs of its namespace, and the other namespaces, cached.
TEST_F(KVDB_Manager_Unit, InvalidateLeavesOtherKvdbsAndNamespacesCached)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsA {"nsA"};
    cm::store::NamespaceId nsB {"nsB"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> readerA, readerB;

    ON_CALL(readerA, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsA));
    ON_CALL(readerB, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsB));
    EXPECT_CALL(readerA, getKVDBByName("db")).Times(2).WillRepeatedly(::testing::Return(kvdbWith("db", "a")));
    EXPECT_CALL(readerA, getKVDBByName("other")).Times(1).WillOnce(::testing::Return(kvdbWith("other", "a")));
    EXPECT_CALL(readerB, getKVDBByName("db")).Times(1).WillOnce(::testing::Return(kvdbWith("db", "b")));

    auto hDb = mgr.getKVDBHandler(readerA, "db");
    auto hOther = mgr.getKVDBHandler(readerA, "other");
    auto hDbB = mgr.getKVDBHandler(readerB, "db");

    mgr.invalidate(nsA, "db");

    auto hDb2 = mgr.getKVDBHandler(readerA, "db");
    auto hOther2 = mgr.getKVDBHandler(readerA, "other");
    auto hDbB2 = mgr.getKVDBHandler(readerB, "db");

    EXPECT_NE(std::addressof(hDb2->get("k")), std::addressof(hDb->get("k")));
    EXPECT_EQ(std::addressof(hOther2->get("k")), std::addressof(hOther->get("k")));
    EXPECT_EQ(std::addressof(hDbB2->get("k")), std::addressof(hDbB->get("k")));
}

// Invalidating a namespace drops every KVDB of that namespace and nothing else.
TEST_F(KVDB_Manager_Unit, InvalidateNamespaceDropsOnlyThatNamespace)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsA {"nsA"};
    cm::store::NamespaceId nsB {"nsB"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> readerA, readerB;

    ON_CALL(readerA, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsA));
    ON_CALL(readerB, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsB));
    EXPECT_CALL(readerA, getKVDBByName("db")).Times(2).WillRepeatedly(::testing::Return(kvdbWith("db", "a")));
    EXPECT_CALL(readerA, getKVDBByName("other")).Times(2).WillRepeatedly(::testing::Return(kvdbWith("other", "a")));
    EXPECT_CALL(readerB, getKVDBByName("db")).Times(1).WillOnce(::testing::Return(kvdbWith("db", "b")));

    auto hDb = mgr.getKVDBHandler(readerA, "db");
    auto hOther = mgr.getKVDBHandler(readerA, "other");
    auto hDbB = mgr.getKVDBHandler(readerB, "db");

    mgr.invalidateNamespace(nsA);

    auto hDb2 = mgr.getKVDBHandler(readerA, "db");
    auto hOther2 = mgr.getKVDBHandler(readerA, "other");
    auto hDbB2 = mgr.getKVDBHandler(readerB, "db");

    EXPECT_NE(std::addressof(hDb2->get("k")), std::addressof(hDb->get("k")));
    EXPECT_NE(std::addressof(hOther2->get("k")), std::addressof(hOther->get("k")));
    EXPECT_EQ(std::addressof(hDbB2->get("k")), std::addressof(hDbB->get("k")));
}

// Invalidating something that was never loaded keeps what is loaded.
TEST_F(KVDB_Manager_Unit, InvalidateOfSomethingNeverLoadedKeepsTheLoadedKvdbs)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsId {"ns"};
    cm::store::NamespaceId unknownNs {"unknown"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> reader;

    ON_CALL(reader, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    EXPECT_CALL(reader, getKVDBByName("db")).Times(1).WillOnce(::testing::Return(kvdbWith("db", "v1")));

    auto h1 = mgr.getKVDBHandler(reader, "db");

    EXPECT_NO_THROW(mgr.invalidate(nsId, "missing"));
    EXPECT_NO_THROW(mgr.invalidate(unknownNs, "db"));
    EXPECT_NO_THROW(mgr.invalidateNamespace(unknownNs));

    auto h2 = mgr.getKVDBHandler(reader, "db");
    EXPECT_EQ(std::addressof(h2->get("k")), std::addressof(h1->get("k")));
}

// A copy read from the store while a change is announced may be the old content: its caller gets it, the cache
// does not, so the next request reads the store even though that first handler is still alive.
void expectCopyReadAcrossIsNotCached(
    const std::function<void(kvdbstore::KVDBManager&, const cm::store::NamespaceId&)>& announceChange)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsId {"ns"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> reader;

    ON_CALL(reader, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    EXPECT_CALL(reader, getKVDBByName("db"))
        .WillOnce(::testing::Invoke(
            [&](const std::string&)
            {
                // The store changes, and the change is announced, after this read took the old content
                announceChange(mgr, nsId);
                return kvdbWith("db", "old");
            }))
        .WillOnce(::testing::Return(kvdbWith("db", "new")));

    auto racing = mgr.getKVDBHandler(reader, "db");
    EXPECT_EQ(racing->get("k"), json::Json {"\"old\""});

    auto next = mgr.getKVDBHandler(reader, "db");
    EXPECT_EQ(next->get("k"), json::Json {"\"new\""});
}

TEST_F(KVDB_Manager_Unit, CopyReadAcrossAnInvalidationIsNotCached)
{
    expectCopyReadAcrossIsNotCached([](auto& mgr, const auto& nsId) { mgr.invalidate(nsId, "db"); });
}

TEST_F(KVDB_Manager_Unit, CopyReadAcrossANamespaceInvalidationIsNotCached)
{
    expectCopyReadAcrossIsNotCached([](auto& mgr, const auto& nsId) { mgr.invalidateNamespace(nsId); });
}

// The rename of another KVDB of the namespace is announced under its old and new names, never under this one
TEST_F(KVDB_Manager_Unit, CopyReadAcrossTheInvalidationOfAnotherKvdbIsNotCached)
{
    expectCopyReadAcrossIsNotCached([](auto& mgr, const auto& nsId) { mgr.invalidate(nsId, "other"); });
}

TEST_F(KVDB_Manager_Unit, CopyReadAcrossAnInvalidationInAnotherNamespaceIsNotCached)
{
    expectCopyReadAcrossIsNotCached([](auto& mgr, const auto&)
                                    { mgr.invalidateNamespace(cm::store::NamespaceId {"other"}); });
}

TEST_F(KVDB_Manager_Unit, CopyReadAcrossSeveralInvalidationsIsNotCached)
{
    expectCopyReadAcrossIsNotCached(
        [](auto& mgr, const auto& nsId)
        {
            mgr.invalidate(nsId, "db");
            mgr.invalidate(nsId, "db");
            mgr.invalidateNamespace(nsId);
        });
}

// While a read that started before the change is on its way back, another build loads the new content. The late
// copy goes to its caller and does not take the place of the newer one.
TEST_F(KVDB_Manager_Unit, CopyReadAcrossAnInvalidationDoesNotReplaceANewerLoadedCopy)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsId {"ns"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> reader;
    std::shared_ptr<kvdbstore::IKVDBHandler> newer;

    ON_CALL(reader, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    EXPECT_CALL(reader, getKVDBByName("db"))
        .WillOnce(::testing::Invoke(
            [&](const std::string&)
            {
                // After this read took the old content: the change is announced and another build loads the new one
                mgr.invalidate(nsId, "db");
                newer = mgr.getKVDBHandler(reader, "db");
                return kvdbWith("db", "old");
            }))
        .WillOnce(::testing::Return(kvdbWith("db", "new")));

    auto late = mgr.getKVDBHandler(reader, "db");
    ASSERT_NE(newer, nullptr);
    EXPECT_EQ(late->get("k"), json::Json {"\"old\""});
    EXPECT_EQ(newer->get("k"), json::Json {"\"new\""});

    // The newer copy is still the cached one: the same map, and the store is not read a third time
    auto next = mgr.getKVDBHandler(reader, "db");
    EXPECT_EQ(&next->get("k"), &newer->get("k"));
    EXPECT_NE(&next->get("k"), &late->get("k"));
}

// Several builds are reading the store when one change is announced: none of their copies is cached, each build
// holds its own, and the next request reads the store.
TEST_F(KVDB_Manager_Unit, SeveralReadsInterruptedByOneInvalidationAreNotCached)
{
    constexpr int kInterrupted = 3;

    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsId {"ns"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> reader;
    std::atomic<int> reads {0};
    std::promise<void> changeAnnounced;
    const std::shared_future<void> announced = changeAnnounced.get_future().share();

    ON_CALL(reader, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    ON_CALL(reader, getKVDBByName("db"))
        .WillByDefault(::testing::Invoke(
            [&](const std::string&)
            {
                if (++reads > kInterrupted)
                {
                    return kvdbWith("db", "new");
                }
                // Holds the old content until the change has been announced
                announced.wait();
                return kvdbWith("db", "old");
            }));

    std::vector<std::shared_ptr<kvdbstore::IKVDBHandler>> interrupted(kInterrupted);
    std::vector<std::thread> builds;
    builds.reserve(kInterrupted);
    for (int i = 0; i < kInterrupted; ++i)
    {
        builds.emplace_back([&, i] { interrupted[i] = mgr.getKVDBHandler(reader, "db"); });
    }

    // Every build is inside its read of the store before the change is announced
    while (reads.load() < kInterrupted)
    {
        std::this_thread::yield();
    }
    mgr.invalidate(nsId, "db");
    changeAnnounced.set_value();
    for (auto& build : builds) build.join();

    std::unordered_set<const json::Json*> copies;
    for (const auto& handler : interrupted)
    {
        ASSERT_NE(handler, nullptr);
        EXPECT_EQ(handler->get("k"), json::Json {"\"old\""});
        copies.insert(&handler->get("k"));
    }
    EXPECT_EQ(copies.size(), static_cast<std::size_t>(kInterrupted));

    auto next = mgr.getKVDBHandler(reader, "db");
    EXPECT_EQ(next->get("k"), json::Json {"\"new\""});
    EXPECT_EQ(reads.load(), kInterrupted + 1);
}

// A KVDB without entries is loaded and invalidated like any other
TEST_F(KVDB_Manager_Unit, InvalidateOfAnEmptyKvdbMakesTheNextRequestReadTheStore)
{
    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsId {"ns"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> reader;
    const cm::store::dataType::KVDB empty {"85853f26-5779-469b-86c4-c47ee7d400b4", "db", json::Json {"{}"}, true};

    ON_CALL(reader, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    EXPECT_CALL(reader, getKVDBByName("db"))
        .WillOnce(::testing::Return(empty))
        .WillOnce(::testing::Return(kvdbWith("db", "filled")));

    auto before = mgr.getKVDBHandler(reader, "db");
    EXPECT_FALSE(before->contains("k"));

    mgr.invalidate(nsId, "db");

    auto after = mgr.getKVDBHandler(reader, "db");
    EXPECT_EQ(after->get("k"), json::Json {"\"filled\""});
    EXPECT_FALSE(before->contains("k"));
}

// Changes announced while several builds read and keep their copies. Whatever the interleaving, a request made after
// the last change was announced gets the last content.
TEST_F(KVDB_Manager_Unit, ParallelInvalidateAndRead_RequestAfterTheLastChangeGetsTheLastContent)
{
    constexpr int kChanges = 200;
    constexpr int kReaders = 4;

    kvdbstore::KVDBManager mgr;
    cm::store::NamespaceId nsId {"ns"};
    ::testing::NiceMock<cm::store::MockICMStoreNSReader> reader;
    std::atomic<int> stored {0};

    ON_CALL(reader, getNamespaceId()).WillByDefault(::testing::ReturnRef(nsId));
    ON_CALL(reader, getKVDBByName("db"))
        .WillByDefault(::testing::Invoke([&](const std::string&) { return kvdbWith("db", std::to_string(stored)); }));

    std::atomic<bool> done {false};
    std::atomic<int> running {0};
    std::atomic<long> requests {0};
    std::vector<std::thread> readers;
    readers.reserve(kReaders);
    for (int i = 0; i < kReaders; ++i)
    {
        readers.emplace_back(
            [&]
            {
                // Keeps a copy alive between requests, as a running environment does
                std::shared_ptr<kvdbstore::IKVDBHandler> kept = mgr.getKVDBHandler(reader, "db");
                ++running;
                while (!done.load(std::memory_order_acquire))
                {
                    kept = mgr.getKVDBHandler(reader, "db");
                    ++requests;
                }
            });
    }

    // Every reader holds a copy before the first change, and requests keep arriving between two changes
    while (running.load() < kReaders)
    {
        std::this_thread::yield();
    }
    for (int change = 1; change <= kChanges; ++change)
    {
        const long requestsBefore = requests.load();
        while (requests.load() == requestsBefore)
        {
            std::this_thread::yield();
        }
        stored = change;
        if (change % 2 == 0)
        {
            mgr.invalidate(nsId, "db");
        }
        else
        {
            mgr.invalidateNamespace(nsId);
        }
    }

    auto last = mgr.getKVDBHandler(reader, "db");
    const std::string expected = "\"" + std::to_string(kChanges) + "\"";
    EXPECT_EQ(last->get("k"), json::Json {expected.c_str()});

    done.store(true, std::memory_order_release);
    for (auto& t : readers) t.join();
}
