// SPDX-License-Identifier: AGPL-3.0-or-later
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <fmt/format.h>

#include <base/json.hpp>
#include <base/logCapture.hpp>
#include <base/logging.hpp>
#include <base/syncStatus.hpp>
#include <cmcontent/fakeContentTopic.hpp>
#include <cmcontent/registration.hpp>
#include <iockvdb/helpers.hpp>
#include <iockvdb/mockManager.hpp>
#include <store/mockStore.hpp>

#include <iocsync/iocsync.hpp>

/*
 * IocSync's own behaviour: one topic per supported type, the forced reload of a missing or
 * unexpectedly empty database, how an outcome becomes the status the API serves, the failure count
 * and its escalation, and the persisted hash that is each topic's token. The download is the content
 * manager's, the database swap the sink's (cmcontent_utest).
 */

using namespace ioc::sync;
using namespace ::testing;

namespace
{

const base::Name STORE_NAME_IOCSYNC {"iocsync/status/0"};
const std::string URL_DOMAIN {"url_domain"};
const std::string HASH_MD5 {"hash_md5"};

std::string topicOf(const std::string& type)
{
    return cmcontent::iocTopic(type);
}

/// A persisted state for two types, each at its own hash.
json::Json stateDoc()
{
    json::Json doc {};
    doc.setArray();
    for (const auto& [type, hash] :
         std::vector<std::pair<std::string, std::string>> {{URL_DOMAIN, "hash-url"}, {HASH_MD5, "hash-md5"}})
    {
        json::Json entry {};
        entry.setString(type, "/ioc_type");
        entry.setString(hash, "/last_data_hash");
        entry.setInt64(1700000000, "/last_successful_update");
        doc.appendJson(entry);
    }
    return doc;
}

IocTypeStatus statusOf(const std::vector<IocTypeStatus>& all, const std::string& type)
{
    for (const auto& entry : all)
    {
        if (entry.type == type)
        {
            return entry;
        }
    }
    ADD_FAILURE() << "no status reported for IOC type '" << type << "'";
    return {};
}

class IocSyncTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        logging::testInit();
        ON_CALL(*store, existsDoc(STORE_NAME_IOCSYNC)).WillByDefault(Return(false));
        ON_CALL(*store, upsertDoc(STORE_NAME_IOCSYNC, _)).WillByDefault(Return(store::mocks::storeOk()));
        ON_CALL(*kvdb, exists(_)).WillByDefault(Return(true));
        // Every type other than the one a test scripts finds nothing new.
        for (const auto& type : ioc::kvdb::details::getSupportedIocTypes())
        {
            topics.scriptStatus(topicOf(std::string {type}), content_manager::CycleStatus::Unchanged);
        }
    }

    std::unique_ptr<IocSync> build(std::size_t attempts = 1)
    {
        return std::make_unique<IocSync>(
            kvdb, store, topics.factory(), cmcontent::Options {}, cmcontent::RetryPolicy {attempts, 0});
    }

    void withStoredState()
    {
        ON_CALL(*store, existsDoc(STORE_NAME_IOCSYNC)).WillByDefault(Return(true));
        ON_CALL(*store, readDoc(STORE_NAME_IOCSYNC)).WillByDefault(Return(store::mocks::storeReadDocResp(stateDoc())));
    }

    std::shared_ptr<NiceMock<ioc::kvdb::MockKVDBManager>> kvdb {
        std::make_shared<NiceMock<ioc::kvdb::MockKVDBManager>>()};
    std::shared_ptr<NiceMock<store::mocks::MockStore>> store {std::make_shared<NiceMock<store::mocks::MockStore>>()};
    cmcontent::mocks::FakeTopicRegistry topics;
};

} // namespace

TEST_F(IocSyncTest, RegistersOneTopicPerSupportedType)
{
    const auto sync = build();

    const auto supported = ioc::kvdb::details::getSupportedIocTypes();
    EXPECT_EQ(topics.registered().size(), supported.size());
    EXPECT_EQ(sync->getIocStatus().size(), supported.size());
    for (const auto& type : supported)
    {
        const auto spec = topics.specOf(topicOf(std::string {type}));
        ASSERT_TRUE(spec.readiness.has_value()) << type;
        EXPECT_EQ(spec.readiness->consumerId, cmcontent::IOC_CONSUMER_ID);
    }
}

TEST_F(IocSyncTest, EachTopicStartsFromItsPersistedHash)
{
    withStoredState();
    const auto sync = build();

    // A topic that started at "" would re-download every IOC on the first cycle after a restart.
    EXPECT_EQ(topics.tokenStoreOf(topicOf(URL_DOMAIN))->load(topicOf(URL_DOMAIN)), "hash-url");
    EXPECT_EQ(topics.tokenStoreOf(topicOf(HASH_MD5))->load(topicOf(HASH_MD5)), "hash-md5");

    const auto status = statusOf(sync->getIocStatus(), URL_DOMAIN);
    EXPECT_EQ(status.lastSuccessfulUpdate, 1700000000U);
    EXPECT_TRUE(status.available);
}

TEST_F(IocSyncTest, AcceptsTheStateUnderADatabasesKey)
{
    json::Json wrapped {};
    wrapped.setArray("/databases");
    const auto entries = stateDoc().getArray();
    ASSERT_TRUE(entries.has_value());
    for (const auto& entry : *entries)
    {
        wrapped.appendJson(entry, "/databases");
    }
    ON_CALL(*store, existsDoc(STORE_NAME_IOCSYNC)).WillByDefault(Return(true));
    ON_CALL(*store, readDoc(STORE_NAME_IOCSYNC)).WillByDefault(Return(store::mocks::storeReadDocResp(wrapped)));

    const auto sync = build();
    EXPECT_EQ(statusOf(sync->getIocStatus(), URL_DOMAIN).hash, "hash-url");
}

TEST_F(IocSyncTest, RejectsAnUnreadableState)
{
    json::Json invalid {};
    invalid.setString("nonsense", "/whatever");
    ON_CALL(*store, existsDoc(STORE_NAME_IOCSYNC)).WillByDefault(Return(true));
    ON_CALL(*store, readDoc(STORE_NAME_IOCSYNC)).WillByDefault(Return(store::mocks::storeReadDocResp(invalid)));

    EXPECT_THROW(build(), std::runtime_error);
}

TEST_F(IocSyncTest, AMissingDatabaseForcesAFullReload)
{
    withStoredState();
    const auto missing = std::string {ioc::kvdb::details::getDbNameFromType(URL_DOMAIN)};
    ON_CALL(*kvdb, exists(_)).WillByDefault(Invoke([missing](std::string_view name) { return name != missing; }));

    const auto sync = build();
    sync->synchronize();

    // A matching hash says the content has not moved, not that its database still exists.
    for (const auto& call : topics.calls())
    {
        EXPECT_EQ(call.request.forceFullReload, call.topic == topicOf(URL_DOMAIN)) << call.topic;
    }
}

TEST_F(IocSyncTest, ACommittedHashIsReportedAndPersisted)
{
    withStoredState();
    cmcontent::mocks::FakeTopicRegistry::Script updated;
    updated.outcome.status = content_manager::CycleStatus::Updated;
    updated.tokenToStore = "hash-url-v2";
    topics.script(topicOf(URL_DOMAIN), {updated});

    std::optional<json::Json> written;
    EXPECT_CALL(*store, upsertDoc(STORE_NAME_IOCSYNC, _))
        .WillOnce(
            [&written](const base::Name&, const json::Json& doc)
            {
                written.emplace(doc);
                return store::mocks::storeOk();
            });

    const auto sync = build();
    sync->synchronize();

    const auto status = statusOf(sync->getIocStatus(), URL_DOMAIN);
    EXPECT_EQ(status.hash, "hash-url-v2");
    EXPECT_EQ(status.status, base::SyncStatus::READY);
    EXPECT_GT(status.lastSuccessfulUpdate, 1700000000U);

    ASSERT_TRUE(written.has_value());
    const auto entries = written->getArray();
    ASSERT_TRUE(entries.has_value());
    bool found = false;
    for (const auto& entry : *entries)
    {
        std::string type;
        std::string hash;
        if (entry.getString(type, "/ioc_type") == json::RetGet::Success && type == URL_DOMAIN
            && entry.getString(hash, "/last_data_hash") == json::RetGet::Success)
        {
            found = true;
            EXPECT_EQ(hash, "hash-url-v2");
        }
    }
    EXPECT_TRUE(found);
}

TEST_F(IocSyncTest, NothingChangedWritesNothing)
{
    withStoredState();
    EXPECT_CALL(*store, upsertDoc(_, _)).Times(0);

    const auto sync = build();
    sync->synchronize();
}

TEST_F(IocSyncTest, AFailedCycleIsReportedAndKeepsTheExistingVersion)
{
    withStoredState();
    topics.scriptStatus(topicOf(URL_DOMAIN), content_manager::CycleStatus::FailedTransport);

    const auto sync = build(/*attempts=*/2);
    sync->synchronize();

    EXPECT_EQ(topics.callCount(topicOf(URL_DOMAIN)), 2U) << "a failure is retried";
    const auto status = statusOf(sync->getIocStatus(), URL_DOMAIN);
    EXPECT_EQ(status.status, base::SyncStatus::FAILED);
    // The IOCs already on disk are still valid and still served.
    EXPECT_EQ(status.hash, "hash-url");
    EXPECT_TRUE(status.available);
}

TEST_F(IocSyncTest, ADeferralIsNotRetriedNorAFailure)
{
    topics.scriptStatus(topicOf(URL_DOMAIN), content_manager::CycleStatus::SkippedConsumerNotReady);

    const auto sync = build(/*attempts=*/3);
    sync->synchronize();

    EXPECT_EQ(topics.callCount(topicOf(URL_DOMAIN)), 1U);
    EXPECT_EQ(statusOf(sync->getIocStatus(), URL_DOMAIN).status, base::SyncStatus::READY);
}

TEST_F(IocSyncTest, ACycleThatDidNotRunLeavesTheStatusAlone)
{
    cmcontent::mocks::FakeTopicRegistry::Script failing;
    failing.outcome.status = content_manager::CycleStatus::FailedSink;
    cmcontent::mocks::FakeTopicRegistry::Script busy;
    busy.outcome.status = content_manager::CycleStatus::SkippedAlreadyRunning;
    topics.script(topicOf(URL_DOMAIN), {failing, busy});

    const auto sync = build();
    sync->synchronize();
    ASSERT_EQ(statusOf(sync->getIocStatus(), URL_DOMAIN).status, base::SyncStatus::FAILED);

    sync->synchronize();
    EXPECT_EQ(statusOf(sync->getIocStatus(), URL_DOMAIN).status, base::SyncStatus::FAILED);
}

TEST_F(IocSyncTest, ATypeWithNoDataIsNotAvailable)
{
    const auto sync = build();
    EXPECT_FALSE(statusOf(sync->getIocStatus(), URL_DOMAIN).available);
}

TEST_F(IocSyncTest, ShutdownStopsEveryTopicAndTheNextRun)
{
    const auto sync = build();

    sync->requestShutdown();

    EXPECT_EQ(topics.stopCount(topicOf(URL_DOMAIN)), 1U);
    EXPECT_EQ(topics.stopCount(topicOf(HASH_MD5)), 1U);

    sync->synchronize();
    EXPECT_TRUE(topics.calls().empty());
}

TEST_F(IocSyncTest, RefusesAMissingTopicFactory)
{
    EXPECT_THROW(IocSync(kvdb, store, {}, cmcontent::Options {}, cmcontent::RetryPolicy {}), std::invalid_argument);
}

namespace
{

using Script = cmcontent::mocks::FakeTopicRegistry::Script;
using content_manager::CycleStatus;

const std::string URL_DB {ioc::kvdb::details::getDbNameFromType(URL_DOMAIN)};

/// Records captured at @p level whose message contains @p text.
std::size_t countRecords(const base::test::LogCapture& capture, logging::Level level, std::string_view text)
{
    std::size_t count = 0;
    for (const auto& record : capture.records(level))
    {
        if (record.message.find(text) != std::string::npos)
        {
            ++count;
        }
    }
    return count;
}

const std::string EMPTY_DB_WARNING {fmt::format(
    "[IOC::Sync] Database '{}' for IOC type 'url_domain' exists but holds no IOCs; forcing a full resync", URL_DB)};
const std::string FAILED_WARNING {"[IOC::Sync] Failed to synchronize IOC type 'url_domain'"};
const std::string HASH_NOT_FOUND_WARNING {"[IOC::Sync] Hash not found for IOC type 'url_domain', skipping"};
const std::string ESCALATION_ERROR {"[IOC::Sync] IOC type 'url_domain' failed to synchronize 3 times in a row; IOC "
                                    "detection for it uses "};

content_manager::SessionInfo sessionOf(content_manager::SessionKind kind, std::string token)
{
    content_manager::SessionInfo info;
    info.topic = topicOf(URL_DOMAIN);
    info.kind = kind;
    info.remoteToken = std::move(token);
    return info;
}

/// A script entry with @p status only.
Script outcome(CycleStatus status, std::string token = {})
{
    Script script;
    script.outcome.status = status;
    script.tokenToStore = std::move(token);
    return script;
}

/// A cycle whose probe finds no hash for the type: a NoChange session with no remote token, reported Unchanged.
Script sourceMissing()
{
    auto script = outcome(CycleStatus::Unchanged);
    script.driveSink = [](content_manager::IContentSink& sink)
    {
        sink.beginSession(sessionOf(content_manager::SessionKind::NoChange, ""));
    };
    return script;
}

/// A cycle whose probe finds @p token unchanged: a NoChange session, reported Unchanged.
Script noChange(const std::string& token)
{
    auto script = outcome(CycleStatus::Unchanged);
    script.driveSink = [token](content_manager::IContentSink& sink)
    {
        sink.beginSession(sessionOf(content_manager::SessionKind::NoChange, token));
    };
    return script;
}

/// A full reload that stages @p hits (none when empty) and commits; reported @p status with @p token stored.
Script promotion(CycleStatus status, const std::string& token, nlohmann::json hits = nlohmann::json::array())
{
    auto script = outcome(status, token);
    script.driveSink = [token, hits](content_manager::IContentSink& sink)
    {
        ASSERT_EQ(sink.beginSession(sessionOf(content_manager::SessionKind::FullReload, token)),
                  content_manager::SessionDecision::Proceed);
        if (!hits.empty())
        {
            content_manager::ContentPage page;
            page.topic = topicOf(URL_DOMAIN);
            page.hits = &hits;
            ASSERT_EQ(sink.acceptPage(page).status, content_manager::PageStatus::Accepted);
        }
        EXPECT_EQ(sink.commit({}).status, content_manager::CommitStatus::Committed);
    };
    return script;
}

/// IOC documents for url_domain.
nlohmann::json iocHits(const std::vector<std::string>& names)
{
    auto hits = nlohmann::json::array();
    for (const auto& name : names)
    {
        hits.push_back(nlohmann::json {{"_source", {{"document", {{"name", name}, {"type", URL_DOMAIN}}}}}});
    }
    return hits;
}

/// Script the next runs of url_domain. The fake keeps counting its calls across script(), so the entries already
/// consumed are padded.
void scriptNext(cmcontent::mocks::FakeTopicRegistry& topics, const std::vector<Script>& next)
{
    std::vector<Script> all(topics.callCount(topicOf(URL_DOMAIN)), Script {});
    all.insert(all.end(), next.begin(), next.end());
    topics.script(topicOf(URL_DOMAIN), all);
}

/// The calls made to the url_domain topic.
std::vector<cmcontent::mocks::FakeTopicRegistry::Call> urlCalls(const cmcontent::mocks::FakeTopicRegistry& topics)
{
    std::vector<cmcontent::mocks::FakeTopicRegistry::Call> calls;
    for (const auto& call : topics.calls())
    {
        if (call.topic == topicOf(URL_DOMAIN))
        {
            calls.push_back(call);
        }
    }
    return calls;
}

} // namespace

// The stored hash says the content has not moved, but the database lost its data: the type is downloaded again.
TEST_F(IocSyncTest, EmptyDatabaseWithSameHashForcesFullResync)
{
    withStoredState();
    ON_CALL(*kvdb, isEmpty(URL_DB)).WillByDefault(Return(true));
    const auto sync = build();

    base::test::LogCapture capture;
    sync->synchronize();

    for (const auto& call : topics.calls())
    {
        EXPECT_EQ(call.request.forceFullReload, call.topic == topicOf(URL_DOMAIN)) << call.topic;
    }
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, EMPTY_DB_WARNING), 1U);
}

// A type promoted empty is not downloaded again while its hash stays the same, and the WARNING is not repeated.
TEST_F(IocSyncTest, LegitimatelyEmptyTypeIsNotDownloadedAgain)
{
    withStoredState();
    ON_CALL(*kvdb, isEmpty(URL_DB)).WillByDefault(Return(true));
    // Cycle 1: the forced reload promotes no document, which the library reports as Unchanged
    topics.script(topicOf(URL_DOMAIN), {promotion(CycleStatus::Unchanged, "hash-url"), noChange("hash-url")});
    const auto sync = build();
    sync->synchronize();
    ASSERT_TRUE(urlCalls(topics).back().request.forceFullReload);

    base::test::LogCapture capture;
    sync->synchronize();

    EXPECT_FALSE(urlCalls(topics).back().request.forceFullReload);
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, "exists but holds no IOCs"), 0U);
    EXPECT_EQ(statusOf(sync->getIocStatus(), URL_DOMAIN).status, base::SyncStatus::READY);
}

// A failed run that cleared the token of a type known to be empty: with no stored hash there is nothing the
// database is checked against, so no "holds no IOCs" warning even though the last empty promotion is remembered.
TEST_F(IocSyncTest, AClearedHashIsNotCheckedAgainstAKnownEmptyDatabase)
{
    withStoredState();
    ON_CALL(*kvdb, isEmpty(URL_DB)).WillByDefault(Return(true));
    auto failed = outcome(CycleStatus::FailedTransport);
    failed.clearToken = true;
    topics.script(topicOf(URL_DOMAIN),
                  {promotion(CycleStatus::Unchanged, "hash-url"), failed, outcome(CycleStatus::FailedTransport)});
    const auto sync = build();
    sync->synchronize();
    sync->synchronize();
    ASSERT_EQ(statusOf(sync->getIocStatus(), URL_DOMAIN).hash, "");

    base::test::LogCapture capture;
    sync->synchronize();

    EXPECT_EQ(countRecords(capture, logging::Level::Warn, "exists but holds no IOCs"), 0U);
}

// Documents delivered but all discarded leave the database empty too: Updated, and still not downloaded again.
TEST_F(IocSyncTest, TypeWhoseDocumentsAreAllDiscardedIsNotDownloadedAgain)
{
    withStoredState();
    ON_CALL(*kvdb, isEmpty(URL_DB)).WillByDefault(Return(true));
    const auto discarded = nlohmann::json::array({{{"_source", {{"document", {{"type", URL_DOMAIN}}}}}}});
    topics.script(topicOf(URL_DOMAIN), {promotion(CycleStatus::Updated, "hash-url", discarded), noChange("hash-url")});
    const auto sync = build();
    sync->synchronize();
    ASSERT_TRUE(urlCalls(topics).back().request.forceFullReload);

    base::test::LogCapture capture;
    sync->synchronize();

    EXPECT_FALSE(urlCalls(topics).back().request.forceFullReload);
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, "exists but holds no IOCs"), 0U);
}

// Once the type gets data the known-empty hash is cleared: losing that data later forces a download again.
TEST_F(IocSyncTest, KnownEmptyIsClearedWhenTheTypeGetsData)
{
    withStoredState();
    bool empty = true;
    ON_CALL(*kvdb, isEmpty(URL_DB)).WillByDefault(Invoke([&empty](std::string_view) { return empty; }));
    // 2) The same hash is promoted again, this time leaving data behind
    auto withData = promotion(CycleStatus::Updated, "hash-url", iocHits({"a.example"}));
    withData.driveSink = [drive = withData.driveSink, &empty](content_manager::IContentSink& sink)
    {
        drive(sink);
        empty = false;
    };
    topics.script(topicOf(URL_DOMAIN), {promotion(CycleStatus::Unchanged, "hash-url"), withData, noChange("hash-url")});
    const auto sync = build();

    // 1) Promoted empty
    sync->synchronize();
    ASSERT_TRUE(urlCalls(topics).back().request.forceFullReload);
    // 2) Known empty, so not forced; the promotion leaves data
    sync->synchronize();
    ASSERT_FALSE(urlCalls(topics).back().request.forceFullReload);

    // 3) The database is empty again under the same hash
    empty = true;
    base::test::LogCapture capture;
    sync->synchronize();
    EXPECT_TRUE(urlCalls(topics).back().request.forceFullReload);
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, EMPTY_DB_WARNING), 1U);
}

// A run that finds no hash for the type leaves the known-empty hash alone, and the next run starts with clean flags.
TEST_F(IocSyncTest, SourceMissingDoesNotTouchKnownEmpty)
{
    withStoredState();
    ON_CALL(*kvdb, isEmpty(URL_DB)).WillByDefault(Return(true));
    topics.script(topicOf(URL_DOMAIN),
                  {promotion(CycleStatus::Unchanged, "hash-url"),
                   sourceMissing(),
                   outcome(CycleStatus::SkippedConsumerNotReady),
                   noChange("hash-url")});
    const auto sync = build();
    const auto sink = std::dynamic_pointer_cast<cmcontent::IocTypeSink>(topics.sinkOf(topicOf(URL_DOMAIN)));
    ASSERT_NE(sink, nullptr);

    sync->synchronize(); // known empty
    sync->synchronize(); // no hash in the indexer
    ASSERT_TRUE(sink->sourceMissing());
    sync->synchronize(); // a cycle that opens no session
    EXPECT_FALSE(sink->sourceMissing());

    base::test::LogCapture capture;
    sync->synchronize();
    EXPECT_FALSE(urlCalls(topics).back().request.forceFullReload);
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, "exists but holds no IOCs"), 0U);
}

// Without a stored hash the reload is full anyway: an empty database of a new installation is not warned about.
TEST_F(IocSyncTest, NewInstallEmptyDatabasesAreNotWarned)
{
    ON_CALL(*kvdb, isEmpty(_)).WillByDefault(Return(true));
    const auto sync = build();

    base::test::LogCapture capture;
    sync->synchronize();

    for (const auto& call : topics.calls())
    {
        EXPECT_FALSE(call.request.forceFullReload) << call.topic;
    }
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, "exists but holds no IOCs"), 0U);
}

// The forced reload clears the token before downloading: a failed one leaves the type without a hash, so not
// available, until the next sync that succeeds.
TEST_F(IocSyncTest, ForcedResyncFailureClearsTheHashUntilTheNextSync)
{
    withStoredState();
    ON_CALL(*kvdb, isEmpty(URL_DB)).WillByDefault(Return(true));
    auto failed = outcome(CycleStatus::FailedTransport);
    failed.clearToken = true;
    topics.script(topicOf(URL_DOMAIN), {failed, promotion(CycleStatus::Updated, "hash-url-v2", iocHits({"a"}))});

    std::vector<std::string> persisted;
    ON_CALL(*store, upsertDoc(STORE_NAME_IOCSYNC, _))
        .WillByDefault(Invoke(
            [&persisted](const base::Name&, const json::Json& doc)
            {
                for (const auto& entry : doc.getArray().value_or(std::vector<json::Json> {}))
                {
                    std::string type;
                    std::string hash;
                    if (entry.getString(type, "/ioc_type") == json::RetGet::Success && type == URL_DOMAIN
                        && entry.getString(hash, "/last_data_hash") == json::RetGet::Success)
                    {
                        persisted.push_back(hash);
                    }
                }
                return store::mocks::storeOk();
            }));

    const auto sync = build();
    sync->synchronize();

    EXPECT_TRUE(urlCalls(topics).back().request.forceFullReload);
    auto status = statusOf(sync->getIocStatus(), URL_DOMAIN);
    EXPECT_EQ(status.status, base::SyncStatus::FAILED);
    EXPECT_FALSE(status.available);
    EXPECT_EQ(status.hash, "");
    ASSERT_EQ(persisted.size(), 1U);
    EXPECT_EQ(persisted.back(), "");

    ON_CALL(*kvdb, isEmpty(URL_DB)).WillByDefault(Return(false));
    sync->synchronize();

    status = statusOf(sync->getIocStatus(), URL_DOMAIN);
    EXPECT_EQ(status.status, base::SyncStatus::READY);
    EXPECT_TRUE(status.available);
    EXPECT_EQ(status.hash, "hash-url-v2");
}

// A database registered without an instance (its directory missing at start-up): exists() is false and isEmpty()
// throws, as KVDBManager does. The forced reload swaps onto the registered handle instead of adding it.
TEST_F(IocSyncTest, MissingDirectoryIsRefilledByTheNextSync)
{
    withStoredState();
    bool swapped = false;
    ON_CALL(*kvdb, exists(URL_DB)).WillByDefault(Invoke([&swapped](std::string_view) { return swapped; }));
    ON_CALL(*kvdb, isRegistered(URL_DB)).WillByDefault(Return(true));
    ON_CALL(*kvdb, isEmpty(URL_DB))
        .WillByDefault(Invoke(
            [&swapped](std::string_view) -> bool
            {
                if (!swapped)
                {
                    throw std::runtime_error {"KVDB 'ioc_urls_domain': no instance available"};
                }
                return false;
            }));
    // Other names keep their default: an EXPECT_CALL on one name makes the calls on the others unexpected
    EXPECT_CALL(*kvdb, add(_)).Times(AnyNumber());
    EXPECT_CALL(*kvdb, add(StrEq(URL_DB))).Times(0);
    EXPECT_CALL(*kvdb, hotSwap(_, StrEq(URL_DB)))
        .WillOnce(Invoke([&swapped](std::string_view, std::string_view) { swapped = true; }));
    topics.script(topicOf(URL_DOMAIN), {promotion(CycleStatus::Updated, "hash-url", iocHits({"a"}))});

    const auto sync = build();
    sync->synchronize();

    ASSERT_FALSE(urlCalls(topics).empty()) << "the type was not synchronized";
    EXPECT_TRUE(urlCalls(topics).back().request.forceFullReload);
    const auto status = statusOf(sync->getIocStatus(), URL_DOMAIN);
    EXPECT_EQ(status.status, base::SyncStatus::READY);
    EXPECT_TRUE(status.available);
    EXPECT_EQ(sync->consecutiveFailures(URL_DOMAIN), 0U);
}

// Five failed runs of a type with no version: WARNING, WARNING, ERROR, WARNING, WARNING.
TEST_F(IocSyncTest, ThirdConsecutiveFailureLogsOneError)
{
    topics.scriptStatus(topicOf(URL_DOMAIN), CycleStatus::FailedTransport);
    const auto sync = build();

    for (int cycle = 1; cycle <= 5; ++cycle)
    {
        base::test::LogCapture capture;
        sync->synchronize();

        const auto warnings = countRecords(capture, logging::Level::Warn, FAILED_WARNING);
        const auto errors = countRecords(capture, logging::Level::Err, ESCALATION_ERROR + "no data: ");
        EXPECT_EQ(warnings, cycle == 3 ? 0U : 1U) << "cycle " << cycle;
        EXPECT_EQ(errors, cycle == 3 ? 1U : 0U) << "cycle " << cycle;
        EXPECT_EQ(capture.records(logging::Level::Err).size(), errors) << "cycle " << cycle;
    }
}

// A type that holds a version whose database still holds IOCs keeps using it: the ERROR says so.
TEST_F(IocSyncTest, EscalationNamesThePreviousVersion)
{
    withStoredState();
    ON_CALL(*kvdb, isEmpty(URL_DB)).WillByDefault(Return(false));
    topics.scriptStatus(topicOf(URL_DOMAIN), CycleStatus::FailedTransport);
    const auto sync = build();

    base::test::LogCapture capture;
    for (int cycle = 1; cycle <= 3; ++cycle)
    {
        sync->synchronize();
    }

    const auto errors = capture.records(logging::Level::Err);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].message.find(ESCALATION_ERROR + "the previous version: "), std::string::npos)
        << errors[0].message;
}

namespace
{
/// Three failed runs of url_domain, stored at "hash-url"; @return the ERRORs logged.
std::vector<base::test::LogCapture::Record> failThreeTimes(IocSync& sync)
{
    base::test::LogCapture capture;
    for (int cycle = 1; cycle <= 3; ++cycle)
    {
        sync.synchronize();
    }
    return capture.records(logging::Level::Err);
}
} // namespace

// The ERROR names the previous version only if the database still holds IOCs: an empty one gives no data.
TEST_F(IocSyncTest, EscalationSaysNoDataWhenTheDatabaseIsEmpty)
{
    withStoredState();
    ON_CALL(*kvdb, isEmpty(URL_DB)).WillByDefault(Return(true));
    topics.scriptStatus(topicOf(URL_DOMAIN), CycleStatus::FailedTransport);
    const auto sync = build();

    const auto errors = failThreeTimes(*sync);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].message.find(ESCALATION_ERROR + "no data: "), std::string::npos) << errors[0].message;
}

// An emptiness check that fails proves nothing is served: the ERROR says no data, and the run goes on.
TEST_F(IocSyncTest, EscalationSaysNoDataWhenTheEmptinessCheckThrows)
{
    withStoredState();
    // The same-hash check of each run answers; the one of the escalation throws. Other names keep the default.
    EXPECT_CALL(*kvdb, isEmpty(_)).Times(AnyNumber());
    EXPECT_CALL(*kvdb, isEmpty(StrEq(URL_DB)))
        .WillOnce(Return(false))
        .WillOnce(Return(false))
        .WillOnce(Return(false))
        .WillOnce(Throw(std::runtime_error {"RocksDB error"}));
    topics.scriptStatus(topicOf(URL_DOMAIN), CycleStatus::FailedTransport);
    const auto sync = build();

    const auto errors = failThreeTimes(*sync);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].message.find(ESCALATION_ERROR + "no data: "), std::string::npos) << errors[0].message;
    for (const auto& type : ioc::kvdb::details::getSupportedIocTypes())
    {
        EXPECT_EQ(topics.callCount(topicOf(std::string {type})), 3U) << type;
    }
}

// A stored hash whose database is gone serves nothing: the ERROR says no data.
TEST_F(IocSyncTest, EscalationSaysNoDataWhenTheDatabaseIsGone)
{
    withStoredState();
    ON_CALL(*kvdb, exists(URL_DB)).WillByDefault(Return(false));
    topics.scriptStatus(topicOf(URL_DOMAIN), CycleStatus::FailedTransport);
    const auto sync = build();

    const auto errors = failThreeTimes(*sync);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].message.find(ESCALATION_ERROR + "no data: "), std::string::npos) << errors[0].message;
}

// No hash in the indexer for a type that holds a version: WARNING, WARNING, then one ERROR with its own reason.
TEST_F(IocSyncTest, MissingHashEscalatesWithItsOwnReason)
{
    withStoredState();
    topics.script(topicOf(URL_DOMAIN), {sourceMissing()});
    const auto sync = build();

    for (int cycle = 1; cycle <= 3; ++cycle)
    {
        base::test::LogCapture capture;
        sync->synchronize();

        EXPECT_EQ(countRecords(capture, logging::Level::Warn, HASH_NOT_FOUND_WARNING), cycle == 3 ? 0U : 1U)
            << "cycle " << cycle;
        const auto errors = capture.records(logging::Level::Err);
        if (cycle != 3)
        {
            EXPECT_TRUE(errors.empty()) << "cycle " << cycle;
            continue;
        }
        ASSERT_EQ(errors.size(), 1U);
        EXPECT_NE(errors[0].message.find(ESCALATION_ERROR), std::string::npos) << errors[0].message;
        EXPECT_NE(errors[0].message.find(": no hash for the type in the indexer"), std::string::npos)
            << errors[0].message;
    }
    EXPECT_EQ(statusOf(sync->getIocStatus(), URL_DOMAIN).status, base::SyncStatus::READY);
}

namespace
{

/// What a cause row can touch in its run.
struct CauseContext
{
    NiceMock<ioc::kvdb::MockKVDBManager>& kvdb;
    IocSync& sync;
};

struct EscalationCase
{
    std::string name;                                        ///< Row name (test name suffix)
    bool storedHash;                                         ///< Whether url_domain starts with a stored hash
    std::size_t attempts;                                    ///< Attempts per run
    std::function<std::vector<Script>(CauseContext&)> cause; ///< The url_domain scripts of the cause run
    std::size_t expectedCount;                               ///< 2 counts, 1 does not count, 0 resets
    std::string causeWarning {};                             ///< Counting rows: the WARNING until the ERROR replaces it
    std::function<void(IocSync&, const cmcontent::mocks::FakeTopicRegistry&, const base::test::LogCapture&)>
        extraCheck {};
};

void PrintTo(const EscalationCase& c, std::ostream* os)
{
    *os << c.name;
}

class IocSyncEscalationTest
    : public IocSyncTest
    , public WithParamInterface<EscalationCase>
{
};

/// A full reload whose commit fails (the row makes the KVDB throw), reported FailedSink.
Script failedPromotion()
{
    auto script = outcome(CycleStatus::FailedSink);
    script.driveSink = [](content_manager::IContentSink& sink)
    {
        ASSERT_EQ(sink.beginSession(sessionOf(content_manager::SessionKind::FullReload, "remote-2")),
                  content_manager::SessionDecision::Proceed);
        EXPECT_EQ(sink.commit({}).status, content_manager::CommitStatus::RejectedRetrySame);
    };
    return script;
}

} // namespace

TEST_P(IocSyncEscalationTest, CountByCause)
{
    const auto& param = GetParam();
    if (param.storedHash)
    {
        withStoredState();
    }
    ON_CALL(*kvdb, isEmpty(_)).WillByDefault(Return(false));

    // Precondition: one failed run of url_domain
    std::vector<Script> scripts(param.attempts, outcome(CycleStatus::FailedTransport));
    topics.script(topicOf(URL_DOMAIN), scripts);
    const auto sync = build(param.attempts);
    sync->synchronize();
    ASSERT_EQ(sync->consecutiveFailures(URL_DOMAIN), 1U);

    // One run with the cause
    CauseContext context {*kvdb, *sync};
    scriptNext(topics, param.cause(context));

    base::test::LogCapture capture;
    sync->synchronize();

    EXPECT_EQ(sync->consecutiveFailures(URL_DOMAIN), param.expectedCount);
    if (param.extraCheck)
    {
        param.extraCheck(*sync, topics, capture);
    }
    if (param.causeWarning.empty())
    {
        return;
    }

    // Counting rows: the second failure logs the cause's WARNING and no ERROR; the third logs the ERROR instead
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, param.causeWarning), 1U);
    EXPECT_TRUE(capture.records(logging::Level::Err).empty());

    scriptNext(topics, param.cause(context));
    capture.clear();
    sync->synchronize();

    EXPECT_EQ(sync->consecutiveFailures(URL_DOMAIN), 3U);
    EXPECT_EQ(countRecords(capture, logging::Level::Warn, param.causeWarning), 0U);
    const auto errors = capture.records(logging::Level::Err);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].message.find(ESCALATION_ERROR), std::string::npos) << errors[0].message;
}

INSTANTIATE_TEST_SUITE_P(
    ByCause,
    IocSyncEscalationTest,
    Values(
        // Counts
        EscalationCase {"DownloadThrows",
                        true,
                        1,
                        [](CauseContext&) { return std::vector<Script> {outcome(CycleStatus::FailedTransport)}; },
                        2,
                        FAILED_WARNING},
        EscalationCase {"EnsureTargetThrows",
                        true,
                        1,
                        [](CauseContext& c)
                        {
                            ON_CALL(c.kvdb, add(StrEq(URL_DB))).WillByDefault(Throw(std::runtime_error {"disk full"}));
                            return std::vector<Script> {failedPromotion()};
                        },
                        2,
                        FAILED_WARNING},
        EscalationCase {
            "HotSwapThrows",
            true,
            1,
            [](CauseContext& c)
            {
                ON_CALL(c.kvdb, hotSwap(_, StrEq(URL_DB))).WillByDefault(Throw(std::runtime_error {"swap failed"}));
                return std::vector<Script> {failedPromotion()};
            },
            2,
            FAILED_WARNING},
        EscalationCase {"FailedConfig",
                        true,
                        1,
                        [](CauseContext&) { return std::vector<Script> {outcome(CycleStatus::FailedConfig)}; },
                        2,
                        FAILED_WARNING},
        // The hash is read before the run: an earlier attempt of the same run that clears the token (a forced
        // reload does) does not turn the type into a new installation.
        EscalationCase {"MissingHashOfASyncedType",
                        true,
                        2,
                        [](CauseContext&)
                        {
                            auto cleared = outcome(CycleStatus::FailedTransport);
                            cleared.clearToken = true;
                            return std::vector<Script> {cleared, sourceMissing()};
                        },
                        2,
                        "",
                        [](IocSync&, const cmcontent::mocks::FakeTopicRegistry&, const base::test::LogCapture& capture)
                        { EXPECT_EQ(countRecords(capture, logging::Level::Warn, HASH_NOT_FOUND_WARNING), 1U); }},
        EscalationCase {
            "EmptinessCheckThrowsOnSameHash",
            true,
            1,
            [](CauseContext& c)
            {
                ON_CALL(c.kvdb, isEmpty(StrEq(URL_DB))).WillByDefault(Throw(std::runtime_error {"RocksDB error"}));
                return std::vector<Script> {outcome(CycleStatus::Unchanged)};
            },
            2,
            FAILED_WARNING,
            [](IocSync& sync, const cmcontent::mocks::FakeTopicRegistry& topics, const base::test::LogCapture&)
            {
                EXPECT_EQ(statusOf(sync.getIocStatus(), URL_DOMAIN).status, base::SyncStatus::FAILED);
                // Precondition run and nothing more for this type; the others ran in both runs
                EXPECT_EQ(topics.callCount(topicOf(URL_DOMAIN)), 1U);
                EXPECT_EQ(topics.callCount(topicOf(HASH_MD5)), 2U);
            }},
        // Does not count
        EscalationCase {"ConsumerNotReady",
                        true,
                        1,
                        [](CauseContext&)
                        { return std::vector<Script> {outcome(CycleStatus::SkippedConsumerNotReady)}; },
                        1},
        EscalationCase {"PreconditionUnmet",
                        true,
                        1,
                        [](CauseContext&)
                        { return std::vector<Script> {outcome(CycleStatus::SkippedPreconditionUnmet)}; },
                        1},
        EscalationCase {"StopDuringDownload",
                        true,
                        1,
                        [](CauseContext& c)
                        {
                            auto stopped = outcome(CycleStatus::FailedTransport);
                            stopped.driveSink = [&sync = c.sync](content_manager::IContentSink&)
                            {
                                sync.requestShutdown();
                            };
                            return std::vector<Script> {stopped};
                        },
                        1,
                        "",
                        // A stop is not counted, but the failure is still logged.
                        [](IocSync&, const cmcontent::mocks::FakeTopicRegistry&, const base::test::LogCapture& capture)
                        { EXPECT_EQ(countRecords(capture, logging::Level::Warn, FAILED_WARNING), 1U); }},
        EscalationCase {"StopRequested",
                        true,
                        1,
                        [](CauseContext&) { return std::vector<Script> {outcome(CycleStatus::SkippedStopRequested)}; },
                        1},
        EscalationCase {"AlreadyRunning",
                        true,
                        1,
                        [](CauseContext&) { return std::vector<Script> {outcome(CycleStatus::SkippedAlreadyRunning)}; },
                        1},
        EscalationCase {"MissingHashOfANewType",
                        false,
                        1,
                        [](CauseContext&) { return std::vector<Script> {sourceMissing()}; },
                        1,
                        "",
                        // A new installation: nothing was lost, so nothing is logged either.
                        [](IocSync&, const cmcontent::mocks::FakeTopicRegistry&, const base::test::LogCapture& capture)
                        { EXPECT_EQ(countRecords(capture, logging::Level::Warn, HASH_NOT_FOUND_WARNING), 0U); }},
        // Resets
        EscalationCase {"Updated",
                        true,
                        1,
                        [](CauseContext&)
                        { return std::vector<Script> {promotion(CycleStatus::Updated, "remote-2", iocHits({"a"}))}; },
                        0},
        EscalationCase {
            "Unchanged", true, 1, [](CauseContext&) { return std::vector<Script> {noChange("hash-url")}; }, 0},
        EscalationCase {
            "EmptinessCheckThrowsAfterPromotion",
            true,
            1,
            [](CauseContext& c)
            {
                // The same-hash check answers; the check after the promotion throws. Other names keep the default.
                EXPECT_CALL(c.kvdb, isEmpty(_)).Times(AnyNumber());
                EXPECT_CALL(c.kvdb, isEmpty(StrEq(URL_DB)))
                    .WillOnce(Return(false))
                    .WillOnce(Throw(std::runtime_error {"RocksDB error"}));
                return std::vector<Script> {promotion(CycleStatus::Updated, "remote-2", iocHits({"a"}))};
            },
            0,
            "",
            [](IocSync& sync, const cmcontent::mocks::FakeTopicRegistry&, const base::test::LogCapture& capture)
            {
                EXPECT_EQ(countRecords(capture,
                                       logging::Level::Warn,
                                       "[IOC::Sync] Could not check whether IOC type 'url_domain' is "
                                       "empty: RocksDB error"),
                          1U);
                const auto status = statusOf(sync.getIocStatus(), URL_DOMAIN);
                EXPECT_EQ(status.status, base::SyncStatus::READY);
                EXPECT_EQ(status.hash, "remote-2");
            }}),
    [](const TestParamInfo<EscalationCase>& info) { return info.param.name; });
