// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <atomic>
#include <thread>
#include <vector>

#include <bk/mockController.hpp>
#include <builder/mockBuilder.hpp>
#include <builder/mockPolicy.hpp>

#include "tester.hpp"

const std::string ENVIRONMENT_NAME = "Test";
const cm::store::NamespaceId POLICY_NAMESPACE {"policy_name_0"};
const uint32_t LIFESPAM = 1234;

class TesterTest : public ::testing::Test
{
protected:
    std::shared_ptr<builder::mocks::MockBuilder> m_mockBuilder;
    std::shared_ptr<bk::mocks::MockMakerController> m_mockControllerMaker;
    std::shared_ptr<bk::mocks::MockController> m_mockController;
    std::shared_ptr<builder::mocks::MockPolicy> m_mockPolicy;
    std::shared_ptr<router::Tester> m_test;

public:
    void SetUp() override
    {
        m_mockBuilder = std::make_shared<builder::mocks::MockBuilder>();
        m_mockControllerMaker = std::make_shared<bk::mocks::MockMakerController>();
        m_mockController = std::make_shared<bk::mocks::MockController>();
        m_mockPolicy = std::make_shared<builder::mocks::MockPolicy>();
        auto environmentBuilder = std::make_shared<router::EnvironmentBuilder>(m_mockBuilder, m_mockControllerMaker);
        m_test = std::make_shared<router::Tester>(environmentBuilder);
    }

    void TearDown() override { m_test.reset(); }

    void addEntryCallers(const std::unordered_set<base::Name>& fakeAssets, const std::string& hash)
    {
        // The tester builds in test mode, which is what gives its controllers the traceables it subscribes to
        EXPECT_CALL(*m_mockBuilder, buildPolicy(testing::_, true)).WillOnce(::testing::Return(m_mockPolicy));
        EXPECT_CALL(*m_mockPolicy, assets()).WillRepeatedly(::testing::ReturnRefOfCopy(fakeAssets));
        EXPECT_CALL(*m_mockControllerMaker, create(testing::_, ::testing::Not(::testing::IsEmpty()), testing::_))
            .WillOnce(::testing::Return(m_mockController));

        EXPECT_CALL(*m_mockPolicy, expression()).WillOnce(::testing::ReturnRefOfCopy(base::Expression {}));
        EXPECT_CALL(*m_mockPolicy, hash()).WillOnce(::testing::ReturnRefOfCopy(hash));
    }

    void stopControllerCall(size_t times = 1) { EXPECT_CALL(*m_mockController, stop()).Times(times); }

    void rebuildEntryFailture()
    {
        EXPECT_CALL(*m_mockBuilder, buildPolicy(testing::_, testing::_))
            .WillOnce(::testing::Throw(std::runtime_error("Policy was not building")));
    }

    void rebuildEntryCallersSuccess(const std::unordered_set<base::Name>& fakeAssets, const std::string& hash)
    {
        // The tester builds in test mode, which is what gives its controllers the traceables it subscribes to
        EXPECT_CALL(*m_mockBuilder, buildPolicy(testing::_, true)).WillOnce(::testing::Return(m_mockPolicy));
        EXPECT_CALL(*m_mockPolicy, assets()).WillRepeatedly(::testing::ReturnRefOfCopy(fakeAssets));
        EXPECT_CALL(*m_mockControllerMaker, create(testing::_, ::testing::Not(::testing::IsEmpty()), testing::_))
            .WillOnce(::testing::Return(m_mockController));

        EXPECT_CALL(*m_mockPolicy, expression()).WillOnce(::testing::ReturnRefOfCopy(base::Expression {}));
        EXPECT_CALL(*m_mockPolicy, hash()).WillOnce(::testing::ReturnRefOfCopy(hash));
    }

    void ingestTestCallersSuccess(const char* event)
    {
        EXPECT_CALL(*m_mockController, subscribe(testing::_, testing::_))
            .WillOnce(::testing::Return(bk::Subscription(1)));
        EXPECT_CALL(*m_mockController, ingestGet(testing::_))
            .WillOnce(::testing::Return(std::make_shared<json::Json>(event)));
        EXPECT_CALL(*m_mockController, unsubscribeAll());
    }

    void ingestTestCallersFailture()
    {
        EXPECT_CALL(*m_mockController, subscribe(testing::_, testing::_))
            .WillOnce(::testing::Return(base::Error {"error"}));
        EXPECT_CALL(*m_mockController, unsubscribeAll());
    }
};

TEST_F(TesterTest, AddEntryRepeatdly)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    auto error = m_test->addEntry(entryPost, /*ignoreFail=*/false);
    stopControllerCall();

    EXPECT_EQ(error, std::nullopt);

    addEntryCallers(fakeAssets, hash);
    error = m_test->addEntry(entryPost, /*ignoreFail=*/false);
    stopControllerCall();

    EXPECT_STREQ(error.value().message.c_str(), "The 'Test' environment already exists.");
}

TEST_F(TesterTest, AddEntrySuccess)
{
    auto entryPostOne = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    auto error = m_test->addEntry(entryPostOne, /*ignoreFail=*/false);
    EXPECT_EQ(error, std::nullopt);

    auto entryPostTwo = router::test::EntryPost {ENVIRONMENT_NAME + "mirror", POLICY_NAMESPACE, LIFESPAM};

    addEntryCallers(fakeAssets, hash);
    error = m_test->addEntry(entryPostTwo, /*ignoreFail=*/false);
    EXPECT_EQ(error, std::nullopt);

    stopControllerCall(2);
}

TEST_F(TesterTest, FailedCreatingEnvironment)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, cm::store::NamespaceId {"decoder"}, LIFESPAM};

    EXPECT_CALL(*m_mockBuilder, buildPolicy(testing::_, testing::_)).WillOnce(::testing::Return(nullptr));
    EXPECT_CALL(*m_mockControllerMaker, create(testing::_, testing::_, testing::_)).Times(0);

    auto error = m_test->addEntry(entryPost, /*ignoreFail=*/false);

    EXPECT_TRUE(error.has_value());

    EXPECT_STREQ(error.value().message.c_str(),
                 "Failed to create the testing environment: Failed to build policy 'decoder'");
}

TEST_F(TesterTest, FailedCreatingEnvironmentControllerNull)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    EXPECT_CALL(*m_mockBuilder, buildPolicy(testing::_, testing::_)).WillOnce(::testing::Return(m_mockPolicy));
    EXPECT_CALL(*m_mockPolicy, assets()).WillRepeatedly(::testing::ReturnRefOfCopy(fakeAssets));
    EXPECT_CALL(*m_mockPolicy, expression()).WillOnce(::testing::ReturnRefOfCopy(base::Expression {}));
    EXPECT_CALL(*m_mockControllerMaker, create(testing::_, testing::_, testing::_))
        .WillOnce(::testing::Return(nullptr));
    EXPECT_CALL(*m_mockPolicy, hash()).Times(0);

    auto error = m_test->addEntry(entryPost, /*ignoreFail=*/false);

    EXPECT_TRUE(error.has_value());
    EXPECT_STREQ(error.value().message.c_str(),
                 "Failed to create the testing environment: Failed to create controller for policy 'policy_name_0'");
}

TEST_F(TesterTest, FailedRemovingEnvironment)
{
    auto error = m_test->removeEntry(ENVIRONMENT_NAME);

    EXPECT_TRUE(error.has_value());

    EXPECT_STREQ(error.value().message.c_str(), "The 'Test' environment does not exist.");
}

TEST_F(TesterTest, SuccessRemovingEnvironment)
{
    auto entryPostOne = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPostOne, /*ignoreFail=*/false);
    stopControllerCall();

    auto error = m_test->removeEntry(ENVIRONMENT_NAME);

    EXPECT_FALSE(error.has_value());
}

TEST_F(TesterTest, FaildedRebuildingEnvironment)
{
    auto error = m_test->rebuildEntry(ENVIRONMENT_NAME);

    EXPECT_TRUE(error.has_value());

    EXPECT_STREQ(error.value().message.c_str(), "The 'Test' environment does not exist.");
}

TEST_F(TesterTest, FaildedRebuildingEnvironmentMakeControllerError)
{
    auto entryPostOne = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    std::unordered_set<base::Name> fakeAssets {};
    const std::string hash = "hash";
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPostOne, /*ignoreFail=*/false);
    stopControllerCall();

    rebuildEntryFailture();
    auto error = m_test->rebuildEntry(ENVIRONMENT_NAME);

    EXPECT_TRUE(error.has_value());
    EXPECT_STREQ(error.value().message.c_str(), "Failed to create the 'Test' environment: Policy was not building");
}

TEST_F(TesterTest, SuccessRebuildingEnvironment)
{
    auto entryPostOne = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    std::unordered_set<base::Name> fakeAssets {};
    const std::string hash = "hash";
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPostOne, /*ignoreFail=*/false);
    EXPECT_CALL(*m_mockController, stop());

    rebuildEntryCallersSuccess(fakeAssets, hash);
    auto error = m_test->rebuildEntry(ENVIRONMENT_NAME);

    EXPECT_FALSE(error.has_value());
}

TEST_F(TesterTest, FailedEnableEntry)
{
    auto error = m_test->enableEntry(ENVIRONMENT_NAME);

    EXPECT_TRUE(error.has_value());

    EXPECT_STREQ(error.value().message.c_str(), "The 'Test' environment does not exist.");
}

TEST_F(TesterTest, SuccessEnableEntry)
{
    auto entryPostOne = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPostOne, /*ignoreFail=*/false);
    stopControllerCall();

    auto error = m_test->enableEntry(ENVIRONMENT_NAME);

    EXPECT_FALSE(error.has_value());
}

TEST_F(TesterTest, SuccessGetEntries)
{
    auto entryPostOne = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPostOne, /*ignoreFail=*/false);

    auto entryPostTwo = router::test::EntryPost {ENVIRONMENT_NAME + "mirror", POLICY_NAMESPACE, LIFESPAM};

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPostTwo, /*ignoreFail=*/false);

    stopControllerCall(2);

    EXPECT_EQ(m_test->getEntries().size(), 2);
}

TEST_F(TesterTest, FailtureGetEntry)
{
    auto error = m_test->getEntry(ENVIRONMENT_NAME);

    EXPECT_TRUE(std::holds_alternative<base::Error>(error));

    EXPECT_STREQ(std::get<base::Error>(error).message.c_str(), "The 'Test' environment does not exist.");
}

TEST_F(TesterTest, FailtureGetEntryBoundsLongName)
{
    const std::string longName(5000, 'x');
    auto error = m_test->getEntry(longName);

    ASSERT_TRUE(std::holds_alternative<base::Error>(error));
    EXPECT_EQ(std::get<base::Error>(error).message,
              "The '" + std::string(128, 'x') + "... (5000 bytes)' environment does not exist.");
}

TEST_F(TesterTest, SuccessGetEntry)
{
    auto entryPostOne = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));
    addEntryCallers(fakeAssets, "");
    m_test->addEntry(entryPostOne, /*ignoreFail=*/false);
    // EXPECT_CALL(*m_mockController, stop());

    // auto response = m_test->getEntry(ENVIRONMENT_NAME);

    // EXPECT_FALSE(std::holds_alternative<base::Error>(response));

    // EXPECT_STREQ(std::get<router::test::Entry>(response).name().c_str(), ENVIRONMENT_NAME.c_str());
}

TEST_F(TesterTest, SuccessIngestTest)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPost, /*ignoreFail=*/false);

    m_test->enableEntry(ENVIRONMENT_NAME);

    std::unordered_set<std::string> fakeAssetsString {};
    fakeAssetsString.insert("asset/test/0");
    router::test::Options opt(router::test::Options::TraceLevel::ASSET_ONLY, fakeAssetsString, ENVIRONMENT_NAME);
    auto event = R"({"key": "value"})";
    auto jsonEvent = std::make_shared<json::Json>(R"({"key": "value"})");

    ingestTestCallersSuccess(event);

    auto response = m_test->ingestTest(std::move(jsonEvent), opt);
    EXPECT_FALSE(std::holds_alternative<base::Error>(response));

    stopControllerCall();
}

TEST_F(TesterTest, FailtureIngestTestNameNotExist)
{
    std::unordered_set<std::string> fakeAssetsString {};
    fakeAssetsString.insert("asset/test/0");
    router::test::Options opt(router::test::Options::TraceLevel::ASSET_ONLY, fakeAssetsString, ENVIRONMENT_NAME);
    auto event = std::make_shared<json::Json>(R"({"key": "value"})");

    auto response = m_test->ingestTest(std::move(event), opt);
    EXPECT_TRUE(std::holds_alternative<base::Error>(response));
}

TEST_F(TesterTest, FailtureIngestTestNotEnabled)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPost, /*ignoreFail=*/false);

    std::unordered_set<std::string> fakeAssetsString {};
    fakeAssetsString.insert("asset/test/0");
    router::test::Options opt(router::test::Options::TraceLevel::ASSET_ONLY, fakeAssetsString, ENVIRONMENT_NAME);
    auto event = std::make_shared<json::Json>(R"({"key": "value"})");

    auto response = m_test->ingestTest(std::move(event), opt);
    EXPECT_TRUE(std::holds_alternative<base::Error>(response));

    stopControllerCall();
}

TEST_F(TesterTest, FailtureIngestTestNotSubscribe)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPost, /*ignoreFail=*/false);

    m_test->enableEntry(ENVIRONMENT_NAME);

    std::unordered_set<std::string> fakeAssetsString {};
    fakeAssetsString.insert("asset/test/0");
    router::test::Options opt(router::test::Options::TraceLevel::ASSET_ONLY, fakeAssetsString, ENVIRONMENT_NAME);
    auto event = std::make_shared<json::Json>(R"({"key": "value"})");

    ingestTestCallersFailture();

    auto response = m_test->ingestTest(std::move(event), opt);
    EXPECT_TRUE(std::holds_alternative<base::Error>(response));

    stopControllerCall();
}

TEST_F(TesterTest, FailtureGetAssetsNameNotExist)
{
    auto error = m_test->getAssets(ENVIRONMENT_NAME);

    EXPECT_TRUE(std::holds_alternative<base::Error>(error));

    EXPECT_STREQ(std::get<base::Error>(error).message.c_str(), "The 'Test' environment does not exist.");
}

TEST_F(TesterTest, FailtureGetAssetsNameNotEnabled)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPost, /*ignoreFail=*/false);

    auto error = m_test->getAssets(ENVIRONMENT_NAME);

    EXPECT_TRUE(std::holds_alternative<base::Error>(error));

    EXPECT_STREQ(std::get<base::Error>(error).message.c_str(), "The 'Test' environment is not builded");

    stopControllerCall();
}

TEST_F(TesterTest, SuccessGetAssets)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPost, /*ignoreFail=*/false);
    m_test->enableEntry(ENVIRONMENT_NAME);

    std::unordered_set<std::string> fakeAssetsString {};
    fakeAssetsString.insert("asset/test/0");
    EXPECT_CALL(*m_mockController, getTraceables()).WillOnce(::testing::ReturnRef(fakeAssetsString));
    auto error = m_test->getAssets(ENVIRONMENT_NAME);

    EXPECT_FALSE(std::holds_alternative<base::Error>(error));

    stopControllerCall();
}

TEST_F(TesterTest, FailtureUpdateLastUsedNameNotExist)
{
    EXPECT_FALSE(m_test->updateLastUsed(ENVIRONMENT_NAME));
}

TEST_F(TesterTest, SucessUpdateLast)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPost, /*ignoreFail=*/false);
    EXPECT_TRUE(m_test->updateLastUsed(ENVIRONMENT_NAME));

    stopControllerCall();
}

/**************************************************************************
 * renameEntry tests
 *************************************************************************/

TEST_F(TesterTest, RenameEntryFromNotExist)
{
    auto error = m_test->renameEntry("nonExistent", "newName");
    EXPECT_TRUE(error.has_value());
    EXPECT_STREQ(error.value().message.c_str(), "Error renaming session: The 'nonExistent' environment does not exist");
}

TEST_F(TesterTest, RenameEntryToAlreadyExists)
{
    auto entryPostOne = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    auto entryPostTwo = router::test::EntryPost {"Other", POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPostOne, /*ignoreFail=*/false);

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPostTwo, /*ignoreFail=*/false);

    auto error = m_test->renameEntry(ENVIRONMENT_NAME, "Other");
    EXPECT_TRUE(error.has_value());
    EXPECT_STREQ(error.value().message.c_str(), "Error renaming session: The 'Other' environment already exists");

    stopControllerCall(2);
}

TEST_F(TesterTest, RenameEntrySuccess)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPost, /*ignoreFail=*/false);

    auto error = m_test->renameEntry(ENVIRONMENT_NAME, "Renamed");
    EXPECT_FALSE(error.has_value());

    // Verify old name no longer exists
    auto get = m_test->getEntry(ENVIRONMENT_NAME);
    EXPECT_TRUE(std::holds_alternative<base::Error>(get));

    // Verify new name exists
    get = m_test->getEntry("Renamed");
    EXPECT_FALSE(std::holds_alternative<base::Error>(get));

    stopControllerCall();
}

/**************************************************************************
 * addTrace coverage via ingestTest with subscriber callback invocation
 *************************************************************************/

TEST_F(TesterTest, IngestTestWithTraceAll)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPost, /*ignoreFail=*/false);
    m_test->enableEntry(ENVIRONMENT_NAME);

    std::unordered_set<std::string> fakeAssetsString {};
    fakeAssetsString.insert("asset/test/0");
    router::test::Options opt(router::test::Options::TraceLevel::ALL, fakeAssetsString, ENVIRONMENT_NAME);

    bk::Subscriber capturedSub;
    EXPECT_CALL(*m_mockController, subscribe(testing::_, testing::_))
        .WillOnce(
            [&capturedSub](const std::string&, bk::Subscriber sub) -> base::RespOrError<bk::Subscription>
            {
                capturedSub = std::move(sub);
                return bk::Subscription(1);
            });

    auto event = R"({"key": "value"})";
    EXPECT_CALL(*m_mockController, ingestGet(testing::_))
        .WillOnce(
            [&capturedSub, &event](base::Event&&) -> base::Event
            {
                // Simulate trace callbacks during ingestion
                capturedSub("trace line 1", false);
                capturedSub("trace line 2", true);
                capturedSub("SUCCESS", true);
                capturedSub("", false); // empty trace - should be ignored
                return std::make_shared<json::Json>(event);
            });
    EXPECT_CALL(*m_mockController, unsubscribeAll());

    auto jsonEvent = std::make_shared<json::Json>(R"({"key": "value"})");
    auto response = m_test->ingestTest(std::move(jsonEvent), opt);
    EXPECT_FALSE(std::holds_alternative<base::Error>(response));

    auto& output = std::get<router::test::Output>(response);
    // Verify traces were collected
    EXPECT_FALSE(output.traceList().empty());

    stopControllerCall();
}

TEST_F(TesterTest, IngestTestWithTraceAssetOnly)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPost, /*ignoreFail=*/false);
    m_test->enableEntry(ENVIRONMENT_NAME);

    std::unordered_set<std::string> fakeAssetsString {};
    fakeAssetsString.insert("asset/test/0");
    router::test::Options opt(router::test::Options::TraceLevel::ASSET_ONLY, fakeAssetsString, ENVIRONMENT_NAME);

    bk::Subscriber capturedSub;
    EXPECT_CALL(*m_mockController, subscribe(testing::_, testing::_))
        .WillOnce(
            [&capturedSub](const std::string&, bk::Subscriber sub) -> base::RespOrError<bk::Subscription>
            {
                capturedSub = std::move(sub);
                return bk::Subscription(1);
            });

    auto event = R"({"key": "value"})";
    EXPECT_CALL(*m_mockController, ingestGet(testing::_))
        .WillOnce(
            [&capturedSub, &event](base::Event&&) -> base::Event
            {
                // With ASSET_ONLY, non-SUCCESS traces should NOT be stored
                capturedSub("some trace detail", false);
                capturedSub("SUCCESS", true);
                return std::make_shared<json::Json>(event);
            });
    EXPECT_CALL(*m_mockController, unsubscribeAll());

    auto jsonEvent = std::make_shared<json::Json>(R"({"key": "value"})");
    auto response = m_test->ingestTest(std::move(jsonEvent), opt);
    EXPECT_FALSE(std::holds_alternative<base::Error>(response));

    auto& output = std::get<router::test::Output>(response);
    // Traces should have the asset entry but only SUCCESS marker, no detailed traces
    EXPECT_FALSE(output.traceList().empty());

    stopControllerCall();
}

TEST_F(TesterTest, UpdateLastUsedWithExplicitTimestamp)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    const std::string hash = "hash";
    std::unordered_set<base::Name> fakeAssets {};
    fakeAssets.insert(base::Name("asset/test/0"));

    addEntryCallers(fakeAssets, hash);
    m_test->addEntry(entryPost, /*ignoreFail=*/false);
    EXPECT_TRUE(m_test->updateLastUsed(ENVIRONMENT_NAME, 12345));

    stopControllerCall();
}

/**************************************************************************
 * replaceEntry tests
 *************************************************************************/

TEST_F(TesterTest, ReplaceEntryFromNotExist)
{
    auto result = m_test->replaceEntry("nonExistent", "Other");
    ASSERT_TRUE(std::holds_alternative<base::Error>(result));
    EXPECT_STREQ(std::get<base::Error>(result).message.c_str(),
                 "Error replacing session: The 'nonExistent' environment does not exist");
}

TEST_F(TesterTest, ReplaceEntrySameName)
{
    auto result = m_test->replaceEntry(ENVIRONMENT_NAME, ENVIRONMENT_NAME);
    EXPECT_TRUE(std::holds_alternative<base::Error>(result));
}

TEST_F(TesterTest, ReplaceEntryTargetAbsent)
{
    auto entryPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    std::unordered_set<base::Name> fakeAssets {base::Name("asset/test/0")};

    addEntryCallers(fakeAssets, "hash");
    ASSERT_FALSE(m_test->addEntry(entryPost, /*ignoreFail=*/false).has_value());

    auto result = m_test->replaceEntry(ENVIRONMENT_NAME, "Final");
    ASSERT_FALSE(std::holds_alternative<base::Error>(result));
    EXPECT_FALSE(std::get<std::optional<router::test::Entry>>(result).has_value());

    EXPECT_TRUE(std::holds_alternative<base::Error>(m_test->getEntry(ENVIRONMENT_NAME)));
    auto renamed = m_test->getEntry("Final");
    ASSERT_FALSE(std::holds_alternative<base::Error>(renamed));
    EXPECT_EQ(std::get<router::test::Entry>(renamed).name(), "Final");
    EXPECT_EQ(m_test->getEntries().size(), 1u);

    stopControllerCall();
}

TEST_F(TesterTest, ReplaceEntryTargetPresentReturnsReplaced)
{
    const cm::store::NamespaceId oldNamespace {"policy_old_0"};
    auto finalPost = router::test::EntryPost {"Final", oldNamespace, LIFESPAM};
    auto tmpPost = router::test::EntryPost {ENVIRONMENT_NAME, POLICY_NAMESPACE, LIFESPAM};
    std::unordered_set<base::Name> fakeAssets {base::Name("asset/test/0")};

    addEntryCallers(fakeAssets, "hash");
    ASSERT_FALSE(m_test->addEntry(finalPost, /*ignoreFail=*/false).has_value());
    addEntryCallers(fakeAssets, "hash");
    ASSERT_FALSE(m_test->addEntry(tmpPost, /*ignoreFail=*/false).has_value());

    // The replaced entry's controller stops when it leaves the table; the survivor's at teardown.
    stopControllerCall(2);

    auto result = m_test->replaceEntry(ENVIRONMENT_NAME, "Final");
    ASSERT_FALSE(std::holds_alternative<base::Error>(result));
    const auto& replaced = std::get<std::optional<router::test::Entry>>(result);
    ASSERT_TRUE(replaced.has_value());
    EXPECT_EQ(replaced->name(), "Final");
    EXPECT_EQ(replaced->namespaceId(), oldNamespace);

    EXPECT_EQ(m_test->getEntries().size(), 1u);
    auto survivor = m_test->getEntry("Final");
    ASSERT_FALSE(std::holds_alternative<base::Error>(survivor));
    EXPECT_EQ(std::get<router::test::Entry>(survivor).namespaceId(), POLICY_NAMESPACE);
    EXPECT_TRUE(std::holds_alternative<base::Error>(m_test->getEntry(ENVIRONMENT_NAME)));
}

TEST_F(TesterTest, IngestDuringReplaceNeverSeesTheSpaceMissing)
{
    constexpr std::size_t kReplacements = 300;
    const std::string space = "space";

    std::unordered_set<base::Name> fakeAssets {base::Name("asset/test/0")};
    const std::string hash = "hash";
    EXPECT_CALL(*m_mockBuilder, buildPolicy(testing::_, testing::_)).WillRepeatedly(::testing::Return(m_mockPolicy));
    EXPECT_CALL(*m_mockPolicy, assets()).WillRepeatedly(::testing::ReturnRefOfCopy(fakeAssets));
    EXPECT_CALL(*m_mockPolicy, expression()).WillRepeatedly(::testing::ReturnRefOfCopy(base::Expression {}));
    EXPECT_CALL(*m_mockPolicy, hash()).WillRepeatedly(::testing::ReturnRefOfCopy(hash));
    EXPECT_CALL(*m_mockControllerMaker, create(testing::_, testing::_, testing::_))
        .WillRepeatedly(::testing::Return(m_mockController));
    EXPECT_CALL(*m_mockController, subscribe(testing::_, testing::_))
        .WillRepeatedly(::testing::Return(bk::Subscription(1)));
    EXPECT_CALL(*m_mockController, ingestGet(testing::_))
        .WillRepeatedly(::testing::Invoke([](base::Event&&) { return std::make_shared<json::Json>(R"({})"); }));
    EXPECT_CALL(*m_mockController, unsubscribeAll()).Times(testing::AnyNumber());
    EXPECT_CALL(*m_mockController, stop()).Times(testing::AnyNumber());

    ASSERT_FALSE(m_test->addEntry(router::test::EntryPost {space, POLICY_NAMESPACE, 0}, false).has_value());
    ASSERT_FALSE(m_test->enableEntry(space).has_value());

    std::atomic<bool> replacing {true};
    std::atomic<std::size_t> ingested {0};
    std::vector<std::string> replaceErrors;
    std::vector<std::string> ingestErrors;

    std::thread replacer(
        [&]()
        {
            for (std::size_t i = 0; i < kReplacements; ++i)
            {
                const auto tmp = "tmp_" + std::to_string(i);
                const cm::store::NamespaceId ns {"ns_" + std::to_string(i)};
                if (auto err = m_test->addEntry(router::test::EntryPost {tmp, ns, 0}, false); err)
                {
                    replaceErrors.push_back(err->message);
                    break;
                }
                if (auto err = m_test->enableEntry(tmp); err)
                {
                    replaceErrors.push_back(err->message);
                    break;
                }
                auto result = m_test->replaceEntry(tmp, space);
                if (std::holds_alternative<base::Error>(result))
                {
                    replaceErrors.push_back(std::get<base::Error>(result).message);
                    break;
                }
            }
            replacing = false;
        });

    std::thread ingester(
        [&]()
        {
            router::test::Options opt(router::test::Options::TraceLevel::NONE, {}, space);
            while (replacing)
            {
                auto event = std::make_shared<json::Json>(R"({"key": "value"})");
                auto response = m_test->ingestTest(std::move(event), opt);
                if (std::holds_alternative<base::Error>(response))
                {
                    ingestErrors.push_back(std::get<base::Error>(response).message);
                    if (ingestErrors.size() > 5)
                    {
                        break;
                    }
                }
                else
                {
                    ++ingested;
                }
            }
        });

    replacer.join();
    ingester.join();

    EXPECT_TRUE(replaceErrors.empty()) << replaceErrors.front();
    EXPECT_TRUE(ingestErrors.empty()) << ingestErrors.front();
    EXPECT_GT(ingested.load(), 0u);
    EXPECT_EQ(m_test->getEntries().size(), 1u);
    EXPECT_EQ(std::get<router::test::Entry>(m_test->getEntry(space)).namespaceId().toStr(),
              "ns_" + std::to_string(kReplacements - 1));
}
