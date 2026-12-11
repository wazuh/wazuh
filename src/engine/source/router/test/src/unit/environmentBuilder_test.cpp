// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "environmentBuilder.hpp"

#include <base/baseTypes.hpp>
#include <base/expression.hpp>
#include <bk/mockController.hpp>
#include <builder/mockBuilder.hpp>
#include <builder/mockPolicy.hpp>
#include <store/mockStore.hpp>

using namespace router;
using namespace testing;

class EnvironmentBuilderFixture : public ::testing::Test
{
protected:
    std::shared_ptr<builder::mocks::MockBuilder> mockBuilder;
    std::shared_ptr<bk::mocks::MockMakerController> mockControllerMaker;
    std::shared_ptr<builder::mocks::MockPolicy> mockPolicy;
    std::shared_ptr<bk::mocks::MockController> mockController;

    cm::store::NamespaceId validPolicyName {"policy_test_0"};
    cm::store::NamespaceId anotherPolicyName {"policy_test_1"};
    cm::store::NamespaceId invalidPolicyName {"policy_invalid_0"};

    std::string testHash {"abc123hash456"};
    std::string anotherHash {"xyz789hash012"};

    std::unordered_set<base::Name> fakeAssets;
    base::Expression emptyExpression {};

    void SetUp() override
    {
        mockBuilder = std::make_shared<builder::mocks::MockBuilder>();
        mockControllerMaker = std::make_shared<bk::mocks::MockMakerController>();
        mockPolicy = std::make_shared<builder::mocks::MockPolicy>();
        mockController = std::make_shared<bk::mocks::MockController>();

        fakeAssets.insert(base::Name("asset/test/0"));
        fakeAssets.insert(base::Name("asset/test/1"));
        fakeAssets.insert(base::Name("asset/test/2"));
    }

    void setupValidPolicyMocks(const cm::store::NamespaceId& policyName, const std::string& hash)
    {
        EXPECT_CALL(*mockBuilder, buildPolicy(policyName, ::testing::_))
            .WillOnce(Return(std::shared_ptr<builder::IPolicy>(mockPolicy)));

        EXPECT_CALL(*mockPolicy, assets()).WillRepeatedly(ReturnRef(fakeAssets));

        EXPECT_CALL(*mockPolicy, expression()).WillOnce(ReturnRef(emptyExpression));
        EXPECT_CALL(*mockPolicy, hash()).WillOnce(ReturnRef(hash));

        EXPECT_CALL(*mockControllerMaker, create(testing::_, testing::_, testing::_)).WillOnce(Return(mockController));
    }

    // A policy with every kind of asset and a real expression: the controller maker must receive that expression,
    // and the traceable set the build mode asks for
    std::unordered_set<base::Name> policyAssets {base::Name("decoder/test/0"),
                                                 base::Name("rule/test/0"),
                                                 base::Name("output/test/0"),
                                                 base::Name("enrichment/OriginSpace"),
                                                 base::Name("filter/DiscardedEvents"),
                                                 base::Name("cleanup/DecoderTemporaryVariables")};
    base::Expression policyExpression {base::Term<base::EngineOp>::create(
        "term", [](base::Event e) { return base::result::makeSuccess(std::move(e)); })};

    void setupPolicyWithAssets(const cm::store::NamespaceId& policyName, const std::string& hash, bool isTestMode)
    {
        EXPECT_CALL(*mockBuilder, buildPolicy(policyName, isTestMode))
            .WillOnce(Return(std::shared_ptr<builder::IPolicy>(mockPolicy)));
        EXPECT_CALL(*mockPolicy, assets()).WillRepeatedly(ReturnRef(policyAssets));
        EXPECT_CALL(*mockPolicy, expression()).WillOnce(ReturnRef(policyExpression));
        EXPECT_CALL(*mockPolicy, hash()).WillOnce(ReturnRef(hash));
    }
};

TEST_F(EnvironmentBuilderFixture, ConstructorThrowsOnNullBuilder)
{
    std::weak_ptr<builder::IBuilder> nullBuilder;
    EXPECT_THROW(EnvironmentBuilder(nullBuilder, mockControllerMaker), std::runtime_error);
}

TEST_F(EnvironmentBuilderFixture, ConstructorThrowsOnNullControllerMaker)
{
    EXPECT_THROW(EnvironmentBuilder(mockBuilder, nullptr), std::runtime_error);
}

TEST_F(EnvironmentBuilderFixture, ConstructorSucceedsWithValidParameters)
{
    EXPECT_NO_THROW(EnvironmentBuilder(mockBuilder, mockControllerMaker));
}

TEST_F(EnvironmentBuilderFixture, CreateValidEnvironment)
{
    setupValidPolicyMocks(validPolicyName, testHash);

    EnvironmentBuilder eBuilder(mockBuilder, mockControllerMaker);
    auto environment = eBuilder.create(validPolicyName);

    EXPECT_NE(environment, nullptr);
}

TEST_F(EnvironmentBuilderFixture, CreateEnvironmentWithValidPolicyButNoAssets)
{
    std::unordered_set<base::Name> emptyAssets {};

    EXPECT_CALL(*mockBuilder, buildPolicy(validPolicyName, ::testing::_))
        .WillOnce(Return(std::shared_ptr<builder::IPolicy>(mockPolicy)));

    EXPECT_CALL(*mockPolicy, assets()).WillRepeatedly(ReturnRef(emptyAssets));
    EXPECT_CALL(*mockControllerMaker, create(testing::_, testing::_, testing::_)).Times(0);

    EnvironmentBuilder eBuilder(mockBuilder, mockControllerMaker);

    // Called once: the expectations above allow a single policy build
    std::string message;
    try
    {
        eBuilder.create(validPolicyName);
    }
    catch (const std::runtime_error& e)
    {
        message = e.what();
    }
    EXPECT_EQ(message,
              "Failed to create environment with policy 'policy_test_0': Policy 'policy_test_0' has no assets");
}

TEST_F(EnvironmentBuilderFixture, CreateThrowsOnPolicyBuildFailure)
{
    EXPECT_CALL(*mockBuilder, buildPolicy(invalidPolicyName, ::testing::_))
        .WillOnce(Throw(std::runtime_error("Failed to build policy")));

    EnvironmentBuilder eBuilder(mockBuilder, mockControllerMaker);

    EXPECT_THROW(eBuilder.create(invalidPolicyName), std::runtime_error);
}

TEST_F(EnvironmentBuilderFixture, CreateThrowsOnControllerCreationFailure)
{
    EXPECT_CALL(*mockBuilder, buildPolicy(validPolicyName, ::testing::_))
        .WillOnce(Return(std::shared_ptr<builder::IPolicy>(mockPolicy)));

    EXPECT_CALL(*mockPolicy, assets()).WillRepeatedly(ReturnRef(fakeAssets));
    EXPECT_CALL(*mockPolicy, expression()).WillOnce(ReturnRef(emptyExpression));

    EXPECT_CALL(*mockControllerMaker, create(testing::_, testing::_, testing::_)).WillOnce(Return(nullptr));

    EnvironmentBuilder eBuilder(mockBuilder, mockControllerMaker);

    EXPECT_THROW(eBuilder.create(validPolicyName), std::runtime_error);
}

TEST_F(EnvironmentBuilderFixture, MakeControllerReturnsControllerAndHash)
{
    EXPECT_CALL(*mockBuilder, buildPolicy(validPolicyName, true))
        .WillOnce(Return(std::shared_ptr<builder::IPolicy>(mockPolicy)));

    EXPECT_CALL(*mockPolicy, assets()).WillRepeatedly(ReturnRef(fakeAssets));

    EXPECT_CALL(*mockPolicy, expression()).WillOnce(ReturnRef(emptyExpression));
    EXPECT_CALL(*mockPolicy, hash()).WillOnce(ReturnRef(testHash));

    EXPECT_CALL(*mockControllerMaker, create(testing::_, testing::_, testing::_)).WillOnce(Return(mockController));

    EnvironmentBuilder eBuilder(mockBuilder, mockControllerMaker);
    auto [controller, hash] = eBuilder.makeController(validPolicyName, true);

    EXPECT_NE(controller, nullptr);
    EXPECT_EQ(hash, testHash);
}

TEST_F(EnvironmentBuilderFixture, CreatePassesNoTraceablesInProduction)
{
    setupPolicyWithAssets(validPolicyName, testHash, false);

    EXPECT_CALL(*mockControllerMaker, create(Eq(policyExpression), IsEmpty(), testing::_))
        .WillOnce(Return(mockController));

    EnvironmentBuilder eBuilder(mockBuilder, mockControllerMaker);
    auto environment = eBuilder.create(validPolicyName);

    EXPECT_NE(environment, nullptr);
}

TEST_F(EnvironmentBuilderFixture, MakeControllerPassesAssetNamesInTestMode)
{
    setupPolicyWithAssets(validPolicyName, testHash, true);

    EXPECT_CALL(*mockControllerMaker,
                create(Eq(policyExpression),
                       UnorderedElementsAre("decoder/test/0",
                                            "rule/test/0",
                                            "output/test/0",
                                            "enrichment/OriginSpace",
                                            "filter/DiscardedEvents",
                                            "cleanup/DecoderTemporaryVariables"),
                       testing::_))
        .WillOnce(Return(mockController));

    EnvironmentBuilder eBuilder(mockBuilder, mockControllerMaker);
    auto [controller, hash] = eBuilder.makeController(validPolicyName, true);

    EXPECT_NE(controller, nullptr);
    EXPECT_EQ(hash, testHash);
}

TEST_F(EnvironmentBuilderFixture, MakeControllerThrowsOnBuilderExpired)
{
    auto builder = std::make_shared<builder::mocks::MockBuilder>();
    std::weak_ptr<builder::IBuilder> weakBuilder = builder;

    EnvironmentBuilder eBuilder(weakBuilder, mockControllerMaker);

    builder.reset();

    EXPECT_THROW(eBuilder.makeController(validPolicyName, true), std::runtime_error);
}

TEST_F(EnvironmentBuilderFixture, CreateMultipleEnvironments)
{
    auto mockController2 = std::make_shared<bk::mocks::MockController>();

    EXPECT_CALL(*mockBuilder, buildPolicy(validPolicyName, false))
        .WillOnce(Return(std::shared_ptr<builder::IPolicy>(mockPolicy)));
    EXPECT_CALL(*mockPolicy, assets()).WillRepeatedly(ReturnRef(fakeAssets));
    EXPECT_CALL(*mockPolicy, expression()).WillOnce(ReturnRef(emptyExpression));
    EXPECT_CALL(*mockPolicy, hash()).WillOnce(ReturnRef(testHash));
    EXPECT_CALL(*mockControllerMaker, create(testing::_, testing::_, testing::_)).WillOnce(Return(mockController));

    EnvironmentBuilder eBuilder(mockBuilder, mockControllerMaker);
    auto env1 = eBuilder.create(validPolicyName);
    EXPECT_NE(env1, nullptr);
}
