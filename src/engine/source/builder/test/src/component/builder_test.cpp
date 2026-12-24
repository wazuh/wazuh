// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <base/baseTypes.hpp>
#include <base/behaviour.hpp>
#include <fastmetrics/mockManager.hpp>
#include <fastmetrics/registry.hpp>
#include <store/mockStore.hpp>

#include "definitions.hpp"

using namespace builder::test;
using namespace cm::store;
using namespace base::test;

namespace
{

bool evalExpression(const base::Expression& expression, const base::Event& event)
{
    if (expression == nullptr)
    {
        return true;
    }

    if (expression->isTerm())
    {
        auto term = expression->getPtr<base::Term<base::EngineOp>>();
        return term->getFn()(event).success();
    }

    if (expression->isAnd())
    {
        auto op = expression->getPtr<base::And>();
        for (auto& operand : op->getOperands())
        {
            if (!evalExpression(operand, event))
            {
                return false;
            }
        }
        return true;
    }

    if (expression->isOr())
    {
        auto op = expression->getPtr<base::Or>();
        for (auto& operand : op->getOperands())
        {
            if (evalExpression(operand, event))
            {
                return true;
            }
        }
        return false;
    }

    if (expression->isImplication())
    {
        auto op = expression->getPtr<base::Implication>();
        if (evalExpression(op->getOperands()[0], event))
        {
            return evalExpression(op->getOperands()[1], event);
        }
        return false;
    }

    if (expression->isBroadcast())
    {
        auto op = expression->getPtr<base::Broadcast>();
        for (auto& operand : op->getOperands())
        {
            evalExpression(operand, event);
        }
        return true;
    }

    if (expression->isChain())
    {
        auto op = expression->getPtr<base::Chain>();
        for (auto& operand : op->getOperands())
        {
            evalExpression(operand, event);
        }
        return true;
    }

    throw std::runtime_error("Unsupported expression type");
}
} // namespace

namespace builder
{

using SuccessExpected = InnerExpected<None,
                                      const std::shared_ptr<MockICMstore>&,
                                      const std::shared_ptr<MockICMStoreNSReader>&,
                                      const std::shared_ptr<schemf::mocks::MockSchema>&>;
using FailureExpected = InnerExpected<std::string,
                                      const std::shared_ptr<MockICMstore>&,
                                      const std::shared_ptr<MockICMStoreNSReader>&,
                                      const std::shared_ptr<schemf::mocks::MockSchema>&>;
using Expc = Expected<SuccessExpected, FailureExpected>;
auto SUCCESS = Expc::success();
auto FAILURE = Expc::failure();

// Policy build parameters
using Build = std::tuple<std::string, Expc>;

class BuildPolicy : public BuilderTestFixture<Build>
{
};

TEST_P(BuildPolicy, Doc)
{
    auto [namespaceId, expected] = GetParam();

    if (expected)
    {
        expected.succCase()(m_spMocks->m_spStore, m_spMocks->m_spNSReader, m_spMocks->m_spSchemf);

        NamespaceId nsId(namespaceId);
        ASSERT_NO_THROW({
            auto policy = m_spBuilder->buildPolicy(nsId, true);
            ASSERT_NE(policy, nullptr);
            EXPECT_EQ(policy->name().toStr(), nsId.toStr());
        });
    }
    else
    {
        auto errorMsg = expected.failCase()(m_spMocks->m_spStore, m_spMocks->m_spNSReader, m_spMocks->m_spSchemf);

        NamespaceId nsId(namespaceId);
        ASSERT_THROW(
            try { m_spBuilder->buildPolicy(nsId, true); } catch (const std::exception& e) {
                EXPECT_TRUE(std::string(e.what()).find(errorMsg) != std::string::npos);
                throw;
            },
            std::exception);
    }
}

INSTANTIATE_TEST_SUITE_P(
    Policy,
    BuildPolicy,
    ::testing::Values(
        // Simple policy with enabled integration
        Build("policy_test_0",
              SUCCESS(SuccessExpected::Behaviour {
                  [](const auto& store, const auto& reader, const auto& schemf)
                  {
                      auto policy = dataType::Policy("test-policy",
                                                     true,
                                                     "550e8400-e29b-41d4-a716-446655440003",
                                                     {"550e8400-e29b-41d4-a716-446655440001"},
                                                     {},
                                                     {},
                                                     {},
                                                     "UNDEFINED",
                                                     "",
                                                     false,
                                                     false,
                                                     true);
                      auto integration = dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                                                               "test-integration",
                                                               true,
                                                               "system-activity",
                                                               std::nullopt,
                                                               {},
                                                               {"550e8400-e29b-41d4-a716-446655440004"},
                                                               false);

                      EXPECT_CALL(*store, getNSReader(testing::_)).WillRepeatedly(testing::Return(reader));
                      EXPECT_CALL(*reader, getPolicy()).WillRepeatedly(testing::Return(policy));

                      NamespaceId nsId("policy_test_0");
                      EXPECT_CALL(*reader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(nsId));
                      EXPECT_CALL(*reader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
                          .WillRepeatedly(testing::Return(integration));
                      EXPECT_CALL(*reader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440003"))
                          .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));
                      EXPECT_CALL(*reader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440004"))
                          .WillRepeatedly(testing::Return(std::make_tuple("decoder/test/0", ResourceType::DECODER)));

                      // Create specific assets for each UUID
                      auto rootDecoder = json::Json(R"({"name": "decoder/root/0", "enabled": true})");
                      auto testDecoder = json::Json(
                          R"({"name": "decoder/test/0", "enabled": true, "parents": ["DecodersTree/Input"]})");

                      EXPECT_CALL(*reader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440003"))
                          .WillRepeatedly(testing::Return(rootDecoder));
                      EXPECT_CALL(*reader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440004"))
                          .WillRepeatedly(testing::Return(testDecoder));

                      EXPECT_CALL(*reader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));
                      EXPECT_CALL(*reader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));
                      EXPECT_CALL(*reader, getOutputsForSpace(testing::_))
                          .WillRepeatedly(testing::Return(std::vector<json::Json> {}));
                      return None {};
                  }})),
        // Policy with disabled integration
        Build("policy_disabled_0",
              SUCCESS(SuccessExpected::Behaviour {
                  [](const auto& store, const auto& reader, const auto& schemf)
                  {
                      auto policy = dataType::Policy("test-policy-disabled",
                                                     true,
                                                     "550e8400-e29b-41d4-a716-446655440003",
                                                     {"550e8400-e29b-41d4-a716-446655440001",  // disabled
                                                      "550e8400-e29b-41d4-a716-446655440005"}, // enabled
                                                     {},
                                                     {},
                                                     {},
                                                     "UNDEFINED",
                                                     "",
                                                     false,
                                                     false,
                                                     true);
                      auto integration = dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                                                               "disabled-integration",
                                                               false,
                                                               "network-activity",
                                                               std::nullopt,
                                                               {},
                                                               {},
                                                               false);
                      auto integration2 = dataType::Integration("550e8400-e29b-41d4-a716-446655440005",
                                                                "enabled-integration",
                                                                true,
                                                                "system-activity",
                                                                std::nullopt,
                                                                {},
                                                                {"550e8400-e29b-41d4-a716-446655440003"},
                                                                false);

                      EXPECT_CALL(*store, getNSReader(testing::_)).WillRepeatedly(testing::Return(reader));
                      EXPECT_CALL(*reader, getPolicy()).WillRepeatedly(testing::Return(policy));

                      NamespaceId nsId("policy_disabled_0");
                      EXPECT_CALL(*reader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(nsId));
                      EXPECT_CALL(*reader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
                          .WillRepeatedly(testing::Return(integration));
                      EXPECT_CALL(*reader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440005"))
                          .WillRepeatedly(testing::Return(integration2));
                      EXPECT_CALL(*reader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440003"))
                          .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));

                      auto rootDecoder = json::Json(R"({"name": "decoder/root/0", "enabled": true})");
                      EXPECT_CALL(*reader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440003"))
                          .WillRepeatedly(testing::Return(rootDecoder));
                      EXPECT_CALL(*reader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));
                      EXPECT_CALL(*reader, getOutputsForSpace(testing::_))
                          .WillRepeatedly(testing::Return(std::vector<json::Json> {}));
                      return None {};
                  }})),
        // Policy with multiple integrations
        Build("policy_multi_0",
              SUCCESS(SuccessExpected::Behaviour {
                  [](const auto& store, const auto& reader, const auto& schemf)
                  {
                      auto policy = dataType::Policy(
                          "test-policy-multi",
                          true,
                          "550e8400-e29b-41d4-a716-446655440003",
                          {"550e8400-e29b-41d4-a716-446655440001", "550e8400-e29b-41d4-a716-446655440005"},
                          {},
                          {},
                          {},
                          "UNDEFINED",
                          "",
                          false,
                          false,
                          true);

                      auto integration1 =
                          dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                                                "integration-one",
                                                true,
                                                "security",
                                                std::nullopt,
                                                {},
                                                {"550e8400-e29b-41d4-a716-446655440003"}, // root decoder
                                                false);
                      auto integration2 = dataType::Integration("550e8400-e29b-41d4-a716-446655440005",
                                                                "integration-two",
                                                                true,
                                                                "cloud-services",
                                                                std::nullopt,
                                                                {},
                                                                {},
                                                                false);

                      EXPECT_CALL(*store, getNSReader(testing::_)).WillRepeatedly(testing::Return(reader));
                      EXPECT_CALL(*reader, getPolicy()).WillRepeatedly(testing::Return(policy));

                      NamespaceId nsId("policy_multi_0");
                      EXPECT_CALL(*reader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(nsId));
                      EXPECT_CALL(*reader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
                          .WillRepeatedly(testing::Return(integration1));
                      EXPECT_CALL(*reader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440005"))
                          .WillRepeatedly(testing::Return(integration2));
                      EXPECT_CALL(*reader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440003"))
                          .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));

                      auto rootDecoder = json::Json(R"({"name": "decoder/root/0", "enabled": true})");
                      EXPECT_CALL(*reader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440003"))
                          .WillRepeatedly(testing::Return(rootDecoder));

                      EXPECT_CALL(*reader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));
                      EXPECT_CALL(*reader, getOutputsForSpace(testing::_))
                          .WillRepeatedly(testing::Return(std::vector<json::Json> {}));
                      return None {};
                  }}))));

// Asset build parameters
using BuildA = std::tuple<base::Name, std::string, json::Json, std::vector<std::string>, Expc>;

class BuildAsset : public BuilderTestFixture<BuildA>
{
};

TEST_P(BuildAsset, Doc)
{
    auto [assetName, namespaceId, assetContent, schemaFields, expected] = GetParam();

    if (expected)
    {
        expected.succCase()(m_spMocks->m_spStore, m_spMocks->m_spNSReader, m_spMocks->m_spSchemf);

        EXPECT_CALL(*m_spMocks->m_spStore, getNSReader(testing::_))
            .WillRepeatedly(testing::Return(m_spMocks->m_spNSReader));
        EXPECT_CALL(*m_spMocks->m_spNSReader, getAssetByName(assetName)).WillRepeatedly(testing::Return(assetContent));
        EXPECT_CALL(*m_spMocks->m_spNSReader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));

        for (const auto& field : schemaFields)
        {
            EXPECT_CALL(*m_spMocks->m_spSchemf, hasField(DotPath(field))).WillRepeatedly(testing::Return(true));
        }

        NamespaceId nsId(namespaceId);
    }
}

INSTANTIATE_TEST_SUITE_P(Asset,
                         BuildAsset,
                         ::testing::Values(
                             // Decoder
                             BuildA(base::Name("decoder/test/0"),
                                    "policy_test_0",
                                    json::Json(R"({
                   "name": "decoder/test/0",
                   "parents": ["DecodersTree/Input"],
                   "check": [{"event.code": 2}]
               })"),
                                    std::vector<std::string> {"event.code"},
                                    SUCCESS()),
                             // Rule
                             BuildA(base::Name("rule/test/0"),
                                    "policy_test_0",
                                    json::Json(R"({
                   "name": "rule/test/0",
                   "check": [{"process.name": "test"}],
                   "normalize": [{"map": [{"event.risk_score": 21}]}]
               })"),
                                    std::vector<std::string> {"process.name", "event.risk_score"},
                                    SUCCESS()),
                             // Filter
                             BuildA(base::Name("filter/test/0"),
                                    "policy_test_0",
                                    json::Json(R"({
                   "name": "filter/test/0",
                   "type": "pre-filter",
                   "check": [{"wazuh.protocol.queue": 49}]
               })"),
                                    std::vector<std::string> {"wazuh.protocol.queue"},
                                    SUCCESS()),
                             // Output
                             BuildA(base::Name("output/test/0"),
                                    "policy_test_0",
                                    json::Json(R"({
                   "name": "output/test/0",
                   "check": [{"event.category": "intrusion_detection"}]
               })"),
                                    std::vector<std::string> {"event.category"},
                                    SUCCESS())));

// Advanced tests for complex scenarios
class BuildPolicyTest : public ::testing::Test
{
protected:
    std::shared_ptr<Mocks> m_mocks;
    std::shared_ptr<Builder> m_builder;

    void SetUp() override
    {
        SingletonLocator::registerManager<fastmetrics::IManager,
                                          base::PtrSingleton<fastmetrics::IManager, fastmetrics::MockManager>>();
        m_mocks = std::make_shared<Mocks>();
        m_mocks->m_spStore = std::make_shared<MockICMstore>();
        m_mocks->m_spNSReader = std::make_shared<MockICMStoreNSReader>();
        m_mocks->m_spSchemf = std::make_shared<schemf::mocks::MockSchema>();
        m_mocks->m_spDefBuilder = std::make_shared<defs::mocks::MockDefinitionsBuilder>();
        m_mocks->m_spDef = std::make_shared<defs::mocks::MockDefinitions>();

        BuilderDeps builderDeps;
        builderDeps.logparDebugLvl = 0;

        // Setup basic schema expectations
        ON_CALL(*m_mocks->m_spSchemf, hasField(DotPath("wazuh.message"))).WillByDefault(testing::Return(true));
        ON_CALL(*m_mocks->m_spSchemf, hasField(DotPath("event.code"))).WillByDefault(testing::Return(true));
        ON_CALL(*m_mocks->m_spSchemf, hasField(DotPath("source.ip"))).WillByDefault(testing::Return(true));

        builderDeps.logpar =
            std::make_shared<hlp::logpar::Logpar>(json::Json {WAZUH_LOGPAR_TYPES_JSON}, m_mocks->m_spSchemf);
        builderDeps.kvdbManager = nullptr;

        auto emptyAllowedFields = std::make_shared<AllowedFields>();
        auto mockStore = std::make_shared<store::mocks::MockStore>();

        // Configure MockStore to return a valid GeoIP configuration
        auto geoConfig = json::Json(R"({
            "source.ip": {
                "geo_field": "source.geo",
                "as_field": "source.as"
            }
        })");
        ON_CALL(*mockStore, readDoc(base::Name("enrichment/geo/0")))
            .WillByDefault(testing::Return(base::RespOrError<store::Doc>(geoConfig)));

        // Configure MockStore to return a valid IOC configuration
        auto iocConfig = json::Json(R"({
            "hash_md5": {"sources": []},
            "hash_sha1": {"sources": []},
            "hash_sha256": {"sources": []},
            "url_domain": {"sources": []},
            "url_full": {"sources": []},
            "connection": {"sources": []}
        })");
        ON_CALL(*mockStore, readDoc(base::Name("enrichment/ioc/0")))
            .WillByDefault(testing::Return(base::RespOrError<store::Doc>(iocConfig)));

        m_builder = std::make_shared<Builder>(m_mocks->m_spStore,
                                              m_mocks->m_spSchemf,
                                              m_mocks->m_spDefBuilder,
                                              emptyAllowedFields,
                                              builderDeps,
                                              mockStore);
    }

    void TearDown() override { SingletonLocator::unregisterManager<fastmetrics::IManager>(); }
};

TEST_F(BuildPolicyTest, BuildPolicySuccessfully)
{
    // Setup namespace and policy data
    NamespaceId namespaceId("policy_test_0");

    // Create a simple policy with one integration
    auto policy = dataType::Policy("test-policy",                            // title
                                   true,                                     // enabled
                                   "550e8400-e29b-41d4-a716-446655440003",   // root decoder
                                   {"550e8400-e29b-41d4-a716-446655440001"}, // integrations
                                   {},                                       // filters
                                   {},                                       // enrichments
                                   {},                                       // outputs
                                   "UNDEFINED",                              // originSpace
                                   "",                                       // hash
                                   false,                                    // indexUnclassifiedEvents
                                   false,                                    // indexDiscardedEvents
                                   true                                      // cleanupDecoderVariables
    );

    // Create a simple integration
    auto integration = dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                                             "test-integration",
                                             true,                                     // enabled
                                             "system-activity",                        // valid category
                                             std::nullopt,                             // default parent
                                             {},                                       // kvdbs
                                             {"550e8400-e29b-41d4-a716-446655440004"}, // decoders
                                             false                                     // requireUUID
    );

    // Create decoder asset
    auto decoder = json::Json(R"({
        "name": "decoder/test/0",
        "enabled": true,
        "parents": ["DecodersTree/Input"],
        "check": [{
            "event.code": 2
        }]
    })");

    // Create default parent asset
    auto defaultParent = json::Json(R"({
        "name": "decoder/default-parent/0",
        "enabled": true
    })");

    // Create root decoder asset
    auto rootDecoder = json::Json(R"({
        "name": "decoder/root/0",
        "enabled": true
    })");

    // Setup mock expectations
    EXPECT_CALL(*m_mocks->m_spStore, getNSReader(testing::_)).WillRepeatedly(testing::Return(m_mocks->m_spNSReader));

    EXPECT_CALL(*m_mocks->m_spNSReader, getPolicy()).WillRepeatedly(testing::Return(policy));

    EXPECT_CALL(*m_mocks->m_spNSReader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(namespaceId));

    EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
        .WillRepeatedly(testing::Return(integration));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440003"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440004"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/test/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440004"))
        .WillRepeatedly(testing::Return(decoder));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440002"))
        .WillRepeatedly(testing::Return(defaultParent));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440003"))
        .WillRepeatedly(testing::Return(rootDecoder));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));

    EXPECT_CALL(*m_mocks->m_spNSReader, getOutputsForSpace(testing::_))
        .WillRepeatedly(testing::Return(std::vector<json::Json> {}));

    // Build policy
    auto builtPolicy = m_builder->buildPolicy(namespaceId, true);

    // Verify results - policy should be created without error
    ASSERT_NE(builtPolicy, nullptr);
    EXPECT_EQ(builtPolicy->name().toStr(), namespaceId.toStr());
    // Note: assets may be empty in this simplified mock setup - that's OK for a component test
}

TEST_F(BuildPolicyTest, BuildPolicyWithDisabledIntegration)
{
    // Setup namespace and policy data
    NamespaceId namespaceId("policy_test_0");

    auto policy = dataType::Policy("test-policy-disabled",
                                   true,                                     // enabled
                                   "550e8400-e29b-41d4-a716-446655440003",   // root decoder
                                   {"550e8400-e29b-41d4-a716-446655440001",  // disabled integration
                                    "550e8400-e29b-41d4-a716-446655440005"}, // enabled integration
                                   {},
                                   {},
                                   {},
                                   "UNDEFINED",
                                   "",
                                   false,
                                   false,
                                   true);

    // Create a disabled integration
    auto integration = dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                                             "test-integration-disabled",
                                             false,             // disabled
                                             "system-activity", // valid category
                                             std::nullopt,
                                             {},
                                             {"550e8400-e29b-41d4-a716-446655440004"},
                                             false);

    // Create an enabled integration with the root decoder
    auto integration2 = dataType::Integration("550e8400-e29b-41d4-a716-446655440005",
                                              "test-integration-enabled",
                                              true, // enabled
                                              "network-activity",
                                              std::nullopt,
                                              {},
                                              {"550e8400-e29b-41d4-a716-446655440003"}, // root decoder
                                              false);

    auto defaultParent = json::Json(R"({"name": "decoder/default-parent/0", "enabled": true})");
    auto rootDecoder = json::Json(R"({"name": "decoder/root/0", "enabled": true})");

    // Setup mock expectations
    EXPECT_CALL(*m_mocks->m_spStore, getNSReader(testing::_)).WillRepeatedly(testing::Return(m_mocks->m_spNSReader));

    EXPECT_CALL(*m_mocks->m_spNSReader, getPolicy()).WillRepeatedly(testing::Return(policy));

    EXPECT_CALL(*m_mocks->m_spNSReader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(namespaceId));

    EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
        .WillRepeatedly(testing::Return(integration));

    EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440005"))
        .WillRepeatedly(testing::Return(integration2));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440003"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440002"))
        .WillRepeatedly(testing::Return(defaultParent));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440003"))
        .WillRepeatedly(testing::Return(rootDecoder));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));

    EXPECT_CALL(*m_mocks->m_spNSReader, getOutputsForSpace(testing::_))
        .WillRepeatedly(testing::Return(std::vector<json::Json> {}));

    // Build policy - should succeed: disabled integration is skipped, enabled integration provides root decoder
    auto builtPolicy = m_builder->buildPolicy(namespaceId, true);

    ASSERT_NE(builtPolicy, nullptr);
    EXPECT_EQ(builtPolicy->name().toStr(), namespaceId.toStr());
}

// Per-space counters: a test-mode build must not register or reuse the space's metrics
class BuildPolicySpaceCountersTest : public BuildPolicyTest
{
protected:
    fastmetrics::MockManager* metricsManager()
    {
        auto& manager = SingletonLocator::instance<fastmetrics::IManager>();
        return dynamic_cast<fastmetrics::MockManager*>(&manager);
    }

    void expectMinimalPolicy(const NamespaceId& namespaceId, const std::string& originSpace)
    {
        auto policy = dataType::Policy("test-policy",
                                       true,
                                       "550e8400-e29b-41d4-a716-446655440003",
                                       {"550e8400-e29b-41d4-a716-446655440001"},
                                       {},
                                       {},
                                       {},
                                       originSpace,
                                       "",
                                       false,
                                       false,
                                       true);
        auto integration = dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                                                 "test-integration",
                                                 true,
                                                 "system-activity",
                                                 std::nullopt,
                                                 {},
                                                 {"550e8400-e29b-41d4-a716-446655440003"},
                                                 false);
        auto defaultParent = json::Json(R"({"name": "decoder/default-parent/0", "enabled": true})");
        auto rootDecoder = json::Json(R"({"name": "decoder/root/0", "enabled": true})");

        EXPECT_CALL(*m_mocks->m_spStore, getNSReader(testing::_))
            .WillRepeatedly(testing::Return(m_mocks->m_spNSReader));
        EXPECT_CALL(*m_mocks->m_spNSReader, getPolicy()).WillRepeatedly(testing::Return(policy));
        EXPECT_CALL(*m_mocks->m_spNSReader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(namespaceId));
        EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
            .WillRepeatedly(testing::Return(integration));
        EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440003"))
            .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));
        EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440002"))
            .WillRepeatedly(testing::Return(defaultParent));
        EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440003"))
            .WillRepeatedly(testing::Return(rootDecoder));
        EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));
        EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));
        EXPECT_CALL(*m_mocks->m_spNSReader, getOutputsForSpace(testing::_))
            .WillRepeatedly(testing::Return(std::vector<json::Json> {}));
    }
};

TEST_F(BuildPolicySpaceCountersTest, TestModeRegistersNoSpaceCounters)
{
    NamespaceId namespaceId("logtest_abcdef");
    expectMinimalPolicy(namespaceId, "standard");

    auto* manager = metricsManager();
    ASSERT_NE(manager, nullptr);
    EXPECT_CALL(*manager, getOrCreateCounter(testing::_, testing::_, testing::_)).Times(0);

    auto builtPolicy = m_builder->buildPolicy(namespaceId, true);
    ASSERT_NE(builtPolicy, nullptr);
}

TEST_F(BuildPolicySpaceCountersTest, ProductionModeRegistersTheOriginSpaceCounters)
{
    NamespaceId namespaceId("cmsync_standard_abcdef");
    expectMinimalPolicy(namespaceId, "standard");

    auto* manager = metricsManager();
    ASSERT_NE(manager, nullptr);
    EXPECT_CALL(*manager, getOrCreateCounter(testing::_, testing::_, testing::_)).Times(testing::AnyNumber());
    EXPECT_CALL(*manager,
                getOrCreateCounter(fastmetrics::names::space_events_discarded("standard"), testing::_, testing::_))
        .Times(1);
    EXPECT_CALL(
        *manager,
        getOrCreateCounter(fastmetrics::names::space_events_discarded_prefilter("standard"), testing::_, testing::_))
        .Times(1);
    EXPECT_CALL(
        *manager,
        getOrCreateCounter(fastmetrics::names::space_events_discarded_postfilter("standard"), testing::_, testing::_))
        .Times(1);
    EXPECT_CALL(*manager,
                getOrCreateCounter(fastmetrics::names::space_events_unclassified("standard"), testing::_, testing::_))
        .Times(1);

    auto builtPolicy = m_builder->buildPolicy(namespaceId, false);
    ASSERT_NE(builtPolicy, nullptr);
}

class BuildPolicyAdvancedTest : public ::testing::Test
{
protected:
    std::shared_ptr<Mocks> m_mocks;
    std::shared_ptr<Builder> m_builder;

    void SetUp() override
    {
        SingletonLocator::registerManager<fastmetrics::IManager,
                                          base::PtrSingleton<fastmetrics::IManager, fastmetrics::MockManager>>();
        m_mocks = std::make_shared<Mocks>();
        m_mocks->m_spStore = std::make_shared<MockICMstore>();
        m_mocks->m_spNSReader = std::make_shared<MockICMStoreNSReader>();
        m_mocks->m_spSchemf = std::make_shared<schemf::mocks::MockSchema>();
        m_mocks->m_spDefBuilder = std::make_shared<defs::mocks::MockDefinitionsBuilder>();
        m_mocks->m_spDef = std::make_shared<defs::mocks::MockDefinitions>();

        BuilderDeps builderDeps;
        builderDeps.logparDebugLvl = 0;

        ON_CALL(*m_mocks->m_spSchemf, hasField(testing::_)).WillByDefault(testing::Return(true));

        builderDeps.logpar =
            std::make_shared<hlp::logpar::Logpar>(json::Json {WAZUH_LOGPAR_TYPES_JSON}, m_mocks->m_spSchemf);
        builderDeps.kvdbManager = nullptr;

        auto emptyAllowedFields = std::make_shared<AllowedFields>();
        auto mockStore = std::make_shared<store::mocks::MockStore>();

        // Configure MockStore to return configurations for enrichments
        auto geoConfig = json::Json(R"({
            "/source/ip": {
                "geo_field": "/source/geo",
                "as_field": "/source/as"
            }
        })");
        auto iocConfig = json::Json(R"({
            "hash_md5": {"sources": []},
            "hash_sha1": {"sources": []},
            "hash_sha256": {"sources": []},
            "url_domain": {"sources": []},
            "url_full": {"sources": []},
            "connection": {"sources": []}
        })");
        EXPECT_CALL(*mockStore, readDoc(base::Name("enrichment/geo/0")))
            .WillRepeatedly(testing::Return(base::RespOrError<store::Doc>(geoConfig)));
        EXPECT_CALL(*mockStore, readDoc(base::Name("enrichment/ioc/0")))
            .WillRepeatedly(testing::Return(base::RespOrError<store::Doc>(iocConfig)));

        m_builder = std::make_shared<Builder>(m_mocks->m_spStore,
                                              m_mocks->m_spSchemf,
                                              m_mocks->m_spDefBuilder,
                                              emptyAllowedFields,
                                              builderDeps,
                                              mockStore);
    }

    void TearDown() override { SingletonLocator::unregisterManager<fastmetrics::IManager>(); }
};

TEST_F(BuildPolicyAdvancedTest, BuildPolicyWithMultipleIntegrations)
{
    // Setup namespace and policy data
    NamespaceId namespaceId("policy_multi_0");

    // Create a policy with two integrations
    auto policy = dataType::Policy("test-policy-multi",
                                   true, // enabled
                                   "550e8400-e29b-41d4-a716-446655440003",
                                   {"550e8400-e29b-41d4-a716-446655440001", "550e8400-e29b-41d4-a716-446655440005"},
                                   {},
                                   {},
                                   {},
                                   "UNDEFINED",
                                   "",
                                   false,
                                   false,
                                   true);

    // First integration
    auto integration1 = dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                                              "integration-one",
                                              true,
                                              "network-activity",
                                              std::nullopt,
                                              {},
                                              {"550e8400-e29b-41d4-a716-446655440004"},
                                              false);

    // Second integration
    auto integration2 = dataType::Integration("550e8400-e29b-41d4-a716-446655440005",
                                              "integration-two",
                                              true,
                                              "security",
                                              std::nullopt,
                                              {},
                                              {"550e8400-e29b-41d4-a716-446655440006"},
                                              false);

    auto decoder1 = json::Json(R"({"name": "decoder/one/0", "enabled": true, "parents": ["DecodersTree/Input"]})");
    auto decoder2 = json::Json(R"({"name": "decoder/two/0", "enabled": true, "parents": ["DecodersTree/Input"]})");
    auto defaultParent = json::Json(R"({"name": "decoder/default-parent/0", "enabled": true})");
    auto rootDecoder = json::Json(R"({"name": "decoder/root/0", "enabled": true})");

    // Setup mock expectations
    EXPECT_CALL(*m_mocks->m_spStore, getNSReader(testing::_)).WillRepeatedly(testing::Return(m_mocks->m_spNSReader));

    EXPECT_CALL(*m_mocks->m_spNSReader, getPolicy()).WillRepeatedly(testing::Return(policy));

    EXPECT_CALL(*m_mocks->m_spNSReader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(namespaceId));

    EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
        .WillRepeatedly(testing::Return(integration1));

    EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440005"))
        .WillRepeatedly(testing::Return(integration2));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440003"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440003"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440004"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/one/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440006"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/two/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440004"))
        .WillRepeatedly(testing::Return(decoder1));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440006"))
        .WillRepeatedly(testing::Return(decoder2));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440002"))
        .WillRepeatedly(testing::Return(defaultParent));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID("550e8400-e29b-41d4-a716-446655440003"))
        .WillRepeatedly(testing::Return(rootDecoder));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));

    EXPECT_CALL(*m_mocks->m_spNSReader, getOutputsForSpace(testing::_))
        .WillRepeatedly(testing::Return(std::vector<json::Json> {}));

    // Build policy
    auto builtPolicy = m_builder->buildPolicy(namespaceId, true);

    // Verify results
    ASSERT_NE(builtPolicy, nullptr);
    EXPECT_EQ(builtPolicy->name().toStr(), namespaceId.toStr());
}

TEST_F(BuildPolicyAdvancedTest, BuildPolicyWithKVDB)
{
    // Setup namespace and policy data
    NamespaceId namespaceId("policy_kvdb_0");

    auto policy = dataType::Policy("test-policy-kvdb",
                                   true, // enabled
                                   "550e8400-e29b-41d4-a716-446655440003",
                                   {"550e8400-e29b-41d4-a716-446655440001"},
                                   {},
                                   {},
                                   {},
                                   "UNDEFINED",
                                   "",
                                   false,
                                   false,
                                   true);

    // Integration with KVDB
    auto integration = dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                                             "integration-with-kvdb",
                                             true,
                                             "applications",
                                             std::nullopt,
                                             {"550e8400-e29b-41d4-a716-446655440007"}, // kvdbs
                                             {"550e8400-e29b-41d4-a716-446655440004"},
                                             false);

    auto kvdb = dataType::KVDB("550e8400-e29b-41d4-a716-446655440007",
                               "test-kvdb",
                               json::Json(R"({"key1": "value1", "key2": "value2"})"),
                               true,
                               false);

    auto decoder = json::Json(R"({"name": "decoder/test/0", "enabled": true, "parents": ["DecodersTree/Input"]})");
    auto defaultParent = json::Json(R"({"name": "decoder/default-parent/0", "enabled": true})");
    auto rootDecoder = json::Json(R"({"name": "decoder/root/0", "enabled": true})");

    // Setup mock expectations
    EXPECT_CALL(*m_mocks->m_spStore, getNSReader(testing::_)).WillRepeatedly(testing::Return(m_mocks->m_spNSReader));

    EXPECT_CALL(*m_mocks->m_spNSReader, getPolicy()).WillRepeatedly(testing::Return(policy));

    EXPECT_CALL(*m_mocks->m_spNSReader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(namespaceId));

    EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
        .WillRepeatedly(testing::Return(integration));

    EXPECT_CALL(*m_mocks->m_spNSReader, getKVDBByUUID("550e8400-e29b-41d4-a716-446655440007"))
        .WillRepeatedly(testing::Return(kvdb));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440003"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440004"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/test/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID(testing::_))
        .WillRepeatedly(testing::Invoke(
            [&](const std::string& uuid) -> json::Json
            {
                if (uuid == "550e8400-e29b-41d4-a716-446655440004")
                    return decoder;
                if (uuid == "550e8400-e29b-41d4-a716-446655440002")
                    return defaultParent;
                if (uuid == "550e8400-e29b-41d4-a716-446655440003")
                    return rootDecoder;
                return json::Json("{}");
            }));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));

    EXPECT_CALL(*m_mocks->m_spNSReader, getOutputsForSpace(testing::_))
        .WillRepeatedly(testing::Return(std::vector<json::Json> {}));

    // Build policy
    auto builtPolicy = m_builder->buildPolicy(namespaceId, true);

    // Verify results
    ASSERT_NE(builtPolicy, nullptr);
    EXPECT_EQ(builtPolicy->name().toStr(), namespaceId.toStr());
}

TEST_F(BuildPolicyAdvancedTest, BuildPolicyWithOutputs)
{
    // Setup namespace and policy data
    NamespaceId namespaceId("policy_output_0");

    auto policy = dataType::Policy("test-policy-outputs",
                                   true, // enabled
                                   "550e8400-e29b-41d4-a716-446655440003",
                                   {"550e8400-e29b-41d4-a716-446655440001"},
                                   {},
                                   {},
                                   {},
                                   "UNDEFINED",
                                   "",
                                   false,
                                   false,
                                   true);

    // Integration with outputs
    auto integration = dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                                             "integration-with-outputs",
                                             true,
                                             "cloud-services",
                                             std::nullopt,
                                             {},
                                             {"550e8400-e29b-41d4-a716-446655440004"},
                                             false);

    auto decoder = json::Json(R"({"name": "decoder/test/0", "enabled": true, "parents": ["DecodersTree/Input"]})");
    auto output = json::Json(R"({"name": "output/test/0", "enabled": true, "check": [{"event.module": "test"}]})");
    auto defaultParent = json::Json(R"({"name": "decoder/default-parent/0", "enabled": true})");
    auto rootDecoder = json::Json(R"({"name": "decoder/root/0", "enabled": true})");

    // Setup mock expectations
    EXPECT_CALL(*m_mocks->m_spStore, getNSReader(testing::_)).WillRepeatedly(testing::Return(m_mocks->m_spNSReader));

    EXPECT_CALL(*m_mocks->m_spNSReader, getPolicy()).WillRepeatedly(testing::Return(policy));

    EXPECT_CALL(*m_mocks->m_spNSReader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(namespaceId));

    EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
        .WillRepeatedly(testing::Return(integration));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440003"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440004"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/test/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440008"))
        .WillRepeatedly(testing::Return(std::make_tuple("output/test/0", ResourceType::OUTPUT)));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID(testing::_))
        .WillRepeatedly(testing::Invoke(
            [&](const std::string& uuid) -> json::Json
            {
                if (uuid == "550e8400-e29b-41d4-a716-446655440004")
                    return decoder;
                if (uuid == "550e8400-e29b-41d4-a716-446655440008")
                    return output;
                if (uuid == "550e8400-e29b-41d4-a716-446655440002")
                    return defaultParent;
                if (uuid == "550e8400-e29b-41d4-a716-446655440003")
                    return rootDecoder;
                return json::Json("{}");
            }));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));

    EXPECT_CALL(*m_mocks->m_spNSReader, getOutputsForSpace(testing::_))
        .WillRepeatedly(testing::Return(std::vector<json::Json> {}));

    // Build policy
    auto builtPolicy = m_builder->buildPolicy(namespaceId, true);

    // Verify results
    ASSERT_NE(builtPolicy, nullptr);
    EXPECT_EQ(builtPolicy->name().toStr(), namespaceId.toStr());
}

TEST_F(BuildPolicyAdvancedTest, ParentTemporaryVariableIsAvailableInChildDecoder)
{
    NamespaceId namespaceId("policy_decoder_temp_parent_child");

    auto policy = dataType::Policy("test-policy-temp-parent-child",
                                   true,
                                   "550e8400-e29b-41d4-a716-446655440010",
                                   {"550e8400-e29b-41d4-a716-446655440001"},
                                   {},
                                   {},
                                   {},
                                   "UNDEFINED",
                                   "",
                                   false,
                                   false,
                                   true);

    auto integration = dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                                             "integration-with-parent-child-temp",
                                             true,
                                             "security",
                                             std::nullopt,
                                             {},
                                             {"550e8400-e29b-41d4-a716-446655440010",
                                              "550e8400-e29b-41d4-a716-446655440011",
                                              "550e8400-e29b-41d4-a716-446655440012"},
                                             false);

    auto rootDecoder = json::Json(R"({
        "name": "decoder/root/0",
        "enabled": true
    })");

    auto parentDecoder = json::Json(R"({
        "name": "decoder/parent/0",
        "enabled": true,
        "parents": ["decoder/root/0"],
        "check": [{"event.code": "PARENT"}],
        "normalize": [{"map": [{"_tmp.shared": "temp-ok"}]}]
    })");

    auto childDecoder = json::Json(R"({
        "name": "decoder/child/0",
        "enabled": true,
        "parents": ["decoder/parent/0"],
        "check": [{"_tmp.shared": "temp-ok"}],
        "normalize": [{"map": [{"event.reason": "child-hit"}]}]
    })");

    EXPECT_CALL(*m_mocks->m_spStore, getNSReader(testing::_)).WillRepeatedly(testing::Return(m_mocks->m_spNSReader));
    EXPECT_CALL(*m_mocks->m_spNSReader, getPolicy()).WillRepeatedly(testing::Return(policy));
    EXPECT_CALL(*m_mocks->m_spNSReader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(namespaceId));
    EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
        .WillRepeatedly(testing::Return(integration));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440010"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));
    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440011"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/parent/0", ResourceType::DECODER)));
    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440012"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/child/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID(testing::_))
        .WillRepeatedly(testing::Invoke(
            [&](const std::string& uuid) -> json::Json
            {
                if (uuid == "550e8400-e29b-41d4-a716-446655440010")
                    return rootDecoder;
                if (uuid == "550e8400-e29b-41d4-a716-446655440011")
                    return parentDecoder;
                if (uuid == "550e8400-e29b-41d4-a716-446655440012")
                    return childDecoder;
                return json::Json("{}");
            }));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*m_mocks->m_spNSReader, getOutputsForSpace(testing::_))
        .WillRepeatedly(testing::Return(std::vector<json::Json> {}));

    auto builtPolicy = m_builder->buildPolicy(namespaceId, true);
    ASSERT_NE(builtPolicy, nullptr);

    auto event = std::make_shared<json::Json>(R"({"event": {"code": "PARENT"}})");
    EXPECT_TRUE(evalExpression(builtPolicy->expression(), event));

    std::string reason;
    ASSERT_EQ(json::RetGet::Success, event->getString(reason, "/event/reason"));
    EXPECT_EQ(reason, "child-hit");
    EXPECT_FALSE(event->exists("/_tmp"));
    EXPECT_FALSE(event->exists("/_tmp/shared"));
}

TEST_F(BuildPolicyAdvancedTest, DecoderTemporaryVariableIsRemovedAtPipelineEnd)
{
    NamespaceId namespaceId("policy_decoder_temp_cleanup_end");

    auto policy = dataType::Policy("test-policy-temp-cleanup",
                                   true,
                                   "550e8400-e29b-41d4-a716-446655440020",
                                   {"550e8400-e29b-41d4-a716-446655440001"},
                                   {},
                                   {},
                                   {},
                                   "UNDEFINED",
                                   "",
                                   false,
                                   false,
                                   true);

    auto integration =
        dataType::Integration("550e8400-e29b-41d4-a716-446655440001",
                              "integration-with-temp-cleanup",
                              true,
                              "security",
                              std::nullopt,
                              {},
                              {"550e8400-e29b-41d4-a716-446655440020", "550e8400-e29b-41d4-a716-446655440021"},
                              false);

    auto rootDecoder = json::Json(R"({
        "name": "decoder/root/0",
        "enabled": true
    })");

    auto parentDecoder = json::Json(R"({
        "name": "decoder/parent/0",
        "enabled": true,
        "parents": ["decoder/root/0"],
        "check": [{"event.code": "PARENT"}],
        "normalize": [{"map": [{"_tmp.cleanup_only": "temp-value"}]}]
    })");

    EXPECT_CALL(*m_mocks->m_spStore, getNSReader(testing::_)).WillRepeatedly(testing::Return(m_mocks->m_spNSReader));
    EXPECT_CALL(*m_mocks->m_spNSReader, getPolicy()).WillRepeatedly(testing::Return(policy));
    EXPECT_CALL(*m_mocks->m_spNSReader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(namespaceId));
    EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440001"))
        .WillRepeatedly(testing::Return(integration));

    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440020"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));
    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440021"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/parent/0", ResourceType::DECODER)));

    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID(testing::_))
        .WillRepeatedly(testing::Invoke(
            [&](const std::string& uuid) -> json::Json
            {
                if (uuid == "550e8400-e29b-41d4-a716-446655440020")
                    return rootDecoder;
                if (uuid == "550e8400-e29b-41d4-a716-446655440021")
                    return parentDecoder;
                return json::Json("{}");
            }));

    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*m_mocks->m_spNSReader, getOutputsForSpace(testing::_))
        .WillRepeatedly(testing::Return(std::vector<json::Json> {}));

    auto builtPolicy = m_builder->buildPolicy(namespaceId, true);
    ASSERT_NE(builtPolicy, nullptr);

    auto event = std::make_shared<json::Json>(R"({"event": {"code": "PARENT"}})");
    EXPECT_TRUE(evalExpression(builtPolicy->expression(), event));
    EXPECT_FALSE(event->exists("/_tmp"));
    EXPECT_FALSE(event->exists("/_tmp/cleanup_only"));
}

TEST_F(BuildPolicyAdvancedTest, EscapedReferencesReadLiteralKeys)
{
    NamespaceId namespaceId("policy_escaped_references");

    auto policy = dataType::Policy("test-policy-escaped-references",
                                   true,
                                   "550e8400-e29b-41d4-a716-446655440020",
                                   {"550e8400-e29b-41d4-a716-446655440002"},
                                   {},
                                   {},
                                   {},
                                   "UNDEFINED",
                                   "",
                                   false,
                                   false,
                                   true);

    auto integration =
        dataType::Integration("550e8400-e29b-41d4-a716-446655440002",
                              "integration-with-escaped-references",
                              true,
                              "security",
                              std::nullopt,
                              {},
                              {"550e8400-e29b-41d4-a716-446655440020", "550e8400-e29b-41d4-a716-446655440021"},
                              false);

    auto rootDecoder = json::Json(R"({
        "name": "decoder/root/0",
        "enabled": true
    })");

    // Keys with characters of the helper syntax are written with escapes; "/" needs none
    auto escapedDecoder = json::Json(R"json({
        "name": "decoder/escaped/0",
        "enabled": true,
        "parents": ["decoder/root/0"],
        "check": "$obj.Group\\(s\\) == 'admins'",
        "normalize": [{"map": [
            {"event.reason": "$obj.Group\\(s\\)"},
            {"event.code": "$obj.nodes.0.name"},
            {"event.action": "$obj.nodes\\[0\\].name"},
            {"event.provider": "$obj.key/part"}
        ]}]
    })json");

    EXPECT_CALL(*m_mocks->m_spStore, getNSReader(testing::_)).WillRepeatedly(testing::Return(m_mocks->m_spNSReader));
    EXPECT_CALL(*m_mocks->m_spNSReader, getPolicy()).WillRepeatedly(testing::Return(policy));
    EXPECT_CALL(*m_mocks->m_spNSReader, getNamespaceId()).WillRepeatedly(testing::ReturnRef(namespaceId));
    EXPECT_CALL(*m_mocks->m_spNSReader, getIntegrationByUUID("550e8400-e29b-41d4-a716-446655440002"))
        .WillRepeatedly(testing::Return(integration));
    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440020"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/root/0", ResourceType::DECODER)));
    EXPECT_CALL(*m_mocks->m_spNSReader, resolveNameFromUUID("550e8400-e29b-41d4-a716-446655440021"))
        .WillRepeatedly(testing::Return(std::make_tuple("decoder/escaped/0", ResourceType::DECODER)));
    EXPECT_CALL(*m_mocks->m_spNSReader, getAssetByUUID(testing::_))
        .WillRepeatedly(testing::Invoke(
            [&](const std::string& uuid) -> json::Json
            {
                if (uuid == "550e8400-e29b-41d4-a716-446655440020")
                    return rootDecoder;
                if (uuid == "550e8400-e29b-41d4-a716-446655440021")
                    return escapedDecoder;
                return json::Json("{}");
            }));
    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByUUID(testing::_)).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*m_mocks->m_spNSReader, assetExistsByName(testing::_)).WillRepeatedly(testing::Return(true));
    EXPECT_CALL(*m_mocks->m_spNSReader, getOutputsForSpace(testing::_))
        .WillRepeatedly(testing::Return(std::vector<json::Json> {}));

    // The decoder has no definitions: references are fields and check expressions are used as written
    EXPECT_CALL(*m_mocks->m_spDefBuilder, build(testing::_)).WillRepeatedly(testing::Return(m_mocks->m_spDef));
    EXPECT_CALL(*m_mocks->m_spDef, contains(testing::_)).WillRepeatedly(testing::Return(false));
    EXPECT_CALL(*m_mocks->m_spDef, replace(testing::_))
        .WillRepeatedly(testing::Invoke([](std::string_view input) { return std::string(input); }));

    auto builtPolicy = m_builder->buildPolicy(namespaceId, true);
    ASSERT_NE(builtPolicy, nullptr);

    auto event = std::make_shared<json::Json>(R"json({"obj": {
        "Group(s)": "admins",
        "nodes": [{"name": "index"}],
        "nodes[0]": {"name": "literal"},
        "key/part": "slash"
    }})json");
    EXPECT_TRUE(evalExpression(builtPolicy->expression(), event));

    for (const auto& [path, expected] : std::vector<std::pair<std::string, std::string>> {{"/event/reason", "admins"},
                                                                                          {"/event/code", "index"},
                                                                                          {"/event/action", "literal"},
                                                                                          {"/event/provider", "slash"}})
    {
        std::string got;
        ASSERT_EQ(json::RetGet::Success, event->getString(got, path)) << path;
        EXPECT_EQ(got, expected) << path;
    }
}

} // namespace builder
