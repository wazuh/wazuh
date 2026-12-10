// SPDX-License-Identifier: AGPL-3.0-or-later
#include "policy/factory.hpp"

#include <numeric> // std::accumulate
#include <stdexcept>
#include <unordered_map>
#include <vector>

#include <fmt/format.h>

#include <base/logging.hpp>

#include <fastmetrics/registry.hpp>
#include <store/utils.hpp>

#include "asset.hpp"
#include "builders/enrichment/enrichment.hpp"
#include "syntax.hpp"

namespace
{
auto constexpr GRAPH_INPUT_SUFFIX = "/Input";

/**
 * @brief Build a map of KVDB names to their enabled status for the given integration.
 *
 * @param integration Integration where the aviable KVDBs are defined
 * @param cmStoreNsReader CMStore namespace reader to load the KVDBs status and ensure they exist
 * @param integUUID Integration UUID (for error messages)
 * @return std::unordered_map<std::string, bool> Map of KVDB names to their enabled status
 * @throw std::runtime_error if any KVDB UUID does not exist or if there are duplicate KVDB names
 */
std::unordered_map<std::string, bool> buildKvdbsMap(const cm::store::dataType::Integration& integration,
                                                    const std::shared_ptr<cm::store::ICMStoreNSReader>& cmStoreNsReader,
                                                    const std::string& integUUID)
{
    const auto& kvdbUUIDs = integration.getKVDBsByUUID();

    return [&]() -> std::unordered_map<std::string, bool>
    {
        std::unordered_map<std::string, bool> result;
        result.reserve(kvdbUUIDs.size());

        for (const auto& kvdbUUID : kvdbUUIDs)
        {
            try
            {
                const auto kvdb = cmStoreNsReader->getKVDBByUUID(kvdbUUID);
                const auto& kvdbName = kvdb.getName();
                const bool kvdbEnabled = kvdb.isEnabled();

                const auto [it, inserted] = result.emplace(kvdbName, kvdbEnabled);
                if (!inserted)
                {
                    throw std::runtime_error(
                        fmt::format("Duplicate KVDB title '{}' in integration '{}'. KVDB titles must be unique within "
                                    "an integration.",
                                    kvdbName,
                                    integration.getName()));
                }
            }
            catch (const std::exception& e)
            {
                throw std::runtime_error(fmt::format(
                    "Failed to load KVDB with UUID '{}' from integration '{}': {}", kvdbUUID, integUUID, e.what()));
            }
        }

        return result;
    }();
}

} // namespace

namespace builder::policy::factory
{

BuiltAssets buildAssets(const cm::store::dataType::Policy& policy,
                        const std::shared_ptr<cm::store::ICMStoreNSReader>& cmStoreNsReader,
                        const std::shared_ptr<IAssetBuilder>& assetBuilder,
                        const bool isTestMode)
{
    BuiltAssets builtAssets;

    // Helper to check if an asset is already built in that graph
    const auto isAlreadyBuilt = [&](const std::string& name, AssetPipelineStage stage) -> bool
    {
        const auto& subgraphData = builtAssets.find(stage);
        if (subgraphData == builtAssets.end())
        {
            return false;
        }
        return subgraphData->second.assets.find(base::Name(name)) != subgraphData->second.assets.end();
    };

    // Helper to build and store an asset in the pipeline
    const auto buildAndStoreAsset = [&](const auto& assetData,
                                        const std::string& assetUUID,
                                        AssetPipelineStage stage,
                                        const std::string& assetType,
                                        const std::string& contextInfo = "") -> void
    {
        auto assetName = syntax::asset::getAssetName(assetData);

        bool enabled = false;
        try
        {
            enabled = syntax::asset::isEnabledResource(assetData);
        }
        catch (const std::exception& e)
        {
            // Name the asset: this error is all the log says about why the policy did not build
            throw std::runtime_error(
                fmt::format("Error building {} {}{}: {}", assetType, assetName, contextInfo, e.what()));
        }
        if (!enabled)
        {
            return;
        }

        // Check for duplicates
        if (isAlreadyBuilt(assetName, stage))
        {
            throw std::runtime_error(
                fmt::format("{} '{}' [id: '{}'] is duplicated{}", assetType, assetName, assetUUID, contextInfo));
        }

        // Build asset
        Asset asset;
        try
        {
            asset = (*assetBuilder)(assetData);
        }
        catch (const std::exception& e)
        {
            throw std::runtime_error(
                fmt::format("Error building {} {}{}: {}", assetType, assetName, contextInfo, e.what()));
        }

        // Store asset
        auto& stageData = builtAssets[stage];
        stageData.orderedAssets.push_back(asset.name());
        stageData.assets.emplace(asset.name(), std::move(asset));
    };

    const auto rootDecoderName = [&]() -> base::Name
    {
        if (policy.getRootDecoderUUID().empty())
        {
            throw std::runtime_error("Missing root decoder");
        }
        return std::get<0>(cmStoreNsReader->resolveNameFromUUID(policy.getRootDecoderUUID()));
    }();

    // NOTE: The order of integrations and their decoders defines the final evaluation order for
    // sibling decoders in the expression. We preserve insertion order via orderedAssets.
    for (const auto& integUUID : policy.getIntegrationsUUIDs())
    {
        const auto integration = cmStoreNsReader->getIntegrationByUUID(integUUID);
        if (!integration.isEnabled())
        {
            continue;
        }

        // TODO: Only decoder should have the integration context
        // TODO: The context integration should has the aviable KVDBs for validation
        // Configure partial build context for the integration.
        assetBuilder->getContext().integration.name = integration.getName();
        assetBuilder->getContext().integration.category = integration.getCategory();
        // Set availability map in the build context (integration-scoped).
        assetBuilder->setAvailableKvdbs(buildKvdbsMap(integration, cmStoreNsReader, integUUID));

        // Decoder order inside the integration is preserved to keep deterministic evaluation.
        for (const auto& decUUID : integration.getDecodersByUUID())
        {
            const auto decoder = cmStoreNsReader->getAssetByUUID(decUUID);
            auto assetName = syntax::asset::getAssetName(decoder);

            if (!syntax::asset::isEnabledResource(decoder))
            {
                if (decUUID == policy.getRootDecoderUUID())
                {
                    throw std::runtime_error(
                        fmt::format("The root decoder '{}' [id: '{}'] is disabled; enable it before using this policy",
                                    rootDecoderName.toStr(),
                                    decUUID));
                }
                continue;
            }

            // Check if asset was already built (by previous integration)
            if (isAlreadyBuilt(assetName, AssetPipelineStage::DECODERS_TREE))
            {
                throw std::runtime_error(fmt::format("Decoder '{}' [id: '{}'] from integration '{}' [id: '{}'] was "
                                                     "already defined by another integration",
                                                     assetName,
                                                     decUUID,
                                                     integration.getName(),
                                                     integUUID));
            }

            Asset asset;
            try
            {
                asset = (*assetBuilder)(decoder);
            }
            catch (const std::exception& e)
            {
                throw std::runtime_error(fmt::format(
                    "Error building decoder {} from integration '{}': {}", assetName, integration.getName(), e.what()));
            }

            // The root decoder cannot have parents (Avoid cycles)
            const auto isRootDecoder = (asset.name() == rootDecoderName);
            const auto hasParents = !asset.parents().empty();

            if (isRootDecoder && hasParents)
            {
                throw std::runtime_error(
                    fmt::format("The root decoder '{}' cannot have parents", rootDecoderName.toStr()));
            }

            // Add parent if no parents defined, the priority order is:
            // local asset parent > integration default parent > policy root decoder
            if (!isRootDecoder && !hasParents)
            {
                auto defaultParentUUID = [&]() -> std::string
                {
                    if (integration.hasDefaultParent())
                    {
                        return integration.getDefaultParent().value_or("Error getting default parent");
                    }
                    return policy.getRootDecoderUUID();
                }();

                asset.parents().emplace_back(
                    std::move(std::get<0>(cmStoreNsReader->resolveNameFromUUID(defaultParentUUID))));
            }

            // Store built asset
            auto& decodersData = builtAssets[AssetPipelineStage::DECODERS_TREE];
            decodersData.orderedAssets.push_back(asset.name());
            decodersData.assets.emplace(asset.name(), std::move(asset));
        }
    }

    // Decoders that declare no parent of their own were attached above to the integration default
    // parent or, failing that, to the policy root decoder. If any decoder ended up depending on the
    // root but the root itself never made it into the tree, the graph is unbuildable.
    // Reachable when the root decoder is disabled, belongs only to disabled
    // integrations, or is not referenced by any integration of the policy.
    // Policies whose decoders all declare explicit parents never depend on the root, so they are left
    // alone: the root decoder is legitimately absent from the tree there.
    const auto decodersIt = builtAssets.find(AssetPipelineStage::DECODERS_TREE);
    if (decodersIt != builtAssets.end() && !isAlreadyBuilt(rootDecoderName.toStr(), AssetPipelineStage::DECODERS_TREE))
    {
        const auto& decoders = decodersIt->second.assets;
        const bool rootIsRequired =
            std::any_of(decoders.cbegin(),
                        decoders.cend(),
                        [&rootDecoderName](const auto& entry)
                        {
                            const auto& parents = entry.second.parents();
                            return std::find(parents.cbegin(), parents.cend(), rootDecoderName) != parents.cend();
                        });

        if (rootIsRequired)
        {
            throw std::runtime_error(fmt::format(
                "The root decoder '{}' [id: '{}'] is required by the policy decoders but is not part of its enabled "
                "content; it must be enabled and belong to an enabled integration of the policy",
                rootDecoderName.toStr(),
                policy.getRootDecoderUUID()));
        }
    }

    assetBuilder->clearIntegrationData();

    // Filters
    for (const auto& filterUUID : policy.getFiltersUUIDs())
    {
        const auto filter = cmStoreNsReader->getAssetByUUID(filterUUID);

        const auto pipelineStage = [&]() -> AssetPipelineStage
        {
            auto filterType = syntax::asset::filter::getFilterType(filter);
            return (filterType == syntax::asset::filter::FilterType::PRE_FILTER)
                       ? AssetPipelineStage::PRE_FILTERS_TREE
                       : AssetPipelineStage::POST_FILTERS_TREE;
        }();

        buildAndStoreAsset(filter, filterUUID, pipelineStage, "Filter");
    }

    // Outputs
    for (const auto& outUUID : policy.getOutputsUUIDs())
    {
        const auto output = cmStoreNsReader->getAssetByUUID(outUUID);
        buildAndStoreAsset(output, outUUID, AssetPipelineStage::OUTPUTS_TREE, "Output");
    }

    // TODO: Only available for production -->> Remove this, outputs should always be associated with a policy
    if (!isTestMode)
    {
        // Default outputs are not associated with an integration; clear KVDB validation.
        assetBuilder->clearIntegrationData();

        const auto outputsForSpace = cmStoreNsReader->getOutputsForSpace(policy.getOriginSpace());
        std::vector<std::string> failures;
        for (const auto& output : outputsForSpace)
        {
            // A local output file that does not build is left out, and says so: failing the whole policy
            // over it would leave the space without a route and every one of its events discarded
            try
            {
                buildAndStoreAsset(output, "", AssetPipelineStage::OUTPUTS_TREE, "Output");
            }
            catch (const std::exception& e)
            {
                failures.emplace_back(e.what());
            }
        }

        // Unless nothing is left: a policy with no output at all would be routed and reported ready while
        // its events go nowhere, so that one fails as a whole and its space is reported as failed
        const auto outputsIt = builtAssets.find(AssetPipelineStage::OUTPUTS_TREE);
        if (!failures.empty() && (outputsIt == builtAssets.end() || outputsIt->second.assets.empty()))
        {
            throw std::runtime_error(fmt::format("No output of the policy could be built: {}", failures.front()));
        }
        if (failures.empty() && (outputsIt == builtAssets.end() || outputsIt->second.assets.empty()))
        {
            LOG_WARNING("Space '{}' has no enabled output: its events are processed and sent nowhere",
                        policy.getOriginSpace());
        }
        for (const auto& failure : failures)
        {
            LOG_ERROR("Local output of space '{}' not loaded, the events of that space are not sent to it "
                      "until its file is fixed and the manager restarted: {}",
                      policy.getOriginSpace(),
                      failure);
        }
    }

    return builtAssets;
}

Graph<base::Name, Asset> buildSubgraph(const std::string& subgraphName, const SubgraphData& assetsData)
{
    // 1. Add input node of the subgraph
    Graph<base::Name, Asset> subgraph {subgraphName, Asset {}};

    // 2. For each asset in the subgraph:
    // orderedAssets preserves the insertion order that defines sibling evaluation.
    for (const auto& name : assetsData.orderedAssets)
    {
        const auto it = assetsData.assets.find(name);
        const auto& asset = it->second;

        // 2.1. Add asset node
        subgraph.addNode(name, asset);

        // 2.2. If no parents, connect to input node
        if (asset.parents().empty())
        {
            subgraph.addEdge(subgraphName, name);
        }
        else
        {
            // 2.3. If parents, connect to each parent
            for (const auto& parent : asset.parents())
            {
                // Edge insertion order is preserved in Graph children vectors.
                subgraph.addEdge(parent, name);
            }
        }
    }

    // 3. Check integrity
    for (auto& [parent, children] : subgraph.edges())
    {
        if (!subgraph.hasNode(parent))
        {
            std::string childrenNames = "[";
            childrenNames +=
                std::accumulate(children.begin() + 1,
                                children.end(),
                                children.front().toStr(),
                                [](std::string acc, const auto& c) { return std::move(acc) + ", " + c.toStr(); });
            childrenNames += "]";
            throw std::runtime_error(fmt::format("Parent '{}' does not exist, required by {}", parent, childrenNames));
        }
        for (auto& child : children)
        {
            // TODO: this code is unreachable??
            // We declare always the child with the parent relationship
            // so the child should always exist
            if (!subgraph.hasNode(child))
            {
                throw std::runtime_error(fmt::format("Child '{}' does not exist, required by {}", child, parent));
            }
        }
    }

    return subgraph;
}

PolicyGraph buildGraph(const BuiltAssets& assets)
{
    PolicyGraph graph;
    graph.subgraphs.reserve(assets.size());

    // Build subgraphs for each type (except Filter)
    for (const auto& [rtype, data] : assets)
    {
        if (data.assets.empty())
        {
            continue;
        }

        const auto subgraphName = std::string(AssetPipelineStageToStr(rtype)) + GRAPH_INPUT_SUFFIX;
        auto subgraph = buildSubgraph(subgraphName, data);
        subgraph.validateAcyclic(std::string(AssetPipelineStageToStr(rtype)));
        graph.subgraphs.emplace(rtype, std::move(subgraph));
    }

    return graph;
}

base::Expression buildExpression(const PolicyGraph& graph,
                                 const base::Expression& preEnrichmentExpression,
                                 const base::Expression& enrichmentExpression,
                                 const std::shared_ptr<fastmetrics::ICounter>& preFilterDiscardCounter,
                                 const std::shared_ptr<fastmetrics::ICounter>& postFilterDiscardCounter)
{

    // Phase 1: Pre filters implies Decoders tree
    // This phase only fails on runtime if there are filter stage and this phase fails.
    // If not, decoders are executed successfully and passed to the next phase.
    auto phase1 = [&]() -> std::shared_ptr<base::Operation>
    {
        auto decodersExpr = [&]() -> base::Expression
        {
            // Build decoders stage first
            if (graph.subgraphs.find(AssetPipelineStage::DECODERS_TREE) == graph.subgraphs.end())
            {
                throw std::runtime_error("Policy must have at least a decoders");
            }
            const auto& decodersTree = graph.subgraphs.at(AssetPipelineStage::DECODERS_TREE);
            // The decoders are 'OR' between siblings
            return buildSubgraphExpression<base::Or>(decodersTree);
        }();

        auto preFiltersExpr = [&]() -> std::optional<base::Expression>
        {
            // If pre-filters are present, build them
            if (graph.subgraphs.find(AssetPipelineStage::PRE_FILTERS_TREE) != graph.subgraphs.end())
            {
                const auto& preFiltersTree = graph.subgraphs.at(AssetPipelineStage::PRE_FILTERS_TREE);
                // The pre-filters are 'OR' between siblings
                return buildSubgraphExpression<base::Or>(preFiltersTree);
            }
            return std::nullopt;
        }();

        // If pre-filters are present, they imply decoders, if not, just decoders
        if (preFiltersExpr.has_value())
        {
            auto implExpr = base::Implication::create("Phase1_PreFilters", preFiltersExpr.value(), decodersExpr);
            // Wrap with discard counter: events failing the pre-filter are counted
            if (preFilterDiscardCounter)
            {
                return builders::enrichment::makeFilterDiscardCounter(
                           implExpr, preFilterDiscardCounter, "Phase1_PreFilterDiscard")
                    ->getPtr<base::Operation>();
            }
            return implExpr;
        }
        return base::Chain::create("Phase1_Decoders", {decodersExpr});
    }();

    // Phase 3: Post filters implies Outputs tree (Outpus and filters and optionals)
    auto phase3 = [&]() -> std::optional<base::Expression>
    {
        auto outputsExpr = [&]() -> std::optional<base::Expression>
        {
            // If no outputs, skip phase 3
            if (graph.subgraphs.find(AssetPipelineStage::OUTPUTS_TREE) == graph.subgraphs.end())
            {
                return std::nullopt;
            }
            // Build outputs stage
            const auto& outputsTree = graph.subgraphs.at(AssetPipelineStage::OUTPUTS_TREE);
            // The outputs are 'Broadcast' between siblings
            return buildSubgraphExpression<base::Broadcast>(outputsTree);
        }();

        auto postFiltersExpr = [&]() -> std::optional<base::Expression>
        {
            // If post-filters are present, build them
            if (graph.subgraphs.find(AssetPipelineStage::POST_FILTERS_TREE) != graph.subgraphs.end())
            {
                const auto& postFiltersTree = graph.subgraphs.at(AssetPipelineStage::POST_FILTERS_TREE);
                // The post-filters are 'OR' between siblings
                return buildSubgraphExpression<base::Or>(postFiltersTree);
            }
            return std::nullopt;
        }();

        // If post-filters are present, they imply outputs, if not, just outputs
        if (postFiltersExpr.has_value() && outputsExpr.has_value())
        {
            auto implExpr =
                base::Implication::create("Phase3_PostFilters", postFiltersExpr.value(), outputsExpr.value());
            // Wrap with discard counter: events failing the post-filter are counted
            if (postFilterDiscardCounter)
            {
                return builders::enrichment::makeFilterDiscardCounter(
                    implExpr, postFilterDiscardCounter, "Phase3_PostFilterDiscard");
            }
            return implExpr;
        }
        else if (outputsExpr.has_value())
        {
            return outputsExpr;
        }
        else if (postFiltersExpr.has_value())
        {
            // Only for checking trace in Tester module (logetst)
            if (postFilterDiscardCounter)
            {
                return builders::enrichment::makeFilterDiscardCounter(
                    postFiltersExpr.value(), postFilterDiscardCounter, "Phase3_PostFilterDiscard");
            }
            return postFiltersExpr;
        }
        return std::nullopt;
    }();

    // Phase 1 only fails if pre-filters fail, phase 3 only fails if post-filters fail.
    if (phase3.has_value())
    {
        return base::And::create(graph.graphName,
                                 {phase1, preEnrichmentExpression, enrichmentExpression, phase3.value()});
    }
    return base::And::create(graph.graphName, {phase1, preEnrichmentExpression, enrichmentExpression});
}

} // namespace builder::policy::factory
