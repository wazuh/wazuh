/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "inventorySyncServerTestHooks.hpp"

#include "inventorySyncServerFacade.hpp"

#include <utility>

namespace invsync::test_hooks
{

    void setIndexerClientFactoryForTests(IndexerClientFactory factory)
    {
        invsync::InventorySyncServerFacade::instance().setIndexerClientFactoryForTests(std::move(factory));
    }

    void setIndexerConnectorSyncFactoryForTests(IndexerConnectorSyncFactory factory)
    {
        invsync::InventorySyncServerFacade::instance().setIndexerConnectorSyncFactoryForTests(std::move(factory));
    }

    void setVdScannerFactoryForTests(VdScannerFactory factory)
    {
        invsync::InventorySyncServerFacade::instance().setVdScannerFactoryForTests(std::move(factory));
    }

    void forceRetryForTests()
    {
        invsync::InventorySyncServerFacade::instance().forceRetryForTests();
    }

    void pollIndexerHealthForTests()
    {
        invsync::InventorySyncServerFacade::instance().pollIndexerHealthForTests();
    }

    std::shared_ptr<invsync::sync::CaseStash> caseStashForTests()
    {
        return invsync::InventorySyncServerFacade::instance().caseStashForTests();
    }

    bool seedCaseStashForTests(const std::string& agentId,
                               const std::string& index,
                               const std::string& id,
                               std::string value)
    {
        const auto stash = caseStashForTests();
        auto walk = stash->beginCapture(agentId, index);
        const auto kept = walk.add(id, std::move(value)) == invsync::sync::CaseStash::AddResult::Kept;
        stash->publish(std::move(walk));
        return kept;
    }

} // namespace invsync::test_hooks
