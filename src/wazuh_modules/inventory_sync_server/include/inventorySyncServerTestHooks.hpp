/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INVENTORY_SYNC_SERVER_TEST_HOOKS_HPP
#define _INVENTORY_SYNC_SERVER_TEST_HOOKS_HPP

#if __GNUC__ >= 4
#define EXPORTED __attribute__((visibility("default")))
#else
#define EXPORTED
#endif

#include "indexer/IIndexerConnectorSync.hpp"
#include "indexer/indexerFactories.hpp"
#include "sync/caseStash.hpp"
#include "vd/IVdScanner.hpp"

#include <functional>
#include <memory>
#include <string>

namespace invsync::test_hooks
{

    /**
     * @brief TEST-ONLY entry points into InventorySyncServerFacade's own test hooks.
     *
     * These are plain, non-inline, EXPORTED functions defined in a .cpp compiled into this
     * module's .so, not inline methods a test calls directly on the facade. That distinction is
     * load-bearing: InventorySyncServerFacade is header-only, and its methods call LOGFN_* macros,
     * which need Log::GLOBAL_LOG_FUNCTION -- a hidden-visibility symbol only this .so itself can
     * resolve. Calling a facade method directly from a test .cpp would instantiate that inline
     * code INSIDE the test binary, which links against the .so but can never see that hidden
     * symbol -- an undefined reference at link time. Routing through an exported function defined
     * in a .cpp (this module's own translation unit) keeps all of that code where it can resolve,
     * exactly like the extern "C" inventory_sync_server_start()/_stop() shims already do.
     *
     * Never called in production; modulesd only ever calls inventory_sync_server_start()/_stop().
     */

    /// The module's Client: (opaque runtime, {`inventory`, `agent-state`} bucket specs) -> IClient.
    using IndexerClientFactory = invsync::indexer::IndexerClientFactory;
    /// One worker's sync connector over that Client: (client, adapter options, closing flag, tag).
    using IndexerConnectorSyncFactory = invsync::indexer::IndexerConnectorSyncFactory;
    using VdScannerFactory = std::function<std::shared_ptr<invsync::vd::IVdScanner>(bool)>;

    /*
     * Override how each of the indexer objects is constructed, so a test can drive the startup gate
     * deterministically without a process runtime.
     *
     * Separate setters: a gate test needs to fail exactly one of them while leaving the others
     * healthy. A test that needs to observe the production Client (e.g. a weak_ptr to it) installs
     * an IndexerClientFactory that wraps the production path itself (RuntimeRef::client()).
     */
    EXPORTED void setIndexerClientFactoryForTests(IndexerClientFactory factory);
    EXPORTED void setIndexerConnectorSyncFactoryForTests(IndexerConnectorSyncFactory factory);
    EXPORTED void setVdScannerFactoryForTests(VdScannerFactory factory);

    /// Forces one retry attempt synchronously instead of waiting out the real heartbeat.
    EXPORTED void forceRetryForTests();

    /// Runs one indexer-health poll synchronously, as the worker's heartbeat would.
    EXPORTED void pollIndexerHealthForTests();

    /// The annotation stash the facade owns (the same object across start attempts and start()/stop() cycles).
    EXPORTED std::shared_ptr<invsync::sync::CaseStash> caseStashForTests();

    /// Makes one entry visible in that stash: beginCapture(), add() and publish() of it. Whether add() kept it.
    EXPORTED bool seedCaseStashForTests(const std::string& agentId,
                                        const std::string& index,
                                        const std::string& id,
                                        std::string value);

} // namespace invsync::test_hooks

#endif // _INVENTORY_SYNC_SERVER_TEST_HOOKS_HPP
