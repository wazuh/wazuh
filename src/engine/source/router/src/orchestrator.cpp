// SPDX-License-Identifier: AGPL-3.0-or-later
#include <chrono>
#include <list>
#include <memory>
#include <string_view>
#include <thread>
#include <vector>

#include <base/json.hpp>
#include <base/logging.hpp>
#include <fastmetrics/registry.hpp>
#include <proc.hpp>

#include <router/orchestrator.hpp>

#include "entryConverter.hpp"
#include "router.hpp"
#include "tester.hpp"
#include "worker.hpp"

namespace router
{

namespace
{
/**
 * @brief Validates that the pointer is not empty
 */
template<typename T>
void validatePointer(const T& ptr, const std::string& name)
{
    if constexpr (std::is_same_v<T, std::weak_ptr<typename T::element_type>>)
    {
        if (ptr.expired())
            throw std::runtime_error {"Configuration error: " + name + " cannot be empty"};
    }
    else if (!ptr)
        throw std::runtime_error {"Configuration error: " + name + " cannot be empty"};
}

} // namespace

// Private
base::OptError Orchestrator::forEachRouterWorker(const WorkerOp<IRouter>& f)
{
    for (const auto& worker : m_routerWorkers)
    {
        if (auto error = f(worker); error)
        {
            return error;
        }
    }
    return std::nullopt;
}

base::OptError Orchestrator::forTesterWorker(const WorkerOp<ITester>& f)
{
    if (!m_testerWorker)
    {
        return base::Error {"Tester worker is not available"};
    }

    if (auto error = f(m_testerWorker); error)
    {
        return error;
    }
    return std::nullopt;
}

/**************************************************************************
 * Manage configuration - Dump
 *************************************************************************/
base::OptError loadTesterOnWorker(const std::vector<EntryConverter>& entries,
                                  const std::shared_ptr<IWorker<ITester>>& worker)
{
    for (const auto& entry : entries)
    {
        auto err = worker->get()->addEntry(test::EntryPost(entry), /*ignoreFail=*/true);
        if (err)
        {
            return err;
        }
        worker->get()->updateLastUsed(entry.name(), entry.lastUse().value_or(0));
        worker->get()->enableEntry(entry.name());
    }
    return std::nullopt;
}

base::OptError loadRouterOnWoker(const std::vector<EntryConverter>& entries,
                                 const std::shared_ptr<IWorker<IRouter>>& worker,
                                 const std::atomic<bool>& isShutdown)
{
    for (const auto& entry : entries)
    {
        if (isShutdown.load(std::memory_order_acquire))
        {
            return base::Error {"Loading aborted: orchestrator shutting down"};
        }
        auto err = worker->get()->addEntry(prod::EntryPost(entry), /*ignoreFail=*/true);
        if (err)
        {
            return err;
        }
        worker->get()->enableEntry(entry.name());
    }
    return std::nullopt;
}

void saveConfig(const std::weak_ptr<store::IStore>& wStore, const base::Name& storeName, const json::Json& dump)
{
    auto store = wStore.lock();
    if (!store)
    {
        LOG_ERROR("[Orchestrator] Store is unavailable for dumping entries");
    }
    else
    {
        store->upsertDoc(storeName, dump);
    }
}

void Orchestrator::dumpTestersInternal() const
{
    auto jDump = EntryConverter::toJsonArray(m_testerWorker->get()->getEntries());
    saveConfig(m_wStore, m_storeTesterName, jDump);
}

void Orchestrator::dumpRoutersInternal() const
{
    // Not skipped while shutting down: a mutation that has changed the workers must reach the store, and the workers
    // and the store outlive the lock the caller holds.
    if (m_routerWorkers.empty())
    {
        return;
    }
    auto jDump = EntryConverter::toJsonArray(m_routerWorkers.front()->get()->getEntries());
    saveConfig(m_wStore, m_storeRouterName, jDump);
}

void Orchestrator::dumpTesters() const
{
    std::shared_lock lock {m_syncMutex};
    dumpTestersInternal();
}

void Orchestrator::dumpRouters() const
{
    std::shared_lock lock {m_syncMutex};
    dumpRoutersInternal();
}

/**************************************************************************
 * Manage configuration - Loader
 *************************************************************************/
std::vector<EntryConverter> getEntriesFromStore(const std::shared_ptr<store::IStore>& store,
                                                const base::Name& tableName)
{
    const auto jsonEntry = store->readDoc(tableName);
    if (base::isError(jsonEntry))
    {
        LOG_DEBUG("[Orchestrator] {} table not found in store ({}). Creating new table",
                  tableName.toStr(),
                  base::getError(jsonEntry).message);
        store->createDoc(tableName, json::Json {"[]"});
        return {};
    }

    auto json = base::getResponse(jsonEntry);
    if (json.isEmpty())
    {
        LOG_DEBUG("[Orchestrator] {} table is empty", tableName.toStr());
    }
    // Create empty table.

    return EntryConverter::fromJsonArray(json);
}

base::OptError Orchestrator::initRouterWorker(const std::shared_ptr<IWorker<IRouter>>& worker,
                                              const std::vector<EntryConverter>& routerEntries)
{
    auto error = loadRouterOnWoker(routerEntries, worker, m_isShutdown);

    if (error)
    {
        return error;
    }

    return std::nullopt;
}

base::OptError Orchestrator::initTesterWorker(const std::shared_ptr<IWorker<ITester>>& worker,
                                              const std::vector<EntryConverter>& testerEntries)
{
    auto error = loadTesterOnWorker(testerEntries, worker);

    if (error)
    {
        return error;
    }

    return std::nullopt;
}

// Public
void Orchestrator::postEvent(IngestEvent&& event)
{
    const auto pushed = m_eventQueue->push(std::move(event));
    // Every refused event is counted, whatever the load: the queue also refuses on bytes alone (an event larger than
    // the room left, or than the whole limit) while its usage is below the contention threshold.
    if (!pushed && m_droppedInputCounter)
    {
        m_droppedInputCounter->add(1);
    }
    const auto nowUsec =
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count();

    const auto queueSize = m_eventQueue->size();
    const auto freeSlots = m_eventQueue->aproxFreeSlots();
    const auto totalSlots = queueSize + freeSlots;
    const auto bytesUsed = m_eventQueue->bytesUsed();
    const auto maxBytes = m_eventQueue->maxBytes();

    const bool isCountContended =
        totalSlots > 0 && (queueSize * 100) >= (totalSlots * CONTENTION_LOAD_PERCENT_THRESHOLD);
    const bool isBytesContended = maxBytes > 0 && (bytesUsed * 100) >= (maxBytes * CONTENTION_LOAD_PERCENT_THRESHOLD);
    const bool isContended = isCountContended || isBytesContended;

    if (!isContended)
    {
        if (m_eventQueueContended.exchange(false, std::memory_order_relaxed))
        {
            m_contentionStartUsec.store(0, std::memory_order_relaxed);
            m_lastContentionWarningUsec.store(0, std::memory_order_relaxed);
            m_droppedEventsInContention.store(0, std::memory_order_relaxed);
        }
        return;
    }

    if (!pushed)
    {
        m_droppedEventsInContention.fetch_add(1, std::memory_order_relaxed);
    }

    bool expected = false;
    if (m_eventQueueContended.compare_exchange_strong(
            expected, true, std::memory_order_relaxed, std::memory_order_relaxed))
    {
        m_contentionStartUsec.store(nowUsec, std::memory_order_relaxed);
        m_lastContentionWarningUsec.store(nowUsec, std::memory_order_relaxed);
        return;
    }

    const auto contentionStartUsec = m_contentionStartUsec.load(std::memory_order_relaxed);
    if (contentionStartUsec == 0 || (nowUsec - contentionStartUsec) < CONTENTION_WARNING_INTERVAL_USEC)
    {
        return;
    }

    const auto lastWarningUsec = m_lastContentionWarningUsec.load(std::memory_order_relaxed);
    if ((nowUsec - lastWarningUsec) < CONTENTION_WARNING_INTERVAL_USEC)
    {
        return;
    }

    m_lastContentionWarningUsec.store(nowUsec, std::memory_order_relaxed);

    LOG_WARNING("[Orchestrator::Router] Event queue has remained contended for at least {} seconds. Dropped events "
                "during contention: {}. "
                "Approx queue size: {}, approx free slots: {}. "
                "Bytes used: {}, max bytes: {}.",
                CONTENTION_WARNING_INTERVAL_SEC,
                m_droppedEventsInContention.load(std::memory_order_relaxed),
                queueSize,
                freeSlots,
                bytesUsed,
                maxBytes);
}

void Orchestrator::Options::validate() const
{
    if (m_numThreads < 0 || m_numThreads > 128)
    {
        throw std::runtime_error {"Configuration error: numThreads must be between 0 and 128"};
    }
    validatePointer(m_wStore, "store");
    validatePointer(m_builder, "builder");
    validatePointer(m_controllerMaker, "controllerMaker");
    validatePointer(m_prodQueue, "prodQueue");
    validatePointer(m_testQueue, "testQueue");
    if (m_testTimeout < 1)
    {
        throw std::runtime_error {"Configuration error: testTimeout must be greater than 0"};
    }
}

Orchestrator::Orchestrator(const Options& opt)
    : m_routerWorkers()
    , m_testerWorker()
    , m_eventQueue(opt.m_prodQueue)
    , m_testQueue(opt.m_testQueue)
    , m_envBuilder()
    , m_syncMutex()
    , m_isShutdown(false)
    , m_rawIndexer(opt.m_rawIndexer)
    , m_storeTesterName(STORE_PATH_TESTER_TABLE)
    , m_storeRouterName(STORE_PATH_ROUTER_TABLE)
{
    opt.validate();

    m_envBuilder = std::make_shared<EnvironmentBuilder>(opt.m_builder, opt.m_controllerMaker);
    m_testTimeout = opt.m_testTimeout;
    m_wStore = opt.m_wStore;

    std::weak_ptr<decltype(m_eventQueue)::element_type> wEventQueue = m_eventQueue;
    FASTMETRICS_PULL(size_t,
                     fastmetrics::names::ROUTER_QUEUE_SIZE,
                     [wEventQueue]()
                     {
                         auto eventQueue = wEventQueue.lock();
                         return eventQueue ? eventQueue->size() : 0;
                     });

    FASTMETRICS_PULL(double,
                     fastmetrics::names::ROUTER_QUEUE_USAGE_PERCENT,
                     [wEventQueue]()
                     {
                         auto eventQueue = wEventQueue.lock();
                         if (!eventQueue)
                             return 0.0;
                         auto size = eventQueue->size();
                         auto freeSlots = eventQueue->aproxFreeSlots();
                         auto total = size + freeSlots;
                         return total > 0 ? (static_cast<double>(size) * 100.0 / total) : 0.0;
                     });

    FASTMETRICS_PULL(size_t,
                     fastmetrics::names::ROUTER_QUEUE_BYTES_USED,
                     [wEventQueue]()
                     {
                         auto eventQueue = wEventQueue.lock();
                         return eventQueue ? eventQueue->bytesUsed() : 0;
                     });

    FASTMETRICS_PULL(double,
                     fastmetrics::names::ROUTER_QUEUE_BYTES_USAGE_PERCENT,
                     [wEventQueue]()
                     {
                         auto eventQueue = wEventQueue.lock();
                         if (!eventQueue)
                             return 0.0;
                         const auto maxBytes = eventQueue->maxBytes();
                         if (maxBytes == 0)
                             return 0.0;
                         return static_cast<double>(eventQueue->bytesUsed()) * 100.0 / static_cast<double>(maxBytes);
                     });

    // Total events dropped at input (never resets, unlike contention window counter)
    m_droppedInputCounter = fastmetrics::manager().getOrCreateCounter(fastmetrics::names::ROUTER_EVENTS_DROPPED);

    // EPS sliding-window rates (1m, 5m, 30m) derived from the processed counter
    m_epsRate = std::make_shared<fastmetrics::SlidingWindowRate>();

    FASTMETRICS_PULL(double,
                     fastmetrics::names::ROUTER_EPS_1M,
                     [epsRate = m_epsRate]() { return epsRate->getRate(std::chrono::seconds(60)); });

    FASTMETRICS_PULL(double,
                     fastmetrics::names::ROUTER_EPS_5M,
                     [epsRate = m_epsRate]() { return epsRate->getRate(std::chrono::seconds(300)); });

    FASTMETRICS_PULL(double,
                     fastmetrics::names::ROUTER_EPS_30M,
                     [epsRate = m_epsRate]() { return epsRate->getRate(std::chrono::seconds(1800)); });

    // Get the initial states from the store
    auto store = m_wStore.lock();
    if (!store)
    {
        throw std::runtime_error {"Store is unavailable for loading the initial states"};
    }

    auto routerEntries = getEntriesFromStore(store, m_storeRouterName);
    auto testerEntries = getEntriesFromStore(store, m_storeTesterName);

    std::size_t numThreads = opt.m_numThreads;
    if (numThreads == 0)
    {
        numThreads = cpp_get_nproc();
        LOG_DEBUG("[Orchestrator] No thread count provided. Using {} worker threads based on system hardware.",
                  numThreads);
    }

    m_targetWorkerCount = numThreads;
    m_workerFactory = [this]()
    {
        return std::make_shared<RouterWorker>(m_envBuilder, m_eventQueue, m_rawIndexer, m_epsRate);
    };

    {
        auto r = std::make_shared<router::RouterWorker>(m_envBuilder, m_eventQueue, m_rawIndexer, m_epsRate);
        if (auto err = initRouterWorker(r, routerEntries))
        {
            LOG_ERROR("[Orchestrator::Router] Cannot load initial states from store for primary worker: {}",
                      err->message);
        }
        m_routerWorkers.emplace_back(std::move(r));
    }
    LOG_DEBUG(
        "[Orchestrator::Router] Primary worker initialized. Target pool size: {} (expansion requires explicit call to "
        "expandWorkerPool).",
        m_targetWorkerCount);

    {
        auto t = std::make_shared<router::TesterWorker>(m_envBuilder, m_testQueue);
        if (auto err = initTesterWorker(t, testerEntries))
        {
            LOG_ERROR("[Orchestrator::Tester] Cannot load initial states from store: {}", err->message);
        }
        m_testerWorker = std::move(t);
    }
}

void Orchestrator::start()
{
    std::shared_lock lock {m_syncMutex};

    for (const auto& routerWorker : m_routerWorkers)
    {
        routerWorker->start();
    }

    m_testerWorker->start();
}

void Orchestrator::stop()
{
    std::shared_lock lock {m_syncMutex};
    dumpTestersInternal();
    for (const auto& routerWorker : m_routerWorkers)
    {
        routerWorker->stop();
    }

    m_testerWorker->stop();
}

void Orchestrator::requestShutdown()
{
    LOG_INFO("[Orchestrator] Shutdown requested, stopping workers...");
    m_isShutdown.store(true, std::memory_order_release);
    this->stop();
    std::unique_lock lock {m_syncMutex};
    m_routerWorkers.clear();
    m_testerWorker.reset();
    m_envBuilder.reset();
    m_eventQueue.reset();
    m_testQueue.reset();
    m_wStore.reset();
    m_workerFactory = nullptr;
}

/**************************************************************************
 * Dynamic pool expansion
 *************************************************************************/
void Orchestrator::expandWorkerPool()
{
    {
        std::unique_lock lock {m_syncMutex};
        if (m_isShutdown.load(std::memory_order_acquire))
            return;
        if (m_routerWorkers.empty())
        {
            LOG_WARNING("[Orchestrator] Cannot expand worker pool: no primary worker available.");
            return;
        }
    }

    // The write lock is held for the full snapshot → build → publish cycle of each worker.
    // This serializes expansion against all route mutations (postEntry, deleteEntry, …),
    // which is the correct trade-off given that expansion happens once at startup.
    // TODO: if contention during expansion becomes measurable, revisit using a generation
    // counter (snapshot generation, build outside the lock, verify generation before publish)
    // to allow route mutations to proceed concurrently with the (expensive) build step.
    while (true)
    {
        if (m_isShutdown.load(std::memory_order_acquire))
        {
            return;
        }
        std::unique_lock lock {m_syncMutex};

        if (m_routerWorkers.size() >= m_targetWorkerCount)
        {
            return;
        }

        auto entrySnapshot = m_routerWorkers.front()->get()->getEntries();
        std::vector<EntryConverter> converters;
        converters.reserve(entrySnapshot.size());
        for (const auto& entry : entrySnapshot) converters.emplace_back(entry);

        auto newWorker = m_workerFactory();
        if (auto err = initRouterWorker(newWorker, converters))
        {
            LOG_ERROR("[Orchestrator] Worker expansion failed: {}", err->message);
            return;
        }

        if (m_isShutdown.load(std::memory_order_acquire))
        {
            return;
        }

        try
        {
            newWorker->start();
        }
        catch (const std::exception& e)
        {
            LOG_ERROR("[Orchestrator] Worker start failed during expansion: {}", e.what());
            return;
        }
        catch (...)
        {
            LOG_ERROR("[Orchestrator] Worker start failed during expansion with unknown exception.");
            return;
        }

        m_routerWorkers.emplace_back(std::move(newWorker));
    }
}

/**************************************************************************
 * IRouterAPI
 *************************************************************************/
base::OptError Orchestrator::postEntry(const prod::EntryPost& entry)
{
    if (auto err = entry.validate())
    {
        return err;
    }

    std::unique_lock lock {m_syncMutex};
    // Checked under the lock: a mutation admitted here keeps its workers and the store until it has persisted, and
    // one that arrives later must not report a change that no worker or store received.
    if (m_isShutdown.load(std::memory_order_acquire))
    {
        return base::Error {"Orchestrator has been shutdown"};
    }

    auto error = forEachRouterWorker([&entry](const auto& worker)
                                     { return worker->get()->addEntry(entry, /*ignoreFail=*/false); });

    if (error)
    {
        return error;
    }

    error = forEachRouterWorker([&entry](const auto& worker) { return worker->get()->enableEntry(entry.name()); });
    if (error)
    {
        return error;
    }
    dumpRoutersInternal();
    return std::nullopt;
}

base::OptError Orchestrator::hotSwapNamespace(const std::string& name, const cm::store::NamespaceId& newNamespace)
{
    if (name.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    // Check if the entry exists in any worker
    {
        std::shared_lock lock {m_syncMutex};
        if (m_isShutdown.load(std::memory_order_acquire) || m_routerWorkers.empty())
        {
            return base::Error {"Router is not available"};
        }

        auto resp = m_routerWorkers.front()->get()->getEntry(name);
        if (base::isError(resp))
        {
            return base::getError(resp);
        }
    }

    // Hot swap the namespace in all router workers
    // Each router will:
    // 1. Read entry info with shared lock
    // 2. Create new environment WITHOUT lock
    // 3. Swap atomically with unique lock (swap environment and enable it for each worker independently)
    std::unique_lock lock {m_syncMutex};
    // The shutdown may have started, or emptied the pool, since the entry was looked up
    if (m_isShutdown.load(std::memory_order_acquire))
    {
        return base::Error {"Orchestrator has been shutdown"};
    }

    auto error = forEachRouterWorker(
        [&](const std::shared_ptr<IWorker<IRouter>>& worker)
        {
            // Check shutdown before each worker's hot swap (environment build is expensive)
            if (m_isShutdown.load(std::memory_order_acquire))
            {
                return base::OptError {base::Error {"Hot swap aborted: orchestrator shutting down"}};
            }
            return worker->get()->hotSwapNamespace(name, newNamespace);
        });

    if (error)
    {
        return error;
    }

    // Save the updated configuration (lock already held, use Internal version)
    dumpRoutersInternal();

    LOG_INFO("[Orchestrator] Hot swapped namespace for entry '{}' to '{}'", name, newNamespace.toStr());
    return std::nullopt;
}

bool Orchestrator::existsEntry(const std::string& name) const
{
    if (name.empty())
    {
        return false;
    }

    std::shared_lock lock {m_syncMutex};

    if (m_isShutdown.load(std::memory_order_acquire))
    {
        return false;
    }

    if (m_routerWorkers.empty())
    {
        return false;
    }

    auto e = m_routerWorkers.front()->get()->getEntry(name);
    return !base::isError(e);
}

base::OptError Orchestrator::deleteEntry(const std::string& name)
{
    if (name.empty())
    {
        return base::Error {"Name cannot be empty"};
    }
    std::unique_lock lock {m_syncMutex};
    if (m_isShutdown.load(std::memory_order_acquire))
    {
        return base::Error {"Orchestrator has been shutdown"};
    }

    auto error = forEachRouterWorker([&name](const auto& worker) { return worker->get()->removeEntry(name); });
    if (error)
    {
        return error;
    }
    dumpRoutersInternal();
    return std::nullopt;
}

base::RespOrError<prod::Entry> Orchestrator::getEntry(const std::string& name) const
{
    if (name.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    std::shared_lock lock {m_syncMutex};

    if (m_isShutdown.load(std::memory_order_acquire))
    {
        return base::Error {"Orchestrator has been shutdown"};
    }

    if (m_routerWorkers.empty())
    {
        return base::Error {"Orchestrator has been cleaned up, no workers available"};
    }
    return m_routerWorkers.front()->get()->getEntry(name);
}

base::OptError Orchestrator::reloadEntry(const std::string& name)
{
    if (name.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    std::unique_lock lock {m_syncMutex};
    if (m_isShutdown.load(std::memory_order_acquire))
    {
        return base::Error {"Orchestrator has been shutdown"};
    }

    auto err = forEachRouterWorker([&name](const auto& worker) { return worker->get()->rebuildEntry(name); });
    if (err)
    {
        return err;
    }

    return forEachRouterWorker([&name](const auto& worker) { return worker->get()->enableEntry(name); });
}

base::OptError Orchestrator::changeEntryPriority(const std::string& name, size_t priority)
{
    if (name.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    std::unique_lock lock {m_syncMutex};
    if (m_isShutdown.load(std::memory_order_acquire))
    {
        return base::Error {"Orchestrator has been shutdown"};
    }

    auto error = forEachRouterWorker([&name, priority](const auto& worker)
                                     { return worker->get()->changePriority(name, priority); });
    if (error)
    {
        return error;
    }
    dumpRoutersInternal();
    return std::nullopt;
}

std::list<prod::Entry> Orchestrator::getEntries() const
{
    std::shared_lock lock {m_syncMutex};

    if (m_isShutdown.load(std::memory_order_acquire))
    {
        return {};
    }

    if (m_routerWorkers.empty())
    {
        return {};
    }
    return m_routerWorkers.front()->get()->getEntries();
}

/**************************************************************************
 * ITesterAPI
 *************************************************************************/
base::OptError Orchestrator::postTestEntry(const test::EntryPost& entry)
{

    if (auto err = entry.validate())
    {
        return err;
    }

    std::unique_lock lock {m_syncMutex};
    auto error =
        forTesterWorker([&entry](const auto& worker) { return worker->get()->addEntry(entry, /*ignoreFail=*/false); });
    if (error)
    {
        return error;
    }

    error = forTesterWorker([&entry](const auto& worker) { return worker->get()->enableEntry(entry.name()); });
    if (error)
    {
        return error;
    }
    dumpTestersInternal();
    return std::nullopt;
}

base::OptError Orchestrator::deleteTestEntry(const std::string& name)
{
    std::unique_lock lock {m_syncMutex};

    if (name.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    auto error = forTesterWorker([&name](const auto& worker) { return worker->get()->removeEntry(name); });
    if (error)
    {
        return error;
    }
    dumpTestersInternal();
    return std::nullopt;
}

base::RespOrError<test::Entry> Orchestrator::getTestEntry(const std::string& name) const
{
    if (name.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    std::shared_lock lock {m_syncMutex};
    return m_testerWorker->get()->getEntry(name);
}

base::OptError Orchestrator::reloadTestEntry(const std::string& name)
{
    if (name.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    std::unique_lock lock {m_syncMutex};
    auto error = forTesterWorker([&name](const auto& worker) { return worker->get()->rebuildEntry(name); });
    if (error)
    {
        return error;
    }
    return forTesterWorker([&name](const auto& worker) { return worker->get()->enableEntry(name); });
}

base::OptError Orchestrator::renameTestEntry(const std::string& from, const std::string& to)
{
    if (from.empty() || to.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    // Only the new name is checked: the session being renamed may carry a name given before the rule existed
    if (auto invalid = validateEntryName(to))
    {
        return invalid;
    }

    std::unique_lock lock {m_syncMutex};

    auto error = forTesterWorker([&](const auto& worker) { return worker->get()->renameEntry(from, to); });

    if (error)
    {
        return error;
    }

    dumpTestersInternal();
    return std::nullopt;
}

base::RespOrError<std::optional<test::Entry>> Orchestrator::replaceTestEntry(const std::string& from,
                                                                             const std::string& to)
{
    if (from.empty() || to.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    if (from == to)
    {
        return base::Error {"Names must differ"};
    }

    // Only the name the session ends up with is checked
    if (auto invalid = validateEntryName(to))
    {
        return *invalid;
    }

    std::unique_lock lock {m_syncMutex};

    if (!m_testerWorker)
    {
        return base::Error {"Tester worker is not available"};
    }

    auto replaced = m_testerWorker->get()->replaceEntry(from, to);
    if (base::isError(replaced))
    {
        return base::getError(replaced);
    }

    dumpTestersInternal();
    return replaced;
}

base::RespOrError<std::optional<test::Entry>> Orchestrator::extractTestEntry(const std::string& name)
{
    if (name.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    std::unique_lock lock {m_syncMutex};

    if (!m_testerWorker)
    {
        return base::Error {"Tester worker is not available"};
    }
    auto tester = m_testerWorker->get();

    auto entry = tester->getEntry(name);
    if (base::isError(entry))
    {
        return std::optional<test::Entry> {};
    }

    if (auto error = tester->removeEntry(name); error)
    {
        return *error;
    }

    dumpTestersInternal();
    return std::optional<test::Entry> {base::getResponse(entry)};
}

std::list<test::Entry> Orchestrator::getTestEntries() const
{
    std::shared_lock lock {m_syncMutex};
    return m_testerWorker->get()->getEntries();
}

std::future<base::RespOrError<test::Output>> Orchestrator::ingestTest(base::Event&& event, const test::Options& opt)
{
    if (auto error = opt.validate(); error)
    {
        return std::async(std::launch::deferred,
                          [err = std::move(error)]() -> base::RespOrError<test::Output> { return *err; });
    }

    auto promisePtr = std::make_shared<std::promise<base::RespOrError<test::Output>>>();
    auto future = promisePtr->get_future();

    auto callback = [promisePtr](base::RespOrError<test::Output>&& output)
    {
        promisePtr->set_value(std::move(output));
    };
    auto tuple = std::make_shared<test::TestingTuple>(std::move(event), opt, std::move(callback));

    if (!m_testQueue->tryPush(tuple))
    {
        return std::async(std::launch::deferred,
                          []() -> base::RespOrError<test::Output> { return base::Error {"Test queue is full"}; });
    }

    if (m_eventQueue->empty())
    {
        m_eventQueue->push(IngestEvent {});
    }

    {
        std::shared_lock lock {m_syncMutex};
        m_testerWorker->get()->updateLastUsed(opt.environmentName());
    }
    return future;
}

base::OptError Orchestrator::ingestTest(base::Event&& event,
                                        const test::Options& opt,
                                        std::function<void(base::RespOrError<test::Output>&&)> callbackFn)
{
    if (event == nullptr)
    {
        return base::Error {"Event cannot be empty"};
    }

    if (auto error = opt.validate(); error)
    {
        return error;
    }

    auto tuple = std::make_shared<test::TestingTuple>(std::move(event), opt, std::move(callbackFn));
    if (!m_testQueue->tryPush(tuple))
    {
        return base::Error {"Test queue is full"};
    }
    if (m_eventQueue->empty())
    {
        m_eventQueue->push(IngestEvent {});
    }

    {
        std::shared_lock lock {m_syncMutex};
        m_testerWorker->get()->updateLastUsed(opt.environmentName());
    }

    return std::nullopt;
}

base::RespOrError<std::unordered_set<std::string>> Orchestrator::getAssets(const std::string& name) const
{
    if (name.empty())
    {
        return base::Error {"Name cannot be empty"};
    }

    std::shared_lock lock {m_syncMutex};
    return m_testerWorker->get()->getAssets(name);
}

} // namespace router
