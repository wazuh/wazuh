// SPDX-License-Identifier: AGPL-3.0-or-later
#include <algorithm>
#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

#include <fmt/format.h>
#include <rocksdb/cache.h>
#include <rocksdb/convenience.h>
#include <rocksdb/db.h>
#include <rocksdb/filter_policy.h>
#include <rocksdb/options.h>
#include <rocksdb/table.h>
#include <rocksdb/table_properties.h>

#include <base/error.hpp>
#include <base/json.hpp>
#include <base/logging.hpp>
#include <base/name.hpp>
#include <base/utils/generator.hpp>
#include <store/istore.hpp>

#include <iockvdb/dbHandle.hpp>
#include <iockvdb/dbInstance.hpp>
#include <iockvdb/manager.hpp>

namespace
{

const base::Name KVDB_STORE_NAME {"kvdb-ioc/status/0"};   ///< Store document name for KVDB state
constexpr std::string_view LOG_MODULE_NAME = "IOC::KVDB"; ///< Log module name for KVDBManager

/**
 * @brief Size the preallocated files RocksDB creates per store and give its tables a bloom filter.
 *
 * Both defaults are charged per store regardless of how much data it holds: the WAL is
 * preallocated at 1.1 * write_buffer_size (DBImpl::GetWalPreallocateBlockSize), so the 64 MiB
 * default reserves ~70 MB, and the manifest reserves a further 4 MiB to hold a few dozen bytes.
 * IOC stores range from ~3 MB to ~95 MB and are bulk-loaded then served read-only.
 *
 * Enrichment reads are whole-key Get/MultiGet lookups and most of them miss, so every table gets a
 * whole-key bloom filter at 10 bits per key (~1% false positives, ~1.25 bytes per key held with the
 * open table): a miss is answered by the filter instead of reading a data block. Only tables written
 * with these options carry a filter; tables already on disk get one from addBloomFilterToExistingTables().
 *
 * Every store of a manager reads its data blocks through the same block cache. Left unset, RocksDB gives
 * each table factory its own 32 MiB LRU, so N stores (live ones, the temporary ones a load writes before a
 * hot swap, and the ones reopened at start-up) could pin N x 32 MiB. A null cache disables block caching
 * explicitly: an unset block_cache would make RocksDB create the per-store default again.
 */
void applyIocStoreTuning(rocksdb::Options& options, const std::shared_ptr<rocksdb::Cache>& blockCache)
{
    options.write_buffer_size = 8ULL * 1024 * 1024;
    options.manifest_preallocation_size = 64ULL * 1024;

    rocksdb::BlockBasedTableOptions table;
    table.filter_policy.reset(rocksdb::NewBloomFilterPolicy(10));
    table.block_cache = blockCache;
    if (!blockCache)
    {
        table.no_block_cache = true;
    }
    options.table_factory.reset(rocksdb::NewBlockBasedTableFactory(table));
}

/**
 * @brief Count the tables of a store that carry no filter policy.
 *
 * @return The number of unfiltered tables and the total, or nullopt if the table properties cannot be read.
 */
std::optional<std::pair<std::size_t, std::size_t>> countUnfilteredTables(rocksdb::DB& db, std::string_view name)
{
    rocksdb::TablePropertiesCollection tables;
    const auto status = db.GetPropertiesOfAllTables(&tables);
    if (!status.ok())
    {
        LOG_WARNING("[{}] DB '{}': cannot read table properties: {}", LOG_MODULE_NAME, name, status.ToString());
        return std::nullopt;
    }

    const auto unfiltered = std::count_if(
        tables.begin(), tables.end(), [](const auto& entry) { return entry.second->filter_policy_name.empty(); });
    return std::make_pair(static_cast<std::size_t>(unfiltered), tables.size());
}

/**
 * @brief Rewrite the tables of a reopened store that were written without a filter.
 *
 * Whether a table carries a filter is recorded in the table itself (its filter_policy_name property), so
 * that is what decides whether a store needs the rewrite: no separate version is kept. The filter policy
 * only reaches tables written with it, a store that is only read is never compacted by RocksDB on its own,
 * and IOC synchronization only rebuilds a store whose remote data changed, so a store written without the
 * filter would otherwise keep its unfiltered tables. A forced full compaction (kForce, so a single table
 * already at the bottommost level is rewritten too) rewrites every table with the current options.
 *
 * It runs before the instance is published, so no lookup or hot swap can race it, and once every table
 * carries a filter it only reads the table properties. If it fails the store is still served: unfiltered
 * tables answer correctly, only slower, and the rewrite is retried on the next start.
 */
void addBloomFilterToExistingTables(rocksdb::DB& db, std::string_view name)
{
    const auto before = countUnfilteredTables(db, name);
    if (!before.has_value() || before->first == 0)
    {
        return;
    }

    LOG_INFO("[{}] DB '{}': rewriting the tables to add a bloom filter, {} of {} have none",
             LOG_MODULE_NAME,
             name,
             before->first,
             before->second);

    const auto start = std::chrono::steady_clock::now();
    rocksdb::CompactRangeOptions compact;
    compact.bottommost_level_compaction = rocksdb::BottommostLevelCompaction::kForce;
    const auto status = db.CompactRange(compact, nullptr, nullptr);
    const auto elapsedMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();

    if (!status.ok())
    {
        LOG_WARNING("[{}] DB '{}': table rewrite failed after {} ms, serving the unfiltered tables: {}",
                    LOG_MODULE_NAME,
                    name,
                    elapsedMs,
                    status.ToString());
        return;
    }

    // A compaction that reports success is only trusted once the tables say so
    const auto after = countUnfilteredTables(db, name);
    if (!after.has_value() || after->first != 0)
    {
        LOG_WARNING("[{}] DB '{}': {} of {} tables still have no bloom filter after the rewrite ({} ms); it is "
                    "retried on the next start",
                    LOG_MODULE_NAME,
                    name,
                    after.has_value() ? std::to_string(after->first) : std::string {"unknown"},
                    after.has_value() ? std::to_string(after->second) : std::string {"unknown"},
                    elapsedMs);
        return;
    }

    LOG_INFO("[{}] DB '{}': tables rewritten with a bloom filter in {} ms", LOG_MODULE_NAME, name, elapsedMs);
}

/**
 * @brief Represents the persisted state of a KVDB instance
 */
class DBState
{
private:
    std::string m_name;                ///< DB name
    std::string m_currentInstancePath; ///< Path to current active instance
    std::int64_t m_created;            ///< Creation timestamp (unix time)

    static constexpr std::string_view JPATH_NAME = "/name";                   ///< JSON path for DB name
    static constexpr std::string_view JPATH_INSTANCE_PATH = "/instance_path"; ///< JSON path for instance path
    static constexpr std::string_view JPATH_CREATED = "/created";             ///< JSON path for created timestamp

public:
    DBState() = delete;
    explicit DBState(std::string_view name)
        : m_name(name)
        , m_currentInstancePath()
        , m_created(std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()))
    {
    }

    DBState(std::string_view name, std::string_view instancePath, std::int64_t created)
        : m_name(name)
        , m_currentInstancePath(instancePath)
        , m_created(created)
    {
    }

    /* Getters and Setters */
    const std::string& getName() const { return m_name; }
    const std::string& getInstancePath() const { return m_currentInstancePath; }
    std::int64_t getCreated() const { return m_created; }
    void setInstancePath(std::string_view path) { m_currentInstancePath = path; }
    void updateCreated() { m_created = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()); }
    bool hasInstance() const { return !m_currentInstancePath.empty(); }

    /**
     * @brief Serialize the DBState to a JSON object
     */
    json::Json toJson() const
    {
        json::Json j {};
        j.setString(m_name, JPATH_NAME);
        j.setString(m_currentInstancePath, JPATH_INSTANCE_PATH);
        j.setInt64(m_created, JPATH_CREATED);
        return j;
    }

    /**
     * @brief Deserialize a DBState from a JSON object
     */
    static DBState fromJson(const json::Json& j)
    {
        std::string name;
        auto ret = j.getString(name, JPATH_NAME);

        switch (ret)
        {
            case json::RetGet::NotFound: throw std::runtime_error("DBState::fromJson: Missing name field");
            case json::RetGet::WrongType: throw std::runtime_error("DBState::fromJson: name field is not a string");
            case json::RetGet::Success:
                if (name.empty())
                    throw std::runtime_error("DBState::fromJson: name field cannot be empty");
                break; // Continue processing
            default: throw std::runtime_error("DBState::fromJson: Unknown error retrieving name field");
        }

        std::string path;
        ret = j.getString(path, JPATH_INSTANCE_PATH);

        switch (ret)
        {
            case json::RetGet::NotFound: throw std::runtime_error("DBState::fromJson: Missing instance_path field");
            case json::RetGet::WrongType:
                throw std::runtime_error("DBState::fromJson: instance_path field is not a string");
            case json::RetGet::Success:
                if (path.empty())
                    throw std::runtime_error("DBState::fromJson: instance_path field cannot be empty");
                break; // Continue processing
            default: throw std::runtime_error("DBState::fromJson: Unknown error retrieving instance_path field");
        }

        auto optCreated = j.getInt64(JPATH_CREATED);
        if (!optCreated.has_value())
        {
            throw std::runtime_error("DBState::fromJson: Missing created field");
        }

        return {name, path, *optCreated};
    }
};

} // anonymous namespace

namespace ioc::kvdb
{

KVDBManager::KVDBManager(std::filesystem::path rootDir,
                         std::shared_ptr<store::IStore> storePtr,
                         std::size_t blockCacheBytes)
    : m_root(std::move(rootDir))
    , m_store(std::move(storePtr))
    , m_blockCache(blockCacheBytes == 0 ? nullptr : rocksdb::NewLRUCache(blockCacheBytes))
{
    if (!m_store)
    {
        throw std::runtime_error("KVDBManager: store pointer cannot be null");
    }

    // Logged before any early return so a first start, with no persisted state, reports it too.
    if (m_blockCache)
    {
        LOG_INFO("[{}] block cache: {} bytes shared by all IoC stores", LOG_MODULE_NAME, blockCacheBytes);
    }
    else
    {
        LOG_INFO("[{}] block cache: disabled (capacity 0)", LOG_MODULE_NAME);
    }

    // Create root directory if it doesn't exist
    std::error_code ec;
    std::filesystem::create_directories(m_root, ec);
    if (ec)
    {
        throw std::runtime_error(fmt::format("Failed to create KVDB root directory: {}", ec.message()));
    }

    if (!m_store->existsDoc(KVDB_STORE_NAME))
    {
        return;
    }

    // Load persisted state if available
    loadStateFromStore();
}

std::filesystem::path KVDBManager::makeNextInstancePath(std::string_view name)
{
    // Random hex suffix for uniqueness. A timestamp-derived hash was used previously, but
    // folding a nanosecond timestamp down to 16 bits collides under rapid add()/hotSwap()
    // cycles on the same name, since consecutive calls can land on the same low-order bits.
    return m_root / std::string(name) / base::utils::generators::randomHexString(8);
}

void KVDBManager::add(std::string_view name)
{
    const std::string key(name);

    // Check if handle already exists - add() is NOT idempotent
    {
        std::shared_lock<std::shared_mutex> lk(m_registryMutex);
        auto it = m_handles.find(key);
        if (it != m_handles.end())
        {
            throw std::runtime_error(fmt::format("KVDB '{}': already exists, cannot add again", key));
        }
    }

    // Create new handle (exclusive lock)
    std::shared_ptr<DbHandle> handle;
    {
        std::unique_lock<std::shared_mutex> lk(m_registryMutex);
        // Double-check: another thread might have created it
        auto it = m_handles.find(key);
        if (it != m_handles.end())
        {
            throw std::runtime_error(fmt::format("KVDB '{}': already exists, cannot add again", key));
        }

        handle = std::make_shared<DbHandle>(std::string(name));
        m_handles.emplace(key, handle);
    }

    // RAII guard to rollback if operation fails
    bool success = false;
    auto rollbackGuard = [&]()
    {
        if (!success)
        {
            // Remove handle from registry on failure
            std::unique_lock<std::shared_mutex> lk(m_registryMutex);
            m_handles.erase(key);
        }
    };
    std::shared_ptr<void> guard(nullptr, [&](void*) { rollbackGuard(); });

    // Lock structural operations for this DB (serializes add/swap/delete)
    std::lock_guard<std::mutex> structuralLock(handle->structuralMutex());

    // Check state - if DELETING, reject (shouldn't happen with new handle)
    auto currentState = handle->state();
    if (currentState == DbState::DELETING)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': cannot add while being deleted", key));
    }

    // Create path for new version
    const auto instancePath = makeNextInstancePath(name);

    // Create directory
    std::error_code ec;
    std::filesystem::create_directories(instancePath, ec);
    if (ec)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': failed to create directory: {}", key, ec.message()));
    }

    // Open new RocksDB in READ/WRITE mode
    rocksdb::Options options;
    options.create_if_missing = true;
    options.error_if_exists = true;

    applyIocStoreTuning(options, m_blockCache);

    rocksdb::DB* rawDb = nullptr;
    auto status = rocksdb::DB::Open(options, instancePath.string(), &rawDb);
    if (!status.ok())
    {
        throw std::runtime_error(fmt::format("KVDB '{}': failed to create RocksDB: {}", key, status.ToString()));
    }

    // Create instance and publish directly to m_current
    // DB is created in r/w mode - immediately queryable and writable
    auto newInstance = std::make_shared<DbInstance>(instancePath.string(), rawDb);
    handle->exchange(newInstance);

    // Persist state to store
    try
    {
        saveStateToStore();
    }
    catch (const std::exception& e)
    {
        LOG_WARNING("[{}] Failed to persist state after add: {}", LOG_MODULE_NAME, e.what());
    }

    // Mark as successful - prevent rollback
    success = true;

    // Opportunistic cleanup of retired instances
    tryCleanRetired();
}

std::shared_ptr<DbInstance> KVDBManager::liveInstance(std::string_view dbName) const
{
    const std::string db(dbName);

    std::shared_ptr<DbHandle> handle;
    {
        std::shared_lock<std::shared_mutex> lk(m_registryMutex);
        auto it = m_handles.find(db);
        if (it == m_handles.end())
        {
            throw std::runtime_error(fmt::format("KVDB '{}': not found", db));
        }
        handle = it->second;
    }

    auto instance = handle->load();
    if (!instance)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': has no instance", db));
    }
    return instance;
}

std::shared_ptr<rocksdb::Cache> KVDBManager::blockCacheOf(std::string_view dbName) const
{
    return liveInstance(dbName)->blockCache();
}

std::optional<std::uint64_t> KVDBManager::blockCacheCapacityOf(std::string_view dbName) const
{
    return liveInstance(dbName)->blockCacheCapacity();
}

bool KVDBManager::exists(std::string_view dbName) const noexcept
{
    std::shared_lock<std::shared_mutex> lk(m_registryMutex);
    auto it = m_handles.find(std::string(dbName));
    if (it == m_handles.end())
    {
        return false;
    }
    return it->second->hasInstance();
}

bool KVDBManager::isRegistered(std::string_view dbName) const noexcept
{
    std::shared_lock<std::shared_mutex> lk(m_registryMutex);
    return m_handles.find(std::string(dbName)) != m_handles.end();
}

bool KVDBManager::isEmpty(std::string_view dbName) const
{
    const std::string db(dbName);

    std::shared_ptr<DbHandle> handle;
    {
        std::shared_lock<std::shared_mutex> lk(m_registryMutex);
        auto it = m_handles.find(db);
        if (it == m_handles.end())
        {
            throw std::runtime_error(fmt::format("KVDB '{}': not found, call add() first", db));
        }
        handle = it->second;
    }

    // The instance is held for the whole read, so a concurrent hot-swap cannot retire it underneath.
    const auto instance = handle->load();
    if (!instance)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': no instance available", db));
    }

    try
    {
        return instance->isEmpty();
    }
    catch (const std::exception& e)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': {}", db, e.what()));
    }
}

template<typename ReadFn>
std::optional<json::Json> KVDBManager::readKey(std::string_view dbName, ReadFn&& read) const
{
    const std::string db(dbName);

    // Get handle from registry (only need shared lock)
    std::shared_ptr<DbHandle> handle;
    {
        std::shared_lock<std::shared_mutex> lk(m_registryMutex);
        auto it = m_handles.find(db);
        if (it == m_handles.end())
        {
            throw std::runtime_error(fmt::format("KVDB '{}': not found, call add() first", db));
        }
        handle = it->second;
    }
    // Registry lock released - handle kept alive via shared_ptr

    // Delegate to handle (lock-free read via atomic load)
    try
    {
        return read(*handle);
    }
    catch (const std::exception& e)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': {}", db, e.what()));
    }
}

std::optional<json::Json> KVDBManager::get(std::string_view dbName, std::string_view key) const
{
    return readKey(dbName, [key](const DbHandle& handle) { return handle.get(key); });
}

std::optional<json::Json> KVDBManager::getForLoad(std::string_view dbName, std::string_view key) const
{
    return readKey(dbName, [key](const DbHandle& handle) { return handle.getForLoad(key); });
}

std::vector<std::optional<json::Json>> KVDBManager::multiGet(std::string_view dbName,
                                                             const std::vector<std::string_view>& keys) const
{
    const std::string db(dbName);

    // Get handle from registry
    std::shared_ptr<DbHandle> handle;
    {
        std::shared_lock<std::shared_mutex> lk(m_registryMutex);
        auto it = m_handles.find(db);
        if (it == m_handles.end())
        {
            throw std::runtime_error(fmt::format("KVDB '{}': not found, call add() first", db));
        }
        handle = it->second;
    }

    // Delegate to handle (captures instance ONCE → consistent reads)
    try
    {
        return handle->multiGet(keys);
    }
    catch (const std::exception& e)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': {}", db, e.what()));
    }
}

void KVDBManager::put(std::string_view name, std::string_view key, std::string_view value)
{
    const std::string dbKey(name);

    // Get handle from registry
    std::shared_ptr<DbHandle> handle;
    {
        std::shared_lock<std::shared_mutex> lk(m_registryMutex);
        auto it = m_handles.find(dbKey);
        if (it == m_handles.end())
        {
            throw std::runtime_error(fmt::format("KVDB '{}': not found, call add() first", dbKey));
        }
        handle = it->second;
    }

    // Lock structural mutex to serialize with swap
    // Design decision: serialize puts with swap to avoid "write lost" during swap
    std::lock_guard<std::mutex> structuralLock(handle->structuralMutex());

    // Check state
    auto currentState = handle->state();
    if (currentState == DbState::DELETING)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': cannot put while being deleted", dbKey));
    }

    // Perform write
    try
    {
        handle->putValue(key, value);
    }
    catch (const std::exception& e)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': {}", dbKey, e.what()));
    }
}

void KVDBManager::hotSwap(std::string_view sourceDb, std::string_view targetDb)
{
    const std::string sourceKey(sourceDb);
    const std::string targetKey(targetDb);

    // Prevent swapping to itself
    if (sourceKey == targetKey)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': cannot hot-swap to itself", sourceKey));
    }

    // Get both handles from registry
    std::shared_ptr<DbHandle> targetHandle;
    std::shared_ptr<DbHandle> sourceHandle;
    {
        std::shared_lock<std::shared_mutex> lk(m_registryMutex);

        auto targetIt = m_handles.find(targetKey);
        if (targetIt == m_handles.end())
        {
            throw std::runtime_error(fmt::format("KVDB target '{}': not found, call add() first", targetKey));
        }
        targetHandle = targetIt->second;

        auto sourceIt = m_handles.find(sourceKey);
        if (sourceIt == m_handles.end())
        {
            throw std::runtime_error(fmt::format("KVDB source '{}': not found, call add() first", sourceKey));
        }
        sourceHandle = sourceIt->second;
    }

    // Lock BOTH structural mutexes atomically to avoid deadlock
    std::unique_lock<std::mutex> targetLock(targetHandle->structuralMutex(), std::defer_lock);
    std::unique_lock<std::mutex> sourceLock(sourceHandle->structuralMutex(), std::defer_lock);
    std::lock(targetLock, sourceLock);

    // Validate states
    if (targetHandle->state() == DbState::DELETING)
    {
        throw std::runtime_error(fmt::format("KVDB target '{}': cannot swap, database is being deleted", targetKey));
    }
    if (sourceHandle->state() == DbState::DELETING)
    {
        throw std::runtime_error(fmt::format("KVDB source '{}': cannot swap, database is being deleted", sourceKey));
    }

    // Source must have an instance
    if (!sourceHandle->hasInstance())
    {
        throw std::runtime_error(fmt::format("KVDB source '{}': no instance available for hot-swap", sourceKey));
    }

    // HOT-SWAP STRATEGY (zero-copy):
    // 1. Transfer instance ownership from source to target
    // 2. Directory stays at its original physical location (no move/copy)
    // 3. Target now owns and serves from source's directory
    // 4. Retire old target instance
    // This avoids filesystem operations and is instantaneous

    // Step 1: Atomically transfer instance from source to target
    auto sourceInstance = sourceHandle->exchange(nullptr);
    auto oldTargetInstance = targetHandle->exchange(sourceInstance);

    // Step 2: Enqueue old target instance for safe deletion
    // Capture path before moving the instance
    if (oldTargetInstance)
    {
        auto oldPath = oldTargetInstance->getPath();
        enqueueRetired(std::move(oldTargetInstance), std::move(oldPath));
        // oldTargetInstance is now null, our reference is released
        // GC will clean when all readers finish
    }

    // Remove source from registry since it no longer has an instance
    {
        std::unique_lock<std::shared_mutex> lk(m_registryMutex);
        m_handles.erase(sourceKey);
    }

    // Persist state
    try
    {
        saveStateToStore();
    }
    catch (const std::exception& e)
    {
        LOG_WARNING("[{}] Failed to persist state after hot-swap: {}", LOG_MODULE_NAME, e.what());
    }

    // Opportunistic cleanup of retired instances
    tryCleanRetired();
}

void KVDBManager::remove(std::string_view name)
{
    const std::string key(name);
    std::shared_ptr<DbHandle> handle;

    // Remove from registry (exclusive lock)
    {
        std::unique_lock<std::shared_mutex> lk(m_registryMutex);
        auto it = m_handles.find(key);
        if (it == m_handles.end())
        {
            throw std::runtime_error(fmt::format("KVDB '{}': not found", key));
        }
        handle = it->second;

        // Remove from registry immediately (new operations will fail)
        m_handles.erase(it);
    }
    // Registry lock released

    // Lock handle's structural mutex (serialize with swap/add)
    std::lock_guard<std::mutex> structuralLock(handle->structuralMutex());

    // Try to transition to DELETING state
    if (!handle->tryEnterDeleting())
    {
        throw std::runtime_error(fmt::format("KVDB '{}': already being deleted", key));
    }

    // Phase 1: Unpublish instance
    auto oldInstance = handle->exchange(nullptr);

    // Phase 2: Enqueue for safe deletion
    if (oldInstance)
    {
        enqueueRetired(oldInstance, oldInstance->getPath());
    }

    // Persist state to store
    try
    {
        saveStateToStore();
    }
    catch (const std::exception& e)
    {
        LOG_WARNING("[{}] Failed to persist state after removal: {}", LOG_MODULE_NAME, e.what());
    }

    // Opportunistic cleanup of retired instances
    tryCleanRetired();

    // Note: handle will be destroyed when this function returns (last shared_ptr)
    // Retired instances will be cleaned opportunistically in future operations
}

// === Retired Queue (Opportunistic Cleanup) ===

void KVDBManager::enqueueRetired(std::shared_ptr<const DbInstance> instance, std::filesystem::path path)
{
    // Mark this instance for deletion when destroyed
    const_cast<DbInstance*>(instance.get())->markForDeletion();

    std::lock_guard<std::mutex> lk(m_retiredMutex);
    m_retiredQueue.push_back({std::move(instance), std::move(path)});
    // Note: Will be cleaned opportunistically during next structural operation
}

size_t KVDBManager::tryCleanRetired()
{
    std::lock_guard<std::mutex> lk(m_retiredMutex);

    size_t cleaned = 0;
    auto it = m_retiredQueue.begin();

    while (it != m_retiredQueue.end())
    {
        // Check if only we hold the reference (use_count == 1)
        if (it->instance.use_count() == 1)
        {
            // Safe to delete: no readers remain
            // Destructor will close DB and delete directory
            it->instance.reset();

            // Remove from queue
            it = m_retiredQueue.erase(it);
            ++cleaned;
        }
        else
        {
            // Still in use by readers, skip for now
            ++it;
        }
    }

    return cleaned;
}

// === Persistence ===

void KVDBManager::loadStateFromStore()
{
    try
    {
        auto optDoc = m_store->readDoc(KVDB_STORE_NAME);
        if (base::isError(optDoc))
        {
            throw std::runtime_error(
                fmt::format("Failed to read KVDB state from store: {}", base::getError(optDoc).message));
        }

        const auto& j = base::getResponse(optDoc);
        auto optArray = j.getArray();
        if (!optArray.has_value())
        {
            throw std::runtime_error("Invalid KVDB state: expected JSON array");
        }

        for (const auto& jState : *optArray)
        {
            auto dbState = DBState::fromJson(jState);

            try
            {
                auto handle = std::make_shared<DbHandle>(dbState.getName());

                // Convert relative path to absolute
                auto absPath = m_root / dbState.getInstancePath();

                // Load instance if it exists on disk
                if (dbState.hasInstance() && std::filesystem::exists(absPath))
                {
                    // Open DB in READ/WRITE mode
                    rocksdb::Options loadOptions;
                    applyIocStoreTuning(loadOptions, m_blockCache);

                    rocksdb::DB* rawDb = nullptr;
                    auto status = rocksdb::DB::Open(loadOptions, absPath.string(), &rawDb);
                    if (status.ok())
                    {
                        addBloomFilterToExistingTables(*rawDb, dbState.getName());
                        auto instance = std::make_shared<DbInstance>(absPath.string(), rawDb);
                        handle->exchange(instance);
                    }
                    else
                    {
                        LOG_WARNING(
                            "[{}] Failed to open DB '{}': {}", LOG_MODULE_NAME, dbState.getName(), status.ToString());
                    }
                }

                // Add to registry
                m_handles.emplace(dbState.getName(), handle);
            }
            catch (const std::exception& e)
            {
                LOG_WARNING("[{}] Failed to restore DB '{}' from '{}': {}",
                            LOG_MODULE_NAME,
                            dbState.getName(),
                            dbState.getInstancePath(),
                            e.what());
            }
        }
    }
    catch (const std::exception& e)
    {
        LOG_WARNING("[{}] Failed to load persisted state: {}. Starting fresh", LOG_MODULE_NAME, e.what());
    }
}

void KVDBManager::saveStateToStore()
{
    json::Json j {};
    j.setArray();

    std::unordered_map<std::string, std::string> previousInstancePaths;
    try
    {
        auto optDoc = m_store->readDoc(KVDB_STORE_NAME);
        if (!base::isError(optDoc))
        {
            const auto& persisted = base::getResponse(optDoc);
            if (auto optArray = persisted.getArray(); optArray.has_value())
            {
                for (const auto& jState : *optArray)
                {
                    auto dbState = DBState::fromJson(jState);
                    if (dbState.hasInstance())
                    {
                        previousInstancePaths.emplace(dbState.getName(), dbState.getInstancePath());
                    }
                }
            }
        }
    }
    catch (const std::exception& e)
    {
        LOG_DEBUG("[{}] Could not preload previous persisted paths: {}", LOG_MODULE_NAME, e.what());
    }

    {
        std::shared_lock<std::shared_mutex> lk(m_registryMutex);
        for (const auto& [name, handle] : m_handles)
        {
            DBState dbState(name);

            if (handle->hasInstance())
            {
                auto instance = handle->load();
                if (instance)
                {
                    auto absPath = std::filesystem::path(instance->path());
                    auto relPath = std::filesystem::relative(absPath, m_root);
                    dbState.setInstancePath(relPath.string());
                }
            }
            else
            {
                auto it = previousInstancePaths.find(name);
                if (it != previousInstancePaths.end())
                {
                    dbState.setInstancePath(it->second);
                }
            }

            dbState.updateCreated();
            j.appendJson(dbState.toJson());
        }
    }

    if (auto optErr = m_store->upsertDoc(KVDB_STORE_NAME, j); base::isError(optErr))
    {
        throw std::runtime_error(fmt::format("Failed to save KVDB state to store: {}", base::getError(optErr).message));
    }
}

} // namespace ioc::kvdb
