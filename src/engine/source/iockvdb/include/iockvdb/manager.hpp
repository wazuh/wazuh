// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef IOCKVDB_MANAGER_HPP
#define IOCKVDB_MANAGER_HPP

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include <rocksdb/cache.h>
#include <rocksdb/db.h>

#include <iockvdb/iManager.hpp>
#include <iockvdb/types.hpp>

namespace store
{
class IStore;
}

namespace ioc::kvdb
{
class DbHandle;
class DbInstance;

/**
 * KVDB Manager - Lifecycle and Hot-Swap Coordinator
 *
 * Concurrency Design:
 * 1. Registry access: shared_mutex (concurrent reads, exclusive writes)
 * 2. Structural ops per-DB: DbHandle::structuralMutex (swap, delete, add)
 * 3. Reads: lock-free via atomic shared_ptr in DbHandle
 * 4. Safe delete: two-phase with retired queue + opportunistic cleanup
 *
 * Key Guarantees:
 * - Readers never block on swap/delete
 * - No UAF: shared_ptr lifecycle management
 * - Swap is O(1) atomic exchange
 * - Delete only occurs when safe (no active readers)
 * - Cleanup happens opportunistically during structural operations
 */
class KVDBManager final : public IKVDBManager
{
public:
    /**
     * @brief Build the manager over rootDir and reopen the stores persisted in storePtr.
     *
     * @param rootDir Directory holding one subdirectory per store.
     * @param storePtr Store that persists the registry state; must not be null.
     * @param blockCacheBytes Capacity of the single LRU block cache shared by every store this manager opens.
     *        0 disables block caching for all of them.
     * @throw std::runtime_error if storePtr is null, rootDir cannot be created or the persisted state is corrupted.
     */
    KVDBManager(std::filesystem::path rootDir,
                std::shared_ptr<store::IStore> storePtr,
                std::size_t blockCacheBytes = kDefaultBlockCacheBytes);
    ~KVDBManager() = default;

    void add(std::string_view dbName) override;

    bool exists(std::string_view dbName) const noexcept override;

    bool isRegistered(std::string_view dbName) const noexcept override;

    bool isEmpty(std::string_view dbName) const override;

    void put(std::string_view dbName, std::string_view key, std::string_view value) override;

    void hotSwap(std::string_view sourceDb, std::string_view targetDb) override;

    std::optional<json::Json> get(std::string_view dbName, std::string_view key) const override;

    std::optional<json::Json> getForLoad(std::string_view dbName, std::string_view key) const override;

    std::vector<std::optional<json::Json>> multiGet(std::string_view dbName,
                                                    const std::vector<std::string_view>& keys) const override;

    void remove(std::string_view dbName) override;

    // === Diagnostics (not part of IKVDBManager) ===

    /**
     * @brief Block cache shared by every store of this manager.
     * @return The shared cache, or nullptr when the manager was built with a capacity of 0.
     */
    std::shared_ptr<rocksdb::Cache> blockCache() const noexcept { return m_blockCache; }

    /**
     * @brief Block cache the live instance of a store was opened with.
     * @return The cache in the instance's table options, or nullptr if it has none.
     * @throw std::runtime_error if the store does not exist or has no instance.
     */
    std::shared_ptr<rocksdb::Cache> blockCacheOf(std::string_view dbName) const;

    /**
     * @brief Block cache capacity RocksDB reports for the live instance of a store.
     * @return The rocksdb.block-cache-capacity property, or std::nullopt if RocksDB does not report one
     *         (block caching disabled).
     * @throw std::runtime_error if the store does not exist or has no instance.
     */
    std::optional<std::uint64_t> blockCacheCapacityOf(std::string_view dbName) const;

private:
    /**
     * @brief Read one key of a store through its handle, with the error messages of get().
     * @param read Reads the key from the handle (get or getForLoad).
     * @throw std::runtime_error if the store does not exist, has no instance or the read fails.
     */
    template<typename ReadFn>
    std::optional<json::Json> readKey(std::string_view dbName, ReadFn&& read) const;

    /**
     * @brief Live instance of a store.
     * @throw std::runtime_error if the store does not exist or has no instance.
     */
    std::shared_ptr<DbInstance> liveInstance(std::string_view dbName) const;

    /**
     * @brief Generate next version path for DB instance.
     */
    std::filesystem::path makeNextInstancePath(std::string_view dbName);

    /**
     * @brief Load persisted state from store.
     * @throw std::runtime_error if state exists but is corrupted.
     */
    void loadStateFromStore();

    /**
     * @brief Save current state to store.
     * @throw std::runtime_error if save operation fails.
     */
    void saveStateToStore();

    // === Retired Queue (opportunistic cleanup, no GC thread) ===

    struct RetiredInstance
    {
        std::shared_ptr<const DbInstance> instance;
        std::filesystem::path path; // For disk cleanup
    };

    /**
     * @brief Enqueue retired instance for safe deletion.
     * @note Thread-safe with m_retiredMutex.
     */
    void enqueueRetired(std::shared_ptr<const DbInstance> instance, std::filesystem::path path);

    /**
     * @brief Attempt to clean retired instances with no remaining readers.
     * Called opportunistically during structural operations.
     * @return Number of instances cleaned.
     * @note Thread-safe with m_retiredMutex.
     */
    size_t tryCleanRetired();

    // === Data Members ===

    std::filesystem::path m_root;
    std::shared_ptr<store::IStore> m_store;

    // One LRU cache for the data blocks of every store this manager opens (nullptr = no block cache).
    // Declared before the registry and the retired queue so it outlives every DbInstance they own,
    // although the instances' options also hold a reference to it.
    std::shared_ptr<rocksdb::Cache> m_blockCache;

    // Registry: name → DbHandle
    mutable std::shared_mutex m_registryMutex; // Allows concurrent readers
    std::unordered_map<std::string, std::shared_ptr<DbHandle>> m_handles;

    // Retired queue: instances waiting for safe deletion
    // Cleaned opportunistically during structural operations
    std::mutex m_retiredMutex;
    std::deque<RetiredInstance> m_retiredQueue;
};

} // namespace ioc::kvdb

#endif // IOCKVDB_MANAGER_HPP
