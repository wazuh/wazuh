// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef IOCSYNC_IOCSYNC_HPP
#define IOCSYNC_IOCSYNC_HPP

#include <atomic>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include <base/statusSnapshot.hpp>
#include <iockvdb/iManager.hpp>
#include <store/istore.hpp>
#include <wiconnector/iwindexerconnector.hpp>

#include <iocsync/iiocsync.hpp>

namespace ioc::sync
{

// Forward declarations, state of synchronized IOC database
class SyncedIOCDatabase;

class IocSync : public IIocSync
{

private:
    std::weak_ptr<wiconnector::IWIndexerConnector> m_indexerPtr; ///< Indexer connector resource
    std::weak_ptr<ioc::kvdb::IKVDBManager> m_kvdbiocManagerPtr;  ///< KVDB IOC manager
    std::weak_ptr<::store::IStore> m_store;                      ///< Internal config store

    std::size_t m_attempts;         ///< Number of attempts to connect or retry operations before failing
    std::size_t m_waitSeconds;      ///< Seconds to wait between attempts
    std::size_t m_iocSyncBatchSize; ///< Number of documents to retrieve per batch from indexer during sync

    mutable std::shared_mutex m_mutex; ///< Mutex to protect access to m_databasesState and sync operations
    std::vector<SyncedIOCDatabase> m_databasesState; ///< State of the IOC databases being synchronized

    std::atomic<bool> m_shutdownRequested {false}; ///< Flag to signal graceful shutdown of sync operations

    /// Lock-free status snapshot of all IOC types. Read via load() (wait-free). Rebuilt and published
    /// via store() by updateIocStatusSnapshot() on the single sync thread.
    base::StatusSnapshot<IocTypeStatus> m_iocStatus;

    /// Rebuild the IOC status from m_databasesState and publish it atomically (lock-free reads).
    void updateIocStatusSnapshot();

    /// Report a sync cycle that could not complete: types without a usable version yet (empty hash)
    /// or that were mid-sync (UPDATING) are marked FAILED. Types with an existing version keep it
    /// (READY, old data still usable). Publishes the snapshot.
    void reportSyncFailure();

    /**
     * @brief Check if IOC data index exists in wazuh-indexer
     *
     * @return true if the IOC index exists, false otherwise
     * @throws std::runtime_error on errors.
     */
    bool existIocDataInRemote();

    /**
     * @brief Get remote per-type hashes from special IOC hashes document.
     *
     * @return Optional Map(type -> hash). Returns std::nullopt if the IOC consumer is not ready.
     * @throws std::runtime_error on errors.
     */
    std::optional<std::unordered_map<std::string, std::string>> getRemoteHashesFromRemote();

    /**
     * @brief Download IOCs from indexer and populate a KVDB database
     *
     * This method delegates IOC retrieval to the indexer connector for the
     * requested type and stores each key/value IOC entry in KVDB.
     *
     * @param iocType IOC type to filter (e.g., connection, url_domain, url_full, hash_md5, hash_sha1, hash_sha256)
     * @param dbName Database name in kvdbioc to populate
     * @return true if the download succeeded, false if the IOC consumer is not ready (data is being updated)
     * @throws std::runtime_error on errors.
     */
    bool downloadAndPopulateDB(std::string_view iocType, const std::string& dbName);

    /// Outcome of synchronizing one IOC type.
    enum class TypeSyncResult
    {
        UPDATED,   ///< A new version was downloaded and swapped in
        UNCHANGED, ///< The local version already matches the remote hash
        SKIPPED,   ///< Nothing to sync now (no remote hash for the type, or the consumer turned not ready)
        FAILED     ///< The sync errored (download, target creation or hot-swap failure)
    };

    /**
     * @brief Synchronize a single IOC type
     *
     * @param dbState State of the IOC database to synchronize
     * @param remoteTypeHashes Map of remote type hashes
     * @param kvdbiocPtr KVDB IOC manager shared pointer
     * @return TypeSyncResult UPDATED when the state changed, UNCHANGED, SKIPPED or FAILED otherwise
     */
    TypeSyncResult syncIOCType(SyncedIOCDatabase& dbState,
                               const std::unordered_map<std::string, std::string>& remoteTypeHashes,
                               const std::shared_ptr<ioc::kvdb::IKVDBManager>& kvdbiocPtr);

    /**
     * @brief Count a sync attempt of one IOC type that left it without fresh data.
     *
     * Does nothing while a shutdown is requested. When the count reaches the escalation threshold it logs the ERROR
     * that names what IOC detection for the type uses meanwhile; the caller logs its usual WARNING otherwise
     * (logTypeFailure() does both for an error of the type).
     *
     * @param dbState State of the IOC type that failed
     * @param kvdbiocPtr KVDB IOC manager, to tell whether a previous version is still served
     * @param error Short reason of the failure, quoted in the ERROR
     * @return true if the ERROR was logged (the caller skips its WARNING)
     */
    bool countTypeFailure(SyncedIOCDatabase& dbState,
                          const std::shared_ptr<ioc::kvdb::IKVDBManager>& kvdbiocPtr,
                          std::string_view error);

    /**
     * @brief Log a sync attempt of one IOC type that ended in an error, and count it.
     *
     * After a shutdown request the error is treated as an interruption, whichever step it comes from: it logs the
     * abort at INFO and counts nothing. Otherwise it counts the failure and logs the escalation ERROR at the
     * threshold, or @p failure as a WARNING.
     *
     * @param dbState State of the IOC type that failed
     * @param kvdbiocPtr KVDB IOC manager, to tell whether a previous version is still served
     * @param failure What failed, as the WARNING reads up to the type name ("Failed to download IOCs for type")
     * @param error Short reason of the failure
     */
    void logTypeFailure(SyncedIOCDatabase& dbState,
                        const std::shared_ptr<ioc::kvdb::IKVDBManager>& kvdbiocPtr,
                        std::string_view failure,
                        std::string_view error);

    /**
     * @brief Count a sync cycle that failed before reaching any IOC type, for every type.
     *
     * Logs one ERROR naming the types whose count reaches the escalation threshold, if any.
     *
     * @param error Short reason of the failure, quoted in the ERROR
     */
    void countCycleFailure(std::string_view error);

    void addIOCTypeToSync(std::string_view iocType);      ///< Add an IOC type to the sync list
    void removeIOCTypeFromSync(std::string_view iocType); ///< Remove an IOC type from the sync list

    void loadStateFromStore(); ///< Load sync state from the internal store
    void saveStateToStore();   ///< Save sync state to the internal store

public:
    IocSync() = delete;

    /**
     * @brief Construct a new Ioc Sync object
     *
     * @param indexerPtr Pointer to the indexer connector resource, used to retrieve IOC data and hashes from the remote
     * indexer
     * @param kvdbiocManagerPtr Pointer to the KVDB IOC manager, used to create and manage IOC databases
     * @param storePtr Pointer to the internal config store
     * @param maxRetries Maximum number of attempts to connect or retry operations before failing
     * @param retryIntervalSeconds Seconds to wait between attempts
     * @param iocSyncBatchSize Number of documents to retrieve per batch from indexer during sync
     */
    IocSync(const std::shared_ptr<wiconnector::IWIndexerConnector>& indexerPtr,
            const std::shared_ptr<ioc::kvdb::IKVDBManager>& kvdbiocManagerPtr,
            const std::shared_ptr<::store::IStore>& storePtr,
            const size_t maxRetries,
            const size_t retryIntervalSeconds,
            const size_t iocSyncBatchSize);
    ~IocSync() override;

    /**
     * @copydoc IIocSync::synchronize
     */
    void synchronize() override;

    /**
     * @copydoc IIocSync::requestShutdown
     */
    void requestShutdown() override;

    /**
     * @copydoc IIocSync::getIocStatus
     */
    std::vector<IocTypeStatus> getIocStatus() const override;

    /**
     * @brief Number of consecutive sync cycles that left an IOC type without fresh data.
     *
     * In memory only: it starts at 0 with the process and is not part of the status snapshot. It takes the
     * sync lock, so it must not be called from the sync thread.
     *
     * @param type IOC type (e.g., url_domain)
     * @return The count, or 0 if the type is not synchronized
     */
    std::size_t consecutiveFailures(std::string_view type) const;
};

} // namespace ioc::sync

#endif // IOCSYNC_IOCSYNC_HPP
