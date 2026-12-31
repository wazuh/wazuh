// SPDX-License-Identifier: AGPL-3.0-or-later
#include <ctime>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include <fmt/format.h>

#include <base/error.hpp>
#include <base/json.hpp>
#include <base/logging.hpp>
#include <base/name.hpp>
#include <base/utils/generator.hpp>
#include <base/utils/metaHelpers.hpp>
#include <base/utils/stringUtils.hpp>
#include <base/utils/vectorHelpers.hpp>
#include <iockvdb/helpers.hpp>

#include <iocsync/iocsync.hpp>

#include "errorSummary.hpp"

namespace
{

const base::Name STORE_NAME_IOCSYNC {"iocsync/status/0"}; ///< Name of the internal store document
constexpr std::string_view COMPONENT_NAME = "IOC::Sync";  ///< Component name for logging
/// Consecutive failed cycles of an IOC type after which the failure is logged as an ERROR (once per streak).
constexpr std::size_t IOC_FAILURE_ESCALATION {3};

void ensureTargetDbExists(const std::shared_ptr<ioc::kvdb::IKVDBManager>& kvdbiocPtr, std::string_view targetDBName)
{
    // A registered name needs no add(), even without an instance: add() refuses it and hotSwap() fills it
    if (kvdbiocPtr->isRegistered(targetDBName))
    {
        return;
    }

    try
    {
        kvdbiocPtr->add(targetDBName);
        LOG_INFO("[IOC::Sync] Created target database '{}'", targetDBName);
    }
    catch (const std::exception& e)
    {
        throw std::runtime_error(fmt::format("Failed to ensure target database '{}': {}", targetDBName, e.what()));
    }
}

} // namespace

namespace ioc::sync
{

/**
 * @brief Represents an IOC database being synchronized from the indexer
 */
class SyncedIOCDatabase
{
private:
    std::string m_iocType;      ///< IOC type from document.type (e.g., connection, url_domain, url_full, hash_md5,
                                ///< hash_sha1, hash_sha256)
    std::string m_lastDataHash; ///< Last known data hash
    uint32_t m_lastSuccessfulUpdate {0};                     ///< Unix timestamp of last successful sync
    base::SyncStatus m_syncStatus {base::SyncStatus::READY}; ///< Per-type sync status
    std::size_t m_consecutiveFailures {0}; ///< Consecutive cycles without fresh data (in memory, not persisted)
    std::string m_knownEmptyHash;          ///< Hash last promoted with an empty database (in memory, not persisted)

    static constexpr std::string_view JPATH_IOC_TYPE = "/ioc_type";             ///< JSON path for IOC type
    static constexpr std::string_view JPATH_LAST_DATA_HASH = "/last_data_hash"; ///< JSON path for last data hash
    static constexpr std::string_view JPATH_LAST_SUCCESSFUL_UPDATE =
        "/last_successful_update"; ///< JSON path for last successful update timestamp

public:
    SyncedIOCDatabase() = delete;
    explicit SyncedIOCDatabase(std::string_view iocType)
        : m_iocType(iocType)
        , m_lastDataHash()
    {
    }

    SyncedIOCDatabase(std::string_view iocType, std::string_view lastDataHash)
        : m_iocType(iocType)
        , m_lastDataHash(lastDataHash)
    {
    }

    /* Getters and Setters */
    const std::string& getIocType() const { return m_iocType; }
    const std::string& getLastDataHash() const { return m_lastDataHash; }
    void setLastDataHash(std::string_view hash) { m_lastDataHash = hash; }
    void setIocType(std::string_view iocType) { m_iocType = iocType; }
    uint32_t getLastSuccessfulUpdate() const { return m_lastSuccessfulUpdate; }
    void setLastSuccessfulUpdate(uint32_t ts) { m_lastSuccessfulUpdate = ts; }
    base::SyncStatus getSyncStatus() const { return m_syncStatus; }
    void setSyncStatus(base::SyncStatus s) { m_syncStatus = s; }
    std::size_t getConsecutiveFailures() const { return m_consecutiveFailures; }
    std::size_t incrementConsecutiveFailures() { return ++m_consecutiveFailures; }
    void resetConsecutiveFailures() { m_consecutiveFailures = 0; }
    const std::string& getKnownEmptyHash() const { return m_knownEmptyHash; }
    void setKnownEmptyHash(std::string_view hash) { m_knownEmptyHash = hash; }

    /**
     * @brief Serialize the SyncedIOCDatabase to a JSON object
     *
     * @return json::Json JSON representation of the SyncedIOCDatabase
     */
    json::Json toJson() const
    {
        json::Json j {};
        j.setString(m_iocType, JPATH_IOC_TYPE);
        j.setString(m_lastDataHash, JPATH_LAST_DATA_HASH);
        j.setInt64(static_cast<int64_t>(m_lastSuccessfulUpdate), JPATH_LAST_SUCCESSFUL_UPDATE);
        return j;
    }

    /**
     * @brief Deserialize a SyncedIOCDatabase from a JSON object
     *
     * @param j JSON object to deserialize
     * @return SyncedIOCDatabase Deserialized SyncedIOCDatabase
     * @throw std::runtime_error if required fields are missing or invalid
     */
    static SyncedIOCDatabase fromJson(const json::Json& j)
    {
        std::string iocType;
        if (j.getString(iocType, JPATH_IOC_TYPE) != json::RetGet::Success || iocType.empty())
        {
            throw std::runtime_error("SyncedIOCDatabase::fromJson: Missing/empty ioc_type field");
        }

        std::string lastHash;
        if (j.getString(lastHash, JPATH_LAST_DATA_HASH) != json::RetGet::Success)
        {
            throw std::runtime_error("SyncedIOCDatabase::fromJson: Missing last_data_hash field");
        }

        SyncedIOCDatabase db {iocType, lastHash};
        // Restore the last successful update timestamp if present (absent in older state documents).
        if (const auto ts = j.getInt64(JPATH_LAST_SUCCESSFUL_UPDATE); ts.has_value())
        {
            db.setLastSuccessfulUpdate(static_cast<uint32_t>(*ts));
        }
        return db;
    }
};

IocSync::IocSync(const std::shared_ptr<wiconnector::IWIndexerConnector>& indexerPtr,
                 const std::shared_ptr<ioc::kvdb::IKVDBManager>& kvdbiocManagerPtr,
                 const std::shared_ptr<::store::IStore>& storePtr,
                 const size_t maxRetries,
                 const size_t retryIntervalSeconds,
                 const size_t iocSyncBatchSize)
    : m_indexerPtr(indexerPtr)
    , m_kvdbiocManagerPtr(kvdbiocManagerPtr)
    , m_store(storePtr)
    , m_mutex()
    , m_attempts(maxRetries)
    , m_waitSeconds(retryIntervalSeconds)
    , m_iocSyncBatchSize(iocSyncBatchSize)
{
    // Check if is the first setup
    if (storePtr->existsDoc(STORE_NAME_IOCSYNC))
    {
        loadStateFromStore();
        updateIocStatusSnapshot(); // Publish initial status
        return;
    }

    LOG_INFO("[IOC::Sync] First setup detected, initializing default IOC types to sync");

    // Add default IOC types to sync from indexer connector policy
    for (const auto& iocType : ioc::kvdb::details::getSupportedIocTypes())
    {
        addIOCTypeToSync(iocType);
    }
    saveStateToStore();
    updateIocStatusSnapshot(); // Publish initial status
}

IocSync::~IocSync() = default;

bool IocSync::existIocDataInRemote()
{
    auto indexerPtr = base::utils::lockWeakPtr(m_indexerPtr, "IndexerConnector");

    return base::utils::executeWithRetry([&indexerPtr]() { return indexerPtr->existsIocDataIndex(); },
                                         fmt::format("{}", COMPONENT_NAME),
                                         "Check if IOC data index exists in wazuh-indexer",
                                         m_attempts,
                                         m_waitSeconds,
                                         m_shutdownRequested);
}

std::optional<std::unordered_map<std::string, std::string>> IocSync::getRemoteHashesFromRemote()
{
    auto indexerPtr = base::utils::lockWeakPtr(m_indexerPtr, "Indexer Connector");

    return base::utils::executeWithRetry(
        [&indexerPtr]() { return indexerPtr->getIocTypeHashes(wiconnector::IOC_ENRICHMENT_CONSUMER_ID); },
        fmt::format("{}", COMPONENT_NAME),
        "Get IOC type hashes from wazuh-indexer",
        m_attempts,
        m_waitSeconds,
        m_shutdownRequested);
}

bool IocSync::downloadAndPopulateDB(std::string_view iocType, const std::string& dbName)
{
    auto indexerPtr = base::utils::lockWeakPtr(m_indexerPtr, "IndexerConnector");
    auto kvdbiocPtr = base::utils::lockWeakPtr(m_kvdbiocManagerPtr, "KVDBIOCManager");

    // Create the database
    kvdbiocPtr->add(dbName);

    try
    {
        std::size_t stored = 0;

        auto processedDocsOpt = indexerPtr->streamIocsByType(
            iocType,
            m_iocSyncBatchSize,
            [&stored, &kvdbiocPtr, &dbName](const std::string& key, const std::string& value)
            {
                // Normalize key to lowercase for case-insensitive matching
                const auto normalizedKey = base::utils::string::toLowerCase(key);
                json::Json valueJson {value.c_str()};
                ioc::kvdb::details::updateValueInDB(kvdbiocPtr, dbName, normalizedKey, valueJson);
                stored++;
            },
            wiconnector::IOC_ENRICHMENT_CONSUMER_ID);

        // Consumer is not ready — rollback and signal caller
        if (!processedDocsOpt.has_value())
        {
            LOG_DEBUG("[IOC::Sync] Consumer is not ready for IOC type '{}', "
                      "rolling back database '{}'",
                      iocType,
                      dbName);
            try
            {
                kvdbiocPtr->remove(dbName);
            }
            catch (const std::exception& ex)
            {
                LOG_WARNING("[IOC::Sync] Failed to rollback database '{}' after consumer "
                            "not ready: {}",
                            dbName,
                            ex.what());
            }
            return false;
        }

        LOG_DEBUG("[IOC::Sync] Downloaded {} IOCs of type '{}' "
                  "(processed {} docs)",
                  stored,
                  iocType,
                  *processedDocsOpt);

        if (stored == 0)
        {
            LOG_WARNING("[IOC::Sync] No IOCs found for type '{}'", iocType);
        }
    }
    catch (const std::exception& e)
    {
        // Rollback: remove the database
        try
        {
            kvdbiocPtr->remove(dbName);
        }
        catch (const std::exception& ex)
        {
            LOG_WARNING("[IOC::Sync] Failed to rollback database '{}' after download failure: {}", dbName, ex.what());
        }
        throw std::runtime_error(fmt::format("Failed to download IOCs to database '{}': {}", dbName, e.what()));
    }

    return true;
}

void IocSync::addIOCTypeToSync(std::string_view iocType)
{
    std::unique_lock lock(m_mutex);

    // Check if the IOC type is already in the sync list
    for (const auto& syncedDB : m_databasesState)
    {
        if (syncedDB.getIocType() == iocType)
        {
            throw std::runtime_error(fmt::format("IOC type '{}' is already in the sync list", iocType));
        }
    }

    // Add the new IOC type to the sync list
    m_databasesState.emplace_back(iocType);

    LOG_INFO("[IOC::Sync] Added IOC type '{}' to the sync list", iocType);

    saveStateToStore();
}

void IocSync::removeIOCTypeFromSync(std::string_view iocType)
{
    std::unique_lock lock(m_mutex);

    // addIOCTypeToSync() rejects duplicates, so at most one element can match here. Element order in
    // m_databasesState is not semantically observed, so this is removed in O(1) via swap-with-back.
    const auto erased = base::utils::eraseFirstBySwap(
        m_databasesState, [iocType](const SyncedIOCDatabase& syncedDB) { return syncedDB.getIocType() == iocType; });
    if (!erased)
    {
        throw std::runtime_error(fmt::format("IOC type '{}' is not in the sync list", iocType));
    }

    LOG_INFO("[IOC::Sync] Removed IOC type '{}' from the sync list", iocType);

    saveStateToStore();
}

void IocSync::loadStateFromStore()
{
    auto storePtr = base::utils::lockWeakPtr(m_store, "Store");

    auto optDoc = storePtr->readDoc(STORE_NAME_IOCSYNC);
    if (base::isError(optDoc))
    {
        throw std::runtime_error(
            fmt::format("Failed to load iocsync state from store: {}", base::getError(optDoc).message));
    }

    const auto& j = base::getResponse(optDoc);

    std::optional<std::vector<json::Json>> optArrayConf;

    if (j.isArray())
    {
        optArrayConf = j.getArray();
    }
    else if (j.isObject())
    {
        optArrayConf = j.getArray("/databases");
    }

    if (!optArrayConf.has_value())
    {
        throw std::runtime_error("IocSync::loadStateFromStore: Invalid iocsync state document");
    }

    m_databasesState.clear();
    for (const auto& jSyncedDB : *optArrayConf)
    {
        m_databasesState.emplace_back(SyncedIOCDatabase::fromJson(jSyncedDB));
    }
}

void IocSync::saveStateToStore()
{
    auto storePtr = base::utils::lockWeakPtr(m_store, "StoreInternal");

    json::Json j {};
    j.setArray();
    for (const auto& syncedDB : m_databasesState)
    {
        j.appendJson(syncedDB.toJson());
    }

    if (auto optErr = storePtr->upsertDoc(STORE_NAME_IOCSYNC, j); base::isError(optErr))
    {
        throw std::runtime_error(
            fmt::format("Failed to save iocsync state to store: {}", base::getError(optErr).message));
    }
}

IocSync::TypeSyncResult IocSync::syncIOCType(SyncedIOCDatabase& dbState,
                                             const std::unordered_map<std::string, std::string>& remoteTypeHashes,
                                             const std::shared_ptr<ioc::kvdb::IKVDBManager>& kvdbiocPtr)
{
    try
    {
        LOG_DEBUG("[IOC::Sync] Synchronizing database for IOC type '{}'", dbState.getIocType());

        // Check if hash exists for this type
        const auto remoteHashIt = remoteTypeHashes.find(dbState.getIocType());
        if (remoteHashIt == remoteTypeHashes.end())
        {
            // Without a stored hash this is a new installation: nothing was lost, so it does not count.
            if (dbState.getLastDataHash().empty()
                || !countTypeFailure(dbState, kvdbiocPtr, "no hash for the type in the indexer"))
            {
                LOG_WARNING("[IOC::Sync] Hash not found for IOC type '{}', skipping", dbState.getIocType());
            }
            return TypeSyncResult::SKIPPED;
        }

        const auto& remoteHash = remoteHashIt->second;
        const auto targetDBName = ioc::kvdb::details::getDbNameFromType(dbState.getIocType());
        const bool existDb = kvdbiocPtr->exists(targetDBName);

        // Check if sync is needed. The same hash does not vouch for the data when the database is empty, unless
        // the last promotion of that hash was empty too (a legitimately empty type is not downloaded again).
        bool emptyDb = false;
        if (remoteHash == dbState.getLastDataHash() && existDb)
        {
            emptyDb = kvdbiocPtr->isEmpty(targetDBName) && dbState.getKnownEmptyHash() != remoteHash;
            if (!emptyDb)
            {
                LOG_DEBUG("[IOC::Sync] No changes detected for IOC type '{}'", dbState.getIocType());
                dbState.resetConsecutiveFailures();
                return TypeSyncResult::UNCHANGED;
            }
        }

        // Log sync reason
        if (!existDb)
        {
            LOG_WARNING("[IOC::Sync] Database '{}' for IOC type '{}' has no valid instance (physical "
                        "deletion detected), forcing full resync",
                        targetDBName,
                        dbState.getIocType());
        }
        else if (emptyDb)
        {
            LOG_WARNING("[IOC::Sync] Database '{}' for IOC type '{}' exists but holds no IOCs; forcing a full resync",
                        targetDBName,
                        dbState.getIocType());
        }
        else
        {
            LOG_INFO("[IOC::Sync] Changes detected for IOC type '{}', updating...", dbState.getIocType());
        }

        // Download to temporary database
        const auto tempDBName =
            fmt::format("iocsync_{}_{}", dbState.getIocType(), base::utils::generators::randomHexString(4));

        try
        {
            if (!downloadAndPopulateDB(dbState.getIocType(), tempDBName))
            {
                LOG_DEBUG("[IOC::Sync] IOC consumer is not ready for type '{}', skipping", dbState.getIocType());
                return TypeSyncResult::SKIPPED;
            }
        }
        catch (const std::exception& e)
        {
            logTypeFailure(dbState, kvdbiocPtr, "Failed to download IOCs for type", detail::summarizeError(e.what()));
            return TypeSyncResult::FAILED;
        }

        // Ensure target DB exists
        try
        {
            ensureTargetDbExists(kvdbiocPtr, targetDBName);
        }
        catch (const std::exception& e)
        {
            try
            {
                kvdbiocPtr->remove(tempDBName);
            }
            catch (const std::exception& ex)
            {
                LOG_WARNING("[IOC::Sync] Failed to rollback temporary database '{}': {}", tempDBName, ex.what());
            }
            logTypeFailure(
                dbState, kvdbiocPtr, "Failed to ensure target database for IOC type", detail::summarizeError(e.what()));
            return TypeSyncResult::FAILED;
        }

        // Perform atomic hot-swap
        try
        {
            kvdbiocPtr->hotSwap(tempDBName, targetDBName);
        }
        catch (const std::exception& e)
        {
            try
            {
                kvdbiocPtr->remove(tempDBName);
            }
            catch (const std::exception& ex)
            {
                LOG_WARNING("[IOC::Sync] Failed to rollback temporary database '{}' after swap failure: {}",
                            tempDBName,
                            ex.what());
            }
            logTypeFailure(
                dbState, kvdbiocPtr, "Failed to hot-swap database for IOC type", detail::summarizeError(e.what()));
            return TypeSyncResult::FAILED;
        }

        // Update state
        dbState.setLastDataHash(remoteHash);

        // Remember a hash promoted with no IOCs, so the same hash does not force another download. A failed check
        // only costs one extra download: the type is updated all the same.
        try
        {
            dbState.setKnownEmptyHash(kvdbiocPtr->isEmpty(targetDBName) ? remoteHash : "");
        }
        catch (const std::exception& e)
        {
            dbState.setKnownEmptyHash("");
            LOG_WARNING("[IOC::Sync] Could not check whether IOC type '{}' is empty: {}",
                        dbState.getIocType(),
                        detail::summarizeError(e.what()));
        }

        dbState.resetConsecutiveFailures();
        LOG_INFO("[IOC::Sync] Synchronized IOC type '{}'", dbState.getIocType());
        return TypeSyncResult::UPDATED;
    }
    catch (const std::exception& e)
    {
        logTypeFailure(
            dbState, kvdbiocPtr, "Failed to synchronize database for IOC type", detail::summarizeError(e.what()));
        return TypeSyncResult::FAILED;
    }
}

void IocSync::logTypeFailure(SyncedIOCDatabase& dbState,
                             const std::shared_ptr<ioc::kvdb::IKVDBManager>& kvdbiocPtr,
                             std::string_view failure,
                             std::string_view error)
{
    // After a stop request every error of the type is reported as the interruption, although only the download
    // reacts to a stop: a local step that fails at that moment is not told apart
    if (m_shutdownRequested.load(std::memory_order_relaxed))
    {
        LOG_INFO(
            "[IOC::Sync] Synchronization aborted for IOC type '{}' by the shutdown: {}", dbState.getIocType(), error);
        return;
    }

    if (!countTypeFailure(dbState, kvdbiocPtr, error))
    {
        LOG_WARNING("[IOC::Sync] {} '{}': {}", failure, dbState.getIocType(), error);
    }
}

bool IocSync::countTypeFailure(SyncedIOCDatabase& dbState,
                               const std::shared_ptr<ioc::kvdb::IKVDBManager>& kvdbiocPtr,
                               std::string_view error)
{
    // A download interrupted by a shutdown says nothing about the indexer.
    if (m_shutdownRequested.load(std::memory_order_relaxed))
    {
        return false;
    }

    const auto count = dbState.incrementConsecutiveFailures();
    if (count != IOC_FAILURE_ESCALATION)
    {
        return false;
    }

    // Detection keeps the previous version only if one was stored and its database still holds IOCs; an emptiness
    // check that fails proves nothing, so it says no data.
    bool previousVersion = false;
    if (!dbState.getLastDataHash().empty())
    {
        try
        {
            const auto targetDBName = ioc::kvdb::details::getDbNameFromType(dbState.getIocType());
            previousVersion = kvdbiocPtr->exists(targetDBName) && !kvdbiocPtr->isEmpty(targetDBName);
        }
        catch (const std::exception&)
        {
            previousVersion = false;
        }
    }

    LOG_ERROR("[IOC::Sync] IOC type '{}' failed to synchronize {} times in a row; IOC detection for it uses {}: {}",
              dbState.getIocType(),
              count,
              previousVersion ? "the previous version" : "no data",
              error);
    return true;
}

void IocSync::countCycleFailure(std::string_view error)
{
    // A cycle cut short by a stop did not fail
    if (m_shutdownRequested.load(std::memory_order_relaxed))
    {
        return;
    }

    std::string escalated;
    for (auto& dbState : m_databasesState)
    {
        if (dbState.incrementConsecutiveFailures() == IOC_FAILURE_ESCALATION)
        {
            escalated += fmt::format("{}'{}'", escalated.empty() ? "" : ", ", dbState.getIocType());
        }
    }

    if (!escalated.empty())
    {
        LOG_ERROR("[IOC::Sync] IOC types {} failed to synchronize {} times in a row: {}",
                  escalated,
                  IOC_FAILURE_ESCALATION,
                  error);
    }
}

std::size_t IocSync::consecutiveFailures(std::string_view type) const
{
    std::shared_lock lock(m_mutex);
    for (const auto& dbState : m_databasesState)
    {
        if (dbState.getIocType() == type)
        {
            return dbState.getConsecutiveFailures();
        }
    }
    return 0;
}

void IocSync::synchronize()
{
    LOG_DEBUG("[IOC::Sync] Checking for IOC database updates to synchronize");

    if (m_shutdownRequested.load(std::memory_order_relaxed))
    {
        LOG_INFO("[IOC::Sync] Synchronization aborted before start");
        return;
    }

    // Set once the cycle reaches the per-type loop: from there each type counts its own failures.
    bool reachedTypes = false;
    try
    {
        // Lock weak pointers and acquire mutex
        const auto kvdbiocPtr = base::utils::lockWeakPtr(m_kvdbiocManagerPtr, "KVDBIOCManager");
        std::unique_lock lock(m_mutex);

        // Pre-flight check: verify IOC consumer is ready and has data (local_offset != 0)
        {
            auto indexerPtr = base::utils::lockWeakPtr(m_indexerPtr, "IndexerConnector");
            const bool ready = base::utils::executeWithRetry(
                [&indexerPtr]() { return indexerPtr->isConsumerReadyForSync(wiconnector::IOC_ENRICHMENT_CONSUMER_ID); },
                fmt::format("{}", COMPONENT_NAME),
                "Check IOC consumer readiness",
                m_attempts,
                m_waitSeconds,
                m_shutdownRequested);

            if (!ready)
            {
                LOG_INFO("[IOC::Sync] IOC synchronization skipped because wazuh-indexer consumer for IOCs is not ready "
                         "for sync (might be updating or no data yet)");
                reportSyncFailure(); // types without a usable version → FAILED (could not sync)
                return;
            }
        }

        // Check if remote index exists
        if (!existIocDataInRemote())
        {
            LOG_WARNING("[IOC::Sync] Remote IOC data index does not exist; skipping sync cycle");
            countCycleFailure("remote IOC data index does not exist");
            reportSyncFailure();
            return;
        }

        // Get remote hashes (returns nullopt if IOC consumer is not ready)
        const auto remoteTypeHashesOpt = getRemoteHashesFromRemote();
        if (!remoteTypeHashesOpt.has_value())
        {
            LOG_INFO(
                "[IOC::Sync] IOC synchronization skipped because the IOC consumer is not ready (data/hash is being "
                "updated in the indexer)");
            reportSyncFailure();
            return;
        }
        const auto& remoteTypeHashes = *remoteTypeHashesOpt;

        // Synchronize each IOC type
        bool stateChanged = false;
        reachedTypes = true;
        for (auto& dbState : m_databasesState)
        {
            if (m_shutdownRequested.load(std::memory_order_relaxed))
            {
                LOG_INFO("[IOC::Sync] Synchronization aborted during IOC type iteration");
                updateIocStatusSnapshot();
                return;
            }

            // Mark this type as running and publish
            dbState.setSyncStatus(base::SyncStatus::UPDATING);
            updateIocStatusSnapshot();

            switch (syncIOCType(dbState, remoteTypeHashes, kvdbiocPtr))
            {
                case TypeSyncResult::UPDATED:
                    dbState.setLastSuccessfulUpdate(static_cast<uint32_t>(std::time(nullptr)));
                    stateChanged = true;
                    dbState.setSyncStatus(base::SyncStatus::READY);
                    break;
                case TypeSyncResult::UNCHANGED: dbState.setSyncStatus(base::SyncStatus::READY); break;
                case TypeSyncResult::SKIPPED:
                    // Same rule as a skipped cycle: no usable version yet → FAILED; an existing one stays READY.
                    dbState.setSyncStatus(dbState.getLastDataHash().empty() ? base::SyncStatus::FAILED
                                                                            : base::SyncStatus::READY);
                    break;
                case TypeSyncResult::FAILED:
                default:
                    // The attempt errored: report it, even when an older version stays available.
                    dbState.setSyncStatus(base::SyncStatus::FAILED);
                    break;
            }
            updateIocStatusSnapshot();
        }

        // Save state if changed
        if (stateChanged)
        {
            try
            {
                saveStateToStore();
            }
            catch (const std::exception& e)
            {
                LOG_WARNING("[IOC::Sync] Failed to save sync state to store: {}", e.what());
            }
        }

        LOG_DEBUG("[IOC::Sync] Finished synchronization of IOC databases");
    }
    catch (const std::exception& e)
    {
        if (m_shutdownRequested.load(std::memory_order_relaxed))
        {
            LOG_INFO("[IOC::Sync] Synchronization aborted during remote operation");
            // Reset any in-progress types
            for (auto& dbState : m_databasesState)
            {
                if (dbState.getSyncStatus() == base::SyncStatus::UPDATING)
                {
                    dbState.setSyncStatus(base::SyncStatus::READY);
                }
            }
            updateIocStatusSnapshot();
            return;
        }
        const auto error = detail::summarizeError(e.what());
        LOG_WARNING("[IOC::Sync] Synchronization cycle failed: {}", error);
        if (!reachedTypes)
        {
            // The cycle's lock was released when its try block unwound; the counters are read under it.
            std::unique_lock lock(m_mutex);
            countCycleFailure(error);
        }
        // Mark in-progress and never-synced types as failed (the failure may have occurred during the
        // pre-flight, before any type was set UPDATING).
        reportSyncFailure();
        return;
    }

    updateIocStatusSnapshot();
}

void IocSync::requestShutdown()
{
    m_shutdownRequested.store(true, std::memory_order_relaxed);
    LOG_INFO("[IOC::Sync] Shutdown requested");
}

std::vector<IocTypeStatus> IocSync::getIocStatus() const
{
    return *m_iocStatus.load();
}

void IocSync::updateIocStatusSnapshot()
{
    // Full rebuild from m_databasesState (sync-thread working state), then publish atomically.
    auto kvdbiocPtr = m_kvdbiocManagerPtr.lock();

    std::vector<IocTypeStatus> result;
    result.reserve(m_databasesState.size());

    for (const auto& dbState : m_databasesState)
    {
        IocTypeStatus entry;
        entry.type = dbState.getIocType();
        entry.hash = dbState.getLastDataHash();
        entry.status = dbState.getSyncStatus();

        if (!entry.hash.empty() && kvdbiocPtr)
        {
            entry.available = kvdbiocPtr->exists(ioc::kvdb::details::getDbNameFromType(dbState.getIocType()));
        }

        entry.lastSuccessfulUpdate = dbState.getLastSuccessfulUpdate();
        result.push_back(std::move(entry));
    }

    m_iocStatus.store(std::move(result));
}

void IocSync::reportSyncFailure()
{
    for (auto& dbState : m_databasesState)
    {
        // No usable version yet, or interrupted mid-sync → the failed attempt is reflected as FAILED.
        // A type that already holds a version (non-empty hash, not running) stays as-is (usable).
        if (dbState.getLastDataHash().empty() || dbState.getSyncStatus() == base::SyncStatus::UPDATING)
        {
            dbState.setSyncStatus(base::SyncStatus::FAILED);
        }
    }
    updateIocStatusSnapshot();
}

} // namespace ioc::sync
