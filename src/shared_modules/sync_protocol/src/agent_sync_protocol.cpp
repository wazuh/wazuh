/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "agent_sync_protocol.hpp"
#include "agent_sync_protocol_types.hpp"
#include "ipersistent_queue.hpp"
#include "persistent_queue.hpp"
#include "defs.h"
#include "metadata_provider.h"
#include "jwt/canonicalAgentId.hpp"
#include "shared_modules/common/vdFeedNotReady.hpp"

#include <flatbuffers/flatbuffers.h>
#include "json.hpp"
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <set>

namespace
{
    // The manager's own error bodies are not consistent about which key carries the error kind
    // (vdScanLane.cpp uses "error", sessionProcessor.cpp's checksum path uses "status") -- checked
    // in that order so both shapes resolve. Never throws: a malformed/unexpected body (a proxy
    // that strips it, a future manager change) must fall back to the caller's default wording, not
    // crash the sync thread.
    std::optional<std::string> jsonErrorKind(const std::string& body)
    {
        try
        {
            const auto json = nlohmann::json::parse(body);

            for (const char* key :
                    {"error", "status"
                    })
            {
                const auto it = json.find(key);

                if (it != json.end() && it->is_string())
                {
                    return it->get<std::string>();
                }
            }
        }
        catch (const nlohmann::json::exception&)
        {
            // Not JSON, or not an object -- treated the same as "no recognizable field" below.
        }

        return std::nullopt;
    }

    // "current_version" is only meaningful on the version_mismatch shape; absent otherwise.
    std::optional<uint64_t> jsonCurrentVersion(const std::string& body)
    {
        try
        {
            const auto json = nlohmann::json::parse(body);
            const auto it = json.find("current_version");

            if (it != json.end() && it->is_number_unsigned())
            {
                return it->get<uint64_t>();
            }
        }
        catch (const nlohmann::json::exception&)
        {
        }

        return std::nullopt;
    }

    // The one 503 told apart from the rest (vdScanLane.cpp): the manager's
    // vulnerability feed is still loading, which every new manager answers for a while.
    // The text is the manager's own, from the header both sides include.
    bool isFeedNotReadyBody(std::string_view body)
    {
        return jsonErrorKind(std::string(body)) == VD_FEED_NOT_READY_ERROR;
    }

    // Wall-clock time, so stored timestamps stay comparable across restarts.
    int64_t currentTimeMs()
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    }
} // namespace

// Various synchronization functions write a SyncResult into `m_syncState.lastSyncResult`
// We use that to generate a std::string message which will be reported as a warning by each module (FIM, SCA, Syscollector, AgentInfo).
// sentFeedOffset is the feed offset the failed session carried, if any: the current one may have changed since.
static std::string determineSyncFailureReasonBasedOnSyncResult(SyncResult result, bool isFeedBased,
                                                               const std::string& failureBody,
                                                               const std::optional<uint64_t>& sentFeedOffset)
{
    std::string failureReason;

    switch (result)
    {
        case SyncResult::COMMUNICATION_ERROR:
            failureReason = "Failed to communicate with the manager.";
            break;


        case SyncResult::START_TIMEOUT_ERROR:
            failureReason = "Timed out waiting for manager response to Start message.";
            break;

        case SyncResult::END_TIMEOUT_ERROR:
            failureReason = "Timed out waiting for manager response.";
            break;

        case SyncResult::PROTOCOL_ERROR:
            failureReason = "Manager reported synchronization failure.";
            break;

        case SyncResult::NO_GROUPS_ERROR:
            failureReason = "No groups available in metadata. Waiting for the server to synchronize the groups. Cannot proceed with synchronization.";
            break;

        case SyncResult::PAYLOAD_TOO_LARGE:
            failureReason = "Manager rejected the session as too large (413); it is retried on the next cycle. If this repeats, the session exceeds the manager's budget.";
            break;

        case SyncResult::FEED_NOT_READY:
            failureReason = "The manager's vulnerability feed is not ready yet; this synchronization will complete "
                            "on a later cycle, once it is.";
            break;

        // Reached by synchronizeModule()/synchronizeMetadataOrGroups() themselves, never by the
        // dedicated Mode::CHECK integrity flow (requiresFullSync(), which tracks its own
        // isChecksumMismatch locally and only calls this function for the other results). Do NOT
        // describe this as triggering a full resync -- that retry-budget mechanism belongs to requiresFullSync()
        // alone and is not what happens here: this session is simply dropped.
        //
        // The manager's own body tells us which of the (at least) two distinct causes this is --
        // a real feed-offset mismatch (VD) or a data-checksum mismatch (FIM/SCA/agent-info/regular
        // syscollector) -- so read it instead of guessing from isFeedBased, which only says which
        // protocol instance this is, not what the manager actually rejected. isFeedBased is kept
        // as a fallback for a body this code does not recognize (older manager, stripped by a
        // proxy, or a shape introduced after this code was written).
        case SyncResult::CHECKSUM_ERROR:
            {
                const auto kind = jsonErrorKind(failureBody);

                if (kind == "version_mismatch")
                {
                    const auto currentVersion = jsonCurrentVersion(failureBody);

                    failureReason = "Manager reported a feed version mismatch (409) for this session";
                    std::string separator = ": ";

                    if (sentFeedOffset)
                    {
                        failureReason += separator + "the session carried feed offset " + std::to_string(*sentFeedOffset);
                        separator = ", ";
                    }

                    if (currentVersion)
                    {
                        failureReason += separator + "manager's is " + std::to_string(*currentVersion);
                    }

                    failureReason += "; it will be retried on the next sync cycle.";
                }
                else if (kind == "checksum_mismatch")
                {
                    failureReason = "Manager reported a checksum mismatch (409) for this session.";
                }
                else
                {
                    // "Checksum mismatch" for the non-feed fallback wording is a deliberate
                    // simplification, not a literal description of the wire mechanism -- chosen for a
                    // generic, module-agnostic term shared by FIM/SCA/agent-info alike.
                    failureReason = isFeedBased
                                    ? "Manager reported a feed version mismatch (409) for this session; it will be retried on the next sync cycle."
                                    : "Manager reported a checksum mismatch (409) for this session.";
                }

                break;
            }

        default:
            break;
    }

    return failureReason;
}

// True when a session was refused for its feed offset and the agent has received the manager's since.
static bool feedOffsetCaughtUp(SyncResult result, const std::string& failureBody,
                               const std::optional<uint64_t>& sentFeedOffset)
{
    if (result != SyncResult::CHECKSUM_ERROR || !sentFeedOffset || jsonErrorKind(failureBody) != "version_mismatch")
    {
        return false;
    }

    const auto managerOffset = jsonCurrentVersion(failureBody);

    if (!managerOffset || *managerOffset == *sentFeedOffset)
    {
        return false;
    }

    agent_metadata_t metadata {};
    const bool caughtUp = metadata_provider_get(&metadata) == 0 && metadata.vd_feed_offset == *managerOffset;
    metadata_provider_free_metadata(&metadata);

    return caughtUp;
}

std::atomic<size_t> AgentSyncProtocol::s_sessionMaxBytes {AgentSyncProtocol::FULLSESSION_MAX_BYTES};

void AgentSyncProtocol::setSessionMaxBytes(size_t maxBytes)
{
    if (maxBytes > 0)
    {
        s_sessionMaxBytes.store(maxBytes);
    }
}

std::atomic<size_t> AgentSyncProtocol::s_maxBlocksPerSync {AgentSyncProtocol::FULLSESSION_MAX_BLOCKS_PER_SYNC};

void AgentSyncProtocol::setMaxBlocksPerSync(size_t maxBlocks)
{
    if (maxBlocks > 0)
    {
        s_maxBlocksPerSync.store(maxBlocks);
    }
}

long AgentSyncProtocol::currentAgentId()
{
    agent_metadata_t metadata {};

    if (metadata_provider_get(&metadata) != 0)
    {
        // No metadata published yet (agent-info not up, or agentd has not run
        // w_agentd_populate_metadata()). "Unknown", not "changed".
        return 0;
    }

    long id = 0;

    // Ids are validated by OS_IsValidID() before client.keys is written: digits only, at most
    // 8 characters, so the value always fits a long and strtol cannot overflow here. Parse
    // defensively anyway -- anything that is not a plain number reads as unknown, never as a
    // new identity. Zero-padding ("001") does not change which agent this is; what the manager
    // receives in Start.agentid is the canonical spelling (see waitMetadataAndBuildStart()).
    if (metadata.agent_id[0] != '\0')
    {
        char* end = nullptr;
        errno = 0;
        const long parsed = std::strtol(metadata.agent_id, &end, 10);

        if (errno == 0 && end != metadata.agent_id && *end == '\0' && parsed > 0)
        {
            id = parsed;
        }
    }

    metadata_provider_free_metadata(&metadata);

    return id;
}

AgentSyncProtocol::AgentSyncProtocol(const std::string& moduleName, std::optional<std::string> dbPath, LoggerFunc logger,
                                     std::shared_ptr<IPersistentQueue> queue,
                                     std::shared_ptr<ISyncSessionTransport> syncTransport,
                                     bool isFeedBased,
                                     std::optional<std::size_t> flushBatchSize,
                                     std::optional<std::chrono::milliseconds> flushInterval,
                                     std::optional<int32_t> walAutocheckpointPages)
    : m_moduleName(moduleName),
      m_isFeedBased(isFeedBased),
      m_persistentQueue(nullptr), // Ensure initialized to nullptr
      m_logger(std::move(logger)),
      m_sessionMaxBytes(s_sessionMaxBytes.load()),
      m_maxBlocksPerSync(s_maxBlocksPerSync.load())
{
    if (!m_logger)
    {
        throw std::invalid_argument("Logger provided to AgentSyncProtocol cannot be null.");
    }

    try
    {
        if (queue)
        {
            m_persistentQueue = std::move(queue);
        }
        else if (dbPath.has_value())
        {
            m_persistentQueue = std::make_shared<PersistentQueue>(dbPath.value(), m_logger, nullptr, flushBatchSize, flushInterval, walAutocheckpointPages);
        }

        // else: m_persistentQueue remains nullptr for in-memory-only operation

        // Sessions go over the STREAM socket instead of the DGRAM queue, which is
        // what removes the 64 KB bound that forced them to be chunked.
        m_syncTransport = syncTransport
                          ? std::move(syncTransport)
                          : std::make_shared<SyncSocketTransport>(SYNCQUEUE, moduleName, m_logger);
    }
    // LCOV_EXCL_START
    catch (const std::exception& ex)
    {
        m_logger(LOG_ERROR, "Failed to initialize PersistentQueue: " + std::string(ex.what()));
        // Re-throw to allow caller to handle gracefully
        throw;
    }

    // LCOV_EXCL_STOP
}

void AgentSyncProtocol::persistDifference(const std::string& id,
                                          Operation operation,
                                          const std::string& index,
                                          const std::string& data,
                                          uint64_t version,
                                          bool isDataContext)
{
    try
    {
        if (!m_persistentQueue)
        {
            throw std::runtime_error("persistDifference() requires a persistent queue. Initialize AgentSyncProtocol with a valid dbPath.");
        }

        m_persistentQueue->submit(id, index, data, operation, version, isDataContext);
    }
    catch (const std::exception& e)
    {
        m_logger(LOG_ERROR, std::string("Failed to persist item: ") + e.what());
    }
}

SyncModuleResult AgentSyncProtocol::synchronizeModule(Mode mode, Option option)
{
    // Validate synchronization mode
    if (mode != Mode::DELTA)
    {
        m_logger(LOG_ERROR, "Invalid synchronization mode: " + std::to_string(static_cast<int>(mode)));
        return {false, {}};
    }

    if (!m_syncTransport->checkStatus())
    {
        // Single read, reused below: trackLocalTransportFailure() must see the same "stopped" this
        // result reports, or a stop() landing between two separate shouldStop() calls could leave
        // the two disagreeing (see trackLocalTransportFailure()'s doc).
        const bool stopped = shouldStop();

        // Propagate the reason so the calling module emits a single, informative message at the
        // right level (WARNING on a real failure, INFO "aborted" during shutdown). The transport
        // itself only logs the low-level detail at debug.
        //
        // Reported as localTransportUnavailable, not managerNotReady: nothing was sent, so this
        // says nothing about the manager. It shares the same restart-hiccup-vs-lasting-problem
        // shape (the module started before wazuh-agentd's https_client finished binding
        // queue/sockets/queue-sync), but on its own dedicated streak: this never reaches the
        // handshake, and m_consecutiveSyncFailures is reserved for outcomes that do (see its doc).
        return {false, "Failed to reach the sync intake socket.", stopped, false,
                trackLocalTransportFailure(stopped), false, true};
    }

    // Reaching past the check above means the local transport is currently available; whatever
    // streak of failures to reach it was building has ended.
    m_consecutiveLocalTransportFailures.store(0, std::memory_order_relaxed);

    // Guard against concurrent calls. The timer thread and the AsyncFlushController
    // background thread may both call this method on the same instance. When a sync is
    // already running the second caller skips its cycle — the in-flight sync drains the
    // shared queue, so a concurrent call would only corrupt the session state.
    bool expected = false;

    if (!m_syncInProgress.compare_exchange_strong(expected, true))
    {
        m_logger(LOG_DEBUG, "Synchronization already in progress, skipping concurrent request");
        SyncModuleResult skipped;
        skipped.success = true;
        skipped.sessionSkipped = true;
        return skipped;
    }

    struct SyncInProgressGuard
    {
        std::atomic<bool>& flag;
        ~SyncInProgressGuard()
        {
            flag.store(false);
        }
    } syncGuard {m_syncInProgress};

    clearSyncState();

    return synchronizeDeltaByBlocks(option);
}

bool AgentSyncProtocol::isUncappedSyncOption(Option option) const
{
    return option == Option::VDFIRST || option == Option::VDSYNC;
}

SyncModuleResult AgentSyncProtocol::synchronizeDeltaByBlocks(Option option)
{
    try
    {
        if (!m_persistentQueue)
        {
            throw std::runtime_error("DELTA mode requires a persistent queue. Initialize AgentSyncProtocol with a valid dbPath.");
        }
    }
    catch (const std::exception& e)
    {
        const std::string reason = std::string("Failed to initialize DELTA sync: ") + e.what();
        m_logger(LOG_ERROR, reason);
        return {false, {}};
    }

    const bool uncapped = isUncappedSyncOption(option);
    const size_t fetchMaxBytes =
        uncapped
        ? 0
        : (m_sessionMaxBytes > FULLSESSION_PREFILTER_GRACE_BYTES
           ? m_sessionMaxBytes - FULLSESSION_PREFILTER_GRACE_BYTES
           : m_sessionMaxBytes);
    bool success = true;
    bool sentAny = false;
    size_t blocksSent = 0;

    while (!shouldStop() && blocksSent < m_maxBlocksPerSync)
    {
        std::vector<PersistedData> dataToSync;

        try
        {
            dataToSync = m_persistentQueue->fetchAndMarkForSync(fetchMaxBytes);
        }
        catch (const std::exception& e)
        {
            const std::string reason = std::string("Failed to fetch items for sync: ") + e.what();
            m_logger(LOG_ERROR, reason);
            success = false;
            break;
        }

        if (dataToSync.empty())
        {
            if (!sentAny)
            {
                m_logger(LOG_DEBUG, "No items to synchronize in DELTA mode");
            }

            break;
        }

        for (size_t i = 0; i < dataToSync.size(); ++i)
        {
            dataToSync[i].seq = i;
        }

        std::vector<PersistedData> dataValueItems;
        std::vector<PersistedData> dataContextItems;
        dataValueItems.reserve(dataToSync.size());
        dataContextItems.reserve(dataToSync.size());

        for (auto& item : dataToSync)
        {
            if (item.is_data_context)
            {
                dataContextItems.push_back(std::move(item));
            }
            else
            {
                dataValueItems.push_back(std::move(item));
            }
        }

        std::set<std::string> uniqueIndicesSet;

        for (const auto& item : dataValueItems)
        {
            uniqueIndicesSet.insert(item.index);
        }

        SessionContent content;
        content.mode = Mode::DELTA;
        content.indices.assign(uniqueIndicesSet.begin(), uniqueIndicesSet.end());
        content.option = option;
        content.dataValues = std::move(dataValueItems);
        content.dataContexts = std::move(dataContextItems);

        success = runSession(content);

        try
        {
            if (success)
            {
                sentAny = true;
                ++blocksSent;
                m_persistentQueue->clearSyncedItems();
            }
            else
            {
                m_persistentQueue->resetSyncingItems();
                break;
            }
        }
        catch (const std::exception& e)
        {
            m_logger(LOG_ERROR, std::string("Failed to finalize DELTA sync block: ") + e.what());

            // The upload succeeded but the post-sync DB update failed; rows remain in SYNCING.
            // Reset them back to PENDING so they are retried on the next cycle.
            try
            {
                m_persistentQueue->resetSyncingItems();
            }
            catch (...) {}

            success = false;
            break;
        }
    }

    if (shouldStop() && !sentAny)
    {
        success = false;
    }

    std::string failureReason;
    bool managerNotReady = false;
    bool awaitingPrerequisite = false;
    bool feedNotReady = false;
    bool offsetCaughtUp = false;
    {
        // These fields are also written by applyHttpResult() on the response
        // thread while phase stays WaitingResponse (cleared only by
        // clearSyncState() below), so reading them without the lock races
        // against a late/duplicate HCRESULT for this session. (CID 562615)
        std::lock_guard<std::mutex> lock(m_syncState.mtx);
        failureReason = determineSyncFailureReasonBasedOnSyncResult(m_syncState.lastSyncResult, m_isFeedBased,
                                                                    m_syncState.lastSyncFailureBody,
                                                                    m_syncState.sentFeedOffset);
        managerNotReady = m_syncState.lastSyncManagerNotReady;
        awaitingPrerequisite = m_syncState.lastSyncAwaitingPrerequisite;
        feedNotReady = m_syncState.lastSyncResult == SyncResult::FEED_NOT_READY;
        offsetCaughtUp = !success && feedOffsetCaughtUp(m_syncState.lastSyncResult, m_syncState.lastSyncFailureBody,
                                                        m_syncState.sentFeedOffset);
    }
    const bool stopped = shouldStop();
    const unsigned int consecutiveFailures = trackSyncOutcome(success, stopped || feedNotReady || offsetCaughtUp);
    clearSyncState();
    // Designated on purpose: this struct gains fields from more than one direction, they are all
    // bool, and a positional list binds by position -- a new field landing between two of these
    // would silently take another's value without a warning.
    return {.success = success,
            .failureReason = std::move(failureReason),
            .stopped = stopped,
            .managerNotReady = managerNotReady,
            .consecutiveFailures = consecutiveFailures,
            .awaitingPrerequisite = awaitingPrerequisite,
            .localTransportUnavailable = false,
            .sentAnything = sentAny,
            .feedNotReady = feedNotReady,
            // A VD sync fetches the whole queue in its first block, so reaching the limit
            // leaves nothing behind.
            .reachedBlockLimit = !uncapped && success && blocksSent >= m_maxBlocksPerSync,
            .feedOffsetCaughtUp = offsetCaughtUp};
}

unsigned int AgentSyncProtocol::trackSyncOutcome(bool success, bool expectedFailure)
{
    if (success)
    {
        m_consecutiveSyncFailures.store(0, std::memory_order_relaxed);
        return 0;
    }

    // An expected failure must not count towards the streak. A sync aborted because the module is
    // stopping says nothing about the manager: the module is torn down on purpose and will start
    // over on restart. The manager's vulnerability feed still loading is a normal state of a new
    // manager that lasts several cycles; counting it would push the first different failure after
    // it (the 409 the first session after the load gets) straight past the tolerance.
    if (expectedFailure)
    {
        return m_consecutiveSyncFailures.load(std::memory_order_relaxed);
    }

    return m_consecutiveSyncFailures.fetch_add(1, std::memory_order_relaxed) + 1;
}

unsigned int AgentSyncProtocol::trackLocalTransportFailure(bool stopped)
{
    // Takes stopped as an already-computed parameter, mirroring trackSyncOutcome(): a stop in
    // progress says nothing about the local transport itself, so it must not count towards this
    // streak either. Reading shouldStop() again here (instead of reusing the caller's read) would
    // race the single m_stopRequested load against a concurrent stop() -- the caller's "stopped"
    // field and this streak could then disagree on whether a stop was in flight.
    if (stopped)
    {
        return m_consecutiveLocalTransportFailures.load(std::memory_order_relaxed);
    }

    return m_consecutiveLocalTransportFailures.fetch_add(1, std::memory_order_relaxed) + 1;
}

IntegrityCheckResult AgentSyncProtocol::requiresFullSync(const std::string& index,
                                                         const std::string& checksum)
{
    if (!m_syncTransport->checkStatus())
    {
        // Nothing was sent, so this says nothing about the checksum or the manager.
        m_logger(LOG_DEBUG, "Module integrity check not performed for index: " + index +
                 " - sync intake socket unreachable");
        return {.status = IntegrityCheckStatus::NOT_CHECKED,
                .failureReason = "Failed to reach the sync intake socket.",
                .stopped = shouldStop(),
                .managerNotReady = false,
                .localTransportUnavailable = true,
                .mismatchUnconfirmed = false};
    }

#ifdef WAZUH_UNIT_TESTING
    constexpr auto CHECKSUM_RETRY_DELAY = std::chrono::milliseconds(50);
#else
    // The indexer may not have caught up with a recent bulk write yet, so a single
    // 409 isn't trusted as a genuine mismatch on its own -- see
    // CHECKSUM_MISMATCH_MAX_ATTEMPTS's doc comment for why this budget exists.
    constexpr auto CHECKSUM_RETRY_DELAY = std::chrono::seconds(10);
#endif

    // Mismatches reported before a restart still count toward the budget.
    unsigned int firstAttempt = 1;

    if (const auto progress = loadMismatchProgress(index))
    {
        firstAttempt = progress->mismatches + 1;
        m_logger(LOG_DEBUG, "Resuming checksum mismatch confirmation for index: " + index + " at attempt " +
                 std::to_string(firstAttempt) + "/" + std::to_string(CHECKSUM_MISMATCH_MAX_ATTEMPTS));

        const std::chrono::milliseconds elapsed {currentTimeMs() - progress->lastMismatchMs};

        if (elapsed < CHECKSUM_RETRY_DELAY)
        {
            std::unique_lock<std::mutex> lock(m_syncState.mtx);
            m_syncState.cv.waitFor(lock, CHECKSUM_RETRY_DELAY - elapsed, [this] { return shouldStop(); });
        }
    }

    for (unsigned int attempt = firstAttempt; attempt <= CHECKSUM_MISMATCH_MAX_ATTEMPTS; ++attempt)
    {
        // Every attempt past the first one is only made after a 409, so stopping now leaves
        // that mismatch unconfirmed.
        const bool mismatchPending = attempt > 1;

        if (shouldStop())
        {
            m_logger(LOG_DEBUG, "Module integrity check for index: " + index + " stopped (attempt " +
                     std::to_string(attempt) + "/" + std::to_string(CHECKSUM_MISMATCH_MAX_ATTEMPTS) + ")");
            return {.status = IntegrityCheckStatus::NOT_CHECKED,
                    .failureReason = "Module is stopping.",
                    .stopped = true,
                    .managerNotReady = false,
                    .localTransportUnavailable = false,
                    .mismatchUnconfirmed = mismatchPending};
        }

        clearSyncState();

        // The integrity check is Start + ChecksumModule, now one message.
        SessionContent content;
        content.mode = Mode::CHECK;
        content.indices = {index};
        content.checksums = {{index, checksum}};

        if (runSession(content))
        {
            m_logger(LOG_DEBUG, "Module integrity check completed successfully for index: " + index +
                     " (attempt " + std::to_string(attempt) + "/" +
                     std::to_string(CHECKSUM_MISMATCH_MAX_ATTEMPTS) + ")");
            clearSyncState();
            clearMismatchProgress(index);
            return {.status = IntegrityCheckStatus::VALID,
                    .failureReason = {},
                    .stopped = false,
                    .managerNotReady = false,
                    .localTransportUnavailable = false,
                    .mismatchUnconfirmed = false};
        }

        // Only spend the retry budget on an explicit checksum mismatch (409). Any other
        // failure (communication error, manager offline, timeout, stop) ends the check as
        // NOT_CHECKED right away -- it says nothing about whether the checksum actually matches.
        bool isChecksumMismatch = false;
        std::string failureReason;
        bool managerNotReady = false;
        {
            // Locked for the same reason as synchronizeDeltaByBlocks/
            // synchronizeMetadataOrGroups above: phase is still WaitingResponse
            // until clearSyncState() below, so a late response can still write
            // these fields concurrently. (CID 562605)
            std::lock_guard<std::mutex> lock(m_syncState.mtx);
            isChecksumMismatch = (m_syncState.lastSyncResult == SyncResult::CHECKSUM_ERROR);

            if (!isChecksumMismatch)
            {
                failureReason = determineSyncFailureReasonBasedOnSyncResult(m_syncState.lastSyncResult, m_isFeedBased,
                                                                            m_syncState.lastSyncFailureBody,
                                                                            m_syncState.sentFeedOffset);
                managerNotReady = m_syncState.lastSyncManagerNotReady;
            }
        }
        clearSyncState();

        if (!isChecksumMismatch)
        {
            // A session ended by stop() fails like any other; report it as the stop it is.
            const bool stopped = shouldStop();

            if (stopped)
            {
                failureReason = "Module is stopping.";
            }
            else if (failureReason.empty())
            {
                failureReason = "Integrity check session did not complete.";
            }

            m_logger(LOG_DEBUG, "Module integrity check not completed for index: " + index + " (attempt " +
                     std::to_string(attempt) + "/" + std::to_string(CHECKSUM_MISMATCH_MAX_ATTEMPTS) + "): " +
                     failureReason);
            return {.status = IntegrityCheckStatus::NOT_CHECKED,
                    .failureReason = std::move(failureReason),
                    .stopped = stopped,
                    .managerNotReady = !stopped && managerNotReady,
                    .localTransportUnavailable = false,
                    .mismatchUnconfirmed = mismatchPending};
        }

        if (attempt < CHECKSUM_MISMATCH_MAX_ATTEMPTS)
        {
            m_logger(LOG_DEBUG, "Checksum mismatch reported by manager for index: " + index +
                     " (attempt " + std::to_string(attempt) + "/" +
                     std::to_string(CHECKSUM_MISMATCH_MAX_ATTEMPTS) +
                     "); the indexer may not have caught up with a recent write yet, retrying.");

            storeMismatchProgress(index, attempt);

            std::unique_lock<std::mutex> lock(m_syncState.mtx);
            m_syncState.cv.waitFor(lock, CHECKSUM_RETRY_DELAY, [this] { return shouldStop(); });
        }
        else
        {
            m_logger(LOG_DEBUG, "Checksum validation failed for index: " + index + " after " +
                     std::to_string(CHECKSUM_MISMATCH_MAX_ATTEMPTS) +
                     " attempts - full sync required");

            // Kept until the index is cleaned, so a recovery cut short is retried after one more
            // 409, with the TTL counted from this one.
            storeMismatchProgress(index, CHECKSUM_MISMATCH_MAX_ATTEMPTS - 1);
        }
    }

    return {.status = IntegrityCheckStatus::MISMATCH,
            .failureReason = {},
            .stopped = false,
            .managerNotReady = false,
            .localTransportUnavailable = false,
            .mismatchUnconfirmed = false};
}

std::optional<IntegrityProgress> AgentSyncProtocol::loadMismatchProgress(const std::string& index)
{
    if (!m_persistentQueue)
    {
        return std::nullopt;
    }

    try
    {
        const auto progress = m_persistentQueue->getIntegrityProgress(index);

        if (!progress)
        {
            return std::nullopt;
        }

        // A negative age means the clock moved back, so the age cannot be trusted either.
        const std::chrono::milliseconds age {currentTimeMs() - progress->lastMismatchMs};

        if (progress->mismatches == 0 || progress->mismatches >= CHECKSUM_MISMATCH_MAX_ATTEMPTS ||
                age.count() < 0 || age > CHECKSUM_MISMATCH_PROGRESS_TTL)
        {
            clearMismatchProgress(index);
            return std::nullopt;
        }

        return progress;
    }
    catch (const std::exception& ex)
    {
        m_logger(LOG_WARNING, "Failed to read the checksum mismatch progress for index: " + index + ": " +
                 ex.what());
        return std::nullopt;
    }
}

void AgentSyncProtocol::storeMismatchProgress(const std::string& index, unsigned int mismatches)
{
    if (!m_persistentQueue)
    {
        return;
    }

    try
    {
        m_persistentQueue->setIntegrityProgress(index, {.mismatches = mismatches, .lastMismatchMs = currentTimeMs()});
    }
    catch (const std::exception& ex)
    {
        m_logger(LOG_WARNING, "Failed to store the checksum mismatch progress for index: " + index + ": " +
                 ex.what());
    }
}

void AgentSyncProtocol::clearIntegrityProgress(const std::string& index)
{
    clearMismatchProgress(index);
}

void AgentSyncProtocol::clearMismatchProgress(const std::string& index)
{
    if (!m_persistentQueue)
    {
        return;
    }

    try
    {
        m_persistentQueue->clearIntegrityProgress(index);
    }
    catch (const std::exception& ex)
    {
        m_logger(LOG_WARNING, "Failed to clear the checksum mismatch progress for index: " + index + ": " +
                 ex.what());
    }
}

SyncModuleResult AgentSyncProtocol::synchronizeMetadataOrGroups(Mode mode,
                                                                const std::vector<std::string>& indices,
                                                                uint64_t globalVersion)
{
    // Validate synchronization mode - only allow metadata and group modes
    if (mode != Mode::METADATA_DELTA && mode != Mode::METADATA_CHECK &&
            mode != Mode::GROUP_DELTA && mode != Mode::GROUP_CHECK)
    {
        m_logger(LOG_ERROR, "Invalid synchronization mode for metadata/groups: " + std::to_string(static_cast<int>(mode)));
        return {false, {}};
    }

    if (!m_syncTransport->checkStatus())
    {
        // Single read, reused below: trackLocalTransportFailure() must see the same "stopped" this
        // result reports, or a stop() landing between two separate shouldStop() calls could leave
        // the two disagreeing (see trackLocalTransportFailure()'s doc).
        const bool stopped = shouldStop();

        // Propagate the reason so the calling module emits a single, informative message at the
        // right level (WARNING on a real failure, INFO "aborted" during shutdown). The transport
        // itself only logs the low-level detail at debug.
        //
        // Reported as localTransportUnavailable, not managerNotReady: nothing was sent, so this
        // says nothing about the manager. It shares the same restart-hiccup-vs-lasting-problem
        // shape (the module started before wazuh-agentd's https_client finished binding
        // queue/sockets/queue-sync), but on its own dedicated streak: this never reaches the
        // handshake, and m_consecutiveSyncFailures is reserved for outcomes that do (see its doc).
        return {false, "Failed to reach the sync intake socket.", stopped, false,
                trackLocalTransportFailure(stopped), false, true};
    }

    // Reaching past the check above means the local transport is currently available; whatever
    // streak of failures to reach it was building has ended.
    m_consecutiveLocalTransportFailures.store(0, std::memory_order_relaxed);

    clearSyncState();

    // Metadata and group modes carry no data items: one message with only the Start
    // (Size=0 and the indices array).
    bool success = false;

    SessionContent content;
    content.mode = mode;
    content.indices = indices;
    content.globalVersion = globalVersion;
    success = runSession(content);

    if (success)
    {
        const std::string modeStr =
            (mode == Mode::METADATA_DELTA) ? "MetadataDelta" :
            (mode == Mode::METADATA_CHECK) ? "MetadataCheck" :
            (mode == Mode::GROUP_DELTA) ? "GroupDelta" : "GroupCheck";

        m_logger(LOG_DEBUG, "Synchronization completed successfully for mode: " + modeStr);
    }
    else
    {
        m_logger(LOG_DEBUG, "Synchronization failed for metadata/groups mode");
    }

    std::string failureReason;
    bool managerNotReady = false;
    bool awaitingPrerequisite = false;
    {
        // Same unlocked-read race as synchronizeDeltaByBlocks(); see the
        // comment there. (CID 562619)
        std::lock_guard<std::mutex> lock(m_syncState.mtx);
        failureReason = determineSyncFailureReasonBasedOnSyncResult(m_syncState.lastSyncResult, m_isFeedBased,
                                                                    m_syncState.lastSyncFailureBody,
                                                                    m_syncState.sentFeedOffset);
        managerNotReady = m_syncState.lastSyncManagerNotReady;
        awaitingPrerequisite = m_syncState.lastSyncAwaitingPrerequisite;
    }
    // Report whether a stop was requested so the caller can demote an expected
    // shutdown-time failure from WARNING to INFO/DEBUG.
    // (shouldStop() reads m_stopRequested, which clearSyncState() does not touch.)
    const bool stopped = shouldStop();
    const unsigned int consecutiveFailures = trackSyncOutcome(success, stopped);
    clearSyncState();
    return {.success = success,
            .failureReason = std::move(failureReason),
            .stopped = stopped,
            .managerNotReady = managerNotReady,
            .consecutiveFailures = consecutiveFailures,
            .awaitingPrerequisite = awaitingPrerequisite,
            .localTransportUnavailable = false};
}

SyncModuleResult AgentSyncProtocol::notifyDataClean(const std::vector<std::string>& indices,
                                                    Option option,
                                                    bool trackConsecutiveFailures)
{
    if (indices.empty())
    {
        m_logger(LOG_ERROR, "Cannot notify data clean with empty indices vector");
        return {false, "Cannot notify data clean with empty indices vector"};
    }

    if (!m_syncTransport->checkStatus())
    {
        // Single read, reused below: trackLocalTransportFailure() must see the same "stopped" this
        // result reports, or a stop() landing between two separate shouldStop() calls could leave
        // the two disagreeing (see trackLocalTransportFailure()'s doc).
        const bool stopped = shouldStop();

        // Propagate the reason so the calling module emits a single, informative message at the
        // right level (WARNING on a real failure, INFO "aborted" during shutdown). The transport
        // itself only logs the low-level detail at debug.
        //
        // Reported as localTransportUnavailable, not managerNotReady: nothing was sent, so this
        // says nothing about the manager. Same shape as synchronizeModule()'s equivalent branch.
        //
        // Gated by trackConsecutiveFailures for the same reason trackSyncOutcome() is below: unlike
        // synchronizeModule()/synchronizeMetadataOrGroups() (always a periodic-cycle call, so their
        // own trackLocalTransportFailure() calls stay unconditional), notifyDataClean() also has ad
        // hoc callers whose retries are not part of that cycle and would otherwise pump up the same
        // shared streak faster than the cycle itself fails, causing it to falsely read as past
        // tolerance on its very next attempt.
        const unsigned int localTransportFailures = trackConsecutiveFailures ? trackLocalTransportFailure(stopped) : 0;
        return {false, "Failed to reach the sync intake socket.", stopped, false,
                localTransportFailures, false, true};
    }

    // Reaching past the check above means the local transport is currently available; whatever
    // streak of failures to reach it was building has ended.
    m_consecutiveLocalTransportFailures.store(0, std::memory_order_relaxed);

    clearSyncState();

    // Create PersistedData vector for DataClean messages
    std::vector<PersistedData> dataToSync;

    dataToSync.reserve(indices.size());

    for (size_t i = 0; i < indices.size(); ++i)
    {
        PersistedData item;
        item.seq = i;
        item.index = indices[i];
        // id, data, and operation are not used for DataClean messages
        dataToSync.push_back(std::move(item));
    }

    SessionContent content;
    content.mode = Mode::DELTA;
    content.indices = indices;
    content.option = option;
    content.dataCleans = std::move(dataToSync);
    bool success = runSession(content);

    try
    {
        if (success)
        {
            if (!m_persistentQueue)
            {
                throw std::runtime_error("notifyDataClean() requires a persistent queue. Initialize AgentSyncProtocol with a valid dbPath.");
            }

            m_logger(LOG_DEBUG, "DataClean notification completed successfully. Clearing local database.");

            // Clear the local database after successful notification
            for (const auto& index : indices)
            {
                m_persistentQueue->clearItemsByIndex(index);
                clearMismatchProgress(index);
            }
        }
        else
        {
            m_logger(LOG_DEBUG, "DataClean notification failed.");
        }
    }
    catch (const std::exception& e)
    {
        m_logger(LOG_ERROR, std::string("Failed to clear local database: ") + e.what());
        success = false;
    }

    std::string failureReason;
    bool managerNotReady = false;
    bool awaitingPrerequisite = false;
    {
        // Same unlocked-read race as synchronizeModule(); see the comment there. (CID 562619)
        std::lock_guard<std::mutex> lock(m_syncState.mtx);
        failureReason = determineSyncFailureReasonBasedOnSyncResult(m_syncState.lastSyncResult, m_isFeedBased,
                                                                    m_syncState.lastSyncFailureBody,
                                                                    m_syncState.sentFeedOffset);
        managerNotReady = m_syncState.lastSyncManagerNotReady;
        awaitingPrerequisite = m_syncState.lastSyncAwaitingPrerequisite;
    }
    // Report whether a stop was requested so the caller can demote an expected
    // shutdown-time failure from WARNING to INFO/DEBUG.
    // (shouldStop() reads m_stopRequested, which clearSyncState() does not touch.)
    const bool stopped = shouldStop();
    // Only feed the shared consecutive-failure streak when the caller opted in: unlike
    // synchronizeModule(), notifyDataClean() has ad hoc callers (policy-removal cleanup, the
    // public C-facing wrapper) whose retries are not part of the periodic sync cycle and would
    // otherwise skew the tolerance window synchronizeModule() relies on for its own log-level
    // decision. (#38579)
    const unsigned int consecutiveFailures = trackConsecutiveFailures ? trackSyncOutcome(success, stopped) : 0;
    clearSyncState();
    return {success, std::move(failureReason), stopped, managerNotReady, consecutiveFailures, awaitingPrerequisite};
}

flatbuffers::Offset<Wazuh::SyncSchema::Start> AgentSyncProtocol::waitMetadataAndBuildStart(
    flatbuffers::FlatBufferBuilder& builder,
    Mode mode,
    const std::vector<std::string>& uniqueIndices,
    Option option,
    std::optional<uint64_t> globalVersion)
{
    // Declare metadata variables outside try block for proper cleanup in catch
    agent_metadata_t metadata{};
    bool has_metadata = false;

    try
    {
        // Create module name string
        auto module = builder.CreateString(m_moduleName);

        // Translate DB mode to Schema mode
        const auto protocolMode = toProtocolMode(mode);

        // Wait until metadata is available or stop is requested
        {
            bool logged = false;
            std::unique_lock<std::mutex> lock(m_syncState.mtx);

            while ((has_metadata = (metadata_provider_get(&metadata) == 0)) == false)
            {
                if (m_stopRequested.load(std::memory_order_acquire))
                {
                    return 0;
                }

                if (!logged)
                {
                    m_logger(LOG_DEBUG,
                             "Metadata not available from provider. Agent-info may not be initialized yet. Waiting...");
                    logged = true;
                }

                m_syncState.cv.waitFor(lock, std::chrono::seconds(1));
            }
        }

        // Create groups vector from metadata
        std::vector<flatbuffers::Offset<flatbuffers::String>> groups_vec;

        if (metadata.groups && metadata.groups_count > 0)
        {
            for (size_t i = 0; i < metadata.groups_count; ++i)
            {
                groups_vec.push_back(builder.CreateString(metadata.groups[i]));
            }
        }
        else
        {
            m_logger(LOG_DEBUG, "No groups available in metadata. Waiting for the server to synchronize the groups. Cannot proceed with synchronization.");
            {
                // Unlocked writes here would race applyHttpResult() on the
                // response thread, which can still write these same fields
                // while phase is WaitingResponse. (CID 562608)
                std::lock_guard<std::mutex> lock(m_syncState.mtx);
                m_syncState.lastSyncResult = SyncResult::NO_GROUPS_ERROR;
                m_syncState.lastSyncAwaitingPrerequisite = true;
            }

            if (has_metadata)
            {
                metadata_provider_free_metadata(&metadata);
            }

            return 0;
        }

        // A VD (VDFirst/VDSync) sync is NOT gated on having a feed offset. The offset is
        // reported verbatim -- 0 included, which is what it reads as until the manager sends
        // one -- and the decision about what to do with a session that does not match the
        // node's own feed belongs to the manager: it answers 503 + Retry-After while its feed
        // is still loading, and accepts the session (indexing the inventory without scanning
        // it) when its scanner is not running at all. Deferring here instead would make the
        // agent guess between those two from the same value, and a manager with vulnerability
        // detection disabled would never index the agent's packages (#38599).
        m_logger(LOG_DEBUG, "Metadata available. Proceed with synchronization.");

        // Create flatbuffer strings from metadata
        auto architecture = builder.CreateString(metadata.architecture);
        auto hostname = builder.CreateString(metadata.hostname);
        auto osname = builder.CreateString(metadata.os_name);
        auto ostype = builder.CreateString(metadata.os_type);
        auto osplatform = builder.CreateString(metadata.os_platform);
        auto osversion = builder.CreateString(metadata.os_version);
        auto agentversion = builder.CreateString(metadata.agent_version);
        auto agentname = builder.CreateString(metadata.agent_name);
        // The manager requires this to be, byte for byte, the id remoted authenticated, and that id is
        // canonical ("001"): JwtSigner canonicalizes this same client.keys text. A client.keys written
        // with another spelling ("0001") must still synchronize, so the claim goes out in that same
        // canonical form. Anything that is not an id goes out verbatim, and the manager rejects it.
        const auto canonicalAgentId = jwt_profile::v1::CanonicalAgentId::parse(metadata.agent_id);
        auto agentid =
            builder.CreateString(canonicalAgentId ? canonicalAgentId->text() : std::string {metadata.agent_id});
        auto clustername = builder.CreateString(metadata.cluster_name);

        auto groups = builder.CreateVector(groups_vec);

        // Create index vector from uniqueIndices parameter
        std::vector<flatbuffers::Offset<flatbuffers::String>> index_vec;

        for (const auto& idx : uniqueIndices)
        {
            index_vec.push_back(builder.CreateString(idx));
        }

        auto indices = builder.CreateVector(index_vec);

        Wazuh::SyncSchema::StartBuilder startBuilder(builder);
        startBuilder.add_module_(module);
        startBuilder.add_mode(protocolMode);
        startBuilder.add_index(indices);

        // Translate Option enum to Schema Option
        startBuilder.add_option(toProtocolOption(option));

        startBuilder.add_architecture(architecture);
        startBuilder.add_hostname(hostname);
        startBuilder.add_osname(osname);
        startBuilder.add_osplatform(osplatform);
        startBuilder.add_ostype(ostype);
        startBuilder.add_osversion(osversion);
        startBuilder.add_agentversion(agentversion);
        startBuilder.add_agentname(agentname);
        startBuilder.add_agentid(agentid);
        startBuilder.add_groups(groups);
        startBuilder.add_cluster_name(clustername);

        // Only add global_version if provided
        if (globalVersion.has_value())
        {
            startBuilder.add_global_version(globalVersion.value());
        }

        // feed_offset is only meaningful for VD syncs; the gate above already guarantees
        // it is non-zero whenever this is reached for a VD option. Gating on `option`
        // rather than "field non-zero" matters because 0 is the flatbuffers scalar
        // default -- indistinguishable from absent to a consumer that doesn't check it.
        if (isUncappedSyncOption(option))
        {
            startBuilder.add_feed_offset(metadata.vd_feed_offset);

            std::lock_guard<std::mutex> lock(m_syncState.mtx);
            m_syncState.sentFeedOffset = metadata.vd_feed_offset;
        }

        auto startOffset = startBuilder.Finish();

        if (has_metadata)
        {
            metadata_provider_free_metadata(&metadata);
        }

        return startOffset;
    }
    catch (const std::exception& e)
    {
        // Clean up metadata on exception
        if (has_metadata)
        {
            metadata_provider_free_metadata(&metadata);
        }

        m_logger(LOG_ERROR, std::string("Exception when building the Start message: ") + e.what());
    }

    return 0;
}

uint64_t AgentSyncProtocol::nextSessionId()
{
    // The manager used to hand the session id back in the StartAck. With one
    // message and one response there is no handshake to carry it, so the agent
    // picks it; a retried session reuses the same value and the manager dedups
    // on it. Microseconds since the epoch leave room for a counter in the low
    // bits, so two sessions started in the same microsecond still differ.
    static std::atomic<uint64_t> counter {0};
    const auto now = std::chrono::duration_cast<std::chrono::microseconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                     .count();
    return (static_cast<uint64_t>(now) << 12) | (counter.fetch_add(1) & 0xFFF);
}

std::vector<uint8_t> AgentSyncProtocol::buildFullSessionMessage(const SessionContent& content)
{
    try
    {
        flatbuffers::FlatBufferBuilder builder;

        // Every nested table has to be finished before the parent builder opens,
        // so Start and all the item vectors are built up front.
        const auto startOffset = waitMetadataAndBuildStart(builder,
                                                           content.mode,
                                                           content.indices,
                                                           content.option,
                                                           content.globalVersion);

        if (startOffset.IsNull())
        {
            return {};
        }

        // One batch holds the lot: the ~60 KB split existed only to fit OS_MAXSTR
        // on the DGRAM queue, and the STREAM socket has no such bound. The field
        // stays a vector so a producer may still group if it ever needs to.
        std::vector<flatbuffers::Offset<Wazuh::SyncSchema::DataValue>> valueOffsets;
        valueOffsets.reserve(content.dataValues.size());

        for (const auto& item : content.dataValues)
        {
            auto idStr = builder.CreateString(item.id);
            auto idxStr = builder.CreateString(item.index);
            auto dataVec = builder.CreateVector(
                               reinterpret_cast<const int8_t*>(item.data.data()), item.data.size());

            Wazuh::SyncSchema::DataValueBuilder dataValueBuilder(builder);
            dataValueBuilder.add_id(idStr);
            dataValueBuilder.add_index(idxStr);
            dataValueBuilder.add_version(item.version);
            dataValueBuilder.add_operation((item.operation == Operation::DELETE_)
                                           ? Wazuh::SyncSchema::Operation::Delete
                                           : Wazuh::SyncSchema::Operation::Upsert);
            dataValueBuilder.add_data(dataVec);
            valueOffsets.push_back(dataValueBuilder.Finish());
        }

        std::vector<flatbuffers::Offset<Wazuh::SyncSchema::DataContext>> contextOffsets;
        contextOffsets.reserve(content.dataContexts.size());

        for (const auto& item : content.dataContexts)
        {
            auto idStr = builder.CreateString(item.id);
            auto idxStr = builder.CreateString(item.index);
            auto dataVec = builder.CreateVector(
                               reinterpret_cast<const int8_t*>(item.data.data()), item.data.size());

            Wazuh::SyncSchema::DataContextBuilder dataContextBuilder(builder);
            dataContextBuilder.add_id(idStr);
            dataContextBuilder.add_index(idxStr);
            dataContextBuilder.add_data(dataVec);
            contextOffsets.push_back(dataContextBuilder.Finish());
        }

        std::vector<flatbuffers::Offset<Wazuh::SyncSchema::DataClean>> cleanOffsets;
        cleanOffsets.reserve(content.dataCleans.size());

        for (const auto& item : content.dataCleans)
        {
            auto idxStr = builder.CreateString(item.index);

            Wazuh::SyncSchema::DataCleanBuilder dataCleanBuilder(builder);
            dataCleanBuilder.add_index(idxStr);
            cleanOffsets.push_back(dataCleanBuilder.Finish());
        }

        // An integrity check always covers a single index/module (see requiresFullSync()),
        // so content.checksums never holds more than one entry.
        flatbuffers::Offset<Wazuh::SyncSchema::ChecksumModule> checksumOffset;
        bool hasChecksum = false;

        if (!content.checksums.empty())
        {
            const auto& entry = content.checksums.front();
            auto idxStr = builder.CreateString(entry.index);
            auto checksumStr = builder.CreateString(entry.checksum);

            Wazuh::SyncSchema::ChecksumModuleBuilder checksumBuilder(builder);
            checksumBuilder.add_index(idxStr);
            checksumBuilder.add_checksum(checksumStr);
            checksumOffset = checksumBuilder.Finish();
            hasChecksum = true;
        }

        // A session carries exactly one of these: a data sync (values and/or
        // contexts), a clean notification, or a checksum check - never a mix,
        // so the three go through one union instead of three optional fields.
        Wazuh::SyncSchema::SessionPayload payloadType = Wazuh::SyncSchema::SessionPayload::NONE;
        flatbuffers::Offset<void> payloadOffset;

        if (!cleanOffsets.empty())
        {
            auto itemsVec = builder.CreateVector(cleanOffsets);
            Wazuh::SyncSchema::CleansBuilder cleansBuilder(builder);
            cleansBuilder.add_items(itemsVec);
            payloadOffset = cleansBuilder.Finish().Union();
            payloadType = Wazuh::SyncSchema::SessionPayload::Cleans;
        }
        else if (hasChecksum)
        {
            payloadOffset = checksumOffset.Union();
            payloadType = Wazuh::SyncSchema::SessionPayload::ChecksumModule;
        }
        else if (!valueOffsets.empty() || !contextOffsets.empty())
        {
            auto valuesVec = builder.CreateVector(valueOffsets);
            auto contextsVec = builder.CreateVector(contextOffsets);
            Wazuh::SyncSchema::SyncDataBuilder syncDataBuilder(builder);
            syncDataBuilder.add_values(valuesVec);
            syncDataBuilder.add_contexts(contextsVec);
            payloadOffset = syncDataBuilder.Finish().Union();
            payloadType = Wazuh::SyncSchema::SessionPayload::SyncData;
        }

        Wazuh::SyncSchema::FullSessionBuilder fullSessionBuilder(builder);
        fullSessionBuilder.add_start(startOffset);

        if (payloadType != Wazuh::SyncSchema::SessionPayload::NONE)
        {
            fullSessionBuilder.add_payload_type(payloadType);
            fullSessionBuilder.add_payload(payloadOffset);
        }

        const auto fullSessionOffset = fullSessionBuilder.Finish();

        auto message = Wazuh::SyncSchema::CreateMessage(
                           builder, Wazuh::SyncSchema::MessageType::FullSession, fullSessionOffset.Union());
        builder.Finish(message);

        const uint8_t* bufferPtr = builder.GetBufferPointer();
        return {bufferPtr, bufferPtr + builder.GetSize()};
    }
    catch (const std::exception& e)
    {
        m_logger(LOG_ERROR, std::string("Exception when building the FullSession message: ") + e.what());
        std::lock_guard<std::mutex> lock(m_syncState.mtx);
        m_syncState.lastSyncResult = SyncResult::COMMUNICATION_ERROR;
    }

    return {};
}

bool AgentSyncProtocol::runSession(const SessionContent& content)
{
    const uint64_t session = nextSessionId();

    {
        std::lock_guard<std::mutex> lock(m_syncState.mtx);
        m_syncState.phase = SyncPhase::WaitingResponse;
        m_syncState.responseReceived = false;
        m_syncState.syncFailed = false;
        // Record the session ID so applyHttpResult() can reject stale HCRESULT
        // callbacks that arrive after a timeout and a subsequent session start.
        m_syncState.currentSession = session;
        m_syncState.sentFeedOffset.reset();
    }

    const auto message = buildFullSessionMessage(content);

    if (message.empty())
    {
        // lastSyncResult is already set (NO_GROUPS_ERROR, or the catch below).
        return false;
    }

    m_logger(LOG_DEBUG_VERBOSE,
             "Sending session " + std::to_string(session) + " as one message (" +
             std::to_string(message.size()) + " bytes).");

    // A refused hand-off usually means the intake socket is briefly down (agentd
    // restart); a short backoff and a small number of retries avoid burning the
    // budget in a tight connect-refusal burst. The wait uses the state cv so a
    // stop() call cuts it short.
    constexpr auto RESEND_BACKOFF = std::chrono::seconds(1);

    for (unsigned int attempt = 0; attempt <= SYNC_HANDOFF_RETRIES; ++attempt)
    {
        if (shouldStop())
        {
            return false;
        }

        if (!m_syncTransport->sendSession(session, message))
        {
            m_logger(LOG_DEBUG, "Failed to hand session " + std::to_string(session) + " to the agent.");

            std::unique_lock<std::mutex> lock(m_syncState.mtx);
            m_syncState.cv.waitFor(lock, RESEND_BACKOFF, [&]
            {
                return shouldStop();
            });
            continue;
        }

        // Session successfully handed off to the transport. The HTTPS client now
        // owns the send and will fire on_sync_response for EVERY outcome (200,
        // error, timeout, abort) WITHIN wazuh-agentd, but that result still has to
        // cross the bridge and a module-local socket to reach this wait, and that
        // hop can silently drop it. SESSION_RESPONSE_TIMEOUT is a safety net for
        // that case, not a normal-path timeout. shouldStop() (agent shutdown)
        // still interrupts the wait early; either way, items are reset to PENDING
        // and the next periodic cycle retries them.
        std::unique_lock<std::mutex> lock(m_syncState.mtx);
#ifdef WAZUH_UNIT_TESTING
        const auto waitTimeout = std::chrono::seconds(2);
#else
        const auto waitTimeout = SESSION_RESPONSE_TIMEOUT;
#endif
        const bool conditionMet = m_syncState.cv.waitFor(lock, waitTimeout, [&]
        {
            return m_syncState.responseReceived || m_syncState.syncFailed || shouldStop();
        });

        if (!conditionMet)
        {
            m_logger(LOG_WARNING, "Session " + std::to_string(session) + " got no response within " +
                     std::to_string(std::chrono::duration_cast<std::chrono::seconds>(waitTimeout).count()) +
                     "s; treating as failed so the next cycle can retry.");
            m_syncState.lastSyncResult = SyncResult::END_TIMEOUT_ERROR;
            m_syncState.lastSyncManagerNotReady = true;
        }

        if (m_syncState.syncFailed)
        {
            m_logger(LOG_DEBUG, "Synchronization failed: Manager reported an error status.");
            return false;
        }

        if (m_syncState.responseReceived)
        {
            return true;
        }

        return false; // Woken by stop(), or by the SESSION_RESPONSE_TIMEOUT safety net.
    }

    // All hand-off attempts failed: the local sync intake is unavailable.
    std::lock_guard<std::mutex> lock(m_syncState.mtx);
    m_syncState.lastSyncResult = SyncResult::COMMUNICATION_ERROR;
    return false;
}

bool AgentSyncProtocol::parseResponseBuffer(const uint8_t* data, size_t length)
{
    if (!data)
    {
        m_logger(LOG_ERROR, "Invalid buffer received.");
        return false;
    }

    try
    {
        // Every sync outcome (success or failure) arrives this way now - there is no
        // FlatBuffer response message anymore (no EndAck, no per-item acks): the manager
        // answers a /stateful session with a single HTTP response, routed here as
        // "HCRESULT:<session>:<http_code>:<body>". The body is the manager's raw JSON
        // response (may be empty) and may itself contain colons, so only the first two
        // colons are parsed as delimiters.
        if (length < HTTP_RESULT_PREFIX.size() ||
                std::memcmp(data, HTTP_RESULT_PREFIX.data(), HTTP_RESULT_PREFIX.size()) != 0)
        {
            m_logger(LOG_ERROR, "Response buffer is not an HCRESULT payload.");
            return false;
        }

        const std::string remainder(reinterpret_cast<const char*>(data) + HTTP_RESULT_PREFIX.size(),
                                    length - HTTP_RESULT_PREFIX.size());
        const auto firstColon = remainder.find(':');
        const auto secondColon =
            (firstColon == std::string::npos) ? std::string::npos : remainder.find(':', firstColon + 1);

        if (firstColon == std::string::npos || secondColon == std::string::npos)
        {
            m_logger(LOG_ERROR, "Malformed HCRESULT payload.");
            return false;
        }

        const uint64_t receivedSession = std::stoull(remainder.substr(0, firstColon));
        const int httpCode = std::stoi(remainder.substr(firstColon + 1, secondColon - firstColon - 1));
        const std::string_view body(remainder.data() + secondColon + 1, remainder.size() - secondColon - 1);
        return applyHttpResult(httpCode, body, receivedSession);
    }
    catch (const std::exception& e)
    {
        m_logger(LOG_ERROR, std::string("Exception while parsing response buffer: ") + e.what());
        return false;
    }
}

bool AgentSyncProtocol::applyHttpResult(int httpCode, std::string_view body, uint64_t expectedSession)
{
    std::lock_guard<std::mutex> lock(m_syncState.mtx);

    // A response that no longer applies (nothing in flight, or it belongs to a
    // previous/timed-out session) is an expected race, not a parse failure: return
    // true so the C-level receiver (wm_sca.c et al.) does not log it as an error.
    if (m_syncState.phase != SyncPhase::WaitingResponse)
    {
        m_logger(LOG_DEBUG, "Discarded response code: protocol is not waiting for a sync answer.");
        return true;
    }

    // Transport-level session correlation: reject responses that do not belong to the
    // session in flight, such as one for a previous (timed-out) session. Every session
    // id the agent picks is non-zero (nextSessionId()) and the bridge always forwards
    // it, so a result for session 0 cannot be a real answer and is rejected as well.
    if (expectedSession != m_syncState.currentSession)
    {
        m_logger(LOG_DEBUG,
                 "Discarded stale HCRESULT: received session " +
                 std::to_string(expectedSession) +
                 " does not match current session " +
                 std::to_string(m_syncState.currentSession) + ".");
        return true;
    }

    // The HTTP status code determines the outcome; the body (already valid JSON text
    // from the manager) only refines it -- which mismatch a 409 is, whether a 503 is the
    // vulnerability feed still loading -- and gives logging context.
    // Any 2xx is success, not just 200: the /stateful contract already documents a
    // future 202 (queued-processing endpoint) as a deliberate accepted-but-not-200
    // answer (see syncEndpoint.cpp), and this must not fall into the default
    // protocol-error branch below when the manager starts sending it.
    if (httpCode >= 200 && httpCode < 300)
    {
        m_syncState.lastSyncResult = SyncResult::SUCCESS;
        m_syncState.responseReceived = true;
        m_syncState.cv.notifyAll();
        m_logger(LOG_DEBUG, "Sync response received with success status: " + std::string(body));
        return true;
    }

    m_syncState.syncFailed = true;

    switch (httpCode)
    {
        case 409: // checksum_mismatch: full resync will be triggered by the caller.
            m_syncState.lastSyncResult = SyncResult::CHECKSUM_ERROR;
            m_syncState.lastSyncFailureBody = std::string(body);
            m_logger(LOG_DEBUG, "Checksum mismatch detected by manager (409): " + std::string(body));
            break;

        case 413: // Session larger than the manager's total in-flight budget. Not split: it is
            // retried on the next cycle and keeps failing while it stays over the budget.
            m_syncState.lastSyncResult = SyncResult::PAYLOAD_TOO_LARGE;
            m_logger(LOG_WARNING, "Session rejected as too large by the manager (413): " + std::string(body));
            break;

        case 503: // Manager not ready (indexer down, at capacity, shutting down, or a VD
            // feed still downloading): retried on the next cycle either way.
            applyServiceUnavailable(body);
            break;

        case 415: // Compression rejected. The agent's own RetrySender already reports this
            // to the shared CompressionGate and retries once, uncompressed, within the same
            // send() call -- this case is defense-in-depth for the rare compound failure
            // where that one-shot retry doesn't land within the attempt budget. Treated as
            // retryable, not a protocol violation: the manager will accept the next attempt
            // once RetrySender's gate has disabled compression agent-wide.
            m_syncState.lastSyncResult = SyncResult::COMMUNICATION_ERROR;
            m_syncState.lastSyncManagerNotReady = true;
            m_logger(LOG_DEBUG, "Manager rejected the compressed encoding (415): " + std::string(body));
            break;

        case 0: // No HTTP response at all (timeout/connect/TLS failure/abort).
            m_syncState.lastSyncResult = SyncResult::COMMUNICATION_ERROR;
            m_syncState.lastSyncManagerNotReady = true;
            m_logger(LOG_DEBUG, "No HTTP response received for the sync session.");
            break;

        default: // 400/403/500 and anything else: a protocol-level failure the caller
            // does not blindly retry with identical bytes.
            m_syncState.lastSyncResult = SyncResult::PROTOCOL_ERROR;
            m_logger(LOG_DEBUG,
                     "Manager reported a protocol error (" + std::to_string(httpCode) + "): " +
                     std::string(body));
            break;
    }

    m_syncState.cv.notifyAll();
    return true;
}

void AgentSyncProtocol::applyServiceUnavailable(std::string_view body)
{
    m_syncState.lastSyncManagerNotReady = true;

    // The feed is the one cause the body tells apart: it is expected on every new manager and must
    // not be reported as a communication failure (#40683).
    if (isFeedNotReadyBody(body))
    {
        m_syncState.lastSyncResult = SyncResult::FEED_NOT_READY;
        m_logger(LOG_DEBUG, "Manager's vulnerability feed is not ready (503): " + std::string(body));
        return;
    }

    m_syncState.lastSyncResult = SyncResult::COMMUNICATION_ERROR;
    m_logger(LOG_DEBUG, "Manager reported not ready (503): " + std::string(body));
}

void AgentSyncProtocol::clearSyncState()
{
    std::lock_guard<std::mutex> lock(m_syncState.mtx);
    m_syncState.reset();
}

Wazuh::SyncSchema::Mode AgentSyncProtocol::toProtocolMode(Mode mode) const
{
    static const std::unordered_map<Mode, Wazuh::SyncSchema::Mode> modeMap =
    {
        {Mode::DELTA, Wazuh::SyncSchema::Mode::ModuleDelta},
        {Mode::CHECK, Wazuh::SyncSchema::Mode::ModuleCheck},
        {Mode::METADATA_DELTA, Wazuh::SyncSchema::Mode::MetadataDelta},
        {Mode::METADATA_CHECK, Wazuh::SyncSchema::Mode::MetadataCheck},
        {Mode::GROUP_DELTA, Wazuh::SyncSchema::Mode::GroupDelta},
        {Mode::GROUP_CHECK, Wazuh::SyncSchema::Mode::GroupCheck}
    };

    if (const auto it = modeMap.find(mode); it != modeMap.end())
    {
        return it->second;
    }

    throw std::invalid_argument("Unknown Mode value: " + std::to_string(static_cast<int>(mode)));
}

Wazuh::SyncSchema::Option AgentSyncProtocol::toProtocolOption(Option option) const
{
    static const std::unordered_map<Option, Wazuh::SyncSchema::Option> optionMap =
    {
        {Option::SYNC, Wazuh::SyncSchema::Option::Sync},
        {Option::VDFIRST, Wazuh::SyncSchema::Option::VDFirst},
        {Option::VDSYNC, Wazuh::SyncSchema::Option::VDSync},
    };

    if (const auto it = optionMap.find(option); it != optionMap.end())
    {
        return it->second;
    }

    throw std::invalid_argument("Unknown Option value: " + std::to_string(static_cast<int>(option)));
}

std::vector<PersistedData> AgentSyncProtocol::fetchPendingItems(bool onlyDataValues)
{
    try
    {
        if (!m_persistentQueue)
        {
            throw std::runtime_error("fetchPendingItems() requires a persistent queue. Initialize AgentSyncProtocol with a valid dbPath.");
        }

        return m_persistentQueue->fetchPendingItems(onlyDataValues);
    }
    catch (const std::exception& e)
    {
        m_logger(LOG_ERROR, std::string("Failed to fetch pending items: ") + e.what());
        return std::vector<PersistedData>();
    }
}

void AgentSyncProtocol::clearAllDataContext()
{
    try
    {
        if (!m_persistentQueue)
        {
            throw std::runtime_error("clearAllDataContext() requires a persistent queue. Initialize AgentSyncProtocol with a valid dbPath.");
        }

        m_persistentQueue->clearAllDataContext();
    }
    catch (const std::exception& e)
    {
        m_logger(LOG_ERROR, std::string("Failed to clear DataContext items: ") + e.what());
    }
}

void AgentSyncProtocol::deleteDatabase()
{
    try
    {
        if (!m_persistentQueue)
        {
            throw std::runtime_error("deleteDatabase() requires a persistent queue. Initialize AgentSyncProtocol with a valid dbPath.");
        }

        m_persistentQueue->deleteDatabase();
    }
    catch (const std::exception& e)
    {
        m_logger(LOG_ERROR, std::string("Failed to delete database: ") + e.what());
    }
}

void AgentSyncProtocol::stop()
{
    m_stopRequested.store(true, std::memory_order_release);

    // Wake up any threads waiting on the condition variable to check the stop flag
    // This prevents crashes when the object is destroyed while waiting
    {
        std::lock_guard<std::mutex> lock(m_syncState.mtx);
        m_syncState.cv.notifyAll();
    }

    m_logger(LOG_DEBUG, "Stop requested for sync protocol.");
}

void AgentSyncProtocol::reset()
{
    m_stopRequested.store(false, std::memory_order_release);
    m_logger(LOG_DEBUG, "Reset stop flag for sync protocol.");
}

bool AgentSyncProtocol::shouldStop() const
{
    return m_stopRequested.load(std::memory_order_acquire);
}
