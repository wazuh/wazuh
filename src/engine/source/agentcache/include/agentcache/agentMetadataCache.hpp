// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _AGENTCACHE_AGENT_METADATA_CACHE_HPP
#define _AGENTCACHE_AGENT_METADATA_CACHE_HPP

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <agentcache/canonicalAgentId.hpp>
#include <agentcache/identityError.hpp>
#include <base/json.hpp>
#include <base/logging.hpp>
#include <fastmetrics/iMetric.hpp>
#include <fastmetrics/metric_names.hpp>
#include <fastmetrics/registry.hpp>
#include <rapidjson/document.h>

namespace agentcache
{

/// Retained-cache limits; zero independently disables each constraint.
struct Limits
{
    static constexpr std::size_t MAX_ENTRIES =
        std::min<std::uint64_t>(std::numeric_limits<std::size_t>::max(), std::uint64_t {1} << 32);
    static constexpr std::size_t MAX_BYTES =
        std::min<std::uint64_t>(std::numeric_limits<std::size_t>::max(), std::uint64_t {1} << 40);

    std::size_t maxEntries {0};
    std::size_t maxBytes {0};
};

/// Validate periodic cleanup before handing the interval to the scheduler (zero means one-shot there).
inline std::size_t validateCleanInterval(std::size_t seconds)
{
    if (seconds == 0 || seconds > 86400)
    {
        throw std::invalid_argument(
            "analysisd.agent_metadata_cache_clean_interval must be between 1 and 86400 seconds");
    }
    return seconds;
}

/**
 * @brief Thread-safe cache for parsed agent metadata (header JSON).
 *
 * When many small batches arrive for the same agent, each batch carries an identical
 * header JSON string.  Parsing each one into a json::Json object is expensive because
 * RapidJSON allocates a memory pool (growing in ~64 KB chunks) per Document.  This cache
 * deduplicates headers by agent ID, returning a shared_ptr to an already-parsed header
 * when the content has not changed. Headers use json::Json::compact; their actual pool
 * capacity is included in the retained-byte accounting.
 *
 * Lookups are O(1) by canonical agent ID, followed by a full header-byte comparison. A hit
 * reuses a document already validated for that ID. Exactly one entry is kept per agent — a
 * new valid header replaces the previous one if it fits the configured limits. A valid header
 * that does not fit is returned without retention; an older entry for that agent is removed.
 * Admission does not evict unrelated agents. Only the TTL sweep evicts stale entries.
 *
 * Accounted bytes include header/id lengths, document pool capacity and a fixed entry overhead.
 * They exclude allocator rounding, spare string capacities, map buckets, pool bookkeeping,
 * transient candidates and documents held by callers after removal. This is not a process-memory
 * limit: concurrent parsing and returned shared pointers can keep additional memory alive.
 *
 * Thread safety: multiple readers can call getOrParse() concurrently under a shared lock;
 * the per-entry last-used timestamp is a relaxed atomic so it can be refreshed without an
 * exclusive lock.  Inserts, replacements and eviction take an exclusive lock.
 *
 * Metrics: the cache records its own fastmetrics counters (hits, insertions, updates, evictions and capacity bypasses).
 * This requires fastmetrics::registerManager() to have been called beforehand. Retained usage and configured limits are
 * exposed as pull metrics via registerCacheMetrics().
 */
class AgentMetadataCache
{
public:
    /**
     * @brief Outcome of a getOrParse() call against the cache.
     */
    enum class Operation
    {
        Retrieved,        ///< An entry with identical content already existed (cache hit, no parse).
        Inserted,         ///< No previous entry for this agent; a newly parsed one was stored.
        Updated,          ///< The agent had a different header; its entry was replaced.
        BypassedCapacity, ///< Valid metadata returned without retention because admission did not fit.
    };

    /// Result of getOrParse(): the shared header plus what happened in the cache.
    using GetResult = std::pair<std::shared_ptr<const json::Json>, Operation>;
    using ClockFn = std::function<std::chrono::steady_clock::time_point()>;

    /**
     * @brief Construct the cache with a given time-to-live for entries.
     * @param ttl Entries not accessed within this duration are eligible for eviction.
     * @param limits Entry/byte limits, each zero for unlimited; bounded by Limits::MAX_ENTRIES/MAX_BYTES.
     * @param clock Clock used to timestamp entries and calculate TTL expiry.
     *
     * @note fastmetrics::registerManager() must have been called before construction, as the
     *       cache resolves its metric counters from the metrics manager.
     */
    explicit AgentMetadataCache(
        std::chrono::seconds ttl, Limits limits = {}, ClockFn clock = []() { return std::chrono::steady_clock::now(); })
        : m_limits(limits)
        , m_ttl(ttl)
        , m_clock(std::move(clock))
        , m_hitsCounter(fastmetrics::manager().getOrCreateCounter(fastmetrics::names::AGENT_CACHE_HITS))
        , m_insertionsCounter(fastmetrics::manager().getOrCreateCounter(fastmetrics::names::AGENT_CACHE_INSERTIONS))
        , m_updatesCounter(fastmetrics::manager().getOrCreateCounter(fastmetrics::names::AGENT_CACHE_UPDATES))
        , m_evictionsCounter(fastmetrics::manager().getOrCreateCounter(fastmetrics::names::AGENT_CACHE_EVICTIONS))
        , m_bypassEntriesCounter(
              fastmetrics::manager().getOrCreateCounter(fastmetrics::names::AGENT_CACHE_BYPASS_MAX_ENTRIES))
        , m_bypassBytesCounter(
              fastmetrics::manager().getOrCreateCounter(fastmetrics::names::AGENT_CACHE_BYPASS_MAX_BYTES))
        , m_droppedMembersCounter(
              fastmetrics::manager().getOrCreateCounter(fastmetrics::names::AGENT_CACHE_DROPPED_MEMBERS))
    {
        if (ttl <= std::chrono::seconds(0) || ttl > std::chrono::seconds(3600 * 24)) // 1 day
        {
            throw std::invalid_argument("analysisd.agent_metadata_cache_ttl must be between 1 and 86400 seconds");
        }
        if (!m_clock)
        {
            throw std::invalid_argument("AgentMetadataCache: clock function must be valid");
        }
        if (limits.maxEntries > Limits::MAX_ENTRIES)
        {
            throw std::invalid_argument("analysisd.agent_metadata_cache_max_entries must be between 0 and "
                                        + std::to_string(Limits::MAX_ENTRIES));
        }
        if (limits.maxBytes > Limits::MAX_BYTES)
        {
            throw std::invalid_argument("analysisd.agent_metadata_cache_max_bytes must be between 0 and "
                                        + std::to_string(Limits::MAX_BYTES));
        }
        m_byId.reserve(CACHE_INITIAL_CAPACITY);
    }

    /// Outcome of the byte-limit check for one admission.
    struct ByteFit
    {
        bool fits;          ///< The candidate can be retained within the byte limit.
        bool countAsBypass; ///< A refusal that agent.cache.bypass.max_bytes must count.
    };

    /**
     * @brief Decide whether @p candidate more bytes fit next to @p retained under @p maxBytes (0 = unlimited).
     *
     * A total that cannot be represented never fits. It is counted as a byte-limit bypass only when a
     * byte limit is configured, so the metric keeps meaning "refused because of max_bytes".
     */
    static ByteFit fitsBytes(std::size_t retained, std::optional<std::size_t> candidate, std::size_t maxBytes)
    {
        const auto total = candidate ? checkedAdd(retained, *candidate) : std::nullopt;
        if (!total)
        {
            return {false, maxBytes != 0};
        }
        if (maxBytes == 0)
        {
            return {true, false};
        }
        return {*total <= maxBytes, *total > maxBytes};
    }

    /**
     * @brief Look up or parse a header bound to a canonical, trusted agent ID.
     *
     * A hit requires the same ID and identical bytes. On a miss, the identity path must be unique
     * and its string value must equal the trusted ID before anything is stored. Dotted aliases of
     * that indexed identity path are rejected. Parsing and validation run outside the lock;
     * admission is double-checked under the exclusive lock.
     *
     * @param trustedAgentId Canonical identity supplied by the authenticated or local producer.
     * @param headerStr Raw JSON after "H " in the NDJson batch.
     * @param registryMetadata What the producer's own agent registry holds for the agent, as the JSON object
     * `{"name": string, "groups": [string...]}` with either member optional, or nullopt when the producer
     * authored the header itself. When given, `wazuh.agent.name` and `wazuh.agent.groups` of the returned
     * header are the object's members, and a member it lacks is absent from the header: the header's own
     * values for those two fields are never used (see applyRegistryMetadata()). A hit also requires the same
     * bytes here.
     * @return Parsed header and Retrieved, Inserted, Updated or BypassedCapacity outcome.
     * Capacity bypass still parses and validates identity; it never returns an older header.
     * @throws IdentityError On a non-canonical ID or an absent, ambiguous, non-string or mismatched
     *         identity in the header, including dotted aliases, a dotted member name that would expand
     *         into `wazuh.*` (see dottedNameReachesWazuh()), or registry metadata that is not the object
     *         described above. Existing entries remain unchanged.
     * @throws std::runtime_error On invalid JSON.
     */
    GetResult getOrParse(std::string_view trustedAgentId,
                         std::string_view headerStr,
                         std::optional<std::string_view> registryMetadata = std::nullopt)
    {
        if (!isCanonicalAgentId(trustedAgentId))
        {
            throw IdentityError("AgentMetadataCache: trusted agent ID must be canonical");
        }
        const std::string agentId(trustedAgentId);

        // Fast path: only an already validated (ID, header bytes) pair can hit.
        {
            std::shared_lock lock(m_mutex);
            auto it = m_byId.find(agentId);
            if (it != m_byId.end() && it->second->matches(headerStr, registryMetadata))
            {
                it->second->lastUsed.store(nowRep(), std::memory_order_relaxed);
                m_hitsCounter->add(1);
                return {it->second->header, Operation::Retrieved};
            }
        }

        auto document = json::Json::compact(headerStr);
        {
            std::string_view headerId;
            if (document.getUniqueString(headerId, AGENT_ID_PATH) != json::RetGet::Success)
            {
                throw IdentityError("AgentMetadataCache: missing, repeated or non-string /wazuh/agent/id in header");
            }
            if (headerId != trustedAgentId)
            {
                throw IdentityError("AgentMetadataCache: header agent ID does not match the trusted agent ID");
            }
        }

        // JSON Pointer treats dots as literal bytes, but the indexer expands them into object paths.
        // Refuse alternate identity spellings even when their values agree or are null.
        if (hasDottedIdentityAlias(document))
        {
            throw IdentityError("AgentMetadataCache: dotted alias of /wazuh/agent/id in header");
        }

        // Any other dotted member name the indexer would expand into the manager-owned wazuh.* fields.
        if (dottedNameReachesWazuh(headerStr))
        {
            throw IdentityError("AgentMetadataCache: dotted header member names must not reach wazuh.*");
        }

        // The header is merged into every event of its batches: only what describes the agent may get there. The
        // identity rules above judged the header as received; what is kept is what the events will carry.
        const auto dropped = keepAllowedMembers(document);
        if (dropped != 0)
        {
            m_droppedMembersCounter->add(dropped);
            reportDroppedMembers(dropped);
        }
        if (registryMetadata)
        {
            applyRegistryMetadata(document, *registryMetadata);
        }
        if (dropped != 0 || registryMetadata)
        {
            document = document.compact();
        }
        auto parsed = std::make_shared<const json::Json>(std::move(document));

        const auto registryBytes = registryMetadata ? registryMetadata->size() : std::size_t {0};
        const auto keyBytes = checkedAdd(headerStr.size(), registryBytes);
        const auto candidateBytes =
            keyBytes ? entryBytes(*keyBytes, agentId.size(), parsed->getAllocatedMemory()) : std::nullopt;

        // An agent that is not cached cannot be admitted while the cache is full, and nothing would
        // change: decide that under the shared lock, so the batches of agents left out do not serialise
        // against every cache hit. The snapshot may be stale by the time the caller uses it; admission
        // fairness is not guaranteed, and a later batch retries. A known agent takes the exclusive path,
        // because its replacement releases its own bytes and may fit.
        {
            std::shared_lock lock(m_mutex);
            if (m_byId.find(agentId) == m_byId.end())
            {
                const bool fitsEntries = m_limits.maxEntries == 0 || m_byId.size() < m_limits.maxEntries;
                const auto byteFit = fitsBytes(m_accountedBytes, candidateBytes, m_limits.maxBytes);
                if (!fitsEntries || !byteFit.fits)
                {
                    if (!fitsEntries)
                    {
                        m_bypassEntriesCounter->add(1);
                    }
                    if (byteFit.countAsBypass)
                    {
                        m_bypassBytesCounter->add(1);
                    }
                    reportBypass(!fitsEntries, byteFit.countAsBypass);
                    return {std::move(parsed), Operation::BypassedCapacity};
                }
            }
        }

        std::unique_lock lock(m_mutex);
        auto it = m_byId.find(agentId);
        // Another thread may have admitted the same pair while this call parsed it.
        if (it != m_byId.end() && it->second->matches(headerStr, registryMetadata))
        {
            it->second->lastUsed.store(nowRep(), std::memory_order_relaxed);
            m_hitsCounter->add(1);
            return {it->second->header, Operation::Retrieved};
        }
        const bool agentExisted = it != m_byId.end();
        const auto retainedBytes = m_accountedBytes - (agentExisted ? it->second->accountedBytes : 0);
        const auto retainedEntries = m_byId.size() - (agentExisted ? 1 : 0);
        const bool fitsEntries = retainedEntries < std::numeric_limits<std::size_t>::max()
                                 && (m_limits.maxEntries == 0 || retainedEntries < m_limits.maxEntries);
        const auto byteFit = fitsBytes(retainedBytes, candidateBytes, m_limits.maxBytes);
        if (!fitsEntries || !byteFit.fits)
        {
            if (!fitsEntries)
            {
                m_bypassEntriesCounter->add(1);
            }
            if (byteFit.countAsBypass)
            {
                m_bypassBytesCounter->add(1);
            }
            reportBypass(!fitsEntries, byteFit.countAsBypass);
            if (agentExisted)
            {
                m_byId.erase(it);
                m_accountedBytes = retainedBytes;
            }
            return {std::move(parsed), Operation::BypassedCapacity};
        }

        // Prepare all potentially throwing state before publishing a replacement. Failed allocation
        // or clock evaluation must leave the old entry and running total intact.
        auto entry =
            std::make_shared<CacheEntry>(std::move(parsed), headerStr, registryMetadata, *candidateBytes, nowRep());
        if (agentExisted)
        {
            it->second = entry;
        }
        else
        {
            m_byId.emplace(agentId, entry);
        }
        m_accountedBytes = retainedBytes + *candidateBytes; // fits ⇒ representable (fitsBytes())

        if (agentExisted)
        {
            m_updatesCounter->add(1);
        }
        else
        {
            m_insertionsCounter->add(1);
        }
        return {entry->header, agentExisted ? Operation::Updated : Operation::Inserted};
    }

    /**
     * @brief Remove entries that have not been accessed within the TTL.
     *
     * Two-phase to minimise the time the map is held under the exclusive lock, since reads
     * (getOrParse hits) are the hot path:
     *  - Phase 1 (shared lock): scan and collect the agent IDs of stale entries. Read-only, so
     *    concurrent getOrParse hits are not blocked; only the slow (insert/replace) path waits.
     *  - Phase 2 (exclusive lock): erase the collected candidates. Each is re-validated because a
     *    concurrent getOrParse may have refreshed or replaced the entry between the two phases.
     *
     * @return Number of entries evicted.
     */
    std::size_t evictStale()
    {
        const auto nowNs = nowRep();
        const auto ttlNs = std::chrono::duration_cast<std::chrono::steady_clock::duration>(m_ttl).count();

        const auto isStale = [nowNs, ttlNs](const CacheEntry& entry)
        {
            return (nowNs - entry.lastUsed.load(std::memory_order_relaxed)) > ttlNs;
        };

        // Phase 1: collect stale candidates under a shared lock (no mutation).
        std::vector<std::string> staleAgents;
        {
            std::shared_lock lock(m_mutex);
            for (const auto& [agentId, entry] : m_byId)
            {
                if (isStale(*entry))
                {
                    staleAgents.push_back(agentId);
                }
            }
        }

        if (staleAgents.empty())
        {
            return 0;
        }

        // Phase 2: erase the candidates under an exclusive lock, re-validating each (a concurrent
        // getOrParse may have refreshed its timestamp or replaced the entry since phase 1).
        std::size_t evicted = 0;
        {
            std::unique_lock lock(m_mutex);
            for (const auto& agentId : staleAgents)
            {
                auto it = m_byId.find(agentId);
                if (it == m_byId.end() || !isStale(*it->second))
                {
                    continue;
                }
                m_accountedBytes -= it->second->accountedBytes;
                m_byId.erase(it);
                ++evicted;
            }
        }

        if (evicted > 0)
        {
            m_evictionsCounter->add(evicted);
        }
        return evicted;
    }

    /**
     * @brief Return the number of cached entries (one per agent).
     */
    std::size_t size() const
    {
        std::shared_lock lock(m_mutex);
        return m_byId.size();
    }

    /// Immutable configured limits; each zero independently means unlimited.
    Limits limits() const noexcept { return m_limits; }

    /// Accounted retained state, excluding documents kept alive only by callers.
    std::size_t accountedBytes() const
    {
        std::shared_lock lock(m_mutex);
        return m_accountedBytes;
    }

    /**
     * @brief Remove all cached entries and release their accounted bytes.
     */
    void clear()
    {
        std::unique_lock lock(m_mutex);
        m_byId.clear();
        m_accountedBytes = 0;
    }

private:
    static bool hasDottedIdentityAlias(const json::Json& header)
    {
        // The indexer also accepts trailing dots on field names, so exact alias lookup is insufficient.
        const auto trimTrailingDots = [](std::string_view name)
        {
            while (!name.empty() && name.back() == '.')
            {
                name.remove_suffix(1);
            }
            return name;
        };
        static const json::PointerPath wazuhPath {"/wazuh"};
        static const json::PointerPath agentPath {"/wazuh/agent"};
        return header.anyMemberName(
                   [&](std::string_view name)
                   {
                       const auto trimmed = trimTrailingDots(name);
                       return trimmed == "wazuh.agent" || trimmed == "wazuh.agent.id"
                              || (trimmed == "wazuh" && trimmed != name);
                   })
               || header.anyMemberName(
                   [&](std::string_view name)
                   {
                       const auto trimmed = trimTrailingDots(name);
                       return trimmed == "agent.id" || (trimmed == "agent" && trimmed != name);
                   },
                   wazuhPath)
               || header.anyMemberName(
                   [&](std::string_view name) { return name != "id" && trimTrailingDots(name) == "id"; }, agentPath);
    }

    /**
     * @brief Leaves in @p header only the members a batch header may give to the events.
     *
     * What stays is the object `wazuh.agent` and the object `wazuh.cluster`, whole: the fields that describe the
     * producer. Any other member of the root or of `wazuh` goes, whatever its name or value, and so does a
     * `cluster` that is not an object. The fields the engine sets on an event (`wazuh.protocol.*`,
     * `wazuh.integration.*`, `event.*`, `@timestamp`...) can therefore not come from a header.
     *
     * The kept members are copied into a new document instead of erasing the others by name: a member name may
     * hold any byte, and nothing here has to spell one.
     *
     * @pre `/wazuh/agent/id` was read from @p header, so the root, `wazuh` and `wazuh.agent` are objects.
     * @return How many members were dropped; @p header is untouched when it is zero.
     */
    static std::size_t keepAllowedMembers(json::Json& header)
    {
        json::Json kept;
        std::size_t keptMembers = 0;
        for (const std::string_view path : {std::string_view {"/wazuh/agent"}, std::string_view {"/wazuh/cluster"}})
        {
            if (header.isObject(path))
            {
                kept.set(path, *header.getJson(path));
                ++keptMembers;
            }
        }

        // The root keeps `wazuh` alone; `wazuh` keeps the members counted above. A repeated name counts once per
        // repetition, and only its first value was copied.
        const auto dropped = (header.size("") - 1) + (header.size("/wazuh") - keptMembers);
        if (dropped != 0)
        {
            header = std::move(kept);
        }
        return dropped;
    }

    /**
     * @brief Makes `wazuh.agent.name` and `wazuh.agent.groups` of @p header what the producer's registry holds.
     *
     * The two fields say who the agent is to whoever reads its events, so when the producer names its registry's
     * values they are the only source: each member of @p registryMetadata replaces the header's, and a member
     * it lacks removes the header's (the registry vouches for nothing there, so the events carry nothing). The
     * rest of `wazuh.agent` (version, host) describes the endpoint as the agent reports it and is left as
     * received.
     *
     * @param registryMetadata JSON object with an optional string `name` and an optional array of strings
     * `groups`; other members are ignored.
     * @pre keepAllowedMembers() ran on @p header, so `wazuh.agent` is an object.
     * @throws IdentityError When @p registryMetadata is not such an object.
     */
    static void applyRegistryMetadata(json::Json& header, std::string_view registryMetadata)
    {
        constexpr std::string_view NAME_PATH {"/wazuh/agent/name"};
        constexpr std::string_view GROUPS_PATH {"/wazuh/agent/groups"};
        static const json::PointerPath registryNamePath {"/name"};

        std::optional<json::Json> registry;
        try
        {
            registry.emplace(json::Json::compact(registryMetadata));
        }
        catch (const std::exception&)
        {
            throw IdentityError("AgentMetadataCache: the registry metadata is not valid JSON");
        }
        if (!registry->isObject())
        {
            throw IdentityError("AgentMetadataCache: the registry metadata must be a JSON object");
        }

        std::optional<std::string> name;
        if (registry->exists("/name"))
        {
            std::string_view value;
            if (registry->getUniqueString(value, registryNamePath) != json::RetGet::Success)
            {
                throw IdentityError("AgentMetadataCache: 'name' in the registry metadata must be one string");
            }
            name.emplace(value);
        }

        std::optional<std::vector<std::string>> groups;
        if (registry->exists("/groups"))
        {
            const auto elements = registry->getArray("/groups");
            if (!elements)
            {
                throw IdentityError("AgentMetadataCache: 'groups' in the registry metadata must be an array");
            }
            groups.emplace();
            groups->reserve(elements->size());
            for (const auto& element : *elements)
            {
                std::string group;
                if (element.getString(group) != json::RetGet::Success)
                {
                    throw IdentityError("AgentMetadataCache: 'groups' in the registry metadata must hold only strings");
                }
                groups->push_back(std::move(group));
            }
        }

        // Erased first, so a repeated member name in the header leaves no second copy behind.
        while (header.erase(NAME_PATH))
        {
        }
        while (header.erase(GROUPS_PATH))
        {
        }
        if (name)
        {
            header.setString(*name, NAME_PATH);
        }
        if (groups)
        {
            header.setArray(GROUPS_PATH);
            for (const auto& group : *groups)
            {
                header.appendString(group, GROUPS_PATH);
            }
        }
    }

    /// Shortest gap between two warnings about members dropped from a header.
    static constexpr std::chrono::seconds DROPPED_MEMBERS_REPORT_INTERVAL {90};

    /**
     * @brief Counts the members dropped from one header and, at most once per DROPPED_MEMBERS_REPORT_INTERVAL,
     * logs how many were dropped since the previous report. Never throws: the batch is processed either way.
     */
    void reportDroppedMembers(std::size_t dropped) noexcept
    {
        m_droppedMembersSinceReport.fetch_add(dropped, std::memory_order_relaxed);
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        constexpr auto interval =
            std::chrono::duration_cast<std::chrono::steady_clock::duration>(DROPPED_MEMBERS_REPORT_INTERVAL).count();
        auto next = m_nextDroppedMembersReport.load(std::memory_order_relaxed);
        while (now >= next)
        {
            if (m_nextDroppedMembersReport.compare_exchange_weak(next, now + interval, std::memory_order_relaxed))
            {
                try
                {
                    LOG_WARNING("[AgentMetadataCache] Dropped {} member(s) from batch headers since the previous "
                                "report: a header may only carry 'wazuh.agent' and 'wazuh.cluster'.",
                                m_droppedMembersSinceReport.exchange(0, std::memory_order_relaxed));
                }
                catch (...)
                {
                }
                return;
            }
        }
    }

    /// Shortest gap between two capacity warnings.
    static constexpr std::chrono::seconds BYPASS_REPORT_INTERVAL {90};

    /**
     * @brief Counts one capacity bypass and, at most once per BYPASS_REPORT_INTERVAL, logs a warning with the
     * number of headers parsed without being retained since the previous report.
     *
     * Called with m_mutex held (shared or exclusive), so the occupancy is read directly. The throttle uses the
     * steady clock rather than the injectable one, and never throws: reporting must not turn a bypass, which
     * only costs a parse, into a failed batch.
     */
    void reportBypass(bool entriesLimited, bool bytesLimited) noexcept
    {
        if (!entriesLimited && !bytesLimited)
        {
            return;
        }
        m_bypassesSinceReport.fetch_add(1, std::memory_order_relaxed);
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        constexpr auto interval =
            std::chrono::duration_cast<std::chrono::steady_clock::duration>(BYPASS_REPORT_INTERVAL).count();
        auto next = m_nextBypassReport.load(std::memory_order_relaxed);
        while (now >= next)
        {
            if (m_nextBypassReport.compare_exchange_weak(next, now + interval, std::memory_order_relaxed))
            {
                try
                {
                    const auto limit = [](std::size_t value)
                    {
                        return value == 0 ? std::string {"unlimited"} : std::to_string(value);
                    };
                    const std::string settings = entriesLimited && bytesLimited
                                                     ? "'analysisd.agent_metadata_cache_max_entries' and "
                                                       "'analysisd.agent_metadata_cache_max_bytes'"
                                                     : (entriesLimited ? "'analysisd.agent_metadata_cache_max_entries'"
                                                                       : "'analysisd.agent_metadata_cache_max_bytes'");
                    LOG_WARNING("[AgentMetadataCache] Cache full: {} agent header(s) parsed without being retained "
                                "since the previous report (entries {}/{}, accounted bytes {}/{}). Each such "
                                "batch parses and validates its header again. Consider raising {}.",
                                m_bypassesSinceReport.exchange(0, std::memory_order_relaxed),
                                m_byId.size(),
                                limit(m_limits.maxEntries),
                                m_accountedBytes,
                                limit(m_limits.maxBytes),
                                settings);
                }
                catch (...)
                {
                }
                return;
            }
        }
    }

    friend struct AgentMetadataCacheTestAccess;
    static inline const json::PointerPath AGENT_ID_PATH {"/wazuh/agent/id"}; ///< JSON pointer path to the agent ID.
    static constexpr std::size_t CACHE_INITIAL_CAPACITY = 1024; ///< Initial capacity for the cache's index.

    std::chrono::steady_clock::rep nowRep() const { return m_clock().time_since_epoch().count(); }

    /**
     * @brief Whether a dotted member name of the header would expand into the `wazuh.*` fields.
     *
     * The header is merged into every event of its batch, and the nested `wazuh.agent.id` it carries
     * is the validated identity (the worker stamps only the timestamp, the event id and, optionally,
     * the nested cluster fields). A dotted member name ("wazuh.agent.id", "agent.id" inside `wazuh`,
     * ...) stays a literal sibling through the merge, and the indexer expands it into a second value
     * of the same field. A dotted name expands only below the object holding it, so
     * exactly two places can reach `wazuh.*`: a root member whose first segment is `wazuh`, and any
     * member inside the root `wazuh` object. Dotted names elsewhere are left alone.
     *
     * Runs on a cache miss only, after json::Json::compact() accepted the text (so it is valid JSON
     * within the engine's nesting limit). It parses the text again because json::Json exposes no recursive
     * member-name traversal; the parse is iterative and the walk uses an explicit stack.
     */
    static bool dottedNameReachesWazuh(std::string_view headerStr)
    {
        rapidjson::Document doc;
        doc.Parse<rapidjson::kParseIterativeFlag>(headerStr.data(), headerStr.size());
        if (doc.HasParseError())
        {
            return true; // Unreachable after compact() accepted it; refuse rather than trust it.
        }
        if (!doc.IsObject())
        {
            return false; // Unreachable: the id lookup already required an object.
        }

        constexpr std::string_view WAZUH {"wazuh"};
        for (auto it = doc.MemberBegin(); it != doc.MemberEnd(); ++it)
        {
            const std::string_view name {it->name.GetString(), it->name.GetStringLength()};
            const auto dot = name.find('.');
            if (dot != std::string_view::npos)
            {
                if (name.substr(0, dot) == WAZUH)
                {
                    return true;
                }
                continue;
            }
            if (name == WAZUH && hasDottedMemberName(it->value))
            {
                return true;
            }
        }
        return false;
    }

    /// Whether any member name inside @p subtree, at any depth, contains a '.' (explicit stack).
    static bool hasDottedMemberName(const rapidjson::Value& subtree)
    {
        std::vector<const rapidjson::Value*> pending {&subtree};
        while (!pending.empty())
        {
            const auto* value = pending.back();
            pending.pop_back();

            if (value->IsObject())
            {
                for (auto it = value->MemberBegin(); it != value->MemberEnd(); ++it)
                {
                    if (std::string_view {it->name.GetString(), it->name.GetStringLength()}.find('.')
                        != std::string_view::npos)
                    {
                        return true;
                    }
                    pending.push_back(&it->value);
                }
            }
            else if (value->IsArray())
            {
                for (const auto& element : value->GetArray())
                {
                    pending.push_back(&element);
                }
            }
        }
        return false;
    }

    struct CacheEntry
    {
        CacheEntry(std::shared_ptr<const json::Json> parsed,
                   std::string_view raw,
                   std::optional<std::string_view> registry,
                   std::size_t bytes,
                   std::chrono::steady_clock::rep lastAccess)
            : header(std::move(parsed))
            , headerStr(raw)
            , registryStr(registry)
            , lastUsed(lastAccess)
            , accountedBytes(bytes)
        {
        }

        /// Whether this entry was built from exactly these header bytes and this registry metadata.
        bool matches(std::string_view raw, const std::optional<std::string_view>& registry) const
        {
            if (std::string_view {headerStr} != raw || registryStr.has_value() != registry.has_value())
            {
                return false;
            }
            return !registry || std::string_view {*registryStr} == *registry;
        }

        std::shared_ptr<const json::Json> header;
        std::string headerStr;
        std::optional<std::string> registryStr; ///< Registry metadata the header was built with, if any.
        std::atomic<std::chrono::steady_clock::rep> lastUsed;
        const std::size_t accountedBytes;
    };
    using CacheMap = std::unordered_map<std::string, std::shared_ptr<CacheEntry>>;

    // Fixed estimate: entry, document and map value objects, plus six pointers for a node's
    // link/hash and two shared-owner control blocks. Not measured allocator/RSS usage.
    static constexpr std::size_t ENTRY_OVERHEAD =
        sizeof(CacheEntry) + sizeof(json::Json) + sizeof(CacheMap::value_type) + 6 * sizeof(void*);

    static std::optional<std::size_t> checkedAdd(std::size_t left, std::size_t right)
    {
        if (right > std::numeric_limits<std::size_t>::max() - left)
        {
            return std::nullopt;
        }
        return left + right;
    }

    static std::optional<std::size_t> entryBytes(std::size_t header, std::size_t id, std::size_t pool)
    {
        auto cost = checkedAdd(ENTRY_OVERHEAD, header);
        if (cost)
        {
            cost = checkedAdd(*cost, id);
        }
        return cost ? checkedAdd(*cost, pool) : std::nullopt;
    }

    const Limits m_limits;
    std::chrono::seconds m_ttl;
    ClockFn m_clock;
    mutable std::shared_mutex m_mutex; ///< Protects the index and running byte total.
    CacheMap m_byId;
    std::size_t m_accountedBytes {0};

    // Metric counters (process-wide singletons resolved from the fastmetrics manager).
    std::shared_ptr<fastmetrics::ICounter> m_hitsCounter;           ///< agent.cache.hits (Retrieved).
    std::shared_ptr<fastmetrics::ICounter> m_insertionsCounter;     ///< agent.cache.insertions (Inserted).
    std::shared_ptr<fastmetrics::ICounter> m_updatesCounter;        ///< agent.cache.updates (Updated).
    std::shared_ptr<fastmetrics::ICounter> m_evictionsCounter;      ///< agent.cache.evictions (evictStale).
    std::shared_ptr<fastmetrics::ICounter> m_bypassEntriesCounter;  ///< agent.cache.bypass.max_entries.
    std::shared_ptr<fastmetrics::ICounter> m_bypassBytesCounter;    ///< agent.cache.bypass.max_bytes.
    std::shared_ptr<fastmetrics::ICounter> m_droppedMembersCounter; ///< agent.cache.dropped.members.
    std::atomic<std::size_t> m_droppedMembersSinceReport {0};       ///< Dropped members not yet reported in a warning.
    std::atomic<std::chrono::steady_clock::rep> m_nextDroppedMembersReport {
        std::numeric_limits<std::chrono::steady_clock::rep>::min()}; ///< Earliest time of the next such warning.
    std::atomic<std::size_t> m_bypassesSinceReport {0};              ///< Bypasses not yet reported in a warning.
    std::atomic<std::chrono::steady_clock::rep> m_nextBypassReport {
        std::numeric_limits<std::chrono::steady_clock::rep>::min()}; ///< Earliest time of the next warning.
};

/**
 * @brief Register instantaneous retained usage and configured limits as pull metrics for a cache instance.
 *
 * Uses a weak_ptr so the metrics manager never keeps the cache alive nor dereferences it
 * after destruction (mirrors the engine's other pull-metric registrations). Safe to call
 * once after the cache is constructed; re-registering the same metric name is a no-op.
 *
 * @param cache The cache whose retained usage and limits should be exposed.
 */
inline void registerCacheMetrics(const std::shared_ptr<AgentMetadataCache>& cache)
{
    std::weak_ptr<AgentMetadataCache> weakCache = cache;
    FASTMETRICS_PULL(std::size_t,
                     fastmetrics::names::AGENT_CACHE_ENTRIES,
                     [weakCache]()
                     {
                         auto c = weakCache.lock();
                         return c ? c->size() : std::size_t {0};
                     });
    FASTMETRICS_PULL(std::size_t,
                     fastmetrics::names::AGENT_CACHE_BYTES,
                     [weakCache]()
                     {
                         auto c = weakCache.lock();
                         return c ? c->accountedBytes() : std::size_t {0};
                     });
    FASTMETRICS_PULL(std::size_t,
                     fastmetrics::names::AGENT_CACHE_MAX_ENTRIES,
                     [weakCache]()
                     {
                         auto c = weakCache.lock();
                         return c ? c->limits().maxEntries : std::size_t {0};
                     });
    FASTMETRICS_PULL(std::size_t,
                     fastmetrics::names::AGENT_CACHE_MAX_BYTES,
                     [weakCache]()
                     {
                         auto c = weakCache.lock();
                         return c ? c->limits().maxBytes : std::size_t {0};
                     });
}

} // namespace agentcache

#endif // _AGENTCACHE_AGENT_METADATA_CACHE_HPP
