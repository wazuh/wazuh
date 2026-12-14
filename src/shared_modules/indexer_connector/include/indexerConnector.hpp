/*
 * Wazuh - Indexer connector.
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#ifndef _INDEXER_CONNECTOR_HPP
#define _INDEXER_CONNECTOR_HPP

#include <cstdint>
#include <functional>
#include <json.hpp>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>

#if __GNUC__ >= 4
#define EXPORTED __attribute__((visibility("default")))
#else
#define EXPORTED
#endif

/**
 * @brief Logging context: pairs the caller module name with the log callback.
 *
 * The caller name is used to build the log tag as "<callerName>(indexer-connector)".
 */
using LoggingContext =
    std::pair<std::string,
              std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>>;

/**
 * @brief PointInTime class - Holds wazuh-indexer Point In Time data.
 *
 */
class EXPORTED PointInTime final
{
private:
    std::string m_pitId;
    uint64_t m_creationTime;
    std::string m_keepAlive;

public:
    /**
     * @brief Constructor for PointInTime.
     *
     * @param pitId The PIT identifier returned by the indexer.
     * @param creationTime The creation time of the PIT.
     * @param keepAlive The keep alive duration (e.g., "5m", "1h").
     */
    PointInTime(std::string pitId, uint64_t creationTime, std::string_view keepAlive)
        : m_pitId(std::move(pitId))
        , m_creationTime(creationTime)
        , m_keepAlive(keepAlive)
    {
    }

    /**
     * @brief Get the PIT identifier.
     *
     * @return The PIT identifier string.
     */
    const std::string& getPitId() const
    {
        return m_pitId;
    }

    /**
     * @brief Get the creation time.
     *
     * @return The creation time as a uint64_t timestamp.
     */
    uint64_t getCreationTime() const
    {
        return m_creationTime;
    }

    /**
     * @brief Get the keep alive duration.
     *
     * @return The keep alive string (e.g., "5m", "1h").
     */
    const std::string& getKeepAlive() const
    {
        return m_keepAlive;
    }
};

/// Implementation detail, defined only in src/. Declared here for IndexerSession's friend below.
struct IndexerSessionData;

/**
 * @brief Shareable indexer session: host health monitoring plus authenticated transport settings.
 *
 * Build ONE and hand it to several connectors in the same process so they share a single health
 * check thread, a single keystore read and a single CA merge, instead of one each. Without it, every
 * connector runs its own synchronous round of `GET /_cluster/health/<manager indices>` (5 s timeout per host) inside
 * its constructor, so a process holding both a sync and an async connector pays that cost twice.
 *
 * The constructor performs the SAME synchronous validation a connector's own constructor does --
 * `hosts` present, referenced CA files exist on disk, keystore credentials readable -- and throws
 * IndexerConnectorException the same way. A host that is merely UNREACHABLE does NOT throw: it just
 * stays unavailable until the monitor sees it come up. So a session constructs successfully against
 * an indexer that is still starting.
 *
 * LIFETIME: nothing retains the session. A connector copies the transport settings and takes a
 * counted reference to the monitor, so the session may be destroyed as soon as the connectors are
 * built; the monitoring thread lives until the last connector using it is gone.
 *
 * @note Every connector built from a session MUST be configured with the same `hosts` list -- see
 *       the session-taking constructors below.
 */
class EXPORTED IndexerSession final
{
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;

    friend const IndexerSessionData& sessionData(const IndexerSession& session);

public:
    /**
     * @brief Builds the session: validates the configuration, resolves the credentials and starts
     *        one health monitor for the configured hosts.
     *
     * @param config Indexer configuration. `hosts` is required; `ssl.certificate_authorities`,
     *               `ssl.certificate` and `ssl.key` are optional. `monitoring_interval_seconds`
     *               (default 10, minimum 1) sets the health monitor's polling period -- in session
     *               mode this is the only place it can be set, since every connector built from the
     *               session adopts this monitor.
     * @param logging Logging context pairing the caller module name and the log callback.
     *
     * @throws IndexerConnectorException if `hosts` is missing or empty, if a configured CA root
     *         certificate file does not exist, or if `monitoring_interval_seconds` is below 1.
     */
    explicit IndexerSession(const nlohmann::json& config, LoggingContext logging = {});

    ~IndexerSession();

    IndexerSession(const IndexerSession&) = delete;
    IndexerSession& operator=(const IndexerSession&) = delete;
    IndexerSession(IndexerSession&&) = delete;
    IndexerSession& operator=(IndexerSession&&) = delete;
};

/**
 * @brief Snapshot of the `_bulk` HTTP requests a sync connector actually sent -- every attempt
 *        counts, splits and retries included, so a caller can compare its own logical flushes
 *        against the real request traffic those flushes produced.
 */
struct IndexerBulkRequestStats
{
    uint64_t requests {0};        ///< `_bulk` POSTs sent (full buffers and split chunks alike).
    uint64_t bytes {0};           ///< NDJSON payload bytes those POSTs carried.
    uint64_t conflictRetries {0}; ///< by-query version conflict waits spent, delete and update alike.
};

/**
 * @brief What a versioned bulkIndex() does with a document identical to the stored one.
 *
 * `Write` stores it again as a new document version, like any other admitted write. `Skip` compares the stored
 * and the sent document first and leaves an identical one untouched (the bulk item reports a no-op). The
 * comparison costs the indexer work on every admitted write, so only a caller that expects to resend unchanged
 * documents asks for it.
 */
enum class UnchangedDocument : std::uint8_t
{
    Write,
    Skip
};

/**
 * @brief IndexerConnectorSync class - Facade for IndexerConnectorSyncImpl.
 *
 */

class EXPORTED IndexerConnectorSync final
{
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;

public:
    /**
     * @brief Class constructor that initializes the publisher.
     *
     * @param config Indexer configuration, including database_path and servers.
     *               `monitoring_interval_seconds` (default 10, minimum 1) sets the polling period of
     *               the health monitor this constructor builds. `flush_interval_seconds` = 0 starts
     *               NO background flush thread at all: the caller owns every flush().
     * @param logging Logging context pairing the caller module name and the log callback.
     *                The caller name is used to build the log tag as
     *                "<callerName>(indexer-connector)" (e.g. "vulnerability-scanner(indexer-connector)").
     *                If the caller name is empty, the tag falls back to "indexer-connector".
     */
    explicit IndexerConnectorSync(const nlohmann::json& config, LoggingContext logging = {});

    /**
     * @brief Class constructor that builds on a SHARED session instead of creating its own health
     *        monitor and resolving its own credentials.
     *
     * Use this when the process holds more than one connector: the session's single monitoring thread
     * and single startup health-check round are reused, so the second connector costs no extra
     * network I/O at construction.
     *
     * @param config Indexer configuration. Still supplies this connector's own tunables
     *               (`max_bulk_size`, `flush_interval_seconds`, `max_retry_delay_seconds`,
     *               `request_timeout_seconds`). `flush_interval_seconds` = 0 starts NO background
     *               flush thread at all: the caller owns every flush(). `monitoring_interval_seconds`
     *               is IGNORED here --
     *               the shared session's monitor was already built with the session's own value --
     *               just like the `ssl.*` and credential keys, which the session also supplies. Its
     *               `hosts` list MUST equal the session's: the monitor only knows the hosts it was
     *               built with, so a foreign host would throw std::out_of_range on the first request.
     * @param session Session to share. Not retained -- see IndexerSession's LIFETIME note.
     * @param logging Logging context pairing the caller module name and the log callback.
     *
     * @throws IndexerConnectorException if `hosts` is missing, empty, or does not match the
     *         session's host list, or if `max_retry_delay_seconds` is below the base retry delay.
     */
    IndexerConnectorSync(const nlohmann::json& config, const IndexerSession& session, LoggingContext logging = {});

    ~IndexerConnectorSync();

    /**
     * @brief Stage a delete-by-query for one agent.
     * @param index Target index name.
     * @param agentId wazuh.agent.id filter.
     * @param clusterName Manager-side cluster name; when set, also filters by wazuh.cluster.name.
     */
    void deleteByQuery(const std::string& index, const std::string& agentId, const std::string& clusterName = {});

    /**
     * @brief Execute an update by query operation on OpenSearch/Elasticsearch.
     *
     * This is a generic method that allows callers to execute arbitrary update_by_query
     * operations. The caller is responsible for constructing the appropriate query JSON
     * with the query structure and Painless script.
     *
     * @param indices List of indices to update (will be joined with commas).
     * @param updateQuery JSON object containing the complete update_by_query request body,
     *                    including "query" and "script" sections.
     *
     * Example updateQuery structure:
     * {
     *   "query": { "term": { "wazuh.agent.id": "001" } },
     *   "script": {
     *     "source": "ctx._source.field = params.value",
     *     "lang": "painless",
     *     "params": { "value": "new_value" }
     *   }
     * }
     */
    void executeUpdateByQuery(const std::vector<std::string>& indices, const nlohmann::json& updateQuery);

    /**
     * @brief Execute a search query on OpenSearch/Elasticsearch.
     *
     * This method allows callers to execute search queries with source filtering and sorting.
     *
     * @param index Index name to search.
     * @param searchQuery JSON object containing the search query body.
     * @return JSON response from the indexer containing search results.
     * @throws IndexerConnectorException if the search fails. On an HTTP error other than 429,
     *         statusCode() holds the indexer's status. The indexer is asked to refuse an answer it
     *         cannot give over every shard (allow_partial_search_results=false). A 429, a 502/503/504
     *         (such a refusal included) and a transport failure are retried within the retry budget;
     *         when the budget runs out the category is RetryExhausted and statusCode() is the status of
     *         the last attempt if it was a 502/503/504, 0 if it was a 429 or a transport failure. Any
     *         other status, a 500 refusal included, is not retried and reaches the caller with its
     *         status. statusCode() is 0 when no server is available.
     */
    nlohmann::json executeSearchQuery(const std::string& index, const nlohmann::json& searchQuery);

    /**
     * @brief Execute a search query with automatic pagination.
     *
     * This method performs a search query and automatically handles pagination using
     * the 'search_after' mechanism of the indexer. It retrieves all results
     * by making multiple search requests if necessary.
     *
     * @param index Index name to search.
     * @param query JSON object containing the initial search query.
     *              The query MUST include a "sort" field for pagination to work correctly.
     * @param onResponse Callback function executed for each page of results.
     *                   The function receives a JSON object with the response for one page.
     * @throws IndexerConnectorException as executeSearchQuery() does, for the page that fails: every
     *         page is sent with allow_partial_search_results=false. onResponse has already run for the
     *         pages before it, so a caller that acts on each page must treat the walk as incomplete.
     */
    void executeSearchQueryWithPagination(const std::string& index,
                                          const nlohmann::json& query,
                                          std::function<void(const nlohmann::json&)> onResponse);

    /**
     * @brief Create a Point In Time (PIT) for the specified indices.
     *
     * @param indices List of index names to include in the PIT.
     * @param keepAlive Time to keep the PIT alive (e.g., "5m").
     * @param expandWildcards If true, expands wildcard patterns to match indices.
     * @return A PointInTime object containing the PIT ID and creation time.
     * @throws IndexerConnectorException if the PIT creation fails; statusCode() holds the indexer's HTTP
     *         status, 0 or negative if there was none. The indexer is asked to refuse a PIT some shards
     *         cannot take part in (allow_partial_pit_creation=false), so it answers 503 instead.
     */
    PointInTime createPointInTime(const std::vector<std::string>& indices,
                                  std::string_view keepAlive,
                                  bool expandWildcards = false);

    /**
     * @brief Delete a Point In Time (PIT) on the server.
     *
     * @param pit The PointInTime object to delete.
     * @throws IndexerConnectorException if the PIT deletion fails.
     */
    void deletePointInTime(const PointInTime& pit);

    /**
     * @brief Execute a search query using Point In Time for consistent pagination.
     *
     * @param pit The PointInTime object to use for the search.
     * @param size Maximum number of documents to return per page.
     * @param query The query object.
     * @param sort The sort array.
     * @param searchAfter Optional search_after array for pagination.
     * @param source Optional source filtering configuration.
     * @param slice Optional slice object for parallel PIT consumption (e.g. {"id": 0, "max": 4}).
     * @return The hits object from the search response.
     * @throws IndexerConnectorException if the search fails; statusCode() holds the indexer's HTTP
     *         status. The indexer is asked to refuse an answer it cannot give over every shard
     *         (allow_partial_search_results=false). A 429 is retried within the retry budget first.
     */
    nlohmann::json search(const PointInTime& pit,
                          std::size_t size,
                          const nlohmann::json& query,
                          const nlohmann::json& sort,
                          const std::optional<nlohmann::json>& searchAfter = std::nullopt,
                          const std::optional<nlohmann::json>& source = std::nullopt,
                          const std::optional<nlohmann::json>& slice = std::nullopt);

    /**
     * @brief Bulk delete.
     *
     * @param id ID.
     * @param index Index name.
     */
    void bulkDelete(std::string_view id, std::string_view index);

    /**
     * @brief Bulk index.
     *
     * @param id ID.
     * @param index Index name.
     * @param data Data.
     */
    void bulkIndex(std::string_view id, std::string_view index, std::string_view data);

    /**
     * @brief Bulk index with version.
     *
     * Not OpenSearch external versioning: with a non-empty @p version the document is written by a
     * scripted upsert that creates a missing document and replaces an existing one only when its
     * stored `state.document_version` is absent or less than or equal to @p version; it is a no-op
     * when the stored version is newer. A document identical to the stored one is written again
     * (UnchangedDocument::Write). OpenSearch's own `_version` is not involved. An empty @p version
     * falls back to a plain `index` operation.
     *
     * @param id ID. Required when @p version is not empty.
     * @param index Index name.
     * @param data Data.
     * @param version Document version, compared against the stored `state.document_version`;
     *                inserted into the script as a number, so it must be a numeric literal.
     *
     * @throw IndexerConnectorException if @p version is not empty and @p id is.
     */
    void bulkIndex(std::string_view id, std::string_view index, std::string_view data, std::string_view version);

    /**
     * @brief Bulk index with version, choosing what happens to a document identical to the stored one.
     *
     * Same as the overload without @p unchanged, which uses UnchangedDocument::Write. With
     * UnchangedDocument::Skip an admitted document that is identical to the stored one is left
     * untouched instead of being written again.
     *
     * @param id ID. Required when @p version is not empty.
     * @param index Index name.
     * @param data Data.
     * @param version Document version (see the overload above).
     * @param unchanged Whether an identical document is written again or skipped. Ignored when
     *                  @p version is empty.
     *
     * @throw IndexerConnectorException if @p version is not empty and @p id is.
     */
    void bulkIndex(std::string_view id,
                   std::string_view index,
                   std::string_view data,
                   std::string_view version,
                   UnchangedDocument unchanged);

    /**
     * @brief Flush the bulk data.
     */
    void flush();

    /**
     * @brief Invoke pending callbacks registered via registerNotify().
     *
     * This method executes all callbacks that were registered and are pending
     * after bulk operations complete. It should be called after releasing any
     * locks acquired via scopeLock() to avoid deadlocks.
     */
    void invokePendingCallbacks();

    /**
     * @brief Acquires and returns a unique lock on the internal mutex.
     *
     * This method encapsulates the synchronization mechanism of the class by
     * returning a `std::unique_lock<std::mutex>` that locks the internal mutex
     * upon creation and automatically releases it when the lock object goes out
     * of scope.
     *
     * Using this method allows callers to perform multiple operations under a
     * single critical section without directly accessing the internal mutex,
     * preserving encapsulation while still enabling safe, multi-operation
     * sequences.
     *
     * @note The returned `std::unique_lock` is movable but not copyable.
     *       Callers should store it in a local variable for the duration of
     *       the operations that require mutual exclusion.
     *
     * @return A `std::unique_lock<std::mutex>` object that owns a lock on the
     *         internal mutex. The lock is released automatically when the
     *         returned object is destroyed.
     *
     */
    [[nodiscard]] std::unique_lock<std::mutex> scopeLock();

    /**
     * @brief Register a callback to run once the indexer confirms a write.
     *
     * Registered callbacks become due only after an operation the indexer confirmed: a bulk whose
     * response validated item by item (a 413 split counts only if every chunk did), a staged
     * delete by query with no bulk data alongside it, or an executeUpdateByQuery() whose response
     * confirmed every update (or that had no valid index to target). Due callbacks run once, all
     * of them, outside the internal mutex, from flush(), from invokePendingCallbacks() or from the
     * background flush thread, and are then forgotten.
     *
     * A failed bulk leaves them registered, to run after a later confirmed write. A failed
     * executeUpdateByQuery() (an HTTP error, a 409, an unconfirmed update, an exhausted retry
     * budget) or a stop requested during it discards them without running them.
     *
     * This method does not lock; call it under scopeLock().
     *
     * @param callback Callback to run after a confirmed write.
     */
    void registerNotify(std::function<void()> callback);

    /**
     * @brief Start tracking the documents that a bulk confirms as stored.
     *
     * For a caller that must act on the part a failed flush stored anyway: a
     * response that rejects some items, the chunks of a 413 split before one of them fails, or a
     * flush that staging triggered at `max_bulk_size`. Every bulk this connector sends counts, the
     * background flush thread's included, until takeStored(). An item counts as stored when a bulk
     * that fails would not fail for it: a 200/201, an accepted version conflict, or a delete of a
     * document that is already absent.
     *
     * This method does not lock; call it under scopeLock().
     */
    void trackStored();

    /**
     * @brief Stop tracking and return the `_id` of every document a bulk confirmed since trackStored().
     *
     * Takes the internal mutex. Returns an empty set when nothing was being tracked.
     */
    std::unordered_set<std::string> takeStored();

    /**
     * @brief Force a refresh on one or more indices so recently indexed documents
     * become immediately searchable.
     *
     * @param indexPattern Index name or wildcard pattern (e.g.
     *                     "wazuh-states-inventory-packages").
     */
    void refresh(std::string_view indexPattern);

    /**
     * @brief Check have a server available.
     *
     * @return true if have a server available, false otherwise.
     */
    bool isAvailable() const;

    /**
     * @brief Check have a server that accepts requests now: available, not merely throttled (HTTP 429).
     *
     * @return true if some server is available and not throttled, false otherwise.
     */
    bool hasAvailableServer() const;

    /**
     * @brief Returns the `_bulk` request counts accumulated since the previous call and resets them.
     */
    IndexerBulkRequestStats takeBulkRequestStats();
};

/**
 * @brief IndexerConnectorAsync class.
 *
 */
class IndexerConnectorAsync final
{
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;

public:
    /**
     * @brief Class constructor that initializes the publisher.
     *
     * @param config Indexer configuration, including servers and SSL settings.
     *               `monitoring_interval_seconds` (default 10, minimum 1) sets the polling period of
     *               the health monitor this constructor builds.
     * @param logging Logging context pairing the caller module name and the log callback.
     *                The caller name is used to build the log tag as
     *                "<callerName>(indexer-connector)" (e.g. "wazuh-manager-analysisd(indexer-connector)").
     *                If the caller name is empty, the tag falls back to "indexer-connector".
     */
    explicit IndexerConnectorAsync(const nlohmann::json& config, LoggingContext logging = {});

    /**
     * @brief Class constructor that builds on a SHARED session instead of creating its own health
     *        monitor and resolving its own credentials.
     *
     * Use this when the process holds more than one connector: the session's single monitoring thread
     * and single startup health-check round are reused, so the second connector costs no extra
     * network I/O at construction.
     *
     * @param config Indexer configuration. Still supplies this connector's own tunables
     *               (`bulk_max_bytes`, `flush_interval_seconds`, `max_retry_delay_seconds`,
     *               `max_queue_bytes`, `logger_queue_size`, `logger_threads`,
     *               `request_timeout_seconds`). `monitoring_interval_seconds` is IGNORED here --
     *               the shared session's monitor was already built with the session's own value --
     *               just like the `ssl.*` and credential keys, which the session also supplies.
     *               Its `hosts` list MUST
     *               equal the session's: the monitor only knows the hosts it was built with, so a
     *               foreign host would throw std::out_of_range on the first request.
     * @param session Session to share. Not retained -- see IndexerSession's LIFETIME note.
     * @param logging Logging context pairing the caller module name and the log callback.
     *
     * @throws IndexerConnectorException if `hosts` is missing, empty, or does not match the
     *         session's host list, or if `max_retry_delay_seconds` is below the base retry delay.
     */
    IndexerConnectorAsync(const nlohmann::json& config, const IndexerSession& session, LoggingContext logging = {});

    ~IndexerConnectorAsync();

    /**
     * @brief Index a document.
     *
     * @param id ID of the document.
     * @param index Index name.
     * @param data Data.
     */
    void index(std::string_view id, std::string_view index, std::string_view data);

    /**
     * @brief Index a document with version.
     *
     * @param id ID of the document.
     * @param index Index name.
     * @param data Data.
     * @param version Document version for external versioning.
     */
    void index(std::string_view id, std::string_view index, std::string_view data, std::string_view version);

    /**
     * @brief Index a document.
     *
     * @param index Index name.
     * @param data Data.
     */
    void index(std::string_view index, std::string_view data);

    /**
     * @brief Index a document to a data stream.
     *
     * @param index Data stream name.
     * @param data Data.
     */
    void indexDataStream(std::string_view index, std::string_view data);

    /**
     * @brief Index a document to a data stream with a caller-supplied document id.
     *
     * A non-empty @p id is sent as the `_id` of the `create` action (JSON-escaped). The queue stores
     * the serialized action, so every resend of the document (timeout, transport failure, 503, 413, and
     * the requeue of an item rejected with a 429 or a cluster_block_exception) carries the same `_id`: the indexer
     * answers a resend of an already applied document with a per-item 409 `version_conflict_engine_exception`, which is
     * counted in getDeduplicatedEvents() instead of being indexed twice. An empty @p id queues exactly the action of
     * the two-argument overload.
     *
     * @param index Data stream name. Must not be empty.
     * @param id Document id; empty for an indexer-generated one. At most 512 bytes (before escaping).
     * Must be valid UTF-8: it is JSON-escaped but not validated, and an invalid one makes the
     * indexer reject the whole bulk.
     * @param data Document. Must not be empty.
     *
     * @throws IndexerConnectorException if @p index or @p data is empty or @p id is longer than
     * 512 bytes; nothing is queued then.
     */
    void indexDataStream(std::string_view index, std::string_view id, std::string_view data);

    /**
     * @brief Queue the deletion of ONE document by id.
     *
     * Enqueued into the SAME queue as index(), which is what this method is for: the queue is FIFO
     * (and a failed batch is retried from its front), so a deletion queued after an index() of the
     * same document is always applied after it. A caller that has to remove a document whose own
     * index() may still be pending here cannot get that ordering from anything else -- a delete
     * issued through another connector races this queue, and a `_delete_by_query` would not even see
     * a document that has not been refreshed yet.
     *
     * Fire-and-forget like index(), and idempotent: deleting a document that is not there comes back
     * as a per-item `404 not_found`, which is not an error and is not reported anywhere.
     *
     * @param id ID of the document to delete. Must not be empty.
     * @param index Index name. Must not be empty.
     *
     * @throws IndexerConnectorException if @p id or @p index is empty.
     */
    void deleteById(std::string_view id, std::string_view index);

    /**
     * @brief Check have a server available.
     *
     * @return true if have a server available, false otherwise.
     */
    bool isAvailable() const;

    /**
     * @brief Get the current size of the indexing queue.
     *
     * @return The number of bytes pending in the queue.
     */
    uint64_t getQueueSize() const;

    /**
     * @brief Get the total number of dropped events.
     *
     * @return The number of events dropped by queue overflow, discarded after an indexer response
     * (non-retryable status, or 500 retries exhausted) or still queued when the connector stopped. Items
     * an HTTP 200 bulk response rejected with a 429 or a cluster_block_exception are requeued and retried,
     * not dropped, and so is a batch answered 502, 503 or 504.
     */
    uint64_t getDroppedEvents() const;

    /**
     * @brief Get the total number of requeued events.
     *
     * @return The number of items an HTTP 200 bulk response rejected with a 429 or a cluster_block_exception
     * that were put back in the queue to be resent. It counts requeue attempts, not unique documents: an
     * item requeued three times counts three.
     */
    uint64_t getRequeuedEvents() const;

    /**
     * @brief Get the total number of deduplicated events.
     *
     * @return The number of `create` items answered with a per-item 409
     * `version_conflict_engine_exception` inside a 2xx bulk response since start: documents an
     * earlier attempt had already applied (see indexDataStream()). They are not dropped events.
     */
    uint64_t getDeduplicatedEvents() const;

    /**
     * @brief Create a Point In Time (PIT) for the specified indices.
     *
     * Creates a PIT context that can be used for consistent pagination across multiple search requests.
     * You must call deletePointInTime() when done to release the PIT on the server.
     *
     * @param indices List of index names or patterns to include in the PIT.
     * @param keepAlive Time to keep the PIT alive (e.g., "5m" for 5 minutes, "1h" for 1 hour).
     * @param expandWildcards If true, expands wildcard patterns to match indices.
     * @return A PointInTime object containing the PIT ID and creation time.
     * @throws IndexerConnectorException before any request if an entry of @p indices is empty or holds a
     *         character outside `[a-zA-Z0-9._*-]`, as on the sync connector; statusCode() is 0.
     * @throws IndexerConnectorException if the PIT creation fails; statusCode() holds the indexer's HTTP
     *         status, 0 or negative if there was none. The indexer is asked to refuse a PIT some shards
     *         cannot take part in (allow_partial_pit_creation=false), so it answers 503 instead.
     *
     * Example:
     * auto pit = connector.createPointInTime({"wazuh-threatintel-kvdbs", "wazuh-threatintel-decoders"}, "5m", true);
     * std::string pitId = pit.getPitId(); // Use for subsequent searches
     * // ... perform searches ...
     * connector.deletePointInTime(pit); // Clean up when done
     */
    PointInTime createPointInTime(const std::vector<std::string>& indices,
                                  std::string_view keepAlive,
                                  bool expandWildcards = false);

    /**
     * @brief Delete a Point In Time (PIT) on the server.
     *
     * @param pit The PointInTime object to delete.
     * @throws IndexerConnectorException if the PIT deletion fails.
     */
    void deletePointInTime(const PointInTime& pit);

    /**
     * @brief Execute a search query using Point In Time.
     *
     * @param pit The PointInTime object to use for the search.
     * @param size Maximum number of documents to return.
     * @param query The query object (must be valid JSON).
     * @param sort The sort array (must be valid JSON array).
     * @param searchAfter Optional search_after array for pagination (must be valid JSON array).
     * @param source Optional source filtering configuration (includes/excludes fields).
     * @return The hits object from the search response.
     * @throws IndexerConnectorException if the search fails; statusCode() holds the indexer's HTTP
     *         status. The indexer is asked to refuse an answer it cannot give over every shard
     *         (allow_partial_search_results=false). An invalid body throws with `DocumentRejected`
     *         and statusCode() 0.
     *
     * Example:
     * nlohmann::json query = {{"bool", {{"filter", {{{{"term", {{"space.name", "free"}}}}}}}}};
     * nlohmann::json sort = {{{{"_shard_doc", "asc"}}, {{"_id", "asc"}}}};
     * auto hits = connector.search(pit, 10, query, sort);
     * // For pagination:
     * nlohmann::json searchAfter = {2, "c66cd2fc-c612-4192-822d-c4da93f17cec"};
     * auto nextHits = connector.search(pit, 10, query, sort, searchAfter);
     */
    nlohmann::json search(const PointInTime& pit,
                          std::size_t size,
                          const nlohmann::json& query,
                          const nlohmann::json& sort,
                          const std::optional<nlohmann::json>& searchAfter = std::nullopt,
                          const std::optional<nlohmann::json>& source = std::nullopt,
                          const std::optional<nlohmann::json>& slice = std::nullopt);

    /**
     * @brief Execute a search query on an index or alias.
     *
     * Performs a simple search without using Point In Time. Useful for one-off queries
     * where you don't need consistent pagination across multiple requests.
     *
     * @param index Index or alias name to search.
     * @param size Maximum number of documents to return.
     * @param query The query object (must be valid JSON).
     * @param source Optional source filtering configuration (includes/excludes fields).
     * @return The hits object from the search response.
     * @throws IndexerConnectorException before any request if @p index is empty or holds a character
     *         outside `[a-zA-Z0-9._*-]`, as on the sync connector; statusCode() is 0.
     * @throws IndexerConnectorException if the search fails; statusCode() holds the indexer's HTTP
     *         status (404 for a missing index), 0 or negative if there was none. The indexer is asked to
     *         refuse an answer it cannot give over every shard (allow_partial_search_results=false).
     *
     * Example:
     * nlohmann::json query = {{"bool", {{"filter", {{{{"term", {{"space.name", "free"}}}}}}}}};
     * nlohmann::json source = {{"includes", {"space.hash.sha256"}}, {"excludes", nlohmann::json::array()}};
     * auto hits = connector.search("wazuh-threatintel-policies", 10, query, source);
     */
    nlohmann::json search(std::string_view index,
                          std::size_t size,
                          const nlohmann::json& query,
                          const std::optional<nlohmann::json>& source = std::nullopt);
};

class IndexerConnectorException : public std::exception
{
public:
    /**
     * @brief Coarse failure cause, for callers that aggregate failures into metrics. It changes
     *        what the operator should look at, not what the caller does: every category is still
     *        a failed operation whose recovery is the caller re-staging.
     */
    enum class Category
    {
        Other,             ///< Hard rejection or unexpected state (non-retryable status, bad split).
        DocumentRejected,  ///< The indexer answered but rejected documents, left them undeleted, or
                           ///< returned a body that confirms nothing.
        RetryExhausted,    ///< The retry budget ran out on a retryable condition (429, 502/503/504, transport).
        ConflictsExhausted ///< A by-query's version-conflict allowance ran out: the documents it
                           ///< skipped are consistent, a competing writer was still running.
    };

private:
    std::string m_message;
    Category m_category {Category::Other};
    long m_statusCode {0};

public:
    explicit IndexerConnectorException(std::string message, Category category = Category::Other, long statusCode = 0)
        : m_message(std::move(message))
        , m_category(category)
        , m_statusCode(statusCode)
    {
    }

    const char* what() const noexcept override
    {
        return m_message.c_str();
    }

    Category category() const noexcept
    {
        return m_category;
    }

    /**
     * @brief HTTP status the indexer answered with; 0 or negative when there was no HTTP answer (no
     *        host available, transport failure) or the failure is not an HTTP one.
     */
    long statusCode() const noexcept
    {
        return m_statusCode;
    }
};

#endif // _INDEXER_CONNECTOR_HPP
