/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INVSYNC_INDEXER_I_INDEXER_CONNECTOR_SYNC_HPP
#define _INVSYNC_INDEXER_I_INDEXER_CONNECTOR_SYNC_HPP

#include <json.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace invsync::indexer
{

    /**
     * @brief What a versioned bulkIndex() does with a document identical to the stored one.
     *
     * `Write` stores it again, like any other admitted write; `Skip` makes the indexer compare the
     * stored and the sent document and leave an identical one untouched (indexer_client's
     * WriteMode::SkipUnchanged). Only the VD lane asks for
     * `Skip`, for the sessions it stages while the CVE feed is not ready: the agent sends those
     * again, unchanged, until the feed loads.
     */
    enum class UnchangedDocument
    {
        Write,
        Skip
    };

    /**
     * @brief A connector failure with its coarse cause attached, for metrics.
     *
     * The seam's own mirror of the real connector's exception category, so the pipeline can count
     * WHY group commits fail without depending on the connector library's exception type. The
     * adapter translates; fakes can throw it directly. Callers that do not care still catch it as
     * std::exception. The recovery is always the agent sending the session again; the cause decides
     * what the operator should look at and which answer the agent gets.
     */
    class ConnectorError final : public std::runtime_error
    {
    public:
        enum class Cause
        {
            Other,              ///< Hard rejection or unexpected state.
            DocumentRejected,   ///< The indexer answered but rejected documents or confirmed nothing.
            RetryExhausted,     ///< The retry budget ran out on a retryable condition (429, transport).
            ConflictsExhausted, ///< A by-query's version-conflict allowance ran out against a competing
                                ///< writer: the documents are consistent and the caller may retry later.
            Unavailable         ///< The indexer could not take the work now (no usable node, throttled, queue full,
                                ///< transport, 5xx, closing): the caller answers 503 and the agent retries.
        };

        ConnectorError(const std::string& what, Cause cause)
            : std::runtime_error(what)
            , m_cause(cause)
        {
        }

        Cause cause() const noexcept
        {
            return m_cause;
        }

    private:
        Cause m_cause;
    };

    /**
     * @brief The outcome of one session of a group commit.
     *
     * `ok` is true only when every operation the session staged was confirmed; otherwise `cause` is
     * the session's class (Unavailable wins over the permanent ones: a transient failure is the one a
     * re-POST can fix) and `reason` the first failure's text.
     */
    struct SessionOutcome
    {
        bool ok {true};
        ConnectorError::Cause cause {ConnectorError::Cause::Other};
        std::string reason;
    };

    /// How IIndexerConnectorSync::captureAnnotations() ended.
    struct CaptureResult
    {
        enum class End
        {
            Complete,         ///< Every document of the point in time was read.
            Missing,          ///< The index does not exist: there is nothing to read.
            Cut,              ///< The deadline came first; what was read before it was handed over.
            CursorIncomplete, ///< A hit could not be used, or the cursor cannot prove it reached the end.
            PageTooLarge,     ///< A page was over the client's response cap.
            Rejected,         ///< The indexer refused the read as malformed (400, 405).
            Stopped,          ///< The sink returned false.
            Failed            ///< The read failed: `cause` and `reason` say why.
        };

        End end {End::Complete};
        ConnectorError::Cause cause {ConnectorError::Cause::Other}; ///< Meaningful for Failed only.
        std::string reason;                                         ///< Meaningful for Failed only.
    };

    /// Receives one captured value: the document `_id` and the compact JSON of the value. Returns false to stop.
    using CaptureSink = std::function<bool(std::string_view id, std::string valueJson)>;

    /// How IIndexerConnectorSync::settleAbandoned() ended.
    enum class AbandonedWrite
    {
        Settled,  ///< Nothing was left on the wire, or what was there resolved.
        Closing,  ///< The module or the runtime began closing before it resolved.
        TimedOut, ///< It outlived the bound (the runtime's request timeout plus a margin).
    };

    /**
     * @brief Seam over the module's writer, IndexerClientSyncAdapter (built on indexer_client).
     *
     * The only connector seam left in the module: POST /stats, POST /config and the by-id half of a deletion
     * write through the Client's `agent-state` bucket directly, and keep no seam of their own.
     *
     * The seam exposes exactly what the sync pipeline needs and nothing more: `scopeLock`,
     * `registerNotify` and `invokePendingCallbacks` deliberately do NOT cross it. Each pipeline worker
     * owns its connector and calls `flush()` on its own thread, so the connector's cross-thread
     * notify/lock machinery -- the source of the legacy module's deadlock footguns -- never comes
     * into play behind this interface.
     *
     * Errors keep the real adapter's contract: methods throw (ConnectorError, or std::runtime_error when the
     * client is gone) and the caller maps that to an HTTP result. The constructor of the real connector throws on
     * invalid configuration, which is the signal the startup gate is built on, and a test needs to
     * drive that outcome deterministically -- the original reason this interface exists.
     */
    class IIndexerConnectorSync
    {
    public:
        virtual ~IIndexerConnectorSync() = default;

        /// @brief Whether at least one configured host currently answers healthy.
        virtual bool isAvailable() const = 0;

        /// @brief Stages an upsert into the connector's bulk buffer: the body replaces the stored document,
        ///        whose user annotation is kept.
        virtual void bulkIndex(std::string_view id, std::string_view index, std::string_view data) = 0;

        /// @brief Same, with an explicit document version (external_gte versioning: an older version changes
        ///        nothing, the annotation included) and what happens to a document identical to the stored one.
        virtual void bulkIndex(std::string_view id,
                               std::string_view index,
                               std::string_view data,
                               std::string_view version,
                               UnchangedDocument unchanged) = 0;

        /**
         * @brief The same upsert of a document of @p agentId, which may also give back the annotation kept for it
         *        across a clean: a connector that holds such a value writes it only if this write creates the
         *        document.
         *
         * @param version Empty for an unversioned upsert, else as bulkIndex()'s.
         * @param unchanged As bulkIndex()'s, for a versioned upsert; an unversioned one has no such choice.
         *
         * Default: the matching bulkIndex() (@p agentId unused).
         */
        virtual void bulkIndexRestoring(std::string_view id,
                                        std::string_view index,
                                        std::string_view data,
                                        std::string_view version,
                                        std::string_view agentId,
                                        UnchangedDocument unchanged = UnchangedDocument::Write)
        {
            static_cast<void>(agentId);
            if (version.empty())
            {
                bulkIndex(id, index, data);
            }
            else
            {
                bulkIndex(id, index, data, version, unchanged);
            }
        }

        /// @brief Stages a delete operation into the connector's bulk buffer.
        virtual void bulkDelete(std::string_view id, std::string_view index) = 0;

        /// @brief Immediate delete-by-query of every document of an agent (optionally cluster-scoped).
        virtual void
        deleteByQuery(const std::string& index, const std::string& agentId, const std::string& clusterName) = 0;

        /// @brief The time a clean of several indices may take as a whole: its deletes share one deadline, now plus
        ///        this, so the caller's wait does not grow with the number of indices. Default: 18 s.
        virtual std::chrono::milliseconds cleanBudget() const
        {
            return std::chrono::milliseconds {18000};
        }

        /**
         * @brief Every write this connector still has staged or on the wire is resolved before it returns, within
         *        @p until; throws ConnectorError (Unavailable) when they do not resolve in time or the module is
         *        closing. A read that follows cannot see a document a pending delete is about to remove.
         *        Default: nothing is ever pending.
         */
        virtual void settlePendingWrites(std::chrono::steady_clock::time_point until)
        {
            static_cast<void>(until);
        }

        /**
         * @brief deleteByQuery() bounded by the caller's @p until instead of a budget of its own, so the deletes of
         *        one request share one deadline. Defaults to deleteByQuery().
         */
        virtual void deleteByQueryUntil(const std::string& index,
                                        const std::string& agentId,
                                        const std::string& clusterName,
                                        std::chrono::steady_clock::time_point until)
        {
            static_cast<void>(until);
            deleteByQuery(index, agentId, clusterName);
        }

        /**
         * @brief Reads, from a point in time of @p index, the value at @p path of every document of the agent
         *        (cluster-scoped when @p clusterName is set) that has one, and hands each to @p sink. Sends no write
         *        and waits for none: the caller settles its writes first.
         *
         * @p until is the deadline of the requests: none is sent at or past it, and one in flight then is abandoned
         * (Cut). A reply already received is still delivered to the sink in full, so the sink may run past @p until.
         *
         * @p sink is called synchronously, once per hit, with the document `_id` and the compact JSON of the value;
         * it returns false to stop the read. A failure leaves as CaptureResult::End::Failed with its cause, never
         * as an exception of the connector; an exception of the sink, or of a client that is gone, leaves as is.
         * Default: Complete, the sink never called.
         */
        virtual CaptureResult captureAnnotations(const std::string& index,
                                                 const std::string& agentId,
                                                 const std::string& clusterName,
                                                 std::string_view path,
                                                 std::chrono::steady_clock::time_point until,
                                                 const CaptureSink& sink)
        {
            static_cast<void>(index);
            static_cast<void>(agentId);
            static_cast<void>(clusterName);
            static_cast<void>(path);
            static_cast<void>(until);
            static_cast<void>(sink);
            return {};
        }

        /**
         * @brief The same delete-by-query, for a whole-agent deletion: its caller (the Task Manager,
         *        through the deletion route) waits far longer than an agent's `/stateful` request, so
         *        the implementation may give it a longer budget. Defaults to deleteByQuery().
         */
        virtual void
        deleteAgentByQuery(const std::string& index, const std::string& agentId, const std::string& clusterName)
        {
            deleteByQuery(index, agentId, clusterName);
        }

        /// @brief Immediate _update_by_query ("query" + "script") over the given indices.
        virtual void executeUpdateByQuery(const std::vector<std::string>& indices,
                                          const nlohmann::json& updateQuery) = 0;

        /// @brief Immediate _search against one index; returns the raw response body. The indexer is
        ///        asked to refuse an answer that does not cover every shard, and such an answer is never
        ///        returned. A failure leaves as ConnectorError with the cause of its category
        ///        (Unavailable for a 5xx, RetryExhausted once the retries of a refusal are spent).
        virtual nlohmann::json executeSearchQuery(const std::string& index, const nlohmann::json& searchQuery) = 0;

        /// @brief Sends the staged bulk operations now, on the caller's thread. Throws on failure.
        virtual void flush() = 0;

        /// @brief Closes the range of the session staged since the previous call. A session
        ///        that staged nothing is never closed. Default: nothing to track.
        virtual void endSession() {}

        /**
         * @brief Sends what is staged and answers one outcome per closed session, in endSession()
         *        order. Never throws for an indexer failure: that is in the outcomes.
         *
         * The default keeps a connector without per-session results all-or-nothing, as flush() is:
         * every session succeeds or every one carries the flush's cause.
         */
        virtual std::vector<SessionOutcome> flushSessions(std::size_t sessions)
        {
            try
            {
                flush();
                return std::vector<SessionOutcome>(sessions);
            }
            catch (const ConnectorError& e)
            {
                return std::vector<SessionOutcome>(sessions, SessionOutcome {false, e.cause(), e.what()});
            }
            catch (const std::exception& e)
            {
                return std::vector<SessionOutcome>(sessions,
                                                   SessionOutcome {false, ConnectorError::Cause::Other, e.what()});
            }
        }

        /// @brief Drops what is staged and not yet sent, and the session ranges, after the caller
        ///        already answered those sessions (the poisoned-batch path). Default: nothing to drop.
        virtual void discard() {}

        /**
         * @brief Waits, bounded, for a write this connector gave up on -- a chunk a failed flush() or discard()
         *        cancelled while its `_bulk` was already on the wire -- before its caller lets another connector
         *        touch the same agent.
         *
         * cancel() cannot stop a request in flight, and the barrier of a by-query only waits for the writes of
         * its OWN connector: without this wait, a delete-by-query of another worker could reach the indexer first
         * and the late `_bulk` bring back documents it had just deleted. Called after discard().
         * Default: nothing is ever left on the wire.
         */
        virtual AbandonedWrite settleAbandoned()
        {
            return AbandonedWrite::Settled;
        }

        /**
         * @brief Non-blocking: whether a chunk this connector gave up on may still be applied by the indexer (its
         *        `_bulk` is unresolved and the module is not closing). The pipeline keeps the agents of a failed
         *        batch held in the cross-lane registry while this is true, so the scan lane (another connector)
         *        cannot write their documents underneath it. Default: never.
         */
        virtual bool holdsAbandonedWrite()
        {
            return false;
        }
    };

} // namespace invsync::indexer

#endif // _INVSYNC_INDEXER_I_INDEXER_CONNECTOR_SYNC_HPP
