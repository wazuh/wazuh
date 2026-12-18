/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "sync/sessionProcessor.hpp"

#include "common/jsonMemberNames.hpp"
#include "common/jsonNestingDepth.hpp"
#include "common/logText.hpp"
#include "common/utf8.hpp"
#include "indexer/indexerClientSyncAdapter.hpp" // translateCause
#include "sync/stateIndexAllowlist.hpp"
#include "sync/syncQueryBuilder.hpp"

#include "hashHelper.h"
#include "loggerHelper.h"
#include "wazuhCommon.hpp"

#include <algorithm>
#include <json.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <set>
#include <string_view>
#include <utility>

namespace
{
    constexpr auto PROCESSOR_LOGTAG {"wazuh-manager-modulesd:inventory-sync-server:sync"};

    const LogFn& logFn()
    {
        static const LogFn instance {PROCESSOR_LOGTAG};
        return instance;
    }

    namespace fb = invsync::schema::fb;

    constexpr auto OK_BODY {R"({"status":"ok"})"};
    constexpr auto NOOP_BODY {R"({"status":"ok","noop":true})"};
    constexpr auto CHECKSUM_MISMATCH_BODY {R"({"status":"checksum_mismatch"})"};

    /// The indexer's limit on a document _id (D27).
    constexpr std::size_t MAX_DOCUMENT_ID_BYTES {512};

    invsync::sync::ProcessOutcome ok()
    {
        return {200, OK_BODY, false};
    }

    invsync::sync::ProcessOutcome noop()
    {
        return {200, NOOP_BODY, false};
    }

    std::string_view viewOf(const flatbuffers::String* value)
    {
        return value ? value->string_view() : std::string_view {};
    }

    using invsync::common::forLog;

    /**
     * @brief Lets each kind of per-document warning be logged once per session.
     *
     * A session may carry thousands of documents an agent built to be skipped: one line each would
     * let it write to the manager log at will. The first document of each kind is logged with its
     * reason; the rest only count, and the caller reports that count in one line.
     */
    class OncePerSession final
    {
    public:
        /// @return true the first time @p kind is seen in this session.
        bool first(const unsigned kind) noexcept
        {
            const auto bit = 1U << kind;
            if ((m_seen & bit) != 0)
            {
                ++m_repeats;
                return false;
            }
            m_seen |= bit;
            return true;
        }

        /// @return Occurrences that were not logged.
        std::size_t repeats() const noexcept
        {
            return m_repeats;
        }

    private:
        unsigned m_seen {0};
        std::size_t m_repeats {0};
    };

    /**
     * @brief Checksum-of-checksums, as the 5.0 facade computed it.
     *
     * Pages the agent's documents by `checksum.hash.sha1 asc` (search_after, batches of
     * @p batchSize), concatenates the checksums in that order and hashes the concatenation. The
     * query shape and the ordering are the CONTRACT with what the agent computes locally, so they
     * are kept byte-identical.
     *
     * The single-field sort needs no tiebreaker: producers hash the whole item JSON, identity
     * fields included, so two documents of one agent in one index cannot share a value.
     */
    std::string calculateChecksumOfChecksums(invsync::indexer::IIndexerConnectorSync& connector,
                                             const std::string& index,
                                             const std::string& agentId,
                                             const std::string& clusterName,
                                             std::size_t batchSize)
    {
        std::string concatenatedChecksums;
        std::string searchAfter;

        while (true)
        {
            nlohmann::json searchQuery;
            searchQuery["query"]["bool"]["must"] = nlohmann::json::array({{{"term", {{"wazuh.agent.id", agentId}}}}});
            invsync::sync::querybuilder::addClusterScope(searchQuery, clusterName);
            searchQuery["_source"] = nlohmann::json::array({"checksum.hash.sha1"});
            searchQuery["sort"] = nlohmann::json::array({nlohmann::json::object({{"checksum.hash.sha1", "asc"}})});
            searchQuery["size"] = batchSize;

            if (!searchAfter.empty())
            {
                searchQuery["search_after"] = nlohmann::json::array({searchAfter});
            }

            const auto searchResult = connector.executeSearchQuery(index, searchQuery);

            if (!searchResult.contains("hits") || !searchResult["hits"].contains("hits") ||
                searchResult["hits"]["hits"].empty())
            {
                break;
            }

            const auto& hits = searchResult["hits"]["hits"];
            for (const auto& hit : hits)
            {
                if (hit.contains("_source") && hit["_source"].contains("checksum") &&
                    hit["_source"]["checksum"].contains("hash") && hit["_source"]["checksum"]["hash"].contains("sha1"))
                {
                    concatenatedChecksums += hit["_source"]["checksum"]["hash"]["sha1"].template get<std::string>();
                }

                if (hit.contains("sort") && !hit["sort"].empty())
                {
                    searchAfter = hit["sort"][0].template get<std::string>();
                }
            }

            if (hits.size() < batchSize)
            {
                break;
            }
        }

        Utils::HashData hash(Utils::HashType::Sha1);
        hash.update(concatenatedChecksums.c_str(), concatenatedChecksums.length());
        const std::vector<unsigned char> hashResult = hash.hash();
        return wazuh::hex_encode(hashResult.data(), hashResult.size());
    }
} // namespace

namespace invsync::sync
{

    struct SessionProcessor::CleanTally
    {
        /// Why an index's annotations were not kept across its delete; one WARN per reason and clean.
        enum Reason : std::size_t
        {
            Time,
            Cursor,
            Cap,
            Size,
            Rejected,
            Skipped,
            Reasons
        };

        struct Affected
        {
            std::size_t count {0};
            std::string_view first; ///< Points into the clean's index set, which outlives the tally.
        };

        std::array<Affected, Reasons> affected;
        std::size_t kept {0};
        std::size_t oversize {0};
        std::size_t failed {0};
        bool attempted {false}; ///< At least one capture ran (or tried to).
        std::chrono::steady_clock::duration captureTime {};

        /// Allocates nothing and never throws: it runs between a capture's end and its index's delete.
        void note(Reason reason, std::string_view index) noexcept
        {
            auto& entry = affected[reason];
            if (entry.count++ == 0)
            {
                entry.first = index;
            }
        }
    };

    namespace
    {
        /// The word of each SessionProcessor::CleanTally::Reason in its WARN line, in enumerator order.
        constexpr std::array<const char*, 6> CLEAN_REASON_WORDS {
            "time", "cursor", "cap", "size", "rejected", "skipped"};

        /// Runs @p fn when it goes out of scope, on every path.
        template<typename F>
        class OnExit final
        {
        public:
            explicit OnExit(F fn)
                : m_fn {std::move(fn)}
            {
            }
            OnExit(const OnExit&) = delete;
            OnExit& operator=(const OnExit&) = delete;
            ~OnExit()
            {
                m_fn();
            }

        private:
            F m_fn;
        };

        /// A metric call that throws must not change the clean's own result or error.
        template<typename F>
        void guarded(F&& fn) noexcept
        {
            try
            {
                fn();
            }
            catch (...) // NOLINT(bugprone-empty-catch) -- telemetry never fails a session.
            {
            }
        }
    } // namespace

    void SessionProcessor::registerCaseStashMetrics(wazuh::metrics::IManager& metrics)
    {
        m_capturesFailed = metrics.getOrCreateCounter(invsync::metrics::CASE_STASH_CAPTURES_FAILED,
                                                      "Clean captures of wazuh.case that failed (a read failure or a "
                                                      "local one); their clean failed before deleting "
                                                      "that index",
                                                      "count");
        m_incompleteTime = metrics.getOrCreateCounter(
            invsync::metrics::CASE_STASH_INCOMPLETE_TIME, "Clean captures cut by the capture deadline", "count");
        m_incompleteCursor = metrics.getOrCreateCounter(invsync::metrics::CASE_STASH_INCOMPLETE_CURSOR,
                                                        "Clean captures with an unusable hit or an unprovable end",
                                                        "count");
        m_incompleteCap = metrics.getOrCreateCounter(
            invsync::metrics::CASE_STASH_INCOMPLETE_CAP, "Clean captures stopped by the stash's byte cap", "count");
        m_incompleteSize = metrics.getOrCreateCounter(
            invsync::metrics::CASE_STASH_INCOMPLETE_SIZE, "Clean captures with a page over the response cap", "count");
        m_incompleteRejected = metrics.getOrCreateCounter(invsync::metrics::CASE_STASH_INCOMPLETE_REJECTED,
                                                          "Clean captures whose read the indexer refused (400, 405)",
                                                          "count");
        m_capturesSkipped =
            metrics.getOrCreateCounter(invsync::metrics::CASE_STASH_CAPTURES_SKIPPED,
                                       "Indices whose capture a clean skipped; their delete may still fail",
                                       "count");
        m_entriesOversize = metrics.getOrCreateCounter(invsync::metrics::CASE_STASH_ENTRIES_OVERSIZE,
                                                       "Captured wazuh.case values over the per-entry cap, not kept",
                                                       "count");
        m_captureDuration =
            metrics.getOrCreateHistogram(invsync::metrics::CASE_STASH_CAPTURE_DURATION,
                                         "Time a clean spent in wazuh.case capture work, failed attempts included",
                                         "microseconds");
        m_stashEntries = metrics.getOrCreateGaugeInt(
            invsync::metrics::CASE_STASH_ENTRIES, "wazuh.case values held across cleans", "entries");
        m_stashBytes = metrics.getOrCreateGaugeInt(
            invsync::metrics::CASE_STASH_BYTES, "Bytes charged to the wazuh.case stash", "bytes");
        m_stashExpired = metrics.getOrCreateGaugeInt(
            invsync::metrics::CASE_STASH_EXPIRED, "wazuh.case values evicted unused at their expiry", "entries");
    }

    void SessionProcessor::publishStashGauges() const noexcept
    {
        if (!m_caseStash || !m_stashEntries)
        {
            return;
        }
        guarded(
            [this]
            {
                // Under the stash's lock: two workers publish in the order of the stash's own changes.
                m_caseStash->publishStats(
                    [this](const CaseStash::Stats& stats)
                    {
                        // Each on its own: one failing gauge must not leave the other two stale.
                        guarded([&] { m_stashEntries->set(static_cast<std::int64_t>(stats.entries)); });
                        guarded([&] { m_stashBytes->set(static_cast<std::int64_t>(stats.bytes)); });
                        guarded([&] { m_stashExpired->set(static_cast<std::int64_t>(stats.expired)); });
                    });
            });
    }

    void SessionProcessor::finishClean(const CleanTally& tally, const std::string& agentId) const noexcept
    {
        static_assert(CLEAN_REASON_WORDS.size() == CleanTally::Reasons, "a reason without its word");
        if (m_capturesFailed)
        {
            const std::array<const std::shared_ptr<wazuh::metrics::ICounter>*, CleanTally::Reasons> counters {
                &m_incompleteTime,
                &m_incompleteCursor,
                &m_incompleteCap,
                &m_incompleteSize,
                &m_incompleteRejected,
                &m_capturesSkipped};
            for (std::size_t reason = 0; reason < CleanTally::Reasons; ++reason)
            {
                if (const auto count = tally.affected[reason].count; count > 0)
                {
                    guarded([&] { (*counters[reason])->add(count); });
                }
            }
            if (tally.failed > 0)
            {
                guarded([&] { m_capturesFailed->add(tally.failed); });
            }
            if (tally.oversize > 0)
            {
                guarded([&] { m_entriesOversize->add(tally.oversize); });
            }
            if (tally.attempted)
            {
                guarded(
                    [&]
                    {
                        m_captureDuration->observe(static_cast<std::uint64_t>(
                            std::chrono::duration_cast<std::chrono::microseconds>(tally.captureTime).count()));
                    });
            }
        }
        publishStashGauges();

        for (std::size_t reason = 0; reason < CleanTally::Reasons; ++reason)
        {
            const auto& affected = tally.affected[reason];
            if (affected.count > 0)
            {
                guarded(
                    [&]
                    {
                        LOGFN_WARN(logFn(),
                                   "Clean from agent %s: the wazuh.case annotations of %zu index(es) could not be kept "
                                   "across the delete (reason: %s; first index: '%s').",
                                   agentId.c_str(),
                                   affected.count,
                                   CLEAN_REASON_WORDS[reason],
                                   forLog(affected.first).c_str());
                    });
            }
        }
        if (tally.attempted)
        {
            guarded(
                [&]
                {
                    LOGFN_DEBUG1(logFn(),
                                 "Clean from agent %s captured wazuh.case: %zu kept, %zu oversize, %lld us.",
                                 agentId.c_str(),
                                 tally.kept,
                                 tally.oversize,
                                 static_cast<long long>(
                                     std::chrono::duration_cast<std::chrono::microseconds>(tally.captureTime).count()));
                });
        }
    }

    SessionKind classify(const ValidatedSession& session) noexcept
    {
        return session.payloadType == fb::SessionPayload_SyncData ? SessionKind::BulkData : SessionKind::Immediate;
    }

    ProcessOutcome SessionProcessor::stageBulk(const ValidatedSession& session,
                                               indexer::IIndexerConnectorSync& connector,
                                               indexer::UnchangedDocument unchanged) const
    {
        const auto* payload = session.session->payload_as_SyncData();

        /*
         * Pre-scan pass: an operation outside the enum is a PROTOCOL error and must fail the
         * request with 400 -- but only if nothing was staged yet, or the poisoned staging would
         * drag the worker's whole open batch down with it. Scanning first keeps "reject" and
         * "stage" from interleaving. (Per-DOCUMENT problems, by contrast, are skip-with-WARN below
         * and never fail the request.)
         */
        OncePerSession skipLog;
        for (const auto* value : *payload->values())
        {
            const auto operation = value->operation();
            if (operation != fb::Operation_Upsert && operation != fb::Operation_Delete)
            {
                return {400, R"({"error":"Invalid operation","code":400})", false};
            }
        }

        // An annotation nobody restored leaves the stash at its expiry here too, not only at the next clean: once
        // per session and only while the stash holds something, at the cost of the entries it evicts. A stash with
        // nothing left to restore then stops sending every upsert through the restoring call, and its gauges follow.
        if (m_caseStash && !m_caseStash->empty())
        {
            guarded(
                [this]
                {
                    if (m_caseStash->evictExpired() > 0)
                    {
                        publishStashGauges();
                    }
                });
        }

        // Manager-controlled metadata, built once and merged over every upsert. Any field the agent
        // tries to set under these keys gets clobbered, so the agent cannot impersonate another agent
        // or another cluster (as the 5.0 facade did). That holds for the nested spelling only,
        // which is why documents whose dotted member names reach `wazuh.*` are skipped before the
        // merge. merge_patch() replaces whatever non-object value the agent put on the path
        // (`"wazuh":"x"`, `"wazuh":{"agent":[1]}`), where operator[] would throw out of this
        // function and fail every co-batched session with it (D29). Its strings are the Start's,
        // which validation proved serializable.
        // `wazuh.case` is the user's annotation, written on the indexer side only: the null member makes
        // merge_patch() remove it from the agent's document, so an agent cannot plant a value that every
        // later upsert would then keep as if a user had written it. The stored one is not touched: the
        // write keeps it (PRESERVED_PATH).
        nlohmann::json overlay;
        overlay["wazuh"]["agent"]["id"] = session.agentId;
        overlay["wazuh"]["agent"]["name"] = session.agentName;
        overlay["wazuh"]["agent"]["version"] = session.agentVersion;
        overlay["wazuh"]["agent"]["groups"] = session.groups;
        overlay["wazuh"]["agent"]["host"]["architecture"] = session.architecture;
        overlay["wazuh"]["agent"]["host"]["hostname"] = session.hostname;
        overlay["wazuh"]["agent"]["host"]["os"]["name"] = session.osname;
        overlay["wazuh"]["agent"]["host"]["os"]["platform"] = session.osplatform;
        overlay["wazuh"]["agent"]["host"]["os"]["type"] = session.ostype;
        overlay["wazuh"]["agent"]["host"]["os"]["version"] = session.osversion;
        overlay["wazuh"]["cluster"]["name"] = session.clusterName;
        overlay["wazuh"]["case"] = nullptr;

        std::size_t staged {0};
        std::size_t skipped {0};
        std::size_t stagedBytes {0};

        for (const auto* value : *payload->values())
        {
            // Layer-2 allowlist, per document (as in the 5.0 facade): the index must be in the
            // agent's own scope, and wazuh-states-vulnerabilities is clean-only (its documents are
            // produced by the manager's scanner, never by agents).
            const auto rawIndex = viewOf(value->index());
            if (!isAgentScopedStateIndex(rawIndex))
            {
                if (skipLog.first(0))
                {
                    LOGFN_WARN(logFn(),
                               "Skipping bulk entry for agent %s: index '%s' does not belong to the wazuh-states-* "
                               "family.",
                               session.agentId.c_str(),
                               forLog(rawIndex).c_str());
                }
                ++skipped;
                continue;
            }
            if (rawIndex == VULNERABILITIES_INDEX)
            {
                if (skipLog.first(1))
                {
                    LOGFN_WARN(logFn(),
                               "Rejecting agent write to '%s' (agent %s): agents may clean it, never write it.",
                               std::string {VULNERABILITIES_INDEX}.c_str(),
                               session.agentId.c_str());
                }
                ++skipped;
                continue;
            }

            if (viewOf(value->id()).empty())
            {
                if (skipLog.first(2))
                {
                    LOGFN_WARN(logFn(),
                               "Skipping bulk entry for agent %s: DataValue is missing the required 'id' field.",
                               session.agentId.c_str());
                }
                ++skipped;
                continue;
            }

            // D36: the id goes into the bulk action line escaped but not validated, and the indexer
            // refuses a request whose JSON is not UTF-8 -- the same shared failure D27 describes.
            // Only the agent's part is asked: the cluster name and the agent id are the manager's.
            if (!common::isValidUtf8(viewOf(value->id())))
            {
                if (skipLog.first(9))
                {
                    LOGFN_WARN(logFn(),
                               "Skipping bulk entry for agent %s: its id '%s' is not valid UTF-8.",
                               session.agentId.c_str(),
                               forLog(viewOf(value->id())).c_str());
                }
                ++skipped;
                continue;
            }

            const bool isUpsert = value->operation() == fb::Operation_Upsert;

            // _id = {cluster}_{agent(3)}_{document id}: the cluster scoping that keeps two
            // same-numbered agents of different clusters from colliding (as in the 5.0 facade).
            std::string elementId;
            elementId.reserve(session.clusterName.size() + session.agentId.size() + viewOf(value->id()).size() + 2);
            elementId.append(session.clusterName);
            elementId.append("_");
            elementId.append(session.agentId);
            elementId.append("_");
            elementId.append(viewOf(value->id()));

            // D27: the indexer refuses an _id over 512 bytes, and that one refused item would fail
            // the whole group commit -- every co-batched session with it, on every re-POST.
            if (elementId.size() > MAX_DOCUMENT_ID_BYTES)
            {
                if (skipLog.first(3))
                {
                    LOGFN_WARN(
                        logFn(),
                        "Skipping bulk entry for agent %s: its _id is %zu bytes, over the indexer's %zu-byte limit.",
                        session.agentId.c_str(),
                        elementId.size(),
                        MAX_DOCUMENT_ID_BYTES);
                }
                ++skipped;
                continue;
            }

            if (isUpsert)
            {
                // Strict parse before staging: nlohmann rejects unescaped control characters
                // (literal newlines that would smuggle extra NDJSON actions into the bulk stream)
                // and trailing garbage; the object-root requirement closes the rest.
                if (value->data() == nullptr)
                {
                    if (skipLog.first(4))
                    {
                        LOGFN_WARN(
                            logFn(),
                            "Skipping bulk entry for agent %s: DataValue is missing the 'data' field for Upsert.",
                            session.agentId.c_str());
                    }
                    ++skipped;
                    continue;
                }

                const std::string_view rawData {reinterpret_cast<const char*>(value->data()->data()),
                                                value->data()->size()};

                // Before the parse, on the raw bytes (D24): dump() below recurses once per level, so
                // a deep enough document would overflow this worker's stack and take the whole of
                // modulesd down.
                if (common::exceedsNestingDepth(rawData))
                {
                    if (skipLog.first(5))
                    {
                        LOGFN_WARN(logFn(),
                                   "Skipping bulk entry for agent %s: DataValue body nests deeper than %zu levels.",
                                   session.agentId.c_str(),
                                   common::MAX_JSON_NESTING_DEPTH);
                    }
                    ++skipped;
                    continue;
                }

                nlohmann::json document = nlohmann::json::parse(rawData, nullptr, /*allow_exceptions=*/false);
                if (document.is_discarded() || !document.is_object())
                {
                    if (skipLog.first(6))
                    {
                        LOGFN_WARN(logFn(),
                                   "Skipping bulk entry for agent %s: DataValue body is not a JSON object.",
                                   session.agentId.c_str());
                    }
                    ++skipped;
                    continue;
                }

                // The overlay below rewrites the nested identity only. A dotted member name
                // ("wazuh.agent.id", "agent.id" inside "wazuh", ...) is a different key to nlohmann,
                // survives the merge, and is expanded by the indexer into a second value of the
                // field the overlay just bound. Dotted names that cannot reach `wazuh.*` stay in
                // their own subtree and are left alone.
                if (common::dottedNameReachesWazuh(document))
                {
                    if (skipLog.first(7))
                    {
                        LOGFN_WARN(logFn(),
                                   "Skipping bulk entry for agent %s: DataValue body has a dotted member name that "
                                   "would expand into the wazuh.* fields.",
                                   session.agentId.c_str());
                    }
                    ++skipped;
                    continue;
                }

                // Everything that can throw while BUILDING the document stays per-document (D29): an
                // exception out of stageBulk() fails the worker's whole open batch, because the
                // pipeline cannot tell it from a connector failure. Nothing has reached the connector
                // for this document yet, so skipping it leaves the staged state exact.
                std::string dataString;
                try
                {
                    document.merge_patch(overlay);
                    dataString = document.dump();
                }
                catch (const nlohmann::json::exception& e)
                {
                    if (skipLog.first(8))
                    {
                        LOGFN_WARN(logFn(),
                                   "Skipping bulk entry for agent %s: DataValue body cannot be serialized: %s.",
                                   session.agentId.c_str(),
                                   e.what());
                    }
                    ++skipped;
                    continue;
                }
                stagedBytes += dataString.size();

                // Both forms are scripted updates that keep the stored annotation. version > 0 also checks
                // state.document_version (external_gte); 0/absent has no version guard. While the stash keeps any
                // annotation, the connector is also given the agent so it can restore one on a create.
                if (m_caseStash && !m_caseStash->empty())
                {
                    const auto version = value->version();
                    connector.bulkIndexRestoring(elementId,
                                                 rawIndex,
                                                 dataString,
                                                 version > 0 ? std::to_string(version) : std::string {},
                                                 session.agentId,
                                                 version > 0 ? unchanged : indexer::UnchangedDocument::Write);
                }
                else if (const auto version = value->version(); version > 0)
                {
                    connector.bulkIndex(elementId, rawIndex, dataString, std::to_string(version), unchanged);
                }
                else
                {
                    connector.bulkIndex(elementId, rawIndex, dataString);
                }
            }
            else
            {
                // Before the delete is staged, never on a cleanup path: an annotation kept for a document the
                // agent deleted must not come back on a later document of the same _id.
                if (m_caseStash)
                {
                    m_caseStash->drop(session.agentId, rawIndex, elementId);
                }
                connector.bulkDelete(elementId, rawIndex);
            }

            ++staged;
        }

        // DataContext items are deliberately NOT indexed: they exist to feed the vulnerability
        // scanner's context (the scan lane consumes them when it lands).

        if (skipLog.repeats() > 0)
        {
            LOGFN_WARN(logFn(),
                       "Skipped %zu more bulk entr%s of agent %s in this session, for the reasons logged above.",
                       skipLog.repeats(),
                       skipLog.repeats() == 1 ? "y" : "ies",
                       session.agentId.c_str());
        }

        if (m_docsIndexed)
        {
            m_docsIndexed->add(staged);
            m_docsSkipped->add(skipped);
            m_bytesIngested->add(stagedBytes);
        }

        if (staged == 0)
        {
            LOGFN_WARN(logFn(),
                       "Session from agent %s staged nothing (%zu document(s) skipped); answering no-op.",
                       session.agentId.c_str(),
                       skipped);
            return noop();
        }

        return {200, OK_BODY, true};
    }

    ProcessOutcome SessionProcessor::executeImmediate(const ValidatedSession& session,
                                                      indexer::IIndexerConnectorSync& connector) const
    {
        if (session.payloadType == fb::SessionPayload_Cleans)
        {
            return executeCleans(session, connector);
        }
        if (session.payloadType == fb::SessionPayload_ChecksumModule)
        {
            return executeChecksum(session, connector);
        }
        return executeMetadataOrGroups(session, connector);
    }

    ProcessOutcome SessionProcessor::executeCleans(const ValidatedSession& session,
                                                   indexer::IIndexerConnectorSync& connector) const
    {
        // The stash's gauges follow every clean, whatever ends it: an exception of the setup below (the index set,
        // cleanBudget()) included. finishClean() publishes them itself, before flush(), and marks them done.
        bool gaugesPublished = false;
        const OnExit gauges {[this, &gaugesPublished]() noexcept
                             {
                                 if (!gaugesPublished)
                                 {
                                     publishStashGauges();
                                 }
                             }};

        // Dedup with a set, like the legacy Context::dataCleanIndices: an agent may repeat an
        // index and each one must be deleted exactly once.
        std::set<std::string> indices;
        OncePerSession ignoredLog;
        for (const auto* item : *session.session->payload_as_Cleans()->items())
        {
            const auto index = viewOf(item->index());
            if (index.empty() || !isAgentScopedStateIndex(index))
            {
                if (ignoredLog.first(0))
                {
                    LOGFN_WARN(logFn(),
                               "Cleans from agent %s: ignoring index '%s' (not in the wazuh-states-* family).",
                               session.agentId.c_str(),
                               forLog(index).c_str());
                }
                continue;
            }
            indices.emplace(index);
        }

        if (indices.empty())
        {
            return noop(); // The gauges are published on the way out, as for every clean.
        }

        // Each delete is IMMEDIATE, not staged: it returns once the indexer applied it, so "200 answered" means
        // "deletes applied" -- and, since the worker serves this agent's sessions in order, a follow-up SyncData of
        // the same agent (a full resync's second request) cannot overtake the deletes. The connector first waits for
        // every write it still has pending, so neither can the deletes overtake an earlier session's documents. The
        // flush() below sends nothing then; it stays as a harmless no-op so a connector that does stage keeps the
        // same durability contract.
        //
        // With a stash, each index's annotations (PRESERVED_PATH) are read before its delete, so the documents the
        // agent sends again can get them back. The deletes share ONE deadline (the caller's wait does not grow with
        // the number of indices); the captures stop at half of it, so the deletes keep the other half.
        using Clock = std::chrono::steady_clock;
        using End = indexer::CaptureResult::End;
        const auto start = Clock::now();
        const auto budget = std::chrono::duration_cast<Clock::duration>(connector.cleanBudget());
        const auto until = start + budget;
        const auto captureUntil = start + budget / 2;
        const auto& agentId = session.agentId;

        CleanTally tally;
        try
        {
            // A delete this connector still has on the wire must land before a capture reads its document, or the
            // capture would keep the annotation of a document the agent deleted.
            if (m_caseStash)
            {
                connector.settlePendingWrites(until);
            }

            bool latched = false; // A cut or a full stash: the later captures of this clean would fare no better.
            for (const auto& index : indices)
            {
                if (!m_caseStash || index == VULNERABILITIES_INDEX)
                {
                    connector.deleteByQueryUntil(index, agentId, m_managerClusterName, until);
                    continue;
                }
                if (latched || Clock::now() >= captureUntil)
                {
                    tally.note(CleanTally::Skipped, index);
                    m_caseStash->dropIndex(agentId, index);
                    connector.deleteByQueryUntil(index, agentId, m_managerClusterName, until);
                    continue;
                }

                tally.attempted = true;
                std::optional<CaseStash::Walk> walk;
                indexer::CaptureResult result;
                const auto captureStart = Clock::now();
                try
                {
                    walk.emplace(m_caseStash->beginCapture(agentId, index));
                    result = connector.captureAnnotations(index,
                                                          agentId,
                                                          m_managerClusterName,
                                                          indexer::PRESERVED_PATH,
                                                          captureUntil,
                                                          [&walk, &tally](std::string_view id, std::string value)
                                                          {
                                                              switch (walk->add(id, std::move(value)))
                                                              {
                                                                  case CaseStash::AddResult::Kept:
                                                                      ++tally.kept;
                                                                      return true;
                                                                  case CaseStash::AddResult::TooLarge:
                                                                      ++tally.oversize;
                                                                      return true;
                                                                  case CaseStash::AddResult::Full: break;
                                                              }
                                                              return false;
                                                          });
                }
                catch (...)
                {
                    // The walk is released by the unwinding, before the clean's telemetry runs.
                    tally.captureTime += Clock::now() - captureStart;
                    ++tally.failed;
                    throw;
                }
                tally.captureTime += Clock::now() - captureStart;
                if (result.end == End::Failed)
                {
                    // This index and the following ones are neither invalidated nor deleted: the agent retries the
                    // clean and the annotations are still in the indexer. Whatever stopped the read (a denial, a
                    // point in time or an index that went away, a request the indexer refused), the clean answers
                    // as unavailable: nothing was deleted and the same clean can be sent again.
                    ++tally.failed;
                    throw indexer::ConnectorError(result.reason,
                                                  result.cause == indexer::ConnectorError::Cause::RetryExhausted
                                                      ? result.cause
                                                      : indexer::ConnectorError::Cause::Unavailable);
                }

                switch (result.end)
                {
                    case End::Cut:
                        tally.note(CleanTally::Time, index);
                        latched = true;
                        break;
                    case End::Stopped:
                        tally.note(CleanTally::Cap, index);
                        latched = true;
                        break;
                    case End::CursorIncomplete: tally.note(CleanTally::Cursor, index); break;
                    case End::PageTooLarge: tally.note(CleanTally::Size, index); break;
                    case End::Rejected: tally.note(CleanTally::Rejected, index); break;
                    default: break;
                }

                // Nothing between invalidate() and the delete can throw: the delete's arguments already exist.
                m_caseStash->invalidate(*walk, result.end == End::Complete || result.end == End::Missing);
                try
                {
                    connector.deleteByQueryUntil(index, agentId, m_managerClusterName, until);
                }
                catch (...)
                {
                    // The delete may have been applied: what the walk read is the only copy left.
                    m_caseStash->publish(std::move(*walk));
                    throw;
                }
                m_caseStash->publish(std::move(*walk));
            }
        }
        catch (...)
        {
            gaugesPublished = true;
            finishClean(tally, agentId);
            throw;
        }
        gaugesPublished = true;
        finishClean(tally, agentId);
        connector.flush();

        return ok();
    }

    ProcessOutcome SessionProcessor::executeDeleteAgent(const std::string& agentId,
                                                        indexer::IIndexerConnectorSync& connector,
                                                        const AgentDeletionDeps& deletion,
                                                        std::chrono::steady_clock::time_point until) const
    {
        // First, before either half can fail: a deleted agent's annotations must not outlive it.
        if (m_caseStash)
        {
            m_caseStash->dropAgent(agentId);
        }
        // The stash's gauges follow every deletion, whether it succeeds or throws.
        const OnExit gauges {[this]() noexcept { publishStashGauges(); }};

        using Clock = std::chrono::steady_clock;
        using indexer::ConnectorError;

        // The two halves of a whole-agent deletion, both on the agent's own shard worker, so two deletions
        // of one agent never overlap and both are ordered behind the agent's in-flight sessions.
        //
        // BY-ID (AGENT_DELETION_SCOPE_BY_ID: `wazuh-agent-config`, `wazuh-agent-stats`, whose `_id` IS the agent id).
        // POST /config and POST /stats write them through the `agent-state` bucket, which is `ordered`: an op is
        // never sent before an earlier op of its (index, _id) has a final outcome. So:
        //  1. cancel(agent), not awaited: the agent's pending reports are dropped, an in-flight one is marked (it is
        //     never requeued; if its bulk succeeds it stays applied, and the ordered key keeps our delete behind it).
        //  2. ONE Group with both deletes, tagged with the agent and committed at once, so a refused add
        //     leaves nothing half-queued. A client closing between the adds and commit() is seen only in the
        //     ticket, after the by-query: harmless, the deletion is idempotent and answers 503 either way.
        //  3. Its ticket is awaited after the by-query, inside the same budget (`until`).
        //
        // The residual, named rather than implied: cancel(agent) also lifts the ambiguous-retry pin of a
        // report that timed out on a node (IC README § Ordered buckets, the ambiguous-retry window,
        // and § Cancellation), so the
        // ordered key no longer holds our delete behind it. That node may still apply the report after the delete
        // reached another one, and the document reappears. The sweeper note()d below deletes such late documents
        // by id one window later, best effort.
        std::shared_ptr<indexer_client::IWriter> writer;
        indexer_client::GroupTicket ticket;
        // Every failure after the cancel cancels again, without waiting: our own committed deletes are then
        // dropped instead of landing after the 503, and the dispatcher's retry starts from a clean key.
        const auto cancelAgent = [&writer, &agentId]()
        {
            try
            {
                static_cast<void>(writer->cancel(agentId));
            }
            catch (...) // LCOV_EXCL_LINE -- the library answers through the ticket; never let it escape.
            {
            }
        };

        if (deletion.byId)
        {
            writer = deletion.agentState.lock();
            if (!writer)
            {
                throw ConnectorError("the agent-state writer is gone (the module is stopping)",
                                     ConnectorError::Cause::Unavailable);
            }

            cancelAgent(); // Step 1: drop what the agent still has pending in the bucket.

            auto group = writer->group();
            for (const auto& index : AGENT_DELETION_SCOPE_BY_ID)
            {
                indexer_client::Op op;
                op.kind = indexer_client::Op::Kind::Delete;
                op.index = std::string {index};
                op.id = agentId;
                op.tag = agentId;
                if (const auto cause = group.add(std::move(op)); cause != indexer_client::Cause::None)
                {
                    const auto reason = group.lastAddReason();
                    cancelAgent(); // The Group is abandoned uncommitted when it goes out of scope.
                    throw ConnectorError(std::string {"by-id delete refused ("} + indexer_client::toString(cause) +
                                             (reason.empty() ? "" : ": " + reason) + ")",
                                         indexer::translateCause(cause));
                }
            }
            ticket = group.commit();
        }

        // BY-QUERY (AGENT_DELETION_SCOPE_BY_QUERY: this cluster's `wazuh-states-*`), written by the sync pipeline,
        // so this worker's connector deletes it in order.
        //
        // deleteAgentByQuery is immediate, exactly like executeCleans()'s deleteByQuery: it returns once applied
        // (the durability of the 200), after the connector waited for every write it still had pending, and
        // it bounds itself with the deletion route's budget instead of an agent request's. A 404 for a
        // not-yet-created index counts as success inside the connector, so re-running a delete is harmless (that is
        // the dispatcher's retry contract). The trailing flush() is the same harmless no-op as in executeCleans().
        //
        // KNOWN LIMITATION, deliberate, and confined to this half: a _delete_by_query is a SEARCH,
        // so it only sees refreshed segments. This deletion arrives behind the agent's last session
        // (authd removes the key, then relays after its purge delay), so whatever that session wrote
        // inside the index refresh interval is invisible to the query and survives -- and with the
        // agent gone from client.keys nothing ever overwrites it. Refreshing each index first would
        // close it, and is deliberately not done: deferring the purge costs the indexer less under
        // load and lets the other workers' writes for this agent land first. Repeating the deletion
        // is the recovery.
        std::string scope;
        try
        {
            for (const auto& index : AGENT_DELETION_SCOPE_BY_QUERY)
            {
                connector.deleteAgentByQuery(std::string {index}, agentId, m_managerClusterName);
                scope += scope.empty() ? "" : ", ";
                scope += index;
            }
            connector.flush();
        }
        catch (...)
        {
            if (writer)
            {
                cancelAgent();
            }
            throw;
        }

        if (deletion.byId)
        {
            // The by-id wait, in slices so `closing` and the shared deadline are honoured while the bucket works.
            while (!ticket.ready())
            {
                if (deletion.closing && deletion.closing->load(std::memory_order_acquire))
                {
                    cancelAgent();
                    throw ConnectorError("the module is closing before the by-id deletes resolved",
                                         ConnectorError::Cause::Unavailable);
                }
                const auto now = Clock::now();
                if (now >= until)
                {
                    cancelAgent();
                    throw ConnectorError("the deletion budget ran out before the by-id deletes resolved",
                                         ConnectorError::Cause::Unavailable);
                }
                static_cast<void>(ticket.wait(std::min(now + deletion.slice, until)));
            }

            const auto results = ticket.wait(Clock::now());
            if (!results.ok())
            {
                cancelAgent();
                throw ConnectorError(std::string {"by-id deletes failed ("} + indexer_client::toString(results.cause) +
                                         (results.reason.empty() ? "" : ": " + results.reason) + ")",
                                     indexer::translateCause(results.cause));
            }
            for (const auto& result : results.value)
            {
                // Ok covers Deleted and NotFound (deleting an absent document is the idempotent retry). A missing
                // INDEX is a permanent item failure to the library, but here it means there is nothing to delete
                // -- the same answer the by-query half gives a 404.
                const bool indexMissing = result.status == indexer_client::Status::Failed &&
                                          result.cause == indexer_client::Cause::ItemPermanent &&
                                          result.httpStatus == 404 &&
                                          result.itemErrorType == "index_not_found_exception";
                if (result.status != indexer_client::Status::Ok && !indexMissing)
                {
                    cancelAgent();
                    throw ConnectorError(std::string {"a by-id delete failed ("} +
                                             indexer_client::toString(result.cause) +
                                             (result.reason.empty() ? "" : ": " + result.reason) + ")",
                                         indexer::translateCause(result.cause));
                }
            }

            if (const auto sweeper = deletion.sweeper.lock())
            {
                sweeper->note(agentId);
            }
        }

        // "completed", not "deleted every": the refresh interval can hide what the agent's last session wrote (see
        // the KNOWN LIMITATION above), and a late report can outlive the by-id half until the sweep (see the top).
        LOGFN_INFO(logFn(),
                   "Deletion of agent %s %s completed (%s).",
                   agentId.c_str(),
                   deletion.byId ? "state, configuration and statistics documents" : "state documents",
                   scope.c_str());
        return ok();
    }

    ProcessOutcome SessionProcessor::executeChecksum(const ValidatedSession& session,
                                                     indexer::IIndexerConnectorSync& connector) const
    {
        const auto* payload = session.session->payload_as_ChecksumModule();
        const std::string index {viewOf(payload->index())};
        const std::string claimed {viewOf(payload->checksum())};

        // ONE attempt, no retries (D16): the worker already flushed this agent's earlier deltas
        // (same shard, batch cut), so the only staleness left is the indexer's refresh interval --
        // and a false mismatch there costs one full resync, which is correct, just expensive.
        const auto calculated =
            calculateChecksumOfChecksums(connector, index, session.agentId, m_managerClusterName, m_queryBatchSize);

        if (calculated != claimed)
        {
            LOGFN_DEBUG1(logFn(),
                         "Checksum mismatch for agent %s on '%s': agent claims %s, manager calculated %s.",
                         session.agentId.c_str(),
                         index.c_str(),
                         claimed.c_str(),
                         calculated.c_str());
            return {409, CHECKSUM_MISMATCH_BODY, false};
        }

        return ok();
    }

    ProcessOutcome SessionProcessor::executeMetadataOrGroups(const ValidatedSession& session,
                                                             indexer::IIndexerConnectorSync& connector) const
    {
        // Layer-1 allowlist applied to the DECLARED indices before they reach the update-by-query
        // URL: the painless scripts are agent-scoped by the query, but there is no reason to let a
        // session aim them at indices outside the agent-state family at all.
        std::vector<std::string> indices;
        indices.reserve(session.indices.size());
        for (const auto& index : session.indices)
        {
            if (!isAgentScopedStateIndex(index))
            {
                LOGFN_WARN(logFn(),
                           "Metadata/groups session from agent %s: ignoring declared index '%s' (not in the "
                           "wazuh-states-* family).",
                           session.agentId.c_str(),
                           forLog(index).c_str());
                continue;
            }
            indices.push_back(index);
        }

        if (indices.empty())
        {
            return noop();
        }

        nlohmann::json updateQuery;
        switch (session.mode)
        {
            case fb::Mode_MetadataDelta:
                updateQuery = querybuilder::buildMetadataUpdateQuery(session.agentId,
                                                                     session.agentName,
                                                                     session.agentVersion,
                                                                     session.architecture,
                                                                     session.hostname,
                                                                     session.osname,
                                                                     session.osplatform,
                                                                     session.ostype,
                                                                     session.osversion,
                                                                     session.globalVersion);
                break;
            case fb::Mode_GroupDelta:
                updateQuery =
                    querybuilder::buildGroupsUpdateQuery(session.agentId, session.groups, session.globalVersion);
                break;
            case fb::Mode_MetadataCheck:
                updateQuery = querybuilder::buildMetadataCheckQuery(session.agentId,
                                                                    session.agentName,
                                                                    session.agentVersion,
                                                                    session.architecture,
                                                                    session.hostname,
                                                                    session.osname,
                                                                    session.osplatform,
                                                                    session.ostype,
                                                                    session.osversion);
                break;
            default: updateQuery = querybuilder::buildGroupsCheckQuery(session.agentId, session.groups); break;
        }
        querybuilder::addClusterScope(updateQuery, m_managerClusterName);

        connector.executeUpdateByQuery(indices, updateQuery);

        return ok();
    }

} // namespace invsync::sync
