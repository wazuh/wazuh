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
#include "common/utf8.hpp"
#include "sync/stateIndexAllowlist.hpp"
#include "sync/syncQueryBuilder.hpp"

#include "hashHelper.h"
#include "loggerHelper.h"
#include "stringHelper.h"

#include <json.hpp>

#include <set>
#include <string_view>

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

    /// Longest prefix of a session-supplied string a log line carries.
    constexpr std::size_t MAX_LOGGED_NAME_BYTES {64};

    /**
     * @brief A session-supplied string made safe for a log line.
     *
     * The agent controls these strings, so they are never written raw: every byte outside printable
     * ASCII, and the backslash, is written as \xNN (no forged line through a newline, no terminal
     * escape, no invalid UTF-8 in the log), and the text is cut at MAX_LOGGED_NAME_BYTES.
     */
    std::string forLog(std::string_view text)
    {
        static constexpr char HEX[] {"0123456789abcdef"};

        std::string out;
        const auto shown = text.substr(0, MAX_LOGGED_NAME_BYTES);
        out.reserve(shown.size() + 3);
        for (const char raw : shown)
        {
            const auto c = static_cast<unsigned char>(raw);
            if (c >= 0x20 && c < 0x7f && c != '\\')
            {
                out.push_back(raw);
            }
            else
            {
                out.append("\\x");
                out.push_back(HEX[c >> 4]);
                out.push_back(HEX[c & 0x0f]);
            }
        }
        if (text.size() > shown.size())
        {
            out.append("...");
        }
        return out;
    }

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
        /// @param silent Nothing is reported at all: the session was already staged once, and its
        ///               documents were reported then.
        explicit OncePerSession(const bool silent) noexcept
            : m_silent {silent}
        {
        }

        /// @return true the first time @p kind is seen in this session.
        bool first(const unsigned kind) noexcept
        {
            if (m_silent)
            {
                return false;
            }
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
        const bool m_silent;
        unsigned m_seen {0};
        std::size_t m_repeats {0};
    };

    /**
     * @brief Checksum-of-checksums, ported from the legacy facade (inventorySyncFacade.hpp:434-503).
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
        return Utils::asciiToHex(hashResult);
    }
} // namespace

namespace invsync::sync
{

    SessionKind classify(const ValidatedSession& session) noexcept
    {
        return session.payloadType == fb::SessionPayload_SyncData ? SessionKind::BulkData : SessionKind::Immediate;
    }

    ProcessOutcome SessionProcessor::stageBulk(const ValidatedSession& session,
                                               indexer::IIndexerConnectorSync& connector,
                                               const Staging staging,
                                               indexer::UnchangedDocument unchanged) const
    {
        const bool again = staging == Staging::Again;
        const auto* payload = session.session->payload_as_SyncData();

        /*
         * Pre-scan pass: an operation outside the enum is a PROTOCOL error and must fail the
         * request with 400 -- but only if nothing was staged yet, or the poisoned staging would
         * drag the worker's whole open batch down with it. Scanning first keeps "reject" and
         * "stage" from interleaving. (Per-DOCUMENT problems, by contrast, are skip-with-WARN below
         * and never fail the request.)
         */
        OncePerSession skipLog {again};
        for (const auto* value : *payload->values())
        {
            const auto operation = value->operation();
            if (operation != fb::Operation_Upsert && operation != fb::Operation_Delete)
            {
                return {400, R"({"error":"Invalid operation","code":400})", false};
            }
        }

        // Manager-controlled metadata, built once and merged over every upsert. Any field the agent
        // tries to set under these keys gets clobbered, so the agent cannot impersonate another agent
        // or another cluster (legacy facade:1244-1258). That holds for the nested spelling only,
        // which is why documents whose dotted member names reach `wazuh.*` are skipped before the
        // merge. merge_patch() replaces whatever non-object value the agent put on the path
        // (`"wazuh":"x"`, `"wazuh":{"agent":[1]}`), where operator[] would throw out of this
        // function and fail every co-batched session with it (D29). Its strings are the Start's,
        // which validation proved serializable.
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

        std::size_t staged {0};
        std::size_t skipped {0};
        std::size_t stagedBytes {0};

        for (const auto* value : *payload->values())
        {
            // Layer-2 allowlist, per document (legacy facade:1144-1166): the index must be in the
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
            // same-numbered agents of different clusters from colliding (legacy facade:1236-1242).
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

                // version > 0 rides the external_gte path (a scripted update that checks
                // state.document_version); 0/absent uses plain indexing (legacy facade:1263-1272).
                if (const auto version = value->version(); version > 0)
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

        if (m_docsIndexed && !again)
        {
            m_docsIndexed->add(staged);
            m_docsSkipped->add(skipped);
            m_bytesIngested->add(stagedBytes);
        }

        if (staged == 0 && again)
        {
            return noop();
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
        // Dedup with a set, like the legacy Context::dataCleanIndices: an agent may repeat an
        // index and each one must be deleted exactly once.
        std::set<std::string> indices;
        OncePerSession ignoredLog {/*silent=*/false};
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
            return noop();
        }

        // deleteByQuery STAGES into the connector (it is flushed, not immediate), so the flush
        // right here is what makes "200 answered" mean "deletes applied" -- and what keeps a
        // follow-up SyncData of the same agent (a full resync's second request) from being
        // reordered ahead of the deletes.
        for (const auto& index : indices)
        {
            connector.deleteByQuery(index, session.agentId, m_managerClusterName);
        }
        connector.flush();

        return ok();
    }

    ProcessOutcome SessionProcessor::executeDeleteAgent(const std::string& agentId,
                                                        indexer::IIndexerConnectorSync& connector) const
    {
        // The BY-QUERY half of a whole-agent deletion, and only that half: this connector is the one
        // that writes state documents, so it is the one that can delete them in order (on the
        // agent's own shard, behind that agent's in-flight sessions). The agent's `/config` and
        // `/stats` documents are written by the ASYNC connector, and the deletion route deletes them by
        // document id on that connector's own queue instead -- see AGENT_DELETION_SCOPE_BY_ID and
        // deleteAgentEndpoint.hpp for why a by-query pass from here could not order against a report
        // that queue had accepted but not yet pushed.
        //
        // deleteByQuery stages; the flush is the durability of the 200, exactly like
        // executeCleans() -- a 404 for a not-yet-created index counts as success inside the
        // connector, so re-running a delete is harmless (that is authd's retry contract).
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
        for (const auto& index : AGENT_DELETION_SCOPE_BY_QUERY)
        {
            connector.deleteByQuery(std::string {index}, agentId, m_managerClusterName);
            scope += scope.empty() ? "" : ", ";
            scope += index;
        }
        connector.flush();

        // "state documents", not "every document": the other half of the scope is queued on the
        // async connector by the endpoint, and its outcome is not observable from here. And
        // "completed", not "deleted every": the refresh interval can hide what the agent's last
        // session wrote -- see the KNOWN LIMITATION above.
        LOGFN_INFO(logFn(), "Deletion of agent %s state documents completed (%s).", agentId.c_str(), scope.c_str());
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
