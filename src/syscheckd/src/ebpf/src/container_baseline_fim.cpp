/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Option A: container FIM baseline through the host event flow.
 *
 * Rows are STREAMED into a per-container scoped DBSync transaction as they
 * arrive, rather than buffering the whole node's baseline in memory first: the
 * scanner emits a container's rows contiguously and then reports that
 * container's completeness, so the status callback is a natural container
 * boundary. Peak memory is therefore one row, not one node.
 *
 * Per container:
 *  1. First row opens a scoped fim_db_transaction_start (container_id = <id>),
 *     isolating change detection to that container's rows.
 *  2. Each row is checksummed and pushed with fim_db_transaction_sync_row_json.
 *  3. On the container's status callback the transaction is finalised:
 *       - complete scan -> fim_db_transaction_deleted_rows(), so rows that no
 *         longer exist become DELETED events;
 *       - INCOMPLETE scan -> plain close, deliberately skipping delete
 *         detection, because a capped/partial walk produced only a SUBSET of
 *         the container's files and absence must not be read as removal.
 *  4. After all containers, containers still in the DB but no longer KNOWN to
 *     container_instances (as opposed to merely stopped) have their rows aged
 *     out as DELETED.
 */

#include "container_baseline_fim.h"

#include "container_row_budget.h"
#include "container_baseline.h"
#include "container_baseline_fim_bridge.h"
#include "container_event_drain.hpp"
#include "db.h"
#include "fimCommonDefs.h"

#include "commonDefs.h"

#include <json.hpp>

#include <algorithm>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_set>
#include <vector>

namespace
{

    std::recursive_mutex container_state_mutex;

    // The daemon's non-recursive database lifetime barrier. Entry points own
    // exactly one guard; never acquire it while holding container_state_mutex.
    class ScanGuard
    {
    public:
        ScanGuard() { fim_container_scan_lock(); }
        ~ScanGuard() { fim_container_scan_unlock(); }
        ScanGuard(const ScanGuard&) = delete;
        ScanGuard& operator=(const ScanGuard&) = delete;
    };

    /// Plain pass-through for a message that needs no formatting. Preferred over
    /// the templates below by overload resolution, so a literal message skips
    /// snprintf entirely — no 512-byte truncation, and no -Wformat-security
    /// diagnostic for a "format" string that was never a format string.
    void LogDebug(const char* msg)
    {
        fim_container_baseline_log_debug(msg);
    }

    void LogWarn(const char* msg)
    {
        fim_container_baseline_log_warn(msg);
    }

    void LogError(const char* msg)
    {
        fim_container_baseline_log_error(msg);
    }

    /// printf-style wrapper over the bridge's logging shims.
    template <typename... Args>
    void LogDebug(const char* fmt, Args... args)
    {
        char buffer[512];
        std::snprintf(buffer, sizeof(buffer), fmt, args...);
        fim_container_baseline_log_debug(buffer);
    }

    template <typename... Args>
    void LogWarn(const char* fmt, Args... args)
    {
        char buffer[512];
        std::snprintf(buffer, sizeof(buffer), fmt, args...);
        fim_container_baseline_log_warn(buffer);
    }

    template <typename... Args>
    void LogError(const char* fmt, Args... args)
    {
        char buffer[512];
        std::snprintf(buffer, sizeof(buffer), fmt, args...);
        fim_container_baseline_log_error(buffer);
    }

    using JsonPtr = std::unique_ptr<cJSON, decltype(&cJSON_Delete)>;

    /// Every container id that holds a row in file_entry, or nothing when the
    /// query failed -- which is not the same answer as "no containers", and no
    /// caller may confuse them: one authorises deletions, the other must not.
    ///
    /// One parse, because both callers were doing their own and the cJSON array
    /// is easy to read a little differently each time -- a null valuestring, an
    /// empty string and a non-string element are all things the query can
    /// produce and all things a second copy of this loop can forget.
    std::optional<std::set<std::string>> distinctContainerIds()
    {
        JsonPtr ids {fim_db_get_distinct_container_ids(FIMDB_FILE_TABLE_NAME), cJSON_Delete};

        // Not an array is not an empty node either. cJSON_ArrayForEach() walks
        // an object's MEMBERS just as happily as an array's elements, so
        // without this a malformed reply would be read as a list of container
        // ids -- and one of the two callers deletes the rows of every container
        // absent from what it is given.
        if (!ids || !cJSON_IsArray(ids.get()))
        {
            return std::nullopt;
        }

        std::set<std::string> out;
        const cJSON* id_json = nullptr;
        cJSON_ArrayForEach(id_json, ids.get())
        {
            const char* container_id = cJSON_GetStringValue(id_json);

            if (container_id && *container_id)
            {
                out.insert(container_id);
            }
        }

        return out;
    }

    struct ContainerTxnCtx
    {
        std::string container_id;
        /// cb_fim_origin_t: what the stateless alert reports as its "mode".
        int origin{CB_FIM_ORIGIN_SCAN};
        std::map<std::string, std::pair<uint64_t, int>> pending_sync {};
    };

    /// @return whether the column now holds @p sync. A caller that is WITHDRAWING
    ///         documents has to know: the row still reports if this failed, and
    ///         the count it reports to the operator must say so.
    bool writeSyncFlag(const cJSON* row, int sync)
    {
        pending_sync_item_t item {};
        item.json = const_cast<cJSON*>(row);
        item.sync_value = sync;

        if (fim_db_set_sync_flag(const_cast<char*>(FIMDB_FILE_TABLE_NAME), &item, sync) != 0)
        {
            LogError("Container FIM: could not persist a reporting flag.");
            return false;
        }

        return true;
    }

    void flushSyncFlags(ContainerTxnCtx& ctx)
    {
        for (const auto& [path, update] : ctx.pending_sync)
        {
            const auto& [version, sync] = update;
            std::unique_ptr<cJSON, decltype(&cJSON_Delete)> json {cJSON_CreateObject(), cJSON_Delete};

            if (!json || !cJSON_AddStringToObject(json.get(), "path", path.c_str()) ||
                    !cJSON_AddStringToObject(json.get(), "container_id", ctx.container_id.c_str()) ||
                    !cJSON_AddNumberToObject(json.get(), "version", static_cast<double>(version)))
            {
                LogError("Container FIM: could not allocate a pending reporting flag.");
                continue;
            }

            writeSyncFlag(json.get(), sync);
        }

        ctx.pending_sync.clear();
    }

    // C-compatible txn callback — called by DBSync for INSERTED / MODIFIED / DELETED.
    void container_txn_callback(ReturnTypeCallback result_type, const cJSON* result_json, void* user_data)
    {
        if (!result_json || !user_data) return;

        auto* ctx = static_cast<ContainerTxnCtx*>(user_data);

        const cJSON* row_data = result_json;
        const cJSON* old_data  = nullptr;
        Operation_t op;

        switch (result_type)
        {
            case INSERTED:
                op = OPERATION_CREATE;
                break;

            case MODIFIED:
                row_data = cJSON_GetObjectItem(result_json, "new");

                if (!row_data) return;

                // DBSync's "old" object carries exactly the columns that changed,
                // which is what the alert's changed_fields is derived from.
                old_data = cJSON_GetObjectItem(result_json, "old");
                op = OPERATION_MODIFY;
                break;

            case DELETED:
                op = OPERATION_DELETE;
                break;

            case DB_ERROR:
                LogDebug("Container FIM baseline: DBSync reported an error for container '%s'.",
                         ctx->container_id.c_str());
                return;

            default:
                return;
        }

        const cJSON* path_json = cJSON_GetObjectItem(row_data, "path");

        if (!path_json || !cJSON_IsString(path_json)) return;

        const cJSON* version_json = cJSON_GetObjectItem(row_data, "version");
        const uint64_t version = version_json
                                 ? static_cast<uint64_t>(cJSON_GetNumberValue(version_json))
                                 : 1;

        const std::string id = ctx->container_id + ":" + cJSON_GetStringValue(path_json);

        // The alert first, then the stateful document — the same order file.c uses,
        // so a consumer reading both sees the notification no later than the state
        // it describes.
        fim_send_container_stateless_event(row_data, old_data, static_cast<int>(op), ctx->origin);

        // The sync column is read before the persist path takes its copy, which it
        // normalises in place and frees.
        const cJSON* stored_sync = cJSON_GetObjectItem(row_data, "sync");
        const int previous_sync = cJSON_IsNumber(stored_sync) ? stored_sync->valueint : 0;

        // row_data belongs to DBSync and is const, so the persist path gets its own
        // copy rather than normalising DBSync's tree in place. A duplicate is
        // markedly cheaper than the print-and-reparse it replaces, which serialised
        // the whole row -- container context blob included -- and tokenised it
        // straight back, once per row.
        cJSON* row_copy = cJSON_Duplicate(row_data, 1);

        if (!row_copy) return;

        const int sync =
            fim_persist_baseline_row(id.c_str(), static_cast<int>(op), "wazuh-states-fim-files", row_copy, version);

        if (op != OPERATION_DELETE && sync >= 0 && sync != previous_sync)
        {
            ctx->pending_sync[cJSON_GetStringValue(path_json)] = {version, sync};
        }
        else if (op == OPERATION_DELETE)
        {
            ctx->pending_sync.erase(cJSON_GetStringValue(path_json));
        }
    }

    /// Owns one container's scoped transaction for its lifetime.
    ///
    /// The handle must be closed exactly once on every path, including an
    /// exception: fim_db_transaction_deleted_rows() is what closes it in the happy
    /// case, so a throw between start and that call previously leaked the handle
    /// (there was no RAII and no catch anywhere in this file, so the exception also
    /// escaped into syscheckd's main()).
    class ScopedContainerTxn
    {
        public:
            ScopedContainerTxn(const std::string& container_id, int origin)
                : m_ctx {container_id, origin}
                , m_limit {fim_container_baseline_row_limit()}
            {
                fim_container_doc_budget_initialize(container_id.c_str());

                if (m_limit > 0)
                {
                    loadStoredPaths();
                }

                nlohmann::json txn_json;
                txn_json["tables"] = nlohmann::json::array({"file_entry"});
                txn_json["scope"]  = {{"column", FIMDB_FILE_CONTAINER_ID_COLUMN},
                    {"value",  container_id}
                };
                const std::string txn_str = txn_json.dump();

                m_txn = fim_db_transaction_start(txn_str.c_str(), container_txn_callback, &m_ctx);

                if (!m_txn)
                {
                    LogDebug("Container FIM baseline: could not start a transaction for container '%s'.",
                             container_id.c_str());
                }
            }

            ~ScopedContainerTxn()
            {
                // Only reached if finish() was not called (i.e. an exception unwound
                // past it); close without delete detection so a half-finished scan
                // cannot delete rows.
                if (m_txn)
                {
                    fim_db_transaction_close(m_txn);
                    m_txn = nullptr;
                    flushSyncFlags(m_ctx);
                }
            }

            ScopedContainerTxn(const ScopedContainerTxn&) = delete;
            ScopedContainerTxn& operator=(const ScopedContainerTxn&) = delete;

            [[nodiscard]] bool valid() const
            {
                return m_txn != nullptr;
            }

            /// Stores one row, subject to this container's own row ceiling.
            ///
            /// The ceiling is measured against what the container HOLDS: the rows
            /// stored before this pass plus the new ones stored since. Counting only
            /// this pass let a capped pass, which kept its unrefreshed rows, be
            /// followed by another that stored up to the limit again.
            ///
            /// Two refusals are possible and they mean different things. The
            /// per-container cap is refused here, and only for a row the container
            /// does not hold yet, so it never stops a stored row from being
            /// refreshed. The NODE ceiling is refused by dbsync underneath (max_rows
            /// on file_entry), and used to be swallowed by the LogDebug below —
            /// measured on a real node, 8,643 rows were refused that way while the
            /// scan reported "0 partial scan(s)". That one can hit any row, so it
            /// leaves the row set incomplete; rowsBlockingDeletes() carries it.
            bool syncRow(const nlohmann::json& row)
            {
                if (!m_txn) return false;

                const auto path_it = row.find("path");
                const std::string path = (path_it != row.end() && path_it->is_string()) ? path_it->get<std::string>() : "";
                const bool stored = m_stored_known && m_stored.count(path) != 0;

                if (!container_row_admitted(m_limit, m_stored_known ? m_held : m_synced, stored))
                {
                    ++m_capped;
                    return false;
                }

                if (fim_db_transaction_sync_row_json(m_txn, "file_entry", row.dump().c_str()) != FIMDB_OK)
                {
                    ++m_unstored;
                    LogDebug("Container FIM baseline: failed to sync a row for container '%s'.",
                             m_ctx.container_id.c_str());
                    return false;
                }

                ++m_synced;

                if (m_stored_known && !stored)
                {
                    m_stored.insert(path);
                    ++m_held;
                }

                return true;
            }

            [[nodiscard]] size_t rowsSynced() const
            {
                return m_synced;
            }
            [[nodiscard]] size_t rowsRefused() const
            {
                return m_capped + m_unstored;
            }

            /// Refusals after which delete detection would remove files that still
            /// exist. Without the stored path set, the cap cannot tell a refresh from
            /// a new row, so its refusals count too.
            [[nodiscard]] size_t rowsBlockingDeletes() const
            {
                return m_unstored + (m_stored_known ? 0 : m_capped);
            }

            /// @param detect_deletions false for an incomplete scan: the rows this
            ///        transaction did NOT refresh are missing because the walk was
            ///        capped or a path was unreadable, not because the files are gone.
            void finish(bool detect_deletions)
            {
                if (!m_txn) return;

                if (detect_deletions)
                {
                    if (fim_db_transaction_deleted_rows(m_txn, container_txn_callback, &m_ctx) != FIMDB_OK)
                    {
                        LogWarn("Container FIM baseline: delete detection failed for container '%s'.",
                                m_ctx.container_id.c_str());
                    }
                }
                else
                {
                    fim_db_transaction_close(m_txn);
                }

                m_txn = nullptr; // closed either way
                flushSyncFlags(m_ctx);
            }

        private:
            /// Read before the scoped transaction opens, like the document count.
            void loadStoredPaths()
            {
                std::unique_ptr<cJSON, decltype(&cJSON_Delete)> paths
                {
                    fim_db_get_container_paths(m_ctx.container_id.c_str()), cJSON_Delete};

                if (!paths)
                {
                    LogWarn("Container FIM baseline: could not read the rows stored for container '%s'; "
                            "its row limit counts this pass only, and suppresses delete detection when it bites.",
                            m_ctx.container_id.c_str());
                    return;
                }

                const cJSON* item = nullptr;
                cJSON_ArrayForEach(item, paths.get())
                {
                    if (cJSON_IsString(item) && item->valuestring)
                    {
                        m_stored.insert(item->valuestring);
                    }
                }
                m_held = m_stored.size();
                m_stored_known = true;
            }

            ContainerTxnCtx m_ctx;
            const int m_limit;
            TXN_HANDLE m_txn {nullptr};
            std::unordered_set<std::string> m_stored;
            bool m_stored_known {false};
            std::size_t m_held {0};
            std::size_t m_synced {0};
            std::size_t m_capped {0};
            std::size_t m_unstored {0};
    };

    /// Removes every trace of ONE container, in the only order that works.
    ///
    /// The sole copy of this sequence. Both callers -- the whole-node sweep and the
    /// per-container cleanup a removal triggers -- go through here, so the ordering
    /// cannot drift between them.
    ///
    /// Deliberately does NOT prune orphaned contexts. A prune deletes the context
    /// of every container absent from a list, and a caller that was told "this one
    /// container went" has no authoritative view of which others still exist;
    /// pruning against that would delete live containers' contexts. Only the
    /// whole-node path, which obtained and checked a full list, may prune.
    ///
    /// Returns false, and keeps the budget and the context, unless the container is
    /// confirmed to hold no rows afterwards. Releasing either while rows survive
    /// would let the container exceed its document limit, and would emit those rows'
    /// eventual DELETEs without the context that says what they refer to. The rows
    /// are still absent from the next whole-node listing, so the periodic sweep
    /// retries. The row count decides, not the transaction's result: a failed
    /// delete detection still closes the transaction, which removes the rows
    /// without reporting them.
    static bool SweepOneContainer(const std::string& container_id, int origin)
    {
        ScopedContainerTxn txn{container_id, origin};

        // No rows synced -> every stored row becomes DELETED.
        txn.finish(true);
        const int remaining = fim_db_count_container_rows(container_id.c_str(), nullptr);

        if (remaining != 0)
        {
            LogWarn("Container FIM: could not confirm the rows of removed container '%s' were deleted; "
                    "keeping its context and document budget until a later sweep succeeds.",
                    container_id.c_str());
            return false;
        }

        // After the rows are gone, not before: the DELETEs above run through
        // container_txn_callback and decrement the very count being released, so
        // releasing first would drop a map entry that the sweep then re-creates and
        // leaves non-zero.
        fim_container_doc_budget_release(container_id.c_str());

        // Same ordering, same reason: the DELETE events emitted just above are
        // built from this context, so it cannot go first.
        fim_db_delete_container_context(container_id.c_str());
        return true;
    }

    /// Streams the baseline into per-container transactions.
    class BaselineDriver
    {
        public:
            /// `may_detect_deletions` is D15 (12-blocking-decisions.md) reaching the
            /// database. A path reconcile re-reads a handful of named files, so the
            /// rows it produces are a subset of the container's files BY DESIGN, not
            /// by accident — and delete detection over a subset deletes everything
            /// else the container owns. The whole-node and per-container walks pass
            /// true and stay gated on `partial` as before.
            ///
            /// `origin` (cb_fim_origin_t) is what this run's alerts report as their
            /// FIM "mode": a walk is a scan, a reconcile is whodata-driven.
            explicit BaselineDriver(bool may_detect_deletions = true, int origin = CB_FIM_ORIGIN_SCAN)
                : m_may_delete(may_detect_deletions)
                , m_origin(origin)
            {
            }

            void onRow(const char* container_id, const char* row_json)
            {
                if (!container_id || !row_json) return;

                auto row = nlohmann::json::parse(row_json, nullptr, false);

                if (row.is_discarded())
                {
                    LogDebug("Container FIM baseline: discarded a malformed row for container '%s'.",
                             container_id);
                    ++m_malformed_rows;
                    return;
                }

                // Every path the walker actually produced a row for. A targeted
                // re-read uses it as the other half of its absence proof: a
                // submitted path that the walker counted as scanned but that
                // appears in no row is NOT proof of anything, so the counts and
                // this set have to agree before a row may be removed. See
                // VerifiedAbsentPaths().
                //
                // Only for a path reconcile. A walk streams every file of every
                // container it reads -- measured at six figures of rows on a real
                // node -- and holding all of those paths would cost megabytes for
                // a set no walk ever looks at. A path reconcile is bounded by the
                // staging buffer's per-container path budget instead.
                if (!m_may_delete)
                {
                    if (const auto path = row.find("path"); path != row.end() && path->is_string())
                    {
                        m_seen_paths.insert(path->get<std::string>());
                    }
                }

                // Stable checksum so DBSync can detect row-level changes between runs.
                //
                // container_id is excluded deliberately: it is part of the row's
                // primary key already, so rows are told apart by it without the
                // digest. The container's metadata is not here to exclude — it is
                // stored once under that id rather than copied onto the row, which
                // is what keeps editing one label from rewriting the checksum of
                // every file row of that container and re-emitting the whole file
                // set as MODIFIED.
                auto checksumInput = row;
                checksumInput.erase("container_id");
                const std::string dump = checksumInput.dump();
                char sha1[41] = {0};
                fim_compute_row_checksum(dump.c_str(), sha1);
                row["checksum"] = std::string(sha1);

                if (!m_may_delete)
                {
                    // A path reconcile persists row by row, outside any
                    // transaction. It must not open a container-scoped one: closing
                    // that runs deleteRowsByStatusField() unconditionally, so
                    // re-reading one named file DELETED every other row of the
                    // container -- C27. may_detect_deletions == false suppresses the
                    // DELETED callbacks and nothing else. Measured on a live agent:
                    // modifying f1 alerted "modified", modifying f2 then alerted
                    // "added" because f1's reconcile had removed f2's row, and 1 of
                    // 5 rows survived three single-file changes (D18).
                    syncRowDirect(container_id, row);
                    return;
                }

                beginContainer(container_id);

                if (!m_txn || !m_txn->valid()) return;

                // m_rows counts rows the database KEPT, not rows handed to it.
                // Counting the latter is what let a baseline report 100,063 rows
                // while the table held 91,420 -- the shortfall appeared in no
                // counter and no log line (23.4). A total that cannot be wrong in
                // that direction is the whole point of reporting one.
                if (m_txn->syncRow(row))
                {
                    ++m_rows;
                }
                else
                {
                    ++m_refused;
                }
            }

            void onStatus(const cb_container_status_t& status)
            {
                if (!status.container_id) return;

                const std::string id{status.container_id};
                m_scanned.insert(id);

                // Recorded before the path-reconcile return below, because a
                // targeted re-read reaches exactly that return and still needs
                // the walker's own account of what it managed to look at. These
                // are the fields VerifiedAbsentPaths() reasons over; nothing here
                // authorises a deletion by itself.
                ++m_statuses;
                m_any_partial = m_any_partial || status.partial != 0;
                m_roots_scanned += status.roots_scanned;
                m_roots_missing += status.roots_missing;

                if (!m_may_delete)
                {
                    // Nothing to close: a path reconcile never opened a
                    // transaction, and it has no ageing-out to do -- its rows are a
                    // subset of the container's files by design (D15), so "not
                    // refreshed" carries no information about the rest.
                    return;
                }

                // A complete scan that produced no rows still needs a transaction,
                // so previously-stored rows for this container age out as DELETED.
                beginContainer(id);

                // status.partial is the WALKER's verdict, reached before a single
                // row touches the database. A row the database refused is just as
                // missing, and until now nothing carried that back: measured on a
                // real node, 8,643 rows were refused while every scan in the window
                // reported "0 partial scan(s)". Suppressing deletions on it is D11
                // rule 4 — never let a partial view delete.
                const bool current = m_txn && m_current == id;
                const std::size_t refused = current ? m_txn->rowsRefused() : 0;
                const std::size_t blocking = current ? m_txn->rowsBlockingDeletes() : 0;
                const bool partial = container_scan_is_partial(status.partial != 0, blocking);

                if (blocking > 0)
                {
                    LogWarn("Container FIM baseline: container '%s' stored %zu row(s) and %zu were refused "
                            "(per-container limit %d, node limit %d). Its file state is incomplete, so "
                            "delete detection is suppressed for it this pass.",
                            id.c_str(),
                            m_txn ? m_txn->rowsSynced() : 0,
                            refused,
                            fim_container_baseline_row_limit(),
                            fim_container_baseline_node_row_limit());
                }
                else if (refused > 0)
                {
                    // Every refused row is one the container never stored, so files
                    // that vanished still age out and free room for the next pass.
                    LogWarn("Container FIM baseline: container '%s' is at its limit of %d stored row(s); "
                            "%zu new file(s) were not stored. Stored files are still refreshed and deletions "
                            "still detected.",
                            id.c_str(),
                            fim_container_baseline_row_limit(),
                            refused);
                }

                if (partial)
                {
                    // D17: each reason is named, because they are not equally
                    // actionable — a row cap clears itself next cycle, an
                    // unreadable rootfs is usually a PID that exited, and a
                    // rejected path means something handed us a path we would not
                    // walk.
                    LogDebug("Container FIM baseline: incomplete scan for container '%s' "
                             "(row cap: %s, rootfs unreadable: %s, path rejected: %s); "
                             "skipping delete detection to avoid false FIM deletions.",
                             status.container_id,
                             status.row_cap_hit ? "yes" : "no",
                             status.rootfs_unreadable ? "yes" : "no",
                             status.paths_rejected ? "yes" : "no");
                    ++m_partial;
                }

                if (status.roots_missing > 0)
                {
                    // NOT a reason to suppress: the walk looked and the root is not
                    // in this image, which is a fact about the container. Treating
                    // it as incompleteness is C24 — the condition is static, so the
                    // suppression never lifted and that container's deletions were
                    // never reported at all. Still worth saying out loud, because a
                    // configured directory no image contains is usually a mistake.
                    LogDebug("Container FIM baseline: %d of %d configured director%s absent from container "
                             "'%s' image; delete detection proceeds over the %d that resolved.",
                             status.roots_missing,
                             status.roots_missing + status.roots_scanned,
                             (status.roots_missing + status.roots_scanned) == 1 ? "y is" : "ies are",
                             status.container_id,
                             status.roots_scanned);
                }

                finishCurrent(m_may_delete && !partial);
            }

            /// Containers still holding rows in the DB but no longer known to
            /// container_instances at all. A container that is merely STOPPED is
            /// still known and must be left alone — its rows are the state to
            /// resume diffing against when it restarts.
            ///
            /// @return the ids that still hold rows once the sweep has run, or
            ///         nothing when the id query failed. This is the same answer
            ///         a SELECT DISTINCT would give immediately afterwards, and
            ///         it costs nothing here because the sweep has already read
            ///         the ids and already knows which ones it deleted. That
            ///         query is a DISTINCT over every FIM row on the node, and
            ///         the baseline ran three of them.
            std::optional<std::set<std::string>> sweepStale(const std::set<std::string>& known)
            {
                finishCurrent(true);

                const auto db_ids = distinctContainerIds();

                std::set<std::string> stale;
                std::set<std::string> surviving;

                // Without this list neither half below is safe. The row sweep needs
                // it to know which containers still hold rows. The context prune
                // needs it too: a container absent from `known` whose rows could not
                // be listed may still hold rows, and pruning its context would emit
                // their eventual DELETEs without it. Skip both; the next sweep retries.
                if (!db_ids)
                {
                    LogWarn("Container FIM baseline: could not read container ids from the database; "
                            "skipping the stale-container sweep and the context prune.");
                    m_stale = 0;
                    return std::nullopt;
                }

                for (const auto& id : *db_ids)
                {
                    // The listing precedes the walk; a container discovered
                    // during it is still live even if absent from that snapshot.
                    if (known.find(id) == known.end() && m_scanned.find(id) == m_scanned.end())
                    {
                        stale.insert(id);
                    }
                    else
                    {
                        surviving.insert(id);
                    }
                }

                // A container whose sweep could not be confirmed still holds rows,
                // so the prune below must keep its context as if it were live.
                std::set<std::string> unswept;

                for (const auto& id : stale)
                {
                    LogDebug("Container FIM baseline: container '%s' is gone; ageing out its FIM rows.",
                             id.c_str());

                    if (!SweepOneContainer(id, m_origin))
                    {
                        unswept.insert(id);
                    }
                }

                // Recovers contexts orphaned by a crash between deleting a
                // container's rows and deleting its context. Once the rows are
                // gone the row scan above can never find that container again, so
                // only the live list can identify it.
                //
                // `known` is the whole-node container list, which the caller
                // already established was answered -- an incomplete list here
                // would delete the contexts of containers that still exist. A
                // container the walk discovered after that listing is live too, and
                // context_sink has just stored its context.
                std::set<std::string> live_ids{known};
                live_ids.insert(m_scanned.begin(), m_scanned.end());
                live_ids.insert(unswept.begin(), unswept.end());

                std::vector<const char*> live;
                live.reserve(live_ids.size());

                for (const auto& id : live_ids)
                {
                    live.push_back(id.c_str());
                }

                fim_db_prune_container_contexts(live.empty() ? nullptr : live.data(),
                                                static_cast<int>(live.size()));

                m_stale = stale.size() - unswept.size();

                // Every stale container's rows are gone now, so this is exactly
                // what the table holds -- plus the ones whose sweep could not be
                // confirmed, which still hold theirs.
                surviving.insert(unswept.begin(), unswept.end());

                return surviving;
            }

            [[nodiscard]] size_t rows() const
            {
                return m_rows;
            }
            [[nodiscard]] size_t refused() const
            {
                return m_refused;
            }
            [[nodiscard]] size_t scanned() const
            {
                return m_scanned.size();
            }
            [[nodiscard]] size_t partial() const
            {
                return m_partial;
            }
            [[nodiscard]] size_t stale() const
            {
                return m_stale;
            }
            [[nodiscard]] size_t malformedRows() const
            {
                return m_malformed_rows;
            }
            [[nodiscard]] const std::set<std::string>& seenPaths() const
            {
                return m_seen_paths;
            }
            [[nodiscard]] size_t statuses() const
            {
                return m_statuses;
            }
            [[nodiscard]] bool anyPartial() const
            {
                return m_any_partial;
            }
            [[nodiscard]] int rootsScanned() const
            {
                return m_roots_scanned;
            }
            [[nodiscard]] int rootsMissing() const
            {
                return m_roots_missing;
            }

        private:
            /// One row, no transaction, no scope, no status field: the row is
            /// compared against its stored self and nothing else is touched.
            void syncRowDirect(const std::string& container_id, const nlohmann::json& row)
            {
                m_direct_ctx.container_id = container_id;
                m_direct_ctx.origin       = m_origin;

                if (!directRowAdmitted(container_id, row))
                {
                    ++m_refused;
                    return;
                }

                fim_container_doc_budget_initialize(container_id.c_str());

                if (fim_db_container_file_sync(row.dump().c_str(), container_txn_callback, &m_direct_ctx) != FIMDB_OK)
                {
                    LogDebug("Container FIM reconcile: failed to persist a row for container '%s'.",
                             container_id.c_str());
                    return;
                }

                flushSyncFlags(m_direct_ctx);
                ++m_rows;
            }

            /// The row ceiling on the reconcile path, which stores rows between
            /// baselines and used to bypass it entirely. A failed lookup admits the
            /// row: the node-wide ceiling still bounds the table.
            static bool directRowAdmitted(const std::string& container_id, const nlohmann::json& row)
            {
                const int limit = fim_container_baseline_row_limit();
                const auto path = row.find("path");

                if (limit <= 0 || path == row.end() || !path->is_string())
                {
                    return true;
                }

                const int stored =
                    fim_db_count_container_rows(container_id.c_str(), path->get_ref<const std::string&>().c_str());

                if (stored != 0)
                {
                    return true;
                }

                const int held = fim_db_count_container_rows(container_id.c_str(), nullptr);
                return held < 0 || container_row_admitted(limit, static_cast<size_t>(held), false);
            }

            void beginContainer(const std::string& container_id)
            {
                if (m_txn && m_current == container_id) return;

                // The scanner emits a container's rows contiguously, so a different
                // id means the previous container is done.
                finishCurrent(true);

                m_current = container_id;
                m_txn     = std::make_unique<ScopedContainerTxn>(container_id, m_origin);
            }

            void finishCurrent(bool detect_deletions)
            {
                if (!m_txn) return;

                m_txn->finish(detect_deletions);
                m_txn.reset();
                m_current.clear();
            }

            const bool                           m_may_delete{true};
            const int                            m_origin{CB_FIM_ORIGIN_SCAN};
            ContainerTxnCtx                      m_direct_ctx{};
            std::unique_ptr<ScopedContainerTxn> m_txn;
            std::string                          m_current;
            std::set<std::string>                m_scanned;
            size_t                               m_rows{0};     // stored
            size_t                               m_refused{0};  // offered and turned away
            size_t                               m_partial{0};
            size_t                               m_stale{0};
            size_t                               m_malformed_rows{0};

            // The walker's own account of this run, used only by a targeted
            // re-read deciding whether absence was PROVED. Aggregated across
            // statuses because one run may report several containers; a
            // targeted re-read names exactly one, which is why it also checks
            // that exactly one status arrived.
            std::set<std::string>                m_seen_paths;
            size_t                               m_statuses{0};
            bool                                 m_any_partial{false};
            int                                  m_roots_scanned{0};
            int                                  m_roots_missing{0};
    };

    void dbsync_sink(const char* container_id, const char* /*table*/, const char* row_json, void* user_data)
    {
        if (!user_data) return;

        static_cast<BaselineDriver*>(user_data)->onRow(container_id, row_json);
    }

    /// Stores the container's context before any of its rows arrive.
    ///
    /// A non-zero return makes the baseline skip the container entirely, which is
    /// the right answer to a failed write: file rows stored against a context that
    /// is not there would, when the container is eventually swept, produce deletes
    /// describing a container nothing can identify.
    int context_sink(const char* container_id, const char* context_json, void* /*user_data*/)
    {
        if (!container_id || !context_json) return 1;

        if (fim_db_set_container_context(container_id, context_json) != FIMDB_OK)
        {
            LogDebug("Container FIM baseline: could not store the context for container '%s'; "
                     "its rows are skipped this pass rather than stored without it.",
                     container_id);
            return 1;
        }

        return 0;
    }

    void status_sink(const cb_container_status_t* status, void* user_data)
    {
        if (!status || !user_data) return;

        // FIM baselines files only, so the netns flags carry no information here;
        // they are reported by the Syscollector consumer, which does collect
        // network-namespace-scoped rows.
        static_cast<BaselineDriver*>(user_data)->onStatus(*status);
    }

    /// Collects every known container and, separately, the ones allowed to report.
    ///
    /// Both halves come from one reply deliberately. `known` is what authorises
    /// deletions, so it must hold EVERY container -- a withheld one has not been
    /// removed, and leaving it out would delete the rows the cap is holding back.
    /// `admitted` is the subset whose rows may still be offered upward.
    struct ContainerListing
    {
        std::set<std::string> known;
        std::set<std::string> admitted;

        /// Whether `known` is the whole node, keys and all. False when the
        /// connector is still withholding running containers its resolver has
        /// not keyed.
        bool complete {false};

        /// Whether the connector named the containers it could not key. The
        /// pending flags below override this coverage claim; without either,
        /// false means an old connector and only `complete` can permit a sweep.
        ///
        /// The ids themselves are not kept. They arrive through the SAME sink as
        /// every other container, with the cap's verdict for each, so `known`
        /// and `admitted` already hold them and this file has no question left
        /// that a separate set would answer. Only the drain needs them apart,
        /// and for a reason that does not apply here: it has to notice one
        /// DEPARTING, which no event reports.
        bool unkeyedKnown {false};

        /// The connector has a verdict coming but has not reached it, which
        /// forces both flags above to false. Carried on the listing rather
        /// than read back from the bridge: this is a property of THIS reply,
        /// and asking afterwards would answer about whatever reply came last.
        bool settling {false};
        /// Named verdicts are usable, but ids omitted by a silent source keep
        /// their stored reporting state and authorise no absence-based cleanup.
        bool sourcesPending {false};
    };

    /// Called for every container the connector knows of, keyed or not --
    /// ApplyListing() feeds the unkeyed ones through here too, with the
    /// connector's own decision for each. `known` must hold them both: the
    /// bridge reads absence from it as "this snapshot predates the container"
    /// and retakes the listing, which for one that can never be keyed would
    /// mean retaking it per batch.
    void container_id_sink(const char* container_id, int synced, void* user_data)
    {
        if (!container_id || !user_data) return;

        auto* listing = static_cast<ContainerListing*>(user_data);
        listing->known.insert(container_id);

        if (synced != 0)
        {
            listing->admitted.insert(container_id);
        }
    }

    /// Fetches one listing without holding the container transaction lock.
    ///
    /// The snapshot is only replaced when the connector actually answered: a
    /// failed listing reports no containers, and applying that would withhold
    /// every container's rows over a momentary blip.
    ///
    /// @return cbaseline_list_containers()' own count, negative when it could
    ///         not be asked. That, AND listing.complete, is what says whether a
    ///         stale sweep may run.
    struct AdmissionReply
    {
        ContainerListing listing;
        cb_list_status_t status {};
        uint64_t generation;
        int listed;
    };

    AdmissionReply fetchContainerAdmission()
    {
        AdmissionReply reply;
        reply.generation = fim_container_admission_generation();
        reply.listed = cbaseline_list_containers_ex(CB_DEFAULT_CONNECTOR_SOCKET_PATH, container_id_sink,
                                                    &reply.listing, &reply.status);
        return reply;
    }

    // Application, including the install's synchronous reconcile, stays inside
    // the baseline/recovery transaction lock. Only the fetch is allowed outside.
    int applyContainerAdmission(AdmissionReply& reply)
    {
        auto& listing = reply.listing;
        const auto& listStatus = reply.status;
        const auto admissionGeneration = reply.generation;
        const int listed = reply.listed;
        fim_container_events::noteAdmissionListing(listed >= 0);

        if (listed < 0) return listed;

        // Before the early return below, which a pending reply would otherwise
        // take as "an older connector" -- pending forces both of these to 0.
        // That branch keeps the previous snapshot, and at a cold start there is
        // none, so the bridge stayed FAIL-OPEN for the whole settling window on
        // every agent restart. Holding instead is what leaves each row at the
        // flag the previous run gave it.
        listing.sourcesPending = (listStatus.sources_pending != 0);

        if (listStatus.admission_pending != 0)
        {
            listing.settling = true;
            fim_container_set_admission_pending_if_current(admissionGeneration);
            return listed;
        }

        listing.complete = (listStatus.complete != 0);
        listing.unkeyedKnown = (listStatus.unkeyed_known != 0);

        // What the snapshot needs is every container that EXISTS, by id -- it
        // decides who may report, and that question never touches an
        // attribution key. `complete` answers a different one: whether every
        // container in the list is keyed, which is what the cgroup map needs.
        //
        // Gating on `complete` conflated the two. A container whose cgroup no
        // process reports never resolves, so `complete` stayed false for as
        // long as it ran, the snapshot was never replaced again, and every
        // container that started afterwards was absent from it and read as
        // refused -- silent for the life of the process.
        //
        // So install as soon as the connector has named what it could not key,
        // and let the unkeyed ids ride along as their own category. A silent
        // source can instead carry a settled verdict for only the ids named;
        // the bridge keeps the rest unknown until that source enumerates.
        if (!listing.complete && !listing.unkeyedKnown && !listing.sourcesPending)
        {
            // An older connector that reports neither. Nothing distinguishes a
            // container it omitted from one that is gone, so keep the previous
            // snapshot: before the first listing there is none and the bridge
            // is fail-open, which is the same safe direction. A container that
            // appears meanwhile waits one cycle to be admitted.
            //
            // This is the ONLY path that clears the hold without installing
            // anything, and it is why the clear is not done once above the
            // branch. Clearing there left the hold off while nothing was
            // installed yet, so a reader on another thread -- the event drain,
            // or a row batch through the second refresh path -- fell through to
            // fail-open and reported a container this call was two statements
            // away from refusing. fim_container_set_admission() clears it under
            // the same lock as the install, so the normal path has no such gap.
            fim_container_set_admission_pending(0);
            return listed;
        }

        std::vector<const char*> known;
        std::vector<const char*> admitted;
        known.reserve(listing.known.size());
        admitted.reserve(listing.admitted.size());

        for (const auto& id : listing.known)
        {
            known.push_back(id.c_str());
        }

        for (const auto& id : listing.admitted)
        {
            admitted.push_back(id.c_str());
        }

        fim_container_set_admission_ex(known.data(), known.size(), admitted.data(), admitted.size(),
                                       listing.sourcesPending);

        return listed;
    }

    /// What a whole-node reconciliation pass produced.
    struct NodeReconcile
    {
        ContainerListing listing;

        /// False when the connector never answered. `listing` is then empty for
        /// want of a reply rather than for want of containers, which is a
        /// difference nothing downstream may ignore.
        bool answered{false};
    };

    /// Install an admission reply and describe what it listed.
    ///
    /// The caller holds container_state_mutex: application, unlike the fetch it
    /// answers, belongs inside the baseline/recovery transaction.
    NodeReconcile ApplyListing(AdmissionReply& reply)
    {
        NodeReconcile out;

        // Before the move: applying is what sets the pending flags on it.
        out.answered = (applyContainerAdmission(reply) >= 0);
        out.listing = std::move(reply.listing);

        return out;
    }

    /// Sweep what is absent from an installed listing -- and do nothing
    /// unless the connector answered with the WHOLE node.
    ///
    /// The reachability gate belongs with the thing it gates: a failed query would
    /// otherwise delete every container's state. Every container the listing holds,
    /// INCLUDING ones that are merely stopped, is left alone; without that
    /// distinction a container restart would delete all of its FIM state and
    /// re-create it -- a false-positive flood on exactly the event that must be
    /// reported accurately.
    ///
    /// @return the ids that still hold rows once the sweep has run, or nothing
    ///         when a gate below declined to sweep at all. A caller that needs
    ///         that list anyway has to ask the database for it.
    [[nodiscard]] std::optional<std::set<std::string>> SweepUnlisted(BaselineDriver& driver, const NodeReconcile& reconcile)
    {
        const ContainerListing& listing = reconcile.listing;

        if (!reconcile.answered)
        {
            LogError("Container FIM: container connector unavailable, skipping stale-container cleanup "
                     "to avoid false deletions.");
            return std::nullopt;
        }

        if (!listing.complete && !listing.unkeyedKnown && listing.settling)
        {
            // The connector is still settling, which forces both flags to 0 and
            // so lands here looking exactly like a version mismatch. It is not
            // one, and it happens on every agent restart: warning about it
            // taught operators to ignore the message below, which means a real
            // one.
            LogDebug("Container FIM: the container connector is still settling; deferring "
                     "stale-container cleanup until it has a verdict.");
            return std::nullopt;
        }

        if (!listing.complete && !listing.unkeyedKnown && listing.sourcesPending)
        {
            // The admission install warns once for this deferral, shared with
            // the resolver and the admission-only degraded-start retry. Keep
            // the per-pass detail here at DEBUG; no timeout makes absence safe.
            LogDebug("Container FIM: a configured container source has not enumerated; applying named "
                     "admission verdicts and deferring stale-container cleanup.");
            return std::nullopt;
        }

        if (!listing.complete && !listing.unkeyedKnown)
        {
            // The connector answered, is still withholding running containers it
            // cannot key -- and is too old to say which. They are missing from
            // `known` for want of an attribution key, not for want of a
            // container, and this sweep deletes on absence: it would wipe a live
            // container's whole FIM baseline and re-seed it next cycle, the
            // exact false-delete flood the unreachable branch above prevents.
            LogWarn("Container FIM: the container list is incomplete and this connector does not "
                    "report which containers it could not identify; skipping stale-container cleanup until "
                    "it does. FIM state for containers that no longer exist is retained meanwhile.");
            return std::nullopt;
        }

        return driver.sweepStale(listing.known);
    }

    /// List, refresh admission and sweep, for a caller that performs no walk of its own.
    NodeReconcile ListAndSweep(BaselineDriver& driver)
    {
        // Only the fetch runs outside the transaction lock, as in
        // fim_run_container_baseline(): the sweep has to act on the listing
        // that was installed, not on one an intervening poll replaced.
        auto reply = fetchContainerAdmission();
        std::lock_guard<std::recursive_mutex> lock(container_state_mutex);
        auto out = ApplyListing(reply);
        // Without a walk, no surviving container frees budget for another promotion pass.
        static_cast<void>(SweepUnlisted(driver, out));
        return out;
    }

    /// Is `path` inside the configured monitored path `root`?
    ///
    /// This is the prefix filter C22 makes necessary. An `ATTR` event on a
    /// container's rootfs also arrives under a HOST path
    /// (/var/lib/containerd/.../snapshots/117/fs/tmp/x), attributed to the
    /// container's cgroup; resolving that under /proc/<pid>/root would look for a
    /// file that does not exist inside the container. Requiring a staged path to sit
    /// under something the operator actually configured discards those, because no
    /// realistic configuration monitors the runtime's snapshot directory.
    bool PathIsUnder(const std::string& path, const char* root)
    {
        if (root == nullptr || root[0] == '\0') return false;

        const std::string prefix{root};

        if (prefix == "/") return path.size() > 1 && path[0] == '/';

        if (path.size() < prefix.size()) return false;

        if (path.compare(0, prefix.size(), prefix) != 0) return false;

        // Exactly the configured entry, or a child of it. The length check is what
        // stops "/etc" matching "/etcpasswd".
        return path.size() == prefix.size() || path[prefix.size()] == '/';
    }

    /// Is `path` something a WALK of the configured directories would have
    /// reached — under one of them AND within its recursion depth?
    ///
    /// Only a rename asks this, and only because of what it replaced. A rename
    /// used to escalate the container, so the rows it produced were exactly the
    /// rows a configured walk produces. Submitting a renamed path as an
    /// individual file instead drops that limit: with `/etc` configured at depth
    /// 0, `mv /etc/sub/a /etc/sub/b` would store a row for `/etc/sub/b`, which no
    /// walk reaches — so the next scheduled baseline would not refresh it and
    /// delete detection would remove it again. One spurious creation followed by
    /// one spurious deletion, per rename, forever.
    ///
    /// Depth counts components BELOW the root, because that is what the walker
    /// does: `remaining_depth == 0` still emits a root's direct children and only
    /// refuses to descend into its subdirectories
    /// (rootfs_file_walker.cpp, the `S_ISDIR` branch). A negative level is the
    /// walker's "no limit".
    bool PathWithinConfiguredWalk(const std::string& path, const cb_monitored_path_t* configured,
                                  size_t configured_count)
    {
        for (size_t i = 0; i < configured_count; ++i)
        {
            if (!PathIsUnder(path, configured[i].internal_path)) continue;

            if (configured[i].recursion_level < 0) return true;

            std::string root{configured[i].internal_path};

            while (root.size() > 1 && root.back() == '/')
            {
                root.pop_back();
            }

            // PathIsUnder() accepts the entry itself, and an entry is not a file
            // this can re-read as one. `continue`, not `return`: a single file is
            // an ordinary <directories> entry, so with both /etc/passwd and /etc
            // configured a rename of /etc/passwd matches the first entry exactly
            // and still has to be judged against the second. Returning here left
            // the whole feature switched off for that configuration.
            if (path.size() <= root.size()) continue;

            const size_t prefix = (root == "/") ? 0 : root.size();
            long separators = 0;

            for (size_t at = prefix; at < path.size(); ++at)
            {
                if (path[at] == '/') ++separators;
            }

            // One separator means a direct child, which depth 0 already covers.
            if (separators - 1 <= configured[i].recursion_level) return true;
        }

        return false;
    }

    /// Turns the staged paths into one zero-recursion MonitoredPath each, keeping
    /// the hash policy of whichever configured entry contains them.
    ///
    /// `storage` owns the strings, because cb_monitored_path_t holds a borrowed
    /// const char*.
    std::vector<cb_monitored_path_t> SelectReconcilePaths(const std::vector<std::string>& staged,
                                                          const cb_monitored_path_t*      configured,
                                                          size_t                          configured_count,
                                                          std::vector<std::string>&       storage)
    {
        std::vector<cb_monitored_path_t> selected;

        storage.reserve(staged.size());
        selected.reserve(staged.size());

        for (const auto& path : staged)
        {
            for (size_t i = 0; i < configured_count; ++i)
            {
                if (!PathIsUnder(path, configured[i].internal_path)) continue;

                storage.push_back(path);

                cb_monitored_path_t entry = configured[i];
                entry.internal_path   = storage.back().c_str();
                entry.recursion_level = 0;  // this one file, not a tree
                entry.max_files       = 1;
                selected.push_back(entry);
                break;
            }
        }

        return selected;
    }

    /// Which of `deletable` the finished re-read PROVED absent, or nothing when
    /// the run does not amount to proof.
    ///
    /// A rename names one path per event and never says which half it is, so the
    /// reconcile decides that from the filesystem: the half that is still there
    /// is upserted, the half that is not is removed. Removing a row is the one
    /// irreversible thing this consumer does, so "the re-read produced no row"
    /// is nowhere near enough on its own — D15 refuses to read a failed read as a
    /// removal precisely because a failed read has several causes. What makes it
    /// a proof is that the WALKER distinguishes them: rootfs_file_walker.cpp
    /// counts a root as `root_missing` only on ENOENT/ENOTDIR with the rootfs
    /// still addressable, and as `root_unreadable` — which feeds `partial` — for
    /// every other failure.
    ///
    /// So the proof is the walker's own arithmetic, not an inference of ours:
    ///
    ///   * the container was scanned at all (`outcome == 1`; 0 and -1 both mean
    ///     "keep the rows", see container_baseline.h);
    ///   * exactly one status arrived, and it is this container's;
    ///   * the scan reported itself complete (`partial == 0`), so no row cap, no
    ///     unreadable rootfs and no rejected path;
    ///   * no row was malformed, which would drop a path from the correspondence
    ///     below and leave a scanned root looking unseen;
    ///   * no row was refused by the row budget. That one does NOT break the
    ///     correspondence -- a path is recorded as seen when the walker reports
    ///     it, before the row is offered to the database -- so the absence it
    ///     accompanies is genuinely proved. The objection is to ACTING on it: at
    ///     the row ceiling the destination's row was turned away, so removing the
    ///     source's would leave the file with no row at all. The re-walk keeps
    ///     the pair together instead;
    ///   * every submitted path is accounted for exactly once as either scanned
    ///     or missing;
    ///   * every row names a distinct submitted path, and the rows match the
    ///     scanned count, so the paths with no row are exactly the missing ones.
    ///
    /// The last two are what close the silent-zero-row cases: a FIFO, a socket, a
    /// device node, an overlay whiteout, an empty directory, an unreadable
    /// directory and a mount-policy exclusion are all counted SCANNED while
    /// producing no row, so the row count stops matching and nothing is deleted.
    ///
    /// One case survives that arithmetic and is excluded by hand: submit both a
    /// directory and a file inside it, and the directory's own walk can emit the
    /// file's row while the file's individual lookup finds it already gone — the
    /// counts then balance while attributing the absence to the wrong path. So a
    /// path is never removed while another submitted path sits beneath it.
    std::optional<std::vector<std::string>> VerifiedAbsentPaths(const BaselineDriver&           driver,
                                                                int                             outcome,
                                                                const std::vector<std::string>& submitted,
                                                                const std::set<std::string>&    deletable)
    {
        if (outcome != 1 || driver.statuses() != 1 || driver.anyPartial()) return std::nullopt;

        if (driver.malformedRows() != 0 || driver.refused() != 0) return std::nullopt;

        const auto& seen = driver.seenPaths();

        if (driver.rootsScanned() < 0 || driver.rootsMissing() < 0) return std::nullopt;

        if (static_cast<size_t>(driver.rootsScanned()) + static_cast<size_t>(driver.rootsMissing())
                != submitted.size())
        {
            return std::nullopt;
        }

        if (seen.size() != static_cast<size_t>(driver.rootsScanned())) return std::nullopt;

        const std::set<std::string> submitted_set{submitted.begin(), submitted.end()};

        if (submitted_set.size() != submitted.size()) return std::nullopt;

        for (const auto& path : seen)
        {
            if (submitted_set.count(path) == 0) return std::nullopt;
        }

        std::vector<std::string> absent;

        for (const auto& path : submitted)
        {
            if (seen.count(path) != 0) continue;

            if (deletable.count(path) == 0) continue;

            // Every path strictly beneath `path` starts with `path` + '/', and
            // those sort as one run, so one lookup settles it. Comparing `path`
            // against every other submitted path instead is quadratic: measured
            // at 135 ms for a package upgrade renaming 2048 files, all of it
            // under container_state_mutex, and PathIsUnder() allocates a string
            // per comparison on top.
            //
            // Searching from `path` itself would NOT do: '.' (0x2E) sorts below
            // '/' (0x2F), so "/etc/a.bak" falls between "/etc/a" and "/etc/a/b"
            // and would hide the descendant -- and `mv /etc/a /etc/a.bak` puts
            // exactly that pair in one batch.
            //
            // "/" would be the one path this cannot answer, since every path is
            // beneath it but none starts with "//". It never reaches here:
            // PathIsUnder("/", root) is false for every root, so SelectReconcile-
            // Paths() cannot put it in `submitted`.
            const std::string below = path + "/";
            const auto first = submitted_set.lower_bound(below);

            // compare() clamps to the shorter string, so a candidate shorter than
            // `below` is simply unequal rather than out of range.
            if (first != submitted_set.end() && first->compare(0, below.size(), below) == 0)
            {
                return std::nullopt;
            }

            absent.push_back(path);
        }

        // `submitted.size() - seen.size() == rootsMissing()` needs no check of its
        // own: it follows from the two counts above, given that every seen path is
        // a distinct submitted one.
        return absent;
    }

    /// Removes the stored rows naming `paths`, and reports each removal through
    /// the same transaction callback every other change goes through — so the
    /// stateless alert and the stateful DELETE document are built by one code
    /// path, with the row's real checksum and document version.
    ///
    /// Deliberately NOT a scoped transaction with delete detection: that deletes
    /// every row the transaction did not refresh, and these callers name a handful
    /// of files. fim_db_container_get_path() reads each named row, reports it and
    /// then removes it.
    ///
    /// Shared by the two callers allowed to remove a named row: an unlink the
    /// kernel stated, and a rename whose re-read proved the path gone. Deliberately
    /// one function, so the reporting of a removal cannot drift between them.
    ///
    /// @return how many rows were actually removed. A path with no stored row
    ///         produces nothing at all, which is the ordinary case: most files
    ///         unlinked inside a container were never baselined.
    size_t RemoveContainerRows(const std::string& container_id, const std::vector<std::string>& paths)
    {
        ContainerTxnCtx ctx{container_id, CB_FIM_ORIGIN_EVENT};

        callback_context_t callback{};
        callback.callback_txn = container_txn_callback;
        callback.context      = &ctx;

        size_t deleted = 0;

        for (const auto& path : paths)
        {
            if (fim_db_container_get_path(path.c_str(),
                                          container_id.c_str(),
                                          callback,
                                          /*to_delete=*/true) == FIMDB_OK)
            {
                ++deleted;
            }
        }

        return deleted;
    }

    /// Removes the rows for paths the kernel reported unlinked (D17).
    ///
    /// Not the inference D15 forbids: RT_EV_FILE_UNLINK is the kernel STATING the
    /// removal, so there is nothing to derive from a read that found nothing.
    void DeleteUnlinkedPaths(const fim_container_events::ReconcileRequest& request,
                             const cb_monitored_path_t*                    configured,
                             size_t                                        configured_count)
    {
        // The same prefix filter a re-read applies, and for the same reason (C22):
        // an event can carry a HOST-form path for a file inside a container's
        // snapshot directory. Deleting on one of those would remove a row for a
        // file that is perfectly fine.
        size_t skipped = 0;

        std::vector<std::string> removable;
        removable.reserve(request.paths.size());

        for (const auto& path : request.paths)
        {
            bool under_configured_root = false;

            for (size_t i = 0; i < configured_count; ++i)
            {
                if (PathIsUnder(path, configured[i].internal_path))
                {
                    under_configured_root = true;
                    break;
                }
            }

            if (!under_configured_root)
            {
                ++skipped;
                continue;
            }

            removable.push_back(path);
        }

        const size_t deleted = RemoveContainerRows(request.container_id, removable);

        LogDebug("Container FIM reconcile: %zu unlinked path(s) for container '%s' — %zu row(s) deleted, "
                 "%zu outside a configured directory, %zu not stored.",
                 request.paths.size(), request.container_id.c_str(), deleted, skipped,
                 request.paths.size() - deleted - skipped);
    }

    /// Acts on one batch from the eBPF drain. Runs on the consumer thread, so
    /// nothing here may throw out of it.
    void ReconcileBatch(const fim_container_events::ReconcileRequest& request)
    {
        using fim_container_events::ReconcileMode;

        if (request.mode == ReconcileMode::rebaselineAll)
        {
            // Loss nobody could attribute. The whole-node walk already knows how to
            // do this safely, including the reachability gate on its stale sweep.
            LogDebug("Container FIM reconcile: unattributable event loss; re-baselining every container.");
            fim_run_container_baseline();
            return;
        }

        /* Both of the following are handled before the monitored-path collection
         * below, because neither reads a file: they remove rows that are already
         * stored. Gating them on there being configured paths would mean a
         * configuration edit that removes the last <directories> entry strands
         * every container's rows forever. */

        if (request.mode == fim_container_events::ReconcileMode::containerGone)
        {
            if (request.container_id.empty()) return;

            LogDebug("Container FIM reconcile: container '%s' reported removed; ageing out its rows, "
                     "then its context.",
                     request.container_id.c_str());

            // Its own try/catch, because this branch returns before the one that
            // wraps the walk modes below, and this function's contract is that
            // nothing may throw out of the consumer thread -- see the doc comment
            // above. A transaction that cannot be opened must cost this container
            // its cleanup, not the agent its syscheckd process.
            try
            {
                ScanGuard scan;
                if (fim_container_shutdown_process_on()) return;

                // Idempotent: if the startup baseline's sweep already took this
                // container, the transaction covers no rows and emits nothing, the
                // budget release finds no entry, and the context DELETE matches none.
                // Serialize with whole-node walks so their shared row statuses cannot be swept here.
                std::lock_guard<std::recursive_mutex> lock(container_state_mutex);
                SweepOneContainer(request.container_id, CB_FIM_ORIGIN_EVENT);
            }
            catch (const std::exception& err)
            {
                LogError("Container FIM reconcile: could not age out the rows of removed container '%s': %s. "
                         "They are left for the next whole-node reconciliation.",
                         request.container_id.c_str(),
                         err.what());
            }
            catch (...)
            {
                LogError("Container FIM reconcile: could not age out the rows of removed container '%s'. "
                         "They are left for the next whole-node reconciliation.",
                         request.container_id.c_str());
            }

            return;
        }

        if (request.mode == fim_container_events::ReconcileMode::sweepAbsent)
        {
            // The floor. Carries no container_id by construction -- the connector's
            // list is the input -- so it must not fall through to the emptiness
            // check below.
            fim_container_sweep_absent();
            return;
        }

        if (request.container_id.empty()) return;

        // Fetch before taking the transaction lock: recovery must not queue
        // behind a connector timeout. A pending reply still carries the sampled
        // generation, so a newer install cannot be overwritten while we wait.
        std::optional<AdmissionReply> admissionReply;

        if (request.mode != ReconcileMode::deletePaths
                && fim_container_admission_is_stale(request.container_id.c_str()))
        {
            admissionReply = fetchContainerAdmission();
        }

        cb_monitored_path_t* paths      = nullptr;
        size_t               path_count = 0;

        try
        {
            ScanGuard scan;
            if (fim_container_shutdown_process_on()) return;
            std::lock_guard<std::recursive_mutex> lock(container_state_mutex);

            if (fim_collect_container_monitored_paths(&paths, &path_count) != 0) return;

            if (!paths || path_count == 0U) return;

            if (request.mode == ReconcileMode::deletePaths)
            {
                DeleteUnlinkedPaths(request, paths, path_count);
                fim_free_container_monitored_paths(paths);
                return;
            }

            // The admission snapshot is taken once, by the startup walk. A container
            // created after it is in neither of its sets, which the storage path can
            // only read as "may not report" -- so every row below would be stored
            // sync=0 and stay that way for the life of the process, since nothing
            // else retakes the listing. That is silence under the DEFAULT config,
            // where no cap is configured at all.
            //
            // Ask again for exactly that container, and only for it: once refreshed
            // it is known whether or not it was admitted, so a container the cap
            // genuinely refuses does not re-ask on its next batch.
            if (admissionReply)
            {
                if (applyContainerAdmission(*admissionReply) < 0)
                {
                    // Withheld for now rather than reported regardless: the next event
                    // for this container asks again, and the cap is not something to
                    // override because one listing failed.
                    LogDebug("Container FIM reconcile: could not refresh admission for the new container '%s'; "
                             "its rows stay withheld until a listing succeeds.",
                             request.container_id.c_str());
                }
            }

            // A walk sees whole directories, so it can tell a deleted file from
            // an unreadable one: delete detection is allowed, still gated on the
            // scan being reported complete.
            //
            // A lambda because a rename reconcile falls back to it: whenever the
            // targeted re-read cannot PROVE what happened, the container is
            // re-walked exactly as it used to be.
            //
            // That keeps the CORRECTNESS the escalation had, not its cost. A
            // proof that fails only after the scan has run pays for the targeted
            // re-read as well as the walk. The checks that can be made before the
            // scan are made there (see rename_paths_reconcilable below); the rest
            // -- a partial scan, an unreachable connector, counts that do not add
            // up -- cannot be known without looking. One case is systematic
            // rather than occasional: a container at its stored-row limit refuses
            // every new row, VerifiedAbsentPaths() rejects the batch on
            // driver.refused(), and so it re-walks on every rename.
            const auto rewalkContainer = [&](const char* why)
            {
                BaselineDriver driver{/*may_detect_deletions=*/true, CB_FIM_ORIGIN_EVENT};

                const int outcome = cbaseline_run_fim_dbsync_container(CB_DEFAULT_CONNECTOR_SOCKET_PATH,
                                                                       request.container_id.c_str(),
                                                                       paths,
                                                                       static_cast<int>(path_count),
                                                                       dbsync_sink,
                                                                       context_sink,
                                                                       status_sink,
                                                                       fim_container_baseline_rate_limit,
                                                                       &driver);

                if (outcome < 0)
                {
                    LogDebug("Container FIM reconcile: connector unavailable while re-walking container "
                             "'%s' (%s); its rows are kept and the next event or scheduled baseline retries.",
                             request.container_id.c_str(), why);
                }
                else
                {
                    LogDebug("Container FIM reconcile: re-walked container '%s' (%d), %zu row(s) — %s.",
                             request.container_id.c_str(), outcome, driver.rows(), why);
                }
            };

            if (request.mode == ReconcileMode::rewalkContainer)
            {
                rewalkContainer("events for it could not be enumerated");
            }
            else
            {
                // Rename paths are re-read in the SAME pass as ordinary ones: one
                // connector call per batch, so a rename arriving alongside writes
                // does not double the round trips. They are kept apart only in
                // what may follow — a row may be removed for a renamed path, never
                // for an ordinary one.
                std::vector<std::string> all{request.paths};
                all.insert(all.end(), request.verify_paths.begin(), request.verify_paths.end());

                std::vector<std::string>       storage;
                const auto selected = SelectReconcilePaths(all, paths, path_count, storage);

                // storage holds exactly the paths that survived the filter, in the
                // order they were submitted, and owns the strings `selected` points
                // at. It is therefore also the submitted set the proof reasons over.
                const std::set<std::string> deletable{request.verify_paths.begin(), request.verify_paths.end()};

                // EVERY renamed path has to be one a walk would have reached, and
                // the test is per path rather than "did anything survive": a batch
                // holding one ordinary write under /etc and one renamed C22
                // host-form path would otherwise verify the write, prove nothing
                // about the rename, and leave its row stale with nothing to
                // correct it.
                const bool rename_paths_reconcilable =
                    std::all_of(request.verify_paths.begin(), request.verify_paths.end(),
                                [&](const std::string& path)
                { return PathWithinConfiguredWalk(path, paths, path_count); });

                if (!rename_paths_reconcilable)
                {
                    // Either outside every configured directory — the C22 case,
                    // where the event names the file by its HOST path while the
                    // stored row is keyed by the internal one — or deeper than the
                    // configured recursion. Both are exactly what a rename used to
                    // escalate for, so escalate.
                    rewalkContainer("a rename named a path no configured walk reaches");
                }
                else if (selected.empty())
                {
                    // Everything staged for this container fell outside the
                    // configured paths — C22 host-form paths, or activity in a
                    // directory nobody asked to monitor. Nothing to do, and
                    // certainly nothing to delete.
                    LogDebug("Container FIM reconcile: none of the %zu changed path(s) for container '%s' "
                             "are under a configured container directory; nothing to reconcile.",
                             all.size(), request.container_id.c_str());
                }
                else
                {
                    // D15: NEVER delete from a path reconcile on the strength of a
                    // row that failed to arrive. Its rows are a subset of the
                    // container's files by design, and delete detection over a
                    // subset would delete everything not named in this batch. That
                    // is why the driver runs with delete detection OFF here and the
                    // only removals below are the named paths VerifiedAbsentPaths()
                    // proved gone.
                    BaselineDriver driver{/*may_detect_deletions=*/false, CB_FIM_ORIGIN_EVENT};

                    const int outcome =
                        cbaseline_run_fim_dbsync_container(CB_DEFAULT_CONNECTOR_SOCKET_PATH,
                                                           request.container_id.c_str(),
                                                           selected.data(),
                                                           static_cast<int>(selected.size()),
                                                           dbsync_sink,
                                                           context_sink,
                                                           status_sink,
                                                           fim_container_baseline_rate_limit,
                                                           &driver);

                    LogDebug("Container FIM reconcile: re-read %zu path(s) for container '%s', %zu row(s).",
                             selected.size(), request.container_id.c_str(), driver.rows());

                    if (driver.refused() > 0)
                    {
                        LogWarn("Container FIM reconcile: container '%s' is at its limit of %d stored row(s); "
                                "%zu new file(s) were not stored.",
                                request.container_id.c_str(),
                                fim_container_baseline_row_limit(),
                                driver.refused());
                    }

                    if (!deletable.empty())
                    {
                        const auto absent = VerifiedAbsentPaths(driver, outcome, storage, deletable);

                        if (!absent.has_value())
                        {
                            rewalkContainer("a rename could not be verified from the targeted re-read");
                        }
                        else if (!absent->empty())
                        {
                            const size_t deleted = RemoveContainerRows(request.container_id, *absent);

                            LogDebug("Container FIM reconcile: %zu renamed path(s) for container '%s' were "
                                     "confirmed absent, %zu row(s) deleted.",
                                     absent->size(), request.container_id.c_str(), deleted);
                        }
                    }
                }
            }
        }
        catch (const std::exception& err)
        {
            LogError("Container FIM reconcile failed: %s", err.what());
        }
        catch (...)
        {
            LogError("Container FIM reconcile failed with an unknown error.");
        }

        fim_container_doc_budget_report();
        fim_free_container_monitored_paths(paths);
    }

} // namespace

namespace
{

    /// @param ids The distinct container ids in file_entry. Passed in rather
    ///        than read here because a reconcile runs this twice, in opposite
    ///        directions, over one and the same set -- and that query is a
    ///        SELECT DISTINCT over every FIM row on the node.
    void updateContainerReporting(bool promote, const std::set<std::string>& ids)
    {
        for (const auto& id : ids)
        {
            const char* container_id = id.c_str();

            if (!*container_id)
                continue;

            const bool admitted = fim_container_is_admitted(container_id) != 0;

            if (admitted != promote)
                continue;

            // An omitted container is unknown while a source is silent. Its
            // fail-open answer prevents retraction, but must not lift rows a
            // previous verdict left withheld. Wait until a reply names the id.
            if (promote && fim_container_admission_is_stale(container_id))
                continue;

            fim_container_doc_budget_initialize(container_id);

            // Nothing to gain from re-offering withheld rows to a budget that
            // is full: container_budget_decide() refuses every one of them, and
            // learning that costs a query, a parse, a normalisation and a schema
            // validation per row, on every reconcile -- which is every admission
            // change and every whole-node baseline. A retraction is never
            // skipped: it frees slots rather than spending them.
            if (promote && fim_container_doc_budget_has_headroom(container_id) == 0)
            {
                continue;
            }

            JsonPtr rows {fim_db_get_container_rows(container_id, promote ? 0 : 1), cJSON_Delete};

            if (!rows)
            {
                LogError("Container FIM: could not read reporting rows for container '%s'.", container_id);
                continue;
            }

            // Counted DOWN from every row the query returned, not up from the
            // ones that were refused.
            //
            // On this direction the query selects sync=1, so each row is a
            // document the manager holds and that the agent has decided it may
            // no longer report; it stays held unless the column is cleared
            // below. Counting the refusals alone missed every other way out of
            // the loop -- a row with no path, one that would not serialise, a
            // flag write that failed -- and each of those leaves a document on
            // the manager just as a refusal does, while reporting a smaller
            // number or none at all.
            std::size_t unretracted = promote ? 0U : static_cast<std::size_t>(cJSON_GetArraySize(rows.get()));
            const cJSON* row = nullptr;
            cJSON_ArrayForEach(row, rows.get())
            {
                const char* path = cJSON_GetStringValue(cJSON_GetObjectItem(row, "path"));

                if (!path)
                {
                    LogError("Container FIM: reporting row for '%s' has no path.", container_id);
                    continue;
                }

                const auto version = static_cast<uint64_t>(cJSON_GetNumberValue(cJSON_GetObjectItem(row, "version")));
                const std::string id = std::string(container_id) + ":" + path;
                cJSON* copy = cJSON_Duplicate(row, 1);

                if (!copy)
                {
                    LogError("Container FIM: could not copy reporting row '%s'.", id.c_str());
                    continue;
                }

                const int granted = fim_persist_baseline_row(id.c_str(),
                                                             promote ? OPERATION_CREATE : OPERATION_DELETE,
                                                             "wazuh-states-fim-files",
                                                             copy,
                                                             version);

                // A refused PROMOTION is the budget doing its job; a refused
                // RETRACTION is a document left on the manager, and so is every
                // other way this row can fail to have its column cleared.
                if (granted >= 0 && (!promote || granted > 0) && writeSyncFlag(row, promote ? 1 : 0) && !promote)
                {
                    --unretracted;
                }
            }

            if (!promote)
            {
                // Said because the consequence is otherwise unattributable. The row
                // keeps sync=1, so the agent's integrity checksum goes on covering
                // content the manager does not have, and the mismatch is repaired by
                // clearing and re-sending the whole FIM index. An operator seeing
                // that has nothing else to connect it to.
                //
                // The row staying at sync=1 is also what gets it retried: the next
                // reconcile selects on exactly that. What runs one is an admission
                // snapshot being INSTALLED, which is narrower than it sounds and
                // narrower than this warning used to claim:
                //
                //   whole-node baseline  installs on every run, so this always
                //                        comes round again there.
                //   drain                installs only when the view CHANGED. Its
                //                        scheduled poll finding nothing new
                //                        installs nothing and retries nothing.
                //
                // The baseline's own tail is not a third: it only ever promotes.
                if (unretracted != 0)
                {
                    LogWarn("Container FIM: could not withdraw %zu document(s) for container '%s'; the manager still "
                            "holds them and the agent will retry at the next whole-node container baseline, or "
                            "sooner if container admission changes. Until then an integrity check may find a "
                            "mismatch and resynchronise the whole index.",
                            unretracted,
                            container_id);
                }

                fim_container_doc_budget_release(container_id);
            }
        }
    }

} // namespace

#ifdef WAZUH_UNIT_TESTING
/* Drive one reconcile without an engine, a drain or a consumer thread.
 *
 * ReconcileBatch() is the drain's handler and has internal linkage, so a test
 * that needs to run it on a thread of its own -- to show that a reported
 * removal waits for a walk holding the transaction lock -- cannot otherwise
 * name it. */
void fim_container_reconcile_batch_for_testing(const fim_container_events::ReconcileRequest& request)
{
    ReconcileBatch(request);
}
#endif

extern "C" void fim_container_state_lock(void)
{
    container_state_mutex.lock();
}

extern "C" int fim_container_state_trylock(void)
{
    return container_state_mutex.try_lock();
}

extern "C" void fim_container_state_unlock(void)
{
    container_state_mutex.unlock();
}

extern "C" void fim_container_reconcile_admission(void)
{
    std::lock_guard<std::recursive_mutex> lock(container_state_mutex);

    // The verdict that queued this work may have been superseded while we
    // waited for the baseline's state mutex. Pending makes every admission
    // check answer no, but it is not a decision to withdraw the node's rows.
    // The next real verdict calls us again, so nothing is owed against this one.
    if (fim_container_admission_pending())
    {
        return;
    }

    // BOTH directions, because admission moves both ways and this is the only
    // place that sees it move at run time.
    //
    // updateContainerReporting() skips every container whose admission does not
    // match its argument, so `false` reaches only containers that may no longer
    // report and `true` only those that may again. With just the retraction, a
    // container that GAINS admission between baselines -- one that starts after
    // the agent, or one readmitted when another frees a slot under
    // containers.synced_limit -- had its rows left at sync=0 with nothing to
    // promote them until the next whole-node baseline. Paired with a retraction
    // that could fire on a withheld list, a live container's FIM state left the
    // manager and could not come back.
    //
    // Retract first: that releases the document budget of the containers that
    // just lost admission, so the promotion below can spend what they freed in
    // the same pass. The two passes touch disjoint sets of containers.
    const auto ids = distinctContainerIds();

    if (!ids)
    {
        LogError("Container FIM: could not read containers for reporting reconciliation.");
        return;
    }

    updateContainerReporting(false, *ids);
    updateContainerReporting(true, *ids);
}

extern "C" void fim_container_sweep_absent(void)
{
    try
    {
        ScanGuard scan;
        if (fim_container_shutdown_process_on()) return;

        // may_detect_deletions is irrelevant here -- it governs how a WALK
        // treats absent rows, and this performs no walk. CB_FIM_ORIGIN_SCAN
        // because this is the scheduled floor rather than a reaction to an
        // event, which is what the resulting alerts will report as their mode.
        BaselineDriver driver{/*may_detect_deletions=*/true, CB_FIM_ORIGIN_SCAN};

        const auto reconcile = ListAndSweep(driver);

        if (reconcile.answered)
        {
            // Debug, like the per-container lines sweepStale() already emits:
            // a floor that finds nothing is the normal case and must not be
            // noise. The containers it does remove are each named at debug by
            // sweepStale() itself.
            LogDebug("Container FIM: reconciled against the runtime's container list (%zu known, "
                     "%zu no longer present).",
                     reconcile.listing.known.size(),
                     driver.stale());
        }
    }
    catch (const std::exception& err)
    {
        LogError("Container FIM reconciliation failed: %s", err.what());
    }
    catch (...)
    {
        LogError("Container FIM reconciliation failed with an unknown error.");
    }
}

extern "C" void fim_run_container_baseline(void)
{
    cb_monitored_path_t* paths = nullptr;
    size_t path_count = 0;

    if (fim_collect_container_monitored_paths(&paths, &path_count) != 0) return;

    if (!paths || path_count == 0U) return;

    if (!fim_container_baseline_available(CB_DEFAULT_CONNECTOR_SOCKET_PATH))
    {
        fim_free_container_monitored_paths(paths);
        return;
    }

    // This function has several callers on different threads, so exceptions must
    // be contained here rather than escaping into any of those callers.
    try
    {
        ScanGuard scan;
        if (fim_container_shutdown_process_on())
        {
            fim_free_container_monitored_paths(paths);
            return;
        }

        // Listed, and admission refreshed, BEFORE the walk: the walk's rows are
        // offered upward only for admitted containers. Only the fetch runs
        // outside the transaction lock; the walk and the sweep below share the
        // one the application is installed under.
        auto reply = fetchContainerAdmission();
        std::lock_guard<std::recursive_mutex> lock(container_state_mutex);
        const auto reconcile = ApplyListing(reply);
        const std::set<std::string>& known = reconcile.listing.known;

        BaselineDriver driver;

        // check_max_fps() is FIM's own files-per-second token bucket, driven by
        // syscheck.max_files_per_second. It is process-global, so the container
        // walk shares one budget with the host walk rather than adding an
        // unbounded second source of file I/O (NFR3).
        const int baselined = cbaseline_run_fim_dbsync(CB_DEFAULT_CONNECTOR_SOCKET_PATH,
                                                       paths,
                                                       static_cast<int>(path_count),
                                                       dbsync_sink,
                                                       context_sink,
                                                       status_sink,
                                                       fim_container_baseline_rate_limit,
                                                       &driver);

        // Every container container_instances still knows about, INCLUDING ones
        // that are merely stopped and therefore produced no rows above. Gated
        // on the connector having answered: a stale row costs one cycle of
        // accuracy, whereas deleting a live container's whole baseline costs a
        // false-delete flood plus a full re-seed.
        std::optional<std::set<std::string>> reporting = SweepUnlisted(driver, reconcile);

        // One more promotion pass, and it is not the one the admission install
        // at the top of this function already ran.
        //
        // The walk between them reports a container's DELETIONS through the same
        // budget as its insertions, so a row withheld early because the budget
        // was full can become grantable once a later delete in the same
        // container frees the slot. Nothing offers it again within the walk --
        // container_budget_decide() sees each row once, in order -- so this is
        // where it gets its second chance.
        //
        // The ids come from the sweep when it ran, because it has just read
        // them and knows which ones it deleted; asking the database again would
        // be a third SELECT DISTINCT over every FIM row on the node in one
        // baseline. The branches above that skip the sweep have to ask.
        if (!reporting)
        {
            reporting = distinctContainerIds();
        }

        if (reporting)
        {
            updateContainerReporting(true, *reporting);
        }
        else
        {
            LogError("Container FIM: could not read containers for reporting reconciliation.");
        }

        if (driver.malformedRows() > 0)
        {
            LogDebug("Container FIM baseline: discarded %zu malformed row(s).", driver.malformedRows());
        }

        fim_report_container_baseline_result(baselined,
                                             driver.rows(),
                                             driver.refused(),
                                             driver.partial(),
                                             driver.stale(),
                                             known.size(),
                                             known.size() - reconcile.listing.admitted.size());
    }
    catch (const std::exception& err)
    {
        LogError("Container FIM baseline failed: %s", err.what());
    }
    catch (...)
    {
        LogError("Container FIM baseline failed with an unknown error.");
    }

    fim_free_container_monitored_paths(paths);
}

extern "C" void fim_container_events_start(void)
{
    // Nothing tagged "container" means nothing to subscribe to: skip the engine
    // entirely rather than attach a BPF program whose events would all be
    // discarded. fim_collect_container_monitored_paths() logs the reason.
    cb_monitored_path_t* paths      = nullptr;
    size_t               path_count = 0;

    if (fim_collect_container_monitored_paths(&paths, &path_count) != 0) return;

    const bool configured = paths != nullptr && path_count > 0U;
    fim_free_container_monitored_paths(paths);

    if (!configured) return;

    // Subscribe-first: this runs BEFORE the baseline walk, so a file changed
    // while the walk is in progress is staged and reconciled afterwards instead
    // of falling into the gap between "the walk read this file" and "monitoring
    // started".
    fim_container_events::DrainConfig config;
    config.connector_socket_path = CB_DEFAULT_CONNECTOR_SOCKET_PATH;

    // A daemonised agent's CWD is not its install directory, so the engine's
    // CWD-relative fallback would not find the object.
    char resolved[PATH_MAX] = {0};

    if (fim_container_baseline_abspath(CB_RT_BPF_OBJECT_PATH, resolved, sizeof(resolved)) == 0)
    {
        config.bpf_object_path = resolved;
    }

    // Likewise for libbpf itself: no agent binary carries an RPATH, so without
    // an explicit path the engine binds whatever libbpf the host provides.
    char resolved_libbpf[PATH_MAX] = {0};

    if (fim_container_baseline_abspath(CB_RT_LIBBPF_PATH, resolved_libbpf, sizeof(resolved_libbpf)) == 0)
    {
        config.libbpf_path = resolved_libbpf;
    }

    try
    {
        if (!fim_container_events::ContainerEventDrain::instance().start(config, ReconcileBatch))
        {
            // A WARNING, not a debug line, and only reachable once we know the
            // operator asked for container FIM. Without the engine there is no
            // event-driven file change detection, so surviving containers rely
            // on start_daemon()'s periodic walk. With that walk disabled, their
            // file state remains the startup snapshot.
            //
            // This being a debug line is how the missing rt_file.bpf.o install
            // rule survived to 1bdfb0990e unnoticed, and the object still has
            // no supply in the packaging pipeline (see 14 §14.6), so the
            // degradation has to be visible in ossec.log.
            const int frequency = fim_container_baseline_frequency();

            if (frequency > 0)
            {
                LogWarn("Container FIM: the eBPF event engine could not start, so event-driven file "
                        "change detection is unavailable. File changes are only picked up by the "
                        "periodic container walk every %d seconds.", frequency);
            }
            else
            {
                LogWarn("Container FIM: the eBPF event engine could not start and periodic container "
                        "walks are disabled, so container file changes will NOT be detected after "
                        "the initial baseline.");
            }
            return;
        }

    }
    catch (const std::exception& err)
    {
        LogError("Container eBPF drain failed to start: %s", err.what());
    }
    catch (...)
    {
        LogError("Container eBPF drain failed to start with an unknown error.");
    }
}

extern "C" void fim_container_events_release(void)
{
    // This IS the first-scan boundary: main() calls it once the whole-node
    // baseline has returned, and it is what lets the reconcile consumer touch
    // file_entry at all. Everything reconciled from here on is a real change to
    // a file that was already accounted for, so it alerts; the baseline's own
    // rows — every file in every container — do not. Same rule host FIM applies
    // through notify_scan / <notify_first_scan>.
    //
    // Before the delegation below, not after: release() returns early when the
    // drain never started (no eBPF engine), and the boundary has still been
    // crossed in that case.
    fim_container_baseline_first_scan_done();

    fim_container_events::ContainerEventDrain::instance().release();
}

extern "C" void fim_container_events_stop_admission(void)
{
    fim_container_events::ContainerEventDrain::instance().stopAdmission();
}

extern "C" void fim_container_events_stop(void)
{
    fim_container_events::ContainerEventDrain::instance().stop();
}
