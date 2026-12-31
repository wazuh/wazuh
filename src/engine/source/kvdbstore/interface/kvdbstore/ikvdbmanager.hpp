// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _KVDB_IKVDBMANAGER_H
#define _KVDB_IKVDBMANAGER_H

#include <memory>
#include <string>

#include <cmstore/icmstore.hpp>

#include <kvdbstore/ikvdbhandler.hpp>

namespace kvdbstore
{
/**
 * @brief Interface for namespace-scoped key-value database access.
 *
 * This interface defines the contract for components that expose logical
 * key-value databases (KVDBs) grouped by namespace and database name.
 *
 * Implementations are responsible for:
 *  - accepting KVDB content provided by upper layers,
 *  - making that content available to consumers through typed handlers, and
 *  - enforcing the namespace + dbName addressing model.
 *
 * The goal is to provide a stable, engine-facing API that helpers/builders
 * can use to resolve KV entries.
 */
class IKVDBManager
{
public:
    virtual ~IKVDBManager() = default;

    /**
     * @brief Get a read-only handler bound to a specific (namespace, dbName).
     *
     * The returned handler is the access point for helpers.
     *
     * @param nsReader Content Manager namespace-scoped reader.
     * @param dbName Name of the KVDB in that namespace.
     * @return Shared handler, never null.
     * @throws std::runtime_error if the namespace has no KVDB with that name, or its content is not a JSON object.
     */
    virtual std::shared_ptr<IKVDBHandler> getKVDBHandler(const cm::store::ICMStoreNSReader& nsReader,
                                                         const std::string& dbName) = 0;

    /**
     * @brief Forget the loaded copy of a KVDB, so the next request for it reads the store again.
     *
     * To be called after every change of the KVDB in the store (content update, rename or removal). Handlers
     * already handed out keep the copy they were created with. It does not throw: the caller runs it after the
     * store call, also while an exception of that call is on its way out. An implementation that cannot take its
     * lock ends the process.
     *
     * @param nsId Namespace the KVDB belongs to.
     * @param dbName Name of the KVDB in that namespace.
     */
    virtual void invalidate(const cm::store::NamespaceId& nsId, const std::string& dbName) noexcept = 0;

    /**
     * @brief Forget the loaded copy of every KVDB of a namespace.
     *
     * To be called after the removal of the namespace from the store, and after a store call that failed without
     * saying which KVDB it changed: a failed write may have been applied in part. Handlers already handed out keep
     * the copy they were created with. It does not throw, for the same reason as invalidate().
     *
     * @param nsId Namespace whose KVDBs are forgotten.
     */
    virtual void invalidateNamespace(const cm::store::NamespaceId& nsId) noexcept = 0;
};

} // namespace kvdbstore

#endif // _KVDB_IKVDBMANAGER_H
