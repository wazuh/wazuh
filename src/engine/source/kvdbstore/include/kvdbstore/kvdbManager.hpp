// SPDX-License-Identifier: AGPL-3.0-or-later
// kvdbManager.hpp
#ifndef _KVDB_STORE_MANAGER_H
#define _KVDB_STORE_MANAGER_H

#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <string>
#include <unordered_map>

#include <cmstore/icmstore.hpp>
#include <cmstore/types.hpp>

#include <kvdbstore/ikvdbhandler.hpp>
#include <kvdbstore/ikvdbmanager.hpp>
#include <kvdbstore/kvdbHandler.hpp>

namespace kvdbstore
{

using DBMap = std::unordered_map<std::string /*dbName*/, std::weak_ptr<const KVMapStore>>;
using Registry = std::unordered_map<cm::store::NamespaceId, DBMap>;

class KVDBManager final : public IKVDBManager
{
public:
    KVDBManager() = default;
    ~KVDBManager() = default;

    // Non-copyable / non-movable
    KVDBManager(const KVDBManager&) = delete;
    KVDBManager& operator=(const KVDBManager&) = delete;
    KVDBManager(KVDBManager&&) = delete;
    KVDBManager& operator=(KVDBManager&&) = delete;

    std::shared_ptr<IKVDBHandler> getKVDBHandler(const cm::store::ICMStoreNSReader& nsReader,
                                                 const std::string& dbName) override;

    void invalidate(const cm::store::NamespaceId& nsId, const std::string& dbName) noexcept override;

    void invalidateNamespace(const cm::store::NamespaceId& nsId) noexcept override;

private:
    std::shared_mutex m_mutex;
    Registry m_registry;
    std::uint64_t m_invalidations {0}; ///< Invalidations so far: a copy read across one of them is not cached
};

} // namespace kvdbstore

#endif // _KVDB_STORE_MANAGER_H
