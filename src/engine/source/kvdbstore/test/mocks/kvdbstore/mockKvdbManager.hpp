// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _MOCKS_KVDBSTORE_KVDB_MANAGER_HPP
#define _MOCKS_KVDBSTORE_KVDB_MANAGER_HPP

#include <memory>
#include <string>

#include <gmock/gmock.h>

#include <cmstore/icmstore.hpp>

#include <kvdbstore/ikvdbhandler.hpp>
#include <kvdbstore/ikvdbmanager.hpp>

namespace kvdbstore::mocks
{

class MockIKVDBManager : public kvdbstore::IKVDBManager
{
public:
    MOCK_METHOD(std::shared_ptr<IKVDBHandler>,
                getKVDBHandler,
                (const cm::store::ICMStoreNSReader& nsReader, const std::string& dbName),
                (override));
    MOCK_METHOD(void,
                invalidate,
                (const cm::store::NamespaceId& nsId, const std::string& dbName),
                (noexcept, override));
    MOCK_METHOD(void, invalidateNamespace, (const cm::store::NamespaceId& nsId), (noexcept, override));
};

} // namespace kvdbstore::mocks

#endif // _MOCKS_KVDBSTORE_KVDB_MANAGER_HPP
