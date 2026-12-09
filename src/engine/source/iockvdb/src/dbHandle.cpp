// SPDX-License-Identifier: AGPL-3.0-or-later
#include <stdexcept>

#include <fmt/format.h>

#include <iockvdb/dbHandle.hpp>
#include <iockvdb/dbInstance.hpp>

namespace ioc::kvdb
{

std::shared_ptr<DbInstance> DbHandle::readableInstance() const
{
    // Load published instance (lock-free atomic load)
    auto inst = load();

    if (!inst)
    {
        auto currentState = state();
        if (currentState == DbState::DELETING)
        {
            throw std::runtime_error(fmt::format("KVDB '{}': database is being deleted", m_name));
        }
        throw std::runtime_error(fmt::format("KVDB '{}': no instance available", m_name));
    }
    return inst;
}

std::optional<json::Json> DbHandle::get(std::string_view key) const
{
    // Read from instance (DB is open in r/w mode, reads are safe)
    return readableInstance()->get(key);
}

std::optional<json::Json> DbHandle::getForLoad(std::string_view key) const
{
    return readableInstance()->getForLoad(key);
}

std::vector<std::optional<json::Json>> DbHandle::multiGet(const std::vector<std::string_view>& keys) const
{
    // Read all keys from same instance (consistency!)
    return readableInstance()->multiGet(keys);
}

void DbHandle::putValue(std::string_view key, std::string_view value)
{
    // Load current instance
    auto inst = load();
    if (!inst)
    {
        throw std::runtime_error(fmt::format("KVDB '{}': no instance available", m_name));
    }

    // Write directly to the DB (open in r/w mode)
    inst->put(key, value);
}

} // namespace ioc::kvdb
