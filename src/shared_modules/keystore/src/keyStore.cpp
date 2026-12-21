/*
 * Wazuh keystore
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "keyStore.hpp"
#include "evpHelper.hpp"
#include "loggerHelper.h"
#include "rocksDBWrapper.hpp"
#include <stdexcept>
#include <string>

// Database constants, based on the keystore path.
constexpr auto DATABASE_PATH {"queue/keystore"};
// The RocksDB wrapper's own defaults for everything but the lock wait.
constexpr auto DATABASE_READ_CACHE_SIZE {16 * 1024 * 1024};

// Keystore constants.
// KS_VERSION is the current version of the keystore. Used to identify the version of the keystore in the database.
// KS_VERSION_FIELD is the field used to store the version of the keystore in the database.
constexpr auto KS_VERSION {"2"};
constexpr auto KS_VERSION_FIELD {"version"};

namespace Log
{
    std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>
        GLOBAL_LOG_FUNCTION;
};

// Stamp the keystore format version. Pre-versioning keystores are not migrated: the manager is not
// upgraded in place across the 4.x -> 5.x boundary, so no legacy keystore reaches this code. The
// version field is kept so future format changes can key off it.
static void upgrade(Utils::RocksDBWrapper& keystoreDB, const std::string& columnFamily)
{
    std::string versionValue;

    if (!keystoreDB.get(KS_VERSION_FIELD, versionValue, columnFamily) || versionValue != KS_VERSION)
    {
        keystoreDB.put(KS_VERSION_FIELD, KS_VERSION, columnFamily);
    }
}

// The version row shares the family with the secrets but is not one: it is stored in clear, so a read
// of it would fail to decrypt and a write to it would be overwritten by the next stamp.
static void refuseReservedKey(const std::string& key)
{
    if (key == KS_VERSION_FIELD)
    {
        throw std::invalid_argument("The key '" + key +
                                    "' is reserved by the keystore (it holds the format version) and cannot be "
                                    "read or written.");
    }
}

// One handle per operation, never a long-lived one: a handle holds RocksDB's LOCK file for as long
// as it lives, and the keystore is shared by modulesd, the engine and the CLI (see the README).
static Utils::RocksDBWrapper openKeystore(const std::chrono::milliseconds lockWait)
{
    try
    {
        return Utils::RocksDBWrapper(DATABASE_PATH, false, true, false, DATABASE_READ_CACHE_SIZE, lockWait);
    }
    catch (const Utils::RocksDBLockTimeout& e)
    {
        throw KeystoreLockTimeout(e.what());
    }
}

void Keystore::put(const std::string& columnFamily,
                   const std::string& key,
                   const std::string& value,
                   const std::chrono::milliseconds lockWait)
{
    refuseReservedKey(key);

    std::vector<char> encryptedValue;

    EVPHelper().encryptAES256(value, encryptedValue);

    auto keystoreDB = openKeystore(lockWait);

    if (!keystoreDB.columnExists(columnFamily))
    {
        keystoreDB.createColumn(columnFamily);
    }

    // Ensure the keystore version field is stamped before inserting.
    upgrade(keystoreDB, columnFamily);

    // Insert the key-value pair using AES encryption.
    keystoreDB.put(key, rocksdb::Slice(encryptedValue.data(), encryptedValue.size()), columnFamily);
}

/**
 * Get the key value in the specified column family.
 *
 * @param columnFamily The target column family.
 * @param key The key to be inserted or updated.
 * @param value The corresponding value to be returned.
 */
void Keystore::get(const std::string& columnFamily,
                   const std::string& key,
                   std::string& value,
                   const std::chrono::milliseconds lockWait)
{
    refuseReservedKey(key);

    std::string encryptedValue;

    auto keystoreDB = openKeystore(lockWait);

    // A read never creates a family: it would let any reader add families that are never removed.
    if (!keystoreDB.columnExists(columnFamily))
    {
        return;
    }

    // Get the key-value pair using AES decryption.
    if (keystoreDB.get(key, encryptedValue, columnFamily))
    {
        std::vector<char> encryptedValueVec(encryptedValue.begin(), encryptedValue.end());
        EVPHelper().decryptAES256(encryptedValueVec, value);
    }
}

/**
 * Get the key value in the specified column family.
 *
 * @param columnFamily The target column family.
 * @param key The key to be inserted or updated.
 * @return The corresponding value to be returned.
 */
std::string Keystore::get(const std::string& columnFamily, const std::string& key)
{
    std::string value;
    get(columnFamily, key, value);
    return value;
}
