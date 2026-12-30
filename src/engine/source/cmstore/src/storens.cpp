// SPDX-License-Identifier: AGPL-3.0-or-later
#include <base/logging.hpp>

#include <cmstore/cmstore.hpp>
#include <cmstore/types.hpp>

#include "fileutils.hpp"
#include "storens.hpp"

namespace
{
inline constexpr std::string_view LOG_MODULE_NAME = "CM::Store::NS"; ///< Log module name for CMStoreNS

std::string
fileCollisionMessage(const std::string& name, cm::store::ResourceType type, const std::filesystem::path& path)
{
    return fmt::format("Resource name '{}' of type '{}' collides with an existing resource file '{}'",
                       name,
                       cm::store::resourceTypeToString(type),
                       path.filename().string());
}

/**
 * @brief Tell whether a file is in the way of writing a resource under that path
 *
 * A regular file holding the resource's own `/id` is not: it is what an interrupted rename of that resource leaves
 * behind, and writing over it completes the rename. Anything else that exists there (another resource's file, an
 * unreadable file, a link to an existing file, a directory) is. Existence follows links, as in createResource: a
 * dangling link counts as absent, and the write goes through it.
 */
bool isFileOfAnotherResource(const std::filesystem::path& path, const std::string& uuid)
{
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) && !ec)
    {
        return false;
    }

    std::error_code statusEc;
    if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path, statusEc)) || statusEc)
    {
        return true;
    }

    try
    {
        std::string fileUUID;
        const auto json = fileutils::readJsonFile(path);
        return json.getString(fileUUID, cm::store::pathns::JSON_ID_PATH) != json::RetGet::Success || fileUUID != uuid;
    }
    catch (const std::exception&)
    {
        return true;
    }
}
} // namespace

namespace cm::store
{

/************************************** Helpers  ****************************************/

void CMStoreNS::flushCacheToDisk()
{
    auto error = fileutils::upsertFile(m_cachePath, m_cache.serialize().str());
    if (error.has_value())
    {
        // This never should happen.
        LOG_ERROR("[{}] Failed to dump cache of namespace to disk: {}", LOG_MODULE_NAME, error.value());
        throw std::runtime_error("Failed to dump cache to disk: " + error.value());
    }
    LOG_TRACE("Cache flushed to disk successfully at {}", m_cachePath.string());
}

void CMStoreNS::loadCacheFromDisk()
{
    try
    {
        json::Json cacheJson = fileutils::readJsonFile(m_cachePath);
        m_cache.deserialize(cacheJson);
        LOG_TRACE("Cache loaded from disk successfully");
    }
    catch (const std::exception& e)
    {
        LOG_WARNING("[{}] Failed to load cache from disk: {}."
                    " Rebuilding cache from storage",
                    LOG_MODULE_NAME,
                    e.what());
        rebuildCacheFromStorage();
        flushCacheToDisk();
    }
}

void CMStoreNS::rebuildCacheFromStorage()
{
    LOG_TRACE("Rebuilding cache from storage...");
    m_cache.reset();

    // Iterate over all resource type directories
    for (const auto& dirEntry : std::filesystem::directory_iterator(m_storagePath))
    {
        if (!dirEntry.is_directory())
        {
            continue;
        }

        // Check resource type from directory name
        ResourceType rType;
        const auto dirName = dirEntry.path().filename().string();
        if (dirName == pathns::DECODERS_DIR)
        {
            rType = ResourceType::DECODER;
        }
        else if (dirName == pathns::OUTPUTS_DIR)
        {
            rType = ResourceType::OUTPUT;
        }
        else if (dirName == pathns::FILTERS_DIR)
        {
            rType = ResourceType::FILTER;
        }
        else if (dirName == pathns::INTEGRATIONS_DIR)
        {
            rType = ResourceType::INTEGRATION;
        }
        else if (dirName == pathns::KVDBS_DIR)
        {
            rType = ResourceType::KVDB;
        }
        else
        {
            LOG_WARNING("[{}] Unknown resource type directory '{}' "
                        "found in storage, skipping",
                        LOG_MODULE_NAME,
                        dirName);
            continue;
        }

        // Iterate over all files in the resource type directory
        for (const auto& fileEntry : std::filesystem::directory_iterator(dirEntry.path()))
        {
            if (!fileEntry.is_regular_file())
            {
                continue;
            }

            try
            {
                auto fileContent = fileutils::readJsonFile(fileEntry.path());

                // Extract UUID
                auto uuid = upsertUUID(fileContent);

                // Extract resource name from file name
                std::string fileName = fileEntry.path().filename().string();
                if (fileName.size() <= pathns::ASSET_EXTENSION.size()
                    || fileName.substr(fileName.size() - pathns::ASSET_EXTENSION.size()) != pathns::ASSET_EXTENSION)
                {
                    throw std::runtime_error("Invalid file extension");
                }
                std::string resourceName = fileName.substr(0, fileName.size() - pathns::ASSET_EXTENSION.size());

                // If resource type is DECODER, OUTPUT or FILTER, revert only the first and last '_' to '/'
                // TODO: Find a better way to handle this case, this is a workaround for legacy naming
                if (rType == ResourceType::DECODER || rType == ResourceType::OUTPUT || rType == ResourceType::FILTER)
                {
                    // Revert only the first and last '_' to '/'
                    size_t firstUnderscore = resourceName.find('_');
                    size_t lastUnderscore = resourceName.rfind('_');
                    if (firstUnderscore != std::string::npos)
                    {
                        resourceName[firstUnderscore] = '/';
                    }
                    if (lastUnderscore != std::string::npos && lastUnderscore != firstUnderscore)
                    {
                        resourceName[lastUnderscore] = '/';
                    }
                }

                // Add entry to cache
                m_cache.addEntry(uuid, resourceName, rType);
            }
            catch (const std::exception& e)
            {
                LOG_WARNING("[{}] Failed to process resource file '{}': {}",
                            LOG_MODULE_NAME,
                            fileEntry.path().string(),
                            e.what());
            }
        }
    }

    LOG_TRACE("Cache rebuilt from storage successfully");

    // Flush the rebuilt cache to disk
    flushCacheToDisk();
}

std::string CMStoreNS::upsertUUID(json::Json& content)
{
    if (!content.isObject())
    {
        throw std::runtime_error("Content is not a valid JSON object");
    }

    // Check if UUID field exists and validate it
    std::string uuid;
    if (auto ret = content.getString(uuid, pathns::JSON_ID_PATH); ret == json::RetGet::Success)
    {
        if (!base::utils::generators::isValidResourceId(uuid))
        {
            throw std::runtime_error(fmt::format("Resource UUID at '/id' is not a valid identifier: {}",
                                                 base::utils::generators::RESOURCE_ID_RULES));
        }
        return uuid;
    }

    // Generate new UUID and add it to content
    uuid = base::utils::generators::generateUUIDv4();
    content.setString(uuid, pathns::JSON_ID_PATH);

    return uuid;
}

std::filesystem::path CMStoreNS::getResourcePaths(const std::string& name, ResourceType type) const
{
    std::filesystem::path rPath = m_storagePath;

    auto fileName = name;
    if (type == ResourceType::DECODER || type == ResourceType::OUTPUT || type == ResourceType::FILTER
        || type == ResourceType::INTEGRATION || type == ResourceType::KVDB)
    {
        // Replace '/' with '_' to avoid directory traversal on assets names
        std::replace(fileName.begin(), fileName.end(), '/', '_');
    }

    // Validate name
    if (!fileutils::isValidFileName(fileName))
    {
        throw std::runtime_error(
            fmt::format("Invalid resource name: '{}' for resource '{}'", name, resourceTypeToString(type)));
    }

    // Generate the paths based on resource type
    rPath /= [&]() -> std::filesystem::path
    {
        switch (type)
        {
            case ResourceType::DECODER: return pathns::DECODERS_DIR;
            case ResourceType::OUTPUT: return pathns::OUTPUTS_DIR;
            case ResourceType::FILTER: return pathns::FILTERS_DIR;
            case ResourceType::INTEGRATION: return pathns::INTEGRATIONS_DIR;
            case ResourceType::KVDB: return pathns::KVDBS_DIR;
            default: throw std::runtime_error("Unsupported resource type for path retrieval");
        }
    }() / fileName.append(pathns::ASSET_EXTENSION);

    return rPath;
}

/***********************************  General Methods ************************************/
const NamespaceId& CMStoreNS::getNamespaceId() const
{
    return m_namespaceId;
}

std::vector<std::tuple<std::string, std::string>> CMStoreNS::getCollection(ResourceType rType) const
{
    std::shared_lock lock(m_mutex);
    return m_cache.getCollection(rType);
}

std::tuple<std::string, ResourceType> CMStoreNS::resolveNameFromUUID(const std::string& uuid) const
{
    // Search in cache the name-type pair for the given UUID
    std::shared_lock lock(m_mutex);
    return resolveNameFromUUIDUnlocked(uuid);
}

std::string CMStoreNS::resolveUUIDFromName(const std::string& name, ResourceType type) const
{
    // Search in cache the UUID for the given name-type pair
    std::shared_lock lock(m_mutex);
    return resolveUUIDFromNameUnlocked(name, type);
}

bool CMStoreNS::assetExistsByName(const base::Name& name) const
{
    // Search asset as decoder, roule, filter, output or integration
    const auto rType = getResourceTypeFromAssetName(name);
    if (rType == ResourceType::UNDEFINED)
    {
        throw std::runtime_error("Asset type could not be determined from name: " + name.fullName());
    }

    // Check if asset exists
    std::shared_lock lock(m_mutex);
    const auto nameStr = name.fullName();
    return m_cache.existsNameType(nameStr, rType);
}

bool CMStoreNS::assetExistsByUUID(const std::string& uuid) const
{
    std::shared_lock lock(m_mutex);
    auto opt = m_cache.getNameTypeByUUID(uuid);
    if (!opt.has_value())
    {
        return false;
    }

    const auto& [name, rType] = opt.value();
    // KVDBs and integrations are stored under a single-part name (no type prefix to cross-check)
    if (rType == ResourceType::KVDB || rType == ResourceType::INTEGRATION)
    {
        return true;
    }
    const auto assetType = getResourceTypeFromAssetName(base::Name(name));
    return assetType != ResourceType::UNDEFINED && assetType == rType;
}

/*********************************** General Resource ************************************/

std::string CMStoreNS::createResource(const std::string& name, ResourceType type, const json::Json& content)
{
    // Fast check if name already exists
    {
        std::shared_lock lock(m_mutex);
        if (m_cache.existsNameType(name, type))
        {
            throw std::runtime_error(
                fmt::format("Resource with name '{}' and type '{}' already exists", name, resourceTypeToString(type)));
        }
    }

    // Generate the file path, will throw if name/type invalid
    auto resourcePath = getResourcePaths(name, type);

    // Get the UUID from content, adding it if missing
    // Will throw if YML/Resource is invalid
    auto contentToStore = content;
    auto uuid = upsertUUID(contentToStore);

    std::unique_lock lock(m_mutex); // Acquire write cache and file lock

    // Check if UUID already exists, its possible that the resource is being created with an existing UUID
    if (m_cache.existsUUID(uuid))
    {
        throw std::runtime_error(fmt::format("Resource with UUID '{}' already exists", uuid));
    }

    // Check again the name now with write lock
    if (m_cache.existsNameType(name, type))
    {
        throw std::runtime_error(
            fmt::format("Resource with name '{}' and type '{}' already exists", name, resourceTypeToString(type)));
    }

    // '/' is folded to '_' in file names, so different names can map to the same file (decoder/a_b/0 and
    // decoder/a/b_0): never overwrite a file another resource owns
    std::error_code ec;
    if (std::filesystem::exists(resourcePath, ec) || ec)
    {
        throw std::runtime_error(fileCollisionMessage(name, type, resourcePath));
    }

    // Store resource to disk
    auto error = fileutils::upsertFile(resourcePath, contentToStore.str());
    if (error.has_value())
    {
        throw std::runtime_error(fmt::format("Failed to create resource file '{}' of type '{}': {}",
                                             resourcePath.string(),
                                             resourceTypeToString(type),
                                             error.value()));
    }

    // Update cache
    m_cache.addEntry(uuid, name, type);
    flushCacheToDisk();

    return uuid;
}

void CMStoreNS::updateResourceByName(const std::string& name, ResourceType type, const json::Json& content)
{
    // Generate the file path, will throw if name/type invalid
    auto resourcePath = getResourcePaths(name, type);

    // Get the UUID from content (Throws if missing/invalid)
    std::string contentUUID;
    if (content.getString(contentUUID, pathns::JSON_ID_PATH) != json::RetGet::Success)
    {
        throw std::runtime_error("UUID field (/id) is missing in the provided content");
    }

    std::unique_lock lock(m_mutex); // Acquire write cache and file lock

    // Resolve existing UUID from name
    auto existingUUID = resolveUUIDFromNameUnlocked(name, type);
    const auto& uuid = contentUUID;

    // Check if the UUID in content matches the existing one
    if (uuid != existingUUID)
    {
        throw std::runtime_error(
            fmt::format("UUID '{}' in content does not match existing resource UUID '{}' for name '{}' and type '{}'",
                        uuid,
                        existingUUID,
                        name,
                        resourceTypeToString(type)));
    }

    // Store updated resource to disk
    auto error = fileutils::upsertFile(resourcePath, content.str());
    if (error.has_value())
    {
        throw std::runtime_error(fmt::format("Failed to update resource file '{}' of type '{}': {}",
                                             resourcePath.string(),
                                             resourceTypeToString(type),
                                             error.value()));
    }

    flushCacheToDisk();
}

std::tuple<std::string, ResourceType>
CMStoreNS::updateResourceByUUID(const std::string& uuid, const std::string& name, const json::Json& content)
{
    // Get the UUID from content (Throws if missing/invalid)
    std::string contentUUID;
    if (content.getString(contentUUID, pathns::JSON_ID_PATH) != json::RetGet::Success)
    {
        throw std::runtime_error("UUID field (/id) is missing in the provided content");
    }

    // Check if the UUID in content matches the provided one
    if (uuid != contentUUID)
    {
        throw std::runtime_error(
            fmt::format("UUID '{}' in content does not match provided UUID '{}'", contentUUID, uuid));
    }

    std::unique_lock lock(m_mutex); // Acquire write cache and file lock
    // Resolve name-type from UUID
    const auto [oldName, type] = resolveNameFromUUIDUnlocked(uuid);
    const auto oldPath = getResourcePaths(oldName, type);

    const auto writeResource = [&content, type = type](const std::filesystem::path& path)
    {
        auto error = fileutils::upsertFile(path, content.str());
        if (error.has_value())
        {
            throw std::runtime_error(fmt::format("Failed to update resource file '{}' of type '{}': {}",
                                                 path.string(),
                                                 resourceTypeToString(type),
                                                 error.value()));
        }
    };

    if (name == oldName)
    {
        writeResource(oldPath);
        flushCacheToDisk();
        return {oldName, type};
    }

    // The name of an asset is part of its identity and of the references to it
    if (type != ResourceType::INTEGRATION && type != ResourceType::KVDB)
    {
        throw std::runtime_error(fmt::format("Resource of type '{}' cannot be renamed", resourceTypeToString(type)));
    }

    // Generate the new file path, will throw if the new name is invalid
    const auto newPath = getResourcePaths(name, type);
    if (m_cache.existsNameType(name, type))
    {
        throw std::runtime_error(
            fmt::format("Resource with name '{}' and type '{}' already exists", name, resourceTypeToString(type)));
    }

    // '/' is folded to '_' in file names, so the new name may map to the resource's own file
    const bool samePath = newPath == oldPath;
    if (!samePath && isFileOfAnotherResource(newPath, uuid))
    {
        throw std::runtime_error(fileCollisionMessage(name, type, newPath));
    }

    // Removes the new file unless it is also the old one, the resource's only copy
    const auto discardNewFile = [&]()
    {
        if (samePath)
        {
            return;
        }
        if (auto error = fileutils::deleteFile(newPath); error.has_value())
        {
            LOG_WARNING(
                "[{}] Failed to remove '{}' after a failed rename: {}", LOG_MODULE_NAME, newPath.string(), *error);
        }
    };
    const auto setCachedName = [this, &uuid, type = type](const std::string& cachedName)
    {
        m_cache.removeEntryByUUID(uuid);
        m_cache.addEntry(uuid, cachedName, type);
    };

    try
    {
        writeResource(newPath);
    }
    catch (const std::exception&)
    {
        discardNewFile();
        throw;
    }

    // The index on disk names the new file before the old one goes, so a crash leaves the resource readable
    setCachedName(name);
    try
    {
        flushCacheToDisk();
    }
    catch (const std::exception&)
    {
        setCachedName(oldName);
        discardNewFile();
        throw;
    }

    if (!samePath)
    {
        if (auto error = fileutils::deleteFile(oldPath); error.has_value())
        {
            const auto message = fmt::format("Failed to rename resource '{}' of type '{}' to '{}': {}",
                                             oldName,
                                             resourceTypeToString(type),
                                             name,
                                             *error);
            setCachedName(oldName);
            try
            {
                flushCacheToDisk();
            }
            catch (const std::exception& e)
            {
                // The index on disk already names the new file: keep the rename, the old file stays behind
                setCachedName(name);
                LOG_ERROR(
                    "[{}] Could not undo the rename of '{}' to '{}': {}", LOG_MODULE_NAME, oldName, name, e.what());
                throw std::runtime_error(message);
            }
            discardNewFile();
            throw std::runtime_error(message);
        }
    }

    LOG_DEBUG(
        "[{}] Renamed resource '{}' of type '{}' to '{}'", LOG_MODULE_NAME, oldName, resourceTypeToString(type), name);
    return {oldName, type};
}

void CMStoreNS::deleteResourceByName(const std::string& name, ResourceType type)
{
    std::unique_lock lock(m_mutex); // Acquire write cache and file lock

    // Resolve UUID from name
    auto uuid = resolveUUIDFromNameUnlocked(name, type);

    // Generate the file path
    auto resourcePath = getResourcePaths(name, type);

    // Delete resource file from disk
    auto error = fileutils::deleteFile(resourcePath);
    if (error.has_value())
    {
        throw std::runtime_error(fmt::format("Failed to delete resource file '{}' of type '{}': {}",
                                             resourcePath.string(),
                                             resourceTypeToString(type),
                                             error.value()));
    }

    // Update cache
    m_cache.removeEntryByUUID(uuid);
    flushCacheToDisk();
}

std::string CMStoreNS::resolveUUIDFromNameUnlocked(const std::string& name, ResourceType type) const
{
    auto optUUID = m_cache.getUUIDByNameType(name, type);
    if (!optUUID.has_value())
    {
        throw std::runtime_error(
            fmt::format("Resource with name '{}' and type '{}' does not exist", name, resourceTypeToString(type)));
    }
    return optUUID.value();
}

std::tuple<std::string, ResourceType> CMStoreNS::resolveNameFromUUIDUnlocked(const std::string& uuid) const
{
    auto opt = m_cache.getNameTypeByUUID(uuid);
    if (!opt)
    {
        throw std::runtime_error(fmt::format("Resource with UUID '{}' does not exist", uuid));
    }
    return *opt;
}

std::tuple<std::string, ResourceType> CMStoreNS::deleteResourceByUUID(const std::string& uuid)
{
    std::unique_lock lock(m_mutex); // Acquire write cache and file lock

    // Resolve name-type from UUID
    auto [name, type] = resolveNameFromUUIDUnlocked(uuid);

    // Generate the file path
    auto resourcePath = getResourcePaths(name, type);

    // Delete resource file from disk
    auto error = fileutils::deleteFile(resourcePath);
    if (error.has_value())
    {
        throw std::runtime_error(fmt::format("Failed to delete resource file '{}' of type '{}': {}",
                                             resourcePath.string(),
                                             resourceTypeToString(type),
                                             error.value()));
    }

    // Update cache
    m_cache.removeEntryByUUID(uuid);
    flushCacheToDisk();
    return {name, type};
}

/**************************************** Policy ****************************************/

dataType::Policy CMStoreNS::getPolicy() const
{
    // Load policy from disk
    std::shared_lock lock(m_mutex);
    auto policyPath = m_storagePath / pathns::POLICY_FILE;
    auto json = fileutils::readJsonFile(policyPath);
    return dataType::Policy::fromJson(json);
}

void CMStoreNS::upsertPolicy(const dataType::Policy& policy)
{

    std::unique_lock lock(m_mutex);
    // Store policy to disk
    auto policyPath = m_storagePath / pathns::POLICY_FILE;
    auto err = fileutils::upsertFile(policyPath, policy.toJson().str());
    if (err.has_value())
    {
        throw std::runtime_error(
            fmt::format("Failed to upsert policy file '{}': {}", policyPath.string(), err.value()));
    }
}

void CMStoreNS::deletePolicy()
{
    std::unique_lock lock(m_mutex);
    // Delete policy from disk
    auto policyPath = m_storagePath / pathns::POLICY_FILE;
    auto err = fileutils::deleteFile(policyPath);
    if (err.has_value())
    {
        throw std::runtime_error(
            fmt::format("Failed to delete policy file '{}': {}", policyPath.string(), err.value()));
    }
}

/************************************* INTEGRATIONS *************************************/

dataType::Integration CMStoreNS::getIntegrationByName(const std::string& name) const
{
    // Search in cache for name
    std::shared_lock lock(m_mutex);

    auto optUUID = m_cache.getUUIDByNameType(name, ResourceType::INTEGRATION);
    if (!optUUID.has_value())
    {
        throw std::runtime_error(fmt::format("Integration with name '{}' does not exist", name));
    }

    // Load integration from disk
    const auto path = getResourcePaths(name, ResourceType::INTEGRATION);
    auto json = fileutils::readJsonFile(path);

    return dataType::Integration::fromJson(json, /*requireUUID:*/ true);
}

dataType::Integration CMStoreNS::getIntegrationByUUID(const std::string& uuid) const
{
    // Search in cache for UUID
    std::shared_lock lock(m_mutex);
    auto EntryOpt = m_cache.getNameTypeByUUID(uuid);
    if (!EntryOpt.has_value())
    {
        throw std::runtime_error(fmt::format("Integration with UUID '{}' does not exist", uuid));
    }
    const auto& [name, type] = EntryOpt.value();
    if (type != ResourceType::INTEGRATION)
    {
        throw std::runtime_error(
            fmt::format("Resource with UUID '{}' is a '{}' not an Integration", uuid, resourceTypeToString(type)));
    }

    // Load integration from disk
    const auto path = getResourcePaths(name, ResourceType::INTEGRATION);
    auto json = fileutils::readJsonFile(path);
    return dataType::Integration::fromJson(json, /*requireUUID:*/ true);
}

const std::vector<json::Json> CMStoreNS::getOutputsForSpace(std::string_view spaceKey) const
{
    auto outputsPath = m_defaultOutputsPath / pathns::DEFAULT_OUTPUTS_DIR;

    if (!spaceKey.empty())
    {
        const auto spaceOutputsPath = m_defaultOutputsPath / std::string(spaceKey);
        if (std::filesystem::exists(spaceOutputsPath) && std::filesystem::is_directory(spaceOutputsPath))
        {
            outputsPath = std::move(spaceOutputsPath);
        }
    }

    return readLocalOutputs(outputsPath);
}

/**************************************** KVDB ******************************************/

dataType::KVDB CMStoreNS::getKVDBByName(const std::string& name) const
{
    std::shared_lock lock(m_mutex);
    // Check if name exists
    auto optUUID = m_cache.getUUIDByNameType(name, ResourceType::KVDB);
    if (!optUUID.has_value())
    {
        throw std::runtime_error(fmt::format("KVDB with name '{}' does not exist", name));
    }

    // Load KVDB from disk
    auto resourcePath = getResourcePaths(name, ResourceType::KVDB);
    auto json = fileutils::readJsonFile(resourcePath);
    return dataType::KVDB::fromJson(json, /*requireUUID:*/ true);
}

dataType::KVDB CMStoreNS::getKVDBByUUID(const std::string& uuid) const
{
    std::shared_lock lock(m_mutex);
    // Check if UUID exists
    auto optNameType = m_cache.getNameTypeByUUID(uuid);
    if (!optNameType.has_value())
    {
        throw std::runtime_error(fmt::format("KVDB with UUID '{}' does not exist", uuid));
    }
    const auto& [name, type] = optNameType.value();

    // Verify type
    if (type != ResourceType::KVDB)
    {
        throw std::runtime_error(
            fmt::format("Resource with UUID '{}' is a '{}' not a KVDB", uuid, resourceTypeToString(type)));
    }

    // Load KVDB from disk
    auto resourcePath = getResourcePaths(name, ResourceType::KVDB);
    auto json = fileutils::readJsonFile(resourcePath);
    return dataType::KVDB::fromJson(json, /*requireUUID:*/ true);
}

/**************************************** ASSETS ****************************************/

json::Json CMStoreNS::getAssetByName(const base::Name& name) const
{
    // Search asset as decoder, roule, filter, output or integration
    const auto rType = getResourceTypeFromAssetName(name);
    if (rType == ResourceType::UNDEFINED)
    {
        throw std::runtime_error("Asset type could not be determined from name: " + name.fullName());
    }

    // Check if asset exists
    std::shared_lock lock(m_mutex);
    const auto nameStr = name.fullName();
    if (!m_cache.existsNameType(nameStr, rType))
    {
        throw std::runtime_error(
            fmt::format("Asset with name '{}' and type '{}' does not exist", nameStr, resourceTypeToString(rType)));
    }

    // Load asset from disk
    auto resourcePath = getResourcePaths(nameStr, rType);

    return fileutils::readJsonFile(resourcePath);
}

json::Json CMStoreNS::getAssetByUUID(const std::string& uuid) const
{
    std::shared_lock lock(m_mutex);
    // Check if UUID exists
    auto optNameType = m_cache.getNameTypeByUUID(uuid);
    if (!optNameType.has_value())
    {
        throw std::runtime_error(fmt::format("Asset with UUID '{}' does not exist", uuid));
    }
    const auto& [name, type] = optNameType.value();

    // Load asset from disk
    auto resourcePath = getResourcePaths(name, type);
    return fileutils::readJsonFile(resourcePath);
}

} // namespace cm::store
