// SPDX-License-Identifier: AGPL-3.0-or-later
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <shared_mutex>
#include <stdexcept>
#include <string_view>
#include <unordered_map>

#include <base/logging.hpp>
#include <base/utils/stringUtils.hpp>

#include <cmstore/cmstore.hpp>
#include <cmstore/detail.hpp>

#include "fileutils.hpp"
#include "storens.hpp"

namespace cm::store
{

const std::vector<NamespaceId> FORBIDDEN_NAMESPACES = {
    NamespaceId("output"), NamespaceId("system"), NamespaceId("default")};

namespace
{
/// Keys the builder reads by position in an output, in that order
constexpr std::array<std::string_view, 3> OUTPUT_KEYS_BY_POSITION {"name", "parents", "check"};
/// Every key an output file may hold at its top level
constexpr std::array<std::string_view, 8> OUTPUT_KEYS {
    "name", "enabled", "metadata", "id", "parents", "definitions", "check", "outputs"};
} // namespace

std::vector<json::Json> readLocalOutputs(const std::filesystem::path& dir)
{
    std::vector<json::Json> outputs;
    std::unordered_map<std::string, std::filesystem::path> names;

    for (const auto& entry : std::filesystem::directory_iterator(dir))
    {
        const auto ext = entry.path().extension();
        if (!entry.is_regular_file() || (ext != ".yml" && ext != ".yaml"))
        {
            continue;
        }
        const auto file = entry.path().string();

        std::ifstream in(entry.path());
        if (!in)
        {
            throw std::runtime_error(fmt::format("Failed to open output file '{}'", file));
        }

        const std::string ymlContent((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (ymlContent.find_first_not_of(" \t\r\n") == std::string::npos)
        {
            throw std::runtime_error(fmt::format("Output file '{}' is empty", file));
        }

        json::Json document;
        try
        {
            document = json::Json(yml::Converter::loadYMLfromString(ymlContent));
        }
        catch (const std::exception& e)
        {
            throw std::runtime_error(fmt::format("Failed to parse output file '{}': {}", file, e.what()));
        }

        if (!document.isObject())
        {
            throw std::runtime_error(fmt::format("Output file '{}' does not hold an output definition", file));
        }
        if (!document.exists("/name"))
        {
            throw std::runtime_error(fmt::format("Output file '{}' has no 'name'", file));
        }

        // The rules of every other output: a string 'output/<name>/<version>' name and a boolean 'enabled'
        try
        {
            (void)detail::adaptOutput(document, /*strictKeys:*/ false);
        }
        catch (const std::exception& e)
        {
            throw std::runtime_error(fmt::format("Invalid output file '{}': {}", file, e.what()));
        }

        std::string name;
        document.getString(name, "/name");
        if (const auto [it, inserted] = names.emplace(name, entry.path()); !inserted)
        {
            throw std::runtime_error(
                fmt::format("Output files '{}' and '{}' define the same output '{}'", it->second.string(), file, name));
        }

        // Any other key would reach the builder as a stage it does not have and fail the policy there
        const auto fields = document.getObject().value();
        for (const auto& [key, value] : fields)
        {
            if (std::find(OUTPUT_KEYS.begin(), OUTPUT_KEYS.end(), key) == OUTPUT_KEYS.end())
            {
                throw std::runtime_error(fmt::format("Invalid output file '{}': unknown key '{}'", file, key));
            }
        }

        // The builder reads the keys by position: the name, the parents and the check first, in that order.
        // The file may list its keys in any order; the rest are kept as written
        json::Json output;
        output.setObject();
        for (const auto& first : OUTPUT_KEYS_BY_POSITION)
        {
            for (const auto& [key, value] : fields)
            {
                if (key == first)
                {
                    output.set(json::Json::formatJsonPath(key, true), value);
                }
            }
        }
        for (const auto& [key, value] : fields)
        {
            if (std::find(OUTPUT_KEYS_BY_POSITION.begin(), OUTPUT_KEYS_BY_POSITION.end(), key)
                == OUTPUT_KEYS_BY_POSITION.end())
            {
                output.set(json::Json::formatJsonPath(key, true), value);
            }
        }
        outputs.emplace_back(std::move(output));
    }

    return outputs;
}

std::optional<std::string> checkOutputFiles(const std::filesystem::path& outputsPath)
{
    try
    {
        // What the store asks of the path when the engine starts
        if (!outputsPath.is_absolute() || !std::filesystem::is_directory(outputsPath))
        {
            return fmt::format("Outputs path '{}' is not an absolute path to a directory", outputsPath.string());
        }

        // Every space with no directory of its own reads this one
        const auto defaultDir = outputsPath / pathns::DEFAULT_OUTPUTS_DIR;
        if (!std::filesystem::is_directory(defaultDir))
        {
            return fmt::format("Outputs directory '{}' does not exist", defaultDir.string());
        }

        for (const auto& dir : std::filesystem::directory_iterator(outputsPath))
        {
            if (!dir.is_directory())
            {
                continue;
            }

            if (readLocalOutputs(dir.path()).empty())
            {
                return fmt::format("Outputs directory '{}' holds no output file: add one or remove the directory",
                                   dir.path().string());
            }
        }
    }
    catch (const std::filesystem::filesystem_error& e)
    {
        return fmt::format("Failed to read the outputs in '{}': {}", outputsPath.string(), e.what());
    }
    catch (const std::exception& e)
    {
        return e.what();
    }

    return std::nullopt;
}

CMStore::~CMStore() = default;

CMStore::CMStore(std::string_view path, std::string_view outputsPath)
    : m_baseStoragePath(path)
    , m_defaultOutputsPath(outputsPath)
    , m_namespaces()
    , m_mutex()
{
    // Validate the base path
    if (!m_baseStoragePath.is_absolute() || m_baseStoragePath.empty())
    {
        throw std::runtime_error("Base path must be an absolute path");
    }
    if (!std::filesystem::exists(m_baseStoragePath) || !std::filesystem::is_directory(m_baseStoragePath))
    {
        throw std::runtime_error("Base path must exist and be a directory: " + m_baseStoragePath.string());
    }

    // Check if default outputs path exists, if path exist and is a directory
    if (!m_defaultOutputsPath.is_absolute() || m_defaultOutputsPath.empty())
    {
        throw std::runtime_error("Default outputs path does not exist: " + m_defaultOutputsPath.string());
    }
    if (!std::filesystem::exists(m_defaultOutputsPath) || !std::filesystem::is_directory(m_defaultOutputsPath))
    {
        throw std::runtime_error("Default outputs path is not a directory: " + m_defaultOutputsPath.string());
    }

    // Check if the base path is writable, avoiding check mode_t
    {
        // File test
        auto testPath = m_baseStoragePath / ".wazuh_test_write_permission";
        std::ofstream testFile(testPath);
        if (!testFile)
        {
            throw std::runtime_error("Cannot write to base path: " + m_baseStoragePath.string() + ": "
                                     + std::strerror(errno));
        }
        testFile.close();
        std::filesystem::remove(testPath);

        // Dir test
        auto testDirPath = m_baseStoragePath / ".wazuh_test_dir_permission";
        std::error_code ec;
        std::filesystem::create_directory(testDirPath, ec);
        if (ec)
        {
            throw std::runtime_error("Cannot create directory in base path: " + m_baseStoragePath.string() + ": "
                                     + ec.message());
        }
        std::filesystem::remove(testDirPath, ec);
    }

    // Load existing namespaces from disk
    loadAllNamespacesFromDisk();
}

void CMStore::loadAllNamespacesFromDisk()
{
    std::unique_lock lock(m_mutex);

    m_namespaces.clear();

    for (const auto& dirEntry : std::filesystem::directory_iterator(m_baseStoragePath))
    {
        if (!dirEntry.is_directory())
        {
            continue;
        }

        // Get namespace ID from directory name, skipping directories that are not a valid namespace
        const auto dirName = dirEntry.path().filename().string();
        if (!NamespaceId::isValidName(dirName))
        {
            LOG_WARNING("[CM::Store] Ignoring directory '{}': not a valid namespace name", dirEntry.path().string());
            continue;
        }
        NamespaceId nsId(dirName);

        // Ignore forbidden namespaces
        if (std::find(FORBIDDEN_NAMESPACES.begin(), FORBIDDEN_NAMESPACES.end(), nsId) != FORBIDDEN_NAMESPACES.end())
        {
            continue;
        }

        // Load namespace
        auto nsInstance = std::make_shared<CMStoreNS>(nsId, dirEntry.path(), m_defaultOutputsPath);
        m_namespaces[nsId] = nsInstance;
    }
}

std::shared_ptr<ICMstoreNS> CMStore::createNamespace(const NamespaceId& nsId)
{
    std::unique_lock lock(m_mutex);

    // Check if namespace already exists
    if (m_namespaces.find(nsId) != m_namespaces.end())
    {
        throw std::runtime_error("Namespace already exists: " + nsId.toStr());
    }

    // Check if namespace is forbidden
    if (std::find(FORBIDDEN_NAMESPACES.begin(), FORBIDDEN_NAMESPACES.end(), nsId) != FORBIDDEN_NAMESPACES.end())
    {
        throw std::runtime_error("Namespace name is forbidden: " + nsId.toStr());
    }

    // Create namespace directory
    auto nsPath = m_baseStoragePath / nsId.toStr();
    if (std::filesystem::exists(nsPath))
    {
        throw std::runtime_error("Namespace directory already exists on disk: " + nsPath.string());
    }

    std::error_code ec;
    std::filesystem::create_directory(nsPath, ec);
    if (ec)
    {
        throw std::runtime_error("Failed to create namespace directory: " + nsPath.string() + ": " + ec.message());
    }

    // Set directory permissions to 0750
    auto dirPermErr = fileutils::setDirectoryPermissions(nsPath);
    if (dirPermErr)
    {
        throw std::runtime_error("Failed to set permissions on namespace directory: " + nsPath.string() + ": "
                                 + dirPermErr.value());
    }

    // Create empty cache file
    auto cacheFilePath = nsPath / pathns::CACHE_NS_FILE;
    auto cacheFileErr = fileutils::upsertFile(cacheFilePath, "[]");
    if (cacheFileErr.has_value())
    {
        throw std::runtime_error("Failed to create cache file for namespace: " + cacheFilePath.string() + ": "
                                 + cacheFileErr.value());
    }
    auto nsInstance = std::make_shared<CMStoreNS>(nsId, nsPath, m_defaultOutputsPath);
    m_namespaces[nsId] = nsInstance;

    return nsInstance;
}

void CMStore::deleteNamespace(const NamespaceId& nsId)
{
    std::unique_lock lock(m_mutex);

    // Check if namespace exists
    auto it = m_namespaces.find(nsId);
    if (it == m_namespaces.end())
    {
        throw std::runtime_error("Namespace does not exist: " + base::utils::string::truncateForMessage(nsId.toStr()));
    }

    // Check if read-only namespace (forbidden)
    if (std::find(FORBIDDEN_NAMESPACES.begin(), FORBIDDEN_NAMESPACES.end(), nsId) != FORBIDDEN_NAMESPACES.end())
    {
        throw std::runtime_error("Cannot delete read-only namespace: " + nsId.toStr());
    }

    // Abort if there are live shared_ptr CMStoreNS
    if (it->second.use_count() > 1)
    {
        throw std::runtime_error(fmt::format("Cannot delete namespace '{}': active references detected (use_count={})",
                                             nsId.toStr(),
                                             it->second.use_count()));
    }

    // Remove namespace directory from disk
    auto nsPath = m_baseStoragePath / nsId.toStr();
    std::error_code ec;
    std::filesystem::remove_all(nsPath, ec);
    if (ec)
    {
        throw std::runtime_error("Failed to delete namespace directory: " + nsPath.string() + ": " + ec.message());
    }

    // Remove from in-memory map
    m_namespaces.erase(it);
}

void CMStore::renameNamespace(const NamespaceId& from, const NamespaceId& to)
{
    std::unique_lock lock(m_mutex);

    auto itFrom = m_namespaces.find(from);
    if (itFrom == m_namespaces.end())
    {
        throw std::runtime_error("Namespace does not exist: " + base::utils::string::truncateForMessage(from.toStr()));
    }

    if (m_namespaces.find(to) != m_namespaces.end())
    {
        throw std::runtime_error("Namespace already exists: " + to.toStr());
    }

    if (std::find(FORBIDDEN_NAMESPACES.begin(), FORBIDDEN_NAMESPACES.end(), from) != FORBIDDEN_NAMESPACES.end())
    {
        throw std::runtime_error("Cannot rename read-only namespace: " + from.toStr());
    }
    if (std::find(FORBIDDEN_NAMESPACES.begin(), FORBIDDEN_NAMESPACES.end(), to) != FORBIDDEN_NAMESPACES.end())
    {
        throw std::runtime_error("Namespace name is forbidden: " + to.toStr());
    }

    const auto srcPath = m_baseStoragePath / from.toStr();
    const auto dstPath = m_baseStoragePath / to.toStr();

    if (!std::filesystem::exists(srcPath))
    {
        throw std::runtime_error("Namespace directory does not exist on disk: " + srcPath.string());
    }
    if (std::filesystem::exists(dstPath))
    {
        throw std::runtime_error("Namespace directory already exists on disk: " + dstPath.string());
    }

    // Abort if there are live shared_ptr outside the store (same policy as deleteNamespace).
    // Map holds exactly 1 reference; anything >1 means active readers/writers exist.
    const auto activeRefs = itFrom->second.use_count();
    if (activeRefs > 1)
    {
        throw std::runtime_error(
            fmt::format("Cannot rename namespace '{}' -> '{}': active references detected (use_count={})",
                        from.toStr(),
                        to.toStr(),
                        activeRefs));
    }

    // Keep the instance only to rollback the map if filesystem rename fails.
    auto oldPtr = std::move(itFrom->second);
    m_namespaces.erase(itFrom);

    std::error_code ec;
    std::filesystem::rename(srcPath, dstPath, ec);
    if (ec)
    {
        m_namespaces.emplace(from, std::move(oldPtr));
        throw std::runtime_error(fmt::format(
            "Failed to rename namespace directory: {} -> {}: {}", srcPath.string(), dstPath.string(), ec.message()));
    }

    auto newNsInstance = std::make_shared<CMStoreNS>(to, dstPath, m_defaultOutputsPath);
    m_namespaces.emplace(to, std::move(newNsInstance));
}

std::vector<NamespaceId> CMStore::getNamespaces() const
{
    std::shared_lock lock(m_mutex);

    std::vector<NamespaceId> nsIds;
    for (const auto& [nsId, nsPtr] : m_namespaces)
    {
        nsIds.push_back(nsId);
    }
    return nsIds;
}

bool CMStore::existsNamespace(const NamespaceId& nsId) const
{
    std::shared_lock lock(m_mutex);

    return m_namespaces.find(nsId) != m_namespaces.end();
}

std::shared_ptr<ICMstoreNS> CMStore::getNS(const NamespaceId& nsId)
{
    std::shared_lock lock(m_mutex);

    auto it = m_namespaces.find(nsId);
    if (it == m_namespaces.end())
    {
        throw std::runtime_error("Namespace does not exist: " + base::utils::string::truncateForMessage(nsId.toStr()));
    }
    return it->second;
}

std::shared_ptr<ICMStoreNSReader> CMStore::getNSReader(const NamespaceId& nsId) const
{
    std::shared_lock lock(m_mutex);

    auto it = m_namespaces.find(nsId);
    if (it == m_namespaces.end())
    {
        throw std::runtime_error("Namespace does not exist: " + base::utils::string::truncateForMessage(nsId.toStr()));
    }
    return it->second;
}

} // namespace cm::store
