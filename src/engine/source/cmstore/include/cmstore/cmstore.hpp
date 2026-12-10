// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _CMSTORE_CMSTORE
#define _CMSTORE_CMSTORE

#include <filesystem>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <utility>

#include <sys/types.h>

#include <cmstore/icmstore.hpp>

namespace cm::store
{

/**
 * @brief Concrete implementation of ICMStore interface, representing the CMStore
 * @warning Only one instance of CMStore should exist to avoid race conditions on namespaces
 */
class CMStore : public ICMStore
{

    std::filesystem::path m_baseStoragePath;    ///< Base path for all namespaces
    std::filesystem::path m_defaultOutputsPath; ///< Base path for local outputs (contains default/ and space dirs)
    std::unordered_map<NamespaceId, std::shared_ptr<ICMstoreNS>>
        m_namespaces;                  ///< Map of NamespaceId to CMStoreNS instances
    mutable std::shared_mutex m_mutex; ///< Mutex for namespaces map access

    /**
     * @brief Load all existing namespaces from disk into memory
     * @throw std::runtime_error if loading any namespace fails
     */
    void loadAllNamespacesFromDisk();

public:
    /**
     * @brief Create a CMStore instance at the given path
     * @param path the base path for all namespaces, should exist and be a directory
     * @param outputsPath the base path for all outputs, should exist and be a directory
     */
    CMStore(std::string_view path, std::string_view outputsPath);
    ~CMStore();

    /** @copydoc ICMStore::getNSReader */
    std::shared_ptr<ICMStoreNSReader> getNSReader(const NamespaceId& nsId) const override;

    /** @copydoc ICMStore::getNS */
    std::shared_ptr<ICMstoreNS> getNS(const NamespaceId& nsId) override;

    /** @copydoc ICMStore::createNamespace */
    std::shared_ptr<ICMstoreNS> createNamespace(const NamespaceId& nsId) override;

    /** @copydoc ICMStore::deleteNamespace */
    void deleteNamespace(const NamespaceId& nsId) override;

    /** @copydoc ICMStore::renameNamespace */
    void renameNamespace(const NamespaceId& from, const NamespaceId& to) override;

    /** @copydoc ICMStore::getNamespaces */
    std::vector<NamespaceId> getNamespaces() const override;

    /** @copydoc ICMStore::existsNamespace */
    bool existsNamespace(const NamespaceId& nsId) const override;
};

/**
 * @brief Check the local output files a policy build reads, without building them
 *
 * Reads every `.yml`/`.yaml` file of each directory directly under the outputs path (`default` and one per
 * space) and checks what every output needs before its build starts: valid YAML holding an object, a string
 * `name` and a boolean `enabled`. A file that fails here fails the build of every policy that reads its
 * directory, which leaves the space without a route. A directory holding no output file is refused too: a
 * space that reads it has no output, and its events go nowhere.
 *
 * @param outputsPath the base path for local outputs (contains default/ and the space directories)
 * @param reader user and group the engine reads the files as, when they differ from the caller's (the check
 * runs as root, the engine as the service user): a directory or a file their permission bits deny is refused
 * @return the first problem found, naming the file, or std::nullopt when there is none. A path that is not a
 * directory is not judged here.
 */
std::optional<std::string> checkOutputFiles(const std::filesystem::path& outputsPath,
                                            const std::optional<std::pair<uid_t, gid_t>>& reader = std::nullopt);

} // namespace cm::store

#endif // _CMSTORE_CMSTORE
