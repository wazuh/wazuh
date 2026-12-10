// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _CMSTORE_CMSTORE
#define _CMSTORE_CMSTORE

#include <filesystem>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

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
 * @brief Read the local output files of one directory: the only code that reads them
 *
 * Takes every `.yml`/`.yaml` regular file of the directory and applies the rules of every other output
 * (detail::adaptOutput: a string `output/<name>/<version>` name, a boolean `enabled`), with `name` required and
 * unique in the directory. An empty file, a document that is not an object and a top-level key an output does
 * not have (the builder would take it for a stage) are refused. The documents are returned with `name`,
 * `parents` and `check` first, where the builder expects them, and every other key as written.
 *
 * @param dir directory holding the output files
 * @return the outputs of the directory, empty when it holds no output file
 * @throw std::runtime_error naming the file that cannot be opened, parsed or accepted
 * @throw std::filesystem::filesystem_error when the directory cannot be read
 */
std::vector<json::Json> readLocalOutputs(const std::filesystem::path& dir);

/**
 * @brief Check the local output files as the engine will read them, without building them
 *
 * Runs readLocalOutputs() on every directory directly under the outputs path, with the caller's own access, so
 * it must run as the user the engine runs as. Refused: a path that is not an absolute path to a directory (the
 * store refuses it at start), a missing `default` directory (every space with no directory of its own reads
 * it), a file the reader refuses, and a directory holding no output file, whether a space reads it or not.
 *
 * @param outputsPath the base path for local outputs (contains default/ and the space directories)
 * @return the first problem found, naming the file or directory, or std::nullopt when there is none
 */
std::optional<std::string> checkOutputFiles(const std::filesystem::path& outputsPath);

} // namespace cm::store

#endif // _CMSTORE_CMSTORE
