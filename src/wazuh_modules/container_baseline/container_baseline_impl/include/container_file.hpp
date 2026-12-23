#pragma once

#include "uniqueFD.hpp"

#include <sys/stat.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace wazuh::container_baseline {

inline constexpr std::uint64_t MAX_ACCOUNTS_FILE_BYTES   = 4ull << 20;
inline constexpr std::uint64_t MAX_OS_RELEASE_BYTES      = 64ull << 10;
inline constexpr std::uint64_t MAX_SMALL_FILE_BYTES      = 1ull << 20;   ///< One systemd unit or status.d file.
inline constexpr std::uint64_t MAX_PACKAGE_LIST_BYTES    = 32ull << 20;  ///< dpkg status, apk installed.
inline constexpr std::uint64_t MAX_RPM_DB_BYTES          = 512ull << 20; ///< With its -wal.
inline constexpr std::uint64_t MAX_RPM_HEADER_BYTES      = 32ull << 20;  ///< One package's record.
inline constexpr std::uint64_t MAX_DIRECTORY_FILES_BYTES = 32ull << 20;  ///< All the files read from a directory.
inline constexpr std::size_t   MAX_DIRECTORY_ENTRIES     = 4096;
inline constexpr std::size_t   MAX_TABLE_ROWS            = 100000;
inline constexpr std::uint64_t MAX_USER_GROUPS_BYTES     = 64ull << 20; ///< The group lists of all users.

enum class FileState
{
    Ok,
    Absent,
    Refused, ///< Not a type we read, or over a limit. Decided by the container's content.
    Error,   ///< The agent could not read it, so nothing is known about the content.
};

/// @brief What a scan left out. Scanners only ever set these.
struct ReadProblems
{
    bool failed {false};  ///< The agent could not read a file, so an empty result says nothing.
    bool refused {false}; ///< Data was not used: an unexpected file type, or over a limit.

    void note(FileState state)
    {
        failed  = failed || state == FileState::Error;
        refused = refused || state == FileState::Refused;
    }
};

/// @brief A path inside a container, found but not opened for reading: the
/// descriptor is O_PATH, so no pipe or device handler has run.
struct ContainerPath
{
    FileState       state {FileState::Absent};
    Utils::UniqueFD fd {-1};
    struct stat     st {};
};

/// @brief Find `path` (absolute, as seen inside the container) under `rootfs`
/// ("/proc/<pid>/root"), whatever its type.
///
/// Links are followed inside the container's root. Kernels without openat2(2)
/// follow an absolute link from the agent's root instead.
[[nodiscard]] ContainerPath FindContainerPath(const std::string& rootfs, const std::string& path);

/// @brief Read a regular file of at most `maxBytes`. A file of size 0, as every
/// procfs file reports, yields empty content without being opened.
[[nodiscard]] FileState ReadContainerFile(const std::string& rootfs, const std::string& path,
                                          std::uint64_t maxBytes, std::string& content);

/// @brief Copy a regular file of at most `maxBytes` to `destination`, a host
/// path that must not exist. `copied` is the number of bytes written.
[[nodiscard]] FileState CopyContainerFile(const std::string& rootfs, const std::string& path,
                                          std::uint64_t maxBytes, const std::string& destination,
                                          std::uint64_t& copied);

/// @brief The entry names of a directory, sorted. One with more than
/// MAX_DIRECTORY_ENTRIES is refused.
[[nodiscard]] FileState ListContainerDirectory(const std::string& rootfs, const std::string& path,
                                               std::vector<std::string>& names);

} // namespace wazuh::container_baseline
