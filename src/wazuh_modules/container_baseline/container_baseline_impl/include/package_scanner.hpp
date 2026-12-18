#pragma once

#include "container_context.hpp"

#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

// Missing from the package builders' <fcntl.h>. Kernel ABI since 2.6.39.
#ifndef O_PATH
#define O_PATH 010000000
#endif

namespace PackageDb {
struct Package;
struct BerkeleyDbOptions;
}

namespace wazuh::container_baseline {

/// @brief One installed package read from a container's own package database.
///
/// Mirrors PackageDb::Package (the parser container image scanning uses) minus
/// the fields no column stores, plus container context. `format` is "deb",
/// "rpm" or "apk".
struct PackageBaselineRow : ContainerScoped
{
    std::string name;
    std::string version;
    std::string architecture;
    std::string description;
    int64_t     size{0};
    std::string vendor;
    std::string install_time;
    std::string category;
    std::string source;
    std::string format;
};

/// @brief Largest dpkg or apk database file read, and the status.d entries
/// together; a bigger one is a failed read. The images side (layer_composer.cpp) uses it for every format, rpm included.
inline constexpr std::uintmax_t MAX_PACKAGE_DB_SIZE = 64ull * 1024 * 1024;

/// @brief Largest rpm database file read (rpmdb.sqlite, Packages.db or a
/// Berkeley DB Packages): those of a large Red Hat family image outgrow the
/// bound of the text databases. Only the one location the parser uses is held per container; the images
/// side (layer_composer.cpp) holds every database of every layer, so its bound stays 64 MiB for every format.
inline constexpr std::uintmax_t MAX_RPM_DB_SIZE = 256ull * 1024 * 1024;

/// @brief Most entries read from the dpkg status.d directory. The image content
/// cache fingerprints no more than this many, so a bigger directory is a failed
/// read rather than one the cache cannot see change.
inline constexpr std::size_t MAX_STATUS_D_ENTRIES = 4096;

enum class ScanLogLevel
{
    Debug,
    Warning,
};

/// @brief Where the package scan reports what it could not read. Empty (the
/// default) drops the messages.
using ScanLogSink = std::function<void(ScanLogLevel, const std::string&)>;
void SetScanLogSink(ScanLogSink sink);

/// @brief Send `message` to the ScanLogSink, for the scanners of this module.
void LogScan(ScanLogLevel level, const std::string& message);

/// @brief Tells a package read in progress that the module is shutting down:
/// the Berkeley DB child is killed at once instead of being waited for.
void SetPackageScanStopping(bool stopping);

/// @brief How reading one open file ended.
enum class FileReadStatus
{
    Ok,         ///< The whole content was read.
    NotRegular, ///< The file is a directory, FIFO or other special file; nothing was read.
    TooLarge,   ///< The content is over the cap; nothing usable was read.
    Failed,     ///< A read(2) error; `errno` says which.
};

/// @brief Open `path` inside the container whose root is the directory `root_fd`,
/// never leaving it: an absolute symlink resolves against that root, `..` stops
/// at it, and /proc magic links are refused. Uses openat2(RESOLVE_IN_ROOT |
/// RESOLVE_NO_MAGICLINKS) and, where the kernel has none (ENOSYS) or
/// `walk_only` is set, a component-by-component walk that never follows a
/// symlink it has not resolved itself.
///
/// The descriptor is opened O_CLOEXEC on top of `flags`. Without O_PATH it is also
/// O_NONBLOCK | O_NOCTTY, so opening a FIFO a container swapped in does not block;
/// with O_PATH only O_DIRECTORY and O_NOFOLLOW are kept from `flags` (the kernel
/// takes no others), and nothing is opened for reading.
/// @return The descriptor, or -1 with `errno` set.
[[nodiscard]] int OpenInRoot(int root_fd, const std::string& path, int flags, bool walk_only = false);

/// @brief Open `path` inside the container for reading, only when it is a regular file.
///
/// The path is resolved by OpenInRoot() with O_PATH, its type checked, and only
/// then reopened for reading, so a device node or FIFO the container put there
/// is never opened. Anything that is not a regular file fails with ENOENT, the
/// same as a missing one; a file replaced between the two steps fails with ESTALE.
/// @return The descriptor (O_RDONLY | O_CLOEXEC | O_NONBLOCK), or -1 with `errno` set.
[[nodiscard]] int OpenRegularInRoot(int root_fd, const std::string& path);

/// @brief Largest account, os-release or service unit file read from a container.
inline constexpr std::uintmax_t MAX_ROOTFS_FILE_SIZE = 16ull * 1024 * 1024;

/// @brief The root directory of a container ("/proc/<pid>/root"), held open for
/// the in-root reads below.
class RootDir final
{
    public:
        explicit RootDir(const std::string& rootfs)
            : m_fd{::open(rootfs.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC)} {}
        ~RootDir() { if (m_fd >= 0) ::close(m_fd); }
        RootDir(const RootDir&) = delete;
        RootDir& operator=(const RootDir&) = delete;

        [[nodiscard]] int get() const noexcept { return m_fd; }
        [[nodiscard]] explicit operator bool() const noexcept { return m_fd >= 0; }

    private:
        int m_fd;
};

/// @brief How ReadFileInRoot() ended.
enum class InRootReadStatus
{
    Ok,         ///< The whole content was read.
    Absent,     ///< Nothing is there (or a symlink leads nowhere inside the root).
    NotRegular, ///< It resolves to a directory, device, FIFO or other special file; nothing was opened.
    Failed,     ///< Over the cap, or an error opening or reading it.
};

/// @brief Read the regular file `path` of the container, resolved inside its
/// root (OpenRegularInRoot()), at most `cap` bytes. `content` is empty unless
/// the result is Ok.
[[nodiscard]] InRootReadStatus ReadFileInRoot(int root_fd, const std::string& path, std::uintmax_t cap,
                                              std::string& content);

/// @brief The entry names of the directory `path` of the container, resolved
/// inside its root, without "." and "..".
/// @return False when it is absent, not a directory, cannot be listed, or has
/// more than `max_entries` entries; `names` is then empty.
[[nodiscard]] bool ListDirectoryInRoot(int root_fd, const std::string& path, std::size_t max_entries,
                                       std::vector<std::string>& names);

/// @brief True once the kernel's openat2 is known to be unavailable and OpenInRoot()
/// resolves with its own walk. For tests.
[[nodiscard]] bool Openat2LatchedOff();

/// @brief Read an open file whole, at most `cap` bytes.
///
/// The size is checked on the descriptor and the read itself stops at `cap + 1`
/// bytes, so a file that grows, or one that reports no size, cannot take more.
[[nodiscard]] FileReadStatus ReadRegularFile(int fd, std::uintmax_t cap, std::string& content);

/// @brief The files of a container the shared parser reads.
struct CollectedPackageFiles
{
    /// Keyed by their relative path as PackageDb::Files expects.
    std::map<std::string, std::string> files;

    /// False when a database that is there could not be read in full (it is
    /// over the cap, unreadable, a read failed, or the root could not be
    /// opened), so the files are not all there is.
    bool complete{true};

    /// With `complete` false: the failure is the machine's (the root is gone, a
    /// read error, a refused open) and says nothing about the image, so reading
    /// again can succeed. False for what the image itself is: a file over the
    /// cap, a symlink loop, a directory with too many entries, a write-ahead log with data.
    bool retry{false};
};

/// @brief Collect the files of `rootfs` (a "/proc/<pid>/root"-style directory)
/// the shared parser reads.
///
/// Resolved inside the container's root, regular files only, each at most
/// MAX_PACKAGE_DB_SIZE (MAX_RPM_DB_SIZE for rpm). Of the locations of one format only the first present is
/// read, in the parser's own order; when that one cannot be read the format is
/// reported incomplete and no older location stands in for it. The dpkg status.d
/// entries are read as a group, and dropped as a group on any failure, or when
/// dpkg's own status could not be read. An rpm sqlite database whose write-ahead
/// log holds data is reported incomplete, and not retried: the log is the image's own state, and its
/// size and time are part of what the image-content cache fingerprints.
[[nodiscard]] CollectedPackageFiles CollectPackageDbFiles(const std::string& rootfs);

/// @brief The row for a package the shared parser read.
[[nodiscard]] PackageBaselineRow ToBaselineRow(PackageDb::Package&& package);

/// @brief The packages of a container, and whether that is all of them.
struct PackageScanResult
{
    std::vector<PackageBaselineRow> rows;

    /// False when something that exists could not be read: a database failed or
    /// was cut short (a deadline, a stop, a process that could not start), was
    /// over the cap, or the root could not be opened. An empty `rows` is then
    /// not "no packages": the caller must not read the absence of rows as
    /// deletions.
    bool complete{true};

    /// With `complete` false: the failure is the machine's and not a property
    /// of the image (a stop, a process that could not start, a missing account,
    /// a refused open or a read error, the root gone), so the result must not be
    /// cached: the next scan may succeed. False for a damaged or oversize
    /// database or a write-ahead log with data, which every scan of the same files would meet again.
    bool retry{false};

    /// With `complete` false: a database read ran past its deadline. Retry
    /// bounded, not unbounded: the same file hangs the reader every time, and
    /// the caller gives up on it after a few consecutive ones.
    bool timed_out{false};
};

/// @brief Read every installed package of `rootfs` through PackageDb::read():
/// dpkg (status and status.d), apk, and rpm in sqlite, ndb or Berkeley DB.
/// Errors per database are logged through the ScanLogSink and cost only that
/// database's packages.
/// @param berkeley_db Options of the Berkeley DB read, for tests; its `stop` is
/// always replaced by the module's stop flag.
[[nodiscard]] PackageScanResult ScanRootfsPackages(const std::string& rootfs,
                                                   const PackageDb::BerkeleyDbOptions* berkeley_db = nullptr);

/// @brief ScanRootfsPackages() on the container addressed by a live `pid`,
/// through /proc/<pid>/root.
[[nodiscard]] PackageScanResult ScanContainerPackages(pid_t pid);

} // namespace wazuh::container_baseline
