#include "package_scanner.hpp"

// The one parser of package databases, shared with container image scanning.
// It works on file contents, so this file only decides which files of the
// container are handed over, reads them without leaving the container's root,
// and maps the packages it returns.
#include "packageDbParser.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <deque>
#include <mutex>
#include <set>
#include <string_view>
#include <utility>
#include <vector>

namespace wazuh::container_baseline {

namespace {

std::atomic<bool> g_stopping{false};

std::mutex   g_logMutex;
ScanLogSink  g_logSink;

void Log(ScanLogLevel level, const std::string& message)
{
    ScanLogSink sink;
    {
        std::lock_guard<std::mutex> lock{g_logMutex};
        sink = g_logSink;
    }
    if (sink) sink(level, message);
}

class Fd final
{
    public:
        explicit Fd(int fd = -1) : m_fd{fd} {}
        ~Fd() { reset(); }
        Fd(const Fd&) = delete;
        Fd& operator=(const Fd&) = delete;
        Fd(Fd&& other) noexcept : m_fd{other.m_fd} { other.m_fd = -1; }

        Fd& operator=(Fd&& other) noexcept
        {
            if (this != &other) reset(std::exchange(other.m_fd, -1));
            return *this;
        }

        [[nodiscard]] int get() const noexcept { return m_fd; }
        [[nodiscard]] explicit operator bool() const noexcept { return m_fd >= 0; }

        [[nodiscard]] int release() noexcept { return std::exchange(m_fd, -1); }

        void reset(int fd = -1) noexcept
        {
            if (m_fd >= 0) ::close(m_fd);
            m_fd = fd;
        }

    private:
        int m_fd;
};

// Declared here rather than taken from <linux/openat2.h>, which the package
// builders' older system headers do not have. Stable kernel ABI since 5.6.
struct OpenHow
{
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

constexpr uint64_t kResolveNoMagicLinks = 0x02;
constexpr uint64_t kResolveInRoot       = 0x10;
constexpr long     kSysOpenat2          = 437;
constexpr int      kMaxSymlinks         = 40;
constexpr int      kOpenat2Retries      = 3;

std::atomic<bool> g_noOpenat2{false};

[[nodiscard]] int OpenWithOpenat2(int root_fd, const std::string& path, int flags)
{
    OpenHow how{};
    how.flags   = static_cast<uint64_t>(flags);
    how.resolve = kResolveInRoot | kResolveNoMagicLinks;

    int fd = -1;
    // EAGAIN: a concurrent rename or mount made the kernel unable to vouch for the resolution.
    for (int attempt = 0; attempt < kOpenat2Retries; ++attempt) {
        fd = static_cast<int>(::syscall(kSysOpenat2, root_fd, path.c_str(), &how, sizeof(how)));
        if (fd >= 0 || errno != EAGAIN) break;
    }
    return fd;
}

/// True when openat2 is refused for the root itself, so it is refused for everything. Leaves `errno` alone.
[[nodiscard]] bool Openat2IsRefused(int root_fd)
{
    const int saved = errno;
    const int fd    = OpenWithOpenat2(root_fd, ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    const bool refused = fd < 0 && errno == EPERM;
    if (fd >= 0) ::close(fd);
    errno = saved;
    return refused;
}

[[nodiscard]] std::deque<std::string> SplitPath(const std::string& path)
{
    std::deque<std::string> parts;
    size_t begin = 0;

    while (begin <= path.size()) {
        auto end = path.find('/', begin);
        if (end == std::string::npos) end = path.size();
        if (end > begin && path.compare(begin, end - begin, ".") != 0) parts.emplace_back(path.substr(begin, end - begin));
        begin = end + 1;
    }
    return parts;
}

/// Resolves `path` one component at a time from the container's root. No
/// component is opened without O_NOFOLLOW: a symlink is read and its target
/// spliced into what is left to resolve, so an absolute one restarts at the
/// root and ".." never goes above it, whatever the container swaps meanwhile.
[[nodiscard]] int WalkOpen(int root_fd, const std::string& path, int flags)
{
    std::vector<Fd> dirs;
    dirs.emplace_back(::fcntl(root_fd, F_DUPFD_CLOEXEC, 0));
    if (!dirs.back()) return -1;

    auto pending = SplitPath(path);
    int links = 0;

    const auto fail = [](int error) {
        errno = error;
        return -1;
    };

    while (!pending.empty()) {
        const auto name = pending.front();
        pending.pop_front();

        if (name == "..") {
            if (dirs.size() > 1) dirs.pop_back();
            continue;
        }

        struct stat st {};
        if (::fstatat(dirs.back().get(), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) return -1;

        if (S_ISLNK(st.st_mode)) {
            if (++links > kMaxSymlinks) return fail(ELOOP);

            char target[4096];
            const auto length = ::readlinkat(dirs.back().get(), name.c_str(), target, sizeof(target));
            if (length < 0) return -1;
            if (static_cast<size_t>(length) >= sizeof(target)) return fail(ENAMETOOLONG);

            const std::string link{target, static_cast<size_t>(length)};
            if (!link.empty() && link.front() == '/') dirs.resize(1);

            const auto parts = SplitPath(link);
            pending.insert(pending.begin(), parts.begin(), parts.end());
            continue;
        }

        if (pending.empty()) return ::openat(dirs.back().get(), name.c_str(), flags | O_NOFOLLOW);

        if (!S_ISDIR(st.st_mode)) return fail(ENOTDIR);

        Fd next{::openat(dirs.back().get(), name.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
        if (!next) return -1;
        dirs.push_back(std::move(next));
    }

    // The path names the root itself, or a directory a symlink led back to.
    return ::openat(dirs.back().get(), ".", flags);
}

[[nodiscard]] bool IsAbsent(int error)
{
    return error == ENOENT || error == ENOTDIR;
}

enum class Outcome
{
    Absent,  ///< Not there, or not a regular file.
    Read,    ///< Read in full.
    Failed,  ///< There, and not read in full for a reason of the machine; already logged.
    Damaged, ///< There, and not readable by any attempt (over the cap, a symlink loop, a write-ahead log with data); already logged.
};

/// Opening a path that loops or is too long fails the same way every time.
[[nodiscard]] bool IsPermanentOpenError(int error)
{
    return error == ELOOP || error == ENAMETOOLONG;
}

[[nodiscard]] Outcome ReadDatabase(int root_fd, const std::string& relative_path, const std::string& name, std::uintmax_t cap, std::string& content)
{
    Fd fd{OpenRegularInRoot(root_fd, relative_path)};
    if (!fd) {
        // Not a regular file is absent too: nothing was opened for reading.
        if (IsAbsent(errno)) return Outcome::Absent;
        const int error = errno;
        Log(ScanLogLevel::Warning, "Package database '" + name + "' could not be opened: " + std::strerror(error));
        return IsPermanentOpenError(error) ? Outcome::Damaged : Outcome::Failed;
    }

    switch (ReadRegularFile(fd.get(), cap, content)) {
        case FileReadStatus::Ok:
            return Outcome::Read;
        case FileReadStatus::NotRegular:
            return Outcome::Absent;
        case FileReadStatus::TooLarge:
            Log(ScanLogLevel::Warning, "Package database '" + name + "' is larger than the supported size, skipping it.");
            return Outcome::Damaged;
        case FileReadStatus::Failed:
            Log(ScanLogLevel::Warning, "Package database '" + name + "' could not be read: " + std::strerror(errno));
            return Outcome::Failed;
    }
    return Outcome::Failed;
}

/// An rpm sqlite database with a write-ahead log that holds frames is ahead of what the shared parser
/// reads (the database as of its last checkpoint), so its packages may be out of date. The log is looked
/// at, never read: `Read` when it is empty or absent, `Damaged` when it has data (the state of the image,
/// kept until the log changes, which its fingerprint covers), `Failed` when it cannot be told.
[[nodiscard]] Outcome CheckSqliteWal(int root_fd, const std::string& database_path, const std::string& name)
{
    constexpr std::string_view kSqlite{"rpmdb.sqlite"};
    if (database_path.size() < kSqlite.size() ||
        database_path.compare(database_path.size() - kSqlite.size(), kSqlite.size(), kSqlite) != 0) {
        return Outcome::Read;
    }

    Fd fd{OpenRegularInRoot(root_fd, database_path + "-wal")};
    if (!fd) {
        if (IsAbsent(errno)) return Outcome::Read;
        Log(ScanLogLevel::Warning, "Package database '" + name + "-wal' could not be opened: " + std::strerror(errno));
        return Outcome::Failed;
    }

    struct stat st {};
    if (::fstat(fd.get(), &st) != 0) return Outcome::Failed;
    if (st.st_size == 0) return Outcome::Read;

    Log(ScanLogLevel::Warning, "Package database '" + name + "' has changes in its write-ahead log that are not read yet, "
                               "its packages are reported as incomplete and none are reported as removed.");
    return Outcome::Damaged;
}

/// The status.d entries as a group. `Read` when they were all read (or there
/// are none), in which case they are added to `files`; otherwise the group is
/// dropped and `files` is left alone.
[[nodiscard]] Outcome CollectStatusD(int root_fd, const std::string& rootfs, PackageDb::Files& files)
{
    const std::string directory{PackageDb::DPKG_STATUS_D_DIRECTORY};
    const auto name = rootfs + "/" + directory;

    Fd pathFd{OpenInRoot(root_fd, directory, O_PATH | O_DIRECTORY)};
    if (!pathFd) {
        const int error = errno;
        if (IsAbsent(error)) return Outcome::Read;
        Log(ScanLogLevel::Warning, "Package database '" + name + "' could not be opened: " + std::strerror(error));
        return IsPermanentOpenError(error) ? Outcome::Damaged : Outcome::Failed;
    }

    Fd dirFd{::openat(pathFd.get(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    if (!dirFd) {
        Log(ScanLogLevel::Warning, "Package database '" + name + "' could not be listed: " + std::strerror(errno));
        return Outcome::Failed;
    }

    std::vector<std::string> names;
    int listError = 0;
    {
        DIR* dir = ::fdopendir(dirFd.get());
        if (dir == nullptr) {
            Log(ScanLogLevel::Warning, "Package database '" + name + "' could not be listed: " + std::strerror(errno));
            return Outcome::Failed;
        }
        static_cast<void>(dirFd.release()); // owned by `dir` now.

        for (;;) {
            errno = 0;
            const dirent* entry = ::readdir(dir);
            if (entry == nullptr) {
                listError = errno;
                break;
            }
            const std::string entryName = entry->d_name;
            if (entryName == "." || entryName == "..") continue;
            names.push_back(entryName);
            if (names.size() > MAX_STATUS_D_ENTRIES) break;
        }
        ::closedir(dir);
    }

    // A listing cut short by an error would pass for a directory with fewer packages.
    if (listError != 0) {
        Log(ScanLogLevel::Warning, "Package database '" + name + "' could not be listed: " + std::strerror(listError));
        return Outcome::Failed;
    }

    if (names.size() > MAX_STATUS_D_ENTRIES) {
        Log(ScanLogLevel::Warning, "Package database '" + name + "' has more entries than the supported number, skipping it.");
        return Outcome::Damaged;
    }

    PackageDb::Files entries;
    std::uintmax_t   bytes = 0;

    for (const auto& entryName : names) {
        const auto key = directory + "/" + entryName;
        if (!PackageDb::isStatusDEntry(key)) continue;

        std::string content;
        const auto outcome = ReadDatabase(root_fd, key, rootfs + "/" + key, MAX_PACKAGE_DB_SIZE, content);
        if (outcome == Outcome::Failed || outcome == Outcome::Damaged) return outcome;
        if (outcome == Outcome::Absent) continue;

        bytes += content.size();
        if (bytes > MAX_PACKAGE_DB_SIZE) {
            Log(ScanLogLevel::Warning, "Package database '" + name + "' is larger than the supported size, skipping it.");
            return Outcome::Damaged;
        }
        entries[key] = std::move(content);
    }

    files.merge(entries);
    return Outcome::Read;
}

} // namespace

int OpenInRoot(int root_fd, const std::string& path, int flags, bool walk_only)
{
    // O_PATH takes no other flags than these; the kernel refuses the rest.
    if ((flags & O_PATH) != 0) flags &= O_PATH | O_DIRECTORY | O_NOFOLLOW;
    else flags |= O_NONBLOCK | O_NOCTTY;
    flags |= O_CLOEXEC;

    if (!walk_only && !g_noOpenat2.load()) {
        const int fd = OpenWithOpenat2(root_fd, path, flags);
        if (fd >= 0) return fd;

        // No openat2 here: an old kernel (ENOSYS), or a seccomp filter that refuses it (EPERM, which the
        // RESOLVE_* flags never produce). The walk resolves the same way, so it stands in for good. An
        // EPERM that a probe of the root itself does not repeat belongs to this path (a security module),
        // and only this path takes the walk.
        if (errno == ENOSYS || (errno == EPERM && Openat2IsRefused(root_fd))) {
            g_noOpenat2.store(true);
        } else if (errno != EAGAIN && errno != EPERM) {
            return -1;
        }
        // EAGAIN after the retries: the kernel could not vouch for this resolution, the walk can.
    }
    return WalkOpen(root_fd, path, flags);
}

namespace {

/// OpenRegularInRoot(), also saying when the path resolved to something that is not a regular file.
[[nodiscard]] int OpenRegular(int root_fd, const std::string& path, bool* not_regular)
{
    // Nothing is opened for reading before its type is known: opening a device node or a FIFO a
    // container planted has effects of its own, whatever is read afterwards.
    Fd pathFd{OpenInRoot(root_fd, path, O_PATH)};
    if (!pathFd) return -1;

    struct stat resolved {};
    if (::fstat(pathFd.get(), &resolved) != 0) return -1;
    if (!S_ISREG(resolved.st_mode)) {
        if (not_regular != nullptr) *not_regular = true;
        errno = ENOENT;
        return -1;
    }

    // The descriptor of an O_PATH open cannot be read; reopening it names the same inode.
    const auto magicLink = "/proc/self/fd/" + std::to_string(pathFd.get());
    Fd fd{::open(magicLink.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK)};
    if (!fd) return -1;

    struct stat opened {};
    if (::fstat(fd.get(), &opened) != 0) return -1;
    if (opened.st_dev != resolved.st_dev || opened.st_ino != resolved.st_ino || !S_ISREG(opened.st_mode)) {
        errno = ESTALE;
        return -1;
    }
    return fd.release();
}

} // namespace

int OpenRegularInRoot(int root_fd, const std::string& path)
{
    return OpenRegular(root_fd, path, nullptr);
}

bool Openat2LatchedOff()
{
    return g_noOpenat2.load();
}

FileReadStatus ReadRegularFile(int fd, std::uintmax_t cap, std::string& content)
{
    content.clear();

    struct stat st {};
    if (::fstat(fd, &st) != 0) return FileReadStatus::Failed;
    if (!S_ISREG(st.st_mode)) return FileReadStatus::NotRegular;
    if (st.st_size > 0 && static_cast<std::uintmax_t>(st.st_size) > cap) return FileReadStatus::TooLarge;
    if (st.st_size > 0) content.reserve(static_cast<size_t>(st.st_size));

    char buffer[64 * 1024];
    for (;;) {
        const auto count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) continue;
            return FileReadStatus::Failed;
        }
        if (count == 0) return FileReadStatus::Ok;

        content.append(buffer, static_cast<size_t>(count));
        if (content.size() > cap) {
            content.clear();
            return FileReadStatus::TooLarge;
        }
    }
}

InRootReadStatus ReadFileInRoot(int root_fd, const std::string& path, std::uintmax_t cap, std::string& content)
{
    content.clear();

    bool notRegular = false;
    Fd fd{OpenRegular(root_fd, path, &notRegular)};
    if (!fd) {
        if (notRegular) return InRootReadStatus::NotRegular;
        return IsAbsent(errno) ? InRootReadStatus::Absent : InRootReadStatus::Failed;
    }

    switch (ReadRegularFile(fd.get(), cap, content)) {
        case FileReadStatus::Ok:
            return InRootReadStatus::Ok;
        case FileReadStatus::NotRegular:
            content.clear();
            return InRootReadStatus::NotRegular;
        case FileReadStatus::TooLarge:
        case FileReadStatus::Failed:
            break;
    }
    content.clear();
    return InRootReadStatus::Failed;
}

bool ListDirectoryInRoot(int root_fd, const std::string& path, std::size_t max_entries, std::vector<std::string>& names)
{
    names.clear();

    Fd pathFd{OpenInRoot(root_fd, path, O_PATH | O_DIRECTORY)};
    if (!pathFd) return false;

    Fd dirFd{::openat(pathFd.get(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    if (!dirFd) return false;

    DIR* dir = ::fdopendir(dirFd.get());
    if (dir == nullptr) return false;
    static_cast<void>(dirFd.release()); // owned by `dir` now.

    bool complete = true;
    for (;;) {
        errno = 0;
        const dirent* entry = ::readdir(dir);
        if (entry == nullptr) {
            complete = errno == 0;
            break;
        }

        const std::string name = entry->d_name;
        if (name == "." || name == "..") continue;
        if (names.size() == max_entries) {
            complete = false;
            break;
        }
        names.push_back(name);
    }
    ::closedir(dir);

    if (!complete) names.clear();
    return complete;
}

void LogScan(ScanLogLevel level, const std::string& message)
{
    Log(level, message);
}

void SetScanLogSink(ScanLogSink sink)
{
    std::lock_guard<std::mutex> lock{g_logMutex};
    g_logSink = std::move(sink);
}

void SetPackageScanStopping(bool stopping)
{
    g_stopping.store(stopping);
}

CollectedPackageFiles CollectPackageDbFiles(const std::string& rootfs)
{
    CollectedPackageFiles collected;

    Fd rootFd{::open(rootfs.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC)};
    if (!rootFd) {
        // A container that exited meanwhile (or one whose root this process may not enter) is an ordinary
        // reason, and logging it for every container of every pass is not worth a warning.
        const int error = errno;
        static std::atomic<bool> accessWarned{false};
        // Systematic lack of access to /proc/<pid>/root must stay visible, once per process.
        const bool ordinary = error == ENOENT || error == ESRCH || (error == EACCES && accessWarned.exchange(true));
        Log(ordinary ? ScanLogLevel::Debug : ScanLogLevel::Warning,
            "The root '" + rootfs + "' could not be opened: " + std::strerror(error));
        collected.complete = false;
        collected.retry    = true;
        return collected;
    }

    std::set<std::string> formatsSettled;
    bool dpkgStatusUnread = false;

    for (const auto& location : PackageDb::databaseLocations()) {
        if (formatsSettled.count(location.format) > 0) continue; // the parser would skip it.

        std::string content;
        const auto outcome = ReadDatabase(rootFd.get(), location.path, rootfs + "/" + location.path,
                                     std::strcmp(location.format, PackageDb::FORMAT_RPM) == 0 ? MAX_RPM_DB_SIZE : MAX_PACKAGE_DB_SIZE, content);
        if (outcome == Outcome::Absent) continue;

        // A preferred location that cannot be read is not replaced by an older one of the same format.
        formatsSettled.insert(location.format);

        if (outcome == Outcome::Failed || outcome == Outcome::Damaged) {
            collected.complete = false;
            if (outcome == Outcome::Failed) collected.retry = true;
            if (std::strcmp(location.format, PackageDb::FORMAT_DPKG) == 0) dpkgStatusUnread = true;
            continue;
        }
        collected.files[location.path] = std::move(content);

        const auto wal = CheckSqliteWal(rootFd.get(), location.path, rootfs + "/" + location.path);
        if (wal == Outcome::Failed || wal == Outcome::Damaged) {
            collected.complete = false;
            if (wal == Outcome::Failed) collected.retry = true;
        }
    }

    // status.d added to a status that could not be read would report the old versions of its packages.
    if (dpkgStatusUnread) return collected;

    const auto statusD = CollectStatusD(rootFd.get(), rootfs, collected.files);
    if (statusD == Outcome::Failed || statusD == Outcome::Damaged) {
        collected.complete = false;
        if (statusD == Outcome::Failed) collected.retry = true;
    }

    return collected;
}

PackageBaselineRow ToBaselineRow(PackageDb::Package&& package)
{
    PackageBaselineRow row;
    row.name         = std::move(package.name);
    row.version      = std::move(package.version);
    row.architecture = std::move(package.architecture);
    row.description  = std::move(package.description);
    row.size         = package.size;
    row.vendor       = std::move(package.vendor);
    row.install_time = std::move(package.installed);
    row.category     = std::move(package.category);
    row.source       = std::move(package.source);
    row.format       = std::move(package.type);
    return row;
}

PackageScanResult ScanRootfsPackages(const std::string& rootfs, const PackageDb::BerkeleyDbOptions* berkeley_db)
{
    PackageScanResult result;

    PackageDb::BerkeleyDbOptions options;
    if (berkeley_db != nullptr) options = *berkeley_db;
    options.stop = [] { return g_stopping.load(); };

    PackageDb::Result read;
    try {
        auto collected = CollectPackageDbFiles(rootfs);
        result.complete = collected.complete;
        result.retry    = collected.retry;
        read = PackageDb::read(collected.files, options);
    } catch (const std::exception& e) {
        // The parser reports instead of throwing; this is the machine (memory), and the rest of the baseline goes on.
        Log(ScanLogLevel::Warning, "Package databases of '" + rootfs + "' could not be read: " + e.what());
        result.complete = false;
        result.retry    = true;
        return result;
    }

    // A read cut short by a shutdown is not a finding about the database.
    const bool stopping = g_stopping.load();

    for (const auto& database : read.databases) {
        const auto name = "Package database '" + database.path + "' of '" + rootfs + "'";

        if (!database.error.empty()) {
            result.complete = false;
            if (database.timedOut) result.timed_out = true;
            else if (database.transient) result.retry = true;
            if (!stopping) Log(ScanLogLevel::Warning, name + " could not be read: " + database.error);
        }
        if (!database.warning.empty()) {
            Log(ScanLogLevel::Warning, name + ": " + database.warning);
        }
    }

    if (stopping) {
        result.complete = false;
        result.retry    = true;
    }

    result.rows.reserve(read.packages.size());
    for (auto& package : read.packages) result.rows.push_back(ToBaselineRow(std::move(package)));
    return result;
}

PackageScanResult ScanContainerPackages(pid_t pid)
{
    return ScanRootfsPackages("/proc/" + std::to_string(pid) + "/root");
}

} // namespace wazuh::container_baseline
