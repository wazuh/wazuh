#include "image_content_cache.hpp"

#include "image_source_files.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <string>
#include <vector>

namespace wazuh::container_baseline {

namespace {

// Bounds a source directory that is not what it claims to be; a distroless
// status.d holds tens of files. The one bound: the package scan fails a
// status.d with more entries than this, so it never holds one the fingerprint
// does not cover.
constexpr std::size_t kMaxDirectoryEntries = MAX_STATUS_D_ENTRIES;

// Nanoseconds: an in-place write keeps size and inode, and a trigger re-scans
// in the same second as the write.
void AppendSizeAndMtime(std::string& out, const struct stat& st)
{
    out += std::to_string(static_cast<uint64_t>(st.st_size));
    out += ':';
    out += std::to_string(static_cast<int64_t>(st.st_mtim.tv_sec));
    out += '.';
    out += std::to_string(static_cast<int64_t>(st.st_mtim.tv_nsec));
}

// A descriptor closed when it goes out of scope.
class OwnedFd
{
    public:
        explicit OwnedFd(int fd = -1) : m_fd(fd) {}
        ~OwnedFd()
        {
            if (m_fd >= 0)
            {
                ::close(m_fd);
            }
        }
        OwnedFd(const OwnedFd&) = delete;
        OwnedFd& operator=(const OwnedFd&) = delete;

        [[nodiscard]] int get() const noexcept { return m_fd; }
        [[nodiscard]] explicit operator bool() const noexcept { return m_fd >= 0; }

    private:
        int m_fd;
};

// Resolved inside the container's root, as the readers do: an absolute symlink
// there names the container's file, not the host's. Following links, like the
// readers; nothing is opened for reading.
OwnedFd OpenSource(int rootFd, const std::string& path)
{
    return OwnedFd(OpenInRoot(rootFd, path, O_PATH));
}

void AppendStat(std::string& out, int rootFd, const std::string& path)
{
    struct stat st {};
    const auto fd = OpenSource(rootFd, path);

    if (!fd || ::fstat(fd.get(), &st) != 0)
    {
        out += "-;"; // absent, and distinct from any present state
        return;
    }

    AppendSizeAndMtime(out, st);
    out += ':';
    out += std::to_string(static_cast<uint64_t>(st.st_ino));
    out += ';';
}

// The directory itself, then every entry in name order, so a rewritten file
// is a change even when the directory is not.
void AppendDirectory(std::string& out, int rootFd, const std::string& path)
{
    AppendStat(out, rootFd, path);

    const auto pathFd = OpenSource(rootFd, path);
    struct stat st {};

    if (!pathFd || ::fstat(pathFd.get(), &st) != 0 || !S_ISDIR(st.st_mode))
    {
        return;
    }

    const int listFd = ::openat(pathFd.get(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR* dir = listFd >= 0 ? ::fdopendir(listFd) : nullptr;

    if (dir == nullptr)
    {
        if (listFd >= 0)
        {
            ::close(listFd);
        }
        return;
    }

    std::vector<std::string> names;

    while (const dirent* entry = ::readdir(dir))
    {
        const std::string name = entry->d_name;

        if (name == "." || name == "..")
        {
            continue;
        }
        if (names.size() == kMaxDirectoryEntries)
        {
            break;
        }
        names.push_back(name);
    }
    ::closedir(dir);

    std::sort(names.begin(), names.end());

    for (const auto& name : names)
    {
        out += name;
        out += '=';
        AppendStat(out, rootFd, path + "/" + name);
    }
}

// An empty WAL holds nothing the database lacks, and readers create it, or
// copy it up, separately in each container. So missing and empty read the
// same, and a non-empty one contributes no inode: replicas of one image must
// keep agreeing on their fingerprint.
void AppendWal(std::string& out, int rootFd, const std::string& path)
{
    struct stat st {};
    const auto fd = OpenSource(rootFd, path);

    if (!fd || ::fstat(fd.get(), &st) != 0 || st.st_size == 0)
    {
        out += "-;";
        return;
    }

    AppendSizeAndMtime(out, st);
    out += ';';
}

} // namespace

std::string FingerprintImageSourcesAt(const std::string& rootfs, unsigned sourceClasses)
{
    std::size_t count = 0;
    const ImageSourceFile* files = ImageSourceFiles(count);

    std::string fingerprint;
    fingerprint.reserve(count * 48);

    // A root that cannot be opened (the container is gone) reads as every source absent.
    const OwnedFd rootFd(::open(rootfs.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));

    for (std::size_t i = 0; i < count; ++i)
    {
        if ((files[i].classes & sourceClasses) == 0)
        {
            continue;
        }

        switch (files[i].kind)
        {
            case ImageSourceKind::Directory:
                AppendDirectory(fingerprint, rootFd.get(), files[i].path);
                break;

            case ImageSourceKind::Wal:
                AppendWal(fingerprint, rootFd.get(), files[i].path);
                break;

            case ImageSourceKind::File:
            default:
                AppendStat(fingerprint, rootFd.get(), files[i].path);
                break;
        }
    }

    return fingerprint;
}

std::string FingerprintImageSources(pid_t pid, unsigned sourceClasses)
{
    return FingerprintImageSourcesAt("/proc/" + std::to_string(pid) + "/root", sourceClasses);
}

std::shared_ptr<const ImageContentCache::Entry> ImageContentCache::find(const std::string& key,
                                                                        const std::string& fingerprint) const
{
    if (key.empty())
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        ++m_misses;
        return nullptr;
    }

    std::lock_guard<std::mutex> lock(m_mutex);

    const auto it = m_byKey.find(key);

    if (it == m_byKey.end() || !it->second.entry || it->second.entry->fingerprint != fingerprint)
    {
        ++m_misses;
        return nullptr;
    }

    // A hit is a use: it is what keeps a running image resident while images
    // that have been replaced age out.
    it->second.used = ++m_clock;
    ++m_hits;
    return it->second.entry;
}

std::shared_ptr<const ImageContentCache::Entry> ImageContentCache::store(const std::string& key, Entry entry)
{
    auto stored = std::make_shared<const Entry>(std::move(entry));

    if (key.empty())
    {
        return stored;
    }

    std::lock_guard<std::mutex> lock(m_mutex);

    auto& slot = m_byKey[key];
    slot.entry = stored;
    slot.used = ++m_clock;

    evictIfNeededLocked();
    return stored;
}

void ImageContentCache::beginPass(bool fullWalk)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (fullWalk) ++m_pass;
    m_passMemo.clear();
}

std::uint64_t ImageContentCache::pass() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_pass;
}

std::shared_ptr<const ImageContentCache::Entry> ImageContentCache::findInPass(const std::string& key,
                                                                              const std::string& fingerprint) const
{
    if (key.empty())
    {
        return nullptr;
    }

    std::lock_guard<std::mutex> lock(m_mutex);

    const auto it = m_passMemo.find(key);
    return (it != m_passMemo.end() && it->second->fingerprint == fingerprint) ? it->second : nullptr;
}

void ImageContentCache::rememberInPass(const std::string& key, std::shared_ptr<const Entry> entry)
{
    if (key.empty() || !entry)
    {
        return;
    }

    std::lock_guard<std::mutex> lock(m_mutex);

    if (m_passMemo.size() >= MAX_ENTRIES)
    {
        m_passMemo.clear();
    }
    m_passMemo[key] = std::move(entry);
}

bool ImageContentCache::noteTimedOutRead(const std::string& key, bool retainable)
{
    if (key.empty())
    {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);

    // Bounded like the entries: a run of timeouts of an image that left is not worth keeping.
    if (m_timedOut.size() > MAX_ENTRIES && m_timedOut.find(key) == m_timedOut.end())
    {
        m_timedOut.clear();
    }

    auto& run = m_timedOut[key];

    // The replicas of one image share a key and hang the same way in the same pass: that is one timeout.
    if (run.count > 0 && run.lastPass == m_pass)
    {
        return false;
    }

    run.lastPass = m_pass;

    if (++run.count < MAX_TIMED_OUT_READS || !retainable)
    {
        return false;
    }

    m_timedOut.erase(key);
    return true;
}

void ImageContentCache::forgetTimedOutReads(const std::string& key)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_timedOut.erase(key);
}

void ImageContentCache::evictIfNeededLocked()
{
    // One at a time: store() is the only growth path, so the map can exceed the
    // bound by at most one entry per call and a loop would never run twice.
    if (m_byKey.size() <= MAX_ENTRIES)
    {
        return;
    }

    auto oldest = m_byKey.begin();

    for (auto it = m_byKey.begin(); it != m_byKey.end(); ++it)
    {
        if (it->second.used < oldest->second.used)
        {
            oldest = it;
        }
    }

    // Erasing drops this map's reference only. A scan still iterating those
    // rows holds its own and finishes against a consistent snapshot.
    m_byKey.erase(oldest);
}

std::size_t ImageContentCache::hits() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_hits;
}

std::size_t ImageContentCache::misses() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_misses;
}

std::size_t ImageContentCache::size() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_byKey.size();
}

ImageContentCache& SharedImageContentCache()
{
    // Function-local static: constructed on first use, which keeps it out of
    // static-initialisation order entirely, and never destroyed, which is what
    // a cache consulted from a scan thread during shutdown needs.
    static ImageContentCache instance;
    return instance;
}

std::shared_ptr<const ImageContentCache::Entry>
FindOrScanImagePart(ImageContentCache& cache, const std::string& image_digest, ImagePart part,
                    const std::string& rootfs, const std::function<void(ImageContentCache::Entry&)>& scan,
                    const std::string& container_id)
{
    unsigned sourceClasses = IMAGE_SOURCE_OS;
    char tag = 'o';

    if (part == ImagePart::accounts)
    {
        sourceClasses = IMAGE_SOURCE_USERS;
        tag = 'a';
    }
    else if (part == ImagePart::packages)
    {
        sourceClasses = IMAGE_SOURCE_PACKAGES;
        tag = 'p';
    }

    // An empty digest is never cached, apart from the timeouts of a container: those are counted, and cached,
    // under the container's id.
    const std::string key = image_digest.empty() ? std::string {} : image_digest + '#' + tag;
    const bool digestless = key.empty();
    const std::string cacheKey = digestless && !container_id.empty() ? "cid:" + container_id + '#' + tag : key;
    const auto fingerprint = FingerprintImageSourcesAt(rootfs, sourceClasses);

    if (auto cached = cache.find(cacheKey, fingerprint))
    {
        return cached;
    }

    if (auto sameTimeout = cache.findInPass(cacheKey, fingerprint))
    {
        return sameTimeout;
    }

    ImageContentCache::Entry fresh;
    fresh.fingerprint = fingerprint;
    scan(fresh);

    // A failure of the machine says nothing about the image: retained, it would serve the gap until a file changes.
    // One that is the image's own (a damaged or oversize database) would fail the same way on every scan of
    // every replica, so it is kept, still marked incomplete. A timeout is the machine's until it repeats; it is
    // counted even when another failure rides along, but that one is never kept, and the count is not spent on it.
    bool retain = !digestless;
    const bool timedOut = !fresh.complete && fresh.timed_out;

    if (fresh.complete)
    {
        cache.forgetTimedOutReads(cacheKey);
    }
    else if (timedOut)
    {
        retain = cache.noteTimedOutRead(cacheKey, !fresh.retry);
    }
    else if (fresh.retry)
    {
        retain = false;
    }
    else
    {
        cache.forgetTimedOutReads(cacheKey);
    }

    // Whether the gap would be there on every later scan: a failure of the machine, or a timeout not yet
    // repeated enough to be kept, may pass.
    fresh.permanent = !fresh.complete && !fresh.retry && (!timedOut || retain);

    const auto stored = cache.store(retain ? cacheKey : std::string {}, std::move(fresh));

    // The replicas of this image that follow in the pass would hang on the same read.
    if (timedOut && !retain)
    {
        cache.rememberInPass(cacheKey, stored);
    }

    return stored;
}

} // namespace wazuh::container_baseline
