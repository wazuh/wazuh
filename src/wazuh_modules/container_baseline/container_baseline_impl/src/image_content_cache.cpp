#include "image_content_cache.hpp"

#include "container_file.hpp"
#include "image_source_files.hpp"

#include <sys/stat.h>

#include <string>
#include <vector>

namespace wazuh::container_baseline {

namespace {

void AppendTime(std::string& out, const struct timespec& time)
{
    out += ':';
    out += std::to_string(static_cast<int64_t>(time.tv_sec));
    out += '.';
    out += std::to_string(static_cast<int64_t>(time.tv_nsec));
}

// Nanoseconds: an in-place write keeps size and inode, and a trigger re-scans
// in the same second as the write.
void AppendSizeAndMtime(std::string& out, const struct stat& st)
{
    out += std::to_string(static_cast<uint64_t>(st.st_size));
    AppendTime(out, st.st_mtim);
}

// The scanners read through links, resolved the same way.
void AppendStat(std::string& out, const std::string& rootfs, const std::string& path)
{
    const auto found = FindContainerPath(rootfs, path);

    if (found.state != FileState::Ok)
    {
        out += found.state == FileState::Absent ? "-;" : "!;"; // distinct from any present state
        return;
    }

    AppendSizeAndMtime(out, found.st);
    AppendTime(out, found.st.st_ctim); // a container can set its files' mtime back, but not this.
    out += ':';
    out += std::to_string(static_cast<uint64_t>(found.st.st_ino));
    out += ';';
}

// The directory itself, then every entry in name order, so a rewritten file
// is a change even when the directory is not.
void AppendDirectory(std::string& out, const std::string& rootfs, const std::string& path)
{
    AppendStat(out, rootfs, path);

    std::vector<std::string> names;

    // One that is not listed is not read by the scanner either.
    if (ListContainerDirectory(rootfs, path, names) != FileState::Ok)
    {
        return;
    }

    for (const auto& name : names)
    {
        out += name;
        out += '=';
        AppendStat(out, rootfs, path + "/" + name);
    }
}

// An empty WAL holds nothing the database lacks, and readers create it, or
// copy it up, separately in each container. So missing and empty read the
// same, and a non-empty one contributes no inode or ctime: replicas of one image must
// keep agreeing on their fingerprint. One the scanner refuses, such as a pipe,
// makes it refuse the database, so it reads as neither.
void AppendWal(std::string& out, const std::string& rootfs, const std::string& path)
{
    const auto found = FindContainerPath(rootfs, path);

    if (found.state != FileState::Absent && (found.state != FileState::Ok || !S_ISREG(found.st.st_mode)))
    {
        out += "!;";
        return;
    }

    if (found.state == FileState::Absent || found.st.st_size == 0)
    {
        out += "-;";
        return;
    }

    AppendSizeAndMtime(out, found.st);
    out += ';';
}

} // namespace

std::string FingerprintImageSourcesAt(const std::string& rootfs, unsigned sourceClasses)
{
    std::size_t count = 0;
    const ImageSourceFile* files = ImageSourceFiles(count);

    std::string fingerprint;
    fingerprint.reserve(count * 48);

    for (std::size_t i = 0; i < count; ++i)
    {
        if ((files[i].classes & sourceClasses) == 0)
        {
            continue;
        }

        switch (files[i].kind)
        {
            case ImageSourceKind::Directory:
                AppendDirectory(fingerprint, rootfs, files[i].path);
                break;

            case ImageSourceKind::Wal:
                AppendWal(fingerprint, rootfs, files[i].path);
                break;

            case ImageSourceKind::File:
            default:
                AppendStat(fingerprint, rootfs, files[i].path);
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
                    const std::string& rootfs, const std::function<void(ImageContentCache::Entry&)>& scan)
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

    // Empty stays empty: such a container is never cached.
    const std::string key = image_digest.empty() ? std::string {} : image_digest + '#' + tag;
    const auto fingerprint = FingerprintImageSourcesAt(rootfs, sourceClasses);

    if (auto cached = cache.find(key, fingerprint))
    {
        return cached;
    }

    ImageContentCache::Entry fresh;
    fresh.fingerprint = fingerprint;
    scan(fresh);

    // Rows read while the files changed, or as the container exited, are not
    // those of the fingerprint. An empty key is not retained.
    const bool retain = !fresh.problems.failed && FingerprintImageSourcesAt(rootfs, sourceClasses) == fingerprint;
    return cache.store(retain ? key : std::string {}, std::move(fresh));
}

} // namespace wazuh::container_baseline
