#pragma once

#include "os_scanner.hpp"
#include "package_scanner.hpp"
#include "user_scanner.hpp"

#include <sys/types.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>

#include <string>
#include <unordered_map>
#include <vector>

namespace wazuh::container_baseline {

/// @brief Cache of the data classes that come from IMMUTABLE IMAGE CONTENT,
/// keyed by image digest and validated by a source-file fingerprint.
///
/// Packages, users, groups and the OS record are read from files that belong to
/// the image's layers, not to the running instance. A Deployment with 20
/// replicas of one image therefore had the same package database read and
/// parsed 20 times per scan (an rpm Berkeley DB is read by a child process
/// that can take up to 30 seconds). On a node running 100 containers from ~15
/// distinct images this collapses that work by roughly 85%.
///
/// Why a fingerprint and not the digest alone: a container CAN write to these
/// files in its own writable layer, so two containers of the same image are not
/// guaranteed to agree. Reusing rows on a digest match alone would silently
/// report one container's accounts or packages for another. The fingerprint is
/// a stat() of the backing files (size, mtime, inode), so a container that
/// modified any of them misses the cache and is scanned for real — at a cost of
/// a handful of stat() calls instead of a full parse.
///
/// Services are deliberately NOT cached: they are backed by a directory tree
/// whose contents can change without the directory mtime changing, so no cheap
/// fingerprint is sound.
class ImageContentCache
{
    public:
        struct Entry
        {
            std::string                     fingerprint;
            std::vector<UserBaselineRow>    users;
            std::vector<GroupBaselineRow>   groups;
            std::vector<PackageBaselineRow> packages;
            std::vector<OsBaselineRow>      os;

            /// False when the scan that filled this entry could not read all of
            /// its source (see PackageScanResult::complete). A retained entry
            /// keeps the flag, so a hit reports the gap as the scan did.
            bool                            complete{true};

            /// With `complete` false: the failure is the machine's, not the
            /// image's (PackageScanResult::retry). Such an entry is returned
            /// to the caller but never retained.
            bool                            retry{false};

            /// With `complete` false: a read ran past its deadline
            /// (PackageScanResult::timed_out). Retained only on the
            /// MAX_TIMED_OUT_READS-th consecutive pass with one, and never with `retry`.
            bool                            timed_out{false};

            /// With `complete` false: the gap is the image's, so every scan of it meets
            /// it again (not `retry`, and a timeout that has repeated). Set by
            /// FindOrScanImagePart(); a hit reports it as stored.
            bool                            permanent{false};
        };

        /// @brief Cached rows for `key` (an image digest and part, see
        /// FindOrScanImagePart()), but only when `fingerprint` still matches
        /// what was cached.
        ///
        /// Returns a SHARED pointer rather than a raw one, and that is not
        /// decoration: entries are now evicted, and a caller iterating rows it
        /// had borrowed would be reading freed memory. Holding a reference
        /// keeps that entry alive for exactly as long as it is in use, however
        /// many digests arrive meanwhile.
        ///
        /// @return nullptr on a miss, a stale fingerprint, or an empty key.
        [[nodiscard]] std::shared_ptr<const Entry> find(const std::string& key,
                                                        const std::string& fingerprint) const;

        /// @brief Store rows for `key` and return them. Not retained for an
        /// empty key, so a container whose metadata never resolved is always
        /// scanned.
        std::shared_ptr<const Entry> store(const std::string& key, Entry entry);

        /// @brief Consecutive passes with a timed-out scan of `key` before one is kept for
        /// good: the images side gives up on an image after the same number of
        /// transient reads.
        static constexpr std::size_t MAX_TIMED_OUT_READS = 3;

        /// @brief Start a run over containers: what rememberInPass() kept is forgotten,
        /// so the replicas of one run share a read. With `fullWalk` the timeouts of
        /// `key` noted from now on also count as one more pass in total, however many
        /// replicas of the image hang in it. A run over some containers only (a delta
        /// or a targeted scan) is not a pass: three quick refreshes of one container
        /// are not three consecutive passes. Called once per run, before its containers.
        void beginPass(bool fullWalk = true);

        /// @brief How many passes (full walks) have begun. For tests.
        [[nodiscard]] std::uint64_t pass() const noexcept;

        /// @brief The incomplete entry the pass already read for `key`, when its
        /// `fingerprint` matches: the replicas of an image whose read timed out
        /// would otherwise each wait for the same timeout again.
        [[nodiscard]] std::shared_ptr<const Entry> findInPass(const std::string& key,
                                                              const std::string& fingerprint) const;

        /// @brief Keep `entry` for `key` until the next beginPass(). Not for an empty key.
        void rememberInPass(const std::string& key, std::shared_ptr<const Entry> entry);

        /// @brief Count one more timed-out scan of `key`, at most once per pass.
        /// The run is per key, not per fingerprint: a workload that rewrites its
        /// own database between scans must not start the count again.
        /// @param retainable False when the entry cannot be kept whatever the count
        /// (a failure of the machine rode along): the count is then kept, not
        /// consumed, so the next timeout that can be kept ends the run.
        /// @return True when that is the MAX_TIMED_OUT_READS-th pass in a row (or later)
        /// and `retainable`, and the count starts over; false for an empty key, which
        /// is never counted.
        bool noteTimedOutRead(const std::string& key, bool retainable = true);

        /// @brief A scan of `key` that did not time out ends the run of timeouts.
        void forgetTimedOutReads(const std::string& key);

        [[nodiscard]] std::size_t hits() const noexcept;
        [[nodiscard]] std::size_t misses() const noexcept;
        [[nodiscard]] std::size_t size() const noexcept;

        /// @brief How many entries are retained: up to three per image (its
        /// accounts, packages and OS record).
        ///
        /// Bounded because this now outlives a single scan: a node that pulls a
        /// new image tag every deploy would otherwise accumulate entries per
        /// digest for the life of the process, and each holds every user, group
        /// or package row of an image.
        ///
        /// Eviction is least-recently-used, so the images actually running stay
        /// resident and the ones that have been replaced age out. A wrong
        /// eviction costs one re-parse, never a wrong answer.
        static constexpr std::size_t MAX_ENTRIES = 96;

    private:
        struct Slot
        {
            std::shared_ptr<const Entry> entry;
            /// Monotonic stamp of the last find() or store(). A counter rather
            /// than a clock: it only has to order accesses, and a clock would
            /// make the eviction order depend on how fast scans happen to run.
            std::uint64_t used{0};
        };

        void evictIfNeededLocked();

        /// Guards everything below. The cache is shared by whatever calls into
        /// the scanner, since it outlives one invocation.
        mutable std::mutex                     m_mutex;
        /// Mutable because a READ is what makes an entry recently used, so
        /// find() has to record it. The observable state (which rows a key
        /// maps to) is unchanged by a lookup; only the eviction order moves.
        mutable std::unordered_map<std::string, Slot> m_byKey;
        struct TimedOutRun
        {
            std::size_t   count{0};
            std::uint64_t lastPass{0};
        };

        std::unordered_map<std::string, TimedOutRun> m_timedOut;
        std::unordered_map<std::string, std::shared_ptr<const Entry>> m_passMemo;
        std::uint64_t                          m_pass{0};
        mutable std::uint64_t                  m_clock{0};
        mutable std::size_t                    m_hits{0};
        mutable std::size_t                    m_misses{0};
};

/// @brief The process-wide cache.
///
/// It has to outlive a single scan to be worth having at all. A delta-driven
/// pass may scan ONE container, and the whole point of caching by image digest
/// is that twenty replicas of an image parse its package database once — a
/// cache that dies with each invocation gives that back exactly when the
/// delta makes scans smaller and more frequent.
[[nodiscard]] ImageContentCache& SharedImageContentCache();

/// @brief Fingerprint the files the cached data classes are read from, inside
/// the container's rootfs.
///
/// Covers the ImageSourceFiles() entries whose classes intersect
/// `sourceClasses` (IMAGE_SOURCE_*), each file of a source directory, and a
/// non-empty rpm WAL. Every path is resolved inside `rootfs`, as the readers
/// do, so an absolute symlink names the container's file and not the host's. A
/// file that is absent contributes a distinct marker, so "the image gained a
/// package DB" is a fingerprint change rather than a silent cache hit.
///
/// Exposed for unit testing.
[[nodiscard]] std::string FingerprintImageSources(pid_t pid, unsigned sourceClasses = ~0u);

/// @brief FingerprintImageSources() for a rootfs given as a directory path.
[[nodiscard]] std::string FingerprintImageSourcesAt(const std::string& rootfs, unsigned sourceClasses = ~0u);

/// @brief The parts of an image's content cached separately, so a change to
/// one (an edited /etc/passwd) does not re-read the others (the package
/// database).
enum class ImagePart
{
    accounts, ///< users and groups
    packages,
    os,
};

/// @brief The cached rows of one part of a container's image content, scanning
/// them with `scan` when the part's source files no longer match the cache.
///
/// `rootfs` is the container's root (`/proc/<pid>/root`); `scan` fills the
/// part's vectors of the entry it is handed, and clears `complete` when it could
/// not read everything. What happens to that entry depends on why:
///   - `timed_out` set (checked first, so a timeout is counted even with `retry`): not
///     cached for the first MAX_TIMED_OUT_READS - 1 passes in a row, then cached like
///     the next case, unless `retry` is also set: a failure of the machine is never kept
///     (the replicas still read it once per pass, see below), and the count waits for the
///     next timeout without one.
///   - `retry` set (the machine failed): returned, not cached; the next scan reads again.
///   - otherwise (the image is what it is): cached with `complete` false, so a hit
///     does not read the same files again and still reports the gap.
/// A timed-out entry is also kept until the next ImageContentCache::beginPass(), so the
/// replicas of an image wait for the timeout once per run, not once each.
///
/// An empty `image_digest` is never cached: it scans every time. Only its timeouts are
/// counted, under `container_id`, and the entry of the third pass in a row is cached
/// under that id, so a container that hangs the reader every time stops doing so.
[[nodiscard]] std::shared_ptr<const ImageContentCache::Entry>
FindOrScanImagePart(ImageContentCache& cache, const std::string& image_digest, ImagePart part,
                    const std::string& rootfs, const std::function<void(ImageContentCache::Entry&)>& scan,
                    const std::string& container_id = {});

} // namespace wazuh::container_baseline
