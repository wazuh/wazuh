#include "image_content_cache.hpp"
#include "image_source_files.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <string>

#include <gtest/gtest.h>

using wazuh::container_baseline::FingerprintImageSources;
using wazuh::container_baseline::FingerprintImageSourcesAt;
using wazuh::container_baseline::ImageContentCache;

namespace {

ImageContentCache::Entry MakeEntry(const std::string& fingerprint, const std::string& userName)
{
    ImageContentCache::Entry entry;
    entry.fingerprint = fingerprint;

    wazuh::container_baseline::UserBaselineRow user;
    user.name = userName;
    entry.users.push_back(std::move(user));

    return entry;
}

} // namespace

TEST(ImageContentCache, MissOnUnknownDigest)
{
    ImageContentCache cache;

    EXPECT_EQ(cache.find("sha256:abc", "fp"), nullptr);
    EXPECT_EQ(cache.misses(), 1U);
    EXPECT_EQ(cache.hits(), 0U);
}

TEST(ImageContentCache, HitWhenDigestAndFingerprintMatch)
{
    ImageContentCache cache;
    cache.store("sha256:abc", MakeEntry("fp-1", "root"));

    const auto found = cache.find("sha256:abc", "fp-1");

    ASSERT_NE(found, nullptr);
    ASSERT_EQ(found->users.size(), 1U);
    EXPECT_EQ(found->users[0].name, "root");
    EXPECT_EQ(cache.hits(), 1U);
}

TEST(ImageContentCache, StaleFingerprintIsAMiss)
{
    // The case the fingerprint exists for: same image, but this container
    // modified one of the backing files in its own writable layer. Serving the
    // cached rows would report another container's accounts or packages.
    ImageContentCache cache;
    cache.store("sha256:abc", MakeEntry("fp-1", "root"));

    EXPECT_EQ(cache.find("sha256:abc", "fp-2"), nullptr);
    EXPECT_EQ(cache.misses(), 1U);
}

TEST(ImageContentCache, EmptyDigestIsNeverCached)
{
    // A container whose metadata never resolved has no digest to key on, so it
    // must always be scanned rather than sharing another image's rows.
    ImageContentCache cache;
    cache.store("", MakeEntry("fp-1", "root"));

    EXPECT_EQ(cache.find("", "fp-1"), nullptr);
}

TEST(ImageContentCache, StoreOverwritesPreviousEntryForTheSameDigest)
{
    ImageContentCache cache;
    cache.store("sha256:abc", MakeEntry("fp-1", "root"));
    cache.store("sha256:abc", MakeEntry("fp-2", "nobody"));

    EXPECT_EQ(cache.find("sha256:abc", "fp-1"), nullptr);

    const auto found = cache.find("sha256:abc", "fp-2");
    ASSERT_NE(found, nullptr);
    EXPECT_EQ(found->users[0].name, "nobody");
}

TEST(ImageContentCache, DistinctDigestsDoNotShareEntries)
{
    ImageContentCache cache;
    cache.store("sha256:aaa", MakeEntry("fp", "alice"));
    cache.store("sha256:bbb", MakeEntry("fp", "bob"));

    ASSERT_NE(cache.find("sha256:aaa", "fp"), nullptr);
    ASSERT_NE(cache.find("sha256:bbb", "fp"), nullptr);
    EXPECT_EQ(cache.find("sha256:aaa", "fp")->users[0].name, "alice");
    EXPECT_EQ(cache.find("sha256:bbb", "fp")->users[0].name, "bob");
}

TEST(FingerprintImageSources, IsStableForTheSamePid)
{
    // Two reads with nothing changed in between must agree, or every container
    // would miss the cache every time and the dedup would be worthless.
    const auto first = FingerprintImageSources(::getpid());
    const auto second = FingerprintImageSources(::getpid());

    EXPECT_FALSE(first.empty());
    EXPECT_EQ(first, second);
}

TEST(FingerprintImageSources, UnreadableRootfsStillYieldsAFingerprint)
{
    // PID 0 has no /proc entry, so every probe is absent. The result must be a
    // well-formed "everything absent" fingerprint rather than an empty string,
    // so it cannot accidentally compare equal to a real one.
    const auto absent = FingerprintImageSources(0);

    EXPECT_FALSE(absent.empty());
    EXPECT_NE(absent, FingerprintImageSources(::getpid()));
}

/* --- cross-run lifetime and bounding -------------------------------------
 *
 * The cache now outlives a single scan, which is what makes it worth anything
 * to a delta-driven pass: that pass may scan one container, and caching by
 * image digest only pays when twenty replicas of an image parse its package
 * database once between them.
 *
 * Outliving the scan brings two problems that a per-run cache did not have —
 * unbounded growth on a node that pulls a new image every deploy, and readers
 * holding rows while another caller evicts them. Both are pinned here.
 */

TEST(ImageContentCache, RetainedEntriesAreBounded)
{
    ImageContentCache cache;

    // A node that deploys a new image tag every few minutes would otherwise
    // accumulate an entry per digest for the life of the process, each holding
    // every user, group and package row of an image.
    for (std::size_t i = 0; i < ImageContentCache::MAX_ENTRIES + 10; ++i)
    {
        ImageContentCache::Entry entry;
        entry.fingerprint = "fp";
        cache.store("sha256:" + std::to_string(i), std::move(entry));
    }

    EXPECT_LE(cache.size(), ImageContentCache::MAX_ENTRIES);
}

TEST(ImageContentCache, EvictionDropsTheLeastRecentlyUsedNotTheOldest)
{
    ImageContentCache cache;

    ImageContentCache::Entry first;
    first.fingerprint = "fp";
    cache.store("sha256:kept", std::move(first));

    // Keep using it while other digests arrive. An image that is still running
    // must stay resident however long ago it was first seen — evicting by
    // insertion order would throw out exactly the images being scanned.
    for (std::size_t i = 0; i < ImageContentCache::MAX_ENTRIES; ++i)
    {
        EXPECT_NE(nullptr, cache.find("sha256:kept", "fp")) << "evicted at i=" << i;

        ImageContentCache::Entry entry;
        entry.fingerprint = "fp";
        cache.store("sha256:filler-" + std::to_string(i), std::move(entry));
    }

    EXPECT_NE(nullptr, cache.find("sha256:kept", "fp"));
}

TEST(ImageContentCache, ABorrowedEntrySurvivesEvictionOfItsDigest)
{
    // A scan iterates these rows after looking them up. Evicting while it reads
    // would be a use-after-free, and the bound makes eviction routine rather
    // than exceptional — so a lookup has to keep what it returned alive.
    ImageContentCache cache;

    ImageContentCache::Entry entry;
    entry.fingerprint = "fp";
    entry.packages.resize(3);
    cache.store("sha256:doomed", std::move(entry));

    const auto borrowed = cache.find("sha256:doomed", "fp");
    ASSERT_NE(nullptr, borrowed);

    for (std::size_t i = 0; i < ImageContentCache::MAX_ENTRIES + 5; ++i)
    {
        ImageContentCache::Entry filler;
        filler.fingerprint = "fp";
        cache.store("sha256:evictor-" + std::to_string(i), std::move(filler));
    }

    // Gone from the cache...
    EXPECT_EQ(nullptr, cache.find("sha256:doomed", "fp"));
    // ...but still readable through the reference that was taken.
    EXPECT_EQ(3u, borrowed->packages.size());
}

TEST(ImageContentCache, TheSharedInstanceIsOneObject)
{
    // Two scans must meet the same cache or none of this pays off.
    EXPECT_EQ(&wazuh::container_baseline::SharedImageContentCache(),
              &wazuh::container_baseline::SharedImageContentCache());
}

/* --- what a triggered re-scan relies on ----------------------------------
 *
 * A re-scan triggered by a write to a source file arrives within seconds of
 * that write, so the fingerprint has to change for every write the scanners
 * would see. Timestamps are set explicitly, so neither the filesystem's
 * timestamp granularity nor a same-second write decides the outcome.
 */

namespace {

constexpr time_t kPast = 1000000000;

class TempRootfs
{
    public:
        TempRootfs()
        {
            char tmpl[] = "/tmp/cb_fingerprint_XXXXXX";
            m_path = ::mkdtemp(tmpl) ? tmpl : "";
        }
        ~TempRootfs()
        {
            std::error_code ec;
            std::filesystem::remove_all(m_path, ec);
        }
        TempRootfs(const TempRootfs&) = delete;
        TempRootfs& operator=(const TempRootfs&) = delete;

        std::string at(const std::string& rel) const { return m_path + "/" + rel; }

        void write(const std::string& rel, const std::string& content) const
        {
            std::filesystem::create_directories(std::filesystem::path(at(rel)).parent_path());
            std::ofstream(at(rel), std::ios::binary | std::ios::trunc) << content;
        }

        // Follows links, like the fingerprint.
        void setMtime(const std::string& rel, long nsec = 0) const
        {
            const struct timespec times[2] = {{kPast, nsec}, {kPast, nsec}};
            ASSERT_EQ(0, ::utimensat(AT_FDCWD, at(rel).c_str(), times, 0));
        }

        std::string fingerprint() const { return FingerprintImageSourcesAt(m_path); }

    private:
        std::string m_path;
};

constexpr auto kRpmDb  = "var/lib/rpm/rpmdb.sqlite";
constexpr auto kRpmWal = "var/lib/rpm/rpmdb.sqlite-wal";
constexpr auto kStatusDir = "var/lib/dpkg/status.d";

} // namespace

TEST(FingerprintImageSources, PidAndRootfsFormsAgree)
{
    EXPECT_EQ(FingerprintImageSources(::getpid()),
              FingerprintImageSourcesAt("/proc/" + std::to_string(::getpid()) + "/root"));
}

TEST(FingerprintImageSources, AnEmptyWalReadsAsNoWal)
{
    // Readers create the WAL, or copy it up, in each container; an empty one
    // holds nothing the database lacks.
    TempRootfs root;
    root.write(kRpmDb, "db");
    root.setMtime(kRpmDb);
    const auto before = root.fingerprint();

    root.write(kRpmWal, "");
    EXPECT_EQ(before, root.fingerprint());
}

TEST(FingerprintImageSources, CommittedRowsInTheWalChangeIt)
{
    TempRootfs root;
    root.write(kRpmDb, "db");
    root.write(kRpmWal, "");
    root.setMtime(kRpmDb);
    const auto before = root.fingerprint();

    root.write(kRpmWal, "frames");
    EXPECT_NE(before, root.fingerprint());

    // rpm's closing checkpoint truncates it. The database file is left alone
    // here, so the fingerprint returns to where it was.
    root.write(kRpmWal, "");
    EXPECT_EQ(before, root.fingerprint());
}

TEST(FingerprintImageSources, ReplicasWithTheSameWalAgree)
{
    // Different inodes, same size and mtime: the WAL contributes no inode, so
    // replicas of one image keep sharing a cache entry.
    TempRootfs a;
    TempRootfs b;

    for (const auto* root : {&a, &b})
    {
        root->write(kRpmWal, "frames");
        root->setMtime(kRpmWal);
    }
    EXPECT_EQ(a.fingerprint(), b.fingerprint());
}

TEST(FingerprintImageSources, AnInPlaceRewriteWithinTheSameSecondChangesIt)
{
    TempRootfs root;
    root.write(kRpmDb, "aaaa");
    root.setMtime(kRpmDb, 100);
    const auto before = root.fingerprint();

    root.write(kRpmDb, "bbbb");
    root.setMtime(kRpmDb, 200);
    EXPECT_NE(before, root.fingerprint());
}

TEST(FingerprintImageSources, StatusDirectoryEntriesAreFingerprinted)
{
    const std::string baseFiles = std::string(kStatusDir) + "/base-files";
    TempRootfs root;
    root.write(baseFiles, "a");
    root.setMtime(baseFiles);
    root.setMtime(kStatusDir);
    const auto before = root.fingerprint();

    // Rewritten in place: the directory itself does not change.
    root.write(baseFiles, "b");
    root.setMtime(kStatusDir);
    const auto rewritten = root.fingerprint();
    EXPECT_NE(before, rewritten);

    // Added, with the directory's mtime held still.
    root.write(std::string(kStatusDir) + "/tzdata", "c");
    root.setMtime(kStatusDir);
    EXPECT_NE(rewritten, root.fingerprint());
}

TEST(FingerprintImageSources, StatusDirectoryEntriesUpToThePackageScanBoundAreAllFingerprinted)
{
    // The package scan reads a status.d of up to MAX_STATUS_D_ENTRIES entries and fails a bigger one, so
    // the fingerprint has to see a change to the last entry it may have read.
    TempRootfs root;
    for (std::size_t i = 0; i < wazuh::container_baseline::MAX_STATUS_D_ENTRIES; ++i)
    {
        root.write(std::string(kStatusDir) + "/p" + std::to_string(i), "a");
    }
    root.setMtime(kStatusDir);
    const auto before = root.fingerprint();

    root.write(std::string(kStatusDir) + "/p999", "b");
    root.setMtime(kStatusDir);
    EXPECT_NE(before, root.fingerprint());
}

TEST(FingerprintImageSources, ASymlinkedSourceFollowsItsTarget)
{
    // The scanners read through the link, so the target is what counts.
    TempRootfs root;
    root.write("etc/os-release.real", "ID=a");
    std::filesystem::create_symlink("os-release.real", root.at("etc/os-release"));
    root.setMtime("etc/os-release.real", 100);
    const auto before = root.fingerprint();

    root.write("etc/os-release.real", "ID=b");
    root.setMtime("etc/os-release.real", 200);
    EXPECT_NE(before, root.fingerprint());
}

TEST(FingerprintImageSources, AnAbsoluteSymlinkIsResolvedInsideTheRoot)
{
    // The readers resolve /opt/rpmdata against the container's root, so that is the file whose change counts.
    TempRootfs root;
    root.write("opt/rpmdata/rpmdb.sqlite", "a");
    root.setMtime("opt/rpmdata/rpmdb.sqlite", 100);
    std::filesystem::create_directories(root.at("var/lib"));
    std::filesystem::create_symlink("/opt/rpmdata", root.at("var/lib/rpm"));
    const auto before = root.fingerprint();

    root.write("opt/rpmdata/rpmdb.sqlite", "bb");
    root.setMtime("opt/rpmdata/rpmdb.sqlite", 200);
    EXPECT_NE(before, root.fingerprint());
}

TEST(FingerprintImageSources, AStatusDirectoryEntryThatIsAnAbsoluteSymlinkFollowsItsTargetInTheRoot)
{
    TempRootfs root;
    root.write("opt/entry", "a");
    root.setMtime("opt/entry", 100);
    std::filesystem::create_directories(root.at(kStatusDir));
    std::filesystem::create_symlink("/opt/entry", root.at(std::string(kStatusDir) + "/entry"));
    root.setMtime(kStatusDir);
    const auto before = root.fingerprint();

    root.write("opt/entry", "bb");
    root.setMtime("opt/entry", 200);
    EXPECT_NE(before, root.fingerprint());
}

TEST(FingerprintImageSources, AnAbsoluteSymlinkIsNeverResolvedAgainstTheHost)
{
    TempRootfs root;
    TempRootfs host;
    host.write("status", "host file");
    host.setMtime("status", 100);
    std::filesystem::create_directories(root.at("var/lib/dpkg"));
    std::filesystem::create_symlink(host.at("status"), root.at("var/lib/dpkg/status"));
    const auto before = root.fingerprint();

    host.write("status", "a different host file");
    host.setMtime("status", 200);
    EXPECT_EQ(before, root.fingerprint()) << "a path that exists only on the host says nothing about the container";
}

TEST(FingerprintImageSources, EachPartCoversOnlyItsFiles)
{
    using wazuh::container_baseline::IMAGE_SOURCE_PACKAGES;
    using wazuh::container_baseline::IMAGE_SOURCE_USERS;

    TempRootfs root;
    root.write("etc/passwd", "root:x:0:0::/root:/bin/sh");
    root.write("var/lib/dpkg/status", "Package: a");
    root.setMtime("var/lib/dpkg/status", 100);
    const auto accounts = FingerprintImageSourcesAt(root.at(""), IMAGE_SOURCE_USERS);
    const auto packages = FingerprintImageSourcesAt(root.at(""), IMAGE_SOURCE_PACKAGES);

    root.write("var/lib/dpkg/status", "Package: b");
    root.setMtime("var/lib/dpkg/status", 200);
    EXPECT_EQ(accounts, FingerprintImageSourcesAt(root.at(""), IMAGE_SOURCE_USERS));
    EXPECT_NE(packages, FingerprintImageSourcesAt(root.at(""), IMAGE_SOURCE_PACKAGES));
}

namespace {

using wazuh::container_baseline::FindOrScanImagePart;
using wazuh::container_baseline::ImagePart;

// FindOrScanImagePart() over `root`, counting the scans it makes.
std::shared_ptr<const ImageContentCache::Entry> FindOrScan(ImageContentCache& cache, const std::string& digest,
                                                            ImagePart part, const TempRootfs& root, int& scans)
{
    return FindOrScanImagePart(cache, digest, part, root.at(""), [&scans](ImageContentCache::Entry& entry)
    {
        ++scans;
        entry.users.resize(1);
    });
}

} // namespace

TEST(FindOrScanImagePart, ScansOnceThenServesTheCache)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("etc/passwd", "root:x:0:0::/root:/bin/sh");
    root.setMtime("etc/passwd", 100);
    int scans = 0;

    ASSERT_TRUE(FindOrScan(cache, "sha256:a", ImagePart::accounts, root, scans));
    EXPECT_EQ(FindOrScan(cache, "sha256:a", ImagePart::accounts, root, scans)->users.size(), 1U);
    EXPECT_EQ(scans, 1);

    root.write("etc/passwd", "root:x:0:0::/root:/bin/sh\napp:x:1001:0::/:/bin/sh");
    root.setMtime("etc/passwd", 200);
    static_cast<void>(FindOrScan(cache, "sha256:a", ImagePart::accounts, root, scans));
    EXPECT_EQ(scans, 2) << "an edited /etc/passwd is read again";
}

TEST(FindOrScanImagePart, PartsAreCachedSeparately)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("etc/passwd", "root:x:0:0::/root:/bin/sh");
    root.write("var/lib/dpkg/status", "Package: a");
    root.setMtime("var/lib/dpkg/status", 100);
    int scans = 0;

    static_cast<void>(FindOrScan(cache, "sha256:a", ImagePart::accounts, root, scans));
    static_cast<void>(FindOrScan(cache, "sha256:a", ImagePart::packages, root, scans));
    EXPECT_EQ(scans, 2);

    root.write("var/lib/dpkg/status", "Package: b");
    root.setMtime("var/lib/dpkg/status", 200);
    static_cast<void>(FindOrScan(cache, "sha256:a", ImagePart::accounts, root, scans));
    EXPECT_EQ(scans, 2) << "a package change does not re-read the accounts";
    static_cast<void>(FindOrScan(cache, "sha256:a", ImagePart::packages, root, scans));
    EXPECT_EQ(scans, 3);
}

TEST(FindOrScanImagePart, AnEmptyDigestScansEveryTime)
{
    ImageContentCache cache;
    TempRootfs root;
    int scans = 0;

    ASSERT_TRUE(FindOrScan(cache, "", ImagePart::os, root, scans));
    ASSERT_TRUE(FindOrScan(cache, "", ImagePart::os, root, scans));
    EXPECT_EQ(scans, 2);
    EXPECT_EQ(cache.size(), 0U);
}

namespace {

// A packages scan of `root` that fails the way `configure` says, counting the scans it makes.
std::shared_ptr<const ImageContentCache::Entry>
FindOrScanFailing(ImageContentCache& cache, const TempRootfs& root, int& scans,
                  const std::function<void(ImageContentCache::Entry&)>& configure,
                  const std::string& digest = "sha256:a", const std::string& containerId = {})
{
    return FindOrScanImagePart(cache, digest, ImagePart::packages, root.at(""),
                               [&scans, &configure](ImageContentCache::Entry& entry)
    {
        ++scans;
        entry.complete = false;
        configure(entry);
    },
    containerId);
}

} // namespace

TEST(FindOrScanImagePart, AnIncompleteScanOfAFailureOfTheMachineIsReturnedButNeverCached)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto machine = [](ImageContentCache::Entry& entry)
    {
        entry.retry = true;
    };

    const auto first = FindOrScanFailing(cache, root, scans, machine);
    ASSERT_TRUE(first);
    EXPECT_FALSE(first->complete);

    static_cast<void>(FindOrScanFailing(cache, root, scans, machine));
    EXPECT_EQ(scans, 2) << "a read that failed for a reason of the machine is read again";
    EXPECT_EQ(cache.size(), 0U);
}

TEST(FindOrScanImagePart, AnIncompleteScanOfAnImagePropertyIsCachedAndStaysIncomplete)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto image = [](ImageContentCache::Entry&) {};

    static_cast<void>(FindOrScanFailing(cache, root, scans, image));
    const auto second = FindOrScanFailing(cache, root, scans, image);

    EXPECT_EQ(scans, 1) << "a damaged or oversize database is not read again for every replica";
    ASSERT_TRUE(second);
    EXPECT_FALSE(second->complete) << "the cached entry still reports the gap, so no row is read as a deletion";
    EXPECT_EQ(cache.size(), 1U);
    EXPECT_EQ(cache.hits(), 1U);

    root.write("var/lib/dpkg/status", "Package: a\nPackage: b");
    root.setMtime("var/lib/dpkg/status", 12345);
    static_cast<void>(FindOrScanFailing(cache, root, scans, image));
    EXPECT_EQ(scans, 2) << "a changed database is read again";
}

TEST(FindOrScanImagePart, ATimeoutIsRetriedTwiceAndKeptOnTheThirdInARow)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };

    for (std::size_t scan = 1; scan < ImageContentCache::MAX_TIMED_OUT_READS; ++scan)
    {
        cache.beginPass();
        static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
        EXPECT_EQ(cache.size(), 0U) << "timeout " << scan << " is the machine's until it repeats";
    }

    cache.beginPass();
    const auto last = FindOrScanFailing(cache, root, scans, timedOut);
    EXPECT_EQ(scans, static_cast<int>(ImageContentCache::MAX_TIMED_OUT_READS));
    EXPECT_FALSE(last->complete);
    EXPECT_EQ(cache.size(), 1U) << "the third timeout in a row is kept";

    const auto hit = FindOrScanFailing(cache, root, scans, timedOut);
    EXPECT_EQ(scans, static_cast<int>(ImageContentCache::MAX_TIMED_OUT_READS)) << "and no longer scanned";
    EXPECT_FALSE(hit->complete);
}

TEST(ImageContentCache, AScanThatDidNotTimeOutEndsTheRunOfTimeouts)
{
    ImageContentCache cache;

    cache.beginPass();
    EXPECT_FALSE(cache.noteTimedOutRead("k"));
    cache.beginPass();
    EXPECT_FALSE(cache.noteTimedOutRead("k"));
    cache.forgetTimedOutReads("k");

    cache.beginPass();
    EXPECT_FALSE(cache.noteTimedOutRead("k"));
    cache.beginPass();
    EXPECT_FALSE(cache.noteTimedOutRead("k"));
    cache.beginPass();
    EXPECT_TRUE(cache.noteTimedOutRead("k")) << "three in a row after the break, not five";
    cache.beginPass();
    EXPECT_FALSE(cache.noteTimedOutRead("k")) << "and the count starts over once it is kept";
}

TEST(ImageContentCache, TimeoutsOfOneKeyAreCountedApartFromOtherKeys)
{
    ImageContentCache cache;

    for (std::size_t pass = 1; pass < ImageContentCache::MAX_TIMED_OUT_READS; ++pass)
    {
        cache.beginPass();
        EXPECT_FALSE(cache.noteTimedOutRead("k"));
    }

    cache.beginPass();
    EXPECT_FALSE(cache.noteTimedOutRead("other"));
    EXPECT_TRUE(cache.noteTimedOutRead("k"));
}

TEST(ImageContentCache, ReplicasTimingOutInOnePassCountOnce)
{
    ImageContentCache cache;

    cache.beginPass();
    for (std::size_t replica = 0; replica < ImageContentCache::MAX_TIMED_OUT_READS + 2; ++replica)
    {
        EXPECT_FALSE(cache.noteTimedOutRead("k")) << "replica " << replica;
    }

    cache.beginPass();
    EXPECT_FALSE(cache.noteTimedOutRead("k"));
    EXPECT_FALSE(cache.noteTimedOutRead("k"));
    cache.beginPass();
    EXPECT_TRUE(cache.noteTimedOutRead("k")) << "the third pass, not the third replica";
}

TEST(FindOrScanImagePart, ATimeoutRunSurvivesAChangeOfTheFilesBetweenScans)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };

    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    root.write("var/lib/dpkg/status", "Package: b");
    root.setMtime("var/lib/dpkg/status", 111);
    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    root.write("var/lib/dpkg/status", "Package: c");
    root.setMtime("var/lib/dpkg/status", 222);
    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));

    EXPECT_EQ(scans, 3);
    EXPECT_EQ(cache.size(), 1U) << "the third timeout in a row is kept, whatever the files did meanwhile";
}

TEST(FindOrScanImagePart, ReplicasTimingOutInOnePassAreNotRetainedAndWaitForTheTimeoutOnce)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };

    cache.beginPass();
    for (std::size_t replica = 0; replica < ImageContentCache::MAX_TIMED_OUT_READS + 2; ++replica)
    {
        const auto entry = FindOrScanFailing(cache, root, scans, timedOut);
        EXPECT_FALSE(entry->complete) << "replica " << replica << " still reports the gap";
    }

    EXPECT_EQ(cache.size(), 0U) << "one pass of replicas is one timeout, not three";
    EXPECT_EQ(scans, 1) << "the replicas that follow reuse the timed-out read instead of waiting for it again";

    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    EXPECT_EQ(scans, 2) << "the next pass reads once more";
    EXPECT_EQ(cache.size(), 0U);

    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    EXPECT_EQ(scans, 3);
    EXPECT_EQ(cache.size(), 1U) << "the third pass in a row is kept";

    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    EXPECT_EQ(scans, 3) << "and read no more";
}

TEST(FindOrScanImagePart, AReplicaWithOtherFilesDoesNotReuseTheTimedOutRead)
{
    ImageContentCache cache;
    TempRootfs first;
    TempRootfs second;
    first.write("var/lib/dpkg/status", "Package: a");
    second.write("var/lib/dpkg/status", "Package: b");
    first.setMtime("var/lib/dpkg/status", 100);
    second.setMtime("var/lib/dpkg/status", 200);
    int scans = 0;
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };

    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, first, scans, timedOut));
    static_cast<void>(FindOrScanFailing(cache, second, scans, timedOut));
    EXPECT_EQ(scans, 2) << "another database is another read";
}

TEST(FindOrScanImagePart, ATimeoutWithARetryIsCountedButNeverRetained)
{
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto both = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
        entry.retry = true;
    };
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };

    {
        // A failure of the machine is never kept, whatever the count: the entry is not cached on any pass.
        ImageContentCache cache;
        for (std::size_t pass = 0; pass < ImageContentCache::MAX_TIMED_OUT_READS + 1; ++pass)
        {
            cache.beginPass();
            static_cast<void>(FindOrScanFailing(cache, root, scans, both));
            EXPECT_EQ(cache.size(), 0U) << "pass " << pass;
        }
    }

    {
        // The retry does not hide the timeout from the count (the retry is checked after it): the passes that
        // carried one are counted, and a timeout without a retry next to them is the third.
        ImageContentCache cache;
        for (std::size_t pass = 1; pass < ImageContentCache::MAX_TIMED_OUT_READS; ++pass)
        {
            cache.beginPass();
            static_cast<void>(FindOrScanFailing(cache, root, scans, both));
        }
        cache.beginPass();
        static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
        EXPECT_EQ(cache.size(), 1U) << "the passes with a retry were counted as timeouts";
    }
}

TEST(FindOrScanImagePart, ATimeoutWithARetryAtTheThresholdKeepsTheCountForTheNextTimeoutWithoutOne)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto both = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
        entry.retry = true;
    };
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };

    for (std::size_t pass = 1; pass < ImageContentCache::MAX_TIMED_OUT_READS; ++pass)
    {
        cache.beginPass();
        static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    }

    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, root, scans, both));
    EXPECT_EQ(cache.size(), 0U) << "the third timeout carried a failure of the machine, which is never kept";

    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    EXPECT_EQ(cache.size(), 1U) << "the run was not spent on it: the next clean timeout is kept";
}

TEST(ImageContentCache, ATimeoutThatCannotBeKeptDoesNotSpendTheCount)
{
    ImageContentCache cache;

    for (std::size_t pass = 1; pass < ImageContentCache::MAX_TIMED_OUT_READS; ++pass)
    {
        cache.beginPass();
        EXPECT_FALSE(cache.noteTimedOutRead("k"));
    }

    cache.beginPass();
    EXPECT_FALSE(cache.noteTimedOutRead("k", false)) << "counted, but not to be kept";
    cache.beginPass();
    EXPECT_TRUE(cache.noteTimedOutRead("k")) << "kept at the next one";
    cache.beginPass();
    EXPECT_FALSE(cache.noteTimedOutRead("k")) << "and the count starts over";
}

TEST(FindOrScanImagePart, RunsOverSomeContainersOnlyAreNotPassesOfTheTimeoutCount)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };

    // Quick refreshes of one container: a delta or a targeted scan.
    for (std::size_t run = 0; run < ImageContentCache::MAX_TIMED_OUT_READS + 2; ++run)
    {
        cache.beginPass(false);
        static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
        EXPECT_EQ(cache.size(), 0U) << "run " << run << " is not a pass";
    }

    EXPECT_EQ(cache.pass(), 0U);
}

TEST(FindOrScanImagePart, ARunOverSomeContainersStillSharesTheTimedOutReadAmongItsReplicas)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };

    cache.beginPass(false);
    for (std::size_t replica = 0; replica < 4; ++replica)
    {
        static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    }

    EXPECT_EQ(scans, 1) << "the replicas of the run wait for the timeout once";

    cache.beginPass(false);
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    EXPECT_EQ(scans, 2) << "the next run reads again";
}

TEST(FindOrScanImagePart, ThreeFullPassesStillKeepATimeoutAfterRunsOverSomeContainers)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };

    for (std::size_t pass = 1; pass < ImageContentCache::MAX_TIMED_OUT_READS; ++pass)
    {
        cache.beginPass(true);
        static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
        cache.beginPass(false);
        static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
        EXPECT_EQ(cache.size(), 0U);
    }

    cache.beginPass(true);
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut));
    EXPECT_EQ(cache.size(), 1U) << "the third full pass in a row is kept, whatever the runs between did";
}

TEST(FindOrScanImagePart, AGapThatIsTheImagesIsMarkedPermanentAndAHitSaysSo)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto image = [](ImageContentCache::Entry&) {};

    const auto first = FindOrScanFailing(cache, root, scans, image);
    EXPECT_FALSE(first->complete);
    EXPECT_TRUE(first->permanent);

    const auto hit = FindOrScanFailing(cache, root, scans, image);
    EXPECT_EQ(scans, 1);
    EXPECT_TRUE(hit->permanent) << "the retained entry reports the gap as it was stored";
}

TEST(FindOrScanImagePart, AGapThatMayPassIsNotMarkedPermanent)
{
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto machine = [](ImageContentCache::Entry& entry)
    {
        entry.retry = true;
    };
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };
    const auto both = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
        entry.retry = true;
    };

    ImageContentCache cache;
    EXPECT_FALSE(FindOrScanFailing(cache, root, scans, machine)->permanent) << "a failure of the machine";

    cache.beginPass();
    EXPECT_FALSE(FindOrScanFailing(cache, root, scans, timedOut)->permanent) << "a timeout not yet repeated";

    cache.beginPass();
    EXPECT_FALSE(FindOrScanFailing(cache, root, scans, timedOut)->permanent);

    cache.beginPass();
    EXPECT_FALSE(FindOrScanFailing(cache, root, scans, both)->permanent) << "a timeout with a failure of the machine";

    cache.beginPass();
    EXPECT_TRUE(FindOrScanFailing(cache, root, scans, timedOut)->permanent) << "a timeout that repeated, and is kept";
    EXPECT_TRUE(FindOrScanFailing(cache, root, scans, timedOut)->permanent) << "and so is its hit";
}

TEST(FindOrScanImagePart, AScanThatIsCompleteIsNotPermanent)
{
    ImageContentCache cache;
    TempRootfs root;
    int scans = 0;

    const auto entry = FindOrScanImagePart(cache, "sha256:a", ImagePart::packages, root.at(""),
                                           [&scans](ImageContentCache::Entry&) { ++scans; });
    EXPECT_TRUE(entry->complete);
    EXPECT_FALSE(entry->permanent);
}

TEST(FindOrScanImagePart, ATimeoutOfAContainerWithNoDigestIsKeptUnderItsIdOnTheThirdPass)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;
    const auto timedOut = [](ImageContentCache::Entry& entry)
    {
        entry.timed_out = true;
    };

    for (std::size_t pass = 1; pass < ImageContentCache::MAX_TIMED_OUT_READS; ++pass)
    {
        cache.beginPass();
        static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut, "", "c1"));
    }
    EXPECT_EQ(cache.size(), 0U) << "not before the third pass";
    EXPECT_EQ(scans, 2);

    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut, "", "c1"));
    EXPECT_EQ(cache.size(), 1U) << "the third pass in a row is kept, under the container's id";
    EXPECT_EQ(scans, 3);

    cache.beginPass();
    const auto hit = FindOrScanFailing(cache, root, scans, timedOut, "", "c1");
    EXPECT_EQ(scans, 3) << "and the reader does not hang on it again";
    EXPECT_FALSE(hit->complete);

    cache.beginPass();
    static_cast<void>(FindOrScanFailing(cache, root, scans, timedOut, "", "c2"));
    EXPECT_EQ(scans, 4) << "another container has its own run";
}

TEST(FindOrScanImagePart, AContainerWithNoDigestIsNeverCachedWhenItsScansAreFine)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;

    const auto scan = [&scans](ImageContentCache::Entry& entry)
    {
        ++scans;
        entry.complete = true;
    };

    for (int pass = 0; pass < 3; ++pass)
    {
        cache.beginPass();
        static_cast<void>(FindOrScanImagePart(cache, "", ImagePart::packages, root.at(""), scan, "c1"));
    }

    EXPECT_EQ(scans, 3);
    EXPECT_EQ(cache.size(), 0U);
}

TEST(ImageContentCache, AnEmptyKeyNeverCountsTimeouts)
{
    ImageContentCache cache;

    for (std::size_t i = 0; i < ImageContentCache::MAX_TIMED_OUT_READS + 1; ++i)
    {
        EXPECT_FALSE(cache.noteTimedOutRead(""));
    }
}

TEST(FindOrScanImagePart, ACompleteScanIsStillCached)
{
    ImageContentCache cache;
    TempRootfs root;
    root.write("var/lib/dpkg/status", "Package: a");
    int scans = 0;

    const auto scan = [&scans](ImageContentCache::Entry& entry)
    {
        ++scans;
        entry.complete = true;
    };

    static_cast<void>(FindOrScanImagePart(cache, "sha256:a", ImagePart::packages, root.at(""), scan));
    EXPECT_TRUE(FindOrScanImagePart(cache, "sha256:a", ImagePart::packages, root.at(""), scan)->complete);
    EXPECT_EQ(scans, 1);
    EXPECT_EQ(cache.size(), 1U);
}
