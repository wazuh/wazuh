#include "package_scanner.hpp"

#include "packageDbParser.hpp"

#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

using wazuh::container_baseline::CollectPackageDbFiles;
using wazuh::container_baseline::FileReadStatus;
using wazuh::container_baseline::MAX_PACKAGE_DB_SIZE;
using wazuh::container_baseline::MAX_STATUS_D_ENTRIES;
using wazuh::container_baseline::OpenInRoot;
using wazuh::container_baseline::PackageBaselineRow;
using wazuh::container_baseline::ReadRegularFile;
using wazuh::container_baseline::ScanLogLevel;
using wazuh::container_baseline::ScanRootfsPackages;
using wazuh::container_baseline::SetPackageScanStopping;
using wazuh::container_baseline::SetScanLogSink;
using wazuh::container_baseline::ToBaselineRow;

namespace {

constexpr auto kBash =
    "Package: bash\n"
    "Status: install ok installed\n"
    "Priority: required\n"
    "Section: shells\n"
    "Installed-Size: 1864\n"
    "Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n"
    "Architecture: amd64\n"
    "Version: 1:5.2.21-2ubuntu4\n"
    "Description: GNU Bourne Again SHell\n"
    " Bash is an sh-compatible command language interpreter.\n";

constexpr auto kBaseFiles =
    "Package: base-files\n"
    "Architecture: amd64\n"
    "Version: 12.4+deb12u15\n"
    "Maintainer: Santiago Vila <sanvila@debian.org>\n"
    "Installed-Size: 341\n"
    "Description: Debian base system miscellaneous files\n";

constexpr auto kMusl =
    "C:Q1qKcZ+j23xssAXmgQhkOO8dHnbWw=\n"
    "P:musl\n"
    "V:1.2.4-r2\n"
    "A:x86_64\n"
    "S:383152\n"
    "I:622592\n"
    "T:the musl c library (libc) implementation\n"
    "o:musl\n"
    "m:Timo Teräs <timo.teras@iki.fi>\n"
    "t:1689211875\n";

// The Berkeley DB hash magic (0x00061561) at the offset the parser looks for it; nothing else of a database.
const std::string kBerkeleyHashHeader = std::string(12, '\0') + std::string("\x00\x06\x15\x61", 4) + std::string(4080, '\0');

class PackageScannerTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            char tmpl[] = "/tmp/cbaseline_pkg_test_XXXXXX";
            root_ = ::mkdtemp(tmpl);
            ASSERT_FALSE(root_.empty());

            SetScanLogSink([this](ScanLogLevel level, const std::string& message) {
                logs_.emplace_back(level, message);
            });
        }

        void TearDown() override
        {
            SetScanLogSink({});
            SetPackageScanStopping(false);
            std::filesystem::remove_all(root_);
        }

        void Write(const std::string& rel_path, const std::string& content)
        {
            const auto full = std::filesystem::path{root_} / rel_path;
            std::filesystem::create_directories(full.parent_path());
            std::ofstream{full, std::ios::binary} << content;
        }

        void WriteOverTheCap(const std::string& rel_path, std::uintmax_t size = MAX_PACKAGE_DB_SIZE + 1)
        {
            Write(rel_path, "");
            std::filesystem::resize_file(std::filesystem::path{root_} / rel_path, size);
        }

        [[nodiscard]] bool Logged(ScanLogLevel level, const std::string& fragment) const
        {
            return std::any_of(logs_.begin(), logs_.end(), [&](const auto& log) {
                return log.first == level && log.second.find(fragment) != std::string::npos;
            });
        }

        static const PackageBaselineRow* Find(const std::vector<PackageBaselineRow>& rows, const std::string& name)
        {
            const auto it = std::find_if(rows.begin(), rows.end(), [&](const auto& row) { return row.name == name; });
            return it == rows.end() ? nullptr : &*it;
        }

        [[nodiscard]] std::string AllLogs() const
        {
            std::string all;
            for (const auto& log : logs_) all += log.second + "\n";
            return all;
        }

        std::string root_;
        std::vector<std::pair<ScanLogLevel, std::string>> logs_;
};

/// A Berkeley DB read whose child ends in `status`, as a failure of the machine.
PackageDb::BerkeleyDbOptions ChildExitingWith(int status)
{
    PackageDb::BerkeleyDbOptions options;
    options.child = [status](const std::string&, const std::string&) -> std::string {
        _exit(status);
    };
    return options;
}

/// A Berkeley DB read that hangs, with a deadline too long to be what ends the test.
PackageDb::BerkeleyDbOptions HangingChild()
{
    PackageDb::BerkeleyDbOptions options;
    options.deadline = std::chrono::seconds{60};
    options.child = [](const std::string&, const std::string&) -> std::string {
        for (;;) {
            ::pause();
        }
    };
    return options;
}

std::string ReadAll(int fd)
{
    std::string content;
    EXPECT_EQ(ReadRegularFile(fd, 1024, content), FileReadStatus::Ok);
    return content;
}

} // namespace

using CollectPackageDbFilesTest = PackageScannerTest;
using OpenInRootTest            = PackageScannerTest;
using ScanRootfsPackagesTest    = PackageScannerTest;

TEST_F(OpenInRootTest, SymlinksThatStayInsideTheRootResolveAgainstIt)
{
    Write("data/file", "inside");
    std::filesystem::create_symlink("data/file", std::filesystem::path{root_} / "rel");
    std::filesystem::create_symlink("/data/file", std::filesystem::path{root_} / "abs");
    std::filesystem::create_symlink("/data", std::filesystem::path{root_} / "dir");
    std::filesystem::create_symlink("data", std::filesystem::path{root_} / "dir_rel");
    std::filesystem::create_directories(std::filesystem::path{root_} / "a/b");
    std::filesystem::create_symlink("../../data/file", std::filesystem::path{root_} / "a/b/up");

    const int rootFd = ::open(root_.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    ASSERT_GE(rootFd, 0);

    for (const bool walk : {false, true}) {
        for (const auto* path : {"data/file", "rel", "abs", "dir/file", "dir_rel/file", "a/b/up", "/data//./file"}) {
            const int fd = OpenInRoot(rootFd, path, O_RDONLY, walk);
            ASSERT_GE(fd, 0) << path << " walk=" << walk << ": " << std::strerror(errno);
            EXPECT_EQ(ReadAll(fd), "inside") << path << " walk=" << walk;
            ::close(fd);
        }
    }
    ::close(rootFd);
}

TEST_F(OpenInRootTest, NothingResolvesOutsideTheRoot)
{
    // The host has a file at the very path every one of these names; the container has none.
    char tmpl[] = "/tmp/cbaseline_pkg_host_XXXXXX";
    const std::string host = ::mkdtemp(tmpl);
    std::ofstream{host + "/secret"} << "host";

    std::filesystem::create_symlink(host + "/secret", std::filesystem::path{root_} / "absolute");
    std::filesystem::create_symlink("../../../../../../.." + host + "/secret", std::filesystem::path{root_} / "dotdot");
    std::filesystem::create_symlink("/proc/self/exe", std::filesystem::path{root_} / "magic");

    const int rootFd = ::open(root_.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    ASSERT_GE(rootFd, 0);

    for (const bool walk : {false, true}) {
        for (const auto* path : {"absolute", "dotdot", "magic", "dotdot/../../x"}) {
            const int fd = OpenInRoot(rootFd, path, O_RDONLY, walk);
            if (fd >= 0) ::close(fd);
            EXPECT_EQ(fd, -1) << path << " walk=" << walk;
        }
    }

    // ".." at the root stays at the root: the directory is the container's own.
    struct stat inRoot {};
    struct stat opened {};
    ASSERT_EQ(::fstat(rootFd, &inRoot), 0);
    for (const bool walk : {false, true}) {
        const int fd = OpenInRoot(rootFd, "../../../..", O_RDONLY | O_DIRECTORY, walk);
        ASSERT_GE(fd, 0) << "walk=" << walk;
        ASSERT_EQ(::fstat(fd, &opened), 0);
        EXPECT_EQ(opened.st_ino, inRoot.st_ino) << "walk=" << walk;
        ::close(fd);
    }
    ::close(rootFd);
    std::filesystem::remove_all(host);
}

TEST_F(OpenInRootTest, ASymlinkLoopAndAMissingFileFailWithTheirOwnErrors)
{
    std::filesystem::create_symlink("b", std::filesystem::path{root_} / "a");
    std::filesystem::create_symlink("a", std::filesystem::path{root_} / "b");

    const int rootFd = ::open(root_.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    ASSERT_GE(rootFd, 0);

    for (const bool walk : {false, true}) {
        EXPECT_EQ(OpenInRoot(rootFd, "a", O_RDONLY, walk), -1);
        EXPECT_EQ(errno, ELOOP) << "walk=" << walk;
        EXPECT_EQ(OpenInRoot(rootFd, "missing/file", O_RDONLY, walk), -1);
        EXPECT_EQ(errno, ENOENT) << "walk=" << walk;
    }
    ::close(rootFd);
}

#if defined(__x86_64__) || defined(__aarch64__)
// A seccomp profile that answers EPERM for what it does not list: the open must still work, through the walk.
TEST_F(OpenInRootTest, AFilterThatRefusesOpenat2WithEpermFallsBackToTheWalk)
{
    Write("etc/os", "inside");
    std::filesystem::create_symlink("/etc/os", std::filesystem::path{root_} / "link");

    const pid_t child = ::fork();
    ASSERT_GE(child, 0);

    if (child == 0) {
        constexpr unsigned int kSysOpenat2 = 437;
        sock_filter filter[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kSysOpenat2, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        sock_fprog program{static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0])), filter};

        if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) ::_exit(2);
        if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0) ::_exit(2);

        const int rootFd = ::open(root_.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (rootFd < 0) ::_exit(3);

        for (int attempt = 0; attempt < 2; ++attempt) {
            const int fd = OpenInRoot(rootFd, "link", O_RDONLY);
            if (fd < 0) ::_exit(4);
            char buffer[8] = {};
            const bool matches = ::read(fd, buffer, sizeof(buffer) - 1) == 6 && std::string{buffer} == "inside";
            ::close(fd);
            if (!matches) ::_exit(5);
        }
        ::_exit(0);
    }

    int status = 0;
    ASSERT_EQ(::waitpid(child, &status, 0), child);
    ASSERT_TRUE(WIFEXITED(status));
    if (WEXITSTATUS(status) == 2) GTEST_SKIP() << "seccomp is not available here";
    EXPECT_EQ(WEXITSTATUS(status), 0) << "exit " << WEXITSTATUS(status);
}
#endif

TEST_F(OpenInRootTest, AFifoIsOpenedWithoutBlocking)
{
    ASSERT_EQ(::mkfifo((root_ + "/fifo").c_str(), 0600), 0);
    const int rootFd = ::open(root_.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    ASSERT_GE(rootFd, 0);

    for (const bool walk : {false, true}) {
        const int fd = OpenInRoot(rootFd, "fifo", O_RDONLY, walk);
        ASSERT_GE(fd, 0) << "walk=" << walk;
        std::string content;
        EXPECT_EQ(ReadRegularFile(fd, 1024, content), FileReadStatus::NotRegular);
        ::close(fd);
    }
    ::close(rootFd);
}

TEST_F(OpenInRootTest, ReadRegularFileBoundsTheReadAndReportsFailure)
{
    Write("f", std::string(100, 'x'));
    const auto path = root_ + "/f";
    std::string content;

    int fd = ::open(path.c_str(), O_RDONLY);
    EXPECT_EQ(ReadRegularFile(fd, 100, content), FileReadStatus::Ok) << "exactly the cap";
    EXPECT_EQ(content.size(), 100u);
    ::close(fd);

    fd = ::open(path.c_str(), O_RDONLY);
    EXPECT_EQ(ReadRegularFile(fd, 99, content), FileReadStatus::TooLarge);
    EXPECT_TRUE(content.empty());
    ::close(fd);

    fd = ::open(root_.c_str(), O_RDONLY | O_DIRECTORY);
    EXPECT_EQ(ReadRegularFile(fd, 100, content), FileReadStatus::NotRegular);
    ::close(fd);

    fd = ::open(path.c_str(), O_WRONLY);
    EXPECT_EQ(ReadRegularFile(fd, 100, content), FileReadStatus::Failed) << "a read(2) error is not an empty file";
    EXPECT_EQ(errno, EBADF);
    ::close(fd);

    Write("empty", "");
    fd = ::open((root_ + "/empty").c_str(), O_RDONLY);
    EXPECT_EQ(ReadRegularFile(fd, 100, content), FileReadStatus::Ok);
    EXPECT_TRUE(content.empty());
    ::close(fd);
}

TEST_F(CollectPackageDbFilesTest, EmptyRootfsHasNoFiles)
{
    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_TRUE(collected.files.empty());
    EXPECT_TRUE(collected.complete);
}

TEST_F(CollectPackageDbFilesTest, KeysAreRelativeInImagePaths)
{
    Write("var/lib/dpkg/status", kBash);

    const auto files = CollectPackageDbFiles(root_).files;
    ASSERT_EQ(files.size(), 1u);
    EXPECT_EQ(files.begin()->first, "var/lib/dpkg/status");
    EXPECT_EQ(files.begin()->second, kBash);
}

TEST_F(CollectPackageDbFilesTest, ReadsEveryLocationTheParserKnows)
{
    for (const auto& location : PackageDb::databaseLocations()) {
        std::filesystem::remove_all(root_);
        Write(location.path, "content");

        const auto files = CollectPackageDbFiles(root_).files;
        ASSERT_EQ(files.size(), 1u) << location.path;
        EXPECT_EQ(files.begin()->first, location.path);
    }
}

TEST_F(CollectPackageDbFilesTest, StatusDEntriesAreReadAndChecksumSidecarsAreNot)
{
    Write("var/lib/dpkg/status.d/base-files", kBaseFiles);
    Write("var/lib/dpkg/status.d/base-files.md5sums", "d41d8cd98f00b204e9800998ecf8427e  usr/share/x\n");
    Write("var/lib/dpkg/status.d/nested/ignored", "x");

    const auto files = CollectPackageDbFiles(root_).files;
    ASSERT_EQ(files.size(), 1u);
    EXPECT_EQ(files.begin()->first, "var/lib/dpkg/status.d/base-files");
}

TEST_F(CollectPackageDbFilesTest, StatusAndStatusDAreBothCollected)
{
    Write("var/lib/dpkg/status", kBash);
    Write("var/lib/dpkg/status.d/base-files", kBaseFiles);

    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_EQ(collected.files.size(), 2u);
    EXPECT_TRUE(collected.complete);
}

TEST_F(CollectPackageDbFilesTest, OnlyTheFirstLocationOfAFormatIsRead)
{
    Write("lib/apk/db/installed", kMusl);
    Write("usr/lib/apk/db/installed", kMusl);
    Write("var/lib/rpm/rpmdb.sqlite", "sqlite");
    Write("var/lib/rpm/Packages", "stale bdb");

    const auto files = CollectPackageDbFiles(root_).files;
    EXPECT_EQ(files.size(), 2u);
    EXPECT_EQ(files.count("lib/apk/db/installed"), 1u);
    EXPECT_EQ(files.count("var/lib/rpm/rpmdb.sqlite"), 1u);
}

TEST_F(CollectPackageDbFilesTest, ADirectoryWhereADatabaseShouldBeIsNotRead)
{
    std::filesystem::create_directories(std::filesystem::path{root_} / "var/lib/dpkg/status");

    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_TRUE(collected.files.empty());
    EXPECT_TRUE(collected.complete);
}

TEST_F(CollectPackageDbFilesTest, AFifoWhereADatabaseShouldBeIsNeitherOpenedBlockingNorAFailure)
{
    std::filesystem::create_directories(std::filesystem::path{root_} / "var/lib/dpkg");
    ASSERT_EQ(::mkfifo((root_ + "/var/lib/dpkg/status").c_str(), 0600), 0);

    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_TRUE(collected.files.empty());
    EXPECT_TRUE(collected.complete);
}

TEST_F(CollectPackageDbFilesTest, ADatabaseOverTheSizeCapIsAFailedReadAndNoOlderLocationStandsInForIt)
{
    WriteOverTheCap("lib/apk/db/installed");
    Write("usr/lib/apk/db/installed", kMusl);

    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_TRUE(collected.files.empty());
    EXPECT_FALSE(collected.complete);
    EXPECT_FALSE(collected.retry) << "the file is what it is: every scan finds it over the cap";
    EXPECT_TRUE(Logged(ScanLogLevel::Warning, "larger than the supported size"));
}

TEST_F(CollectPackageDbFilesTest, ASymlinkLoopWhereADatabaseShouldBeIsAFailedReadThatIsNotRetried)
{
    std::filesystem::create_directories(std::filesystem::path{root_} / "var/lib/dpkg");
    std::filesystem::create_symlink("b", std::filesystem::path{root_} / "var/lib/dpkg/status");
    std::filesystem::create_symlink("status", std::filesystem::path{root_} / "var/lib/dpkg/b");

    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_TRUE(collected.files.empty());
    EXPECT_FALSE(collected.complete);
    EXPECT_FALSE(collected.retry);
}

TEST_F(CollectPackageDbFilesTest, ADatabaseTheMachineRefusesToOpenIsAFailedReadThatIsRetried)
{
    if (::geteuid() == 0) GTEST_SKIP() << "root opens a mode 000 file";

    Write("var/lib/dpkg/status", kBash);
    ASSERT_EQ(::chmod((root_ + "/var/lib/dpkg/status").c_str(), 0), 0);

    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_TRUE(collected.files.empty());
    EXPECT_FALSE(collected.complete);
    EXPECT_TRUE(collected.retry);
}

TEST_F(CollectPackageDbFilesTest, AStaleBerkeleyDatabaseDoesNotStandInForAnUnreadableSqliteOne)
{
    WriteOverTheCap("var/lib/rpm/rpmdb.sqlite");
    Write("var/lib/rpm/Packages", "stale");

    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_TRUE(collected.files.empty());
    EXPECT_FALSE(collected.complete);
}

TEST_F(CollectPackageDbFilesTest, ARootThatCannotBeOpenedIsIncomplete)
{
    const auto collected = CollectPackageDbFiles(root_ + "/absent");
    EXPECT_TRUE(collected.files.empty());
    EXPECT_FALSE(collected.complete);
    EXPECT_TRUE(collected.retry) << "the container may be back, or the next one may be readable";
}

TEST_F(CollectPackageDbFilesTest, StatusDOverTheSizeCapIsDroppedAsAWhole)
{
    Write("var/lib/dpkg/status.d/small", kBaseFiles);
    WriteOverTheCap("var/lib/dpkg/status.d/big", MAX_PACKAGE_DB_SIZE + 1);

    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_TRUE(collected.files.empty());
    EXPECT_FALSE(collected.complete);
    EXPECT_FALSE(collected.retry);
    EXPECT_TRUE(Logged(ScanLogLevel::Warning, "larger than the supported size"));
}

TEST_F(CollectPackageDbFilesTest, StatusDWithMoreEntriesThanTheFingerprintCoversIsDroppedAsAWhole)
{
    Write("var/lib/dpkg/status", kBash);
    for (std::size_t i = 0; i <= MAX_STATUS_D_ENTRIES; ++i) {
        Write("var/lib/dpkg/status.d/p" + std::to_string(i), kBaseFiles);
    }

    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_EQ(collected.files.size(), 1u) << "only `status`";
    EXPECT_FALSE(collected.complete);
    EXPECT_FALSE(collected.retry);
    EXPECT_TRUE(Logged(ScanLogLevel::Warning, "more entries than the supported number"));
}

TEST_F(CollectPackageDbFilesTest, StatusDWithExactlyTheBoundIsRead)
{
    for (std::size_t i = 0; i < MAX_STATUS_D_ENTRIES; ++i) {
        Write("var/lib/dpkg/status.d/p" + std::to_string(i), kBaseFiles);
    }

    const auto collected = CollectPackageDbFiles(root_);
    EXPECT_EQ(collected.files.size(), MAX_STATUS_D_ENTRIES);
    EXPECT_TRUE(collected.complete);
}

TEST_F(CollectPackageDbFilesTest, ASymlinkedDatabaseDirectoryResolvesInsideTheContainerRoot)
{
    // rpm's Fedora layout: /var/lib/rpm is a link to the real directory, relative or absolute.
    for (const auto* target : {"../../usr/lib/sysimage/rpm", "/usr/lib/sysimage/rpm"}) {
        std::filesystem::remove_all(root_);
        Write("usr/lib/sysimage/rpm/rpmdb.sqlite", "inside");
        std::filesystem::create_directories(std::filesystem::path{root_} / "var/lib");
        std::filesystem::create_symlink(target, std::filesystem::path{root_} / "var/lib/rpm");

        const auto collected = CollectPackageDbFiles(root_);
        ASSERT_EQ(collected.files.size(), 1u) << target;
        EXPECT_EQ(collected.files.begin()->second, "inside") << target;
        EXPECT_TRUE(collected.complete);
    }
}

TEST_F(CollectPackageDbFilesTest, AnAbsoluteSymlinkIsNotResolvedAgainstTheHost)
{
    // The host has a file at the very path the link names; the container has none.
    char tmpl[] = "/tmp/cbaseline_pkg_host_XXXXXX";
    const std::string host = ::mkdtemp(tmpl);
    std::ofstream{host + "/status"} << kBash;

    std::filesystem::create_directories(std::filesystem::path{root_} / "var/lib/dpkg");
    std::filesystem::create_symlink(host + "/status", std::filesystem::path{root_} / "var/lib/dpkg/status");

    EXPECT_TRUE(CollectPackageDbFiles(root_).files.empty());
    std::filesystem::remove_all(host);
}

TEST(ToBaselineRow, MapsEveryFieldTheRowStores)
{
    PackageDb::Package package;
    package.name = "bash";
    package.version = "1:5.2.21-2";
    package.architecture = "amd64";
    package.type = PackageDb::FORMAT_RPM;
    package.vendor = "Vendor";
    package.installed = "2026-12-14T09:02:32.000Z";
    package.category = "shells";
    package.description = "GNU Bourne Again SHell";
    package.source = "bash-5.2.21-2.src.rpm";
    package.size = 1908736;

    const auto row = ToBaselineRow(std::move(package));
    EXPECT_EQ(row.name, "bash");
    EXPECT_EQ(row.version, "1:5.2.21-2");
    EXPECT_EQ(row.architecture, "amd64");
    EXPECT_EQ(row.format, "rpm");
    EXPECT_EQ(row.vendor, "Vendor");
    EXPECT_EQ(row.install_time, "2026-12-14T09:02:32.000Z");
    EXPECT_EQ(row.category, "shells");
    EXPECT_EQ(row.description, "GNU Bourne Again SHell");
    EXPECT_EQ(row.source, "bash-5.2.21-2.src.rpm");
    EXPECT_EQ(row.size, 1908736);
}

TEST_F(ScanRootfsPackagesTest, MissingRootfsYieldsEmptyAndIncomplete)
{
    const auto result = ScanRootfsPackages(root_ + "/absent");
    EXPECT_TRUE(result.rows.empty());
    EXPECT_FALSE(result.complete);
    EXPECT_TRUE(result.retry);
    EXPECT_TRUE(wazuh::container_baseline::ScanContainerPackages(-1).rows.empty());
}

TEST_F(ScanRootfsPackagesTest, AnImageWithNoDatabaseIsEmptyAndComplete)
{
    const auto result = ScanRootfsPackages(root_);
    EXPECT_TRUE(result.rows.empty());
    EXPECT_TRUE(result.complete);
    EXPECT_FALSE(result.retry);
    EXPECT_FALSE(result.timed_out);
}

TEST_F(ScanRootfsPackagesTest, ReadsDpkgWithEpochAndSizeInBytes)
{
    Write("var/lib/dpkg/status", kBash);

    const auto result = ScanRootfsPackages(root_);
    EXPECT_TRUE(result.complete);
    const auto& rows = result.rows;
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].name, "bash");
    EXPECT_EQ(rows[0].version, "1:5.2.21-2ubuntu4");
    EXPECT_EQ(rows[0].architecture, "amd64");
    EXPECT_EQ(rows[0].size, 1864 * 1024);
    EXPECT_EQ(rows[0].category, "shells");
    EXPECT_EQ(rows[0].format, "deb");
    EXPECT_EQ(rows[0].description, "GNU Bourne Again SHell"); // the synopsis line only.
}

TEST_F(ScanRootfsPackagesTest, DpkgStatusAndStatusDAreMerged)
{
    Write("var/lib/dpkg/status", kBash);
    Write("var/lib/dpkg/status.d/base-files", kBaseFiles);
    Write("var/lib/dpkg/status.d/base-files.md5sums", "not a package\n");

    const auto rows = ScanRootfsPackages(root_).rows;
    ASSERT_EQ(rows.size(), 2u);
    EXPECT_NE(Find(rows, "bash"), nullptr);
    EXPECT_NE(Find(rows, "base-files"), nullptr);
}

TEST_F(ScanRootfsPackagesTest, DistrolessStatusDEntryWithoutStatusLineIsInstalled)
{
    Write("var/lib/dpkg/status.d/base-files", kBaseFiles);

    const auto rows = ScanRootfsPackages(root_).rows;
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].name, "base-files");
    EXPECT_EQ(rows[0].version, "12.4+deb12u15");
}

TEST_F(ScanRootfsPackagesTest, ReadsApkFromEitherLocation)
{
    for (const auto* path : {"lib/apk/db/installed", "usr/lib/apk/db/installed"}) {
        std::filesystem::remove_all(root_);
        Write(path, kMusl);

        const auto rows = ScanRootfsPackages(root_).rows;
        ASSERT_EQ(rows.size(), 1u) << path;
        EXPECT_EQ(rows[0].name, "musl");
        EXPECT_EQ(rows[0].version, "1.2.4-r2");
        EXPECT_EQ(rows[0].architecture, "x86_64");
        EXPECT_EQ(rows[0].size, 622592);
        EXPECT_EQ(rows[0].vendor, "Timo Teräs <timo.teras@iki.fi>");
        EXPECT_EQ(rows[0].source, "musl");
        EXPECT_EQ(rows[0].format, "apk");
    }
}

TEST_F(ScanRootfsPackagesTest, AnUnreadableDatabaseIsLoggedIncompleteAndTheOthersAreStillRead)
{
    Write("var/lib/dpkg/status", kBash);
    Write("var/lib/rpm/rpmdb.sqlite", "this is not a database");

    const auto result = ScanRootfsPackages(root_);
    ASSERT_EQ(result.rows.size(), 1u);
    EXPECT_EQ(result.rows[0].name, "bash");
    EXPECT_FALSE(result.complete) << "a damaged database is not an image with no packages";
    EXPECT_FALSE(result.retry) << "and the next scan finds it as damaged";
    EXPECT_FALSE(result.timed_out);
    EXPECT_TRUE(Logged(ScanLogLevel::Warning, "var/lib/rpm/rpmdb.sqlite"));
    EXPECT_TRUE(Logged(ScanLogLevel::Warning, "the rpm database could not be read as SQLite or NDB"));
}

TEST_F(ScanRootfsPackagesTest, ADatabaseOverTheSizeCapIsIncomplete)
{
    WriteOverTheCap("lib/apk/db/installed");

    const auto result = ScanRootfsPackages(root_);
    EXPECT_TRUE(result.rows.empty());
    EXPECT_FALSE(result.complete);
    EXPECT_FALSE(result.retry);
}

TEST_F(ScanRootfsPackagesTest, ABerkeleyDatabaseThatLibdbRejectsIsLoggedWithItsReason)
{
    Write("var/lib/rpm/Packages", kBerkeleyHashHeader);

    const auto result = ScanRootfsPackages(root_);
    EXPECT_TRUE(result.rows.empty());
    EXPECT_FALSE(result.complete);
    EXPECT_FALSE(result.retry) << "libdb's refusal is the file's, not the machine's";
    EXPECT_FALSE(result.timed_out);
    EXPECT_TRUE(Logged(ScanLogLevel::Warning, "var/lib/rpm/Packages"));
    EXPECT_TRUE(Logged(ScanLogLevel::Warning, "Failed to open database")) << "libdb's own refusal, not a failure to start the read: " << AllLogs();
}

TEST_F(ScanRootfsPackagesTest, AChildTheMachineKilledIsLoggedAndIncomplete)
{
    Write("var/lib/rpm/Packages", kBerkeleyHashHeader);
    const auto options = ChildExitingWith(PackageDb::detail::CHILD_EXIT_UNREADABLE);

    const auto result = ScanRootfsPackages(root_, &options);
    EXPECT_TRUE(result.rows.empty());
    EXPECT_FALSE(result.complete);
    EXPECT_TRUE(result.retry) << "no account to read as is the machine's";
    EXPECT_FALSE(result.timed_out);
    EXPECT_TRUE(Logged(ScanLogLevel::Warning, "var/lib/rpm/Packages"));
}

TEST_F(ScanRootfsPackagesTest, ADatabaseThatHangsTheReaderPastItsDeadlineIsATimeoutNotARetry)
{
    Write("var/lib/rpm/Packages", kBerkeleyHashHeader);
    auto options     = HangingChild();
    options.deadline = std::chrono::milliseconds{300};

    const auto result = ScanRootfsPackages(root_, &options);
    EXPECT_TRUE(result.rows.empty());
    EXPECT_FALSE(result.complete);
    EXPECT_TRUE(result.timed_out);
    EXPECT_FALSE(result.retry) << "bounded by the caller's count of timeouts, not retried forever";
    EXPECT_TRUE(Logged(ScanLogLevel::Warning, "timed out"));
}

TEST_F(ScanRootfsPackagesTest, AnAlreadyRequestedStopMakesTheResultIncompleteWithoutAWarning)
{
    Write("var/lib/dpkg/status", kBash);
    SetPackageScanStopping(true);

    const auto result = ScanRootfsPackages(root_);
    EXPECT_FALSE(result.complete);
    EXPECT_TRUE(result.retry) << "a stop is not the image's";
    EXPECT_FALSE(Logged(ScanLogLevel::Warning, "could not be read"));
}

TEST_F(ScanRootfsPackagesTest, AStopCancelsTheHungBerkeleyReadThroughTheOptionsItIsPassed)
{
    Write("var/lib/rpm/Packages", kBerkeleyHashHeader);
    const auto options = HangingChild(); // 60 s deadline: only options.stop can end it sooner.

    std::thread stopper{[] {
        std::this_thread::sleep_for(std::chrono::milliseconds{300});
        SetPackageScanStopping(true);
    }};

    const auto begin  = std::chrono::steady_clock::now();
    const auto result = ScanRootfsPackages(root_, &options);
    const auto took   = std::chrono::steady_clock::now() - begin;
    stopper.join();

    EXPECT_LT(took, std::chrono::seconds{10});
    EXPECT_TRUE(result.rows.empty());
    EXPECT_FALSE(result.complete);
    EXPECT_TRUE(result.retry);
    EXPECT_FALSE(Logged(ScanLogLevel::Warning, "could not be read")) << "a cancel is not a finding about the database";
}
