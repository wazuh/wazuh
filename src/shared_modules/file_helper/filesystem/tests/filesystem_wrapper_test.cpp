#include <gtest/gtest.h>

#include <filesystem_wrapper.hpp>

#include <chrono>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <optional>
#include <fstream>
#include <string>
#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#endif

namespace
{
    void writeFile(const std::filesystem::path& path, std::size_t bytes)
    {
        std::ofstream out {path, std::ios::binary | std::ios::trunc};
        out << std::string(bytes, 'x');
    }
} // namespace

class FileSystemWrapperTest : public ::testing::Test
{
    protected:
        std::filesystem::path m_root;
        file_system::FileSystemWrapper m_fs;

        void SetUp() override
        {
            // std::filesystem rather than mkdtemp: the suite is also built for the Windows
            // agent, where mkdtemp does not exist and /tmp is not a path.
            const auto base {std::filesystem::temp_directory_path()};
            std::error_code ec;

            for (int attempt = 0; attempt < 100; ++attempt)
            {
                const auto unique
                {
                    std::chrono::steady_clock::now().time_since_epoch().count() + attempt
                };
                const auto candidate {base / ("fswraptest_" + std::to_string(unique))};

                if (std::filesystem::create_directory(candidate, ec) && !ec)
                {
                    m_root = candidate;
                    return;
                }
            }

            FAIL() << "could not create a unique temporary directory under " << base;
        }

        void TearDown() override
        {
            std::error_code ec;
            std::filesystem::remove_all(m_root, ec);
        }
};

TEST_F(FileSystemWrapperTest, FileSizeReturnsRealSize)
{
    const auto filePath = m_root / "a.txt";
    writeFile(filePath, 123);

    EXPECT_EQ(m_fs.file_size(filePath), 123u);
}

TEST_F(FileSystemWrapperTest, FileSizeMissingFileReturnsZero)
{
    EXPECT_EQ(m_fs.file_size(m_root / "does_not_exist"), 0u);
}

TEST_F(FileSystemWrapperTest, FileSizeOnDirectoryReturnsZero)
{
    EXPECT_EQ(m_fs.file_size(m_root), 0u);
}

TEST_F(FileSystemWrapperTest, DirectorySizeMissingDirectoryReturnsNoValue)
{
    EXPECT_EQ(m_fs.directory_size(m_root / "does_not_exist", 1000, std::chrono::milliseconds(1000)), std::nullopt);
}

TEST_F(FileSystemWrapperTest, DirectorySizeOnFileReturnsNoValue)
{
    const auto filePath = m_root / "a.txt";
    writeFile(filePath, 10);

    EXPECT_EQ(m_fs.directory_size(filePath, 1000, std::chrono::milliseconds(1000)), std::nullopt);
}

TEST_F(FileSystemWrapperTest, DirectorySizeSumsNestedFiles)
{
    std::filesystem::create_directories(m_root / "sub" / "deeper");
    writeFile(m_root / "one.bin", 10);
    writeFile(m_root / "sub" / "two.bin", 20);
    writeFile(m_root / "sub" / "deeper" / "three.bin", 30);

    EXPECT_EQ(m_fs.directory_size(m_root, 1000, std::chrono::milliseconds(1000)), 60u);
}

TEST_F(FileSystemWrapperTest, DirectorySizeEntryCapReturnsNoValue)
{
    writeFile(m_root / "one.bin", 10);
    writeFile(m_root / "two.bin", 20);
    writeFile(m_root / "three.bin", 30);

    // Only one entry allowed, but the directory holds three: the cap must be hit before
    // any of them is summed.
    EXPECT_EQ(m_fs.directory_size(m_root, 1, std::chrono::milliseconds(1000)), std::nullopt);
}

TEST_F(FileSystemWrapperTest, DirectorySizeDeadlineReturnsNoValue)
{
    writeFile(m_root / "one.bin", 10);

    // A negative deadline is already exceeded before the first entry is inspected,
    // regardless of how fast the walk runs.
    EXPECT_EQ(m_fs.directory_size(m_root, 1000, std::chrono::milliseconds(-1)), std::nullopt);
}

TEST_F(FileSystemWrapperTest, DirectorySizeNeverReturnsPartialSum)
{
    writeFile(m_root / "one.bin", 10);
    writeFile(m_root / "two.bin", 20);
    writeFile(m_root / "three.bin", 30);

    // The cap is hit on the second entry: a partial-sum implementation would report 10
    // (the first file alone). The contract requires no value at all, so the caller can tell
    // a failed measurement from a directory that genuinely holds nothing.
    const auto result = m_fs.directory_size(m_root, 1, std::chrono::milliseconds(1000));
    EXPECT_EQ(result, std::nullopt);
    EXPECT_NE(result, 10u);
    EXPECT_NE(result, 0u);
}

TEST_F(FileSystemWrapperTest, DirectorySizeCountsSymlinkedFileOnce)
{
    const auto realFile = m_root / "real.bin";
    writeFile(realFile, 42);

    std::error_code ec;
    std::filesystem::create_symlink(realFile, m_root / "alias.bin", ec);

    if (ec)
    {
        GTEST_SKIP() << "symbolic links are not permitted here: " << ec.message();
    }

    // The real file and its alias both resolve to the same 42 bytes. Following the alias
    // as if it were a regular file would double the total to 84.
    EXPECT_EQ(m_fs.directory_size(m_root, 1000, std::chrono::milliseconds(1000)), 42u);
}

TEST_F(FileSystemWrapperTest, DirectorySizeDoesNotFollowSymlinkedDirectory)
{
    std::filesystem::create_directories(m_root / "real_dir");
    writeFile(m_root / "real_dir" / "inside.bin", 55);

    std::error_code ec;
    std::filesystem::create_directory_symlink(m_root / "real_dir", m_root / "alias_dir", ec);

    if (ec)
    {
        GTEST_SKIP() << "symbolic links are not permitted here: " << ec.message();
    }

    // Following alias_dir would recurse into real_dir a second time and double the total.
    EXPECT_EQ(m_fs.directory_size(m_root, 1000, std::chrono::milliseconds(1000)), 55u);
}

TEST_F(FileSystemWrapperTest, DirectorySizeOfLinkedRootReturnsNoValue)
{
    std::filesystem::create_directories(m_root / "real_dir");
    writeFile(m_root / "real_dir" / "inside.bin", 55);

    std::error_code ec;
    std::filesystem::create_directory_symlink(m_root / "real_dir", m_root / "alias_dir", ec);

    if (ec)
    {
        GTEST_SKIP() << "symbolic links are not permitted here: " << ec.message();
    }

    // The link points at a tree that is not its own, as with a package installed by npm link
    EXPECT_EQ(m_fs.directory_size(m_root / "alias_dir", 1000, std::chrono::milliseconds(1000)), std::nullopt);
    EXPECT_TRUE(m_fs.is_symlink(m_root / "alias_dir"));
    EXPECT_FALSE(m_fs.is_symlink(m_root / "real_dir"));
}

TEST_F(FileSystemWrapperTest, LastWriteTimeOfNewDirectoryIsNow)
{
    std::filesystem::create_directories(m_root / "pkg");

    const auto modified {m_fs.last_write_time(m_root / "pkg")};

    ASSERT_TRUE(modified.has_value());
    EXPECT_LE(std::llabs(*modified - static_cast<int64_t>(std::time(nullptr))), 5);
}

TEST_F(FileSystemWrapperTest, LastWriteTimeFollowsTheModificationTime)
{
    const auto filePath {m_root / "file.bin"};
    writeFile(filePath, 1);

    const auto before {m_fs.last_write_time(filePath)};
    ASSERT_TRUE(before.has_value());

    // Moved back exactly one day; std::filesystem is only used here to set it
    std::filesystem::last_write_time(filePath, std::filesystem::last_write_time(filePath) - std::chrono::hours(24));

    EXPECT_EQ(m_fs.last_write_time(filePath), *before - 86400);
}

// Sets the modification time of path to seconds since the epoch, in UTC.
static bool setModificationTime(const std::filesystem::path& path, int64_t seconds)
{
#ifdef _WIN32
    const auto handle {CreateFileW(path.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr)};

    if (handle == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    const auto intervals {static_cast<uint64_t>(seconds + 11644473600LL) * 10000000ULL};
    FILETIME modified {static_cast<DWORD>(intervals & 0xFFFFFFFF), static_cast<DWORD>(intervals >> 32)};
    const auto set {SetFileTime(handle, nullptr, nullptr, &modified) != 0};
    CloseHandle(handle);
    return set;
#else
    struct timespec times[2] {};
    times[0].tv_sec = times[1].tv_sec = seconds;
    return ::utimensat(AT_FDCWD, path.c_str(), times, 0) == 0;
#endif
}

// A time set in winter and one set in summer read back exactly whatever season it is now: a reader
// that applies today's daylight saving offset would be an hour off for one of them. It catches that
// only on Windows with a daylight saving time zone, not under Wine on a UTC CI runner.
TEST_F(FileSystemWrapperTest, LastWriteTimeIsExactInBothDaylightSavingSeasons)
{
    std::filesystem::create_directories(m_root / "pkg");

    // 2026-01-15 and 2026-07-15, 12:00:00Z
    const int64_t seasons[] {1768478400LL, 1784116800LL};

    for (const auto seconds : seasons)
    {
        ASSERT_TRUE(setModificationTime(m_root / "pkg", seconds));
        EXPECT_EQ(m_fs.last_write_time(m_root / "pkg"), seconds);
    }
}

#ifndef _WIN32
TEST_F(FileSystemWrapperTest, LastWriteTimeAfterYear9999ReturnsNoValue)
{
    const auto filePath {m_root / "file.bin"};
    writeFile(filePath, 1);

    struct timespec times[2] {};
    times[0].tv_sec = times[1].tv_sec = 253402300800;
    struct stat info {};

    // ext4 and XFS clamp such a time; tmpfs, btrfs and ZFS keep it
    if (::utimensat(AT_FDCWD, filePath.c_str(), times, 0) != 0 || ::stat(filePath.c_str(), &info) != 0 ||
            info.st_mtime != 253402300800)
    {
        GTEST_SKIP() << "the file system cannot store a time after year 9999";
    }

    EXPECT_EQ(m_fs.last_write_time(filePath), std::nullopt);
}
#endif

TEST_F(FileSystemWrapperTest, LastWriteTimeOfMissingPathReturnsNoValue)
{
    EXPECT_EQ(m_fs.last_write_time(m_root / "does_not_exist"), std::nullopt);
}

TEST_F(FileSystemWrapperTest, LastWriteTimeOfLinkReturnsNoValue)
{
    std::filesystem::create_directories(m_root / "real_dir");

    std::error_code ec;
    std::filesystem::create_directory_symlink(m_root / "real_dir", m_root / "alias_dir", ec);

    if (ec)
    {
        GTEST_SKIP() << "symbolic links are not permitted here: " << ec.message();
    }

    // The link's target was installed at another time
    EXPECT_EQ(m_fs.last_write_time(m_root / "alias_dir"), std::nullopt);
    EXPECT_TRUE(m_fs.last_write_time(m_root / "real_dir").has_value());
}
