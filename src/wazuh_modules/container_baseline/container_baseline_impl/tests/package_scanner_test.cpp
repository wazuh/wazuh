#include "container_file.hpp"
#include "package_scanner.hpp"

#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

using wazuh::container_baseline::DetectPackageDbs;
using wazuh::container_baseline::PackageBaselineRow;
using wazuh::container_baseline::PackageDbFormat;
using wazuh::container_baseline::ParseApkBlock;
using wazuh::container_baseline::ScanContainerPackages;

TEST(ParseApkBlock, ParsesTypicalAlpineEntry)
{
    const std::vector<std::string> block = {
        "C:Q1qKcZ+j23xssAXmgQhkOO8dHnbWw=",
        "P:musl",
        "V:1.2.4-r2",
        "A:x86_64",
        "S:383152",
        "I:622592",
        "T:the musl c library (libc) implementation",
        "U:https://musl.libc.org/",
        "L:MIT",
        "o:musl",
        "m:Timo Teräs <timo.teras@iki.fi>",
        "t:1689211875",
    };

    PackageBaselineRow row;
    ASSERT_TRUE(ParseApkBlock(block, row));
    EXPECT_EQ(row.name, "musl");
    EXPECT_EQ(row.version, "1.2.4-r2");
    EXPECT_EQ(row.architecture, "x86_64");
    EXPECT_EQ(row.description, "the musl c library (libc) implementation");
    EXPECT_EQ(row.size, 622592);
    EXPECT_EQ(row.vendor, "Timo Teräs <timo.teras@iki.fi>");
    EXPECT_EQ(row.source, "musl");
    EXPECT_EQ(row.format, "apk");
}

TEST(ParseApkBlock, RejectsBlockWithoutName)
{
    const std::vector<std::string> block = {"V:1.0.0", "A:x86_64"};
    PackageBaselineRow row;
    EXPECT_FALSE(ParseApkBlock(block, row));
}

TEST(ParseApkBlock, IgnoresMalformedLines)
{
    const std::vector<std::string> block = {"P:busybox", "V", "", "X"};
    PackageBaselineRow row;
    ASSERT_TRUE(ParseApkBlock(block, row));
    EXPECT_EQ(row.name, "busybox");
    EXPECT_TRUE(row.version.empty());
}

TEST(ParseApkBlock, NonNumericSizeYieldsZero)
{
    const std::vector<std::string> block = {"P:busybox", "I:notanumber"};
    PackageBaselineRow row;
    ASSERT_TRUE(ParseApkBlock(block, row));
    EXPECT_EQ(row.size, 0);
}

class DetectPackageDbsTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        char tmpl[] = "/tmp/cbaseline_pkg_test_XXXXXX";
        root_ = ::mkdtemp(tmpl);
        ASSERT_FALSE(root_.empty());
    }

    void TearDown() override
    {
        std::filesystem::remove_all(root_);
    }

    void Touch(const std::string& rel_path)
    {
        const auto full = std::filesystem::path{root_} / rel_path.substr(1);
        std::filesystem::create_directories(full.parent_path());
        std::ofstream{full} << "";
    }

    std::string root_;
};

TEST_F(DetectPackageDbsTest, EmptyRootfsHasNoDatabases)
{
    EXPECT_TRUE(DetectPackageDbs(root_).empty());
}

TEST_F(DetectPackageDbsTest, DetectsDpkg)
{
    Touch("/var/lib/dpkg/status");
    const auto found = DetectPackageDbs(root_);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0], PackageDbFormat::Dpkg);
}

TEST_F(DetectPackageDbsTest, DetectsDistrolessStatusD)
{
    Touch("/var/lib/dpkg/status.d/base-files");
    const auto found = DetectPackageDbs(root_);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0], PackageDbFormat::DpkgStatusD);
}

TEST_F(DetectPackageDbsTest, ClassicStatusWinsOverStatusD)
{
    Touch("/var/lib/dpkg/status");
    Touch("/var/lib/dpkg/status.d/base-files");
    const auto found = DetectPackageDbs(root_);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0], PackageDbFormat::Dpkg);
}

TEST_F(DetectPackageDbsTest, DetectsApk)
{
    Touch("/lib/apk/db/installed");
    const auto found = DetectPackageDbs(root_);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0], PackageDbFormat::Apk);
}

TEST_F(DetectPackageDbsTest, DetectsRpmSqlite)
{
    Touch("/var/lib/rpm/rpmdb.sqlite");
    const auto found = DetectPackageDbs(root_);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0], PackageDbFormat::RpmSqlite);
}

TEST_F(DetectPackageDbsTest, DetectsRpmBdb)
{
    Touch("/var/lib/rpm/Packages");
    const auto found = DetectPackageDbs(root_);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0], PackageDbFormat::RpmBdb);
}

TEST_F(DetectPackageDbsTest, SqliteWinsOverStaleBdb)
{
    Touch("/var/lib/rpm/rpmdb.sqlite");
    Touch("/var/lib/rpm/Packages");
    const auto found = DetectPackageDbs(root_);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0], PackageDbFormat::RpmSqlite);
}

TEST_F(DetectPackageDbsTest, DetectsSysimageRpmLocation)
{
    Touch("/usr/lib/sysimage/rpm/rpmdb.sqlite");
    const auto found = DetectPackageDbs(root_);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0], PackageDbFormat::RpmSqlite);
}

TEST_F(DetectPackageDbsTest, AnUnusableDatabaseHidesTheOlderOne)
{
    Touch("/var/lib/rpm/Packages");
    ASSERT_EQ(0, ::mkfifo((root_ + "/var/lib/rpm/rpmdb.sqlite").c_str(), 0600));
    const auto found = DetectPackageDbs(root_);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0], PackageDbFormat::RpmSqlite);

    bool failed = false;
    EXPECT_TRUE(ScanContainerPackages(root_, failed).empty());
    EXPECT_FALSE(failed);
}

TEST_F(DetectPackageDbsTest, ReadsDpkgAndStatusD)
{
    const std::string block = "Package: base-files\nVersion: 12\nArchitecture: amd64\n";
    bool failed = false;

    Touch("/var/lib/dpkg/status.d/base-files");
    std::ofstream{root_ + "/var/lib/dpkg/status.d/base-files"} << block;
    Touch("/var/lib/dpkg/status.d/base-files.md5sums");
    auto rows = ScanContainerPackages(root_, failed);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].name, "base-files");

    std::ofstream{root_ + "/var/lib/dpkg/status"} << block << "Status: install ok installed\n\n";
    rows = ScanContainerPackages(root_, failed);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].version, "12");
    EXPECT_FALSE(failed);
}

TEST_F(DetectPackageDbsTest, ReadsRpmSqliteWithItsWal)
{
    // The row is only in the write-ahead log until the last connection closes.
    Touch("/var/lib/rpm/rpmdb.sqlite");
    sqlite3* db = nullptr;
    ASSERT_EQ(SQLITE_OK, sqlite3_open((root_ + "/var/lib/rpm/rpmdb.sqlite").c_str(), &db));
    ASSERT_EQ(SQLITE_OK, sqlite3_exec(db, "PRAGMA journal_mode=WAL; CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB);",
                                      nullptr, nullptr, nullptr));

    // An RPM header blob: one tag (name), then its value.
    const std::string blob("\0\0\0\1\0\0\0\5\0\0\3\xe8\0\0\0\6\0\0\0\0\0\0\0\1bash\0", 29);
    sqlite3_stmt* insert = nullptr;
    ASSERT_EQ(SQLITE_OK, sqlite3_prepare_v2(db, "INSERT INTO Packages(blob) VALUES (?);", -1, &insert, nullptr));
    sqlite3_bind_blob(insert, 1, blob.data(), static_cast<int>(blob.size()), SQLITE_STATIC);
    ASSERT_EQ(SQLITE_DONE, sqlite3_step(insert));
    sqlite3_finalize(insert);

    bool failed = false;
    const auto rows = ScanContainerPackages(root_, failed);
    sqlite3_close(db);

    EXPECT_FALSE(failed);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].name, "bash");
}

TEST_F(DetectPackageDbsTest, MorePackagesThanTheLimitAreReportedAsNone)
{
    Touch("/lib/apk/db/installed");
    {
        std::ofstream installed{root_ + "/lib/apk/db/installed"};
        for (std::size_t i = 0; i <= wazuh::container_baseline::MAX_TABLE_ROWS; ++i) installed << "P:a\n\n";
    }
    bool failed = false;
    EXPECT_TRUE(ScanContainerPackages(root_, failed).empty());
    EXPECT_FALSE(failed);
}

TEST(ScanContainerPackages, MissingRootfsYieldsEmpty)
{
    bool failed = false;
    EXPECT_TRUE(ScanContainerPackages("/proc/-1/root", failed).empty());
    EXPECT_FALSE(failed);
}
