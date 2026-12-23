#include "container_file.hpp"
#include "package_scanner.hpp"

#include <db.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

using wazuh::container_baseline::ReadProblems;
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

    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
    EXPECT_FALSE(problems.failed);
}

TEST_F(DetectPackageDbsTest, ReadsDpkgAndStatusD)
{
    const std::string block = "Package: base-files\nVersion: 12\nArchitecture: amd64\n";
    ReadProblems problems;

    Touch("/var/lib/dpkg/status.d/base-files");
    std::ofstream{root_ + "/var/lib/dpkg/status.d/base-files"} << block;
    Touch("/var/lib/dpkg/status.d/base-files.md5sums");
    auto rows = ScanContainerPackages(root_, problems);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].name, "base-files");

    std::ofstream{root_ + "/var/lib/dpkg/status"} << block << "Status: install ok installed\n\n";
    rows = ScanContainerPackages(root_, problems);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].version, "12");
    EXPECT_FALSE(problems.failed);
}

// An RPM header blob: one tag (name), then its value.
const std::string kBashHeader("\0\0\0\1\0\0\0\5\0\0\3\xe8\0\0\0\6\0\0\0\0\0\0\0\1bash\0", 29);

TEST_F(DetectPackageDbsTest, ReadsRpmSqliteWithItsWal)
{
    // The row is only in the write-ahead log until the last connection closes.
    Touch("/var/lib/rpm/rpmdb.sqlite");
    sqlite3* db = nullptr;
    ASSERT_EQ(SQLITE_OK, sqlite3_open((root_ + "/var/lib/rpm/rpmdb.sqlite").c_str(), &db));
    ASSERT_EQ(SQLITE_OK, sqlite3_exec(db, "PRAGMA journal_mode=WAL; CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB);"
                                      "INSERT INTO Packages(blob) VALUES (NULL);", nullptr, nullptr, nullptr));

    sqlite3_stmt* insert = nullptr;
    ASSERT_EQ(SQLITE_OK, sqlite3_prepare_v2(db, "INSERT INTO Packages(blob) VALUES (?);", -1, &insert, nullptr));
    sqlite3_bind_blob(insert, 1, kBashHeader.data(), static_cast<int>(kBashHeader.size()), SQLITE_STATIC);
    ASSERT_EQ(SQLITE_DONE, sqlite3_step(insert));
    sqlite3_finalize(insert);

    ReadProblems problems;
    const auto rows = ScanContainerPackages(root_, problems);
    sqlite3_close(db);

    EXPECT_FALSE(problems.failed);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].name, "bash");
}

TEST_F(DetectPackageDbsTest, APackagesViewIsNotRead)
{
    Touch("/var/lib/rpm/rpmdb.sqlite");
    sqlite3* db = nullptr;
    ASSERT_EQ(SQLITE_OK, sqlite3_open((root_ + "/var/lib/rpm/rpmdb.sqlite").c_str(), &db));
    ASSERT_EQ(SQLITE_OK, sqlite3_exec(db, "CREATE VIEW Packages(hnum, blob) AS WITH RECURSIVE r(n) AS "
                                      "(SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT n, zeroblob(64) FROM r;",
                                      nullptr, nullptr, nullptr));
    sqlite3_close(db);

    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
    EXPECT_FALSE(problems.failed);
    EXPECT_TRUE(problems.refused);
}

class RpmBdbTest : public DetectPackageDbsTest
{
protected:
    void SetUp() override
    {
        DetectPackageDbsTest::SetUp();
        path_ = root_ + "/var/lib/rpm/Packages";
        std::filesystem::create_directories(root_ + "/var/lib/rpm");

        DB* db = nullptr;
        ASSERT_EQ(0, db_create(&db, nullptr, 0));
        ASSERT_EQ(0, db->set_pagesize(db, 4096));
        ASSERT_EQ(0, db->open(db, nullptr, path_.c_str(), nullptr, DB_HASH, DB_CREATE, 0600));

        // rpm's metadata record, then one large enough to need overflow pages.
        Put(db, 0, std::string(4, '\0'));
        Put(db, 1, kBashHeader + std::string(10000, 'x'));
        ASSERT_EQ(0, db->close(db, 0));
    }

    static void Put(DB* db, int id, std::string value)
    {
        DBT key {};
        DBT data {};
        key.data  = &id;
        key.size  = sizeof(id);
        data.data = value.data();
        data.size = static_cast<u_int32_t>(value.size());
        ASSERT_EQ(0, db->put(db, nullptr, &key, &data, 0));
    }

    /// Link every page of a type to itself.
    void SelfLink(char type, bool empty) const
    {
        std::fstream file{path_, std::ios::binary | std::ios::in | std::ios::out};
        const auto pages = static_cast<uint32_t>(std::filesystem::file_size(path_) / 4096);
        int patched = 0;

        for (uint32_t page = 1; page < pages; ++page)
        {
            char found = 0;
            file.seekg(page * 4096 + 25);
            file.get(found);
            if (found != type) continue;

            file.seekp(page * 4096 + 16);
            file.write(reinterpret_cast<const char*>(&page), sizeof(page));
            if (empty) file.write("\0\0", 2);
            ++patched;
        }
        ASSERT_GT(patched, 0);
    }

    std::string path_;
};

TEST_F(RpmBdbTest, ReadsPackages)
{
    ReadProblems problems;
    const auto rows = ScanContainerPackages(root_, problems);
    EXPECT_FALSE(problems.failed);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].name, "bash");
}

TEST_F(RpmBdbTest, PageCyclesAreNotFollowed)
{
    for (const char type : {char{13}, char{7}})
    {
        SelfLink(type, type == 13);
        ReadProblems problems;
        EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
        EXPECT_TRUE(problems.failed);
        TearDown();
        SetUp();
    }
}

TEST_F(DetectPackageDbsTest, MorePackagesThanTheLimitAreReportedAsNone)
{
    Touch("/lib/apk/db/installed");
    {
        std::ofstream installed{root_ + "/lib/apk/db/installed"};
        for (std::size_t i = 0; i <= wazuh::container_baseline::MAX_TABLE_ROWS; ++i) installed << "P:a\n\n";
    }
    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
    EXPECT_FALSE(problems.failed);
}

TEST(ScanContainerPackages, MissingRootfsYieldsEmpty)
{
    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages("/proc/-1/root", problems).empty());
    EXPECT_FALSE(problems.failed);
}
