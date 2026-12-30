#include "container_file.hpp"
#include "package_scanner.hpp"

#include <db.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <set>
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

TEST_F(DetectPackageDbsTest, NdbWinsOverStaleBdbInBothFolders)
{
    Touch("/var/lib/rpm/Packages");

    for (const std::string folder : {"/usr/lib/sysimage/rpm", "/var/lib/rpm"})
    {
        Touch(folder + "/Packages.db");
        const auto found = DetectPackageDbs(root_);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0], PackageDbFormat::RpmNdb);
        std::filesystem::remove(root_ + folder + "/Packages.db");
    }

    Touch("/var/lib/rpm/Packages.db");
    Touch("/var/lib/rpm/rpmdb.sqlite");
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

    for (const auto& [name, format] : {std::pair{"Packages.db", PackageDbFormat::RpmNdb}, {"rpmdb.sqlite", PackageDbFormat::RpmSqlite}})
    {
        ASSERT_EQ(0, ::mkfifo((root_ + "/var/lib/rpm/" + name).c_str(), 0600));
        const auto found = DetectPackageDbs(root_);
        ASSERT_EQ(found.size(), 1u);
        EXPECT_EQ(found[0], format);

        ReadProblems problems;
        EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
        EXPECT_FALSE(problems.failed);
        EXPECT_TRUE(problems.refused);
    }
}

TEST_F(DetectPackageDbsTest, ReadsDpkgAndStatusD)
{
    const std::string block = "Package: base-files\nVersion: 12\nArchitecture: amd64\nPriority: required\nMulti-Arch: foreign\n";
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
    EXPECT_EQ(rows[0].priority, "required");
    EXPECT_EQ(rows[0].multiarch, "foreign");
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

TEST_F(DetectPackageDbsTest, ALargeRpmSqliteRecordIsRefused)
{
    Touch("/var/lib/rpm/rpmdb.sqlite");
    sqlite3* db = nullptr;
    ASSERT_EQ(SQLITE_OK, sqlite3_open((root_ + "/var/lib/rpm/rpmdb.sqlite").c_str(), &db));
    const auto sql = "CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL);"
                     "INSERT INTO Packages(blob) VALUES (zeroblob(" +
                     std::to_string(wazuh::container_baseline::MAX_RPM_HEADER_BYTES + 1) + "));";
    ASSERT_EQ(SQLITE_OK, sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr));
    sqlite3_close(db);

    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
    EXPECT_FALSE(problems.failed);
    EXPECT_TRUE(problems.refused);
}

TEST_F(DetectPackageDbsTest, ADamagedRpmSqliteIsAFailedRead)
{
    Touch("/var/lib/rpm/rpmdb.sqlite");
    std::ofstream{root_ + "/var/lib/rpm/rpmdb.sqlite"} << std::string(8192, 'x');

    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
    EXPECT_TRUE(problems.failed);
    EXPECT_FALSE(problems.refused);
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

    /// Write a word at an offset of the file.
    void Patch(std::streamoff offset, uint32_t word) const
    {
        std::fstream file{path_, std::ios::binary | std::ios::in | std::ios::out};
        file.seekp(offset);
        file.write(reinterpret_cast<const char*>(&word), sizeof(word));
        ASSERT_TRUE(file.good());
    }

    /// Link every page of a type to itself, and optionally change its type.
    void SelfLink(char type, bool empty, char newType) const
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
            file.seekp(page * 4096 + 25);
            file.put(newType);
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
    // From an empty hash page, one marked as unused or as metadata, and an overflow page.
    for (const auto& [type, newType] : {std::pair<char, char>{13, 13}, {13, 0}, {13, 8}, {7, 7}})
    {
        SelfLink(type, type == 13, newType);
        ReadProblems problems;
        EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
        EXPECT_TRUE(problems.failed);
        TearDown();
        SetUp();
    }
}

TEST_F(RpmBdbTest, ADatabaseThatDoesNotOpenIsAFailedRead)
{
    Patch(16, 99); // the format version.
    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
    EXPECT_TRUE(problems.failed);
}

TEST_F(RpmBdbTest, ARecordThatCannotBeReadIsNotTheEnd)
{
    // The large record's reference to its first overflow page: type 3, three
    // unused bytes, the page and the length.
    std::ifstream file{path_, std::ios::binary};
    const std::string content{std::istreambuf_iterator<char>{file}, {}};
    const uint32_t length = static_cast<uint32_t>(kBashHeader.size()) + 10000;
    const auto at = content.find(std::string{reinterpret_cast<const char*>(&length), sizeof(length)});
    ASSERT_NE(at, std::string::npos);
    ASSERT_EQ(content[at - 8], 3);
    Patch(static_cast<std::streamoff>(at) - 4, 0x00ffffff);

    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
    EXPECT_TRUE(problems.failed);
}

TEST_F(RpmBdbTest, ALargeRecordIsRefused)
{
    DB* db = nullptr;
    ASSERT_EQ(0, db_create(&db, nullptr, 0));
    ASSERT_EQ(0, db->open(db, nullptr, path_.c_str(), nullptr, DB_HASH, 0, 0600));
    Put(db, 2, std::string(wazuh::container_baseline::MAX_RPM_HEADER_BYTES + 10000, 'x'));
    ASSERT_EQ(0, db->close(db, 0));

    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
    EXPECT_FALSE(problems.failed);
    EXPECT_TRUE(problems.refused);
}

TEST_F(RpmBdbTest, TheDatabaseCopyIsAlwaysRemoved)
{
    const auto copies = []()
    {
        std::set<std::string> found;
        for (const auto& entry : std::filesystem::directory_iterator{"/tmp"})
        {
            const auto name = entry.path().filename().string();
            if (name.rfind("wazuh_cbaseline_rpmdb_", 0) == 0) found.insert(name);
        }
        return found;
    };
    const auto before = copies();

    ReadProblems read;
    EXPECT_EQ(ScanContainerPackages(root_, read).size(), 1u);
    EXPECT_EQ(copies(), before);

    ReadProblems failed;
    Patch(16, 99); // the format version.
    ScanContainerPackages(root_, failed);
    EXPECT_TRUE(failed.failed);
    EXPECT_EQ(copies(), before);

    // Refused once the database is already copied.
    ReadProblems refused;
    Touch("/var/lib/rpm/rpmdb.sqlite");
    ASSERT_EQ(0, ::mkfifo((root_ + "/var/lib/rpm/rpmdb.sqlite-wal").c_str(), 0600));
    ScanContainerPackages(root_, refused);
    EXPECT_TRUE(refused.refused);
    EXPECT_EQ(copies(), before);
}

class RpmNdbTest : public DetectPackageDbsTest
{
protected:
    void SetUp() override
    {
        DetectPackageDbsTest::SetUp();
        path_ = root_ + "/var/lib/rpm/Packages.db";
        std::filesystem::create_directories(root_ + "/var/lib/rpm");

        // The file header, one page of slots, and two records in the opposite
        // order to their slots, with a gap between them and a free slot.
        for (int i = 0; i < 256; ++i) db_ += "Slot" + std::string(12, '\0');
        db_.replace(0, 32, "RpmP" + Words({0, 1, 1, 8, 0, 0, 0}));
        AddRecord(4, 5, std::string{kBashHeader}.replace(24, 4, "dash"));
        db_ += std::string(16, '\0');
        record_ = db_.size();
        AddRecord(2, 7, kBashHeader);
        Save(db_);
    }

    static std::string Words(const std::vector<uint32_t>& words)
    {
        std::string bytes;
        for (const auto word : words)
        {
            for (int shift = 0; shift < 32; shift += 8) bytes += static_cast<char>(word >> shift & 0xff);
        }
        return bytes;
    }

    void AddRecord(std::size_t slot, uint32_t package, const std::string& header)
    {
        const auto length = static_cast<uint32_t>(header.size());
        const auto offset = static_cast<uint32_t>(db_.size() / 16);

        db_ += "BlbS" + Words({package, 1, length}) + header;
        while (db_.size() % 16 != 4) db_ += '\0';

        const auto* record = reinterpret_cast<const Bytef*>(db_.data()) + offset * 16;
        const auto checksum = adler32(1, record, static_cast<uInt>(db_.size() - offset * 16));
        db_ += Words({static_cast<uint32_t>(checksum), length}) + "BlbE";

        db_.replace(slot * 16 + 4, 12, Words({package, offset, static_cast<uint32_t>(db_.size() / 16) - offset}));
    }

    void Save(const std::string& content) const
    {
        std::ofstream{path_, std::ios::binary} << content;
    }

    std::string path_;
    std::string db_;
    std::size_t record_{0}; ///< The record of the first slot.
};

TEST_F(RpmNdbTest, ReadsEveryPackage)
{
    ReadProblems problems;
    const auto rows = ScanContainerPackages(root_, problems);
    EXPECT_FALSE(problems.failed);
    EXPECT_FALSE(problems.refused);
    ASSERT_EQ(rows.size(), 2u);
    EXPECT_EQ(rows[0].name, "bash");
    EXPECT_EQ(rows[1].name, "dash");
}

TEST_F(RpmNdbTest, ADamagedDatabaseIsAFailedRead)
{
    const auto patched = [this](std::size_t offset, uint32_t word) { return std::string{db_}.replace(offset, 4, Words({word})); };

    // The first slot is at 32, and its record takes four blocks.
    const std::vector<std::pair<std::string, std::string>> damaged
    {
        {"file magic", patched(0, 0)},
        {"version", patched(4, 1)},
        {"no slot pages", patched(12, 0)},
        {"too many slot pages", patched(12, 0xffffffff)},
        {"slot magic", patched(32, 0)},
        {"package 0", patched(36, 0)},
        {"another package's record", patched(36, 5)},
        {"record inside the slots", patched(40, 255)},
        {"record outside the file", patched(40, 0x00ffffff)},
        {"offset plus count over 32 bits", patched(40, 0xfffffffe)},
        {"no blocks", patched(44, 0)},
        {"fewer blocks than the record", patched(44, 3)},
        {"record magic", patched(record_, 0)},
        {"record length", patched(record_ + 12, 0xffffffff)},
        {"record content", patched(record_ + 16, 0)},
        {"checksum", patched(record_ + 52, 0)},
        {"tail length", patched(record_ + 56, 0)},
        {"tail magic", patched(record_ + 60, 0)},
        {"not whole blocks", db_ + "x"},
        {"cut in the records", db_.substr(0, record_ + 16)},
        {"cut in the slots", db_.substr(0, 2048)},
        {"cut in the header", db_.substr(0, 8)},
        {"empty", ""},
    };

    for (const auto& [name, content] : damaged)
    {
        Save(content);
        ReadProblems problems;
        EXPECT_TRUE(ScanContainerPackages(root_, problems).empty()) << name;
        EXPECT_TRUE(problems.failed) << name;
        EXPECT_FALSE(problems.refused) << name;
    }
}

TEST_F(RpmNdbTest, ALargeRecordIsRefused)
{
    AddRecord(5, 9, std::string(wazuh::container_baseline::MAX_RPM_HEADER_BYTES + 1, 'x'));
    Save(db_);

    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
    EXPECT_FALSE(problems.failed);
    EXPECT_TRUE(problems.refused);
}

TEST_F(RpmNdbTest, MoreSlotsThanTheLimitAreRefused)
{
    const uint32_t pages = wazuh::container_baseline::MAX_TABLE_ROWS / 256 + 1;
    std::string db = "RpmP" + Words({0, 1, pages, 1, 0, 0, 0});
    while (db.size() < pages * 4096) db += "Slot" + Words({1, pages * 256, 1});
    Save(db + std::string(16, '\0'));

    ReadProblems problems;
    EXPECT_TRUE(ScanContainerPackages(root_, problems).empty());
    EXPECT_FALSE(problems.failed);
    EXPECT_TRUE(problems.refused);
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
