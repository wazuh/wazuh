// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

#include <gmock/gmock.h>

#include <base/logging.hpp>
#include <base/syncStatus.hpp>
#include <base/utils/hash.hpp>
#include <geo/errorCodes.hpp>
#include <store/mockStore.hpp>

#include "manager.hpp"
#include "mockDownloader.hpp"

using namespace geo;
using namespace store::mocks;

namespace
{
const std::string g_maxmindDbPath {MMDB_PATH_TEST};

const std::string g_manifestUrl {"https://example.com/manifest.json"};
const std::string g_cityUrl {"https://example.com/city.tar.gz"};
const std::string g_asnUrl {"https://example.com/asn.tar.gz"};

// Engine log lines of a call: INFO/DEBUG go to stdout, WARNING and above to stderr (base::logging CustomSink)
struct CapturedLogs
{
    std::string info;
    std::string warn;
};

template<typename Fn>
CapturedLogs captureLogs(Fn&& fn)
{
    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    fn();
    return {testing::internal::GetCapturedStdout(), testing::internal::GetCapturedStderr()};
}

// Number of captured lines logged at `level` ("debug", "info", "warning", "error") whose message contains `text`.
// The level is read from the test log header (base::logging DEFAULT_LOG_HEADER):
// "<date> <time> <pid>:<tid> <level>: <message>". stdout mixes INFO and DEBUG, stderr WARNING and ERROR, so the
// stream alone does not tell the level.
std::size_t countAtLevel(const std::string& output, std::string_view level, std::string_view text)
{
    std::size_t count {0};
    std::istringstream lines {output};
    for (std::string line; std::getline(lines, line);)
    {
        std::size_t levelStart {0};
        for (auto field = 0; field < 3 && levelStart != std::string::npos; ++field)
        {
            levelStart = line.find(' ', levelStart);
            if (levelStart != std::string::npos)
            {
                ++levelStart;
            }
        }
        if (levelStart == std::string::npos)
        {
            continue;
        }
        const auto levelEnd = line.find(": ", levelStart);
        if (levelEnd != std::string::npos && std::string_view(line).substr(levelStart, levelEnd - levelStart) == level
            && line.find(text, levelEnd + 2) != std::string::npos)
        {
            ++count;
        }
    }
    return count;
}

// Manifest with a CITY entry and, optionally, an ASN entry (empty url/md5 otherwise, so ASN is skipped)
json::Json makeManifest(const std::string& cityMd5, bool withAsn)
{
    json::Json manifest;
    manifest.setInt64(1769111225, "/generated_at");
    manifest.setString(g_cityUrl, "/city/url");
    manifest.setString(cityMd5, "/city/md5");
    manifest.setString(withAsn ? g_asnUrl : "", "/asn/url");
    manifest.setString(withAsn ? "asnhash" : "", "/asn/md5");
    return manifest;
}
} // namespace

class GeoManagerTest : public ::testing::Test
{
protected:
    std::shared_ptr<store::mocks::MockStore> mockStore;
    std::shared_ptr<geo::mocks::MockDownloader> mockDownloader;
    std::vector<std::string> tmpFiles;

    void SetUp() override
    {
        logging::testInit();
        mockStore = std::make_shared<store::mocks::MockStore>();
        mockDownloader = std::make_shared<geo::mocks::MockDownloader>();
    }

    void TearDown() override
    {
        // Cases that raise the level to Debug may stop early on an ASSERT: always restore the testInit() level
        logging::setLevel(logging::Level::Warn);
        for (const auto& file : tmpFiles)
        {
            std::filesystem::remove(file);
        }
    }

    std::string getTmpDb()
    {
        // Create a template for the temporary file name with "XXXXXX" at the end
        char template_name[] = "/tmp/tempXXXXXX";

        // Create a temporary file and get its file descriptor
        int fd = mkstemp(template_name);
        if (fd == -1)
        {
            throw std::runtime_error(fmt::format("Failed to create temporary file: {}", strerror(errno)));
        }

        // Close the file descriptor since we'll be using C++ streams
        close(fd);

        // Convert the temporary file name to a std::string
        std::string temp_file = template_name;

        // Rename the temporary file with the ".mmdb" extension
        std::string file = temp_file + ".mmdb";
        if (rename(temp_file.c_str(), file.c_str()) != 0)
        {
            // If renaming fails, remove the temporary file
            std::cerr << "Failed to rename temporary file: " << strerror(errno) << std::endl;
            std::remove(temp_file.c_str());
            throw std::runtime_error(fmt::format("Failed to rename temporary file: {}", strerror(errno)));
        }

        // Add the file to the list of temporary files
        tmpFiles.emplace_back(file);

        // Read test db
        std::ifstream ifs(g_maxmindDbPath, std::ios::binary);
        if (!ifs.is_open())
        {
            std::cout << "Error code: " << strerror(errno) << std::endl;
            throw std::runtime_error("Cannot open test db");
        }

        // Copy test db to tmp file
        std::ofstream ofs(file);
        if (!ofs.is_open())
        {
            std::cout << "Error code: " << strerror(errno) << std::endl;
            throw std::runtime_error("Cannot open tmp db");
        }

        ofs << ifs.rdbuf();

        ofs.close();
        ifs.close();
        return file;
    }

    std::string getContentDb(const std::string& path)
    {
        bool found = false;
        for (const auto& file : tmpFiles)
        {
            if (file == path)
            {
                found = true;
                break;
            }
        }

        if (!found)
        {
            throw std::runtime_error("Temporal File not found");
        }

        std::ifstream ifs(path, std::ios::binary);
        if (!ifs.is_open())
        {
            throw std::runtime_error("Cannot open file");
        }

        std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        ifs.close();
        return content;
    }

    auto getEmptyManager()
    {
        EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME)))
            .WillRepeatedly(testing::Return(storeReadError<store::Doc>()));

        return Manager(mockStore, mockDownloader);
    }

    auto getManagerWithDb(const std::string& path, Type type)
    {
        json::Json docJson;
        auto typePrefix = fmt::format("/{}", typeName(type));
        docJson.setString(path, typePrefix + "/path");
        docJson.setString("hash", typePrefix + "/hash");
        docJson.setInt64(1769111225, typePrefix + "/generated_at");

        EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME)))
            .WillOnce(testing::Return(storeReadDocResp(docJson)));

        return Manager(mockStore, mockDownloader);
    }
};

TEST_F(GeoManagerTest, Initialize)
{
    EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME)))
        .WillOnce(testing::Return(store::mocks::storeReadError<store::Doc>()));
    EXPECT_NO_THROW(Manager(mockStore, mockDownloader));
    EXPECT_THROW(Manager(nullptr, mockDownloader), std::runtime_error);
    EXPECT_THROW(Manager(mockStore, nullptr), std::runtime_error);
}

TEST_F(GeoManagerTest, InitializeAddingDbs)
{
    auto asnFile = getTmpDb();
    auto cityFile = getTmpDb();

    json::Json doc;
    doc.setString(asnFile, "/asn/path");
    doc.setString("hash1", "/asn/hash");
    doc.setInt64(1769111225, "/asn/generated_at");
    doc.setString(cityFile, "/city/path");
    doc.setString("hash2", "/city/hash");
    doc.setInt64(1769111225, "/city/generated_at");

    EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME))).WillOnce(testing::Return(storeReadDocResp(doc)));

    std::shared_ptr<Manager> manager;
    ASSERT_NO_THROW(manager = std::make_shared<Manager>(mockStore, mockDownloader));
    ASSERT_NE(manager, nullptr);
    auto dbs = manager->listDbs();
    auto asnName = std::filesystem::path(asnFile).filename().string();
    auto cityName = std::filesystem::path(cityFile).filename().string();
    auto expectedDbs = std::vector<std::pair<std::string, Type>> {{asnName, Type::ASN}, {cityName, Type::CITY}};
    // Unordered comparison
    ASSERT_EQ(dbs.size(), expectedDbs.size());
    for (const auto& db : dbs)
    {
        auto it = std::find_if(expectedDbs.begin(),
                               expectedDbs.end(),
                               [&db](const auto& expected)
                               { return db.name == expected.first && db.type == expected.second; });
        ASSERT_NE(it, expectedDbs.end());
    }
}

TEST_F(GeoManagerTest, InitializeAddingDbsStoreError)
{
    // Failure reading document
    EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME))).WillOnce(testing::Return(storeReadError<store::Doc>()));

    std::shared_ptr<Manager> manager;
    ASSERT_NO_THROW(manager = std::make_shared<Manager>(mockStore, mockDownloader));
    ASSERT_NE(manager, nullptr);
    ASSERT_EQ(manager->listDbs().size(), 0);
}

TEST_F(GeoManagerTest, InitializeAddingDbsAddError)
{
    auto asnFile = getTmpDb();
    auto cityFile = "non_existent_file";

    json::Json doc;
    doc.setString(asnFile, "/asn/path");
    doc.setString("hash1", "/asn/hash");
    doc.setInt64(1769111225, "/asn/generated_at");
    doc.setString(cityFile, "/city/path");
    doc.setString("hash2", "/city/hash");
    doc.setInt64(1769111225, "/city/generated_at");

    EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME))).WillOnce(testing::Return(storeReadDocResp(doc)));

    std::shared_ptr<Manager> manager;
    ASSERT_NO_THROW(manager = std::make_shared<Manager>(mockStore, mockDownloader));
    ASSERT_NE(manager, nullptr);
    auto dbs = manager->listDbs();
    auto asnName = std::filesystem::path(asnFile).filename().string();
    ASSERT_EQ(dbs.size(), 1);
    ASSERT_EQ(dbs[0].name, asnName);
    ASSERT_EQ(dbs[0].type, Type::ASN);
}

TEST_F(GeoManagerTest, GetLocator)
{
    auto dbFile = getTmpDb();
    auto dbPath = std::filesystem::path(dbFile).string();
    auto dbType = Type::ASN;
    auto manager = getManagerWithDb(dbPath, dbType);

    Result<std::shared_ptr<ILocator>> locatorResp;
    ASSERT_NO_THROW(locatorResp = manager.getLocator(dbType));
    ASSERT_FALSE(locatorResp.isError());
    auto locator = locatorResp.value();
    ASSERT_NE(locator, nullptr);
}

TEST_F(GeoManagerTest, GetLocatorNonExists)
{
    auto manager = getEmptyManager();

    Result<std::shared_ptr<ILocator>> locatorResp;
    ASSERT_NO_THROW(locatorResp = manager.getLocator(Type::ASN));
    ASSERT_TRUE(locatorResp.isError());
}

TEST_F(GeoManagerTest, RemoteUpsert)
{
    auto manager = getEmptyManager();

    auto cityFile = getTmpDb();
    auto asnFile = getTmpDb();
    auto cityPath = std::filesystem::path(cityFile).string();
    auto asnPath = std::filesystem::path(asnFile).string();

    auto cityContent = getContentDb(cityFile);
    auto asnContent = getContentDb(asnFile);

    // Calculate real MD5 hashes of the content
    auto cityHash = base::utils::hash::md5(cityContent);
    auto asnHash = base::utils::hash::md5(asnContent);
    auto manifestUrl = "https://example.com/manifest.json";

    // Prepare manifest
    json::Json manifest;
    manifest.setInt64(1769111225, "/generated_at");
    manifest.setString("https://example.com/city.tar.gz", "/city/url");
    manifest.setString(cityHash, "/city/md5");
    manifest.setString("https://example.com/asn.tar.gz", "/asn/url");
    manifest.setString(asnHash, "/asn/md5");

    EXPECT_CALL(*mockDownloader, downloadManifest(manifestUrl))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(manifest)));
    EXPECT_CALL(*mockDownloader, downloadHTTPS("https://example.com/city.tar.gz"))
        .WillRepeatedly(testing::Return(base::RespOrError<std::string>(cityContent)));
    EXPECT_CALL(*mockDownloader, downloadHTTPS("https://example.com/asn.tar.gz"))
        .WillRepeatedly(testing::Return(base::RespOrError<std::string>(asnContent)));
    EXPECT_CALL(*mockDownloader, extractMmdbFromGz(cityContent, cityPath + ".tmp"))
        .WillOnce(testing::Invoke(
            [cityContent, cityPath](const std::string&, const std::string&) -> base::OptError
            {
                // Create the .tmp file with the content
                std::ofstream ofs(cityPath + ".tmp", std::ios::binary);
                ofs.write(cityContent.c_str(), cityContent.size());
                ofs.close();
                return base::noError();
            }));
    EXPECT_CALL(*mockDownloader, extractMmdbFromGz(asnContent, asnPath + ".tmp"))
        .WillOnce(testing::Invoke(
            [asnContent, asnPath](const std::string&, const std::string&) -> base::OptError
            {
                // Create the .tmp file with the content
                std::ofstream ofs(asnPath + ".tmp", std::ios::binary);
                ofs.write(asnContent.c_str(), asnContent.size());
                ofs.close();
                return base::noError();
            }));
    EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME)))
        .WillRepeatedly(testing::Return(storeReadError<store::Doc>()));
    EXPECT_CALL(*mockStore, upsertDoc(base::Name(INTERNAL_NAME), testing::_))
        .Times(2)
        .WillRepeatedly(testing::Return(storeOk()));

    ASSERT_NO_THROW(manager.remoteUpsert(manifestUrl, cityPath, asnPath));

    auto dbs = manager.listDbs();
    ASSERT_EQ(dbs.size(), 2);
}

TEST_F(GeoManagerTest, RemoteUpsertManifestError)
{
    auto manager = getEmptyManager();

    EXPECT_CALL(*mockDownloader, downloadManifest(testing::_))
        .WillOnce(testing::Return(base::Error {"Download failed"}));

    // remoteUpsert should not throw even when download fails, it just logs the error
    ASSERT_NO_THROW(manager.remoteUpsert("https://example.com/manifest.json", "/tmp/city.mmdb", "/tmp/asn.mmdb"));
}

TEST_F(GeoManagerTest, RemoteUpsertAlreadyUpdated)
{
    auto cityFile = getTmpDb();
    auto asnFile = getTmpDb();
    auto cityPath = std::filesystem::path(cityFile).string();
    auto asnPath = std::filesystem::path(asnFile).string();

    auto cityHash = "cityHash123";
    auto asnHash = "asnHash456";
    auto manifestUrl = "https://example.com/manifest.json";

    // Setup manager with existing databases
    json::Json doc;
    doc.setString(cityPath, "/city/path");
    doc.setString(cityHash, "/city/hash");
    doc.setInt64(1769111225, "/city/generated_at");
    doc.setString(asnPath, "/asn/path");
    doc.setString(asnHash, "/asn/hash");
    doc.setInt64(1769111225, "/asn/generated_at");

    EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME)))
        .WillOnce(testing::Return(storeReadDocResp(doc)))
        .WillRepeatedly(testing::Return(storeReadDocResp(doc)));

    auto manager = Manager(mockStore, mockDownloader);

    // Prepare manifest with same hashes
    json::Json manifest;
    manifest.setInt64(1769111225, "/generated_at");
    manifest.setString("https://example.com/city.tar.gz", "/city/url");
    manifest.setString(cityHash, "/city/md5");
    manifest.setString("https://example.com/asn.tar.gz", "/asn/url");
    manifest.setString(asnHash, "/asn/md5");

    EXPECT_CALL(*mockDownloader, downloadManifest(manifestUrl))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(manifest)));

    ASSERT_NO_THROW(manager.remoteUpsert(manifestUrl, cityPath, asnPath));

    // Databases should remain unchanged
    auto dbs = manager.listDbs();
    ASSERT_EQ(dbs.size(), 2);
}

TEST_F(GeoManagerTest, RequestShutdown)
{
    auto manager = getEmptyManager();
    ASSERT_NO_THROW(manager.requestShutdown());
}

TEST_F(GeoManagerTest, RemoteUpsertShutdownBeforeStart)
{
    auto manager = getEmptyManager();
    manager.requestShutdown();

    // Should return immediately without downloading
    ASSERT_NO_THROW(manager.remoteUpsert("https://example.com/manifest.json", "/tmp/city.mmdb", "/tmp/asn.mmdb"));
}

TEST_F(GeoManagerTest, RemoteUpsertShutdownBetweenDatabases)
{
    auto cityFile = getTmpDb();
    auto asnFile = getTmpDb();
    auto cityPath = std::filesystem::path(cityFile).string();
    auto asnPath = std::filesystem::path(asnFile).string();

    auto cityContent = getContentDb(cityFile);
    auto cityHash = base::utils::hash::md5(cityContent);

    auto manager = getEmptyManager();

    json::Json manifest;
    manifest.setInt64(1769111225, "/generated_at");
    manifest.setString("https://example.com/city.tar.gz", "/city/url");
    manifest.setString(cityHash, "/city/md5");
    manifest.setString("https://example.com/asn.tar.gz", "/asn/url");
    manifest.setString("asnhash", "/asn/md5");

    EXPECT_CALL(*mockDownloader, downloadManifest(testing::_))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(manifest)));
    EXPECT_CALL(*mockDownloader, downloadHTTPS("https://example.com/city.tar.gz"))
        .WillOnce(testing::Return(base::RespOrError<std::string>(cityContent)));
    EXPECT_CALL(*mockDownloader, extractMmdbFromGz(cityContent, cityPath + ".tmp"))
        .WillOnce(testing::Invoke(
            [cityContent, cityPath, &manager](const std::string&, const std::string&) -> base::OptError
            {
                std::ofstream ofs(cityPath + ".tmp", std::ios::binary);
                ofs.write(cityContent.c_str(), cityContent.size());
                ofs.close();
                // Trigger shutdown after city is processed, before ASN
                manager.requestShutdown();
                return base::noError();
            }));
    EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME)))
        .WillRepeatedly(testing::Return(storeReadError<store::Doc>()));
    EXPECT_CALL(*mockStore, upsertDoc(base::Name(INTERNAL_NAME), testing::_))
        .WillRepeatedly(testing::Return(storeOk()));

    ASSERT_NO_THROW(manager.remoteUpsert("https://example.com/manifest.json", cityPath, asnPath));

    // Only city should have been processed (ASN skipped due to shutdown)
    auto dbs = manager.listDbs();
    ASSERT_EQ(dbs.size(), 1);
}

TEST_F(GeoManagerTest, RemoteUpsertDownloadFails)
{
    auto manager = getEmptyManager();
    auto cityPath = "/tmp/test_city_dl_fail.mmdb";
    auto asnPath = "/tmp/test_asn_dl_fail.mmdb";

    json::Json manifest;
    manifest.setInt64(1769111225, "/generated_at");
    manifest.setString("https://example.com/city.tar.gz", "/city/url");
    manifest.setString("expectedmd5", "/city/md5");
    manifest.setString("https://example.com/asn.tar.gz", "/asn/url");
    manifest.setString("expectedmd5asn", "/asn/md5");

    EXPECT_CALL(*mockDownloader, downloadManifest(testing::_))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(manifest)));
    // All download attempts fail
    EXPECT_CALL(*mockDownloader, downloadHTTPS(testing::_))
        .WillRepeatedly(testing::Return(base::Error {"connection refused"}));

    ASSERT_NO_THROW(manager.remoteUpsert("https://example.com/manifest.json", cityPath, asnPath));

    ASSERT_EQ(manager.listDbs().size(), 0);
}

TEST_F(GeoManagerTest, RemoteUpsertMd5Mismatch)
{
    auto cityFile = getTmpDb();
    auto cityPath = std::filesystem::path(cityFile).string();
    auto cityContent = getContentDb(cityFile);

    auto manager = getEmptyManager();

    json::Json manifest;
    manifest.setInt64(1769111225, "/generated_at");
    manifest.setString("https://example.com/city.tar.gz", "/city/url");
    manifest.setString("wrong_md5_hash_value_here_12345", "/city/md5");
    // No ASN entry
    manifest.setString("", "/asn/url");
    manifest.setString("", "/asn/md5");

    EXPECT_CALL(*mockDownloader, downloadManifest(testing::_))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(manifest)));
    // Download succeeds but MD5 will not match (all 3 retries)
    EXPECT_CALL(*mockDownloader, downloadHTTPS("https://example.com/city.tar.gz"))
        .WillRepeatedly(testing::Return(base::RespOrError<std::string>(cityContent)));

    ASSERT_NO_THROW(manager.remoteUpsert("https://example.com/manifest.json", cityPath, "/tmp/asn.mmdb"));

    // City should NOT be loaded because MD5 did not match
    ASSERT_EQ(manager.listDbs().size(), 0);
}

TEST_F(GeoManagerTest, RemoteUpsertExtractFails)
{
    auto cityFile = getTmpDb();
    auto cityPath = std::filesystem::path(cityFile).string();
    auto cityContent = getContentDb(cityFile);
    auto cityHash = base::utils::hash::md5(cityContent);

    auto manager = getEmptyManager();

    json::Json manifest;
    manifest.setInt64(1769111225, "/generated_at");
    manifest.setString("https://example.com/city.tar.gz", "/city/url");
    manifest.setString(cityHash, "/city/md5");
    manifest.setString("", "/asn/url");
    manifest.setString("", "/asn/md5");

    EXPECT_CALL(*mockDownloader, downloadManifest(testing::_))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(manifest)));
    EXPECT_CALL(*mockDownloader, downloadHTTPS("https://example.com/city.tar.gz"))
        .WillOnce(testing::Return(base::RespOrError<std::string>(cityContent)));
    EXPECT_CALL(*mockDownloader, extractMmdbFromGz(testing::_, testing::_))
        .WillOnce(testing::Return(base::Error {"extraction failed"}));

    ASSERT_NO_THROW(manager.remoteUpsert("https://example.com/manifest.json", cityPath, "/tmp/asn.mmdb"));

    ASSERT_EQ(manager.listDbs().size(), 0);
}

TEST_F(GeoManagerTest, RemoteUpsertEmptyUrlOrMd5)
{
    auto manager = getEmptyManager();

    json::Json manifest;
    manifest.setInt64(1769111225, "/generated_at");
    // Empty URLs and MD5 -> should skip both
    manifest.setString("", "/city/url");
    manifest.setString("", "/city/md5");
    manifest.setString("", "/asn/url");
    manifest.setString("", "/asn/md5");

    EXPECT_CALL(*mockDownloader, downloadManifest(testing::_))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(manifest)));

    ASSERT_NO_THROW(manager.remoteUpsert("https://example.com/manifest.json", "/tmp/city.mmdb", "/tmp/asn.mmdb"));

    ASSERT_EQ(manager.listDbs().size(), 0);
}

TEST_F(GeoManagerTest, RemoteUpsertManifestWithoutGeneratedAt)
{
    auto manager = getEmptyManager();

    json::Json manifest;
    // No /generated_at field
    manifest.setString("https://example.com/city.tar.gz", "/city/url");
    manifest.setString("expectedmd5", "/city/md5");
    manifest.setString("https://example.com/asn.tar.gz", "/asn/url");
    manifest.setString("expectedmd5asn", "/asn/md5");

    EXPECT_CALL(*mockDownloader, downloadManifest(testing::_))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(manifest)));
    // Nothing is downloaded: both databases fail before the download
    EXPECT_CALL(*mockDownloader, downloadHTTPS(testing::_)).Times(0);

    ASSERT_NO_THROW(manager.remoteUpsert("https://example.com/manifest.json", "/tmp/city.mmdb", "/tmp/asn.mmdb"));

    ASSERT_EQ(manager.listDbs().size(), 0);

    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);
    for (const auto& s : status)
    {
        EXPECT_EQ(s.status, base::SyncStatus::FAILED);
        EXPECT_FALSE(s.available);
    }
}

TEST_F(GeoManagerTest, InitializeIncompleteStoreDoc)
{
    // Document with incomplete info (missing generated_at)
    json::Json doc;
    doc.setString("/tmp/test.mmdb", "/city/path");
    doc.setString("hash", "/city/hash");
    // No generated_at field

    EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME))).WillOnce(testing::Return(storeReadDocResp(doc)));

    std::shared_ptr<Manager> manager;
    ASSERT_NO_THROW(manager = std::make_shared<Manager>(mockStore, mockDownloader));
    ASSERT_NE(manager, nullptr);
    ASSERT_EQ(manager->listDbs().size(), 0);
}

/**************************************************************************
 * Log levels and shutdown behaviour of remoteUpsert
 *************************************************************************/

// A retry that succeeds afterwards is DEBUG only, both for a transfer error and for an MD5 mismatch
TEST_F(GeoManagerTest, RemoteUpsertRetryLogsAtDebug)
{
    auto runSubCase = [this](base::RespOrError<std::string> firstAttempt)
    {
        auto manager = getEmptyManager();

        auto cityFile = getTmpDb();
        auto cityPath = std::filesystem::path(cityFile).string();
        auto cityContent = getContentDb(cityFile);
        auto cityHash = base::utils::hash::md5(cityContent);

        EXPECT_CALL(*mockDownloader, downloadManifest(g_manifestUrl))
            .WillOnce(testing::Return(base::RespOrError<json::Json>(makeManifest(cityHash, false))));
        EXPECT_CALL(*mockDownloader, downloadHTTPS(g_cityUrl))
            .WillOnce(testing::Return(firstAttempt))
            .WillOnce(testing::Return(base::RespOrError<std::string>(cityContent)));
        EXPECT_CALL(*mockDownloader, extractMmdbFromGz(testing::_, cityPath + ".tmp"))
            .WillOnce(testing::Invoke(
                [cityContent, cityPath](const std::string&, const std::string&) -> base::OptError
                {
                    std::ofstream ofs(cityPath + ".tmp", std::ios::binary);
                    ofs.write(cityContent.c_str(), cityContent.size());
                    ofs.close();
                    return base::noError();
                }));
        EXPECT_CALL(*mockStore, upsertDoc(base::Name(INTERNAL_NAME), testing::_))
            .WillRepeatedly(testing::Return(storeOk()));

        auto logs = captureLogs([&]() { manager.remoteUpsert(g_manifestUrl, cityPath, "/tmp/asn.mmdb"); });

        EXPECT_EQ(countAtLevel(logs.warn, "warning", "Download attempt"), 0U);
        EXPECT_EQ(countAtLevel(logs.info, "debug", "Download attempt"), 1U);
        auto status = manager.getGeoStatus();
        ASSERT_EQ(status.size(), 2U);
        EXPECT_EQ(status[0].status, base::SyncStatus::READY);

        testing::Mock::VerifyAndClearExpectations(mockDownloader.get());
        testing::Mock::VerifyAndClearExpectations(mockStore.get());
    };

    logging::setLevel(logging::Level::Debug);

    // a) Transfer error on the first attempt
    runSubCase(base::Error {"connection reset"});

    // b) Corrupt file (MD5 mismatch) on the first attempt
    runSubCase(base::RespOrError<std::string>(std::string {"corrupt gz content"}));

    logging::setLevel(logging::Level::Warn);
}

// When every attempt fails, the only WARNING is the final one; the intermediate retries are DEBUG
TEST_F(GeoManagerTest, RemoteUpsertExhaustedRetriesWarnOnce)
{
    auto manager = getEmptyManager();

    auto cityFile = getTmpDb();
    auto cityPath = std::filesystem::path(cityFile).string();
    auto cityHash = base::utils::hash::md5(getContentDb(cityFile));

    EXPECT_CALL(*mockDownloader, downloadManifest(g_manifestUrl))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(makeManifest(cityHash, false))));
    EXPECT_CALL(*mockDownloader, downloadHTTPS(g_cityUrl))
        .WillRepeatedly(testing::Return(base::RespOrError<std::string>(base::Error {"connection refused"})));

    logging::setLevel(logging::Level::Debug);
    auto logs = captureLogs([&]() { manager.remoteUpsert(g_manifestUrl, cityPath, "/tmp/asn.mmdb"); });

    EXPECT_EQ(countAtLevel(logs.warn, "warning", "Failed to process CITY"), 1U);
    EXPECT_EQ(countAtLevel(logs.warn, "warning", "Download attempt"), 0U);
    EXPECT_EQ(countAtLevel(logs.info, "debug", "Download attempt"), 2U);
    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);
    EXPECT_EQ(status[0].status, base::SyncStatus::FAILED);

    logging::setLevel(logging::Level::Warn);
}

// A shutdown during the manifest download is not a failure: no WARNING and no status change
TEST_F(GeoManagerTest, RemoteUpsertShutdownDuringManifest)
{
    auto runSubCase = [this](base::RespOrError<json::Json> manifestResp)
    {
        auto manager = getEmptyManager();

        // First sync: the manifest cannot be downloaded, both types end FAILED (its WARNING is expected, not captured)
        EXPECT_CALL(*mockDownloader, downloadManifest(g_manifestUrl))
            .WillOnce(testing::Return(base::RespOrError<json::Json>(base::Error {"connection refused"})))
            .WillOnce(testing::Invoke(
                [&manager, manifestResp](const std::string&) -> base::RespOrError<json::Json>
                {
                    manager.requestShutdown();
                    return manifestResp;
                }));
        EXPECT_CALL(*mockDownloader, downloadHTTPS(testing::_)).Times(0);
        manager.remoteUpsert(g_manifestUrl, "/tmp/city.mmdb", "/tmp/asn.mmdb");

        auto logs = captureLogs([&]() { manager.remoteUpsert(g_manifestUrl, "/tmp/city.mmdb", "/tmp/asn.mmdb"); });

        EXPECT_EQ(countAtLevel(logs.warn, "warning", ""), 0U);
        EXPECT_EQ(countAtLevel(logs.info, "debug", "after the manifest download"), 1U);
        auto status = manager.getGeoStatus();
        ASSERT_EQ(status.size(), 2U);
        for (const auto& s : status)
        {
            EXPECT_EQ(s.status, base::SyncStatus::FAILED);
            EXPECT_FALSE(s.available);
        }

        testing::Mock::VerifyAndClearExpectations(mockDownloader.get());
        testing::Mock::VerifyAndClearExpectations(mockStore.get());
    };

    logging::setLevel(logging::Level::Debug);

    // a) The interrupted transfer surfaces as a download error
    runSubCase(base::Error {"The document is empty"});

    // b) The manifest arrived complete just before the shutdown
    runSubCase(base::RespOrError<json::Json>(makeManifest("cityhash", true)));

    logging::setLevel(logging::Level::Warn);
}

// A shutdown during the CITY download (partial body) keeps the previous FAILED status untouched
TEST_F(GeoManagerTest, RemoteUpsertShutdownDuringDatabaseKeepsFailed)
{
    auto manager = getEmptyManager();

    auto cityFile = getTmpDb();
    auto cityPath = std::filesystem::path(cityFile).string();
    auto cityContent = getContentDb(cityFile);
    auto cityHash = base::utils::hash::md5(cityContent);

    // First sync: the manifest cannot be downloaded, both types end FAILED (its WARNING is expected, not captured)
    EXPECT_CALL(*mockDownloader, downloadManifest(g_manifestUrl))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(base::Error {"connection refused"})))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(makeManifest(cityHash, true))));
    manager.remoteUpsert(g_manifestUrl, cityPath, "/tmp/asn.mmdb");
    const auto before = manager.getGeoStatus();
    ASSERT_EQ(before.size(), 2U);
    ASSERT_EQ(before[0].status, base::SyncStatus::FAILED);
    ASSERT_EQ(before[1].status, base::SyncStatus::FAILED);

    // Second sync: the shutdown arrives while CITY is being transferred; ASN is never downloaded
    EXPECT_CALL(*mockDownloader, downloadHTTPS(testing::_)).Times(0);
    EXPECT_CALL(*mockDownloader, downloadHTTPS(g_cityUrl))
        .WillOnce(testing::Invoke(
            [&manager, cityContent](const std::string&) -> base::RespOrError<std::string>
            {
                manager.requestShutdown();
                return cityContent.substr(0, cityContent.size() / 2);
            }));

    logging::setLevel(logging::Level::Debug);
    auto logs = captureLogs([&]() { manager.remoteUpsert(g_manifestUrl, cityPath, "/tmp/asn.mmdb"); });

    EXPECT_EQ(countAtLevel(logs.warn, "warning", ""), 0U);
    EXPECT_EQ(countAtLevel(logs.info, "debug", "while updating"), 1U);
    EXPECT_EQ(countAtLevel(logs.info, "debug", "Download attempt"), 0U);
    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);
    EXPECT_EQ(status[0].status, base::SyncStatus::FAILED);
    EXPECT_EQ(status[0].available, before[0].available);
    EXPECT_EQ(status[0].hash, before[0].hash);
    EXPECT_EQ(status[1].status, base::SyncStatus::FAILED);

    logging::setLevel(logging::Level::Warn);
}

// With no shutdown requested, a manifest download error is still a WARNING and marks both types FAILED
TEST_F(GeoManagerTest, RemoteUpsertManifestErrorStillWarns)
{
    auto manager = getEmptyManager();

    EXPECT_CALL(*mockDownloader, downloadManifest(g_manifestUrl))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(base::Error {"connection refused"})));

    logging::setLevel(logging::Level::Debug);
    auto logs = captureLogs([&]() { manager.remoteUpsert(g_manifestUrl, "/tmp/city.mmdb", "/tmp/asn.mmdb"); });

    EXPECT_EQ(countAtLevel(logs.warn, "warning", "Cannot download manifest"), 1U);
    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);
    for (const auto& s : status)
    {
        EXPECT_EQ(s.status, base::SyncStatus::FAILED);
    }

    logging::setLevel(logging::Level::Warn);
}

// A shutdown that makes the CITY transfer fail keeps the previous FAILED status without a WARNING
TEST_F(GeoManagerTest, RemoteUpsertShutdownDuringDatabaseErrorKeepsFailed)
{
    auto manager = getEmptyManager();

    auto cityFile = getTmpDb();
    auto cityPath = std::filesystem::path(cityFile).string();
    auto cityHash = base::utils::hash::md5(getContentDb(cityFile));

    // First sync: the manifest cannot be downloaded, both types end FAILED (its WARNING is expected, not captured)
    EXPECT_CALL(*mockDownloader, downloadManifest(g_manifestUrl))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(base::Error {"connection refused"})))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(makeManifest(cityHash, true))));
    manager.remoteUpsert(g_manifestUrl, cityPath, "/tmp/asn.mmdb");
    ASSERT_EQ(manager.getGeoStatus()[0].status, base::SyncStatus::FAILED);

    // Second sync: the shutdown aborts the CITY transfer with an error
    EXPECT_CALL(*mockDownloader, downloadHTTPS(testing::_)).Times(0);
    EXPECT_CALL(*mockDownloader, downloadHTTPS(g_cityUrl))
        .WillOnce(testing::Invoke(
            [&manager](const std::string&) -> base::RespOrError<std::string>
            {
                manager.requestShutdown();
                return base::Error {"Operation was aborted by an application callback"};
            }));

    logging::setLevel(logging::Level::Debug);
    auto logs = captureLogs([&]() { manager.remoteUpsert(g_manifestUrl, cityPath, "/tmp/asn.mmdb"); });

    EXPECT_EQ(countAtLevel(logs.warn, "warning", ""), 0U);
    EXPECT_EQ(countAtLevel(logs.info, "debug", "while updating"), 1U);
    EXPECT_EQ(countAtLevel(logs.info, "debug", "Download attempt"), 0U);
    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);
    EXPECT_EQ(status[0].status, base::SyncStatus::FAILED);

    logging::setLevel(logging::Level::Warn);
}

// A shutdown between the update check and the first download attempt keeps CITY READY
TEST_F(GeoManagerTest, RemoteUpsertShutdownBeforeDatabaseDownloadKeepsReady)
{
    auto manager = getEmptyManager();

    // Newest expectation wins: the 1st read is needsUpdate() in remoteUpsert, the 2nd the one in processDbEntry()
    EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME)))
        .WillOnce(testing::Invoke(
            [&manager](const base::Name&) -> base::RespOrError<store::Doc>
            {
                manager.requestShutdown();
                return storeReadError<store::Doc>();
            }))
        .WillOnce(testing::Return(storeReadError<store::Doc>()));
    EXPECT_CALL(*mockDownloader, downloadManifest(g_manifestUrl))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(makeManifest("cityhash", false))));
    EXPECT_CALL(*mockDownloader, downloadHTTPS(testing::_)).Times(0);

    logging::setLevel(logging::Level::Debug);
    auto logs = captureLogs([&]() { manager.remoteUpsert(g_manifestUrl, "/tmp/city.mmdb", "/tmp/asn.mmdb"); });

    EXPECT_EQ(countAtLevel(logs.warn, "warning", ""), 0U);
    EXPECT_EQ(countAtLevel(logs.info, "debug", "while updating"), 1U);
    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);
    EXPECT_EQ(status[0].status, base::SyncStatus::READY);
    EXPECT_FALSE(status[0].available);
    EXPECT_TRUE(status[0].hash.empty());

    logging::setLevel(logging::Level::Warn);
}

// A shutdown that arrives after the database was downloaded and validated does not undo the update
TEST_F(GeoManagerTest, RemoteUpsertShutdownAfterDownloadKeepsTheUpdate)
{
    auto manager = getEmptyManager();

    auto cityFile = getTmpDb();
    auto cityPath = std::filesystem::path(cityFile).string();
    auto cityContent = getContentDb(cityFile);
    auto cityHash = base::utils::hash::md5(cityContent);

    EXPECT_CALL(*mockDownloader, downloadManifest(g_manifestUrl))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(makeManifest(cityHash, false))));
    EXPECT_CALL(*mockDownloader, downloadHTTPS(g_cityUrl))
        .WillOnce(testing::Return(base::RespOrError<std::string>(cityContent)));
    EXPECT_CALL(*mockDownloader, extractMmdbFromGz(testing::_, cityPath + ".tmp"))
        .WillOnce(testing::Invoke(
            [&manager, cityContent, cityPath](const std::string&, const std::string&) -> base::OptError
            {
                manager.requestShutdown();
                std::ofstream ofs(cityPath + ".tmp", std::ios::binary);
                ofs.write(cityContent.c_str(), cityContent.size());
                ofs.close();
                return base::noError();
            }));
    EXPECT_CALL(*mockStore, upsertDoc(base::Name(INTERNAL_NAME), testing::_))
        .WillRepeatedly(testing::Return(storeOk()));

    logging::setLevel(logging::Level::Debug);
    auto logs = captureLogs([&]() { manager.remoteUpsert(g_manifestUrl, cityPath, "/tmp/asn.mmdb"); });

    EXPECT_EQ(countAtLevel(logs.warn, "warning", ""), 0U);
    EXPECT_EQ(countAtLevel(logs.info, "debug", "while updating"), 0U);
    EXPECT_EQ(countAtLevel(logs.info, "info", "Successfully updated CITY"), 1U);
    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);
    EXPECT_EQ(status[0].status, base::SyncStatus::READY);
    EXPECT_TRUE(status[0].available);
    EXPECT_EQ(status[0].hash, cityHash);

    logging::setLevel(logging::Level::Warn);
}

// A shutdown during the CITY download (partial body) keeps the default READY status: never FAILED
TEST_F(GeoManagerTest, RemoteUpsertShutdownDuringDatabaseKeepsReady)
{
    auto manager = getEmptyManager();

    auto cityFile = getTmpDb();
    auto cityPath = std::filesystem::path(cityFile).string();
    auto cityContent = getContentDb(cityFile);
    auto cityHash = base::utils::hash::md5(cityContent);

    EXPECT_CALL(*mockDownloader, downloadManifest(g_manifestUrl))
        .WillOnce(testing::Return(base::RespOrError<json::Json>(makeManifest(cityHash, true))));
    EXPECT_CALL(*mockDownloader, downloadHTTPS(testing::_)).Times(0);
    EXPECT_CALL(*mockDownloader, downloadHTTPS(g_cityUrl))
        .WillOnce(testing::Invoke(
            [&manager, cityContent](const std::string&) -> base::RespOrError<std::string>
            {
                manager.requestShutdown();
                return cityContent.substr(0, cityContent.size() / 2);
            }));

    logging::setLevel(logging::Level::Debug);
    auto logs = captureLogs([&]() { manager.remoteUpsert(g_manifestUrl, cityPath, "/tmp/asn.mmdb"); });

    EXPECT_EQ(countAtLevel(logs.warn, "warning", ""), 0U);
    EXPECT_EQ(countAtLevel(logs.info, "debug", "while updating"), 1U);
    EXPECT_EQ(countAtLevel(logs.info, "debug", "Download attempt"), 0U);
    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);
    EXPECT_EQ(status[0].status, base::SyncStatus::READY);
    EXPECT_FALSE(status[0].available);
    EXPECT_TRUE(status[0].hash.empty());

    logging::setLevel(logging::Level::Warn);
}

/**************************************************************************
 * ErrorCode getErrorDescription coverage
 *************************************************************************/

TEST(ErrorCodeTest, GetErrorDescriptionAllCodes)
{
    // Exercise every ErrorCode to cover all switch branches
    EXPECT_EQ(getErrorDescription(ErrorCode::SUCCESS), "Success");
    EXPECT_EQ(getErrorDescription(ErrorCode::DB_NOT_AVAILABLE), "Database is not available");
    EXPECT_EQ(getErrorDescription(ErrorCode::DB_HANDLE_EXPIRED), "Database handle expired");
    EXPECT_EQ(getErrorDescription(ErrorCode::DB_TYPE_NOT_AVAILABLE), "Type doesn't have a database available");
    EXPECT_EQ(getErrorDescription(ErrorCode::IP_TRANSLATION), "Error translating IP address");
    EXPECT_EQ(getErrorDescription(ErrorCode::IP_NOT_FOUND), "No data found for the IP address");
    EXPECT_EQ(getErrorDescription(ErrorCode::DATA_TYPE_MISMATCH), "Data type mismatch");
    EXPECT_EQ(getErrorDescription(ErrorCode::DATA_TYPE_MISMATCH_SIMPLE), "Data type is not a simple type");
    EXPECT_EQ(getErrorDescription(ErrorCode::DATA_TYPE_MISMATCH_STRING), "Data type is not a string");
    EXPECT_EQ(getErrorDescription(ErrorCode::DATA_TYPE_MISMATCH_UINT32), "Data type is not a uint32");
    EXPECT_EQ(getErrorDescription(ErrorCode::DATA_TYPE_MISMATCH_DOUBLE), "Data type is not a double");
    EXPECT_EQ(getErrorDescription(ErrorCode::DATA_ENTRY_EMPTY), "Entry data list is empty");
    EXPECT_EQ(getErrorDescription(ErrorCode::MMDB_VALUE_ERROR), "Error getting value from MMDB");
    EXPECT_EQ(getErrorDescription(ErrorCode::MMDB_LIBMMDB_ERROR), "Error from libmaxminddb");
    EXPECT_EQ(getErrorDescription(ErrorCode::MMDB_RETRIEVAL_ENTRY_LIST), "Error getting entry data list");
    EXPECT_EQ(getErrorDescription(ErrorCode::MMDB_DUMP_ENTRY), "Error dumping entry data");
    EXPECT_EQ(getErrorDescription(ErrorCode::UNKNOWN_ERROR), "Unknown error");
}

TEST(ErrorCodeTest, GetErrorDescriptionInvalidCode)
{
    // Force the default return path with an invalid code value
    auto invalidCode = static_cast<ErrorCode>(255);
    EXPECT_EQ(getErrorDescription(invalidCode), "Unknown error code");
}

TEST(ErrorCodeTest, StreamOperator)
{
    std::ostringstream oss;
    oss << ErrorCode::IP_NOT_FOUND;
    EXPECT_EQ(oss.str(), "No data found for the IP address");

    oss.str("");
    oss << ErrorCode::SUCCESS;
    EXPECT_EQ(oss.str(), "Success");
}

/**************************************************************************
 * Result class coverage
 *************************************************************************/

TEST(ResultTest, DefaultConstructor)
{
    Result<int> res;
    EXPECT_TRUE(res.isError());
    EXPECT_EQ(res.error(), ErrorCode::UNKNOWN_ERROR);
}

TEST(ResultTest, ValueConstructor)
{
    Result<std::string> res(std::string("hello"));
    EXPECT_FALSE(res.isError());
    EXPECT_EQ(res.value(), "hello");
}

TEST(ResultTest, ErrorConstructor)
{
    Result<int> res(ErrorCode::DB_NOT_AVAILABLE);
    EXPECT_TRUE(res.isError());
    EXPECT_EQ(res.error(), ErrorCode::DB_NOT_AVAILABLE);
    EXPECT_EQ(res.readableStr(), "Database is not available");
}

TEST(ResultTest, ReadableStrSuccess)
{
    Result<int> res(42);
    EXPECT_EQ(res.readableStr(), "success");
}

// ==================== getGeoStatus Tests ====================

TEST_F(GeoManagerTest, InitialStatusEmptyManager)
{
    auto manager = getEmptyManager();

    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);

    for (const auto& s : status)
    {
        EXPECT_EQ(s.status, base::SyncStatus::READY);
        EXPECT_FALSE(s.available);
        EXPECT_TRUE(s.hash.empty());
        EXPECT_EQ(s.lastSuccessfulUpdate, 0U);
    }

    // Check names
    EXPECT_EQ(status[0].name, "city");
    EXPECT_EQ(status[1].name, "asn");
}

TEST_F(GeoManagerTest, StatusReflectsLoadedDbs)
{
    auto cityFile = getTmpDb();

    auto manager = getManagerWithDb(cityFile, Type::CITY);

    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);

    // CITY (reported as "city") should be available
    const auto& geoStatus = status[0];
    EXPECT_EQ(geoStatus.name, "city");
    EXPECT_TRUE(geoStatus.available);
    EXPECT_FALSE(geoStatus.hash.empty());
    EXPECT_EQ(geoStatus.status, base::SyncStatus::READY);

    // ASN should not be available
    const auto& asnStatus = status[1];
    EXPECT_EQ(asnStatus.name, "asn");
    EXPECT_FALSE(asnStatus.available);
}

// last_successful_update persisted in the store must be restored on load (survives restart).
TEST_F(GeoManagerTest, StatusRestoresLastSuccessfulUpdateFromStore)
{
    auto cityFile = getTmpDb();

    json::Json docJson;
    docJson.setString(cityFile, "/city/path");
    docJson.setString("hash", "/city/hash");
    docJson.setInt64(1769111225, "/city/generated_at");
    docJson.setInt64(1700000000, "/city/last_successful_update");

    EXPECT_CALL(*mockStore, readDoc(base::Name(INTERNAL_NAME))).WillOnce(testing::Return(storeReadDocResp(docJson)));

    Manager manager(mockStore, mockDownloader);

    auto status = manager.getGeoStatus();
    ASSERT_EQ(status.size(), 2U);

    // CITY: restored timestamp from the store
    EXPECT_EQ(status[0].name, "city");
    EXPECT_TRUE(status[0].available);
    EXPECT_EQ(status[0].lastSuccessfulUpdate, 1700000000U);

    // ASN: absent in the doc → defaults (no timestamp)
    EXPECT_EQ(status[1].name, "asn");
    EXPECT_FALSE(status[1].available);
    EXPECT_EQ(status[1].lastSuccessfulUpdate, 0U);
}
