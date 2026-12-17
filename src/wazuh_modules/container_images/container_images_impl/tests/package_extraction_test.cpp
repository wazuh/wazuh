/*
 * Wazuh Module for Container Images
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "archive_image_reader.hpp"
#include "byte_stream.hpp"
#include "ci_logging_helper.hpp"
#include "container_images_config.hpp"
#include "container_images_db.hpp"
#include "container_images_impl.hpp"
#include "dbsync.hpp"
#include "image_fixtures.hpp"
#include "layer_composer.hpp"
#include "layer_reader.hpp"
#include "packageDbParser.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#ifdef __linux__
#include <unistd.h>
#endif

using namespace containerimages;
using namespace imagefixtures;

namespace
{
    const std::string DPKG_STATUS_PATH {"var/lib/dpkg/status"};
    const std::string APK_DB_PATH {"lib/apk/db/installed"};
    const std::string APK_USR_DB_PATH {"usr/lib/apk/db/installed"};
    const std::string RPM_SQLITE_PATH {"var/lib/rpm/rpmdb.sqlite"};
    const std::string RPM_SQLITE_USR_PATH {"usr/lib/sysimage/rpm/rpmdb.sqlite"};
    const std::string RPM_NDB_PATH {"var/lib/rpm/Packages.db"};
    const std::string RPM_NDB_USR_PATH {"usr/lib/sysimage/rpm/Packages.db"};
    const std::string RPM_BDB_PATH {"var/lib/rpm/Packages"};
    const std::string RPM_BDB_USR_PATH {"usr/lib/sysimage/rpm/Packages"};
    const std::string DPKG_STATUS_D_PATH {"var/lib/dpkg/status.d/"};
    const std::string PACMAN_PATH {"var/lib/pacman/local/desc"};
    /// What the module reports for a Berkeley DB database on a platform that cannot read it.
    const std::string RPM_BDB_UNSUPPORTED_FORMAT {"rpm Berkeley DB (not supported on this platform)"};
    constexpr char TYPE_HARDLINK {'1'};
    constexpr char TYPE_SYMLINK {'2'};
    const std::string OS_RELEASE_PATH {"etc/os-release"};
    const std::string OS_RELEASE_USR_PATH {"usr/lib/os-release"};

    std::string osRelease(const std::string& id, const std::string& version = "1")
    {
        return "NAME=\"" + id + " Linux\"\nID=" + id + "\nVERSION_ID=\"" + version + "\"\n";
    }

    /// @brief Unique name for a temporary directory, so concurrent runs never collide.
    std::string uniqueName()
    {
        static std::atomic<unsigned> counter {0};
        const auto now {std::chrono::steady_clock::now().time_since_epoch().count()};
        return "container_images_extraction_" + std::to_string(now) + "_" + std::to_string(counter++);
    }

    void setNullLogger()
    {
        LoggingHelper::setLogCallback([](const modules_log_level_t, const char*) {});
    }

    /// @brief Puts the null logger back when a test that captured the log leaves, whichever way it leaves.
    ///
    /// A failed ASSERT returns from the test at once, and the next test would log into what the lambda captured.
    class LogCallbackGuard
    {
        public:
            LogCallbackGuard() = default;
            LogCallbackGuard(const LogCallbackGuard&) = delete;
            LogCallbackGuard& operator=(const LogCallbackGuard&) = delete;

            ~LogCallbackGuard()
            {
                setNullLogger();
            }
    };

    /// @brief Read every entry of a tar held in memory, keeping the content of each one.
    struct ReadEntry
    {
        LayerEntry entry;
        std::string content;
    };

    std::vector<ReadEntry> readAll(const std::string& tar, bool& complete)
    {
        std::vector<ReadEntry> entries;
        MemoryByteStream stream {tar};

        complete = LayerReader::read(stream, [&entries](const LayerEntry & entry, IByteStream & content)
        {
            ReadEntry read;
            read.entry = entry;
            read.content.resize(static_cast<std::size_t>(entry.size));
            read.content.resize(readExact(content, read.content.data(), read.content.size()));
            entries.push_back(std::move(read));
            return true;
        });

        return entries;
    }

    /// @brief The package names of a record list, sorted, so tests compare sets.
    std::vector<std::string> packageNames(const std::vector<ImagePackageRecord>& packages)
    {
        std::vector<std::string> names;

        for (const auto& package : packages)
        {
            names.push_back(package.name);
        }

        std::sort(names.begin(), names.end());
        return names;
    }

    /// @brief Snapshot of a layer built from a tar in memory.
    LayerSnapshot snapshotOf(const std::string& tar)
    {
        MemoryByteStream stream {tar};
        return readLayerSnapshot(stream);
    }

    /// @brief Builds an image on disk, as an OCI layout directory or as a saved archive.
    ///
    /// The layers are given as tar buffers in manifest order, so a test states the layer
    /// order it exercises and nothing else.
    class ImageBuilder
    {
        public:
            ImageBuilder()
                : m_root {std::filesystem::temp_directory_path() / uniqueName()}
            {
                std::filesystem::remove_all(m_root);
                std::filesystem::create_directories(m_root);
            }

            ~ImageBuilder()
            {
                std::filesystem::remove_all(m_root);
            }

            ImageBuilder(const ImageBuilder&) = delete;
            ImageBuilder& operator=(const ImageBuilder&) = delete;

            /// @brief Add one layer, compressed or not, in manifest order.
            void addLayer(const std::string& tar, const bool compressed = true)
            {
                m_layers.push_back(compressed ? gzip(tar) : tar);
            }

            /// @brief Write an OCI image layout directory and return its path.
            /// @param annotations Raw annotations object of the index entry.
            std::string writeOciLayout(const std::string& annotations =
                                           R"({"org.opencontainers.image.ref.name":"example:latest"})")
            {
                return writeOciLayoutEntries({annotations});
            }

            /// @brief Write an OCI image layout directory whose index lists the same manifest once per
            ///        entry, as `docker save a:1 a:stable` does.
            /// @param annotations Raw annotations object of each index entry.
            std::string writeOciLayoutEntries(const std::vector<std::string>& annotations)
            {
                const auto layout {m_root / "layout"};
                std::filesystem::create_directories(layout / "blobs" / "sha256");

                write(layout / "oci-layout", R"({"imageLayoutVersion":"1.0.0"})");

                std::string layerDescriptors;

                for (std::size_t index = 0; index < m_layers.size(); ++index)
                {
                    const auto digest {layerDigest(index)};
                    write(layout / "blobs" / "sha256" / digest, m_layers[index]);
                    layerDescriptors += (layerDescriptors.empty() ? "" : ",");
                    layerDescriptors += R"({"digest":"sha256:)" + digest + R"("})";
                }

                write(layout / "blobs" / "sha256" / CONFIG_DIGEST, CONFIG_BLOB);
                write(layout / "blobs" / "sha256" / MANIFEST_DIGEST,
                      R"({"config":{"digest":"sha256:)" + CONFIG_DIGEST + R"("},"layers":[)" + layerDescriptors + "]}");
                std::string entries;

                for (const auto& entryAnnotations : annotations)
                {
                    entries += (entries.empty() ? "" : ",");
                    entries += R"({"digest":"sha256:)" + MANIFEST_DIGEST + R"(","annotations":)" + entryAnnotations + "}";
                }

                write(layout / "index.json", R"({"manifests":[)" + entries + "]}");

                return layout.string();
            }

            /// @brief Write a saved image archive with the `docker save` layout.
            /// @param repoTags Raw `RepoTags` list of the manifest entry.
            std::string writeDockerArchive(const std::string& repoTags = R"(["example:latest"])")
            {
                std::string archive;
                std::string layerNames;

                for (std::size_t index = 0; index < m_layers.size(); ++index)
                {
                    const auto name {"layer" + std::to_string(index) + "/layer.tar"};
                    archive += tarMember(name, m_layers[index]);
                    layerNames += (layerNames.empty() ? "" : ",");
                    layerNames += "\"" + name + "\"";
                }

                archive += tarMember(CONFIG_DIGEST + ".json", CONFIG_BLOB);
                archive += tarMember("manifest.json",
                                     R"([{"Config":")" + CONFIG_DIGEST + R"(.json","RepoTags":)" + repoTags + R"(,"Layers":[)" +
                                     layerNames + "]}]");
                archive += tarEnd();

                const auto path {m_root / "image.tar"};
                write(path, archive);

                return path.string();
            }

            /// @brief Write a saved image archive holding an OCI layout.
            std::string writeOciArchive()
            {
                std::string archive;
                std::string layerDescriptors;

                for (std::size_t index = 0; index < m_layers.size(); ++index)
                {
                    const auto name {"blobs/sha256/" + layerDigest(index)};
                    archive += tarMember(name, m_layers[index]);
                    layerDescriptors += (layerDescriptors.empty() ? "" : ",");
                    layerDescriptors += R"({"digest":"sha256:)" + layerDigest(index) + R"("})";
                }

                archive += tarMember("oci-layout", R"({"imageLayoutVersion":"1.0.0"})");
                archive += tarMember("blobs/sha256/" + CONFIG_DIGEST, CONFIG_BLOB);
                archive += tarMember("blobs/sha256/" + MANIFEST_DIGEST,
                                     R"({"config":{"digest":"sha256:)" + CONFIG_DIGEST + R"("},"layers":[)" +
                                     layerDescriptors + "]}");
                archive += tarMember("index.json",
                                     R"({"manifests":[{"digest":"sha256:)" + MANIFEST_DIGEST +
                                     R"(","annotations":{"org.opencontainers.image.ref.name":"example:latest"}}]})");
                archive += tarEnd();

                const auto path {m_root / "image-oci.tar"};
                write(path, archive);

                return path.string();
            }

            static const std::string CONFIG_DIGEST;
            static const std::string MANIFEST_DIGEST;
            static const std::string CONFIG_BLOB;

        private:
            static std::string layerDigest(const std::size_t index)
            {
                // A digest-shaped name; the reader resolves blobs by name, it does not verify
                // digests, which is the job of the source that produced the image.
                return "layer" + std::string(59, '0') + std::to_string(index);
            }

            static void write(const std::filesystem::path& path, const std::string& content)
            {
                std::ofstream stream {path, std::ios::binary};
                stream.write(content.data(), static_cast<std::streamsize>(content.size()));
            }

            std::filesystem::path m_root;
            std::vector<std::string> m_layers;
    };

    const std::string ImageBuilder::CONFIG_DIGEST {"config" + std::string(58, '0')};
    const std::string ImageBuilder::MANIFEST_DIGEST {"manifest" + std::string(56, '0')};
    const std::string ImageBuilder::CONFIG_BLOB {R"({"os":"linux","architecture":"amd64"})"};
} // namespace

class PackageExtractionTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            setNullLogger();
        }
};

// ---------------------------------------------------------------------------
// Byte streams.
// ---------------------------------------------------------------------------

TEST_F(PackageExtractionTest, MemoryStreamReadsEverythingAndThenReportsEnd)
{
    MemoryByteStream stream {"abcdef"};

    std::string buffer;
    buffer.resize(6);
    EXPECT_EQ(readExact(stream, buffer.data(), buffer.size()), 6U);
    EXPECT_EQ(buffer, "abcdef");
    EXPECT_EQ(stream.read(buffer.data(), buffer.size()), 0U);
}

TEST_F(PackageExtractionTest, BoundedStreamNeverReadsPastItsLimit)
{
    MemoryByteStream source {"abcdef"};
    BoundedByteStream bounded {source, 3};

    std::string buffer;
    buffer.resize(6);
    EXPECT_EQ(readExact(bounded, buffer.data(), buffer.size()), 3U);
    EXPECT_EQ(buffer.substr(0, 3), "abc");
    EXPECT_EQ(bounded.remaining(), 0U);

    // The bytes the bounded stream did not expose are still there for the next reader.
    EXPECT_EQ(readExact(source, buffer.data(), 3), 3U);
    EXPECT_EQ(buffer.substr(0, 3), "def");
}

TEST_F(PackageExtractionTest, LayerStreamDecompressesAGzipMember)
{
    // A payload larger than the internal buffer, so more than one inflate round is needed.
    std::string payload;

    for (int i = 0; i < 20000; ++i)
    {
        payload += "package data ";
    }

    const auto compressed {gzip(payload)};
    ASSERT_LT(compressed.size(), payload.size());

    MemoryByteStream source {compressed};
    LayerByteStream stream {source};

    std::string output;
    std::string chunk;
    chunk.resize(4096);

    while (true)
    {
        const auto got {stream.read(chunk.data(), chunk.size())};

        if (got == 0)
        {
            break;
        }

        output.append(chunk.data(), got);
    }

    EXPECT_EQ(output, payload);
}

TEST_F(PackageExtractionTest, LayerStreamPassesUncompressedBytesThrough)
{
    // An OCI layer may be stored uncompressed, so the format is decided from the bytes.
    MemoryByteStream source {"plain tar bytes"};
    LayerByteStream stream {source};

    std::string buffer;
    buffer.resize(32);
    const auto got {readExact(stream, buffer.data(), buffer.size())};

    EXPECT_EQ(std::string(buffer.data(), got), "plain tar bytes");
}

TEST_F(PackageExtractionTest, LayerStreamStopsOnATruncatedMember)
{
    auto compressed {gzip(std::string(4096, 'x'))};
    compressed.resize(compressed.size() / 2);

    MemoryByteStream source {compressed};
    LayerByteStream stream {source};

    std::string buffer;
    buffer.resize(8192);

    // Truncated input ends the stream instead of throwing or looping.
    EXPECT_NO_THROW(readExact(stream, buffer.data(), buffer.size()));
    EXPECT_EQ(stream.read(buffer.data(), buffer.size()), 0U);
}

TEST_F(PackageExtractionTest, LayerStreamDecompressesAZstdFrame)
{
    // zstd is the second compression the OCI image specification defines for a layer.
    std::string payload;

    for (int i = 0; i < 20000; ++i)
    {
        payload += "package data ";
    }

    const auto compressed {zstd(payload)};
    ASSERT_LT(compressed.size(), payload.size());

    MemoryByteStream source {compressed};
    LayerByteStream stream {source};

    EXPECT_EQ(stream.compression(), LayerCompression::Zstd);

    std::string output;
    std::string chunk;
    chunk.resize(4096);

    while (true)
    {
        const auto got {stream.read(chunk.data(), chunk.size())};

        if (got == 0)
        {
            break;
        }

        output.append(chunk.data(), got);
    }

    EXPECT_EQ(output, payload);
}

TEST_F(PackageExtractionTest, LayerStreamStopsOnATruncatedZstdFrame)
{
    auto compressed {zstd(std::string(4096, 'x'))};
    compressed.resize(compressed.size() / 2);

    MemoryByteStream source {compressed};
    LayerByteStream stream {source};

    std::string buffer;
    buffer.resize(8192);

    EXPECT_NO_THROW(readExact(stream, buffer.data(), buffer.size()));
    EXPECT_EQ(stream.read(buffer.data(), buffer.size()), 0U);
}

TEST_F(PackageExtractionTest, LayerStreamReportsTheCompressionItFound)
{
    const std::vector<std::pair<std::string, LayerCompression>> cases
    {
        {gzip("payload"), LayerCompression::Gzip},
        {zstd("payload"), LayerCompression::Zstd},
        {std::string("\xfd\x37\x7a\x58\x5a\x00", 6) + "payload", LayerCompression::Xz},
        {std::string("BZh9") + "payload", LayerCompression::Bzip2},
        {std::string("\x04\x22\x4d\x18", 4) + "payload", LayerCompression::Lz4},
        {std::string("plain tar bytes"), LayerCompression::None},
    };

    for (const auto& [content, expected] : cases)
    {
        MemoryByteStream source {content};
        LayerByteStream stream {source};

        EXPECT_EQ(stream.compression(), expected) << "for " << compressionName(expected);
    }
}

TEST_F(PackageExtractionTest, LayerStreamYieldsNothingForACompressionItCannotRead)
{
    // A recognized compression that cannot be decompressed must yield no bytes, so the
    // compressed bytes are never handed to the tar reader as if they were tar data. That
    // is what lets the caller report the layer instead of calling it malformed.
    for (const auto& content :
            {
                std::string("\xfd\x37\x7a\x58\x5a\x00", 6) + std::string(4096, 'x'),
                std::string("BZh9") + std::string(4096, 'x'),
                std::string("\x04\x22\x4d\x18", 4) + std::string(4096, 'x'),
            })
    {
        MemoryByteStream source {content};
        LayerByteStream stream {source};

        EXPECT_FALSE(isCompressionSupported(stream.compression()));

        std::string buffer;
        buffer.resize(512);
        EXPECT_EQ(stream.read(buffer.data(), buffer.size()), 0U);
    }
}

TEST_F(PackageExtractionTest, LayerReaderReadsAZstdCompressedLayer)
{
    // End to end over a layer: compressed with zstd, composed, and parsed.
    const auto tar {tarMember("var/lib/dpkg/status", dpkgStanza("bash", "5.2.15-2+b13"))};

    MemoryByteStream source {zstd(tar)};
    LayerByteStream stream {source};
    const auto snapshot {readLayerSnapshot(stream)};

    EXPECT_TRUE(snapshot.complete);

    LayerComposer composer;
    composer.apply(snapshot);

    const auto packages {composer.packages()};
    ASSERT_EQ(packages.size(), 1U);
    EXPECT_EQ(packages.front().name, "bash");
    EXPECT_EQ(packages.front().version, "5.2.15-2+b13");
}

// ---------------------------------------------------------------------------
// Layer reader: tar variants and deletion markers.
// ---------------------------------------------------------------------------

TEST_F(PackageExtractionTest, LayerReaderReportsEntriesAndContent)
{
    const auto tar {tarMember("etc/hostname", "example\n") + tarMember("var/", "", TYPE_DIRECTORY) + tarEnd()};

    bool complete {false};
    const auto entries {readAll(tar, complete)};

    ASSERT_TRUE(complete);
    ASSERT_EQ(entries.size(), 2U);
    EXPECT_EQ(entries[0].entry.path, "etc/hostname");
    EXPECT_TRUE(entries[0].entry.isRegularFile);
    EXPECT_EQ(entries[0].content, "example\n");
    EXPECT_EQ(entries[1].entry.path, "var/");
    EXPECT_FALSE(entries[1].entry.isRegularFile);
}

TEST_F(PackageExtractionTest, LayerReaderNormalizesLeadingPathMarkers)
{
    const auto tar {tarMember("./var/lib/dpkg/status", "data") + tarEnd()};

    bool complete {false};
    const auto entries {readAll(tar, complete)};

    ASSERT_EQ(entries.size(), 1U);
    EXPECT_EQ(entries[0].entry.path, DPKG_STATUS_PATH);
}

TEST_F(PackageExtractionTest, LayerReaderNormalizesInterleavedPathMarkers)
{
    // "/./var/..." strips one leading slash to "./var/...", which needs a second "./"
    // pass to finish normalizing: the two prefixes must be stripped until neither
    // applies, not just once each.
    const auto tar {tarMember("/./var/lib/dpkg/status", "data") + tarEnd()};

    bool complete {false};
    const auto entries {readAll(tar, complete)};

    ASSERT_EQ(entries.size(), 1U);
    EXPECT_EQ(entries[0].entry.path, DPKG_STATUS_PATH);
}

TEST_F(PackageExtractionTest, LayerReaderJoinsTheUstarPrefixField)
{
    const auto tar {tarMember("status", "data", TYPE_REGULAR, "var/lib/dpkg") + tarEnd()};

    bool complete {false};
    const auto entries {readAll(tar, complete)};

    ASSERT_EQ(entries.size(), 1U);
    EXPECT_EQ(entries[0].entry.path, DPKG_STATUS_PATH);
}

TEST_F(PackageExtractionTest, LayerReaderAppliesAGnuLongName)
{
    const std::string longPath {"var/lib/" + std::string(120, 'a') + "/dpkg/status"};
    const auto tar {gnuLongName(longPath) + tarMember("truncated", "data") + tarEnd()};

    bool complete {false};
    const auto entries {readAll(tar, complete)};

    ASSERT_EQ(entries.size(), 1U);
    EXPECT_EQ(entries[0].entry.path, longPath);
    EXPECT_EQ(entries[0].content, "data");
}

TEST_F(PackageExtractionTest, LayerReaderAppliesAPaxLongName)
{
    const std::string longPath {"usr/lib/" + std::string(130, 'b') + "/apk/db/installed"};
    const auto tar {paxLongName(longPath) + tarMember("truncated", "data") + tarEnd()};

    bool complete {false};
    const auto entries {readAll(tar, complete)};

    ASSERT_EQ(entries.size(), 1U);
    EXPECT_EQ(entries[0].entry.path, longPath);
    EXPECT_EQ(entries[0].content, "data");
}

TEST_F(PackageExtractionTest, LayerReaderAppliesAPaxSizeOverride)
{
    // A pax writer may leave the ustar size field at zero and encode the real size out
    // of band in a pax "size" record instead. Not honouring it would read the entry as
    // zero bytes and desync onto its real content, which the next iteration would
    // misread as the following header.
    const std::string content(600, 'x');

    // Built by hand rather than through tarMember(): the header must claim a size of
    // zero while real content bytes still follow it, which tarMember cannot express
    // since it always sizes the header from the content it is given.
    auto entry {tarMember(DPKG_STATUS_PATH, "", TYPE_REGULAR)};
    entry += content;
    entry.append((TAR_BLOCK - (content.size() % TAR_BLOCK)) % TAR_BLOCK, '\0');

    const auto tar {paxRecord("size", std::to_string(content.size())) + entry + tarEnd()};

    bool complete {false};
    const auto entries {readAll(tar, complete)};

    ASSERT_EQ(entries.size(), 1U);
    EXPECT_EQ(entries[0].entry.path, DPKG_STATUS_PATH);
    EXPECT_EQ(entries[0].content, content);
    EXPECT_TRUE(complete);
}

TEST_F(PackageExtractionTest, LayerReaderRejectsAHeaderWithABadChecksum)
{
    // The checksum is what lets the reader tell a genuine header apart from an
    // arbitrary 512-byte block; a mismatch must stop the layer rather than parse
    // whatever the corrupt fields happen to decode to.
    auto tar {tarMember(DPKG_STATUS_PATH, "data") + tarEnd()};
    tar[148] = '9'; // Corrupt one digit of the checksum field.

    bool complete {true};
    const auto entries {readAll(tar, complete)};

    EXPECT_TRUE(entries.empty());
    EXPECT_FALSE(complete);
}

TEST_F(PackageExtractionTest, LayerReaderRecognizesDeletionMarkers)
{
    const auto tar {tarMember("var/lib/.wh.dpkg", "") +
                    tarMember("var/lib/dpkg/.wh..wh..opq", "") +
                    tarEnd()};

    bool complete {false};
    const auto entries {readAll(tar, complete)};

    ASSERT_EQ(entries.size(), 2U);
    EXPECT_TRUE(entries[0].entry.isWhiteout);
    EXPECT_FALSE(entries[0].entry.isOpaqueDirectory);
    EXPECT_EQ(entries[0].entry.whiteoutTarget, "var/lib/dpkg");
    EXPECT_TRUE(entries[1].entry.isOpaqueDirectory);
    EXPECT_FALSE(entries[1].entry.isWhiteout);
    EXPECT_EQ(entries[1].entry.whiteoutTarget, "var/lib/dpkg");
}

TEST_F(PackageExtractionTest, LayerReaderSkipsTheContentTheCallbackIgnores)
{
    // The reader must resynchronize on the next header even when nothing read the entry,
    // which is what keeps an image cheap to scan.
    const auto tar {tarMember("big/file", std::string(5000, 'x')) + tarMember("etc/hostname", "example\n") + tarEnd()};

    std::vector<std::string> paths;
    MemoryByteStream stream {tar};

    const auto complete {LayerReader::read(stream, [&paths](const LayerEntry & entry, IByteStream&)
    {
        paths.push_back(entry.path);
        return true;
    })};

    EXPECT_TRUE(complete);
    EXPECT_EQ(paths, std::vector<std::string>({"big/file", "etc/hostname"}));
}

TEST_F(PackageExtractionTest, LayerReaderStopsWhenTheCallbackAsksIt)
{
    const auto tar {tarMember("first", "a") + tarMember("second", "b") + tarEnd()};

    int seen {0};
    MemoryByteStream stream {tar};

    const auto complete {LayerReader::read(stream, [&seen](const LayerEntry&, IByteStream&)
    {
        ++seen;
        return false;
    })};

    EXPECT_TRUE(complete);
    EXPECT_EQ(seen, 1);
}

TEST_F(PackageExtractionTest, LayerReaderReportsATruncatedArchive)
{
    auto tar {tarMember("var/lib/dpkg/status", std::string(2000, 'x'))};
    tar.resize(tar.size() - 700);

    bool complete {true};
    const auto entries {readAll(tar, complete)};

    EXPECT_FALSE(complete);
    // The entry was still reported, so a truncated layer costs the layer, not the scan.
    EXPECT_EQ(entries.size(), 1U);
}

TEST_F(PackageExtractionTest, LayerReaderHandlesGarbageWithoutThrowing)
{
    MemoryByteStream stream {std::string(1024, '\x7f')};

    EXPECT_NO_THROW(LayerReader::read(stream, [](const LayerEntry&, IByteStream&) { return true; }));
}

// ---------------------------------------------------------------------------
// Layer composition.
// ---------------------------------------------------------------------------

TEST_F(PackageExtractionTest, ComposerKeepsOnlyTheTrackedDatabases)
{
    const auto snapshot {snapshotOf(tarMember(DPKG_STATUS_PATH, "status data") +
                                    tarMember("etc/hostname", "example") +
                                    tarEnd())};

    ASSERT_EQ(snapshot.databases.size(), 1U);
    EXPECT_EQ(snapshot.databases.at(DPKG_STATUS_PATH), "status data");
}

TEST_F(PackageExtractionTest, ComposerLetsTheLastLayerWin)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd()));
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "8.0")) + tarEnd()));

    const auto packages {composer.packages()};

    ASSERT_EQ(packages.size(), 1U);
    EXPECT_EQ(packages.front().name, "curl");
    EXPECT_EQ(packages.front().version, "8.0");
}

TEST_F(PackageExtractionTest, ComposerAppliesAFileDeletionMarker)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd()));
    composer.apply(snapshotOf(tarMember("var/lib/dpkg/.wh.status", "") + tarEnd()));

    EXPECT_TRUE(composer.databases().empty());
    EXPECT_TRUE(composer.packages().empty());
}

TEST_F(PackageExtractionTest, ComposerAppliesADeletionMarkerOnAParentDirectory)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd()));
    composer.apply(snapshotOf(tarMember("var/lib/.wh.dpkg", "") + tarEnd()));

    EXPECT_TRUE(composer.databases().empty());
}

TEST_F(PackageExtractionTest, ComposerAppliesAnOpaqueDirectoryMarker)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd()));
    composer.apply(snapshotOf(tarMember("var/lib/dpkg/.wh..wh..opq", "") + tarEnd()));

    EXPECT_TRUE(composer.databases().empty());
}

TEST_F(PackageExtractionTest, ComposerAppliesTheOwnFilesOfALayerAfterItsMarkers)
{
    // A layer that both hides its directory and provides a new database keeps the new one:
    // the marker applies to what the earlier layers left, not to the layer itself.
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd()));
    composer.apply(snapshotOf(tarMember("var/lib/dpkg/.wh..wh..opq", "") +
                              tarMember(DPKG_STATUS_PATH, dpkgStanza("wget", "1.0")) +
                              tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"wget"}));
}

TEST_F(PackageExtractionTest, ComposerRecordsTheFormatsThatAreNotImplementedYet)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember("var/db/pkg/app-1.0/CONTENTS", "not parsed") +
                              tarMember(PACMAN_PATH, "not parsed") +
                              tarEnd()));

    EXPECT_TRUE(composer.packages().empty());
    EXPECT_EQ(composer.unsupportedFormats(), std::set<std::string>({"portage", "pacman"}));
}

TEST_F(PackageExtractionTest, ComposerReportsBothDatabasesOfAMixedImage)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) +
                              tarMember(APK_DB_PATH, apkStanza("busybox", "1.36")) +
                              tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"busybox", "curl"}));
}

TEST_F(PackageExtractionTest, ComposerDoesNotReportBothApkLocationsOfTheSameImage)
{
    // An image that happens to carry a real file at both apk database locations must not
    // report the same packages twice: they are alternate locations of one conceptual
    // database, not two, and duplicate rows collide on the packages table's primary key.
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(APK_DB_PATH, apkStanza("busybox", "1.36")) +
                              tarMember(APK_USR_DB_PATH, apkStanza("musl", "1.2.4")) +
                              tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"busybox"}));
}

TEST_F(PackageExtractionTest, ComposerIgnoresABareWhiteoutEntry)
{
    // ".wh." with nothing after the prefix names no target. Treating it as a whiteout of
    // "" would delete every tracked database instead of nothing.
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd()));
    composer.apply(snapshotOf(tarMember("var/lib/dpkg/.wh.", "") + tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"curl"}));
}

TEST_F(PackageExtractionTest, ComposerRetractsAnUnsupportedFormatWarningOnceItsPathIsRemoved)
{
    // The unsupported-format warning is tied to the path it was seen at, so it is
    // retracted the same way a tracked database is: an image whose pacman directory is
    // removed in a later layer should not keep reporting pacman once nothing pacman-shaped
    // survives composition.
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(PACMAN_PATH, "not parsed") + tarEnd()));
    EXPECT_EQ(composer.unsupportedFormats(), std::set<std::string>({"pacman"}));

    composer.apply(snapshotOf(tarMember("var/lib/.wh.pacman", "") + tarEnd()));

    EXPECT_TRUE(composer.unsupportedFormats().empty());
}

TEST_F(PackageExtractionTest, ComposerKeepsTheOsReleaseApartFromTheDatabases)
{
    const auto snapshot {snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian", "12")) +
                                    tarMember(OS_RELEASE_USR_PATH, osRelease("debian", "12")) +
                                    tarEnd())};

    EXPECT_TRUE(snapshot.databases.empty());
    EXPECT_EQ(snapshot.osReleases.size(), 2U);
}

TEST_F(PackageExtractionTest, ComposerReadsTheOperatingSystemOfTheEtcFile)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian", "12")) + tarEnd()));

    const auto os {composer.operatingSystem()};

    EXPECT_EQ(os.id, "debian");
    EXPECT_EQ(os.version, "12");
    EXPECT_EQ(os.name, "debian Linux");
}

TEST_F(PackageExtractionTest, ComposerFallsBackToTheUsrLibOsRelease)
{
    // Most images keep the file under /usr/lib and link /etc/os-release to it, and a link
    // is not a regular file, so the real one is the only one the layer carries.
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_USR_PATH, osRelease("alpine", "3.19")) + tarEnd()));

    EXPECT_EQ(composer.operatingSystem().id, "alpine");
}

TEST_F(PackageExtractionTest, ComposerPrefersTheEtcOsReleaseOverTheFallback)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_USR_PATH, osRelease("alpine")) +
                              tarMember(OS_RELEASE_PATH, osRelease("debian")) +
                              tarEnd()));

    EXPECT_EQ(composer.operatingSystem().id, "debian");
}

TEST_F(PackageExtractionTest, ComposerTakesTheOsReleaseFromTheLastLayerThatProvidesIt)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian", "11")) + tarEnd()));
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian", "12")) + tarEnd()));

    EXPECT_EQ(composer.operatingSystem().version, "12");
}

TEST_F(PackageExtractionTest, ComposerFallsBackWhenALaterLayerDeletesTheEtcOsRelease)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_USR_PATH, osRelease("alpine")) +
                              tarMember(OS_RELEASE_PATH, osRelease("debian")) +
                              tarEnd()));
    composer.apply(snapshotOf(tarMember("etc/.wh.os-release", "") + tarEnd()));

    EXPECT_EQ(composer.operatingSystem().id, "alpine");
}

TEST_F(PackageExtractionTest, ComposerReportsNoOperatingSystemWhenEveryOsReleaseIsDeleted)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian")) +
                              tarMember(OS_RELEASE_USR_PATH, osRelease("debian")) +
                              tarEnd()));
    composer.apply(snapshotOf(tarMember("etc/.wh.os-release", "") + tarMember("usr/lib/.wh.os-release", "") + tarEnd()));

    EXPECT_TRUE(composer.operatingSystem().empty());
}

TEST_F(PackageExtractionTest, ComposerDropsTheOsReleaseOfADeletedParentDirectory)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian")) + tarEnd()));
    composer.apply(snapshotOf(tarMember(".wh.etc", "") + tarEnd()));

    EXPECT_TRUE(composer.operatingSystem().empty());
}

TEST_F(PackageExtractionTest, ComposerDropsTheOsReleaseHiddenByAnOpaqueDirectory)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian")) + tarEnd()));
    composer.apply(snapshotOf(tarMember("etc/.wh..wh..opq", "") + tarEnd()));

    EXPECT_TRUE(composer.operatingSystem().empty());
}

TEST_F(PackageExtractionTest, ComposerKeepsTheOsReleaseTheDeletingLayerProvidesAgain)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian", "11")) + tarEnd()));
    composer.apply(snapshotOf(tarMember("etc/.wh.os-release", "") +
                              tarMember(OS_RELEASE_PATH, osRelease("debian", "12")) +
                              tarEnd()));

    EXPECT_EQ(composer.operatingSystem().version, "12");
}

TEST_F(PackageExtractionTest, ComposerDoesNotFollowASymlinkedOsRelease)
{
    // /etc/os-release linked to the /usr/lib file: the link has no content of its own, and
    // the file it names is read at its own path.
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, "", TYPE_SYMLINK) +
                              tarMember(OS_RELEASE_USR_PATH, osRelease("alpine", "3.19")) +
                              tarEnd()));

    const auto os {composer.operatingSystem()};

    EXPECT_EQ(os.id, "alpine");
    EXPECT_EQ(os.version, "3.19");
}

TEST_F(PackageExtractionTest, ComposerReportsNoOperatingSystemForALoneSymlink)
{
    const auto snapshot {snapshotOf(tarMember(OS_RELEASE_PATH, "", TYPE_SYMLINK) + tarEnd())};

    EXPECT_TRUE(snapshot.osReleases.empty());
    EXPECT_EQ(snapshot.osReleasesReplaced, std::set<std::string>({OS_RELEASE_PATH}));

    LayerComposer composer;
    composer.apply(snapshot);

    EXPECT_TRUE(composer.operatingSystem().empty());
}

TEST_F(PackageExtractionTest, ComposerDropsTheEarlierOsReleaseWhenALaterLayerReplacesItWithASymlink)
{
    // A package moved the file: the later layer links /etc/os-release to the new /usr/lib
    // one. A tar replacement carries no deletion marker, and the old file must not win.
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian", "11")) + tarEnd()));
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, "", TYPE_SYMLINK) +
                              tarMember(OS_RELEASE_USR_PATH, osRelease("debian", "12")) +
                              tarEnd()));

    EXPECT_EQ(composer.operatingSystem().version, "12");
}

TEST_F(PackageExtractionTest, ComposerDropsTheEarlierOsReleaseWhenALaterLayerReplacesItWithAHardlink)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian", "11")) + tarEnd()));
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, "", TYPE_HARDLINK) + tarEnd()));

    EXPECT_TRUE(composer.operatingSystem().empty());
}

TEST_F(PackageExtractionTest, ComposerDropsTheEarlierOsReleaseWhenALaterLayerReplacesItWithAnOversizedFile)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, osRelease("debian", "11")) + tarEnd()));
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, std::string(128 * 1024, 'a')) + tarEnd()));

    EXPECT_TRUE(composer.operatingSystem().empty());
}

TEST_F(PackageExtractionTest, ComposerFallsBackToTheUsrLibFileWhenALaterLayerLinksTheEtcOne)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_USR_PATH, osRelease("alpine", "3.18")) +
                              tarMember(OS_RELEASE_PATH, osRelease("debian", "11")) +
                              tarEnd()));
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, "", TYPE_SYMLINK) + tarEnd()));

    EXPECT_EQ(composer.operatingSystem().id, "alpine");
}

TEST_F(PackageExtractionTest, ComposerReportsNoOperatingSystemForAnImageWithNoOsRelease)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember("bin/app", "a static binary") + tarEnd()));

    EXPECT_TRUE(composer.operatingSystem().empty());
}

TEST_F(PackageExtractionTest, ComposerTriesTheFallbackWhenTheEtcFileStatesNothing)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(OS_RELEASE_PATH, "# empty\n") +
                              tarMember(OS_RELEASE_USR_PATH, osRelease("alpine")) +
                              tarEnd()));

    EXPECT_EQ(composer.operatingSystem().id, "alpine");
}

TEST_F(PackageExtractionTest, AnRpmDatabaseOverTheTextDatabaseBoundIsStillRead)
{
    // The bound of an rpm database is larger than the one of a text database, as it is for the container scan.
    const std::string database(65 * 1024 * 1024, 'x');

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember("var/lib/rpm/rpmdb.sqlite", database) + tarEnd()));

    EXPECT_EQ(composer.databases().count("var/lib/rpm/rpmdb.sqlite"), 1U);
}

namespace
{
    /// The bytes of rpm database content a composer holds.
    std::size_t rpmBytesHeld(const LayerComposer& composer)
    {
        std::size_t bytes {0};

        for (const auto& [path, content] : composer.databases())
        {
            bytes += content.size();
        }

        return bytes;
    }

    constexpr auto RPM_SQLITE_VAR {"var/lib/rpm/rpmdb.sqlite"};
    constexpr auto RPM_SQLITE_USR {"usr/lib/sysimage/rpm/rpmdb.sqlite"};
    constexpr std::size_t MIB {1024 * 1024};
} // namespace

TEST_F(PackageExtractionTest, AnImageHoldsAtMostOneRpmCapOfRpmDatabasesWithinALayer)
{
    const auto snapshot {snapshotOf(tarMember(RPM_SQLITE_VAR, std::string(200 * MIB, 'x')) +
                                    tarMember(RPM_SQLITE_USR, std::string(60 * MIB, 'y')) + tarEnd())};

    EXPECT_EQ(snapshot.databases.count(RPM_SQLITE_USR), 0U) << "the layer does not even keep what is over the bound";
    EXPECT_EQ(snapshot.oversizedDatabases.count(RPM_SQLITE_USR), 1U);

    LayerComposer composer;
    composer.apply(snapshot);

    EXPECT_LE(rpmBytesHeld(composer), 256 * MIB) << "each is under the cap of one database, together they are not";
    EXPECT_EQ(composer.databases().count(RPM_SQLITE_VAR), 1U);
    EXPECT_EQ(composer.databases().count(RPM_SQLITE_USR), 0U);

    bool unreadable {false};
    composer.packages("image", nullptr, nullptr, nullptr, &unreadable);
    EXPECT_TRUE(unreadable) << "the one that was left out is reported, not taken for an image without it";
}

TEST_F(PackageExtractionTest, AnImageHoldsAtMostOneRpmCapOfRpmDatabasesAcrossLayers)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_SQLITE_VAR, std::string(200 * MIB, 'x')) + tarEnd()));
    composer.apply(snapshotOf(tarMember(RPM_SQLITE_USR, std::string(60 * MIB, 'y')) + tarEnd()));

    EXPECT_LE(rpmBytesHeld(composer), 256 * MIB);
    EXPECT_EQ(composer.databases().count(RPM_SQLITE_VAR), 1U);
    EXPECT_EQ(composer.databases().count(RPM_SQLITE_USR), 0U);

    // What a later layer deletes frees its share, and the path that was left out is read once it is added again.
    LayerSnapshot deleted;
    deleted.whiteouts.insert(RPM_SQLITE_VAR);
    deleted.whiteouts.insert(RPM_SQLITE_USR);
    composer.apply(deleted);
    composer.apply(snapshotOf(tarMember(RPM_SQLITE_USR, std::string(60 * MIB, 'y')) + tarEnd()));

    EXPECT_EQ(composer.databases().count(RPM_SQLITE_USR), 1U);
}

TEST_F(PackageExtractionTest, ALayerThatReplacesAnRpmDatabaseDoesNotCountTheOldOneAgainstTheBound)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_SQLITE_VAR, std::string(150 * MIB, 'x')) + tarEnd()));
    composer.apply(snapshotOf(tarMember(RPM_SQLITE_VAR, std::string(150 * MIB, 'y')) + tarEnd()));

    ASSERT_EQ(composer.databases().count(RPM_SQLITE_VAR), 1U);
    EXPECT_EQ(composer.databases().at(RPM_SQLITE_VAR).front(), 'y');
}

TEST_F(PackageExtractionTest, ADpkgDatabaseOverTheBoundIsNotRead)
{
    std::vector<std::string> warnings;
    LoggingHelper::setLogCallback([&warnings](const modules_log_level_t level, const char* message)
    {
        if (level == LOG_WARNING)
        {
            warnings.push_back(message);
        }
    });
    const LogCallbackGuard logGuard;

    const std::string database(65 * 1024 * 1024, 'x');

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_PATH, database) + tarEnd()));

    EXPECT_EQ(composer.databases().count(DPKG_STATUS_PATH), 0U);
    ASSERT_EQ(warnings.size(), 1U);
    EXPECT_NE(warnings.front().find("is larger than the supported size"), std::string::npos) << warnings.front();
}

TEST_F(PackageExtractionTest, AStatusDDirectoryOverTheSizeBoundIsDroppedAsAWholeAndReportedOnce)
{
    std::vector<std::string> warnings;
    LoggingHelper::setLogCallback([&warnings](const modules_log_level_t level, const char* message)
    {
        if (level == LOG_WARNING)
        {
            warnings.push_back(message);
        }
    });
    const LogCallbackGuard logGuard;

    // Each file is below the bound of a database, and together they are over it.
    const std::string filler(33 * 1024 * 1024, ' ');
    const auto entry = [](const std::string & name)
    {
        return "Package: " + name + "\nVersion: 1\nArchitecture: amd64\n";
    };

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + "base", entry("base")) + tarEnd()));
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + "first", entry("first") + filler) +
                              tarMember(DPKG_STATUS_D_PATH + "second", entry("second") + filler) +
                              tarMember(DPKG_STATUS_D_PATH + "third", entry("third")) + tarEnd()));

    // None of it is kept: not what an earlier layer had, not what the layer read before the bound, not after.
    EXPECT_TRUE(composer.packages().empty());
    EXPECT_TRUE(composer.databases().empty());

    warnings.clear();
    composer.packages("image");
    ASSERT_EQ(warnings.size(), 1U);
    EXPECT_NE(warnings.front().find("package database 'var/lib/dpkg/status.d' could not be read: it is larger than the supported size"), std::string::npos) << warnings.front();

    // What a later layer adds to the directory is dropped too, and the report stays.
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + "late", entry("late")) + tarEnd()));
    EXPECT_TRUE(composer.packages().empty());
    EXPECT_TRUE(composer.databases().empty());

    warnings.clear();
    composer.packages("image");
    ASSERT_EQ(warnings.size(), 1U);

    // A layer that deletes the directory takes the report with it.
    LayerSnapshot deleted;
    deleted.whiteouts.insert("var/lib/dpkg/status.d");
    composer.apply(deleted);

    warnings.clear();
    composer.packages("image");
    EXPECT_TRUE(warnings.empty());

    // The directory a layer adds after that is read.
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + "again", entry("again")) + tarEnd()));
    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"again"}));
}

TEST_F(PackageExtractionTest, ComposerDoesNotReadAnOversizedOsRelease)
{
    // The size comes from the image: a file far past what an os-release can be is skipped.
    const auto snapshot {snapshotOf(tarMember(OS_RELEASE_PATH, std::string(128 * 1024, 'a')) + tarEnd())};

    EXPECT_TRUE(snapshot.osReleases.empty());
}

// ---------------------------------------------------------------------------
// Package databases through the composer. The formats themselves are read by the parser
// shared with container runtime security, which has its own tests in data_provider.
// ---------------------------------------------------------------------------

TEST_F(PackageExtractionTest, WolfiStyleApkDatabaseIsInventoried)
{
    const auto snapshot {snapshotOf(tarMember(APK_USR_DB_PATH, apkStanza("wolfi-base", "1.0")) + tarEnd())};

    LayerComposer composer;
    composer.apply(snapshot);

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"wolfi-base"}));
}

TEST_F(PackageExtractionTest, RpmDatabaseIsNotReportedAsAnUnsupportedFormat)
{
    // The Berkeley DB file sits in the same directory as the databases that are read, so
    // a database this module parses must never be claimed by the unsupported list.
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "5.1.8";

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_SQLITE_PATH, rpmSqliteDatabase({rpmHeaderBlob(bash)})) +
                              tarMember("var/lib/rpm/.rpm.lock", "") + tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"bash"}));
    EXPECT_TRUE(composer.unsupportedFormats().empty());
}

TEST_F(PackageExtractionTest, ComposerDoesNotReportBothRpmLocationsOfTheSameImage)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "5.1.8";

    RpmPackage glibc;
    glibc.name = "glibc";
    glibc.version = "2.34";

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_SQLITE_PATH, rpmSqliteDatabase({rpmHeaderBlob(bash)})) +
                              tarMember(RPM_NDB_USR_PATH, rpmNdbDatabase({rpmHeaderBlob(glibc)})) + tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"bash"}));
}

TEST_F(PackageExtractionTest, SysimageRpmDatabaseIsInventoried)
{
    RpmPackage vim;
    vim.name = "vim-data";
    vim.version = "9.1.785";
    vim.release = "1.fc39";
    vim.hasEpoch = true;
    vim.epoch = 2;

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_SQLITE_USR_PATH, rpmSqliteDatabase({rpmHeaderBlob(vim)})) + tarEnd()));

    const auto packages {composer.packages()};
    ASSERT_EQ(packages.size(), 1U);
    EXPECT_EQ(packages.front().version, "2:9.1.785-1.fc39");
    EXPECT_EQ(packages.front().packageDbPath, RPM_SQLITE_USR_PATH);
}

TEST_F(PackageExtractionTest, ComposerReadsTheDpkgStatusDirectoryOfADistrolessImage)
{
    // A distroless image has no `status`: each package is its own file, usually with no
    // Status line, and the checksum files next to them are not packages.
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + "base-files", "Package: base-files\nVersion: 12.4\nArchitecture: amd64\n") +
                              tarMember(DPKG_STATUS_D_PATH + "base-files.md5sums", "d41d8cd98f00b204e9800998ecf8427e  etc/issue\n") +
                              tarMember(DPKG_STATUS_D_PATH + "tzdata", "Package: tzdata\nVersion: 2024a\nArchitecture: all\n") +
                              tarEnd()));

    const auto packages {composer.packages()};

    EXPECT_EQ(packageNames(packages), std::vector<std::string>({"base-files", "tzdata"}));
    EXPECT_EQ(packages.front().type, "deb");
    EXPECT_TRUE(composer.unsupportedFormats().empty());
}

TEST_F(PackageExtractionTest, ComposerAppliesAWhiteoutToOneFileOfTheDpkgStatusDirectory)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + "base-files", "Package: base-files\nVersion: 12.4\n") +
                              tarMember(DPKG_STATUS_D_PATH + "tzdata", "Package: tzdata\nVersion: 2024a\n") +
                              tarEnd()));
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + ".wh.tzdata", "") + tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"base-files"}));
}

TEST_F(PackageExtractionTest, ComposerAppliesAWhiteoutToTheDpkgStatusDirectory)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + "base-files", "Package: base-files\nVersion: 12.4\n") + tarEnd()));
    composer.apply(snapshotOf(tarMember("var/lib/dpkg/.wh.status.d", "") + tarEnd()));

    EXPECT_TRUE(composer.packages().empty());
}

TEST_F(PackageExtractionTest, ComposerReplacesAFileOfTheDpkgStatusDirectoryWithALaterLayer)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + "base-files", "Package: base-files\nVersion: 12.4\n") + tarEnd()));
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + "base-files", "Package: base-files\nVersion: 12.5\n") + tarEnd()));

    const auto packages {composer.packages()};

    ASSERT_EQ(packages.size(), 1U);
    EXPECT_EQ(packages.front().version, "12.5");
}

TEST_F(PackageExtractionTest, ComposerReadsTheDpkgStatusDirectoryAndTheStatusFileTogether)
{
    // A distroless base keeps its packages in status.d, and a layer on top can add a status file.
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_D_PATH + "base-files", "Package: base-files\nVersion: 12.4\n") + tarEnd()));
    composer.apply(snapshotOf(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"base-files", "curl"}));

    // The directory alone is still read once the status file is gone.
    composer.apply(snapshotOf(tarMember("var/lib/dpkg/.wh.status", "") + tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"base-files"}));
}

TEST_F(PackageExtractionTest, TheDpkgStatusDirectoryIsKeptOnlyForItsDirectChildren)
{
    const auto snapshot {snapshotOf(tarMember(DPKG_STATUS_D_PATH + "base-files", "Package: base-files\n") +
                                    tarMember(DPKG_STATUS_D_PATH + "base-files.md5sums", "sums") +
                                    tarMember(DPKG_STATUS_D_PATH + "nested/other", "Package: other\n") +
                                    tarEnd())};

    EXPECT_EQ(snapshot.databases.size(), 1U);
    EXPECT_EQ(snapshot.databases.count(DPKG_STATUS_D_PATH + "base-files"), 1U);
}

#if defined(__linux__)
TEST_F(PackageExtractionTest, RpmBerkeleyDbImageIsInventoried)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "4.2.46";
    bash.release = "35.el7_9";

    RpmPackage glibc;
    glibc.name = "glibc";
    glibc.version = "2.17";
    glibc.hasEpoch = true;
    glibc.epoch = 0;

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(bash), rpmHeaderBlob(glibc)})) +
                              tarMember("var/lib/rpm/__db.001", "") + tarEnd()));

    const auto packages {composer.packages()};

    ASSERT_EQ(packageNames(packages), std::vector<std::string>({"bash", "glibc"}));

    for (const auto& package : packages)
    {
        EXPECT_EQ(package.version, package.name == "bash" ? "4.2.46-35.el7_9" : "0:2.17-1.el9");
        EXPECT_EQ(package.packageDbPath, RPM_BDB_PATH);
    }

    EXPECT_TRUE(composer.unsupportedFormats().empty());
}

TEST_F(PackageExtractionTest, RpmBerkeleyDbUnderUsrIsInventoried)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "4.2.46";

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_USR_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(bash)})) + tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"bash"}));
}

TEST_F(PackageExtractionTest, AStaleRpmBerkeleyDbNextToASqliteOneIsNotReported)
{
    // rpm 4.16 and later can leave the old file behind when it converts the database.
    RpmPackage stale;
    stale.name = "stale";
    stale.version = "1";

    RpmPackage bash;
    bash.name = "bash";
    bash.version = "5.1.8";

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(stale)})) +
                              tarMember(RPM_SQLITE_PATH, rpmSqliteDatabase({rpmHeaderBlob(bash)})) + tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"bash"}));
}

TEST_F(PackageExtractionTest, AFileThatIsNoBerkeleyDbIsReportedAndCostsNoOtherDatabase)
{
    std::vector<std::string> warnings;
    LoggingHelper::setLogCallback([&warnings](const modules_log_level_t level, const char* message)
    {
        if (level == LOG_WARNING)
        {
            warnings.push_back(message);
        }
    });
    const LogCallbackGuard logGuard;

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, "a Berkeley DB hash file") +
                              tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd()));

    EXPECT_EQ(packageNames(composer.packages()), std::vector<std::string>({"curl"}));
    ASSERT_EQ(warnings.size(), 1U);
    EXPECT_NE(warnings.front().find("'" + RPM_BDB_PATH + "' could not be read"), std::string::npos);
}

TEST_F(PackageExtractionTest, ATruncatedRpmBerkeleyDbDoesNotStopTheScan)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "4.2.46";

    const auto database {rpmBerkeleyDatabase({rpmHeaderBlob(bash)})};

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, database.substr(0, database.size() / 2)) + tarEnd()));

    EXPECT_NO_THROW(composer.packages());
}

TEST_F(PackageExtractionTest, ARunningBerkeleyDbReadIsCancelledByAStopRequest)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "4.2.46";

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(bash)})) + tarEnd()));

    std::vector<std::string> debug;
    LoggingHelper::setLogCallback([&debug](const modules_log_level_t level, const char* message)
    {
        if (level == LOG_DEBUG || level == LOG_WARNING)
        {
            debug.push_back(std::to_string(level) + message);
        }
    });
    const LogCallbackGuard logGuard;

    const std::atomic<bool> stop {true};

    EXPECT_TRUE(composer.packages("image", &stop).empty());
    EXPECT_TRUE(std::any_of(debug.begin(), debug.end(), [](const std::string & line)
    {
        return line.find("cancelled by a stop request") != std::string::npos;
    }));

    // A read cut short by a shutdown is not reported as a fault of the database.
    EXPECT_FALSE(std::any_of(debug.begin(), debug.end(), [](const std::string & line)
    {
        return line.rfind(std::to_string(LOG_WARNING), 0) == 0;
    }));
}

TEST_F(PackageExtractionTest, AReadThatTheMachineCutShortIsReportedAsTransientAndADamagedFileIsNot)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "4.2.46";

    std::vector<std::string> warnings;
    LoggingHelper::setLogCallback([&warnings](const modules_log_level_t level, const char* message)
    {
        if (level == LOG_WARNING)
        {
            warnings.push_back(message);
        }
    });
    const LogCallbackGuard logGuard;

    LayerComposer damaged;
    damaged.apply(snapshotOf(tarMember(RPM_BDB_PATH, "a Berkeley DB hash file") + tarEnd()));

    bool transient {false};
    damaged.packages("image", nullptr, &transient);
    EXPECT_FALSE(transient);
    ASSERT_EQ(warnings.size(), 1U);
    EXPECT_EQ(warnings.front().find("It will be read again"), std::string::npos);

    warnings.clear();

    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(bash)})) + tarEnd()));

    // A read that was cancelled says nothing about the file, and during a shutdown is not worth a warning.
    const std::atomic<bool> stop {true};
    transient = false;
    composer.packages("image", &stop, &transient);
    EXPECT_TRUE(transient);
    EXPECT_TRUE(warnings.empty());

    // The same read, healthy.
    transient = false;
    EXPECT_EQ(packageNames(composer.packages("image", nullptr, &transient)), std::vector<std::string>({"bash"}));
    EXPECT_FALSE(transient);
}

namespace
{
    /// @brief A read of a Berkeley DB database that hangs, with a deadline short enough to wait for.
    PackageDb::BerkeleyDbOptions hangingRead()
    {
        PackageDb::BerkeleyDbOptions options;
        options.deadline = std::chrono::milliseconds {100};
        options.child = [](const std::string&, const std::string&) -> std::string
        {
            while (true)
            {
                pause();
            }
        };

        return options;
    }
}

namespace
{
    /// @brief A read of a Berkeley DB database whose child is ended from outside, as the out-of-memory killer does.
    PackageDb::BerkeleyDbOptions killedRead()
    {
        PackageDb::BerkeleyDbOptions options;
        options.child = [](const std::string&, const std::string&) -> std::string
        {
            std::signal(SIGKILL, SIG_DFL);
            std::raise(SIGKILL);
            return {};
        };

        return options;
    }

    const std::string IMAGE_ONE {"archive:ref@sha256:one"};
    const std::string IMAGE_TWO {"archive:ref@sha256:two"};
}

TEST_F(PackageExtractionTest, ADatabaseThatHangsThreeReadsInARowIsRecordedAsUnreadableForGood)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(RpmPackage {"bash", "4.2.46"})})) + tarEnd()));

    std::vector<std::string> warnings;
    LoggingHelper::setLogCallback([&warnings](const modules_log_level_t level, const char* message)
    {
        if (level == LOG_WARNING)
        {
            warnings.push_back(message);
        }
    });
    const LogCallbackGuard logGuard;

    const auto hangs {hangingRead()};
    ReadFailures failures;
    const ReadAttempt attempt {"archive", "ref", "sha256:one", {&failures, &hangs}};
    bool transient {false};
    bool unreadable {false};

    composer.packages("image", nullptr, &transient, &attempt, &unreadable);
    EXPECT_TRUE(transient);
    EXPECT_FALSE(unreadable);
    EXPECT_EQ(failures.entries.at(IMAGE_ONE).count, 1U);

    transient = false;
    composer.packages("image", nullptr, &transient, &attempt, &unreadable);
    EXPECT_TRUE(transient);
    EXPECT_EQ(failures.entries.at(IMAGE_ONE).count, 2U);

    // The third is the last: a property of the image, so it is a result like a damaged file: not transient any
    // more, said once, naming the image, and not counted any more.
    warnings.clear();
    transient = false;
    EXPECT_TRUE(composer.packages("image", nullptr, &transient, &attempt, &unreadable).empty());
    EXPECT_FALSE(transient);
    EXPECT_TRUE(unreadable);
    EXPECT_EQ(failures.entries.count(IMAGE_ONE), 0U);
    ASSERT_EQ(warnings.size(), 1U);
    EXPECT_NE(warnings.front().find("Image 'image': package database '" + RPM_BDB_PATH + "'"), std::string::npos) << warnings.front();
    EXPECT_NE(warnings.front().find("3 times in a row. It will not be read again until the image changes"), std::string::npos) << warnings.front();
}

TEST_F(PackageExtractionTest, ADatabaseThatCannotBeReadForAReasonOfTheHostThreeReadsInARowLeavesTheImageAloneForThisProcessOnly)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(RpmPackage {"bash", "4.2.46"})})) + tarEnd()));

    std::vector<std::string> warnings;
    LoggingHelper::setLogCallback([&warnings](const modules_log_level_t level, const char* message)
    {
        if (level == LOG_WARNING)
        {
            warnings.push_back(message);
        }
    });
    const LogCallbackGuard logGuard;

    const auto killed {killedRead()};
    ReadFailures failures;
    const ReadAttempt attempt {"archive", "ref", "sha256:one", {&failures, &killed}};
    bool transient {false};
    bool unreadable {false};

    composer.packages("image", nullptr, &transient, &attempt, &unreadable);
    composer.packages("image", nullptr, &transient, &attempt, &unreadable);
    EXPECT_FALSE(failures.givenUp(IMAGE_ONE));

    // The third is the cap: the image is still failed, so nothing is stored for it, and it is left alone by this process.
    warnings.clear();
    transient = false;
    composer.packages("image", nullptr, &transient, &attempt, &unreadable);
    EXPECT_TRUE(transient) << "nothing is stored for the image, so a restart reads it again";
    EXPECT_FALSE(unreadable);
    EXPECT_TRUE(failures.givenUp(IMAGE_ONE));
    EXPECT_TRUE(failures.anyGivenUpWithPrefix("archive:ref@"));
    EXPECT_FALSE(failures.anyGivenUpWithPrefix("archive:other@"));
    ASSERT_EQ(warnings.size(), 1U);
    EXPECT_NE(warnings.front().find("signal 9, 3 times in a row. The image is not read again until the agent is restarted or its configuration changes"), std::string::npos) << warnings.front();

    // Another process (a restart, or a configuration change) has an empty map and reads it again.
    ReadFailures restarted;
    const ReadAttempt again {"archive", "ref", "sha256:one", {&restarted, nullptr}};
    transient = false;
    EXPECT_EQ(packageNames(composer.packages("image", nullptr, &transient, &again, &unreadable)), std::vector<std::string>({"bash"}));
    EXPECT_FALSE(transient);
}

TEST_F(PackageExtractionTest, AReadThatWentWellOrACancelOrAnotherImageDoesNotDisturbTheCountOfAnImage)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(RpmPackage {"bash", "4.2.46"})})) + tarEnd()));

    const auto hangs {hangingRead()};
    ReadFailures failures;
    ReadAttempt attempt {"archive", "ref", "sha256:one", {&failures, &hangs}};
    bool transient {false};

    composer.packages("image", nullptr, &transient, &attempt);
    composer.packages("image", nullptr, &transient, &attempt);
    ASSERT_EQ(failures.entries.at(IMAGE_ONE).count, 2U);

    // A cancel during a shutdown counts for nothing, and does not start the count again either.
    const std::atomic<bool> stop {true};
    transient = false;
    composer.packages("image", &stop, &transient, &attempt);
    EXPECT_TRUE(transient);
    EXPECT_EQ(failures.entries.at(IMAGE_ONE).count, 2U);

    // Another image of the same reference, read well, leaves the count of this one as it is: the images of an
    // archive that holds several do not reset one another.
    ReadAttempt healthyOther {"archive", "ref", "sha256:two", {&failures, nullptr}};
    transient = false;
    EXPECT_EQ(packageNames(composer.packages("image", nullptr, &transient, &healthyOther)), std::vector<std::string>({"bash"}));
    EXPECT_FALSE(transient);
    EXPECT_EQ(failures.entries.at(IMAGE_ONE).count, 2U);
    EXPECT_EQ(failures.entries.count(IMAGE_TWO), 0U);

    // So the third failure of this image, with the other one read in between, is the cap.
    transient = false;
    EXPECT_TRUE(composer.packages("image", nullptr, &transient, &attempt).empty());
    EXPECT_FALSE(transient);
    EXPECT_EQ(failures.entries.count(IMAGE_ONE), 0U);

    // The same image read well: the count is gone, and the next two failures are not the cap.
    attempt.controls.options = &hangs;
    composer.packages("image", nullptr, &transient, &attempt);
    composer.packages("image", nullptr, &transient, &attempt);
    ASSERT_EQ(failures.entries.at(IMAGE_ONE).count, 2U);
    attempt.controls.options = nullptr;
    transient = false;
    composer.packages("image", nullptr, &transient, &attempt);
    EXPECT_FALSE(transient);
    EXPECT_EQ(failures.entries.count(IMAGE_ONE), 0U);

    // The image changed: it is another image, and starts from one.
    attempt.controls.options = &hangs;
    composer.packages("image", nullptr, &transient, &attempt);
    composer.packages("image", nullptr, &transient, &attempt);
    attempt.configDigest = "sha256:two";
    composer.packages("image", nullptr, &transient, &attempt);
    EXPECT_EQ(failures.entries.at(IMAGE_TWO).count, 1U);
    EXPECT_EQ(failures.entries.at(IMAGE_ONE).count, 2U);
}

class PackageExtractionDbTest : public PackageExtractionTest
{
    protected:
        void SetUp() override
        {
            PackageExtractionTest::SetUp();
            DBSync::initialize([](const std::string&) {});
            m_dbPath = (std::filesystem::temp_directory_path() / (uniqueName() + ".db")).string();
        }

        void TearDown() override
        {
            std::filesystem::remove(m_dbPath);
        }

        std::string m_dbPath;
};

TEST_F(PackageExtractionDbTest, AnImageWhoseDatabaseCannotBeReadForTheHostIsOneWarningAndThenLeftAloneUntilARestart)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "4.2.46";

    ImageBuilder builder;
    builder.addLayer(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(bash)})) + tarEnd());
    const auto layout {builder.writeOciLayout()};

    ContainerImagesConfig config;
    config.references = {{ReferenceType::Archive, layout}};

    PackageDb::BerkeleyDbOptions killed;
    killed.child = [](const std::string&, const std::string&) -> std::string
    {
        std::signal(SIGKILL, SIG_DFL);
        std::raise(SIGKILL);
        return {};
    };

    const auto db {std::make_shared<ContainerImagesDB>(m_dbPath)};
    const PackageDb::BerkeleyDbOptions* options {&killed};
    const auto makeModule = [&]
    {
        return std::make_unique<ContainerImagesImpl>(config, [&options](const ConfiguredReference & reference, const std::string & known, const ReaderContext & context)
        {
            auto reader {std::make_unique<ArchiveImageReader>(reference.location, known, context.stopRequested)};
            auto controls {context.packageReads};
            controls.options = options;
            reader->setPackageReadControls(controls);
            return std::unique_ptr<IImageReader>(std::move(reader));
        }, db);
    };

    auto module = makeModule();

    std::vector<std::string> warnings;
    LoggingHelper::setLogCallback([&warnings](const modules_log_level_t level, const char* message)
    {
        if (level == LOG_WARNING)
        {
            warnings.push_back(message);
        }
    });
    const LogCallbackGuard logGuard;

    const auto saying = [&warnings](const std::string & text)
    {
        return std::count_if(warnings.begin(), warnings.end(), [&text](const std::string & line)
        {
            return line.find(text) != std::string::npos;
        });
    };

    // Nothing is stored, and each scan says once what happened to the image.
    for (int scan = 0; scan < 3; ++scan)
    {
        warnings.clear();
        EXPECT_EQ(module->scanOnce(), 0U) << scan;
        EXPECT_EQ(saying("package database"), 1) << scan;
        EXPECT_EQ(saying("No supported package database"), 0) << scan;
    }

    // The third scan was the cap, and said so. It stored nothing: the host may be fixed.
    EXPECT_EQ(saying("The image is not read again until the agent is restarted or its configuration changes"), 1);
    EXPECT_FALSE(db->loadStored("archive", layout).has_value());

    // Left alone: not read, though the host would read it now, and not a word about it.
    options = nullptr;
    warnings.clear();
    EXPECT_EQ(module->scanOnce(), 0U);
    EXPECT_EQ(saying("package database"), 0);
    EXPECT_FALSE(db->loadStored("archive", layout).has_value());

    // A restart, or a configuration change, builds a module with nothing remembered, and it reads the image.
    module = makeModule();
    EXPECT_EQ(module->scanOnce(), 1U);

    const auto stored {db->loadStored("archive", layout)};
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->packages.size(), 1U);
}

namespace
{
    /// @brief A read of a Berkeley DB database whose child ends in @p status, as a failure of the machine.
    PackageDb::BerkeleyDbOptions exitedWith(const int status)
    {
        PackageDb::BerkeleyDbOptions options;
        options.child = [status](const std::string&, const std::string&) -> std::string
        {
            _exit(status);
        };

        return options;
    }

    /// @brief Points the temporary directory of the process at @p path for the length of a scope.
    class ScopedTemporaryDirectory
    {
        public:
            explicit ScopedTemporaryDirectory(const std::string& path)
            {
                const auto* previous {std::getenv("TMPDIR")};
                m_hadPrevious = previous != nullptr;
                m_previous = m_hadPrevious ? previous : "";
                setenv("TMPDIR", path.c_str(), 1);
            }

            ~ScopedTemporaryDirectory()
            {
                m_hadPrevious ? static_cast<void>(setenv("TMPDIR", m_previous.c_str(), 1)) : static_cast<void>(unsetenv("TMPDIR"));
            }

            ScopedTemporaryDirectory(const ScopedTemporaryDirectory&) = delete;
            ScopedTemporaryDirectory& operator=(const ScopedTemporaryDirectory&) = delete;

        private:
            std::string m_previous;
            bool m_hadPrevious {false};
    };
}

TEST_F(PackageExtractionTest, EveryCauseThatIsTheMachinesIsCountedAndReachesTheCapButAShutdownIsNot)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(RpmPackage {"bash", "4.2.46"})})) + tarEnd()));

    struct Cause
    {
        std::string name;
        PackageDb::BerkeleyDbOptions options;
        std::string temporaryDirectory; ///< Not empty: the temporary directory the read is given.
        bool deadline {false};          ///< The deadline missed, a property of the image. Any other cause is the host's.
    };

    // The privileges of the child could not be dropped, the account could not open the copy, the reply could
    // not be written, the child was ended from outside, it never ended, and the copy could not be made.
    std::vector<Cause> causes
    {
        {"timeout", hangingRead(), {}, true},
        {"killed", killedRead(), {}, false},
        {"privileges", exitedWith(PackageDb::detail::CHILD_EXIT_PRIVILEGES), {}, false},
        {"unreadable copy", exitedWith(PackageDb::detail::CHILD_EXIT_UNREADABLE), {}, false},
        {"reply", exitedWith(PackageDb::detail::CHILD_EXIT_REPLY), {}, false},
        {"no temporary directory", PackageDb::BerkeleyDbOptions {}, "/nonexistent/temporary/directory", false},
    };

    // The account that does not exist fails before the child is started, and only a root process has one to look up.
    if (geteuid() == 0)
    {
        PackageDb::BerkeleyDbOptions missing;
        missing.account = "wazuh_no_such_account";
        causes.push_back({"missing account", missing, {}, false});
    }

    for (const auto& cause : causes)
    {
        ReadFailures failures;
        const ReadAttempt attempt {"archive", "ref", "sha256:one", {&failures, &cause.options}};
        bool transient {false};
        const auto read = [&]
        {
            transient = false;
            return composer.packages("image", nullptr, &transient, &attempt);
        };

        for (unsigned count = 1; count < MAX_TRANSIENT_READS; ++count)
        {
            const std::optional<ScopedTemporaryDirectory> directory {cause.temporaryDirectory.empty() ? std::nullopt : std::optional<ScopedTemporaryDirectory> {std::in_place, cause.temporaryDirectory}};
            read();
            EXPECT_TRUE(transient) << cause.name << " " << count;
            EXPECT_EQ(failures.entries.at(IMAGE_ONE).count, count) << cause.name;
        }

        // A cancel by a shutdown is in the way, and counts for nothing.
        {
            const std::atomic<bool> stop {true};
            transient = false;
            composer.packages("image", &stop, &transient, &attempt);
            EXPECT_EQ(failures.entries.at(IMAGE_ONE).count, MAX_TRANSIENT_READS - 1) << cause.name;
        }

        const std::optional<ScopedTemporaryDirectory> directory {cause.temporaryDirectory.empty() ? std::nullopt : std::optional<ScopedTemporaryDirectory> {std::in_place, cause.temporaryDirectory}};
        EXPECT_TRUE(read().empty()) << cause.name;

        if (cause.deadline)
        {
            EXPECT_FALSE(transient) << cause.name << " is recorded as unreadable at the cap";
            EXPECT_EQ(failures.entries.count(IMAGE_ONE), 0U) << cause.name;
        }
        else
        {
            EXPECT_TRUE(transient) << cause.name << " leaves the image failed, so nothing is stored for it";
            EXPECT_TRUE(failures.givenUp(IMAGE_ONE)) << cause.name << " is left alone by this process";
        }
    }
}

TEST_F(PackageExtractionTest, AnImageWhoseDatabaseCouldNotBeReadNowIsNotStoredAsRead)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "4.2.46";

    ImageBuilder builder;
    builder.addLayer(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(bash)})) + tarEnd());
    const auto layout {builder.writeOciLayout()};

    // The machine cut the read short: the image is reported as failed, to be read again.
    std::atomic<bool> stop {true};
    ArchiveImageReader interrupted {layout, {}, &stop};
    const auto result {interrupted.discover()};

    EXPECT_EQ(result.status, ReadStatus::Failed);
    EXPECT_TRUE(result.records.empty());
    EXPECT_TRUE(result.transient);

    stop = false;
    ArchiveImageReader reader {layout, {}, &stop};
    const auto read {reader.discover()};

    EXPECT_EQ(read.status, ReadStatus::Success);
    EXPECT_FALSE(read.transient);
    ASSERT_EQ(read.records.size(), 1U);
    EXPECT_EQ(packageNames(read.records.front().packages), std::vector<std::string>({"bash"}));
}

TEST_F(PackageExtractionTest, RpmBerkeleyDbImageIsStoredWithItsPackages)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "4.2.46";

    ImageBuilder builder;
    builder.addLayer(tarMember(RPM_BDB_PATH, rpmBerkeleyDatabase({rpmHeaderBlob(bash)})) + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(packageNames(references.front().packages), std::vector<std::string>({"bash"}));
}
#else
TEST_F(PackageExtractionTest, RpmBerkeleyDbImageIsReportedAsNotSupportedOnThisPlatform)
{
    LayerComposer composer;
    composer.apply(snapshotOf(tarMember(RPM_BDB_PATH, "a Berkeley DB hash file") +
                              tarMember("var/lib/rpm/__db.001", "") + tarEnd()));

    EXPECT_TRUE(composer.packages().empty());
    EXPECT_EQ(composer.unsupportedFormats(), std::set<std::string>({RPM_BDB_UNSUPPORTED_FORMAT}));
}
#endif

// ---------------------------------------------------------------------------
// Reader: end to end over the supported inputs.
// ---------------------------------------------------------------------------

TEST_F(PackageExtractionTest, OciLayoutDirectoryIsInventoried)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0") + dpkgStanza("tar", "1.34")) + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(references.front().source.sourceType, "archive");
    EXPECT_EQ(references.front().name, "docker.io/library/example");
    EXPECT_EQ(references.front().tags, std::vector<std::string>({"latest"}));
    EXPECT_EQ(references.front().os, "linux");
    EXPECT_EQ(packageNames(references.front().packages), std::vector<std::string>({"curl", "tar"}));
}

TEST_F(PackageExtractionTest, UncompressedLayerIsInventoried)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(APK_DB_PATH, apkStanza("busybox", "1.36")) + tarEnd(), false);

    ArchiveImageReader reader {builder.writeOciLayout()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(packageNames(references.front().packages), std::vector<std::string>({"busybox"}));
}

TEST_F(PackageExtractionTest, SavedArchiveIsInventoried)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    ArchiveImageReader reader {builder.writeDockerArchive()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(references.front().name, "docker.io/library/example");
    EXPECT_EQ(references.front().tags, std::vector<std::string>({"latest"}));
    EXPECT_EQ(packageNames(references.front().packages), std::vector<std::string>({"curl"}));
}

TEST_F(PackageExtractionTest, SavedArchiveHoldingAnOciLayoutIsInventoried)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(APK_DB_PATH, apkStanza("musl", "1.2.4")) + tarEnd());

    ArchiveImageReader reader {builder.writeOciArchive()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(packageNames(references.front().packages), std::vector<std::string>({"musl"}));
}

TEST_F(PackageExtractionTest, LayerOrderIsTheManifestOrderInASavedArchive)
{
    // The archive is read from start to end while the order comes from the manifest, so a
    // package replaced in a later layer must still be reported with the later version.
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0") + dpkgStanza("tar", "1.34")) + tarEnd());
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "8.0")) + tarEnd());

    ArchiveImageReader reader {builder.writeDockerArchive()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    ASSERT_EQ(references.front().packages.size(), 1U);
    EXPECT_EQ(references.front().packages.front().name, "curl");
    EXPECT_EQ(references.front().packages.front().version, "8.0");
}

TEST_F(PackageExtractionTest, PackageRemovedInALaterLayerIsNotReported)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());
    builder.addLayer(tarMember("var/lib/dpkg/.wh.status", "") + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_TRUE(references.front().packages.empty());
}

TEST_F(PackageExtractionTest, ImageWithNoSupportedDatabaseIsInventoriedWithZeroPackages)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(PACMAN_PATH, "a package format this module does not read") + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout()};
    const auto references {reader.discover().records};

    // The reference is still inventoried, so the scan reports the image it found.
    ASSERT_EQ(references.size(), 1U);
    EXPECT_TRUE(references.front().packages.empty());
}

TEST_F(PackageExtractionTest, TheOperatingSystemOfAnImageIsRead)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) +
                     tarMember(OS_RELEASE_USR_PATH, osRelease("debian", "12")) +
                     tarEnd());

    const std::vector<std::string> locations {builder.writeOciLayout(), builder.writeDockerArchive(), builder.writeOciArchive()};

    for (const auto& location : locations)
    {
        ArchiveImageReader reader {location};
        const auto references {reader.discover().records};

        ASSERT_EQ(references.size(), 1U) << location;
        EXPECT_EQ(references.front().operatingSystem.id, "debian") << location;
        EXPECT_EQ(references.front().operatingSystem.version, "12") << location;
        EXPECT_EQ(references.front().operatingSystem.name, "debian Linux") << location;
    }
}

TEST_F(PackageExtractionTest, AnImageWithNoOsReleaseIsStoredWithNoOperatingSystem)
{
    // A scratch or static distroless image: not an error, the reference is still reported.
    ImageBuilder builder;
    builder.addLayer(tarMember("bin/app", "a static binary") + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout()};
    const auto result {reader.discover()};

    ASSERT_EQ(result.status, ReadStatus::Success);
    ASSERT_EQ(result.records.size(), 1U);
    EXPECT_TRUE(result.records.front().operatingSystem.empty());
}

TEST_F(PackageExtractionTest, AnImageWithNoOsReleaseIsReportedOnceAtInfoLevel)
{
    std::vector<std::string> infos;
    LoggingHelper::setLogCallback([&infos](const modules_log_level_t level, const char* message)
    {
        if (level == LOG_INFO)
        {
            infos.push_back(message);
        }
    });
    const LogCallbackGuard logGuard;

    ImageBuilder builder;
    builder.addLayer(tarMember("bin/app", "a static binary") + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout()};
    reader.discover();

    ASSERT_EQ(infos.size(), 1U);
    EXPECT_NE(infos.front().find("no operating system"), std::string::npos);
}

TEST_F(PackageExtractionTest, AnOsReleaseDeletedByALaterLayerIsNotReported)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(OS_RELEASE_PATH, osRelease("debian", "12")) + tarEnd());
    builder.addLayer(tarMember("etc/.wh.os-release", "") + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_TRUE(references.front().operatingSystem.empty());
}

TEST_F(PackageExtractionTest, SavedArchiveKeepsTheDigestsItsMetadataStates)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    // The `docker save` layout names the configuration file and nothing else, so the
    // configuration digest is the only one it can offer.
    {
        ArchiveImageReader reader {builder.writeDockerArchive()};
        const auto references {reader.discover().records};

        ASSERT_EQ(references.size(), 1U);
        EXPECT_EQ(references.front().digests, std::vector<std::string>({"sha256:" + ImageBuilder::CONFIG_DIGEST}));
    }

    // An OCI layout names the manifest as well.
    const std::vector<std::string> ociLocations {builder.writeOciArchive(), builder.writeOciLayout()};

    for (const auto& location : ociLocations)
    {
        ArchiveImageReader reader {location};
        const auto references {reader.discover().records};

        ASSERT_EQ(references.size(), 1U) << location;
        EXPECT_EQ(references.front().digests,
                  std::vector<std::string>({"sha256:" + ImageBuilder::MANIFEST_DIGEST,
                                            "sha256:" + ImageBuilder::CONFIG_DIGEST})) << location;
    }
}

TEST_F(PackageExtractionTest, AnUnchangedSavedArchiveReportsTheDigestsItsMetadataStates)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    const auto known {"sha256:" + ImageBuilder::CONFIG_DIGEST};

    const auto docker {ArchiveImageReader(builder.writeDockerArchive(), known).discover()};
    EXPECT_EQ(docker.status, ReadStatus::Unchanged);
    EXPECT_EQ(docker.digests, std::vector<std::string>({known}));

    const auto oci {ArchiveImageReader(builder.writeOciArchive(), known).discover()};
    EXPECT_EQ(oci.status, ReadStatus::Unchanged);
    EXPECT_EQ(oci.digests, std::vector<std::string>({"sha256:" + ImageBuilder::MANIFEST_DIGEST, known}));
}

TEST_F(PackageExtractionTest, AnUnchangedArchiveReportsTheNameAndTagsItHasNow)
{
    // Saved again under other tags, the image keeps its configuration digest, so nothing is read
    // again, but the names it carries now are handed back with the unchanged result.
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    const auto known {"sha256:" + ImageBuilder::CONFIG_DIGEST};

    const auto docker {ArchiveImageReader(builder.writeDockerArchive(R"(["a:1","a:2"])"), known).discover()};
    ASSERT_EQ(docker.status, ReadStatus::Unchanged);
    ASSERT_TRUE(docker.names.has_value());
    EXPECT_EQ(docker.names->name, "docker.io/library/a");
    EXPECT_EQ(docker.names->tags, std::vector<std::string>({"1", "2"}));

    const auto oci {ArchiveImageReader(builder.writeOciLayout(R"({"org.opencontainers.image.ref.name":"b:3"})"),
                                       known).discover()};
    ASSERT_EQ(oci.status, ReadStatus::Unchanged);
    ASSERT_TRUE(oci.names.has_value());
    EXPECT_EQ(oci.names->name, "docker.io/library/b");
    EXPECT_EQ(oci.names->tags, std::vector<std::string>({"3"}));
}

TEST_F(PackageExtractionTest, IndexEntriesOfTheSameManifestMergeTheirTagsIntoOneImage)
{
    // `docker save a:1 a:stable` writes one index entry per tag, all for the same manifest.
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayoutEntries(
        {
            R"({"io.containerd.image.name":"docker.io/library/a:1","org.opencontainers.image.ref.name":"1"})",
            R"({"io.containerd.image.name":"docker.io/library/a:stable","org.opencontainers.image.ref.name":"stable"})"})};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(references.front().name, "docker.io/library/a");
    EXPECT_EQ(references.front().tags, std::vector<std::string>({"1", "stable"}));
}

TEST_F(PackageExtractionTest, AnUnchangedImageReportsTheTagsOfEveryIndexEntryOfItsManifest)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    const auto known {"sha256:" + ImageBuilder::CONFIG_DIGEST};
    const auto result {ArchiveImageReader(builder.writeOciLayoutEntries(
        {
            R"({"io.containerd.image.name":"docker.io/library/a:1","org.opencontainers.image.ref.name":"1"})",
            R"({"io.containerd.image.name":"docker.io/library/a:stable","org.opencontainers.image.ref.name":"stable"})"}),
        known).discover()};

    ASSERT_EQ(result.status, ReadStatus::Unchanged);
    ASSERT_TRUE(result.names.has_value());
    EXPECT_EQ(result.names->name, "docker.io/library/a");
    EXPECT_EQ(result.names->tags, std::vector<std::string>({"1", "stable"}));
}

TEST_F(PackageExtractionTest, AnImageListingMoreNamesThanTheLimitKeepsTheFirstOnes)
{
    // The manifest is bounded by its size, not by what it lists, and every tag is compared to
    // the ones already kept.
    std::string repoTags {"["};

    for (int tag = 0; tag < 500; ++tag)
    {
        repoTags += std::string {tag == 0 ? "" : ","} + "\"x:" + std::to_string(tag) + "\"";
    }

    repoTags += "]";

    int capLines {0};
    LoggingHelper::setLogCallback([&capLines](const modules_log_level_t, const char* message)
    {
        if (std::string {message}.find("names, the ones past that are not reported") != std::string::npos)
        {
            ++capLines;
        }
    });
    const LogCallbackGuard logGuard;

    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    ArchiveImageReader reader {builder.writeDockerArchive(repoTags)};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(references.front().name, "docker.io/library/x");
    ASSERT_EQ(references.front().tags.size(), 64U);
    EXPECT_EQ(references.front().tags.front(), "0");
    EXPECT_EQ(references.front().tags.back(), "63");
    EXPECT_EQ(capLines, 1) << "the dropped names are reported once";
}

TEST_F(PackageExtractionTest, RpmImageIsInventoried)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "5.1.8";
    bash.release = "9.el9";

    ImageBuilder builder;
    builder.addLayer(tarMember(RPM_SQLITE_PATH, rpmSqliteDatabase({rpmHeaderBlob(bash)})) + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    ASSERT_EQ(references.front().packages.size(), 1U);
    EXPECT_EQ(references.front().packages.front().name, "bash");
    EXPECT_EQ(references.front().packages.front().version, "5.1.8-9.el9");
    EXPECT_EQ(references.front().packages.front().type, "rpm");
}

TEST_F(PackageExtractionTest, RpmDatabaseRemovedInALaterLayerIsNotReported)
{
    RpmPackage bash;
    bash.name = "bash";
    bash.version = "5.1.8";

    ImageBuilder builder;
    builder.addLayer(tarMember(RPM_SQLITE_PATH, rpmSqliteDatabase({rpmHeaderBlob(bash)})) + tarEnd());
    builder.addLayer(tarMember("var/lib/.wh.rpm", "") + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_TRUE(references.front().packages.empty());
}

TEST_F(PackageExtractionTest, TruncatedLayerCostsOneReferenceOnly)
{
    ImageBuilder builder;
    auto layer {tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd()};
    layer.resize(layer.size() / 3);
    builder.addLayer(layer);

    ArchiveImageReader reader {builder.writeOciLayout()};

    std::vector<ImageReferenceRecord> references;
    ASSERT_NO_THROW(references = reader.discover().records);
    EXPECT_EQ(references.size(), 1U);
}

TEST_F(PackageExtractionTest, SavedArchiveWithoutAManifestIsSkipped)
{
    const auto directory {std::filesystem::temp_directory_path() / uniqueName()};
    std::filesystem::create_directories(directory);
    const auto path {directory / "not-an-image.tar"};

    {
        std::ofstream stream {path, std::ios::binary};
        const auto archive {tarMember("etc/hostname", "example\n") + tarEnd()};
        stream.write(archive.data(), static_cast<std::streamsize>(archive.size()));
    }

    ArchiveImageReader reader {path.string()};
    EXPECT_TRUE(reader.discover().records.empty());

    std::filesystem::remove_all(directory);
}

TEST_F(PackageExtractionTest, ArchiveKeysThatEscapeTheLayoutAreRejected)
{
    // A saved manifest names its members directly, so a member name is the one place a
    // reference could point outside the image.
    const auto directory {std::filesystem::temp_directory_path() / uniqueName()};
    std::filesystem::create_directories(directory);
    const auto path {directory / "traversal.tar"};

    {
        std::ofstream stream {path, std::ios::binary};
        const auto archive {tarMember("manifest.json",
                                      R"([{"Config":"../../etc/passwd","Layers":["../../../etc/shadow"]}])") + tarEnd()};
        stream.write(archive.data(), static_cast<std::streamsize>(archive.size()));
    }

    ArchiveImageReader reader {path.string()};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_TRUE(references.front().packages.empty());
    EXPECT_TRUE(references.front().configDigest.empty());

    std::filesystem::remove_all(directory);
}

// ---------------------------------------------------------------------------
// Reference types.
// ---------------------------------------------------------------------------

TEST_F(PackageExtractionTest, ReferenceTypeNamesMatchTheConfigurationGrammar)
{
    EXPECT_EQ(referenceTypeName(ReferenceType::Registry), "ref");
    EXPECT_EQ(referenceTypeName(ReferenceType::Archive), "archive");
    EXPECT_EQ(referenceTypeName(ReferenceType::EngineStore), "local");

    ReferenceType type {ReferenceType::Registry};
    EXPECT_TRUE(parseReferenceType("archive", type));
    EXPECT_EQ(type, ReferenceType::Archive);
    EXPECT_TRUE(parseReferenceType("local", type));
    EXPECT_EQ(type, ReferenceType::EngineStore);
    EXPECT_TRUE(parseReferenceType("ref", type));
    EXPECT_EQ(type, ReferenceType::Registry);
    EXPECT_FALSE(parseReferenceType("registry", type));
}

TEST_F(PackageExtractionTest, ArchiveAndRegistryReferenceTypesBuildAReader)
{
    EXPECT_NE(makeReader({ReferenceType::Archive, "/some/image.tar"}, {}, {}), nullptr);

    // A registry reference now builds a reader. Whether the reference itself is usable is
    // decided by the reader, not by the factory: an unsupported registry is reported with
    // its own reason at read time rather than being indistinguishable here from a type
    // the module cannot handle at all.
    EXPECT_NE(makeReader({ReferenceType::Registry, "ghcr.io/owner/app:1.0"}, {}, {}), nullptr);
    EXPECT_NE(makeReader({ReferenceType::Registry, "docker.io/library/alpine:latest"}, {}, {}), nullptr);

    // `<local>` names an engine; anything but the ones the module supports builds no reader.
    EXPECT_EQ(makeReader({ReferenceType::EngineStore, "alpine:latest"}, {}, {}), nullptr);
}

TEST_F(PackageExtractionTest, ARegistryReaderWithNoConfigurationFailsItsRead)
{
    // Built with an empty context, which is what a caller that forgot the configuration
    // hands it. The read fails rather than dereferencing nothing.
    const auto reader {makeReader({ReferenceType::Registry, "ghcr.io/owner/app:1.0"}, {}, {})};

    ASSERT_NE(reader, nullptr);
    EXPECT_EQ(reader->sourceType(), "ref");

    const auto result {reader->discover()};

    EXPECT_EQ(result.status, ReadStatus::Failed);
    EXPECT_TRUE(result.records.empty());
}

TEST_F(PackageExtractionTest, ARegistryReaderRejectsAnUnsupportedRegistryWithoutNetwork)
{
    // Rejected while parsing the reference, so no request is attempted and the outcome
    // does not depend on anything being reachable.
    ContainerImagesConfig config;
    const ReaderContext context {&config, nullptr, nullptr};

    const auto reader {makeReader({ReferenceType::Registry, "docker.io/library/alpine:latest"}, {}, context)};

    ASSERT_NE(reader, nullptr);
    EXPECT_EQ(reader->discover().status, ReadStatus::Failed);
}

TEST_F(PackageExtractionTest, TheContainerdAnnotationNamesTheImageAndTheTagOnlyOneAddsNothingNew)
{
    // A saved image carries the whole reference in the containerd annotation and only the tag
    // in the OCI one: one name, and the tag once.
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout(
        R"({"io.containerd.image.name":"docker.io/library/debian:12","org.opencontainers.image.ref.name":"12"})")};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(references.front().name, "docker.io/library/debian");
    EXPECT_EQ(references.front().tags, std::vector<std::string>({"12"}));
}

TEST_F(PackageExtractionTest, AWholeReferenceInTheOciAnnotationIsNormalised)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout(R"({"org.opencontainers.image.ref.name":"example:latest"})")};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(references.front().name, "docker.io/library/example");
    EXPECT_EQ(references.front().tags, std::vector<std::string>({"latest"}));
}

TEST_F(PackageExtractionTest, ABareTagInTheOciAnnotationIsATagWithNoName)
{
    // Layout writers record only the tag there; guessing a repository from it would invent a name.
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout(R"({"org.opencontainers.image.ref.name":"1.4"})")};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_TRUE(references.front().name.empty());
    EXPECT_EQ(references.front().tags, std::vector<std::string>({"1.4"}));
}

TEST_F(PackageExtractionTest, AnOciEntryWithNoAnnotationsHasNoNameAndNoTags)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    ArchiveImageReader reader {builder.writeOciLayout("{}")};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_TRUE(references.front().name.empty());
    EXPECT_TRUE(references.front().tags.empty());
}

TEST_F(PackageExtractionTest, SavedArchiveTagsOfOneRepositoryAreListedUnderOneNormalisedName)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    ArchiveImageReader reader {builder.writeDockerArchive(R"(["nginx:1","library/nginx:latest","nginx:1"])")};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(references.front().name, "docker.io/library/nginx");
    EXPECT_EQ(references.front().tags, std::vector<std::string>({"1", "latest"}));
}

TEST_F(PackageExtractionTest, SavedArchiveNamesOnAnotherRepositoryAreNotReportedAsTags)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    const auto archive {builder.writeDockerArchive(R"(["ghcr.io/o/r:2","ghcr.io/o/other:3","localhost:5000/r:4"])")};

    ArchiveImageReader reader {archive};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_EQ(references.front().name, "ghcr.io/o/r");
    EXPECT_EQ(references.front().tags, std::vector<std::string>({"2"}));
}

TEST_F(PackageExtractionTest, SavedArchiveWithNoUsableRepoTagHasNoNameAndNoTags)
{
    ImageBuilder builder;
    builder.addLayer(tarMember(DPKG_STATUS_PATH, dpkgStanza("curl", "7.0")) + tarEnd());

    ArchiveImageReader reader {builder.writeDockerArchive(R"(["<none>:<none>"])")};
    const auto references {reader.discover().records};

    ASSERT_EQ(references.size(), 1U);
    EXPECT_TRUE(references.front().name.empty());
    EXPECT_TRUE(references.front().tags.empty());
}
