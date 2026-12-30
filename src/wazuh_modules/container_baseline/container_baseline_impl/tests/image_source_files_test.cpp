#include "image_source_files.hpp"

#include <gtest/gtest.h>

#include <string>

using wazuh::container_baseline::ImageSourceFiles;
using wazuh::container_baseline::ImageSourceKind;

TEST(ImageSourceFiles, TheRpmWriteAheadLogsAreListedAsWal)
{
    std::size_t count = 0;
    const auto* files = ImageSourceFiles(count);
    std::size_t wal = 0;

    for (std::size_t i = 0; i < count; ++i)
    {
        const std::string path {files[i].path};
        const bool isWal = path.size() > 4 && path.compare(path.size() - 4, 4, "-wal") == 0;
        EXPECT_EQ(isWal, files[i].kind == ImageSourceKind::Wal) << path;
        wal += isWal ? 1 : 0;
    }

    EXPECT_EQ(wal, 2u);
}

TEST(ImageSourceFiles, EachFileFeedsOneCachedPart)
{
    using wazuh::container_baseline::IMAGE_SOURCE_OS;
    using wazuh::container_baseline::IMAGE_SOURCE_PACKAGES;
    using wazuh::container_baseline::IMAGE_SOURCE_USERS;

    std::size_t count = 0;
    const auto* files = ImageSourceFiles(count);
    std::size_t os = 0;

    for (std::size_t i = 0; i < count; ++i)
    {
        const std::string path {files[i].path};
        unsigned expected = IMAGE_SOURCE_PACKAGES;

        if (path == "/etc/passwd" || path == "/etc/group")
        {
            expected = IMAGE_SOURCE_USERS;
        }
        else if (path == "/etc/os-release" || path == "/usr/lib/os-release" || path == "/etc/centos-release")
        {
            expected = IMAGE_SOURCE_OS;
        }

        EXPECT_EQ(files[i].classes, expected) << path;
        os += expected == IMAGE_SOURCE_OS ? 1 : 0;
    }

    EXPECT_EQ(os, 3u);
}
