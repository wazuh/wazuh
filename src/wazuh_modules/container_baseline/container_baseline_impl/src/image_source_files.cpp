#include "image_source_files.hpp"

namespace wazuh::container_baseline {

namespace {

// Keep in sync with user_scanner.cpp, os_scanner.cpp and package_scanner.cpp.
constexpr ImageSourceFile kImageSourceFiles[] = {
    {"/etc/passwd", IMAGE_SOURCE_USERS, ImageSourceKind::File},
    {"/etc/group", IMAGE_SOURCE_USERS, ImageSourceKind::File},
    {"/etc/shadow", IMAGE_SOURCE_USERS, ImageSourceKind::File},
    {"/etc/os-release", IMAGE_SOURCE_OS, ImageSourceKind::File},
    {"/usr/lib/os-release", IMAGE_SOURCE_OS, ImageSourceKind::File},
    {"/etc/centos-release", IMAGE_SOURCE_OS, ImageSourceKind::File},
    {"/var/lib/dpkg/status", IMAGE_SOURCE_PACKAGES, ImageSourceKind::File},
    // Distroless dpkg: one status-format file per package, read when status is absent.
    {"/var/lib/dpkg/status.d", IMAGE_SOURCE_PACKAGES, ImageSourceKind::Directory},
    {"/lib/apk/db/installed", IMAGE_SOURCE_PACKAGES, ImageSourceKind::File},
    {"/var/lib/rpm/rpmdb.sqlite", IMAGE_SOURCE_PACKAGES, ImageSourceKind::File},
    {"/usr/lib/sysimage/rpm/rpmdb.sqlite", IMAGE_SOURCE_PACKAGES, ImageSourceKind::File},
    {"/var/lib/rpm/Packages.db", IMAGE_SOURCE_PACKAGES, ImageSourceKind::File},
    {"/usr/lib/sysimage/rpm/Packages.db", IMAGE_SOURCE_PACKAGES, ImageSourceKind::File},
    {"/var/lib/rpm/Packages", IMAGE_SOURCE_PACKAGES, ImageSourceKind::File},
    {"/usr/lib/sysimage/rpm/Packages", IMAGE_SOURCE_PACKAGES, ImageSourceKind::File},
    // The package scanner applies a non-empty WAL to its copy of the database.
    {"/var/lib/rpm/rpmdb.sqlite-wal", IMAGE_SOURCE_PACKAGES, ImageSourceKind::Wal},
    {"/usr/lib/sysimage/rpm/rpmdb.sqlite-wal", IMAGE_SOURCE_PACKAGES, ImageSourceKind::Wal},
};

} // namespace

const ImageSourceFile* ImageSourceFiles(std::size_t& count)
{
    count = sizeof(kImageSourceFiles) / sizeof(kImageSourceFiles[0]);
    return kImageSourceFiles;
}

} // namespace wazuh::container_baseline
