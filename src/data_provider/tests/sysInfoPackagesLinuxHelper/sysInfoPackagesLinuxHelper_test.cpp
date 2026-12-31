/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "sysInfoPackagesLinuxHelper_test.h"
#include "packages/packageLinuxParserHelper.h"
#include "packages/packageLinuxDataRetriever.h"
#include "packages/packageLinuxRpmParserHelper.h"
#include "packages/packageLinuxRpmParserHelperLegacy.h"
#include "packages/rpmPackageManager.h"
#include "sharedDefs.h"
#include <filesystem>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>

using ::testing::_;
using ::testing::Return;

void SysInfoPackagesLinuxHelperTest::SetUp() {};
void SysInfoPackagesLinuxHelperTest::TearDown() {};

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformation)
{
    constexpr auto RPM_PACKAGE_CENTOS
    {
        "mktemp\tx86_64\tA small utility for safely making /tmp files.\t4111222333\t3\t24.el5\t1.5\tCentOS\t1425472738\tSystem Environment/Base\t"
    };

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(RPM_PACKAGE_CENTOS) };
    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ("mktemp", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2015-03-04T12:38:58.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ("System Environment/Base", jsPackageInfo["category"]);
    EXPECT_EQ("3:1.5-24.el5", jsPackageInfo["version_"]);
    EXPECT_EQ("x86_64", jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ("CentOS", jsPackageInfo["vendor"]);
    EXPECT_EQ("A small utility for safely making /tmp files.", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformationLibRpm)
{
    RpmPackageManager::Package input;
    input.name = "mktemp";
    input.size = 4111222333;
    input.installTime = "1425472738";
    input.group = "System Environment/Base";
    input.version = "1.5";
    input.architecture = "x86_64";
    input.vendor = "CentOS";
    input.description = "A small utility for safely making /tmp files.";
    input.epoch = 3;
    input.release = "24.el5";

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(input) };
    EXPECT_EQ("mktemp", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2015-03-04T12:38:58.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ("System Environment/Base", jsPackageInfo["category"]);
    EXPECT_EQ("3:1.5-24.el5", jsPackageInfo["version_"]);
    EXPECT_EQ("x86_64", jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ("CentOS", jsPackageInfo["vendor"]);
    EXPECT_EQ("A small utility for safely making /tmp files.", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformationGPG)
{
    constexpr auto RPM_PACKAGE_CENTOS
    {
        "gpg-pubkey\tx86_64\tA small utility for safely making /tmp files.\t15432\t3\t24.el5\t1.5\tCentOS\t1425472738\tSystem Environment/Base\t"
    };

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(RPM_PACKAGE_CENTOS) };
    EXPECT_TRUE(jsPackageInfo.empty());
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformationGPGLibRPM)
{
    RpmPackageManager::Package input;
    input.name = "gpg-pubkey";

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(input) };
    EXPECT_TRUE(jsPackageInfo.empty());
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformationUnknownInEmpty)
{
    constexpr auto RPM_PACKAGE_CENTOS
    {
        "curl\t\t\t\t\t\t\t\t\t\t"
    };

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(RPM_PACKAGE_CENTOS) };
    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ("curl", jsPackageInfo["name"]);
    EXPECT_EQ(0, jsPackageInfo["size"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["installed"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["category"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["version_"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["vendor"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["description"]);
}


TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformationNonEpoch)
{
    constexpr auto RPM_PACKAGE_CENTOS
    {
        "mktemp\tx86_64\tA small utility for safely making /tmp files.\t4111222333\t\t24.el5\t1.5\tCentOS\t1425472738\tSystem Environment/Base\t"
    };

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(RPM_PACKAGE_CENTOS) };
    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ("mktemp", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2015-03-04T12:38:58.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ("System Environment/Base", jsPackageInfo["category"]);
    EXPECT_EQ("1.5-24.el5", jsPackageInfo["version_"]);
    EXPECT_EQ("x86_64", jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ("CentOS", jsPackageInfo["vendor"]);
    EXPECT_EQ("A small utility for safely making /tmp files.", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmNoEpochNoReleaseLibRpm)
{
    RpmPackageManager::Package input;
    input.name = "mktemp";
    input.size = 4111222333;
    input.installTime = "1425472738";
    input.group = "System Environment/Base";
    input.version = "4.16";
    input.architecture = "x86_64";
    input.vendor = "CentOS";
    input.description = "A small utility for safely making /tmp files.";

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(input) };
    EXPECT_EQ("mktemp", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2015-03-04T12:38:58.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ("System Environment/Base", jsPackageInfo["category"]);
    EXPECT_EQ("4.16", jsPackageInfo["version_"]);
    EXPECT_EQ("x86_64", jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ("CentOS", jsPackageInfo["vendor"]);
    EXPECT_EQ("A small utility for safely making /tmp files.", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmNoEpochLibRpm)
{
    RpmPackageManager::Package input;
    input.name = "mktemp";
    input.size = 4111222333;
    input.installTime = "1425472738";
    input.group = "System Environment/Base";
    input.version = "4.16";
    input.architecture = "x86_64";
    input.vendor = "CentOS";
    input.description = "A small utility for safely making /tmp files.";
    input.epoch = 1;

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(input) };
    EXPECT_EQ("mktemp", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2015-03-04T12:38:58.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ("System Environment/Base", jsPackageInfo["category"]);
    EXPECT_EQ("1:4.16", jsPackageInfo["version_"]);
    EXPECT_EQ("x86_64", jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ("CentOS", jsPackageInfo["vendor"]);
    EXPECT_EQ("A small utility for safely making /tmp files.", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformationNonEpochNonRelease)
{
    constexpr auto RPM_PACKAGE_CENTOS
    {
        "mktemp\tx86_64\tA small utility for safely making /tmp files.\t4111222333\t\t\t1.5\tCentOS\t1425472738\tSystem Environment/Base\t"
    };

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(RPM_PACKAGE_CENTOS) };
    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ("mktemp", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2015-03-04T12:38:58.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ("System Environment/Base", jsPackageInfo["category"]);
    EXPECT_EQ("1.5", jsPackageInfo["version_"]);
    EXPECT_EQ("x86_64", jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ("CentOS", jsPackageInfo["vendor"]);
    EXPECT_EQ("A small utility for safely making /tmp files.", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformationNonRelease)
{
    constexpr auto RPM_PACKAGE_CENTOS
    {
        "mktemp\tx86_64\tA small utility for safely making /tmp files.\t4111222333\t3\t\t1.5\tCentOS\t1425472738\tSystem Environment/Base\t"
    };

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(RPM_PACKAGE_CENTOS) };
    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ("mktemp", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2015-03-04T12:38:58.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ("System Environment/Base", jsPackageInfo["category"]);
    EXPECT_EQ("3:1.5", jsPackageInfo["version_"]);
    EXPECT_EQ("x86_64", jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ("CentOS", jsPackageInfo["vendor"]);
    EXPECT_EQ("A small utility for safely making /tmp files.", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformationNonEpochWithNone)
{
    constexpr auto RPM_PACKAGE_CENTOS
    {
        "mktemp\tx86_64\tA small utility for safely making /tmp files.\t4111222333\t(none)\t24.el5\t1.5\tCentOS\t1425472738\tSystem Environment/Base\t"
    };

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(RPM_PACKAGE_CENTOS) };
    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ("mktemp", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2015-03-04T12:38:58.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ("System Environment/Base", jsPackageInfo["category"]);
    EXPECT_EQ("1.5-24.el5", jsPackageInfo["version_"]);
    EXPECT_EQ("x86_64", jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ("CentOS", jsPackageInfo["vendor"]);
    EXPECT_EQ("A small utility for safely making /tmp files.", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformationNonReleaseWithNone)
{
    constexpr auto RPM_PACKAGE_CENTOS
    {
        "mktemp\tx86_64\tA small utility for safely making /tmp files.\t4111222333\t3\t(none)\t1.5\tCentOS\t1425472738\tSystem Environment/Base\t"
    };

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(RPM_PACKAGE_CENTOS) };
    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ("mktemp", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2015-03-04T12:38:58.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ("System Environment/Base", jsPackageInfo["category"]);
    EXPECT_EQ("3:1.5", jsPackageInfo["version_"]);
    EXPECT_EQ("x86_64", jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ("CentOS", jsPackageInfo["vendor"]);
    EXPECT_EQ("A small utility for safely making /tmp files.", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseRpmInformationNonEpochNonReleaseWithNone)
{
    constexpr auto RPM_PACKAGE_CENTOS
    {
        "mktemp\tx86_64\tA small utility for safely making /tmp files.\t4111222333\t(none)\t(none)\t1.5\tCentOS\t1425472738\tSystem Environment/Base\t"
    };

    const auto& jsPackageInfo { PackageLinuxHelper::parseRpm(RPM_PACKAGE_CENTOS) };
    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ("mktemp", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2015-03-04T12:38:58.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ("System Environment/Base", jsPackageInfo["category"]);
    EXPECT_EQ("1.5", jsPackageInfo["version_"]);
    EXPECT_EQ("x86_64", jsPackageInfo["architecture"]);
    EXPECT_EQ("rpm", jsPackageInfo["type"]);
    EXPECT_EQ("CentOS", jsPackageInfo["vendor"]);
    EXPECT_EQ("A small utility for safely making /tmp files.", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgInformation)
{
    constexpr auto PACKAGE_INFO     {"Package: zlib1g-dev"};
    constexpr auto STATUS_INFO      {"Status: install ok installed"};
    constexpr auto PRIORITY_INFO    {"Priority: optional"};
    constexpr auto SECTION_INFO     {"Section: libdevel"};
    constexpr auto SIZE_INFO        {"Installed-Size: 4014865"};
    constexpr auto VENDOR_INFO      {"Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>"};
    constexpr auto ARCH_INFO        {"Architecture: amd64"};
    constexpr auto MULTIARCH_INFO   {"Multi-Arch: same"};
    constexpr auto SOURCE_INFO      {"Source: zlib"};
    constexpr auto VERSION_INFO     {"Version: 1:1.2.11.dfsg-2ubuntu1.2"};
    constexpr auto DESCRIPTION_INFO
    {
        "Description: compression library - development\n\
         zlib is a library implementing the deflate compression method found\n\
         in gzip and PKZIP.  This package includes the development support\n\
         files."
    };
    std::vector<std::string> packagesList;
    packagesList.push_back(PACKAGE_INFO);
    packagesList.push_back(STATUS_INFO);
    packagesList.push_back(PRIORITY_INFO);
    packagesList.push_back(SECTION_INFO);
    packagesList.push_back(SIZE_INFO);
    packagesList.push_back(VENDOR_INFO);
    packagesList.push_back(ARCH_INFO);
    packagesList.push_back(MULTIARCH_INFO);
    packagesList.push_back(SOURCE_INFO);
    packagesList.push_back(VERSION_INFO);
    packagesList.push_back(DESCRIPTION_INFO);
    const auto& jsPackageInfo { PackageLinuxHelper::parseDpkg(packagesList) };
    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ("zlib1g-dev", jsPackageInfo["name"]);
    EXPECT_EQ("optional", jsPackageInfo["priority"]);
    EXPECT_EQ(4111221760, jsPackageInfo["size"]);
    EXPECT_EQ("libdevel", jsPackageInfo["category"]);
    EXPECT_EQ("same", jsPackageInfo["multiarch"]);
    EXPECT_EQ("1:1.2.11.dfsg-2ubuntu1.2", jsPackageInfo["version_"]);
    EXPECT_EQ("amd64", jsPackageInfo["architecture"]);
    EXPECT_EQ("deb", jsPackageInfo["type"]);
    EXPECT_EQ("Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>", jsPackageInfo["vendor"]);
    EXPECT_EQ("compression library - development", jsPackageInfo["description"]);
    EXPECT_EQ("zlib", jsPackageInfo["source"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgInformationMissingOptionalFields)
{
    const auto& jsPackageInfo { PackageLinuxHelper::parseDpkg({"Package: zlib1g-dev", "Status: install ok installed"}) };
    EXPECT_EQ("zlib1g-dev", jsPackageInfo["name"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["priority"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["category"]);
    EXPECT_EQ(0, jsPackageInfo["size"]);
    EXPECT_EQ("", jsPackageInfo["multiarch"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["architecture"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["source"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["version_"]);
    EXPECT_EQ("deb", jsPackageInfo["type"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["path"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["vendor"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["installed"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgInformationEmptyOptionalFields)
{
    const auto& jsPackageInfo { PackageLinuxHelper::parseDpkg({"Package: zlib1g-dev", "Status: install ok installed", "Priority:", "Architecture:"}) };
    EXPECT_EQ("", jsPackageInfo["priority"]);
    EXPECT_EQ("", jsPackageInfo["architecture"]);
}

class DpkgInstallTimeTest : public ::testing::Test
{
    protected:
        std::string m_infoDir;

        void SetUp() override
        {
            const auto dir {std::filesystem::temp_directory_path() / ("dpkg_info_" + std::to_string(::getpid()))};
            std::filesystem::create_directories(dir);
            m_infoDir = dir.string() + "/";
        }

        void TearDown() override
        {
            std::filesystem::remove_all(m_infoDir);
        }

        void createList(const std::string& fileName, time_t mtime) const
        {
            const auto path {m_infoDir + fileName};
            std::ofstream {path} << "/usr/games/sl\n";
            struct utimbuf times {};
            times.actime = mtime;
            times.modtime = mtime;
            ASSERT_EQ(0, ::utime(path.c_str(), &times));
        }
};

TEST_F(DpkgInstallTimeTest, DpkgScanFillsTheInstallTimeFromTheInfoDirectory)
{
    createList("sl.list", 1710489821);
    const auto statusPath {m_infoDir + "status"};
    std::ofstream {statusPath} << "Package: sl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.02-1\n\n"
                               << "Package: nolist\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n";

    std::map<std::string, std::string> installed;
    getDpkgInfo(statusPath, [&installed](nlohmann::json & package)
    {
        installed[package.at("name")] = package.at("installed");
    }, m_infoDir);

    ASSERT_EQ(2u, installed.size());
    EXPECT_EQ("2024-03-15T08:03:41.000Z", installed["sl"]);
    EXPECT_EQ(UNKNOWN_VALUE, installed["nolist"]);
}

TEST_F(DpkgInstallTimeTest, ListFileMtimeIsTheInstallTime)
{
    createList("sl.list", 1710489821);
    EXPECT_EQ("2024-03-15T08:03:41.000Z", PackageLinuxHelper::dpkgInstallTime(m_infoDir, "sl", "amd64"));
}

TEST_F(DpkgInstallTimeTest, InfoDirectoryWithoutTrailingSeparatorIsJoined)
{
    createList("sl.list", 1710489821);
    const auto infoDir {m_infoDir.substr(0, m_infoDir.size() - 1)};
    EXPECT_EQ("2024-03-15T08:03:41.000Z", PackageLinuxHelper::dpkgInstallTime(infoDir, "sl", "amd64"));
}

TEST_F(DpkgInstallTimeTest, ListFileTimeAfterYear9999IsUnknown)
{
    createList("sl.list", 253402300800);
    struct stat info {};

    // ext4 and XFS clamp such a time; tmpfs, btrfs and ZFS keep it
    if (::stat((m_infoDir + "sl.list").c_str(), &info) != 0 || info.st_mtime != 253402300800)
    {
        GTEST_SKIP() << "the file system cannot store a time after year 9999";
    }

    EXPECT_EQ(UNKNOWN_VALUE, PackageLinuxHelper::dpkgInstallTime(m_infoDir, "sl", "amd64"));
}

TEST_F(DpkgInstallTimeTest, MultiArchSameListFileIsPreferred)
{
    createList("libc6.list", 1000000000);
    createList("libc6:amd64.list", 1710489821);
    EXPECT_EQ("2024-03-15T08:03:41.000Z", PackageLinuxHelper::dpkgInstallTime(m_infoDir, "libc6", "amd64"));
}

TEST_F(DpkgInstallTimeTest, MissingListFileIsUnknown)
{
    EXPECT_EQ(UNKNOWN_VALUE, PackageLinuxHelper::dpkgInstallTime(m_infoDir, "sl", "amd64"));
    EXPECT_EQ(UNKNOWN_VALUE, PackageLinuxHelper::dpkgInstallTime(m_infoDir, "sl", ""));
}

TEST_F(DpkgInstallTimeTest, DirectoryNamedLikeAListFileIsUnknown)
{
    std::filesystem::create_directory(m_infoDir + "sl.list");
    EXPECT_EQ(UNKNOWN_VALUE, PackageLinuxHelper::dpkgInstallTime(m_infoDir, "sl", "amd64"));
}

TEST_F(DpkgInstallTimeTest, NameThatLeavesTheInfoDirectoryIsUnknown)
{
    createList("sl.list", 1710489821);
    EXPECT_EQ(UNKNOWN_VALUE, PackageLinuxHelper::dpkgInstallTime(m_infoDir, "../info/sl", "amd64"));
    EXPECT_EQ(UNKNOWN_VALUE, PackageLinuxHelper::dpkgInstallTime(m_infoDir, ".sl", "amd64"));
    EXPECT_EQ(UNKNOWN_VALUE, PackageLinuxHelper::dpkgInstallTime(m_infoDir, "", "amd64"));
}

TEST_F(DpkgInstallTimeTest, ArchitectureWithSlashFallsBackToThePlainListFile)
{
    createList("sl.list", 1710489821);
    EXPECT_EQ("2024-03-15T08:03:41.000Z", PackageLinuxHelper::dpkgInstallTime(m_infoDir, "sl", "../amd64"));
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgMissingStatus)
{
    const std::vector<std::string> packagesList {"Package: qa-malformed-test", "Version: 1.0"};
    nlohmann::json jsPackageInfo;

    EXPECT_NO_THROW(jsPackageInfo = PackageLinuxHelper::parseDpkg(packagesList));
    EXPECT_TRUE(jsPackageInfo.empty());
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgMissingPackage)
{
    const std::vector<std::string> packagesList {"Status: install ok installed", "Version: 1.0"};
    nlohmann::json jsPackageInfo;

    EXPECT_NO_THROW(jsPackageInfo = PackageLinuxHelper::parseDpkg(packagesList));
    EXPECT_TRUE(jsPackageInfo.empty());
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgEmptyPackage)
{
    const std::vector<std::string> packagesList {"Package:", "Status: install ok installed"};

    EXPECT_TRUE(PackageLinuxHelper::parseDpkg(packagesList).empty());
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgMalformedSize)
{
    const std::vector<std::string> sizes {"abc", "", "12abc", "12 KiB", "99999999999999999999", "9223372036854775807", "-5"};

    for (const auto& size : sizes)
    {
        const std::vector<std::string> packagesList
        {
            "Package: curl", "Status: install ok installed", std::string{"Installed-Size: "} + size
        };
        nlohmann::json jsPackageInfo;

        EXPECT_NO_THROW(jsPackageInfo = PackageLinuxHelper::parseDpkg(packagesList)) << size;
        EXPECT_EQ("curl", jsPackageInfo["name"]) << size;
        EXPECT_EQ(0, jsPackageInfo["size"]) << size;
    }
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgLargestValidSize)
{
    const std::vector<std::string> packagesList
    {
        "Package: curl", "Status: install ok installed", "Installed-Size: 9007199254740991"
    };
    const auto& jsPackageInfo { PackageLinuxHelper::parseDpkg(packagesList) };

    EXPECT_EQ(9007199254740991LL * 1024, jsPackageInfo["size"]);
}

static std::vector<std::string> dpkgStatusNames(const std::string& content)
{
    std::istringstream stream {content};
    std::vector<std::string> names;

    EXPECT_NO_THROW(PackageLinuxHelper::parseDpkgStatus(stream, [&names](nlohmann::json & package)
    {
        names.push_back(package.at("name"));
    }));
    return names;
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgStatusValid)
{
    const auto names
    {
        dpkgStatusNames("Package: a\nStatus: install ok installed\nDescription: first line\n second line\n\n"
                        "Package: b\nStatus: install ok installed\n\n")
    };

    EXPECT_EQ((std::vector<std::string> {"a", "b"}), names);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgStatusSkipsStanzaWithoutStatus)
{
    const auto names
    {
        dpkgStatusNames("Package: a\nStatus: install ok installed\n\n"
                        "Package: qa-malformed-test\nPriority: optional\nVersion: 1.0\n\n"
                        "Package: b\nStatus: install ok installed\n\n")
    };

    EXPECT_EQ((std::vector<std::string> {"a", "b"}), names);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgStatusSkipsLastStanzaWithoutStatusOrTrailingNewline)
{
    const auto names
    {
        dpkgStatusNames("Package: a\nStatus: install ok installed\n\n"
                        "Package: qa-malformed-test\nVersion: 1.0\nDescription: no Status field")
    };

    EXPECT_EQ((std::vector<std::string> {"a"}), names);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgStatusLastLineWithoutNewline)
{
    const auto names
    {
        dpkgStatusNames("Package: a\nStatus: install ok installed\n\n"
                        "Package: b\nStatus: install ok installed")
    };

    EXPECT_EQ((std::vector<std::string> {"a", "b"}), names);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgStatusContinuationLineFirstInStanza)
{
    const auto names
    {
        dpkgStatusNames(" continuation at the start of the file\nPackage: a\nStatus: install ok installed\n\n"
                        " continuation after a separator\nPackage: b\nStatus: install ok installed\n\n")
    };

    EXPECT_EQ((std::vector<std::string> {"a", "b"}), names);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseDpkgStatusEmpty)
{
    EXPECT_TRUE(dpkgStatusNames("").empty());
    EXPECT_TRUE(dpkgStatusNames("\n\n\n").empty());
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapCorrectMapping)
{
    const auto& jsPackageInfo { PackageLinuxHelper::parseSnap( R"(
            {
            "id": "rw36mkAjdIKl13dzfwyxP87cejpyIcct",
            "title": "gnome-3-38-2004",
            "summary": "Shared GNOME 3.38 Ubuntu stack",
            "description": "This snap includes a GNOME 3.38 stack (the base libraries and desktop \nintegration components) and shares it through the content interface. \n",
            "icon": "/v2/icons/gnome-3-38-2004/icon",
            "installed-size": 4111222333,
            "name": "gnome-3-38-2004",
            "publisher": {
                "id": "canonical",
                "username": "canonical",
                "display-name": "Canonical",
                "validation": "verified"
            },
            "developer": "canonical",
            "status": "active",
            "type": "app",
            "base": "core20",
            "version": "0+git.6f39565",
            "channel": "latest/stable",
            "tracking-channel": "latest/stable/ubuntu-22.04",
            "ignore-validation": false,
            "revision": "119",
            "confinement": "strict",
            "private": false,
            "devmode": false,
            "jailmode": false,
            "contact": "",
            "mounted-from": "/var/lib/snapd/snaps/gnome-3-38-2004_119.snap",
            "media": [
                {
                "type": "icon",
                "url": "https://dashboard.snapcraft.io/site_media/appmedia/2021/01/icon_FvbmexL.png"
                }
            ],
            "install-date": "2022-11-23T20:33:59.025662696-03:00"
            }
        )"_json) };

    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ("gnome-3-38-2004", jsPackageInfo["name"]);
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
    EXPECT_EQ("2022-11-23T20:33:59.000Z", jsPackageInfo["installed"]);
    EXPECT_EQ(" ", jsPackageInfo["category"]);
    EXPECT_EQ("0+git.6f39565", jsPackageInfo["version_"]);
    EXPECT_EQ(" ", jsPackageInfo["architecture"]);
    EXPECT_EQ("snap", jsPackageInfo["type"]);
    EXPECT_EQ("Canonical", jsPackageInfo["vendor"]);
    EXPECT_EQ("Shared GNOME 3.38 Ubuntu stack", jsPackageInfo["description"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapInvalidInputName)
{
    const auto& jsPackageInfo { PackageLinuxHelper::parseSnap( R"(
            {
            "id": "rw36mkAjdIKl13dzfwyxP87cejpyIcct",
            "title": "gnome-3-38-2004",
            "summary": "Shared GNOME 3.38 Ubuntu stack",
            "description": "This snap includes a GNOME 3.38 stack (the base libraries and desktop \nintegration components) and shares it through the content interface. \n",
            "icon": "/v2/icons/gnome-3-38-2004/icon",
            "installed-size": 363151360,
            "publisher": {
                "id": "canonical",
                "username": "canonical",
                "display-name": "Canonical",
                "validation": "verified"
            },
            "developer": "canonical",
            "status": "active",
            "type": "app",
            "base": "core20",
            "version": "0+git.6f39565",
            "channel": "latest/stable",
            "tracking-channel": "latest/stable/ubuntu-22.04",
            "ignore-validation": false,
            "revision": "119",
            "confinement": "strict",
            "private": false,
            "devmode": false,
            "jailmode": false,
            "contact": "",
            "mounted-from": "/var/lib/snapd/snaps/gnome-3-38-2004_119.snap",
            "media": [
                {
                "type": "icon",
                "url": "https://dashboard.snapcraft.io/site_media/appmedia/2021/01/icon_FvbmexL.png"
                }
            ],
            "install-date": "2022-11-23T20:33:59.025662696-03:00"
            }
        )"_json) };

    EXPECT_TRUE(jsPackageInfo.empty());
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapInvalidInputVersion)
{
    const auto& jsPackageInfo { PackageLinuxHelper::parseSnap( R"(
            {
            "id": "rw36mkAjdIKl13dzfwyxP87cejpyIcct",
            "title": "gnome-3-38-2004",
            "summary": "Shared GNOME 3.38 Ubuntu stack",
            "description": "This snap includes a GNOME 3.38 stack (the base libraries and desktop \nintegration components) and shares it through the content interface. \n",
            "icon": "/v2/icons/gnome-3-38-2004/icon",
            "installed-size": 363151360,
            "name": "gnome-3-38-2004",
            "publisher": {
                "id": "canonical",
                "username": "canonical",
                "display-name": "Canonical",
                "validation": "verified"
            },
            "developer": "canonical",
            "status": "active",
            "type": "app",
            "base": "core20",
            "channel": "latest/stable",
            "tracking-channel": "latest/stable/ubuntu-22.04",
            "ignore-validation": false,
            "revision": "119",
            "confinement": "strict",
            "private": false,
            "devmode": false,
            "jailmode": false,
            "contact": "",
            "mounted-from": "/var/lib/snapd/snaps/gnome-3-38-2004_119.snap",
            "media": [
                {
                "type": "icon",
                "url": "https://dashboard.snapcraft.io/site_media/appmedia/2021/01/icon_FvbmexL.png"
                }
            ],
            "install-date": "2022-11-23T20:33:59.025662696-03:00"
            }
        )"_json) };

    EXPECT_TRUE(jsPackageInfo.empty());
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapValidSizeAsString)
{
    const auto& jsPackageInfo { PackageLinuxHelper::parseSnap( R"(
            {
            "id": "rw36mkAjdIKl13dzfwyxP87cejpyIcct",
            "title": "gnome-3-38-2004",
            "summary": "Shared GNOME 3.38 Ubuntu stack",
            "description": "This snap includes a GNOME 3.38 stack (the base libraries and desktop \nintegration components) and shares it through the content interface. \n",
            "icon": "/v2/icons/gnome-3-38-2004/icon",
            "installed-size": "4111222333",
            "name": "gnome-3-38-2004",
            "publisher": {
                "id": "canonical",
                "username": "canonical",
                "display-name": "Canonical",
                "validation": "verified"
            },
            "developer": "canonical",
            "status": "active",
            "type": "app",
            "base": "core20",
            "version": "0+git.6f39565",
            "channel": "latest/stable",
            "tracking-channel": "latest/stable/ubuntu-22.04",
            "ignore-validation": false,
            "revision": "119",
            "confinement": "strict",
            "private": false,
            "devmode": false,
            "jailmode": false,
            "contact": "",
            "mounted-from": "/var/lib/snapd/snaps/gnome-3-38-2004_119.snap",
            "media": [
                {
                "type": "icon",
                "url": "https://dashboard.snapcraft.io/site_media/appmedia/2021/01/icon_FvbmexL.png"
                }
            ],
            "install-date": "2022-11-23T20:33:59.025662696-03:00"
            }
        )"_json) };

    EXPECT_FALSE(jsPackageInfo.empty());
    EXPECT_EQ(4111222333, jsPackageInfo["size"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapEmptyJSON)
{
    const auto& jsPackageInfo { PackageLinuxHelper::parseSnap( R"({})"_json) };

    EXPECT_TRUE(jsPackageInfo.empty());
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapWrongJSON)
{
    EXPECT_NO_THROW(
    {
        const auto& jsPackageInfo { PackageLinuxHelper::parseSnap( R"(curl: (7) Couldn't connect to server)") };
        EXPECT_TRUE(jsPackageInfo.empty());
    });
}

static std::vector<std::string> snapFeedNames(const std::string& reply, bool& parsed)
{
    std::vector<std::string> names;

    EXPECT_NO_THROW(parsed = PackageLinuxHelper::parseSnapFeed(reply, [&names](nlohmann::json & package)
    {
        names.push_back(package.at("name"));
    }));
    return names;
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapFeedValid)
{
    bool parsed {false};
    const auto names
    {
        snapFeedNames(R"({"type":"sync","result":[{"name":"core","version":"16"},{"name":"lxd","version":"5"}]})", parsed)
    };

    EXPECT_TRUE(parsed);
    EXPECT_EQ((std::vector<std::string> {"core", "lxd"}), names);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapFeedInvalidReply)
{
    const std::vector<std::string> replies
    {
        "curl: (7) Couldn't connect to server", "", "[]", "{}", R"({"result":null})",
        R"({"result":{"message":"error"}})", R"({"result":"text"})"
    };

    for (const auto& reply : replies)
    {
        bool parsed {true};

        EXPECT_TRUE(snapFeedNames(reply, parsed).empty()) << reply;
        EXPECT_FALSE(parsed) << reply;
    }
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapFeedSkipsEntryWithoutValidNameOrVersion)
{
    bool parsed {false};
    const auto names
    {
        snapFeedNames(R"({"result":[
            {"name":"core","version":"16"},
            {"name":5,"version":"1"},
            {"name":"no-version-string","version":1.5},
            {"name":"bad-summary","version":"1","summary":{"text":"x"}},
            {"name":"bad-date","version":"1","install-date":7},
            {"name":"bad-publisher","version":"1","publisher":{"display-name":[]}},
            "not an object",
            {"name":"lxd","version":"5"}
        ]})", parsed)
    };

    EXPECT_TRUE(parsed);
    EXPECT_EQ((std::vector<std::string> {"core", "bad-summary", "bad-date", "bad-publisher", "lxd"}), names);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapOptionalFieldsOfUnexpectedType)
{
    nlohmann::json jsPackageInfo;

    EXPECT_NO_THROW(jsPackageInfo = PackageLinuxHelper::parseSnap(R"({
        "name":"core","version":"16","summary":{"text":"x"},"install-date":7,
        "publisher":"not an object","installed-size":[1]
    })"_json));
    EXPECT_EQ("core", jsPackageInfo["name"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["description"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["installed"]);
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["vendor"]);
    EXPECT_EQ(0, jsPackageInfo["size"]);

    EXPECT_NO_THROW(jsPackageInfo = PackageLinuxHelper::parseSnap(R"({
        "name":"core","version":"16","publisher":{"display-name":null}
    })"_json));
    EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["vendor"]);
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapMalformedInstalledSize)
{
    const auto sizes = R"([-5, -1.5, 1e300, 12.5, 18446744073709551615, "12abc", "-5", "abc", "", null, true])"_json;

    for (const auto& size : sizes)
    {
        const auto& jsPackageInfo
        {
            PackageLinuxHelper::parseSnap(nlohmann::json{{"name", "core"}, {"version", "16"}, {"installed-size", size}})
        };

        EXPECT_EQ(0, jsPackageInfo["size"]) << size.dump();
    }
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapValidInstalledSize)
{
    const std::vector<nlohmann::json> sizes {12, "12", std::numeric_limits<int64_t>::max()};
    const std::vector<int64_t> expected {12, 12, std::numeric_limits<int64_t>::max()};

    for (size_t i = 0; i < sizes.size(); ++i)
    {
        const auto& jsPackageInfo
        {
            PackageLinuxHelper::parseSnap(nlohmann::json{{"name", "core"}, {"version", "16"}, {"installed-size", sizes[i]}})
        };

        EXPECT_EQ(expected[i], jsPackageInfo["size"]) << sizes[i].dump();
    }
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapMalformedInstallDate)
{
    const std::vector<std::string> dates {"garbage", "", "2024-13"};

    for (const auto& date : dates)
    {
        const auto& jsPackageInfo
        {
            PackageLinuxHelper::parseSnap(nlohmann::json{{"name", "core"}, {"version", "16"}, {"install-date", date}})
        };

        EXPECT_EQ(UNKNOWN_VALUE, jsPackageInfo["installed"]) << date;
    }
}

TEST_F(SysInfoPackagesLinuxHelperTest, parseSnapValidInstallDate)
{
    const auto& jsPackageInfo
    {
        PackageLinuxHelper::parseSnap(nlohmann::json{{"name", "core"}, {"version", "16"}, {"install-date", "2024-01-02T03:04:05.123456Z"}})
    };

    EXPECT_EQ("2024-01-02T03:04:05.000Z", jsPackageInfo["installed"]);
}
