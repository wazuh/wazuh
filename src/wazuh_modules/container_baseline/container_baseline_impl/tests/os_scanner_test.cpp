#include "os_scanner.hpp"

#include "baseline_rows.hpp"
#include "osinfo/sysOsParsers.h"

#include <gtest/gtest.h>
#include <json.hpp>

#include <sys/utsname.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

using wazuh::container_baseline::BuildOsDbsyncRow;
using wazuh::container_baseline::OsBaselineRow;
using wazuh::container_baseline::ReadProblems;
using wazuh::container_baseline::ScanContainerOs;

namespace {

/// The container row for an image with these files.
nlohmann::json ContainerOsRow(const std::string& etc, const std::string& usrLib = "", const std::string& centos = "")
{
    char tmpl[] = "/tmp/cb_os_XXXXXX";
    const std::filesystem::path root = ::mkdtemp(tmpl);
    std::filesystem::create_directories(root / "etc");
    std::filesystem::create_directories(root / "usr/lib");
    if (!etc.empty()) std::ofstream(root / "etc/os-release", std::ios::binary) << etc;
    if (!usrLib.empty()) std::ofstream(root / "usr/lib/os-release") << usrLib;
    if (!centos.empty()) std::ofstream(root / "etc/centos-release") << centos;

    ReadProblems problems;
    const std::vector<OsBaselineRow> rows = ScanContainerOs(root.string(), problems);
    std::filesystem::remove_all(root);

    EXPECT_EQ(rows.size(), 1u);
    EXPECT_FALSE(problems.refused);
    return rows.empty() ? nlohmann::json::object() : nlohmann::json::parse(BuildOsDbsyncRow(rows.front()));
}

} // namespace

struct OsRelease
{
    const char* image;
    const char* content;
    const char* version;
    const char* major;
    const char* minor;
    const char* patch;
};

void PrintTo(const OsRelease& os, std::ostream* out)
{
    *out << os.image;
}

class ContainerOsMatchesHost : public ::testing::TestWithParam<OsRelease>
{
};

TEST_P(ContainerOsMatchesHost, VersionFields)
{
    const OsRelease& param = GetParam();
    const nlohmann::json row = ContainerOsRow(param.content);

    EXPECT_EQ(row.at("os_version"), param.version);
    EXPECT_EQ(row.at("os_major"), param.major);
    EXPECT_EQ(row.at("os_minor"), param.minor);
    EXPECT_EQ(row.at("os_patch"), param.patch);

    std::istringstream file{param.content};
    nlohmann::json host;
    ASSERT_TRUE(UnixOsParser{}.parseFile(file, host));
    setOsFull(host);

    for (const char* field : {"os_name", "os_full", "os_version", "os_major", "os_minor", "os_patch", "os_build",
                              "os_codename", "os_platform"}) {
        EXPECT_EQ(row.at(field), host.value(field, "")) << field;
    }
}

INSTANTIATE_TEST_SUITE_P(
    Distributions, ContainerOsMatchesHost,
    ::testing::Values(
        OsRelease{"UBI 9", "NAME=\"Red Hat Enterprise Linux\"\nVERSION=\"9.4 (Plow)\"\nID=\"rhel\"\nVERSION_ID=\"9.4\"\n",
                  "9.4 (Plow)", "9", "4", ""},
        OsRelease{"AlmaLinux 9", "NAME=\"AlmaLinux\"\nVERSION=\"9.4 (Seafoam Ocelot)\"\nID=\"almalinux\"\nVERSION_ID=\"9.4\"\n",
                  "9.4 (Seafoam Ocelot)", "9", "4", ""},
        OsRelease{"Rocky 9", "NAME=\"Rocky Linux\"\nVERSION=\"9.4 (Blue Onyx)\"\nID=\"rocky\"\nVERSION_ID=\"9.4\"\n",
                  "9.4 (Blue Onyx)", "9", "4", ""},
        OsRelease{"Amazon Linux 2023", "NAME=\"Amazon Linux\"\nVERSION=\"2023\"\nID=\"amzn\"\nVERSION_ID=\"2023\"\n",
                  "2023", "2023", "", ""},
        OsRelease{"Fedora", "NAME=\"Fedora Linux\"\nVERSION=\"40 (Container Image)\"\nID=fedora\nVERSION_ID=40\nVERSION_CODENAME=\"\"\n",
                  "40 (Container Image)", "40", "", ""},
        OsRelease{"SLES 15", "NAME=\"SLES\"\nVERSION=\"15-SP6\"\nVERSION_ID=\"15.6\"\nID=\"sles\"\n",
                  "15-SP6", "15", "6", ""},
        OsRelease{"Debian 12", "NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nVERSION_CODENAME=bookworm\nID=debian\n",
                  "12 (bookworm)", "12", "", ""},
        OsRelease{"Debian testing", "NAME=\"Debian GNU/Linux\"\nVERSION_CODENAME=trixie\nID=debian\n",
                  "", "", "", ""},
        OsRelease{"Ubuntu 24.04", "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\nVERSION_CODENAME=noble\nID=ubuntu\n",
                  "24.04.1 LTS (Noble Numbat)", "24", "04", "1"},
        OsRelease{"Alpine", "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.20.3\n",
                  "3.20.3", "3", "20", "3"},
        OsRelease{"Arch Linux", "NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\nVERSION_ID=20240101.0.204074\n",
                  "20240101.0.204074", "20240101", "0", "204074"},
        OsRelease{"RHCOS", "NAME=\"Red Hat Enterprise Linux CoreOS\"\nID=\"rhcos\"\nVERSION=\"418.94.2025\"\nVERSION_ID=\"4.18\"\nRHEL_VERSION=\"9.4\"\n",
                  "9.4", "9", "4", ""},
        OsRelease{"single quotes", "NAME='My OS'\r\nVERSION='1.2 (x)'\r\nID='myos'\r\n", "1.2 (x)", "1", "2", ""},
        OsRelease{"blanks", "NAME=x\nVERSION=\" 9.4 (Plow)\" \t\nID= rhel\n", "9.4 (Plow)", "9", "4", ""},
        OsRelease{"repeated key", "NAME=x\nVERSION=1.2\nVERSION=3.4\n", "3.4", "3", "4", ""}));

// Splitting a version this long would overflow the stack.
TEST(ScanContainerOs, DoesNotSplitAnOverlongVersion)
{
    const std::string digits(60000, '1');
    nlohmann::json row = ContainerOsRow("NAME=x\nVERSION=" + digits + "\nVERSION_ID=9.4\n");
    EXPECT_EQ(row.at("os_major"), "9");
    EXPECT_EQ(row.at("os_minor"), "4");

    row = ContainerOsRow("NAME=x\nVERSION_ID=" + digits + "\n");
    EXPECT_EQ(row.at("os_major"), "");
    EXPECT_EQ(row.at("os_name"), "x");
}

TEST(ScanContainerOs, AcceptsAnyBytes)
{
    const nlohmann::json row = ContainerOsRow(std::string("NAME=a\xff\nVERSION=9.4\xff\0z\n", 23));
    EXPECT_EQ(row.at("os_major"), "9");
    EXPECT_EQ(row.at("os_minor"), "4");

    const std::string nul(1, '\0');
    EXPECT_EQ(ContainerOsRow("NAME=\"a\\" + nul + "b\"\n").at("os_name"), "a\\" + nul + "b");
}

TEST(ScanContainerOs, DoesNotMixTheTwoFiles)
{
    const std::string usrLib = "NAME=y\nVERSION_ID=3.4\nBUILD_ID=rolling\n";
    nlohmann::json row = ContainerOsRow("NAME=x\nVERSION_ID=1\n", usrLib);
    EXPECT_EQ(row.at("os_name"), "x");
    EXPECT_EQ(row.at("os_major"), "1");
    EXPECT_EQ(row.at("os_minor"), "");
    EXPECT_EQ(row.at("os_build"), "");

    // Over the size limit, so it could not be read.
    EXPECT_EQ(ContainerOsRow("NAME=x\n", std::string(100000, '#')).at("os_name"), "x");

    row = ContainerOsRow("", usrLib);
    EXPECT_EQ(row.at("os_name"), "y");
    EXPECT_EQ(row.at("os_version"), "3.4");
}

TEST(ScanContainerOs, ReadsTheCodenameFromCentosRelease)
{
    const std::string release = "NAME=\"CentOS Linux\"\nVERSION=\"7 (Core)\"\nID=\"centos\"\nVERSION_ID=\"7\"\n";
    const nlohmann::json row = ContainerOsRow(release, "", "CentOS Linux release 7.9.2009 (Core)\n");
    EXPECT_EQ(row.at("os_codename"), "Core");
    EXPECT_EQ(row.at("os_major"), "7");
    EXPECT_EQ(row.at("os_version"), "7 (Core)");

    EXPECT_EQ(ContainerOsRow(release, "", std::string(60000, '1')).at("os_major"), "7");
}

TEST(ScanContainerOs, ReportsTheArchitecture)
{
    struct utsname kernel {};
    ASSERT_EQ(::uname(&kernel), 0);
    EXPECT_EQ(ContainerOsRow("NAME=x\n").at("architecture"), kernel.machine);
}
