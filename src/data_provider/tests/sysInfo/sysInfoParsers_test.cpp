/*
 * Wazuh SysInfoParsers
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#include "sysInfoParsers_test.h"
#include "osinfo/sysOsParsers.h"

void SysInfoParsersTest::SetUp() {};

void SysInfoParsersTest::TearDown()
{
};

TEST_F(SysInfoParsersTest, BaseClass)
{
    ISysOsParser parser;
    nlohmann::json output;
    std::stringstream info;
    EXPECT_FALSE(parser.parseFile(info, output));
    EXPECT_FALSE(parser.parseUname("", output));
}

TEST_F(SysInfoParsersTest, UnixLinux)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"(
        NAME="Ubuntu"
        VERSION="20.04.1 LTS (Focal Fossa) "
        ID=ubuntu
        ID_LIKE=debian
        PRETTY_NAME="Ubuntu 20.04.1 LTS"
        VERSION_ID="20.04"
        HOME_URL="https://www.ubuntu.com/"
        SUPPORT_URL="https://help.ubuntu.com/"
        BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
        PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
        VERSION_CODENAME=focal
        UBUNTU_CODENAME=focal
        )"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("20.04.1 LTS (Focal Fossa)", output["os_version"]);
    EXPECT_EQ("Ubuntu", output["os_name"]);
    EXPECT_EQ("ubuntu", output["os_platform"]);
    EXPECT_EQ("focal", output["os_codename"]);
    EXPECT_EQ("20", output["os_major"]);
    EXPECT_EQ("04", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, UnixCentos)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"(
        NAME="CentOS Linux"
        VERSION="8 (Core) "
        ID="centos"
        ID_LIKE="rhel fedora"
        VERSION_ID="8"
        PLATFORM_ID="platform:el8"
        PRETTY_NAME="CentOS Linux 8 (Core) "
        ANSI_COLOR="0;31"
        CPE_NAME="cpe:/o:centos:centos:8"
        HOME_URL="https://www.centos.org/"
        BUG_REPORT_URL="https://bugs.centos.org/"

        CENTOS_MANTISBT_PROJECT="CentOS-8"
        CENTOS_MANTISBT_PROJECT_VERSION="8"
        REDHAT_SUPPORT_PRODUCT="centos"
        REDHAT_SUPPORT_PRODUCT_VERSION="8"
        )"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("8 (Core)", output["os_version"]);
    EXPECT_EQ("CentOS Linux", output["os_name"]);
    EXPECT_EQ("centos", output["os_platform"]);
    EXPECT_EQ("8", output["os_major"]);
}

TEST_F(SysInfoParsersTest, UnixArch)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"(
        NAME="Arch Linux"
        PRETTY_NAME="Arch Linux"
        ID=arch
        BUILD_ID=rolling
        ANSI_COLOR="38;2;23;147;209"
        HOME_URL="https://www.archlinux.org/"
        DOCUMENTATION_URL="https://wiki.archlinux.org/"
        SUPPORT_URL="https://bbs.archlinux.org/"
        BUG_REPORT_URL="https://bugs.archlinux.org/"
        LOGO=archlinux
        )"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("Arch Linux", output["os_name"]);
    EXPECT_EQ("arch", output["os_platform"]);
}

TEST_F(SysInfoParsersTest, UnixAlpine)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"(
        NAME="Alpine Linux"
        ID=alpine
        VERSION_ID=3.17.1
        PRETTY_NAME="Alpine Linux v3.17"
        HOME_URL="https://alpinelinux.org/"
        BUG_REPORT_URL="https://gitlab.alpinelinux.org/alpine/aports/-/issues"
        )"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("3.17.1", output["os_version"]);
    EXPECT_EQ("Alpine Linux", output["os_name"]);
    EXPECT_EQ("alpine", output["os_platform"]);
    EXPECT_EQ("3", output["os_major"]);
    EXPECT_EQ("17", output["os_minor"]);
    EXPECT_EQ("1", output["os_patch"]);
}

TEST_F(SysInfoParsersTest, UnixRhcosRhelVersion)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"(
        NAME="Red Hat Enterprise Linux CoreOS"
        ID="rhcos"
        ID_LIKE="rhel fedora"
        VERSION="418.94.202602022246-0"
        VERSION_ID="4.18"
        VARIANT="CoreOS"
        VARIANT_ID=coreos
        PLATFORM_ID="platform:el9"
        CPE_NAME="cpe:/o:redhat:enterprise_linux:9::baseos::coreos"
        REDHAT_SUPPORT_PRODUCT="OpenShift Container Platform"
        REDHAT_SUPPORT_PRODUCT_VERSION="4.18"
        OPENSHIFT_VERSION="4.18"
        RHEL_VERSION=9.4
        OSTREE_VERSION="418.94.202602022246-0"
        )"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("9.4", output["os_version"]);
    EXPECT_EQ("Red Hat Enterprise Linux CoreOS", output["os_name"]);
    EXPECT_EQ("rhcos", output["os_platform"]);
    EXPECT_EQ("9", output["os_major"]);
    EXPECT_EQ("4", output["os_minor"]);
    EXPECT_FALSE(output.contains("os_patch"));
    EXPECT_FALSE(output.contains("rhel_version"));
    EXPECT_FALSE(output.contains("version_id"));
}

TEST_F(SysInfoParsersTest, UnixRhcosRhelVersionQuoted)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"os(
        NAME="Red Hat Enterprise Linux CoreOS"
        ID="rhcos"
        ID_LIKE="rhel fedora"
        VERSION="412.86.202308081039-0"
        VERSION_ID="4.12"
        PLATFORM_ID="platform:el8"
        PRETTY_NAME="Red Hat Enterprise Linux CoreOS 412.86.202308081039-0 (Ootpa)"
        ANSI_COLOR="0;31"
        CPE_NAME="cpe:/o:redhat:enterprise_linux:8::coreos"
        HOME_URL="https://www.redhat.com/"
        DOCUMENTATION_URL="https://docs.openshift.com/container-platform/4.12/"
        BUG_REPORT_URL="https://access.redhat.com/labs/rhir/"
        REDHAT_BUGZILLA_PRODUCT="OpenShift Container Platform"
        REDHAT_BUGZILLA_PRODUCT_VERSION="4.12"
        REDHAT_SUPPORT_PRODUCT="OpenShift Container Platform"
        REDHAT_SUPPORT_PRODUCT_VERSION="4.12"
        OPENSHIFT_VERSION="4.12"
        RHEL_VERSION="8.6"
        OSTREE_VERSION="412.86.202308081039-0"
        )os"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("8.6", output["os_version"]);
    EXPECT_EQ("rhcos", output["os_platform"]);
    EXPECT_EQ("8", output["os_major"]);
    EXPECT_EQ("6", output["os_minor"]);
    EXPECT_FALSE(output.contains("os_patch"));
}

TEST_F(SysInfoParsersTest, UnixRhcosParsedTwice)
{
    // The agent parses /etc/os-release and /usr/lib/os-release into the same object.
    constexpr auto UNIX_RELEASE_FILE
    {
        R"(
        NAME="Red Hat Enterprise Linux CoreOS"
        ID="rhcos"
        VERSION="418.94.202602022246-0"
        VERSION_ID="4.18"
        RHEL_VERSION=9.4
        )"
    };
    nlohmann::json output;
    const auto spParser{FactorySysOsParser::create("unix")};
    std::stringstream etcInfo{UNIX_RELEASE_FILE};
    EXPECT_TRUE(spParser->parseFile(etcInfo, output));
    std::stringstream usrLibInfo{UNIX_RELEASE_FILE};
    EXPECT_TRUE(spParser->parseFile(usrLibInfo, output));
    EXPECT_EQ("9.4", output["os_version"]);
    EXPECT_EQ("rhcos", output["os_platform"]);
    EXPECT_EQ("9", output["os_major"]);
    EXPECT_EQ("4", output["os_minor"]);
    EXPECT_FALSE(output.contains("os_patch"));
    EXPECT_FALSE(output.contains("rhel_version"));
    EXPECT_FALSE(output.contains("version_id"));
}

TEST_F(SysInfoParsersTest, UnixRhcosHostOsReleaseOverContainerImage)
{
    // Containerized agent: /etc/os-release comes from the RHCOS host, /usr/lib/os-release from the image.
    constexpr auto HOST_RELEASE_FILE
    {
        R"(
        NAME="Red Hat Enterprise Linux CoreOS"
        ID="rhcos"
        ID_LIKE="rhel fedora"
        VERSION="418.94.202602022246-0"
        VERSION_ID="4.18"
        PLATFORM_ID="platform:el9"
        OPENSHIFT_VERSION="4.18"
        RHEL_VERSION=9.4
        OSTREE_VERSION="418.94.202602022246-0"
        )"
    };
    constexpr auto IMAGE_RELEASE_FILE
    {
        R"os(
        PRETTY_NAME="Ubuntu 24.04.1 LTS"
        NAME="Ubuntu"
        VERSION_ID="24.04"
        VERSION="24.04.1 LTS (Noble Numbat)"
        VERSION_CODENAME=noble
        ID=ubuntu
        ID_LIKE=debian
        )os"
    };
    nlohmann::json output;
    const auto spParser{FactorySysOsParser::create("unix")};
    std::stringstream hostInfo{HOST_RELEASE_FILE};
    EXPECT_TRUE(spParser->parseFile(hostInfo, output));
    std::stringstream imageInfo{IMAGE_RELEASE_FILE};
    EXPECT_TRUE(spParser->parseFile(imageInfo, output));
    EXPECT_EQ("9.4", output["os_version"]);
    EXPECT_EQ("Red Hat Enterprise Linux CoreOS", output["os_name"]);
    EXPECT_EQ("rhcos", output["os_platform"]);
    EXPECT_EQ("9", output["os_major"]);
    EXPECT_EQ("4", output["os_minor"]);
    EXPECT_FALSE(output.contains("os_patch"));
    EXPECT_FALSE(output.contains("rhel_version"));
    EXPECT_FALSE(output.contains("version_id"));
}

TEST_F(SysInfoParsersTest, UnixRhcosRhelVersionMajorOnly)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"(
        NAME="Red Hat Enterprise Linux CoreOS"
        ID="rhcos"
        VERSION="418.94.202602022246-0"
        VERSION_ID="4.18"
        RHEL_VERSION=9
        )"
    };
    nlohmann::json output;
    const auto spParser{FactorySysOsParser::create("unix")};
    std::stringstream etcInfo{UNIX_RELEASE_FILE};
    EXPECT_TRUE(spParser->parseFile(etcInfo, output));
    std::stringstream usrLibInfo{UNIX_RELEASE_FILE};
    EXPECT_TRUE(spParser->parseFile(usrLibInfo, output));
    EXPECT_EQ("9", output["os_version"]);
    EXPECT_EQ("9", output["os_major"]);
    EXPECT_FALSE(output.contains("os_minor"));
    EXPECT_FALSE(output.contains("os_patch"));
}

TEST_F(SysInfoParsersTest, UnixRhcosOpenShift410)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"os(
        NAME="Red Hat Enterprise Linux CoreOS"
        VERSION="410.84.202210040010-0"
        ID="rhcos"
        ID_LIKE="rhel fedora"
        VERSION_ID="4.10"
        PLATFORM_ID="platform:el8"
        PRETTY_NAME="Red Hat Enterprise Linux CoreOS 410.84.202210040010-0 (Ootpa)"
        ANSI_COLOR="0;31"
        CPE_NAME="cpe:/o:redhat:enterprise_linux:8::coreos"
        HOME_URL="https://www.redhat.com/"
        DOCUMENTATION_URL="https://docs.openshift.com/container-platform/4.10/"
        BUG_REPORT_URL="https://bugzilla.redhat.com/"
        REDHAT_BUGZILLA_PRODUCT="OpenShift Container Platform"
        REDHAT_BUGZILLA_PRODUCT_VERSION="4.10"
        REDHAT_SUPPORT_PRODUCT="OpenShift Container Platform"
        REDHAT_SUPPORT_PRODUCT_VERSION="4.10"
        OPENSHIFT_VERSION="4.10"
        RHEL_VERSION="8.4"
        OSTREE_VERSION='410.84.202210040010-0'
        )os"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("8.4", output["os_version"]);
    EXPECT_EQ("rhcos", output["os_platform"]);
    EXPECT_EQ("8", output["os_major"]);
    EXPECT_EQ("4", output["os_minor"]);
    EXPECT_FALSE(output.contains("os_patch"));
}

TEST_F(SysInfoParsersTest, UnixRhcosWithoutRhelVersion)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"(
        NAME="Red Hat Enterprise Linux CoreOS"
        ID="rhcos"
        VERSION="418.94.202602022246-0"
        VERSION_ID="4.18"
        PLATFORM_ID="platform:el9"
        OPENSHIFT_VERSION="4.18"
        )"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("418.94.202602022246-0", output["os_version"]);
    EXPECT_EQ("rhcos", output["os_platform"]);
    EXPECT_EQ("418", output["os_major"]);
    EXPECT_EQ("94", output["os_minor"]);
    EXPECT_EQ("202602022246", output["os_patch"]);
}

TEST_F(SysInfoParsersTest, UnixRhcosInvalidRhelVersion)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"(
        NAME="Red Hat Enterprise Linux CoreOS"
        ID="rhcos"
        VERSION="418.94.202602022246-0"
        VERSION_ID="4.18"
        RHEL_VERSION="unknown"
        )"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("418.94.202602022246-0", output["os_version"]);
    EXPECT_EQ("418", output["os_major"]);
    EXPECT_EQ("94", output["os_minor"]);
    EXPECT_EQ("202602022246", output["os_patch"]);
    EXPECT_FALSE(output.contains("rhel_version"));
}

TEST_F(SysInfoParsersTest, UnixRhcosEmptyRhelVersion)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"(
        NAME="Red Hat Enterprise Linux CoreOS"
        ID="rhcos"
        VERSION="418.94.202602022246-0"
        VERSION_ID="4.18"
        RHEL_VERSION=""
        )"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("418.94.202602022246-0", output["os_version"]);
    EXPECT_EQ("418", output["os_major"]);
    EXPECT_EQ("94", output["os_minor"]);
    EXPECT_EQ("202602022246", output["os_patch"]);
    EXPECT_FALSE(output.contains("rhel_version"));
}

TEST_F(SysInfoParsersTest, UnixRhelVersionIgnoredOnOtherPlatform)
{
    constexpr auto UNIX_RELEASE_FILE
    {
        R"os(
        NAME="Red Hat Enterprise Linux"
        VERSION="9.6 (Plow)"
        ID="rhel"
        ID_LIKE="fedora"
        VERSION_ID="9.6"
        RHEL_VERSION=8.10
        )os"
    };
    nlohmann::json output;
    std::stringstream info{UNIX_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("9.6 (Plow)", output["os_version"]);
    EXPECT_EQ("rhel", output["os_platform"]);
    EXPECT_EQ("9", output["os_major"]);
    EXPECT_EQ("6", output["os_minor"]);
    EXPECT_FALSE(output.contains("rhel_version"));
}


TEST_F(SysInfoParsersTest, Ubuntu)
{
    constexpr auto UBUNTU_RELEASE_FILE
    {
        R"(DISTRIB_ID=Ubuntu
          DISTRIB_RELEASE=20.04
          DISTRIB_CODENAME=focal
          DISTRIB_DESCRIPTION='Ubuntu 20.04.1 LTS')"
    };
    nlohmann::json output;
    std::stringstream info{UBUNTU_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("ubuntu")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("20.04.1", output["os_version"]);
    EXPECT_EQ("Ubuntu", output["os_name"]);
    EXPECT_EQ("ubuntu", output["os_platform"]);
    EXPECT_EQ("focal", output["os_codename"]);
    EXPECT_EQ("20", output["os_major"]);
    EXPECT_EQ("04", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, Centos)
{
    constexpr auto CENTOS_RELEASE_FILE
    {
        "CentOS Linux release 8.2.2004 (Core)"
    };
    nlohmann::json output;
    std::stringstream info{CENTOS_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("centos")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("8.2.2004 (Core)", output["os_version"]);
    EXPECT_EQ("Centos Linux", output["os_name"]);
    EXPECT_EQ("centos", output["os_platform"]);
    EXPECT_EQ("Core", output["os_codename"]);
    EXPECT_EQ("8", output["os_major"]);
    EXPECT_EQ("2", output["os_minor"]);
    EXPECT_EQ("2004", output["os_patch"]);
}

TEST_F(SysInfoParsersTest, CentosStream)
{
    constexpr auto CENTOS_STREAM_RELEASE_FILE
    {
        "NAME=\"CentOS Stream\"\n"
        "VERSION=\"9\"\n"
        "ID=\"centos\"\n"
        "ID_LIKE=\"rhel fedora\"\n"
        "VERSION_ID=\"9\"\n"
        "PLATFORM_ID=\"platform:el9\"\n"
        "PRETTY_NAME=\"CentOS Stream 9\"\n"
        "ANSI_COLOR=\"0;31\"\n"
        "LOGO=\"fedora-logo-icon\"\n"
        "CPE_NAME=\"cpe:/o:centos:centos:9\"\n"
        "HOME_URL=\"https://centos.org/\"\n"
        "BUG_REPORT_URL=\"https://bugzilla.redhat.com/\"\n"
        "REDHAT_SUPPORT_PRODUCT=\"Red Hat Enterprise Linux 9\"\n"
        "REDHAT_SUPPORT_PRODUCT_VERSION=\"CentOS Stream\"\n"
    };
    nlohmann::json output;
    std::stringstream info{CENTOS_STREAM_RELEASE_FILE};
    const auto spParser1{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser1->parseFile(info, output));
    info.clear();
    info.seekg(0, std::ios::beg);
    info << CENTOS_STREAM_RELEASE_FILE;
    const auto spParser2{FactorySysOsParser::create("centos")};
    EXPECT_FALSE(spParser2->parseFile(info, output));
    EXPECT_EQ("9", output["os_major"]);
    EXPECT_EQ("CentOS Stream", output["os_name"]);
    EXPECT_EQ("centos", output["os_platform"]);
    EXPECT_EQ("9", output["os_version"]);
}

TEST_F(SysInfoParsersTest, CentosBased)
{
    constexpr auto ROCKY_LINUX_RELEASE_FILE
    {
        "NAME=\"Rocky Linux\"\n"
        "VERSION=\"8.8 (Green Obsidian)\"\n"
        "ID=\"rocky\"\n"
        "ID_LIKE=\"rhel centos fedora\"\n"
        "VERSION_ID=\"8.8\"\n"
        "PLATFORM_ID=\"platform:el8\"\n"
        "PRETTY_NAME=\"Rocky Linux 8.8 (Green Obsidian)\"\n"
        "ANSI_COLOR=\"0;32\"\n"
        "LOGO=\"fedora-logo-icon\"\n"
        "CPE_NAME=\"cpe:/o:rocky:rocky:8:GA\"\n"
        "HOME_URL=\"https://rockylinux.org/\"\n"
        "BUG_REPORT_URL=\"https://bugs.rockylinux.org/\"\n"
        "SUPPORT_END=\"2029-05-31\"\n"
        "ROCKY_SUPPORT_PRODUCT=\"Rocky-Linux-8\"\n"
        "ROCKY_SUPPORT_PRODUCT_VERSION=\"8.8\"\n"
        "REDHAT_SUPPORT_PRODUCT=\"Rocky Linux\"\n"
        "REDHAT_SUPPORT_PRODUCT_VERSION=\"8.8\"\n"
    };
    nlohmann::json output;
    std::stringstream info{ROCKY_LINUX_RELEASE_FILE};
    const auto spParser1{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser1->parseFile(info, output));
    info.clear();
    info.seekg(0, std::ios::beg);
    info << ROCKY_LINUX_RELEASE_FILE;
    const auto spParser2{FactorySysOsParser::create("centos")};
    EXPECT_TRUE(spParser2->parseFile(info, output));
    EXPECT_EQ("Green Obsidian", output["os_codename"]);
    EXPECT_EQ("8", output["os_major"]);
    EXPECT_EQ("8", output["os_minor"]);
    EXPECT_EQ("Rocky Linux", output["os_name"]);
    EXPECT_EQ("rocky", output["os_platform"]);
    EXPECT_EQ("8.8 (Green Obsidian)", output["os_version"]);
}

TEST_F(SysInfoParsersTest, Centos7)
{
    constexpr auto CENTOS_RELEASE_FILE
    {
        "CentOS Linux release 7.9.2009 (Core)"
    };
    nlohmann::json output;
    std::stringstream info{CENTOS_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("centos")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("7.9.2009 (Core)", output["os_version"]);
    EXPECT_EQ("Centos Linux", output["os_name"]);
    EXPECT_EQ("centos", output["os_platform"]);
    EXPECT_EQ("Core", output["os_codename"]);
    EXPECT_EQ("7", output["os_major"]);
    EXPECT_EQ("9", output["os_minor"]);
    EXPECT_EQ("2009", output["os_patch"]);
}

TEST_F(SysInfoParsersTest, CentosStream8)
{
    constexpr auto CENTOS_STREAM_RELEASE_FILE
    {
        "NAME=\"CentOS Stream\"\n"
        "VERSION=\"8\"\n"
        "ID=\"centos\"\n"
        "ID_LIKE=\"rhel fedora\"\n"
        "VERSION_ID=\"8\"\n"
        "PLATFORM_ID=\"platform:el8\"\n"
        "PRETTY_NAME=\"CentOS Stream 8\"\n"
        "ANSI_COLOR=\"0;31\"\n"
        "CPE_NAME=\"cpe:/o:centos:centos:8\"\n"
        "HOME_URL=\"https://centos.org/\"\n"
        "BUG_REPORT_URL=\"https://bugzilla.redhat.com/\"\n"
        "REDHAT_SUPPORT_PRODUCT=\"Red Hat Enterprise Linux 8\"\n"
        "REDHAT_SUPPORT_PRODUCT_VERSION=\"CentOS Stream\"\n"
    };
    nlohmann::json output;
    std::stringstream info{CENTOS_STREAM_RELEASE_FILE};
    const auto spParser1{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser1->parseFile(info, output));
    info.clear();
    info.seekg(0, std::ios::beg);
    info << CENTOS_STREAM_RELEASE_FILE;
    const auto spParser2{FactorySysOsParser::create("centos")};
    EXPECT_FALSE(spParser2->parseFile(info, output));
    EXPECT_EQ("8", output["os_major"]);
    EXPECT_EQ("CentOS Stream", output["os_name"]);
    EXPECT_EQ("centos", output["os_platform"]);
    EXPECT_EQ("8", output["os_version"]);
}

TEST_F(SysInfoParsersTest, CentosStream10)
{
    constexpr auto CENTOS_STREAM_RELEASE_FILE
    {
        "NAME=\"CentOS Stream\"\n"
        "VERSION=\"10 (Coughlan)\"\n"
        "ID=\"centos\"\n"
        "ID_LIKE=\"rhel fedora\"\n"
        "VERSION_ID=\"10\"\n"
        "PLATFORM_ID=\"platform:el10\"\n"
        "PRETTY_NAME=\"CentOS Stream 10 (Coughlan)\"\n"
        "ANSI_COLOR=\"0;31\"\n"
        "CPE_NAME=\"cpe:/o:centos:centos:10\"\n"
        "HOME_URL=\"https://centos.org/\"\n"
        "BUG_REPORT_URL=\"https://bugzilla.redhat.com/\"\n"
        "REDHAT_SUPPORT_PRODUCT=\"Red Hat Enterprise Linux 10\"\n"
        "REDHAT_SUPPORT_PRODUCT_VERSION=\"CentOS Stream\"\n"
    };
    nlohmann::json output;
    std::stringstream info{CENTOS_STREAM_RELEASE_FILE};
    const auto spParser1{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser1->parseFile(info, output));
    info.clear();
    info.seekg(0, std::ios::beg);
    info << CENTOS_STREAM_RELEASE_FILE;
    const auto spParser2{FactorySysOsParser::create("centos")};
    EXPECT_FALSE(spParser2->parseFile(info, output));
    EXPECT_EQ("10", output["os_major"]);
    EXPECT_EQ("CentOS Stream", output["os_name"]);
    EXPECT_EQ("centos", output["os_platform"]);
    EXPECT_EQ("10 (Coughlan)", output["os_version"]);
    EXPECT_EQ("Coughlan", output["os_codename"]);
}

TEST_F(SysInfoParsersTest, RockyLinux9)
{
    constexpr auto ROCKY_LINUX_RELEASE_FILE
    {
        "NAME=\"Rocky Linux\"\n"
        "VERSION=\"9.3 (Blue Onyx)\"\n"
        "ID=\"rocky\"\n"
        "ID_LIKE=\"rhel centos fedora\"\n"
        "VERSION_ID=\"9.3\"\n"
        "PLATFORM_ID=\"platform:el9\"\n"
        "PRETTY_NAME=\"Rocky Linux 9.3 (Blue Onyx)\"\n"
        "ANSI_COLOR=\"0;32\"\n"
        "LOGO=\"fedora-logo-icon\"\n"
        "CPE_NAME=\"cpe:/o:rocky:rocky:9:GA\"\n"
        "HOME_URL=\"https://rockylinux.org/\"\n"
        "BUG_REPORT_URL=\"https://bugs.rockylinux.org/\"\n"
        "SUPPORT_END=\"2032-05-31\"\n"
        "ROCKY_SUPPORT_PRODUCT=\"Rocky-Linux-9\"\n"
        "ROCKY_SUPPORT_PRODUCT_VERSION=\"9.3\"\n"
        "REDHAT_SUPPORT_PRODUCT=\"Rocky Linux\"\n"
        "REDHAT_SUPPORT_PRODUCT_VERSION=\"9.3\"\n"
    };
    nlohmann::json output;
    std::stringstream info{ROCKY_LINUX_RELEASE_FILE};
    const auto spParser1{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser1->parseFile(info, output));
    info.clear();
    info.seekg(0, std::ios::beg);
    info << ROCKY_LINUX_RELEASE_FILE;
    const auto spParser2{FactorySysOsParser::create("centos")};
    EXPECT_TRUE(spParser2->parseFile(info, output));
    EXPECT_EQ("Blue Onyx", output["os_codename"]);
    EXPECT_EQ("9", output["os_major"]);
    EXPECT_EQ("3", output["os_minor"]);
    EXPECT_EQ("Rocky Linux", output["os_name"]);
    EXPECT_EQ("rocky", output["os_platform"]);
    EXPECT_EQ("9.3 (Blue Onyx)", output["os_version"]);
}

TEST_F(SysInfoParsersTest, AlmaLinux8)
{
    constexpr auto ALMALINUX_RELEASE_FILE
    {
        "NAME=\"AlmaLinux\"\n"
        "VERSION=\"8.9 (Midnight Oncilla)\"\n"
        "ID=\"almalinux\"\n"
        "ID_LIKE=\"rhel centos fedora\"\n"
        "VERSION_ID=\"8.9\"\n"
        "PLATFORM_ID=\"platform:el8\"\n"
        "PRETTY_NAME=\"AlmaLinux 8.9 (Midnight Oncilla)\"\n"
        "ANSI_COLOR=\"0;34\"\n"
        "LOGO=\"fedora-logo-icon\"\n"
        "CPE_NAME=\"cpe:/o:almalinux:almalinux:8::baseos\"\n"
        "HOME_URL=\"https://almalinux.org/\"\n"
        "BUG_REPORT_URL=\"https://bugs.almalinux.org/\"\n"
        "ALMALINUX_MANTISBT_PROJECT=\"AlmaLinux-8\"\n"
        "ALMALINUX_MANTISBT_PROJECT_VERSION=\"8.9\"\n"
        "REDHAT_SUPPORT_PRODUCT=\"AlmaLinux\"\n"
        "REDHAT_SUPPORT_PRODUCT_VERSION=\"8.9\"\n"
    };
    nlohmann::json output;
    std::stringstream info{ALMALINUX_RELEASE_FILE};
    const auto spParser1{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser1->parseFile(info, output));
    info.clear();
    info.seekg(0, std::ios::beg);
    info << ALMALINUX_RELEASE_FILE;
    const auto spParser2{FactorySysOsParser::create("centos")};
    EXPECT_TRUE(spParser2->parseFile(info, output));
    EXPECT_EQ("Midnight Oncilla", output["os_codename"]);
    EXPECT_EQ("8", output["os_major"]);
    EXPECT_EQ("9", output["os_minor"]);
    EXPECT_EQ("AlmaLinux", output["os_name"]);
    EXPECT_EQ("almalinux", output["os_platform"]);
    EXPECT_EQ("8.9 (Midnight Oncilla)", output["os_version"]);
}

TEST_F(SysInfoParsersTest, AlmaLinux9)
{
    constexpr auto ALMALINUX_RELEASE_FILE
    {
        "NAME=\"AlmaLinux\"\n"
        "VERSION=\"9.3 (Shamrock Pampas Cat)\"\n"
        "ID=\"almalinux\"\n"
        "ID_LIKE=\"rhel centos fedora\"\n"
        "VERSION_ID=\"9.3\"\n"
        "PLATFORM_ID=\"platform:el9\"\n"
        "PRETTY_NAME=\"AlmaLinux 9.3 (Shamrock Pampas Cat)\"\n"
        "ANSI_COLOR=\"0;34\"\n"
        "LOGO=\"fedora-logo-icon\"\n"
        "CPE_NAME=\"cpe:/o:almalinux:almalinux:9\"\n"
        "HOME_URL=\"https://almalinux.org/\"\n"
        "BUG_REPORT_URL=\"https://bugs.almalinux.org/\"\n"
        "ALMALINUX_MANTISBT_PROJECT=\"AlmaLinux-9\"\n"
        "ALMALINUX_MANTISBT_PROJECT_VERSION=\"9.3\"\n"
        "REDHAT_SUPPORT_PRODUCT=\"AlmaLinux\"\n"
        "REDHAT_SUPPORT_PRODUCT_VERSION=\"9.3\"\n"
    };
    nlohmann::json output;
    std::stringstream info{ALMALINUX_RELEASE_FILE};
    const auto spParser1{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser1->parseFile(info, output));
    info.clear();
    info.seekg(0, std::ios::beg);
    info << ALMALINUX_RELEASE_FILE;
    const auto spParser2{FactorySysOsParser::create("centos")};
    EXPECT_TRUE(spParser2->parseFile(info, output));
    EXPECT_EQ("Shamrock Pampas Cat", output["os_codename"]);
    EXPECT_EQ("9", output["os_major"]);
    EXPECT_EQ("3", output["os_minor"]);
    EXPECT_EQ("AlmaLinux", output["os_name"]);
    EXPECT_EQ("almalinux", output["os_platform"]);
    EXPECT_EQ("9.3 (Shamrock Pampas Cat)", output["os_version"]);
}

TEST_F(SysInfoParsersTest, OracleLinux8)
{
    constexpr auto ORACLE_RELEASE_FILE
    {
        "NAME=\"Oracle Linux Server\"\n"
        "VERSION=\"8.9\"\n"
        "ID=\"ol\"\n"
        "ID_LIKE=\"fedora\"\n"
        "VERSION_ID=\"8.9\"\n"
        "PLATFORM_ID=\"platform:el8\"\n"
        "PRETTY_NAME=\"Oracle Linux Server 8.9\"\n"
        "ANSI_COLOR=\"0;31\"\n"
        "HOME_URL=\"https://linux.oracle.com/\"\n"
        "BUG_REPORT_URL=\"https://bugzilla.oracle.com/\"\n"
    };
    nlohmann::json output;
    std::stringstream info{ORACLE_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("8.9", output["os_version"]);
    EXPECT_EQ("Oracle Linux Server", output["os_name"]);
    EXPECT_EQ("ol", output["os_platform"]);
    EXPECT_EQ("8", output["os_major"]);
    EXPECT_EQ("9", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, OracleLinux9)
{
    constexpr auto ORACLE_RELEASE_FILE
    {
        "NAME=\"Oracle Linux Server\"\n"
        "VERSION=\"9.3\"\n"
        "ID=\"ol\"\n"
        "ID_LIKE=\"fedora\"\n"
        "VERSION_ID=\"9.3\"\n"
        "PLATFORM_ID=\"platform:el9\"\n"
        "PRETTY_NAME=\"Oracle Linux Server 9.3\"\n"
        "ANSI_COLOR=\"0;31\"\n"
        "HOME_URL=\"https://linux.oracle.com/\"\n"
        "BUG_REPORT_URL=\"https://bugzilla.oracle.com/\"\n"
    };
    nlohmann::json output;
    std::stringstream info{ORACLE_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("unix")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("9.3", output["os_version"]);
    EXPECT_EQ("Oracle Linux Server", output["os_name"]);
    EXPECT_EQ("ol", output["os_platform"]);
    EXPECT_EQ("9", output["os_major"]);
    EXPECT_EQ("3", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, BSDFreeBSD)
{
    constexpr auto FREE_BSD_UNAME
    {
        "12.1-STABLE"
    };
    nlohmann::json output;
    const auto spParser{FactorySysOsParser::create("bsd")};
    EXPECT_TRUE(spParser->parseUname(FREE_BSD_UNAME, output));
    EXPECT_EQ("12.1", output["os_version"]);
    EXPECT_EQ("BSD", output["os_name"]);
    EXPECT_EQ("bsd", output["os_platform"]);
    EXPECT_EQ("12", output["os_major"]);
    EXPECT_EQ("1", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, BSDOpenBSD)
{
    constexpr auto FREE_BSD_UNAME
    {
        "6.6"
    };
    nlohmann::json output;
    const auto spParser{FactorySysOsParser::create("bsd")};
    EXPECT_TRUE(spParser->parseUname(FREE_BSD_UNAME, output));
    EXPECT_EQ("6.6", output["os_version"]);
    EXPECT_EQ("BSD", output["os_name"]);
    EXPECT_EQ("bsd", output["os_platform"]);
    EXPECT_EQ("6", output["os_major"]);
    EXPECT_EQ("6", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, RedHatCentos)
{
    constexpr auto REDHAT_RELEASE_FILE
    {
        "CentOS release 5.11 (Final)"
    };
    nlohmann::json output;
    std::stringstream info{REDHAT_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("rhel")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("5.11", output["os_version"]);
    EXPECT_EQ("CentOS", output["os_name"]);
    EXPECT_EQ("rhel", output["os_platform"]);
    EXPECT_EQ("Final", output["os_codename"]);
    EXPECT_EQ("5", output["os_major"]);
    EXPECT_EQ("11", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, RedHatFedora)
{
    constexpr auto REDHAT_RELEASE_FILE
    {
        "Fedora release 22 (Twenty Two)"
    };
    nlohmann::json output;
    std::stringstream info{REDHAT_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("rhel")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("22", output["os_version"]);
    EXPECT_EQ("Fedora", output["os_name"]);
    EXPECT_EQ("rhel", output["os_platform"]);
    EXPECT_EQ("Twenty Two", output["os_codename"]);
    EXPECT_EQ("22", output["os_major"]);
}

TEST_F(SysInfoParsersTest, RedHatServer)
{
    constexpr auto REDHAT_RELEASE_FILE
    {
        "Red Hat Enterprise Linux Server release 7.2 (Maipo)"
    };
    nlohmann::json output;
    std::stringstream info{REDHAT_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("rhel")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("7.2", output["os_version"]);
    EXPECT_EQ("Red Hat Enterprise Linux Server", output["os_name"]);
    EXPECT_EQ("rhel", output["os_platform"]);
    EXPECT_EQ("Maipo", output["os_codename"]);
    EXPECT_EQ("7", output["os_major"]);
    EXPECT_EQ("2", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, RedHatLinux)
{
    constexpr auto REDHAT_RELEASE_FILE
    {
        "Red Hat Enterprise Linux ES release 3 (Taroon Update 4)"
    };
    nlohmann::json output;
    std::stringstream info{REDHAT_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("rhel")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("3", output["os_version"]);
    EXPECT_EQ("Red Hat Enterprise Linux ES", output["os_name"]);
    EXPECT_EQ("rhel", output["os_platform"]);
    EXPECT_EQ("Taroon Update 4", output["os_codename"]);
    EXPECT_EQ("3", output["os_major"]);
}

TEST_F(SysInfoParsersTest, Debian)
{
    constexpr auto DEBIAN_VERSION_FILE
    {
        "10.6"
    };
    nlohmann::json output;
    std::stringstream info{DEBIAN_VERSION_FILE};
    const auto spParser{FactorySysOsParser::create("debian")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("10.6", output["os_version"]);
    EXPECT_EQ("Debian GNU/Linux", output["os_name"]);
    EXPECT_EQ("debian", output["os_platform"]);
    EXPECT_EQ("10", output["os_major"]);
    EXPECT_EQ("6", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, Arch)
{
    constexpr auto ARCH_VERSION_FILE
    {
        "10.6"
    };
    nlohmann::json output;
    std::stringstream info{ARCH_VERSION_FILE};
    const auto spParser{FactorySysOsParser::create("arch")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("10.6", output["os_version"]);
    EXPECT_EQ("Arch Linux", output["os_name"]);
    EXPECT_EQ("arch", output["os_platform"]);
    EXPECT_EQ("10", output["os_major"]);
    EXPECT_EQ("6", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, Slackware)
{
    constexpr auto SLACKWARE_VERSION_FILE
    {
        "Slackware 14.1"
    };
    nlohmann::json output;
    std::stringstream info{SLACKWARE_VERSION_FILE};
    const auto spParser{FactorySysOsParser::create("slackware")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("14.1", output["os_version"]);
    EXPECT_EQ("Slackware", output["os_name"]);
    EXPECT_EQ("slackware", output["os_platform"]);
    EXPECT_EQ("14", output["os_major"]);
    EXPECT_EQ("1", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, Gentoo)
{
    constexpr auto GENTOO_VERSION_FILE
    {
        "Gentoo Base System release 2.6"
    };
    nlohmann::json output;
    std::stringstream info{GENTOO_VERSION_FILE};
    const auto spParser{FactorySysOsParser::create("gentoo")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("2.6", output["os_version"]);
    EXPECT_EQ("Gentoo", output["os_name"]);
    EXPECT_EQ("gentoo", output["os_platform"]);
    EXPECT_EQ("2", output["os_major"]);
    EXPECT_EQ("6", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, SuSE)
{
    constexpr auto OPENSUSE_VERSION_FILE
    {
        R"(
        openSUSE 13.1 (x86_64)
        VERSION = 13.1
        CODENAME = Bottle
        )"
    };
    nlohmann::json output;
    std::stringstream info{OPENSUSE_VERSION_FILE};
    const auto spParser{FactorySysOsParser::create("suse")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("13.1", output["os_version"]);
    EXPECT_EQ("SuSE Linux", output["os_name"]);
    EXPECT_EQ("suse", output["os_platform"]);
    EXPECT_EQ("Bottle", output["os_codename"]);
    EXPECT_EQ("13", output["os_major"]);
    EXPECT_EQ("1", output["os_minor"]);
}

TEST_F(SysInfoParsersTest, Fedora)
{
    constexpr auto FEDORA_VERSION_FILE
    {
        "Fedora release 22 (Twenty Two)"
    };
    nlohmann::json output;
    std::stringstream info{FEDORA_VERSION_FILE};
    const auto spParser{FactorySysOsParser::create("fedora")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("22", output["os_version"]);
    EXPECT_EQ("Fedora", output["os_name"]);
    EXPECT_EQ("fedora", output["os_platform"]);
    EXPECT_EQ("Twenty Two", output["os_codename"]);
    EXPECT_EQ("22", output["os_major"]);
}

TEST_F(SysInfoParsersTest, Alpine)
{
    constexpr auto ALPINE_RELEASE_FILE
    {
        R"(
        3.17.1
        )"
    };
    nlohmann::json output;
    std::stringstream info{ALPINE_RELEASE_FILE};
    const auto spParser{FactorySysOsParser::create("alpine")};
    EXPECT_TRUE(spParser->parseFile(info, output));
    EXPECT_EQ("3.17.1", output["os_version"]);
    EXPECT_EQ("Alpine Linux", output["os_name"]);
    EXPECT_EQ("alpine", output["os_platform"]);
    EXPECT_EQ("3", output["os_major"]);
    EXPECT_EQ("17", output["os_minor"]);
    EXPECT_EQ("1", output["os_patch"]);
}

TEST_F(SysInfoParsersTest, UknownPlatform)
{
    EXPECT_THROW(FactorySysOsParser::create("some unknown platform"), std::runtime_error);
}

TEST_F(SysInfoParsersTest, MacOS)
{
    constexpr auto MACOS_SW_VERSION
    {
        R"(
        ProductName:	Mac OS X
        ProductVersion:	10.14.6
        BuildVersion:	18G103
        )"
    };
    constexpr auto MACOS_SYSTEM_PROFILER
    {
        R"(
        Software:

          System Software Overview:

            System Version: macOS 10.14.6 (18G103)
            Kernel Version: Darwin 18.7.0
            Boot Volume: mojave
            Boot Mode: Normal
            Computer Name: macos-mojave-vm
            User Name: System Administrator (root)
            Secure Virtual Memory: Enabled
            System Integrity Protection: Enabled
            Time since boot: 58 minutes
        )"
    };
    constexpr auto MACOS_UNAME
    {
        "18.7.0"
    };
    nlohmann::json output;
    MacOsParser parser;
    EXPECT_TRUE(parser.parseSwVersion(MACOS_SW_VERSION, output));
    EXPECT_TRUE(parser.parseSystemProfiler(MACOS_SYSTEM_PROFILER, output));
    EXPECT_TRUE(parser.parseUname(MACOS_UNAME, output));
    EXPECT_EQ("10.14.6", output["os_version"]);
    EXPECT_EQ("macOS", output["os_name"]);
    EXPECT_EQ("macOS 10.14.6 (18G103)", output["os_full"]);
    EXPECT_EQ("darwin", output["os_platform"]);
    EXPECT_EQ("18G103", output["os_build"]);
    EXPECT_EQ("Mojave", output["os_codename"]);
    EXPECT_EQ("10", output["os_major"]);
    EXPECT_EQ("14", output["os_minor"]);
    EXPECT_EQ("6", output["os_patch"]);
}

TEST_F(SysInfoParsersTest, MacOSTahoeCodename)
{
    constexpr auto MACOS_SW_VERSION
    {
        R"(
        ProductName:	macOS
        ProductVersion:	26.5.1
        BuildVersion:	25F74
        )"
    };
    constexpr auto MACOS_UNAME
    {
        "25.5.0"
    };
    nlohmann::json output;
    MacOsParser parser;
    EXPECT_TRUE(parser.parseSwVersion(MACOS_SW_VERSION, output));
    EXPECT_TRUE(parser.parseUname(MACOS_UNAME, output));
    EXPECT_EQ("26.5.1", output["os_version"]);
    EXPECT_EQ("Tahoe", output["os_codename"]);
}

TEST_F(SysInfoParsersTest, MacOSGoldenGateCodename)
{
    constexpr auto MACOS_SW_VERSION
    {
        R"(
        ProductName:	macOS
        ProductVersion:	27.0.1
        BuildVersion:	26A434
        )"
    };
    constexpr auto MACOS_UNAME
    {
        "27.0.0"
    };
    nlohmann::json output;
    MacOsParser parser;
    EXPECT_TRUE(parser.parseSwVersion(MACOS_SW_VERSION, output));
    EXPECT_TRUE(parser.parseUname(MACOS_UNAME, output));
    EXPECT_EQ("27.0.1", output["os_version"]);
    EXPECT_EQ("Golden Gate", output["os_codename"]);
}

TEST_F(SysInfoParsersTest, MacOSUnmappedCodenameIsEmpty)
{
    constexpr auto MACOS_SW_VERSION
    {
        R"(
        ProductName:	macOS
        ProductVersion:	29.0
        BuildVersion:	28A100
        )"
    };
    constexpr auto MACOS_UNAME
    {
        "28.0.0"
    };
    nlohmann::json output;
    MacOsParser parser;
    EXPECT_TRUE(parser.parseSwVersion(MACOS_SW_VERSION, output));
    EXPECT_TRUE(parser.parseUname(MACOS_UNAME, output));
    EXPECT_EQ("29.0", output["os_version"]);
    EXPECT_EQ("", output["os_codename"]);
}

TEST_F(SysInfoParsersTest, MacOSOsDefaultName)
{
    constexpr auto MACOS_SW_VERSION
    {
        R"(
        ProductName:	Mac OS X
        ProductVersion:	10.14.6
        BuildVersion:	18G103
        )"
    };
    constexpr auto MACOS_SYSTEM_PROFILER
    {
        R"(
        Software:

          System Software Overview:

            System Version: macOS (18G103)
            Kernel Version: Darwin 18.7.0
            Boot Volume: mojave
            Boot Mode: Normal
            Computer Name: macos-mojave-vm
            User Name: System Administrator (root)
            Secure Virtual Memory: Enabled
            System Integrity Protection: Enabled
            Time since boot: 58 minutes
        )"
    };
    constexpr auto MACOS_UNAME
    {
        "18.7.0"
    };
    nlohmann::json output;
    MacOsParser parser;
    EXPECT_TRUE(parser.parseSwVersion(MACOS_SW_VERSION, output));
    EXPECT_FALSE(parser.parseSystemProfiler(MACOS_SYSTEM_PROFILER, output));
    EXPECT_TRUE(parser.parseUname(MACOS_UNAME, output));
    // default name is responsability of the caller
    EXPECT_EQ(output["os_name"], nullptr);
    EXPECT_EQ("10.14.6", output["os_version"]);
    EXPECT_EQ("darwin", output["os_platform"]);
    EXPECT_EQ("18G103", output["os_build"]);
    EXPECT_EQ("Mojave", output["os_codename"]);
    EXPECT_EQ("10", output["os_major"]);
    EXPECT_EQ("14", output["os_minor"]);
    EXPECT_EQ("6", output["os_patch"]);
}

TEST_F(SysInfoParsersTest, SetOsFullJoinsNameAndVersion)
{
    nlohmann::json output
    {
        {"os_name", "Ubuntu"},
        {"os_version", "22.04.3 LTS (Jammy Jellyfish)"}
    };
    setOsFull(output);
    EXPECT_EQ("Ubuntu 22.04.3 LTS (Jammy Jellyfish)", output["os_full"]);
}

TEST_F(SysInfoParsersTest, SetOsFullWithUnknownVersion)
{
    nlohmann::json output
    {
        {"os_name", "Linux"},
        {"os_version", " "}
    };
    setOsFull(output);
    EXPECT_EQ("Linux", output["os_full"]);
}

TEST_F(SysInfoParsersTest, SetOsFullWithoutName)
{
    nlohmann::json output
    {
        {"os_version", "14.1-RELEASE"}
    };
    setOsFull(output);
    EXPECT_FALSE(output.contains("os_full"));
}

TEST_F(SysInfoParsersTest, SetOsFullOnMacOS)
{
    nlohmann::json output
    {
        {"os_name", "macOS"},
        {"os_version", "26.6.2"},
        {"os_build", "25G83"}
    };
    setOsFull(output);
    EXPECT_EQ("macOS 26.6.2", output["os_full"]);
}

TEST_F(SysInfoParsersTest, SetOsFullKeepsAnExistingValue)
{
    nlohmann::json output
    {
        {"os_name", "Ubuntu"},
        {"os_version", "22.04.3 LTS (Jammy Jellyfish)"},
        {"os_full", "Ubuntu 22.04"}
    };
    setOsFull(output);
    EXPECT_EQ("Ubuntu 22.04", output["os_full"]);
}

TEST(UnixOsParserLineTest, ParsesBareValue)
{
    std::string key;
    std::string value;
    ASSERT_TRUE(UnixOsParser::parseLine("ID=debian", key, value));
    EXPECT_EQ(key, "ID");
    EXPECT_EQ(value, "debian");
}

TEST(UnixOsParserLineTest, ParsesDoubleQuotedValue)
{
    std::string key;
    std::string value;
    ASSERT_TRUE(UnixOsParser::parseLine("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"", key, value));
    EXPECT_EQ(key, "PRETTY_NAME");
    EXPECT_EQ(value, "Debian GNU/Linux 12 (bookworm)");
}

TEST(UnixOsParserLineTest, ParsesSingleQuotedValue)
{
    std::string key;
    std::string value;
    ASSERT_TRUE(UnixOsParser::parseLine("NAME='Alpine Linux'", key, value));
    EXPECT_EQ(value, "Alpine Linux");
}

TEST(UnixOsParserLineTest, UnescapesDoubleQuotedValue)
{
    std::string key;
    std::string value;
    ASSERT_TRUE(UnixOsParser::parseLine("NAME=\"a \\\"b\\\" \\\\c\"", key, value));
    EXPECT_EQ(value, "a \"b\" \\c");
}

TEST(UnixOsParserLineTest, ParsesEmptyValue)
{
    std::string key;
    std::string value;
    ASSERT_TRUE(UnixOsParser::parseLine("VERSION_ID=", key, value));
    EXPECT_EQ(key, "VERSION_ID");
    EXPECT_TRUE(value.empty());
}

TEST(UnixOsParserLineTest, SkipsLeadingWhitespace)
{
    std::string key;
    std::string value;
    ASSERT_TRUE(UnixOsParser::parseLine("  ID=alpine", key, value));
    EXPECT_EQ(value, "alpine");
}

TEST(UnixOsParserLineTest, RejectsBlankLine)
{
    std::string key;
    std::string value;
    EXPECT_FALSE(UnixOsParser::parseLine("", key, value));
    EXPECT_FALSE(UnixOsParser::parseLine("   ", key, value));
}

TEST(UnixOsParserLineTest, RejectsComment)
{
    std::string key;
    std::string value;
    EXPECT_FALSE(UnixOsParser::parseLine("# comment", key, value));
}

TEST(UnixOsParserLineTest, RejectsLineWithoutEquals)
{
    std::string key;
    std::string value;
    EXPECT_FALSE(UnixOsParser::parseLine("NOEQUALS", key, value));
    EXPECT_FALSE(UnixOsParser::parseLine("=value", key, value));
}

TEST(UnixOsParserLineTest, TrimsBlanksAroundTheValue)
{
    std::string key;
    std::string value;
    ASSERT_TRUE(UnixOsParser::parseLine("VERSION=\"9.4 (Plow)\" \t\r", key, value));
    EXPECT_EQ(value, "9.4 (Plow)");
}

TEST(UnixOsParserLineTest, SingleQuotedVersionIsSplitAndTheLastRepeatedKeyWins)
{
    std::istringstream file {"NAME='My OS'\nVERSION='1.2'\nVERSION='3.4 (x)'\n"};
    nlohmann::json output;
    ASSERT_TRUE(UnixOsParser().parseFile(file, output));
    EXPECT_EQ("My OS", output.at("os_name"));
    EXPECT_EQ("3.4 (x)", output.at("os_version"));
    EXPECT_EQ("3", output.at("os_major"));
    EXPECT_EQ("4", output.at("os_minor"));
}

TEST(UnixOsParserLineTest, OverlongVersionIsNotSplit)
{
    std::istringstream file {"NAME=x\nVERSION_ID=" + std::string(60000, '1') + "\n"};
    nlohmann::json output;
    ASSERT_TRUE(UnixOsParser().parseFile(file, output));
    EXPECT_FALSE(output.contains("os_major"));
}

TEST(UnixOsParserLineTest, ToleratesTrailingTextAndUnbalancedQuotes)
{
    const std::vector<std::pair<std::string, std::string>> CASES
    {
        {"VERSION=\"9.4\" # note", "9.4"},
        {"VERSION='9.4' # note", "9.4"},
        {"VERSION=\"9.4", "9.4"},
        {"VERSION=9.4\"", "9.4"},
        {"VERSION=\"a\\b \\$c\"", "a\\b $c"}
    };

    for (const auto& testCase : CASES)
    {
        std::string key;
        std::string value;
        ASSERT_TRUE(UnixOsParser::parseLine(testCase.first, key, value));
        EXPECT_EQ(value, testCase.second) << testCase.first;
    }
}
