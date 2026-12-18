// The user, group, os-release and service scanners read the container's own files: resolved inside its
// root, regular files only, bounded.
#include "os_scanner.hpp"
#include "package_scanner.hpp"
#include "service_scanner.hpp"
#include "user_scanner.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

using wazuh::container_baseline::MAX_ROOTFS_FILE_SIZE;
using wazuh::container_baseline::ScanLogLevel;
using wazuh::container_baseline::SetScanLogSink;
using wazuh::container_baseline::ScanRootfsGroups;
using wazuh::container_baseline::ScanRootfsOs;
using wazuh::container_baseline::ScanRootfsServices;
using wazuh::container_baseline::ScanRootfsUsers;

namespace {

class TempDir
{
    public:
        TempDir()
        {
            char tmpl[] = "/tmp/cb_rootfs_scan_XXXXXX";
            m_path = ::mkdtemp(tmpl) ? tmpl : "";
        }
        ~TempDir()
        {
            std::error_code ec;
            std::filesystem::remove_all(m_path, ec);
        }
        TempDir(const TempDir&) = delete;
        TempDir& operator=(const TempDir&) = delete;

        [[nodiscard]] const std::string& path() const { return m_path; }
        [[nodiscard]] std::string at(const std::string& rel) const { return m_path + "/" + rel; }

        void write(const std::string& rel, const std::string& content) const
        {
            std::filesystem::create_directories(std::filesystem::path(at(rel)).parent_path());
            std::ofstream(at(rel), std::ios::binary | std::ios::trunc) << content;
        }

        void link(const std::string& target, const std::string& rel) const
        {
            std::filesystem::create_directories(std::filesystem::path(at(rel)).parent_path());
            std::filesystem::create_symlink(target, at(rel));
        }

        void fifo(const std::string& rel) const
        {
            std::filesystem::create_directories(std::filesystem::path(at(rel)).parent_path());
            ASSERT_EQ(::mkfifo(at(rel).c_str(), 0600), 0);
        }

        void overTheCap(const std::string& rel) const
        {
            write(rel, "");
            std::filesystem::resize_file(at(rel), MAX_ROOTFS_FILE_SIZE + 1);
        }

    private:
        std::string m_path;
};

constexpr auto kPasswd = "root:x:0:0:root:/root:/bin/sh\napp:x:1000:1000::/home/app:/bin/sh\n";
constexpr auto kHostPasswd = "hostonly:x:7:7::/:/bin/sh\n";
constexpr auto kOsRelease = "ID=debian\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\n";

bool HasUser(const std::vector<wazuh::container_baseline::UserBaselineRow>& rows, const std::string& name)
{
    return std::any_of(rows.begin(), rows.end(), [&](const auto& row) { return row.name == name; });
}

} // namespace

TEST(RootfsScanners, UsersAndGroupsAreReadFromRegularFiles)
{
    TempDir root;
    root.write("etc/passwd", kPasswd);
    root.write("etc/group", "root:x:0:\napp:x:1000:root\n");

    const auto users = ScanRootfsUsers(root.path());
    ASSERT_EQ(users.size(), 2u);
    EXPECT_EQ(users[1].name, "app");
    EXPECT_EQ(users[1].uid, 1000);

    const auto groups = ScanRootfsGroups(root.path());
    ASSERT_EQ(groups.size(), 2u);
    EXPECT_EQ(groups[1].members, (std::vector<std::string>{"root"}));
}

TEST(RootfsScanners, AnAbsoluteSymlinkIsResolvedInsideTheRootAndNeverAgainstTheHost)
{
    TempDir root;
    TempDir host;
    host.write("passwd", kHostPasswd);

    // Names a file that exists only on the host: the container has none, so there is nothing to read.
    root.link(host.at("passwd"), "etc/passwd");
    EXPECT_TRUE(ScanRootfsUsers(root.path()).empty());

    // Names a file of the container's own: read, as the container's processes would.
    root.write("data/passwd", kPasswd);
    std::filesystem::remove(root.at("etc/passwd"));
    root.link("/data/passwd", "etc/passwd");
    const auto users = ScanRootfsUsers(root.path());
    EXPECT_TRUE(HasUser(users, "app"));
    EXPECT_FALSE(HasUser(users, "hostonly"));
}

TEST(RootfsScanners, ADotDotSymlinkDoesNotLeaveTheRoot)
{
    TempDir root;
    TempDir host;
    host.write("passwd", kHostPasswd);

    root.link("../../../../../../../../" + host.at("passwd").substr(1), "etc/passwd");

    EXPECT_TRUE(ScanRootfsUsers(root.path()).empty());
}

TEST(RootfsScanners, ASpecialOrOversizeAccountFileIsSkipped)
{
    TempDir root;
    root.fifo("etc/passwd");
    root.overTheCap("etc/group");

    EXPECT_TRUE(ScanRootfsUsers(root.path()).empty()) << "a FIFO is not read, and does not block the scan";
    EXPECT_TRUE(ScanRootfsGroups(root.path()).empty());
}

TEST(RootfsScanners, AMissingRootYieldsNothing)
{
    EXPECT_TRUE(ScanRootfsUsers("/nonexistent-rootfs").empty());
    EXPECT_TRUE(ScanRootfsOs("/nonexistent-rootfs").empty());
    EXPECT_TRUE(ScanRootfsServices("/nonexistent-rootfs").empty());
}

TEST(RootfsScanners, OsReleaseIsReadWithItsFallbackAndInsideTheRoot)
{
    TempDir root;
    root.write("usr/lib/os-release", kOsRelease);
    root.link("../usr/lib/os-release", "etc/os-release");

    auto rows = ScanRootfsOs(root.path());
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].platform, "debian");
    EXPECT_EQ(rows[0].name, "Debian GNU/Linux");

    TempDir absolute;
    absolute.write("usr/lib/os-release", kOsRelease);
    absolute.link("/usr/lib/os-release", "etc/os-release");
    EXPECT_EQ(ScanRootfsOs(absolute.path()).size(), 1u);

    TempDir host;
    host.write("os-release", "ID=hostos\n");
    TempDir leaking;
    leaking.link(host.at("os-release"), "etc/os-release");
    EXPECT_TRUE(ScanRootfsOs(leaking.path()).empty()) << "a path that exists only on the host is not read";
}

TEST(RootfsScanners, AFifoAtEtcOsReleaseIsSkippedForTheFallbackFile)
{
    TempDir root;
    root.fifo("etc/os-release");
    root.write("usr/lib/os-release", kOsRelease);

    const auto rows = ScanRootfsOs(root.path());
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].platform, "debian");

    TempDir only;
    only.fifo("etc/os-release");
    EXPECT_TRUE(ScanRootfsOs(only.path()).empty());

    TempDir big;
    big.overTheCap("etc/os-release");
    EXPECT_TRUE(ScanRootfsOs(big.path()).empty());
}

TEST(RootfsScanners, ServicesAreReadFromUnitsAndEnabledByTheirWantsLinks)
{
    TempDir root;
    root.write("usr/lib/systemd/system/nginx.service", "[Unit]\nDescription=Web\n[Service]\nExecStart=/usr/sbin/nginx -g x\n");
    root.write("usr/lib/systemd/system/cron.service", "[Unit]\nDescription=Cron\n");
    root.link("/usr/lib/systemd/system/nginx.service", "etc/systemd/system/multi-user.target.wants/nginx.service");
    root.link("usr/lib", "lib"); // the merged-usr layout

    const auto rows = ScanRootfsServices(root.path());
    ASSERT_EQ(rows.size(), 2u);

    const auto nginx = std::find_if(rows.begin(), rows.end(), [](const auto& row) { return row.name == "nginx"; });
    ASSERT_NE(nginx, rows.end());
    EXPECT_EQ(nginx->description, "Web");
    EXPECT_EQ(nginx->executable, "/usr/sbin/nginx");
    EXPECT_EQ(nginx->enabled, "enabled");
    EXPECT_EQ(nginx->file_path, "/usr/lib/systemd/system/nginx.service");

    const auto cron = std::find_if(rows.begin(), rows.end(), [](const auto& row) { return row.name == "cron"; });
    ASSERT_NE(cron, rows.end());
    EXPECT_EQ(cron->enabled, "disabled");
}

TEST(RootfsScanners, AServiceUnitThatLeavesTheRootIsNotRead)
{
    TempDir root;
    TempDir host;
    host.write("evil.service", "[Unit]\nDescription=Host file\n");

    root.link(host.at("evil.service"), "etc/systemd/system/evil.service");
    root.link("/nowhere", "etc/systemd/system/dangling.service");
    root.overTheCap("etc/systemd/system/big.service");
    root.write("etc/systemd/system/ok.service", "[Unit]\nDescription=Fine\n");

    const auto rows = ScanRootfsServices(root.path());

    ASSERT_EQ(rows.size(), 1u) << "only the regular file inside the container is a unit";
    EXPECT_EQ(rows[0].name, "ok");
}

TEST(RootfsScanners, AMaskedOrSpecialUnitIsARowWithNothingRead)
{
    TempDir root;
    // The container's own /dev/null, which a masked unit points at, here a non-regular stand-in.
    ASSERT_NO_FATAL_FAILURE(root.fifo("dev/null"));
    root.link("/dev/null", "etc/systemd/system/masked.service");
    ASSERT_NO_FATAL_FAILURE(root.fifo("etc/systemd/system/pipe.service"));
    root.write("etc/systemd/system/ok.service", "[Unit]\nDescription=Fine\n");

    const auto rows = ScanRootfsServices(root.path());

    ASSERT_EQ(rows.size(), 3u);

    const auto byName = [&rows](const std::string& name) {
        return std::find_if(rows.begin(), rows.end(), [&](const auto& row) { return row.name == name; });
    };

    for (const char* name : {"masked", "pipe"}) {
        const auto row = byName(name);
        ASSERT_NE(row, rows.end()) << name;
        EXPECT_TRUE(row->description.empty()) << name;
        EXPECT_TRUE(row->executable.empty()) << name;
        EXPECT_EQ(row->enabled, "disabled") << name;
        EXPECT_EQ(row->file_path, std::string("/etc/systemd/system/") + name + ".service");
    }
    EXPECT_EQ(byName("ok")->description, "Fine");
}

TEST(RootfsScanners, ASkippedAccountOrOsReleaseFileIsLoggedAtDebugLevel)
{
    std::vector<std::pair<ScanLogLevel, std::string>> logs;
    SetScanLogSink([&logs](ScanLogLevel level, const std::string& message) { logs.emplace_back(level, message); });

    TempDir root;
    ASSERT_NO_FATAL_FAILURE(root.fifo("etc/passwd"));
    ASSERT_NO_FATAL_FAILURE(root.overTheCap("etc/os-release"));
    TempDir absent;

    EXPECT_TRUE(ScanRootfsUsers(root.path()).empty());
    EXPECT_TRUE(ScanRootfsOs(root.path()).empty());
    EXPECT_TRUE(ScanRootfsUsers(absent.path()).empty());
    SetScanLogSink({});

    ASSERT_EQ(logs.size(), 2u) << "an absent file says nothing";
    for (const auto& log : logs) {
        EXPECT_EQ(log.first, ScanLogLevel::Debug);
    }
    EXPECT_NE(logs[0].second.find("/etc/passwd"), std::string::npos);
    EXPECT_NE(logs[1].second.find("/etc/os-release"), std::string::npos);
}

TEST(RootfsScanners, ADirectoryLinkLeadsToTheContainersDirectoryNotTheHosts)
{
    TempDir root;
    TempDir host;
    host.write("hostunits/evil.service", "[Unit]\nDescription=Host file\n");

    root.link(host.at("hostunits"), "etc/systemd/system");

    EXPECT_TRUE(ScanRootfsServices(root.path()).empty());
}
