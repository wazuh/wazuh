#include "container_file.hpp"

#include "os_scanner.hpp"
#include "service_scanner.hpp"
#include "user_scanner.hpp"

#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>

#include <gtest/gtest.h>

using namespace wazuh::container_baseline;

class ContainerFileTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            char tmpl[] = "/tmp/cbaseline_file_test_XXXXXX";
            ASSERT_NE(nullptr, ::mkdtemp(tmpl));
            m_base = tmpl;
            m_root = m_base + "/root";
            std::filesystem::create_directories(m_root + "/etc");
        }

        void TearDown() override
        {
            std::filesystem::remove_all(m_base);
        }

        void write(const std::string& path, const std::string& content) const
        {
            const std::filesystem::path full {m_root + path};
            std::filesystem::create_directories(full.parent_path());
            std::ofstream {full, std::ios::binary} << content;
        }

        void link(const std::string& target, const std::string& path) const
        {
            const std::filesystem::path full {m_root + path};
            std::filesystem::create_directories(full.parent_path());
            std::filesystem::create_symlink(target, full);
        }

        FileState read(const std::string& path, std::uint64_t maxBytes = 1024)
        {
            return ReadContainerFile(m_root, path, maxBytes, m_content);
        }

        std::string m_base;
        std::string m_root;
        std::string m_content;
};

TEST_F(ContainerFileTest, ReadsARegularFileUpToTheLimit)
{
    write("/etc/f", "12345678");
    EXPECT_EQ(read("/etc/f", 8), FileState::Ok);
    EXPECT_EQ(m_content, "12345678");

    EXPECT_EQ(read("/etc/f", 7), FileState::Refused);
    EXPECT_TRUE(m_content.empty());

    EXPECT_EQ(read("/etc/none"), FileState::Absent);
    EXPECT_EQ(read("/etc/f/none"), FileState::Absent);
}

TEST_F(ContainerFileTest, RefusesWhatIsNotARegularFile)
{
    ASSERT_EQ(0, ::mkfifo((m_root + "/etc/pipe").c_str(), 0600));
    link("loop", "/etc/loop");

    EXPECT_EQ(read("/etc/pipe"), FileState::Refused);
    EXPECT_EQ(read("/etc/loop"), FileState::Refused);
    EXPECT_EQ(read("/etc"), FileState::Refused);
    EXPECT_EQ(ReadContainerFile("/", "/dev/zero", 1024, m_content), FileState::Refused);
}

TEST_F(ContainerFileTest, AProcfsFileReadsAsEmpty)
{
    EXPECT_EQ(ReadContainerFile("/", "/proc/version", 1024, m_content), FileState::Ok);
    EXPECT_TRUE(m_content.empty());
}

TEST_F(ContainerFileTest, LinksStayInsideTheRoot)
{
    write("/usr/lib/inside", "container");
    std::ofstream {m_base + "/outside"} << "host";
    link("/usr/lib/inside", "/etc/absolute");
    link("../../outside", "/etc/escape");

    if (read("/etc/absolute") == FileState::Absent)
    {
        GTEST_SKIP() << "openat2 is not available";
    }
    EXPECT_EQ(m_content, "container");
    EXPECT_EQ(read("/etc/escape"), FileState::Absent);
}

TEST_F(ContainerFileTest, FailingToReadIsNotAbsence)
{
    write("/etc/passwd", "root:x:0:0::/:/bin/sh\n");
    ASSERT_EQ(read("/etc/passwd"), FileState::Ok);

    struct rlimit saved {};
    ASSERT_EQ(0, ::getrlimit(RLIMIT_NOFILE, &saved));
    const struct rlimit none {0, saved.rlim_max};
    ASSERT_EQ(0, ::setrlimit(RLIMIT_NOFILE, &none));

    const FileState state = read("/etc/passwd");
    ReadProblems problems;
    auto users = ScanContainerUsers(m_root, problems);
    ReadProblems shadowProblems;
    ReadPasswordFields(m_root, users, shadowProblems);

    ASSERT_EQ(0, ::setrlimit(RLIMIT_NOFILE, &saved));
    EXPECT_EQ(state, FileState::Error);
    EXPECT_TRUE(problems.failed);
    EXPECT_TRUE(shadowProblems.failed);
    EXPECT_TRUE(users.empty());
}

TEST_F(ContainerFileTest, PasswordFieldsAreJoinedByNameAndTheLastEntryCounts)
{
    write("/etc/passwd", "root:x:0:0::/:/bin/sh\nweb:x:5:5::/:/bin/sh\nnoentry:x:6:6::/:/bin/sh\n");
    write("/etc/shadow", "web:!:20000:0:99999:7:::\nother:$6$a$b:20000::::::\nroot::20000:0:99999:7:::\nweb:$y$j9T$a$b:20000:0:99999:7:::\n");

    ReadProblems problems;
    auto users = ScanContainerUsers(m_root, problems);
    ASSERT_EQ(users.size(), 3u);
    EXPECT_EQ(users[1].password.status, "") << "FIM reads only the names";

    ReadPasswordFields(m_root, users, problems);
    EXPECT_EQ(users[0].password.status, "empty");
    EXPECT_EQ(users[1].password.status, "active");
    EXPECT_EQ(users[1].password.hash_algorithm, "y");
    EXPECT_EQ(users[2].password.status, "");
    EXPECT_FALSE(problems.failed);
    EXPECT_FALSE(problems.refused);
}

TEST_F(ContainerFileTest, AnUnreadableShadowFileLeavesOutTheAccounts)
{
    write("/etc/passwd", "root:x:0:0::/:/bin/sh\n");
    write("/etc/group", "root:x:0:\n");
    write("/etc/shadow", "root:*:20000:0:99999:7:::\n");
    std::vector<UserBaselineRow> users;
    std::vector<GroupBaselineRow> groups;

    ReadProblems problems;
    ScanContainerAccounts(m_root, users, groups, problems);
    EXPECT_FALSE(problems.failed);
    ASSERT_EQ(users.size(), 1u);
    EXPECT_EQ(users[0].password.status, "locked");
    EXPECT_EQ(users[0].groups, std::vector<std::string> {"root"});
    EXPECT_EQ(groups.size(), 1u);

    if (::geteuid() == 0)
    {
        GTEST_SKIP() << "root reads it whatever its mode";
    }
    ASSERT_EQ(0, ::chmod((m_root + "/etc/shadow").c_str(), 0));
    ScanContainerAccounts(m_root, users, groups, problems);
    EXPECT_TRUE(problems.failed);
    EXPECT_TRUE(users.empty());
    EXPECT_TRUE(groups.empty());
}

TEST_F(ContainerFileTest, UsersAreKeptWhenThereIsNoUsableShadowFile)
{
    write("/etc/passwd", "root:x:0:0::/:/bin/sh\n");
    ReadProblems problems;
    auto users = ScanContainerUsers(m_root, problems);

    ReadPasswordFields(m_root, users, problems);
    EXPECT_FALSE(problems.failed || problems.refused) << "a missing file is normal";

    ASSERT_EQ(0, ::mkfifo((m_root + "/etc/shadow").c_str(), 0600));
    ReadPasswordFields(m_root, users, problems);
    EXPECT_TRUE(problems.refused);
    EXPECT_FALSE(problems.failed);
    ASSERT_EQ(users.size(), 1u);
    EXPECT_EQ(users[0].password.status, "");
}

TEST_F(ContainerFileTest, CopiesWithinTheLimit)
{
    write("/etc/f", "12345678");
    std::uint64_t copied = 0;

    EXPECT_EQ(CopyContainerFile(m_root, "/etc/f", 8, m_base + "/copy", copied), FileState::Ok);
    EXPECT_EQ(copied, 8u);
    EXPECT_EQ(std::filesystem::file_size(m_base + "/copy"), 8u);

    EXPECT_EQ(CopyContainerFile(m_root, "/etc/f", 7, m_base + "/copy2", copied), FileState::Refused);
    EXPECT_EQ(CopyContainerFile(m_root, "/etc/f", 8, m_base + "/none/copy", copied), FileState::Error);
}

TEST_F(ContainerFileTest, ListsADirectoryInOrderUpToTheLimit)
{
    write("/dir/b", "");
    write("/dir/a", "");
    std::vector<std::string> names;
    EXPECT_EQ(ListContainerDirectory(m_root, "/dir", names), FileState::Ok);
    EXPECT_EQ(names, (std::vector<std::string> {"a", "b"}));
    EXPECT_EQ(ListContainerDirectory(m_root, "/dir/a", names), FileState::Refused);

    for (std::size_t i = 0; i < MAX_DIRECTORY_ENTRIES; ++i)
    {
        write("/dir/" + std::to_string(i), "");
    }
    EXPECT_EQ(ListContainerDirectory(m_root, "/dir", names), FileState::Refused);
    EXPECT_TRUE(names.empty());
}

TEST_F(ContainerFileTest, AnEtcOsReleaseThatIsNotAFileStopsTheScan)
{
    ReadProblems problems;
    write("/usr/lib/os-release", "ID=lib\n");
    const auto fallback = ScanContainerOs(m_root, problems);
    ASSERT_EQ(fallback.size(), 1u);
    EXPECT_EQ(fallback[0].platform, "lib");

    write("/etc/os-release", "");
    EXPECT_EQ(ScanContainerOs(m_root, problems).size(), 1u);

    std::filesystem::remove(m_root + "/etc/os-release");
    ASSERT_EQ(0, ::mkfifo((m_root + "/etc/os-release").c_str(), 0600));
    EXPECT_TRUE(ScanContainerOs(m_root, problems).empty());
    EXPECT_FALSE(problems.failed);
    EXPECT_TRUE(problems.refused);
}

TEST_F(ContainerFileTest, AMaskedUnitIsReportedWithoutDetails)
{
    write("/usr/lib/systemd/system/a.service", "[Unit]\nDescription=A\n[Service]\nExecStart=/bin/a\n");
    write("/usr/lib/systemd/system/b.service", "[Unit]\nDescription=B\n");
    link("/dev/null", "/etc/systemd/system/b.service");
    link("/usr/lib/systemd/system/a.service", "/etc/systemd/system/multi-user.target.wants/a.service");

    // The container's own /dev/null, which a test cannot create without privileges.
    std::filesystem::create_directories(m_root + "/dev");
    ASSERT_EQ(0, ::mkfifo((m_root + "/dev/null").c_str(), 0600));

    ReadProblems problems;
    const auto units = ScanContainerServices(m_root, problems);
    EXPECT_FALSE(problems.failed);
    EXPECT_FALSE(problems.refused);
    ASSERT_EQ(units.size(), 2u);
    EXPECT_EQ(units[0].name, "b");
    EXPECT_TRUE(units[0].description.empty());
    EXPECT_EQ(units[1].description, "A");
    EXPECT_EQ(units[1].executable, "/bin/a");
    EXPECT_EQ(units[1].enabled, "enabled");
}
