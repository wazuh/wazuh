#include "container_baseline_scanner.hpp"
#include "process_scanner.hpp"

#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

using wazuh::container_baseline::NormalizeScanClasses;
using wazuh::container_baseline::ScanContainerProcesses;
using wazuh::container_baseline::SCAN_ALL;
using wazuh::container_baseline::SCAN_PROCESSES;
using wazuh::container_baseline::SCAN_SETTLED_ONLY;
using wazuh::container_baseline::SetSettledProcessAge;

namespace
{
// A child that waits to be killed.
class Child
{
    public:
        Child()
            : m_pid {::fork()}
        {
            if (m_pid == 0)
            {
                ::pause();
                ::_exit(0);
            }
        }

        ~Child()
        {
            if (m_pid > 0)
            {
                ::kill(m_pid, SIGKILL);
                ::waitpid(m_pid, nullptr, 0);
            }
        }

        pid_t pid() const
        {
            return m_pid;
        }

    private:
        pid_t m_pid;
};

/// The row of a shell started as `name`, with `extra` as its last arguments.
wazuh::container_baseline::ProcessBaselineRow RowOfShell(const char* name, std::vector<const char*> extra = {})
{
    std::vector<const char*> argv {name, "-c", "echo; read x"};
    argv.insert(argv.end(), extra.begin(), extra.end());
    argv.push_back(nullptr);

    int input[2];
    int output[2];
    if (::pipe2(input, O_CLOEXEC) != 0 || ::pipe2(output, O_CLOEXEC) != 0) return {};
    const pid_t pid = ::fork();
    if (pid == 0)
    {
        ::dup2(input[0], STDIN_FILENO);
        ::dup2(output[1], STDOUT_FILENO);
        ::execv("/bin/sh", const_cast<char* const*>(argv.data()));
        ::_exit(127);
    }
    ::close(input[0]);
    ::close(output[1]);

    // The shell writes a line once it runs, then waits for input until killed.
    char line = 0;
    const bool started = pid > 0 && ::read(output[0], &line, 1) == 1;
    std::vector<wazuh::container_baseline::ProcessBaselineRow> rows;
    if (started) rows = ScanContainerProcesses("c", {pid});
    if (pid > 0)
    {
        ::kill(pid, SIGKILL);
        ::waitpid(pid, nullptr, 0);
    }
    ::close(input[1]);
    ::close(output[0]);

    EXPECT_TRUE(started);
    EXPECT_EQ(rows.size(), 1u);
    return rows.empty() ? wazuh::container_baseline::ProcessBaselineRow {} : rows.front();
}

class SettledProcessAgeTest : public ::testing::Test
{
    protected:
        void TearDown() override
        {
            SetSettledProcessAge(std::chrono::seconds {0});
        }
};
} // namespace

TEST_F(SettledProcessAgeTest, ASettledOnlyScanLeavesOutProcessesYoungerThanTheAge)
{
    const Child older;
    ASSERT_GT(older.pid(), 0);
    std::this_thread::sleep_for(std::chrono::milliseconds {1200});
    const Child younger;
    ASSERT_GT(younger.pid(), 0);

    SetSettledProcessAge(std::chrono::seconds {1});

    const auto settled = ScanContainerProcesses("c", {older.pid(), younger.pid()}, true);
    ASSERT_EQ(settled.size(), 1u);
    EXPECT_EQ(settled[0].pid, std::to_string(older.pid()));

    EXPECT_EQ(ScanContainerProcesses("c", {older.pid(), younger.pid()}).size(), 2u) << "only a settled-only scan";
}

TEST_F(SettledProcessAgeTest, NoAgeLeavesOutNone)
{
    const Child child;
    ASSERT_GT(child.pid(), 0);

    EXPECT_EQ(ScanContainerProcesses("c", {child.pid()}, true).size(), 1u);
}

TEST(ScanClassesTest, NormalizingKeepsSettledOnly)
{
    EXPECT_EQ(NormalizeScanClasses(SCAN_PROCESSES | SCAN_SETTLED_ONLY), SCAN_PROCESSES | SCAN_SETTLED_ONLY);
    EXPECT_EQ(NormalizeScanClasses(SCAN_SETTLED_ONLY), SCAN_ALL | SCAN_SETTLED_ONLY);
    EXPECT_EQ(NormalizeScanClasses(SCAN_PROCESSES | (1u << 20)), SCAN_ALL) << "an unknown bit still reads everything";
}

TEST(ScanContainerProcessesTest, ReportsTheCommandLineAsTheHostDoes)
{
    const wazuh::container_baseline::ProcessBaselineRow row = RowOfShell("/opt/a-name-over-15-characters", {"a b", "", "c"});
    EXPECT_EQ(row.name, "a-name-over-15-characters");
    EXPECT_EQ(row.command_line, "/opt/a-name-over-15-characters -c echo; read x a b c");
    EXPECT_EQ(row.args, R"(["-c","echo; read x","a b","c"])");
    EXPECT_EQ(row.args_count, 4);
    EXPECT_EQ(row.state.size(), 1u);
}

TEST(ScanContainerProcessesTest, UsesCommWithoutAnExecutableName)
{
    const wazuh::container_baseline::ProcessBaselineRow row = RowOfShell("");
    EXPECT_FALSE(row.name.empty());
    EXPECT_EQ(row.command_line, "-c echo; read x");
    EXPECT_EQ(row.args, R"(["-c","echo; read x"])");
    EXPECT_EQ(row.args_count, 2);
}

TEST(ScanContainerProcessesTest, AZombieHasNoCommandLine)
{
    const pid_t pid = ::fork();
    if (pid == 0) ::_exit(0);
    ASSERT_GT(pid, 0);
    siginfo_t info {};
    ASSERT_EQ(::waitid(P_PID, static_cast<id_t>(pid), &info, WEXITED | WNOWAIT), 0);

    const std::vector<wazuh::container_baseline::ProcessBaselineRow> rows = ScanContainerProcesses("c", {pid});
    ::waitpid(pid, nullptr, 0);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].state, "Z");
    EXPECT_FALSE(rows[0].name.empty());
    EXPECT_EQ(rows[0].command_line, "");
}
