#include "container_baseline_scanner.hpp"
#include "process_scanner.hpp"

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <thread>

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
