#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>
#include "ebpf_mock_utils.hpp"

extern time_t (*w_time)(time_t*);
static int abi_major = RT_ABI_MAJOR;
// Executable interposition exercises the refusal without expanding the three-call seam.
extern "C" int rt_abi_major(void)
{
    return abi_major;
}

static int opens;
static int closes;
static int polls;
static int fail_action;
static time_t fake_time;
static std::atomic<bool> shutdown_requested;
static std::atomic<bool> polling_active;
static std::vector<std::vector<std::string>> dir_filter_calls;
static std::vector<std::string> open_dir_filter;
static int dir_filter_result;

static std::vector<std::string> collect_dirs(const char* const* paths)
{
    std::vector<std::string> dirs;

    for (size_t i = 0; paths && paths[i]; i++)
    {
        dirs.emplace_back(paths[i]);
    }

    return dirs;
}

class EbpfWhodataTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            opens = closes = polls = 0;
            fail_action = -1;
            fake_time = 0;
            abi_major = RT_ABI_MAJOR;
            shutdown_requested = false;
            polling_active = false;
            dir_filter_calls.clear();
            open_dir_filter.clear();
            dir_filter_result = 0;
            MockFimebpf::mock_loggingFunction = mock_loggingFunction;
            MockFimebpf::mock_abspath = mock_abspath;
            MockFimebpf::mock_fim_conf = mock_fim_conf_success;
            MockFimebpf::SetMockFunctions();
            fimebpf::instance().m_queue_size = 32;
            fimebpf::instance().m_fim_shutdown_process_on = []()
            {
                return shutdown_requested.load();
            };
            w_time = [](time_t*)
            {
                return fake_time;
            };
            rt_engine_api.open = [](const rt_filter * filter) -> rt_handle_t
            {
                ++opens;
                EXPECT_EQ(filter->type_mask, RT_FILE_ALL_BITS);
                EXPECT_STREQ(filter->bpf_obj_path, "/tmp/p4-whodata/lib/rt_file.bpf.o");
                EXPECT_STREQ(filter->libbpf_path, "/tmp/p4-whodata/lib/libbpf.so");
                EXPECT_EQ(filter->cgroup_mode, RT_CGROUP_MODE_ALL);
                EXPECT_EQ(filter->skip_mask, 0u);
                EXPECT_EQ(filter->name_filter, nullptr);
                EXPECT_EQ(filter->parent_dir_filter, nullptr);
                open_dir_filter = collect_dirs(filter->dir_filter);
                EXPECT_NE(filter->log, nullptr);
                return reinterpret_cast<rt_handle_t>(1);
            };
            /* Always stubbed, never left as the real symbol: the directory set
             * outlives one test, so a later healthcheck would otherwise push it
             * through the real engine with this fixture's fake handle. */
            rt_engine_api.set_dir_filter = [](rt_handle_t handle, const char* const* paths)
            {
                EXPECT_EQ(handle, reinterpret_cast<rt_handle_t>(1));
                dir_filter_calls.push_back(collect_dirs(paths));
                return dir_filter_result;
            };
            rt_engine_api.close = [](rt_handle_t handle)
            {
                EXPECT_EQ(handle, reinterpret_cast<rt_handle_t>(1));
                EXPECT_FALSE(polling_active.load());
                ++closes;
            };
            rt_engine_api.poll = [](rt_handle_t handle, rt_sink_fn sink, void* ctx, int timeout) -> int
            {
                EXPECT_EQ(handle, reinterpret_cast<rt_handle_t>(1));

                if (timeout == 0)
                {
                    auto* expected = static_cast<healthcheck_context*>(ctx);
                    EXPECT_EQ(expected->event_type, 0u);
                    return 0;
                }

                polling_active = true;
                const int action = polls++;

                if (action == fail_action)
                {
                    polling_active = false;
                    return -1;
                }

                if (ctx)
                {
                    auto* expected = static_cast<healthcheck_context*>(ctx);
                    const unsigned int types[] = {RT_EV_FILE_OPEN, RT_EV_FILE_OPEN, RT_EV_FILE_ATTR, RT_EV_FILE_UNLINK};
                    EXPECT_EQ(expected->event_type, types[action]);
                    rt_file_event event {};
                    strcpy(event.filename, expected->path);
                    event.event_type = expected->event_type;
                    sink(&event, ctx);
                }
                else
                {
                    shutdown_requested = true;
                }

                polling_active = false;
                return 1;
            };
            fimebpf::instance().m_abspath = [](const char* path, char* buffer, size_t size) -> char*
            {
                snprintf(buffer, size, "%s", strcmp(path, "tmp/ebpf_hc") == 0 ? "/tmp/p4-ebpf-hc" :
                         (strcmp(path, "lib/rt_file.bpf.o") == 0 ? "/tmp/p4-whodata/lib/rt_file.bpf.o" :
                          "/tmp/p4-whodata/lib/libbpf.so"));
                return buffer;
            };
        }
        void TearDown() override
        {
            std::remove("/tmp/p4-ebpf-hc");
            w_time = time;
            rt_engine_api = {};
            std::unique_ptr<dynamic_file_event> event;

            while (kernelEventQueue.pop(event, 0)) {}
        }
};

TEST_F(EbpfWhodataTest, OpensOnceAndHandsOffToPollingBeforeClose)
{
    ASSERT_EQ(ebpf_whodata_healthcheck(), 0);
    EXPECT_EQ(opens, 1);
    EXPECT_EQ(closes, 0);
    EXPECT_EQ(polls, 4);
    EXPECT_EQ(ebpf_whodata(), 0);
    EXPECT_EQ(opens, 1);
    EXPECT_EQ(closes, 1);
    EXPECT_EQ(polls, 5);
    EXPECT_EQ(ebpf_whodata(), 1);
}

TEST_F(EbpfWhodataTest, ReleasesAgedEventWhilePollsStayBusy)
{
    ASSERT_EQ(ebpf_whodata_healthcheck(), 0);
    static std::mutex delivered_mutex;
    static std::condition_variable delivered_cv;
    static bool delivered;
    delivered = false;
    fimebpf::instance().m_get_user = mock_get_user;
    fimebpf::instance().m_get_group = mock_get_group;
    fimebpf::instance().m_fim_whodata_event = [](whodata_evt* event)
    {
        std::lock_guard<std::mutex> lock(delivered_mutex);
        EXPECT_STREQ(event->path, "/aged");
        delivered = true;
        delivered_cv.notify_one();
    };
    rt_engine_api.poll = [](rt_handle_t, rt_sink_fn sink, void* ctx, int)
    {
        if (polls++ == 4)
        {
            rt_file_event event {};
            strcpy(event.filename, "/aged");
            event.event_type = RT_EV_FILE_UNLINK;
            event.op_id = 41;
            sink(&event, ctx);
            std::this_thread::sleep_for(std::chrono::milliseconds(550));
        }
        else
        {
            std::unique_lock<std::mutex> lock(delivered_mutex);
            EXPECT_TRUE(delivered_cv.wait_for(lock, std::chrono::seconds(2), [] { return delivered; }));
            shutdown_requested = true;
        }
        return 1;
    };

    EXPECT_EQ(ebpf_whodata(), 0);
    EXPECT_EQ(polls, 6);
}

TEST_F(EbpfWhodataTest, RefusesAbiMajorMismatchBeforeOpening)
{
    abi_major++;
    EXPECT_EQ(ebpf_whodata_healthcheck(), 1);
    EXPECT_EQ(opens, 0);
    EXPECT_EQ(polls, 0);
    EXPECT_EQ(closes, 0);
}

TEST_F(EbpfWhodataTest, OpenFailure)
{
    rt_engine_api.open = [](const rt_filter*) -> rt_handle_t { return nullptr; };
    EXPECT_EQ(ebpf_whodata_healthcheck(), 1);
    EXPECT_EQ(closes, 0);
}

TEST_F(EbpfWhodataTest, CleansUpEveryFailedAction)
{
    for (int action = 0; action < 4; ++action)
    {
        polls = 0;
        fail_action = action;
        EXPECT_EQ(ebpf_whodata_healthcheck(), 1);
        EXPECT_EQ(access("/tmp/p4-ebpf-hc", F_OK), -1);
        EXPECT_EQ(closes, action + 1);
        EXPECT_EQ(ebpf_whodata(), 1);
    }
}

TEST_F(EbpfWhodataTest, TimeoutCleansUp)
{
    rt_engine_api.poll = [](rt_handle_t, rt_sink_fn, void*, int)
    {
        fake_time += 5;
        return 0;
    };
    EXPECT_EQ(ebpf_whodata_healthcheck(), 1);
    EXPECT_EQ(closes, 1);
    EXPECT_EQ(access("/tmp/p4-ebpf-hc", F_OK), -1);
}

TEST_F(EbpfWhodataTest, PollErrorJoinsBeforeClose)
{
    ASSERT_EQ(ebpf_whodata_healthcheck(), 0);
    fail_action = 4;
    EXPECT_EQ(ebpf_whodata(), 0);
    EXPECT_EQ(closes, 1);
}

TEST_F(EbpfWhodataTest, RealEventMidHealthcheckReachesQueue)
{
    static auto poll = rt_engine_api.poll;
    poll = rt_engine_api.poll;
    rt_engine_api.poll = [](rt_handle_t handle, rt_sink_fn sink, void* ctx, int timeout)
    {
        if (timeout > 0 && polls == 1)
        {
            rt_file_event event {};
            strcpy(event.filename, "/monitored/during-healthcheck");
            event.euid = 1234;
            sink(&event, ctx);
            memset(&event, 0, sizeof(event));
        }

        return poll(handle, sink, ctx, timeout);
    };
    ASSERT_EQ(ebpf_whodata_healthcheck(), 0);
    std::unique_ptr<dynamic_file_event> event;
    ASSERT_TRUE(kernelEventQueue.pop(event, 0));
    EXPECT_EQ(event->filename, "/monitored/during-healthcheck");
    EXPECT_EQ(event->euid, 1234u);
    shutdown_requested = true;
    EXPECT_EQ(ebpf_whodata(), 0);
}

TEST_F(EbpfWhodataTest, EngineDiagnosticsReachFimAtMappedLevels)
{
    static auto open = rt_engine_api.open;
    open = rt_engine_api.open;
    static std::vector<modules_log_level_t> levels;
    levels.clear();
    fimebpf::instance().m_loggingFunction = [](modules_log_level_t level, const char* message)
    {
        if (strcmp(message, "engine diagnostic") == 0)
        {
            levels.push_back(level);
        }
    };
    rt_engine_api.open = [](const rt_filter * filter) -> rt_handle_t
    {
        for (int level = RT_LOG_ERROR; level <= RT_LOG_DEBUG; ++level)
        {
            filter->log(level, "engine diagnostic", filter->log_user);
        }

        return open(filter);
    };
    ASSERT_EQ(ebpf_whodata_healthcheck(), 0);
    EXPECT_EQ(levels, (std::vector<modules_log_level_t> {LOG_ERROR, LOG_WARNING, LOG_INFO, LOG_DEBUG_VERBOSE}));
    shutdown_requested = true;
    EXPECT_EQ(ebpf_whodata(), 0);
}

TEST_F(EbpfWhodataTest, QueuedProbeRecordCannotSatisfyNextAction)
{
    rt_engine_api.poll = [](rt_handle_t, rt_sink_fn sink, void* ctx, int timeout)
    {
        if (timeout == 0)
        {
            rt_file_event stale {};
            strcpy(stale.filename, "/tmp/p4-ebpf-hc");
            stale.event_type = RT_EV_FILE_OPEN;
            sink(&stale, ctx);
        }
        else
        {
            fake_time += 5;
        }
        return 0;
    };
    EXPECT_EQ(ebpf_whodata_healthcheck(), 1);
    EXPECT_EQ(closes, 1);
    EXPECT_EQ(access("/tmp/p4-ebpf-hc", F_OK), -1);
}

TEST_F(EbpfWhodataTest, OpensWithTheProbePathAsTheOnlyMonitoredDirectory)
{
    ASSERT_EQ(ebpf_whodata_healthcheck(), 0);
    EXPECT_EQ(open_dir_filter, (std::vector<std::string> {"/tmp/p4-ebpf-hc"}));
    shutdown_requested = true;
    EXPECT_EQ(ebpf_whodata(), 0);
}

TEST_F(EbpfWhodataTest, PushesMonitoredDirectoriesToTheLiveEngine)
{
    ASSERT_EQ(ebpf_whodata_healthcheck(), 0);
    dir_filter_calls.clear();

    char a[] = "/etc";
    char b[] = "";
    char c[] = "/usr/bin";
    char* paths[] = {a, b, c, nullptr};
    fimebpf_set_monitored_dirs(paths);

    // The empty path a broken symbolic link leaves behind would match every path as a prefix.
    ASSERT_EQ(dir_filter_calls.size(), 1u);
    EXPECT_EQ(dir_filter_calls[0], (std::vector<std::string> {"/etc", "/usr/bin"}));

    shutdown_requested = true;
    EXPECT_EQ(ebpf_whodata(), 0);
}

TEST_F(EbpfWhodataTest, ReappliesTheDirectoriesWhenTheEngineIsOpened)
{
    char a[] = "/etc";
    char* paths[] = {a, nullptr};
    fimebpf_set_monitored_dirs(paths);
    // No engine yet: the set is remembered, not pushed.
    EXPECT_TRUE(dir_filter_calls.empty());

    ASSERT_EQ(ebpf_whodata_healthcheck(), 0);
    ASSERT_EQ(dir_filter_calls.size(), 1u);
    EXPECT_EQ(dir_filter_calls[0], (std::vector<std::string> {"/etc"}));

    shutdown_requested = true;
    EXPECT_EQ(ebpf_whodata(), 0);

    // The handle is closed; the setter must not reach it.
    dir_filter_calls.clear();
    fimebpf_set_monitored_dirs(paths);
    EXPECT_TRUE(dir_filter_calls.empty());
}

TEST_F(EbpfWhodataTest, WarnsWhenTheDirectoryFilterCannotBeFullyApplied)
{
    ASSERT_EQ(ebpf_whodata_healthcheck(), 0);
    static std::vector<std::string> warnings;
    warnings.clear();
    fimebpf::instance().m_loggingFunction = [](modules_log_level_t level, const char* message)
    {
        if (level == LOG_WARNING)
        {
            warnings.emplace_back(message);
        }
    };

    dir_filter_result = -1;
    char a[] = "/etc";
    char* paths[] = {a, nullptr};
    fimebpf_set_monitored_dirs(paths);

    ASSERT_EQ(warnings.size(), 1u);
    EXPECT_STREQ(warnings[0].c_str(), FIM_WARN_EBPF_DIRS_MAP_FULL);

    shutdown_requested = true;
    EXPECT_EQ(ebpf_whodata(), 0);
}
