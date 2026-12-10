#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "ebpf_mock_utils.hpp"
#include "ebpf_whodata.h"
#include <bounded_queue.hpp>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>



class PopEventsTest : public ::testing::Test
{
    protected:

        virtual void SetUp()
        {
            MockFimebpf::mock_loggingFunction = mock_loggingFunction;
            MockFimebpf::mock_fim_conf = mock_fim_conf_success;
            MockFimebpf::mock_get_user = mock_get_user;
            MockFimebpf::mock_get_group = mock_get_group;
            MockFimebpf::SetMockFunctions();
        }

};

template <typename T>
class MockBoundedQueue : public fim::BoundedQueue<T>
{
    public:
        MockBoundedQueue() = default;
        MockBoundedQueue(size_t max_size) : fim::BoundedQueue<T>(max_size) {}
        MOCK_METHOD(bool, pop, (T& out_value, int timeout_ms), (override));
        MOCK_METHOD(bool, push, (T&& in_value), (override));
};

/* TEST: ebpf_pop_events */

TEST_F(PopEventsTest, LoggingPointerFailed)
{
    MockFimebpf::mock_loggingFunction = nullptr;
    MockFimebpf::SetMockFunctions();
    MockBoundedQueue<std::unique_ptr<dynamic_file_event>> mock_kernel_queue;

    ebpf_pop_events(mock_kernel_queue);
}

TEST_F(PopEventsTest, ShutdownProcessTrue)
{
    MockBoundedQueue<std::unique_ptr<dynamic_file_event>> mock_kernel_queue;

    EXPECT_CALL(MockFimebpf::GetInstance(), mock_fim_shutdown_process_on())
    .WillOnce(::testing::Return(true));

    ebpf_pop_events(mock_kernel_queue);
}

TEST_F(PopEventsTest, EbpfPopFailsAndShutdown)
{
    MockBoundedQueue<std::unique_ptr<dynamic_file_event>> mock_kernel_queue;

    EXPECT_CALL(MockFimebpf::GetInstance(), mock_fim_shutdown_process_on())
    .WillOnce(::testing::Return(false))
    .WillOnce(::testing::Return(true));

    EXPECT_CALL(mock_kernel_queue, pop(::testing::_, ::testing::_))
    .WillOnce(::testing::DoAll(
                  ::testing::Invoke(
                      [&](std::unique_ptr<dynamic_file_event>& event_arg, [[maybe_unused]]int timeout_arg)
    {
        std::cout << "Update data" << std::endl;
        std::unique_ptr<dynamic_file_event> new_event = std::make_unique<dynamic_file_event>();
        event_arg = std::make_unique<dynamic_file_event>();
    }
                  ),
    ::testing::Return(false)
              ));

    ebpf_pop_events(mock_kernel_queue);
}

TEST_F(PopEventsTest, EbpfPopWithEvent)
{
    MockBoundedQueue<std::unique_ptr<dynamic_file_event>> mock_kernel_queue;

    EXPECT_CALL(MockFimebpf::GetInstance(), mock_fim_shutdown_process_on())
    .WillOnce(::testing::Return(false))
    .WillOnce(::testing::Return(true));

    EXPECT_CALL(mock_kernel_queue, pop(::testing::_, ::testing::_))
    .WillOnce(::testing::DoAll(
                  ::testing::Invoke(
                      [&](std::unique_ptr<dynamic_file_event>& event_arg, [[maybe_unused]]int timeout_arg)
    {
        std::unique_ptr<dynamic_file_event> new_event = std::make_unique<dynamic_file_event>();
        event_arg = std::make_unique<dynamic_file_event>();
    }
                  ),
    ::testing::Return(true)
              ));

    EXPECT_CALL(MockFimebpf::GetInstance(), m_fim_whodata_event(::testing::_))
    .Times(::testing::AnyNumber());

    ebpf_pop_events(mock_kernel_queue);
}

template <typename Fill, typename Check>
static void pop_one_event_with(Fill fill, Check check)
{
    MockBoundedQueue<std::unique_ptr<dynamic_file_event>> mock_kernel_queue;

    EXPECT_CALL(MockFimebpf::GetInstance(), mock_fim_shutdown_process_on())
    .WillOnce(::testing::Return(false))
    .WillOnce(::testing::Return(true));

    EXPECT_CALL(mock_kernel_queue, pop(::testing::_, ::testing::_))
    .WillOnce(::testing::DoAll(
                  ::testing::Invoke(
                      [fill](std::unique_ptr<dynamic_file_event>& event_arg, [[maybe_unused]]int timeout_arg)
    {
        event_arg = std::make_unique<dynamic_file_event>();
        fill(*event_arg);
    }
                  ),
    ::testing::Return(true)
              ));

    EXPECT_CALL(MockFimebpf::GetInstance(), m_fim_whodata_event(::testing::_))
    .WillOnce(::testing::Invoke(check));

    ebpf_pop_events(mock_kernel_queue);
}

template <typename Check>
static void pop_one_event(uint32_t login_uid, Check check)
{
    pop_one_event_with([login_uid](dynamic_file_event & event)
    {
        event.login_uid = login_uid;
    }, check);
}

TEST_F(PopEventsTest, EbpfPopUnsetLoginUidLeavesAuditAttributionUnset)
{
    pop_one_event((uint32_t) -1, [](whodata_evt * w_evt)
    {
        EXPECT_EQ(w_evt->audit_uid, nullptr);
        EXPECT_EQ(w_evt->audit_name, nullptr);
        EXPECT_EQ(w_evt->audit_gid, nullptr);
        EXPECT_EQ(w_evt->audit_group_name, nullptr);
    });
}

TEST_F(PopEventsTest, EbpfPopValidLoginUidSetsAuditAttribution)
{
    pop_one_event(1000, [](whodata_evt * w_evt)
    {
        EXPECT_STREQ(w_evt->audit_uid, "1000");
        EXPECT_STREQ(w_evt->audit_name, "mock_user");
    });
}

/* The engine reports the kernel's encoded s_dev (major << 20 | minor), but FIM
 * stores statbuf->st_dev and joins on (inode, device), so the two have to agree.
 * These pin the translation, not the encoding of any particular filesystem. */
TEST_F(PopEventsTest, EbpfPopReportsTheDeviceOfTheFilesystemThePathIsOn)
{
    const std::string path = "/tmp/pop_event_dev_test";
    struct stat parent {};
    ASSERT_EQ(stat("/tmp", &parent), 0);

    pop_one_event_with([&path](dynamic_file_event & event)
    {
        event.filename = path;
        /* Deliberately not the real device: the kernel value must be ignored
         * while the parent directory can be stat()ed. */
        event.dev = 0xdeadbeef;
    },
    [&parent](whodata_evt * w_evt)
    {
        EXPECT_STREQ(w_evt->dev, std::to_string(parent.st_dev).c_str());
    });
}

TEST_F(PopEventsTest, EbpfPopDecodesTheKernelDeviceWhenTheParentIsGone)
{
    /* An unlink leaves the file gone but its parent present, so the fallback
     * needs a path whose parent cannot be stat()ed either. */
    pop_one_event_with([](dynamic_file_event & event)
    {
        event.filename = "/nonexistent-pop-event-dir/file";
        event.dev = (8u << 20) | 1u;
    },
    [](whodata_evt * w_evt)
    {
        EXPECT_STREQ(w_evt->dev, std::to_string(makedev(8, 1)).c_str());
    });
}

static int g_user_lookups = 0;
static char* counting_get_user([[maybe_unused]] int uid)
{
    g_user_lookups++;
    return strdup("mock_user");
}

TEST_F(PopEventsTest, EbpfPopCachesIdentityLookups)
{
    g_user_lookups = 0;
    MockFimebpf::mock_get_user = counting_get_user;
    MockFimebpf::SetMockFunctions();
    MockBoundedQueue<std::unique_ptr<dynamic_file_event>> mock_kernel_queue;

    EXPECT_CALL(MockFimebpf::GetInstance(), mock_fim_shutdown_process_on())
    .WillOnce(::testing::Return(false))
    .WillOnce(::testing::Return(false))
    .WillOnce(::testing::Return(true));

    EXPECT_CALL(mock_kernel_queue, pop(::testing::_, ::testing::_))
    .Times(2)
    .WillRepeatedly(::testing::DoAll(
                        ::testing::Invoke(
                            [](std::unique_ptr<dynamic_file_event>& event_arg, [[maybe_unused]]int timeout_arg)
    {
        event_arg = std::make_unique<dynamic_file_event>();
        event_arg->uid = 4242;
        event_arg->euid = 4242;
        event_arg->login_uid = 4242;
    }
                        ),
    ::testing::Return(true)
                    ));

    EXPECT_CALL(MockFimebpf::GetInstance(), m_fim_whodata_event(::testing::_))
    .Times(2);

    ebpf_pop_events(mock_kernel_queue);

    EXPECT_EQ(g_user_lookups, 1);
}

static char* unresolved_name([[maybe_unused]] int id)
{
    return nullptr;
}

TEST_F(PopEventsTest, EbpfPopUnresolvedIdentityLeavesNamesUnset)
{
    MockFimebpf::mock_get_user = unresolved_name;
    MockFimebpf::mock_get_group = unresolved_name;
    MockFimebpf::SetMockFunctions();

    // Ids no other test resolves: the name caches outlive each test.
    pop_one_event_with(
        [](dynamic_file_event & event)
    {
        event.uid = 4343;
        event.gid = 4343;
        event.euid = 4343;
        event.login_uid = (uint32_t) -1;
    },
    [](whodata_evt * w_evt)
    {
        EXPECT_STREQ(w_evt->user_id, "4343");
        EXPECT_EQ(w_evt->user_name, nullptr);
        EXPECT_EQ(w_evt->group_name, nullptr);
        EXPECT_EQ(w_evt->effective_name, nullptr);
    });
}

void SetUpModule() {}
void TearDownModule() {}

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    SetUpModule();
    int result = RUN_ALL_TESTS();
    TearDownModule();
    return result;
}
