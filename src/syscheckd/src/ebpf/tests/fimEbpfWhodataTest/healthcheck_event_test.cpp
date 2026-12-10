#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include "ebpf_mock_utils.hpp"

class HealthcheckEventTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            event_received = false;
            MockFimebpf::mock_loggingFunction = mock_loggingFunction;
            MockFimebpf::mock_fim_conf = mock_fim_conf_success;
            MockFimebpf::SetMockFunctions();
            kernelEventQueue.setMaxSize(16);
        }
        void TearDown() override
        {
            /* Anything a test left held would otherwise surface in the next one. */
            flush_pending();

            std::unique_ptr<dynamic_file_event> event;

            while (kernelEventQueue.pop(event, 0)) {}
        }
};

TEST_F(HealthcheckEventTest, RequiresExactPathAndType)
{
    healthcheck_context expected {"/tmp/ebpf_hc", RT_EV_FILE_ATTR};
    rt_file_event event {};
    strcpy(event.filename, "/tmp/ebpf_hc");
    event.event_type = RT_EV_FILE_OPEN;
    healthcheck_event(&event, &expected);
    EXPECT_FALSE(event_received);
    event.event_type = RT_EV_FILE_ATTR;
    strcpy(event.filename, "/tmp/ebpf_hc.extra");
    healthcheck_event(&event, &expected);
    EXPECT_FALSE(event_received);
    strcpy(event.filename, "/other/tmp/ebpf_hc");
    healthcheck_event(&event, &expected);
    EXPECT_FALSE(event_received);
    strcpy(event.filename, expected.path);
    healthcheck_event(&event, &expected);
    EXPECT_TRUE(event_received);
}

TEST_F(HealthcheckEventTest, CopiesRealEventDuringHealthcheck)
{
    healthcheck_context expected {"/tmp/ebpf_hc", RT_EV_FILE_OPEN};
    rt_file_event event {};
    strcpy(event.filename, "/monitored/file");
    strcpy(event.comm, "writer");
    strcpy(event.cwd, "/cwd");
    strcpy(event.parent_cwd, "/parent");
    strcpy(event.parent_comm, "parent");
    event.pid = 12;
    event.ppid = 11;
    event.uid = 1000;
    event.gid = 1001;
    event.euid = 1002;
    event.login_uid = 1003;
    event.inode = 42;
    event.dev = 43;
    healthcheck_event(&event, &expected);
    memset(&event, 0, sizeof(event)); // Ring storage may be reused immediately.
    std::unique_ptr<dynamic_file_event> copied;
    ASSERT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_EQ(copied->filename, "/monitored/file");
    EXPECT_EQ(copied->comm, "writer");
    EXPECT_EQ(copied->cwd, "/cwd");
    EXPECT_EQ(copied->parent_cwd, "/parent");
    EXPECT_EQ(copied->parent_comm, "parent");
    EXPECT_EQ(copied->pid, 12u);
    EXPECT_EQ(copied->ppid, 11u);
    EXPECT_EQ(copied->uid, 1000u);
    EXPECT_EQ(copied->gid, 1001u);
    EXPECT_EQ(copied->euid, 1002u);
    EXPECT_EQ(copied->login_uid, 1003u);
    EXPECT_EQ(copied->inode, 42u);
    EXPECT_EQ(copied->dev, 43u);
    EXPECT_FALSE(event_received);
}

TEST_F(HealthcheckEventTest, UnmonitoredEventsAreIgnored)
{
    MockFimebpf::mock_fim_conf = mock_fim_conf_failure;
    MockFimebpf::SetMockFunctions();
    rt_file_event event {};
    strcpy(event.filename, "/unmonitored");
    handle_event(&event, nullptr);
    std::unique_ptr<dynamic_file_event> copied;
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0));
}

/* op_id != 0 means the kernel reported the event at entry, before the operation
 * had succeeded, so it must not reach the queue until the completion says it
 * did. */
TEST_F(HealthcheckEventTest, HeldEventIsQueuedOnlyAfterItsOperationSucceeds)
{
    rt_file_event event {};
    strcpy(event.filename, "/monitored/file");
    event.event_type = RT_EV_FILE_UNLINK;
    event.op_id = 7;
    handle_event(&event, nullptr);

    std::unique_ptr<dynamic_file_event> copied;
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0)) << "an entry event reached the queue before its completion";

    rt_file_event done {};
    done.event_type = RT_EV_OP_DONE;
    done.op_id = 7;
    done.ret = 0;
    handle_event(&done, nullptr);

    ASSERT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_EQ(copied->filename, "/monitored/file");
}

TEST_F(HealthcheckEventTest, HeldEventIsDroppedWhenItsOperationFails)
{
    rt_file_event event {};
    strcpy(event.filename, "/monitored/file");
    event.event_type = RT_EV_FILE_ATTR;
    event.op_id = 9;
    handle_event(&event, nullptr);

    rt_file_event done {};
    done.event_type = RT_EV_OP_DONE;
    done.op_id = 9;
    done.ret = -1; // EPERM, say: nothing changed on disk.
    handle_event(&done, nullptr);

    std::unique_ptr<dynamic_file_event> copied;
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0)) << "a failed operation still produced an event";

    /* And it is gone, not merely deferred. */
    flush_pending();
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0));
}

/* Both halves of one rename share an op_id, so one completion releases both. */
TEST_F(HealthcheckEventTest, BothRenameHalvesAreReleasedByOneCompletion)
{
    for (const char* path : {"/source", "/destination"})
    {
        rt_file_event event {};
        strcpy(event.filename, path);
        event.event_type = RT_EV_FILE_RENAME;
        event.op_id = 11;
        handle_event(&event, nullptr);
    }

    std::unique_ptr<dynamic_file_event> copied;
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0));

    rt_file_event done {};
    done.event_type = RT_EV_OP_DONE;
    done.op_id = 11;
    handle_event(&done, nullptr);

    ASSERT_TRUE(kernelEventQueue.pop(copied, 0));
    ASSERT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0));
}

/* An operation refused before it reaches the VFS layer never completes, so the
 * idle flush is what stops its event being held forever. */
TEST_F(HealthcheckEventTest, FlushReleasesEventsWhoseCompletionNeverArrives)
{
    rt_file_event event {};
    strcpy(event.filename, "/monitored/file");
    event.event_type = RT_EV_FILE_UNLINK;
    event.op_id = 13;
    handle_event(&event, nullptr);

    std::unique_ptr<dynamic_file_event> copied;
    ASSERT_FALSE(kernelEventQueue.pop(copied, 0));

    flush_pending();

    ASSERT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_EQ(copied->filename, "/monitored/file");
}

TEST_F(HealthcheckEventTest, ProbeNeedsItsCompletionNotJustItsEntryEvent)
{
    healthcheck_context expected {"/tmp/ebpf_hc", RT_EV_FILE_UNLINK, 0};
    rt_file_event event {};
    strcpy(event.filename, "/tmp/ebpf_hc");
    event.event_type = RT_EV_FILE_UNLINK;
    event.op_id = 21;

    healthcheck_event(&event, &expected);
    EXPECT_FALSE(event_received) << "the probe passed without its return probe firing";
    EXPECT_EQ(expected.op_id, 21u);

    rt_file_event done {};
    done.event_type = RT_EV_OP_DONE;
    done.op_id = 21;
    healthcheck_event(&done, &expected);
    EXPECT_TRUE(event_received);
}

TEST_F(HealthcheckEventTest, ProbeFailsWhenItsOperationFailed)
{
    healthcheck_context expected {"/tmp/ebpf_hc", RT_EV_FILE_ATTR, 0};
    rt_file_event event {};
    strcpy(event.filename, "/tmp/ebpf_hc");
    event.event_type = RT_EV_FILE_ATTR;
    event.op_id = 23;
    healthcheck_event(&event, &expected);

    rt_file_event done {};
    done.event_type = RT_EV_OP_DONE;
    done.op_id = 23;
    done.ret = -13; // EACCES
    healthcheck_event(&done, &expected);
    EXPECT_FALSE(event_received);
}

TEST_F(HealthcheckEventTest, RenameHalvesAreIndependentInEitherOrder)
{
    for (const char* path :
            {"/destination", "/source"
            })
    {
        rt_file_event event {};
        strcpy(event.filename, path);
        event.event_type = RT_EV_FILE_RENAME;
        handle_event(&event, nullptr);
    }
    std::unique_ptr<dynamic_file_event> copied;
    ASSERT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_EQ(copied->filename, "/destination");
    ASSERT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_EQ(copied->filename, "/source");
}
