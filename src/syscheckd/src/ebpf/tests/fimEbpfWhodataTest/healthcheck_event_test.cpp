#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <fstream>
#include <optional>
#include <vector>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include "ebpf_mock_utils.hpp"

namespace
{
/* Run the actual BPF operation bookkeeping with one fake task and map entry.
 * A ring write is decoded into the same completion shape the engine delivers. */
struct rt_inflight;
static rt_inflight* bpf_map_lookup_elem(const void*, const __u64*);
static void bpf_map_update_elem(const void*, const __u64*, const rt_inflight*, int);
static void bpf_map_delete_elem(const void*, const __u64*);
static void bpf_ringbuf_output(const void*, const rt_op_done*, size_t, int);
static int rb;
static __u64 boot_ns;

static __u64 bpf_get_current_pid_tgid() { return 1; }
static __u64 bpf_ktime_get_boot_ns() { return boot_ns; }
static __u32 bpf_get_smp_processor_id() { return 0; }

#define statfunc static
#define SEC(name)
#define __uint(name, value) int name
#define __type(name, type) type name
#define BPF_ANY 0
#define RT_FILE_OPERATIONS_TEST
#include "bpf/rt_file.bpf.c"
#undef RT_FILE_OPERATIONS_TEST
#undef BPF_ANY
#undef __type
#undef __uint
#undef SEC
#undef statfunc

static std::optional<rt_inflight> inflight;

/* The same number the production code compares against, read the same way.
 * Every event the kernel produces for this process carries it. */
static unsigned int own_mnt_ns()
{
    struct stat st = {};
    return stat("/proc/self/ns/mnt", &st) == 0 ? static_cast<unsigned int>(st.st_ino) : 0U;
}

static rt_inflight* bpf_map_lookup_elem(const void*, const __u64*)
{
    return inflight ? &*inflight : nullptr;
}

static void bpf_map_update_elem(const void*, const __u64*, const rt_inflight* entry, int)
{
    inflight = *entry;
}

static void bpf_map_delete_elem(const void*, const __u64*)
{
    inflight.reset();
}

static void bpf_ringbuf_output(const void*, const rt_op_done* done, size_t, int)
{
    rt_file_event event {};
    event.event_type = done->event_type;
    event.op_id = done->op_id;
    event.ret = done->ret;
    handle_event(&event, nullptr);
}
}

class HealthcheckEventTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            event_received = false;
            inflight.reset();
            boot_ns = 1;
            MockFimebpf::mock_loggingFunction = mock_loggingFunction;
            MockFimebpf::mock_fim_conf = mock_fim_conf_success;
            MockFimebpf::SetMockFunctions();
            kernelEventQueue.setMaxSize(16);
            reset_foreign_mnt_ns_report();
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
    healthcheck_context expected {"/tmp/ebpf_hc", RT_EV_FILE_ATTR, 0};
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
    healthcheck_context expected {"/tmp/ebpf_hc", RT_EV_FILE_OPEN, 0};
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

TEST_F(HealthcheckEventTest, LaterFailureLeavesEarlierSameTypeEventPending)
{
    for (const auto type : {RT_EV_FILE_UNLINK, RT_EV_FILE_RENAME})
    {
        SCOPED_TRACE(type);
        rt_file_event event {};
        strcpy(event.filename, "/earlier");
        event.event_type = type;
        event.op_id = begin_operation(event.event_type);
        ASSERT_NE(event.op_id, 0u);
        handle_event(&event, nullptr);
        const auto earlier_id = event.op_id;

        if (type == RT_EV_FILE_RENAME)
        {
            /* Both programs ran on the same hook before the rename was
             * refused, so neither half will get a completion. */
            strcpy(event.filename, "/earlier-destination");
            ASSERT_EQ(begin_operation(type), earlier_id);
            handle_event(&event, nullptr);
        }

        ++boot_ns;
        strcpy(event.filename, "/later");
        event.op_id = begin_operation(event.event_type);
        ASSERT_NE(event.op_id, earlier_id);
        handle_event(&event, nullptr);
        submit_done(type, -1);

        std::unique_ptr<dynamic_file_event> copied;
        EXPECT_FALSE(kernelEventQueue.pop(copied, 0));
        flush_pending();
        std::vector<std::string> paths;
        while (kernelEventQueue.pop(copied, 0))
        {
            paths.push_back(copied->filename);
        }
        if (type == RT_EV_FILE_RENAME)
        {
            EXPECT_THAT(paths, ::testing::UnorderedElementsAre("/earlier", "/earlier-destination"));
        }
        else
        {
            EXPECT_THAT(paths, ::testing::ElementsAre("/earlier"));
        }
    }
}

TEST_F(HealthcheckEventTest, RenameIdCanBeReusedOnlyOnce)
{
    const auto first = begin_operation(RT_EV_FILE_RENAME);
    ASSERT_NE(first, 0u);
    ++boot_ns;
    EXPECT_EQ(begin_operation(RT_EV_FILE_RENAME), first);
    ++boot_ns;
    const auto next = begin_operation(RT_EV_FILE_RENAME);
    EXPECT_NE(next, 0u);
    EXPECT_NE(next, first);
}

TEST_F(HealthcheckEventTest, OtherReturnProbesLeaveHeldRenamePending)
{
    rt_file_event event {};
    strcpy(event.filename, "/source");
    event.event_type = RT_EV_FILE_RENAME;
    event.op_id = begin_operation(event.event_type);
    ASSERT_NE(event.op_id, 0u);
    handle_event(&event, nullptr);

    std::unique_ptr<dynamic_file_event> copied;
    submit_done(RT_EV_FILE_ATTR, 0);
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0));
    submit_done(RT_EV_FILE_ATTR, -1);
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0));

    strcpy(event.filename, "/destination");
    ASSERT_EQ(begin_operation(event.event_type), event.op_id);
    handle_event(&event, nullptr);
    submit_done(RT_EV_FILE_RENAME, 0);
    EXPECT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0));
}

TEST_F(HealthcheckEventTest, WarnsOnceWhenBypassingThePendingLimit)
{
    static int warnings;
    warnings = 0;
    fimebpf::instance().m_loggingFunction = [](modules_log_level_t level, const char* message)
    {
        if (level == LOG_WARNING && strstr(message, "pending-event limit"))
        {
            ++warnings;
        }
    };
    kernelEventQueue.setMaxSize(4098);
    rt_file_event event {};
    strcpy(event.filename, "/monitored/file");
    event.event_type = RT_EV_FILE_UNLINK;
    for (uint64_t id = 1; id <= 4096; ++id)
    {
        event.op_id = id;
        handle_event(&event, nullptr);
    }

    std::unique_ptr<dynamic_file_event> copied;
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0));
    EXPECT_EQ(warnings, 0);

    event.op_id = 4097;
    handle_event(&event, nullptr);
    event.op_id = 4098;
    handle_event(&event, nullptr);
    EXPECT_EQ(warnings, 1);
    EXPECT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_TRUE(kernelEventQueue.pop(copied, 0));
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

/* A path from another mount namespace that names nothing here: the file lives
 * on a mount this agent does not have, so the event is not about anything it
 * watches. See issue #42610. */
TEST_F(HealthcheckEventTest, ForeignNamespaceEventNamingNoFileHereIsDropped)
{
    const unsigned int own = own_mnt_ns();

    if (own == 0U)
    {
        GTEST_SKIP() << "no readable /proc/self/ns/mnt, so the check is off by design";
    }

    /* The drop is announced once per run, so an operator can tell "nothing
     * changed" from "we discarded it". SetUp() clears that one-shot, so this
     * holds whatever order the tests run in. */
    static int notices;
    notices = 0;
    fimebpf::instance().m_loggingFunction = [](modules_log_level_t level, const char* message)
    {
        if (level == LOG_INFO && strstr(message, "(6059)"))
        {
            ++notices;
        }
    };

    rt_file_event event {};
    strcpy(event.filename, "/monitored/file");
    event.event_type = RT_EV_FILE_OPEN;
    event.mnt_ns = own + 1U;
    ASSERT_NE(event.mnt_ns, 0U);
    handle_event(&event, nullptr);

    std::unique_ptr<dynamic_file_event> copied;
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0)) << "a foreign namespace reached host whodata";
    EXPECT_EQ(notices, 1) << "the drop was not announced";

    /* Announced once, not once per event. */
    handle_event(&event, nullptr);
    EXPECT_EQ(notices, 1) << "the drop was announced more than once";

    event.mnt_ns = own;
    handle_event(&event, nullptr);
    ASSERT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_EQ(copied->filename, "/monitored/file");
}

/* Best effort: zero means the kernel could not read the task's namespace, and
 * dropping on that would turn an unreadable field into a FIM blind spot. */
TEST_F(HealthcheckEventTest, UnknownMountNamespaceEventIsKept)
{
    rt_file_event event {};
    strcpy(event.filename, "/monitored/file");
    event.event_type = RT_EV_FILE_OPEN;
    event.mnt_ns = 0U;
    handle_event(&event, nullptr);

    std::unique_ptr<dynamic_file_event> copied;
    ASSERT_TRUE(kernelEventQueue.pop(copied, 0));
    EXPECT_EQ(copied->filename, "/monitored/file");
}

/* Dropped before it is held, so its completion -- which carries no namespace
 * of its own -- cannot release it later. */
TEST_F(HealthcheckEventTest, ForeignMountNamespaceEventIsNeverHeldPending)
{
    const unsigned int own = own_mnt_ns();

    if (own == 0U)
    {
        GTEST_SKIP() << "no readable /proc/self/ns/mnt, so the check is off by design";
    }

    /* An attribute change, not an unlink: a dropped event must still never be
     * held, and an unlink is the one operation whose vacated path is kept. */
    rt_file_event event {};
    strcpy(event.filename, "/monitored/file");
    event.event_type = RT_EV_FILE_ATTR;
    event.op_id = 31;
    event.mnt_ns = own + 1U;
    handle_event(&event, nullptr);

    rt_file_event done {};
    done.event_type = RT_EV_OP_DONE;
    done.op_id = 31;
    done.ret = 0;
    handle_event(&done, nullptr);

    std::unique_ptr<dynamic_file_event> copied;
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0)) << "a foreign namespace was released by its completion";

    flush_pending();
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0)) << "a foreign namespace was left held";
}

/* The probe is matched on its filename alone, so without the namespace check
 * another namespace could report an action the agent never performed, or
 * claim the op_id the real probe's completion is waited on. */
TEST_F(HealthcheckEventTest, ForeignMountNamespaceCannotSatisfyOrClaimTheProbe)
{
    const unsigned int own = own_mnt_ns();

    if (own == 0U)
    {
        GTEST_SKIP() << "no readable /proc/self/ns/mnt, so the check is off by design";
    }

    healthcheck_context expected {"/tmp/ebpf_hc", RT_EV_FILE_ATTR, 0};
    rt_file_event event {};
    strcpy(event.filename, "/tmp/ebpf_hc");
    event.event_type = RT_EV_FILE_ATTR;
    event.mnt_ns = own + 1U;
    healthcheck_event(&event, &expected);
    EXPECT_FALSE(event_received) << "a foreign namespace passed the healthcheck";

    event.op_id = 33;
    healthcheck_event(&event, &expected);
    EXPECT_EQ(expected.op_id, 0ULL) << "a foreign namespace claimed the probe operation";

    /* The agent's own probe still satisfies it. */
    event.mnt_ns = own;
    event.op_id = 35;
    healthcheck_event(&event, &expected);
    ASSERT_EQ(expected.op_id, 35ULL);

    rt_file_event done {};
    done.event_type = RT_EV_OP_DONE;
    done.op_id = 35;
    done.ret = 0;
    healthcheck_event(&done, &expected);
    EXPECT_TRUE(event_received);
}


/* The three-way rule, straight from the predicate: only two namespaces that
 * are both known and different mean "not ours". Driving this through
 * handle_event cannot reach the own==0 arm, because the agent's own id is
 * read once from a live /proc and cached. */
TEST_F(HealthcheckEventTest, OnlyTwoKnownAndDifferentNamespacesAreForeign)
{
    EXPECT_TRUE(is_foreign_mount_namespace(4026531841U, 4026531840U));

    EXPECT_FALSE(is_foreign_mount_namespace(4026531840U, 4026531840U)) << "our own namespace was called foreign";

    /* Fail open on either side being unknown: a namespace nobody could read
     * must cost a check, never create a blind spot. */
    EXPECT_FALSE(is_foreign_mount_namespace(0U, 4026531840U)) << "an unreadable event namespace was dropped";
    EXPECT_FALSE(is_foreign_mount_namespace(4026531841U, 0U)) << "events were dropped with our own namespace unknown";
    EXPECT_FALSE(is_foreign_mount_namespace(0U, 0U));
}

/* The fail-open arm above is only reachable in production when this lookup
 * fails, which is also the only thing that emits 6994. */
TEST_F(HealthcheckEventTest, UnreadableNamespaceReadsAsZeroAndWarns)
{
    static int warnings;
    warnings = 0;
    fimebpf::instance().m_loggingFunction = [](modules_log_level_t level, const char* message)
    {
        if (level == LOG_WARNING && strstr(message, "(6994)"))
        {
            ++warnings;
        }
    };

    EXPECT_EQ(read_mnt_ns("/proc/self/ns/there-is-no-such-namespace"), 0U);
    EXPECT_EQ(warnings, 1) << "an unreadable mount namespace was not reported";

    /* And the real one reads as a usable id, so the zero above means the
     * failure and not the lookup being broken outright. */
    EXPECT_NE(read_mnt_ns("/proc/self/ns/mnt"), 0U);
    EXPECT_EQ(warnings, 1) << "a successful read reported a failure";
}


/* The case dropping on the namespace alone got wrong, and the reason this
 * filter compares files instead. A new mount namespace inherits a copy of the
 * mount table, so unless something was mounted over the path it names the very
 * file being monitored -- `unshare -m` appending to /etc/passwd changes the
 * real one. Those events must survive. */
TEST_F(HealthcheckEventTest, ForeignNamespaceEventNamingTheSameFileIsKept)
{
    const unsigned int own = own_mnt_ns();

    if (own == 0U)
    {
        GTEST_SKIP() << "no readable /proc/self/ns/mnt, so the check is off by design";
    }

    /* A real file, so the event can carry its real identity. */
    const std::string path = "/tmp/wz-inherited-ns-test";
    std::ofstream(path) << "data";
    struct stat st = {};
    ASSERT_EQ(stat(path.c_str(), &st), 0);

    rt_file_event event {};
    strcpy(event.filename, path.c_str());
    event.event_type = RT_EV_FILE_OPEN;
    event.mnt_ns = own + 1U;
    event.inode = st.st_ino;
    /* The engine reports the kernel's encoded s_dev; the parent directory is
     * what get_st_dev() reads, and it is the same filesystem. */
    event.dev = (major(st.st_dev) << 20) | minor(st.st_dev);
    handle_event(&event, nullptr);

    std::unique_ptr<dynamic_file_event> copied;
    ASSERT_TRUE(kernelEventQueue.pop(copied, 0))
            << "a real change to a monitored file was dropped because the writer was in another namespace";
    EXPECT_EQ(copied->filename, path);

    /* The same path, but naming a different file: that one is not ours. */
    event.inode = st.st_ino + 1U;
    handle_event(&event, nullptr);
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0)) << "an event naming a different file was reported";

    std::remove(path.c_str());
}

/* The case the identity check got wrong at first. A deletion is reported at
 * the kernel's entry hook but read a ring poll later, when the file it named
 * is normally already gone, so an empty path proves nothing about whose file
 * it was. Dropping on that silenced every cross-namespace deletion of a real
 * host file -- `unshare -m rm /etc/<monitored>` raised no alert at all. */
TEST_F(HealthcheckEventTest, ForeignNamespaceDeletionOfAVanishedPathIsKept)
{
    const unsigned int own = own_mnt_ns();

    if (own == 0U)
    {
        GTEST_SKIP() << "no readable /proc/self/ns/mnt, so the check is off by design";
    }

    rt_file_event event {};
    /* Nothing is at this path, exactly as after the deletion being reported. */
    strcpy(event.filename, "/tmp/wz-foreign-ns-deleted");
    event.mnt_ns = own + 1U;
    event.inode = 424242U;

    std::unique_ptr<dynamic_file_event> copied;

    for (const auto type : {RT_EV_FILE_UNLINK, RT_EV_FILE_RENAME})
    {
        event.event_type = static_cast<unsigned short>(type);
        handle_event(&event, nullptr);
        ASSERT_TRUE(kernelEventQueue.pop(copied, 0))
                << "a cross-namespace deletion or rename of a host file was dropped";
        EXPECT_EQ(copied->filename, "/tmp/wz-foreign-ns-deleted");
    }

    /* Only those two. Anything else is expected to leave the file in place,
     * so an empty path still means the file is not one of ours. */
    event.event_type = RT_EV_FILE_OPEN;
    handle_event(&event, nullptr);
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0)) << "a foreign create at an absent path was reported";
}

/* The rule above must not reopen the hole it was built around: a container
 * deleting its own file at a path a host file also occupies still finds that
 * host file here, so the inode settles it and the event is dropped. */
TEST_F(HealthcheckEventTest, ForeignNamespaceDeletionOfAnotherFileAtALivePathIsDropped)
{
    const unsigned int own = own_mnt_ns();

    if (own == 0U)
    {
        GTEST_SKIP() << "no readable /proc/self/ns/mnt, so the check is off by design";
    }

    const std::string path = "/tmp/wz-foreign-ns-collision";
    std::ofstream(path) << "host";
    struct stat st = {};
    ASSERT_EQ(stat(path.c_str(), &st), 0);

    rt_file_event event {};
    strcpy(event.filename, path.c_str());
    event.event_type = RT_EV_FILE_UNLINK;
    event.mnt_ns = own + 1U;
    event.inode = st.st_ino + 1U;
    event.dev = (major(st.st_dev) << 20) | minor(st.st_dev);
    handle_event(&event, nullptr);

    std::unique_ptr<dynamic_file_event> copied;
    EXPECT_FALSE(kernelEventQueue.pop(copied, 0))
            << "a container deleting its own file was reported as a host deletion";

    /* The host's own file, at the same path: that deletion is ours. */
    event.inode = st.st_ino;
    handle_event(&event, nullptr);
    ASSERT_TRUE(kernelEventQueue.pop(copied, 0)) << "a real host deletion was dropped";
    EXPECT_EQ(copied->filename, path);

    std::remove(path.c_str());
}
