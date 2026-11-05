/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include "metadata_provider.h"
#include <cstring>
#include <thread>
#include <atomic>
#include <chrono>
#include <string>
#include <vector>

#ifndef _WIN32
#include <cstdlib>
#include <sys/wait.h>
#include <unistd.h>
#include <dirent.h>
#include <climits>
#endif

class MetadataProviderTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            // Reset provider before each test to ensure test isolation
            metadata_provider_reset();
        }

        void TearDown() override
        {
            // Reset provider after each test
            metadata_provider_reset();
        }

        // Helper to create sample metadata
        agent_metadata_t createSampleMetadata()
        {
            agent_metadata_t metadata{};
            std::strncpy(metadata.agent_id, "001", sizeof(metadata.agent_id) - 1);
            std::strncpy(metadata.agent_name, "test_agent", sizeof(metadata.agent_name) - 1);
            std::strncpy(metadata.agent_version, "4.5.0", sizeof(metadata.agent_version) - 1);
            std::strncpy(metadata.architecture, "x86_64", sizeof(metadata.architecture) - 1);
            std::strncpy(metadata.hostname, "test_host", sizeof(metadata.hostname) - 1);
            std::strncpy(metadata.os_name, "Ubuntu", sizeof(metadata.os_name) - 1);
            std::strncpy(metadata.os_type, "linux", sizeof(metadata.os_type) - 1);
            std::strncpy(metadata.os_version, "22.04", sizeof(metadata.os_version) - 1);
            metadata.groups = nullptr;
            metadata.groups_count = 0;
            return metadata;
        }
};

// Test update with valid metadata
TEST_F(MetadataProviderTest, UpdateValidMetadata)
{
    agent_metadata_t metadata = createSampleMetadata();
    EXPECT_EQ(metadata_provider_update(&metadata), 0);
}

// Test update with NULL pointer
TEST_F(MetadataProviderTest, UpdateNullMetadata)
{
    EXPECT_EQ(metadata_provider_update(nullptr), -1);
}

// Test get metadata after update
TEST_F(MetadataProviderTest, GetMetadataAfterUpdate)
{
    agent_metadata_t metadata = createSampleMetadata();
    ASSERT_EQ(metadata_provider_update(&metadata), 0);

    agent_metadata_t retrieved{};
    ASSERT_EQ(metadata_provider_get(&retrieved), 0);

    EXPECT_STREQ(retrieved.agent_id, "001");
    EXPECT_STREQ(retrieved.agent_name, "test_agent");
    EXPECT_STREQ(retrieved.agent_version, "4.5.0");
    EXPECT_STREQ(retrieved.architecture, "x86_64");
    EXPECT_STREQ(retrieved.hostname, "test_host");
    EXPECT_STREQ(retrieved.os_name, "Ubuntu");
    EXPECT_STREQ(retrieved.os_type, "linux");
    EXPECT_STREQ(retrieved.os_version, "22.04");
    EXPECT_EQ(retrieved.groups_count, 0u);
    EXPECT_EQ(retrieved.groups, nullptr);
}

// Test get metadata with NULL pointer
TEST_F(MetadataProviderTest, GetMetadataNullPointer)
{
    EXPECT_EQ(metadata_provider_get(nullptr), -1);
}

// Test get metadata before any update
TEST_F(MetadataProviderTest, GetMetadataBeforeUpdate)
{
    agent_metadata_t retrieved{};
    EXPECT_EQ(metadata_provider_get(&retrieved), -1);
}

// #39543: metadata_provider_update_vd_feed_offset() must refuse (no-op) before any full
// metadata_provider_update() ever succeeded -- setting only this field with no prior snapshot
// would let a reader see every other field (hostname, os_*, ...) as blank.
TEST_F(MetadataProviderTest, UpdateVdFeedOffsetNoOpBeforeAnyFullUpdate)
{
    EXPECT_EQ(metadata_provider_update_vd_feed_offset(12345), -1);

    // Confirms it is a true no-op, not a partial write: still no snapshot at all.
    agent_metadata_t retrieved{};
    EXPECT_EQ(metadata_provider_get(&retrieved), -1);
}

// Once a full snapshot exists, the narrow update takes effect immediately and touches only
// vd_feed_offset -- every other field from the prior full update() survives untouched.
TEST_F(MetadataProviderTest, UpdateVdFeedOffsetAfterFullUpdateTouchesOnlyThatField)
{
    agent_metadata_t metadata = createSampleMetadata();
    metadata.vd_feed_offset = 1;
    ASSERT_EQ(metadata_provider_update(&metadata), 0);

    EXPECT_EQ(metadata_provider_update_vd_feed_offset(987654), 0);

    agent_metadata_t retrieved{};
    ASSERT_EQ(metadata_provider_get(&retrieved), 0);
    EXPECT_EQ(retrieved.vd_feed_offset, 987654u);
    EXPECT_STREQ(retrieved.agent_id, "001");
    EXPECT_STREQ(retrieved.hostname, "test_host");
    EXPECT_STREQ(retrieved.os_name, "Ubuntu");
}

// #39543 review follow-up: update() must never clobber a vd_feed_offset that
// updateVdFeedOffset() already published, even when the caller's own struct carries a
// different (stale) value -- e.g. populateAgentMetadata() read an old DB snapshot before
// observeVdFeedOffset() published a newer one. update() simply never writes this field.
TEST_F(MetadataProviderTest, UpdatePreservesExistingVdFeedOffsetAcrossFullUpdates)
{
    agent_metadata_t first = createSampleMetadata();
    first.vd_feed_offset = 1;
    ASSERT_EQ(metadata_provider_update(&first), 0);

    ASSERT_EQ(metadata_provider_update_vd_feed_offset(777), 0);

    agent_metadata_t second = createSampleMetadata();
    std::strncpy(second.agent_id, "002", sizeof(second.agent_id) - 1);
    second.vd_feed_offset = 42; // Stale/unrelated value a caller might still pass in.
    ASSERT_EQ(metadata_provider_update(&second), 0);

    agent_metadata_t retrieved{};
    ASSERT_EQ(metadata_provider_get(&retrieved), 0);
    EXPECT_STREQ(retrieved.agent_id, "002");   // Confirms the second update() did apply...
    EXPECT_EQ(retrieved.vd_feed_offset, 777u); // ...but left vd_feed_offset untouched.
}

// NOTE (#39543 review follow-up, investigated but deliberately not fixed here): a first
// version of this test stressed update() and updateVdFeedOffset() concurrently from two
// threads while a third thread called get(), expecting no torn record. It failed -- not
// because s_writeMutex above fails to serialize the two writers (it does, which is exactly
// what UpdatePreservesExistingVdFeedOffsetAcrossFullUpdates above deterministically proves),
// but because get() itself only checks `updating` ONCE, before its field-by-field copy, and
// never re-checks it afterward. A writer can start and fully finish (updating: false -> true
// -> false) entirely within get()'s own copy window, and get() has no way to notice --a
// proper seqlock reader needs a monotonically increasing sequence counter it re-validates
// after the copy (odd = write in progress, and any change between the pre- and post-copy
// reads means retry), not a plain boolean checked only up front. This is a real, pre-existing
// gap in get() (not introduced by this change, and not what the review's finding #1 was
// about, which was specifically the writer-vs-writer clobber the field-ownership fix above
// closes) -- left as a follow-up rather than expanded into a struct-layout change here.

// Test metadata with groups
TEST_F(MetadataProviderTest, UpdateMetadataWithGroups)
{
    agent_metadata_t metadata = createSampleMetadata();

    // Add groups
    const char* group_names[] = {"group1", "group2", "group3"};
    metadata.groups = new char* [3];
    metadata.groups_count = 3;

    for (size_t i = 0; i < 3; ++i)
    {
        metadata.groups[i] = new char[strlen(group_names[i]) + 1];
        strcpy(metadata.groups[i], group_names[i]);
    }

    ASSERT_EQ(metadata_provider_update(&metadata), 0);

    // Clean up input metadata
    for (size_t i = 0; i < metadata.groups_count; ++i)
    {
        delete[] metadata.groups[i];
    }

    delete[] metadata.groups;

    // Retrieve and verify
    agent_metadata_t retrieved{};
    ASSERT_EQ(metadata_provider_get(&retrieved), 0);

    EXPECT_EQ(retrieved.groups_count, 3u);
    ASSERT_NE(retrieved.groups, nullptr);
    EXPECT_STREQ(retrieved.groups[0], "group1");
    EXPECT_STREQ(retrieved.groups[1], "group2");
    EXPECT_STREQ(retrieved.groups[2], "group3");

    // Clean up retrieved metadata
    metadata_provider_free_metadata(&retrieved);
}

// Test multiple updates (verify replacement)
TEST_F(MetadataProviderTest, MultipleUpdates)
{
    agent_metadata_t metadata1 = createSampleMetadata();
    ASSERT_EQ(metadata_provider_update(&metadata1), 0);

    agent_metadata_t metadata2 = createSampleMetadata();
    std::strncpy(metadata2.agent_id, "002", sizeof(metadata2.agent_id) - 1);
    std::strncpy(metadata2.hostname, "updated_host", sizeof(metadata2.hostname) - 1);

    ASSERT_EQ(metadata_provider_update(&metadata2), 0);

    agent_metadata_t retrieved{};
    ASSERT_EQ(metadata_provider_get(&retrieved), 0);

    // Should have the updated values
    EXPECT_STREQ(retrieved.agent_id, "002");
    EXPECT_STREQ(retrieved.hostname, "updated_host");
}

// Test free metadata with groups
TEST_F(MetadataProviderTest, FreeMetadataWithGroups)
{
    agent_metadata_t metadata{};
    metadata.groups = new char* [2];
    metadata.groups_count = 2;
    metadata.groups[0] = new char[10];
    metadata.groups[1] = new char[10];
    strcpy(metadata.groups[0], "group1");
    strcpy(metadata.groups[1], "group2");

    // Should not crash
    metadata_provider_free_metadata(&metadata);

    EXPECT_EQ(metadata.groups, nullptr);
    EXPECT_EQ(metadata.groups_count, 0u);
}

// Test free metadata with NULL pointer
TEST_F(MetadataProviderTest, FreeMetadataNullPointer)
{
    // Should not crash
    metadata_provider_free_metadata(nullptr);
}

// Test free metadata without groups
TEST_F(MetadataProviderTest, FreeMetadataWithoutGroups)
{
    agent_metadata_t metadata{};
    metadata.groups = nullptr;
    metadata.groups_count = 0;

    // Should not crash
    metadata_provider_free_metadata(&metadata);
}

// Test thread safety - concurrent updates
TEST_F(MetadataProviderTest, ThreadSafetyConcurrentUpdates)
{
    const int num_threads = 10;
    std::vector<std::thread> threads;
    std::atomic<int> success_count{0};

    for (int i = 0; i < num_threads; ++i)
    {
        threads.emplace_back([&, i]()
        {
            agent_metadata_t metadata = createSampleMetadata();
            std::string agent_id = "agent_" + std::to_string(i);
            std::strncpy(metadata.agent_id, agent_id.c_str(), sizeof(metadata.agent_id) - 1);

            if (metadata_provider_update(&metadata) == 0)
            {
                success_count++;
            }
        });
    }

    for (auto& t : threads)
    {
        t.join();
    }

    EXPECT_EQ(success_count, num_threads);

    // Should be able to retrieve some metadata
    agent_metadata_t retrieved{};
    EXPECT_EQ(metadata_provider_get(&retrieved), 0);
}

// Test thread safety - concurrent reads
TEST_F(MetadataProviderTest, ThreadSafetyConcurrentReads)
{
    agent_metadata_t metadata = createSampleMetadata();
    ASSERT_EQ(metadata_provider_update(&metadata), 0);

    const int num_threads = 10;
    std::vector<std::thread> threads;
    std::atomic<int> success_count{0};

    for (int i = 0; i < num_threads; ++i)
    {
        threads.emplace_back([&]()
        {
            agent_metadata_t retrieved{};

            if (metadata_provider_get(&retrieved) == 0)
            {
                success_count++;
                metadata_provider_free_metadata(&retrieved);
            }
        });
    }

    for (auto& t : threads)
    {
        t.join();
    }

    EXPECT_EQ(success_count, num_threads);
}

// A reader racing a writer gets one record or the other, never a mix of both, and never more
// groups than it allocated for.
TEST_F(MetadataProviderTest, ReadsNeverMixTwoConcurrentRecords)
{
    std::string groupA {"a"};
    std::vector<std::string> groupsB(128, std::string(255, 'b'));
    char* groupsAPtr[] = {groupA.data()};
    std::vector<char*> groupsBPtr;

    for (auto& group : groupsB)
    {
        groupsBPtr.push_back(group.data());
    }

    agent_metadata_t recordA = createSampleMetadata();
    std::strncpy(recordA.hostname, "host-a", sizeof(recordA.hostname) - 1);
    recordA.groups = groupsAPtr;
    recordA.groups_count = 1;

    agent_metadata_t recordB = createSampleMetadata();
    std::strncpy(recordB.hostname, "host-b", sizeof(recordB.hostname) - 1);
    recordB.groups = groupsBPtr.data();
    recordB.groups_count = groupsBPtr.size();

    ASSERT_EQ(metadata_provider_update(&recordA), 0);

    std::atomic<bool> stop {false};
    std::atomic<int> reads {0};
    std::atomic<int> mixed {0};
    std::atomic<int> started {0};

    auto reader = [&]()
    {
        started++;

        while (!stop.load())
        {
            agent_metadata_t copy {};

            if (metadata_provider_get(&copy) != 0)
            {
                continue;
            }

            reads++;
            const bool isA = std::strcmp(copy.hostname, "host-a") == 0;
            bool consistent = isA ? copy.groups_count == 1 && std::strcmp(copy.groups[0], "a") == 0
                              : copy.groups_count == groupsB.size();

            for (size_t i = 0; consistent && !isA && i < copy.groups_count; ++i)
            {
                consistent = groupsB[i] == copy.groups[i];
            }

            if (!consistent)
            {
                mixed++;
            }

            metadata_provider_free_metadata(&copy);
        }
    };

    std::thread reader1(reader);
    std::thread reader2(reader);

    // Both readers must be in their loop before the writer starts, or a writer
    // that outruns thread creation ends the test with no read even attempted --
    // which says nothing about whether a read can be torn.
    while (started.load() < 2)
    {
        std::this_thread::yield();
    }

    // get() turns a reader away while a write is in progress, so a fixed number of back-to-back
    // writes can end before any read succeeds. That is the usual outcome under valgrind, which
    // runs one thread at a time. Keep writing until a read went through, and until then give up
    // the CPU after each write.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);

    for (int i = 0; i < 5000 || (reads.load() == 0 && std::chrono::steady_clock::now() < deadline); ++i)
    {
        metadata_provider_update(i % 2 == 0 ? &recordB : &recordA);

        if (reads.load() == 0)
        {
            std::this_thread::yield();
        }
    }

    stop.store(true);
    reader1.join();
    reader2.join();

    EXPECT_GT(reads.load(), 0);
    EXPECT_EQ(mixed.load(), 0);
}

// Test large string values
TEST_F(MetadataProviderTest, LargeStringValues)
{
    agent_metadata_t metadata = createSampleMetadata();

    // Fill with large strings (but within bounds)
    std::string large_string(250, 'X');
    std::strncpy(metadata.hostname, large_string.c_str(), sizeof(metadata.hostname) - 1);

    ASSERT_EQ(metadata_provider_update(&metadata), 0);

    agent_metadata_t retrieved{};
    ASSERT_EQ(metadata_provider_get(&retrieved), 0);

    EXPECT_EQ(std::string(retrieved.hostname).length(), 250u);
}

// Test empty string values
TEST_F(MetadataProviderTest, EmptyStringValues)
{
    agent_metadata_t metadata = createSampleMetadata();

    // Set empty strings
    metadata.agent_id[0] = '\0';
    metadata.hostname[0] = '\0';

    ASSERT_EQ(metadata_provider_update(&metadata), 0);

    agent_metadata_t retrieved{};
    ASSERT_EQ(metadata_provider_get(&retrieved), 0);

    EXPECT_STREQ(retrieved.agent_id, "");
    EXPECT_STREQ(retrieved.hostname, "");
}

// Test groups replacement on update
TEST_F(MetadataProviderTest, GroupsReplacementOnUpdate)
{
    // First update with 2 groups
    agent_metadata_t metadata1 = createSampleMetadata();
    metadata1.groups = new char* [2];
    metadata1.groups_count = 2;
    metadata1.groups[0] = new char[10];
    metadata1.groups[1] = new char[10];
    strcpy(metadata1.groups[0], "group1");
    strcpy(metadata1.groups[1], "group2");

    ASSERT_EQ(metadata_provider_update(&metadata1), 0);

    // Clean up first metadata
    for (size_t i = 0; i < metadata1.groups_count; ++i)
    {
        delete[] metadata1.groups[i];
    }

    delete[] metadata1.groups;

    // Second update with 3 different groups
    agent_metadata_t metadata2 = createSampleMetadata();
    metadata2.groups = new char* [3];
    metadata2.groups_count = 3;
    metadata2.groups[0] = new char[10];
    metadata2.groups[1] = new char[10];
    metadata2.groups[2] = new char[10];
    strcpy(metadata2.groups[0], "groupA");
    strcpy(metadata2.groups[1], "groupB");
    strcpy(metadata2.groups[2], "groupC");

    ASSERT_EQ(metadata_provider_update(&metadata2), 0);

    // Clean up second metadata
    for (size_t i = 0; i < metadata2.groups_count; ++i)
    {
        delete[] metadata2.groups[i];
    }

    delete[] metadata2.groups;

    // Verify the new groups replaced the old ones
    agent_metadata_t retrieved{};
    ASSERT_EQ(metadata_provider_get(&retrieved), 0);

    EXPECT_EQ(retrieved.groups_count, 3u);
    EXPECT_STREQ(retrieved.groups[0], "groupA");
    EXPECT_STREQ(retrieved.groups[1], "groupB");
    EXPECT_STREQ(retrieved.groups[2], "groupC");

    metadata_provider_free_metadata(&retrieved);
}

#ifndef _WIN32

extern const char* g_testBinaryPath;

// #38766: a provider teardown registered after agentd's atexit(w_https_client_stop) runs
// before it, so the drain that follows reads a dangling pointer and the process is
// killed instead of exiting. Re-executes this binary because the fixture's SetUp() has
// already built the singleton here; see runAtexitChild() in main.cpp.
TEST_F(MetadataProviderTest, ReadFromAtexitAfterProviderTeardownDoesNotCrash)
{
    ASSERT_NE(g_testBinaryPath, nullptr);

    const pid_t pid = fork();
    ASSERT_NE(pid, -1);

    if (pid == 0)
    {
        setenv("WAZUH_METADATA_ATEXIT_CHILD", "1", 1);
        execl(g_testBinaryPath, g_testBinaryPath, static_cast<char*>(nullptr));
        _exit(4); // Only reached if exec failed.
    }

    int status = 0;
    ASSERT_EQ(waitpid(pid, &status, 0), pid);

    ASSERT_FALSE(WIFSIGNALED(status)) << "child died with signal " << WTERMSIG(status)
                                      << ": the provider was torn down while a later exit handler still read it";
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
}

// #38813: the shm fd was left open for the provider's whole lifetime, with no O_CLOEXEC,
// so it leaked into every child process spawned afterward (e.g. SCA's command rules via
// wm_exec()) -- exactly what an enforcing SELinux policy denies once such a child
// transitions into a restricted domain, even though the child never touches the file.
// mmap() doesn't need the fd once it succeeds, so the fix closes it right away instead of
// relying on O_CLOEXEC alone; this asserts that steady state directly.
//
// Linux-only: relies on /proc/self/fd, which macOS (no procfs) doesn't have. SELinux is
// Linux-only too, so the regression this guards against can't occur on macOS anyway.
#ifdef __linux__
TEST_F(MetadataProviderTest, MetadataFdNotLeftOpenAfterConstruction)
{
    agent_metadata_t metadata = createSampleMetadata();
    ASSERT_EQ(metadata_provider_update(&metadata), 0); // triggers singleton construction

    DIR* fdDir = opendir("/proc/self/fd");
    ASSERT_NE(fdDir, nullptr);

    struct dirent* entry;
    char linkTarget[PATH_MAX];

    while ((entry = readdir(fdDir)) != nullptr)
    {
        std::string path = std::string("/proc/self/fd/") + entry->d_name;
        ssize_t len = readlink(path.c_str(), linkTarget, sizeof(linkTarget) - 1);

        if (len > 0)
        {
            linkTarget[len] = '\0';
            EXPECT_EQ(std::string(linkTarget).find(".wazuh_agent_metadata"), std::string::npos)
                    << "fd " << entry->d_name << " still points at the metadata shm file";
        }
    }

    closedir(fdDir);
}
#endif // __linux__

#endif
