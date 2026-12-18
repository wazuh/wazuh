/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * decode_packed() is the only place that parses a record whose length the
 * kernel chose, so it is the only place where a malformed or truncated sample
 * could be walked past the end of. It is static, and deliberately so -- no
 * consumer has any business calling it -- so this test includes the engine's
 * translation unit rather than linking rt_engine.o, and therefore must not be
 * linked against it.
 */
#include "../src/rt_engine.c"

#include <stdio.h>

static int g_failures;
#define CHECK(cond, ...)                                                                                             \
    do                                                                                                               \
    {                                                                                                                \
        if (!(cond))                                                                                                 \
        {                                                                                                            \
            ++g_failures;                                                                                            \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                                                              \
            printf(__VA_ARGS__);                                                                                     \
            printf("\n");                                                                                            \
        }                                                                                                            \
    } while (0)

/* Builds a record the way the BPF program does: the three paths NUL-terminated
 * back to back, and only the used part of paths[] counted. */
static size_t pack(struct rt_file_event_packed* ev, const char* filename, const char* cwd, const char* parent_cwd)
{
    size_t off = 0;
    memset(ev, 0, sizeof(*ev));
    ev->abi_major = RT_ABI_MAJOR;

    const char* const paths[3] = {filename, cwd, parent_cwd};
    for (int i = 0; i < 3; ++i)
    {
        const size_t len = strlen(paths[i]);
        memcpy(ev->paths + off, paths[i], len + 1);
        off += len + 1;
    }
    return RT_PACKED_HEAD_SIZE + off;
}

static void test_round_trip(void)
{
    struct rt_file_event_packed ev;
    struct rt_file_event out;

    const size_t size = pack(&ev, "/etc/passwd", "/root", "/");
    ev.pid = 4242;
    ev.event_type = RT_EV_FILE_ATTR;
    ev.inode = 99;
    ev.login_uid = 1000;
    snprintf(ev.comm, sizeof(ev.comm), "%s", "touch");
    snprintf(ev.parent_comm, sizeof(ev.parent_comm), "%s", "bash");

    CHECK(decode_packed(&ev, size, &out) == 0, "a well-formed record was refused");
    CHECK(strcmp(out.filename, "/etc/passwd") == 0, "filename decoded as '%s'", out.filename);
    CHECK(strcmp(out.cwd, "/root") == 0, "cwd decoded as '%s'", out.cwd);
    CHECK(strcmp(out.parent_cwd, "/") == 0, "parent_cwd decoded as '%s'", out.parent_cwd);
    CHECK(strcmp(out.comm, "touch") == 0, "comm decoded as '%s'", out.comm);
    CHECK(strcmp(out.parent_comm, "bash") == 0, "parent_comm decoded as '%s'", out.parent_comm);
    CHECK(out.pid == 4242 && out.inode == 99 && out.login_uid == 1000 && out.event_type == RT_EV_FILE_ATTR,
          "a scalar did not survive the decode");

    /* The whole point of packing: this record is a fraction of the fixed one. */
    CHECK(size < sizeof(struct rt_file_event) / 8, "a short record still cost %zu bytes", size);
}

/* RT_SKIP_PROC_CONTEXT makes both cwd fields empty; they must still arrive as
 * empty strings rather than as whatever the previous event left behind. */
static void test_empty_proc_context(void)
{
    struct rt_file_event_packed ev;
    struct rt_file_event out;

    memset(&out, 0xAA, sizeof(out));
    const size_t size = pack(&ev, "/tmp/x", "", "");

    CHECK(decode_packed(&ev, size, &out) == 0, "a record with empty cwd fields was refused");
    CHECK(strcmp(out.filename, "/tmp/x") == 0, "filename decoded as '%s'", out.filename);
    CHECK(out.cwd[0] == '\0', "cwd was not emptied");
    CHECK(out.parent_cwd[0] == '\0', "parent_cwd was not emptied");
    CHECK(size == RT_PACKED_HEAD_SIZE + strlen("/tmp/x") + 3, "empty paths cost more than one byte each");
}

static void test_malformed_is_refused(void)
{
    struct rt_file_event_packed ev;
    struct rt_file_event out;

    const size_t size = pack(&ev, "/a", "/b", "/c");

    CHECK(decode_packed(&ev, RT_PACKED_MIN_SIZE - 1, &out) != 0, "a record shorter than the head was accepted");
    CHECK(decode_packed(&ev, sizeof(ev) + 1, &out) != 0, "a record longer than the struct was accepted");

    /* Cut the record so the last path loses its NUL. */
    CHECK(decode_packed(&ev, size - 1, &out) != 0, "a truncated last path was accepted");

    /* Only two of the three strings fit in the length claimed. */
    CHECK(decode_packed(&ev, RT_PACKED_HEAD_SIZE + 3, &out) != 0, "a record missing a path was accepted");

    /* No NUL anywhere in the paths area. */
    memset(ev.paths, 'x', sizeof(ev.paths));
    CHECK(decode_packed(&ev, sizeof(ev), &out) != 0, "an unterminated record was accepted");
}

int main(void)
{
    printf("rt_engine packed-record decode tests\n");
    test_round_trip();
    test_empty_proc_context();
    test_malformed_is_refused();

    if (g_failures)
    {
        printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("all decode checks passed\n");
    return 0;
}
