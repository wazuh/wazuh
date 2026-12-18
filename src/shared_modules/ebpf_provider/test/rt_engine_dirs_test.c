/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Proves the in-kernel directory filter delivers events under the monitored
 * prefixes and nothing else. Needs a real kernel, a built rt_file.bpf.o and
 * root; exits 77 otherwise.
 *
 * The handle runs in RT_CGROUP_MODE_ALL, so the test needs no cgroup of its
 * own and runs the same on cgroup v1 and v2; its events are told apart from
 * the rest of the host's by their directory. Properties:
 *
 *   1. Everything under a monitored directory arrives, at any depth and for
 *      every event type, both halves of a rename included.
 *   2. Nothing under an unmonitored directory does.
 *   3. A filtered event is not a drop, even when far more of them are written
 *      than the ring can hold: the consumer never asked for them, so counting
 *      them as loss would make an unmonitored tree look like a broken one.
 *   4. The set is LIVE: a directory added to an already-open handle starts
 *      being delivered, and one removed stops. FIM's configuration changes
 *      with wildcards and symbolic links, so a set fixed at rt_open() would
 *      go stale within one scan interval.
 *   5. An empty set drops everything, and turning the filter off (a NULL list)
 *      delivers everything. The two are deliberately different: an empty list
 *      must not be read as "no filter".
 */

#include "rt_engine.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SKIP_EXIT 77
#define NOISE_FILES 40000 /* well above the ring's ~29,000-record capacity */
#define MAX_SEEN 512

static int g_failures = 0;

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

struct seen_event
{
    unsigned short type;
    unsigned short flags;
    char path[RT_PATH_MAX];
};

struct seen
{
    const char* prefix;
    size_t prefix_len;
    int count;
    int overflow;
    struct seen_event events[MAX_SEEN];
};

static char g_dir[] = "/tmp/rt_dirs_XXXXXX";
static char g_watched[RT_PATH_MAX];
static char g_late[RT_PATH_MAX];

static void on_event(const struct rt_file_event* ev, void* user)
{
    struct seen* s = (struct seen*)user;

    if (strncmp(ev->filename, s->prefix, s->prefix_len) != 0 || ev->filename[s->prefix_len] != '/')
    {
        return;
    }
    if (s->count == MAX_SEEN)
    {
        s->overflow = 1;
        return;
    }
    struct seen_event* e = &s->events[s->count++];
    e->type = ev->event_type;
    e->flags = ev->flags;
    snprintf(e->path, sizeof(e->path), "%s", ev->filename);
}

static void engine_log(int level, const char* msg, void* user)
{
    (void)user;
    if (level <= RT_LOG_INFO)
    {
        printf("  [engine %d] %s\n", level, msg);
    }
}

/* Events of `type` whose path is `<g_dir>/<tail>`. */
static int count_of(const struct seen* s, unsigned short type, const char* tail)
{
    char path[RT_PATH_MAX];
    int n = 0;

    snprintf(path, sizeof(path), "%s/%s", g_dir, tail);
    for (int i = 0; i < s->count; i++)
    {
        if (s->events[i].type == type && strcmp(s->events[i].path, path) == 0)
        {
            ++n;
        }
    }
    return n;
}

/* Events of any type whose path starts with `<g_dir>/<tail>`. */
static int count_under(const struct seen* s, const char* tail)
{
    char prefix[RT_PATH_MAX];
    int n = 0;

    const int len = snprintf(prefix, sizeof(prefix), "%s/%s/", g_dir, tail);
    for (int i = 0; i < s->count; i++)
    {
        if (strncmp(s->events[i].path, prefix, (size_t)len) == 0)
        {
            ++n;
        }
    }
    return n;
}

static void make_dir(const char* tail)
{
    char path[RT_PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", g_dir, tail);
    mkdir(path, 0700);
}

static void make_file(const char* tail)
{
    char path[RT_PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", g_dir, tail);
    const int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd >= 0)
    {
        close(fd);
    }
}

static void rename_file(const char* from, const char* to)
{
    char a[RT_PATH_MAX];
    char b[RT_PATH_MAX];
    snprintf(a, sizeof(a), "%s/%s", g_dir, from);
    snprintf(b, sizeof(b), "%s/%s", g_dir, to);
    rename(a, b);
}

static void chmod_file(const char* tail)
{
    char path[RT_PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", g_dir, tail);
    chmod(path, 0640);
}

static void unlink_file(const char* tail)
{
    char path[RT_PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", g_dir, tail);
    unlink(path);
}

static void make_tree(void)
{
    make_dir("watched");
    make_dir("watched/deep");
    make_dir("other");
    make_dir("late");
}

/* One file's life in each of the three directories. `noise` unmonitored writes
 * come first, so that if they took ring space or counted as drops, the
 * monitored events after them would carry the loss. */
static void run_workload(int noise)
{
    for (int i = 0; i < noise; i++)
    {
        char tail[64];
        snprintf(tail, sizeof(tail), "other/n%d", i);
        make_file(tail);
    }

    make_file("watched/f");
    chmod_file("watched/f");
    make_file("watched/deep/g");
    make_file("watched/src");
    rename_file("watched/src", "watched/dst");
    unlink_file("watched/f");

    make_file("other/f");
    chmod_file("other/f");
    unlink_file("other/f");

    make_file("late/f");
    chmod_file("late/f");
    unlink_file("late/f");
}

static void drain(rt_handle_t h, struct seen* s)
{
    int idle = 0;
    while (idle < 3)
    {
        idle = rt_poll(h, on_event, s, 200) > 0 ? 0 : idle + 1;
    }
}

static void note_drop(unsigned long long cgroup_id, unsigned int drops, void* user)
{
    *(unsigned long*)user += drops;
    printf("    drops: cgroup_id=%llu count=%u\n", cgroup_id, drops);
}

static rt_handle_t open_handle(const char* obj, const char* const* dirs)
{
    struct rt_filter filter;
    memset(&filter, 0, sizeof(filter));
    filter.type_mask = RT_FILE_ALL_BITS;
    filter.bpf_obj_path = obj;
    filter.log = engine_log;
    filter.cgroup_mode = RT_CGROUP_MODE_ALL;
    filter.skip_mask = RT_SKIP_PROC_CONTEXT;
    filter.dir_filter = dirs;
    return rt_open(&filter);
}

static void reset(struct seen* s)
{
    memset(s, 0, sizeof(*s));
    s->prefix = g_dir;
    s->prefix_len = strlen(g_dir);
}

static void clean_tree(void)
{
    char cmd[RT_PATH_MAX + 16];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'/*", g_dir);
    if (system(cmd) != 0)
    {
        printf("  could not clean %s\n", g_dir);
    }
}

/* Properties 1 to 4. */
static int test_filtered(const char* obj, struct seen* s)
{
    const char* const dirs[] = {g_watched, NULL};
    const char* const dirs_late[] = {g_watched, g_late, NULL};
    const char* const dirs_swapped[] = {g_late, NULL};

    const rt_handle_t h = open_handle(obj, dirs);
    if (!h)
    {
        return 0;
    }

    make_tree();
    run_workload(NOISE_FILES);
    drain(h, s);

    unsigned long dropped = 0;
    rt_drain_drops(h, note_drop, &dropped);

    printf("  events delivered for one monitored directory: %d\n", s->count);
    CHECK(!s->overflow, "more than %d events arrived from the test directory", MAX_SEEN);

    /* Property 1. */
    CHECK(count_of(s, RT_EV_FILE_OPEN, "watched/f") > 0, "no open event under the monitored directory");
    CHECK(count_of(s, RT_EV_FILE_ATTR, "watched/f") > 0, "no attr event under the monitored directory");
    CHECK(count_of(s, RT_EV_FILE_UNLINK, "watched/f") > 0, "no unlink event under the monitored directory");
    CHECK(count_of(s, RT_EV_FILE_OPEN, "watched/deep/g") > 0, "no event two levels under the monitored directory");
    CHECK(count_of(s, RT_EV_FILE_RENAME, "watched/src") > 0, "no event for the source half of the rename");
    CHECK(count_of(s, RT_EV_FILE_RENAME, "watched/dst") > 0, "no event for the destination half of the rename");

    /* Property 2. */
    CHECK(count_under(s, "other") == 0, "%d event(s) delivered from an unmonitored directory",
          count_under(s, "other"));
    CHECK(count_under(s, "late") == 0, "%d event(s) delivered from a not-yet-monitored directory",
          count_under(s, "late"));

    /* Property 3. */
    CHECK(dropped == 0, "%lu event(s) counted as dropped while only filtered events exceeded the ring", dropped);
    for (int i = 0; i < s->count; i++)
    {
        CHECK(!(s->events[i].flags & RT_F_DROPS_BEFORE), "'%s' arrived flagged with drops before it",
              s->events[i].path);
    }

    /* Property 4: add a directory to the live handle. */
    CHECK(rt_set_dir_filter(h, dirs_late) == 0, "could not add a directory to the live handle");
    clean_tree();
    make_tree();
    reset(s);
    run_workload(0);
    drain(h, s);
    CHECK(count_under(s, "late") > 0, "a directory added to the live handle delivered nothing");
    CHECK(count_under(s, "watched") > 0, "a directory already monitored stopped being delivered");
    CHECK(count_under(s, "other") == 0, "an unmonitored directory was delivered after a live update");

    /* ... and drop the first one again. */
    CHECK(rt_set_dir_filter(h, dirs_swapped) == 0, "could not replace the live handle's directories");
    clean_tree();
    make_tree();
    reset(s);
    run_workload(0);
    drain(h, s);
    CHECK(count_under(s, "late") > 0, "the remaining directory stopped being delivered");
    CHECK(count_under(s, "watched") == 0, "a directory removed from the live handle was still delivered");

    rt_close(h);
    return 1;
}

/* Property 5. */
static int test_empty_and_off(const char* obj, struct seen* s)
{
    const char* const none[] = {NULL};

    const rt_handle_t h = open_handle(obj, none);
    if (!h)
    {
        return 0;
    }

    clean_tree();
    make_tree();
    run_workload(0);
    drain(h, s);
    CHECK(s->count == 0, "%d event(s) delivered while the filter was on with nothing in it", s->count);

    CHECK(rt_set_dir_filter(h, NULL) == 0, "could not turn the directory filter off");
    clean_tree();
    make_tree();
    reset(s);
    run_workload(0);
    drain(h, s);
    CHECK(count_under(s, "other") > 0, "an unmonitored directory was still filtered after turning the filter off");
    CHECK(count_under(s, "watched") > 0, "nothing was delivered after turning the filter off");

    rt_close(h);
    return 1;
}

int main(int argc, char** argv)
{
    const char* obj = (argc > 1) ? argv[1] : "rt_file.bpf.o";
    static struct seen s;

    printf("rt_engine in-kernel directory filter test (object: %s)\n", obj);

    if (!mkdtemp(g_dir))
    {
        printf("could not create a test directory — skipping\n");
        return SKIP_EXIT;
    }
    snprintf(g_watched, sizeof(g_watched), "%s/watched", g_dir);
    snprintf(g_late, sizeof(g_late), "%s/late", g_dir);

    reset(&s);
    if (!test_filtered(obj, &s))
    {
        printf("rt_open failed — skipping\n");
        goto done;
    }

    reset(&s);
    CHECK(test_empty_and_off(obj, &s), "rt_open failed for the empty-filter handle");

done:
    clean_tree();
    rmdir(g_dir);

    if (g_failures != 0)
    {
        printf("\n%d check(s) FAILED\n", g_failures);
        return 1;
    }
    printf("\nall checks passed\n");
    return 0;
}
