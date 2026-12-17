/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Proves that a process-only handle reports a cgroup's process starts, new
 * programs and ends, once each, in order, with the process's pid and age:
 * a fork that runs a program, a process that lives and ends, one that
 * replaces its own program, a thread that runs a program, and a process
 * created outside the cgroup that joins it and runs a program, as a container
 * runtime does. Threads starting and ending must stay silent, and so must a
 * second cgroup that is not allowlisted.
 *
 * Needs a real kernel, a built rt_file.bpf.o and root; exits 77 otherwise.
 */

#include "rt_engine.h"

#include "cgroup_host_mode.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SKIP_EXIT 77
#define MAX_EVENTS 256
#define MS 1000000ULL
/* How long a process lives before it ends or runs a new program, and the
 * slack allowed above it: a loaded VM can be slow to schedule. */
#define LIVE_MS 1200
#define SLACK_MS 3000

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

struct seen
{
    unsigned int pid;
    unsigned char kind;
    unsigned long long age_ns;
    char comm[RT_COMM_MAX];
};

struct counts
{
    unsigned long long allowed_cgroup;
    unsigned long long denied_cgroup;
    struct seen allowed[MAX_EVENTS];
    unsigned int allowed_count;
    unsigned long denied_events;
    unsigned long other_events;
};

static const char* kind_name(unsigned char kind)
{
    return kind == RT_PROCESS_FORK ? "fork" : kind == RT_PROCESS_EXEC ? "exec" : kind == RT_PROCESS_EXIT ? "exit" : "?";
}

static void on_process(const struct rt_process_event* ev, void* user)
{
    struct counts* c = (struct counts*)user;
    if (ev->cgroup_id == c->allowed_cgroup)
    {
        if (c->allowed_count < MAX_EVENTS)
        {
            struct seen* s = &c->allowed[c->allowed_count];
            s->pid = ev->pid;
            s->kind = ev->kind;
            s->age_ns = ev->age_ns;
            memcpy(s->comm, ev->comm, sizeof(s->comm));
            s->comm[RT_COMM_MAX - 1] = '\0';
        }
        ++c->allowed_count;
        printf("    %s pid %u (%.*s), age %llu ms\n", kind_name(ev->kind), ev->pid, RT_COMM_MAX, ev->comm,
               ev->age_ns / MS);
    }
    else if (ev->cgroup_id == c->denied_cgroup)
    {
        ++c->denied_events;
    }
}

static void on_other(const void* ev, void* user)
{
    (void)ev;
    ++((struct counts*)user)->other_events;
}

static void on_file(const struct rt_file_event* ev, void* user)
{
    on_other(ev, user);
}

static void on_socket(const struct rt_socket_event* ev, void* user)
{
    on_other(ev, user);
}

static void engine_log(int level, const char* msg, void* user)
{
    (void)user;
    if (level <= RT_LOG_INFO)
    {
        printf("  [engine %d] %s\n", level, msg);
    }
}

static unsigned long long make_cgroup(const char* path)
{
    if (mkdir(path, 0755) != 0)
    {
        return 0;
    }
    struct stat st;
    if (stat(path, &st) != 0)
    {
        rmdir(path);
        return 0;
    }
    return (unsigned long long)st.st_ino;
}

static int join_cgroup(const char* path)
{
    char procs[512];
    snprintf(procs, sizeof(procs), "%s/cgroup.procs", path);
    FILE* f = fopen(procs, "w");
    if (!f)
    {
        return 0;
    }
    fprintf(f, "%d\n", (int)getpid());
    return fclose(f) == 0;
}

static void sleep_ms(unsigned int ms)
{
    const struct timespec ts = {(time_t)(ms / 1000), (long)(ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static void run_true(void)
{
    execl("/bin/true", "true", (char*)NULL);
    _exit(3);
}

/* 0 when `pid` was started and exited with status 0. */
static int wait_ok(pid_t pid)
{
    int status = 0;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

static void* thread_exits(void* unused)
{
    (void)unused;
    return NULL;
}

static void* thread_execs(void* unused)
{
    (void)unused;
    sleep_ms(300);
    run_true();
    return NULL;
}

/* The scenarios. Each runs in a child of the test, which is in the test's own
 * cgroup; `cg` is the cgroup the scenario's processes are placed in. */
enum scenario
{
    FORK_EXEC,    /* joins, forks a child that runs a program */
    LIVES,        /* joins, lives LIVE_MS, exits */
    REPLACES,     /* joins, lives LIVE_MS, runs a new program */
    THREADS,      /* joins, three threads start and end, then a fourth runs a program */
    JOINS_LATER,  /* forks a child that joins and runs a program, as a runtime does */
};

static int run_scenario(enum scenario which, const char* cg)
{
    if (which != JOINS_LATER && !join_cgroup(cg))
    {
        return 2;
    }
    switch (which)
    {
        case FORK_EXEC:
        {
            const pid_t child = fork();
            if (child == 0)
            {
                run_true();
            }
            return wait_ok(child);
        }
        case LIVES: sleep_ms(LIVE_MS); return 0;
        case REPLACES: sleep_ms(LIVE_MS); run_true(); return 3;
        case THREADS:
        {
            pthread_t t[3];
            for (int i = 0; i < 3; ++i)
            {
                if (pthread_create(&t[i], NULL, thread_exits, NULL) != 0)
                {
                    return 4;
                }
            }
            for (int i = 0; i < 3; ++i)
            {
                pthread_join(t[i], NULL);
            }
            pthread_t runner;
            if (pthread_create(&runner, NULL, thread_execs, NULL) != 0)
            {
                return 4;
            }
            pthread_join(runner, NULL); /* never returns: the exec replaces the process */
            return 5;
        }
        case JOINS_LATER:
        {
            const pid_t child = fork();
            if (child == 0)
            {
                if (!join_cgroup(cg))
                {
                    _exit(2);
                }
                run_true();
            }
            return wait_ok(child);
        }
    }
    return 6;
}

static void drain(rt_handle_t h, struct counts* c, int rounds)
{
    const struct rt_sinks sinks = {on_file, on_socket, on_process};
    for (int i = 0; i < rounds; ++i)
    {
        rt_poll_events(h, &sinks, c, 200);
    }
}

/* Runs one scenario and drains around it. Returns its pid, or 0 when it failed. */
static pid_t run_in(rt_handle_t h, struct counts* c, enum scenario which, const char* cg)
{
    fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0)
    {
        _exit(run_scenario(which, cg));
    }
    drain(h, c, 2);
    const int failed = wait_ok(pid);
    drain(h, c, 3);
    return failed ? 0 : pid;
}

/* The allowlisted records of one scenario: those from index `from` on. */
struct window
{
    const struct counts* c;
    unsigned int from;
    unsigned int to;
};

static unsigned int count_kind(struct window w, unsigned int pid, unsigned char kind)
{
    unsigned int n = 0;
    for (unsigned int i = w.from; i < w.to && i < MAX_EVENTS; ++i)
    {
        n += w.c->allowed[i].pid == pid && w.c->allowed[i].kind == kind;
    }
    return n;
}

static const struct seen* first_of(struct window w, unsigned int pid, unsigned char kind)
{
    for (unsigned int i = w.from; i < w.to && i < MAX_EVENTS; ++i)
    {
        if (w.c->allowed[i].pid == pid && w.c->allowed[i].kind == kind)
        {
            return &w.c->allowed[i];
        }
    }
    return NULL;
}

/* The pid of the first record of `kind` whose pid is not `except`, or 0. */
static unsigned int other_pid(struct window w, unsigned int except, unsigned char kind)
{
    for (unsigned int i = w.from; i < w.to && i < MAX_EVENTS; ++i)
    {
        if (w.c->allowed[i].pid != except && w.c->allowed[i].kind == kind)
        {
            return w.c->allowed[i].pid;
        }
    }
    return 0;
}

static int age_between(const struct seen* s, unsigned long long low_ms, unsigned long long high_ms)
{
    return s && s->age_ns >= low_ms * MS && s->age_ns <= high_ms * MS;
}

int main(int argc, char** argv)
{
    const char* obj = (argc > 1) ? argv[1] : "rt_file.bpf.o";
    char cg_allow[512];
    char cg_deny[512];

    printf("rt_engine process test (object: %s)\n", obj);

    /* Cgroup placement as in rt_engine_filter_test.c. */
    const wz_cgroup_mode_t mode = wz_cgroup_mode();
    const char* controller = NULL;
    int subsys = -1;
    if (wz_cgroup_mode_has_usable_cgroup_id(mode))
    {
        const char* root = (mode == WZ_CGROUP_MODE_HYBRID) ? "/sys/fs/cgroup/unified" : "/sys/fs/cgroup";
        snprintf(cg_allow, sizeof(cg_allow), "%s/rt_proc_allow", root);
        snprintf(cg_deny, sizeof(cg_deny), "%s/rt_proc_deny", root);
    }
    else
    {
        subsys = wz_cgroup_v1_select_subsys(&controller);
        if (subsys < 0 || controller == NULL)
        {
            printf("no controller on this host can identify a container (%s) — skipping\n",
                   wz_cgroup_mode_name(mode));
            return SKIP_EXIT;
        }
        snprintf(cg_allow, sizeof(cg_allow), "/sys/fs/cgroup/%s/rt_proc_allow", controller);
        snprintf(cg_deny, sizeof(cg_deny), "/sys/fs/cgroup/%s/rt_proc_deny", controller);
    }

    const unsigned long long inode_allow = make_cgroup(cg_allow);
    const unsigned long long inode_deny = make_cgroup(cg_deny);
    if (inode_allow == 0 || inode_deny == 0)
    {
        printf("could not create test cgroups (need root) — skipping\n");
        rmdir(cg_allow);
        rmdir(cg_deny);
        return SKIP_EXIT;
    }

    struct rt_filter filter;
    memset(&filter, 0, sizeof(filter));
    filter.type_mask = RT_PROCESS_BIT;
    filter.bpf_obj_path = obj;
    filter.log = engine_log;
    filter.cgroup_mode = RT_CGROUP_MODE_ALLOWLIST;

    const rt_handle_t h = rt_open(&filter);
    int usable = h != NULL;
    if (usable && subsys >= 0 && rt_set_cgroup_v1_subsys(h, controller, (unsigned int)subsys) != 0)
    {
        usable = 0;
    }
    if (usable && rt_cgroup_id_is_usable(h) == 0)
    {
        usable = 0;
    }
    if (!usable)
    {
        printf("no usable process-only handle — skipping\n");
        rt_close(h);
        rmdir(cg_allow);
        rmdir(cg_deny);
        return SKIP_EXIT;
    }
    CHECK(rt_allow_cgroup(h, inode_allow) == 0, "rt_allow_cgroup failed");

    static struct counts c;
    memset(&c, 0, sizeof(c));
    c.allowed_cgroup = inode_allow;
    c.denied_cgroup = inode_deny;

    /* A fork that runs a program: fork, exec and exit of the child, in that
     * order, and the scenario process's own exit. */
    printf("  fork, then exec:\n");
    struct window w = {&c, c.allowed_count, 0};
    const pid_t fork_exec = run_in(h, &c, FORK_EXEC, cg_allow);
    w.to = c.allowed_count;
    CHECK(fork_exec != 0, "the fork-and-exec scenario failed, so its checks prove nothing");
    const unsigned int child = other_pid(w, (unsigned int)fork_exec, RT_PROCESS_FORK);
    CHECK(child != 0, "no fork record for the scenario's child");
    CHECK(count_kind(w, child, RT_PROCESS_FORK) == 1 && count_kind(w, child, RT_PROCESS_EXEC) == 1 &&
              count_kind(w, child, RT_PROCESS_EXIT) == 1,
          "child %u: expected one fork, one exec and one exit", child);
    const struct seen* f = first_of(w, child, RT_PROCESS_FORK);
    const struct seen* e = first_of(w, child, RT_PROCESS_EXEC);
    const struct seen* x = first_of(w, child, RT_PROCESS_EXIT);
    CHECK(f && e && x && f < e && e < x, "child %u: fork, exec and exit out of order", child);
    CHECK(f && f->age_ns == 0, "a fork record carries an age");
    CHECK(e && strcmp(e->comm, "true") == 0, "the exec record names '%s', not the new program", e ? e->comm : "");
    CHECK(age_between(x, 0, SLACK_MS), "child %u: exit age out of range", child);
    CHECK(count_kind(w, (unsigned int)fork_exec, RT_PROCESS_EXIT) == 1, "scenario %d: expected one exit",
          (int)fork_exec);
    CHECK(count_kind(w, (unsigned int)fork_exec, RT_PROCESS_FORK) == 0,
          "a fork from outside the allowlisted cgroup was reported");

    /* A process that lives, then exits: its age at exit is its lifetime. */
    printf("  lives %d ms:\n", LIVE_MS);
    w.from = c.allowed_count;
    const pid_t lives = run_in(h, &c, LIVES, cg_allow);
    w.to = c.allowed_count;
    CHECK(lives != 0, "the long-lived scenario failed");
    CHECK(w.to - w.from == 1 && count_kind(w, (unsigned int)lives, RT_PROCESS_EXIT) == 1,
          "a process that only lived: expected exactly its exit, got %u record(s)", w.to - w.from);
    CHECK(age_between(first_of(w, (unsigned int)lives, RT_PROCESS_EXIT), LIVE_MS, LIVE_MS + SLACK_MS),
          "exit age is not the process's lifetime");

    /* A process that replaces its own program: the exec keeps the pid and
     * the age. */
    printf("  replaces its program after %d ms:\n", LIVE_MS);
    w.from = c.allowed_count;
    const pid_t replaces = run_in(h, &c, REPLACES, cg_allow);
    w.to = c.allowed_count;
    CHECK(replaces != 0, "the replacing scenario failed");
    CHECK(count_kind(w, (unsigned int)replaces, RT_PROCESS_EXEC) == 1 &&
              count_kind(w, (unsigned int)replaces, RT_PROCESS_EXIT) == 1 && w.to - w.from == 2,
          "a process that replaced its program: expected one exec and one exit, got %u record(s)", w.to - w.from);
    CHECK(age_between(first_of(w, (unsigned int)replaces, RT_PROCESS_EXEC), LIVE_MS, LIVE_MS + SLACK_MS),
          "exec age does not count from the process's start");

    /* Threads: none of their starts or ends is reported, and a thread that
     * runs a program is reported as the process, with the process's age. */
    printf("  threads, then a thread runs a program:\n");
    w.from = c.allowed_count;
    const pid_t threads = run_in(h, &c, THREADS, cg_allow);
    w.to = c.allowed_count;
    CHECK(threads != 0, "the threads scenario failed");
    CHECK(w.to - w.from == 2 && count_kind(w, (unsigned int)threads, RT_PROCESS_EXEC) == 1 &&
              count_kind(w, (unsigned int)threads, RT_PROCESS_EXIT) == 1,
          "threads: expected only the process's exec and exit, got %u record(s)", w.to - w.from);
    CHECK(age_between(first_of(w, (unsigned int)threads, RT_PROCESS_EXEC), 300, 300 + SLACK_MS),
          "a thread's exec does not carry the process's pid and age");

    /* Created outside, joins, runs a program: only the exec and exit. */
    printf("  created outside, joins, runs a program:\n");
    w.from = c.allowed_count;
    const pid_t joins = run_in(h, &c, JOINS_LATER, cg_allow);
    w.to = c.allowed_count;
    CHECK(joins != 0, "the joining scenario failed");
    const unsigned int joined = other_pid(w, (unsigned int)joins, RT_PROCESS_EXEC);
    CHECK(joined != 0 && w.to - w.from == 2 && count_kind(w, joined, RT_PROCESS_EXIT) == 1,
          "a process that joined, then ran a program: expected one exec and one exit, got %u record(s)",
          w.to - w.from);

    /* The cgroup that is not allowlisted. */
    CHECK(run_in(h, &c, FORK_EXEC, cg_deny) != 0, "the excluded cgroup's scenario failed");
    CHECK(c.denied_events == 0, "%lu event(s) from the cgroup that is not allowlisted", c.denied_events);
    CHECK(c.other_events == 0, "%lu file or socket record(s) on a process-only handle", c.other_events);
    CHECK(c.allowed_count <= MAX_EVENTS, "more records than the test can hold");

    rt_close(h);
    rmdir(cg_allow);
    rmdir(cg_deny);

    if (g_failures != 0)
    {
        printf("\n%d check(s) FAILED\n", g_failures);
        return 1;
    }
    printf("\nall checks passed\n");
    return 0;
}
