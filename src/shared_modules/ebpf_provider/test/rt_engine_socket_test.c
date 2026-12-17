/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Proves that a socket-only handle reports exactly the listeners a cgroup
 * opens and closes: a TCP listen() and close, a UDP bind() to a chosen port
 * and close, over IPv4 and IPv6. Everything else a process does with sockets
 * must stay silent: accepted connections, a listen() or bind() that fails, a
 * bind to port 0, a client's send, a UDP connect() and ping sockets. A second
 * cgroup that is not allowlisted must stay silent too.
 *
 * Needs a real kernel, a built rt_file.bpf.o and root; exits 77 otherwise.
 */

#include "rt_engine.h"

#include "cgroup_host_mode.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define SKIP_EXIT 77
#define CONNECTIONS 20
#define MAX_EVENTS 64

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
    unsigned short family;
    unsigned short port;
    unsigned char protocol;
    unsigned char opened;
};

struct counts
{
    unsigned long long allowed_cgroup;
    unsigned long long denied_cgroup;
    struct seen allowed[MAX_EVENTS];
    unsigned int allowed_count;
    unsigned long denied_events;
    unsigned long file_events;
};

static void on_socket(const struct rt_socket_event* ev, void* user)
{
    struct counts* c = (struct counts*)user;
    if (ev->cgroup_id == c->allowed_cgroup)
    {
        if (c->allowed_count < MAX_EVENTS)
        {
            struct seen* s = &c->allowed[c->allowed_count];
            s->family = ev->family;
            s->port = ev->port;
            s->protocol = ev->protocol;
            s->opened = ev->opened;
        }
        ++c->allowed_count;
        printf("    %s %s/%u (%s, pid %u)\n", ev->opened ? "opened" : "closed",
               ev->protocol == IPPROTO_TCP ? "tcp" : "udp", ev->port, ev->comm, ev->pid);
    }
    else if (ev->cgroup_id == c->denied_cgroup)
    {
        ++c->denied_events;
    }
}

static void on_file(const struct rt_file_event* ev, void* user)
{
    (void)ev;
    ++((struct counts*)user)->file_events;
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

static void loopback(int family, unsigned short port, struct sockaddr_storage* addr, socklen_t* len)
{
    memset(addr, 0, sizeof(*addr));
    if (family == AF_INET6)
    {
        struct sockaddr_in6* a = (struct sockaddr_in6*)addr;
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(port);
        a->sin6_addr = in6addr_loopback;
        *len = sizeof(*a);
    }
    else
    {
        struct sockaddr_in* a = (struct sockaddr_in*)addr;
        a->sin_family = AF_INET;
        a->sin_port = htons(port);
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        *len = sizeof(*a);
    }
}

/* A socket bound to `port` on loopback, or -1. */
static int bound(int family, int type, unsigned short port, int reuse)
{
    struct sockaddr_storage addr;
    socklen_t len = 0;
    const int fd = socket(family, type, 0);
    if (fd < 0)
    {
        return -1;
    }
    if (reuse)
    {
        const int on = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    }
    loopback(family, port, &addr, &len);
    if (bind(fd, (struct sockaddr*)&addr, len) != 0)
    {
        close(fd);
        return -1;
    }
    return fd;
}

/* A port that is free right now, found by letting the kernel pick one. */
static unsigned short free_port(int family, int type)
{
    struct sockaddr_storage addr;
    socklen_t len = sizeof(addr);
    const int fd = bound(family, type, 0, 0);
    unsigned short port = 0;
    if (fd >= 0 && getsockname(fd, (struct sockaddr*)&addr, &len) == 0)
    {
        port = ntohs(family == AF_INET6 ? ((struct sockaddr_in6*)&addr)->sin6_port
                                        : ((struct sockaddr_in*)&addr)->sin_port);
    }
    if (fd >= 0)
    {
        close(fd);
    }
    return port;
}

struct ports
{
    unsigned short tcp;
    unsigned short tcp_failed;
    unsigned short udp4;
    unsigned short udp6;
    int have_ipv6;
};

/* Each step fails the child, so a step that could not run proves nothing
 * rather than passing. */
static int reported_operations(const struct ports* p)
{
    /* A TCP listener that accepts connections: only listen() and its close. */
    const int listener = bound(AF_INET, SOCK_STREAM, p->tcp, 1);
    if (listener < 0 || listen(listener, CONNECTIONS) != 0)
    {
        return 0;
    }
    int clients[CONNECTIONS];
    for (int i = 0; i < CONNECTIONS; ++i)
    {
        struct sockaddr_storage addr;
        socklen_t len = 0;
        loopback(AF_INET, p->tcp, &addr, &len);
        clients[i] = socket(AF_INET, SOCK_STREAM, 0);
        if (clients[i] < 0 || connect(clients[i], (struct sockaddr*)&addr, len) != 0)
        {
            return 0;
        }
        const int accepted = accept(listener, NULL, NULL);
        if (accepted < 0)
        {
            return 0;
        }
        close(accepted);
    }
    for (int i = 0; i < CONNECTIONS; ++i)
    {
        close(clients[i]);
    }
    close(listener);

    /* Two sockets on one port: the second listen() fails and must not count. */
    const int first = bound(AF_INET, SOCK_STREAM, p->tcp_failed, 1);
    const int second = bound(AF_INET, SOCK_STREAM, p->tcp_failed, 1);
    if (first < 0 || second < 0 || listen(first, 1) != 0 || listen(second, 1) == 0)
    {
        return 0;
    }
    close(second);
    close(first);

    /* A UDP server, and around it the sockets that are not one. */
    const int server = bound(AF_INET, SOCK_DGRAM, p->udp4, 0);
    if (server < 0)
    {
        return 0;
    }
    if (bound(AF_INET, SOCK_DGRAM, p->udp4, 0) >= 0 || errno != EADDRINUSE)
    {
        return 0;
    }
    const int ephemeral = bound(AF_INET, SOCK_DGRAM, 0, 0);
    const int sender = socket(AF_INET, SOCK_DGRAM, 0);
    const int connected = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_storage addr;
    socklen_t len = 0;
    loopback(AF_INET, p->udp4, &addr, &len);
    if (ephemeral < 0 || sender < 0 || connected < 0 ||
        sendto(sender, "x", 1, 0, (struct sockaddr*)&addr, len) != 1 ||
        connect(connected, (struct sockaddr*)&addr, len) != 0)
    {
        return 0;
    }
    close(ephemeral);
    close(sender);
    close(connected);
    close(server);

    if (p->have_ipv6)
    {
        const int server6 = bound(AF_INET6, SOCK_DGRAM, p->udp6, 0);
        if (server6 < 0)
        {
            return 0;
        }
        close(server6);
    }

    /* A ping socket goes through inet_bind() too. Only when the host allows
     * one: ping_group_range usually excludes even root. */
    const int ping = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (ping >= 0)
    {
        loopback(AF_INET, 0, &addr, &len);
        bind(ping, (struct sockaddr*)&addr, len);
        close(ping);
    }
    return 1;
}

static int unreported_cgroup_operations(unsigned short port)
{
    const int listener = bound(AF_INET, SOCK_STREAM, 0, 0);
    const int server = bound(AF_INET, SOCK_DGRAM, port, 0);
    if (listener < 0 || server < 0 || listen(listener, 1) != 0)
    {
        return 0;
    }
    close(listener);
    close(server);
    return 1;
}

static void drain(rt_handle_t h, struct counts* c, int rounds)
{
    const struct rt_sinks sinks = {on_file, on_socket, NULL};
    for (int i = 0; i < rounds; ++i)
    {
        rt_poll_events(h, &sinks, c, 200);
    }
}

/* Runs `cg`'s child and drains around it. Returns 0 when the child failed. */
static int run_in_cgroup(rt_handle_t h, struct counts* c, const char* cg, const struct ports* p, int reported)
{
    const pid_t pid = fork();
    if (pid == 0)
    {
        if (!join_cgroup(cg))
        {
            _exit(2);
        }
        _exit(reported ? !reported_operations(p) : !unreported_cgroup_operations(p->udp4));
    }
    drain(h, c, 3);
    int status = 0;
    waitpid(pid, &status, 0);
    drain(h, c, 3);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static unsigned int count_seen(const struct counts* c, unsigned char protocol, unsigned short family,
                               unsigned short port, unsigned char opened)
{
    unsigned int n = 0;
    for (unsigned int i = 0; i < c->allowed_count && i < MAX_EVENTS; ++i)
    {
        const struct seen* s = &c->allowed[i];
        n += s->protocol == protocol && s->family == family && s->port == port && s->opened == opened;
    }
    return n;
}

static void expect_pair(const struct counts* c, const char* what, unsigned char protocol, unsigned short family,
                        unsigned short port)
{
    CHECK(count_seen(c, protocol, family, port, 1) == 1, "%s/%u: expected one 'opened' event", what, port);
    CHECK(count_seen(c, protocol, family, port, 0) == 1, "%s/%u: expected one 'closed' event", what, port);
}

int main(int argc, char** argv)
{
    const char* obj = (argc > 1) ? argv[1] : "rt_file.bpf.o";
    char cg_allow[512];
    char cg_deny[512];

    printf("rt_engine listening-socket test (object: %s)\n", obj);

    /* Cgroup placement as in rt_engine_filter_test.c. */
    const wz_cgroup_mode_t mode = wz_cgroup_mode();
    const char* controller = NULL;
    int subsys = -1;
    if (wz_cgroup_mode_has_usable_cgroup_id(mode))
    {
        const char* root = (mode == WZ_CGROUP_MODE_HYBRID) ? "/sys/fs/cgroup/unified" : "/sys/fs/cgroup";
        snprintf(cg_allow, sizeof(cg_allow), "%s/rt_sock_allow", root);
        snprintf(cg_deny, sizeof(cg_deny), "%s/rt_sock_deny", root);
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
        snprintf(cg_allow, sizeof(cg_allow), "/sys/fs/cgroup/%s/rt_sock_allow", controller);
        snprintf(cg_deny, sizeof(cg_deny), "/sys/fs/cgroup/%s/rt_sock_deny", controller);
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
    filter.type_mask = RT_SOCKET_LISTEN_BIT;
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
        printf("no usable socket-only handle — skipping\n");
        rt_close(h);
        rmdir(cg_allow);
        rmdir(cg_deny);
        return SKIP_EXIT;
    }
    CHECK(rt_allow_cgroup(h, inode_allow) == 0, "rt_allow_cgroup failed");

    struct ports p;
    memset(&p, 0, sizeof(p));
    p.tcp = free_port(AF_INET, SOCK_STREAM);
    p.tcp_failed = free_port(AF_INET, SOCK_STREAM);
    p.udp4 = free_port(AF_INET, SOCK_DGRAM);
    p.udp6 = free_port(AF_INET6, SOCK_DGRAM);
    p.have_ipv6 = p.udp6 != 0;
    if (!p.have_ipv6)
    {
        printf("  no IPv6 loopback: the IPv6 case is not run\n");
    }

    struct counts c;
    memset(&c, 0, sizeof(c));
    c.allowed_cgroup = inode_allow;
    c.denied_cgroup = inode_deny;

    const int allowed_ran = run_in_cgroup(h, &c, cg_allow, &p, 1);
    const int denied_ran = run_in_cgroup(h, &c, cg_deny, &p, 0);
    CHECK(allowed_ran, "the allowlisted cgroup's child failed a step, so its checks prove nothing");
    CHECK(denied_ran, "the excluded cgroup's child failed a step, so its check proves nothing");

    expect_pair(&c, "tcp", IPPROTO_TCP, AF_INET, p.tcp);
    expect_pair(&c, "tcp (second listen failed)", IPPROTO_TCP, AF_INET, p.tcp_failed);
    expect_pair(&c, "udp", IPPROTO_UDP, AF_INET, p.udp4);
    if (p.have_ipv6)
    {
        expect_pair(&c, "udp6", IPPROTO_UDP, AF_INET6, p.udp6);
    }
    const unsigned int expected = p.have_ipv6 ? 8 : 6;
    CHECK(c.allowed_count == expected, "%u event(s) from the allowlisted cgroup, expected %u: accepted connections, "
                                       "failed calls, port-0 binds, client sockets or ping sockets were reported",
          c.allowed_count, expected);
    CHECK(c.denied_events == 0, "%lu event(s) from the cgroup that is not allowlisted", c.denied_events);
    CHECK(c.file_events == 0, "%lu file event(s) on a socket-only handle", c.file_events);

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
