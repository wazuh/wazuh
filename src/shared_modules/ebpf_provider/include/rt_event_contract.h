/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * eBPF Module event contract (#37396). This header is included by BOTH the
 * BPF program (bpf/rt_file.bpf.c, compiled with `clang -target bpf`) and the
 * userspace engine/consumers (src/rt_engine.c, test harness) — one struct
 * definition, not two hand-synced copies. Deliberately avoids <stdint.h>:
 * clang's freestanding `-target bpf` mode can't resolve the glibc header
 * chain stdint.h pulls in (fails on <bits/libc-header-start.h>), so this
 * uses plain built-in integer types instead of uint16_t/uint32_t/uint64_t —
 * same size and alignment on the x86_64/arm64 targets this ships for, and
 * the struct is read via raw memory reinterpretation on both sides anyway,
 * not by typedef identity.
 *
 * Event classes: files (open/create, attribute change, unlink, rename), each
 * as a struct rt_file_event; listening sockets, as a struct rt_socket_event;
 * and processes (start, new program, end), as a struct rt_process_event.
 */

#ifndef RT_EVENT_CONTRACT_H
#define RT_EVENT_CONTRACT_H

/* Versioning (spike #37396 ADR-003 rule): append fields, or add an event
 * type with its own record -> bump MINOR only (old consumers ignore the tail,
 * and never ask for the new type). Reorder/resize/remove a field -> bump
 * MAJOR (a consumer must refuse to open a mismatched-MAJOR engine). Every
 * event also carries abi_major so a consumer that opened the engine before
 * a live reload can still detect a mismatch. */
#define RT_ABI_MAJOR 1
#define RT_ABI_MINOR 4
/* MINOR 1: added cwd/parent_cwd/parent_comm. Purely additive (appended
 * after the existing fields) — found missing when starting the FIM
 * cutover: host FIM's existing whodata "who" attribution (dynamic_file_
 * event/whodata_evt) depends on these for its stateless alerts, and the
 * first cut of this contract dropped them. Consumers built against MINOR 0
 * still work unmodified; they just never read the new tail fields. */

/* MINOR 2: added euid/login_uid after parent_comm so host FIM whodata
 * retains effective-user and audit-user attribution. Consumers built against
 * MINOR 1 still work unmodified; they just never read the new tail fields. */

/* MINOR 3: added RT_EV_SOCKET_LISTEN and its record, struct rt_socket_event.
 * The file record is unchanged. */

/* MINOR 4: added RT_EV_PROCESS and its record, struct rt_process_event. The
 * other records are unchanged. */

enum rt_event_type
{
    RT_EV_FILE_OPEN   = 1, /* create, or open with write intent */
    RT_EV_FILE_ATTR   = 2, /* chmod/chown/truncate/utimes */
    RT_EV_FILE_UNLINK = 3,
    /* A rename produces two events, naming source and destination in
     * unspecified order. A handle with a name filter receives only the
     * halves whose name it lists. */
    RT_EV_FILE_RENAME = 4,
    /* A TCP socket started or stopped listening, or a UDP socket bound to a
     * port it chose was bound or closed. Delivered as struct rt_socket_event. */
    RT_EV_SOCKET_LISTEN = 5,
    /* A process started, replaced its program, or ended. Delivered as struct
     * rt_process_event; `kind` says which. */
    RT_EV_PROCESS = 6,
};

/* rt_process_event.kind */
enum rt_process_kind
{
    /* A new process (not a thread). The record names the child. */
    RT_PROCESS_FORK = 1,
    /* A process loaded a new program. A thread other than the leader that
     * calls exec takes the leader's pid, so the record names the process. */
    RT_PROCESS_EXEC = 2,
    /* The last thread of a process exited. Two threads exiting together can
     * each see themselves as the last, so one process can produce two. */
    RT_PROCESS_EXIT = 3,
};

/* Per-handle file-name filter: the BPF program and the engine must agree on
 * the key size, so both take it from here. A key holds the name and its NUL. */
#define RT_NAME_FILTER_LEN 64
#define RT_NAME_FILTER_MAX 64

/* Name filter entry flags: match the file's own name, or its parent
 * directory's name. */
#define RT_NAME_FILE   (1u << 0)
#define RT_NAME_PARENT (1u << 1)

enum rt_flags
{
    /* Reserved: rt_file.bpf.c never sets it. Whether cgroup_id identifies a
     * container is a property of the handle, so ask rt_cgroup_id_is_usable().
     * On a cgroup v1 host it does once rt_set_cgroup_v1_subsys() points the
     * program at a controller, and cgroup_id is then that controller's id. */
    RT_F_CGROUP_V1    = 1 << 0,
    /* One or more events were dropped (ring buffer full, or this consumer's
     * own queue was full) before this one — makes loss visible in-band
     * instead of only in a one-shot log line. */
    RT_F_DROPS_BEFORE = 1 << 1,
};

#define RT_PATH_MAX 4096
#define RT_COMM_MAX 32

/* Fixed-size record for every FILE_* event class. Another event class gets
 * its own struct plus a new type value in rt_event_type — not a change to
 * this one. */
struct rt_file_event
{
    unsigned short abi_major;
    unsigned short event_type;   /* enum rt_event_type */
    unsigned short flags;        /* enum rt_flags bitmask */
    unsigned short _reserved0;
    unsigned long long timestamp_ns; /* CLOCK_BOOTTIME-equivalent (bpf_ktime_get_boot_ns) */

    unsigned int pid;
    unsigned int ppid;
    unsigned int uid;
    unsigned int gid;

    unsigned long long inode;
    unsigned long long dev;

    /* Correlation keys (#37533 consumes these; the engine has no idea what
     * a "container" is, per the consumer-agnostic constraint). */
    unsigned long long cgroup_id;
    unsigned int mnt_ns;
    unsigned int dropped; /* engine-side running drop counter at emit time */

    char comm[RT_COMM_MAX];
    char filename[RT_PATH_MAX];

    /* MINOR 1 additions — see the RT_ABI_MINOR comment above. */
    char cwd[RT_PATH_MAX];
    char parent_cwd[RT_PATH_MAX];
    char parent_comm[RT_COMM_MAX];

    /* MINOR 2 additions — see the RT_ABI_MINOR comment above. */
    unsigned int euid;
    unsigned int login_uid;
};

/* Record for RT_EV_SOCKET_LISTEN. Its first 16 bytes match rt_file_event's,
 * so a reader can check abi_major and event_type before knowing which record
 * it holds. */
struct rt_socket_event
{
    unsigned short abi_major;
    unsigned short event_type;       /* RT_EV_SOCKET_LISTEN */
    unsigned short flags;            /* enum rt_flags bitmask */
    unsigned short _reserved0;
    unsigned long long timestamp_ns; /* as in rt_file_event */

    unsigned long long cgroup_id;
    unsigned int pid;
    unsigned int dropped; /* as in rt_file_event */

    unsigned short family;  /* AF_INET or AF_INET6 */
    unsigned short port;    /* local port, host byte order */
    unsigned char protocol; /* IPPROTO_TCP or IPPROTO_UDP */
    unsigned char opened;   /* 1: the listener appeared, 0: it went away */
    unsigned short _reserved1;

    char comm[RT_COMM_MAX];
};

/* Record for RT_EV_PROCESS. Its first 16 bytes match rt_file_event's, as
 * rt_socket_event's do. */
struct rt_process_event
{
    unsigned short abi_major;
    unsigned short event_type;       /* RT_EV_PROCESS */
    unsigned short flags;            /* enum rt_flags bitmask */
    unsigned short _reserved0;
    unsigned long long timestamp_ns; /* as in rt_file_event */

    unsigned long long cgroup_id; /* for a fork, the parent's */
    unsigned int pid;             /* the process (thread group) id; for a fork, the child's */
    unsigned int dropped;         /* as in rt_file_event */

    /* How long the process had existed when the event happened: since its
     * fork, so an exec does not reset it. 0 for a fork. */
    unsigned long long age_ns;

    unsigned char kind; /* enum rt_process_kind */
    unsigned char _reserved1[7];

    char comm[RT_COMM_MAX];
};

#endif /* RT_EVENT_CONTRACT_H */
