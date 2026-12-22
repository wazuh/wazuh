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
#define RT_ABI_MAJOR 2
#define RT_ABI_MINOR 1
/* MAJOR 2: the ring buffer now carries struct rt_file_event_packed instead of
 * struct rt_file_event. The engine decodes each record into the struct
 * rt_file_event delivered to rt_sink_fn. The decoded struct grew from 12,424
 * to 12,440 bytes with op_id and ret. The wire record changed shape, which ADR-003
 * calls a MAJOR bump, and it has to be one: a MINOR-2 engine reading a MAJOR-2
 * object would otherwise reinterpret a ~200-byte record as a 12,424-byte
 * struct. The guard in the engine's ring callback refuses it instead.
 *
 * Why pack: a fixed record spends 12,424 bytes on three 4 KiB path buffers
 * that almost never hold more than a few dozen bytes each, so the 8 MiB ring
 * held about 675 events. Sending only the used part of each path raises that
 * by two orders of magnitude, and a consumer that sets RT_SKIP_PROC_CONTEXT
 * pays for one path rather than three. Ported from 22d6def0b7 (4.14.11). */

/* 2.1: added RT_EV_PROCESS and its record, struct rt_process_event. The
 * other records are unchanged. */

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

    /* The operation an earlier ATTR, UNLINK or RENAME event belongs to has
     * returned. Delivered only to a handle that asked for it with
     * rt_filter.report_completions; every other handle never sees one.
     *
     * Only `op_id` and `ret` are meaningful: it is not a file event and
     * carries no path. See the comment on rt_filter.report_completions. */
    RT_EV_OP_DONE = 6,

    /* A process started, replaced its program, or ended. Delivered as struct
     * rt_process_event; `kind` says which. */
    RT_EV_PROCESS = 7,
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

/* Per-handle directory filter: an event is kept only when its path starts with
 * one of the directories pushed into the LPM trie. The BPF program and the
 * engine must agree on the key, so both take it from here.
 *
 * A path longer than this is matched on its first RT_DIR_FILTER_LEN bytes, so
 * the filter is a superset rather than exact and the consumer stays
 * responsible for the final decision. 256 keeps the key small enough to sit in
 * a per-CPU map slot cheaply while covering ordinary monitored directories. */
#define RT_DIR_FILTER_LEN 256

struct rt_dir_prefix
{
    unsigned int prefixlen; /* in bits, as BPF_MAP_TYPE_LPM_TRIE requires */
    char path[RT_DIR_FILTER_LEN];
};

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

/* Every scalar member of struct rt_file_event, in declaration order.
 *
 * struct rt_file_event cannot itself be generated from this: its scalars are
 * split around the path arrays, and moving them would be exactly the layout
 * change this header forbids without a MAJOR bump. What the list does
 * guarantee is that the packed wire record below and the engine's decoder
 * agree on the set -- both are generated from it, so a field added to one
 * cannot be forgotten in the other. Adding a scalar to struct rt_file_event
 * without adding it here leaves it zero in every decoded event; the contract
 * test's size pin is what catches that. */
#define RT_FILE_EVENT_SCALARS(X)                                                                                     \
    X(unsigned short, abi_major)                                                                                     \
    X(unsigned short, event_type)                                                                                    \
    X(unsigned short, flags)                                                                                         \
    X(unsigned short, _reserved0)                                                                                    \
    X(unsigned long long, timestamp_ns)                                                                              \
    X(unsigned int, pid)                                                                                             \
    X(unsigned int, ppid)                                                                                            \
    X(unsigned int, uid)                                                                                             \
    X(unsigned int, gid)                                                                                             \
    X(unsigned long long, inode)                                                                                     \
    X(unsigned long long, dev)                                                                                       \
    X(unsigned long long, cgroup_id)                                                                                 \
    X(unsigned int, mnt_ns)                                                                                          \
    X(unsigned int, dropped)                                                                                         \
    X(unsigned int, euid)                                                                                            \
    X(unsigned int, login_uid)                                                                                       \
    X(unsigned long long, op_id)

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

    /* MAJOR 2 additions.
     *
     * op_id identifies the kernel operation this event belongs to, and is 0
     * unless the handle asked for completions. The two halves of one rename
     * share an op_id, so a consumer holding events until the operation
     * returns releases both on the single RT_EV_OP_DONE that follows.
     *
     * ret is the operation's return value, and is only meaningful on an
     * RT_EV_OP_DONE record: 0 means the operation succeeded. */
    unsigned long long op_id;
    long long ret;
};

/* The completion record. Smaller than a file event and with no paths, so it is
 * its own wire struct rather than a mostly-empty packed one; the engine tells
 * them apart by event_type and expands both into struct rt_file_event. */
struct rt_op_done
{
    unsigned short abi_major;
    unsigned short event_type; /* RT_EV_OP_DONE */
    unsigned int _reserved0;
    unsigned long long op_id;
    long long ret;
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

/* The record the BPF program puts on the ring buffer.
 *
 * Same scalars as struct rt_file_event, then the three paths -- filename, cwd,
 * parent_cwd, in that order -- stored back to back in `paths`, each one
 * NUL-terminated. Only offsetof(paths) + (bytes actually used) is submitted,
 * so an unused cwd costs one byte rather than 4096.
 *
 * Nothing outside the engine sees this: rt_engine.c decodes it into a struct
 * rt_file_event before calling the consumer's sink. */
struct rt_file_event_packed
{
#define RT_FILE_EVENT_PACKED_MEMBER(type, name) type name;
    RT_FILE_EVENT_SCALARS(RT_FILE_EVENT_PACKED_MEMBER)
#undef RT_FILE_EVENT_PACKED_MEMBER

    char comm[RT_COMM_MAX];
    char parent_comm[RT_COMM_MAX];
    char paths[3 * RT_PATH_MAX];
};

/* Everything before paths[]. Spelled as a subtraction rather than offsetof()
 * because the BPF program is compiled freestanding and has no <stddef.h>. */
#define RT_PACKED_HEAD_SIZE (sizeof(struct rt_file_event_packed) - 3 * RT_PATH_MAX)

/* Shortest record the engine will accept: the head plus three empty
 * NUL-terminated strings. */
#define RT_PACKED_MIN_SIZE (RT_PACKED_HEAD_SIZE + 3)

/* ---- filter configuration, shared by the loader and the BPF program ----
 *
 * These were written out twice, in src/rt_engine.c and bpf/rt_file.bpf.c, each
 * copy carrying a comment telling the next reader to keep it in step with the
 * other. They are part of the same contract as the record above -- the loader
 * writes these keys, the BPF program reads them -- so they live beside it.
 *
 * The filter_cfg map holds scalars rather than one struct value, so
 * rt_set_cgroup_mode() can rewrite the mode on a live handle without a
 * read-modify-write of everything else. */
#define RT_FILTER_CFG_KEY_MODE 0

/* Bit mask of the RT_SKIP_* flags below. */
#define RT_FILTER_CFG_KEY_SKIP 1

/* Which v1 controller hierarchy to read a container's cgroup id from, stored
 * as index + 1 so that an unwritten slot -- array maps start zeroed -- means
 * "not configured" and stays distinguishable from subsystem 0, which is a real
 * controller (cpuset). Unset is the normal case: on a unified or hybrid host
 * bpf_get_current_cgroup_id() already reports a usable per-cgroup id. */
#define RT_FILTER_CFG_KEY_V1_SUBSYS 2

/* Non-zero when this handle filters on file names (name_filter_map). */
#define RT_FILTER_CFG_KEY_NAMES 3

/* Non-zero when this handle asked for RT_EV_OP_DONE records. Off by default,
 * so a consumer that never opted in pays neither the inflight map updates nor
 * the completion records on its ring. */
#define RT_FILTER_CFG_KEY_COMPLETE 4

/* Non-zero when this handle filters on directory prefixes (monitored_dirs).
 *
 * Deliberately separate from "the trie is empty": off means every path is
 * kept, which is what the container drain and the freshness poller need, while
 * on with an empty trie means nothing is kept. Conflating the two would
 * silently blind a consumer that pushed its directory list and got an empty
 * one. */
#define RT_FILTER_CFG_KEY_DIRS 5

/* One past the highest key above. The BPF program declares filter_cfg with
 * this, so the map can no longer be sized independently of the key set. */
#define RT_FILTER_CFG_SLOTS 6

/* An upper bound for the verifier, not a kernel limit. CGROUP_SUBSYS_COUNT is
 * build-dependent (15 on the hosts measured); a requested index at or above
 * this is refused rather than read. */
#define RT_V1_SUBSYS_MAX 64

/* How many directories one handle may push. The BPF program declares
 * monitored_dirs with this. */
#define RT_DIR_FILTER_MAX (1 << 14)

/* Skip the process-context fields: cwd, parent_cwd and parent_comm. They cost
 * two full dentry walks per event, which on the kprobe path -- the majority
 * configuration -- is the dominant per-event cost. The fields are still
 * present in the record and still null-terminated; they simply arrive empty,
 * so a consumer that sets this must not read them. `ppid` is unaffected: it is
 * a single field read, not a walk. */
#define RT_SKIP_PROC_CONTEXT (1u << 0)

/* What the RT_FILTER_CFG_KEY_MODE slot holds. */
enum rt_cgroup_mode
{
    /* Submit every event. What host whodata needs: it is not container-scoped
     * and must see the whole node. The default. */
    RT_CGROUP_MODE_ALL = 0,

    /* Submit only events whose cgroup_id has been added with
     * rt_allow_cgroup(). Everything else is discarded in the kernel, before
     * its path is resolved or anything is put on the ring.
     *
     * IMPORTANT for a container consumer: in this mode an event from a cgroup
     * you have not added is invisible, not merely unattributed. That removes
     * "an event arrived for a cgroup I do not know" as a discovery path --
     * which is the fallback that otherwise covers a container created after
     * startup, or one missed by a baseline that raced its runtime's first
     * enumeration. So allowlist mode makes a create-time trigger from
     * container_instances a hard prerequisite rather than an optimisation.
     * Start in RT_CGROUP_MODE_ALL if you do not have one. */
    RT_CGROUP_MODE_ALLOWLIST = 1,
};

#endif /* RT_EVENT_CONTRACT_H */
