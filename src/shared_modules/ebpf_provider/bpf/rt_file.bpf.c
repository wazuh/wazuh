/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * eBPF Module (#37396) — file events, then listening-socket changes and
 * process events at the end of this file. Path-walking logic ported from the retired
 * src/syscheckd/src/ebpf/src/modern.bpf.c (proven logic, now maintained only
 * here). The change here is architectural: this program emits the shared, versioned
 * rt_file_event contract (rt_event_contract.h) instead of FIM's own ad hoc
 * struct, and every hook is autoload-gated independently by the loader
 * (rt_engine.c) per the calling consumer's rt_filter, not hardcoded here.
 */

/* The host fixture compiles only the operation map and its two helpers. */
#ifndef RT_FILE_OPERATIONS_TEST
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "rt_event_contract.h"

#define FMODE_CREATED 0x4000
#define O_CREAT       0100
#define O_ACCMODE     00000003

/* iattr.ia_valid bit that says ia_file is set. */
#define ATTR_FILE     (1 << 13)

#define MAX_PATH_COMPONENTS  320
#define PERCPU_BUF_SIZE      (1 << 15)
#define HALF_BUF_SIZE        (PERCPU_BUF_SIZE >> 1)
#define LIMIT_HALF(x)        rt_limit_half(x)

/* Every helper is force-inlined, and exactly ONE function in this object is
 * allowed to be a BPF-to-BPF subprogram: rt_walk_dentry, marked subprogfunc.
 *
 * Plain `static inline` left the choice of what to outline to clang, and that
 * choice is what broke RHEL 8 / CentOS Stream 8 (4.18). Two things go wrong
 * there, and only the second is fatal:
 *
 *   - A subprogram argument that is a pointer to a non-BTF type (char*,
 *     unsigned char**, __u64*) is refused by btf_prepare_func_args() with
 *     "Unrecognized arg#0 type PTR". For a STATIC subprogram that is only a
 *     log line: the verifier falls back to walking into the callee.
 *   - That fallback is the killer. The callee here is a 320-iteration unrolled
 *     dentry walk, ~13,800 instructions, reachable three times per program, so
 *     walking into it at every call site blew the verifier's budget outright:
 *     "BPF program is too large. Processed 1000001 insn (limit 1000000)".
 *
 * A GLOBAL (external-linkage) noinline function with all-scalar arguments is
 * verified once, on its own -- the log says "Validating rt_walk_dentry()
 * func#1..." -- and each call site then costs only an argument check. That is
 * why rt_walk_dentry is not static and why every one of its parameters is an
 * integer. See the WHICH-HELPERS note above it. */
#define statfunc    static __always_inline
#define subprogfunc __attribute__((noinline))

/* The verifier needs these masks even where clang can prove them redundant
 * and would drop them; barrier_var() hides the value's range from clang. */
statfunc __u64 rt_limit_half(__u64 x)
{
    barrier_var(x);
    return x & (HALF_BUF_SIZE - 1);
}

statfunc __u64 rt_limit_buf(__u64 x)
{
    barrier_var(x);
    return x & (PERCPU_BUF_SIZE - 1);
}

/* The offset of the next path inside the packed record's paths[]. Two of its
 * three RT_PATH_MAX slots are filled before the last append, so the mask is a
 * no-op on every value that reaches it. It is there because verifiers before
 * 5.9 track no 32-bit bounds: the caller's range check is lost when clang
 * narrows the offset, and indexing paths[] with it is then rejected as "math
 * between map_value pointer and register with unbounded min value". */
statfunc __u64 rt_limit_paths(__u64 x)
{
    barrier_var(x);
    return x & (2 * RT_PATH_MAX - 1);
}

/* Minimal CO-RE shadow of struct task_struct, used only to read loginuid.
 * Some vmlinux.h snapshots are generated from kernels built without
 * CONFIG_AUDIT, in which case the real task_struct has no loginuid field
 * and a direct current_task->loginuid access fails to compile. Declaring
 * it here lets the CO-RE relocation engine resolve the field against the
 * running kernel's BTF at load time instead of the build-time header,
 * combined with bpf_core_field_exists() to skip gracefully if the running
 * kernel also lacks CONFIG_AUDIT. */
struct task_struct___local
{
    kuid_t loginuid;
};

struct buffer
{
    __u8 data[PERCPU_BUF_SIZE];
};

/* Which scratch slot of heaps_map a path walk writes into. Two distinct
 * 32 KiB per-CPU regions, exactly as the two separate maps they replace were:
 * the triggering hook's own walk must survive until submit_event() has copied
 * it into evt->filename, and the cwd walks run from inside submit_event(). */
#define RT_SLOT_EVENT 0
#define RT_SLOT_CWD   1
#define RT_SLOT_COUNT 2

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 23);
} rb SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct buffer);
    __uint(max_entries, RT_SLOT_COUNT);
} heaps_map SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, char[RT_PATH_MAX]);
    __uint(max_entries, 1);
} dpath_map SEC(".maps");

/* The VFS claims this mount just before setattr, unlink and rename, so
 * each thread's last claim identifies the mount those kprobes reached. */
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, __u64);
    __uint(max_entries, 1 << 14);
} write_mnt_map SEC(".maps");

/* cwd resolution used to have its own map (cwd_heap, mirroring the retired modern.bpf.c)
 * kept distinct from heaps_map out of caution rather than relying on
 * read-before-reuse ordering being safe. That caution is preserved exactly --
 * RT_SLOT_CWD is a different 32 KiB region from RT_SLOT_EVENT -- but as a slot
 * of ONE map rather than a second map.
 *
 * One map, not two, because the slot is now chosen inside rt_walk_dentry() and
 * a map pointer cannot be passed to it. Selecting between two maps there would
 * produce PTR_TO_MAP_VALUE registers with different map_ptr, which 4.18's
 * regsafe() compares, so the two branches would never prune against each other
 * and the verifier would walk the whole unrolled loop twice. */

/* Directories this handle reports events for, pushed by userspace. Longest
 * prefix wins, so one entry covers a whole subtree.
 *
 * BPF_F_NO_PREALLOC is required for an LPM trie. The key is built in a per-CPU
 * slot rather than on the BPF stack: 260 bytes would be half the 512-byte
 * stack on its own. */
struct
{
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct rt_dir_prefix);
    __type(value, __u8);
    __uint(max_entries, RT_DIR_FILTER_MAX);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} monitored_dirs SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct rt_dir_prefix);
    __uint(max_entries, 1);
} dir_prefix_heap SEC(".maps");

#endif

/* Operations whose event is waiting for its return probe, keyed by pid_tgid.
 *
 * LRU rather than a plain hash so a return probe that never fires -- the
 * symbol was not attachable, the task was killed mid-syscall -- cannot wedge
 * the map. The consumer's own expiry is what covers the event in that case;
 * this side only has to avoid filling up.
 *
 * The value carries the event type as well as the op id so a nested operation
 * of a different kind cannot consume the outer one's completion, and so the
 * second half of a rename can recognise the first half's entry and share its
 * op id. */
struct rt_inflight
{
    __u64 op_id;
    __u32 event_type;
    __u32 consumed;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct rt_inflight);
    __uint(max_entries, 1 << 14);
} inflight_map SEC(".maps");

#ifndef RT_FILE_OPERATIONS_TEST
/* Where each event is built before the used part of it is copied to the ring
 * buffer. bpf_ringbuf_reserve() cannot be used for a variable-size record --
 * its size argument has to be a compile-time constant -- so the record is
 * assembled here and bpf_ringbuf_output() copies it. */
struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct rt_file_event_packed);
    __uint(max_entries, 1);
} event_heap SEC(".maps");

/* Single-slot drop counter (#37396 backpressure design): incremented every
 * time bpf_ringbuf_reserve() fails, read-and-reset into the next
 * successfully-submitted event's `dropped`/RT_F_DROPS_BEFORE, so loss is
 * visible in-band instead of only in a log line. */
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} drops_map SEC(".maps");

/* Per-cgroup drop attribution, keyed on bpf_get_current_cgroup_id().
 *
 * The single-slot counter above makes loss VISIBLE but not ATTRIBUTABLE, and
 * that is not good enough for a consumer that has to decide what to re-read.
 * Measured on a real node: 203 dropped events surfaced as three flag-bearing
 * events carrying 188, 11 and 4 — so a consumer following "any event with
 * RT_F_DROPS_BEFORE means re-check everything" would re-baseline every
 * container on the node three times over, for a 0.1% loss that in fact belonged
 * entirely to one cgroup.
 *
 * This map answers "which cgroups lost events, and how many" so the consumer
 * can re-read only those. Userspace drains it with rt_drain_drops(), which
 * removes each key as it reports it, so counts are deltas since the last drain
 * and the map self-trims to the cgroups that are actually losing events.
 *
 * When the map is full the drop is still counted globally, so loss never
 * becomes invisible — it degrades to unattributed, which is where this started.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);
    __type(value, __u32);
    __uint(max_entries, 4096);
} cgroup_drops_map SEC(".maps");

/* In-kernel cgroup filtering.
 *
 * Without it every consumer receives every write-intent open on the host into
 * an 8 MiB ring. (The figures below were measured when every record was a
 * fixed 12,416 bytes, so the ring held roughly 675 of them; records are packed
 * now and it holds far more, but the argument for filtering is unchanged.) A
 * container-scoped consumer pays that whole firehose to learn about a handful
 * of cgroups, and it is what makes loss reachable at all: measured, 198,000
 * events from ten parallel producers dropped 203, while the same producer count
 * confined to a few cgroups would have delivered almost nothing to filter.
 *
 * `filter_cfg` slot 0 holds the mode, written by userspace at rt_open():
 *
 *   RT_CGROUP_MODE_ALL (0)        every event is submitted. The default, and
 *                                 what host whodata needs — it is not
 *                                 container-scoped and must see the node.
 *   RT_CGROUP_MODE_ALLOWLIST (1)  only events whose cgroup_id is present in
 *                                 cgroup_allow_map are submitted.
 *
 * Each program checks this (cgroup_wanted()) before resolving the event's path,
 * so a discarded event costs no path walk either. A handle can also list file
 * names (name_wanted()), checked right after and just as early.
 *
 * A filtered-out event is NOT counted as a drop. Drops mean "the consumer
 * wanted this and lost it"; a filter miss means "the consumer never asked".
 * Conflating them would make every unfiltered container's activity look like
 * loss and trigger endless re-baselining.
 *
 * The mode lives in a map rather than a .rodata constant so that a consumer can
 * change it on a live handle; the allowlist has to be mutable anyway, because
 * containers are created after the engine is opened.
 */
/* The slot keys, the modes, RT_V1_SUBSYS_MAX and RT_SKIP_PROC_CONTEXT are
 * defined once in include/rt_event_contract.h, which both this program and
 * the loader include. */

struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, RT_FILTER_CFG_SLOTS);
} filter_cfg SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);
    __type(value, __u8);
    __uint(max_entries, 4096);
} cgroup_allow_map SEC(".maps");

/* A zero-padded name, so equal names are equal keys. */
struct rt_name_key
{
    char name[RT_NAME_FILTER_LEN];
};

/* Name -> RT_NAME_FILE | RT_NAME_PARENT. */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct rt_name_key);
    __type(value, __u8);
    __uint(max_entries, RT_NAME_FILTER_MAX);
} name_filter_map SEC(".maps");

extern int LINUX_KERNEL_VERSION __kconfig;

/* The id of the cgroup this task's container is filed under.
 *
 * bpf_get_current_cgroup_id() reports the task's cgroup in the UNIFIED (v2)
 * hierarchy. On a host that has no unified hierarchy it therefore reports
 * nothing useful — which is why container attribution was refused there
 * (#37396 ADR-002). That is a limit of the HELPER, not of the kernel: the v1
 * controllers' cgroups are kernfs nodes with ids of exactly the same kind, and
 * the id read here is the one `stat()` returns for that controller's directory
 * — measured on a non-unified host, both 8387 for the same container
 * (`20-mnt-ns-key-and-legacy-filter-mode.md` §20.4.4).
 *
 * WHY THIS IS ONLY EVER CONFIGURED ON A LEGACY HOST, and must never be turned
 * on elsewhere: on a unified hierarchy a controller is only enabled where an
 * ancestor enabled it through cgroup.subtree_control, so css_set.subsys[i]
 * points at the nearest ANCESTOR where controller i is enabled — not
 * necessarily the task's own cgroup. Reading it there would attribute a
 * container's events to its parent slice, with a real and plausible number.
 * Where v1 hierarchies are mounted the question cannot arise: a task is in
 * exactly one cgroup per mounted hierarchy. */
/* The inode number out of a kernfs node id.
 *
 * A kernfs id is `(u64)generation << 32 | ino`, while userspace keys containers
 * on stat()'s st_ino -- the low half alone. Returning the raw id therefore
 * missed on every single event on any host whose generation is non-zero.
 *
 * Masked UNCONDITIONALLY, because the packing is what varies and the layout is
 * not a reliable signal for it. Measured on the three kernels this feature
 * names:
 *
 *   RHEL 8.1 (4.18.0-147.57.1), Amazon Linux 2 (4.14.97)
 *       kernfs_node.id is `union kernfs_node_id` -- the pre-5.5 layout.
 *   CentOS Stream 8 (4.18.0-326.el8)
 *       Red Hat backported 5.5's plain `u64 id` behind RH_KABI, so the union
 *       still EXISTS in BTF (as rh_kabi_hidden_167) while the live field is a
 *       u64. A `bpf_core_type_exists(union kernfs_node_id)` test reads TRUE
 *       here and would have been answering the wrong question.
 *
 * And the generation is packed on that host regardless: name_to_handle_at() on
 * /sys/fs/cgroup/memory/system.slice returns ino 35 with generation 1 in the
 * high word, against st_ino 35. So the type says nothing about the packing,
 * and the mask is right either way.
 *
 * ON THE KERNELS THAT CAN LOAD THIS OBJECT the field is a plain u64, so the
 * CO-RE read below resolves. That is worth stating precisely, because the two
 * kernels named above are measurements of the LAYOUT taken on hosts that cannot
 * run this engine at all, and they do not say the read works there:
 *
 *   This object declares BPF_MAP_TYPE_RINGBUF and rt_engine.c binds
 *   ring_buffer__new() with no perf-buffer fallback, so a kernel without BPF
 *   ringbuf never gets as far as loading it. Upstream that is 5.8; the union
 *   layout existed from 5.0 and was replaced by a plain u64 in 5.5, so the two
 *   never meet. In the RHEL 8 family the u64 backport is in place by
 *   4.18.0-326, while ringbuf arrives later still (RHEL 8.5, 4.18.0-348) --
 *   so there too every kernel that can load this has the u64.
 *
 *   It matters because CO-RE would NOT paper over the difference. libbpf
 *   matches a field read by type, and bpf_core_fields_are_compat() rejects
 *   INT against UNION, so on a union-layout kernel the relocation below would
 *   find no candidate, libbpf would poison the instruction, and the verifier
 *   would reject the whole object -- not merely container attribution, since
 *   cgroup_wanted() reaches this from every program. Amazon Linux 2's 4.14 is
 *   further out still: there the field is `ino` and not `id` at all. Neither
 *   host can load the engine, which is the only reason this is safe.
 *
 * The MASK is a separate question from the layout, and it is right where it is
 * applied: a kernfs ino comes from a 32-bit IDR and so never reaches the high
 * word, so when no generation is packed the high word is zero and the mask is a
 * no-op. Arithmetic on the u64, not a reinterpretation of its bytes, so
 * endianness does not enter into it.
 *
 * KNOWN GAP, deliberately left open: this mask is applied to the CO-RE read
 * below and NOT to bpf_get_current_cgroup_id(), which every unified and hybrid
 * host uses instead. The reasoning that produced that split does not actually
 * hold. It ran: the packed generation was measured on a legacy host, a legacy
 * host is the only one that reaches the read below, therefore only that read
 * needs masking. The first two steps are true and the conclusion does not
 * follow -- generation packing is a property of the KERNEL, not of which
 * hierarchy the host mounts, and the helper returns the same kernfs id by the
 * same rule, since it is `cgroup_id(cgrp)`, which is `kn->id`.
 *
 * So on a kernel that packs a generation, the helper reports
 * (generation << 32 | ino) while userspace stat() reports st_ino, the low word
 * alone, and the two never join. The symptom is distinctive: a cgroup id
 * matching no inode anywhere, which scanOne() finds among neither containers
 * nor host cgroups, so the consumer logs a cold-cache resolution FAILURE and
 * retries forever rather than settling a host-process verdict.
 *
 * It is left open because no host that can reach it has been observed to pack
 * one. Upstream >= 5.5 leaves the high word zero until the kernfs IDR wraps, so
 * every 6.x host validated here is unaffected and the mask would be a no-op.
 * The suspect is the RHEL 8 family backport, where the generation IS packed
 * (measured above) -- but that family defaults to cgroup v1, which uses the
 * masked read below instead, so reaching this needs RHEL 8 booted with
 * systemd.unified_cgroup_hierarchy=1. Closing it is a one-token change here;
 * what it costs is a rebuild of the shipped object, which cannot be
 * load-tested from this tree. Measure that configuration before making it. */
statfunc __u64 kernfs_node_ino(__u64 raw)
{
    return raw & 0xFFFFFFFFULL;
}

/* Only the fields read below. A trimmed vmlinux.h leaves these types
 * incomplete; CO-RE matches them to the running kernel by name. */
struct cgroup___local
{
    struct kernfs_node* kn;
};

struct cgroup_subsys_state___local
{
    struct cgroup___local* cgroup;
};

struct css_set___local
{
    struct cgroup_subsys_state___local* subsys[RT_V1_SUBSYS_MAX];
};

struct task_struct___cgroups
{
    struct css_set___local* cgroups;
};

statfunc __u64 current_container_cgroup_id(void)
{
    __u32 key = RT_FILTER_CFG_KEY_V1_SUBSYS;
    __u32* configured = bpf_map_lookup_elem(&filter_cfg, &key);

    if (!configured || *configured == 0)
    {
        /* NOT masked. See kernfs_node_ino() for the case where that is
         * suspected to be wrong, and why it is left alone for now. */
        return bpf_get_current_cgroup_id();
    }

    const __u32 index = *configured - 1;
    if (index >= RT_V1_SUBSYS_MAX)
    {
        return 0;
    }

    struct task_struct___cgroups* task = (struct task_struct___cgroups*)bpf_get_current_task();
    struct css_set___local* cset = BPF_CORE_READ(task, cgroups);
    if (!cset)
    {
        return 0;
    }

    /* A VARIABLE index, so BPF_CORE_READ(cset, subsys[index]) cannot be used —
     * it resolves a field offset at load time and needs a constant. CO-RE
     * supplies the array's offset instead and the index is applied by hand;
     * the bound above is what lets the verifier accept the read. */
    struct cgroup_subsys_state___local* css = NULL;
    const __u64 offset = (__u64)bpf_core_field_offset(struct css_set___local, subsys) + (__u64)index * sizeof(void*);
    if (bpf_probe_read_kernel(&css, sizeof(css), (void*)cset + offset) != 0 || !css)
    {
        return 0;
    }

    struct cgroup___local* cgrp = BPF_CORE_READ(css, cgroup);
    if (!cgrp)
    {
        return 0;
    }
    return kernfs_node_ino(BPF_CORE_READ(cgrp, kn, id));
}

/* Returns non-zero when this event should reach the ring buffer. */
statfunc int event_is_wanted(__u64 cgroup_id)
{
    __u32 key = RT_FILTER_CFG_KEY_MODE;
    __u32* mode = bpf_map_lookup_elem(&filter_cfg, &key);

    /* No config yet (or the lookup failed) means submit: an engine whose
     * userspace has not written a mode must not silently deliver nothing. */
    if (!mode || *mode == RT_CGROUP_MODE_ALL)
    {
        return 1;
    }

    return bpf_map_lookup_elem(&cgroup_allow_map, &cgroup_id) != NULL;
}

/* The cgroup filter. Every event-producing program calls it after its cheap
 * checks and before resolving the path, so a filtered event costs a few map
 * lookups instead of a path walk and a 12 KB reservation. The id it stores is
 * the one submit_event() records and bump_drop_counter() charges, so the
 * filter, the event and drop attribution always agree on the cgroup. */
statfunc bool cgroup_wanted(__u64* cgroup_id)
{
    *cgroup_id = current_container_cgroup_id();
    return event_is_wanted(*cgroup_id);
}

/* True when the dentry's name is listed with `flag`. Each call zeroes its own
 * key: the read below does not clear the bytes after the NUL. A name that does
 * not fit the key is a miss, since the read would truncate it into what could
 * be a listed name. */
statfunc bool name_listed(struct dentry* dentry, __u8 flag)
{
    struct rt_name_key key = {};

    if (!dentry)
        return false;
    struct qstr d_name = BPF_CORE_READ(dentry, d_name);
    if (!d_name.name || d_name.len >= RT_NAME_FILTER_LEN)
        return false;
    if (bpf_probe_read_kernel_str(key.name, sizeof(key.name), d_name.name) <= 0)
        return false;

    __u8* flags = bpf_map_lookup_elem(&name_filter_map, &key);
    return flags && (*flags & flag);
}

/* The name filter: everything passes unless this handle listed names. An event
 * passes when the file's name is listed as a file, or its parent directory's
 * name is listed as a parent. */
statfunc bool name_wanted(struct dentry* dentry)
{
    __u32 key = RT_FILTER_CFG_KEY_NAMES;
    __u32* on = bpf_map_lookup_elem(&filter_cfg, &key);

    if (!on || !*on)
        return true;
    return name_listed(dentry, RT_NAME_FILE) || name_listed(BPF_CORE_READ(dentry, d_parent), RT_NAME_PARENT);
}

/* Per-event work this handle's consumer has opted out of. Read after the filter
 * and after the reservation, so a filtered-out event never pays for it; an
 * absent or unwritten slot means "skip nothing", which is the behaviour every
 * consumer had before the mask existed. */
statfunc __u32 skip_mask(void)
{
    __u32 key = RT_FILTER_CFG_KEY_SKIP;
    __u32* mask = bpf_map_lookup_elem(&filter_cfg, &key);

    return mask ? *mask : 0;
}

/* True when filename sits under one of the pushed directories, or when this
 * handle is not filtering on directories at all. */
statfunc bool dir_wanted(const char* filename)
{
    __u32 cfg_key = RT_FILTER_CFG_KEY_DIRS;
    __u32* on = bpf_map_lookup_elem(&filter_cfg, &cfg_key);
    if (!on || !*on)
    {
        return true;
    }

    __u32 heap_key = 0;
    struct rt_dir_prefix* key = bpf_map_lookup_elem(&dir_prefix_heap, &heap_key);
    if (!key)
    {
        return false;
    }

    long len = bpf_probe_read_kernel_str(key->path, sizeof(key->path), filename);
    if (len <= 0)
    {
        return false;
    }

    /* len counts the NUL; the trie matches the characters only. */
    key->prefixlen = (__u32)(len - 1) * 8;
    return bpf_map_lookup_elem(&monitored_dirs, key) != NULL;
}

statfunc bool completions_wanted(void)
{
    __u32 key = RT_FILTER_CFG_KEY_COMPLETE;
    __u32* on = bpf_map_lookup_elem(&filter_cfg, &key);

    return on && *on;
}

/* Only these three are reported after the fact: their event is built at entry,
 * before the kernel has decided whether the operation succeeds. An open is
 * reported as it happens and is never held. */
statfunc bool holds_until_complete(__u16 event_type)
{
    return event_type == RT_EV_FILE_ATTR || event_type == RT_EV_FILE_UNLINK || event_type == RT_EV_FILE_RENAME;
}

#endif

/* The op id for this thread's current operation.
 *
 * An entry of a DIFFERENT type belongs to an outer operation this one is
 * nested inside. Leaving it alone means the inner event is simply not held,
 * rather than consuming the outer one's completion: returns 0 then.
 *
 * Only a rename has two entry events. Both programs run on the same hook,
 * but the first program alone can take longer than the gap we would allow
 * for pairing them by age. Let the second event consume the right to reuse
 * the id and leave the entry in place for the return probe. One completion
 * then releases both halves, however far apart they ran.
 *
 * Any other entry of the SAME type is stale. An operation refused before
 * reaching the VFS has no return probe to clear it. Give this operation a
 * fresh id so its completion leaves the earlier events to the consumer's
 * expiry.
 *
 * There is one exception. The name filter checks the old and new dentries
 * separately, so only one half may pass. If that rename is then refused
 * before reaching vfs_rename, the next rename on this thread can consume
 * the unconsumed entry and share its id. That combination is rare compared
 * with splitting genuine pairs under process churn, and does not warrant
 * tracking the two sides separately. */
statfunc __u64 begin_operation(__u16 event_type)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct rt_inflight* existing = bpf_map_lookup_elem(&inflight_map, &id);

    if (existing)
    {
        if (existing->event_type != event_type)
        {
            return 0;
        }

        if (event_type == RT_EV_FILE_RENAME && !existing->consumed)
        {
            existing->consumed = 1;
            return existing->op_id;
        }
    }

    /* The low 16 bits hold CPU + 1. They distinguish simultaneous operations
     * across CPUs and keep the id nonzero even when the timestamp wraps. */
    __u64 now = bpf_ktime_get_boot_ns();
    __u64 op_id = (now << 16) | ((__u64)bpf_get_smp_processor_id() + 1);
    struct rt_inflight entry = {.op_id = op_id, .event_type = event_type, .consumed = 0};
    bpf_map_update_elem(&inflight_map, &id, &entry, BPF_ANY);
    return op_id;
}

/* Emits the completion for this thread's operation, if it has one. */
statfunc int submit_done(__u16 event_type, long ret)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct rt_inflight* entry = bpf_map_lookup_elem(&inflight_map, &id);
    if (!entry || entry->event_type != event_type)
    {
        return 0;
    }

    struct rt_op_done done = {
        .abi_major = RT_ABI_MAJOR,
        .event_type = RT_EV_OP_DONE,
        ._reserved0 = 0,
        .op_id = entry->op_id,
        /* The VFS helpers return int; widening it as signed keeps -EPERM
         * negative rather than turning it into a large positive. */
        .ret = (long long)(int)ret,
    };
    bpf_map_delete_elem(&inflight_map, &id);

    /* A lost completion is not an event drop: the consumer's own expiry
     * covers it, and counting it here would make every denied operation look
     * like data loss. */
    bpf_ringbuf_output(&rb, &done, sizeof(done), 0);
    return 0;
}

#ifndef RT_FILE_OPERATIONS_TEST

/* The two counters are charged separately because they answer different
 * questions. The global one is the in-band count a delivered record carries, so
 * a record that is itself lost has to hand back everything it was carrying. The
 * per-cgroup one is attribution: every one of those pending drops was already
 * charged to the cgroup that lost it, so charging them again here -- once per
 * subsequent failure -- grows the per-cgroup total with the square of the
 * number of drops. */
statfunc void bump_drop_counter_by(__u64 cgroup_id, __u32 global_n, __u32 cgroup_n)
{
    __u32 key = 0;
    __u32* counter = bpf_map_lookup_elem(&drops_map, &key);
    if (counter && global_n)
    {
        __sync_fetch_and_add(counter, global_n);
    }

    if (!cgroup_n)
    {
        return;
    }

    /* Attribute the drop to the cgroup that would have owned the event. */
    __u32* per_cgroup = bpf_map_lookup_elem(&cgroup_drops_map, &cgroup_id);
    if (!per_cgroup)
    {
        /* Create-then-look-up rather than create-with-1: two CPUs dropping for
         * the same cgroup at once both try to insert, one loses on BPF_NOEXIST,
         * and the loser must still find the winner's entry to add to. */
        __u32 zero = 0;
        bpf_map_update_elem(&cgroup_drops_map, &cgroup_id, &zero, BPF_NOEXIST);
        per_cgroup = bpf_map_lookup_elem(&cgroup_drops_map, &cgroup_id);
    }
    if (per_cgroup)
    {
        __sync_fetch_and_add(per_cgroup, cgroup_n);
    }
}

statfunc void bump_drop_counter(__u64 cgroup_id)
{
    bump_drop_counter_by(cgroup_id, 1, 1);
}

statfunc __u32 take_drop_counter(void)
{
    __u32 key = 0;
    __u32* counter = bpf_map_lookup_elem(&drops_map, &key);
    if (!counter)
    {
        return 0;
    }
    /* Lock-free read-and-clear that cannot lose a concurrent increment.
     *
     * The obvious `v = *counter; *counter = 0;` discards every drop another CPU
     * records between the two statements — precisely when drops happen, since
     * it took concurrent load to fill the ring at all. The obvious atomic fix,
     * __sync_fetch_and_and(counter, 0), does not compile for BPF: the backend
     * rejects 32-bit atomic swap ("unsupported atomic operation, please use 64
     * bit version") and widening the counter would change the map's value type.
     *
     * Subtracting exactly what was read achieves the same thing: an increment
     * landing between the read and the subtract survives it, because it is not
     * part of what gets subtracted. Worst case a drop is reported one event
     * later than it happened; none is lost.
     *
     * It has to be expressed as an ADD of the two's complement, with the result
     * discarded. BPF's only 32-bit atomic arithmetic instruction is add, so
     * __sync_fetch_and_sub lowers to an AtomicLoadSub the backend cannot select
     * either, and using an atomic's return value additionally requires the
     * fetch variant. Adding (0 - value) is the same operation in modular
     * arithmetic and compiles to the one instruction that exists. */
    __u32 value = *counter;
    if (value)
    {
        __sync_fetch_and_add(counter, 0u - value);
    }
    return value;
}

/* Manual dentry/vfsmount walker for the kprobe attach path (bpf_d_path is
 * not callable from kprobe context). Ported verbatim from the retired modern.bpf.c's
 * get_path_str_from_path().
 *
 * THE ONE SUBPROGRAM. Global linkage and all-scalar arguments are both load-
 * bearing on 4.18 -- see the statfunc/subprogfunc note at the top of this file.
 * The addresses arrive as __u64 and are cast back here; nothing is lost by
 * that, because every dereference below is a bpf_probe_read_kernel via
 * BPF_CORE_READ, so the pointer is an opaque address to the verifier either
 * way. CO-RE relocations are emitted at the access sites inside this function,
 * where the types are fully declared, so they are unaffected.
 *
 * Returns the byte offset into heaps_map[slot].data[] at which the
 * NUL-terminated absolute path begins, or negative on failure. Callers must
 * mask it with LIMIT_HALF() before indexing: to the verifier this is a value
 * returned from a subprogram, with no bounds of its own. */
subprogfunc long rt_walk_dentry(__u64 dentry_addr, __u64 vfsmnt_addr, __u32 slot)
{
    long ret;
    struct dentry *dentry, *dentry_parent, *dentry_mnt;
    struct vfsmount* vfsmnt;
    struct mount *mnt, *mnt_parent;
    const unsigned char* name;
    size_t name_len;

    __u32 slot_key = slot;
    struct buffer* out_buf = bpf_map_lookup_elem(&heaps_map, &slot_key);
    if (!out_buf)
        return -1;

    dentry = (struct dentry*)dentry_addr;
    vfsmnt = (struct vfsmount*)vfsmnt_addr;
    mnt = container_of(vfsmnt, struct mount, mnt);
    mnt_parent = BPF_CORE_READ(mnt, mnt_parent);

    size_t buf_off = HALF_BUF_SIZE;

    /* An explicit count: with the barrier in the body clang may unroll only
     * partially, and a 4.18 verifier rejects any backward jump. */
#pragma unroll MAX_PATH_COMPONENTS
    for (int i = 0; i < MAX_PATH_COMPONENTS; i++)
    {
        /* Every path reaches the next iteration with the same range here, so
         * the verifier can prune it whatever branch order clang chose. */
        buf_off = rt_limit_buf(buf_off);
        dentry_mnt = BPF_CORE_READ(vfsmnt, mnt_root);
        dentry_parent = BPF_CORE_READ(dentry, d_parent);

        if (dentry == dentry_mnt || dentry == dentry_parent)
        {
            if (dentry != dentry_mnt)
                break;
            if (mnt != mnt_parent)
            {
                dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
                mnt = mnt_parent;
                mnt_parent = BPF_CORE_READ(mnt, mnt_parent);
                vfsmnt = __builtin_preserve_access_index(&mnt->mnt);
                continue;
            }
            break;
        }

        name_len = (BPF_CORE_READ(dentry, d_name.len)) & (RT_PATH_MAX - 1);
        name = (const unsigned char*)BPF_CORE_READ(dentry, d_name.name);
        name_len = name_len + 1;

        if (name_len > buf_off)
            break;

        size_t new_buf_off = buf_off - name_len;
        ret = bpf_probe_read_kernel_str(&(out_buf->data[LIMIT_HALF(new_buf_off)]), name_len, (const char*)name);
        if (ret < 0)
            return ret;

        if (ret > 1)
        {
            buf_off -= 1;
            buf_off = LIMIT_HALF(buf_off);
            out_buf->data[buf_off] = '/';
            buf_off -= (ret - 1);
            buf_off = LIMIT_HALF(buf_off);
        }
        else
        {
            break;
        }
        dentry = dentry_parent;
    }

    if (buf_off != 0)
    {
        buf_off -= 1;
        buf_off = LIMIT_HALF(buf_off);
        out_buf->data[buf_off] = '/';
    }
    out_buf->data[HALF_BUF_SIZE - 1] = 0;
    /* The OFFSET, not the length. Every call site only ever tested this
     * against zero, so the change is invisible to them; buf_off is kept in
     * [0, HALF_BUF_SIZE-1] by the LIMIT_HALF discipline above, so the caller's
     * mask is provably a no-op on any real value. */
    return (long)buf_off;
}

/* Typed facade, so call sites keep compile-time type checking. Must be
 * force-inlined: its parameters are pointers, which is the shape that may not
 * cross a subprogram boundary. */
statfunc long rt_walk_path_at(struct dentry* dentry, struct vfsmount* mnt, __u32 slot)
{
    /* LSM arguments can retain trusted BTF pointer types through casts and
     * register moves. Helper-written stack values are scalars, as required by
     * the independently verified walker; copy the addresses, not the objects. */
    __u64 dentry_addr = 0, mnt_addr = 0;
    if (bpf_probe_read_kernel(&dentry_addr, sizeof(dentry_addr), &dentry) < 0 ||
        bpf_probe_read_kernel(&mnt_addr, sizeof(mnt_addr), &mnt) < 0)
        return -1;

    return rt_walk_dentry(dentry_addr, mnt_addr, slot);
}

/* Re-derives the string from the (slot, offset) pair rt_walk_dentry returned.
 * Also force-inlined -- it RETURNS a pointer, which is the same illegal shape
 * as taking one. The LIMIT_HALF mask is what gives the verifier a bound on a
 * value it got back from a subprogram; without it the indexing is rejected as
 * unbounded. */
statfunc const char* rt_slot_str(__u32 slot, long off)
{
    if (off < 0)
        return NULL;

    __u32 slot_key = slot;
    struct buffer* buf = bpf_map_lookup_elem(&heaps_map, &slot_key);
    if (!buf)
        return NULL;

    return (const char*)&buf->data[LIMIT_HALF((__u64)off)];
}

statfunc void get_inode_dev(struct inode* inode_ptr, __u64* inode, __u64* dev)
{
    if (!inode_ptr)
        return;
    bpf_probe_read_kernel(inode, sizeof(*inode), &inode_ptr->i_ino);
    struct super_block* sb = NULL;
    bpf_probe_read_kernel(&sb, sizeof(sb), &inode_ptr->i_sb);
    if (sb)
    {
        __u32 dev32 = 0;
        bpf_probe_read_kernel(&dev32, sizeof(dev32), &sb->s_dev);
        *dev = dev32;
    }
}

/* Ported from the retired modern.bpf.c's get_task_cwd(). Resolves `task`'s current
 * working directory into `dest`; returns -1 (dest left untouched by the
 * caller, which pre-clears it) on any failure in the chain. */
statfunc long get_task_cwd(char* dest, int size, struct task_struct* task)
{
    if (!task)
        return -1;

    struct fs_struct* fs = BPF_CORE_READ(task, fs);
    if (!fs)
        return -1;

    /* Two field reads rather than one 16-byte struct copy onto the BPF stack.
     * The `struct path pwd` local is gone, and with it every question about
     * whether a pointer to stack memory is an acceptable subprogram argument.
     * The pair can in principle tear across the two reads if the task calls
     * chdir() between them; that race is immaterial beside the one the
     * 320-step walk below already has. */
    struct dentry* pwd_dentry = BPF_CORE_READ(fs, pwd.dentry);
    struct vfsmount* pwd_mnt = BPF_CORE_READ(fs, pwd.mnt);

    const char* cwd_path = rt_slot_str(RT_SLOT_CWD, rt_walk_path_at(pwd_dentry, pwd_mnt, RT_SLOT_CWD));
    if (!cwd_path)
        return -1;

    /* The length, including the NUL, so a caller packing paths back to back
     * knows where the next one starts. */
    return bpf_probe_read_kernel_str(dest, size, cwd_path);
}

statfunc __u32 get_mnt_ns_inum(struct task_struct* task)
{
    if (!task)
        return 0;
    struct nsproxy* nsproxy = BPF_CORE_READ(task, nsproxy);
    if (!nsproxy)
        return 0;
    struct mnt_namespace* mnt_ns = BPF_CORE_READ(nsproxy, mnt_ns);
    if (!mnt_ns)
        return 0;
    return BPF_CORE_READ(mnt_ns, ns.inum);
}

/* Appends task's cwd to evt->paths at off, or an empty string when it cannot
 * be read, and returns the offset just past its NUL.
 *
 * The bound is what keeps the write inside paths[]: off can only reach here
 * after at most two previous paths, so refusing anything past 2 * RT_PATH_MAX
 * leaves a full RT_PATH_MAX for this one. */
statfunc __u32 append_task_cwd(struct rt_file_event_packed* evt, __u32 off, struct task_struct* task)
{
    if (off >= 2 * RT_PATH_MAX)
    {
        return off;
    }

    const __u64 at = rt_limit_paths(off);
    long len = task ? get_task_cwd(&evt->paths[at], RT_PATH_MAX, task) : -1;
    if (len <= 0)
    {
        evt->paths[at] = '\0';
        len = 1;
    }
    return (__u32)at + (__u32)len;
}

/* Called only for events cgroup_wanted() let through, with the id it read. */
statfunc void submit_event(__u16 event_type, const char* filename, __u64 ino, __u64 dev, __u64 cgroup_id)
{
    /* Before anything is reserved or counted. A path this handle never asked
     * about is not a drop: nothing was lost, it was never wanted. */
    if (!dir_wanted(filename))
    {
        return;
    }

    __u32 heap_key = 0;
    struct rt_file_event_packed* evt = bpf_map_lookup_elem(&event_heap, &heap_key);
    if (!evt)
    {
        bump_drop_counter(cgroup_id);
        return;
    }

    struct task_struct* current_task = (struct task_struct*)bpf_get_current_task();

    evt->abi_major = RT_ABI_MAJOR;
    evt->event_type = event_type;
    /* Non-zero only when this handle asked for completions and the operation
     * is one that is reported after it returns; see begin_operation(). */
    evt->op_id = (completions_wanted() && holds_until_complete(event_type)) ? begin_operation(event_type) : 0;
    evt->flags = 0;
    evt->_reserved0 = 0;
    evt->timestamp_ns = bpf_ktime_get_boot_ns();

    evt->pid = BPF_CORE_READ(current_task, tgid);
    /* bpf_get_current_uid_gid() packs the pair as (gid << 32 | uid), so the uid
     * is the LOW half. Reading them the other way round reported every event's
     * gid as its uid and vice versa. Nothing caught it because the only consumer
     * discards both fields, but host FIM whodata maps them straight onto an
     * alert's user and group attribution. */
    __u64 uid_gid = bpf_get_current_uid_gid();
    evt->uid = (__u32)uid_gid;
    evt->gid = (__u32)(uid_gid >> 32);
    evt->euid = BPF_CORE_READ(current_task, cred, euid.val);

    /* CONFIG_AUDIT-less kernels have no loginuid; zero would falsely
     * attribute their events to root instead of leaving audit identity unset. */
    struct task_struct___local* task_local = (struct task_struct___local*)current_task;
    kuid_t loginuid = {(__u32)-1};
    if (bpf_core_field_exists(task_local->loginuid))
    {
        loginuid = BPF_CORE_READ(task_local, loginuid);
    }
    evt->login_uid = loginuid.val;

    evt->inode = ino;
    evt->dev = dev;

    evt->cgroup_id = cgroup_id;
    evt->mnt_ns = get_mnt_ns_inum(current_task);

    evt->dropped = take_drop_counter();
    if (evt->dropped > 0)
    {
        evt->flags |= RT_F_DROPS_BEFORE;
    }

    bpf_probe_read_kernel_str(evt->comm, RT_COMM_MAX, (const char*)BPF_CORE_READ(current_task, comm));

    /* Direct null-byte writes rather than bpf_probe_read_kernel_str(..., "")
     * — see the retired modern.bpf.c's identical comment: libbpf < 0.6 can't resolve
     * relocations against the .rodata.str1.1 section an empty-string literal
     * would otherwise emit here, corrupting the object at load time. */
    evt->parent_comm[0] = '\0';

    /* filename, then cwd, then parent_cwd, each NUL-terminated, back to back.
     * `off` is where the next one goes and, at the end, how much of paths[] is
     * worth sending. */
    long name_len = bpf_probe_read_kernel_str(evt->paths, RT_PATH_MAX, filename);
    if (name_len <= 0)
    {
        /* No path means no event any consumer can use. Abandoning it is not
         * itself a drop, but take_drop_counter() above has already moved the
         * pending count into a record that is now going nowhere, so put it
         * back rather than losing it with the event. */
        if (evt->dropped)
        {
            bump_drop_counter_by(cgroup_id, evt->dropped, 0);
        }
        return;
    }
    __u32 off = (__u32)name_len;

    /* Two full dentry walks live below. A consumer that routes on cgroup_id and
     * filename reads none of what they produce, and on the kprobe path they are
     * the dominant per-event cost. The fields stay in the record and stay
     * null-terminated; they just arrive empty — and now cost one byte each
     * rather than 4096. */
    const int want_proc_context = (skip_mask() & RT_SKIP_PROC_CONTEXT) == 0;

    off = append_task_cwd(evt, off, want_proc_context ? current_task : NULL);

    evt->ppid = 0;
    struct task_struct* parent_task = BPF_CORE_READ(current_task, real_parent);
    if (parent_task)
    {
        /* ppid is one field read, not a walk, so it is never skipped. */
        evt->ppid = BPF_CORE_READ(parent_task, tgid);

        if (want_proc_context)
        {
            bpf_probe_read_kernel_str(
                evt->parent_comm, RT_COMM_MAX, (const char*)BPF_CORE_READ(parent_task, comm));
        }
    }

    off = append_task_cwd(evt, off, want_proc_context ? parent_task : NULL);

    __u64 size = RT_PACKED_HEAD_SIZE + off;

    /* off is 32 bits wide, so clang keeps the sum in a subregister and widens
     * it again at the call. Verifiers before 5.9 track no 32-bit bounds, so the
     * range the check below establishes is lost on the way and the helper's
     * size argument arrives unbounded ("R3 unbounded memory access"). The
     * barrier pins the value in a 64-bit register, where the bound survives. */
    barrier_var(size);
    if (size > sizeof(*evt) || bpf_ringbuf_output(&rb, evt, size, 0))
    {
        /* The ring was full. take_drop_counter() above already folded the
         * previously pending drops into this record, and the record is now
         * lost too, so charge all of them again rather than losing the count
         * with the event. */
        bump_drop_counter_by(cgroup_id, evt->dropped + 1, 1);
    }
}

statfunc bool is_regular_file(struct inode* inode)
{
    __u32 mode = 0;
    bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode);
    return (mode & 00170000) == 0100000;
}

/* ---- open/create (kprobe fallback: portable, always compiled) ---- */
SEC("kprobe/vfs_open")
int kprobe__vfs_open(struct pt_regs* ctx)
{
    struct path* path = (struct path*)PT_REGS_PARM1(ctx);
    struct file* file = (struct file*)PT_REGS_PARM2(ctx);
    if (!path || !file)
        return 0;

    fmode_t f_mode = 0;
    bpf_probe_read_kernel(&f_mode, sizeof(f_mode), &file->f_mode);
    __u32 f_flags = 0;
    bpf_probe_read_kernel(&f_flags, sizeof(f_flags), &file->f_flags);
    if (!(f_mode & FMODE_CREATED) && !(f_flags & O_CREAT) && !(f_flags & O_ACCMODE))
        return 0;

    struct dentry* dentry = NULL;
    bpf_probe_read_kernel(&dentry, sizeof(dentry), &path->dentry);
    if (!dentry)
        return 0;
    struct inode* d_inode = NULL;
    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &dentry->d_inode);
    if (!d_inode || !is_regular_file(d_inode))
        return 0;

    __u64 cgroup_id = 0;
    if (!cgroup_wanted(&cgroup_id) || !name_wanted(dentry))
        return 0;

    struct vfsmount* mnt = NULL;
    bpf_probe_read_kernel(&mnt, sizeof(mnt), &path->mnt);
    if (!mnt)
        return 0;

    const char* full_path = rt_slot_str(RT_SLOT_EVENT, rt_walk_path_at(dentry, mnt, RT_SLOT_EVENT));
    if (!full_path)
        return 0;

    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);
    submit_event(RT_EV_FILE_OPEN, full_path, inode, dev, cgroup_id);
    return 0;
}

/* ---- open/create (LSM: namespace-correct bpf_d_path, needs "bpf" active LSM) ---- */
SEC("lsm/file_open")
int BPF_PROG(file_open_dpath, struct file* file)
{
    fmode_t f_mode = 0;
    bpf_probe_read_kernel(&f_mode, sizeof(f_mode), &file->f_mode);
    __u32 f_flags = 0;
    bpf_probe_read_kernel(&f_flags, sizeof(f_flags), &file->f_flags);
    if (!(f_mode & FMODE_CREATED) && !(f_flags & O_CREAT) && !(f_flags & O_ACCMODE))
        return 0;

    struct inode* f_inode = NULL;
    bpf_probe_read_kernel(&f_inode, sizeof(f_inode), &file->f_inode);
    if (!f_inode || !is_regular_file(f_inode))
        return 0;

    __u64 cgroup_id = 0;
    if (!cgroup_wanted(&cgroup_id) || !name_wanted(BPF_CORE_READ(file, f_path.dentry)))
        return 0;

    char* full_path = bpf_map_lookup_elem(&dpath_map, &(__u32) {0});
    if (!full_path)
        return 0;
    if (bpf_d_path(&file->f_path, full_path, RT_PATH_MAX) < 0)
        return 0;

    __u64 inode = 0, dev = 0;
    get_inode_dev(f_inode, &inode, &dev);
    submit_event(RT_EV_FILE_OPEN, full_path, inode, dev, cgroup_id);
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(file_open_walk, struct file* file)
{
    fmode_t f_mode = 0;
    bpf_probe_read_kernel(&f_mode, sizeof(f_mode), &file->f_mode);
    __u32 f_flags = 0;
    bpf_probe_read_kernel(&f_flags, sizeof(f_flags), &file->f_flags);
    if (!(f_mode & FMODE_CREATED) && !(f_flags & O_CREAT) && !(f_flags & O_ACCMODE))
        return 0;

    struct inode* f_inode = NULL;
    bpf_probe_read_kernel(&f_inode, sizeof(f_inode), &file->f_inode);
    if (!f_inode || !is_regular_file(f_inode))
        return 0;

    struct dentry* dentry = BPF_CORE_READ(file, f_path.dentry);
    __u64 cgroup_id = 0;
    if (!cgroup_wanted(&cgroup_id) || !name_wanted(dentry))
        return 0;

    struct vfsmount* mnt = BPF_CORE_READ(file, f_path.mnt);
    const char* full_path = rt_slot_str(RT_SLOT_EVENT, rt_walk_path_at(dentry, mnt, RT_SLOT_EVENT));
    if (!full_path)
        return 0;

    __u64 inode = 0, dev = 0;
    get_inode_dev(f_inode, &inode, &dev);
    submit_event(RT_EV_FILE_OPEN, full_path, inode, dev, cgroup_id);
    return 0;
}

/* Keep the directory in dpath_map and the joined event path in its own
 * slot: process-context collection later reuses only RT_SLOT_CWD. */
statfunc const char* rt_lsm_dpath(struct path* dir, struct dentry* dentry)
{
    char* dir_path = bpf_map_lookup_elem(&dpath_map, &(__u32) {0});
    struct buffer* buf = bpf_map_lookup_elem(&heaps_map, &(__u32) {RT_SLOT_EVENT});
    if (!dir_path || !buf || bpf_d_path(dir, dir_path, RT_PATH_MAX) < 0)
        return NULL;

    /* d_name.name is `const unsigned char*`; cast as the retired modern.bpf.c did rather
     * than leaving a -Wpointer-sign warning in the object build. */
    const char* name = (const char*)BPF_CORE_READ(dentry, d_name.name);
    if (!name)
        return NULL;
    long len = bpf_probe_read_kernel_str(buf->data, HALF_BUF_SIZE, dir_path);
    if (len <= 1 || len >= HALF_BUF_SIZE)
        return NULL;
    __u32 off = len - 1;
    if (buf->data[LIMIT_HALF(off - 1)] != '/')
        buf->data[LIMIT_HALF(off++)] = '/';
    off = LIMIT_HALF(off);
    if (bpf_probe_read_kernel_str(&buf->data[off], HALF_BUF_SIZE - off, name) < 0)
        return NULL;
    return (const char*)buf->data;
}

SEC("lsm/path_unlink")
int BPF_PROG(path_unlink_dpath, struct path* path, struct dentry* dentry)
{
    struct inode* d_inode = BPF_CORE_READ(dentry, d_inode);
    if (!d_inode || !is_regular_file(d_inode))
        return 0;
    __u64 cgroup_id = 0;
    if (!cgroup_wanted(&cgroup_id) || !name_wanted(dentry))
        return 0;
    const char* full_path = rt_lsm_dpath(path, dentry);
    if (!full_path)
        return 0;
    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);
    submit_event(RT_EV_FILE_UNLINK, full_path, inode, dev, cgroup_id);
    return 0;
}

SEC("lsm/path_unlink")
int BPF_PROG(path_unlink_walk, struct path* path, struct dentry* dentry)
{
    struct inode* d_inode = BPF_CORE_READ(dentry, d_inode);
    if (!d_inode || !is_regular_file(d_inode))
        return 0;
    __u64 cgroup_id = 0;
    if (!cgroup_wanted(&cgroup_id) || !name_wanted(dentry))
        return 0;
    struct vfsmount* mnt = BPF_CORE_READ(path, mnt);
    if (!mnt)
        return 0;
    const char* full_path = rt_slot_str(RT_SLOT_EVENT, rt_walk_path_at(dentry, mnt, RT_SLOT_EVENT));
    if (!full_path)
        return 0;
    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);
    submit_event(RT_EV_FILE_UNLINK, full_path, inode, dev, cgroup_id);
    return 0;
}

/* Independent source and destination programs each resolve one path; their
 * events have no guaranteed order. */
statfunc int path_rename_dpath_event(struct path* dir, struct dentry* dentry,
                                    struct dentry* old_dentry)
{
    struct inode* d_inode = BPF_CORE_READ(old_dentry, d_inode);
    if (!d_inode || !is_regular_file(d_inode))
        return 0;
    __u64 cgroup_id = 0;
    if (!cgroup_wanted(&cgroup_id) || !name_wanted(dentry))
        return 0;
    const char* full_path = rt_lsm_dpath(dir, dentry);
    if (!full_path)
        return 0;
    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);
    submit_event(RT_EV_FILE_RENAME, full_path, inode, dev, cgroup_id);
    return 0;
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename_dpath, struct path* old_dir, struct dentry* old_dentry,
             struct path* new_dir, struct dentry* new_dentry, unsigned int flags)
{
    return path_rename_dpath_event(new_dir, new_dentry, old_dentry);
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename_old_dpath, struct path* old_dir, struct dentry* old_dentry,
             struct path* new_dir, struct dentry* new_dentry, unsigned int flags)
{
    return path_rename_dpath_event(old_dir, old_dentry, old_dentry);
}

statfunc int path_rename_walk_event(struct path* dir, struct dentry* dentry,
                                    struct dentry* old_dentry)
{
    struct inode* d_inode = BPF_CORE_READ(old_dentry, d_inode);
    if (!d_inode || !is_regular_file(d_inode))
        return 0;
    __u64 cgroup_id = 0;
    if (!cgroup_wanted(&cgroup_id) || !name_wanted(dentry))
        return 0;
    struct vfsmount* mnt = BPF_CORE_READ(dir, mnt);
    if (!mnt)
        return 0;
    const char* full_path = rt_slot_str(RT_SLOT_EVENT, rt_walk_path_at(dentry, mnt, RT_SLOT_EVENT));
    if (!full_path)
        return 0;
    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);
    submit_event(RT_EV_FILE_RENAME, full_path, inode, dev, cgroup_id);
    return 0;
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename_walk, struct path* old_dir, struct dentry* old_dentry,
             struct path* new_dir, struct dentry* new_dentry, unsigned int flags)
{
    return path_rename_walk_event(new_dir, new_dentry, old_dentry);
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename_old_walk, struct path* old_dir, struct dentry* old_dentry,
             struct path* new_dir, struct dentry* new_dentry, unsigned int flags)
{
    return path_rename_walk_event(old_dir, old_dentry, old_dentry);
}

/* Validate the dentry invariant rather than relying on a kernel version:
 * enterprise kernels backport the newer security_inode_setattr signature. */
statfunc struct dentry* resolve_dentry(struct dentry* dentry)
{
    struct inode* d_inode = NULL;
    struct super_block *i_sb = NULL, *d_sb = NULL;

    if (!dentry)
        return NULL;

    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &dentry->d_inode);
    if (!d_inode)
        return NULL;

    bpf_probe_read_kernel(&i_sb, sizeof(i_sb), &d_inode->i_sb);
    bpf_probe_read_kernel(&d_sb, sizeof(d_sb), &dentry->d_sb);

    return (i_sb && i_sb == d_sb) ? dentry : NULL;
}

SEC("kprobe/mnt_want_write")
int kprobe__mnt_want_write(struct pt_regs* ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u64 mnt = PT_REGS_PARM1(ctx);
    bpf_map_update_elem(&write_mnt_map, &id, &mnt, BPF_ANY);
    return 0;
}

/* The fd-based attribute syscalls (fchmod, fchown, ftruncate, futimens) take
 * their write reference through mnt_want_write_file(), which never reaches
 * mnt_want_write(), so without this the setattr hook has no mount to walk. */
SEC("kprobe/mnt_want_write_file")
int kprobe__mnt_want_write_file(struct pt_regs* ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    /* Split: BPF_CORE_READ() cannot nest another relocation in its argument. */
    struct file* file = (struct file*)PT_REGS_PARM1_CORE(ctx);
    __u64 mnt = (__u64)BPF_CORE_READ(file, f_path.mnt);
    bpf_map_update_elem(&write_mnt_map, &id, &mnt, BPF_ANY);
    return 0;
}

/* Match is_mounted() to exclude private mounts such as overlayfs's upper
 * layer, and require the claimed mount to belong to this superblock.
 * NULL lets the walker stop at the filesystem root. */
statfunc struct vfsmount* get_write_mnt(struct super_block* sb)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u64* val = bpf_map_lookup_elem(&write_mnt_map, &id);
    if (!val)
        return NULL;

    struct vfsmount* vfsmnt = (struct vfsmount*)*val;
    unsigned long ns = (unsigned long)BPF_CORE_READ(container_of(vfsmnt, struct mount, mnt), mnt_ns);
    if (!ns || ns >= (unsigned long)-4095 || BPF_CORE_READ(vfsmnt, mnt_sb) != sb)
        return NULL;

    return vfsmnt;
}

/* ---- attribute change ---- */
SEC("kprobe/security_inode_setattr")
int kprobe__security_inode_setattr(struct pt_regs* ctx)
{
    /* CORE reads avoid conditional direct ctx accesses that strict verifiers
     * reject as modified ctx pointer dereferences. */
    struct dentry* dentry = resolve_dentry((struct dentry*)PT_REGS_PARM1_CORE(ctx));
    struct iattr* attr = (struct iattr*)PT_REGS_PARM2_CORE(ctx);
    if (!dentry)
    {
        dentry = resolve_dentry((struct dentry*)PT_REGS_PARM2_CORE(ctx));
        attr = (struct iattr*)PT_REGS_PARM3_CORE(ctx);
    }
    if (!dentry)
        return 0;

    struct inode* d_inode = NULL;
    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &dentry->d_inode);
    if (!d_inode || !is_regular_file(d_inode))
        return 0;

    __u64 cgroup_id = 0;
    if (!cgroup_wanted(&cgroup_id) || !name_wanted(dentry))
        return 0;

    struct vfsmount* mnt = get_write_mnt(BPF_CORE_READ(d_inode, i_sb));

    /* An fd-based setattr names the mount the caller actually opened, which is
     * exact where get_write_mnt() only guarantees the same superblock and so
     * can pick an arbitrary bind mount of it. If ia_file is ever removed from
     * struct iattr, guard this with bpf_core_field_exists(). */
    if (BPF_CORE_READ(attr, ia_valid) & ATTR_FILE)
    {
        struct vfsmount* ia_mnt = BPF_CORE_READ(attr, ia_file, f_path.mnt);
        if (ia_mnt)
            mnt = ia_mnt;
    }

    const char* full_path = rt_slot_str(RT_SLOT_EVENT, rt_walk_path_at(dentry, mnt, RT_SLOT_EVENT));
    if (!full_path)
        return 0;

    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);
    submit_event(RT_EV_FILE_ATTR, full_path, inode, dev, cgroup_id);
    return 0;
}

/* ---- operation completions ----
 *
 * The only non-entry programs in this object. Each entry hook above builds its
 * event before the kernel has decided the operation's fate, so an attribute
 * change, unlink or rename that then fails would otherwise be reported as if
 * it had happened. These report the return value so the consumer can release
 * the event or drop it.
 *
 * notify_change rather than security_inode_setattr: the LSM hook is a
 * permission check that can refuse, while notify_change is the function that
 * actually applies the change and whose return says whether it worked. They
 * are attached only when the handle asked for completions.
 *
 * vfs_unlink and vfs_rename are the return side of the kprobe entry hooks AND
 * of the LSM ones: an LSM path hook runs before its VFS call, so on the LSM
 * path these are what says the operation really went through. An operation
 * denied before reaching the VFS layer produces no completion at all, which is
 * why the consumer also has to expire what it is holding. */
SEC("kretprobe/notify_change")
int kretprobe__notify_change(struct pt_regs* ctx)
{
    return submit_done(RT_EV_FILE_ATTR, PT_REGS_RC(ctx));
}

SEC("kretprobe/vfs_unlink")
int kretprobe__vfs_unlink(struct pt_regs* ctx)
{
    return submit_done(RT_EV_FILE_UNLINK, PT_REGS_RC(ctx));
}

SEC("kretprobe/vfs_rename")
int kretprobe__vfs_rename(struct pt_regs* ctx)
{
    return submit_done(RT_EV_FILE_RENAME, PT_REGS_RC(ctx));
}

/* ---- unlink (kprobe fallback) ---- */
SEC("kprobe/vfs_unlink")
int kprobe__vfs_unlink(struct pt_regs* ctx)
{
    struct dentry* dentry;
    if (LINUX_KERNEL_VERSION < KERNEL_VERSION(5, 12, 0))
    {
        dentry = (struct dentry*)PT_REGS_PARM2_CORE(ctx);
    }
    else
    {
        dentry = (struct dentry*)PT_REGS_PARM3_CORE(ctx);
    }
    if (!dentry)
        return 0;

    struct inode* d_inode = NULL;
    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &dentry->d_inode);
    if (!d_inode || !is_regular_file(d_inode))
        return 0;

    __u64 cgroup_id = 0;
    if (!cgroup_wanted(&cgroup_id) || !name_wanted(dentry))
        return 0;

    struct vfsmount* mnt = get_write_mnt(BPF_CORE_READ(d_inode, i_sb));

    const char* full_path = rt_slot_str(RT_SLOT_EVENT, rt_walk_path_at(dentry, mnt, RT_SLOT_EVENT));
    if (!full_path)
        return 0;

    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);
    submit_event(RT_EV_FILE_UNLINK, full_path, inode, dev, cgroup_id);
    return 0;
}

/* Keep the 5.12-6.17 layout for kernels lacking renamedata BTF. The
 * second namespace pointer keeps new_dentry at its original offset. */
struct renamedata___local
{
    void* old_mnt_userns;
    struct inode* old_dir;
    struct dentry* old_dentry;
    void* new_mnt_userns;
    struct inode* new_dir;
    struct dentry* new_dentry;
};

/* 6.18 replaces new_dir with new_parent and moves new_dentry; resolve
 * that layout through CO-RE only when the running kernel has it. */
struct renamedata___v618
{
    struct dentry* new_parent;
    struct dentry* new_dentry;
} __attribute__((preserve_access_index));

/* Each independently attached half resolves one path to stay within verifier
 * limits. Nothing serialises the source and destination events. */
statfunc int vfs_rename_event(struct pt_regs* ctx, bool old)
{
    struct dentry *old_dentry, *new_dentry;

    if (LINUX_KERNEL_VERSION < KERNEL_VERSION(5, 12, 0))
    {
        old_dentry = (struct dentry*)PT_REGS_PARM2_CORE(ctx);
        new_dentry = (struct dentry*)PT_REGS_PARM4_CORE(ctx);
    }
    else
    {
        struct renamedata___local* rd = (struct renamedata___local*)PT_REGS_PARM1_CORE(ctx);
        if (!rd)
            return 0;
        bpf_probe_read_kernel(&old_dentry, sizeof(old_dentry), &rd->old_dentry);
        struct renamedata___v618* rd618 = (void*)rd;
        if (bpf_core_field_exists(rd618->new_parent))
            new_dentry = BPF_CORE_READ(rd618, new_dentry);
        else
            bpf_probe_read_kernel(&new_dentry, sizeof(new_dentry), &rd->new_dentry);
    }
    if (!old_dentry || !new_dentry)
        return 0;

    struct inode* d_inode = NULL;
    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &old_dentry->d_inode);
    if (!d_inode || !is_regular_file(d_inode))
        return 0;

    __u64 cgroup_id = 0;
    if (!cgroup_wanted(&cgroup_id) || !name_wanted(old ? old_dentry : new_dentry))
        return 0;

    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);

    struct vfsmount* mnt = get_write_mnt(BPF_CORE_READ(d_inode, i_sb));

    const char* full_path = rt_slot_str(
        RT_SLOT_EVENT, rt_walk_path_at(old ? old_dentry : new_dentry, mnt, RT_SLOT_EVENT));
    if (full_path)
    {
        submit_event(RT_EV_FILE_RENAME, full_path, inode, dev, cgroup_id);
    }
    return 0;
}

SEC("kprobe/vfs_rename")
int kprobe__vfs_rename(struct pt_regs* ctx)
{
    return vfs_rename_event(ctx, false);
}

SEC("kprobe/vfs_rename")
int kprobe__vfs_rename_old(struct pt_regs* ctx)
{
    return vfs_rename_event(ctx, true);
}

/* ---- listening sockets ----
 *
 * A TCP socket becomes a listener in inet_csk_listen_start() and stops being
 * one in inet_csk_listen_stop(). A UDP socket counts as one while it is bound
 * to a port it chose, which bind() marks with SOCK_BINDPORT_LOCK; the
 * ephemeral port the kernel gives a client never carries it. A listen() or
 * bind() is reported on its return, and only when it succeeded. */

#define SOCK_BINDPORT_LOCK 8

/* The socket a listen() or bind() is working on, from its entry probe to its
 * return probe. Keyed by thread, like write_mnt_map, so an entry stays only
 * for the length of one call; LRU, so a missed return cannot leak one. An
 * entry a missed return left behind holds the other call's protocol, so a
 * later return probe of the other kind does not take it. */
struct socket_call
{
    __u64 sk;
    __u64 cgroup_id;
    __u32 protocol;
    __u32 _reserved;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct socket_call);
    __uint(max_entries, 1 << 12);
} socket_call_map SEC(".maps");

/* Both are bitfields on older kernels, so PROBED reads, which also handle a
 * plain field. */
statfunc __u16 socket_protocol(struct sock* sk)
{
    return (__u16)BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol);
}

statfunc bool socket_port_locked(struct sock* sk)
{
    return (BPF_CORE_READ_BITFIELD_PROBED(sk, sk_userlocks) & SOCK_BINDPORT_LOCK) != 0;
}

/* Sets every field: ring memory is not zeroed. */
statfunc void submit_socket_event(struct sock* sk, __u64 cgroup_id, __u8 opened)
{
    struct rt_socket_event* evt = bpf_ringbuf_reserve(&rb, sizeof(*evt), 0);
    if (!evt)
    {
        bump_drop_counter(cgroup_id);
        return;
    }

    evt->abi_major = RT_ABI_MAJOR;
    evt->event_type = RT_EV_SOCKET_LISTEN;
    evt->flags = 0;
    evt->_reserved0 = 0;
    evt->timestamp_ns = bpf_ktime_get_boot_ns();
    evt->cgroup_id = cgroup_id;
    evt->pid = bpf_get_current_pid_tgid() >> 32;
    evt->dropped = take_drop_counter();
    if (evt->dropped > 0)
    {
        evt->flags |= RT_F_DROPS_BEFORE;
    }
    evt->family = BPF_CORE_READ(sk, __sk_common.skc_family);
    evt->port = BPF_CORE_READ(sk, __sk_common.skc_num);
    evt->protocol = (__u8)socket_protocol(sk);
    evt->opened = opened;
    evt->_reserved1 = 0;
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));

    bpf_ringbuf_submit(evt, 0);
}

/* Entry probe: remembers the socket when its protocol matches and its cgroup
 * is wanted, so the host's other binds never touch the map. */
statfunc void remember_socket_call(struct sock* sk, __u16 protocol)
{
    struct socket_call call = {};

    if (!sk || socket_protocol(sk) != protocol || !cgroup_wanted(&call.cgroup_id))
        return;
    call.sk = (__u64)sk;
    call.protocol = protocol;

    __u64 id = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&socket_call_map, &id, &call, BPF_ANY);
}

/* Return probe: the remembered socket when the call succeeded and was
 * remembered for this protocol, else NULL. The entry is removed either way. */
statfunc struct sock* recall_socket_call(struct pt_regs* ctx, __u16 protocol, __u64* cgroup_id)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct socket_call* found = bpf_map_lookup_elem(&socket_call_map, &id);
    if (!found)
        return NULL;

    struct socket_call call = *found;
    bpf_map_delete_elem(&socket_call_map, &id);
    if (call.protocol != protocol || (int)PT_REGS_RC_CORE(ctx) != 0)
        return NULL;

    *cgroup_id = call.cgroup_id;
    return (struct sock*)call.sk;
}

SEC("kprobe/inet_csk_listen_start")
int kprobe__inet_csk_listen_start(struct pt_regs* ctx)
{
    remember_socket_call((struct sock*)PT_REGS_PARM1_CORE(ctx), IPPROTO_TCP);
    return 0;
}

SEC("kretprobe/inet_csk_listen_start")
int kretprobe__inet_csk_listen_start(struct pt_regs* ctx)
{
    __u64 cgroup_id = 0;
    struct sock* sk = recall_socket_call(ctx, IPPROTO_TCP, &cgroup_id);
    if (sk)
        submit_socket_event(sk, cgroup_id, 1);
    return 0;
}

/* Called only for a socket that is listening, on close or disconnect. */
SEC("kprobe/inet_csk_listen_stop")
int kprobe__inet_csk_listen_stop(struct pt_regs* ctx)
{
    struct sock* sk = (struct sock*)PT_REGS_PARM1_CORE(ctx);
    __u64 cgroup_id = 0;

    if (sk && socket_protocol(sk) == IPPROTO_TCP && cgroup_wanted(&cgroup_id))
        submit_socket_event(sk, cgroup_id, 0);
    return 0;
}

statfunc void remember_udp_bind(struct pt_regs* ctx)
{
    struct socket* sock = (struct socket*)PT_REGS_PARM1_CORE(ctx);
    if (sock)
        remember_socket_call(BPF_CORE_READ(sock, sk), IPPROTO_UDP);
}

/* The port lock is set by a successful bind, so it is read on return. */
statfunc void submit_udp_bind(struct pt_regs* ctx)
{
    __u64 cgroup_id = 0;
    struct sock* sk = recall_socket_call(ctx, IPPROTO_UDP, &cgroup_id);
    if (sk && socket_port_locked(sk))
        submit_socket_event(sk, cgroup_id, 1);
}

SEC("kprobe/inet_bind")
int kprobe__inet_bind(struct pt_regs* ctx)
{
    remember_udp_bind(ctx);
    return 0;
}

SEC("kretprobe/inet_bind")
int kretprobe__inet_bind(struct pt_regs* ctx)
{
    submit_udp_bind(ctx);
    return 0;
}

SEC("kprobe/inet6_bind")
int kprobe__inet6_bind(struct pt_regs* ctx)
{
    remember_udp_bind(ctx);
    return 0;
}

SEC("kretprobe/inet6_bind")
int kretprobe__inet6_bind(struct pt_regs* ctx)
{
    submit_udp_bind(ctx);
    return 0;
}

/* Every UDP socket passes here on close, so the lock tells a listener apart. A
 * locked socket is not unhashed on disconnect, so this is its close. */
SEC("kprobe/udp_lib_unhash")
int kprobe__udp_lib_unhash(struct pt_regs* ctx)
{
    struct sock* sk = (struct sock*)PT_REGS_PARM1_CORE(ctx);
    __u64 cgroup_id = 0;

    if (sk && socket_protocol(sk) == IPPROTO_UDP && socket_port_locked(sk) && cgroup_wanted(&cgroup_id))
        submit_socket_event(sk, cgroup_id, 0);
    return 0;
}

/* ---- processes ----
 *
 * Raw tracepoints: they hand over the tracepoint's arguments as they are, so
 * the programs read the task through CO-RE and never touch the tracepoint's
 * own record, whose layout differs between kernels. Each program reads only
 * the arguments it names: 4.18's sched_process_exit has a single one, and the
 * kernel refuses a raw tracepoint program that reads past the last.
 *
 * The cgroup is the current task's, as for every other event: the process's
 * own at exec and exit, the parent's at fork. The fork record is written
 * before the child first runs, so a process's records arrive in the order they
 * happened. */

/* How long the task's process has existed. Both clocks are CLOCK_MONOTONIC,
 * and the leader's start, because a thread's own start is when the thread
 * started; a thread that execs takes over the leader's. */
statfunc __u64 process_age(struct task_struct* task)
{
    return bpf_ktime_get_ns() - BPF_CORE_READ(task, group_leader, start_time);
}

/* Sets every field: ring memory is not zeroed. The comm is the current task's,
 * which at a fork is also the child's. */
statfunc void submit_process_event(__u64 cgroup_id, __u32 pid, __u8 kind, __u64 age_ns)
{
    struct rt_process_event* evt = bpf_ringbuf_reserve(&rb, sizeof(*evt), 0);
    if (!evt)
    {
        bump_drop_counter(cgroup_id);
        return;
    }

    evt->abi_major = RT_ABI_MAJOR;
    evt->event_type = RT_EV_PROCESS;
    evt->flags = 0;
    evt->_reserved0 = 0;
    evt->timestamp_ns = bpf_ktime_get_boot_ns();
    evt->cgroup_id = cgroup_id;
    evt->pid = pid;
    evt->dropped = take_drop_counter();
    if (evt->dropped > 0)
    {
        evt->flags |= RT_F_DROPS_BEFORE;
    }
    evt->age_ns = age_ns;
    evt->kind = kind;
    __builtin_memset(evt->_reserved1, 0, sizeof(evt->_reserved1));
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));

    bpf_ringbuf_submit(evt, 0);
}

/* args[0]: the task, which is current and already carries the process's pid. */
SEC("raw_tracepoint/sched_process_exec")
int raw_tp__sched_process_exec(struct bpf_raw_tracepoint_args* ctx)
{
    struct task_struct* task = (struct task_struct*)ctx->args[0];
    __u64 cgroup_id = 0;

    if (task && cgroup_wanted(&cgroup_id))
        submit_process_event(cgroup_id, BPF_CORE_READ(task, tgid), RT_PROCESS_EXEC, process_age(task));
    return 0;
}

/* args[0]: the exiting task. Reported only for the process's last thread: the
 * signal struct's live count has already dropped this thread when the
 * tracepoint fires. */
SEC("raw_tracepoint/sched_process_exit")
int raw_tp__sched_process_exit(struct bpf_raw_tracepoint_args* ctx)
{
    struct task_struct* task = (struct task_struct*)ctx->args[0];
    __u64 cgroup_id = 0;

    if (!task || BPF_CORE_READ(task, signal, live.counter) != 0 || !cgroup_wanted(&cgroup_id))
        return 0;
    submit_process_event(cgroup_id, BPF_CORE_READ(task, tgid), RT_PROCESS_EXIT, process_age(task));
    return 0;
}

/* args[1]: the child. A thread shares its creator's tgid and is not reported. */
SEC("raw_tracepoint/sched_process_fork")
int raw_tp__sched_process_fork(struct bpf_raw_tracepoint_args* ctx)
{
    struct task_struct* child = (struct task_struct*)ctx->args[1];
    __u64 cgroup_id = 0;

    if (!child)
        return 0;
    const __u32 pid = BPF_CORE_READ(child, pid);
    const __u32 tgid = BPF_CORE_READ(child, tgid);
    if (pid == tgid && cgroup_wanted(&cgroup_id))
        submit_process_event(cgroup_id, tgid, RT_PROCESS_FORK, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";

#endif /* RT_FILE_OPERATIONS_TEST */
