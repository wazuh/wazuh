/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * eBPF Module engine: load/attach/select/poll for any consumer, with no FIM
 * types, no callback-registration singleton and no fixed hook set. A caller
 * gets exactly the programs its rt_filter asks for.
 *
 * libbpf is loaded via dlopen() at rt_open() time, not linked at build time
 * (no `-lbpf` anywhere in this file or its CMake target): fimebpf.so is
 * hard-linked into wazuh-syscheckd (see src/syscheckd/CMakeLists.txt), so a
 * build-time libbpf dependency here would make the whole agent binary
 * refuse to start on any host without libbpf installed. rt_filter.libbpf_path
 * names the copy to bind (the agent passes its bundled one); the system
 * libbpf.so is only the fallback.
 *
 * Loading the object is the capability check: rt_open() tries the LSM d_path,
 * LSM walk and kprobe file hooks in turn, and only when none of them loads does
 * report_open_failure() probe for kernel BTF and the BPF ring buffer to name
 * the cause.
 */

#include "rt_engine.h"

/* Not <bpf/libbpf.h>: libbpf is dlopen()'d, and this tree ships libbpf.so
 * without its headers. See rt_libbpf_shim.h for why the types are shadowed. */
#include "rt_libbpf_shim.h"

#include "cgroup_host_mode.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define BPF_OBJ_PATH_FALLBACK "rt_file.bpf.o"
#define LSM_LIST_FILE "/sys/kernel/security/lsm"
#define KERNEL_BTF_FILE "/sys/kernel/btf/vmlinux"
#define RT_PROG_NAME_MAX 64
/* The kernel's ENOTSUPP, which userspace headers do not define. */
#define RT_ENOTSUPP 524
#define LIBBPF_SONAME_PRIMARY "libbpf.so.1"
#define LIBBPF_SONAME_FALLBACK "libbpf.so"

/* Function-pointer table for every libbpf entry point this engine needs,
 * resolved via dlsym() once per process. Retains the retired syscheckd
 * bpf_helpers.h's
 * w_bpf_helpers_t dispatch-table pattern (same reason: late-bound, so a
 * missing libbpf.so doesn't stop the containing .so from loading). */
struct libbpf_api
{
    void* module;
    struct bpf_object* (*open_file)(const char*, const struct bpf_object_open_opts*);
    int (*load)(struct bpf_object*);
    void (*close_obj)(struct bpf_object*);
    struct bpf_program* (*next_program)(const struct bpf_object*, struct bpf_program*);
    const char* (*section_name)(const struct bpf_program*);
    const char* (*prog_name)(const struct bpf_program*);
    int (*set_autoload)(struct bpf_program*, bool);
    bool (*autoload)(const struct bpf_program*);
    struct bpf_link* (*attach)(struct bpf_program*);
    int (*find_map_fd_by_name)(struct bpf_object*, const char*);
    struct ring_buffer* (*rb_new)(int, ring_buffer_sample_fn, void*, const struct ring_buffer_opts*);
    int (*rb_poll)(struct ring_buffer*, int);
    void (*rb_free)(struct ring_buffer*);
    int (*link_destroy)(struct bpf_link*);

    /* Map access, for draining per-cgroup drop accounting. */
    int (*map_get_next_key)(int, const void*, void*);
    int (*map_lookup_elem)(int, const void*, void*);
    int (*map_update_elem)(int, const void*, const void*, unsigned long long);
    int (*map_delete_elem)(int, const void*);
    /* Preferred: one syscall, and atomic against the BPF side still
     * incrementing the entry. Optional because an older libbpf lacks it, and
     * kernels before 5.14 reject it for hash maps; rt_drain_drops() falls back
     * to lookup plus delete in both cases. */
    int (*map_lookup_and_delete_elem)(int, const void*, void*);

    /* BTF, for reading a v1 controller's `enum cgroup_subsys_id` value out of
     * the running kernel rather than inferring it from the row order of
     * /proc/cgroups -- see rt_subsys_index_from_btf().
     *
     * OPTIONAL, deliberately. btf__load_vmlinux_btf() arrived in libbpf 0.5,
     * and an engine that refused to start without it would turn a host that
     * merely falls back to /proc/cgroups into a host with no eBPF at all. The
     * resolver below treats a null entry exactly as it treats a kernel with no
     * BTF.
     *
     * btf__type_by_id() returns a `const struct btf_type*`; it is held as
     * `const void*` so this file can read the record through its own
     * declaration without shadowing the UAPI type's name. */
    struct btf* (*btf_load_vmlinux)(void);
    int (*btf_find_by_name_kind)(const struct btf*, const char*, unsigned int);
    const void* (*btf_type_by_id)(const struct btf*, unsigned int);
    const char* (*btf_name_by_offset)(const struct btf*, unsigned int);
    void (*btf_free)(struct btf*);

    /* Optional: only used to name the missing feature when nothing loads. */
    int (*probe_map_type)(int, const void*);

    /* Optional, resolved as a set: lets a handle leave out the maps its event
     * types never use, see configure_maps(). Without them every handle creates
     * every map of the object. */
    struct bpf_map* (*find_map_by_name)(const struct bpf_object*, const char*);
    int (*map_set_autocreate)(struct bpf_map*, bool);
    int (*map_set_max_entries)(struct bpf_map*, unsigned int);
};

static struct libbpf_api g_libbpf;
static int g_libbpf_resolved = 0; /* 0 = not attempted, 1 = attempted (see g_libbpf.module for outcome) */

/* Where diagnostics go. Carried separately from the handle because the first
 * failures happen before a handle exists (bad filter, no libbpf, object won't
 * open), and those are precisely the ones a consumer needs to see. */
struct rt_log_target
{
    rt_log_fn fn;
    void* user;
};

/* One line of diagnostics. Falls back to stderr so the standalone harness and
 * any consumer that passes no sink behave as before. The format attribute is
 * what lets -Wformat catch a bad call here rather than at the vsnprintf. */
__attribute__((format(printf, 3, 4))) static void
rt_log(const struct rt_log_target* target, int level, const char* fmt, ...)
{
    char msg[512];
    va_list args;
    va_start(args, fmt);
    const int written = vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);

    if (written < 0)
    {
        return;
    }

    if (target && target->fn)
    {
        target->fn(level, msg, target->user);
    }
    else
    {
        fprintf(stderr, "[rt_engine] %s\n", msg);
    }
}

/* The hierarchy probe moved to shared_modules/common/cgroup_host_mode.h, so
 * that container_instances asks the same question of the same code rather
 * than carrying a second copy that can drift (#37203 O4). What used to be
 * local to this file is now the policy the whole feature shares; the only
 * thing kept here is the engine's own reading of the answer.
 *
 * Still deliberately userspace-side: the hierarchy is a host constant, and
 * detecting it in the BPF program would need a config map written at load
 * time. */

#define RT_RESOLVE_SYM(field, sym)                                                                                   \
    do                                                                                                               \
    {                                                                                                                \
        *(void**)(&g_libbpf.field) = dlsym(mod, sym);                                                               \
        if (!g_libbpf.field)                                                                                         \
        {                                                                                                            \
            rt_log(log,                                                                                              \
                   RT_LOG_ERROR,                                                                                     \
                   "libbpf at '%s' is missing symbol '%s'; it is too old for this engine",                           \
                   bound,                                                                                            \
                   sym);                                                                                             \
            dlclose(mod);                                                                                           \
            return 0;                                                                                               \
        }                                                                                                            \
    } while (0)

static int resolve_libbpf(const struct rt_log_target* log, const char* libbpf_path, char** bound_path)
{
    /* The caller's own copy first. A bare soname binds whatever the host has,
     * and a host libbpf old enough to lack one of the symbols below fails the
     * open outright — see rt_filter.libbpf_path. */
    const char* bound = NULL;
    void* mod = NULL;
    if (libbpf_path && libbpf_path[0])
    {
        mod = dlopen(libbpf_path, RTLD_NOW);
        if (mod)
        {
            bound = libbpf_path;
        }
        else
        {
            rt_log(log,
                   RT_LOG_WARN,
                   "dlopen('%s') failed (%s); falling back to the system libbpf, which may be too old",
                   libbpf_path,
                   dlerror());
        }
    }
    if (!mod)
    {
        mod = dlopen(LIBBPF_SONAME_PRIMARY, RTLD_NOW);
        bound = LIBBPF_SONAME_PRIMARY;
    }
    if (!mod)
    {
        mod = dlopen(LIBBPF_SONAME_FALLBACK, RTLD_NOW);
        bound = LIBBPF_SONAME_FALLBACK;
    }
    if (!mod)
    {
        rt_log(log, RT_LOG_ERROR, "dlopen(libbpf) failed: %s", dlerror());
        return 0;
    }
    rt_log(log, RT_LOG_DEBUG, "libbpf bound from '%s'", bound);

    RT_RESOLVE_SYM(open_file, "bpf_object__open_file");
    RT_RESOLVE_SYM(load, "bpf_object__load");
    RT_RESOLVE_SYM(close_obj, "bpf_object__close");
    RT_RESOLVE_SYM(next_program, "bpf_object__next_program");
    RT_RESOLVE_SYM(section_name, "bpf_program__section_name");
    RT_RESOLVE_SYM(prog_name, "bpf_program__name");
    RT_RESOLVE_SYM(set_autoload, "bpf_program__set_autoload");
    RT_RESOLVE_SYM(autoload, "bpf_program__autoload");
    RT_RESOLVE_SYM(attach, "bpf_program__attach");
    RT_RESOLVE_SYM(find_map_fd_by_name, "bpf_object__find_map_fd_by_name");
    RT_RESOLVE_SYM(rb_new, "ring_buffer__new");
    RT_RESOLVE_SYM(rb_poll, "ring_buffer__poll");
    RT_RESOLVE_SYM(rb_free, "ring_buffer__free");
    RT_RESOLVE_SYM(link_destroy, "bpf_link__destroy");
    RT_RESOLVE_SYM(map_get_next_key, "bpf_map_get_next_key");
    RT_RESOLVE_SYM(map_lookup_elem, "bpf_map_lookup_elem");
    RT_RESOLVE_SYM(map_update_elem, "bpf_map_update_elem");
    RT_RESOLVE_SYM(map_delete_elem, "bpf_map_delete_elem");

    /* Optional — see the struct comment. The fallback costs one extra syscall
     * per reported cgroup and a narrow race with the BPF side, not correctness
     * of the visible-loss guarantee. */
    *(void**)(&g_libbpf.map_lookup_and_delete_elem) = dlsym(mod, "bpf_map_lookup_and_delete_elem");
    *(void**)(&g_libbpf.probe_map_type) = dlsym(mod, "libbpf_probe_bpf_map_type");

    *(void**)(&g_libbpf.find_map_by_name) = dlsym(mod, "bpf_object__find_map_by_name");
    *(void**)(&g_libbpf.map_set_autocreate) = dlsym(mod, "bpf_map__set_autocreate");
    *(void**)(&g_libbpf.map_set_max_entries) = dlsym(mod, "bpf_map__set_max_entries");
    if (!g_libbpf.find_map_by_name || !g_libbpf.map_set_autocreate || !g_libbpf.map_set_max_entries)
    {
        g_libbpf.find_map_by_name = NULL;
    }

    /* Also optional, and for a different reason: these are a correctness
     * improvement on one rare class of host, not a requirement anywhere. A
     * libbpf too old to have them leaves the engine exactly as capable as it
     * was before they existed. Resolved as a set -- a partial set is no use,
     * so one missing symbol disables the lot rather than leaving a half-built
     * path to be discovered at the call. */
    *(void**)(&g_libbpf.btf_load_vmlinux) = dlsym(mod, "btf__load_vmlinux_btf");
    *(void**)(&g_libbpf.btf_find_by_name_kind) = dlsym(mod, "btf__find_by_name_kind");
    *(void**)(&g_libbpf.btf_type_by_id) = dlsym(mod, "btf__type_by_id");
    *(void**)(&g_libbpf.btf_name_by_offset) = dlsym(mod, "btf__name_by_offset");
    *(void**)(&g_libbpf.btf_free) = dlsym(mod, "btf__free");
    if (!g_libbpf.btf_load_vmlinux || !g_libbpf.btf_find_by_name_kind || !g_libbpf.btf_type_by_id ||
        !g_libbpf.btf_name_by_offset || !g_libbpf.btf_free)
    {
        g_libbpf.btf_load_vmlinux = NULL;
        rt_log(log,
               RT_LOG_DEBUG,
               "libbpf at '%s' has no usable BTF API; a v1 controller's subsystem index will be taken from "
               "/proc/cgroups instead",
               bound);
    }

    *bound_path = strdup(bound);
    if (!*bound_path)
    {
        rt_log(log, RT_LOG_ERROR, "out of memory retaining the libbpf binding path");
        dlclose(mod);
        return 0;
    }
    g_libbpf.module = mod;
    return 1;
}

static int ensure_libbpf_loaded(const struct rt_log_target* log, const char* libbpf_path)
{
    static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    static char* bound_path = NULL;
    static int mismatch_warned = 0;
    int warn = 0;

    /* Every caller takes the lock so the immutable table is published even
     * to callers arriving after the first resolution has completed. */
    pthread_mutex_lock(&mutex);
    if (!g_libbpf_resolved)
    {
        resolve_libbpf(log, libbpf_path, &bound_path);
        /* Failure is sticky too: a second consumer must not retry binding. */
        g_libbpf_resolved = 1;
    }
    else if (bound_path && libbpf_path && libbpf_path[0] && strcmp(bound_path, libbpf_path) != 0 &&
             !mismatch_warned)
    {
        mismatch_warned = 1;
        warn = 1;
    }
    const int usable = g_libbpf.module != NULL;
    pthread_mutex_unlock(&mutex);

    if (warn)
    {
        rt_log(log, RT_LOG_WARN, "libbpf request '%s' ignored; process already bound to '%s'", libbpf_path, bound_path);
    }
    return usable;
}

/* Upper bound on attached programs. rt_file.bpf.c defines a handful of hooks
 * and select_programs() can only ever keep a subset of them, so a fixed array
 * avoids a heap allocation on the attach path; the assert-like guard below
 * turns a future overflow into a refused open rather than memory corruption.
 * A handle asking for every event type attaches 17 today: 6 file, 8 socket and
 * 3 process programs. */
#define RT_MAX_LINKS 24

struct rt_engine_handle
{
    struct bpf_object* obj;
    struct ring_buffer* rb;
    struct rt_sinks current_sinks;
    void* current_user;

    /* Every link returned by bpf_program__attach. These were previously
     * dropped on the floor: bpf_object__close does NOT detach them, so the
     * programs stayed attached for the life of the process. The kernel then
     * kept writing into a ring buffer with no consumer (the program holds a
     * reference to the map, so freeing our side does not stop it), the drop
     * counter climbed against nobody, and a subsequent rt_open attached a
     * second copy of every program — duplicate events for every operation. */
    struct bpf_link* links[RT_MAX_LINKS];
    unsigned int link_count;

    struct rt_log_target log;

    /* fd of cgroup_drops_map, or -1 when the loaded object predates it. */
    int cgroup_drops_fd;
    int cgroup_drops_absent_reported;
    /* Set once the kernel has refused the atomic lookup-and-delete on it. */
    int cgroup_drops_non_atomic;

    /* fds of the filtering maps, or -1 when the object predates them. */
    int filter_cfg_fd;
    int cgroup_allow_fd;
    int monitored_dirs_fd;

    /* What rt_set_dir_filter() last got into the kernel, so a later call writes
     * only the difference and can retry whatever did not fit. NULL until the
     * first call; `dir_count` entries, each owned. */
    char** dirs;
    unsigned int dir_count;
    int dir_filter_on;

    wz_cgroup_mode_t cgroup_mode;
    int v1_subsys_configured;

    /* Rejected-record accounting; reported once per handle so a stale object
     * cannot flood the log. */
    unsigned long long rejected;
    int rejected_reported;

    /* Where each packed ring record is decoded before the sink sees it. One
     * per handle rather than one per callback: it is 12 KiB, and the ring
     * buffer callback is only ever entered from the thread inside rt_poll(). */
    struct rt_file_event decoded;
};

/* Detach every attached program. Ordered before the ring buffer is freed so
 * the kernel stops producing before the consumer goes away. */
static void destroy_links(struct rt_engine_handle* h)
{
    for (unsigned int i = 0; i < h->link_count; ++i)
    {
        if (h->links[i])
        {
            g_libbpf.link_destroy(h->links[i]);
            h->links[i] = NULL;
        }
    }
    h->link_count = 0;
}

static int is_bpf_lsm_active(void)
{
    FILE* f = fopen(LSM_LIST_FILE, "r");
    if (!f)
    {
        return 0;
    }
    char line[512] = {0};
    int active = 0;
    if (fgets(line, sizeof(line), f))
    {
        char* tok = strtok(line, ",\n");
        while (tok)
        {
            if (strcmp(tok, "bpf") == 0)
            {
                active = 1;
                break;
            }
            tok = strtok(NULL, ",\n");
        }
    }
    fclose(f);
    return active;
}

/* Maps a BPF program's section name to the rt_event_type bit it serves, so
 * filter->type_mask selects event producers. Auxiliary dependencies are
 * handled by select_programs(). */
static unsigned int type_bit_for_section(const char* sec)
{
    if (strstr(sec, "vfs_open") || strcmp(sec, "lsm/file_open") == 0)
    {
        return RT_FILE_OPEN_BIT;
    }
    /* notify_change completes the setattr event but does not share a name with
     * it, so it has to be named here; the unlink and rename return probes are
     * already caught by the substring tests below. */
    if (strstr(sec, "setattr") || strcmp(sec, "kretprobe/notify_change") == 0)
    {
        return RT_FILE_ATTR_BIT;
    }
    if (strstr(sec, "vfs_unlink") || strcmp(sec, "lsm/path_unlink") == 0)
    {
        return RT_FILE_UNLINK_BIT;
    }
    if (strstr(sec, "vfs_rename") || strcmp(sec, "lsm/path_rename") == 0)
    {
        return RT_FILE_RENAME_BIT;
    }
    if (strstr(sec, "inet_csk_listen_") || strstr(sec, "inet_bind") || strstr(sec, "inet6_bind") ||
        strstr(sec, "udp_lib_unhash"))
    {
        return RT_SOCKET_LISTEN_BIT;
    }
    if (strstr(sec, "sched_process_"))
    {
        return RT_PROCESS_BIT;
    }
    return 0;
}

/* The auxiliary write-mount probes emit no event, so they have no type bit and
 * are selected from their dependants instead. Both record into write_mnt_map:
 * mnt_want_write covers the path-based attribute syscalls, mnt_want_write_file
 * the fd-based ones. */
/* The return probes. They are the only non-entry programs in the object and
 * are loaded only for a handle that asked for completions. */
static int is_completion_section(const char* sec)
{
    return sec && strncmp(sec, "kretprobe/", 10) == 0;
}

static int is_write_mnt_section(const char* sec)
{
    return sec && (strcmp(sec, "kprobe/mnt_want_write") == 0 || strcmp(sec, "kprobe/mnt_want_write_file") == 0);
}

static void select_programs(struct bpf_object* obj, unsigned int type_mask, int prefer_lsm, int prefer_dpath,
                            int report_completions, const struct rt_log_target* log)
{
    int need_write_mnt = 0;
    struct bpf_program* prog = NULL;
    while ((prog = g_libbpf.next_program(obj, prog)) != NULL)
    {
        const char* sec = g_libbpf.section_name(prog);
        const char* name = g_libbpf.prog_name(prog);
        int keep = 0;

        /* These auxiliary probes emit no event, so they have no type bit.
         * Defer them until the dependent programs' actual selection is known. */
        if (is_write_mnt_section(sec))
        {
            continue;
        }

        if (sec && (type_bit_for_section(sec) & type_mask))
        {
            keep = 1;

            /* A return probe serves whichever entry hooks were kept for its
             * type, in every hook mode, so it is selected by the type bit
             * alone -- but only when the consumer asked to be told. Only the
             * file return probes report completions; the socket ones are how a
             * listener change is matched to its call, so they follow their type
             * bit like any other program. */
            if (is_completion_section(sec) && (type_bit_for_section(sec) & RT_FILE_ALL_BITS))
            {
                g_libbpf.set_autoload(prog, report_completions);
                rt_log(log, RT_LOG_DEBUG, "program '%s' (%s): autoload=%s", name ? name : "?", sec,
                       report_completions ? "true" : "false");
                continue;
            }

            const int is_lsm = strncmp(sec, "lsm/", 4) == 0;
            const int replaced_kprobe = strcmp(sec, "kprobe/vfs_open") == 0 ||
                                       strcmp(sec, "kprobe/vfs_unlink") == 0 ||
                                       strcmp(sec, "kprobe/vfs_rename") == 0;
            if (prefer_lsm ? replaced_kprobe : is_lsm)
            {
                keep = 0;
            }
            if (is_lsm && name && strstr(name, prefer_dpath ? "_walk" : "_dpath"))
            {
                keep = 0;
            }
        }

        if (keep && sec && (strcmp(sec, "kprobe/security_inode_setattr") == 0 ||
                            strcmp(sec, "kprobe/vfs_unlink") == 0 || strcmp(sec, "kprobe/vfs_rename") == 0))
        {
            need_write_mnt = 1;
        }

        g_libbpf.set_autoload(prog, keep);
        rt_log(log, RT_LOG_DEBUG, "program '%s' (%s): autoload=%s", name ? name : "?", sec ? sec : "?",
               keep ? "true" : "false");
    }

    prog = NULL;
    while ((prog = g_libbpf.next_program(obj, prog)) != NULL)
    {
        const char* sec = g_libbpf.section_name(prog);
        if (is_write_mnt_section(sec))
        {
            const char* name = g_libbpf.prog_name(prog);
            g_libbpf.set_autoload(prog, need_write_mnt);
            rt_log(log, RT_LOG_DEBUG, "program '%s' (%s): autoload=%s", name ? name : "?", sec,
                   need_write_mnt ? "true" : "false");
        }
    }
}

/* Whether this build decodes the type as a packed file record. A socket or
 * process record is fixed-size and is checked against its own struct instead. */
static int is_file_event(unsigned int event_type)
{
    switch (event_type)
    {
        case RT_EV_FILE_OPEN:
        case RT_EV_FILE_ATTR:
        case RT_EV_FILE_UNLINK:
        case RT_EV_FILE_RENAME: return 1;
        default: return 0;
    }
}

/* Expands a packed ring record into the fixed struct the consumer's sink takes.
 *
 * Everything here is bounded by `size`, the length the kernel actually wrote:
 * the three paths are variable-length, so a truncated or unterminated record
 * must be refused rather than walked off the end of. Returns 0 on success. */
static int decode_packed(const struct rt_file_event_packed* in, size_t size, struct rt_file_event* out)
{
    if (size < RT_PACKED_MIN_SIZE || size > sizeof(*in))
    {
        return -1;
    }

    memset(out, 0, sizeof(*out));
#define RT_FILE_EVENT_COPY_SCALAR(type, name) out->name = in->name;
    RT_FILE_EVENT_SCALARS(RT_FILE_EVENT_COPY_SCALAR)
#undef RT_FILE_EVENT_COPY_SCALAR

    memcpy(out->comm, in->comm, RT_COMM_MAX);
    out->comm[RT_COMM_MAX - 1] = '\0';
    memcpy(out->parent_comm, in->parent_comm, RT_COMM_MAX);
    out->parent_comm[RT_COMM_MAX - 1] = '\0';

    char* const dst[3] = {out->filename, out->cwd, out->parent_cwd};
    const size_t avail = size - RT_PACKED_HEAD_SIZE;
    size_t off = 0;

    for (int i = 0; i < 3; ++i)
    {
        if (off >= avail)
        {
            return -1;
        }

        const size_t len = strnlen(in->paths + off, avail - off);
        if (len == avail - off || len >= RT_PATH_MAX)
        {
            /* Ran to the end of the record without a NUL, or longer than the
             * field it has to land in. */
            return -1;
        }

        memcpy(dst[i], in->paths + off, len + 1);
        off += len + 1;
    }

    return 0;
}

static int ringbuf_sample_cb(void* ctx, void* data, size_t size)
{
    struct rt_engine_handle* h = (struct rt_engine_handle*)ctx;
    if (!data)
    {
        return 0;
    }

    /* Every record starts with the same header, so it is read before knowing
     * which record this is. */
    unsigned short abi_major = 0;
    unsigned short event_type = 0;
    if (size >= offsetof(struct rt_file_event, event_type) + sizeof(event_type))
    {
        memcpy(&abi_major, (const char*)data + offsetof(struct rt_file_event, abi_major), sizeof(abi_major));
        memcpy(&event_type, (const char*)data + offsetof(struct rt_file_event, event_type), sizeof(event_type));
    }

    /* A completion is its own, much smaller record. Expand it into the same
     * struct the sink already takes: only op_id, ret and event_type mean
     * anything on one, and the memset leaves every other field zeroed. */
    if (size >= sizeof(struct rt_op_done) && abi_major == RT_ABI_MAJOR && event_type == RT_EV_OP_DONE)
    {
        const struct rt_op_done* done = (const struct rt_op_done*)data;

        memset(&h->decoded, 0, sizeof(h->decoded));
        h->decoded.abi_major = done->abi_major;
        h->decoded.event_type = done->event_type;
        h->decoded.op_id = done->op_id;
        h->decoded.ret = done->ret;

        if (h->current_sinks.file)
        {
            h->current_sinks.file(&h->decoded, h->current_user);
        }

        return 0;
    }

    /* ABI guard. The BPF object is a separate build artefact from this
     * library, so a stale .bpf.o against a newer contract is a real
     * possibility — and the record is exchanged by raw memory
     * reinterpretation, which makes such a mismatch silent and its effects
     * arbitrary. Three independent checks:
     *
     *   abi_major   the object stamps its own RT_ABI_MAJOR into every event;
     *               a difference means the record's shape changed.
     *   type        a type this build has no record for cannot be read.
     *   shape       a file record is variable-length, so its own length is the
     *               only bound on the three paths inside it: one too short to
     *               hold the head, or whose paths are truncated or
     *               unterminated, is refused rather than walked past. A socket
     *               or process record is fixed-size, so its own struct is the
     *               bound.
     *
     * abi_major and event_type are read only once the record is known to be
     * long enough to contain them; a shorter sample stays 0 and is rejected.
     *
     * Rejected records are dropped rather than passed on, and reported once. */
    const int bad_record =
        abi_major != RT_ABI_MAJOR
            ? 1
            : (event_type == RT_EV_SOCKET_LISTEN
                   ? size < sizeof(struct rt_socket_event)
                   : (event_type == RT_EV_PROCESS
                          ? size < sizeof(struct rt_process_event)
                          : (!is_file_event(event_type) ||
                             decode_packed((const struct rt_file_event_packed*)data, size, &h->decoded) != 0)));

    if (bad_record)
    {
        ++h->rejected;
        if (!h->rejected_reported)
        {
            h->rejected_reported = 1;
            rt_log(&h->log, RT_LOG_ERROR,
                   "rejecting events from an incompatible BPF object: got abi_major=%u type=%u record=%zu "
                   "bytes, this build expects abi_major=%d, a known type, and either a file record of "
                   "%zu..%zu bytes, a socket record of %zu or a process record of %zu. Rebuild rt_file.bpf.o. "
                   "Further occurrences will not be logged.",
                   (unsigned)abi_major, (unsigned)event_type, size, RT_ABI_MAJOR, (size_t)RT_PACKED_MIN_SIZE,
                   sizeof(struct rt_file_event_packed), sizeof(struct rt_socket_event),
                   sizeof(struct rt_process_event));
        }
        return 0;
    }

    if (event_type == RT_EV_SOCKET_LISTEN)
    {
        if (h->current_sinks.socket)
        {
            h->current_sinks.socket((const struct rt_socket_event*)data, h->current_user);
        }
    }
    else if (event_type == RT_EV_PROCESS)
    {
        if (h->current_sinks.process)
        {
            h->current_sinks.process((const struct rt_process_event*)data, h->current_user);
        }
    }
    else if (h->current_sinks.file)
    {
        h->current_sinks.file(&h->decoded, h->current_user);
    }
    return 0;
}

/* Unwind whatever rt_open got as far as building. Kept in one place so no
 * error path can forget the links again. */
static void abort_open(struct rt_engine_handle* h)
{
    rt_close(h);
}

/* Checks the name lists before anything is loaded. Returns how many names they
 * hold (0: the filter is off), or -1 after logging why they are refused. */
static int count_filter_names(const struct rt_filter* filter, const struct rt_log_target* log)
{
    const char* const* lists[] = {filter->name_filter, filter->parent_dir_filter};
    int total = 0;

    for (size_t l = 0; l < sizeof(lists) / sizeof(lists[0]); l++)
    {
        if (!lists[l])
        {
            continue;
        }
        if (!lists[l][0])
        {
            rt_log(log, RT_LOG_ERROR, "rt_open: name filter list given with no names");
            return -1;
        }
        for (const char* const* name = lists[l]; *name; name++)
        {
            const size_t len = strnlen(*name, RT_NAME_FILTER_LEN);

            if (len == 0 || len >= RT_NAME_FILTER_LEN || strchr(*name, '/'))
            {
                rt_log(log, RT_LOG_ERROR,
                       "rt_open: invalid name filter entry '%.*s': names are non-empty, shorter than %d "
                       "bytes and contain no '/'",
                       RT_NAME_FILTER_LEN, *name, RT_NAME_FILTER_LEN);
                return -1;
            }
            if (++total > RT_NAME_FILTER_MAX)
            {
                rt_log(log, RT_LOG_ERROR, "rt_open: name filter holds more than %d names", RT_NAME_FILTER_MAX);
                return -1;
            }
        }
    }
    return total;
}

/* Fills name_filter_map, then turns the filter on. A name in both lists gets
 * both flags. An object without the map would deliver every name, so it is an
 * error, as asking for the allowlist on such an object is. */
static int apply_name_filter(struct rt_engine_handle* h, const struct rt_filter* filter)
{
    const int fd = g_libbpf.find_map_fd_by_name(h->obj, "name_filter_map");
    const char* const* lists[] = {filter->name_filter, filter->parent_dir_filter};
    const unsigned char flags[] = {RT_NAME_FILE, RT_NAME_PARENT};

    if (fd < 0 || h->filter_cfg_fd < 0)
    {
        rt_log(&h->log, RT_LOG_ERROR,
               "name filtering requested but this BPF object has no name filter map: every file name "
               "would be delivered. Rebuild rt_file.bpf.o.");
        return -1;
    }

    for (size_t l = 0; l < sizeof(lists) / sizeof(lists[0]); l++)
    {
        for (const char* const* name = lists[l]; name && *name; name++)
        {
            char key[RT_NAME_FILTER_LEN] = {0};
            unsigned char value = 0;

            memcpy(key, *name, strlen(*name));
            if (g_libbpf.map_lookup_elem(fd, key, &value) != 0)
            {
                value = 0;
            }
            value |= flags[l];
            if (g_libbpf.map_update_elem(fd, key, &value, 0 /* BPF_ANY */) != 0)
            {
                rt_log(&h->log, RT_LOG_ERROR, "could not add '%s' to the name filter", *name);
                return -1;
            }
        }
    }

    const unsigned int key = RT_FILTER_CFG_KEY_NAMES;
    const unsigned int on = 1;

    if (g_libbpf.map_update_elem(h->filter_cfg_fd, &key, &on, 0 /* BPF_ANY */) != 0)
    {
        rt_log(&h->log, RT_LOG_ERROR, "could not turn the name filter on. Rebuild rt_file.bpf.o.");
        return -1;
    }
    return 0;
}

static const char* file_hooks_name(int prefer_lsm, int prefer_dpath)
{
    if (!prefer_lsm)
    {
        return "kprobe";
    }
    return prefer_dpath ? "LSM d_path" : "LSM walk";
}

/* What the logs call this handle's hooks: the file hooks variant, or the
 * socket and process programs when it has no file event type. */
static const char* hooks_name(unsigned int type_mask, int prefer_lsm, int prefer_dpath)
{
    if ((type_mask & RT_FILE_ALL_BITS) == 0)
    {
        if ((type_mask & RT_PROCESS_BIT) == 0)
        {
            return "socket kprobe";
        }
        return (type_mask & RT_SOCKET_LISTEN_BIT) ? "socket kprobe and process tracepoint" : "process tracepoint";
    }
    return file_hooks_name(prefer_lsm, prefer_dpath);
}

/* Ring sizes for a handle with no file event type; an overflow is counted per
 * cgroup like any other drop. A socket record is 72 bytes, so the socket ring
 * holds about 200. A process record is 80 bytes and the process ring holds
 * about 740: a build or a script inside a container can start hundreds of
 * processes a second. */
#define RT_SOCKET_RING_SIZE  (16 * 1024)
#define RT_PROCESS_RING_SIZE (64 * 1024)

static void skip_maps(struct rt_engine_handle* h, const char* const* names, size_t count)
{
    for (size_t i = 0; i < count; ++i)
    {
        struct bpf_map* map = g_libbpf.find_map_by_name(h->obj, names[i]);
        if (map && g_libbpf.map_set_autocreate(map, false) != 0)
        {
            rt_log(&h->log, RT_LOG_DEBUG, "could not leave map '%s' out; it will be created", names[i]);
        }
    }
}

/* Every handle loads its own copy of the object, and by default that creates
 * every map in it. This leaves out the maps no program of the handle's event
 * types uses, so a socket or process handle does not carry the file programs'
 * per-CPU path buffers or an 8 MiB ring, and a handle without sockets does not
 * carry the socket programs' map. A program that is loaded must not use a map
 * left out here. */
static void configure_maps(struct rt_engine_handle* h, unsigned int type_mask)
{
    static const char* const file_maps[] = {"heaps_map",      "dpath_map",       "write_mnt_map", "name_filter_map",
                                            "monitored_dirs", "dir_prefix_heap", "inflight_map",  "event_heap"};
    static const char* const socket_maps[] = {"socket_call_map"};
    const int files = (type_mask & RT_FILE_ALL_BITS) != 0;

    if (!g_libbpf.find_map_by_name)
    {
        rt_log(&h->log, RT_LOG_DEBUG, "this libbpf cannot leave maps out: the handle creates every map");
        return;
    }
    if (!files)
    {
        skip_maps(h, file_maps, sizeof(file_maps) / sizeof(file_maps[0]));

        /* A ring is a power-of-two multiple of the page size. */
        const long page = sysconf(_SC_PAGESIZE);
        unsigned int size = (type_mask & RT_PROCESS_BIT) ? RT_PROCESS_RING_SIZE : RT_SOCKET_RING_SIZE;
        if (page > 0 && (unsigned long)page > size)
        {
            size = (unsigned int)page;
        }
        struct bpf_map* rb = g_libbpf.find_map_by_name(h->obj, "rb");
        if (rb && g_libbpf.map_set_max_entries(rb, size) != 0)
        {
            rt_log(&h->log, RT_LOG_DEBUG, "could not size the ring buffer to %u bytes", size);
        }
    }
    if ((type_mask & RT_SOCKET_LISTEN_BIT) == 0)
    {
        skip_maps(h, socket_maps, sizeof(socket_maps) / sizeof(socket_maps[0]));
    }
}

/* On an attach failure, the program's name is copied into failed_prog
 * (RT_PROG_NAME_MAX bytes): the object that owns it is closed before return. */
static rt_handle_t open_attempt(const struct rt_filter* filter, int prefer_lsm, int prefer_dpath, int* failure, char* failed_prog)
{
    struct rt_log_target log = {NULL, NULL};
    if (filter)
    {
        log.fn = filter->log;
        log.user = filter->log_user;
    }

    if (!filter || (filter->type_mask & (RT_FILE_ALL_BITS | RT_SOCKET_LISTEN_BIT | RT_PROCESS_BIT)) == 0)
    {
        rt_log(&log, RT_LOG_ERROR, "rt_open: empty/invalid filter");
        return NULL;
    }

    const int filter_names = count_filter_names(filter, &log);
    if (filter_names < 0)
    {
        return NULL;
    }
    if (filter_names > 0 && (filter->type_mask & RT_FILE_ALL_BITS) == 0)
    {
        rt_log(&log, RT_LOG_ERROR, "rt_open: a name filter needs a file event type");
        return NULL;
    }

    if (!ensure_libbpf_loaded(&log, filter->libbpf_path))
    {
        rt_log(&log, RT_LOG_ERROR, "libbpf unavailable — falling back is the caller's responsibility");
        return NULL;
    }

    struct rt_engine_handle* h = calloc(1, sizeof(*h));
    if (!h)
    {
        rt_log(&log, RT_LOG_ERROR, "out of memory allocating the engine handle");
        return NULL;
    }
    h->log = log;
    /* calloc leaves these 0, which is a legitimate descriptor number. */
    h->cgroup_drops_fd = -1;
    h->filter_cfg_fd = -1;
    h->cgroup_allow_fd = -1;
    h->monitored_dirs_fd = -1;

    h->cgroup_mode = wz_cgroup_mode();
    if (!wz_cgroup_mode_has_usable_cgroup_id(h->cgroup_mode))
    {
        /* Until a consumer calls rt_set_cgroup_v1_subsys(), cgroup_id
         * correlates nothing here, so keying containers on it attributes every
         * event on the node to one bogus cgroup. Once it points the program at
         * a v1 controller's own cgroups, cgroup_id identifies a container and
         * the allowlist filters normally. Measured on a pure v1 host: the
         * helper returns 1 for every task, while the controller read returns
         * 6403 and 6435 for two containers, matching stat() of their
         * directories. Debug only: a consumer that needs container ids makes
         * that call and reports its own failure, and one that does not need
         * them has nothing to act on. */
        rt_log(&h->log,
               RT_LOG_DEBUG,
               "host cgroup hierarchy is %s: bpf_get_current_cgroup_id() reports the unified "
               "hierarchy, which this host does not have, so an event's cgroup_id identifies nothing "
               "until a consumer calls rt_set_cgroup_v1_subsys()",
               wz_cgroup_mode_name(h->cgroup_mode));
    }
    else
    {
        /* Say it on the healthy path too. "Which hierarchy did the agent
         * think it was on?" is the first question asked of any attribution
         * bug, and an answer that only appears when the answer is bad leaves
         * the common case indistinguishable from the probe never running. */
        rt_log(&h->log,
               RT_LOG_DEBUG,
               "host cgroup hierarchy is %s: cgroup_id is a usable correlation key",
               wz_cgroup_mode_name(h->cgroup_mode));
    }

    const char* obj_path = (filter->bpf_obj_path && filter->bpf_obj_path[0]) ? filter->bpf_obj_path : BPF_OBJ_PATH_FALLBACK;

    h->obj = g_libbpf.open_file(obj_path, NULL);
    if (!h->obj)
    {
        rt_log(&h->log, RT_LOG_ERROR, "failed to open BPF object '%s'", obj_path);
        abort_open(h);
        return NULL;
    }

    select_programs(h->obj, filter->type_mask, prefer_lsm, prefer_dpath, filter->report_completions, &h->log);
    configure_maps(h, filter->type_mask);

    if (g_libbpf.load(h->obj))
    {
        *failure = 1;
        rt_log(&h->log, RT_LOG_DEBUG, "the kernel did not load the %s programs",
               hooks_name(filter->type_mask, prefer_lsm, prefer_dpath));
        abort_open(h);
        return NULL;
    }

    /* CONFIGURE BEFORE ATTACHING. The maps exist as soon as the object is
     * loaded, and the moment a program is attached it begins writing events
     * into the ring — so anything configured after the attach loop below leaves
     * a window in which the program runs with an unconfigured filter.
     *
     * That window is not harmless, for two reasons that compound:
     *
     *   event_is_wanted() treats an unwritten mode as SUBMIT, deliberately, so
     *   that an engine whose userspace never wrote one cannot silently deliver
     *   nothing. Configured late, that default applies to the window instead of
     *   to a misconfigured consumer, and the whole host's file traffic is
     *   admitted — which is exactly what the consumer asking for ALLOWLIST was
     *   trying to avoid, and what its "start closed" comment says it gets.
     *
     *   On a host with no unified hierarchy the ids on those events are worse
     *   than unwanted, they are meaningless: current_container_cgroup_id()
     *   falls back to bpf_get_current_cgroup_id(), which there reports the
     *   default hierarchy's root — inode 1, plus a packed generation on a RHEL
     *   8 family kernel. That key matches no inode on the host, so the consumer
     *   can neither attribute it nor conclude it is not a container; it retries
     *   the cold-cache resolve forever. ONE event caught in this window is
     *   enough to log that failure on every resolver cycle for the life of the
     *   process.
     *
     * Writing the configuration first closes it: a consumer that opened in
     * allowlist mode filters against an empty allowlist from the first attached
     * program onwards, and delivers nothing until it seeds one. */
    h->filter_cfg_fd = g_libbpf.find_map_fd_by_name(h->obj, "filter_cfg");
    h->cgroup_allow_fd = g_libbpf.find_map_fd_by_name(h->obj, "cgroup_allow_map");
    /* Optional: an object built before the directory filter simply has no such
     * map, and rt_set_dir_filter() is the only thing that then fails. */
    h->monitored_dirs_fd = g_libbpf.find_map_fd_by_name(h->obj, "monitored_dirs");

    /* Write the requested mode. An object that predates filtering has neither
     * map: unfiltered is what it does anyway, so ALL is satisfied silently and
     * only ALLOWLIST is an error — asking to filter and getting everything is
     * a correctness surprise, not a degradation to absorb quietly. */
    if (h->filter_cfg_fd < 0 || h->cgroup_allow_fd < 0)
    {
        if (filter->cgroup_mode != RT_CGROUP_MODE_ALL)
        {
            rt_log(&h->log, RT_LOG_ERROR,
                   "cgroup filtering requested but this BPF object has no filtering maps: every event "
                   "on the host would be delivered. Rebuild rt_file.bpf.o.");
            abort_open(h);
            return NULL;
        }
    }
    else if (rt_set_cgroup_mode(h, filter->cgroup_mode) != 0)
    {
        rt_log(&h->log, RT_LOG_ERROR, "could not set cgroup filter mode %d", filter->cgroup_mode);
        abort_open(h);
        return NULL;
    }

    /* Per-event work this consumer opted out of. An object that predates the
     * mask has a one-slot filter_cfg, so the write fails: that is a degradation
     * (every field is computed, as before) and not a correctness problem, so it
     * warns rather than refusing the open — the opposite of the mode above,
     * which changes which events arrive. */
    if (filter->skip_mask != 0 && h->filter_cfg_fd >= 0)
    {
        const unsigned int key = RT_FILTER_CFG_KEY_SKIP;
        const unsigned int value = filter->skip_mask;

        if (g_libbpf.map_update_elem(h->filter_cfg_fd, &key, &value, 0 /* BPF_ANY */) != 0)
        {
            rt_log(&h->log, RT_LOG_WARN,
                   "could not apply skip mask 0x%x; every per-event field will be computed. Rebuild "
                   "rt_file.bpf.o to honour it.",
                   filter->skip_mask);
        }
    }

    if (filter->report_completions)
    {
        const unsigned int key = RT_FILTER_CFG_KEY_COMPLETE;
        const unsigned int on = 1;

        if (h->filter_cfg_fd < 0 ||
            g_libbpf.map_update_elem(h->filter_cfg_fd, &key, &on, 0 /* BPF_ANY */) != 0)
        {
            /* Refusing the open, not warning: a consumer that asked for
             * completions holds its events until they arrive. Letting it run
             * against an object that never sends any would stall every
             * attribute change, unlink and rename it sees. */
            rt_log(&h->log, RT_LOG_ERROR,
                   "could not turn operation completions on. Rebuild rt_file.bpf.o.");
            abort_open(h);
            return NULL;
        }
    }

    if (filter_names > 0 && apply_name_filter(h, filter) != 0)
    {
        abort_open(h);
        return NULL;
    }

    /* Before the attach loop below, so no event ever reaches the ring from
     * outside the requested directories. Refusing the open rather than warning,
     * for the reason the completion slot above does: a consumer that asked to
     * see only part of the filesystem would otherwise silently get all of it. */
    if (filter->dir_filter && rt_set_dir_filter(h, filter->dir_filter) != 0)
    {
        rt_log(&h->log, RT_LOG_ERROR, "could not apply the directory filter. Rebuild rt_file.bpf.o.");
        abort_open(h);
        return NULL;
    }

    struct bpf_program* prog = NULL;
    while ((prog = g_libbpf.next_program(h->obj, prog)) != NULL)
    {
        if (!g_libbpf.autoload(prog))
        {
            continue;
        }

        if (h->link_count >= RT_MAX_LINKS)
        {
            rt_log(&h->log, RT_LOG_ERROR,
                   "more than %d programs selected; raise RT_MAX_LINKS. Refusing to attach programs "
                   "this handle could not detach.",
                   RT_MAX_LINKS);
            abort_open(h);
            return NULL;
        }

        struct bpf_link* link = g_libbpf.attach(prog);
        if (!link || (unsigned long)link >= (unsigned long)-4095)
        {
            const char* name = g_libbpf.prog_name(prog);

            /* mnt_want_write_file is not exported as a kallsyms symbol on every
             * build. Losing it costs the exact mount on fd-based setattr, which
             * then falls back to the superblock match -- not the handle. */
            const char* sec = g_libbpf.section_name(prog);
            if (sec && strcmp(sec, "kprobe/mnt_want_write_file") == 0)
            {
                rt_log(&h->log, RT_LOG_DEBUG,
                       "'%s' is not attachable on this kernel; fd-based attribute events fall back to the "
                       "superblock mount match",
                       name ? name : "?");
                continue;
            }

            *failure = 2;
            snprintf(failed_prog, RT_PROG_NAME_MAX, "%s", name ? name : "?");
            rt_log(&h->log, RT_LOG_DEBUG, "failed to attach '%s' (%s programs)", failed_prog,
                   hooks_name(filter->type_mask, prefer_lsm, prefer_dpath));
            abort_open(h);
            return NULL;
        }
        h->links[h->link_count++] = link;
    }

    /* An object built before an event type existed has no programs for it, and
     * would otherwise give a handle that never delivers anything. */
    if (h->link_count == 0)
    {
        rt_log(&h->log, RT_LOG_ERROR,
               "BPF object '%s' has no programs for event type mask 0x%x. Rebuild rt_file.bpf.o.", obj_path,
               filter->type_mask);
        abort_open(h);
        return NULL;
    }

    int rb_fd = g_libbpf.find_map_fd_by_name(h->obj, "rb");
    if (rb_fd < 0)
    {
        rt_log(&h->log, RT_LOG_ERROR, "ring buffer map 'rb' not found");
        abort_open(h);
        return NULL;
    }

    h->rb = g_libbpf.rb_new(rb_fd, ringbuf_sample_cb, h, NULL);
    if (!h->rb)
    {
        rt_log(&h->log, RT_LOG_ERROR, "ring_buffer__new failed");
        abort_open(h);
        return NULL;
    }

    /* Optional: an object built before per-cgroup drop accounting still loads
     * and runs, it just cannot attribute loss. Not a reason to refuse the open —
     * the global in-band counter still works. */
    h->cgroup_drops_fd = g_libbpf.find_map_fd_by_name(h->obj, "cgroup_drops_map");
    if (h->cgroup_drops_fd < 0)
    {
        rt_log(&h->log, RT_LOG_WARN,
               "BPF object has no 'cgroup_drops_map': dropped events will be visible but not "
               "attributable to a cgroup. Rebuild rt_file.bpf.o to enable rt_drain_drops().");
    }

    rt_log(&h->log, RT_LOG_INFO,
           "eBPF engine ready: %u program(s) attached, %s hooks, ABI %d.%d, cgroup filter %s, skip mask 0x%x, "
           "name filter %d name(s)",
           h->link_count, hooks_name(filter->type_mask, prefer_lsm, prefer_dpath), RT_ABI_MAJOR, RT_ABI_MINOR,
           filter->cgroup_mode == RT_CGROUP_MODE_ALLOWLIST ? "allowlist" : "off", filter->skip_mask, filter_names);
    return (rt_handle_t)h;
}

/* Names what kept every hook variant from loading or attaching. The checks are
 * the engine's hard requirements; only when they all hold is the kernel left as
 * the reason. The probes answer 0 for any failed map create, so an ARRAY map,
 * which every BPF kernel has, tells a missing ring buffer apart from a process
 * that may not create maps at all. The failed step is always the last that
 * rt_open() tries, the kprobe one for file event types; the earlier ones are
 * logged at debug level. */
static void report_open_failure(const struct rt_filter* filter, int failure, const char* failed_prog)
{
    const struct rt_log_target log = {filter->log, filter->log_user};
    const char* hooks = hooks_name(filter->type_mask, 0, 0);
    struct stat btf;

    /* First: a program that failed to attach was already loaded, so BTF and the
     * maps were there, whatever the checks below would say. */
    if (failure == 2)
    {
        rt_log(&log, RT_LOG_ERROR, "the eBPF engine cannot start: failed to attach the %s program '%s'", hooks,
               failed_prog);
    }
    else if (stat(KERNEL_BTF_FILE, &btf) != 0)
    {
        rt_log(&log, RT_LOG_ERROR, "the eBPF engine cannot start: this kernel has no BTF (%s)", KERNEL_BTF_FILE);
    }
    else if (g_libbpf.probe_map_type && g_libbpf.probe_map_type(RT_BPF_MAP_TYPE_ARRAY, NULL) != 1)
    {
        rt_log(&log,
               RT_LOG_ERROR,
               "the eBPF engine cannot start: this process may not create BPF maps (it needs CAP_BPF or "
               "CAP_SYS_ADMIN, or a security policy denies bpf())");
    }
    else if (g_libbpf.probe_map_type && g_libbpf.probe_map_type(RT_BPF_MAP_TYPE_RINGBUF, NULL) != 1)
    {
        rt_log(&log,
               RT_LOG_ERROR,
               "the eBPF engine cannot start: this kernel has no BPF ring buffer (Linux 5.8 or a distribution "
               "backport is required)");
    }
    else
    {
        rt_log(&log,
               RT_LOG_ERROR,
               "the eBPF engine cannot start: the kernel rejected the %s programs, or this process lacks "
               "the privilege to load them",
               hooks);
    }
}

rt_handle_t rt_open(const struct rt_filter* filter)
{
    int failure = 0;
    char failed_prog[RT_PROG_NAME_MAX] = "";
    /* The socket and process programs are not LSM hooks, so only file event
     * types try those. */
    const int use_lsm = filter && (filter->type_mask & RT_FILE_ALL_BITS) && is_bpf_lsm_active();
    rt_handle_t handle = open_attempt(filter, use_lsm, use_lsm, &failure, failed_prog);

    if (!handle && use_lsm && failure)
    {
        /* Only verifier rejection warrants replacing d_path with the walker.
         * Missing path hooks fail at attach and require the kprobe set instead. */
        const struct rt_log_target log = {filter->log, filter->log_user};
        if (failure == 1)
        {
            rt_log(&log, RT_LOG_DEBUG, "retrying with the LSM walk programs");
            failure = 0;
            handle = open_attempt(filter, 1, 0, &failure, failed_prog);
        }
        if (!handle && failure)
        {
            rt_log(&log, RT_LOG_DEBUG, "retrying with the kprobe programs");
            failure = 0;
            handle = open_attempt(filter, 0, 0, &failure, failed_prog);
        }
    }

    if (!handle && failure)
    {
        report_open_failure(filter, failure, failed_prog);
    }
    return handle;
}

int rt_set_cgroup_mode(rt_handle_t handle, int mode)
{
    struct rt_engine_handle* h = (struct rt_engine_handle*)handle;
    if (!h || h->filter_cfg_fd < 0)
    {
        return -1;
    }
    if (mode != RT_CGROUP_MODE_ALL && mode != RT_CGROUP_MODE_ALLOWLIST)
    {
        rt_log(&h->log, RT_LOG_ERROR, "unknown cgroup filter mode %d", mode);
        return -1;
    }

    const unsigned int key = RT_FILTER_CFG_KEY_MODE;
    const unsigned int value = (unsigned int)mode;
    if (g_libbpf.map_update_elem(h->filter_cfg_fd, &key, &value, 0 /* BPF_ANY */) != 0)
    {
        return -1;
    }
    return 0;
}

/* BTF record layouts, taken from the kernel's UAPI <linux/btf.h>.
 *
 * Declared rather than included, for the reason rt_libbpf_shim.h gives for
 * libbpf's own types: this file must build on a host with no BPF development
 * headers. Unlike a library's internal structs these are a frozen kernel ABI --
 * BTF is a serialization format carrying its own version field, so a layout
 * change would be a new version and not a silent reinterpretation of these
 * bytes. Named rt_* so a translation unit that also includes <linux/btf.h>
 * cannot collide with them. */
#define RT_BTF_KIND_ENUM 6
#define RT_BTF_KIND_ENUM64 19

struct rt_btf_type
{
    unsigned int name_off;
    unsigned int info; /* bits 0-15 vlen, bits 24-28 kind */
    union
    {
        unsigned int size;
        unsigned int type;
    } u;
};

struct rt_btf_enum
{
    unsigned int name_off;
    int val;
};

struct rt_btf_enum64
{
    unsigned int name_off;
    unsigned int val_lo32;
    unsigned int val_hi32;
};

/* How a controller is spelled in `enum cgroup_subsys_id`.
 *
 * Almost always "<name>_cgrp_id". The exception is that /proc/cgroups prints a
 * controller's LEGACY name while the enum uses its current one, and for one
 * controller those differ: the file says `blkio` where the enum says
 * `io_cgrp_id`. Same subsystem, two spellings, and the lookup matches on the
 * string. */
static int rt_cgroup_subsys_enumerator(const char* controller, char* out, size_t out_len)
{
    const char* name = controller;

    if (strcmp(controller, "blkio") == 0)
    {
        name = "io";
    }

    const int written = snprintf(out, out_len, "%s_cgrp_id", name);
    return (written > 0 && (size_t)written < out_len) ? 0 : -1;
}

/* A controller's value in the kernel's own `enum cgroup_subsys_id`.
 *
 * The authority, where the row order of /proc/cgroups is only a good guess.
 * Since 6.12 proc_cgroupstats_show() skips a controller built without v1 files
 * -- cgroup1_subsys_absent(), which is what CONFIG_MEMCG_V1=n and
 * CONFIG_CPUSETS_V1=n produce -- while the enumerator stays, because
 * SUBSYS(memory) sits behind CONFIG_MEMCG and SUBSYS(cpuset) behind
 * CONFIG_CPUSETS. Every row after the missing one then reads one short of its
 * real id and the program is pointed at a different controller's cgroup.
 * Reading the enum itself cannot drift that way, on any kernel.
 *
 * Called once, while configuring a legacy host, and never on a unified or
 * hybrid one.
 *
 * Returns the id, or -1 whenever BTF cannot answer: no libbpf BTF API, no
 * kernel BTF, no such enum, no such enumerator. Each of those means "fall back
 * to /proc/cgroups", not "fail". */
static int rt_subsys_index_from_btf(const char* controller, const struct rt_log_target* log)
{
    char wanted[64];

    if (!controller || !controller[0] || !g_libbpf.btf_load_vmlinux)
    {
        return -1;
    }
    if (rt_cgroup_subsys_enumerator(controller, wanted, sizeof(wanted)) != 0)
    {
        return -1;
    }

    struct btf* btf = g_libbpf.btf_load_vmlinux();
    if (!btf)
    {
        rt_log(log,
               RT_LOG_DEBUG,
               "no kernel BTF available; taking the v1 subsystem index for '%s' from /proc/cgroups",
               controller);
        return -1;
    }

    int found = -1;

    /* ENUM and ENUM64 carry the same information under different kinds, and
     * which one a given kernel's BTF used is not ours to predict. */
    const unsigned int kinds[2] = {RT_BTF_KIND_ENUM, RT_BTF_KIND_ENUM64};

    for (unsigned int k = 0; k < 2 && found < 0; ++k)
    {
        const int id = g_libbpf.btf_find_by_name_kind(btf, "cgroup_subsys_id", kinds[k]);
        if (id < 0)
        {
            continue;
        }

        const struct rt_btf_type* type = (const struct rt_btf_type*)g_libbpf.btf_type_by_id(btf, (unsigned int)id);
        if (!type)
        {
            continue;
        }

        const unsigned int vlen = type->info & 0xffffu;

        for (unsigned int i = 0; i < vlen; ++i)
        {
            unsigned int name_off;
            int value;

            if (kinds[k] == RT_BTF_KIND_ENUM)
            {
                const struct rt_btf_enum* members = (const struct rt_btf_enum*)(type + 1);
                name_off = members[i].name_off;
                value = members[i].val;
            }
            else
            {
                const struct rt_btf_enum64* members = (const struct rt_btf_enum64*)(type + 1);
                if (members[i].val_hi32 != 0)
                {
                    /* A subsystem id cannot need 64 bits. Reading the high
                     * word only to refuse it keeps a malformed or unexpected
                     * entry from being truncated into a plausible index. */
                    continue;
                }
                name_off = members[i].name_off;
                value = (int)members[i].val_lo32;
            }

            const char* name = g_libbpf.btf_name_by_offset(btf, name_off);
            if (name && strcmp(name, wanted) == 0)
            {
                found = value;
                break;
            }
        }
    }

    g_libbpf.btf_free(btf);
    return found;
}

int rt_cgroup_subsys_index_from_btf(const char* controller)
{
    if (!ensure_libbpf_loaded(NULL, NULL))
    {
        return -1;
    }
    return rt_subsys_index_from_btf(controller, NULL);
}

int rt_set_cgroup_v1_subsys(rt_handle_t handle, const char* controller, unsigned int fallback_index)
{
    struct rt_engine_handle* h = (struct rt_engine_handle*)handle;
    if (!h || h->filter_cfg_fd < 0)
    {
        return -1;
    }

    /* The kernel's own enum first, the caller's /proc/cgroups reading second.
     * Both name the SAME controller -- the caller passes what it resolved
     * container paths under -- so this chooses between two readings of one
     * question rather than between two controllers. */
    unsigned int subsys_index = fallback_index;
    const int from_btf = rt_subsys_index_from_btf(controller, &h->log);

    if (from_btf >= 0)
    {
        subsys_index = (unsigned int)from_btf;

        if (subsys_index != fallback_index)
        {
            /* THE 6.12 CASE, caught in the act. The row order of /proc/cgroups
             * stopped matching the enum when proc_cgroupstats_show() began
             * skipping controllers built without v1 files, and a host where
             * that happens would otherwise read a different controller's
             * cgroup and attribute nothing, with every other sign healthy:
             * userspace matches controllers by name, so containers still
             * resolve and still carry keys. Logged at warn because the
             * disagreement IS the diagnosis -- nothing else on this host will
             * report it. */
            rt_log(&h->log,
                   RT_LOG_WARN,
                   "the '%s' controller is at index %u in the kernel's enum but at row %u of "
                   "/proc/cgroups; using %u. A kernel 6.12 or newer omits the row of a controller built "
                   "without v1 files (CONFIG_MEMCG_V1=n, CONFIG_CPUSETS_V1=n), which shifts every row "
                   "after it",
                   controller ? controller : "?",
                   subsys_index,
                   fallback_index,
                   subsys_index);
        }
    }

    /* Refused rather than trusted to the caller. On a unified or hybrid host
     * css_set.subsys[i] can point at an ANCESTOR cgroup — the nearest one
     * where controller i is enabled — so this read would attribute a
     * container's events to its parent slice, with a number that looks
     * entirely reasonable. The helper is correct there and must be used. */
    if (!wz_cgroup_v1_subsys_read_allowed(h->cgroup_mode, (int)subsys_index))
    {
        rt_log(&h->log,
               RT_LOG_ERROR,
               "refusing to read cgroup ids from a v1 controller on a %s host: the helper is correct here "
               "and the controller read can resolve to an ancestor cgroup",
               wz_cgroup_mode_name(h->cgroup_mode));
        return -1;
    }

    if (subsys_index >= RT_V1_SUBSYS_MAX)
    {
        rt_log(&h->log, RT_LOG_ERROR, "cgroup subsystem index %u out of range", subsys_index);
        return -1;
    }

    const unsigned int key = RT_FILTER_CFG_KEY_V1_SUBSYS;
    const unsigned int value = subsys_index + 1u;

    /* Probe the slot before writing it. 'filter_cfg' grew a third entry when
     * the legacy controller read was added, and an array map rejects a key
     * past its end -- so a loaded object that predates that change fails here
     * and nowhere else. Without this the caller sees only a generic write
     * failure and reports that the HOST has no usable controller, which sends
     * whoever reads the log looking at cgroups instead of at a stale build
     * artifact. */
    unsigned int probe = 0;
    if (g_libbpf.map_lookup_elem(h->filter_cfg_fd, &key, &probe) != 0)
    {
        rt_log(&h->log,
               RT_LOG_ERROR,
               "the loaded rt_file.bpf.o is too old: its 'filter_cfg' map has no slot %u, which is where "
               "the v1 cgroup controller index goes. Rebuild rt_file.bpf.o.",
               key);
        return -1;
    }

    if (g_libbpf.map_update_elem(h->filter_cfg_fd, &key, &value, 0 /* BPF_ANY */) != 0)
    {
        rt_log(&h->log, RT_LOG_ERROR, "could not configure the v1 cgroup subsystem index: %s", strerror(errno));
        return -1;
    }

    h->v1_subsys_configured = 1;
    rt_log(&h->log,
           RT_LOG_DEBUG,
           "reading container cgroup ids from v1 controller '%s' (subsystem %u, resolved from %s); cgroup "
           "filtering is available",
           controller ? controller : "?",
           subsys_index,
           (from_btf >= 0) ? "kernel BTF" : "/proc/cgroups");
    return 0;
}

int rt_cgroup_id_is_usable(rt_handle_t handle)
{
    const struct rt_engine_handle* h = (const struct rt_engine_handle*)handle;
    if (!h)
    {
        return 0;
    }
    return wz_cgroup_mode_has_usable_cgroup_id(h->cgroup_mode) || h->v1_subsys_configured;
}

int rt_allow_cgroup(rt_handle_t handle, unsigned long long cgroup_id)
{
    struct rt_engine_handle* h = (struct rt_engine_handle*)handle;
    if (!h || h->cgroup_allow_fd < 0)
    {
        return -1;
    }

    const unsigned char present = 1;
    if (g_libbpf.map_update_elem(h->cgroup_allow_fd, &cgroup_id, &present, 0 /* BPF_ANY */) != 0)
    {
        /* Almost always E2BIG: the map is full. In allowlist mode that means
         * the cgroups which did not fit are unmonitored, silently, which is
         * exactly the kind of gap that must be loud. */
        rt_log(&h->log, RT_LOG_ERROR,
               "could not add cgroup %llu to the allowlist (map full?); its events will not be "
               "delivered while allowlist mode is active",
               cgroup_id);
        return -1;
    }
    return 0;
}

int rt_deny_cgroup(rt_handle_t handle, unsigned long long cgroup_id)
{
    struct rt_engine_handle* h = (struct rt_engine_handle*)handle;
    if (!h || h->cgroup_allow_fd < 0)
    {
        return -1;
    }
    /* Absent is the desired end state, so a failed delete of a missing key is
     * success, not an error. */
    g_libbpf.map_delete_elem(h->cgroup_allow_fd, &cgroup_id);
    return 0;
}

/* Writes the slot the BPF side reads before it consults the trie. Off means
 * "deliver everything", which is why an empty trie alone cannot stand for it. */
static int set_dir_filter_enabled(struct rt_engine_handle* h, int on)
{
    const unsigned int key = RT_FILTER_CFG_KEY_DIRS;
    const unsigned int value = on ? 1u : 0u;

    if (g_libbpf.map_update_elem(h->filter_cfg_fd, &key, &value, 0 /* BPF_ANY */) != 0)
    {
        rt_log(&h->log, RT_LOG_ERROR, "could not %s the directory filter", on ? "enable" : "disable");
        return -1;
    }
    h->dir_filter_on = on ? 1 : 0;
    return 0;
}

/* Fills an LPM key from an absolute path. Trailing slashes are dropped so that
 * "/etc" and "/etc/" are one entry, and a path longer than the key keeps only
 * its first RT_DIR_FILTER_LEN - 1 bytes -- a superset of what was asked for,
 * never a subset. key->path stays NUL-terminated, so it doubles as the string
 * this handle remembers having pushed. */
static void dir_make_key(const char* path, struct rt_dir_prefix* key)
{
    size_t len = strlen(path);

    while (len > 1 && path[len - 1] == '/')
    {
        len--;
    }
    if (len > RT_DIR_FILTER_LEN - 1)
    {
        len = RT_DIR_FILTER_LEN - 1;
    }

    memset(key, 0, sizeof(*key));
    memcpy(key->path, path, len);
    key->prefixlen = (unsigned int)len * 8;
}

/* Whether `stored` -- already in the key's normalised form -- is still wanted. */
static int dir_list_wants(const char* const* paths, const char* stored)
{
    for (unsigned int i = 0; paths[i]; i++)
    {
        struct rt_dir_prefix key;

        if (paths[i][0] == '\0')
        {
            continue;
        }
        dir_make_key(paths[i], &key);
        if (strcmp(key.path, stored) == 0)
        {
            return 1;
        }
    }
    return 0;
}

static void dir_forget_all(struct rt_engine_handle* h)
{
    for (unsigned int i = 0; i < h->dir_count; i++)
    {
        free(h->dirs[i]);
    }
    free(h->dirs);
    h->dirs = NULL;
    h->dir_count = 0;
}

int rt_set_dir_filter(rt_handle_t handle, const char* const* paths)
{
    struct rt_engine_handle* h = (struct rt_engine_handle*)handle;
    unsigned int wanted = 0;
    unsigned int i;
    char** grown;
    int rc = 0;
    int reported_full = 0;

    if (!h || h->filter_cfg_fd < 0)
    {
        return -1;
    }
    if (h->monitored_dirs_fd < 0)
    {
        rt_log(&h->log, RT_LOG_ERROR, "this eBPF object has no monitored_dirs map; directory filtering is unavailable");
        return -1;
    }

    if (!paths)
    {
        /* Turning the filter off makes the trie's contents irrelevant, so leave
         * them in place: the next call reconciles against them and usually has
         * less to write. */
        return set_dir_filter_enabled(h, 0);
    }

    while (paths[wanted])
    {
        wanted++;
    }

    /* Drop what is no longer wanted first, so a shrinking configuration frees
     * room for the additions that follow. */
    for (i = 0; i < h->dir_count;)
    {
        if (!dir_list_wants(paths, h->dirs[i]))
        {
            struct rt_dir_prefix key;

            dir_make_key(h->dirs[i], &key);
            g_libbpf.map_delete_elem(h->monitored_dirs_fd, &key);
            free(h->dirs[i]);
            h->dirs[i] = h->dirs[--h->dir_count];
        }
        else
        {
            i++;
        }
    }

    if (wanted > 0)
    {
        grown = (char**)realloc(h->dirs, (h->dir_count + wanted) * sizeof(*h->dirs));
        if (!grown)
        {
            rt_log(&h->log, RT_LOG_ERROR, "out of memory tracking %u monitored directories", wanted);
            return -1;
        }
        h->dirs = grown;
    }

    for (i = 0; i < wanted; i++)
    {
        struct rt_dir_prefix key;
        const unsigned char present = 1;
        unsigned int j;
        int known = 0;
        char* copy;

        if (paths[i][0] == '\0')
        {
            /* A broken symbolic link resolves to nothing; an empty prefix would
             * match every path and silently disable the filter. */
            continue;
        }

        dir_make_key(paths[i], &key);
        for (j = 0; j < h->dir_count; j++)
        {
            if (strcmp(h->dirs[j], key.path) == 0)
            {
                known = 1;
                break;
            }
        }
        if (known)
        {
            continue;
        }

        if (g_libbpf.map_update_elem(h->monitored_dirs_fd, &key, &present, 0 /* BPF_ANY */) != 0)
        {
            /* Almost always E2BIG. The paths that did fit stay applied and the
             * next call retries this one, so one log line per call is enough. */
            if (!reported_full)
            {
                rt_log(&h->log,
                       RT_LOG_ERROR,
                       "could not add '%s' to the monitored directory filter (map full?); whodata events under it "
                       "will not be delivered",
                       key.path);
                reported_full = 1;
            }
            rc = -1;
            continue;
        }

        copy = strdup(key.path);
        if (!copy)
        {
            /* In the kernel but not remembered: the next call would neither
             * delete nor re-add it. Undo rather than leak a stale prefix. */
            g_libbpf.map_delete_elem(h->monitored_dirs_fd, &key);
            rc = -1;
            continue;
        }
        h->dirs[h->dir_count++] = copy;
    }

    /* Enable last. Enabling first would blind the consumer for the length of
     * this function; this way it only sees traffic it would have seen anyway. */
    if (!h->dir_filter_on && set_dir_filter_enabled(h, 1) != 0)
    {
        rc = -1;
    }
    return rc;
}

int rt_poll(rt_handle_t handle, rt_sink_fn sink, void* user, int timeout_ms)
{
    const struct rt_sinks sinks = {sink, NULL, NULL};
    return rt_poll_events(handle, &sinks, user, timeout_ms);
}

int rt_poll_events(rt_handle_t handle, const struct rt_sinks* sinks, void* user, int timeout_ms)
{
    struct rt_engine_handle* h = (struct rt_engine_handle*)handle;
    if (!h)
    {
        return -1;
    }
    if (sinks)
    {
        h->current_sinks = *sinks;
    }
    else
    {
        memset(&h->current_sinks, 0, sizeof(h->current_sinks));
    }
    h->current_user = user;
    return g_libbpf.rb_poll(h->rb, timeout_ms);
}

void rt_close(rt_handle_t handle)
{
    struct rt_engine_handle* h = (struct rt_engine_handle*)handle;
    if (!h)
    {
        return;
    }

    if (h->rejected)
    {
        rt_log(&h->log, RT_LOG_WARN, "%llu event(s) were rejected as ABI-incompatible over this handle's life",
               h->rejected);
    }

    /* Detach first, then stop consuming, then release the object: reversing
     * the first two leaves attached programs writing into a ring buffer whose
     * consumer has gone. */
    destroy_links(h);
    if (h->rb)
    {
        g_libbpf.rb_free(h->rb);
    }
    if (h->obj)
    {
        g_libbpf.close_obj(h->obj);
    }
    dir_forget_all(h);
    free(h);
}

/* Keys collected per drain call. A node with more than this many cgroups losing
 * events in one interval is already in deep trouble; the remainder simply waits
 * for the next drain rather than making this function unbounded. */
#define RT_DRAIN_BATCH 512

int rt_drain_drops(rt_handle_t handle, rt_drop_fn cb, void* user)
{
    struct rt_engine_handle* h = (struct rt_engine_handle*)handle;
    if (!h)
    {
        return -1;
    }

    if (h->cgroup_drops_fd < 0)
    {
        if (!h->cgroup_drops_absent_reported)
        {
            h->cgroup_drops_absent_reported = 1;
            rt_log(&h->log, RT_LOG_WARN,
                   "rt_drain_drops(): this BPF object has no per-cgroup drop map, so loss cannot be "
                   "attributed. Further calls will not be logged.");
        }
        return -1;
    }

    /* Collect keys first, then drain them.
     *
     * Deleting the current key mid-iteration is not safe with
     * bpf_map_get_next_key: the deleted key is the iteration cursor, and once
     * it is gone the kernel may restart from the beginning, which can loop
     * forever or skip entries. So walk the keyspace once, then act on the
     * snapshot. Entries created after the walk are picked up next drain. */
    unsigned long long keys[RT_DRAIN_BATCH];
    unsigned int collected = 0;

    unsigned long long key = 0;
    unsigned long long next = 0;
    int rc = g_libbpf.map_get_next_key(h->cgroup_drops_fd, NULL, &next);
    while (rc == 0 && collected < RT_DRAIN_BATCH)
    {
        keys[collected++] = next;
        key = next;
        rc = g_libbpf.map_get_next_key(h->cgroup_drops_fd, &key, &next);
    }

    int reported = 0;
    for (unsigned int i = 0; i < collected; ++i)
    {
        unsigned int drops = 0;

        const int atomic = g_libbpf.map_lookup_and_delete_elem && !h->cgroup_drops_non_atomic;
        int atomic_errno = 0;
        if (atomic && g_libbpf.map_lookup_and_delete_elem(h->cgroup_drops_fd, &keys[i], &drops) != 0)
        {
            atomic_errno = errno ? errno : EIO;
        }

        if (!atomic || atomic_errno != 0)
        {
            if (g_libbpf.map_lookup_elem(h->cgroup_drops_fd, &keys[i], &drops) != 0)
            {
                continue; /* already gone */
            }
            /* Kernels before 5.14 implement the atomic call only for queue and
             * stack maps and answer ENOTSUPP here. Any other error is taken as
             * transient, so the next drain tries the atomic call again. */
            if (atomic_errno == RT_ENOTSUPP)
            {
                h->cgroup_drops_non_atomic = 1;
            }
            /* Non-atomic fallback: a drop recorded between the lookup and the
             * delete is lost from the per-cgroup view. It is still counted in
             * the global in-band counter, so it cannot vanish silently — it
             * just arrives unattributed, which is the pre-existing behaviour. */
            g_libbpf.map_delete_elem(h->cgroup_drops_fd, &keys[i]);
        }

        if (drops == 0)
        {
            continue; /* created by the insert-then-add path, not yet incremented */
        }

        if (cb)
        {
            cb(keys[i], drops, user);
        }
        ++reported;
    }

    return reported;
}

int rt_abi_major(void)
{
    return RT_ABI_MAJOR;
}

int rt_abi_minor(void)
{
    return RT_ABI_MINOR;
}

int rt_host_cgroup_v1(rt_handle_t handle)
{
    const struct rt_engine_handle* h = (const struct rt_engine_handle*)handle;
    const wz_cgroup_mode_t mode = h ? h->cgroup_mode : wz_cgroup_mode();
    return wz_cgroup_mode_has_usable_cgroup_id(mode) ? 0 : 1;
}
