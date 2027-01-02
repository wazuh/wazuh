/*
* Copyright (C) Wazuh Inc.
* All rights reserved.
*
* This program is free software; you can redistribute it
* and/or modify it under the terms of the GNU General Public
* License (version 2) as published by the FSF - Free Software
* Foundation.
*/

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_PATH_LEN                    4096
#define TASK_COMM_LEN                   32
#define FMODE_CREATED                   0x4000
#define O_CREAT                         0100
#define O_ACCMODE                       00000003
#define ATTR_FILE                       (1 << 13)

/* These define general path extraction and buffer limits. */
#define LIMIT_PATH_SIZE(x)              ((x) & (MAX_PATH_LEN - 1))
/* FIM allows 320 levels, but above 228 the loop exit jump overflows 16 bits with bpf_jit_harden=2. */
#define MAX_PATH_COMPONENTS             216

#define MAX_PERCPU_ARRAY_SIZE           (1 << 15)
#define HALF_PERCPU_ARRAY_SIZE          (MAX_PERCPU_ARRAY_SIZE >> 1)
#define LIMIT_PERCPU_ARRAY_SIZE(x)      ((x) & (MAX_PERCPU_ARRAY_SIZE - 1))
#define LIMIT_HALF_PERCPU_ARRAY_SIZE(x) ((x) & (HALF_PERCPU_ARRAY_SIZE - 1))

/* Always-inline attribute for helper functions. */
#define statfunc static inline

#define OP_OPEN    1
#define OP_PENDING 2
#define OP_DONE    3

/*
* Used to hold all file-related event information
* when writing to the ring buffer.
*
* filename, cwd and parent_cwd are stored back to back in paths, each one
* NUL-terminated, and only the used part of paths is sent.
*/
struct file_event {
    __u32 op;
    __u32 tid;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    __u32 euid;
    __u32 login_uid;
    __u64 inode;
    __u64 dev;
    char comm[TASK_COMM_LEN];
    char parent_name[TASK_COMM_LEN];
    char paths[3 * MAX_PATH_LEN];
};

/* Sent by the exit probes when a held operation ends. */
struct op_done {
    __u32 op;
    __u32 tid;
    __s64 ret;
};

/*
* Per-CPU buffer used to store path strings
* while reconstructing paths in the kernel.
*/
struct buffer {
    /* Max possible size for a per-CPU array (in this configuration). */
    u8 data[MAX_PERCPU_ARRAY_SIZE];
};

/*
* A ring buffer map to send events from kernel to user space.
*/
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 23);
} rb SEC(".maps");

/*
* Per-CPU array used to build each event before it is copied to the ring buffer.
*/
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, struct file_event);
    __uint(max_entries, 1);
} event_heap SEC(".maps");

/*
* Per-CPU array used for storing paths during path reconstruction.
*/
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, struct buffer);
    __uint(max_entries, 1);
} heaps_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, char[MAX_PATH_LEN]);
    __uint(max_entries, 1);
} full_path_map SEC(".maps");

/*
* Per-CPU array used for storing CWD (current working directory) paths
* during path reconstruction.
*/
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, struct buffer);
    __uint(max_entries, 1);
} cwd_heap SEC(".maps");

/*
* Mount each thread last claimed for write access (mnt_want_write), keyed
* by pid_tgid. The VFS claims it right before setattr, unlink and rename,
* so it is the mount the kprobes on those functions were reached through.
*/
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, u64);
    __uint(max_entries, 1 << 14);
} write_mnt_map SEC(".maps");

/*
* Threads with an OP_PENDING event waiting for its OP_DONE, keyed by
* pid_tgid. Set when the event is sent and cleared by the exit probe.
*/
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, u32);
    __uint(max_entries, 1 << 14);
} inflight_map SEC(".maps");

/*
* Directories FIM monitors with whodata, filled by user space. Events for
* other paths are dropped before they reach the ring buffer. Prefixes are
* truncated to the LPM trie key limit, so the match is a superset that
* user space narrows down.
*/
#define MAX_DIR_PREFIX_LEN 256

struct dir_prefix {
    __u32 prefixlen;
    char path[MAX_DIR_PREFIX_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct dir_prefix);
    __type(value, u8);
    __uint(max_entries, 1 << 14);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} monitored_dirs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, struct dir_prefix);
    __uint(max_entries, 1);
} dir_prefix_heap SEC(".maps");

// Kernel version check
extern int LINUX_KERNEL_VERSION __kconfig;

/* Minimal CO-RE shadow of struct task_struct, used only to read loginuid.
 * Some vmlinux.h snapshots are generated from kernels built without
 * CONFIG_AUDIT, in which case the real task_struct has no loginuid field
 * and a direct current_task->loginuid access fails to compile. Declaring
 * it here lets the CO-RE relocation engine resolve the field against the
 * running kernel's BTF at load time instead of the build-time header,
 * combined with bpf_core_field_exists() to skip gracefully if the running
 * kernel also lacks CONFIG_AUDIT. */
struct task_struct___local {
    kuid_t loginuid;
};

/*
 * Local renamedata shadow for kernels >= 5.12 (vfs_rename takes a single
 * struct renamedata * instead of separate params). The ___local suffix tells
 * libbpf to use this definition instead of kernel BTF, avoiding CO-RE
 * failures on kernels where renamedata is not in BTF (e.g. 5.15).
 * new_mnt_userns must be present to keep new_dentry at the correct offset
 * (field layout stable across 5.12-6.17).
 */
struct renamedata___local {
    void          *old_mnt_userns;  /* user_namespace* on 5.12-5.15, mnt_idmap* on 6.3+ */
    struct inode  *old_dir;
    struct dentry *old_dentry;
    void          *new_mnt_userns;  /* mirrors old_mnt_userns; must be present or
                                     * &rd->new_dentry reads new_dir (off-by-8) */
    struct inode  *new_dir;
    struct dentry *new_dentry;
};

/*
 * 6.18+ renamedata: new_parent replaces new_dir and new_dentry moves, so it is
 * read through CO-RE when the running kernel has that layout.
 */
struct renamedata___v618 {
    struct dentry *new_parent;
    struct dentry *new_dentry;
} __attribute__((preserve_access_index));

/*
* Concatenates a directory path and a filename into a full path.
* The result is stored in out_buf->data.
* The function returns the length of the concatenated string.
* The full path pointer is returned via full_path.
*
* This function ensures that the concatenated string does not exceed
* the maximum length of HALF_PERCPU_ARRAY_SIZE.
* It also handles the case where the directory path does not end with a '/'
* by appending it.
*/
statfunc long concat_strings_bpf(unsigned char **full_path,
                                 const char *dir_path,
                                 const char *filename,
                                 struct buffer *out_buf)
{
    long ret;
    size_t buf_off = 0;
    size_t max_len = HALF_PERCPU_ARRAY_SIZE; // Set the maximum length to half of the buffer size

    // Read the directory path (dir_path) into the buffer
    ret = bpf_probe_read_kernel_str(&out_buf->data[buf_off], max_len, (const char *)dir_path);
    if (ret < 0)
        return ret;
    size_t dir_path_len = ret;

    // Verify the length of the directory path
    if (dir_path_len == 0)
        return -1;

    // Update the buffer offset
    buf_off = dir_path_len - 1;

    // Check if the last character of dir_path is a null terminator
    if (&out_buf->data[buf_off - 1] != '/') {
        out_buf->data[buf_off] = '/';
        buf_off++;
    }

    // Recalculate the maximum length for the filename
    max_len = HALF_PERCPU_ARRAY_SIZE - buf_off;

    // Read the filename into the buffer
    ret = bpf_probe_read_kernel_str(&out_buf->data[buf_off], max_len, (const char *)filename);
    if (ret < 0)
        return ret;
    size_t filename_len = ret;

    // Assign pointer to the start of the concatenated string
    *full_path = &out_buf->data[0];

    // Return the total length of the concatenated string
    return (dir_path_len - 1) + (filename_len - 1);
}


/*
* Reconstructs the full absolute path from a struct path and stores it
* in out_buf->data. The result (pointer to the path string) is returned via path_str.
*
* This carefully walks up the dentry structure.
* 'HALF_PERCPU_ARRAY_SIZE' is used as a midpoint in the buffer
* to safely build the path in reverse order.
*/
statfunc long get_path_str_from_path(unsigned char **path_str,
                                     struct path *path,
                                     struct buffer *out_buf)
{
    long ret;
    struct dentry *dentry, *dentry_parent, *dentry_mnt;
    struct vfsmount *vfsmnt;
    struct mount *mnt, *mnt_parent;
    const unsigned char *name;
    size_t name_len;

    dentry = BPF_CORE_READ(path, dentry);
    vfsmnt = BPF_CORE_READ(path, mnt);
    mnt = container_of(vfsmnt, struct mount, mnt);
    mnt_parent = BPF_CORE_READ(mnt, mnt_parent);

    size_t buf_off = HALF_PERCPU_ARRAY_SIZE;

    /* Force a full unroll: clang >= 20 otherwise keeps a partially unrolled
     * loop whose 32-bit counter the RHEL 8 verifier cannot bound. */
#pragma clang loop unroll(full)
    for (int i = 0; i < MAX_PATH_COMPONENTS; i++) {
        dentry_mnt = BPF_CORE_READ(vfsmnt, mnt_root);
        dentry_parent = BPF_CORE_READ(dentry, d_parent);

        /* If we've reached the root of the filesystem or the parent is the same as current, stop. */
        if (dentry == dentry_mnt || dentry == dentry_parent) {
            if (dentry != dentry_mnt)
                break;
            /* Handle mountpoints going up */
            if (mnt != mnt_parent) {
                dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
                mnt = mnt_parent;
                mnt_parent = BPF_CORE_READ(mnt, mnt_parent);
                vfsmnt = __builtin_preserve_access_index(&mnt->mnt);
                continue;
            }
            break;
        }

        name_len = LIMIT_PATH_SIZE(BPF_CORE_READ(dentry, d_name.len));
        name     = (const unsigned char *)BPF_CORE_READ(dentry, d_name.name);
        name_len = name_len + 1; // account for null terminator

        if (name_len > buf_off)
            break;

        volatile size_t new_buf_off = buf_off - name_len;
        ret = bpf_probe_read_kernel_str(
                  &(out_buf->data[LIMIT_HALF_PERCPU_ARRAY_SIZE(new_buf_off)]),
                  name_len, (const char *)name);
        if (ret < 0)
            return ret;

        if (ret > 1) {
            buf_off -= 1;
            buf_off = LIMIT_HALF_PERCPU_ARRAY_SIZE(buf_off);
            out_buf->data[buf_off] = '/';

            buf_off -= (ret - 1);
            buf_off = LIMIT_HALF_PERCPU_ARRAY_SIZE(buf_off);
        } else {
            break;
        }
        dentry = dentry_parent;
    }

    /* Insert leading '/' if we haven't consumed the entire buffer. */
    if (buf_off != 0) {
        buf_off -= 1;
        buf_off = LIMIT_HALF_PERCPU_ARRAY_SIZE(buf_off);
        out_buf->data[buf_off] = '/';
    }

    /* Null-terminate at the end of the buffer slice. */
    out_buf->data[HALF_PERCPU_ARRAY_SIZE - 1] = 0;
    *path_str = &out_buf->data[buf_off];

    return HALF_PERCPU_ARRAY_SIZE - buf_off - 1;
}

/*
* Safely reads inode number and device information from an inode pointer.
*/
statfunc void get_inode_dev(struct inode *inode_ptr, __u64 *inode, __u64 *dev) {
    if (!inode_ptr)
        return;

    bpf_probe_read_kernel(inode, sizeof(*inode), &inode_ptr->i_ino);

    struct super_block *sb = NULL;
    bpf_probe_read_kernel(&sb, sizeof(sb), &inode_ptr->i_sb);
    if (sb) {
        __u32 dev32 = 0;
        bpf_probe_read_kernel(&dev32, sizeof(dev32), &sb->s_dev);
        *dev = dev32;
    }
}

/*
* Retrieves the current working directory path for the given task_struct.
* Stores the resulting path in 'dest' on success and returns its length,
* including the NUL.
*/
statfunc long get_task_cwd(char *dest, int size, struct task_struct *task) {
    if (!task)
        return -1;

    struct fs_struct *fs = BPF_CORE_READ(task, fs);
    if (!fs)
        return -1;

    struct path pwd = BPF_CORE_READ(fs, pwd);
    struct buffer *buf = bpf_map_lookup_elem(&cwd_heap, &(u32){0});
    if (!buf)
        return -1;

    unsigned char *cwd_path = NULL;
    if (get_path_str_from_path(&cwd_path, &pwd, buf) < 0)
        return -1;

    return bpf_probe_read_kernel_str(dest, size, (const char *)cwd_path);
}

/*
* Appends the cwd of task to evt->paths at off, or an empty string if it
* cannot be read. Returns the offset after it.
*/
statfunc __u32 append_task_cwd(struct file_event *evt, __u32 off, struct task_struct *task)
{
    if (off > 2 * MAX_PATH_LEN)
        return off;

    long len = task ? get_task_cwd(&evt->paths[off], MAX_PATH_LEN, task) : -1;
    if (len <= 0) {
        evt->paths[off] = '\0';
        len = 1;
    }
    return off + len;
}

/* Returns true if filename starts with a monitored directory prefix. */
statfunc bool is_monitored(const char *filename)
{
    struct dir_prefix *key = bpf_map_lookup_elem(&dir_prefix_heap, &(u32){0});
    if (!key)
        return false;

    long len = bpf_probe_read_kernel_str(key->path, sizeof(key->path), filename);
    if (len <= 0)
        return false;

    key->prefixlen = (len - 1) * 8;
    return bpf_map_lookup_elem(&monitored_dirs, key) != NULL;
}

/*
* Builds a file_event in event_heap with file info and copies its used
* part to the ring buffer.
*/
statfunc void submit_event(const char *filename,
                           __u64 ino,
                           __u64 dev,
                           __u32 op)
{
    if (!is_monitored(filename))
        return;

    struct file_event *evt = bpf_map_lookup_elem(&event_heap, &(u32){0});
    if (!evt)
        return;

    /* Read current task to fill metadata */
    struct task_struct *current_task = (struct task_struct *)bpf_get_current_task();
    u64 id = bpf_get_current_pid_tgid();

    evt->op = op;
    evt->tid = id;

    /* PID and UID/GID */
    evt->pid = BPF_CORE_READ(current_task, tgid);
    __u64 uid_gid = bpf_get_current_uid_gid();
    evt->uid = uid_gid;
    evt->gid = uid_gid >> 32;

    /* Effective UID */
    evt->euid = BPF_CORE_READ(current_task, cred, euid.val);

    /* Login UID (audit UID / auid)
     * Uses a CO-RE shadow struct because task_struct.loginuid only exists when
     * CONFIG_AUDIT is enabled at kernel build time. bpf_core_field_exists()
     * resolves this at load time and skips gracefully if unavailable. */
    struct task_struct___local *task_local = (struct task_struct___local *)current_task;
    kuid_t loginuid = {(__u32)-1};
    if (bpf_core_field_exists(task_local->loginuid)) {
        loginuid = BPF_CORE_READ(task_local, loginuid);
    }
    evt->login_uid = loginuid.val;

    /* Command name of the current task */
    bpf_probe_read_kernel_str(evt->comm, TASK_COMM_LEN, (const char *)BPF_CORE_READ(current_task, comm));

    /* Copy the path/filename */
    long len = bpf_probe_read_kernel_str(evt->paths, MAX_PATH_LEN, filename);
    if (len <= 0)
        return;
    __u32 off = len;

    /* Inode and device */
    evt->inode = ino;
    evt->dev   = dev;

    /* Clear string fields with direct null-byte writes instead of
     * bpf_probe_read_kernel_str(..., "") to avoid emitting a .rodata.str1.1
     * ELF section.  libbpf < 0.6 cannot resolve relocations against that
     * section, leaving the BPF object internally corrupted and causing a
     * crash on subsequent load.  The effect is identical: both approaches
     * write a single null byte to the first element of the destination. */
    evt->parent_name[0] = '\0';

    /* Get process cwd */
    off = append_task_cwd(evt, off, current_task);

    /* Parent process info */
    evt->ppid = 0;
    struct task_struct *parent_task = BPF_CORE_READ(current_task, real_parent);
    if (parent_task) {
        evt->ppid = BPF_CORE_READ(parent_task, tgid);

        bpf_probe_read_kernel_str(evt->parent_name, TASK_COMM_LEN,
                                  (const char *)BPF_CORE_READ(parent_task, comm));
    }
    off = append_task_cwd(evt, off, parent_task);

    __u64 size = offsetof(struct file_event, paths) + off;
    if (size > sizeof(*evt) || bpf_ringbuf_output(&rb, evt, size, 0))
        return;

    if (op != OP_OPEN)
        bpf_map_update_elem(&inflight_map, &id, &op, BPF_ANY);
}

/* Sends OP_DONE if the current thread has an event waiting for it. */
statfunc int submit_done(long ret)
{
    u64 id = bpf_get_current_pid_tgid();
    if (!bpf_map_lookup_elem(&inflight_map, &id))
        return 0;

    bpf_map_delete_elem(&inflight_map, &id);
    struct op_done done = { .op = OP_DONE, .tid = id, .ret = ret };
    bpf_ringbuf_output(&rb, &done, sizeof(done), 0);
    return 0;
}

SEC("kretprobe/notify_change")
int kretprobe__notify_change(struct pt_regs *ctx)
{
    return submit_done(PT_REGS_RC(ctx));
}

SEC("kretprobe/vfs_unlink")
int kretprobe__vfs_unlink(struct pt_regs *ctx)
{
    return submit_done(PT_REGS_RC(ctx));
}

SEC("kretprobe/vfs_rename")
int kretprobe__vfs_rename(struct pt_regs *ctx)
{
    return submit_done(PT_REGS_RC(ctx));
}

/*
* Intercepts vfs_open calls. Reports newly-created regular files
* (FMODE_CREATED or O_CREAT set).
*
* This program is always compiled in. The user-space loader decides
* whether to autoload it based on whether BPF LSM hooks are active
* on the running system (see ebpf_whodata.cpp).
*/
SEC("kprobe/vfs_open")
int kprobe__vfs_open(struct pt_regs *ctx)
{
    struct path *path = (struct path *)PT_REGS_PARM1(ctx);
    if (!path)
        return 0;

    struct file *file = (struct file *)PT_REGS_PARM2(ctx);
    if (!file)
        return 0;

    /* Check if the file is newly created */
    fmode_t f_mode = 0;
    bpf_probe_read_kernel(&f_mode, sizeof(f_mode), &file->f_mode);

    /* Also retrieve f_flags to handle creation if FMODE_CREATED fails */
    __u32 f_flags = 0;
    bpf_probe_read_kernel(&f_flags, sizeof(f_flags), &file->f_flags);

    /* If not created, skip */
    if (!(f_mode & FMODE_CREATED) && !(f_flags & O_CREAT)) {
        return 0;
    }

    /* Retrieve the dentry. */
    struct dentry *dentry = NULL;
    bpf_probe_read_kernel(&dentry, sizeof(dentry), &path->dentry);
    if (!dentry)
        return 0;

    struct inode *d_inode = NULL;
    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &dentry->d_inode);
    if (!d_inode)
        return 0;

    __u32 mode = 0;
    bpf_probe_read_kernel(&mode, sizeof(mode), &d_inode->i_mode);

    /* Only report regular files (0100000 is the S_IFREG mask). */
    if (((mode & 00170000) != 0100000))
        return 0;

    /* Reconstruct the path. */
    struct buffer *string_buf = bpf_map_lookup_elem(&heaps_map, &(u32){0});
    if (!string_buf)
        return 0;

    u8 *full_path = NULL;
    if (get_path_str_from_path(&full_path, path, string_buf) < 0)
        return 0;

    /* Extract inode/device. */
    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);

    /* Report file creation event. */
    submit_event((const char *)full_path, inode, dev, OP_OPEN);
    return 0;
}

/*
 * Returns the candidate as a dentry only if it holds the dentry invariant
 * d_inode->i_sb == d_sb, NULL otherwise.
 */
static __always_inline struct dentry *resolve_dentry(struct dentry *dentry)
{
    struct inode *d_inode = NULL;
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
int kprobe__mnt_want_write(struct pt_regs *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    u64 mnt = PT_REGS_PARM1(ctx);
    bpf_map_update_elem(&write_mnt_map, &id, &mnt, BPF_ANY);
    return 0;
}

SEC("kprobe/mnt_want_write_file")
int kprobe__mnt_want_write_file(struct pt_regs *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    u64 mnt = (u64)BPF_CORE_READ((struct file *)PT_REGS_PARM1(ctx), f_path.mnt);
    bpf_map_update_elem(&write_mnt_map, &id, &mnt, BPF_ANY);
    return 0;
}

/*
 * Returns the mount recorded by kprobe/mnt_want_write for the current thread
 * if it is attached (same check as the kernel's is_mounted(), which skips
 * private mounts such as the overlayfs upper layer) and belongs to sb.
 * NULL makes get_path_str_from_path() stop at the filesystem root.
 */
statfunc struct vfsmount *get_write_mnt(struct super_block *sb)
{
    u64 id = bpf_get_current_pid_tgid();
    u64 *val = bpf_map_lookup_elem(&write_mnt_map, &id);
    if (!val)
        return NULL;

    struct vfsmount *vfsmnt = (struct vfsmount *)*val;
    unsigned long ns = (unsigned long)BPF_CORE_READ(container_of(vfsmnt, struct mount, mnt), mnt_ns);
    if (!ns || ns >= (unsigned long)-4095 || BPF_CORE_READ(vfsmnt, mnt_sb) != sb)
        return NULL;

    return vfsmnt;
}

SEC("kprobe/security_inode_setattr")
int kprobe__security_inode_setattr(struct pt_regs *ctx)
{
    /*
     * Conditional ctx field reads must go through PT_REGS_PARM*_CORE
     * (which expands to BPF_CORE_READ -> bpf_probe_read_kernel) so the
     * compiler doesn't emit a "modified ctx pointer dereference"
     * pattern that the strict verifier on recent kernels rejects.
     *
     * Argument layout for security_inode_setattr:
     *   pre-6.0 :  (struct dentry *dentry, struct iattr *attr)               -> dentry @ PARM1
     *   6.0+    :  (struct {user_namespace,mnt_idmap} *, struct dentry *,...) -> dentry @ PARM2
     *
     * Enterprise kernels backport the 6.0 layout (RHEL 9 on 5.14), so the
     * position is taken from whichever argument is a valid dentry instead
     * of the kernel version.
     */
    struct dentry *dentry = resolve_dentry((struct dentry *)PT_REGS_PARM1_CORE(ctx));
    struct iattr *attr = (struct iattr *)PT_REGS_PARM2_CORE(ctx);
    if (!dentry) {
        dentry = resolve_dentry((struct dentry *)PT_REGS_PARM2_CORE(ctx));
        attr = (struct iattr *)PT_REGS_PARM3_CORE(ctx);
    }
    if (!dentry)
        return 0;

    struct inode *d_inode = NULL;
    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &dentry->d_inode);
    if (!d_inode)
        return 0;

    __u32 mode = 0;
    bpf_probe_read_kernel(&mode, sizeof(mode), &d_inode->i_mode);

    // Only monitor regular files (S_IFREG = 0100000)
    if ((mode & 00170000) != 0100000)
        return 0;

    // Construct path
    struct path path = {
        .dentry = dentry,
        .mnt    = get_write_mnt(BPF_CORE_READ(d_inode, i_sb))
    };
    // If ia_file is ever removed from struct iattr, guard this with bpf_core_field_exists()
    if (BPF_CORE_READ(attr, ia_valid) & ATTR_FILE)
        path.mnt = BPF_CORE_READ(attr, ia_file, f_path.mnt);

    struct buffer *string_buf = bpf_map_lookup_elem(&heaps_map, &(u32){0});
    if (!string_buf)
        return 0;

    u8 *full_path = NULL;
    if (get_path_str_from_path(&full_path, &path, string_buf) < 0)
        return 0;

    // Extract inode and device
    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);

    // Submit event
    submit_event((const char *)full_path, inode, dev, OP_PENDING);

    return 0;
}

/*
* Intercepts vfs_unlink calls to detect file removal (delete).
*
* This program is always compiled in. The user-space loader decides
* whether to autoload it based on whether BPF LSM hooks are active
* on the running system (see ebpf_whodata.cpp).
*
* vfs_unlink signature evolved across kernels:
*   pre-5.12 :  vfs_unlink(struct inode *dir, struct dentry *dentry, ...)            -> dentry @ PARM2
*   5.12+    :  vfs_unlink(struct user_namespace *, struct inode *dir, struct dentry *, ...)
*   6.3+     :  vfs_unlink(struct mnt_idmap *,    struct inode *dir, struct dentry *, ...) -> dentry @ PARM3
*/
SEC("kprobe/vfs_unlink")
int kprobe__vfs_unlink(struct pt_regs *ctx)
{
    /*
     * Use PT_REGS_PARM*_CORE for the conditional access so the compiler
     * doesn't fold the two PARM offsets into a "modified ctx pointer +
     * deref" sequence that the strict verifier on recent kernels (e.g.
     * Ubuntu 24's 6.8) rejects with -EACCES.
     */
    struct dentry *dentry;
    if (LINUX_KERNEL_VERSION < KERNEL_VERSION(5, 12, 0)) {
        dentry = (struct dentry *)PT_REGS_PARM2_CORE(ctx);
    } else {
        dentry = (struct dentry *)PT_REGS_PARM3_CORE(ctx);
    }
    if (!dentry)
        return 0;

    struct inode *d_inode = NULL;
    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &dentry->d_inode);
    if (!d_inode)
        return 0;

    __u32 mode = 0;
    bpf_probe_read_kernel(&mode, sizeof(mode), &d_inode->i_mode);
    if (((mode & 00170000) != 0100000))
        return 0;

    /* Build a path struct from dentry + mnt. */
    struct path path = {
        .dentry = dentry,
        .mnt    = get_write_mnt(BPF_CORE_READ(d_inode, i_sb))
    };

    struct buffer *string_buf = bpf_map_lookup_elem(&heaps_map, &(u32){0});
    if (!string_buf)
        return 0;

    u8 *full_path = NULL;
    if (get_path_str_from_path(&full_path, &path, string_buf) < 0)
        return 0;

    /* Extract inode/device. */
    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);

    submit_event((const char *)full_path, inode, dev, OP_PENDING);
    return 0;
}

/*
* Intercepts vfs_rename to detect file move/rename events.
* Pre-5.12: old_dentry=PARM2, new_dentry=PARM4. 5.12+: single renamedata *=PARM1.
* Fires before rename executes so new_dentry is negative; use old_dentry->d_inode
* for validation and old_dentry or new_dentry only for path reconstruction.
*/
statfunc int vfs_rename_event(struct pt_regs *ctx, bool old)
{
    struct dentry *old_dentry;
    struct dentry *new_dentry;

    /*
     * Read BOTH old_dentry and new_dentry from the calling convention.
     *
     * This is a kprobe — it fires BEFORE vfs_rename executes — so new_dentry
     * is a negative dentry (d_inode == NULL, no file exists at the destination
     * yet).  We therefore use old_dentry->d_inode for all metadata validation
     * (regular-file check, inode number, device, superblock/mount) and use
     * the dentries only for path reconstruction (source or destination path).
     *
     * Each program makes a single get_path_str_from_path call (old or new
     * path), so the jump-sequence count stays within the BPF verifier's 8192
     * limit on 5.15.
     *
     * Use PT_REGS_PARM*_CORE so the compiler goes through bpf_probe_read_kernel
     * rather than emitting a direct "modified ctx pointer dereference" that the
     * strict 5.15 verifier rejects.
     *
     * For kernel >= 5.12, PARM1 IS the renamedata pointer; cast it directly.
     * Do NOT use bpf_probe_read_kernel to "dereference" PARM1 — that would
     * read the first field of the struct (mnt_idmap) instead of the pointer.
     */
    if (LINUX_KERNEL_VERSION < KERNEL_VERSION(5, 12, 0)) {
        old_dentry = (struct dentry *)PT_REGS_PARM2_CORE(ctx);
        new_dentry = (struct dentry *)PT_REGS_PARM4_CORE(ctx);
    } else {
        struct renamedata___local *rd =
            (struct renamedata___local *)PT_REGS_PARM1_CORE(ctx);
        if (!rd)
            return 0;
        bpf_probe_read_kernel(&old_dentry, sizeof(old_dentry), &rd->old_dentry);
        struct renamedata___v618 *rd618 = (void *)rd;
        if (bpf_core_field_exists(rd618->new_parent))
            new_dentry = BPF_CORE_READ(rd618, new_dentry);
        else
            bpf_probe_read_kernel(&new_dentry, sizeof(new_dentry), &rd->new_dentry);
    }

    if (!old_dentry || !new_dentry)
        return 0;

    /* Use old_dentry->d_inode: source file exists, new_dentry is negative. */
    struct inode *d_inode = NULL;
    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &old_dentry->d_inode);
    if (!d_inode)
        return 0;

    __u32 mode = 0;
    bpf_probe_read_kernel(&mode, sizeof(mode), &d_inode->i_mode);
    if ((mode & 00170000) != 0100000)
        return 0;

    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);

    struct buffer *string_buf = bpf_map_lookup_elem(&heaps_map, &(u32){0});
    if (!string_buf)
        return 0;

    /* Reconstruct the source or destination path. */
    u8 *full_path = NULL;
    struct path path = {
        .dentry = old ? old_dentry : new_dentry,
        .mnt    = get_write_mnt(BPF_CORE_READ(d_inode, i_sb))
    };

    if (get_path_str_from_path(&full_path, &path, string_buf) >= 0)
        submit_event((const char *)full_path, inode, dev, OP_PENDING);

    return 0;
}

/* Destination path: reported as added. */
SEC("kprobe/vfs_rename")
int kprobe__vfs_rename(struct pt_regs *ctx)
{
    return vfs_rename_event(ctx, false);
}

/* Source path: reported as deleted. */
SEC("kprobe/vfs_rename")
int kprobe__vfs_rename_old(struct pt_regs *ctx)
{
    return vfs_rename_event(ctx, true);
}

/*
* LSM hook for file open. Reports newly-created or write-opened regular
* files. Only invoked when "bpf" is part of the active LSM list
* (CONFIG_LSM= or kernel cmdline lsm=...,bpf). The user-space loader
* disables autoload of this program when BPF LSM is not active.
*
* Two variants of this hook are shipped:
*   - file_open_dpath: uses bpf_d_path(), which gives namespace-correct
*     paths (overlayfs, mount namespaces, deleted-file markers) but is
*     restricted by the kernel's btf_allowlist_d_path / sleepable-hook
*     list. The userspace loader prefers this variant.
*   - file_open_walk: uses get_path_str_from_path() (a manual dentry
*     walker). Available on every kernel; less namespace-aware. Used
*     as a fallback when the loader detects that the _dpath variant
*     fails to load (e.g. Amazon Linux 2 / 2023).
*
* Both share the same SEC so they attach to the same LSM hook. Only
* one is loaded at a time — the loader disables autoload on the other.
*/
static __always_inline bool file_open_filter(struct file *file,
                                             struct inode **out_inode)
{
    fmode_t f_mode = 0;
    bpf_probe_read_kernel(&f_mode, sizeof(f_mode), &file->f_mode);

    __u32 f_flags = 0;
    bpf_probe_read_kernel(&f_flags, sizeof(f_flags), &file->f_flags);

    /* Report on creation OR on any non-read-only open (writes / rw / append). */
    if (!(f_mode & FMODE_CREATED) && !(f_flags & O_CREAT) && !(f_flags & O_ACCMODE)) {
        return false;
    }

    struct inode *f_inode = NULL;
    bpf_probe_read_kernel(&f_inode, sizeof(f_inode), &file->f_inode);
    if (!f_inode)
        return false;

    __u32 mode = 0;
    bpf_probe_read_kernel(&mode, sizeof(mode), &f_inode->i_mode);

    /* Only report regular files (0100000 is the S_IFREG mask). */
    if (((mode & 00170000) != 0100000))
        return false;

    *out_inode = f_inode;
    return true;
}

SEC("lsm/file_open")
int BPF_PROG(file_open_dpath, struct file *file)
{
    struct inode *f_inode = NULL;
    if (!file_open_filter(file, &f_inode))
        return 0;

    char *full_path = bpf_map_lookup_elem(&full_path_map, &(u32){0});
    if (!full_path)
        return 0;

    int ret = bpf_d_path(&file->f_path, full_path, MAX_PATH_LEN);
    if (ret < 0)
        return 0;

    /* Extract inode/device. */
    __u64 inode = 0, dev = 0;
    get_inode_dev(f_inode, &inode, &dev);

    submit_event((const char *)full_path, inode, dev, OP_OPEN);
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(file_open_walk, struct file *file)
{
    struct inode *f_inode = NULL;
    if (!file_open_filter(file, &f_inode))
        return 0;

    struct buffer *string_buf = bpf_map_lookup_elem(&heaps_map, &(u32){0});
    if (!string_buf)
        return 0;

    u8 *full_path = NULL;
    if (get_path_str_from_path(&full_path, &file->f_path, string_buf) < 0)
        return 0;

    __u64 inode = 0, dev = 0;
    get_inode_dev(f_inode, &inode, &dev);

    submit_event((const char *)full_path, inode, dev, OP_OPEN);
    return 0;
}

/*
* LSM hook for path-based unlink. Same activation rules as lsm/file_open.
* Requires CONFIG_SECURITY_PATH=y in the running kernel.
*/
/*
* LSM hook for path-based unlink. Two variants are shipped for the
* same reasons described above on lsm/file_open. Requires
* CONFIG_SECURITY_PATH=y in the running kernel.
*/
static __always_inline bool path_unlink_filter(struct dentry *dentry,
                                               struct inode **out_inode)
{
    struct inode *d_inode = NULL;
    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &dentry->d_inode);
    if (!d_inode)
        return false;

    __u32 mode = 0;
    bpf_probe_read_kernel(&mode, sizeof(mode), &d_inode->i_mode);

    /* Only report regular files (0100000 is the S_IFREG mask). */
    if (((mode & 00170000) != 0100000))
        return false;

    *out_inode = d_inode;
    return true;
}

SEC("lsm/path_unlink")
int BPF_PROG(path_unlink_dpath, struct path *path, struct dentry *dentry)
{
    struct inode *d_inode = NULL;
    if (!path_unlink_filter(dentry, &d_inode))
        return 0;

    char *dir_path = bpf_map_lookup_elem(&full_path_map, &(u32){0});
    if (!dir_path)
        return 0;

    int ret = bpf_d_path(path, dir_path, MAX_PATH_LEN);
    if (ret < 0)
        return 0;

    /* Get the file name pointer from dentry->d_name.name */
    const char *file_name_ptr;
    bpf_probe_read_kernel(&file_name_ptr, sizeof(file_name_ptr), &dentry->d_name.name);
    if (!file_name_ptr)
        return 0;

    /* Reconstruct the path. */
    struct buffer *string_buf = bpf_map_lookup_elem(&heaps_map, &(u32){0});
    if (!string_buf)
        return 0;

    u8 *full_path = NULL;
    ret = concat_strings_bpf(&full_path, dir_path, file_name_ptr, string_buf);
    if (ret < 0)
        return 0;

    /* Extract inode/device. */
    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);

    submit_event((const char *)full_path, inode, dev, OP_PENDING);
    return 0;
}

SEC("lsm/path_unlink")
int BPF_PROG(path_unlink_walk, struct path *path, struct dentry *dentry)
{
    struct inode *d_inode = NULL;
    if (!path_unlink_filter(dentry, &d_inode))
        return 0;

    /*
     * Build a path from the unlink target dentry plus the parent
     * mount, then walk it manually via get_path_str_from_path. That
     * walks d_parent up to root and yields the absolute file path
     * without relying on bpf_d_path (which is not allowed for
     * bpf_lsm_path_unlink on e.g. Amazon Linux 2 / 2023).
     */
    struct vfsmount *mnt = NULL;
    bpf_probe_read_kernel(&mnt, sizeof(mnt), &path->mnt);
    if (!mnt)
        return 0;

    struct path file_path = {
        .dentry = dentry,
        .mnt    = mnt,
    };

    struct buffer *string_buf = bpf_map_lookup_elem(&heaps_map, &(u32){0});
    if (!string_buf)
        return 0;

    u8 *full_path = NULL;
    if (get_path_str_from_path(&full_path, &file_path, string_buf) < 0)
        return 0;

    __u64 inode = 0, dev = 0;
    get_inode_dev(d_inode, &inode, &dev);

    submit_event((const char *)full_path, inode, dev, OP_PENDING);
    return 0;
}

/*
* LSM hook for path-based rename. Same activation rules as lsm/path_unlink.
* Only invoked when "bpf" is part of the active LSM list.
* Requires CONFIG_SECURITY_PATH=y in the running kernel.
*
* security_path_rename signature:
*   (struct path *old_dir, struct dentry *old_dentry,
*    struct path *new_dir, struct dentry *new_dentry,
*    unsigned int flags)
*
* Both old and new paths are submitted so FIM can detect:
*   - Files moved INTO a monitored folder  (new path -> "added")
*   - Files moved OUT OF a monitored folder (old path -> "deleted")
*   - Files renamed WITHIN a monitored folder (both)
*/
/*
* Two variants are shipped (see the lsm/file_open comment above): a
* bpf_d_path-based one (preferred) and a manual-walker fallback for kernels
* that disallow bpf_d_path for bpf_lsm_path_rename (e.g. Amazon Linux 2/2023).
* The names MUST carry the _dpath/_walk suffix so select_programs() can pick
* the right one per pass.
*/
static __always_inline bool path_rename_filter(struct dentry *old_dentry,
                                               __u64 *inode, __u64 *dev)
{
    /* Validate source inode: must be a regular file */
    struct inode *d_inode = NULL;
    bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &old_dentry->d_inode);
    if (!d_inode)
        return false;

    __u32 mode = 0;
    bpf_probe_read_kernel(&mode, sizeof(mode), &d_inode->i_mode);
    if ((mode & 00170000) != 0100000)
        return false;

    get_inode_dev(d_inode, inode, dev);
    return true;
}

/* Reports dir + dentry name: the source (deleted) or destination (added) path. */
statfunc int path_rename_dpath_event(struct path *dir, struct dentry *dentry,
                                     struct dentry *old_dentry)
{
    __u64 inode = 0, dev = 0;
    if (!path_rename_filter(old_dentry, &inode, &dev))
        return 0;

    struct buffer *string_buf = bpf_map_lookup_elem(&heaps_map, &(u32){0});
    if (!string_buf)
        return 0;

    char *dir_path = bpf_map_lookup_elem(&full_path_map, &(u32){0});
    if (!dir_path)
        return 0;

    u8 *full_path = NULL;
    const char *file_name_ptr;
    int ret;

    ret = bpf_d_path(dir, dir_path, MAX_PATH_LEN);
    if (ret >= 0) {
        bpf_probe_read_kernel(&file_name_ptr, sizeof(file_name_ptr),
                              &dentry->d_name.name);
        if (file_name_ptr) {
            ret = concat_strings_bpf(&full_path, dir_path, file_name_ptr, string_buf);
            if (ret >= 0)
                submit_event((const char *)full_path, inode, dev, OP_PENDING);
        }
    }

    return 0;
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename_dpath, struct path *old_dir, struct dentry *old_dentry,
             struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    return path_rename_dpath_event(new_dir, new_dentry, old_dentry);
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename_old_dpath, struct path *old_dir, struct dentry *old_dentry,
             struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    return path_rename_dpath_event(old_dir, old_dentry, old_dentry);
}

/*
* Builds the path from dentry + the mount of dir, then walks it manually (no
* bpf_d_path). Mirrors kprobe/vfs_rename: the destination dentry may be
* negative, but get_path_str_from_path only walks d_parent (which is set to
* dir's dentry), so the path resolves. One walk per program, see vfs_rename.
*/
statfunc int path_rename_walk_event(struct path *dir, struct dentry *dentry,
                                    struct dentry *old_dentry)
{
    __u64 inode = 0, dev = 0;
    if (!path_rename_filter(old_dentry, &inode, &dev))
        return 0;

    struct vfsmount *mnt = NULL;
    bpf_probe_read_kernel(&mnt, sizeof(mnt), &dir->mnt);
    if (!mnt)
        return 0;

    struct buffer *string_buf = bpf_map_lookup_elem(&heaps_map, &(u32){0});
    if (!string_buf)
        return 0;

    struct path path = {
        .dentry = dentry,
        .mnt    = mnt,
    };

    u8 *full_path = NULL;
    if (get_path_str_from_path(&full_path, &path, string_buf) >= 0)
        submit_event((const char *)full_path, inode, dev, OP_PENDING);

    return 0;
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename_walk, struct path *old_dir, struct dentry *old_dentry,
             struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    return path_rename_walk_event(new_dir, new_dentry, old_dentry);
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename_old_walk, struct path *old_dir, struct dentry *old_dentry,
             struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    return path_rename_walk_event(old_dir, old_dentry, old_dentry);
}

char LICENSE[] SEC("license") = "GPL";
