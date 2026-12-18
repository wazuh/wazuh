/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <atomic>
#include <bounded_queue.hpp>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <pwd.h>

#include <mutex>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <thread>
#include <unistd.h>
#include <set>
#include <unordered_map>
#include <vector>

#include "ebpf_whodata.hpp"

#define EBPF_HC_FILE         "tmp/ebpf_hc"
#define BPF_OBJ_INSTALL_PATH "lib/rt_file.bpf.o"
#define WAIT_MS              500
#define HC_ACTION_TIMEOUT_S  10
// Healthcheck owns polling until it publishes a ready handle under this mutex.
// The production loop holds it through join-before-close, preventing a second owner.
static std::mutex engine_mutex;
static rt_handle_t g_engine_handle = nullptr;
static bool engine_ready = false;
static std::atomic<bool> worker_stop {false};
volatile bool event_received = false;
volatile bool ebpf_hc_created = false;
rt_engine_api_t rt_engine_api;

/* The directory filter is set from the scan and symlink-check threads while the
 * polling thread owns engine_mutex for its whole life, so it cannot be guarded
 * by that mutex. This one guards both the wanted set and the handle the setter
 * is allowed to touch; ebpf_whodata() clears that handle under it before
 * closing, so a setter can never reach a freed engine. */
static std::mutex dirs_mutex;
static std::set<std::string> g_monitored_dirs;
static bool g_monitored_dirs_set = false;
static rt_handle_t g_dirs_handle = nullptr;
time_t (*w_time)(time_t*) = time;

int ebpf_kernel_queue_full_reported = 0;
fim::BoundedQueue<std::unique_ptr<dynamic_file_event>> kernelEventQueue;

static void engine_log(int level, const char* message, void*)
{
    const modules_log_level_t levels[] = {LOG_ERROR, LOG_WARNING, LOG_INFO, LOG_DEBUG_VERBOSE};

    if (auto log = fimebpf::instance().m_loggingFunction)
    {
        log(level >= RT_LOG_ERROR && level <= RT_LOG_DEBUG ? levels[level] : LOG_DEBUG_VERBOSE, message);
    }
}

template<typename T>
static char* num_to_str(T num)
{
    return strdup(std::to_string(num).c_str());
}

/* The engine reports the kernel's encoded s_dev (major << 20 | minor), but FIM
 * stores statbuf->st_dev from its scans and looks a row up by (inode, device)
 * once the path is gone. Take the device from the parent directory, which
 * normally survives an unlink. Decode the kernel device with makedev() if
 * the parent stat fails. */
static dev_t get_st_dev(std::string_view path, uint64_t kernel_dev)
{
    struct stat dir_stat;

    if (stat(std::filesystem::path(path).parent_path().c_str(), &dir_stat) == 0)
    {
        return dir_stat.st_dev;
    }

    return makedev(kernel_dev >> 20, kernel_dev & 0xfffff);
}

constexpr auto ID_CACHE_TTL = std::chrono::seconds(1);
constexpr size_t ID_CACHE_MAX_ENTRIES = 1024;

template<typename T>
using id_cache_t = std::unordered_map<uint32_t, std::pair<T, std::chrono::steady_clock::time_point>>;

template<typename T, typename Resolver>
static T resolve_cached(id_cache_t<T>& cache, uint32_t id, Resolver resolve)
{
    static std::mutex mutex;
    const std::lock_guard<std::mutex> lock(mutex);

    if (cache.size() > ID_CACHE_MAX_ENTRIES)
    {
        cache.clear();
    }

    const auto now = std::chrono::steady_clock::now();
    auto& [value, resolved_at] = cache[id];

    if (now - resolved_at >= ID_CACHE_TTL)
    {
        value = resolve(id);
        resolved_at = now;
    }

    return value;
}

static char* get_cached_name(id_cache_t<std::string>& cache, uint32_t id, char* (*resolve)(int))
{
    const auto name = resolve_cached(cache,
                                     id,
                                     [resolve](uint32_t value) -> std::string
    {
        const std::unique_ptr<char, decltype(&free)> resolved(
            resolve(static_cast<int>(value)), free);

        if (!resolved)
        {
            return {};
        }
        return resolved.get();
    });
    return name.empty() ? nullptr : strdup(name.c_str());
}

static char* get_user_cached(uint32_t uid)
{
    static id_cache_t<std::string> cache;
    return get_cached_name(cache, uid, fimebpf::instance().m_get_user);
}

static char* get_group_cached(uint32_t gid)
{
    static id_cache_t<std::string> cache;
    return get_cached_name(cache, gid, fimebpf::instance().m_get_group);
}

/* Resolves the primary GID for a given UID by looking up its passwd entry.
 * Used to derive "login_gid" (audit GID) from login_uid, since the kernel
 * audit subsystem only tracks loginuid (auid) and has no equivalent GID. */
static int get_login_gid(unsigned int uid)
{
    static id_cache_t<int> cache;
    return resolve_cached(cache,
                          uid,
                          [](uint32_t id)
    {
        struct passwd pwd {};
        struct passwd* result = nullptr;
        char buf[16384];

        if (getpwuid_r(id, &pwd, buf, sizeof(buf), &result) != 0 || result == nullptr)
        {
            return -1;
        }

        return static_cast<int>(pwd.pw_gid);
    });
}

static void queue_event(std::unique_ptr<dynamic_file_event> event)
{
    auto logFn = fimebpf::instance().m_loggingFunction;

    if (!kernelEventQueue.push(std::move(event)) && !ebpf_kernel_queue_full_reported)
    {
        logFn(LOG_WARNING, FIM_FULL_EBPF_KERNEL_QUEUE);
        ebpf_kernel_queue_full_reported = 1;
    }
}

/* Attribute changes, unlinks and renames are reported by the kernel at entry,
 * before the operation has succeeded, so they wait here -- keyed by the
 * operation they belong to -- until the engine reports its return value. On
 * success they are queued, on failure dropped. Both halves of a rename share
 * one key and are released together.
 *
 * An operation refused before it reaches the VFS layer never produces a
 * completion, so pending events are released when the ring goes idle or
 * their holding time expires.
 *
 * Only ever touched from the single thread inside rt_poll(). */
struct pending_event
{
    std::unique_ptr<dynamic_file_event> event;
    std::chrono::steady_clock::time_point arrival;
};

static std::unordered_multimap<uint64_t, pending_event> g_pending;

/* An operation per in-flight thread is the natural size of this; the cap only
 * exists so a kernel that stops sending completions cannot grow it without
 * bound. */
static constexpr size_t PENDING_MAX = 4096;
static constexpr auto PENDING_MAX_AGE = std::chrono::milliseconds(WAIT_MS);
static bool pending_full_reported = false;

void flush_pending()
{
    for (auto& [op_id, pending] : g_pending)
    {
        (void)op_id;
        queue_event(std::move(pending.event));
    }

    g_pending.clear();
}

/* Releases what a missing completion would otherwise hold forever. The ring is
 * busy whenever this is called, so the sweep is rate-limited to once per half
 * period: an event is held for at most one extra PENDING_MAX_AGE. */
static void expire_pending()
{
    static auto last_sweep = std::chrono::steady_clock::time_point {};
    const auto now = std::chrono::steady_clock::now();

    if (g_pending.empty() || now - last_sweep < PENDING_MAX_AGE / 2)
    {
        return;
    }

    last_sweep = now;
    const auto cutoff = now - PENDING_MAX_AGE;

    for (auto it = g_pending.begin(); it != g_pending.end();)
    {
        if (it->second.arrival <= cutoff)
        {
            queue_event(std::move(it->second.event));
            it = g_pending.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

static void complete_pending(uint64_t op_id, long long ret)
{
    const auto range = g_pending.equal_range(op_id);

    for (auto it = range.first; it != range.second; ++it)
    {
        /* A failed operation changed nothing, so its event is dropped. */
        if (ret == 0)
        {
            queue_event(std::move(it->second.event));
        }
    }

    g_pending.erase(range.first, range.second);
}

/* Callback for normal whodata events */
/* Pushes the wanted set to the engine. Caller holds dirs_mutex. */
static void apply_monitored_dirs()
{
    if (!g_dirs_handle || !g_monitored_dirs_set || !rt_engine_api.set_dir_filter)
    {
        return;
    }

    std::vector<const char*> paths;
    paths.reserve(g_monitored_dirs.size() + 1);

    for (const auto& dir : g_monitored_dirs)
    {
        paths.push_back(dir.c_str());
    }
    paths.push_back(nullptr);

    if (rt_engine_api.set_dir_filter(g_dirs_handle, paths.data()) != 0)
    {
        auto logFn = fimebpf::instance().m_loggingFunction;

        if (logFn)
        {
            logFn(LOG_WARNING, FIM_WARN_EBPF_DIRS_MAP_FULL);
        }
    }
}

/* The BPF program resolves every path in the mount namespace of the task that
 * performed the operation, so a process in another namespace -- a container,
 * or anything under `unshare -m` -- can emit a path string textually
 * identical to a monitored host path while naming a completely different
 * file.
 *
 * A different namespace is NOT on its own a reason to drop the event. A new
 * mount namespace inherits a copy of the mount table, so its paths normally
 * resolve to the very files being monitored: `unshare -m` appending to
 * /etc/passwd changes the real one, and a systemd unit with ProtectSystem=
 * writing /etc is the same story. Dropping on the namespace alone threw those
 * away and handed root a one-command way past whodata. So the namespace only
 * decides whether the question is worth asking; what answers it is the file's
 * identity.
 *
 * `stat()` on the nsfs symlink yields the same inode number the BPF side
 * reads as `mnt_namespace.ns.inum`, truncated to the contract's width on
 * both sides.
 *
 * Filtering is best effort: a zero on either side means the namespace is
 * unknown -- the kernel could not read the task's nsproxy
 * (`get_mnt_ns_inum` in rt_file.bpf.c), or `/proc` is not available here --
 * and such an event is kept, so an unreadable namespace costs a check rather
 * than creating a FIM blind spot. The failure to read our own disables the
 * check for the whole run, and is reported once because the lookup is
 * cached.
 *
 * Resolved on first use rather than at startup so the unit tests, which
 * drive the callbacks directly, exercise the same path production does. */
unsigned int read_mnt_ns(const char* path)
{
    struct stat st = {};

    if (stat(path, &st) != 0)
    {
        if (auto logFn = fimebpf::instance().m_loggingFunction)
        {
            logFn(LOG_WARNING, FIM_WARN_EBPF_NO_MNT_NS);
        }

        return 0U;
    }

    return static_cast<unsigned int>(st.st_ino);
}

static unsigned int agent_mnt_ns()
{
    /* The cache is what makes the warning above a once-per-run line: the
     * lookup itself runs exactly once, however many events arrive. */
    static const unsigned int ns = read_mnt_ns("/proc/self/ns/mnt");
    return ns;
}

/* Pure, so both the drop rule and its three-way fail-open can be exercised
 * without a live /proc. */
bool is_foreign_mount_namespace(unsigned int event_mnt_ns, unsigned int own_mnt_ns)
{
    return own_mnt_ns != 0U && event_mnt_ns != 0U && event_mnt_ns != own_mnt_ns;
}

/* Only ever touched from the single thread inside rt_poll(), like g_pending. */
static bool foreign_mnt_ns_reported = false;

/* The notice below is a once-per-run line, which in a test binary means only
 * the first test to reach it can observe it. Clearing it per test is what
 * keeps the check independent of declaration order. */
void reset_foreign_mnt_ns_report()
{
    foreign_mnt_ns_reported = false;
}

/* Whether an operation is expected to leave nothing at the path it names.
 *
 * The kernel reports these at an entry hook, before the operation, but this
 * agent only reads them a ring poll later, by which time the file is
 * normally gone: an unlink that finds its target still present is the
 * exception, not the rule. A rename is worse, because its two halves carry
 * no marker saying which is which (rt_event_contract.h), so the half whose
 * path has just been vacated cannot be told from the half that now holds the
 * file. Both are treated as vacating. */
static bool may_leave_nothing_behind(unsigned short event_type)
{
    return event_type == RT_EV_FILE_UNLINK || event_type == RT_EV_FILE_RENAME;
}

/* Whether the event's path names something other than the file it would be
 * reported as. Only ever asked of an event from another mount namespace, so
 * the lstat() costs nothing on the ordinary path.
 *
 * Nothing of ours at the path means the event is about a file this agent does
 * not have, which is the case the filter exists for -- a container writing
 * its own /etc/passwd over a private mount.
 *
 * Except after a deletion or a rename, where an empty path is the expected
 * result of the very operation being reported, so it identifies nothing and
 * the event is kept. That costs no false alert: FIM resolves the path against
 * its own database, and a path it never held produces nothing. The container
 * case survives, because a container deleting its own file at a path a host
 * file also occupies finds that host file here -- the lstat() succeeds and
 * the inode settles it.
 *
 * An lstat() that fails for any other reason -- no permission to the
 * directory, an unreadable filesystem -- has identified nothing either way,
 * and an unknown is kept, as it is everywhere else in this filter.
 *
 * The device comes from the parent directory, as every other device this file
 * reports does, because the kernel's s_dev and the st_dev userspace sees are
 * not the same number on a btrfs subvolume. */
static bool names_another_file(const struct rt_file_event* e)
{
    struct stat st = {};

    if (lstat(e->filename, &st) != 0)
    {
        const bool nothing_at_path = errno == ENOENT || errno == ENOTDIR;
        return nothing_at_path && !may_leave_nothing_behind(e->event_type);
    }

    return st.st_ino != e->inode || st.st_dev != get_st_dev(e->filename, e->dev);
}

/* Whether this event is about a file host whodata is not watching.
 *
 * Says so once per run: dropping silently would leave an operator unable to
 * tell "nothing changed" from "we discarded it". */
static bool drop_foreign_namespace(const struct rt_file_event* e)
{
    if (!is_foreign_mount_namespace(e->mnt_ns, agent_mnt_ns()) || !names_another_file(e))
    {
        return false;
    }

    if (!foreign_mnt_ns_reported)
    {
        foreign_mnt_ns_reported = true;

        if (auto logFn = fimebpf::instance().m_loggingFunction)
        {
            char message[4200] = {0};
            snprintf(message, sizeof(message), FIM_EBPF_FOREIGN_MNT_NS, e->mnt_ns, e->filename);
            logFn(LOG_INFO, message);
        }
    }

    return true;
}

void handle_event(const struct rt_file_event* e, void* ctx)
{
    (void)ctx;
    auto logFn = fimebpf::instance().m_loggingFunction;
    auto confFn = fimebpf::instance().m_fim_configuration_directory;

    if (!logFn || !confFn)
    {
        return;
    }

    if (e->event_type == RT_EV_OP_DONE)
    {
        complete_pending(e->op_id, e->ret);
        return;
    }

    /* After the completion branch on purpose. A completion is expanded from a
     * much smaller record with everything else zeroed (rt_engine.c), so it
     * carries neither a namespace nor a path and must never be judged on
     * either -- dropping it would strand the pending event it came to
     * release. */
    if (drop_foreign_namespace(e))
    {
        return;
    }

    if (confFn(e->filename))
    {
        auto event =
            std::make_unique<dynamic_file_event>(dynamic_file_event {.filename = std::string(e->filename),
                                                                     .cwd = std::string(e->cwd),
                                                                     .parent_cwd = std::string(e->parent_cwd),
                                                                     .comm = std::string(e->comm),
                                                                     .parent_comm = std::string(e->parent_comm),
                                                                     .pid = e->pid,
                                                                     .ppid = e->ppid,
                                                                     .uid = e->uid,
                                                                     .gid = e->gid,
                                                                     .euid = e->euid,
                                                                     .login_uid = e->login_uid,
                                                                     .inode = e->inode,
                                                                     .dev = e->dev});

        /* op_id is 0 on an event that is reported as it happens, and on every
         * event at all when completions were not asked for. */
        if (e->op_id != 0 && g_pending.size() < PENDING_MAX)
        {
            g_pending.emplace(e->op_id, pending_event {std::move(event), std::chrono::steady_clock::now()});
            return;
        }

        if (e->op_id != 0 && !pending_full_reported)
        {
            pending_full_reported = true;
            if (auto log = fimebpf::instance().m_loggingFunction)
            {
                log(LOG_WARNING, FIM_WARN_EBPF_PENDING_FULL);
            }
        }

        queue_event(std::move(event));
    }
}

/* Every non-probe event is copied while the engine's record is still valid. */
void healthcheck_event(const struct rt_file_event* e, void* ctx)
{
    auto* expected = static_cast<healthcheck_context*>(ctx);

    if (e->event_type == RT_EV_OP_DONE)
    {
        /* The probe's own operation finished. Requiring this, rather than the
         * entry event alone, is what makes the healthcheck prove the return
         * probes are attached and not just the entry hooks. */
        if (expected && expected->op_id != 0 && e->op_id == expected->op_id)
        {
            expected->op_id = 0;
            event_received = (e->ret == 0);
            return;
        }

        handle_event(e, nullptr);
        return;
    }

    /* The probe path is matched on the string alone, so another namespace's
     * file of the same name could otherwise satisfy an action the agent never
     * performed, or claim the op_id the real probe's completion is waited
     * on. */
    if (drop_foreign_namespace(e))
    {
        return;
    }

    if (expected && strcmp(e->filename, expected->path) == 0)
    {
        if (e->event_type == expected->event_type)
        {
            if (e->op_id != 0)
            {
                /* Held until its completion arrives, above. */
                expected->op_id = e->op_id;
            }
            else
            {
                event_received = true;
            }
        }

        return;
    }

    handle_event(e, nullptr);
}

using healthcheck_operation_t = bool (*)(const char*, char*, size_t);

static void
log_healthcheck_message(modules_log_level_t level, const char* format, const char* action, const char* detail = nullptr)
{
    auto logFn = fimebpf::instance().m_loggingFunction;

    if (!logFn)
    {
        return;
    }

    char log_message[4200] = {0};
    snprintf(log_message, sizeof(log_message), format, action, detail ? detail : "");
    logFn(level, log_message);
}

static bool wait_for_healthcheck_event(rt_handle_t handle, healthcheck_context& expected, char* detail, size_t detail_size)
{
    auto logFn = fimebpf::instance().m_loggingFunction;

    if (!logFn)
    {
        return false;
    }

    event_received = false;
    time_t start_time = w_time(nullptr);

    while (!event_received)
    {
        int ret = rt_engine_api.poll(handle, healthcheck_event, &expected, WAIT_MS);

        if (ret < 0)
        {
            logFn(LOG_ERROR, FIM_ERROR_EBPF_RINGBUFF_CONSUME);
            snprintf(detail, detail_size, "%s", FIM_EBPF_HEALTHCHECK_EVENT_CONSUME_DETAIL);
            return false;
        }

        if (w_time(nullptr) - start_time >= HC_ACTION_TIMEOUT_S)
        {
            snprintf(detail, detail_size, "%s", FIM_EBPF_HEALTHCHECK_EVENT_TIMEOUT_DETAIL);
            return false;
        }
    }

    return true;
}

static bool create_healthcheck_file(const char* file_path, char* detail, size_t detail_size)
{
    char error_message[4200] = {0};
    auto logFn = fimebpf::instance().m_loggingFunction;

    if (!logFn)
    {
        return false;
    }

    std::ofstream file(file_path);

    if (!file.is_open())
    {
        snprintf(error_message, sizeof(error_message), FIM_ERROR_EBPF_HEALTHCHECK_FILE, file_path);
        logFn(LOG_ERROR, error_message);
        snprintf(detail, detail_size, "%s", FIM_EBPF_HEALTHCHECK_CREATE_DETAIL);
        return false;
    }

    file << "Testing eBPF healthcheck\n";
    file.close();

    return true;
}

static bool modify_healthcheck_file_content(const char* file_path, char* detail, size_t detail_size)
{
    std::ofstream file(file_path, std::ios::app);

    if (!file.is_open())
    {
        snprintf(detail, detail_size, "%s", FIM_EBPF_HEALTHCHECK_CONTENT_DETAIL);
        return false;
    }

    file << "Updating eBPF healthcheck\n";
    file.close();

    return true;
}

static bool modify_healthcheck_file_metadata(const char* file_path, char* detail, size_t detail_size)
{
    struct stat file_stat = {};

    int fd = open(file_path, O_RDONLY);

    if (fd < 0)
    {
        snprintf(detail, detail_size, FIM_EBPF_HEALTHCHECK_STAT_DETAIL, file_path, strerror(errno));
        return false;
    }

    if (fstat(fd, &file_stat) != 0)
    {
        int saved_errno = errno;
        close(fd);
        snprintf(detail, detail_size, FIM_EBPF_HEALTHCHECK_STAT_DETAIL, file_path, strerror(saved_errno));
        return false;
    }

    mode_t current_mode = file_stat.st_mode & 0777;
    mode_t new_mode = (current_mode ^ S_IXUSR) & 0777;

    if (fchmod(fd, new_mode) != 0)
    {
        int saved_errno = errno;
        close(fd);
        snprintf(detail, detail_size, FIM_EBPF_HEALTHCHECK_CHMOD_DETAIL, file_path, strerror(saved_errno));
        return false;
    }

    close(fd);
    return true;
}

static bool delete_healthcheck_file(const char* file_path, char* detail, size_t detail_size)
{
    char error_message[4200] = {0};
    auto logFn = fimebpf::instance().m_loggingFunction;

    if (!logFn)
    {
        return false;
    }

    if (std::remove(file_path) != 0)
    {
        snprintf(error_message, sizeof(error_message), FIM_ERROR_EBPF_HEALTHCHECK_FILE_DEL, file_path);
        logFn(LOG_ERROR, error_message);
        snprintf(detail, detail_size, "%s", FIM_EBPF_HEALTHCHECK_DELETE_DETAIL);
        return false;
    }

    return true;
}

static bool run_healthcheck_action(
    rt_handle_t handle, const char* action, const char* file_path, healthcheck_operation_t operation, unsigned int event_type)
{
    char detail[4200] = {0};

    // Drain already queued probe events before triggering the next action. Create
    // and content modification both use OPEN, so type matching alone cannot
    // distinguish an old create record from the new write-intent open.
    healthcheck_context pending {file_path, 0, 0};

    if (rt_engine_api.poll(handle, healthcheck_event, &pending, 0) < 0)
    {
        log_healthcheck_message(LOG_ERROR, FIM_ERROR_EBPF_HEALTHCHECK_ACTION_FAILED,
                                action, FIM_EBPF_HEALTHCHECK_EVENT_CONSUME_DETAIL);
        std::remove(file_path);
        return false;
    }

    healthcheck_context expected {file_path, event_type, 0};
    event_received = false;

    if (!operation(file_path, detail, sizeof(detail)) ||
            !wait_for_healthcheck_event(handle, expected, detail, sizeof(detail)))
    {
        log_healthcheck_message(LOG_ERROR, FIM_ERROR_EBPF_HEALTHCHECK_ACTION_FAILED, action, detail);
        std::remove(file_path);
        return false;
    }

    log_healthcheck_message(LOG_INFO, FIM_EBPF_HEALTHCHECK_ACTION_SUCCESS, action);
    return true;
}

/* Worker thread to pop events from kernelEventQueue */
void ebpf_pop_events(fim::BoundedQueue<std::unique_ptr<dynamic_file_event>>& local_kernelEventQueue)
{
    auto logFn = fimebpf::instance().m_loggingFunction;

    if (!logFn)
    {
        return;
    }

    while (!worker_stop.load() && !fimebpf::instance().m_fim_shutdown_process_on())
    {
        std::unique_ptr<dynamic_file_event> event;

        if (!local_kernelEventQueue.pop(event, WAIT_MS))
        {
            if (fimebpf::instance().m_fim_shutdown_process_on())
            {
                return;
            }
        }

        if (event)
        {
            whodata_evt* w_evt = (whodata_evt*)calloc(1, sizeof(whodata_evt));

            if (!w_evt)
            {
                continue;
            }

            w_evt->path = strdup(event->filename.c_str());
            w_evt->process_name = strdup(event->comm.c_str());
            w_evt->user_id = num_to_str(event->uid);
            w_evt->user_name = get_user_cached(event->uid);
            w_evt->group_id = num_to_str(event->gid);
            w_evt->group_name = get_group_cached(event->gid);
            w_evt->effective_uid = num_to_str(event->euid);
            w_evt->effective_name = get_user_cached(event->euid);

            if (event->login_uid != (uint32_t) -1)
            {
                w_evt->audit_uid = num_to_str(event->login_uid);
                w_evt->audit_name = get_user_cached(event->login_uid);
                int audit_gid_val = get_login_gid(event->login_uid);

                if (audit_gid_val >= 0)
                {
                    w_evt->audit_gid = num_to_str((unsigned int)audit_gid_val);
                    w_evt->audit_group_name = get_group_cached(static_cast<uint32_t>(audit_gid_val));
                }
            }

            w_evt->inode = num_to_str(event->inode);
            w_evt->dev = num_to_str(get_st_dev(event->filename, event->dev));
            w_evt->process_id = event->pid;
            w_evt->ppid = event->ppid;
            w_evt->cwd = strdup(event->cwd.c_str());
            w_evt->parent_cwd = strdup(event->parent_cwd.c_str());
            w_evt->parent_name = strdup(event->parent_comm.c_str());

            fimebpf::instance().m_fim_whodata_event(w_evt);
            fimebpf::instance().m_free_whodata_event(w_evt);
        }
    }
}

#ifdef __cplusplus
extern "C"
{
#endif

void fimebpf_initialize(bool (*fim_conf)(const char*),
                        char* (*getUser)(int),
                        char* (*getGroup)(int),
                        void (*fimWhodataEvent)(whodata_evt*),
                        void (*freeWhodataEvent)(whodata_evt*),
                        void (*loggingFn)(modules_log_level_t, const char*),
                        char* (*abspathFn)(const char*, char*, size_t),
                        bool (*fimShutdownProcessOn)(),
                        unsigned int syscheckQueueSize)
{
    fimebpf::instance().initialize(fim_conf,
                                   getUser,
                                   getGroup,
                                   fimWhodataEvent,
                                   freeWhodataEvent,
                                   loggingFn,
                                   abspathFn,
                                   fimShutdownProcessOn,
                                   syscheckQueueSize);
}

void fimebpf_set_monitored_dirs(char** paths)
{
    std::set<std::string> dirs;

    for (size_t i = 0; paths && paths[i]; i++)
    {
        if (paths[i][0] != '\0')
        {
            dirs.insert(paths[i]);
        }
    }

    std::lock_guard<std::mutex> lock(dirs_mutex);
    g_monitored_dirs = std::move(dirs);
    g_monitored_dirs_set = true;
    apply_monitored_dirs();
}

int ebpf_whodata_healthcheck()
{
    std::lock_guard<std::mutex> owner(engine_mutex);
    auto logFn = fimebpf::instance().m_loggingFunction;
    auto abspathFn = fimebpf::instance().m_abspath;

    if (!logFn || !abspathFn || g_engine_handle)
    {
        return 1;
    }

    if (rt_abi_major() != RT_ABI_MAJOR)
    {
        logFn(LOG_ERROR, "eBPF engine ABI major mismatch; refusing host whodata.");
        return 1;
    }

    kernelEventQueue.setMaxSize(fimebpf::instance().m_queue_size);
    char object_path[PATH_MAX] = {0};
    char library_path[PATH_MAX] = {0};
    char probe_path[PATH_MAX] = {0};
    abspathFn(BPF_OBJ_INSTALL_PATH, object_path, sizeof(object_path));
    abspathFn("lib/libbpf.so", library_path, sizeof(library_path));
    abspathFn(EBPF_HC_FILE, probe_path, sizeof(probe_path));
    rt_filter filter {};
    filter.type_mask = RT_FILE_ALL_BITS;
    filter.bpf_obj_path = object_path;
    filter.libbpf_path = library_path;
    filter.log = engine_log;
    filter.cgroup_mode = RT_CGROUP_MODE_ALL;
    filter.skip_mask = 0;
    /* FIM reports what happened, not what was attempted, so an attribute
     * change, unlink or rename is held until the kernel says it succeeded. */
    filter.report_completions = 1;
    /* Attaching with the probe as the only monitored prefix keeps every other
     * path on the host out of the ring between rt_open() and the first
     * fim_ebpf_update_dirs(); a filter set only afterwards would leave that
     * window wide open. */
    const char* probe_dirs[] = {probe_path, nullptr};
    filter.dir_filter = probe_dirs;
    g_engine_handle = rt_engine_api.open(&filter);

    if (!g_engine_handle)
    {
        logFn(LOG_ERROR, FIM_ERROR_EBPF_OBJ_LOAD);
        return 1;
    }

    std::remove(probe_path);
    const bool success =
        run_healthcheck_action(g_engine_handle, "create file", probe_path, create_healthcheck_file, RT_EV_FILE_OPEN) &&
        run_healthcheck_action(g_engine_handle, "modify content", probe_path, modify_healthcheck_file_content, RT_EV_FILE_OPEN) &&
        run_healthcheck_action(g_engine_handle, "modify metadata", probe_path, modify_healthcheck_file_metadata, RT_EV_FILE_ATTR) &&
        run_healthcheck_action(g_engine_handle, "delete file", probe_path, delete_healthcheck_file, RT_EV_FILE_UNLINK);
    std::remove(probe_path);

    if (!success)
    {
        rt_engine_api.close(g_engine_handle);
        g_engine_handle = nullptr;
        return 1;
    }

    {
        /* Replaces the probe prefix with whatever FIM has configured so far.
         * Nothing is polling yet, so an interval with neither set loses
         * nothing. */
        std::lock_guard<std::mutex> lock(dirs_mutex);
        g_dirs_handle = g_engine_handle;
        apply_monitored_dirs();
    }

    // No poll is in flight. Publish ownership to ebpf_whodata without reopening.
    engine_ready = true;
    logFn(LOG_INFO, FIM_EBPF_HEALTHCHECK_SUCCESS);
    return 0;
}

int ebpf_whodata()
{
    std::lock_guard<std::mutex> owner(engine_mutex);
    auto logFn = fimebpf::instance().m_loggingFunction;

    if (!logFn || !g_engine_handle || !engine_ready)
    {
        return 1;
    }

    engine_ready = false;
    worker_stop.store(false);
    std::thread consumer([]()
    {
        ebpf_pop_events(kernelEventQueue);
    });
    std::thread polling([logFn]()
    {
        while (!fimebpf::instance().m_fim_shutdown_process_on())
        {
            const int ret = rt_engine_api.poll(g_engine_handle, handle_event, nullptr, WAIT_MS);

            if (ret < 0)
            {
                logFn(LOG_ERROR, FIM_ERROR_EBPF_RINGBUFF_CONSUME);
                break;
            }

            /* The ring went idle, so nothing still being held is going to be
             * completed by a record already in flight. Release it rather than
             * lose the event: an operation refused before it reached the VFS
             * layer never produces a completion at all. */
            if (ret == 0)
            {
                flush_pending();
            }
            else
            {
                expire_pending();
            }
        }
    });
    // As in ContainerEventDrain::stop(): stop and join users before freeing the handle.
    polling.join();
    /* The polling thread is the only one that touches g_pending, and it has
     * stopped, so what it was still holding is released here rather than
     * leaking with the handle. */
    flush_pending();
    worker_stop.store(true);
    consumer.join();
    {
        /* Stop the directory setter before the handle goes away: it runs on the
         * scan and symlink-check threads, which do not stop here. */
        std::lock_guard<std::mutex> lock(dirs_mutex);
        g_dirs_handle = nullptr;
    }
    rt_engine_api.close(g_engine_handle);
    g_engine_handle = nullptr;
    return 0;
}

#ifdef __cplusplus
}
#endif
