/*
 * Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* Usage: ebpf_syscalls_test <root with lib/rt_file.bpf.o, lib/libbpf.so and tmp/> <dir>...
 *
 * Drives real syscalls as an unprivileged child and checks the whodata event
 * host FIM finally produces -- not the provider's record, so the fields FIM
 * derives (the audit group, the device of the observed filesystem) are checked
 * too. Everything runs through the same engine host whodata uses in
 * production, so a mistake anywhere between the BPF program and
 * fim_whodata_event() shows up here. */

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <map>
#include <mutex>
#include <optional>
#include <pwd.h>
#include <sched.h>
#include <string>
#include <string_view>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "ebpf_whodata.h"

namespace fs = std::filesystem;

using Event = std::map<std::string, std::string, std::less<>>;

constexpr uid_t RUID = 1234;
constexpr uid_t EUID = 1235;
constexpr gid_t GID = 4321;
constexpr auto EVENT_TIMEOUT = std::chrono::seconds(5);
/* Only ever waited out in full, so it is as short as the slowest path from
 * syscall to sink allows rather than as long as EVENT_TIMEOUT. */
constexpr auto NO_EVENT_TIMEOUT = std::chrono::seconds(2);
constexpr std::string_view RED = "\033[31m";
constexpr std::string_view GREEN = "\033[32m";
constexpr std::string_view RESET = "\033[0m";

static fs::path g_root;
static std::vector<fs::path> g_dirs;
static std::vector<Event> g_events;
static std::mutex g_mutex;
static std::condition_variable g_cv;

struct Syscall
{
    std::string_view name;
    bool needs_file;
    int (*run)(const char* path, int fd);
};

static const Syscall SYSCALLS[] = {
    // clang-format off
    {"open(O_CREAT)", false, [](const char* p, int) { return close(open(p, O_CREAT | O_WRONLY | O_EXCL, 0644)); }},
    {"open(O_TRUNC)", true, [](const char* p, int) { return close(open(p, O_WRONLY | O_TRUNC)); }},
    {"chmod", true, [](const char* p, int) { return chmod(p, 0600); }},
    {"fchmod", true, [](const char*, int fd) { return fchmod(fd, 0600); }},
    {"chown", true, [](const char* p, int) { return chown(p, EUID, GID); }},
    {"fchown", true, [](const char*, int fd) { return fchown(fd, EUID, GID); }},
    {"utimensat", true, [](const char* p, int) { return utimensat(AT_FDCWD, p, nullptr, 0); }},
    {"futimens", true, [](const char*, int fd) { return futimens(fd, nullptr); }},
    {"truncate", true, [](const char* p, int) { return truncate(p, 1); }},
    {"ftruncate", true, [](const char*, int fd) { return ftruncate(fd, 1); }},
    {"rename", false, [](const char* p, int) {
        const std::string old = std::string(p) + ".old";
        return close(open(old.c_str(), O_CREAT | O_WRONLY, 0644)) | rename(old.c_str(), p);
    }},
    {"unlink", true, [](const char* p, int) { return unlink(p); }},
    // clang-format on
};

static std::string str(const char* s)
{
    return s ? s : "";
}

static std::string read_line(const fs::path& path)
{
    std::string line;
    std::getline(std::ifstream(path), line);
    return line;
}

static bool in_test_dirs(const char* path)
{
    return std::any_of(g_dirs.begin(),
                       g_dirs.end(),
                       [path](const fs::path& dir) { return std::string_view(path).rfind(dir.native(), 0) == 0; });
}

static void on_event(whodata_evt* w)
{
    const std::lock_guard lock(g_mutex);
    Event& e = g_events.emplace_back();
    e["path"] = str(w->path);
    e["process_name"] = str(w->process_name);
    e["process_id"] = std::to_string(w->process_id);
    e["ppid"] = std::to_string(w->ppid);
    e["parent_name"] = str(w->parent_name);
    e["user_id"] = str(w->user_id);
    e["group_id"] = str(w->group_id);
    e["effective_uid"] = str(w->effective_uid);
    e["audit_uid"] = str(w->audit_uid);
    e["audit_gid"] = str(w->audit_gid);
    e["cwd"] = str(w->cwd);
    e["parent_cwd"] = str(w->parent_cwd);
    e["inode"] = str(w->inode);
    e["dev"] = str(w->dev);
    g_cv.notify_all();
}

static void free_event(whodata_evt* w)
{
    for (char* field : {w->user_id,
                        w->user_name,
                        w->process_name,
                        w->path,
                        w->group_id,
                        w->group_name,
                        w->audit_uid,
                        w->audit_name,
                        w->audit_gid,
                        w->audit_group_name,
                        w->effective_uid,
                        w->effective_name,
                        w->inode,
                        w->dev,
                        w->parent_name,
                        w->parent_cwd,
                        w->cwd})
    {
        free(field);
    }
    free(w);
}

static void log_msg(modules_log_level_t level, const char* msg)
{
    /* LOG_INFO included on purpose: the engine names the hook variant it ended
     * up with there (LSM with bpf_d_path, LSM with the manual walk, or
     * kprobes). The guest's LSM list says what was offered, not what loaded. */
    if (level == LOG_ERROR || level == LOG_WARNING)
    {
        printf("%s%s%s\n", RED.data(), msg, RESET.data());
    }
    else if (level == LOG_INFO)
    {
        printf("%s\n", msg);
    }
}

static char* root_path(const char* path, char* buffer, size_t size)
{
    snprintf(buffer, size, "%s", (g_root / path).c_str());
    return buffer;
}

static void make_file(const fs::path& path)
{
    std::ofstream(path) << "data\n";
    if (chown(path.c_str(), EUID, GID))
    {
        perror(path.c_str());
    }
}

/* Runs `body` in a child with distinct IDs, comm and cwd, and returns its pid
 * when the body reported what the caller expected. */
static std::optional<pid_t> run_in_child(const fs::path& dir, const std::function<bool()>& body)
{
    const pid_t pid = fork();
    if (pid == 0)
    {
        prctl(PR_SET_NAME, "wz_syscall");
        const bool ok = !setgroups(0, nullptr) && !setresgid(GID, GID, GID) && !setresuid(RUID, EUID, EUID) &&
                        !chdir(dir.c_str()) && body();
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? std::optional(pid) : std::nullopt;
}

static std::optional<pid_t> run_child(const Syscall& sc, const fs::path& dir, const fs::path& file, int fd)
{
    return run_in_child(dir, [&]() { return sc.run(file.c_str(), fd) == 0; });
}

/* Caller holds g_mutex. */
static std::optional<Event> find_event(pid_t pid, std::string_view path)
{
    const auto it = std::find_if(g_events.begin(),
                                 g_events.end(),
                                 [&](const Event& e)
                                 { return e.at("process_id") == std::to_string(pid) && e.at("path") == path; });
    return it == g_events.end() ? std::nullopt : std::optional(*it);
}

static std::optional<Event> wait_event(pid_t pid, std::string_view path)
{
    std::unique_lock lock(g_mutex);
    std::optional<Event> found;
    g_cv.wait_for(lock,
                  EVENT_TIMEOUT,
                  [&]()
                  {
                      found = find_event(pid, path);
                      return found.has_value();
                  });
    return found;
}

static bool no_event(pid_t pid, std::string_view path)
{
    std::unique_lock lock(g_mutex);
    return !g_cv.wait_for(lock, NO_EVENT_TIMEOUT, [&]() { return find_event(pid, path).has_value(); });
}

int main(int argc, char** argv)
{
    if (argc < 3)
    {
        fprintf(stderr, "Usage: %s <root> <dir>...\n", argv[0]);
        return 2;
    }
    g_root = argv[1];
    for (int i = 2; i < argc; i++)
    {
        fs::permissions(argv[i], fs::perms::all);
        g_dirs.emplace_back(fs::canonical(argv[i]));
    }

    fimebpf_initialize(
        in_test_dirs,
        [](int) -> char* { return nullptr; },
        [](int) -> char* { return nullptr; },
        on_event,
        free_event,
        log_msg,
        root_path,
        []() { return false; },
        4096);

    if (ebpf_whodata_healthcheck())
    {
        printf("%seBPF healthcheck failed%s\n", RED.data(), RESET.data());
        return 1;
    }
    std::vector<std::string> dirs(g_dirs.begin(), g_dirs.end());
    std::vector<char*> monitored;
    for (auto& dir : dirs)
    {
        monitored.emplace_back(dir.data());
    }
    monitored.emplace_back(nullptr);
    fimebpf_set_monitored_dirs(monitored.data());
    std::thread(ebpf_whodata).detach();

    std::string login_uid = read_line("/proc/self/loginuid");
    std::string login_gid;
    if (login_uid == "4294967295")
    {
        login_uid.clear();
    }
    else if (const passwd* pw = getpwuid(std::stoul(login_uid)))
    {
        login_gid = std::to_string(pw->pw_gid);
    }

    int checks = 0;
    int failures = 0;
    for (const auto& dir : g_dirs)
    {
        for (const auto& sc : SYSCALLS)
        {
            const fs::path file = dir / sc.name;
            fs::remove(file);
            if (sc.needs_file)
            {
                make_file(file);
            }
            const int fd = sc.needs_file ? open(file.c_str(), O_RDWR) : -1;
            struct stat before = {};
            stat(file.c_str(), &before);

            const auto pid = run_child(sc, dir, file, fd);
            close(fd);
            const auto event = pid ? wait_event(*pid, file.native()) : std::nullopt;

            std::vector<std::string> errors;
            if (!pid)
            {
                errors.emplace_back("syscall failed");
            }
            else if (!event)
            {
                errors.emplace_back("no event");
            }
            else
            {
                struct stat after = {};
                const struct stat& st = stat(file.c_str(), &after) == 0 ? after : before;
                const Event expected = {{"process_name", "wz_syscall"},
                                        {"process_id", std::to_string(*pid)},
                                        {"ppid", std::to_string(getpid())},
                                        {"parent_name", read_line("/proc/self/comm")},
                                        {"user_id", std::to_string(RUID)},
                                        {"group_id", std::to_string(GID)},
                                        {"effective_uid", std::to_string(EUID)},
                                        {"audit_uid", login_uid},
                                        {"audit_gid", login_gid},
                                        {"cwd", dir},
                                        {"parent_cwd", fs::current_path()},
                                        {"inode", std::to_string(st.st_ino)},
                                        {"dev", std::to_string(st.st_dev)}};
                for (const auto& [field, value] : expected)
                {
                    if (event->at(field) != value)
                    {
                        errors.emplace_back(field + ": expected '" + value + "' got '" + event->at(field) + "'");
                    }
                }
            }

            /* Both halves of a rename are produced by separate programs and
             * share one operation, so the destination arriving proves nothing
             * about the source. */
            if (pid && sc.name == "rename" && !wait_event(*pid, file.native() + ".old"))
            {
                errors.emplace_back("no event for the source half of the rename");
            }

            checks++;
            failures += !errors.empty();
            for (const auto& error : errors)
            {
                printf("%s%s: %s%s\n", RED.data(), file.c_str(), error.c_str(), RESET.data());
            }
            fs::remove(file);
        }
    }

    /* Three things no single syscall can show, on the first filesystem only:
     * all are independent of what the file sits on, and each costs a timeout
     * that is waited out in full. */
    for (const auto& dir : g_dirs.empty() ? std::vector<fs::path> {} : std::vector<fs::path> {g_dirs.front()})
    {
        std::vector<std::string> errors;

        /* An operation the kernel refuses must not be reported. The event is
         * built at an entry hook, before the outcome is known, and is held
         * until the completion record says the operation succeeded. */
        const fs::path refused = dir / "refused-chmod";
        make_file(refused);
        if (chown(refused.c_str(), 0, 0) || chmod(refused.c_str(), 0644))
        {
            perror(refused.c_str());
        }
        const auto refused_pid =
            run_in_child(dir, [&]() { return chmod(refused.c_str(), 0600) == -1 && errno == EPERM; });
        if (!refused_pid)
        {
            errors.emplace_back("the chmod that had to be refused was not");
        }
        else if (!no_event(*refused_pid, refused.native()))
        {
            errors.emplace_back("a refused chmod was reported as a whodata event");
        }
        fs::remove(refused);

        /* And a path under no monitored directory must not be, which is what
         * the in-kernel directory filter is for. */
        char outside[64];
        snprintf(outside, sizeof(outside), "/tmp/wz-unmonitored-%d", getpid());
        unlink(outside);
        const auto outside_pid = run_in_child(
            dir, [&]() { return close(open(outside, O_CREAT | O_WRONLY | O_EXCL, 0644)) == 0; });
        if (!outside_pid)
        {
            errors.emplace_back("could not create a file outside the monitored directories");
        }
        else if (!no_event(*outside_pid, outside))
        {
            errors.emplace_back("a file outside every monitored directory was reported");
        }
        unlink(outside);

        /* And a path resolved in another mount namespace must not match a
         * monitored host directory. The BPF program builds the string from
         * the dentry tree of the task that acted, so a private namespace with
         * its own filesystem over `dir` produces a path textually identical
         * to a monitored one while naming a completely different file
         * (#42610). The decoy is only ever visible inside that namespace, so
         * the mount needs no cleanup: it dies with the child.
         *
         * Not run through run_in_child(): unshare() and mount() need the
         * privileges that body() runs after dropping. */
        const fs::path decoy = dir / "foreign-ns-decoy";
        /* Three outcomes, not two: a runner that cannot build the namespace is
         * skipped, while a write that fails inside one it did build is a real
         * failure. Collapsing them would report a broken test as an
         * unsupported runner and quietly drop the check. */
        enum : int
        {
            DECOY_OK = 0,
            DECOY_WRITE_FAILED = 1,
            DECOY_NO_NAMESPACE = 2
        };
        const pid_t decoy_pid = fork();
        if (decoy_pid == 0)
        {
            if (unshare(CLONE_NEWNS) != 0 || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
                mount("tmpfs", dir.c_str(), "tmpfs", 0, nullptr) != 0)
            {
                _exit(DECOY_NO_NAMESPACE);
            }
            _exit(close(open(decoy.c_str(), O_CREAT | O_WRONLY | O_EXCL, 0644)) == 0 ? DECOY_OK
                                                                                    : DECOY_WRITE_FAILED);
        }
        int decoy_status = 0;
        pid_t decoy_waited = -1;
        while (decoy_pid > 0 && (decoy_waited = waitpid(decoy_pid, &decoy_status, 0)) == -1 && errno == EINTR)
        {
        }

        /* A fork that never happened leaves decoy_waited and decoy_pid both -1,
         * so the pid must be checked in its own right: comparing them alone
         * would let an absent child stand in for a filtered event. */
        const bool decoy_reaped = decoy_pid > 0 && decoy_waited == decoy_pid && WIFEXITED(decoy_status);
        const int decoy_result = decoy_reaped ? WEXITSTATUS(decoy_status) : DECOY_WRITE_FAILED;
        const bool decoy_ran = decoy_result == DECOY_OK;

        if (decoy_reaped && decoy_result == DECOY_NO_NAMESPACE)
        {
            printf("skipped: this runner could not create a private mount namespace\n");
        }
        else if (!decoy_ran)
        {
            errors.emplace_back("the decoy write in another mount namespace could not be performed");
        }
        else if (!no_event(decoy_pid, decoy.native()))
        {
            errors.emplace_back("a write in another mount namespace was reported as a host event");
        }

        /* The check above passes if nothing is reported, which a directory
         * filter that had stopped emitting this path entirely would also
         * satisfy. So prove the other half: the same write, at the same path,
         * from this namespace, must still be reported. Without this an
         * unrelated change could hollow the namespace check out and leave it
         * green. */
        if (decoy_ran)
        {
            fs::remove(decoy);
            const auto host_pid =
                run_in_child(dir, [&]() { return close(open(decoy.c_str(), O_CREAT | O_WRONLY | O_EXCL, 0644)) == 0; });

            if (!host_pid)
            {
                errors.emplace_back("could not write the decoy path from this mount namespace");
            }
            else if (!wait_event(*host_pid, decoy.native()))
            {
                errors.emplace_back("the decoy path is not reported even from this mount namespace, so the "
                                    "namespace check above proves nothing");
            }

            fs::remove(decoy);
            checks++;
        }

        /* The counterpart, and the case the first version of this filter got
         * wrong. A new mount namespace inherits a COPY of the mount table, so
         * without a mount of its own the very same path is the very same file:
         * `unshare -m` writing /etc/passwd changes the real one. Those events
         * must still be reported, or whodata is bypassed by one command. */
        const fs::path inherited = dir / "inherited-ns-file";
        fs::remove(inherited);
        const pid_t inherited_pid = fork();
        if (inherited_pid == 0)
        {
            if (unshare(CLONE_NEWNS) != 0 || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0)
            {
                _exit(DECOY_NO_NAMESPACE);
            }
            /* No mount over `dir`: the namespace keeps the host's view of it. */
            _exit(close(open(inherited.c_str(), O_CREAT | O_WRONLY | O_EXCL, 0644)) == 0 ? DECOY_OK
                                                                                        : DECOY_WRITE_FAILED);
        }
        int inherited_status = 0;
        pid_t inherited_waited = -1;
        while (inherited_pid > 0 &&
                (inherited_waited = waitpid(inherited_pid, &inherited_status, 0)) == -1 && errno == EINTR)
        {
        }

        const bool inherited_reaped =
            inherited_pid > 0 && inherited_waited == inherited_pid && WIFEXITED(inherited_status);
        const int inherited_result = inherited_reaped ? WEXITSTATUS(inherited_status) : DECOY_WRITE_FAILED;

        if (inherited_reaped && inherited_result == DECOY_NO_NAMESPACE)
        {
            printf("skipped: this runner could not create a private mount namespace\n");
        }
        else if (inherited_result != DECOY_OK)
        {
            errors.emplace_back("the write from an inherited mount namespace could not be performed");
        }
        else
        {
            /* It is the host's own file: it is still here after the child exited. */
            if (!fs::exists(inherited))
            {
                errors.emplace_back("the inherited-namespace write did not land on the host filesystem");
            }
            else if (!wait_event(inherited_pid, inherited.native()))
            {
                errors.emplace_back("a real change to a monitored host file was dropped because the writer "
                                    "was in another mount namespace");
            }
        }
        fs::remove(inherited);

        /* The same namespace, deleting a real host file. Reported at the
         * kernel's entry hook but read a ring poll later, by which time the
         * file is gone: judging the event by what is at its path then
         * silenced every cross-namespace deletion, so `unshare -m rm` walked
         * past whodata entirely. */
        const fs::path victim = dir / "inherited-ns-victim";
        fs::remove(victim);
        close(open(victim.c_str(), O_CREAT | O_WRONLY | O_EXCL, 0644));
        const pid_t victim_pid = fork();
        if (victim_pid == 0)
        {
            if (unshare(CLONE_NEWNS) != 0 || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0)
            {
                _exit(DECOY_NO_NAMESPACE);
            }
            _exit(unlink(victim.c_str()) == 0 ? DECOY_OK : DECOY_WRITE_FAILED);
        }
        int victim_status = 0;
        pid_t victim_waited = -1;
        while (victim_pid > 0 && (victim_waited = waitpid(victim_pid, &victim_status, 0)) == -1 && errno == EINTR)
        {
        }

        const bool victim_reaped =
            victim_pid > 0 && victim_waited == victim_pid && WIFEXITED(victim_status);
        const int victim_result = victim_reaped ? WEXITSTATUS(victim_status) : DECOY_WRITE_FAILED;

        if (victim_reaped && victim_result == DECOY_NO_NAMESPACE)
        {
            printf("skipped: this runner could not create a private mount namespace\n");
        }
        else if (victim_result != DECOY_OK)
        {
            errors.emplace_back("the deletion from an inherited mount namespace could not be performed");
        }
        else if (fs::exists(victim))
        {
            errors.emplace_back("the inherited-namespace deletion did not remove the host file");
        }
        else if (!wait_event(victim_pid, victim.native()))
        {
            errors.emplace_back("a real deletion of a monitored host file was dropped because the writer "
                                "was in another mount namespace");
        }
        fs::remove(victim);

        /* A namespace this runner could not build is skipped and counts
         * nothing. One it did build counts its check either way: a write that
         * failed inside it is a failed check, not an absent one, and leaving
         * it out would report one more failure than there were checks. */
        checks += 2 + static_cast<int>(decoy_result != DECOY_NO_NAMESPACE) +
                  static_cast<int>(inherited_result != DECOY_NO_NAMESPACE) +
                  static_cast<int>(victim_result != DECOY_NO_NAMESPACE);
        failures += static_cast<int>(errors.size());
        for (const auto& error : errors)
        {
            printf("%s%s%s\n", RED.data(), error.c_str(), RESET.data());
        }
    }

    utsname kernel {};
    uname(&kernel);
    const bool bpf_lsm = ("," + read_line("/sys/kernel/security/lsm") + ",").find(",bpf,") != std::string::npos;
    printf("%s%s%s: %d/%d passed%s\n",
           (failures ? RED : GREEN).data(),
           kernel.release,
           bpf_lsm ? " (BPF LSM)" : "",
           checks - failures,
           checks,
           RESET.data());
    fflush(stdout);
    _exit(failures ? 1 : 0);
}
