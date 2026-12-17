/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * eBPF Module (#37396) contract tests — the part of the engine that can be
 * checked without a kernel.
 *
 * Deliberately plain C with its own two-line harness rather than gtest: the
 * whole point of these assertions is that they run everywhere the tree builds,
 * and the vendored googletest cannot even configure in some of those
 * environments (CMake 4.x has dropped compatibility with its declared
 * cmake_minimum_required). A dependency-free binary also means the ABI pin
 * below is checked on any host that can run `make check` in this directory.
 *
 * What this file CANNOT cover, and what still needs the fake-libbpf suite:
 * every path through rt_open() past the filter check, the per-event ABI
 * rejection in the ring-buffer callback, and link teardown accounting — all of
 * which need libbpf's entry points faked out. The dispatch table is already
 * function-pointer based, so that seam is cheap; it is simply not built yet.
 */

#include "rt_engine.h"

#include "cgroup_host_mode.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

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

/* ---------------------------------------------------------------------------
 * The ABI pin.
 *
 * struct rt_file_event crosses the kernel/userspace boundary by raw memory
 * reinterpretation: the BPF program writes it into the ring buffer and the
 * engine casts the record straight back. Nothing checks the layout at compile
 * time, because the two sides are separate build artefacts. So a field
 * inserted in the middle, or a resized member, silently mis-parses 12 KB of
 * every event with no error anywhere.
 *
 * These are the assertions that stop that. If one fails, the contract changed
 * and RT_ABI_MAJOR must be bumped (rt_event_contract.h's ADR-003 rule) — do
 * not "fix" the expected numbers.
 * ------------------------------------------------------------------------- */
static void test_event_abi_layout(void)
{
    CHECK(sizeof(struct rt_file_event) == 12440, "sizeof(struct rt_file_event) is %zu, expected 12440",
          sizeof(struct rt_file_event));

    /* Head: the fields the engine itself reads before trusting the record. */
    CHECK(offsetof(struct rt_file_event, abi_major) == 0, "abi_major moved to %zu",
          offsetof(struct rt_file_event, abi_major));
    CHECK(offsetof(struct rt_file_event, event_type) == 2, "event_type moved to %zu",
          offsetof(struct rt_file_event, event_type));
    CHECK(offsetof(struct rt_file_event, flags) == 4, "flags moved to %zu", offsetof(struct rt_file_event, flags));
    CHECK(offsetof(struct rt_file_event, timestamp_ns) == 8, "timestamp_ns moved to %zu",
          offsetof(struct rt_file_event, timestamp_ns));

    /* Correlation keys — #37533 joins containers on these. */
    CHECK(offsetof(struct rt_file_event, cgroup_id) == 48, "cgroup_id moved to %zu",
          offsetof(struct rt_file_event, cgroup_id));
    CHECK(offsetof(struct rt_file_event, mnt_ns) == 56, "mnt_ns moved to %zu",
          offsetof(struct rt_file_event, mnt_ns));
    CHECK(offsetof(struct rt_file_event, dropped) == 60, "dropped moved to %zu",
          offsetof(struct rt_file_event, dropped));

    /* Paths, and the MINOR-1 tail. */
    CHECK(offsetof(struct rt_file_event, filename) == 96, "filename moved to %zu",
          offsetof(struct rt_file_event, filename));
    CHECK(offsetof(struct rt_file_event, cwd) == 4192, "cwd moved to %zu", offsetof(struct rt_file_event, cwd));

    /* Additive MINOR bumps must leave the previous tail in place. */
    CHECK(offsetof(struct rt_file_event, parent_comm) == 12384, "parent_comm moved to %zu",
          offsetof(struct rt_file_event, parent_comm));
    CHECK(offsetof(struct rt_file_event, euid) == 12416, "euid moved to %zu",
          offsetof(struct rt_file_event, euid));
    CHECK(offsetof(struct rt_file_event, login_uid) == 12420, "login_uid moved to %zu",
          offsetof(struct rt_file_event, login_uid));
    /* MAJOR-2 tail: the completion correlation. */
    CHECK(offsetof(struct rt_file_event, op_id) == 12424, "op_id moved to %zu",
          offsetof(struct rt_file_event, op_id));
    CHECK(offsetof(struct rt_file_event, ret) == 12432, "ret moved to %zu", offsetof(struct rt_file_event, ret));
    CHECK(offsetof(struct rt_file_event, ret) + sizeof(long long) == sizeof(struct rt_file_event),
          "ret is no longer the last member");

    /* The completion record is its own, much smaller struct, and shares its
     * first two fields with the file record so the engine can tell them apart
     * before trusting the rest. */
    CHECK(offsetof(struct rt_op_done, abi_major) == offsetof(struct rt_file_event_packed, abi_major),
          "rt_op_done.abi_major is not where a file record's is");
    CHECK(offsetof(struct rt_op_done, event_type) == offsetof(struct rt_file_event_packed, event_type),
          "rt_op_done.event_type is not where a file record's is");
    CHECK(sizeof(struct rt_op_done) < RT_PACKED_MIN_SIZE,
          "a completion record is not smaller than the shortest file record, so size cannot help tell them apart");
}

static void test_socket_event_abi_layout(void)
{
    CHECK(sizeof(struct rt_socket_event) == 72, "sizeof(struct rt_socket_event) is %zu, expected 72",
          sizeof(struct rt_socket_event));
    CHECK(RT_EV_SOCKET_LISTEN == 5, "RT_EV_SOCKET_LISTEN is %d, expected 5", RT_EV_SOCKET_LISTEN);
    CHECK(RT_SOCKET_LISTEN_BIT == (1u << 5), "RT_SOCKET_LISTEN_BIT is 0x%x", RT_SOCKET_LISTEN_BIT);
    CHECK((RT_SOCKET_LISTEN_BIT & RT_FILE_ALL_BITS) == 0, "RT_SOCKET_LISTEN_BIT overlaps a file bit");

    /* The engine reads abi_major and event_type before it knows which record
     * it holds, so the header must sit where it does in rt_file_event. */
    CHECK(offsetof(struct rt_socket_event, abi_major) == offsetof(struct rt_file_event, abi_major),
          "abi_major differs between the records");
    CHECK(offsetof(struct rt_socket_event, event_type) == offsetof(struct rt_file_event, event_type),
          "event_type differs between the records");
    CHECK(offsetof(struct rt_socket_event, flags) == offsetof(struct rt_file_event, flags),
          "flags differs between the records");
    CHECK(offsetof(struct rt_socket_event, timestamp_ns) == offsetof(struct rt_file_event, timestamp_ns),
          "timestamp_ns differs between the records");

    CHECK(offsetof(struct rt_socket_event, cgroup_id) == 16, "cgroup_id moved to %zu",
          offsetof(struct rt_socket_event, cgroup_id));
    CHECK(offsetof(struct rt_socket_event, pid) == 24, "pid moved to %zu", offsetof(struct rt_socket_event, pid));
    CHECK(offsetof(struct rt_socket_event, dropped) == 28, "dropped moved to %zu",
          offsetof(struct rt_socket_event, dropped));
    CHECK(offsetof(struct rt_socket_event, family) == 32, "family moved to %zu",
          offsetof(struct rt_socket_event, family));
    CHECK(offsetof(struct rt_socket_event, port) == 34, "port moved to %zu", offsetof(struct rt_socket_event, port));
    CHECK(offsetof(struct rt_socket_event, protocol) == 36, "protocol moved to %zu",
          offsetof(struct rt_socket_event, protocol));
    CHECK(offsetof(struct rt_socket_event, opened) == 37, "opened moved to %zu",
          offsetof(struct rt_socket_event, opened));
    CHECK(offsetof(struct rt_socket_event, comm) == 40, "comm moved to %zu", offsetof(struct rt_socket_event, comm));
}

/* The wire record. struct rt_file_event above is what the consumer sees; this
 * is what actually crosses the ring buffer, and the engine decodes one into
 * the other. Its head has to stay in step with the scalars of the fixed
 * struct, because the decoder copies them across by name. */
static void test_packed_wire_layout(void)
{
    CHECK(offsetof(struct rt_file_event_packed, paths) == RT_PACKED_HEAD_SIZE,
          "RT_PACKED_HEAD_SIZE is %zu, paths starts at %zu", (size_t)RT_PACKED_HEAD_SIZE,
          offsetof(struct rt_file_event_packed, paths));

    CHECK(offsetof(struct rt_file_event_packed, abi_major) == 0, "packed abi_major moved to %zu",
          offsetof(struct rt_file_event_packed, abi_major));
    CHECK(offsetof(struct rt_file_event_packed, event_type) == 2, "packed event_type moved to %zu",
          offsetof(struct rt_file_event_packed, event_type));

    /* Every scalar the consumer-facing struct has must be carried on the wire
     * at the same width, or the decoder would truncate it. */
#define RT_CHECK_SCALAR(type, name)                                                                                  \
    CHECK(sizeof(((struct rt_file_event_packed*)0)->name) == sizeof(((struct rt_file_event*)0)->name),               \
          "packed %s is %zu bytes, fixed %s is %zu", #name, sizeof(((struct rt_file_event_packed*)0)->name), #name,  \
          sizeof(((struct rt_file_event*)0)->name));
    RT_FILE_EVENT_SCALARS(RT_CHECK_SCALAR)
#undef RT_CHECK_SCALAR

    /* The head plus three empty strings is the shortest legal record, and a
     * full one can never exceed the struct. */
    CHECK(RT_PACKED_MIN_SIZE == RT_PACKED_HEAD_SIZE + 3, "RT_PACKED_MIN_SIZE is %zu", (size_t)RT_PACKED_MIN_SIZE);
    CHECK(RT_PACKED_MIN_SIZE < sizeof(struct rt_file_event),
          "a packed record is not smaller than the fixed struct, so packing buys nothing");
}

/* The filter_cfg slot numbers and the two flag values the loader writes and
 * the BPF program reads. They used to be spelled out in both places; now they
 * come from rt_event_contract.h, and these assertions are what keeps that
 * header honest. A changed number is a silently mis-filtered engine: the
 * loader would write the mode into, say, the names slot, so pin the values
 * rather than re-deriving them from the header they are checking. */
static void test_filter_cfg_contract(void)
{
    CHECK(RT_FILTER_CFG_KEY_MODE == 0, "mode slot is %d", RT_FILTER_CFG_KEY_MODE);
    CHECK(RT_FILTER_CFG_KEY_SKIP == 1, "skip slot is %d", RT_FILTER_CFG_KEY_SKIP);
    CHECK(RT_FILTER_CFG_KEY_V1_SUBSYS == 2, "v1 subsystem slot is %d", RT_FILTER_CFG_KEY_V1_SUBSYS);
    CHECK(RT_FILTER_CFG_KEY_NAMES == 3, "names slot is %d", RT_FILTER_CFG_KEY_NAMES);
    CHECK(RT_FILTER_CFG_KEY_COMPLETE == 4, "completions slot is %d", RT_FILTER_CFG_KEY_COMPLETE);
    CHECK(RT_FILTER_CFG_KEY_DIRS == 5, "directories slot is %d", RT_FILTER_CFG_KEY_DIRS);

    /* The BPF program sizes filter_cfg with this, so a slot added without
     * raising it would be written by the loader and never read. */
    CHECK(RT_FILTER_CFG_SLOTS == 6, "filter_cfg holds %d slots", RT_FILTER_CFG_SLOTS);

    CHECK(RT_CGROUP_MODE_ALL == 0, "RT_CGROUP_MODE_ALL is %d", RT_CGROUP_MODE_ALL);
    CHECK(RT_CGROUP_MODE_ALLOWLIST == 1, "RT_CGROUP_MODE_ALLOWLIST is %d", RT_CGROUP_MODE_ALLOWLIST);
    CHECK(RT_SKIP_PROC_CONTEXT == 1u, "RT_SKIP_PROC_CONTEXT is %u", RT_SKIP_PROC_CONTEXT);
    CHECK(RT_V1_SUBSYS_MAX == 64, "RT_V1_SUBSYS_MAX is %d", RT_V1_SUBSYS_MAX);
    CHECK(RT_DIR_FILTER_MAX == (1 << 14), "RT_DIR_FILTER_MAX is %d", RT_DIR_FILTER_MAX);
}

static void test_process_event_abi_layout(void)
{
    CHECK(sizeof(struct rt_process_event) == 80, "sizeof(struct rt_process_event) is %zu, expected 80",
          sizeof(struct rt_process_event));
    CHECK(RT_EV_PROCESS == 7, "RT_EV_PROCESS is %d, expected 7", RT_EV_PROCESS);
    CHECK(RT_PROCESS_BIT == (1u << 7), "RT_PROCESS_BIT is 0x%x", RT_PROCESS_BIT);
    CHECK((RT_PROCESS_BIT & (RT_FILE_ALL_BITS | RT_SOCKET_LISTEN_BIT)) == 0, "RT_PROCESS_BIT overlaps another bit");
    CHECK(RT_PROCESS_FORK == 1 && RT_PROCESS_EXEC == 2 && RT_PROCESS_EXIT == 3, "process kinds renumbered");

    /* The header the engine reads before it knows which record it holds. */
    CHECK(offsetof(struct rt_process_event, abi_major) == offsetof(struct rt_file_event, abi_major),
          "abi_major differs between the records");
    CHECK(offsetof(struct rt_process_event, event_type) == offsetof(struct rt_file_event, event_type),
          "event_type differs between the records");
    CHECK(offsetof(struct rt_process_event, flags) == offsetof(struct rt_file_event, flags),
          "flags differs between the records");
    CHECK(offsetof(struct rt_process_event, timestamp_ns) == offsetof(struct rt_file_event, timestamp_ns),
          "timestamp_ns differs between the records");

    CHECK(offsetof(struct rt_process_event, cgroup_id) == 16, "cgroup_id moved to %zu",
          offsetof(struct rt_process_event, cgroup_id));
    CHECK(offsetof(struct rt_process_event, pid) == 24, "pid moved to %zu", offsetof(struct rt_process_event, pid));
    CHECK(offsetof(struct rt_process_event, dropped) == 28, "dropped moved to %zu",
          offsetof(struct rt_process_event, dropped));
    CHECK(offsetof(struct rt_process_event, age_ns) == 32, "age_ns moved to %zu",
          offsetof(struct rt_process_event, age_ns));
    CHECK(offsetof(struct rt_process_event, kind) == 40, "kind moved to %zu", offsetof(struct rt_process_event, kind));
    CHECK(offsetof(struct rt_process_event, comm) == 48, "comm moved to %zu",
          offsetof(struct rt_process_event, comm));
}

static void test_abi_accessors(void)
{
    CHECK(rt_abi_major() == RT_ABI_MAJOR, "rt_abi_major() = %d, header says %d", rt_abi_major(), RT_ABI_MAJOR);
    CHECK(rt_abi_minor() == 1, "rt_abi_minor() = %d, expected 1", rt_abi_minor());
    CHECK(rt_abi_minor() == RT_ABI_MINOR, "rt_abi_minor() = %d, header says %d", rt_abi_minor(), RT_ABI_MINOR);
}

/* ---------------------------------------------------------------------------
 * The log seam.
 * ------------------------------------------------------------------------- */
struct log_capture
{
    int calls;
    int last_level;
    char last_msg[512];
};

static void capture_log(int level, const char* msg, void* user)
{
    struct log_capture* c = (struct log_capture*)user;
    ++c->calls;
    c->last_level = level;
    snprintf(c->last_msg, sizeof(c->last_msg), "%s", msg ? msg : "(null)");
}

static void test_rt_open_rejects_useless_filters(void)
{
    struct log_capture cap;
    struct rt_filter filter;

    /* A filter asking for nothing. */
    memset(&cap, 0, sizeof(cap));
    memset(&filter, 0, sizeof(filter));
    filter.log = capture_log;
    filter.log_user = &cap;
    CHECK(rt_open(&filter) == NULL, "rt_open accepted type_mask == 0");
    CHECK(cap.calls > 0, "rt_open refused an empty mask without saying so through the log seam");
    CHECK(cap.last_level == RT_LOG_ERROR, "expected RT_LOG_ERROR, got %d", cap.last_level);
    CHECK(cap.last_msg[0] != '\0', "log message was empty");
    CHECK(strchr(cap.last_msg, '\n') == NULL, "log message must be a single line with no trailing newline");

    /* A filter asking only for bits this engine does not serve. Must be
     * refused rather than loading a BPF object that can satisfy none of it. */
    memset(&cap, 0, sizeof(cap));
    memset(&filter, 0, sizeof(filter));
    filter.type_mask = 1u << 20;
    filter.log = capture_log;
    filter.log_user = &cap;
    CHECK(rt_open(&filter) == NULL, "rt_open accepted a mask with no RT_FILE_* bits");
    CHECK(cap.calls > 0, "no diagnostic for a mask with no RT_FILE_* bits");

    /* A name filter only applies to file events. */
    static const char* const names[] = {"passwd", NULL};
    memset(&cap, 0, sizeof(cap));
    memset(&filter, 0, sizeof(filter));
    filter.type_mask = RT_SOCKET_LISTEN_BIT;
    filter.name_filter = names;
    filter.log = capture_log;
    filter.log_user = &cap;
    CHECK(rt_open(&filter) == NULL, "rt_open accepted a name filter without a file event type");
    CHECK(cap.last_level == RT_LOG_ERROR && strstr(cap.last_msg, "name filter") != NULL,
          "no diagnostic for a name filter without a file event type: %s", cap.last_msg);
}

/* Counts the log lines that name the name filter, so a refusal can be told
 * apart from rt_open() failing later for want of libbpf or root. */
static void count_name_filter_errors(int level, const char* msg, void* user)
{
    if (level == RT_LOG_ERROR && msg && strstr(msg, "name filter"))
    {
        ++*(int*)user;
    }
}

static int name_filter_errors(const char* const* names, const char* const* parents)
{
    struct rt_filter filter;
    int errors = 0;

    memset(&filter, 0, sizeof(filter));
    filter.type_mask = 1u << RT_EV_FILE_OPEN;
    filter.bpf_obj_path = "/nonexistent/rt_file.bpf.o";
    filter.libbpf_path = "/nonexistent/libbpf.so";
    filter.log = count_name_filter_errors;
    filter.log_user = &errors;
    filter.name_filter = names;
    filter.parent_dir_filter = parents;
    CHECK(rt_open(&filter) == NULL, "rt_open returned a handle with no libbpf and no object");
    return errors;
}

static void test_rt_open_validates_name_filter(void)
{
    char longest[RT_NAME_FILTER_LEN];
    char too_long[RT_NAME_FILTER_LEN + 1];
    static const char* many[RT_NAME_FILTER_MAX + 2];
    static char many_names[RT_NAME_FILTER_MAX + 1][8];

    memset(longest, 'a', sizeof(longest) - 1);
    longest[sizeof(longest) - 1] = '\0';
    memset(too_long, 'a', sizeof(too_long) - 1);
    too_long[sizeof(too_long) - 1] = '\0';
    for (int i = 0; i <= RT_NAME_FILTER_MAX; i++)
    {
        snprintf(many_names[i], sizeof(many_names[i]), "n%d", i);
        many[i] = many_names[i];
    }

    const char* const empty[] = {NULL};
    const char* const blank[] = {"status", "", NULL};
    const char* const slash[] = {"dpkg/status", NULL};
    const char* const long_ok[] = {longest, NULL};
    const char* const long_bad[] = {too_long, NULL};
    const char* const status[] = {"status", NULL};

    CHECK(name_filter_errors(empty, NULL) == 1, "an empty name list was not refused");
    CHECK(name_filter_errors(NULL, empty) == 1, "an empty parent list was not refused");
    CHECK(name_filter_errors(blank, NULL) == 1, "an empty name was not refused");
    CHECK(name_filter_errors(slash, NULL) == 1, "a name with '/' was not refused");
    CHECK(name_filter_errors(long_bad, NULL) == 1, "a %d-byte name was not refused", RT_NAME_FILTER_LEN);
    CHECK(name_filter_errors(long_ok, NULL) == 0, "a %d-byte name was refused", RT_NAME_FILTER_LEN - 1);

    /* The limit spans both lists. */
    many[RT_NAME_FILTER_MAX - 1] = NULL;
    CHECK(name_filter_errors(many, status) == 0, "%d names across both lists were refused", RT_NAME_FILTER_MAX);
    many[RT_NAME_FILTER_MAX - 1] = many_names[RT_NAME_FILTER_MAX - 1];
    many[RT_NAME_FILTER_MAX] = NULL;
    CHECK(name_filter_errors(many, status) == 1, "%d names across both lists were accepted", RT_NAME_FILTER_MAX + 1);

    CHECK(name_filter_errors(NULL, NULL) == 0, "no name filter logged a name filter error");
}

static void test_null_handle_contracts(void)
{
    /* rt_open(NULL) must not dereference the filter to find the log sink. */
    CHECK(rt_open(NULL) == NULL, "rt_open(NULL) returned a handle");

    /* Documented as safe; a consumer's teardown path runs these after a
     * failed open. */
    rt_close(NULL);
    CHECK(rt_poll(NULL, NULL, NULL, 0) == -1, "rt_poll(NULL) must return -1");
    CHECK(rt_poll_events(NULL, NULL, NULL, 0) == -1, "rt_poll_events(NULL) must return -1");

    /* Answerable without a handle, because it is a host property. */
    const int v1 = rt_host_cgroup_v1(NULL);
    CHECK(v1 == 0 || v1 == 1, "rt_host_cgroup_v1(NULL) returned %d, expected 0 or 1", v1);
    printf("  (this host reports cgroup %s)\n", v1 ? "v1" : "v2");
}

/* ---------------------------------------------------------------------------
 * The cgroup hierarchy probe.
 *
 * Every host this tree builds and tests on is unified, so two of the probe's
 * three branches would otherwise ship having never once executed — which is
 * exactly how a v1 host ends up being the first thing to run them. The probe
 * takes a root parameter for this reason and no other, and these build the
 * three layouts as directories.
 * ------------------------------------------------------------------------- */

static int touch_(const char* path)
{
    FILE* f = fopen(path, "w");
    if (f == NULL)
    {
        return 0;
    }
    fclose(f);
    return 1;
}

static int join_(char* out, size_t len, const char* a, const char* b)
{
    const int n = snprintf(out, len, "%s%s", a, b);
    return n > 0 && (size_t)n < len;
}

/* Builds <tmp>/<name>/ with the requested markers and returns it in `out`.
 * `root_marker` is the unified case, `unified_marker` the hybrid one; a
 * fixture with neither is the legacy case. */
static int make_fixture_(char* out, size_t len, const char* tmp, const char* name, int root_marker, int unified_marker)
{
    char path[512];

    if (!join_(out, len, tmp, "/") || !join_(path, sizeof(path), out, name))
    {
        return 0;
    }
    if (!join_(out, len, path, "") || mkdir(out, 0700) != 0)
    {
        return 0;
    }

    if (root_marker)
    {
        if (!join_(path, sizeof(path), out, "/cgroup.controllers") || !touch_(path))
        {
            return 0;
        }
    }
    if (unified_marker)
    {
        if (!join_(path, sizeof(path), out, "/unified") || mkdir(path, 0700) != 0)
        {
            return 0;
        }
        if (!join_(path, sizeof(path), out, "/unified/cgroup.controllers") || !touch_(path))
        {
            return 0;
        }
    }

    /* Every layout has controller directories; only the markers differ. A
     * fixture without them would let a probe that keyed on "is there anything
     * here at all" pass for the wrong reason. */
    if (!join_(path, sizeof(path), out, "/memory") || mkdir(path, 0700) != 0)
    {
        return 0;
    }
    return 1;
}

static void rmtree_(const char* root)
{
    char path[512];

    if (join_(path, sizeof(path), root, "/unified/cgroup.controllers"))
    {
        remove(path);
    }
    if (join_(path, sizeof(path), root, "/unified"))
    {
        remove(path);
    }
    if (join_(path, sizeof(path), root, "/cgroup.controllers"))
    {
        remove(path);
    }
    if (join_(path, sizeof(path), root, "/memory"))
    {
        remove(path);
    }
    remove(root);
}

static void test_cgroup_mode_probe(void)
{
    char tmp[] = "/tmp/rt_cgroup_probe_XXXXXX";
    char fixture[512];

    if (mkdtemp(tmp) == NULL)
    {
        CHECK(0, "mkdtemp failed; cannot exercise the cgroup probe");
        return;
    }

    if (make_fixture_(fixture, sizeof(fixture), tmp, "unified", 1, 0))
    {
        CHECK(wz_cgroup_mode_at(fixture) == WZ_CGROUP_MODE_UNIFIED,
              "a root cgroup.controllers must read as unified, got %s",
              wz_cgroup_mode_name(wz_cgroup_mode_at(fixture)));
        rmtree_(fixture);
    }
    else
    {
        CHECK(0, "could not build the unified fixture");
    }

    if (make_fixture_(fixture, sizeof(fixture), tmp, "hybrid", 0, 1))
    {
        CHECK(wz_cgroup_mode_at(fixture) == WZ_CGROUP_MODE_HYBRID,
              "v2 mounted only at <root>/unified must read as hybrid, got %s",
              wz_cgroup_mode_name(wz_cgroup_mode_at(fixture)));

        /* The reason hybrid is a separate mode rather than a separate
         * behaviour: it is named differently in logs and treated as v2 for
         * correlation, because the helper returns unified-hierarchy ids. */
        CHECK(wz_cgroup_mode_has_usable_cgroup_id(WZ_CGROUP_MODE_HYBRID), "hybrid must count as having a usable key");
        rmtree_(fixture);
    }
    else
    {
        CHECK(0, "could not build the hybrid fixture");
    }

    if (make_fixture_(fixture, sizeof(fixture), tmp, "legacy", 0, 0))
    {
        CHECK(wz_cgroup_mode_at(fixture) == WZ_CGROUP_MODE_LEGACY,
              "controller directories with no v2 marker must read as legacy, got %s",
              wz_cgroup_mode_name(wz_cgroup_mode_at(fixture)));
        CHECK(!wz_cgroup_mode_has_usable_cgroup_id(WZ_CGROUP_MODE_LEGACY), "legacy must not count as having a key");
        rmtree_(fixture);
    }
    else
    {
        CHECK(0, "could not build the legacy fixture");
    }

    /* Both markers present. Real on a host mid-migration, and the order the
     * probe tests them is what decides the answer — pin it, because swapping
     * the two branches is an invisible edit that changes a host's mode. */
    if (make_fixture_(fixture, sizeof(fixture), tmp, "both", 1, 1))
    {
        CHECK(wz_cgroup_mode_at(fixture) == WZ_CGROUP_MODE_UNIFIED,
              "a root marker must win over a /unified one, got %s",
              wz_cgroup_mode_name(wz_cgroup_mode_at(fixture)));
        rmtree_(fixture);
    }
    else
    {
        CHECK(0, "could not build the both-markers fixture");
    }

    /* The default direction, which is the safety property: anything not
     * positively identified as v2 reads legacy, because a legacy host
     * misreported as unified attributes every container to one bogus cgroup
     * and says nothing. */
    CHECK(wz_cgroup_mode_at("/nonexistent/cgroup/root") == WZ_CGROUP_MODE_LEGACY, "an absent root must read as legacy");
    CHECK(wz_cgroup_mode_at(NULL) == WZ_CGROUP_MODE_LEGACY, "a NULL root must read as legacy");
    CHECK(wz_cgroup_mode_at("") == WZ_CGROUP_MODE_LEGACY, "an empty root must read as legacy");

    /* The truncation guard.
     *
     * An earlier version of this check just passed a 2 KB root and asserted
     * "legacy" — which passes whether or not the guard exists, because a
     * truncated path that names nothing fails its stat anyway. The hazard is
     * specifically a truncated path that names something REAL, so that is what
     * this builds: a root long enough that "<root>/cgroup.controllers" is cut
     * short, with a file sitting at exactly the cut-short name. Without the
     * guard the probe stats that file and reports a v1 host as unified. */
    {
        const size_t target = 495; /* 495 + strlen("/cgroup.controllers") > 511 */
        char root[600];
        char decoy[700];
        size_t len;

        /* Two nested components rather than one: each stays well under
         * NAME_MAX, which a single 468-character directory name would not. */
        len = (size_t)snprintf(root, sizeof(root), "%s/", tmp);
        memset(root + len, 'a', 233);
        root[len + 233] = '\0';

        if (mkdir(root, 0700) != 0)
        {
            CHECK(0, "could not build the long-root fixture");
        }
        else
        {
            len = strlen(root);
            root[len] = '/';
            memset(root + len + 1, 'b', target - len - 1);
            root[target] = '\0';

            if (mkdir(root, 0700) != 0)
            {
                CHECK(0, "could not build the long-root fixture's leaf");
            }
            else
            {
                CHECK(strlen(root) == target, "long root is %zu chars, expected %zu", strlen(root), target);

                snprintf(decoy, sizeof(decoy), "%s/cgroup.controllers", root);
                decoy[511] = '\0'; /* exactly what the probe's snprintf would leave */

                if (!touch_(decoy))
                {
                    CHECK(0, "could not create the truncation decoy");
                }
                else
                {
                    CHECK(wz_cgroup_mode_at(root) == WZ_CGROUP_MODE_LEGACY,
                          "the probe stat'd a truncated path: '%s' exists, the real marker does not",
                          decoy);
                    remove(decoy);
                }
                remove(root);
            }

            root[len] = '\0';
            remove(root);
        }
    }

    remove(tmp);
}

/* ---------------------------------------------------------------------------
 * Reading container cgroup ids from a v1 controller.
 *
 * The refusal is the part worth pinning. On a unified or hybrid host
 * css_set.subsys[i] points at the nearest ANCESTOR cgroup where controller i
 * is enabled, which need not be the task's own — so this read would attribute
 * a container's events to its parent slice, with a number that looks entirely
 * reasonable and nothing to flag it. The engine refuses rather than leaving
 * that to the caller.
 * ------------------------------------------------------------------------- */
/* Whether this kernel is `major.minor` or newer.
 *
 * Needed because one assertion below is only true on an older kernel: the row
 * order of /proc/cgroups stopped matching `enum cgroup_subsys_id` in 6.12, so
 * demanding that the two agree would fail on a correct newer host. Returns 0
 * when the release cannot be read, which keeps the stricter assertion — a
 * parse failure should not quietly relax a check. */
static int kernel_is_at_least(int major, int minor)
{
    struct utsname info;
    int got_major = 0;
    int got_minor = 0;

    if (uname(&info) != 0)
    {
        return 0;
    }
    if (sscanf(info.release, "%d.%d", &got_major, &got_minor) != 2)
    {
        return 0;
    }
    return (got_major > major) || (got_major == major && got_minor >= minor);
}

static void test_v1_subsys_configuration(void)
{
    /* NULL handle: the documented contract for every setter. */
    CHECK(rt_set_cgroup_v1_subsys(NULL, "memory", 4) == -1, "rt_set_cgroup_v1_subsys(NULL) must fail");
    CHECK(rt_cgroup_id_is_usable(NULL) == 0, "a NULL handle has no usable cgroup id");

    /* The index this host would configure, resolved the way the engine's
     * callers must resolve it — from /proc/cgroups, never hardcoded, because
     * enum cgroup_subsys_id is ordered by what the kernel was built with.
     * Since 6.12 a controller built without v1 files is left out of
     * /proc/cgroups, so memory is only required to be listed below that. */
    const int memory = wz_cgroup_subsys_index("memory");
    if (memory >= 0)
    {
        printf("  (memory is subsystem %d on this host)\n", memory);
    }
    else
    {
        CHECK(kernel_is_at_least(6, 12), "memory should be listed in /proc/cgroups below 6.12, got %d", memory);
        printf("  (memory is not listed in /proc/cgroups on this host)\n");
    }

    /* A named hierarchy has no controller, so it has no subsystem slot and the
     * BPF program has nothing to read. Userspace can still stat its
     * directories, which is why it remains in the resolver's priority list and
     * not in the engine's. */
    CHECK(wz_cgroup_subsys_index("systemd") == -1,
          "name=systemd is not a subsystem; the engine cannot key on it");
    CHECK(wz_cgroup_subsys_index("no_such_controller") == -1, "an unknown controller must not resolve");

    /* THE SAME QUESTION ASKED OF THE KERNEL ITSELF.
     *
     * /proc/cgroups is only a good guess at the enum order: since 6.12,
     * proc_cgroupstats_show() skips a controller built without v1 files, so
     * every row after the missing one reads one short of its real id. The
     * engine prefers the kernel's BTF for exactly that reason. */
    CHECK(rt_cgroup_subsys_index_from_btf(NULL) == -1, "a NULL controller cannot resolve");
    CHECK(rt_cgroup_subsys_index_from_btf("") == -1, "an empty controller cannot resolve");
    CHECK(rt_cgroup_subsys_index_from_btf("no_such_controller") == -1,
          "an unknown controller has no enumerator to find");

    {
        const int memory_btf = rt_cgroup_subsys_index_from_btf("memory");

        if (memory_btf < 0)
        {
            /* No kernel BTF, or a libbpf too old to read it. Falling back is
             * the designed behaviour, not a failure — so this is reported and
             * not asserted. */
            printf("  (no kernel BTF here; the /proc/cgroups fallback is what would be used)\n");
        }
        else
        {
            if (memory >= 0)
            {
                printf("  (memory is %d by BTF, %d by /proc/cgroups row order)\n", memory_btf, memory);
            }
            else
            {
                printf("  (memory is %d by BTF and not listed in /proc/cgroups)\n", memory_btf);
            }

            /* The name mapping, which is the one piece of this that could be
             * silently wrong: /proc/cgroups prints a controller's LEGACY name
             * and the enum uses its current one, and for `blkio` those differ
             * — the enumerator is `io_cgrp_id`. A lookup that simply appended
             * "_cgrp_id" would find nothing and fall back without a word. */
            CHECK(rt_cgroup_subsys_index_from_btf("blkio") >= 0,
                  "blkio must resolve through its enum spelling, io_cgrp_id");

            /* Whether the two readings MUST agree depends on the kernel. Below
             * 6.12 nothing skips rows, so a disagreement would mean this
             * lookup is wrong. From 6.12 a disagreement is the defect the
             * lookup exists to correct, so it is reported rather than failed. */
            if (!kernel_is_at_least(6, 12))
            {
                CHECK(memory_btf == memory,
                      "below 6.12 the row order IS the enum order; BTF says %d and /proc/cgroups %d",
                      memory_btf,
                      memory);
            }
            else if (memory >= 0 && memory_btf != memory)
            {
                printf("  (6.12+ row skew present on this host: BTF %d vs row %d — the engine would use "
                       "BTF and warn)\n",
                       memory_btf,
                       memory);
            }
        }
    }

    /* THE REFUSAL. Asserted through the pure predicate rather than through the
     * setter, because the setter needs a loaded handle this test has no way to
     * build — and an assertion that cannot reach the decision is not an
     * assertion. An earlier version of this test checked only the NULL-handle
     * path and passed happily with the refusal removed. */
    CHECK(wz_cgroup_v1_subsys_read_allowed(WZ_CGROUP_MODE_UNIFIED, 4) == 0,
          "a unified host must refuse the controller read: subsys[i] can resolve to an ancestor cgroup");
    CHECK(wz_cgroup_v1_subsys_read_allowed(WZ_CGROUP_MODE_HYBRID, 4) == 0,
          "a hybrid host must refuse it too — the helper is correct there");
    CHECK(wz_cgroup_v1_subsys_read_allowed(WZ_CGROUP_MODE_LEGACY, 4) == 1,
          "a legacy host is exactly where the controller read is correct");
    CHECK(wz_cgroup_v1_subsys_read_allowed(WZ_CGROUP_MODE_LEGACY, -1) == 0,
          "a controller with no subsystem slot gives the program nothing to read");

    /* The chooser. Both tests have to pass for a controller to serve. On a
     * unified host neither can: nothing is mounted as a v1 hierarchy, so the
     * selector correctly finds nothing rather than picking a controller that
     * is merely compiled in. A hybrid host does mount v1 controllers, so one
     * may be chosen there, but the shared policy must still refuse to read it. */
    {
        const char* chosen = NULL;
        const int selected = wz_cgroup_v1_select_subsys(&chosen);
        const wz_cgroup_mode_t mode = wz_cgroup_mode();

        if (mode == WZ_CGROUP_MODE_UNIFIED)
        {
            CHECK(selected == -1, "a unified host has no v1 hierarchy to key by, got index %d", selected);
            CHECK(chosen == NULL, "nothing should have been chosen");
            CHECK(wz_cgroup_v1_controller_mounted("memory") == 0,
                  "memory is bound to the unified hierarchy here, not to a v1 one");
        }
        else
        {
            CHECK(selected < 0 || chosen != NULL, "a selected index must come with the controller's name");
            if (mode == WZ_CGROUP_MODE_HYBRID && selected >= 0)
            {
                CHECK(wz_cgroup_v1_subsys_read_allowed(mode, selected) == 0,
                      "a hybrid host must not read the '%s' controller it selected", chosen ? chosen : "?");
            }
        }
        CHECK(wz_cgroup_v1_controller_mounted("no_such_controller") == 0, "an unknown controller is not mounted");
        CHECK(wz_cgroup_v1_controller_mounted(NULL) == 0, "a NULL controller must not crash or match");
    }

    /* One list, read by both the resolver and the engine, so the two cannot
     * choose different controllers and key on unrelated hierarchies. */
    CHECK(wz_cgroup_v1_priority(0) != NULL && strcmp(wz_cgroup_v1_priority(0), "memory") == 0,
          "memory must be tried first");
    CHECK(wz_cgroup_v1_priority(WZ_CGROUP_V1_PRIORITY_COUNT) == NULL, "the priority list must be bounded");
}

/* The anti-drift assertion, and the reason the probe was made shared at all:
 * the engine's public answer and the shared probe must be the same answer on
 * this host. If these two ever disagree, a second copy of the probe has grown
 * back somewhere. */
static void test_engine_agrees_with_the_shared_probe(void)
{
    const wz_cgroup_mode_t mode = wz_cgroup_mode();
    const int expected = wz_cgroup_mode_has_usable_cgroup_id(mode) ? 0 : 1;

    CHECK(rt_host_cgroup_v1(NULL) == expected,
          "rt_host_cgroup_v1(NULL) returned %d but the shared probe reads %s",
          rt_host_cgroup_v1(NULL),
          wz_cgroup_mode_name(mode));
    printf("  (shared probe reports %s)\n", wz_cgroup_mode_name(mode));
}

int main(void)
{
    printf("rt_engine contract tests\n");
    test_event_abi_layout();
    test_socket_event_abi_layout();
    test_packed_wire_layout();
    test_filter_cfg_contract();
    test_process_event_abi_layout();
    test_abi_accessors();
    test_rt_open_rejects_useless_filters();
    test_rt_open_validates_name_filter();
    test_null_handle_contracts();
    test_cgroup_mode_probe();
    test_v1_subsys_configuration();
    test_engine_agrees_with_the_shared_probe();

    if (g_failures != 0)
    {
        printf("\n%d check(s) FAILED\n", g_failures);
        return 1;
    }
    printf("\nall checks passed\n");
    return 0;
}
