/*
 * Wazuh agent HTTPS client bridge
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/*
 * Wires the C++ https_client module (src/client-agent/https_client) into
 * agentd. HTTPS is the agent's transport unconditionally -- there is no
 * internal-option gate: the agent has exactly one manager address/port by
 * this point (client-agent/src/main.c already refuses to start otherwise --
 * see w_https_client_start()'s comment) and no alternative transport is
 * offered.
 *
 * The config surface (<manager>/<ssl>, parsed by Read_Agent/Read_Agent_SSL
 * in src/config/src/client-config.c) and the real TLS wiring are done: the
 * module's own fail-closed validation (ModuleConfig::validateTls) now gets a
 * real verify_mode/CA/cert/key/ciphers instead of a forced HC_VERIFY_NONE.
 * on_reenroll_required is wired to the HTTPS /enroll flow (try_enroll_to_server,
 * start_agent.c; #38465) and hc_set_agent_identity(); on_state_change feeds the .state file
 * (client-agent/include/state.h) and, since WAIT_FILE/os_setwait() had no HTTPS
 * release path either, also clears a stale producer lock on REGISTERED.
 * on_producer_pause arms and releases that same lock while running, so a
 * sustained manager outage stops modules generating events the agent could only
 * drop. on_startup_result applies module limits and cluster-name authority, and
 * on_config_downloaded writes/applies merged.mg and releases the startup_gate.
 *
 * Since #38030 this is the agent's only transport, so every manager-visible
 * message the C side still produces goes into its /stateless accumulator.
 */

#include "https_client_bridge.h"

#include <ctype.h>
#include <pthread.h>
#include <stdbool.h>
#include <unistd.h>

#include "agentd.h" /* pulls defs.h (__wazuh_version), sec.h (keys), client-config.h (agt) */
#include "https_client.h"
#include "enrollment.h" /* w_enrollment_timeout_ms() */
#include "ca_publication.h"
#include "sha256_op.h" /* OS_SHA256_File(): config_checksum seed, matching the module's own hash space */
#include "syscheck_op.h" /* ag_send_syscheck: the FIM leg of the sync answer */
#include "wmodules.h"    /* wmcom_send: the leg for every other module */
#include "task_registry_client.h" /* durable task_id registry client */
#include "vd_offset_client.h" /* durable VD feed offset registry client */
#include "wm_agent_upgrade_agent.h" /* wm_agent_upgrade_process_command */
#include "cJSON.h"
#include "metadata_provider.h" /* metadata_provider_get(): host metadata for the Notify */
#include "os_net.h"
#include "state.h" /* w_agentd_state_update, INCREMENT_TASK_* */

#ifdef WIN32
/* The queue os_execd pops from. Lived in receiver.c; the /control
 * active_response dispatch below is its only producer now. */
w_queue_t *winexec_queue;

/* asp_set_session_sender: registers this bridge's in-process /stateful session sender with
 * agent_sync_protocol, since Windows has no local socket for it to connect to (see
 * SyncSocketTransport's own class doc and bridge_build_config()'s comment on
 * sync_socket_path above). */
#include "agent_sync_protocol_c_interface.h"
#endif

static hc_handle *g_https_client = NULL;

/* Set once w_https_client_stop() starts tearing the client down; the re-
 * enroll thread (detached, so it can't be joined/cancelled) checks this
 * before ever touching the handle, since hc_destroy() may run concurrently
 * with a retry loop that can take minutes against a down manager.
 *
 * Guarded by g_https_client_lock, NOT a C11 _Atomic: mingw's <stdatomic.h>
 * does not declare the generic atomic_load()/atomic_store() macros, so on
 * winagent they compiled as implicit declarations and left undefined
 * references that broke the wazuh-agent.exe link as soon as anything
 * referenced this object. Every access already needed the lock for the handle
 * it guards, so the mutex is the cheaper of the two fixes.
 *
 * Not static: unit tests call bridge_reenroll_thread() directly (bypassing
 * w_https_client_start(), which is what normally resets this) and need to
 * reset it themselves between cases; they run single-threaded, so they assign
 * it without the lock. */
bool g_https_client_stopping = false;

/* Serializes the re-enroll thread's key reload against shutdown's teardown.
 * The thread's hc_set_agent_identity() touches the handle; w_https_client_stop()
 * destroys it. Without this the stopping-flag check is a check-then-act race:
 * the thread could pass the check, then stop() destroys the handle, then the
 * thread calls into freed memory. Holding this across {set the flag} on the
 * stop side and {check the flag + touch the handle} on the thread side makes
 * the two mutually exclusive, so the handle is either still valid or provably
 * not touched. NOT held across hc_destroy() (which joins module threads and
 * could run long / re-enter). */
static pthread_mutex_t g_https_client_lock = PTHREAD_MUTEX_INITIALIZER;

/* A condition the running module reported it can never recover from (on_fatal), and the reason
 * it logged. Its own lock: on_fatal can fire while a caller here holds g_https_client_lock. */
static pthread_mutex_t g_https_client_fatal_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_https_client_fatal_cond = PTHREAD_COND_INITIALIZER;
static char g_https_client_fatal_reason[OS_SIZE_1024];
static bool g_https_client_fatal = false;

/* Guards the GLOBAL `keys` keystore against its own reload.
 *
 * Distinct from g_https_client_lock, which guards the module HANDLE: bridge_reenroll_thread() takes
 * that one only AFTER try_enroll_to_server() has already replaced the keystore, so it does not
 * protect `keys` and cannot be made to without holding it across enrollment.
 *
 * Defensive: today no reader runs concurrently with the writer. The writer is OS_UpdateKeys()
 * (try_enroll_to_server()), whose OS_FreeKeys() frees every keyentry AND the `id`/`raw_key`
 * strings inside it; the one reader that takes this lock, bridge_copy_agent_identity(), runs on
 * the re-enrollment thread after that write returns. The lock is kept so that any future reader
 * outside that thread is serialized against the writer by construction: it copies the strings out
 * under the lock and keeps no pointer into an entry past the unlock. Other readers of `keys`
 * (bridge_build_config(), the legacy crypto path) do not take it.
 *
 * Lock ORDER, where both are held: g_https_client_lock first, then this one. Nothing takes them
 * the other way round. */
static pthread_mutex_t g_agent_keys_lock = PTHREAD_MUTEX_INITIALIZER;

void w_agent_keys_write_lock(void)
{
    w_mutex_lock(&g_agent_keys_lock);
}

void w_agent_keys_write_unlock(void)
{
    w_mutex_unlock(&g_agent_keys_lock);
}

/* Copy the agent's identity out of the keystore into caller-owned buffers, so what the caller goes
 * on to validate and send cannot be freed underneath it.
 *
 * Copies rather than returning the pointers because the pointers are exactly what is unsafe: the
 * entry can be freed the instant this returns, and a borrowed `raw_key` outliving that free is the
 * defect this exists to close.
 *
 * @return true when a complete identity was copied; false when this agent has no entry at all --
 *         not an error, just nothing to sign with. */
static bool bridge_copy_agent_identity(char *id_out, size_t id_size, char *key_out, size_t key_size)
{
    bool copied = false;

    w_mutex_lock(&g_agent_keys_lock);

    if (keys.keyentries && keys.keyentries[0] && keys.keyentries[0]->id && keys.keyentries[0]->raw_key) {
        strncpy(id_out, keys.keyentries[0]->id, id_size - 1);
        id_out[id_size - 1] = '\0';
        strncpy(key_out, keys.keyentries[0]->raw_key, key_size - 1);
        key_out[key_size - 1] = '\0';
        copied = true;
    }

    w_mutex_unlock(&g_agent_keys_lock);

    return copied;
}

/* Reads the stopping flag for callers that are not already holding the lock
 * (the re-enroll retry loop polls it between attempts). Callers that go on to
 * touch the handle must instead read it inside their own critical section --
 * checking here and acting later would reopen the check-then-act race. */
static bool bridge_stopping(void)
{
    w_mutex_lock(&g_https_client_lock);
    const bool stopping = g_https_client_stopping;
    w_mutex_unlock(&g_https_client_lock);
    return stopping;
}

/* Runs off the dispatcher thread (spawned by bridge_on_reenroll_required):
 * the module's callback contract forbids blocking it, and enrollment can
 * take anywhere from seconds to (against a down manager) indefinitely.
 *
 * No bridge-side single-flight guard is needed: AuthGate (the module's 401
 * latch) only fires on_reenroll_required once per incident and won't re-arm
 * until hc_set_agent_identity() is called, so at most one of these threads is ever
 * running at a time -- adding another lock here would just duplicate that
 * guarantee.
 *
 * Not static: unit-tested by calling it directly (synchronously, with a fake
 * handle) instead of through the real w_create_thread/CreateThread, whose
 * test double intentionally never runs the function it's given.
 */
void *bridge_reenroll_thread(void *arg)
{
    hc_handle *handle = (hc_handle *)arg;
    w_enroll_status_t enroll_result = W_ENROLL_ERR_TRANSPORT;
    int delay_sleep = 0;

    while (enroll_result != W_ENROLL_OK) {
        if (bridge_stopping()) {
            mdebug1("https_client: agent shutting down; abandoning re-enrollment.");
            return NULL;
        }

        enroll_result = try_enroll_to_server();

        if (enroll_result != W_ENROLL_OK) {
            /* #39064: this loop used to run for ever on any failure, which is exactly the
             * behaviour the issue exists to remove -- an agent whose credential the manager has
             * definitively refused would re-ask at the top of the ramp until someone noticed.
             * Same policy function as the initial-enrollment loop, so the two answer identically;
             * it also shreds a dead re-enrollment secret, which is what lets the next attempt fall
             * back to the configured credential. */
            if (w_enrollment_apply_policy(enroll_result) == W_ENROLL_ACTION_STOP) {
                /* The agent keeps running: it still holds whatever key it had, and the AuthGate
                 * keeps traffic paused. That is a state an operator can see and fix -- unlike a
                 * silent retry loop, and unlike tearing the daemon down over a manager-side
                 * decision. The gate is deliberately NOT released: nothing has changed that would
                 * make the paused traffic succeed. */
                merror("https_client: re-enrollment cannot succeed; giving up until the agent is "
                       "restarted or an operator intervenes. Traffic stays paused.");
                return NULL;
            }

            /* Same ramp as the initial-enrollment loop (start_agent.c), from the values
             * ClientConf() resolved, so the two cannot drift apart. */
            if (delay_sleep < agt->enrollment.retry_max) {
                delay_sleep += agt->enrollment.retry_delta;
            }
            mdebug1("https_client: re-enrollment attempt failed; retrying in %d seconds.", delay_sleep);
            sleep((unsigned int)delay_sleep);
        }
    }

    /* Under the lock: either we see the stopping flag (w_https_client_stop()
     * set it before it will destroy the handle) and abandon without touching
     * the handle, or we reload the key on a still-valid handle while stop()
     * blocks behind us -- it cannot set the flag, and so cannot reach
     * hc_destroy(), until we release. */
    w_mutex_lock(&g_https_client_lock);

    if (g_https_client_stopping) {
        w_mutex_unlock(&g_https_client_lock);
        mdebug1("https_client: agent shutting down; not reloading the signing key.");
        return NULL;
    }

    /* #38465: /enroll can hand back a different numeric id along with the new
     * key (the manager is expected to preserve it for an already-known
     * identity, but the module must not assume that -- signing with a stale
     * id after the key changed would desync from whatever id the manager
     * now associates with this key). Both move together, never just the key.
     *
     * Copied out under the keystore lock rather than passed by pointer, so this module never holds
     * a pointer into an entry a later keystore reload would free (the lock is defensive; see
     * g_agent_keys_lock).
     * Lock order as documented at g_agent_keys_lock: handle lock first, this one inside it. */
    char reloaded_id[HC_MAX_ID] = {0};
    char reloaded_key[HC_MAX_KEY] = {0};
    const bool identity_copied =
        bridge_copy_agent_identity(reloaded_id, sizeof(reloaded_id), reloaded_key, sizeof(reloaded_key));
    const bool identity_ok = identity_copied && hc_set_agent_identity(handle, reloaded_id, reloaded_key);

    if (identity_ok) {
        minfo("https_client: re-enrollment succeeded; the agent now uses its new key.");
    } else {
        merror("https_client: re-enrolled, but the new identity failed validation; traffic stays paused.");
    }

    w_mutex_unlock(&g_https_client_lock);

    /* Republish the agent metadata. The sync protocol stamps every session's
     * Start.agentid from the shared-memory provider, and each module compares against that
     * same value to notice its own id changed. Without this the provider keeps the
     * pre-enrollment id until the next /startup response or agent-info cycle happens to
     * rewrite it: sessions sent inside that window carry an id the manager answers with 403
     * (identity mismatch), and identity detection stays blind for as long as it lasts.
     *
     * Published after unlocking: w_agentd_populate_metadata() takes a mutex of its own, and
     * nesting it inside g_https_client_lock would introduce a lock order nothing else in this
     * file establishes. Only on a valid identity -- when validation failed the module keeps
     * traffic paused, so there is nothing to stamp yet. */
    if (identity_ok) {
        w_agentd_populate_metadata();
    }

    return NULL;
}

#ifdef WIN32
/* Win32 thread entry adapting the POSIX-signature worker. Casting a cdecl
 * function to stdcall (LPTHREAD_START_ROUTINE) would corrupt the stack on the
 * 32-bit build, so wrap it instead. */
static DWORD WINAPI bridge_reenroll_thread_win(LPVOID arg)
{
    bridge_reenroll_thread(arg);
    return 0;
}
#endif

/* Startup-response parsing: applies module limits and cluster-name authority
 * from the handshake. Deliberately separate, local copies of
 * client-agent/src/start_agent.c's parse_fim_limits()/
 * parse_syscollector_limits()/parse_sca_limits()/parse_limits() logic rather
 * than calling those functions directly: they are file-static in start_agent.c
 * (legacy handshake code, out of this module's scope), and strict-required-field
 * parsing is genuinely what the "limits" sub-object needs (unlike cluster/groups
 * below). Field names/nesting confirmed against the manager's own contract and
 * the https_client module's own demo mock
 * manager (https_client/demo/mock_manager.py): {"limits":{"fim":{...},
 * "syscollector":{...},"sca":{...}},"cluster":{"name":...,"node":...},
 * "agent":{"groups":[...]}}. */

static bool bridge_get_required_int(const cJSON *parent, const char *name, int *value)
{
    cJSON *field = cJSON_GetObjectItem(parent, name);
    if (!field || !cJSON_IsNumber(field)) {
        return false;
    }
    *value = field->valueint;
    return true;
}

static bool bridge_parse_fim_limits(const cJSON *limits_obj, fim_limits_t *fim)
{
    cJSON *module = cJSON_GetObjectItem(limits_obj, "fim");
    if (!module || !cJSON_IsObject(module)) {
        return false;
    }

    return bridge_get_required_int(module, "file", &fim->file) &&
           bridge_get_required_int(module, "registry_key", &fim->registry_key) &&
           bridge_get_required_int(module, "registry_value", &fim->registry_value);
}

static bool bridge_parse_syscollector_limits(const cJSON *limits_obj, syscollector_limits_t *syscollector)
{
    cJSON *module = cJSON_GetObjectItem(limits_obj, "syscollector");
    if (!module || !cJSON_IsObject(module)) {
        return false;
    }

    return bridge_get_required_int(module, "hotfixes", &syscollector->hotfixes) &&
           bridge_get_required_int(module, "packages", &syscollector->packages) &&
           bridge_get_required_int(module, "processes", &syscollector->processes) &&
           bridge_get_required_int(module, "ports", &syscollector->ports) &&
           bridge_get_required_int(module, "network_iface", &syscollector->network_iface) &&
           bridge_get_required_int(module, "network_protocol", &syscollector->network_protocol) &&
           bridge_get_required_int(module, "network_address", &syscollector->network_address) &&
           bridge_get_required_int(module, "hardware", &syscollector->hardware) &&
           bridge_get_required_int(module, "os_info", &syscollector->os_info) &&
           bridge_get_required_int(module, "users", &syscollector->users) &&
           bridge_get_required_int(module, "groups", &syscollector->groups) &&
           bridge_get_required_int(module, "services", &syscollector->services) &&
           bridge_get_required_int(module, "browser_extensions", &syscollector->browser_extensions);
}

static bool bridge_parse_sca_limits(const cJSON *limits_obj, sca_limits_t *sca)
{
    cJSON *module = cJSON_GetObjectItem(limits_obj, "sca");
    if (!module || !cJSON_IsObject(module)) {
        return false;
    }

    return bridge_get_required_int(module, "checks", &sca->checks);
}

static bool bridge_parse_limits(const cJSON *root, module_limits_t *limits)
{
    cJSON *limits_obj = cJSON_GetObjectItem(root, "limits");
    if (!limits_obj || !cJSON_IsObject(limits_obj)) {
        return false;
    }

    if (!bridge_parse_fim_limits(limits_obj, &limits->fim) ||
        !bridge_parse_syscollector_limits(limits_obj, &limits->syscollector) ||
        !bridge_parse_sca_limits(limits_obj, &limits->sca)) {
        return false;
    }

    limits->limits_received = true;
    return true;
}

/* Cluster-name authority: the HTTPS contract nests it under "cluster":{"name"},
 * and explicitly wants an unconditional overwrite, even to empty/unknown, so a
 * manager that stops reporting identity doesn't leave a stale value behind.
 * Mirrors ControlStream::applyClusterIdentity() (the module's own internal,
 * HTTPS-side copy of this same rule) so the C side's global (which
 * agent-info/agcom and the shutdown message already read) agrees with what
 * the module itself believes. */
static void bridge_apply_cluster_identity(const cJSON *root)
{
    const cJSON *cluster = cJSON_GetObjectItem(root, "cluster");
    const char *name = NULL;

    if (cluster && cJSON_IsObject(cluster)) {
        cJSON *name_field = cJSON_GetObjectItem(cluster, "name");

        if (name_field && cJSON_IsString(name_field) && name_field->valuestring) {
            name = name_field->valuestring;
        }
    }

    snprintf(agent_cluster_name, sizeof(agent_cluster_name), "%s", name ? name : "");
    mdebug1("https_client: cluster identity -> name='%s'.", agent_cluster_name);
}

/* agent_groups: HTTPS nests the array under "agent":{"groups":[...]} (see
 * ControlStream's groupsCsv(), which reads the same object for /download's
 * resource_id) rather than start_agent.c's flat "agent_groups" array.
 * Builds the same CSV shape agent_agent_groups already holds for legacy. */
static void bridge_apply_agent_groups(const cJSON *root)
{
    const cJSON *agent = cJSON_GetObjectItem(root, "agent");
    const cJSON *groups_array = agent ? cJSON_GetObjectItem(agent, "groups") : NULL;
    cJSON *group_item = NULL;
    size_t offset = 0;

    agent_agent_groups[0] = '\0';

    if (!groups_array || !cJSON_IsArray(groups_array)) {
        return;
    }

    cJSON_ArrayForEach(group_item, groups_array) {
        if (cJSON_IsString(group_item) && group_item->valuestring && group_item->valuestring[0] != '\0') {
            size_t group_len = strlen(group_item->valuestring);
            /* Space check: group + comma + null terminator. */
            if (offset + group_len + 2 < sizeof(agent_agent_groups)) {
                if (offset > 0) {
                    agent_agent_groups[offset++] = ',';
                }
                strcpy(agent_agent_groups + offset, group_item->valuestring);
                offset += group_len;
            }
        }
    }
    agent_agent_groups[offset] = '\0';

    if (agent_agent_groups[0]) {
        mdebug1("https_client: agent groups -> %s.", agent_agent_groups);
    }
}

/* Every reload or restart this bridge asks for goes through these, so the
 * startup gate knows the daemons are being restarted and holds /control tasks
 * until they are back (startup_gate_tasks_ready()). */
static bool bridge_reload_agent(void)
{
    startup_gate_note_reload_dispatched();

    if (!reloadAgent()) {
        startup_gate_note_reload_not_dispatched();
        return false;
    }

    return true;
}

static bool bridge_restart_agent(void)
{
    startup_gate_note_reload_dispatched();

    if (!restartAgent()) {
        startup_gate_note_reload_not_dispatched();
        return false;
    }

    return true;
}

/* Task work that outlives its callback: the worker threads behind
 * agent_restart/agent_reload and remote_upgrade. The module asks about it on
 * its control thread (bridge_config_apply_blocker(), bridge_task_readiness())
 * before applying a new shared configuration or dispatching more tasks, since
 * the reload that configuration drives would restart the daemons that work is
 * talking to. A mutex rather than C11 atomics, for the same mingw reason as
 * g_https_client_stopping.
 *
 * Not static, like g_https_client_stopping: the unit tests run the worker
 * threads directly (or never, where thread creation is mocked) and reset these
 * between cases; they run single-threaded, so they assign them without the
 * lock. */
static pthread_mutex_t g_bridge_task_work_lock = PTHREAD_MUTEX_INITIALIZER;
int g_bridge_control_tasks_running = 0;
int g_bridge_upgrades_running = 0;
time_t g_bridge_upgrade_handed_off_at = 0;

/* An upgrade module that accepted the WPK starts the installer through a
 * launcher that sleeps a few seconds first, and the installer only then
 * writes its lock file. The upgrade counts as in progress for this long after
 * the hand-off, to cover that gap. */
#define BRIDGE_UPGRADE_HANDOFF_GRACE 30

/* A lock file older than this is taken as left behind by an installer that
 * died without removing it, not as an upgrade still running. */
#define BRIDGE_UPGRADE_LOCK_MAX_AGE 3600

static void bridge_task_work_begin(bool upgrade)
{
    w_mutex_lock(&g_bridge_task_work_lock);

    if (upgrade) {
        g_bridge_upgrades_running++;
    } else {
        g_bridge_control_tasks_running++;
    }

    w_mutex_unlock(&g_bridge_task_work_lock);
}

/* handed_off: the upgrade module accepted the upgrade, so its installer is
 * about to run. The counters never go below zero: the unit tests run the
 * worker threads directly, without the begin call the dispatch makes. */
static void bridge_task_work_end(bool upgrade, bool handed_off)
{
    w_mutex_lock(&g_bridge_task_work_lock);

    if (upgrade) {
        if (g_bridge_upgrades_running > 0) {
            g_bridge_upgrades_running--;
        }

        if (handed_off) {
            g_bridge_upgrade_handed_off_at = w_get_monotonic_time();
        }
    } else if (g_bridge_control_tasks_running > 0) {
        g_bridge_control_tasks_running--;
    }

    w_mutex_unlock(&g_bridge_task_work_lock);
}

/* Whether an upgrade installer (pkg_installer.sh, do_upgrade.ps1) holds its
 * lock file. On Linux/macOS the file holds the installer's PID, and a PID that
 * no longer exists means the installer died without removing it. The
 * installer runs as root, so EPERM from kill() still means it is alive.
 * do_upgrade.ps1 writes no PID; a lock file older than the last boot was left
 * by an installer the reboot ended. The age is taken from the wall clock,
 * since that is what stamped the file: one in the future (the clock was set
 * back since) cannot be aged at all and is not trusted either. */
static bool bridge_upgrade_lock_held(void)
{
    struct stat lock_stat;

    if (w_stat(WM_AGENT_UPGRADE_LOCK_FILE, &lock_stat) != 0) {
        return false;
    }

    const time_t now = time(NULL);
    const time_t age = now - lock_stat.st_mtime;

    if (age < 0 || age >= BRIDGE_UPGRADE_LOCK_MAX_AGE) {
        return false;
    }

#ifndef WIN32
    FILE *lock_file = wfopen(WM_AGENT_UPGRADE_LOCK_FILE, "r");
    long pid = 0;

    if (!lock_file) {
        return false;
    }

    if (fscanf(lock_file, "%ld", &pid) != 1) {
        pid = 0;
    }

    fclose(lock_file);

    if (pid <= 0) {
        return false;
    }

    return kill((pid_t)pid, 0) == 0 || errno == EPERM;
#else
    /* The machine has been up for w_get_monotonic_time() seconds. */
    return lock_stat.st_mtime >= now - w_get_monotonic_time();
#endif
}

/* An upgrade is in progress from its WPK hand-off to the upgrade module until
 * its installer finishes. A restart or a reload in that window could leave the
 * agent half upgraded, so neither a new shared configuration nor an
 * agent_restart/agent_reload/remote_upgrade task is applied meanwhile. */
static bool bridge_upgrade_in_progress(void)
{
    w_mutex_lock(&g_bridge_task_work_lock);
    const bool running = g_bridge_upgrades_running > 0;
    const time_t handed_off_at = g_bridge_upgrade_handed_off_at;
    w_mutex_unlock(&g_bridge_task_work_lock);

    if (running) {
        return true;
    }

    if (handed_off_at != 0 && w_get_monotonic_time() - handed_off_at < BRIDGE_UPGRADE_HANDOFF_GRACE) {
        return true;
    }

    return bridge_upgrade_lock_held();
}

/* hc_task_readiness_fn: called on the module's control thread before each
 * pending /control task is recorded and dispatched. */
static int bridge_task_readiness(const char *task_type, void *user_data)
{
    (void)user_data;

    if (!startup_gate_tasks_ready()) {
        return 0;
    }

    if (task_type && strcmp(task_type, "active_response") == 0) {
#ifndef WIN32
        /* agentd connects to the execd queue on its own loop after start and
         * after every reload, and until its first attempt the descriptor is
         * still the 0 it was initialized to: an active response sent then
         * would go nowhere. Once agentd has tried, the answer is final for
         * this task -- -1 means execd has no queue (active response disabled
         * there, or execd not running) and the dispatch reports it at once
         * rather than holding the task, and any configuration behind it,
         * for https_config_defer_max. */
        return agt->execdq != 0 ? 1 : 0;
#else
        return 1;
#endif
    }

    return bridge_upgrade_in_progress() ? 0 : 1;
}

/* hc_config_apply_blocker_fn: called on the module's control thread before a
 * new shared configuration is downloaded and applied. While the startup gate
 * is closed the daemons are waiting for that very configuration, and no task
 * has been dispatched to them yet: nothing running can be disturbed. That
 * includes an agent started by an upgrade installer that still holds its lock
 * file -- it only waits for the agent to connect before it reports. */
static int bridge_config_apply_blocker(void *user_data)
{
    (void)user_data;

    if (!startup_gate_is_ready()) {
        return HC_CONFIG_APPLY_FREE;
    }

    if (bridge_upgrade_in_progress()) {
        return HC_CONFIG_APPLY_BLOCKED_BY_UPGRADE;
    }

    w_mutex_lock(&g_bridge_task_work_lock);
    const bool running = g_bridge_control_tasks_running > 0;
    w_mutex_unlock(&g_bridge_task_work_lock);

    /* The worker of an agent_reload ends as soon as the reload is sent, while
     * the daemons are still restarting; so does the one a previous
     * configuration started. */
    if (running || startup_gate_reload_in_progress()) {
        return HC_CONFIG_APPLY_BLOCKED_BY_TASKS;
    }

    return HC_CONFIG_APPLY_FREE;
}

/* hc_release_gate_for_tasks_fn: see startup_gate_release_for_tasks(). */
static int bridge_release_gate_for_tasks(const char *config_hash, void *user_data)
{
    (void)user_data;
    return startup_gate_release_for_tasks(config_hash) ? 1 : 0;
}

/* Received-work callbacks: real routing for the four /control
 * task_types (active_response/agent_restart/agent_reload/remote_upgrade),
 * durable dedup via agent-info (task_registry_client.c), and the
 * remote_upgrade download/verify/install seam. */
static void bridge_on_startup_result(bool accepted, const char *metadata_json, void *user_data)
{
    (void)user_data;
    mdebug1("https_client startup %s: %s", accepted ? "accepted" : "rejected",
            metadata_json ? metadata_json : "(no metadata)");

    if (!accepted || !metadata_json) {
        return;
    }

    cJSON *root = cJSON_Parse(metadata_json);
    if (!root) {
        mdebug2("https_client: startup metadata is not valid JSON; module limits and "
                "cluster identity are unchanged.");
        return;
    }

    /* Apply module limits into the existing exposure paths
     * (agent_module_limits, read by FIM/syscollector/SCA the same way the
     * legacy handshake feeds them) and reload under <auto_restart> only when
     * the limits actually changed -- mirrors start_agent.c's
     * agent_handshake_to_server() (previous_limits snapshot + module_limits_changed()),
     * not an unconditional reload on every accepted startup. */
    module_limits_t previous_limits = agent_module_limits;

    if (bridge_parse_limits(root, &agent_module_limits)) {
        mdebug1("https_client: module limits received from manager.");

        if (previous_limits.limits_received && module_limits_changed(&previous_limits, &agent_module_limits)) {
            if (agt->flags.auto_restart) {
                minfo("Agent is reloading due to module limits changes.");
                bridge_reload_agent();
            } else {
                mdebug1("Module limits have been updated.");
            }
        }
    } else {
        mdebug2("https_client: no valid 'limits' object in the startup response; "
                "module limits are unchanged.");
    }

    /* agent_handshake_mutex guards these globals against the agcom "gethandshake"
     * responder, which agent-info polls periodically. The legacy connection thread
     * used to be the writer and took this lock; the control thread is now, so it
     * takes it too. Held across both calls so a reader never sees a new cluster
     * identity paired with the previous groups. */
    w_mutex_lock(&agent_handshake_mutex);
    bridge_apply_cluster_identity(root);
    bridge_apply_agent_groups(root);
    w_mutex_unlock(&agent_handshake_mutex);

    /* The cluster/groups the two calls above just wrote are what the metadata
     * carries; the legacy handshake republished it at exactly this point. */
    w_agentd_populate_metadata();

    cJSON_Delete(root);
}

static void bridge_on_reenroll_required(void *user_data)
{
    (void)user_data;
    mwarn("https_client: credential rejected (401); re-enrolling.");

    if (!agt->enrollment.enabled) {
        merror("https_client: re-enrollment required but auto-enrollment is disabled "
               "(<enrollment><enabled>); traffic stays paused until the key is fixed manually.");
        return;
    }

#ifdef WIN32
    w_create_thread(NULL, 0, bridge_reenroll_thread_win, g_https_client, 0, NULL);
#else
    w_create_thread(bridge_reenroll_thread, g_https_client);
#endif
}

/* Maps the module's connection FSM onto the .state file's coarser 3-value
 * status (agent_state_t / w_agentd_state_get, client-agent/include/state.h):
 * the legacy path only ever sets ACTIVE/NACTIVE (PENDING is just its initial
 * value), so REGISTERED is the only "connected" state; everything else --
 * not started yet, rejected, or paused on a bad credential -- reads as
 * disconnected. STARTING is PENDING (in progress, not yet confirmed) to
 * match the .state semantics rather than prematurely reading NACTIVE. */
static agent_status_t bridge_map_agent_status(int hc_state)
{
    switch (hc_state) {
    case HC_STATE_REGISTERED:
        return GA_STATUS_ACTIVE;
    case HC_STATE_STARTING:
        return GA_STATUS_PENDING;
    case HC_STATE_STOPPED:
    case HC_STATE_REJECTED:
    case HC_STATE_AUTH_ERROR:
    default:
        return GA_STATUS_NACTIVE;
    }
}

/* Synchronous ITaskIdStore backing: fires on the CONTROL thread
 * (drainPendingTasks, controlStream.cpp), once per task_id about to be
 * dispatched, BEFORE batch planning/dispatch. The round trip to agent-info (task_registry_
 * client.c: a local socket hop to wazuh-modulesd on Linux/macOS, in-process
 * on Windows) is bounded (a few seconds at most) and judged an acceptable,
 * brief delay to the next Notify -- unlike task EXECUTION, which always
 * happens off this thread (inline for the fast AR-forward case, or a
 * dedicated worker thread for restart/reload/remote_upgrade, all below).
 * Neither a duplicate nor a registry error is dispatched. A duplicate is
 * dropped and counted as one; on an error the module keeps the task and asks
 * again later, so it is not counted at all here -- it is counted as failed
 * only if the module finally gives up on it (bridge_on_task_failed()).
 * One error is not what it seems: an answer that arrives after the receive
 * timeout may still have recorded the id, and asking again then finds it
 * already seen, so the task is dropped and counted as a duplicate. */
static int bridge_check_and_record_task(const char *task_id, void *user_data)
{
    (void)user_data;

    if (!task_id) {
        return -1;
    }

    switch (task_registry_check_and_record(task_id)) {
    case TASK_REGISTRY_RESULT_NEW:
        return 1;
    case TASK_REGISTRY_RESULT_DUPLICATE:
        w_agentd_state_update(INCREMENT_TASK_DISCARDED_DUPLICATE, NULL);
        return 0;
    case TASK_REGISTRY_RESULT_ERROR:
    default:
        return -1;
    }
}

/* Synchronous IVdOffsetStore backing (hc_vd_offset_observe_fn): fires on the
 * CONTROL thread (ControlStream::handleNotifyBody), once per accepted Notify
 * that carries a vd_feed_offset field. Same bounded-IPC-hop rationale as
 * bridge_check_and_record_task above. */
static void bridge_vd_offset_observe(uint64_t offset, int *out_changed, int *out_pending,
                                     uint64_t *out_pending_offset, void *user_data)
{
    (void)user_data;

    bool changed = false;
    bool pending = false;
    uint64_t pending_offset = 0;

    /* vd_offset_client_observe() already zero-initializes these on any error
     * path, so a failed round trip safely reports "no change, nothing
     * pending" rather than inventing a re-scan request. */
    vd_offset_client_observe(offset, &changed, &pending, &pending_offset);

    if (out_changed) {
        *out_changed = changed ? 1 : 0;
    }
    if (out_pending) {
        *out_pending = pending ? 1 : 0;
    }
    if (out_pending_offset) {
        *out_pending_offset = pending_offset;
    }
}

/* Synchronous IVdOffsetStore backing (hc_vd_offset_clear_pending_fn): called
 * only after a /scan/vd request succeeds (200 OK) -- see RescanRequester. */
static int bridge_vd_offset_clear_pending(uint64_t offset, void *user_data)
{
    (void)user_data;
    return vd_offset_client_clear_pending(offset) ? 1 : 0;
}

/* active_response: forwards the task's AR document to execd over agt->
 * execdq, mirroring the legacy path (receiver.c:~102-115) that strips the
 * EXECD_HEADER prefix and hands the remainder straight to execd -- except
 * here there is no legacy header to strip, since the task payload IS the AR
 * document. execd's ExecdRun() (os_execd/src/execd.c) parses plain JSON off
 * that queue, reading wazuh.active_response.{executable,type,
 * stateful_timeout}. The manager's own contract confirms the task payload is
 * always already the complete
 * AR document, wrapped as {"wazuh":{"active_response":{...},"agent":{...}},
 * "rule":{...},"data":{...}} -- there is no flat/unwrapped variant in the
 * real contract. So this forwards the whole parsed JSON to execd unchanged
 * (not just wazuh.active_response: execd may use sibling fields, and the
 * payload is explicitly "the complete AR document"); a payload missing
 * "wazuh" at the top level means the task is genuinely malformed, not an
 * alternate valid shape to repair. */
static void bridge_dispatch_active_response(const char *task_id, const char *payload_json)
{
    cJSON *payload = cJSON_Parse(payload_json ? payload_json : "");

    if (!payload || !cJSON_HasObjectItem(payload, "wazuh")) {
        merror("https_client: active_response task %s has a malformed payload; dropping.", task_id);
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
        cJSON_Delete(payload); /* No-op if NULL (parse failure). */
        return;
    }

    char *msg_str = cJSON_PrintUnformatted(payload);
    cJSON_Delete(payload);

    if (!msg_str) {
        merror("https_client: active_response task %s could not be serialized; dropping.", task_id);
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
        return;
    }

    bool sent = false;

#ifndef WIN32
    /* execq is a datagram socket and execd reads it with OS_RecvUnix(q, OS_MAXSTR, ...), which
     * takes at most OS_MAXSTR - 1 bytes and silently discards the rest of a longer datagram. A
     * larger document still "sends" fine and then reaches execd cut short, where it fails to parse
     * as "(1315): Invalid JSON message" with nothing naming the cause. Refused here instead, where
     * the task and its real size are known. Windows hands execd the string through an in-process
     * queue with no such limit. */
    const size_t msg_len = strlen(msg_str);

    if (msg_len > (size_t)AR_EXECQ_MAX_MSG_LEN) {
        merror("https_client: active_response task %s dropped: its document is %zu bytes, larger than "
               "the %d bytes wazuh-execd can receive. Shorten the response's extra_arguments.",
               task_id, msg_len, AR_EXECQ_MAX_MSG_LEN);
        os_free(msg_str);
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
        return;
    }
#endif

#ifndef WIN32
    /* 0 is the descriptor agentd starts with, before it ever connects
     * (agentd.c tests the same way). */
    const bool queue_available = agt->execdq > 0;
#else
    const bool queue_available = agt->execdq >= 0;
#endif

    if (!queue_available) {
        mwarn("https_client: active_response task %s dropped: the active response queue is not "
              "available (active response disabled, or wazuh-execd not running).", task_id);
    } else {
#ifndef WIN32
        if (OS_SendUnix(agt->execdq, msg_str, 0) < 0) {
            mwarn("https_client: active_response task %s dropped: error communicating with wazuh-execd.",
                  task_id);
        } else {
            sent = true;
        }
#else
        queue_push_ex(winexec_queue, strdup(msg_str));
        sent = true;
#endif
    }

    os_free(msg_str);
    w_agentd_state_update(sent ? INCREMENT_TASK_DISPATCHED : INCREMENT_TASK_FAILED, NULL);
}

/* agent_restart/agent_reload: both drive wm_control's already-symmetric
 * "restart"/"reload" dispatch (src/wazuh_modules/src/wm_control.c) via
 * restartAgent()/reloadAgent() (src/client-agent/src/reload_agent.c). Their
 * POSIX path can retry the control-socket connect for up to ~30s (modulesd
 * not up yet), which must not stall the dispatcher thread (the module's
 * callback contract) or every other queued callback behind it -- so this
 * runs on its own short-lived worker thread, the same idiom already used for
 * re-enrollment (bridge_reenroll_thread). */
struct bridge_control_task_ctx {
    char *task_id;
    bool restart; /* true: agent_restart: false: agent_reload. */
};

/* Not static: unit-tested by calling it directly (synchronously), bypassing
 * w_create_thread, same convention as bridge_reenroll_thread above. */
void *bridge_control_task_thread(void *arg)
{
    struct bridge_control_task_ctx *ctx = (struct bridge_control_task_ctx *)arg;
    const char *type_name = ctx->restart ? "agent_restart" : "agent_reload";
    bool ok = ctx->restart ? bridge_restart_agent() : bridge_reload_agent();

    if (ok) {
        minfo("https_client: task %s (%s) dispatched.", ctx->task_id, type_name);
        w_agentd_state_update(INCREMENT_TASK_DISPATCHED, NULL);
    } else {
        merror("https_client: task %s (%s) failed to dispatch.", ctx->task_id, type_name);
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
    }

    os_free(ctx->task_id);
    os_free(ctx);
    bridge_task_work_end(false, false);
    return NULL;
}

#ifdef WIN32
static DWORD WINAPI bridge_control_task_thread_win(LPVOID arg)
{
    bridge_control_task_thread(arg);
    return 0;
}
#endif

static void bridge_dispatch_control_task(const char *task_id, bool restart)
{
    struct bridge_control_task_ctx *ctx;
    os_malloc(sizeof(*ctx), ctx);
    os_strdup(task_id ? task_id : "", ctx->task_id);
    ctx->restart = restart;

    bridge_task_work_begin(false);

#ifdef WIN32
    w_create_thread(NULL, 0, bridge_control_task_thread_win, ctx, 0, NULL);
#else
    w_create_thread(bridge_control_task_thread, ctx);
#endif
}

static void bridge_on_task(const char *task_id, const char *task_type, const char *payload_json,
                           void *user_data)
{
    (void)user_data;
    mdebug1("https_client task received: id=%s type=%s", task_id ? task_id : "?",
            task_type ? task_type : "?");

    if (!task_id || !task_type) {
        merror("https_client: task missing id/type; dropping.");
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
        return;
    }

    if (strcmp(task_type, "active_response") == 0) {
        bridge_dispatch_active_response(task_id, payload_json);
    } else if (strcmp(task_type, "agent_restart") == 0) {
        bridge_dispatch_control_task(task_id, true);
    } else if (strcmp(task_type, "agent_reload") == 0) {
        bridge_dispatch_control_task(task_id, false);
    } else {
        /* remote_upgrade is routed through on_remote_upgrade_ready instead
         * (it needs the module's own HTTP/download machinery, so ControlStream
         * intercepts it before this callback ever fires -- see controlStream.
         * cpp's dispatchPlannedTasks). Reaching this branch for "remote_upgrade"
         * would mean that interception broke; treat any other value as an
         * unknown/unsupported type either way. */
        merror("https_client: task %s has an unknown/unsupported task_type '%s'; dropping.",
               task_id, task_type);
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
    }
}

/* A task's durable record already happened, but ControlStream determined it will never
 * reach bridge_on_task()/bridge_on_remote_upgrade_ready() -- malformed payload, or (remote_
 * upgrade only) a WPK download/sha1 failure. Without this callback that category would go
 * uncounted, neither dispatched nor failed. */
static void bridge_on_task_failed(const char *task_id, const char *task_type, const char *reason,
                                  void *user_data)
{
    (void)user_data;
    merror("https_client: task %s (%s) failed before dispatch: %s",
           task_id ? task_id : "?", task_type ? task_type : "?", reason ? reason : "?");
    w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
}

/* remote_upgrade: the WPK is already downloaded and sha1-verified
 * by the time this fires (ControlStream::dispatchUpgradeTask); the task_id
 * is already durably recorded (bridge_check_and_record_task, before this
 * ever fires), which is what makes running the installer here idempotent
 * across the restart it triggers -- a post-restart re-delivery of the same
 * task_id is discarded upstream and never reaches this callback again.
 *
 * wpk_path is a module-owned temp file valid ONLY until this callback
 * returns (same convention as on_config_downloaded), so the file is staged
 * into INCOMING_DIR synchronously, here, before anything is deferred; only
 * the (potentially slow, installer-running) dispatch to the upgrade module
 * moves to a worker thread. */
struct bridge_upgrade_ctx {
    char *task_id;
    char *wpk_file;
    char *installer;
};

/* POSIX-only, confirmed via an actual winagent cross-compile (MinGW), not just by inspection:
 * os_execd's wcom_main() -- the COM_LOCAL_SOCK listener that dispatches "lock_restart" to
 * lock_restart(), os_execd/src/wcom.c:335-412 -- is itself wrapped in #ifndef WIN32, and is
 * absent (no such symbol at all) from the winagent build's libexecd_lib.a, so there is nothing
 * on Windows listening on COM_LOCAL_SOCK to receive this request in the first place. This
 * predates this PR: the legacy manager-driven "%.3d com lock_restart -1" request was always the
 * same OS-agnostic string regardless of agent platform, but Windows agents never had a receiver
 * for it -- so not adding a Windows path here is continuity of a pre-existing gap, not a new
 * regression. (lock_restart() itself and the pending_upg it sets, os_execd/src/wcom.c:427-429,
 * do compile cross-platform, but as of this writing nothing in the codebase reads pending_upg on
 * *any* platform: wcom_restart()/wcom_reload(), the only callers that used to check it, were
 * removed by 7217e26d24 ("Remove restart and reload command handling from wcom"). The lock is
 * currently a write-only no-op everywhere, not only on Windows -- a pre-existing dead-code
 * observation, out of scope to fix here.) */
#ifndef WIN32
/* remote_upgrade: replicates the legacy manager's first step of the old multi-step
 * upgrade protocol -- "%.3d com lock_restart -1" (wm_agent_upgrade_send_lock_restart(),
 * wm_agent_upgrade_upgrades.c, manager-side; kept only as a style/error-handling reference, not
 * touched here) -- sent to os_execd's local socket (COM_LOCAL_SOCK) before any WPK work starts,
 * so wcom_dispatch()'s "lock_restart" branch (os_execd/src/wcom.c:65) calls lock_restart(-1) and
 * blocks the agent's own auto-restart mechanism for the configured max duration while the
 * installer runs. Nothing in the new HTTPS remote_upgrade path called this before, which is a
 * real behavioral gap against the legacy flow; this restores it.
 *
 * A failed connect/send only logs a warning and the upgrade proceeds anyway: this lock is
 * best-effort (the old protocol's own manager-side sender treated it the same way -- see
 * wm_agent_upgrade_send_lock_restart()'s own error handling), so it must not abort the upgrade
 * itself. Single attempt, no retry loop: unlike reloadAgent()/restartAgent() at start-up (which
 * retry because modulesd may not be up yet), execd is already running by the time an upgrade
 * task reaches this thread, and a stuck retry loop here would only delay the installer for no
 * benefit. */
static void bridge_send_lock_restart(const char *task_id)
{
    int sock = OS_ConnectUnixDomain(COM_LOCAL_SOCK, SOCK_STREAM, OS_MAXSTR);

    if (sock < 0) {
        mwarn("https_client: remote_upgrade task %s: could not connect to '%s' to lock the "
              "agent's auto-restart: %s (%d). Proceeding without it.",
              task_id, COM_LOCAL_SOCK, strerror(errno), errno);
        return;
    }

    const char *lock_command = "lock_restart -1";

    if (OS_SendSecureTCP(sock, strlen(lock_command), lock_command) < 0) {
        mwarn("https_client: remote_upgrade task %s: could not send lock_restart to '%s': %s "
              "(%d). Proceeding without it.",
              task_id, COM_LOCAL_SOCK, strerror(errno), errno);
    }

    close(sock);
}
#endif

/* Not static: unit-tested by calling it directly (synchronously), bypassing
 * w_create_thread, same convention as bridge_reenroll_thread above. */
void *bridge_upgrade_thread(void *arg)
{
    struct bridge_upgrade_ctx *ctx = (struct bridge_upgrade_ctx *)arg;
    bool ok = false;

#ifndef WIN32
    bridge_send_lock_restart(ctx->task_id);
#endif

    cJSON *parameters = cJSON_CreateObject();
    cJSON_AddStringToObject(parameters, "file", ctx->wpk_file);
    cJSON_AddStringToObject(parameters, "installer", ctx->installer);
    cJSON *command = cJSON_CreateObject();
    cJSON_AddStringToObject(command, "command", "upgrade");
    cJSON_AddItemToObject(command, "parameters", parameters);
    char *command_str = cJSON_PrintUnformatted(command);
    cJSON_Delete(command);

    if (!command_str) {
        merror("https_client: remote_upgrade task %s: could not build the upgrade command.", ctx->task_id);
        goto done;
    }

    char *output = NULL;

#ifndef WIN32
    int sock = OS_ConnectUnixDomain(AGENT_UPGRADE_SOCK, SOCK_STREAM, OS_MAXSTR);

    if (sock < 0) {
        merror("https_client: remote_upgrade task %s: could not connect to '%s': %s (%d).",
               ctx->task_id, AGENT_UPGRADE_SOCK, strerror(errno), errno);
        os_free(command_str);
        goto done;
    }

    if (OS_SendSecureTCP(sock, strlen(command_str), command_str) < 0) {
        merror("https_client: remote_upgrade task %s: OS_SendSecureTCP failed: %s (%d).",
               ctx->task_id, strerror(errno), errno);
        close(sock);
        os_free(command_str);
        goto done;
    }

    char response[OS_MAXSTR + 1] = {0};
    /* No recv timeout set on purpose: this runs on its own thread (not the
     * dispatcher), and the installer itself can legitimately take a while
     * (up to execd.request_timeout, default cap 3600s) before wm_agent_
     * upgrade_com_upgrade() replies -- unlike the dedup IPC hop, blocking
     * here has no fan-out cost on other callbacks. */
    ssize_t recv_len = OS_RecvSecureTCP(sock, response, OS_MAXSTR);
    close(sock);

    if (recv_len > 0) {
        response[recv_len < OS_MAXSTR ? recv_len : OS_MAXSTR] = '\0';
        os_strdup(response, output);
    }

#else
    wm_agent_upgrade_process_command(command_str, &output);
#endif

    os_free(command_str);

    if (!output) {
        merror("https_client: remote_upgrade task %s: no response from the upgrade module.", ctx->task_id);
        goto done;
    }

    cJSON *ack = cJSON_Parse(output);
    int error_code = -1;

    if (ack) {
        cJSON *error_item = cJSON_GetObjectItem(ack, "error");

        if (error_item && cJSON_IsNumber(error_item)) {
            error_code = error_item->valueint;
        }

        cJSON_Delete(ack);
    }

    if (error_code == 0) {
        minfo("https_client: remote_upgrade task %s dispatched to the upgrade module (installer "
              "running; the agent may restart shortly). No /control response is sent.", ctx->task_id);
        ok = true;
    } else {
        merror("https_client: remote_upgrade task %s: upgrade module rejected the command: %s",
               ctx->task_id, output);
    }

    os_free(output);

done:
    w_agentd_state_update(ok ? INCREMENT_TASK_DISPATCHED : INCREMENT_TASK_FAILED, NULL);
    os_free(ctx->task_id);
    os_free(ctx->wpk_file);
    os_free(ctx->installer);
    os_free(ctx);
    bridge_task_work_end(true, ok);
    return NULL;
}

#ifdef WIN32
static DWORD WINAPI bridge_upgrade_thread_win(LPVOID arg)
{
    bridge_upgrade_thread(arg);
    return 0;
}
#endif

static void bridge_on_remote_upgrade_ready(const char *task_id, const char *wpk_file,
                                           const char *wpk_path, const char *installer,
                                           void *user_data)
{
    (void)user_data;

    if (!task_id || !wpk_file || !wpk_path || !installer) {
        merror("https_client: remote_upgrade callback missing required fields; aborting.");
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
        return;
    }

    /* w_ref_parent_folder() alone only rejects ".." components: a value with a subdirectory
     * separator (e.g. "sub/file.wpk") would pass it, reach the unlink() below, and only get caught
     * afterwards by w_fopen_nofollow()'s internal w_is_bare_filename() check on the destination
     * open -- by which point the unlink() has already run against that subdirectory path. Requiring
     * a bare filename here closes that gap before the unlink(). */
    if (!w_is_bare_filename(wpk_file)) {
        merror("https_client: remote_upgrade task %s: wpk_file '%s' is not a safe filename; aborting.",
               task_id, wpk_file);
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
        return;
    }

    char dest_path[PATH_MAX + 1];
#ifndef WIN32
    snprintf(dest_path, sizeof(dest_path), "%s/%s", INCOMING_DIR, wpk_file);
#else
    snprintf(dest_path, sizeof(dest_path), "%s\\%s", INCOMING_DIR, wpk_file);
#endif

    /* A prior legacy-path upgrade (delivered by wazuh-execd, running as root) can leave a
     * same-named WPK behind in INCOMING_DIR, owned by root and not writable by the unprivileged
     * user this process runs as. Unlinking first turns the write into a fresh file creation --
     * which only needs write permission on the directory, not on whatever pre-existing file may
     * already be sitting at this path -- instead of an open-for-write on a file this process may
     * not own (#38833). */
    if (unlink(dest_path) < 0 && errno != ENOENT) {
        merror("https_client: remote_upgrade task %s: could not remove stale WPK at '%s': %s (%d); aborting.",
               task_id, dest_path, strerror(errno), errno);
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
        return;
    }

    FILE *fsrc = wfopen(wpk_path, "rb");
    if (!fsrc) {
        merror("https_client: remote_upgrade task %s: could not open downloaded WPK '%s'; aborting.",
               task_id, wpk_path);
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
        return;
    }

    /* Not w_copy_file()/fopen(dst, "wb"): a symlink left under INCOMING_DIR would be followed and
     * its target overwritten with the WPK contents. Mirrors the hardening already applied to the
     * legacy path's WCOM uncompress() (os_execd/src/wcom.c, #38200). */
    FILE *fdst = w_fopen_nofollow(INCOMING_DIR, wpk_file, "wb");
    if (!fdst) {
        const int open_errno = errno;
        fclose(fsrc);
        if (open_errno == ELOOP) {
            merror("https_client: remote_upgrade task %s: refused to stage the WPK at '%s': the path is a symbolic link; aborting.",
                   task_id, dest_path);
        } else {
            merror("https_client: remote_upgrade task %s: could not stage the WPK at '%s'; aborting.",
                   task_id, dest_path);
        }
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
        return;
    }

    char copy_buffer[4096];
    size_t nread;
    bool copy_ok = true;

    while (nread = fread(copy_buffer, 1, sizeof(copy_buffer), fsrc), nread > 0) {
        if (fwrite(copy_buffer, 1, nread, fdst) != nread) {
            copy_ok = false;
            break;
        }
    }

    if (ferror(fsrc)) {
        copy_ok = false;
    }

    fclose(fsrc);

    /* A write failure that only surfaces at flush time (e.g. disk full right on close) must not
     * be swallowed: fclose()'s return value is the only place that shows up. */
    if (fclose(fdst) != 0) {
        copy_ok = false;
    }

    if (!copy_ok) {
        merror("https_client: remote_upgrade task %s: could not stage the WPK at '%s'; aborting.",
               task_id, dest_path);
        unlink(dest_path);
        w_agentd_state_update(INCREMENT_TASK_FAILED, NULL);
        return;
    }

    struct bridge_upgrade_ctx *ctx;
    os_malloc(sizeof(*ctx), ctx);
    os_strdup(task_id, ctx->task_id);
    os_strdup(wpk_file, ctx->wpk_file);
    os_strdup(installer, ctx->installer);

    bridge_task_work_begin(true);

#ifdef WIN32
    w_create_thread(NULL, 0, bridge_upgrade_thread_win, ctx, 0, NULL);
#else
    w_create_thread(bridge_upgrade_thread, ctx);
#endif
}

/* A downloaded configuration that failed validation is not downloaded again
 * while the manager keeps advertising the same hash: the same bytes would fail
 * the same way. That leaves the agent waiting on the manager, with the modules
 * on hold if the startup gate is still closed, so it is announced at WARNING
 * level when it happens and again every BRIDGE_REJECTED_CONFIG_WARN_INTERVAL
 * seconds for as long as the manager keeps advertising it. Both callbacks that
 * touch this state run on the module's single dispatcher thread. */
#define BRIDGE_REJECTED_CONFIG_WARN_INTERVAL 600

static os_sha256 bridge_rejected_config_hash;
static time_t bridge_rejected_config_warned_at;

static void bridge_warn_rejected_config(time_t now)
{
    if (startup_gate_is_ready()) {
        mwarn("The shared configuration the manager provides (hash=%s) is invalid; the agent keeps "
              "its current configuration until the manager provides a valid one.",
              bridge_rejected_config_hash);
    } else {
        mwarn("The shared configuration the manager provides (hash=%s) is invalid; the modules stay "
              "on hold until the manager provides a valid one.",
              bridge_rejected_config_hash);
    }

    bridge_rejected_config_warned_at = now;
}

/* The startup hash gate (client-agent/src/startup_gate.c) holds syscheckd and
 * the other modules until the manager-validated configuration is in place.
 * Fired on every accepted Notify (whether or not it triggers a download), so
 * an agent that boots already in sync with the manager -- no download, no
 * reload, nothing else to hook a release off -- still releases the gate via
 * a direct SHA-256 comparison against the local merged.mg
 * (startup_gate_check_manager_config_hash(), which owns the real digest math;
 * this callback only forwards). */
static void bridge_on_manager_config_hash(const char *config_hash, void *user_data)
{
    (void)user_data;

    /* An accepted Notify is the agent's keepalive: it is the same event the
     * manager records as one. Taken here rather than at send time (where the
     * legacy notify.c put it, right after send_msg(), so it advanced even with
     * the network down) so the value proves a completed round trip. */
    time_t now = time(NULL);
    w_agentd_state_update(UPDATE_KEEPALIVE, &now);

    startup_gate_check_manager_config_hash(config_hash);

    if (bridge_rejected_config_hash[0]) {
        if (config_hash && strcmp(config_hash, bridge_rejected_config_hash) == 0) {
            if (now - bridge_rejected_config_warned_at >= BRIDGE_REJECTED_CONFIG_WARN_INTERVAL) {
                bridge_warn_rejected_config(now);
            }
        } else {
            // The manager moved on; whatever it advertises now is downloaded
            // and validated on its own.
            bridge_rejected_config_hash[0] = '\0';
        }
    }
}

/* Notify-driven groups refresh: a group-only change never re-triggers a Startup
 * (settings_hash deliberately excludes groups; config_hash covers the group's own
 * config content, not the manager-side membership list), so without this
 * agent_agent_groups -- and everything that reads it: agcom_gethandshake(), the
 * metadata this republishes -- would go stale forever after the first Startup.
 * Unlike bridge_apply_agent_groups() (Startup-only, walks a cJSON array), this
 * takes the plain CSV the module already built (ControlStream's rawGroupsCsv())
 * -- the RAW value, not /download's "default"-substituted one: empty is
 * meaningful here (see agcom.c's own comment on an empty agent_groups falling
 * back to merged.mg) and must be preserved as empty, not turned into "default".
 * Compares before writing so an unchanged report (the module already dedupes,
 * this is defense in depth) doesn't pay for a metadata republish. */
/**
 * @brief Whether @p ca_path names the trust anchor this agent installed and owns.
 *
 * Compared by identity rather than by spelling: the resolved default is the literal
 * AGENT_ANCHOR_CA, but an operator may write the same file as an absolute path, or reach it
 * through a symlink, and answering "no" to those would quietly switch a perfectly ordinary agent
 * off from CA rotation. Falls back to the string compare when either stat() fails -- on a fresh
 * install the anchor does not exist yet, and then the spelling is all there is to go on.
 */
static bool bridge_ca_path_is_the_agent_anchor(const char *ca_path) {
    struct stat configured;
    struct stat anchor;

    if (ca_path == NULL || ca_path[0] == '\0') {
        return false;
    }

    if (strcmp(ca_path, AGENT_ANCHOR_CA) == 0) {
        return true;
    }

    if (stat(ca_path, &configured) != 0 || stat(AGENT_ANCHOR_CA, &anchor) != 0) {
        return false;
    }

    return configured.st_dev == anchor.st_dev && configured.st_ino == anchor.st_ino;
}

/**
 * @brief Installs a CA bundle the module fetched and vetted (#39321).
 *
 * The module established that the connection was verified against the CA the agent already
 * trusts, that the answer was a complete 200, and that the node vouched for the publication
 * being adopted. What is left is the part that needs X.509, which the module cannot link: parse
 * the body, and replace the trust store atomically or not at all.
 *
 * Writes to agt->ssl.certificate_authorities rather than AGENT_ANCHOR_CA directly, because that
 * is the file the transport was told to verify against -- an operator pointing
 * <certificate_authorities> at their own path gets refreshes into that path, not into an anchor
 * nothing is reading.
 */
static bool bridge_on_ca_bundle(const char *pem, size_t pem_len, int64_t generation,
                                void *user_data) {
    (void) user_data;

    if (pem == NULL || pem_len == 0 || agt == NULL || agt->ssl.certificate_authorities == NULL) {
        return false;
    }

    return w_ca_publication_install(agt->ssl.certificate_authorities, pem, pem_len, generation) == 0;
}

static void bridge_on_agent_groups(const char *groups_csv, void *user_data)
{
    (void)user_data;

    if (!groups_csv) {
        return;
    }

    bool changed = false;

    w_mutex_lock(&agent_handshake_mutex);
    if (strcmp(agent_agent_groups, groups_csv) != 0) {
        snprintf(agent_agent_groups, sizeof(agent_agent_groups), "%s", groups_csv);
        changed = true;
    }
    w_mutex_unlock(&agent_handshake_mutex);

    if (changed) {
        mdebug1("https_client: agent groups -> %s.", agent_agent_groups[0] ? agent_agent_groups : "(none)");
        w_agentd_populate_metadata();
    }
}

/* SHAREDCFG_FILE is the only record of what SHAREDCFG_DIR should hold: it is
 * written only for a bundle that passed validation, and always whole (a copy
 * renamed into place). While a downloaded bundle is being unmerged and
 * validated in place, BRIDGE_SHAREDCFG_APPLYING exists; it goes away once the
 * bundle is committed or SHAREDCFG_DIR is rebuilt from SHAREDCFG_FILE. Found at
 * startup, it means an apply was interrupted and the directory may hold a mix of
 * both bundles (see w_https_client_reconcile_shared_config()). */
#define BRIDGE_SHAREDCFG_APPLYING_NAME  ".applying"
#define BRIDGE_SHAREDCFG_APPLYING       SHAREDCFG_DIR "/" BRIDGE_SHAREDCFG_APPLYING_NAME
#define BRIDGE_SHAREDCFG_FILE_TMP_NAME  SHAREDCFG_FILENAME ".tmp"
#define BRIDGE_SHAREDCFG_FILE_TMP       SHAREDCFG_DIR "/" BRIDGE_SHAREDCFG_FILE_TMP_NAME

/* Unmerges a bundle into SHAREDCFG_DIR and removes whatever the bundle does not
 * carry, so the directory ends up holding exactly that bundle. A sweep failure
 * counts as a failure: a leftover file is one a configuration could still
 * reference. */
static bool bridge_shared_unmerge(const char *bundle)
{
    char **keep;
    os_calloc(4, sizeof(char *), keep);
    os_strdup(SHAREDCFG_FILENAME, keep[0]);
    os_strdup(BRIDGE_SHAREDCFG_FILE_TMP_NAME, keep[1]);
    os_strdup(BRIDGE_SHAREDCFG_APPLYING_NAME, keep[2]);

    /* Binary mode: the bundle on disk holds the exact bytes the manager merged
     * (downloaded as-is and checked against its hash), and every entry size
     * counts raw bytes. A Windows text-mode stream would undercount ftell() by
     * one per buffered LF, fold CRLF into LF and stop at Ctrl-Z, so entries
     * would be rejected or cut short. */
    bool ok = UnmergeFiles(bundle, SHAREDCFG_DIR, OS_BINARY, &keep) != 0;

    if (ok && cldir_ex_ignore(SHAREDCFG_DIR, (const char **)keep)) {
        mwarn("Could not clean up the shared configuration directory.");
        ok = false;
    }

    free_strarray(keep);
    return ok;
}

/* Rebuilds SHAREDCFG_DIR from SHAREDCFG_FILE after a bundle failed to apply.
 * Everything but SHAREDCFG_FILE goes first, which also frees the room the
 * failed bundle took; with no SHAREDCFG_FILE (nothing applied yet) the
 * directory is left empty. */
static bool bridge_shared_rollback(void)
{
    const char *keep[] = { SHAREDCFG_FILENAME, BRIDGE_SHAREDCFG_APPLYING_NAME, NULL };

    if (cldir_ex_ignore(SHAREDCFG_DIR, keep)) {
        return false;
    }

    if (IsFile(SHAREDCFG_FILE) == 0 && !bridge_shared_unmerge(SHAREDCFG_FILE)) {
        return false;
    }

    unlink(BRIDGE_SHAREDCFG_APPLYING);
    return true;
}

/* A rollback that fails leaves SHAREDCFG_DIR matching no bundle. Dropping
 * SHAREDCFG_FILE keeps the startup gate from opening on a hash match against
 * it, and resetting the module's hash downloads the manager's configuration
 * again, as on a freshly enrolled agent. BRIDGE_SHAREDCFG_APPLYING stays, so a
 * restart discards the directory before anything reads it. */
static void bridge_shared_restore(hc_handle *handle)
{
    if (bridge_shared_rollback()) {
        return;
    }

    merror("Could not restore '%s' from '%s'; discarding it so the manager's configuration is "
           "downloaded and validated again.", SHAREDCFG_DIR, SHAREDCFG_FILE);
    unlink(SHAREDCFG_FILE);

    if (handle) {
        hc_set_config_hash(handle, "");
    }
}

/* Unmerge failure: report it to the manager and make the module forget the hash
 * it optimistically adopted, so the next Notify mismatch downloads it again. */
static void bridge_handle_unmerge_failure(hc_handle *handle)
{
    merror("Failed to unmerge the downloaded configuration into '%s'; "
           "restoring the previously applied configuration.", SHAREDCFG_DIR);

    /* Manager-visible report, now over /stateless. */
    char unmerge_fail_msg[OS_MAXSTR];
    snprintf(unmerge_fail_msg, OS_MAXSTR, "%c:%s:%s", LOCALFILE_MQ, "wazuh-agent", AG_IN_UNMERGE);
    w_https_client_submit_event(unmerge_fail_msg, strlen(unmerge_fail_msg));

    if (handle) {
        hc_set_config_hash(handle, "");
    }
}

/* Binary mode ('b'): the module already SHA-256-verified these exact bytes
 * against the manager's config_hash before the callback fired
 * (configFetcher.cpp). A text-mode copy on Windows would silently rewrite '\n'
 * as '\r\n', corrupting the file relative to what the hash was computed over --
 * the SHA-256 recomputed from SHAREDCFG_FILE on the next fresh instance
 * (bridge_build_config()) would then never match the manager's hash, forcing an
 * endless re-download/reload loop (observed as a real, Windows-only regression
 * during real-package validation). Copied next to SHAREDCFG_FILE and renamed
 * over it, so SHAREDCFG_FILE is always one bundle or the other, never part of
 * one. */
static bool bridge_shared_commit(const char *bundle)
{
    if (w_copy_file(bundle, BRIDGE_SHAREDCFG_FILE_TMP, 'b', NULL, 0) != 0 ||
        rename_ex(BRIDGE_SHAREDCFG_FILE_TMP, SHAREDCFG_FILE) != 0) {
        unlink(BRIDGE_SHAREDCFG_FILE_TMP);
        return false;
    }

    unlink(BRIDGE_SHAREDCFG_APPLYING);
    return true;
}

void w_https_client_reconcile_shared_config(void)
{
    const char *keep[] = { BRIDGE_SHAREDCFG_APPLYING_NAME, NULL };
    const char *reason = NULL;

    // Left by a commit that stopped between the copy and the rename.
    unlink(BRIDGE_SHAREDCFG_FILE_TMP);

    if (IsFile(BRIDGE_SHAREDCFG_APPLYING) == 0) {
        reason = "an update of it was interrupted";
    } else if (agt->flags.remote_conf && IsFile(SHAREDCFG_FILE) == 0 && verifyRemoteConf()) {
        reason = "it does not pass validation";
    }

    if (!reason) {
        return;
    }

    mwarn("Discarding the shared configuration in '%s' because %s; the manager's configuration "
          "will be downloaded and validated again.", SHAREDCFG_DIR, reason);

    // SHAREDCFG_FILE first: whatever is left, nothing can match its hash any more.
    unlink(SHAREDCFG_FILE);

    if (cldir_ex_ignore(SHAREDCFG_DIR, keep)) {
        merror("Could not clean up '%s'; it is discarded again on the next start.", SHAREDCFG_DIR);
        return;
    }

    unlink(BRIDGE_SHAREDCFG_APPLYING);
}

/* Applies a downloaded merged configuration and releases the startup gate.
 *
 * file_path is a module-owned temp file valid ONLY until the callback that
 * received it returns (the module deletes it right after), so every step below
 * reads it directly and finishes before returning.
 *
 * The bundle is unmerged and validated in place, because agent.conf refers to
 * the files it ships with by their SHAREDCFG_DIR path (a GCP credentials file,
 * an SCA policy): validated anywhere else, those references would resolve to
 * the previous bundle's files. If validation or the unmerge fails,
 * SHAREDCFG_DIR is rebuilt from SHAREDCFG_FILE, which still holds the previous
 * bundle. Only a bundle that passed replaces SHAREDCFG_FILE, so its SHA-256 --
 * what startup_gate_check_manager_config_hash() compares with the manager's
 * config_hash on every Notify and every agent start, and what
 * bridge_build_config() seeds the module's local hash from -- never matches a
 * configuration this agent rejected.
 *
 * A bundle that fails validation leaves the gate as it was: the module keeps
 * the hash it adopted, so it is not downloaded again until the manager
 * advertises a different one (announced meanwhile, see
 * bridge_warn_rejected_config()) or the agent restarts.
 *
 * Whether reloadAgent() runs depends on two things: a blocked startup gate
 * (modules are waiting for this very configuration to start, so they must be
 * started with it) and <auto_restart> (which governs picking up a
 * configuration change on an agent already running).
 *
 * Anti-race sequencing between reloadAgent() and the gate release: when
 * reloadAgent() dispatches, the gate is deliberately NOT released here --
 * releasing it unconditionally could let a module still blocked in
 * startup_gate_wait_for_ready() unblock and start a moment before the reload
 * chain (modulesd CONTROL_SOCK -> wazuh-control reload -> SIGUSR1) restarts
 * it anyway. client-agent/src/agentd.c's own SIGUSR1 handling
 * (needs_config_reload) calls startup_gate_release_from_https_apply()
 * once that restart has actually happened.
 *
 * When reloadAgent() cannot even dispatch (control socket unreachable) no
 * SIGUSR1 will ever arrive, and the /control contract has no handshake retry
 * to lean on, so the gate is released inline instead -- see
 * startup_gate_release_from_https_apply()'s own comment for why that is safe.
 */
static void bridge_on_config_downloaded(const char *config_hash, const char *file_path,
                                        void *user_data)
{
    (void)user_data;

    /* Callback-safe per https_client.h's own doc; read without the lock like
     * bridge_on_reenroll_required's w_create_thread(..., g_https_client, ...)
     * already does -- a callback cannot be running concurrently with the
     * hc_destroy() that would invalidate this pointer. */
    hc_handle *handle = g_https_client;

    mdebug1("https_client config downloaded (hash=%s, file=%s)",
            config_hash ? config_hash : "?", file_path ? file_path : "?");

    if (!file_path || !file_path[0]) {
        merror("https_client: config downloaded callback fired without a file path; nothing to apply.");
        return;
    }

    FILE *applying = wfopen(BRIDGE_SHAREDCFG_APPLYING, "w");

    if (!applying) {
        merror("Could not create '%s'; not applying the downloaded configuration.", BRIDGE_SHAREDCFG_APPLYING);
        if (handle) {
            hc_set_config_hash(handle, "");
        }
        return;
    }

    fclose(applying);

    if (!bridge_shared_unmerge(file_path)) {
        bridge_handle_unmerge_failure(handle);
        bridge_shared_restore(handle);
        return;
    }

    if (agt->flags.remote_conf && verifyRemoteConf()) {
        /* Invalid remote configuration: verifyRemoteConf() already reported it
         * to the manager (AG_IN_RCON). */
        bridge_shared_restore(handle);
        snprintf(bridge_rejected_config_hash, sizeof(bridge_rejected_config_hash), "%s",
                 config_hash ? config_hash : "?");
        bridge_warn_rejected_config(time(NULL));
        return;
    }

    /* The SHAREDCFG_FILE committed next matches the manager's config_hash, so
     * startup_gate_check_manager_config_hash() (fired independently on every
     * accepted Notify) would otherwise race ahead and release the gate with
     * reason=https_hash_match before the reload this function is about to
     * (maybe) dispatch actually completes. Mark the download pending now,
     * before that write; only startup_gate_release_from_https_apply() (below,
     * or via reloadAgent()'s own completion) clears it. */
    startup_gate_mark_download_pending();

    if (!bridge_shared_commit(file_path)) {
        merror("Could not write '%s'; the configuration will be downloaded again.", SHAREDCFG_FILE);
        /* No reload follows, so nothing else would clear it: a stale pending
         * flag would let a later, unrelated SIGUSR1 open the gate. */
        startup_gate_clear_download_pending();
        bridge_shared_restore(handle);
        if (handle) {
            /* What's actually on disk is not config_hash: correct the module's
             * optimistic view so the next Notify mismatch re-triggers the
             * download instead of assuming we are in sync. */
            hc_set_config_hash(handle, "");
        }
        return;
    }

    if (!agt->flags.remote_conf) {
        /* The files are in place either way, but nothing reloads or gates on
         * remote configuration when the agent has opted out of it. */
        return;
    }

    mdebug1("Applying configuration downloaded over HTTPS (hash=%s).",
            config_hash ? config_hash : "?");

    /* A blocked gate means modules are still waiting in
     * startup_gate_wait_for_ready() for the configuration that just arrived:
     * they have to be started with it, so that reload runs whatever
     * <auto_restart> says. The gate's precondition holds by construction here:
     * the module SHA-256-verified these bytes against the manager's
     * config_hash before the callback fired, and they are now what
     * SHAREDCFG_FILE holds.
     *
     * With the gate already open the reload only serves to pick up a changed
     * configuration, which is exactly what <auto_restart> governs: when it is
     * off the files stay staged for whenever the agent restarts next. Say so at
     * INFO -- what is on disk is no longer what the running agent applies, and
     * only an operator can close that gap. */
    const bool gate_was_blocked = !startup_gate_is_ready();

    if (!agt->flags.auto_restart && !gate_was_blocked) {
        minfo("Agent must restart to apply the new shared configuration; auto_restart is disabled.");
        return;
    }

    if (!agt->flags.auto_restart) {
        minfo("Agent is reloading to apply startup hash validated configuration.");
    } else {
        minfo("Agent is reloading due to shared configuration changes.");
    }

    /* reloadAgent() only dispatches the reload and returns immediately -- it says nothing about
     * whether the daemons actually restarted yet. Forcing a /config report here would race that
     * and could report the still-running old configuration under a falsely fresh timestamp. The
     * real "new config is live" signal is agentd.c's needs_config_reload (set from the SIGUSR1
     * wazuh-control sends once reloaded), so that's where the forced report belongs instead. */
    if (!bridge_reload_agent()) {
        mdebug1("Could not dispatch the reload chain; releasing "
                "the startup gate directly instead (no restart will arrive to do it).");
        startup_gate_release_from_https_apply();
    }
}

/* Maps a producing module to the sync header its *com dispatch expects, and to
 * whether it lives behind syscheck's socket or the wmodules one. Same split
 * receiver.c makes for the legacy transport. */
static const struct {
    const char *module;
    const char *header;
    bool syscheck;
} SYNC_ROUTES[] = {
    {"fim",             FIM_SYNC_HEADER,            true},
    {"syscollector",    SYSCOLECTOR_SYNC_HEADER,    false},
    {"syscollector_vd", SYSCOLECTOR_VD_SYNC_HEADER, false},
    {"sca",             SCA_SYNC_HEADER,            false},
    {"agent-info",      AGENT_INFO_SYNC_HEADER,     false},
};

/* The largest /stateful answer must fit a frame: header (under 32 bytes) + HCRESULT prefix (under 64). */
_Static_assert(HC_MAX_STATEFUL_RESPONSE_BODY + 32 + 64 < OS_MAXSTR,
               "HC_MAX_STATEFUL_RESPONSE_BODY does not leave room for the sync frame header");

/* Session ids arrive as "<module>-<session>". Split on the LAST hyphen, not the
 * first: "agent-info" contains one of its own, and the session is always
 * decimal, so the last hyphen is unambiguous. */
static const char *bridge_module_of_session(const char *session_id, size_t *module_len)
{
    const char *dash = session_id ? strrchr(session_id, '-') : NULL;

    if (dash == NULL || dash == session_id || dash[1] == '\0') {
        return NULL;
    }

    for (const char *digit = dash + 1; *digit; digit++) {
        if (!isdigit((unsigned char)*digit)) {
            return NULL;
        }
    }

    *module_len = (size_t)(dash - session_id);
    return session_id;
}

static void bridge_on_sync_response(const char *session_id, int result, const char *body,
                                    size_t body_len, void *user_data)
{
    (void)user_data;
    mdebug1("https_client /stateful session=%s result=%d (%zu byte answer)",
            session_id ? session_id : "?", result, body_len);

    size_t module_len = 0;
    const char *module = bridge_module_of_session(session_id, &module_len);

    if (module == NULL) {
        mdebug2("https_client: session id '%s' carries no module to answer; dropping the result.",
                session_id ? session_id : "?");
        return;
    }

    for (size_t i = 0; i < sizeof(SYNC_ROUTES) / sizeof(SYNC_ROUTES[0]); i++) {
        if (strlen(SYNC_ROUTES[i].module) != module_len ||
            strncmp(module, SYNC_ROUTES[i].module, module_len) != 0) {
            continue;
        }

        /* ACK-less flow: route the raw HTTP status code and body with the session's
         * numeric ID so the receiving module can discard stale callbacks (responses
         * for a previous timed-out session that arrives while a newer one is active)
         * and interpret the /stateful contract itself (a 409 means checksum mismatch,
         * a 200 body may carry {"noop":true}, etc - see agent_sync_protocol's HTTP
         * result handling; this bridge does not interpret the body, only carries it).
         * Format: HCRESULT:<session_number>:<result_code>:<body>
         *
         * session_id format is "<module>-<decimal_uint64>" so the numeric part is
         * everything after module_len + 1 (the '-'). The body is copied verbatim
         * after the second colon: the receiving parser only looks for the first two
         * colons, so a JSON body containing its own colons is never misread. */
        const size_t header_len = strlen(SYNC_ROUTES[i].header);
        const char *session_num = module + module_len + 1; /* points to numeric suffix */

        char prefix[64];
        int prefix_len = snprintf(prefix, sizeof(prefix), "HCRESULT:%s:%d:", session_num, result);
        size_t relayed_body_len = body_len;

        if (prefix_len <= 0 || (size_t)prefix_len >= sizeof(prefix)) {
            mdebug2("https_client: could not encode sync result for session '%s'; dropping it.",
                    session_id ? session_id : "?");
            return;
        }

        /* A module's local socket takes frames shorter than OS_MAXSTR. Keep that limit on every
         * platform; a larger answer reaches the module as no answer (code 0, no body). */
        if (header_len + (size_t)prefix_len + body_len >= OS_MAXSTR) {
            mwarn("https_client: the /stateful answer for session '%s' is too large to relay "
                  "(%zu bytes); relaying it as no answer.", session_id, body_len);
            prefix_len = snprintf(prefix, sizeof(prefix), "HCRESULT:%s:0:", session_num);
            relayed_body_len = 0;
        }

        const size_t payload_len = (size_t)prefix_len + relayed_body_len;

        char *framed = NULL;
        os_malloc(header_len + payload_len + 1, framed);
        memcpy(framed, SYNC_ROUTES[i].header, header_len);
        memcpy(framed + header_len, prefix, (size_t)prefix_len);
        if (relayed_body_len > 0) {
            memcpy(framed + header_len + (size_t)prefix_len, body, relayed_body_len);
        }
        framed[header_len + payload_len] = '\0';

        if (SYNC_ROUTES[i].syscheck) {
            ag_send_syscheck(framed, header_len + payload_len);
        } else {
            wmcom_send(framed, header_len + payload_len);
        }

        os_free(framed);
        return;
    }

    mdebug2("https_client: no sync route for module '%.*s'; dropping the result.",
            (int)module_len, module);
}

/* Names the module's connection states for the log The numeric
 * value is kept alongside the name by the caller. */
static const char *bridge_str_conn_state(int hc_state)
{
    switch (hc_state) {
    case HC_STATE_STOPPED:
        return "stopped";
    case HC_STATE_STARTING:
        return "starting";
    case HC_STATE_REGISTERED:
        return "registered";
    case HC_STATE_REJECTED:
        return "rejected";
    case HC_STATE_AUTH_ERROR:
        return "auth_error";
    default:
        return "unknown";
    }
}

static void bridge_on_state_change(int state, void *user_data)
{
    (void)user_data;
    mdebug1("https_client connection state -> %s (%d)", bridge_str_conn_state(state), state);
    w_agentd_state_update(UPDATE_STATUS, (void *)bridge_map_agent_status(state));

    /* Clears a producer lock that outlived whatever armed it: a successful
     * registration means the manager just acknowledged us, so anything still on
     * disk is stale. That covers the boot-time arm in AgentdStart() and a lock
     * left behind by an unclean exit -- on_producer_pause below cannot clear
     * the latter, since it only fires on a paused->running transition and each
     * run starts believing it has paused nothing. os_delwait() is idempotent. */
    if (state == HC_STATE_REGISTERED) {
        os_delwait();
    }
}

/* The reporters call these straight through (not via the task dispatcher): they
 * return a value, and the module frees the buffer after copying it. Collecting
 * is a fan-out over the component sockets, so it runs on the reporter's own
 * thread and cannot stall the other endpoints. */

static char *bridge_collect_config(void *user_data)
{
    (void)user_data;
    return w_agent_collect_config();
}

static char *bridge_collect_stats(void *user_data)
{
    (void)user_data;
    return w_agent_collect_stats();
}

/* Runs on the module thread that hit the condition, so it only records it and wakes
 * bridge_fatal_exit_thread(): exiting here would run the atexit w_https_client_stop() on a thread
 * the module's teardown has to join, which aborts. */
static void bridge_on_fatal(const char *reason, void *user_data)
{
    (void)user_data;

    w_mutex_lock(&g_https_client_fatal_lock);
    snprintf(g_https_client_fatal_reason, sizeof(g_https_client_fatal_reason), "%s", reason);
    g_https_client_fatal = true;
    w_cond_signal(&g_https_client_fatal_cond);
    w_mutex_unlock(&g_https_client_fatal_lock);
}

/* Stops the agent once the module reports a fatal condition, from a thread the module neither owns
 * nor joins, and whatever the main thread happens to be blocked on. Started only after hc_start()
 * succeeds: a configuration hc_start() rejects is left to w_https_client_start()'s caller, which
 * exits on its own. Not static: tests run it directly. */
void *bridge_fatal_exit_thread(void *arg)
{
    char reason[OS_SIZE_1024];

    (void)arg;

    w_mutex_lock(&g_https_client_fatal_lock);
    while (!g_https_client_fatal) {
        w_cond_wait(&g_https_client_fatal_cond, &g_https_client_fatal_lock);
    }
    snprintf(reason, sizeof(reason), "%s", g_https_client_fatal_reason);
    w_mutex_unlock(&g_https_client_fatal_lock);

    merror_exit("%s Exiting.", reason);
    return NULL;
}

#ifdef WIN32
static DWORD WINAPI bridge_fatal_exit_thread_win(LPVOID arg)
{
    bridge_fatal_exit_thread(arg);
    return 0;
}
#endif

/* Creates and starts the module, false (already logged) if either step fails. */
static bool bridge_create_and_start(const hc_config_t *config, const hc_callbacks_t *callbacks)
{
    g_https_client = hc_create(config, callbacks);
    if (!g_https_client) {
        merror("https_client: failed to create the client instance.");
        return false;
    }
    if (!hc_start(g_https_client)) {
        merror("https_client: failed to start (configuration rejected).");
        hc_destroy(g_https_client);
        g_https_client = NULL;
        return false;
    }

    return true;
}

/* The pause line for each cause: only HC_PAUSE_UNREACHABLE means the manager
 * did not answer, so the answered refusals must not be logged as "unreachable". */
static const char *bridge_pause_message(hc_pause_cause_t cause)
{
    switch (cause) {
    case HC_PAUSE_CREDENTIAL_REJECTED:
        return SERVER_CRED_REJECTED;
    case HC_PAUSE_VERSION_REJECTED:
        return SERVER_VERSION_REJECTED;
    case HC_PAUSE_FORBIDDEN:
        return SERVER_FORBIDDEN;
    case HC_PAUSE_UNREACHABLE:
    case HC_PAUSE_NONE:
    default:
        return SERVER_UNAV;
    }
}

/* The cause of the pause being lifted, for the release line: the manager answered all along in
 * every pause but an unreachable one, so "reachable again" would be wrong there. Written and read
 * only on the module's dispatcher thread, which runs these callbacks one at a time. */
static hc_pause_cause_t g_bridge_pause_cause = HC_PAUSE_NONE;

/* An hour between two WARNINGs for the same cause within one pause. */
#define BRIDGE_PAUSE_REMINDER_SECONDS 3600

/* When each cause of the current pause was last logged as a WARNING. One slot per cause, so two
 * that alternate (managers in different states behind a load balancer) are each logged once an hour
 * rather than every time the other one comes back. Same thread as g_bridge_pause_cause; cleared with
 * it, so a new pause is always reported at once. */
static struct {
    bool logged;
    time_t at;
} g_bridge_pause_note[HC_PAUSE_FORBIDDEN + 1];

static void bridge_pause_reset(void)
{
    g_bridge_pause_cause = HC_PAUSE_NONE;
    memset(g_bridge_pause_note, 0, sizeof(g_bridge_pause_note));
}

/* Whether this cause is due a WARNING now, taking its slot if so. */
static bool bridge_pause_is_due(hc_pause_cause_t cause)
{
    if ((int)cause <= HC_PAUSE_NONE || (int)cause > HC_PAUSE_FORBIDDEN) {
        return true;
    }

    const time_t now = time(NULL);

    /* A clock that went back counts as an hour gone by rather than holding the reminder off. */
    if (g_bridge_pause_note[cause].logged && now >= g_bridge_pause_note[cause].at &&
        now - g_bridge_pause_note[cause].at < BRIDGE_PAUSE_REMINDER_SECONDS) {
        return false;
    }

    g_bridge_pause_note[cause].logged = true;
    g_bridge_pause_note[cause].at = now;
    return true;
}

static void bridge_on_producer_pause(bool paused, hc_pause_cause_t cause, const char *reason, void *user_data)
{
    (void)user_data;

    if (paused) {
        const char *message = bridge_pause_message(cause);

        g_bridge_pause_cause = cause;

        const bool has_reason = reason && *reason;

        if (bridge_pause_is_due(cause)) {
            mwarn("%s%s%s", message, has_reason ? " Reason: " : "", has_reason ? reason : "");
        } else {
            mdebug1("%s%s%s", message, has_reason ? " Reason: " : "", has_reason ? reason : "");
        }
        os_setwait();
        w_agentd_state_update(UPDATE_STATUS, (void *) GA_STATUS_NACTIVE);
    } else {
        const bool answered = g_bridge_pause_cause == HC_PAUSE_CREDENTIAL_REJECTED ||
                              g_bridge_pause_cause == HC_PAUSE_VERSION_REJECTED ||
                              g_bridge_pause_cause == HC_PAUSE_FORBIDDEN;

        bridge_pause_reset();
        minfo("%s", answered ? SERVER_ACCEPTED : SERVER_UP);
        os_delwait();
        w_agentd_state_update(UPDATE_STATUS, (void *) GA_STATUS_ACTIVE);
    }
}

/* Occupancy thresholds the module reports against, so the log lines can quote
 * them as buffer.c did. Filled by bridge_build_config(). */
static int g_buffer_warn_level = 90;
static int g_buffer_normal_level = 70;

/* The wazuh-agent.buffer occupancy event (manager flood rules 202-205), moved
 * here from buffer.c. It used to bypass the ring it reported on; the accumulator
 * is the only route out now, so a report can itself be dropped while the
 * accumulator is full -- the mwarn below always reaches the agent log. */
static void bridge_send_buffer_status_event(const char *action, int severity)
{
    char msg[OS_MAXSTR];
    cJSON *event = cJSON_CreateObject();
    cJSON_AddStringToObject(event, "event.module", "wazuh-agent");
    cJSON_AddStringToObject(event, "event.category", "change");
    cJSON_AddStringToObject(event, "event.dataset", "wazuh-agent.buffer");
    cJSON_AddNumberToObject(event, "event.severity", severity);
    cJSON_AddStringToObject(event, "event.action", action);
    char *json_str = cJSON_PrintUnformatted(event);
    cJSON_Delete(event);
    snprintf(msg, OS_MAXSTR, "%c:%s:%s", LOCALFILE_MQ, "wazuh-agent", json_str);
    os_free(json_str);
    w_https_client_submit_event(msg, strlen(msg));
}

/* Reports the accumulator's occupancy exactly as the legacy leaky bucket
 * reported the ring it replaced (client-agent/src/buffer.c): the same log lines
 * and the same wazuh-agent.buffer state event, so the manager-side flood rules
 * keep firing now that the accumulator is what fills up. */
static void bridge_on_buffer_level(int level, void *user_data)
{
    (void)user_data;

    switch (level) {
    case HC_BUFFER_WARNING:
        mwarn(WARN_BUFFER, g_buffer_warn_level);
        bridge_send_buffer_status_event("warning", 1);
        break;

    case HC_BUFFER_FULL:
        mwarn(FULL_BUFFER);
        bridge_send_buffer_status_event("full", 2);
        break;

    case HC_BUFFER_FLOOD:
        mwarn(FLOODED_BUFFER);
        bridge_send_buffer_status_event("flooded", 3);
        break;

    case HC_BUFFER_NORMAL:
        mdebug1(NORMAL_BUFFER, g_buffer_normal_level);
        bridge_send_buffer_status_event("normal", 0);
        break;

    default:
        mdebug2("https_client: unknown buffer level %d.", level);
        break;
    }
}

/* Host metadata source for the /control Notify. Pulled fresh each Notify from
 * the shared metadata_provider (hostname/architecture/os.*). Writes an empty
 * string when metadata is not yet available, so the module omits the host
 * block. The agent IP is NOT sourced here: on the HTTPS agent there is no live
 * manager socket (agt->sock is permanently -1), so the module adds host.ip from
 * the actual connection (CURLINFO_LOCAL_IP) instead. Runs on the module's
 * control thread; a shared-memory read, fast and non-blocking. */
static void bridge_on_collect_host(char *json_out, size_t cap, void *user_data)
{
    (void)user_data;

    if (json_out == NULL || cap == 0) {
        return;
    }

    json_out[0] = '\0';

    agent_metadata_t metadata = {0};

    if (metadata_provider_get(&metadata) != 0) {
        mdebug2("https_client: host metadata not available yet; sending Notify without host.");
        return;
    }

    cJSON *host = cJSON_CreateObject();

    if (host == NULL) {
        metadata_provider_free_metadata(&metadata);
        return;
    }

    if (metadata.hostname[0]) {
        cJSON_AddStringToObject(host, "hostname", metadata.hostname);
    }
    if (metadata.architecture[0]) {
        cJSON_AddStringToObject(host, "architecture", metadata.architecture);
    }

    cJSON *os = cJSON_CreateObject();
    if (metadata.os_name[0]) {
        cJSON_AddStringToObject(os, "name", metadata.os_name);
    }
    if (metadata.os_version[0]) {
        cJSON_AddStringToObject(os, "version", metadata.os_version);
    }
    if (metadata.os_platform[0]) {
        cJSON_AddStringToObject(os, "platform", metadata.os_platform);
    }
    if (metadata.os_type[0]) {
        cJSON_AddStringToObject(os, "type", metadata.os_type);
    }
    cJSON_AddItemToObject(host, "os", os);

    char *printed = cJSON_PrintUnformatted(host);
    if (printed) {
        snprintf(json_out, cap, "%s", printed);
        os_free(printed);
    }

    cJSON_Delete(host);
    metadata_provider_free_metadata(&metadata);
}

/* Metadata strings are raw bytes: a hostname in a legacy code page, or a value
 * cut mid-character into its char[256]. The module parses this JSON strictly,
 * and one ill-formed byte would drop the whole block, groups included, so the
 * bad bytes are removed here and only that value changes. */
static cJSON *bridge_utf8_string(const char *value)
{
    if (w_utf8_valid(value)) {
        return cJSON_CreateString(value);
    }

    char *filtered = w_utf8_filter(value, false);
    cJSON *item = cJSON_CreateString(filtered);
    os_free(filtered);
    return item;
}

/* Host metadata source for the /stateless H line. Pulled fresh from the same
 * shared metadata_provider as bridge_on_collect_host() above, but as its own
 * callback (not a reuse) so this endpoint's shape can grow without touching
 * Notify's already-shipped contract.
 *
 * Shape (agent.name/version/groups/host.{architecture,hostname,os.*},
 * cluster.{name}) mirrors EXACTLY what the legacy manager's own
 * append_header() (remoted/src/secure.c) already builds and indexes today --
 * not a new design. The indexer's wazuh.* mapping is strict_allow_templates
 * (unmapped paths are rejected, not ignored), so groups/host/os MUST nest
 * under agent as shown here, not as siblings of it: that shape is what the
 * mapping is actually built for. cluster.name here is the exact same
 * metadata.cluster_name that feeds the Start table's cluster_name
 * on /stateful, so the two transports can never disagree on cluster identity.
 * Writes an empty string when metadata is not yet available, so the module
 * falls back to an H line carrying only agent.id. Runs on the module's
 * stateless sender thread, once per flush (not per event), and on its reporter
 * thread on every tick; a shared-memory read, fast and non-blocking. Readers
 * never block each other, and one that overlaps a writer gets "not available"
 * rather than a mixed record (metadata_provider_get()'s seqlock). */
static void bridge_on_collect_stateless_host(char *json_out, size_t cap, void *user_data)
{
    (void)user_data;

    if (json_out == NULL || cap == 0) {
        return;
    }

    json_out[0] = '\0';

    agent_metadata_t metadata = {0};

    if (metadata_provider_get(&metadata) != 0) {
        mdebug2("https_client: agent metadata not available yet; /stateless H line and reports carry only the agent id.");
        return;
    }

    cJSON *root = cJSON_CreateObject();

    if (root == NULL) {
        metadata_provider_free_metadata(&metadata);
        return;
    }

    cJSON *agent = cJSON_CreateObject();
    cJSON_AddItemToObject(root, "agent", agent);

    if (metadata.agent_name[0]) {
        cJSON_AddItemToObject(agent, "name", bridge_utf8_string(metadata.agent_name));
    }
    if (metadata.agent_version[0]) {
        cJSON_AddItemToObject(agent, "version", bridge_utf8_string(metadata.agent_version));
    }

    if (metadata.groups_count > 0 && metadata.groups != NULL) {
        cJSON *groups = cJSON_CreateArray();
        for (size_t i = 0; i < metadata.groups_count; i++) {
            if (metadata.groups[i] != NULL) {
                cJSON_AddItemToArray(groups, bridge_utf8_string(metadata.groups[i]));
            }
        }
        cJSON_AddItemToObject(agent, "groups", groups);
    }

    cJSON *host = cJSON_CreateObject();
    cJSON_AddItemToObject(agent, "host", host);

    if (metadata.architecture[0]) {
        cJSON_AddItemToObject(host, "architecture", bridge_utf8_string(metadata.architecture));
    }
    if (metadata.hostname[0]) {
        cJSON_AddItemToObject(host, "hostname", bridge_utf8_string(metadata.hostname));
    }

    cJSON *os = cJSON_CreateObject();
    if (metadata.os_name[0]) {
        cJSON_AddItemToObject(os, "name", bridge_utf8_string(metadata.os_name));
    }
    if (metadata.os_version[0]) {
        cJSON_AddItemToObject(os, "version", bridge_utf8_string(metadata.os_version));
    }
    if (metadata.os_platform[0]) {
        cJSON_AddItemToObject(os, "platform", bridge_utf8_string(metadata.os_platform));
    }
    if (metadata.os_type[0]) {
        cJSON_AddItemToObject(os, "type", bridge_utf8_string(metadata.os_type));
    }
    cJSON_AddItemToObject(host, "os", os);

    cJSON *cluster = cJSON_CreateObject();
    if (metadata.cluster_name[0]) {
        cJSON_AddItemToObject(cluster, "name", bridge_utf8_string(metadata.cluster_name));
    }
    cJSON_AddItemToObject(root, "cluster", cluster);

    char *printed = cJSON_PrintUnformatted(root);
    if (printed) {
        snprintf(json_out, cap, "%s", printed);
        os_free(printed);
    }

    cJSON_Delete(root);
    metadata_provider_free_metadata(&metadata);
}

/* Maps the agent config parser's verification_mode enum onto the module
 * ABI's hc_verify_mode_t. The two are defined in independent headers with
 * matching values by convention (both documented "FULL is 0, fails closed");
 * an explicit switch (instead of relying on the numeric coincidence) keeps
 * that convention from silently breaking if either enum is reordered. */
static int bridge_map_verify_mode(int agent_verify_mode)
{
    switch (agent_verify_mode) {
    case AGENT_VERIFY_CERT:
        return HC_VERIFY_CERT;
    case AGENT_VERIFY_NONE:
        return HC_VERIFY_NONE;
    case AGENT_VERIFY_SYSTEM:
        return HC_VERIFY_SYSTEM;
    case AGENT_VERIFY_UNSET:
        // ClientConf() always resolves this to full, certificate or system before returning;
        // reaching here means some other path built agt->ssl without going through that
        // resolution step. Fail closed the same as an unrecognized value would, but say
        // so loudly instead of silently blending into the FULL default below.
        merror("https_client: verification_mode was still UNSET when the transport config was "
               "built; defaulting to 'full'. This should never happen -- ClientConf() is supposed "
               "to resolve it first.");
        return HC_VERIFY_FULL;
    case AGENT_VERIFY_FULL:
    default:
        return HC_VERIFY_FULL;
    }
}

/* The `wazuh-agent+jwt` key rule (settled by the manager's own keystore and
 * the shared JwtKeyDecoder): client.keys' raw_key is exactly 64 lowercase hex
 * characters, decoded verbatim into the 32-byte HS256 key. The module's key
 * provider re-derives the same check lazily at signing time (so a bad key
 * never crashes anything), but that means a misconfigured key otherwise fails
 * every request silently forever with no startup error. Validate it here so a
 * broken client.keys is caught once, loudly, at start. */
static bool bridge_key_is_valid(const char *raw_key)
{
    if (!raw_key) {
        return false;
    }

    if (strlen(raw_key) != 64) {
        return false;
    }

    for (size_t i = 0; i < 64; i++) {
        const char c = raw_key[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }

    return true;
}

/* Fills the transport-only fields of a hc_config_t from the parsed
 * <manager>/<ssl> block (agt->server, agt->ssl) -- everything hc_enroll()
 * needs (#38465) and nothing more: no identity (agent_id/agent_key, which an
 * enrolling agent has neither yet) and none of the full-client-only fields
 * (batch/stats/buffer ladder/sync_socket_path/config_checksum) bridge_build_
 * config() also sets below. Shared by bridge_build_config() and
 * w_https_client_enroll(), so /enroll and every other endpoint dial the same
 * server/TLS material by construction, never two independently-built configs. */
static void bridge_build_transport_config(hc_config_t *config)
{
    memset(config, 0, sizeof(*config));

    if (agt->server && agt->server[0].rip) {
        strncpy(config->server_host, agt->server[0].rip, sizeof(config->server_host) - 1);
        config->server_port = (uint16_t)agt->server[0].port;
        /* #38624: the IPv6 zone id, already resolved to a numeric scope by the config
         * parser, so a link-local manager address is dialed on the right interface. */
        config->server_scope_id = agt->server[0].scope_id;

        /* #38492: shared with w_https_client_enroll() via this same function,
         * so the /enroll request target gets the configured <endpoint> path
         * segment exactly like every other request. */
        if (agt->server[0].endpoint) {
            strncpy(config->server_endpoint, agt->server[0].endpoint, sizeof(config->server_endpoint) - 1);
        }
    }

    config->verify_mode = bridge_map_verify_mode(agt->ssl.verification_mode);
    if (agt->ssl.certificate_authorities) {
        strncpy(config->ca_path, agt->ssl.certificate_authorities, sizeof(config->ca_path) - 1);
    }

    /* verify_mode=system's local-anchor fallback (#39123): handed over unconditionally on
     * openability, exactly like w_agent_resolve_ssl_posture() treats the same file for the
     * full/certificate anchor default -- deeper validation is the same job CurlPerformer
     * already does at the actual handshake, not this bridge's. Left empty for every other
     * verify_mode, since the module only ever reads it under 'system' (moduleConfig.cpp,
     * curlPerformer.cpp). */
    if (config->verify_mode == HC_VERIFY_SYSTEM && w_is_file(AGENT_ANCHOR_CA)) {
        strncpy(config->system_fallback_ca_path, AGENT_ANCHOR_CA, sizeof(config->system_fallback_ca_path) - 1);
    }
    if (agt->ssl.certificate) {
        strncpy(config->client_cert, agt->ssl.certificate, sizeof(config->client_cert) - 1);
    }
    if (agt->ssl.key) {
        strncpy(config->client_key, agt->ssl.key, sizeof(config->client_key) - 1);
    }
    if (agt->ssl.ciphers) {
        strncpy(config->ciphers, agt->ssl.ciphers, sizeof(config->ciphers) - 1);
    }

    /* internal_options.conf toggle, not a <client> XML setting -- request-
     * body compression is an opt-in tuning knob, not user-facing config.
     * getDefine_Int_default (not getDefine_Int) so a missing key defaults to
     * on instead of aborting the agent. */
    config->https_compression_enabled = (bool)getDefine_Int_default("agent", "https_compression_enabled", 0, 1, 1);

    /* /enroll only, hence here and not with the other timeouts. */
    config->enroll_timeout_ms = w_enrollment_timeout_ms();
}

/* Builds the full module config: the transport half above, plus the
 * already-parsed client.keys entry and the full-client-only fields (batch,
 * periodic reporters, buffer ladder, sync intake, config checksum). Returns
 * false (config left unusable) when the signing key fails validation; the
 * caller must not start the client in that case. */
static bool bridge_build_config(hc_config_t *config)
{
    bridge_build_transport_config(config);

    const char *raw_key = (keys.keyentries && keys.keyentries[0]) ? keys.keyentries[0]->raw_key : NULL;
    /* The NULL test is redundant with bridge_key_is_valid()'s own, and is here
     * so it is visible at the point of use: the static analyzer does not inline
     * the validator (its hex loop exhausts the inlining budget), so without a
     * local test it explores a path where the key is NULL and reports the
     * strncpy() below, plus the keys.keyentries[0]->id read above it. */
    if (raw_key == NULL || !bridge_key_is_valid(raw_key)) {
        /* keys.keysize == 0 means "never enrolled" (start_agent_prepare()
         * blocks on enrollment before this ever runs, so this should not be
         * reachable in practice -- kept as defense-in-depth against a future
         * ordering regression). A non-zero keysize with an invalid raw_key is
         * a genuinely corrupt client.keys, worth an ERROR. */
        if (keys.keysize == 0) {
            mdebug1("https_client: not enrolled yet (no client.keys); deferring start.");
        } else {
            merror("https_client: agent key is missing or is not a valid HS256 key "
                   "(expected exactly 64 lowercase hex characters); refusing to start.");
        }
        return false;
    }
    if (keys.keyentries[0]->id) {
        strncpy(config->agent_id, keys.keyentries[0]->id, sizeof(config->agent_id) - 1);
    }
    strncpy(config->agent_key, raw_key, sizeof(config->agent_key) - 1);

    config->notify_interval_s = (uint32_t)agt->notify_time;
    strncpy(config->version, __wazuh_version, sizeof(config->version) - 1);

    /* <client><batch>: the /stateless payload limit and flush window. <interval>
     * defaults to its effective value (10 s) in ClientConf(), so this copy is never
     * zero; <size> is left at zero when unset and the module applies the same
     * DEFAULT_BATCH_SIZE_BYTES the rest of the agent expands it to.
     * buffer_cap_multiplier has no configuration surface yet, so the accumulator
     * keeps its own 4x default. */
    config->batch_size_bytes = (uint64_t)agt->batch.size;
    config->batch_interval_ms = (uint32_t)(agt->batch.interval * 1000);

    /* <client><stats_report>/<config_report>: the two periodic pushes (#37843),
     * independent of each other. <stats_report> is off unless configured;
     * <config_report> is on by default. Both intervals also default to their
     * effective value (60 s / 3600 s) in ClientConf(), so this copy is never
     * actually zero in practice -- the module's own zero-means-unset fallback
     * (moduleConfig.cpp) stays only as a defensive floor. */
    config->stats_enabled = agt->stats_report.enabled;
    config->stats_interval_s = (uint32_t)agt->stats_report.interval;
    config->config_report_enabled = agt->config_report.enabled;
    config->config_report_interval_s = (uint32_t)agt->config_report.interval;

    /* Connection timing contract (#38284). Every value below used to be a
     * compile-time constant the bridge never populated, so the agreed
     * agent<->manager defaults could only be changed by rebuilding. They are
     * internal options now; getDefine_Int_default() keeps the module's own
     * fallback reachable, so a stripped internal_options.conf cannot stop the
     * agent from starting (getDefine_Int would merror_exit instead).
     *
     * The module reads 0 as "use my default", and the defaults below are the
     * same numbers, so an unset option and an explicit default agree. */
    config->request_timeout_ms =
        (uint32_t)getDefine_Int_default("agent", "https_request_timeout", 1000, 600000, 10000);
    config->stateful_timeout_ms =
        (uint32_t)getDefine_Int_default("agent", "https_stateful_timeout", 1000, 3600000, 90000);
    config->backoff_base_ms = (uint32_t)getDefine_Int_default("agent", "https_backoff_base", 100, 60000, 1000);
    config->backoff_cap_ms = (uint32_t)getDefine_Int_default("agent", "https_backoff_cap", 1000, 3600000, 60000);
    config->rejected_retry_interval_s =
        (uint32_t)getDefine_Int_default("agent", "https_rejected_retry_interval", 1, 86400, 60);
    config->unknown_agent_retry_ms =
        (uint32_t)getDefine_Int_default("agent", "https_unknown_agent_retry", 1000, 600000, 30000);
    config->wpk_max_download_bytes =
        (uint64_t)getDefine_Int_default("agent", "https_wpk_max_download_bytes", 1048576, 2147483647, 209715200);

    /* Per-stream retry budgets: TOTAL tries, so 1 means "never retry". A step's
     * worst case is roughly attempts x its timeout plus the jittered backoff
     * between them, which is what has to stay inside the manager's own
     * deadlines -- raise these together with the timeouts above, not alone. */
    config->control_max_attempts = (uint32_t)getDefine_Int_default("agent", "https_control_attempts", 1, 64, 4);
    config->stateless_max_attempts = (uint32_t)getDefine_Int_default("agent", "https_stateless_attempts", 1, 64, 5);
    config->stateful_max_attempts = (uint32_t)getDefine_Int_default("agent", "https_stateful_attempts", 1, 64, 5);
    config->download_max_attempts = (uint32_t)getDefine_Int_default("agent", "https_download_attempts", 1, 64, 2);
    config->producer_pause_threshold =
        (uint32_t)getDefine_Int_default("agent", "https_producer_pause_threshold", 1, 1000, 2);

    /* How long /control tasks wait for the agent to be ready for them, and how
     * long a new shared configuration waits for them before it is applied
     * anyway. The default covers a remote_upgrade's WPK download at its worst
     * (download attempts x stateful timeout, plus backoff) and the upgrade
     * module's own reply. */
    config->config_defer_max_s =
        (uint32_t)getDefine_Int_default("agent", "https_config_defer_max", 60, 3600, 300);

    /* Occupancy ladder: the same internal options the legacy client buffer
     * read, so tuned thresholds keep working. */
    g_buffer_warn_level = getDefine_Int("agent", "warn_level", 1, 100);
    g_buffer_normal_level = getDefine_Int("agent", "normal_level", 0, g_buffer_warn_level - 1);
    config->buffer_warn_level = (uint32_t)g_buffer_warn_level;
    config->buffer_normal_level = (uint32_t)g_buffer_normal_level;
    config->buffer_flood_tolerance_s = (uint32_t)getDefine_Int("agent", "tolerance", 0, 600);

    /* Bug found during real-package validation: this used to be
     * getsharedfiles() (client-agent/src/notify.c), which is an MD5 (OS_MD5_File) -- the legacy
     * merged_sum format. config->config_checksum seeds ConfigHashState's initial value
     * (httpsClientFacade.cpp: m_configHash(m_config.configChecksum)), which is compared
     * byte-for-byte against the manager-reported agent.config_hash on every Notify
     * (controlStream.cpp's maybeDownloadConfig()) -- and that value is a SHA-256 ("SHA256 hash
     * of group configuration" per the manager's own contract; confirmed against configFetcher.cpp/digest.hpp,
     * which verify downloads the same way). An MD5 hex string can never equal a SHA-256 hex
     * string, so seeding this from the MD5 guaranteed a mismatch on literally every comparison
     * against this seed, not just the first one -- and while the module's own optimistic
     * ConfigHashState::set() after a successful download corrects this in memory for the
     * lifetime of one https_client instance, this seed is what a FRESH instance starts from
     * every time one is created. On a platform where a config-triggered reload actually restarts
     * the whole agent process (observed as a real, repeated infinite-restart regression on
     * Windows during validation -- Linux's wazuh-control reload explicitly excludes wazuh-agentd
     * from the daemons it restarts, but that exclusion is not guaranteed on every platform/path),
     * every fresh instance reseeds from this same permanently-mismatching MD5 value, so every
     * Notify after every restart looks like "config changed" again, forever, even though the
     * on-disk config never actually changed after the first real download.
     *
     * Fixed by seeding from a SHA-256 of the same file instead, computed the same way the module
     * itself verifies a download (raw bytes, no text-mode newline translation -- OS_BINARY, not
     * OS_TEXT, matching digest.cpp's std::fopen(path, "rb")): once a real download has actually
     * landed the correct bytes on disk, a freshly (re)computed local hash now compares in the
     * SAME hash space the manager uses, so it can actually match and stop forcing a redundant
     * re-download/reload every Notify cycle. A missing/unreadable local merged.mg still seeds an
     * empty checksum (OS_SHA256_File's own failure path; config_checksum was already
     * zero-filled by this function's memset above), which still can never equal a real
     * manager-advertised hash -- preserving the original, correct first-boot behavior (force
     * exactly one bootstrap download when there is nothing meaningful on disk yet). */
    os_sha256 config_sha256;
    if (OS_SHA256_File(SHAREDCFG_FILE, config_sha256, OS_BINARY) == 0) {
        strncpy(config->config_checksum, config_sha256, sizeof(config->config_checksum) - 1);
    }

    /* Seeds CaPublicationState the same way: the publication recorded in the trust store the
     * agent is about to verify against, read from the same path the transport will hand libcurl
     * so the two can never disagree about which file is meant. Read fresh here rather than
     * cached, because a fresh module instance is exactly the moment a bundle adopted by the
     * previous one has to be picked up.
     *
     * W_CA_PUBLICATION_UNKNOWN for a store carrying none -- a bootstrapped anchor, one placed
     * out of band, or one written before #39321 -- which is what makes the agent re-anchor on
     * the first publication the manager advertises instead of never updating again. */
    config->ca_publication = w_ca_publication_read(config->ca_path);

    /* A published bundle may replace the trust store only when that store is the anchor this
     * agent installed and owns. w_agent_resolve_ssl_posture() injects AGENT_ANCHOR_CA as the
     * default <certificate_authorities>, so the ordinary agent compares equal here and refreshes
     * as intended.
     *
     * An operator who configured their own path does not. Writing a manager's bundle into a file
     * they manage would be a surprise at best; in the usual case -- a root-owned path outside
     * etc/certs, which the agent cannot replace after the privilege drop -- every attempt would
     * fail, and the agent would keep asking for a publication it can never adopt. Declining up
     * front costs that operator nothing they had: their CA is exactly what they put there. */
    config->ca_refresh_allowed = bridge_ca_path_is_the_agent_anchor(config->ca_path);

    if (!config->ca_refresh_allowed && config->ca_path[0] != '\0') {
        minfo("https_client: '%s' is not the agent's own trust anchor, so a CA bundle published "
              "by the manager will not replace it.", config->ca_path);
    }

    /* Stateful sync sessions arrive on a separate STREAM socket so a whole
     * (multi-MB) session bypasses the 64 KB DGRAM event queue; the module
     * streams it to disk and then to /stateful. Stateless events keep using
     * the DGRAM queue. Producers connect via sendSyncSession().
     *
     * Windows has no local socket intake at all (modules run in-process and
     * deliver a session directly via bridge_submit_sync_session() below,
     * registered as agent_sync_protocol's in-process sender) -- leaving this
     * path empty here skips SyncIntake::start() entirely, instead of always
     * attempting and always failing it (SyncIntake's own Windows stub is an
     * intentional no-op, not a real bind failure). */
#ifndef WIN32
    strncpy(config->sync_socket_path, SYNCQUEUE, sizeof(config->sync_socket_path) - 1);
#endif

    return true;
}

#ifdef WIN32
/* In-process /stateful session sender for agent_sync_protocol's Windows stub
 * (SyncSocketTransport has no local socket to connect to there). Registered via
 * asp_set_session_sender() right after hc_start() succeeds below, deregistered before
 * hc_destroy() in w_https_client_stop() -- same lock discipline as
 * w_https_client_submit_event(), since both submit into the same running instance. */
static bool bridge_submit_sync_session(const char *session_id, const uint8_t *buffer, size_t length)
{
    if (session_id == NULL) {
        return false;
    }

    bool ok = false;

    w_mutex_lock(&g_https_client_lock);

    if (g_https_client != NULL && !g_https_client_stopping) {
        ok = hc_submit_sync_session(g_https_client, session_id, buffer, length);
    }

    w_mutex_unlock(&g_https_client_lock);

    return ok;
}
#endif

/* client-agent/src/main.c already refused to start the daemon at all
 * (merror + mlerror_exit, a hard exit) unless agt->server[0] carries a
 * validated address; the port always has a default (DEFAULT_HTTPS_REMOTE_PORT)
 * when unspecified. That leaves address/port covered, but bridge_build_config()
 * below still validates the rest of the transport config (e.g. the backoff
 * base/cap pair), so this can still fail here and the caller must check. */
bool w_https_client_start(void)
{
    minfo("https_client: starting.");

    w_mutex_lock(&g_https_client_lock);
    g_https_client_stopping = false;
    w_mutex_unlock(&g_https_client_lock);

    w_mutex_lock(&g_https_client_fatal_lock);
    g_https_client_fatal = false;
    w_mutex_unlock(&g_https_client_fatal_lock);

    // A fresh client downloads and validates the configuration on its own.
    bridge_rejected_config_hash[0] = '\0';
    bridge_rejected_config_warned_at = 0;

    hc_config_t config;
    if (!bridge_build_config(&config)) {
        return false; /* bridge_build_config already logged the reason. */
    }

    hc_callbacks_t callbacks;
    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.log = mtLoggingFunctionsWrapper;
    callbacks.on_fatal = bridge_on_fatal;
    callbacks.on_startup_result = bridge_on_startup_result;
    callbacks.on_reenroll_required = bridge_on_reenroll_required;
    callbacks.on_task = bridge_on_task;
    callbacks.check_and_record_task = bridge_check_and_record_task;
    callbacks.task_readiness = bridge_task_readiness;
    callbacks.config_apply_blocker = bridge_config_apply_blocker;
    callbacks.release_gate_for_tasks = bridge_release_gate_for_tasks;
    callbacks.vd_offset_observe = bridge_vd_offset_observe;
    callbacks.vd_offset_clear_pending = bridge_vd_offset_clear_pending;
    callbacks.on_remote_upgrade_ready = bridge_on_remote_upgrade_ready;
    callbacks.on_task_failed = bridge_on_task_failed;
    callbacks.on_manager_config_hash = bridge_on_manager_config_hash;
    callbacks.on_agent_groups = bridge_on_agent_groups;
    callbacks.on_ca_bundle = bridge_on_ca_bundle;
    callbacks.on_config_downloaded = bridge_on_config_downloaded;
    callbacks.on_sync_response = bridge_on_sync_response;
    callbacks.on_state_change = bridge_on_state_change;
    callbacks.on_buffer_level = bridge_on_buffer_level;
    callbacks.collect_stats = bridge_collect_stats;
    callbacks.collect_config = bridge_collect_config;
    callbacks.on_collect_host = bridge_on_collect_host;
    callbacks.on_collect_stateless_host = bridge_on_collect_stateless_host;
    callbacks.on_producer_pause = bridge_on_producer_pause;

#ifndef WIN32
    /* Every module thread, and any thread one of them starts, inherits this mask, so a stop signal
     * is always handled on an agent thread: its handler exit()s, and the atexit teardown then has
     * to join the module's threads. */
    sigset_t stop_signals;
    sigset_t previous_mask;
    sigemptyset(&stop_signals);
    sigaddset(&stop_signals, SIGTERM);
    sigaddset(&stop_signals, SIGINT);
    sigaddset(&stop_signals, SIGQUIT);
    sigaddset(&stop_signals, SIGALRM);
    pthread_sigmask(SIG_BLOCK, &stop_signals, &previous_mask);
#endif

    const bool started = bridge_create_and_start(&config, &callbacks);

#ifndef WIN32
    pthread_sigmask(SIG_SETMASK, &previous_mask, NULL);
#endif

    if (!started) {
        return false;
    }

#ifdef WIN32
    w_create_thread(NULL, 0, bridge_fatal_exit_thread_win, NULL, 0, NULL);
    asp_set_session_sender(bridge_submit_sync_session);
#else
    w_create_thread(bridge_fatal_exit_thread, NULL);
#endif

    return true;
}

void w_https_client_stop(void)
{
    /* Set the flag under the lock so it is mutually exclusive with the re-
     * enroll thread's key reload: we either block behind an in-flight
     * hc_set_agent_identity() (which finishes on the still-valid handle before we
     * continue) or set the flag before the thread checks it (so it abandons
     * without touching the handle). Only then is it safe to destroy. */
    w_mutex_lock(&g_https_client_lock);
    g_https_client_stopping = true;
    w_mutex_unlock(&g_https_client_lock);

#ifdef WIN32
    /* Deregister before destroying the handle: any sender call already past this point but
     * still waiting on g_https_client_lock will see g_https_client_stopping above and bail
     * without touching a (possibly by-then-destroyed) handle. */
    asp_set_session_sender(NULL);
#endif

    if (g_https_client) {
        hc_destroy(g_https_client); /* Implies stop + join. */
        g_https_client = NULL;
    }

    /* After the join: no callback is left to race. A client started again starts unpaused. */
    bridge_pause_reset();
}

void w_https_client_notify_config_reload_completed(void)
{
    /* Hold the lock across the read+call, same as w_https_client_submit_event(): without it,
     * w_https_client_stop() running on another thread could destroy the handle between our
     * read of g_https_client and the hc_notify_now() call below. */
    w_mutex_lock(&g_https_client_lock);

    if (g_https_client != NULL && !g_https_client_stopping) {
        hc_notify_now(g_https_client);
    }

    w_mutex_unlock(&g_https_client_lock);
}

int w_https_client_submit_event(const char *frame, size_t length)
{
    if (frame == NULL || length == 0) {
        return -1;
    }

    int retval = -1;

    /* Hold the lock across the submit so the handle cannot be destroyed under
     * us: w_https_client_stop() must take this same lock to flag stopping
     * before it calls hc_destroy(), so while we hold it the handle stays valid.
     * hc_submit_event() only appends to the accumulator, so the section is short. */
    w_mutex_lock(&g_https_client_lock);

    const bool running = g_https_client != NULL && !g_https_client_stopping;

    if (running) {
        retval = hc_submit_event(g_https_client, (const uint8_t *)frame, length) ? 0 : -1;
    }

    w_mutex_unlock(&g_https_client_lock);

    /* Mirrors buffer.c's own drop trace, outside the lock: the accumulator is
     * full and applied drop-newest, exactly as the leaky bucket used to. */
    if (running && retval != 0) {
        mdebug2("https_client: unable to store new packet: buffer is full.");
    }

    return retval;
}

/* Handle-less by design (#38465): does not take g_https_client_lock and does
 * not touch it, because it never reads or writes that handle. Safe to call
 * whether the full client is running (re-enroll, from bridge_reenroll_thread())
 * or does not exist yet (first boot, from start_agent.c, before
 * w_https_client_start() ever runs). */
bool w_https_client_enroll(const char *body_json, const char *password, const char *enroll_kid,
                           const char *enroll_key_hex, hc_enroll_result_t *result)
{
    hc_config_t config;
    bridge_build_transport_config(&config);

    hc_enroll_request_t request;
    memset(&request, 0, sizeof(request));

    if (body_json) {
        strncpy(request.body_json, body_json, sizeof(request.body_json) - 1);
    }
    if (password) {
        strncpy(request.password, password, sizeof(request.password) - 1);
    }

    /* Both or neither: the module mints the keyed bearer only when it has a `kid` AND a key, and
     * half a credential would silently fall through to the password instead (#39064). */
    if (enroll_kid && enroll_key_hex) {
        strncpy(request.enroll_kid, enroll_kid, sizeof(request.enroll_kid) - 1);
        strncpy(request.enroll_key_hex, enroll_key_hex, sizeof(request.enroll_key_hex) - 1);
    }

    request.log = mtLoggingFunctionsWrapper;

    return hc_enroll(&config, &request, result);
}
