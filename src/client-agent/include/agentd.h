/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef AGENTD_H
#define AGENTD_H

#include "shared.h"
#include "sec.h"
#include "config.h"
#include "client-config.h"
#include "state.h"
#include "module_limits.h"
#include "enrollment_status.h" /* w_enroll_status_t; NOT enrollment.h -- see that header */

/* Decode an enrollment token from @p in and print what it carries, without its credential.
 * Shared by every entry point that answers --show-token, so they cannot drift over which tokens
 * are acceptable. Streams are parameters because wazuh-agent-auth also reads from --token-file.
 * Returns 0, 2 when the token itself was rejected, or 1 when it could not be read. */
int w_agent_show_token(FILE *in, FILE *out, FILE *err, const char *progname);

/* The stdin form the two agent entry points use. */
int w_agent_show_enrollment_token(void);

/* Overwrite the compiled default enrollment password (AUTHD_PASS) in its own allocation and
 * unlink it. Shared by both agent entry points so the MSI has the same primitive the POSIX
 * package scripts get from `dd conv=notrunc`. Returns 0 when the password is gone -- including
 * when there was none -- and 1 when any part of that failed. */
int w_agent_shred_enrollment_password(void);

/* Client configuration */
int ClientConf(const char *cfgfile);

#ifndef WIN32
/* Read the anti tampering configuration */
int AntiTamperingConf(const char *cfgfile);
#endif

/* Resolve the effective <ssl> posture once ossec.conf has been parsed: settle an unset
 * <verification_mode>, apply the trust-anchor latch, and default <certificate_authorities>
 * to the anchor. Called by ClientConf(); exposed for the unit tests. */
void w_agent_resolve_ssl_posture(agent *cfg);

/* Check <ssl><certificate_authorities> against the configured verification mode.
 * Returns false when the agent must not start. */
bool w_agent_validate_ssl_ca(const agent *cfg);

/* Check that <ssl><certificate> and <ssl><key> are both set or both unset; empty counts as unset.
 * Returns false when the agent must not start: every connection would be refused. */
bool w_agent_validate_ssl_client_pair(const agent *cfg);

/* Warn, naming the anchor, when verification was left unset and resolved to 'none' because no
 * trust anchor is readable. Call it once the enrollment-token bootstrap has had its chance to
 * install the anchor, so a first boot that is about to get one is not warned about it. */
void w_agent_warn_unverified_without_anchor(const agent *cfg);

/* Check that <manager><endpoint> names a manager rather than a placeholder, logging why not and,
 * on an agent that was never enrolled, how to enroll it. @home_path is the installation
 * directory the POSIX hint builds the command's path from; Windows passes NULL, its hint points
 * at the agent GUI. Returns false when the agent must not start. */
bool w_agent_validate_manager_address(const agent *cfg, const char *home_path);

/* Parse read config into JSON format */
cJSON *getAgentConfig(void);
cJSON *getAgentInternalOptions(void);
#ifndef WIN32
cJSON *getAntiTamperingConfig(void);
#endif

#ifndef WIN32
/* Termination signal handler (SIGINT/SIGQUIT/SIGTERM/SIGALRM) */
void agentd_shutdown(int sig);
#endif

/* Agentd init function */
void AgentdStart(int uid, int gid, const char *user, const char *group) __attribute__((noreturn));

/* Event Forwarder */
void *EventForward(void);

/* Arm the startup gate and block until the agent has a valid key (enrolling
 * if needed). Must run before the HTTPS client is ever started: it validates
 * the key once, with no retry, so it must never see an empty keystore. */
void start_agent_prepare(void);

/* Publish the agent metadata and report the agent start. Must run after the
 * HTTPS client has started: it submits the start event through it. */
void start_agent(int is_startup);

/* Publish the agent metadata into shared memory */
void w_agentd_populate_metadata(void);

/**
 * @brief Runs one enrollment attempt over HTTPS (#38465): build the /enroll
 *        request, send it via the same transport/TLS material every other
 *        endpoint uses (agt->server[0], agt->ssl -- there is no per-attempt
 *        server selection any more), and parse the response. On success,
 *        reloads the in-memory `keys` and sets the crypto method.
 * @return W_ENROLL_OK on success, otherwise the reason it failed (#39064). The caller must feed
 *         that status to w_enrollment_apply_policy() rather than assume every failure is worth
 *         another attempt -- a credential the manager judged and refused never becomes valid.
 * */
w_enroll_status_t try_enroll_to_server(void);

/**
 * Function that makes the request to the API for the request of uninstallation permissions.
 * @return true if validation is granted, false if denied
 * @param token API token used for the request
 * @param host host and port used for the request
 * @param ssl_verify Enable SSL verification
 * */
bool check_uninstall_permission(const char *token, const char *host, bool ssl_verify);

/**
 * Function to get the API token using a username and password
 * @return API token or NULL
 * @param userpass API user and password separated by colon
 * @param host host and port used for the request
 * @param ssl_verify Enable SSL verification
 * */
char* authenticate_and_get_token(const char *userpass, const char *host, bool ssl_verify);

/**
 * Function with all the necessary functionality to process the uninstallation validation of the Wazuh agent package.
 * @param uninstall_auth_token API token used for the request
 * @param uninstall_auth_login API user and password separated by colon
 * @param uninstall_auth_host host and port used for the request
 * @param ssl_verify Enable SSL verification
 * @return true if validation is granted, false if denied
 * */
bool package_uninstall_validation(const char *uninstall_auth_token, const char *uninstall_auth_login, const char *uninstall_auth_host, bool ssl_verify);

// Thread to rotate internal log
#ifdef WIN32
DWORD WINAPI w_rotate_log_thread(LPVOID arg);
#else
void * w_rotate_log_thread(void * arg);
#endif

// Max connect() retries in controlAgent() (reload_agent.c); defined here so the
// unit test asserts against the same value instead of duplicating it.
#define CONTROL_AGENT_MAX_RETRIES 30

// Reload agent
/* Trigger the reload chain via modulesd's control socket.
 * Returns true if the "reload" command was dispatched successfully
 * (Linux) or the detached restart process was spawned (Windows).
 * Returns false on Linux if the control socket could not be reached
 * after all retries — callers can use this as the signal to apply
 * a fallback (e.g. release the startup hash gate directly). */
bool reloadAgent(void);

// Restart agent (the https_client bridge's agent_restart task_type). Same mechanism and
// return-value contract as reloadAgent(), with wm_control dispatched
// "restart" instead of "reload" (systemctl/wazuh-control restart on
// Linux/macOS, a detached service restart on Windows).
bool restartAgent(void);

// Verify remote configuration. Return 0 on success or -1 on error.
int verifyRemoteConf();

// Initialize startup gate state for module workload blocking.
void startup_gate_initialize(void);

// Release the startup gate from the HTTPS /control apply chain
// (bridge_on_config_downloaded, once a downloaded config has been verified
// and applied). Opens the gate only while such an apply is pending (see
// startup_gate_mark_download_pending()): agentd's SIGUSR1 handler calls this
// on every reload, including ones no validated download asked for.
void startup_gate_release_from_https_apply(void);

// Release the startup gate from the manager's per-Notify config_hash (SHA-256
// over merged.mg), independent of any download/reload having happened -- this
// is what covers an agent that boots already in sync with the manager.
// Suppressed while a download-driven apply is pending (see
// startup_gate_mark_download_pending()) so it cannot race ahead of that
// apply's own release.
void startup_gate_check_manager_config_hash(const char *manager_sha256);

// Mark that bridge_on_config_downloaded() has validated a downloaded config
// in place and is about to write SHAREDCFG_FILE and drive a reload. Call
// before that write: from this point until
// startup_gate_release_from_https_apply() (or the next
// startup_gate_initialize()) runs, startup_gate_check_manager_config_hash()
// will not release the gate on its own, even though the just-written file's
// hash already matches the manager's -- that match is a side effect of this
// same download, not proof the reload it is driving has actually completed.
void startup_gate_mark_download_pending(void);

// Undo startup_gate_mark_download_pending() when the write it announced
// failed, so no reload will follow to clear it.
void startup_gate_clear_download_pending(void);

// Open the startup gate so the /control tasks a Notify delivered can run
// before the new shared configuration it announced (manager_sha256) is
// downloaded and applied. The modules start with the configuration already on
// disk. Returns true when the gate is open on return (it already was, the
// local merged.mg matches manager_sha256, or it was released for the tasks),
// and false when it stays closed: a downloaded configuration is being applied
// (its reload opens the gate), or there is no local merged.mg to start with.
bool startup_gate_release_for_tasks(const char *manager_sha256);

// Record that a reload or restart of the agent's daemons was dispatched, that
// dispatching it failed, or that a reload finished (agentd's SIGUSR1 handler).
// startup_gate_tasks_ready() holds /control tasks while one is in progress.
void startup_gate_note_reload_dispatched(void);
void startup_gate_note_reload_not_dispatched(void);
void startup_gate_note_reload_completed(void);

// Whether a reload or restart this process dispatched has not reported its
// completion yet, for at most STARTUP_GATE_RELOAD_MAX_WAIT seconds. A new
// shared configuration waits for it: its own reload would overlap this one,
// and this one's completion would then release the /control tasks while the
// second is still restarting the daemons.
bool startup_gate_reload_in_progress(void);

// Whether /control tasks can be handed to the daemons now: the gate is open
// and has been for REPORT_STARTUP_SETTLE_SECONDS, and no reload is in progress
// or finished less than REPORT_STARTUP_SETTLE_SECONDS ago. A dispatched reload
// that never reports completion stops counting after
// STARTUP_GATE_RELOAD_MAX_WAIT seconds.
bool startup_gate_tasks_ready(void);

// Longest a dispatched reload holds /control tasks without completing.
#define STARTUP_GATE_RELOAD_MAX_WAIT 180

// Read current startup gate state.
void startup_gate_get_status(bool *ready, char *reason, size_t reason_size);

// Query startup gate state.
bool startup_gate_is_ready(void);

// Stricter than startup_gate_is_ready(): true only once margin_seconds have
// also elapsed since it opened. Used by report_query() (agent_report.c) so
// the /config and /stats collectors give the other daemons a grace period to
// finish opening their own command sockets after the gate releases them,
// instead of settling for whichever few happened to answer first.
bool startup_gate_is_settled(unsigned int margin_seconds);

// Grace period report_query() (agent_report.c) waits, on top of the startup
// gate itself, before trusting any component's answer. Declared here (rather
// than kept private to agent_report.c) so tests can compute a "definitely
// settled" timestamp without duplicating the number.
#define REPORT_STARTUP_SETTLE_SECONDS 5

size_t agcom_dispatch(char * command, char ** output);
size_t agcom_getconfig(const char * section, char ** output);
size_t agcom_getallconfig(char ** output);
size_t agcom_getallstats(char ** output);

/**
 * @brief Answer "getstate" with the agent state wrapped in the socket envelope.
 * @param output Pointer to store the allocated response string.
 * @return Length of the response string.
 */
size_t agcom_getstate(char ** output);

/**
 * @brief Collect every module's configuration into one /config document.
 *
 * Queries each agent daemon once and concatenates what they report.
 *
 * @return Allocated JSON document the caller frees, or NULL when no component
 *         answered and the cycle should be skipped.
 */
char *w_agent_collect_config(void);

/**
 * @brief Collect every module's statistics into one /stats document.
 *
 * @return Allocated JSON document the caller frees, or NULL when no component
 *         answered and the cycle should be skipped.
 */
char *w_agent_collect_stats(void);

#ifdef WIN32
size_t control_dispatch(char *command, char **output);
int os_start_service();
int os_stop_service();
#endif
size_t agcom_gethandshake(char ** output);
size_t agcom_getstartupgate(char **output);
cJSON *getDocumentLimits(const char *module);

#ifndef WIN32
void * agcom_main(void * arg);
#endif

/*** Global variables ***/
extern int agent_debug_level;
extern int win_debug_level;
extern int rotate_log;
extern int log_compress;
extern int keep_log_days;
extern int day_wait;
extern int daily_rotations;
extern int size_rotate_read;
extern int interval;
extern int remote_conf;


/* Global variables. Only modified during startup. */

extern int run_foreground;
extern keystore keys;
extern agent *agt;
extern anti_tampering *atc;

extern module_limits_t agent_module_limits;
extern char agent_cluster_name[256];
extern char agent_agent_groups[OS_SIZE_65536];
extern pthread_mutex_t agent_handshake_mutex;

static const char AG_IN_UNMERGE[] = "wazuh: Could not unmerge shared file.";

#endif /* AGENTD_H */
