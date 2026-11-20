/*
 * Wazuh Module for Agent control
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#ifndef WIN32
#ifndef WM_CONTROL
#define WM_CONTROL

#define WM_CONTROL_LOGTAG ARGV0 ":control"

#include "wmodules.h"

extern const wm_context WM_CONTROL_CONTEXT;

typedef struct wm_control_t {
    unsigned int enabled:1;
    unsigned int run_on_start:1;
} wm_control_t;

wmodule *wm_control_read();

/**
 * @brief Render untrusted control-socket input for a log line
 *
 * Copies at most the first 128 bytes of @p input into @p dst, escaping a newline, carriage
 * return, tab and backslash as \n, \r, \t and \\, and any other non-printable or non-ASCII
 * byte as \xHH, so a client cannot forge or flood log lines. Longer input ends in
 * "...[truncated]".
 *
 * @param input Client input (NUL-terminated); NULL renders as an empty string
 * @param dst Destination buffer; 128 * 4 + 15 bytes always hold the full rendering
 * @param dst_size Size of @p dst
 * @return const char* @p dst, or "" when @p dst is unusable
 */
const char *wm_control_log_input(const char *input, char *dst, size_t dst_size);

/**
 * @brief Dispatch control commands and execute corresponding actions
 *
 * Parses incoming commands and routes them to appropriate handlers.
 * On manager builds, acts on "wazuh-manager"; on agent builds, on "wazuh-agent".
 * Supported commands: restart, reload
 *
 * @param command Exact command string without arguments
 * @param output Pointer to string that will contain the response message
 * @return size_t Length of the output string
 */
size_t wm_control_dispatch(char *command, char **output);

/**
 * @brief Check if systemd is available as the init system
 * @return true if systemd is available, false otherwise
 */
bool wm_control_check_systemd();

/**
 * @brief Check if this process runs in wazuh-manager.service
 * @return true if a line of /proc/self/cgroup ends in /wazuh-manager.service, false otherwise
 */
bool wm_control_in_manager_service();

/**
 * @brief Wait for a Wazuh service to be in active state
 *
 * Waits up to 60 seconds for the service to become active.
 *
 * @param service Service name to check (e.g. "wazuh-manager", "wazuh-agent")
 * @return true if service is active, false otherwise
 */
bool wm_control_wait_for_service_active(const char *service);

/**
 * @brief Get the control binary path used by the direct-exec fallback
 *
 * Selected at compile time: "bin/wazuh-control" on agent builds (CLIENT),
 * "bin/wazuh-manager-control" on manager builds. The path is relative to the
 * install directory (modulesd chdir()s there at startup).
 *
 * @return const char* Relative path to the control binary
 */
const char *wm_control_get_bin(void);

#ifdef CLIENT
/**
 * @brief Run each agent daemon's configuration test (-t), as the agent's start does
 *
 * Stops at the first daemon whose test fails or cannot run. Paths are relative to the install
 * directory, like wm_control_get_bin().
 *
 * @return const char* Name of the first daemon whose test failed, or NULL when all passed
 */
const char *wm_control_find_config_failure(void);
#endif

/**
 * @brief Execute restart or reload action on a Wazuh service
 *
 * Manager builds delegate the action to the restricted privileged service control. Agent
 * builds use systemctl when available and otherwise fall back to the control binary. On an
 * agent, a systemctl restart runs only when every daemon's configuration test passes.
 *
 * @param action "restart" or "reload"
 * @param service Service name (e.g. "wazuh-manager", "wazuh-agent")
 * @param output Pointer to string that will contain the response message
 * @return size_t Length of the output string
 */
size_t wm_control_execute_action(const char *action, const char *service, char **output);

#endif
#endif
