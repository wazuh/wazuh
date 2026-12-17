/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "active_responses.h"
#include "helpers/firewall_helpers.h"

#ifndef WIN32

// Platform detection at compile time
#if defined(__linux__)
    #define PLATFORM_LINUX 1
#elif defined(__FreeBSD__)
    #define PLATFORM_FREEBSD 1
#elif defined(__OpenBSD__)
    #define PLATFORM_OPENBSD 1
#elif defined(__NetBSD__)
    #define PLATFORM_NETBSD 1
#else
    #error "Unsupported Unix/BSD platform for block-ip"
#endif

// Lock definitions (shared across all methods that need locking)
#define LOCK_PATH "active-response/bin/block-ip-lock"
#define LOCK_FILE "active-response/bin/block-ip-lock/pid"

// Forward declarations for platform-specific methods
#ifdef PLATFORM_LINUX
firewall_result_t try_firewalld(const char *srcip, int action, int ip_version, const char *argv0);
firewall_result_t try_iptables(const char *srcip, int action, int ip_version, const char *argv0);
firewall_result_t try_iptables_untimed(const char *srcip, int action, int ip_version, const char *argv0);
int timed_block(const char *srcip, int action, int ip_version, const char *argv0);
#endif

static bool has_timeout(const cJSON *input);

#if defined(PLATFORM_FREEBSD) || defined(PLATFORM_OPENBSD)
firewall_result_t try_pf(const char *srcip, int action, int ip_version, const char *argv0);
#endif

#ifdef PLATFORM_FREEBSD
firewall_result_t try_ipfw(const char *srcip, int action, int ip_version, const char *argv0);
#endif

#ifdef PLATFORM_NETBSD
firewall_result_t try_npf(const char *srcip, int action, int ip_version, const char *argv0);
#endif

firewall_result_t try_hostsdeny(const char *srcip, int action, int ip_version, const char *argv0);
firewall_result_t try_route(const char *srcip, int action, int ip_version, const char *argv0);

int main(int argc, char **argv) {
    (void)argc;
    int action = OS_INVALID;
    int action2 = OS_INVALID;
    cJSON *input_json = NULL;

    // Setup and parse JSON input
    action = setup_and_check_message(argv, &input_json);
    if ((action != ENABLE_COMMAND) && (action != DISABLE_COMMAND)) {
        return OS_INVALID;
    }

    // Extract source IP from WCS-compliant JSON
    const char *srcip = get_srcip_from_json(input_json);
    if (!srcip) {
        write_debug_file(argv[0], "Cannot read 'source.ip' from data");
        cJSON_Delete(input_json);
        return OS_INVALID;
    }

    /* A timed block is written in one spelling, for its key and its rules alike: two spellings of an IPv6
     * address would otherwise get two entries in wazuh-execd, the second finding the first one's rule, and
     * the first timeout would end both; and the reversal, or the block applied again after a reboot, uses
     * the rule the block added whatever spelling its message had. A block without timeout keeps the address
     * as received, as before. */
    const bool timed = has_timeout(input_json);
    char canonical_ip[NI_MAXHOST];
    if (timed && canonicalize_ip(srcip, canonical_ip, sizeof(canonical_ip))) {
        srcip = canonical_ip;
    }

    // Send keys and check for abort (ENABLE command only)
    if (action == ENABLE_COMMAND) {
        char **keys = NULL;
        os_calloc(2, sizeof(char *), keys);
        os_strdup(srcip, keys[0]);
        keys[1] = NULL;

        action2 = send_keys_and_check_message(argv, keys);
        os_free(keys[0]);
        os_free(keys);

        if (action2 != CONTINUE_COMMAND) {
            cJSON_Delete(input_json);
            if (action2 == ABORT_COMMAND) {
                write_debug_file(argv[0], "Aborted");
                return OS_SUCCESS;
            } else {
                return OS_INVALID;
            }
        }
    }

    // Validate IP and get version
    int ip_version = get_ip_version(srcip);
    if (ip_version == OS_INVALID) {
        char log_msg[OS_MAXSTR];
        memset(log_msg, '\0', OS_MAXSTR);
        snprintf(log_msg, OS_MAXSTR - 1, "Invalid IP address: '%s'", srcip);
        write_debug_file(argv[0], log_msg);
        cJSON_Delete(input_json);
        return OS_INVALID;
    }

#ifdef PLATFORM_LINUX
    // What a timed block applies is recorded, and its reversal removes exactly that
    if (timed) {
        int result = timed_block(srcip, action, ip_version, argv[0]);
        cJSON_Delete(input_json);
        return result;
    }
#endif

    // Define platform-specific method chain
    const firewall_method_t methods[] = {
#ifdef PLATFORM_LINUX
        {"firewalld", try_firewalld, true},
        // A block without timeout is never reverted nor applied again: kept as before
        {"iptables", try_iptables_untimed, true},
        {"hostsdeny", try_hostsdeny, false},
        {"route", try_route, false},
#elif defined(PLATFORM_FREEBSD)
        {"ipfw", try_ipfw, false},
        {"pf", try_pf, false},
        {"hostsdeny", try_hostsdeny, false},
        {"route", try_route, false},
#elif defined(PLATFORM_OPENBSD)
        {"pf", try_pf, false},
        {"hostsdeny", try_hostsdeny, false},
        {"route", try_route, false},
#elif defined(PLATFORM_NETBSD)
        {"npf", try_npf, false},
        {"hostsdeny", try_hostsdeny, false},
        {"route", try_route, false},
#endif
        {NULL, NULL, false}  // Sentinel
    };

    // Execute firewall chain with fallback
    int result = execute_firewall_chain(methods, srcip, action, ip_version, argv[0]);

    cJSON_Delete(input_json);
    return result;
}

/* wazuh-execd reverts and applies again only stateful responses with a timeout; any other is stateless */
static bool has_timeout(const cJSON *input) {
    const cJSON *ar = cJSON_GetObjectItem(cJSON_GetObjectItem(input, "wazuh"), "active_response");
    const cJSON *type = cJSON_GetObjectItem(ar, "type");
    const cJSON *timeout = cJSON_GetObjectItem(ar, "stateful_timeout");

    // As wazuh-execd reads it
    return cJSON_IsString(type) && strcmp(type->valuestring, "stateful") == 0 && cJSON_IsNumber(timeout) &&
           (int)timeout->valuedouble != 0;
}

// ============================================================================
// LINUX: firewalld implementation
// ============================================================================
#ifdef PLATFORM_LINUX

firewall_result_t try_firewalld(const char *srcip, int action, int ip_version, const char *argv0) {
    char log_msg[OS_MAXSTR];
    char *fw_cmd_path = NULL;
    lock_context_t lock_ctx = {
        .lock_path = LOCK_PATH,
        .lock_pid_path = LOCK_FILE,
        .log_prefix = argv0,
        .acquired = false
    };

    // Check if firewall-cmd binary is available
    if (check_binary_available("firewall-cmd", &fw_cmd_path, argv0) != FIREWALL_SUCCESS) {
        return FIREWALL_NOT_AVAILABLE;
    }

    // Check if firewalld service is active
    char *systemctl_path = NULL;
    if (get_binary_path("systemctl", &systemctl_path) >= 0) {
        char *check_cmd[] = {systemctl_path, "is-active", "firewalld", NULL};
        wfd_t *wfd = wpopenv(systemctl_path, check_cmd, W_BIND_STDOUT);
        if (wfd) {
            char output[256] = {0};
            if (fgets(output, sizeof(output), wfd->file_out)) {
                wpclose(wfd);
                if (strncmp(output, "active", 6) != 0) {
                    log_firewall_action(argv0, LOG_LEVEL_WARNING, "firewalld", "check",
                                      "firewalld service is not active");
                    os_free(systemctl_path);
                    os_free(fw_cmd_path);
                    return FIREWALL_INVALID_STATE;
                }
            } else {
                wpclose(wfd);
            }
        }
    }
    os_free(systemctl_path);

    // Acquire lock
    if (acquire_ar_lock(&lock_ctx) == OS_INVALID) {
        os_free(fw_cmd_path);
        return FIREWALL_EXECUTION_FAILED;
    }

    // Build firewall-cmd command
    const char *family = (ip_version == 4) ? "ipv4" : "ipv6";
    const char *operation = (action == ENABLE_COMMAND) ? "--add-rich-rule" : "--remove-rich-rule";

    char rule[COMMANDSIZE_4096];
    memset(rule, '\0', COMMANDSIZE_4096);
    snprintf(rule, COMMANDSIZE_4096 - 1, "rule family=%s source address=%s drop", family, srcip);

    char *exec_cmd[] = {fw_cmd_path, (char *)operation, rule, NULL};

    // Configure retry
    retry_config_t retry_cfg = {
        .max_retries = 4,
        .backoff_base_seconds = 1,
        .exponential_backoff = true
    };

    // Execute with retry
    firewall_result_t result = execute_with_retry(fw_cmd_path, exec_cmd, W_BIND_STDERR,
                                                  &retry_cfg, argv0);

    // Release lock
    release_ar_lock(&lock_ctx);
    os_free(fw_cmd_path);

    return result;
}

// ============================================================================
// LINUX: iptables/ip6tables implementation
// ============================================================================

/* Each block is a rule "-s <address> -j wazuh-active-response" inserted at the top of INPUT and FORWARD, and
 * the chain wazuh-active-response drops. A rule with that target is block-ip's, so an identical rule of the
 * administrator ("-s <address> -j DROP") is neither taken for it nor removed, and each block keeps its own place
 * among the administrator's rules, as when block-ip inserted a DROP. Chains and targets work with every iptables,
 * with no match extension or kernel module. */
#define IPTABLES_CHAIN "wazuh-active-response"

// Whether the last try_iptables() left the address's rule in place on some chain (there already, or inserted)
static bool iptables_rule_in_place;

/* Exit status of an iptables command (0 success; for -C, 1 the rule is not there), -1 if it could not run.
 * Tried again while the xtables lock is busy (4). */
static int iptables_status(const char *iptables, char **cmd) {
    char buffer[OS_MAXSTR];
    int status = -1;

    for (int attempt = 1; attempt <= AR_COMMAND_ATTEMPTS; attempt++) {
        wfd_t *wfd = wpopenv(iptables, cmd, W_BIND_STDOUT | W_BIND_STDERR);

        if (!wfd) {
            return -1;
        }

        // Read to the end: a command writing to a closed pipe dies by SIGPIPE
        while (fgets(buffer, sizeof(buffer), wfd->file_out));

        int wstatus = wpclose(wfd);
        status = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;

        if (status != 4 || attempt == AR_COMMAND_ATTEMPTS) {
            break;
        }
        sleep(attempt);
    }

    return status;
}

/* Makes block-ip's chain drop: created if missing (fails if it is there already), with its DROP appended if
 * missing (a flush of the chain removes it). With the chain there, the check can only answer 0 or 1. */
static int iptables_chain_ready(char *iptables, const char *argv0) {
    char *new_chain_cmd[] = {iptables, "-N", IPTABLES_CHAIN, NULL};
    char *check_drop_cmd[] = {iptables, "-C", IPTABLES_CHAIN, "-j", "DROP", NULL};
    char *append_drop_cmd[] = {iptables, "-A", IPTABLES_CHAIN, "-j", "DROP", NULL};

    iptables_status(iptables, new_chain_cmd);

    switch (iptables_status(iptables, check_drop_cmd)) {
    case 0:
        return OS_SUCCESS;
    case 1:
        return execute_command_with_retry(argv0, iptables, append_drop_cmd);
    default:
        return OS_INVALID;
    }
}

firewall_result_t try_iptables(const char *srcip, int action, int ip_version, const char *argv0) {
    char *iptables = NULL;
    const char *iptables_name = (ip_version == 4) ? "iptables" : "ip6tables";
    lock_context_t lock_ctx = {
        .lock_path = LOCK_PATH,
        .lock_pid_path = LOCK_FILE,
        .log_prefix = argv0,
        .acquired = false
    };

    // Check if iptables binary is available
    if (check_binary_available(iptables_name, &iptables, argv0) != FIREWALL_SUCCESS) {
        return FIREWALL_NOT_AVAILABLE;
    }

    // Acquire lock
    if (acquire_ar_lock(&lock_ctx) == OS_INVALID) {
        os_free(iptables);
        return FIREWALL_EXECUTION_FAILED;
    }

    firewall_result_t final_result = FIREWALL_SUCCESS;
    const char *chains[] = {"INPUT", "FORWARD"};
    iptables_rule_in_place = false;

    // A rule jumping to a chain that does not drop would block nothing: none is inserted then
    if (action == ENABLE_COMMAND && iptables_chain_ready(iptables, argv0) != OS_SUCCESS) {
        final_result = FIREWALL_EXECUTION_FAILED;
    } else {
        for (size_t i = 0; i < sizeof(chains) / sizeof(chains[0]); i++) {
            char *check_cmd[] = {iptables, "-C", (char *)chains[i], "-s", (char *)srcip, "-j", IPTABLES_CHAIN, NULL};
            char *insert_cmd[] = {iptables, "-I", (char *)chains[i], "-s", (char *)srcip, "-j", IPTABLES_CHAIN, NULL};
            char *delete_cmd[] = {iptables, "-D", (char *)chains[i], "-s", (char *)srcip, "-j", IPTABLES_CHAIN, NULL};

            if (action != ENABLE_COMMAND) {
                // Already gone: fails as before, so the next method of the chain is tried
                if (execute_command_with_retry(argv0, iptables, delete_cmd) != OS_SUCCESS) {
                    final_result = FIREWALL_EXECUTION_FAILED;
                }
                continue;
            }

            /* An insert is not idempotent: the rule already there (applied again after a restart, or kept across a
             * reboot by a saved rule set) would get a second copy that the single delete leaves behind. A check
             * that answered neither 0 nor 1 (it did not run, or kept meeting the xtables lock) says nothing: no
             * insert then. */
            int present = iptables_status(iptables, check_cmd);

            if (present == 0) {
                iptables_rule_in_place = true;
                char log_msg[OS_MAXSTR];
                snprintf(log_msg, sizeof(log_msg), "Rule for %s already in %s %s, not added again.", srcip,
                         iptables_name, chains[i]);
                write_debug_file(argv0, log_msg);
            } else if (present != 1 || execute_command_with_retry(argv0, iptables, insert_cmd) != OS_SUCCESS) {
                final_result = FIREWALL_EXECUTION_FAILED;
            } else {
                iptables_rule_in_place = true;
            }
        }
    }

    // Release lock
    release_ar_lock(&lock_ctx);
    os_free(iptables);

    return final_result;
}

/* A block without timeout: a DROP inserted as always, which no timeout removes. A timed block of the same
 * address is a rule of its own (see above), so its reversal leaves this one in place. */
firewall_result_t try_iptables_untimed(const char *srcip, int action, int ip_version, const char *argv0) {
    char *iptables = NULL;
    const char *iptables_name = (ip_version == 4) ? "iptables" : "ip6tables";
    lock_context_t lock_ctx = {
        .lock_path = LOCK_PATH,
        .lock_pid_path = LOCK_FILE,
        .log_prefix = argv0,
        .acquired = false
    };

    // Check if iptables binary is available
    if (check_binary_available(iptables_name, &iptables, argv0) != FIREWALL_SUCCESS) {
        return FIREWALL_NOT_AVAILABLE;
    }

    // Acquire lock
    if (acquire_ar_lock(&lock_ctx) == OS_INVALID) {
        os_free(iptables);
        return FIREWALL_EXECUTION_FAILED;
    }

    // Determine argument for enable/disable
    const char *arg = (action == ENABLE_COMMAND) ? "-I" : "-D";

    firewall_result_t final_result = FIREWALL_SUCCESS;

    char *exec_cmd1[] = {iptables, (char *)arg, "INPUT", "-s", (char *)srcip, "-j", "DROP", NULL};
    char *exec_cmd2[] = {iptables, (char *)arg, "FORWARD", "-s", (char *)srcip, "-j", "DROP", NULL};

    if (execute_command_with_retry(argv0, iptables, exec_cmd1) != OS_SUCCESS) {
        final_result = FIREWALL_EXECUTION_FAILED;
    }

    if (execute_command_with_retry(argv0, iptables, exec_cmd2) != OS_SUCCESS) {
        final_result = FIREWALL_EXECUTION_FAILED;
    }

    // Release lock
    release_ar_lock(&lock_ctx);
    os_free(iptables);

    return final_result;
}

#endif // PLATFORM_LINUX

// ============================================================================
// FREEBSD: ipfw implementation
// ============================================================================
#ifdef PLATFORM_FREEBSD

firewall_result_t try_ipfw(const char *srcip, int action, int ip_version, const char *argv0) {
    (void)ip_version;  // ipfw handles both IPv4 and IPv6
    char log_msg[OS_MAXSTR];
    char *ipfw_path = NULL;
    char output_buf[OS_MAXSTR];
    bool add_table = true;

    // Check if ipfw binary is available
    if (check_binary_available("ipfw", &ipfw_path, argv0) != FIREWALL_SUCCESS) {
        return FIREWALL_NOT_AVAILABLE;
    }

    // Check if table exists
    char *exec_cmd1[] = {ipfw_path, "show", NULL};
    wfd_t *wfd = wpopenv(ipfw_path, exec_cmd1, W_BIND_STDOUT);

    if (wfd) {
        while (fgets(output_buf, OS_MAXSTR, wfd->file_out)) {
            if ((strncmp(output_buf, "00001", 5) == 0) && (strstr(output_buf, "table(00001)") != NULL)) {
                add_table = false;
                break;
            }
        }
        wpclose(wfd);
    }

    // Add table rules if needed
    if (add_table) {
        log_firewall_action(argv0, LOG_LEVEL_INFO, "ipfw", "setup", "Creating table 00001");

        char *exec_cmd2[] = {ipfw_path, "-q", "00001", "add", "deny", "ip", "from", "table(00001)", "to", "any", NULL};
        char *exec_cmd3[] = {ipfw_path, "-q", "00001", "add", "deny", "ip", "from", "any", "to", "table(00001)", NULL};

        if (execute_command_with_retry(argv0, ipfw_path, exec_cmd2) != OS_SUCCESS ||
            execute_command_with_retry(argv0, ipfw_path, exec_cmd3) != OS_SUCCESS) {
            os_free(ipfw_path);
            return FIREWALL_EXECUTION_FAILED;
        }
    }

    // Add or delete IP from table
    const char *table_operation = (action == ENABLE_COMMAND) ? "add" : "delete";
    char *exec_cmd4[] = {ipfw_path, "-q", "table", "00001", (char *)table_operation, (char *)srcip, NULL};

    int ret = execute_command_with_retry(argv0, ipfw_path, exec_cmd4);
    os_free(ipfw_path);

    return ret == OS_SUCCESS ? FIREWALL_SUCCESS : FIREWALL_EXECUTION_FAILED;
}

#endif // PLATFORM_FREEBSD

// ============================================================================
// FREEBSD/OPENBSD: pf (Packet Filter) implementation
// ============================================================================
#if defined(PLATFORM_FREEBSD) || defined(PLATFORM_OPENBSD)

firewall_result_t try_pf(const char *srcip, int action, int ip_version, const char *argv0) {
    (void)ip_version;  // pf handles both IPv4 and IPv6
    char log_msg[OS_MAXSTR];
    char *pfctl_path = NULL;

    // Check if pfctl binary is available
    if (check_binary_available("pfctl", &pfctl_path, argv0) != FIREWALL_SUCCESS) {
        return FIREWALL_NOT_AVAILABLE;
    }

    // Check if /dev/pf exists
    if (access("/dev/pf", F_OK) < 0) {
        log_firewall_action(argv0, LOG_LEVEL_WARNING, "pf", "check", "/dev/pf not accessible");
        os_free(pfctl_path);
        return FIREWALL_INVALID_STATE;
    }

    // Check if PF is enabled
    char *exec_cmd1[] = {pfctl_path, "-s", "info", NULL};
    wfd_t *wfd = wpopenv(pfctl_path, exec_cmd1, W_BIND_STDOUT);

    if (wfd) {
        char output_buf[OS_MAXSTR];
        bool enabled = false;

        while (fgets(output_buf, OS_MAXSTR, wfd->file_out)) {
            if (strstr(output_buf, "Status: Enabled") != NULL) {
                enabled = true;
                break;
            }
        }
        wpclose(wfd);

        if (!enabled) {
            log_firewall_action(argv0, LOG_LEVEL_WARNING, "pf", "check", "PF is not enabled");
            os_free(pfctl_path);
            return FIREWALL_INVALID_STATE;
        }
    } else {
        os_free(pfctl_path);
        return FIREWALL_EXECUTION_FAILED;
    }

    // Add or delete IP from table
    const char *table_operation = (action == ENABLE_COMMAND) ? "add" : "delete";
    char *exec_cmd2[] = {pfctl_path, "-t", "wazuh_fwtable", "-T", (char *)table_operation, (char *)srcip, NULL};

    if (execute_command_with_retry(argv0, pfctl_path, exec_cmd2) != OS_SUCCESS) {
        os_free(pfctl_path);
        return FIREWALL_EXECUTION_FAILED;
    }

    // If adding, also kill existing connections. The IP is already blocked, so a failure here is only logged
    if (action == ENABLE_COMMAND) {
        char *exec_cmd3[] = {pfctl_path, "-k", (char *)srcip, NULL};
        execute_command_with_retry(argv0, pfctl_path, exec_cmd3);
    }

    os_free(pfctl_path);
    return FIREWALL_SUCCESS;
}

#endif // PLATFORM_FREEBSD || PLATFORM_OPENBSD

// ============================================================================
// NETBSD: npf (NetBSD Packet Filter) implementation
// ============================================================================
#ifdef PLATFORM_NETBSD

firewall_result_t try_npf(const char *srcip, int action, int ip_version, const char *argv0) {
    (void)ip_version;  // npf handles both IPv4 and IPv6
    char log_msg[OS_MAXSTR];
    char *npfctl_path = NULL;

    // Check if npfctl binary is available
    if (check_binary_available("npfctl", &npfctl_path, argv0) != FIREWALL_SUCCESS) {
        return FIREWALL_NOT_AVAILABLE;
    }

    // Check if NPF is active
    char *exec_cmd1[] = {npfctl_path, "show", NULL};
    wfd_t *wfd = wpopenv(npfctl_path, exec_cmd1, W_BIND_STDOUT);

    if (!wfd) {
        os_free(npfctl_path);
        return FIREWALL_EXECUTION_FAILED;
    }

    char output_buf[OS_MAXSTR];
    bool filtering_active = false;
    bool table_exists = false;

    if (fgets(output_buf, OS_MAXSTR, wfd->file_out)) {
        char state[15];
        char *pos = strstr(output_buf, "filtering:");
        if (pos && sscanf(pos, "%*s %9s", state) == 1) {
            if (strcmp(state, "active") == 0) {
                filtering_active = true;
            }
        }
    }

    // Check for table existence
    while (fgets(output_buf, OS_MAXSTR, wfd->file_out)) {
        if (strstr(output_buf, "table <wazuh_blacklist>") != NULL) {
            table_exists = true;
            break;
        }
    }
    wpclose(wfd);

    if (!filtering_active) {
        log_firewall_action(argv0, LOG_LEVEL_WARNING, "npf", "check", "NPF filtering is not active");
        os_free(npfctl_path);
        return FIREWALL_INVALID_STATE;
    }

    if (!table_exists) {
        log_firewall_action(argv0, LOG_LEVEL_WARNING, "npf", "check", "wazuh_blacklist table not found");
        os_free(npfctl_path);
        return FIREWALL_INVALID_STATE;
    }

    // Add or delete IP from table
    const char *table_operation = (action == ENABLE_COMMAND) ? "add" : "del";
    char *exec_cmd2[] = {npfctl_path, "table", "wazuh_blacklist", (char *)table_operation, (char *)srcip, NULL};

    int ret = execute_command_with_retry(argv0, npfctl_path, exec_cmd2);

    // npfctl add also fails when the address is already in the table
    if (ret != OS_SUCCESS && action == ENABLE_COMMAND) {
        char *exec_cmd3[] = {npfctl_path, "table", "wazuh_blacklist", "test", (char *)srcip, NULL};
        ret = execute_command_with_retry(argv0, npfctl_path, exec_cmd3);
    }
    os_free(npfctl_path);

    return ret == OS_SUCCESS ? FIREWALL_SUCCESS : FIREWALL_EXECUTION_FAILED;
}

#endif // PLATFORM_NETBSD

// ============================================================================
// ALL PLATFORMS: route implementation (fallback)
// ============================================================================

firewall_result_t try_route(const char *srcip, int action, int ip_version, const char *argv0) {
    (void)ip_version;  // route works for both IPv4 and IPv6
    char log_msg[OS_MAXSTR];
    char *route_path = NULL;

    // Check if route binary is available
    if (check_binary_available("route", &route_path, argv0) != FIREWALL_SUCCESS) {
        return FIREWALL_NOT_AVAILABLE;
    }

    int ret = OS_INVALID;

#ifdef PLATFORM_LINUX
    // Linux: route add <ip> reject / route del <ip> reject
    if (action == ENABLE_COMMAND) {
        char *exec_cmd[] = {route_path, "add", (char *)srcip, "reject", NULL};
        ret = execute_command_with_retry(argv0, route_path, exec_cmd);
    } else {
        char *exec_cmd[] = {route_path, "del", (char *)srcip, "reject", NULL};
        ret = execute_command_with_retry(argv0, route_path, exec_cmd);
    }
#elif defined(PLATFORM_FREEBSD)
    // FreeBSD: route -q add <ip> 127.0.0.1 -blackhole
    if (action == ENABLE_COMMAND) {
        char *exec_cmd[] = {route_path, "-q", "add", (char *)srcip, "127.0.0.1", "-blackhole", NULL};
        ret = execute_command_with_retry(argv0, route_path, exec_cmd);
    } else {
        char *exec_cmd[] = {route_path, "-q", "delete", (char *)srcip, "127.0.0.1", "-blackhole", NULL};
        ret = execute_command_with_retry(argv0, route_path, exec_cmd);
    }
#elif defined(PLATFORM_OPENBSD) || defined(PLATFORM_NETBSD)
    // OpenBSD/NetBSD: Similar to FreeBSD
    if (action == ENABLE_COMMAND) {
        char *exec_cmd[] = {route_path, "-q", "add", (char *)srcip, "127.0.0.1", "-blackhole", NULL};
        ret = execute_command_with_retry(argv0, route_path, exec_cmd);
    } else {
        char *exec_cmd[] = {route_path, "-q", "delete", (char *)srcip, NULL};
        ret = execute_command_with_retry(argv0, route_path, exec_cmd);
    }
#endif

    os_free(route_path);

    return ret == OS_SUCCESS ? FIREWALL_SUCCESS : FIREWALL_EXECUTION_FAILED;
}

// ============================================================================
// ALL PLATFORMS: hosts.deny/hosts.allow (TCP wrappers) implementation
// ============================================================================

#define HOSTSDENY_LOCK_PATH "active-response/bin/block-ip-hostsdeny-lock"
#define HOSTSDENY_LOCK_FILE "active-response/bin/block-ip-hostsdeny-lock/pid"
#define DEFAULT_HOSTS_DENY_PATH "/etc/hosts.deny"
#define FREEBSD_HOSTS_DENY_PATH "/etc/hosts.allow"

firewall_result_t try_hostsdeny(const char *srcip, int action, int ip_version, const char *argv0) {
    (void)ip_version;  // TCP wrappers work for both IPv4 and IPv6
    char hosts_deny_rule[COMMANDSIZE_4096];
    char hosts_deny_path[COMMANDSIZE_4096];
    char log_msg[OS_MAXSTR];
    char output_buf[OS_MAXSTR - 25];
    struct utsname uname_buffer;
    FILE *host_deny_fp = NULL;
    lock_context_t lock_ctx = {
        .lock_path = HOSTSDENY_LOCK_PATH,
        .lock_pid_path = HOSTSDENY_LOCK_FILE,
        .log_prefix = argv0,
        .acquired = false
    };

    // Get system name to determine hosts.deny path
    if (uname(&uname_buffer) != 0) {
        log_firewall_action(argv0, LOG_LEVEL_WARNING, "hostsdeny", "check",
                          "Cannot get system name");
        return FIREWALL_EXECUTION_FAILED;
    }

    // Canonicalize the IP so the rule written and the rule matched on removal are
    // byte-identical, whatever textual form the alert carried.
    char canonical_ip[NI_MAXHOST];
    if (!canonicalize_ip(srcip, canonical_ip, sizeof(canonical_ip))) {
        log_firewall_action(argv0, LOG_LEVEL_WARNING, "hostsdeny", "check",
                          "Cannot canonicalize source IP");
        return FIREWALL_EXECUTION_FAILED;
    }

    // Determine the rule format and file path based on OS
    memset(hosts_deny_rule, '\0', COMMANDSIZE_4096);
    memset(hosts_deny_path, '\0', COMMANDSIZE_4096);
    if (!strcmp("FreeBSD", uname_buffer.sysname)) {
        snprintf(hosts_deny_rule, COMMANDSIZE_4096 - 1, "ALL : %s : deny", canonical_ip);
        strcpy(hosts_deny_path, FREEBSD_HOSTS_DENY_PATH);
    } else {
        snprintf(hosts_deny_rule, COMMANDSIZE_4096 - 1, "ALL:%s", canonical_ip);
        strcpy(hosts_deny_path, DEFAULT_HOSTS_DENY_PATH);
    }

    // Check if hosts.deny file exists
    if (access(hosts_deny_path, F_OK) < 0) {
        memset(log_msg, '\0', OS_MAXSTR);
        snprintf(log_msg, OS_MAXSTR - 1, "File '%s' not found", hosts_deny_path);
        log_firewall_action(argv0, LOG_LEVEL_WARNING, "hostsdeny", "check", log_msg);
        return FIREWALL_NOT_AVAILABLE;
    }

    // Acquire lock
    if (acquire_ar_lock(&lock_ctx) == OS_INVALID) {
        return FIREWALL_EXECUTION_FAILED;
    }

    if (action == ENABLE_COMMAND) {
        // Open file for reading to check for duplicates
        host_deny_fp = wfopen(hosts_deny_path, "r");
        if (!host_deny_fp) {
            memset(log_msg, '\0', OS_MAXSTR);
            snprintf(log_msg, OS_MAXSTR - 1, "Could not open file '%s' for reading", hosts_deny_path);
            log_firewall_action(argv0, LOG_LEVEL_WARNING, "hostsdeny", "add", log_msg);
            release_ar_lock(&lock_ctx);
            return FIREWALL_EXECUTION_FAILED;
        }

        // Check for duplicates
        memset(output_buf, '\0', OS_MAXSTR - 25);
        while (fgets(output_buf, OS_MAXSTR - 25, host_deny_fp)) {
            if (hosts_deny_rule_matches(output_buf, hosts_deny_rule)) {
                memset(log_msg, '\0', OS_MAXSTR);
                snprintf(log_msg, OS_MAXSTR - 1, "IP %s already exists in '%s'", srcip, hosts_deny_path);
                log_firewall_action(argv0, LOG_LEVEL_INFO, "hostsdeny", "add", log_msg);
                fclose(host_deny_fp);
                release_ar_lock(&lock_ctx);
                return FIREWALL_SUCCESS;  // Already exists, consider it success
            }
        }
        fclose(host_deny_fp);

        // Open again to append rule
        host_deny_fp = wfopen(hosts_deny_path, "a");
        if (!host_deny_fp) {
            memset(log_msg, '\0', OS_MAXSTR);
            snprintf(log_msg, OS_MAXSTR - 1, "Could not open file '%s' for appending", hosts_deny_path);
            log_firewall_action(argv0, LOG_LEVEL_WARNING, "hostsdeny", "add", log_msg);
            release_ar_lock(&lock_ctx);
            return FIREWALL_EXECUTION_FAILED;
        }

        if (fprintf(host_deny_fp, "%s\n", hosts_deny_rule) <= 0) {
            memset(log_msg, '\0', OS_MAXSTR);
            snprintf(log_msg, OS_MAXSTR - 1, "Unable to write rule to '%s'", hosts_deny_path);
            log_firewall_action(argv0, LOG_LEVEL_WARNING, "hostsdeny", "add", log_msg);
            fclose(host_deny_fp);
            release_ar_lock(&lock_ctx);
            return FIREWALL_EXECUTION_FAILED;
        }
        fclose(host_deny_fp);

    } else {
        // DISABLE_COMMAND: Remove IP from hosts.deny
        FILE *temp_host_deny_fp = NULL;
        char temp_hosts_deny_path[COMMANDSIZE_4096];
        bool write_fail = false;
        bool entry_removed = false;

        memset(temp_hosts_deny_path, '\0', COMMANDSIZE_4096);
        snprintf(temp_hosts_deny_path, COMMANDSIZE_4096 - 1, "%s", "active-response/bin/temp-hosts-deny");

        host_deny_fp = wfopen(hosts_deny_path, "r");
        if (!host_deny_fp) {
            memset(log_msg, '\0', OS_MAXSTR);
            snprintf(log_msg, OS_MAXSTR - 1, "Could not open file '%s' for reading", hosts_deny_path);
            log_firewall_action(argv0, LOG_LEVEL_WARNING, "hostsdeny", "delete", log_msg);
            release_ar_lock(&lock_ctx);
            return FIREWALL_EXECUTION_FAILED;
        }

        // Create the temporary file
        temp_host_deny_fp = wfopen(temp_hosts_deny_path, "w");
        if (!temp_host_deny_fp) {
            memset(log_msg, '\0', OS_MAXSTR);
            snprintf(log_msg, OS_MAXSTR - 1, "Could not create temporary file '%s'", temp_hosts_deny_path);
            log_firewall_action(argv0, LOG_LEVEL_WARNING, "hostsdeny", "delete", log_msg);
            fclose(host_deny_fp);
            release_ar_lock(&lock_ctx);
            return FIREWALL_EXECUTION_FAILED;
        }

        // Copy all lines except the exact Wazuh-managed rule for srcip
        memset(output_buf, '\0', OS_MAXSTR - 25);
        while (fgets(output_buf, OS_MAXSTR - 25, host_deny_fp)) {
            if (!hosts_deny_rule_matches(output_buf, hosts_deny_rule)) {
                if (fwrite(output_buf, 1, strlen(output_buf), temp_host_deny_fp) != strlen(output_buf)) {
                    memset(log_msg, '\0', OS_MAXSTR);
                    snprintf(log_msg, OS_MAXSTR - 1, "Unable to write to temporary file");
                    log_firewall_action(argv0, LOG_LEVEL_WARNING, "hostsdeny", "delete", log_msg);
                    write_fail = true;
                    break;
                }
            } else {
                entry_removed = true;
            }
            memset(output_buf, '\0', OS_MAXSTR - 25);
        }

        fclose(host_deny_fp);
        fclose(temp_host_deny_fp);

        // Replace the original file only when an entry was actually removed, to
        // avoid changing its inode and mode on every expiring block.
        if (write_fail || (entry_removed && OS_MoveFile(temp_hosts_deny_path, hosts_deny_path) != 0)) {
            memset(log_msg, '\0', OS_MAXSTR);
            snprintf(log_msg, OS_MAXSTR - 1, "Unable to update file '%s'", hosts_deny_path);
            log_firewall_action(argv0, LOG_LEVEL_WARNING, "hostsdeny", "delete", log_msg);
            unlink(temp_hosts_deny_path);
            release_ar_lock(&lock_ctx);
            return FIREWALL_EXECUTION_FAILED;
        }

        unlink(temp_hosts_deny_path);

        // Nothing to remove: the IP was not blocked by this method, let the next one try
        if (!entry_removed) {
            memset(log_msg, '\0', OS_MAXSTR);
            snprintf(log_msg, OS_MAXSTR - 1, "IP %s not found in '%s'", srcip, hosts_deny_path);
            log_firewall_action(argv0, LOG_LEVEL_INFO, "hostsdeny", "delete", log_msg);
            release_ar_lock(&lock_ctx);
            return FIREWALL_EXECUTION_FAILED;
        }
    }

    release_ar_lock(&lock_ctx);
    return FIREWALL_SUCCESS;
}

#ifdef PLATFORM_LINUX
// ============================================================================
// LINUX: blocks with a timeout, and the record of what each one applied
// ============================================================================

/* One file per address, named after it, with a line "<method> <owned>" per method that holds a timed block of
 * it. owned is 0 when the rule was there before the block (an administrator's, or a block without timeout):
 * the reversal leaves it in place. wazuh-execd runs one executable at a time per address (its key), so the
 * file of an address is never written by two of them at once. */
#define BLOCK_RECORD_DIR "active-response/block-ip"
#define BLOCK_RECORD_MAX 4

typedef struct {
    char method[16];
    bool owned;
} block_record_entry_t;

typedef struct {
    block_record_entry_t entries[BLOCK_RECORD_MAX];
    int count;
} block_record_t;

// The record being added to by the enable in progress
static block_record_t *current_record;

static bool record_path(const char *srcip, char *path, size_t size) {
    // The address names the file: canonical, or validated by get_ip_version(); never a path
    if (strchr(srcip, '/') || srcip[0] == '.') {
        return false;
    }
    return snprintf(path, size, "%s/%s", BLOCK_RECORD_DIR, srcip) < (int)size;
}

/* Reads the record of an address; false if there is none */
static bool record_load(const char *srcip, block_record_t *record) {
    char path[PATH_MAX];
    char line[64];
    FILE *fp;

    memset(record, 0, sizeof(*record));
    if (!record_path(srcip, path, sizeof(path)) || !(fp = wfopen(path, "r"))) {
        return false;
    }

    while (fgets(line, sizeof(line), fp) && record->count < BLOCK_RECORD_MAX) {
        block_record_entry_t *entry = &record->entries[record->count];
        int owned;

        if (sscanf(line, "%15s %d", entry->method, &owned) == 2) {
            entry->owned = owned != 0;
            record->count++;
        }
    }

    fclose(fp);
    return true;
}

/* Writes the record of an address (removed when empty), through a new file that replaces the old one */
static bool record_save(const char *srcip, const block_record_t *record, const char *argv0) {
    char path[PATH_MAX];
    char temp_path[PATH_MAX + 8];
    FILE *fp;

    if (!record_path(srcip, path, sizeof(path))) {
        return false;
    }

    if (record->count == 0) {
        return unlink(path) == 0 || errno == ENOENT;
    }

    if (mkdir(BLOCK_RECORD_DIR, 0750) < 0 && errno != EEXIST) {
        write_debug_file(argv0, "Cannot create '" BLOCK_RECORD_DIR "': the block will be reverted as before");
        return false;
    }

    snprintf(temp_path, sizeof(temp_path), "%s.tmp", path);
    if (!(fp = wfopen(temp_path, "w"))) {
        return false;
    }

    bool written = true;
    for (int i = 0; i < record->count; i++) {
        written &= fprintf(fp, "%s %d\n", record->entries[i].method, record->entries[i].owned ? 1 : 0) > 0;
    }

    if (fclose(fp) != 0 || !written || rename(temp_path, path) < 0) {
        unlink(temp_path);
        return false;
    }
    return true;
}

/* Adds a method to the record; one already there keeps whether the block owns its rule */
static void record_add(block_record_t *record, const char *method, bool owned) {
    for (int i = 0; i < record->count; i++) {
        if (strcmp(record->entries[i].method, method) == 0) {
            return;
        }
    }

    if (record->count < BLOCK_RECORD_MAX) {
        snprintf(record->entries[record->count].method, sizeof(record->entries[0].method), "%s", method);
        record->entries[record->count].owned = owned;
        record->count++;
    }
}

/* Whether a command answers 0 (once: for queries that do not take the xtables lock) */
static bool command_succeeds(const char *path, char **cmd) {
    char buffer[OS_MAXSTR];
    wfd_t *wfd = wpopenv(path, cmd, W_BIND_STDOUT | W_BIND_STDERR);

    if (!wfd) {
        return false;
    }
    while (fgets(buffer, sizeof(buffer), wfd->file_out));

    int wstatus = wpclose(wfd);
    return WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0;
}

static void firewalld_rule(const char *srcip, int ip_version, char *rule, size_t size) {
    snprintf(rule, size, "rule family=%s source address=%s drop", ip_version == 4 ? "ipv4" : "ipv6", srcip);
}

/* Whether firewalld already has the block's rule (a block without timeout of the address, or yours) */
static bool firewalld_rule_present(const char *srcip, int ip_version) {
    char rule[COMMANDSIZE_4096];
    char *fw_cmd_path = NULL;
    bool present = false;

    if (get_binary_path("firewall-cmd", &fw_cmd_path) >= 0) {
        firewalld_rule(srcip, ip_version, rule, sizeof(rule));
        char *query_cmd[] = {fw_cmd_path, "--query-rich-rule", rule, NULL};
        present = command_succeeds(fw_cmd_path, query_cmd);
    }
    os_free(fw_cmd_path);
    return present;
}

/* Whether hosts.deny already has the line block-ip writes for the address */
static bool hostsdeny_rule_present(const char *srcip) {
    char canonical_ip[NI_MAXHOST];
    char rule[NI_MAXHOST + 8];
    char line[OS_MAXSTR];
    bool present = false;
    FILE *fp;

    if (!canonicalize_ip(srcip, canonical_ip, sizeof(canonical_ip)) || access(DEFAULT_HOSTS_DENY_PATH, F_OK) < 0 ||
        !(fp = wfopen(DEFAULT_HOSTS_DENY_PATH, "r"))) {
        return false;
    }

    snprintf(rule, sizeof(rule), "ALL:%s", canonical_ip);
    while (!present && fgets(line, sizeof(line), fp)) {
        present = hosts_deny_rule_matches(line, rule);
    }
    fclose(fp);
    return present;
}

static firewall_result_t timed_firewalld(const char *srcip, int action, int ip_version, const char *argv0) {
    bool present = action == ENABLE_COMMAND && firewalld_rule_present(srcip, ip_version);
    firewall_result_t result = try_firewalld(srcip, action, ip_version, argv0);

    if (result == FIREWALL_SUCCESS) {
        record_add(current_record, "firewalld", !present);
    }
    return result;
}

static firewall_result_t timed_iptables(const char *srcip, int action, int ip_version, const char *argv0) {
    firewall_result_t result = try_iptables(srcip, action, ip_version, argv0);

    /* Also when it failed with the rule in place on one chain only. One that placed nothing (no permission to
     * change the rules, the lock kept taken) is not recorded: its reversal would fail at every attempt. */
    if (result == FIREWALL_SUCCESS || (result == FIREWALL_EXECUTION_FAILED && iptables_rule_in_place)) {
        record_add(current_record, "iptables", true);
    }
    return result;
}

static firewall_result_t timed_hostsdeny(const char *srcip, int action, int ip_version, const char *argv0) {
    bool present = action == ENABLE_COMMAND && hostsdeny_rule_present(srcip);
    firewall_result_t result = try_hostsdeny(srcip, action, ip_version, argv0);

    if (result == FIREWALL_SUCCESS) {
        record_add(current_record, "hostsdeny", !present);
    }
    return result;
}

static firewall_result_t timed_route(const char *srcip, int action, int ip_version, const char *argv0) {
    firewall_result_t result = try_route(srcip, action, ip_version, argv0);

    // An existing reject route makes the add fail: a route added is the block's
    if (result == FIREWALL_SUCCESS) {
        record_add(current_record, "route", true);
    }
    return result;
}

/* Removes the block's iptables rules that are there: one already gone is not a failure */
static bool iptables_remove(const char *srcip, int ip_version, const char *argv0) {
    const char *iptables_name = (ip_version == 4) ? "iptables" : "ip6tables";
    const char *chains[] = {"INPUT", "FORWARD"};
    char *iptables = NULL;
    bool removed = true;
    lock_context_t lock_ctx = {
        .lock_path = LOCK_PATH,
        .lock_pid_path = LOCK_FILE,
        .log_prefix = argv0,
        .acquired = false
    };

    // No iptables any more: no rule of it either
    if (check_binary_available(iptables_name, &iptables, argv0) != FIREWALL_SUCCESS) {
        return true;
    }

    if (acquire_ar_lock(&lock_ctx) == OS_INVALID) {
        os_free(iptables);
        return false;
    }

    for (size_t i = 0; i < sizeof(chains) / sizeof(chains[0]); i++) {
        char *check_cmd[] = {iptables, "-C", (char *)chains[i], "-s", (char *)srcip, "-j", IPTABLES_CHAIN, NULL};
        char *delete_cmd[] = {iptables, "-D", (char *)chains[i], "-s", (char *)srcip, "-j", IPTABLES_CHAIN, NULL};

        int status = iptables_status(iptables, check_cmd);

        if (status == 0) {
            removed &= execute_command_with_retry(argv0, iptables, delete_cmd) == OS_SUCCESS;
        } else if (status == -1 || status == 4) {
            // Not run, or the xtables lock kept taken: it may be there
            removed = false;
        }
        // Otherwise not there (1), or no chain for a rule to jump to (2)
    }

    release_ar_lock(&lock_ctx);
    os_free(iptables);
    return removed;
}

/* Removes what one method of the record applied; false if it is still there */
static bool record_remove(const block_record_entry_t *entry, const char *srcip, int ip_version, const char *argv0) {
    firewall_result_t result;

    if (strcmp(entry->method, "iptables") == 0) {
        return iptables_remove(srcip, ip_version, argv0);
    }
    if (strcmp(entry->method, "firewalld") == 0) {
        // Removing a rule that is not there answers 0; with firewalld stopped its runtime rules are gone
        result = try_firewalld(srcip, DISABLE_COMMAND, ip_version, argv0);
        return result != FIREWALL_EXECUTION_FAILED;
    }
    if (strcmp(entry->method, "hostsdeny") == 0) {
        return !hostsdeny_rule_present(srcip) ||
               try_hostsdeny(srcip, DISABLE_COMMAND, ip_version, argv0) == FIREWALL_SUCCESS;
    }
    if (strcmp(entry->method, "route") == 0) {
        // Deleting a reject route fails only when it is not there (gone with a reboot)
        try_route(srcip, DISABLE_COMMAND, ip_version, argv0);
        return true;
    }

    // Unknown: nothing block-ip can remove
    return true;
}

/* A block with a timeout: the methods are tried as for any block, and the ones that applied it are recorded.
 * Its reversal removes exactly those, without going on to other methods, and keeps the record of the ones that
 * could not be removed, for wazuh-execd to try again. A block no method applied is recorded as such ("none"),
 * and its reversal removes nothing. Without a record (it could not be written, or read), the methods are tried
 * in order, as before. */
int timed_block(const char *srcip, int action, int ip_version, const char *argv0) {
    char log_msg[OS_MAXSTR];
    block_record_t record;
    // A record left empty (not written whole) says nothing: tried as without one
    bool recorded = record_load(srcip, &record) && record.count > 0;

    if (action == ENABLE_COMMAND || !recorded) {
        const firewall_method_t methods[] = {
            {"firewalld", timed_firewalld, true},
            {"iptables", timed_iptables, true},
            {"hostsdeny", timed_hostsdeny, false},
            {"route", timed_route, false},
            {NULL, NULL, false}
        };

        current_record = &record;
        int result = execute_firewall_chain(methods, srcip, action, ip_version, argv0);
        current_record = NULL;

        // Nothing to remove then: tried in vain, the reversal would fail at every attempt
        if (action == ENABLE_COMMAND && record.count == 0) {
            record_add(&record, "none", true);
        }
        if (action == ENABLE_COMMAND && !record_save(srcip, &record, argv0)) {
            snprintf(log_msg, sizeof(log_msg), "Could not record the block of %s: it will be reverted as before",
                     srcip);
            log_firewall_action(argv0, LOG_LEVEL_WARNING, "record", "save", log_msg);
        }
        return result;
    }

    block_record_t left = {.count = 0};

    for (int i = 0; i < record.count; i++) {
        const block_record_entry_t *entry = &record.entries[i];

        if (strcmp(entry->method, "none") == 0) {
            snprintf(log_msg, sizeof(log_msg), "No method blocked %s: nothing to unblock", srcip);
            log_firewall_action(argv0, LOG_LEVEL_INFO, entry->method, "keep", log_msg);
        } else if (!entry->owned) {
            snprintf(log_msg, sizeof(log_msg), "%s rule for %s was there before the block: left in place",
                     entry->method, srcip);
            log_firewall_action(argv0, LOG_LEVEL_INFO, entry->method, "keep", log_msg);
        } else if (record_remove(entry, srcip, ip_version, argv0)) {
            snprintf(log_msg, sizeof(log_msg), "IP %s successfully unblocked", srcip);
            log_firewall_action(argv0, LOG_LEVEL_INFO, entry->method, "success", log_msg);
        } else {
            snprintf(log_msg, sizeof(log_msg), "Could not unblock IP %s", srcip);
            log_firewall_action(argv0, LOG_LEVEL_WARNING, entry->method, "failed", log_msg);
            left.entries[left.count++] = *entry;
        }
    }

    if (!record_save(srcip, &left, argv0)) {
        snprintf(log_msg, sizeof(log_msg), "Could not update the record of the block of %s", srcip);
        log_firewall_action(argv0, LOG_LEVEL_WARNING, "record", "save", log_msg);
    }
    write_debug_file(argv0, "Ended");

    return left.count == 0 ? OS_SUCCESS : OS_INVALID;
}
#endif // PLATFORM_LINUX

#endif // !WIN32
