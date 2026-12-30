/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"

#ifndef WIN32
#define AR_LOG_DIR "logs"
#define AR_LOG_FILE_NAME "active-responses.log"
#else
#define LOG_FILE "active-response\\active-responses.log"
#endif

#define COMMANDSIZE_4096 4096
#define AR_COMMAND_ATTEMPTS 5

#define AR_VERSION 1
#define AR_MODULE_NAME "active-response"
#define CHECK_KEYS_ENTRY "check_keys"

/**
 * Enumeration of the available commands
 * */
typedef enum _ar_command_list {
    ENABLE_COMMAND = 0,
    DISABLE_COMMAND,
    CONTINUE_COMMAND,
    ABORT_COMMAND
} ar_command_list;

/**
 * Write the incomming message in active-responses log file.
 * @param ar_name Name of active response
 * @param msg Incomming message to write
 * */
void write_debug_file(const char *ar_name, const char *msg);

/**
 * @brief Set wazuh home directory and check message from stdin
 * @param argv Arguments of the script
 * @param message JSON message from stdin
 * @return Command from message
 */
int setup_and_check_message(char **argv, cJSON **message);

/**
 * @brief Send message with keys and check message from stdin
 * @param argv Arguments of the script
 * @param keys Keys to be sent
 * @return Command from message
 */
int send_keys_and_check_message(char **argv, char **keys);

/**
 * Get the json structure from input
 * Caller must call cJSON_Delete() to release the object
 * @param input Input to validate
 * @return JSON input or NULL on Invalid
 * */
cJSON* get_json_from_input(const char *input);

/**
 * Get command from input
 * @param input Input
 * @return char * with the command or NULL on fail
 * */
const char* get_command_from_json(const cJSON *input);

/**
 * Get alert from input (WCS format)
 * Returns the entire root JSON object which contains the alert data
 * @param input Input
 * @return JSON alert or NULL on Invalid.
 * */
const cJSON* get_alert_from_json(const cJSON *input);

/**
 * Get source IP from input (WCS-compliant: source.ip at root level)
 * @param input Input
 * @return char * with the source IP or NULL on fail
 * */
const char* get_srcip_from_json(const cJSON *input);

/**
 * Get username from input (WCS-compliant: user.name at root level) and validate its format
 * @param input Input
 * @return char * with the username or NULL on fail or invalid username
 * */
const char* get_username_from_json(const cJSON *input);

/**
 * Validate username format
 * Accepts only [A-Za-z0-9._-] plus '$' anywhere for machine accounts, and rejects
 * a leading dash so the name cannot be read as an option. '@' is excluded: only
 * local accounts can be locked, and those cannot carry a realm suffix.
 * Rejects: reserved names (root), empty strings, null, names over 256 bytes
 * @param username Username to validate
 * @retval 1 If username is valid
 * @retval 0 If username is invalid
 * */
int is_valid_username(const char *username);

/**
 * Get extra_args from input
 * @param input Input
 * @return char * with the extra_args or NULL on fail
 * */
char* get_extra_args_from_json(const cJSON *input);

/**
 * Get keys from input
 * @param input Input
 * @return char * with the keys or NULL on fail
 * */
char* get_keys_from_json(const cJSON *input);

/**
 * @brief This function splits a string using a delimiter
 * @param output_buf buffer output
 * @param delimiter  delimiter used to split the string
 * @param strBefore  buffer to store split string before delimiter
 * @param strAfter   buffer to store split string after delimiter
*/
void splitStrFromCharDelimiter(const char * output_buf, const char delimiter, char * strBefore, char * strAfter);

/**
 * @brief It looks for a string that matches pattern 1, if it finds it, it looks again for pattern 2, there should be spaces in the middle between the patterns.
 * @param output_buf buffer where search
 * @param str_pattern_1 pattern to match
 * @param str_pattern_2 pattern to match
 * @return 1 or 0
 * @example output_buf -> "... Status:    Disabled ..."
 *          isEnabledFromPattern(output_buf, "Status: ", "Enabled")
 *            if it matches pattern 1 look for pattern 2 and if found, it returns 1
 *          isEnabledFromPattern(output_buf, "Status: ", NULL)
 *            find only by "Status"
*/
int isEnabledFromPattern(const char * output_buf, const char * str_pattern_1, const char * str_pattern_2);

/**
 * Validate that a string is a bare numeric IP address and return its version.
 *
 * Unlike get_ip_version(), this checks the text itself (a strict dotted quad for IPv4, a
 * character whitelist for IPv6) and does NOT rely on getaddrinfo/DNS, so it is available on every platform (get_ip_version is compiled
 * out on Windows). Besides classifying the family it rejects any value that is not a plain
 * numeric IP - no CIDR prefix, whitespace or shell metacharacters - which is required before
 * a source IP is placed on a command line (e.g. the Windows netsh/route invocations, where
 * arguments are not quoted).
 * @param srcip IP string to validate
 * @retval 4 If srcip is a bare IPv4 address
 * @retval 6 If srcip is a bare IPv6 address
 * @retval OS_INVALID If srcip is NULL, empty, out of range or contains any other character
 * */
int validate_srcip(const char *srcip);

#ifndef WIN32

/**
 * Canonicalize a numeric IP into its standard text form (e.g. "2001:0db8::1" -> "2001:db8::1")
 * using strict inet_pton parsing; non-canonical IPv4 forms (octal, hex, short) are rejected
 * @param ip Numeric IP to canonicalize
 * @param output Buffer that receives the canonical form
 * @param output_size Size of output
 * @retval true on success
 * @retval false on error or non-canonical/invalid IP
 * */
bool canonicalize_ip(const char *ip, char *output, size_t output_size);

/**
 * Check whether a hosts.deny file line is exactly the Wazuh-managed rule
 * (trailing EOL/whitespace ignored), so substrings never match
 * @param line Line read from hosts.deny
 * @param rule Exact rule Wazuh writes (e.g. "ALL:10.0.0.1")
 * @retval true if the line is that rule
 * @retval false otherwise
 * */
bool hosts_deny_rule_matches(const char *line, const char *rule);

/**
 * Write process pid to lock simultaneous executions of the script
 * @param lock_path Path of the folder to lock
 * @param lock_pid_path Path of the file to lock
 * @param log_path Messages log file
 * @param proc_name Name of the proces to lock/unlock
 * @return OS_SUCCESS or OS_INVALID
 * */
int lock(const char *lock_path, const char *lock_pid_path, const char *log_path, const char *proc_name);

/**
 * Remove lock
 * @param lock_path Path of the folder to lock
 * @param log_path Messages log file
 * */
void unlock(const char *lock_path, const char *log_path);

/**
 * Check ip version from a string. An IPv4 address must be a dotted quad without leading zeros
 * @param ip Ip to check version
 * @retval 4 If ip is ipv4
 * @retval 6 If ip is ipv6
 * @retval OS_INVALID on Invalid IP or error
 * */
int get_ip_version(const char *ip);

/**
 * Run a command and check that it exits with 0. Retries with a growing delay
 * while it cannot be started or exits with 4. Logs the command when it fails
 * @param ar_name Active response name for the log
 * @param path Binary to run
 * @param argv NULL-terminated argument list
 * @return OS_SUCCESS or OS_INVALID
 * */
int execute_command_with_retry(const char *ar_name, const char *path, char * const *argv);

#endif
