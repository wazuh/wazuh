/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "cJSON.h"
#include "shared.h"
#include <openssl/crypto.h>
#include "sha256_op.h"
#include "os_net.h"
#include "authd-config.h"
#include "auth.h"
#include "wazuhdb_queries_op.h"

#ifdef WAZUH_UNIT_TESTING
#define static
#ifdef WIN32
#include "../../unit_tests/wrappers/windows/libc/stdio_wrappers.h"
#include "../../unit_tests/wrappers/windows/winsock_wrappers.h"
#endif
#endif


#ifndef WIN32

//Alloc and create an agent removal command payload
static cJSON* w_create_agent_remove_payload(const char *id, const int purge);

//Parse an agent removal response
static int w_parse_agent_remove_response(const char* buffer,
                                         char *err_response,
                                         const int json_format,
                                         const int exit_on_error);
#endif

//Parse an agent addition response. reenroll_secret (#38993) may be NULL; when given it receives the
//master's re-enrollment secret, or "" when the answer carries none (not an error).
static int w_parse_agent_add_response(const char* buffer,
                                      char *err_response,
                                      char* id,
                                      char* key,
                                      char* reenroll_secret,
                                      const int json_format,
                                      const int exit_on_error,
                                      int *error_code);

//Alloc and create an agent addition command payload
static cJSON* w_create_agent_add_payload(const char *name,
                                         const char *ip,
                                         const char *groups,
                                         const char *key_hash,
                                         const char *key,
                                         const char *id,
                                         authd_force_options_t *force_options,
                                         const char *token_id,
                                         const char *reenroll_kid,
                                         const char *reenroll_bearer,
                                         const char *source,
                                         int64_t deadline_ms);


/* Read the agent name for the current agent
 * Returns NULL on error
 */
char *os_read_agent_name()
{
    char buf[1024 + 1];
    FILE *fp = NULL;

    mdebug2("Calling os_read_agent_name().");

    fp = wfopen(AGENT_INFO_FILE, "r");

    /* We give 1 second for the file to be created */
    if (!fp) {
        sleep(1);
        fp = wfopen(AGENT_INFO_FILE, "r");
    }

    if (!fp) {
        mdebug1(FOPEN_ERROR, AGENT_INFO_FILE, errno, strerror(errno));
        return (NULL);
    }

    buf[1024] = '\0';

    /* Get name */
    if (fgets(buf, 1024, fp)) {
        char *ret = NULL;
        int len;

        // strip the newlines
        len = strlen(buf) - 1;
        while (len > 0 && buf[len] == '\n')
            buf[len--] = '\0';

        os_strdup(buf, ret);
        fclose(fp);

        mdebug2("os_read_agent_name returned (%s).", ret);

        return (ret);
    }

    fclose(fp);
    return (NULL);
}

/* Get the <config-profile> of the agent from its parsed configuration file.
 * Only <agent> is read, as Read_Agent() does; the legacy <client> block ignores it.
 * If it is set more than once, in one <agent> block or in several, the last value wins, as
 * when the agent configuration is read. The nodes are walked as ReadConfig() does.
 * Returns "-" if it is not set, the value the agent info file holds in that case.
 */
static char *w_get_agent_profile_from_config(OS_XML *xml)
{
    XML_NODE roots = OS_GetElementsbyNode(xml, NULL);
    char *profile = NULL;

    for (size_t i = 0; roots && roots[i]; i++) {
        if (!roots[i]->element || strcmp(roots[i]->element, WAZUHCONFIG) != 0) {
            continue;
        }

        XML_NODE sections = OS_GetElementsbyNode(xml, roots[i]);

        for (size_t j = 0; sections && sections[j]; j++) {
            if (!sections[j]->element || strcmp(sections[j]->element, "agent") != 0) {
                continue;
            }

            XML_NODE options = OS_GetElementsbyNode(xml, sections[j]);

            for (size_t k = 0; options && options[k]; k++) {
                if (options[k]->element && options[k]->content &&
                    strcmp(options[k]->element, "config-profile") == 0) {
                    os_free(profile);
                    os_strdup(options[k]->content, profile);
                }
            }

            OS_ClearNode(options);
        }

        OS_ClearNode(sections);
    }

    OS_ClearNode(roots);

    if (!profile) {
        os_strdup("-", profile);
    }

    return profile;
}

/*  Read the agent profile name for the current agent
 *  Returns NULL on error
 *
 *  Description:
 *  Comma separated list of strings that used to identify what type
 *  of configuration is used for this agent.
 *  The profile name is set in the agent's etc/ossec.conf file
 *  It is matched with the ossec manager's agent.conf file to read
 *  configuration only applicable to this profile name.
 *  It is read from ossec.conf itself rather than from the agent info file, which only
 *  gets the profile of a new configuration once the agent has loaded its keys.
 */
char *os_read_agent_profile()
{
    OS_XML xml;
    char *profile;

    mdebug2("Calling os_read_agent_profile().");

    if (OS_ReadXML(WAZUHCONF, &xml) < 0) {
        merror(XML_ERROR, WAZUHCONF, xml.err, xml.err_line);
        OS_ClearXML(&xml);
        return (NULL);
    }

    profile = w_get_agent_profile_from_config(&xml);
    OS_ClearXML(&xml);

    mdebug2("os_read_agent_profile() = [%s]", profile);

    return (profile);
}

/* Write the agent info to the queue, for the other processes to read
 * Returns 1 on success or <= 0 on failure
 */
int os_write_agent_info(const char *agent_name, __attribute__((unused)) const char *agent_ip,
                        const char *agent_id, const char *cfg_profile_name)
{
    FILE *fp;

    fp = wfopen(AGENT_INFO_FILE, "w");
    if (!fp) {
        merror(FOPEN_ERROR, AGENT_INFO_FILE, errno, strerror(errno));
        return (0);
    }

    /* Nothing reads the profile line: os_read_agent_profile() takes it from ossec.conf */
    fprintf(
        fp,
        "%s\n-\n%s\n%s\n",
        agent_name,
        agent_id,
        (cfg_profile_name) ? cfg_profile_name : "-"
    );
    fclose(fp);
    return (1);
}

int w_validate_group_name(const char *group, char *response) {

    unsigned int i = 0;
    char valid_chars[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:;_-=+!@(),";
    int offset = 0;
    int valid_chars_length = strlen(valid_chars);
    const char *multigroup = strchr(group,MULTIGROUP_SEPARATOR);
    char *multi_group_cpy = NULL;
    char *save_ptr = NULL;

    os_calloc(OS_SIZE_65536,sizeof(char),multi_group_cpy);
    snprintf(multi_group_cpy,OS_SIZE_65536,"%s",group);

    if (strlen(group) == 0) {
        free(multi_group_cpy);
        mdebug1("At w_validate_group_name(): Group length is 0");
        if (response) {
            snprintf(response, 2048, "ERROR: Invalid group name: Empty Group");
        }
        return -8;
    }

    if (!multigroup && (strlen(group) > MAX_GROUP_NAME)) {
        free(multi_group_cpy);
        mdebug1("At w_validate_group_name(): Group length is over %d characters",MAX_GROUP_NAME);
        if (response) {
            snprintf(response, 2048, "ERROR: Invalid group name: %.255s... group is too large", group);
        }
        return -2;
    }
    else if (multigroup && strlen(group) > OS_SIZE_65536 -1 ) {
        free(multi_group_cpy);
        mdebug1("At w_validate_group_name(): Multigroup length is over %d characters",OS_SIZE_65536);
        if (response) {
            snprintf(response, 2048, "ERROR: Invalid group name: %.255s... multigroup is too large", group);
        }
        return -3;
    }

    /* Check if the group is only composed by ',' */
    unsigned int comas = 0;
    for (i = 0; i < strlen(group); i++) {
        if (group[i] == MULTIGROUP_SEPARATOR) {
            comas++;
        }
    }

    if (!multigroup) {
        offset = 1;
        valid_chars[valid_chars_length - offset] = '\0';
    }

    /* Check if the multigroups are empty or have consecutive ',' */
    if (multigroup) {

        const char delim[2] = ",";
        char *individual_group = strtok_r(multi_group_cpy, delim, &save_ptr);

        while( individual_group != NULL ) {

            /* Spaces are not allowed */
            if (strchr(individual_group,' ')) {
                free(multi_group_cpy);
                if (response) {
                    snprintf(response, 2048, "ERROR: Invalid group name: %.255s... white spaces are not allowed", group);
                }
                return -4;
            }

            /* Validate the individual group length */
            if (strlen(individual_group) > MAX_GROUP_NAME) {
                if (response) {
                    snprintf(response, 2048, "ERROR: Invalid group name: %.255s... group is too large", individual_group);
                }
                /* individual_group points into multi_group_cpy, free it only after formatting */
                free(multi_group_cpy);
                return -7;
            }

            individual_group = strtok_r(NULL, delim, &save_ptr);
        }

        /* Look for consecutive ',' */
        if (strstr(group,",,")) {
            free(multi_group_cpy);
            if (response) {
                snprintf(response, 2048, "ERROR: Invalid group name: %.255s... consecutive ',' are not allowed", group);
            }
            return -5;
        }
    }

    /* Check if the group is only composed by ',' */
    if (comas == strlen(group)) {
        free(multi_group_cpy);
        if (response) {
            snprintf(response, 2048, "ERROR: Invalid group name: %.255s... characters '\\/:*?\"<>|,' are prohibited", group);
        }
        return -1;
    }

    /* Check if the group starts or ends with ',' */
    if (group[0] == ',' || group[strlen(group) - 1] == ',' ) {
        free(multi_group_cpy);
        if (response) {
            snprintf(response, 2048, "ERROR: Invalid group name: %.255s... cannot start or end with ','", group);
        }
        return -6;
    }

    if (strspn(group,valid_chars) != strlen(group)) {
        free(multi_group_cpy);
        if (response) {
            snprintf(response, 2048, "ERROR: Invalid group name: %.255s... characters '\\/:*?\"<>|,' are prohibited", group);
        }
        return -1;
    }

    free(multi_group_cpy);
    return 0;
}

// Connect to Agentd. Returns socket or -1 on error.
int auth_connect() {
#ifndef WIN32
    return OS_ConnectUnixDomain(AUTH_LOCAL_SOCK, SOCK_STREAM, OS_MAXSTR);
#else
    return -1;
#endif
}

// Connect to Agentd with a receive deadline. Returns socket or -1 on error.
int auth_connect_timeout(__attribute__((unused)) int recv_timeout) {
#ifndef WIN32
    char sockname[PATH_MAX + 1];

    strncpy(sockname, AUTH_LOCAL_SOCK, sizeof(sockname) - 1);
    sockname[sizeof(sockname) - 1] = '\0';

    // Kept separate from auth_connect() rather than replacing it, because external_socket_connect
    // also imposes a hardcoded 5 second send timeout that no current caller has asked for.
    // Note only the receive side takes the parameter: a caller that has to bound its total time,
    // rather than the time of any one call, needs an elapsed-time budget of its own as well.
    return external_socket_connect(sockname, recv_timeout);
#else
    return -1;
#endif
}

// Close socket if valid.
int auth_close(int sock) {
    return (sock >= 0) ? close(sock) : 0;
}

static cJSON* w_create_agent_add_payload(const char *name,
                                         const char *ip,
                                         const char *groups,
                                         const char *key_hash,
                                         const char *key,
                                         const char *id,
                                         authd_force_options_t *force_options,
                                         const char *token_id,
                                         const char *reenroll_kid,
                                         const char *reenroll_bearer,
                                         const char *source,
                                         int64_t deadline_ms) {
    cJSON* request = cJSON_CreateObject();
    cJSON* arguments = cJSON_CreateObject();

    cJSON_AddItemToObject(request, "arguments", arguments);
    cJSON_AddStringToObject(request, "function", "add");
    cJSON_AddStringToObject(arguments, "name", name);
    cJSON_AddStringToObject(arguments, "ip", ip);

    if (groups) {
        cJSON_AddStringToObject(arguments, "groups", groups);
    }

    if (key_hash) {
        cJSON_AddStringToObject(arguments, "key_hash", key_hash);
    }

    if (key) {
        cJSON_AddStringToObject(arguments, "key", key);
    }

    if (id) {
        cJSON_AddStringToObject(arguments, "id", id);
    }

    // Enrollment token (#38993): only the id travels; the master resolves and counts it.
    if (token_id) {
        cJSON_AddStringToObject(arguments, "token_id", token_id);
    }

    // Re-enrollment (#38993): the bearer travels unverified -- the secret that signs it is in the
    // master's global.db, so the master is the node that judges it (local_reenroll()).
    if (reenroll_kid && reenroll_bearer) {
        cJSON *reenroll = cJSON_AddObjectToObject(arguments, "reenroll");
        cJSON_AddStringToObject(reenroll, "kid", reenroll_kid);
        cJSON_AddStringToObject(reenroll, "bearer", reenroll_bearer);
    }

    // Where the agent's request came from, for the master's log line only: `ip` cannot say it, since
    // it is the address to register (often "any"), not the peer's.
    if (source) {
        cJSON_AddStringToObject(arguments, "source", source);
    }

    // The instant after which remoted can no longer deliver the answer. The master
    // refuses a re-enrollment that arrives past it without rotating anything. Omitted when 0, which
    // authd reads as "no deadline" -- the behaviour that predates this.
    if (deadline_ms > 0) {
        cJSON_AddNumberToObject(arguments, "deadline_ms", (double)deadline_ms);
    }

    cJSON* j_force = w_force_options_to_json(force_options);
    if(j_force){
        cJSON_AddItemToObject(arguments, "force", j_force);
    }

    return request;
}

#define AGENT_ADD_RESPONSE_REPORT_INTERVAL 60

static time_t agent_add_response_last_report = 0;
static pthread_mutex_t agent_add_response_report_mutex = PTHREAD_MUTEX_INITIALIZER;

// A field of the wrong type is logged at most once every AGENT_ADD_RESPONSE_REPORT_INTERVAL seconds per process
static void w_report_agent_add_response_field(const char *name) {
    time_t now;
    int report = 0;

    w_mutex_lock(&agent_add_response_report_mutex);
    now = time(NULL);
    if (now < agent_add_response_last_report || now - agent_add_response_last_report >= AGENT_ADD_RESPONSE_REPORT_INTERVAL) {
        agent_add_response_last_report = now;
        report = 1;
    }
    w_mutex_unlock(&agent_add_response_report_mutex);

    if (report) {
        merror("Invalid agent addition response: field '%s' has an unexpected type.", name);
    }
}

static int w_parse_agent_add_response(const char* buffer, char *err_response, char* id, char* key, char* reenroll_secret, const int json_format, const int exit_on_error, int *error_code) {
    int result = 0;
    cJSON* response = NULL;
    cJSON * error = NULL;
    cJSON * message = NULL;
    cJSON * data = NULL;
    cJSON * data_id = NULL;
    cJSON * data_key = NULL;

    // Parse response
    const char *jsonErrPtr;
    if (response = cJSON_ParseWithOpts(buffer, &jsonErrPtr, 0), !response) {
        if (exit_on_error) {
            merror_exit("Parsing JSON response.");
        }
        result = -2;
    } else {
        // Get error field. A field of the wrong type is handled as a missing one.
        error = cJSON_GetObjectItem(response, "error");
        if (error && !cJSON_IsNumber(error)) {
            w_report_agent_add_response_field("error");
            error = NULL;
        }
        if (!error) {
            if (exit_on_error) {
                merror_exit("No such status from response.");
            }
            result = -2;
        }
        else {
            // Error response
            if (error->valueint > 0) {
                message = cJSON_GetObjectItem(response, "message");
                if (message && !(cJSON_IsString(message) && message->valuestring)) {
                    w_report_agent_add_response_field("message");
                    message = NULL;
                }
                if (json_format) {
                    printf("%s", buffer);
                }
                else if (!error_code) {
                    // A caller that asks for the code reports the rejection itself, at the level it decides
                    mwarn("%d: %s", error->valueint, message ? message->valuestring : "(undefined)");
                }
                if (error_code) {
                    *error_code = error->valueint;
                }
                result = -1;
            }
            //Success response
            else {
                // Get data field
                data = cJSON_GetObjectItem(response, "data");
                if (data && !cJSON_IsObject(data)) {
                    w_report_agent_add_response_field("data");
                    data = NULL;
                }
                if (!data) {
                    if (exit_on_error) {
                        merror_exit("No data received.");
                    }
                    result = -2;
                }
                else {
                    // Validate the requested fields before copying any of them
                    if (id) {
                        data_id = cJSON_GetObjectItem(data, "id");
                        if (data_id && !(cJSON_IsString(data_id) && data_id->valuestring)) {
                            w_report_agent_add_response_field("data.id");
                            data_id = NULL;
                        }
                        if (!data_id) {
                            if (exit_on_error) {
                                merror_exit("No id received.");
                            }
                            result = -2;
                        }
                    }
                    if (key && result == 0) {
                        data_key = cJSON_GetObjectItem(data, "key");
                        if (data_key && !(cJSON_IsString(data_key) && data_key->valuestring)) {
                            w_report_agent_add_response_field("data.key");
                            data_key = NULL;
                        }
                        if (!data_key) {
                            if (exit_on_error) {
                                merror_exit("No key received.");
                            }
                            result = -2;
                        }
                    }
                    if (result == 0) {
                        if (id) {
                            strncpy(id, data_id->valuestring, FILE_SIZE);
                            id[FILE_SIZE] = '\0';
                        }
                        if (key) {
                            strncpy(key, data_key->valuestring, KEYSIZE);
                            key[KEYSIZE] = '\0';
                        }
                    }
                    if (reenroll_secret && result == 0) {
                        /* Optional (#38993): a master that predates the re-enrollment secret answers without
                         * it, and that is not an error -- the caller then simply has none to hand back. */
                        cJSON *data_secret = cJSON_GetObjectItem(data, "reenroll_secret");
                        if (data_secret && cJSON_IsString(data_secret) && data_secret->valuestring) {
                            strncpy(reenroll_secret, data_secret->valuestring, AGENT_REENROLL_SECRET_HEX_CHARS);
                            reenroll_secret[AGENT_REENROLL_SECRET_HEX_CHARS] = '\0';
                        } else {
                            reenroll_secret[0] = '\0';
                        }
                    }
                }
            }
        }
    }

    // Create an error response if needed
    if (err_response) {
        if (result == -1) {
            snprintf(err_response, 2048, "ERROR: %s", message ? message->valuestring : "(undefined)");
        }
        else if (result == -2) {
            snprintf(err_response, 2048, "ERROR: Invalid message format");
        }
    }

    cJSON_Delete(response);

    return result;
}

#ifndef WIN32
cJSON* w_create_sendsync_payload(const char *daemon_name, cJSON *message) {
    cJSON * request = cJSON_CreateObject();

    cJSON_AddStringToObject(request, "daemon_name", daemon_name);
    cJSON_AddItemToObject(request, "message", message);

    return request;
}

static cJSON* w_create_agent_remove_payload(const char *id, const int purge) {
    cJSON* request = cJSON_CreateObject();
    cJSON* arguments = cJSON_CreateObject();

    cJSON_AddItemToObject(request, "arguments", arguments);
    cJSON_AddStringToObject(request, "function", "remove");
    cJSON_AddStringToObject(arguments, "id", id);
    if (purge >= 0) {
        cJSON_AddNumberToObject(arguments, "purge", purge);
    }

    return request;
}

static int w_parse_agent_remove_response(const char* buffer, char *err_response, const int json_format, const int exit_on_error) {
    int result = 0;
    cJSON* response = NULL;
    cJSON * error = NULL;
    cJSON * message = NULL;

    // Parse response
    const char *jsonErrPtr;
    if (response = cJSON_ParseWithOpts(buffer, &jsonErrPtr, 0), !response) {
        if (exit_on_error) {
            merror_exit("Parsing JSON response.");
        }
        result = -2;
        return result;
    }

    // Detect error field
    if (error = cJSON_GetObjectItem(response, "error"), !error) {
        if (exit_on_error) {
            merror_exit("No such status from response.");
        }
        result = -2;
    }
    // Error response
    else if (error->valueint > 0) {
        message = cJSON_GetObjectItem(response, "message");
        if (json_format) {
            printf("%s", buffer);
        } else {
            merror("%d: %s", error->valueint, message ? message->valuestring : "(undefined)");
        }
        result = -1;
    }

    // Create an error response if needed
    if (err_response) {
        if (result == -1) {
            snprintf(err_response, 2048, "ERROR: %s", message ? message->valuestring : "(undefined)");
        }
        else if (result == -2) {
            snprintf(err_response, 2048, "ERROR: Invalid message format");
        }
    }

    cJSON_Delete(response);

    return result;
}

int w_send_clustered_message(const char* command, const char* payload, char* response) {
    char sockname[PATH_MAX + 1] = {0};
    int sock = -1;
    int result = 0;
    int response_length = 0;
    int send_attempts = 0;
    bool send_error = FALSE;

    strcpy(sockname, CLUSTER_SOCK);
    for (send_attempts = 0; send_attempts < CLUSTER_SEND_MESSAGE_ATTEMPTS; ++send_attempts) {
        result = 0;
        send_error = FALSE;
        if (sock = external_socket_connect(sockname, WAZUH_IPC_TIMEOUT), sock >= 0) {
            if (OS_SendSecureTCPCluster(sock, command, payload, strlen(payload)) >= 0) {
                if (response_length = OS_RecvSecureClusterTCP(sock, response, OS_MAXSTR), response_length <= 0) {
                    switch (response_length) {
                    case -2:
                        mdebug1("Cluster error detected");
                        send_error = TRUE;
                        break;
                    case -1:
                        mdebug1("OS_RecvSecureClusterTCP(): %s", strerror(errno));
                        send_error = TRUE;
                        break;
                    case 0:
                        mdebug1("Empty message from local client.");
                        break;
                    case OS_MAXLEN:
                        merror("Received message > %i", OS_MAXSTR);
                        break;
                    }
                    result = -1;
                } else if (response_length >= OS_MAXSTR) {
                    /* The callers' buffers hold OS_MAXSTR bytes and they read the answer as a string:
                     * one that fills the buffer leaves no room for its terminator. */
                    merror("Received message >= %i", OS_MAXSTR);
                    response[0] = '\0';
                    result = -1;
                } else {
                    /* OS_RecvSecureClusterTCP() does not terminate what it reads */
                    response[response_length] = '\0';
                }
            }
            else {
                mdebug1("OS_SendSecureTCPCluster(): %s", strerror(errno));
                send_error = TRUE;
                result = -2;
            }
            close(sock);
        }
        else {
            mdebug1("Could not connect to socket '%s': %s (%d).", sockname, strerror(errno), errno);
            result = -2;
            send_error = TRUE;
        }

        if (!send_error) {
            break;
        } else if (send_attempts == CLUSTER_SEND_MESSAGE_ATTEMPTS - 1) {
            mwarn("Could not send message through the cluster after '%d' attempts.", CLUSTER_SEND_MESSAGE_ATTEMPTS);
        } else {
            sleep(1);
        }
    }

    return result;
}

//Send a clustered agent add request.
int w_request_agent_add_clustered(char *err_response,
                                  const char *name,
                                  const char *ip,
                                  const char *groups,
                                  const char *key_hash,
                                  char **id,
                                  char **key,
                                  char **reenroll_secret,
                                  authd_force_options_t *force_options,
                                  const char *agent_id,
                                  const char *token_id,
                                  const char *reenroll_kid,
                                  const char *reenroll_bearer,
                                  const char *source,
                                  int64_t deadline_ms,
                                  int *master_error_code) {
    int result;
    char response[OS_MAXSTR + 1];
    char new_id[FILE_SIZE+1] = { '\0' };
    char new_key[KEYSIZE+1] = { '\0' };
    char new_secret[AGENT_REENROLL_SECRET_HEX_CHARS + 1] = { '\0' };

    cJSON* message = w_create_agent_add_payload(name, ip, groups, key_hash, *key, agent_id, force_options, token_id, reenroll_kid, reenroll_bearer, source, deadline_ms);

    // A caller that takes no re-enrollment secret back is a worker's port-1515 listener, whose protocol
    // cannot deliver one: mark the request so that the master issues (and stores) none.
    if (!reenroll_secret) {
        cJSON_AddTrueToObject(cJSON_GetObjectItem(message, "arguments"), "legacy");
    }

    cJSON* payload = w_create_sendsync_payload("authd", message);
    char* output = cJSON_PrintUnformatted(payload);
    cJSON_Delete(payload);

    if (result = w_send_clustered_message("sendsync", output, response), result == 0) {
        result = w_parse_agent_add_response(response, err_response, new_id, new_key, reenroll_secret ? new_secret : NULL, FALSE, FALSE, master_error_code);
    }
    else if (err_response) {
        snprintf(err_response, 2048, "ERROR: Cannot communicate with master");
    }

    free(output);
    if (0 == result) {
        os_strdup(new_id, *id);
        os_strdup(new_key, *key);
        if (reenroll_secret) {
            // Empty when the master sent none (#38993): the caller treats "" as absent.
            os_strdup(new_secret, *reenroll_secret);
        }
    }
    OPENSSL_cleanse(new_secret, sizeof(new_secret));
    OPENSSL_cleanse(response, sizeof(response)); // the master's answer carried the key and the secret

    return result;
}

//Send a clustered agent remove request.
int w_request_agent_remove_clustered(char *err_response, const char* agent_id, int purge) {
    int result;
    char response[OS_MAXSTR + 1];

    cJSON* message = w_create_agent_remove_payload(agent_id, purge);
    cJSON* payload = w_create_sendsync_payload("authd", message);
    char* output = cJSON_PrintUnformatted(payload);
    cJSON_Delete(payload);

    if (result = w_send_clustered_message("sendsync", output, response), result == 0) {
        result = w_parse_agent_remove_response(response, err_response, FALSE, FALSE);
    }
    else if (err_response) {
        snprintf(err_response, 2048, "ERROR: Cannot communicate with master");
    }

    free(output);

    return result;
}
#endif //!WIN32

//Send a local agent add request.
int w_request_agent_add_local(int sock, char *id, const char *name, const char *ip, const char *groups, const char *key, authd_force_options_t *force_options, const int json_format, const char *agent_id, int exit_on_error) {
    int result;

    // No deadline: a local request has no remoted budget behind it.
    cJSON* payload = w_create_agent_add_payload(name, ip, groups, NULL, key, agent_id, force_options, NULL, NULL, NULL, NULL, 0);
    char* output = cJSON_PrintUnformatted(payload);
    cJSON_Delete(payload);

    if (OS_SendSecureTCP(sock, strlen(output), output) < 0) {
        if (exit_on_error) {
            merror_exit("OS_SendSecureTCP(): %s", strerror(errno));
        }
        free(output);
        result = -2;
        return result;
    }
    free(output);

    char response[OS_MAXSTR + 1];
    ssize_t length;
    if (length = OS_RecvSecureTCP(sock, response, OS_MAXSTR), length < 0) {
        if (exit_on_error) {
            merror_exit("OS_RecvSecureTCP(): %s", strerror(errno));
        }
        result = -1;
        return result;
    } else if (length == 0) {
        if (exit_on_error) {
            merror_exit("Empty message from local server.");
        }
        result = -1;
        return result;
    } else {
        response[length] = '\0';
        result = w_parse_agent_add_response(response, NULL, id, NULL, NULL, json_format, exit_on_error, NULL);
    }

    return result;
}


char * get_agent_id_from_name(const char *agent_name) {

    FILE *fp;
    char *path = NULL;
    char *buffer = NULL;

    os_calloc(PATH_MAX,sizeof(char),path);
    os_calloc(OS_SIZE_65536 + 1,sizeof(char),buffer);

    snprintf(path,PATH_MAX,"%s", KEYS_FILE);

    fp = wfopen(path, "r");

    if (!fp) {
        mdebug1("Couldnt open file '%s'", KEYS_FILE);
        os_free(path);
        os_free(buffer);
        return NULL;
    }

    os_free(path);

    while(fgets (buffer, OS_SIZE_65536, fp) != NULL) {

        char **parts;

        parts = OS_StrBreak(' ',buffer,4);

        if (!parts) {
            continue;
        }

        // Make sure we have 4 parts
        int count = 0;
        int j;
        for (j = 0; parts[j]; j++) {
            count++;
        }

        if (count < 3) {
            free_strarray(parts);
            os_free(buffer);
            fclose(fp);
            return NULL;
        }

        // If the agent name is the same, return its ID
        if (strcmp(parts[1],agent_name) == 0) {
            char *id = strdup(parts[0]);
            fclose(fp);
            free_strarray(parts);
            os_free(buffer);
            return id;
        }

        free_strarray(parts);
    }

    fclose(fp);
    os_free(buffer);

    return NULL;
}

cJSON* w_force_options_to_json(authd_force_options_t *force_options){
    if(!force_options){
        return NULL;
    }

    cJSON* j_force_options = cJSON_CreateObject();
    cJSON* j_disconnected_time = cJSON_CreateObject();

    cJSON_AddBoolToObject(j_disconnected_time, "enabled", force_options->disconnected_time_enabled);
    cJSON_AddNumberToObject(j_disconnected_time, "value", force_options->disconnected_time);
    cJSON_AddItemToObject(j_force_options, "disconnected_time", j_disconnected_time);

    cJSON_AddBoolToObject(j_force_options, "enabled", force_options->enabled);
    cJSON_AddBoolToObject(j_force_options, "key_mismatch", force_options->key_mismatch);
    cJSON_AddNumberToObject(j_force_options, "after_registration_time", force_options->after_registration_time);

    return j_force_options;
}

/* Destinations of the route lookups (1.1.1.1 and 2606:4700::1111). connect() on a UDP socket sends nothing. */
#define PRIMARY_IP_PROBE_V4 0x01010101U
#define PRIMARY_IP_PROBE_PORT 53
static const uint8_t PRIMARY_IP_PROBE_V6[16] = { 0x26, 0x06, 0x47, 0x00, [14] = 0x11, [15] = 0x11 };

#ifdef __linux__
/* Source address preferences (RFC 5014); not every libc exports them. */
#ifndef IPV6_ADDR_PREFERENCES
#define IPV6_ADDR_PREFERENCES 72
#endif
#ifndef IPV6_PREFER_SRC_PUBLIC
#define IPV6_PREFER_SRC_PUBLIC 0x0002
#endif
#endif

/**
 * @brief Get the source address the host would use to reach the probe destination of a family
 *
 * On Linux, the IPv6 lookup asks for a public source address instead of a temporary one.
 *
 * @param family AF_INET or AF_INET6.
 * @return Allocated string with the address (IPv6 expanded), or NULL if there is no route or the
 *         source is unspecified or IPv6 link-local.
 */
static char * get_route_source_ip(int family) {
    struct sockaddr_storage dst;
    struct sockaddr_storage src;
    socklen_t dst_len;
    socklen_t src_len = sizeof(src);
    char address[IPSIZE + 1] = { '\0' };
    char * retval = NULL;
    int found = OS_INVALID;

    memset(&dst, 0, sizeof(dst));
    memset(&src, 0, sizeof(src));

    if (AF_INET6 == family) {
        struct sockaddr_in6 * dst6 = (struct sockaddr_in6 *)&dst;
        dst6->sin6_family = AF_INET6;
        dst6->sin6_port = htons(PRIMARY_IP_PROBE_PORT);
        memcpy(&dst6->sin6_addr, PRIMARY_IP_PROBE_V6, sizeof(PRIMARY_IP_PROBE_V6));
        dst_len = sizeof(struct sockaddr_in6);
    } else {
        struct sockaddr_in * dst4 = (struct sockaddr_in *)&dst;
        dst4->sin_family = AF_INET;
        dst4->sin_port = htons(PRIMARY_IP_PROBE_PORT);
        dst4->sin_addr.s_addr = htonl(PRIMARY_IP_PROBE_V4);
        dst_len = sizeof(struct sockaddr_in);
    }

    int type = SOCK_DGRAM;
#ifdef SOCK_CLOEXEC
    type |= SOCK_CLOEXEC;
#endif
    int sock = socket(family, type, 0);

    if (sock < 0) {
        return NULL;
    }

#if !defined(WIN32) && !defined(SOCK_CLOEXEC)
    fcntl(sock, F_SETFD, FD_CLOEXEC);
#endif

#ifdef __linux__
    if (AF_INET6 == family) {
        // Prefer the stable address over a temporary one, which rotates. Best effort.
        const int prefs = IPV6_PREFER_SRC_PUBLIC;
        (void)setsockopt(sock, IPPROTO_IPV6, IPV6_ADDR_PREFERENCES, &prefs, sizeof(prefs));
    }
#endif

    if (connect(sock, (struct sockaddr *)&dst, dst_len) == 0 &&
        getsockname(sock, (struct sockaddr *)&src, &src_len) == 0 &&
        src.ss_family == family) {
        if (AF_INET6 == family) {
            const struct in6_addr * addr6 = &((struct sockaddr_in6 *)&src)->sin6_addr;

            if (!IN6_IS_ADDR_UNSPECIFIED(addr6) && !IN6_IS_ADDR_LINKLOCAL(addr6)) {
                found = get_ipv6_string(*addr6, address, IPSIZE);
            }
        } else {
            const struct in_addr * addr4 = &((struct sockaddr_in *)&src)->sin_addr;

            if (addr4->s_addr != INADDR_ANY) {
                found = get_ipv4_string(*addr4, address, IPSIZE);
            }
        }
    }

#ifdef WIN32
    closesocket(sock);
#else
    close(sock);
#endif

    if (OS_SUCCESS == found) {
        os_strdup(address, retval);
    }

    return retval;
}

/* Get the primary IP address of the host */
char * getPrimaryIP(void) {
    const int families[] = { AF_INET, AF_INET6 };

    for (size_t i = 0; i < sizeof(families) / sizeof(families[0]); i++) {
        char * ip = get_route_source_ip(families[i]);

        if (ip) {
            return ip;
        }
    }

    return NULL;
}
