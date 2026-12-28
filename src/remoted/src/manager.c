/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "remoted.h"
#include "state.h"
#include "remoted_op.h"
#include "cluster_utils.h"
#include "wazuhdb_queries_op.h"
#include "os_net.h"
#include "sha256_op.h"
#include "agent_metadata_db.h"
#include "legacy_merged_sum.h"
#include <pthread.h>

#if defined(__FreeBSD__) || defined(__MACH__)
#define HOST_NAME_MAX 64
#endif

#ifdef WAZUH_UNIT_TESTING
// Remove STATIC qualifier from tests
  #define STATIC

// Redefine wazuh_version
  #undef __wazuh_version
  #define __wazuh_version "v5.0.0"
#else
  #define STATIC static
#endif

/* Internal structures */
/* What tells one version of a shared file from another. The modification time alone is not enough:
 * a rewrite can land in the timestamp an earlier scan already recorded. */
typedef struct _file_stamp {
    struct timespec m_time;
    off_t size;
    ino_t inode;
} file_stamp;

typedef struct _file_time {
    char *name;
    file_stamp stamp;
} file_time;

typedef struct group_t {
    char *name;
    OSHash *f_time;
    os_md5 merged_sum;
    os_md5 legacy_merged_sum;      ///< merged_sum in the 4.x layout (with ar.conf), as 4.x agents report it
    os_md5 legacy_basis_sum;       ///< merged_sum that legacy_merged_sum was computed from
    os_md5 legacy_basis_ar_sum;    ///< ar.conf MD5 that legacy_merged_sum was computed with
    bool has_changed;
    bool exists;
} group_t;

static OSHash *invalid_files;

static const char *IGNORE_LIST[] = { SHAREDCFG_FILENAME, NULL };

/* Internal functions prototypes */

/**
 * @brief Process group, update file time structure and create merged.mg file
 * @param group Group name
 * @param _f_time File time table to update
 * @param _merged_sum Merged sum to update
 * @param sharedcfg_dir Group directory
 * @param create_merged Flag indicating if merged.mg needs to be created
 * @param is_multigroup Flag indicating if this is a multigroup
 */
STATIC void c_group(const char *group, OSHash **_f_time, os_md5 *_merged_sum, char *sharedcfg_dir, bool create_merged, bool is_multigroup);

/**
 * @brief Process multigroup, update file time structure and create merged.mg file
 * @param multi_group Multigroup name
 * @param _f_time File time table to update
 * @param _merged_sum Merged sum to update
 * @param hash_multigroup Multigroup hash
 * @param create_merged Flag indicating if merged.mg needs to be created
 */
STATIC void c_multi_group(char *multi_group, OSHash **_f_time, os_md5 *_merged_sum, char *hash_multigroup, bool create_merged);

/**
 * @brief Reload the ar.conf that the 4.x merged.mg layout embeds (staged file or built-in default)
 */
STATIC void refresh_legacy_ar_conf(void);

/**
 * @brief Update a group's 4.x-layout merged.mg sum when its merged.mg or the ar.conf changed
 * @param group Group or multigroup structure, with merged_sum already updated
 * @param sharedcfg_dir Directory holding the group folder
 * @param dir_name Group folder name (the hash for a multigroup)
 */
STATIC void refresh_legacy_merged_sum(group_t *group, const char *sharedcfg_dir, const char *dir_name);

/**
 * @brief Process groups and multigroups files
 * @param initial_scan Flag indicating if it is the first scan
 */
STATIC void c_files(bool initial_scan);

/**
 * @brief Analize and generate new groups, update existing groups
 */
STATIC void process_groups();

/**
 * @brief Analize and generate new multigroups, update existing multigroups
 */
STATIC void process_multi_groups();

/**
 * @brief Whether a string can be the directory of one group.
 *
 * Same rule wazuh-db applies when a group is written (wdb_global_validate_group_name()): letters,
 * digits, '_', '.' and '-', at most MAX_GROUP_NAME characters, never "." or "..".
 *
 * @param group Group name, with no separator.
 * @param length Its length.
 */
STATIC bool rem_valid_group_token(const char *group, size_t length);

/**
 * @brief Whether every group of a comma-separated list passes rem_valid_group_token().
 */
STATIC bool rem_valid_group_list(const char *groups);

/**
 * @brief Whether a string can be the directory of a multigroup: 1 to WDB_GROUP_HASH_SIZE hexadecimal digits.
 */
STATIC bool rem_valid_group_hash(const char *hash);

/**
 * @brief Delete all groups that no longer exist
 */
STATIC void process_deleted_groups();

/**
 * @brief Delete all multigroups that no longer exist
 * @param initial_scan Flag indicating if it is the first scan
 */
STATIC void process_deleted_multi_groups(bool initial_scan);

/**
 * @brief Add file time structure to group hash table
 * @param _f_time File time table to update
 * @param name File name
 * @param attrib File attributes, as returned by stat
 */
STATIC void ftime_add(OSHash **_f_time, const char *name, const struct stat *attrib);

/**
 * @brief Take from a file's attributes what tells this version of the file from another
 * @param attrib File attributes, as returned by stat
 * @return Modification time (with nanoseconds), size and inode of the file
 */
STATIC file_stamp file_stamp_from_stat(const struct stat *attrib);

/**
 * @brief Check whether two stamps belong to the same version of a file
 * @return true Same modification time (to the nanosecond), size and inode
 * @return false Any of them differs
 */
STATIC bool file_stamp_equal(const file_stamp *a, const file_stamp *b);

/**
 * @brief Compare and check if the files of a group have changed: a file added, removed, or with
 *        another modification time (to the nanosecond), size or inode
 * @param old_time File time table of previous scan
 * @param new_time File time table of new scan
 * @return true Changed
 * @return false Didn't change
 */
STATIC bool ftime_changed(OSHash *old_time, OSHash *new_time);

/**
 * @brief Check if any group of a given multigroup has changed
 * @param multi_group Multigroup name
 * @return true Any group changed
 * @return false Groups didn't change
 */
STATIC bool group_changed(const char *multi_group);

/**
 * @brief Get agent group
 * @param agent_id. Agent id to assign a group
 * @param msg. Message from agent to process and validate current configuration files
 * @param group. Name of the found group, it will include the name of the group or 'default' group or NULL if it fails.
 * @param wdb_sock Wazuh-DB socket.
 * @return OS_SUCCESS if it found or assigned a group, OS_INVALID otherwise
 */
STATIC int lookfor_agent_group(const char *agent_id, char *msg, char **group, int *wdb_sock);

/**
 * @brief Redirect the request to the master node to assign a group
 * @param agent_id. Agent id to assign a group
 * @param md5. MD5 sum used if guessing is enabled
 * @return JSON* with group name if successful, NULL otherwise
 */
STATIC cJSON *assign_group_to_agent_worker(const char *agent_id, const char *md5);

/**
 * @brief Send a shared file to an agent
 * @param agent_id ID of the destination agent
 * @param group Name of the group where the file is located
 * @param name Name of the file
 * @param sum MD5 of the file
 * @param sharedcfg_dir Directory where the file is located
 * @return OS_SUCCESS if the file was sent, OS_INVALID otherwise
 */
static int send_file_toagent(const char *agent_id, const char *group, const char *name, const char *sum, char *sharedcfg_dir);

/**
 * @brief Validate files to be shared with agents, update invalid file hash table
 * @param src_path Source path of the files to validate
 * @param finalfp Handler of temporal file
 * @param _f_time File time table to update
 * @param create_merged Flag indicating if merged.mg needs to be created
 * @param is_multigroup Flag indicating if this is a multigroup
 * @param path_offset Variable that indicates the necessary offset for the MergeAppendFile function
 * @return 1 on shared file creation success, 0 on shared file creation failure
 */
STATIC int validate_shared_files(const char *src_path, FILE *finalfp, OSHash **_f_time, bool create_merged, bool is_multigroup, int path_offset);

/**
 * @brief Copy the contents of one directory to another
 * @param src_path Source path of the files to copy
 * @param dst_path Destination path of the files
 * @param group Group name
 */
STATIC void copy_directory(const char *src_path, const char *dst_path, char *group);

/**
 * @brief Create and send response to agent when exist any problem with agent version and set the status_code and agent version in db
 * @param agent_id ID of the destination agent
 * @param msg Message to send
 * @param status_code Status code to set
 * @param version Agent version to set
 * @param wdb_sock Wazuh-DB socket
 */
STATIC void send_wrong_version_response(const char *agent_id, char *msg, agent_status_code_t status_code, char *version, int *wdb_sock);

/* Groups structures */
static OSHash *groups;
static OSHash *multi_groups;

static time_t _stime;

/* For the last message tracking */
static w_linked_queue_t *pending_queue;
OSHash *pending_data;

/* pthread mutex variables */
static pthread_mutex_t lastmsg_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t files_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Hash table for multigroups */
OSHash *m_hash;

/* Interval polling */
static int poll_interval_time = 0;

/* ar.conf as 4.x managers merged it, to recognise the merged.mg sums 4.x agents report */
static char *legacy_ar_conf;
static size_t legacy_ar_conf_len;
static os_md5 legacy_ar_conf_sum;
#define LEGACY_AR_CONF_NOT_LOADED (-2)
static int legacy_ar_conf_state = LEGACY_AR_CONF_NOT_LOADED;
static char legacy_ar_conf_reason[OS_SIZE_256];

/* This variable is used to prevent flooding when group files exceed the maximum size */
static int reported_path_size_exceeded = 0;

// Frees data in m_hash table
void cleaner(void* data) {
    os_free(data);
}

// Frees file time structure
void free_file_time(void *data) {
    if (data) {
        file_time *f_time = (file_time *)data;
        os_free(f_time->name);
        os_free(f_time);
    }
}

/* Pre process control message and return whether it should be queued for wdb processing
 * Returns: 1 if message should be queued, 0 if not, -1 on error
 * Runs under the key lock, so it only decides whether the agent is owed an ACK (*send_ack): the caller
 * sends it after releasing the lock.
 */
int validate_control_msg(const keyentry * key, char *r_msg, size_t msg_length, char **cleaned_msg, int *is_startup, int *is_shutdown, bool *send_ack)
{
    char *end = NULL;

    *is_startup = 0;
    *is_shutdown = 0;
    *cleaned_msg = NULL;
    *send_ack = false;

    /* Handle HC_REQUEST messages immediately - don't queue them */
    if (strncmp(r_msg, HC_REQUEST, strlen(HC_REQUEST)) == 0) {
        char * counter = r_msg + strlen(HC_REQUEST);
        char * payload = NULL;

        if (payload = strchr(counter, ' '), !payload) {
            rem_log_rejected_frame(REM_REJECT_REQUEST, "Request control format error from agent ID '%s'.", key->id);
            mdebug2("r_msg = \"%s\"", r_msg);
            return -1;
        }

        *(payload++) = '\0';

        req_save(key->id, counter, payload, msg_length - (payload - r_msg));
        rem_inc_recv_ctrl_request();
        return 0;  // Don't queue HC_REQUEST messages
    }

    /* Filter UTF-8 characters */
    char * clean = w_utf8_filter(r_msg, true);
    *cleaned_msg = clean;

    if ((strncmp(clean, HC_STARTUP, strlen(HC_STARTUP)) == 0) || (strcmp(clean, HC_SHUTDOWN) == 0)) {
        char aux_ip[IPSIZE + 1] = {0};
        switch (key->peer_info.ss_family) {
        case AF_INET:
            get_ipv4_string(((struct sockaddr_in *)&(key->peer_info))->sin_addr, aux_ip, IPSIZE);
            break;
        case AF_INET6:
            get_ipv6_string(((struct sockaddr_in6 *)&(key->peer_info))->sin6_addr, aux_ip, IPSIZE);
            break;
        default:
            break;
        }
        if (strncmp(clean, HC_STARTUP, strlen(HC_STARTUP)) == 0) {
            mdebug1("Agent %s sent HC_STARTUP from '%s'", key->name, aux_ip);
            cJSON *agent_info = NULL;
            if (agent_info = cJSON_Parse(strchr(clean, '{')), agent_info) {
                cJSON *version = NULL;
                if (version = cJSON_GetObjectItem(agent_info, "version"), cJSON_IsString(version)) {
                    if (!logr.allow_higher_versions &&
                        compare_wazuh_versions(__wazuh_version, version->valuestring, false) < 0) {

                        // For version errors, we need database access, so queue the message
                        cJSON_Delete(agent_info);
                        *is_startup = 1;
                        rem_inc_recv_ctrl_startup();
                        return 1;
                    }
                } else {
                    // For version errors, we need database access, so queue the message
                    cJSON_Delete(agent_info);
                    *is_startup = 1;
                    rem_inc_recv_ctrl_startup();
                    return 1;
                }
                cJSON_Delete(agent_info);
            }
            *is_startup = 1;
            rem_inc_recv_ctrl_startup();
        } else {
            mdebug1("Agent %s sent HC_SHUTDOWN from '%s'", key->name, aux_ip);
            *is_shutdown = 1;
            rem_inc_recv_ctrl_shutdown();
            /* Log agent shutdown event to ossec.log */
            mdebug1(OS_AG_STOPPED, atoi(key->id), key->name);
        }
    } else {
        /* Clean msg and shared files (remove random string) */
        if ((clean = strchr(clean, '\n'))) {
            /* Forward to random string (pass shared files) */
            for (clean++; (end = strchr(clean, '\n')); clean = end + 1);
            *clean = '\0';
        } else {
            rem_log_rejected_frame(REM_REJECT_KEEPALIVE, "Invalid message from agent: '%s' (%s)", key->name, key->id);
            return -1;
        }

        rem_inc_recv_ctrl_keepalive();
    }

    /* ACK non-shutdown messages */
    *send_ack = (*is_shutdown == 0);

    return 1;  // Queue the message
}

/* Save a control message received from an agent
 * wait_for_msgs (other thread) is going to deal with it
 * (only if message changed)
 */
void save_controlmsg(const keyentry * key, char *r_msg, int *wdb_sock, bool *post_startup, int is_startup, int is_shutdown)
{
    char *msg = NULL;
    char *end = NULL;
    pending_data_t *data = NULL;
    agent_info_data *agent_data = NULL;
    int agent_id = 0;
    int result = 0;

    // Process only database-related operations here
    // All validation was done in validate_control_msg, and the ACK was sent by its caller
    // Parameters is_startup and is_shutdown come from validation results

    if (is_startup) {
        // Handle startup version errors that require database access
        if (strncmp(r_msg, HC_STARTUP, strlen(HC_STARTUP)) == 0) {
            cJSON *agent_info = NULL;
            if (agent_info = cJSON_Parse(strchr(r_msg, '{')), agent_info) {
                cJSON *version = NULL;
                if (version = cJSON_GetObjectItem(agent_info, "version"), cJSON_IsString(version)) {
                    if (!logr.allow_higher_versions &&
                        compare_wazuh_versions(__wazuh_version, version->valuestring, false) < 0) {

                        send_wrong_version_response(key->id, HC_INVALID_VERSION,
                                                    INVALID_VERSION, version->valuestring,
                                                    wdb_sock);
                        cJSON_Delete(agent_info);
                        return;
                    }
                } else {
                    mwarn("Unable to get version from agent '%s' on startup message", key->id);
                    send_wrong_version_response(key->id, HC_RETRIEVE_VERSION, ERR_VERSION_RECV, NULL, wdb_sock);
                    cJSON_Delete(agent_info);
                    return;
                }
                cJSON_Delete(agent_info);
            }
        }
    } else if (!is_shutdown) {
        /* Clean msg and shared files (remove random string) for keepalive messages */
        msg = r_msg;

        if ((r_msg = strchr(r_msg, '\n'))) {
            /* Forward to random string (pass shared files) */
            for (r_msg++; (end = strchr(r_msg, '\n')); r_msg = end + 1);
            *r_msg = '\0';
        } else {
            mwarn("Invalid message from agent: '%s' (%s)", key->name, key->id);
            return;
        }
    }

    w_mutex_lock(&lastmsg_mutex);

    /* Check if there is a keep alive already for this agent */
    if (data = OSHash_Get(pending_data, key->id), data && data->changed && data->message && msg && strcmp(data->message, msg) == 0) {
        w_mutex_unlock(&lastmsg_mutex);

        char *sync_status = logr.worker_node ? (*post_startup ? "syncreq" : "syncreq_keepalive") : "synced";

        *post_startup = false;

        agent_id = atoi(key->id);

        result = wdb_update_agent_keepalive(agent_id, AGENT_CS_ACTIVE, sync_status, wdb_sock);

        if (OS_SUCCESS != result) {
            mwarn("Unable to save last keepalive and set connection status as active for agent: %s", key->id);
        }
    } else {
        if (!data) {
            os_calloc(1, sizeof(pending_data_t), data);

            if (OSHash_Add(pending_data, key->id, data) != 2) {
                merror("Couldn't add pending data into hash table.");
                w_mutex_unlock(&lastmsg_mutex);
                os_free(data);
                return;
            }
        }

        if (is_startup) {
            w_mutex_unlock(&lastmsg_mutex);

            *post_startup = true;

            agent_id = atoi(key->id);

            result = wdb_update_agent_keepalive(agent_id, AGENT_CS_PENDING, logr.worker_node ? "syncreq_status" : "synced", wdb_sock);

            if (OS_SUCCESS != result) {
                mwarn("Unable to save last keepalive and set connection status as pending for agent: %s", key->id);
            }
        } else if (is_shutdown) {
            w_mutex_unlock(&lastmsg_mutex);

            agent_id = atoi(key->id);

            result = wdb_update_agent_connection_status(agent_id, AGENT_CS_DISCONNECTED, logr.worker_node ? "syncreq_status" : "synced", wdb_sock, HC_SHUTDOWN_RECV);

            if (OS_SUCCESS != result) {
                mwarn("Unable to set connection status as disconnected for agent: %s", key->id);
            }
        } else {
            /* Update message */
            mdebug2("save_controlmsg(): inserting '%s'", msg);

            os_free(data->message);
            os_free(data->group);
            memset(&data->merged_sum, 0, sizeof(os_md5));
            memset(&data->legacy_merged_sum, 0, sizeof(os_md5));

            os_strdup(msg, data->message);

            /* Snapshot of the last merged_sum reported by the agent, used after
             * unlocking to detect changes (e.g. after a hot reload). */
            os_md5 prev_reported_merged_sum;
            memcpy(prev_reported_merged_sum, data->last_reported_merged_sum, sizeof(os_md5));

            if (OS_SUCCESS == lookfor_agent_group(key->id, data->message, &data->group, wdb_sock)) {
                group_t *aux = NULL;

                /* The legacy event header reads the groups from the metadata cache. */
                agent_meta_set_groups(key->id, data->group);

                w_mutex_lock(&files_mutex);

                if (aux = OSHash_Get_ex(groups, data->group), !aux) {
                    if (aux = OSHash_Get_ex(multi_groups, data->group), !aux) {
                        mdebug1("No such group '%s' for agent '%s'", data->group, key->id);
                    }
                }

                if (aux && aux->merged_sum[0]) {
                    // Copy sum before unlock mutex
                    memcpy(data->merged_sum, aux->merged_sum, sizeof(os_md5));
                    memcpy(data->legacy_merged_sum, aux->legacy_merged_sum, sizeof(os_md5));
                }

                w_mutex_unlock(&files_mutex);
            } else {
                merror("Error getting group for agent '%s'", key->id);
            }

            w_mutex_unlock(&lastmsg_mutex);

            /* Parsing msg */
            os_calloc(1, sizeof(agent_info_data), agent_data);

            // Text keepalive from 4.x agent
            result = parse_agent_update_msg(msg, agent_data);

            if (OS_SUCCESS != result) {
                merror("Error parsing message for agent '%s'", key->id);
                wdb_free_agent_info_data(agent_data);
                return;
            }

            if (agent_data->osd && !agent_data->osd->os_type && agent_data->osd->os_platform) {
                const char *inferred = infer_os_type(agent_data->osd->os_platform);
                if (inferred) {
                    os_strdup(inferred, agent_data->osd->os_type);
                }
            }

            /* Detect a change in the merged_sum reported by the agent versus the
             * previous keepalive. After a hot reload the agent does not send
             * #!-agent startup, so on worker nodes the cluster sync would only
             * propagate {id, last_keepalive} (syncreq_keepalive). Escalating to
             * syncreq triggers a full sync that includes agent metadata. */
            bool agent_merged_sum_changed = agent_data->merged_sum &&
                                            agent_data->merged_sum[0] &&
                                            prev_reported_merged_sum[0] &&
                                            strcmp(prev_reported_merged_sum, agent_data->merged_sum) != 0;

            agent_data->id = atoi(key->id);
            os_strdup(AGENT_CS_ACTIVE, agent_data->connection_status);

            os_strdup(logr.worker_node ? ((*post_startup || agent_merged_sum_changed) ? "syncreq" : "syncreq_keepalive") : "synced", agent_data->sync_status);

            *post_startup = false;

            w_mutex_lock(&lastmsg_mutex);

            if (agent_data->merged_sum && agent_data->merged_sum[0]) {
                strncpy(data->last_reported_merged_sum, agent_data->merged_sum, sizeof(os_md5) - 1);
                data->last_reported_merged_sum[sizeof(os_md5) - 1] = '\0';
            }

            /* A 4.x agent whose merged.mg still has the 4.x layout (with ar.conf) holds the same group
             * files: pushing it the 5.x file would only make it reload and drop the events it kept. */
            bool agent_in_sync = agent_data->merged_sum &&
                                 (strcmp(data->merged_sum, agent_data->merged_sum) == 0 ||
                                  (data->legacy_merged_sum[0] && strcmp(data->legacy_merged_sum, agent_data->merged_sum) == 0));

            if (data->merged_sum[0] && !agent_in_sync) {
                /* Mark data as changed and insert into queue */
                if (!data->changed) {
                    char *id;
                    os_strdup(key->id, id);
                    linked_queue_push_ex(pending_queue, id);

                    data->changed = 1;
                }
            }

            w_mutex_unlock(&lastmsg_mutex);

            // Updating version and keepalive in global.db
            result = wdb_update_agent_data(agent_data, wdb_sock);

            if (OS_INVALID == result) {
                mdebug1("Unable to update information in global.db for agent: %s", key->id);
            }

            wdb_free_agent_info_data(agent_data);
        }
    }
}

/* Assign a group to an agent without group */
cJSON *assign_group_to_agent(const char *agent_id, const char *md5) {
    cJSON *result = NULL;
    char* group = NULL;

    os_calloc(OS_SIZE_65536 + 1, sizeof(char), group);

    mdebug2("Agent '%s' with file '%s' MD5 '%s'", agent_id, SHAREDCFG_FILENAME, md5);

    // No group exists yet for this agent, so assign default directly.
    strncpy(group, DEFAULT_GROUP, OS_SIZE_65536);

    wdb_set_agent_groups_csv(atoi(agent_id),
                            group,
                            WDB_GROUP_MODE_EMPTY_ONLY,
                            w_is_single_node(NULL) ? "synced" : "syncreq",
                            NULL);

    mdebug2("Group assigned: '%s'", group);

    result = cJSON_CreateObject();
    cJSON_AddStringToObject(result, "group", group);

    os_free(group);
    return result;
}

STATIC cJSON *assign_group_to_agent_worker(const char *agent_id, const char *md5) {
    char response[OS_MAXSTR] = "";
    char *request = NULL;
    cJSON *payload_json = NULL;
    cJSON *response_json = NULL;
    cJSON *data_json = NULL;

    cJSON *message_json = cJSON_CreateObject();
    cJSON *parameters_json = cJSON_CreateObject();

    cJSON_AddStringToObject(parameters_json, "agent", agent_id);
    cJSON_AddStringToObject(parameters_json, "md5", md5);

    cJSON_AddStringToObject(message_json, "command", "assigngroup");
    cJSON_AddItemToObject(message_json, "parameters", parameters_json);

    payload_json = w_create_sendsync_payload("remoted", message_json);

    request = cJSON_PrintUnformatted(payload_json);

    mdebug2("Sending message to master node: '%s'", request);

    if (w_send_clustered_message("sendsync", request, response) == 0) {
        response_json = cJSON_Parse(response);
        data_json = cJSON_Duplicate(cJSON_GetObjectItem(response_json, "data"), 1);
    }

    mdebug2("Message received from master node: '%s'", response);

    os_free(request);
    cJSON_Delete(payload_json);
    cJSON_Delete(response_json);

    return data_json;
}

/* Keep serving the current merged file after a failed build */
static void c_group_build_failed(OSHash **_f_time, os_md5 *_merged_sum, const char *merged) {
    os_md5 md5sum;

    // The first build of a group has no sum yet
    if (!(*_merged_sum)[0] && OS_MD5_File(merged, md5sum, OS_TEXT) == 0) {
        snprintf((*_merged_sum), sizeof((*_merged_sum)), "%s", md5sum);
    }

    // Never matches the next scan, so the build is retried at every scan until it succeeds
    const struct stat never = { .st_ino = 0 };
    ftime_add(_f_time, SHAREDCFG_FILENAME, &never);
}

/* Generate merged file for groups */
STATIC void c_group(const char *group, OSHash **_f_time, os_md5 *_merged_sum, char *sharedcfg_dir, bool create_merged, bool is_multigroup) {
    os_md5 md5sum;
    os_md5 md5sum_tmp;
    struct stat attrib;
    char merged[PATH_MAX + 1];
    char merged_tmp[PATH_MAX + 1];
    char group_path[PATH_MAX + 1];
    FILE *finalfp = NULL;
    char *finalbuf = NULL;
    size_t finalsize = 0;
    int merged_ok = 1;

    if ((*_f_time) = OSHash_Create(), (*_f_time) == NULL) {
        merror_exit("OSHash_Create() failed");
    }

    snprintf(merged, PATH_MAX + 1, "%s/%s/%s", sharedcfg_dir, group, SHAREDCFG_FILENAME);
    snprintf(merged_tmp, PATH_MAX + 1, "%s/%s/%s.tmp", sharedcfg_dir, group, SHAREDCFG_FILENAME);

    if (!is_multigroup || create_merged) {
        if (create_merged) {
            if (disk_storage) {
                /* merged.mg is 0660, the mode the cluster syncs it with */
                int oldmask = umask(0007);
                finalfp = wfopen(merged_tmp, "w");
                umask(oldmask);

                if (finalfp == NULL) {
                    merror("Unable to create merged file: '%s' due to [(%d)-(%s)].", merged_tmp, errno, strerror(errno));
                    return;
                }
            } else {
                if (finalfp = open_memstream(&finalbuf, &finalsize), finalfp == NULL) {
                    merror("Unable to open memory stream due to [(%d)-(%s)].", errno, strerror(errno));
                    os_free(finalbuf);
                    return;
                }
            }
            fprintf(finalfp, "#%s\n", group);
        }

        snprintf(group_path, PATH_MAX + 1, "%s/%s", sharedcfg_dir, group);

        merged_ok = validate_shared_files(group_path, finalfp, _f_time, create_merged, is_multigroup, -1);

        if (create_merged) {
            if (merged_ok == 0) {
                fclose(finalfp);
                if (disk_storage) {
                    unlink(merged_tmp);
                }
                os_free(finalbuf);
                c_group_build_failed(_f_time, _merged_sum, merged);
                return;
            }
        }

        if (create_merged) {
            if (fclose(finalfp) != 0) {
                merror("Unable to write the merged file of group '%s' due to [(%d)-(%s)].", group, errno, strerror(errno));
                if (disk_storage) {
                    unlink(merged_tmp);
                }
                os_free(finalbuf);
                c_group_build_failed(_f_time, _merged_sum, merged);
                return;
            }

            if (disk_storage) {
                if (OS_MD5_File(merged_tmp, md5sum_tmp, OS_TEXT) != 0) {
                    merror("Accessing file '%s'", merged_tmp);
                    unlink(merged_tmp);
                    c_group_build_failed(_f_time, _merged_sum, merged);
                    return;
                }
            } else {
                if (finalbuf) {
                    OS_MD5_Str(finalbuf, finalsize, md5sum_tmp);
                }
            }

            if ((OS_MD5_File(merged, md5sum, OS_TEXT) != 0) || (strcmp(md5sum_tmp, md5sum) != 0)) {
                if (disk_storage) {
                    merged_ok = OS_MoveFile(merged_tmp, merged) == 0;
                } else {
                    // A failed write must not truncate the current merged file
                    int oldmask = umask(0007);
                    finalfp = wfopen(merged_tmp, "w");
                    umask(oldmask);

                    if (finalfp == NULL) {
                        merror("Unable to open file: '%s' due to [(%d)-(%s)].", merged_tmp, errno, strerror(errno));
                        os_free(finalbuf);
                        c_group_build_failed(_f_time, _merged_sum, merged);
                        return;
                    }
                    merged_ok = fwrite(finalbuf, finalsize, 1, finalfp) == 1;
                    if (fclose(finalfp) != 0 || !merged_ok) {
                        merror("Unable to write file: '%s' due to [(%d)-(%s)].", merged_tmp, errno, strerror(errno));
                        unlink(merged_tmp);
                        os_free(finalbuf);
                        c_group_build_failed(_f_time, _merged_sum, merged);
                        return;
                    }
                    os_free(finalbuf);
                    merged_ok = OS_MoveFile(merged_tmp, merged) == 0;
                }
                if (!merged_ok) {
                    merror("Unable to replace file: '%s'.", merged);
                    unlink(merged_tmp);
                    c_group_build_failed(_f_time, _merged_sum, merged);
                    return;
                }
            } else {
                if (disk_storage) {
                    unlink(merged_tmp);
                } else {
                    os_free(finalbuf);
                }
            }
        }
    }

    if (OS_MD5_File(merged, md5sum, OS_TEXT) == 0) {
        snprintf((*_merged_sum), sizeof((*_merged_sum)), "%s", md5sum);

        if (w_stat(merged, &attrib) != 0) {
            merror("Unable to get entry attributes '%s'", merged);
        } else {
            ftime_add(_f_time, SHAREDCFG_FILENAME, &attrib);
        }
    } else if (create_merged) {
        merror("Accessing file '%s'", merged);
    }
}

STATIC bool rem_valid_group_token(const char *group, size_t length) {
    static const char allowed[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-";

    if (!group || length == 0 || length > MAX_GROUP_NAME) {
        return false;
    }

    if ((length == 1 && group[0] == '.') || (length == 2 && group[0] == '.' && group[1] == '.')) {
        return false;
    }

    for (size_t i = 0; i < length; i++) {
        if (group[i] == '\0' || !strchr(allowed, group[i])) {
            return false;
        }
    }

    return true;
}

STATIC bool rem_valid_group_list(const char *groups) {
    if (!groups) {
        return false;
    }

    for (const char *token = groups;;) {
        const char *end = strchr(token, MULTIGROUP_SEPARATOR);
        size_t length = end ? (size_t)(end - token) : strlen(token);

        if (!rem_valid_group_token(token, length)) {
            return false;
        }

        if (!end) {
            return true;
        }

        token = end + 1;
    }
}

STATIC bool rem_valid_group_hash(const char *hash) {
    size_t length = hash ? strlen(hash) : 0;

    if (length == 0 || length > WDB_GROUP_HASH_SIZE) {
        return false;
    }

    for (size_t i = 0; i < length; i++) {
        if (!isxdigit((unsigned char)hash[i])) {
            return false;
        }
    }

    return true;
}

/* Generate merged file for multigroups */
STATIC void c_multi_group(char *multi_group, OSHash **_f_time, os_md5 *_merged_sum, char *hash_multigroup, bool create_merged) {
    DIR *dp;
    char *group;
    char *save_ptr = NULL;
    const char delim[2] = ",";
    char multi_path[PATH_MAX] = {0};

    if (!hash_multigroup) {
        return;
    }

    snprintf(multi_path, PATH_MAX, "%s/%s", MULTIGROUPS_DIR, hash_multigroup);

    /* Clean residual files in multi group folder */
    cldir_ex_ignore(multi_path, IGNORE_LIST);

    if (create_merged) {
        /* Get each group of the multi-group */
        group = strtok_r(multi_group, delim, &save_ptr);

        while (group != NULL) {
            /* Now for each group copy the files to the multi-group folder */
            char dir[PATH_MAX + 1] = {0};

            if (!rem_valid_group_token(group, strlen(group))) {
                rem_log_rejected_frame(REM_REJECT_MULTIGROUP, "Invalid group name in a multigroup. Skipping it.");
                group = strtok_r(NULL, delim, &save_ptr);
                continue;
            }

            snprintf(dir, PATH_MAX + 1, "%s/%s", SHAREDCFG_DIR, group);

            dp = wopendir(SHAREDCFG_DIR);

            if (!dp) {
                mdebug2("Opening directory: '%s': %s", SHAREDCFG_DIR, strerror(errno));
                return;
            }

            copy_directory(dir, multi_path, group);

            group = strtok_r(NULL, delim, &save_ptr);
            closedir(dp);
        }
    }

    /* Open the multi-group files and generate merged */
    dp = wopendir(MULTIGROUPS_DIR);

    if (!dp) {
        mdebug2("Opening directory: '%s': %s", MULTIGROUPS_DIR, strerror(errno));
        return;
    }

    c_group(hash_multigroup, _f_time, _merged_sum, MULTIGROUPS_DIR, create_merged, true);

    closedir(dp);

    if (create_merged) {
        /* Clean copied files from groups in multi group folder */
        cldir_ex_ignore(multi_path, IGNORE_LIST);
    }
}

STATIC void refresh_legacy_ar_conf(void) {
    char *content = NULL;
    size_t length = 0;
    os_md5 sum = {0};
    char reason[OS_SIZE_256] = "";
    int state = legacy_ar_conf_load(LEGACY_AR_CONF_FILE, &content, &length, sum, reason, sizeof(reason));

    if (content == NULL) {
        return;
    }

    /* Logged when what is used changes, never on every scan */
    if (state != legacy_ar_conf_state || strcmp(sum, legacy_ar_conf_sum) != 0 ||
        strcmp(reason, legacy_ar_conf_reason) != 0) {
        switch (state) {
        case LEGACY_AR_CONF_STAGED:
            minfo("4.x agents' shared configuration is compared using '%s'.", LEGACY_AR_CONF_FILE);
            break;
        case LEGACY_AR_CONF_UNUSABLE:
            mwarn("Cannot use '%s': %s. 4.x agents' shared configuration is compared using the default 4.x ar.conf.",
                  LEGACY_AR_CONF_FILE, reason);
            break;
        default:
            mdebug1("4.x agents' shared configuration is compared using the default 4.x ar.conf.");
        }
    }

    os_free(legacy_ar_conf);
    legacy_ar_conf = content;
    legacy_ar_conf_len = length;
    legacy_ar_conf_state = state;
    memcpy(legacy_ar_conf_sum, sum, sizeof(os_md5));
    snprintf(legacy_ar_conf_reason, sizeof(legacy_ar_conf_reason), "%s", reason);
}

STATIC void refresh_legacy_merged_sum(group_t *group, const char *sharedcfg_dir, const char *dir_name) {
    char merged[PATH_MAX + 1];
    os_md5 current = {0};
    os_md5 legacy = {0};

    if (!group->merged_sum[0] || !legacy_ar_conf) {
        memset(group->legacy_merged_sum, 0, sizeof(os_md5));
        memset(group->legacy_basis_sum, 0, sizeof(os_md5));
        memset(group->legacy_basis_ar_sum, 0, sizeof(os_md5));
        return;
    }

    if (strcmp(group->legacy_basis_sum, group->merged_sum) == 0 &&
        strcmp(group->legacy_basis_ar_sum, legacy_ar_conf_sum) == 0) {
        return;
    }

    snprintf(merged, sizeof(merged), "%s/%s/%s", sharedcfg_dir, dir_name, SHAREDCFG_FILENAME);

    /* The file may have been replaced since merged_sum was taken: retry on the next scan. */
    if (legacy_merged_sum(merged, legacy_ar_conf, legacy_ar_conf_len, current, legacy) != 0 ||
        strcmp(current, group->merged_sum) != 0) {
        mdebug2("Could not compute the 4.x layout sum of '%s'.", merged);
        memset(group->legacy_merged_sum, 0, sizeof(os_md5));
        memset(group->legacy_basis_sum, 0, sizeof(os_md5));
        memset(group->legacy_basis_ar_sum, 0, sizeof(os_md5));
        return;
    }

    memcpy(group->legacy_merged_sum, legacy, sizeof(os_md5));
    memcpy(group->legacy_basis_sum, group->merged_sum, sizeof(os_md5));
    memcpy(group->legacy_basis_ar_sum, legacy_ar_conf_sum, sizeof(os_md5));
}

/* Create/update the structure with the files */
STATIC void c_files(bool initial_scan)
{
    mdebug2("Updating shared files.");

    w_mutex_lock(&files_mutex);

    /* ar.conf for the 4.x-layout sums computed while analyzing groups */
    refresh_legacy_ar_conf();

    /* Analize groups */
    process_groups();

    /* Analize multigroups */
    process_multi_groups();

    /* Delete residual groups */
    process_deleted_groups();

    /* Delete residual multigroups */
    process_deleted_multi_groups(initial_scan);

    w_mutex_unlock(&files_mutex);

    if (!reported_path_size_exceeded) {
        reported_path_size_exceeded = 1;
    }

    mdebug2("End updating shared files.");
}

STATIC void process_groups() {
    DIR *dp;
    char ** subdir;
    struct dirent *entry = NULL;
    char path[PATH_MAX + 1];

    dp = wopendir(SHAREDCFG_DIR);

    if (!dp) {
        mdebug1("Opening directory: '%s': %s", SHAREDCFG_DIR, strerror(errno));
        return;
    }

    while (entry = readdir(dp), entry) {
        // Skip "." and ".."
        if (entry->d_name[0] == '.' && (entry->d_name[1] == '\0' || (entry->d_name[1] == '.' && entry->d_name[2] == '\0'))) {
            continue;
        }

        snprintf(path, PATH_MAX + 1, SHAREDCFG_DIR "/%s", entry->d_name);

        // Try to open directory, avoid TOCTOU hazard
        if (subdir = wreaddir(path), !subdir) {
            if (errno != ENOTDIR) {
                mdebug1("Could not open directory '%s'", path);
            }
            continue;
        }

        group_t *group = NULL;
        if (group = OSHash_Get_ex(groups, entry->d_name), !group) {
            // New group
            os_calloc(1, sizeof(group_t), group);
            if (OSHash_Add_ex(groups, entry->d_name, group) != 2) {
                os_free(group);
                merror("Couldn't add group '%s' to hash table 'groups'", entry->d_name);
            } else {
                group->name = strdup(entry->d_name);
                c_group(entry->d_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, merge_shared, false);
                refresh_legacy_merged_sum(group, SHAREDCFG_DIR, entry->d_name);
                group->has_changed = true;
                group->exists = true;
            }
        } else {
            OSHash *old_time = group->f_time;
            group->f_time = NULL;
            c_group(entry->d_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, false, false);
            if (ftime_changed(old_time, group->f_time)) {
                // Group has changed
                if (merge_shared) {
                    OSHash_Clean(group->f_time, free_file_time);
                    c_group(entry->d_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);
                }
                group->has_changed = true;
                mdebug2("Group '%s' has changed.", group->name);
            } else {
                // Group didn't change
                group->has_changed = false;
            }
            OSHash_Clean(old_time, free_file_time);
            refresh_legacy_merged_sum(group, SHAREDCFG_DIR, entry->d_name);
            group->exists = true;
        }

        free_strarray(subdir);
    }

    closedir(dp);
    return;
}

STATIC void process_multi_groups() {
    char ** subdir;
    char path[PATH_MAX + 1];
    OSHashNode *my_node;
    unsigned int i;
    cJSON *group_item = NULL;
    cJSON *chunk_item = NULL;

    cJSON *groups_array = wdb_get_distinct_agent_groups(NULL);

    if (groups_array != NULL) {
        cJSON_ArrayForEach(chunk_item, groups_array) {
            cJSON_ArrayForEach(group_item, chunk_item) {
                char* agent_groups = cJSON_GetStringValue(cJSON_GetObjectItem(group_item, "group"));

                // If we don't duplicate the group_hash, the cJSON_Delete() will remove the string pointer from m_hash
                char* agent_groups_hash = NULL;
                w_strdup(cJSON_GetStringValue(cJSON_GetObjectItem(group_item, "group_hash")), agent_groups_hash);

                // If it's not a multigroup, skip it
                if(agent_groups && agent_groups_hash && strstr(agent_groups, ",")) {
                    /* Both name directories: the hash the multigroup's, each group the one its files
                     * are copied from. */
                    if (!rem_valid_group_list(agent_groups) || !rem_valid_group_hash(agent_groups_hash)) {
                        rem_log_rejected_frame(REM_REJECT_MULTIGROUP, "Invalid multigroup or multigroup hash. Skipping it.");
                        os_free(agent_groups_hash);
                    } else if (OSHash_Add_ex(m_hash, agent_groups, agent_groups_hash) != 2) {
                        os_free(agent_groups_hash);
                        mdebug2("Couldn't add multigroup '%s' to hash table 'm_hash'", agent_groups);
                    }
                } else {
                    os_free(agent_groups_hash);
                }
            }
        }
        cJSON_Delete(groups_array);
    }

    for (my_node = OSHash_Begin(m_hash, &i); my_node; my_node = OSHash_Next(m_hash, &i, my_node)) {
        char *key = NULL;
        char *data = NULL;

        os_strdup(my_node->key, key);
        if (my_node->data) {
            os_strdup(my_node->data, data);
        } else {
            os_free(key);
            return;
        }

        snprintf(path, PATH_MAX + 1, MULTIGROUPS_DIR "/%s", data);

        // Try to open directory, avoid TOCTOU hazard
        if (subdir = wreaddir(path), !subdir) {
            switch (errno) {
                case ENOENT:
                    mdebug2("Making multi-group directory: %s", path);

                    int oldmask = umask(0006);
                    int retval = mkdir(path, 0770);
                    umask(oldmask);

                    if (retval < 0) {
                        merror("Cannot create multigroup directory '%s': %s (%d)", path, strerror(errno), errno);
                        os_free(key);
                        os_free(data);
                        continue;
                    }

                    break;

                default:
                    merror("Cannot open multigroup directory '%s': %s (%d)", path, strerror(errno), errno);
                    os_free(key);
                    os_free(data);
                    continue;
            }
        }

        group_t *multigroup = NULL;
        if (multigroup = OSHash_Get_ex(multi_groups, key), !multigroup) {
            // New multigroup
            os_calloc(1, sizeof(group_t), multigroup);
            if (OSHash_Add_ex(multi_groups, key, multigroup) != 2) {
                os_free(multigroup);
                merror("Couldn't add multigroup '%s' to hash table 'multi_groups'", key);
            } else {
                multigroup->name = strdup(key);
                c_multi_group(key, &multigroup->f_time, &multigroup->merged_sum, data, merge_shared);
                refresh_legacy_merged_sum(multigroup, MULTIGROUPS_DIR, data);
                multigroup->exists = true;
            }
        } else {
            if (group_changed(key)) {
                // Multigroup needs to be updated
                OSHash_Clean(multigroup->f_time, free_file_time);
                c_multi_group(key, &multigroup->f_time, &multigroup->merged_sum, data, merge_shared);
                mdebug2("Multigroup '%s' has changed.", multigroup->name);

            } else {
                OSHash *old_time = multigroup->f_time;
                multigroup->f_time = NULL;
                c_multi_group(key, &multigroup->f_time, &multigroup->merged_sum, data, false);
                if (ftime_changed(old_time, multigroup->f_time)) {
                    // Multigroup was modified from outside
                    if (merge_shared) {
                        OSHash_Clean(multigroup->f_time, free_file_time);
                        c_multi_group(key, &multigroup->f_time, &multigroup->merged_sum, data, true);
                        mdebug2("Multigroup '%s' was modified from outside, so it was regenerated.", multigroup->name);
                    } else {
                        mdebug2("Multigroup '%s' was modified from outside.", multigroup->name);
                    }
                }
                OSHash_Clean(old_time, free_file_time);
            }
            refresh_legacy_merged_sum(multigroup, MULTIGROUPS_DIR, data);
            multigroup->exists = true;
        }

        free_strarray(subdir);
        os_free(key);
        os_free(data);
    }

    return;
}

STATIC void process_deleted_groups() {
    OSHashNode *my_node;
    unsigned int i;

    my_node = OSHash_Begin(groups, &i);

    while (my_node) {
        char *key = NULL;
        group_t *group = my_node->data;

        os_strdup(my_node->key, key);

        my_node = OSHash_Next(groups, &i, my_node);

        if (group->exists) {
            group->has_changed = false;
            group->exists = false;
        } else {
            OSHash_Delete_ex(groups, key);
            OSHash_Clean(group->f_time, free_file_time);
            os_free(group->name);
            os_free(group);
        }

        os_free(key);
    }
}

STATIC void process_deleted_multi_groups(bool initial_scan) {
    char multi_path[PATH_MAX] = {0};
    os_sha256 multi_group_hash;
    OSHashNode *my_node;
    unsigned int i;

    if (initial_scan) {
        char **ignore_list;
        int ignore_list_size = 0;

        os_calloc(1, sizeof(char *), ignore_list);

        for (my_node = OSHash_Begin(m_hash, &i); my_node; my_node = OSHash_Next(m_hash, &i, my_node)) {
            os_realloc(ignore_list, (ignore_list_size + 2) * sizeof(char *), ignore_list);
            ignore_list[ignore_list_size] = my_node->data;
            ignore_list[ignore_list_size + 1] = NULL;
            ignore_list_size++;
        }

        cldir_ex_ignore(MULTIGROUPS_DIR, (const char **)ignore_list);
        os_free(ignore_list);
    }

    OSHash_Clean(m_hash, cleaner);
    if (m_hash = OSHash_Create(), m_hash == NULL) {
        merror_exit("OSHash_Create() failed");
    }

    my_node = OSHash_Begin(multi_groups, &i);

    while (my_node) {
        char *key = NULL;
        group_t *multigroup = my_node->data;

        os_strdup(my_node->key, key);

        my_node = OSHash_Next(multi_groups, &i, my_node);

        if (multigroup->exists) {
            multigroup->exists = false;
        } else {
            OS_SHA256_String(multigroup->name, multi_group_hash);
            snprintf(multi_path, PATH_MAX,"%s/%.*s", MULTIGROUPS_DIR, WDB_GROUP_HASH_SIZE, multi_group_hash);
            rmdir_ex(multi_path);
            OSHash_Delete_ex(multi_groups, key);
            OSHash_Clean(multigroup->f_time, free_file_time);
            os_free(multigroup->name);
            os_free(multigroup);
        }

        os_free(key);
    }
}

STATIC int validate_shared_files(const char *src_path, FILE *finalfp, OSHash **_f_time, bool create_merged, bool is_multigroup, int path_offset) {
    char ** files;
    char file[MAX_SHARED_PATH + 1];
    int merged_ok = 1;
    unsigned int i;

    // Try to open directory, avoid TOCTOU hazard
    if (files = wreaddir(src_path), !files) {
        if (errno != ENOTDIR) {
            mdebug1("Could not open directory '%s'", src_path);
        }
        return 1;
    }

    /* Read directory */
    for (i = 0; files[i]; ++i) {
        /* Ignore hidden files  */
        /* Leave the shared config file for later */
        /* Also discard merged.mg.tmp */
        if (files[i][0] == '.' || !strncmp(files[i], SHAREDCFG_FILENAME, strlen(SHAREDCFG_FILENAME))) {
            continue;
        }
        int ignored = 0;
        file_stamp *invalid_stamp = NULL;
        struct stat attrib;

        if (snprintf(file, MAX_SHARED_PATH + 1, "%s/%s", src_path, files[i]) > MAX_SHARED_PATH) {
            if (!reported_path_size_exceeded) {
                mwarn("Path too long '%s'", file);
            } else {
                mdebug2("Path too long '%s'", file);
            }
            continue;
        }

        if (path_offset < 0) {
            char filename[MAX_SHARED_PATH + 1];
            char * basedir;

            strncpy(filename, file, sizeof(filename));
            filename[sizeof(filename) - 1] = '\0';
            basedir = dirname(filename);
            path_offset = strlen(basedir);

            if (basedir[path_offset - 1] != '/') {
                path_offset++;
            }
        }

        if (w_stat(file, &attrib) != 0) {
            merror("Unable to get entry attributes '%s'", file);
            continue;
        }

        if (S_ISDIR(attrib.st_mode)) {
            if (merged_ok = validate_shared_files(file, finalfp, _f_time, create_merged, is_multigroup, path_offset), merged_ok == 0) {
                free_strarray(files);
                return 0;
            }
        } else {
            // Is a file
            if (invalid_stamp = (file_stamp *) OSHash_Get(invalid_files, file), invalid_stamp != NULL) {
                file_stamp last_stamp = file_stamp_from_stat(&attrib);

                ignored = 1;

                if (!file_stamp_equal(invalid_stamp, &last_stamp)) {
                    *invalid_stamp = last_stamp;
                    if (checkBinaryFile(file)) {
                        OSHash_Set(invalid_files, file, invalid_stamp);
                        mdebug1("File '%s' modified but still invalid.", file);
                    } else {
                        os_free(invalid_stamp);
                        OSHash_Delete(invalid_files, file);
                        mdebug1("File '%s' is valid after last modification.", file);
                        ignored = 0;
                    }
                }
            } else {
                if (checkBinaryFile(file)) {
                    int ret_val;

                    os_calloc(1, sizeof(file_stamp), invalid_stamp);

                    *invalid_stamp = file_stamp_from_stat(&attrib);
                    ignored = 1;

                    if (ret_val = OSHash_Add(invalid_files, file, invalid_stamp), ret_val != 2) {
                        os_free(invalid_stamp);
                        if (ret_val == 0) {
                            merror("Unable to add file '%s' to hash table of invalid files.", file);
                        }
                    } else {
                        merror("Invalid shared file '%s'. Ignoring it.", file);
                    }
                }
            }

            if (!ignored) {
                if (create_merged) {
                    if (merged_ok = MergeAppendFile(finalfp, file, path_offset), merged_ok == 0) {
                        free_strarray(files);
                        return 0;
                    }
                }
                if (!is_multigroup) {
                    ftime_add(_f_time, file, &attrib);
                }
            }
        }
    }
    free_strarray(files);
    return 1;
}

STATIC void copy_directory(const char *src_path, const char *dst_path, char *group) {
    unsigned int i;
    int ignored;
    DIR *dir;
    char ** files;

    if (files = wreaddir(src_path), !files) {
        if (errno != ENOTDIR) {
            mwarn("Could not open directory '%s'. Group folder was deleted.", src_path);
        }
        return;
    }

    for (i = 0; files[i]; ++i) {
        /* Ignore hidden files  */
        /* Leave the shared config file for later */
        /* Also discard merged.mg.tmp */
        if (files[i][0] == '.' || !strncmp(files[i], SHAREDCFG_FILENAME, strlen(SHAREDCFG_FILENAME))) {
            continue;
        }

        char source_path[MAX_SHARED_PATH + 1] = {0};
        char destination_path[MAX_SHARED_PATH + 1] = {0};

        if (snprintf(source_path, MAX_SHARED_PATH + 1, "%s/%s", src_path, files[i]) > MAX_SHARED_PATH ) {
            if (!reported_path_size_exceeded) {
                mwarn("Source path too long '%s'", source_path);
            } else {
                mdebug2("Source path too long '%s'", source_path);
            }
            continue;
        }

        if (snprintf(destination_path, MAX_SHARED_PATH + 1, "%s/%s", dst_path, files[i]) > MAX_SHARED_PATH) {
            if (!reported_path_size_exceeded) {
                mwarn("Destination path too long '%s'", destination_path);
            } else {
                mdebug2("Destination path too long '%s'", destination_path);
            }
            continue;
        }

        /* Is a file */
        if (dir = wopendir(source_path), !dir) {
            ignored = 0;

            char agent_conf_chunck_message[PATH_MAX + 1]= {0};

            if (OSHash_Get(invalid_files, source_path) != NULL) {
                ignored = 1;
            }
            if (!ignored) {
                /* If the file is agent.conf, append */
                if (strcmp(files[i],"agent.conf") == 0) {
                    snprintf(agent_conf_chunck_message, PATH_MAX + 1,"<!-- Source file: %s/agent.conf -->\n", group);
                    w_copy_file(source_path, destination_path,'a', agent_conf_chunck_message, 1);
                } else {
                    w_copy_file(source_path, destination_path,'c', NULL, 1);
                }
            }
        } else {
            /* Is a directory */
            mdebug2("Making new directory: %s", files[i]);

            int oldmask = umask(0006);
            int retval = mkdir(destination_path, 0770);
            umask(oldmask);

            if (retval < 0) {
                if (errno != EEXIST) {
                    merror("Cannot create directory '%s': %s (%d)", destination_path, strerror(errno), errno);
                    closedir(dir);
                    continue;
                }
            }

            copy_directory(source_path, destination_path, group);
            closedir(dir);
        }
    }
    free_strarray(files);
    return;
}

STATIC file_stamp file_stamp_from_stat(const struct stat *attrib) {
    file_stamp stamp = { .m_time = attrib->st_mtim, .size = attrib->st_size, .inode = attrib->st_ino };
    return stamp;
}

STATIC bool file_stamp_equal(const file_stamp *a, const file_stamp *b) {
    return a->m_time.tv_sec == b->m_time.tv_sec && a->m_time.tv_nsec == b->m_time.tv_nsec &&
           a->size == b->size && a->inode == b->inode;
}

STATIC void ftime_add(OSHash **_f_time, const char *name, const struct stat *attrib) {
    file_time *file = NULL;
    os_calloc(1, sizeof(file_time), file);
    file->stamp = file_stamp_from_stat(attrib);
    os_strdup(name, file->name);
    if (OSHash_Add_ex((*_f_time), name, file) != 2) {
        os_free(file->name);
        os_free(file);
        merror("Couldn't add file '%s' to group hash table.", name);
    }
}


STATIC bool ftime_changed(OSHash *old_time, OSHash *new_time) {
    unsigned int size_old, size_new = 0;

    if (!old_time || !new_time) {
        if (!old_time && !new_time) {
            return false;
        } else {
            return true;
        }
    }

    size_old = OSHash_Get_Elem_ex(old_time);
    size_new = OSHash_Get_Elem_ex(new_time);

    if (size_old == size_new) {
        OSHashNode *my_node;
        unsigned int i;

        my_node = OSHash_Begin(old_time, &i);

        while (my_node) {
            file_time *file_old = NULL;
            file_time *file_new = NULL;

            file_old = my_node->data;

            if (file_new = OSHash_Get_ex(new_time, file_old->name), file_new) {
                if (!file_stamp_equal(&file_old->stamp, &file_new->stamp)) {
                    return true;
                }
            } else {
                return true;
            }

            my_node = OSHash_Next(old_time, &i, my_node);
        }
    } else {
        return true;
    }

    return false;
}

STATIC bool group_changed(const char *multi_group) {
    char **mgroups = NULL;
    unsigned int i;

    mgroups = OS_StrBreak(MULTIGROUP_SEPARATOR, multi_group, MAX_GROUPS_PER_MULTIGROUP);

    for (i = 0; mgroups[i]; i++) {
        group_t *group = NULL;

        if (group = OSHash_Get_ex(groups, mgroups[i]), !group || !group->exists || group->has_changed) {
            free_strarray(mgroups);
            return true;
        }
    }

    free_strarray(mgroups);
    return false;
}

STATIC void send_wrong_version_response(const char *agent_id, char *msg, agent_status_code_t status_code, char *version, int *wdb_sock) {
    int result = 0;
    char *error_msg_string = NULL;
    char msg_err[OS_FLSIZE + 1] = "";

    cJSON *error_msg = cJSON_CreateObject();
    cJSON_AddStringToObject(error_msg, "message", strncmp(msg, HC_INVALID_VERSION, strlen(HC_INVALID_VERSION)) == 0 ? HC_INVALID_VERSION_RESPONSE : msg);

    error_msg_string = cJSON_PrintUnformatted(error_msg);

    snprintf(msg_err, OS_FLSIZE, "%s%s%s", CONTROL_HEADER, HC_ERROR, error_msg_string);
    if (send_msg(agent_id, msg_err, -1) >= 0) {
        rem_inc_send_ack();
    }

    mdebug2("Unable to connect agent: '%s': '%s'", agent_id, msg);

    result = wdb_update_agent_status_code(atoi(agent_id), status_code, version, logr.worker_node ? "syncreq_status" : "synced", wdb_sock);

    if (OS_SUCCESS != result) {
        mwarn("Unable to set status code for agent: '%s'", agent_id);
    }

    cJSON_Delete(error_msg);
    os_free(error_msg_string);
    return;
}

/* look for agent group */
STATIC int lookfor_agent_group(const char *agent_id, char *msg, char **r_group, int *wdb_sock)
{
    char* group = NULL;
    char *end;
    char *fmsg;
    char *message;

    group = wdb_get_agent_group(atoi(agent_id), wdb_sock);
    if (group) {
        mdebug2("Agent '%s' group is '%s'", agent_id, group);
        *r_group = group;
        return OS_SUCCESS;
    }

    // Text format keepalive (legacy)
    os_strdup(msg, message);
    fmsg = message;

    // Skip agent-info and label data
    if (message = strchr(message, '\n'), !message) {
        merror("Invalid message from agent ID '%s' (strchr \\n)", agent_id);
        os_free(fmsg);
        return OS_INVALID;
    }

    for (message++; (*message == '\"' || *message == '!' || *message == '#') && (end = strchr(message, '\n')); message = end + 1);

    /* Parse message */
    while (*message != '\0') {
        char *md5;
        char *file;

        md5 = message;
        file = message;

        message = strchr(message, '\n');
        if (!message) {
            merror("Invalid message from agent ID '%s' (strchr \\n)", agent_id);
            break;
        }

        *message = '\0';
        message++;

        // Skip labeled data
        if (*md5 == '\"' || *md5 == '!' || *md5 == '#') {
            continue;
        }

        file = strchr(file, ' ');
        if (!file) {
            merror("Invalid message from agent ID '%s' (strchr ' ')", agent_id);
            break;
        }

        *file = '\0';
        file++;

        /* New agents only have merged.mg */
        if (strcmp(file, SHAREDCFG_FILENAME) == 0) {
            cJSON *group_json = NULL;
            cJSON *value = NULL;

            if (!logr.worker_node) {
                group_json = assign_group_to_agent(agent_id, md5);
            } else {
                group_json = assign_group_to_agent_worker(agent_id, md5);
            }

            value = cJSON_GetObjectItem(group_json, "group");
            if (cJSON_IsString(value) && value->valuestring != NULL) {
                os_strdup(value->valuestring, *r_group);
            } else {
                merror("Agent '%s' invalid or empty group assigned.", agent_id);
                cJSON_Delete(group_json);
                break;
            }

            cJSON_Delete(group_json);
            os_free(fmsg);
            return OS_SUCCESS;
        }
    }

    os_free(fmsg);
    return OS_INVALID;
}

/* Send a file to the agent
 * Returns -1 on error
 */
static int send_file_toagent(const char *agent_id, const char *group, const char *name, const char *sum, char *sharedcfg_dir)
{
    int i = 0;
    size_t n = 0;
    char file[OS_SIZE_1024 + 1];
    char buf[OS_SIZE_1024 + 1];
    FILE *fp;
    os_sha256 multi_group_hash;
    int protocol = -1; // Agent client net protocol

    /* Check if it is multigroup */
    if (strchr(group, MULTIGROUP_SEPARATOR)) {
        OS_SHA256_String(group, multi_group_hash);
        snprintf(file, OS_SIZE_1024, "%s/%.*s/%s", sharedcfg_dir, WDB_GROUP_HASH_SIZE, multi_group_hash, name);
    } else {
        snprintf(file, OS_SIZE_1024, "%s/%s/%s", sharedcfg_dir, group, name);
    }

    fp = wfopen(file, "r");
    if (!fp) {
        mdebug1(FOPEN_ERROR, file, errno, strerror(errno));
        return OS_INVALID;
    }

    /* Send the file name first */
    snprintf(buf, OS_SIZE_1024, "%s%s%s %s\n",
             CONTROL_HEADER, FILE_UPDATE_HEADER, sum, name);

    if (send_msg(agent_id, buf, -1) < 0) {
        fclose(fp);
        return OS_INVALID;
    } else {
        rem_inc_send_shared();
    }

    /* The following code is used to get the protocol that the client is using in order to answer accordingly */
    key_lock_read();
    protocol = w_get_agent_net_protocol_from_keystore(&keys, agent_id);
    key_unlock();
    if (protocol < 0) {
        merror(AR_NOAGENT_ERROR, agent_id);
        fclose(fp);
        return OS_INVALID;
    }

    /* Send the file contents */
    while ((n = fread(buf, 1, 900, fp)) > 0) {
        buf[n] = '\0';

        if (send_msg(agent_id, buf, -1) < 0) {
            fclose(fp);
            return OS_INVALID;
        } else {
            rem_inc_send_shared();
        }
        /* If the protocol being used is UDP, it is necessary to add a delay to avoid flooding */
        if (protocol == REMOTED_NET_PROTOCOL_UDP) {
            /* Sleep 1 every 30 messages -- no flood */
            if (i > 30) {
                sleep(1);
                i = 0;
            }
            i++;
        }
    }

    /* Send the message to close the file */
    snprintf(buf, OS_SIZE_1024, "%s%s", CONTROL_HEADER, FILE_CLOSE_HEADER);

    if (send_msg(agent_id, buf, -1) < 0) {
        fclose(fp);
        return OS_INVALID;
    } else {
        rem_inc_send_shared();
    }

    fclose(fp);

    return OS_SUCCESS;
}

/* Wait for new messages to read */
void *wait_for_msgs(__attribute__((unused)) void *none)
{
    pending_data_t *data;

    /* Should never leave this loop */
    while (1) {
        char *group = NULL;
        os_md5 merged_sum;

        memset(&merged_sum, 0, sizeof(os_md5));

        /* Pop data from queue */
        char *agent_id = linked_queue_pop_ex(pending_queue);

        w_mutex_lock(&lastmsg_mutex);

        if (data = OSHash_Get(pending_data, agent_id), data) {
            w_strdup(data->group, group);
            memcpy(merged_sum, data->merged_sum, sizeof(os_md5));
        } else {
            merror("Couldn't get pending data from hash table for agent ID '%s'.", agent_id);
            os_free(agent_id);
            agent_id = NULL;
        }

        w_mutex_unlock(&lastmsg_mutex);

        if (agent_id && group && merged_sum[0]) {
            mdebug1("Sending file '%s/%s' to agent '%s'.", group, SHAREDCFG_FILENAME, agent_id);

            /* If the agent has multi group, change the shared path */
            char *multi_group = strchr(group,MULTIGROUP_SEPARATOR);
            char sharedcfg_dir[PATH_MAX + 1] = {0};

            if (multi_group) {
                strcpy(sharedcfg_dir, MULTIGROUPS_DIR);
            } else {
                strcpy(sharedcfg_dir, SHAREDCFG_DIR);
            }

            if (!multi_group && !rem_valid_group_token(group, strlen(group))) {
                // A name that cannot be a directory under shared/ is not opened. This line is the
                // whole report: the agent asks again on every keep-alive.
                rem_log_rejected_frame(REM_REJECT_GROUP, "Invalid group name for agent ID '%s'. Not sending '%s'.", agent_id, SHAREDCFG_FILENAME);
            } else if (send_file_toagent(agent_id, group, SHAREDCFG_FILENAME, merged_sum, sharedcfg_dir) < 0) {
                mwarn(SHARED_ERROR, SHAREDCFG_FILENAME, agent_id);
            }

            mdebug2("End sending file '%s/%s' to agent '%s'.", group, SHAREDCFG_FILENAME, agent_id);
        }
        os_free(agent_id);
        os_free(group);

        // Mark message as dispatched
        w_mutex_lock(&lastmsg_mutex);

        if (data) {
            data->changed = 0;
        }

        w_mutex_unlock(&lastmsg_mutex);
    }

    return NULL;
}

/* Update shared files */
void *update_shared_files(__attribute__((unused)) void *none)
{
    poll_interval_time = shared_reload_interval;

    while (1) {
        time_t _ctime = time(0);

        /* Every shared_reload_interval seconds, re-read the files
         * If something changed, notify all agents
         */

        if ((_ctime - _stime) >= shared_reload_interval) {
            c_files(false);
            _stime = _ctime;
        }

        sleep(1);
    }

    return NULL;
}

void free_pending_data(pending_data_t *data) {
    if (!data) return;
    os_free(data->message);
    os_free(data->group);
    os_free(data);
}

/* Should be called before anything here */
void manager_init()
{
    _stime = time(0);
    m_hash = OSHash_Create();
    invalid_files = OSHash_Create();

    mdebug1("Running manager_init");

    groups = OSHash_Create();
    multi_groups = OSHash_Create();

    /* Run initial groups and multigroups scan */
    c_files(true);

    pending_queue = linked_queue_init();
    pending_data = OSHash_Create();

    if (!m_hash || !invalid_files || !groups || !multi_groups || !pending_data) {
        merror_exit("OSHash_Create() failed");
    }

    OSHash_SetFreeDataPointer(pending_data, (void (*)(void *))free_pending_data);
}

void manager_free() {
    linked_queue_free(pending_queue);
    os_free(legacy_ar_conf);
}
