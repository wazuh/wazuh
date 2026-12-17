/*
 * Wazuh SQLite integration
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "wdb.h"
#include "wazuhdb_op.h"

/* Static regex for group name validation */
static regex_t wdb_global_group_regex;
static bool wdb_global_group_regex_compiled = false;
static pthread_mutex_t wdb_global_group_regex_mutex = PTHREAD_MUTEX_INITIALIZER;

// List of agent information fields in global DB
// The ":" is used for parameter binding
static const char *global_db_agent_fields[] = {
    ":ip",
    ":name",
    ":os_arch",
    ":os_major",
    ":os_minor",
    ":os_name",
    ":os_type",
    ":os_platform",
    ":os_version",
    ":version",
    ":last_keepalive",
    ":connection_status",
    ":disconnection_time",
    ":status_code",
    ":id",
    NULL
};

static const char *SQL_VACUUM_INTO = "VACUUM INTO ?;";

int wdb_global_insert_agent(wdb_t *wdb, int id, char* name, char* ip, char* register_ip, char* internal_key, char* reenroll_secret, char* group, int date_add) {
    sqlite3_stmt *stmt = NULL;

    // Validate group names before inserting
    if (group && group[0] != '\0') {
        char *tmp_groups = NULL;
        os_strdup(group, tmp_groups);
        char *save_ptr = NULL;
        const char delim[] = {MULTIGROUP_SEPARATOR, '\0'};
        char *group_name = strtok_r(tmp_groups, delim, &save_ptr);

        while (group_name != NULL) {
            if (OS_INVALID == wdb_global_validate_group_name(group_name)) {
                merror("Invalid group name '%s' in multigroup '%s' for agent %d", group_name, group, id);
                os_free(tmp_groups);
                return OS_INVALID;
            }
            group_name = strtok_r(NULL, delim, &save_ptr);
        }
        os_free(tmp_groups);
    }

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_INSERT_AGENT) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_INSERT_AGENT];

    if (sqlite3_bind_int(stmt, 1, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, 2, name, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, 3, ip, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, 4, register_ip, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, 5, internal_key, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    /* NULL for every agent not enrolled through authd's local `add` (client.keys mirroring, legacy
     * 1515, older records): the column is read by the re-enrollment path only (#38993). */
    if (sqlite3_bind_text(stmt, 6, reenroll_secret, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_int(stmt, 7, date_add) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, 8, group, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

int wdb_global_update_agent_version(wdb_t *wdb,
                                    int id,
                                    const char *os_name,
                                    const char *os_version,
                                    const char *os_major,
                                    const char *os_minor,
                                    const char *os_type,
                                    const char *os_platform,
                                    const char *os_arch,
                                    const char *version,
                                    const char *agent_ip,
                                    const char *connection_status,
                                    const char *sync_status)
{
    sqlite3_stmt *stmt = NULL;
    int index = 1;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, agent_ip ? WDB_STMT_GLOBAL_UPDATE_AGENT_VERSION_IP : WDB_STMT_GLOBAL_UPDATE_AGENT_VERSION) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[agent_ip ? WDB_STMT_GLOBAL_UPDATE_AGENT_VERSION_IP : WDB_STMT_GLOBAL_UPDATE_AGENT_VERSION];

    if (sqlite3_bind_text(stmt, index++, os_name, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, index++, os_version, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, index++, os_major, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, index++, os_minor, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, index++, os_type, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    if (sqlite3_bind_text(stmt, index++, os_platform, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, index++, os_arch, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (version && version[0]) {
        if (sqlite3_bind_text(stmt, index++, version, -1, NULL) != SQLITE_OK) {
            merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
            return OS_INVALID;
        }
    } else {
        if (sqlite3_bind_null(stmt, index++) != SQLITE_OK) {
            merror("DB(%s) sqlite3_bind_null(): %s", wdb->id, sqlite3_errmsg(wdb->db));
            return OS_INVALID;
        }
    }
    if (agent_ip) {
        if (sqlite3_bind_text(stmt, index++, agent_ip, -1, NULL) != SQLITE_OK) {
            merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
            return OS_INVALID;
        }
    }
    if (sqlite3_bind_text(stmt, index++, connection_status, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, index++, sync_status, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_int(stmt, index++, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

int wdb_global_update_agent_keepalive(wdb_t *wdb, int id, const char *connection_status, const char* sync_status) {
    sqlite3_stmt *stmt = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_UPDATE_AGENT_KEEPALIVE) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_UPDATE_AGENT_KEEPALIVE];

    if (sqlite3_bind_text(stmt, 1, connection_status, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, 2, sync_status, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_int(stmt, 3, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

int wdb_global_set_agent_credentials(wdb_t *wdb, int id, const char *name, const char *register_ip, const char *internal_key, const char *reenroll_secret) {
    sqlite3_stmt *stmt = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_SET_AGENT_CREDENTIALS) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_SET_AGENT_CREDENTIALS];

    if (sqlite3_bind_text(stmt, 1, name, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, 2, register_ip, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, 3, internal_key, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, 4, reenroll_secret, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_int(stmt, 5, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

int wdb_global_update_agent_connection_status(wdb_t *wdb, int id, const char *connection_status, const char *sync_status, int status_code) {
    sqlite3_stmt *stmt = NULL;
    time_t disconnection_time = 0;

    if (!strcmp(connection_status, AGENT_CS_DISCONNECTED)) {
        disconnection_time = time(NULL);
    }

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_UPDATE_AGENT_CONNECTION_STATUS) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_UPDATE_AGENT_CONNECTION_STATUS];

    if (sqlite3_bind_text(stmt, 1, connection_status, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_text(stmt, 2, sync_status, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_int(stmt, 3, disconnection_time) != SQLITE_OK) {
            merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
            return OS_INVALID;
    }
    if (sqlite3_bind_int(stmt, 4, status_code) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_int(stmt, 5, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

int wdb_global_update_agent_status_code(wdb_t *wdb, int id, int status_code, const char *version, const char *connection_status, const char *sync_status) {
    sqlite3_stmt *stmt = NULL;
    const wdb_stmt stmt_index = connection_status ? WDB_STMT_GLOBAL_UPDATE_AGENT_STATUS_CODE_KEEPALIVE
                                                  : WDB_STMT_GLOBAL_UPDATE_AGENT_STATUS_CODE;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, stmt_index) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[stmt_index];

    if (sqlite3_bind_int(stmt, 1, status_code) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    if (sqlite3_bind_text(stmt, 2, version, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    if (sqlite3_bind_text(stmt, 3, sync_status, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    if (connection_status) {
        if (sqlite3_bind_text(stmt, 4, connection_status, -1, NULL) != SQLITE_OK) {
            merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
            return OS_INVALID;
        }

        if (sqlite3_bind_int(stmt, 5, id) != SQLITE_OK) {
            merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
            return OS_INVALID;
        }
    } else if (sqlite3_bind_int(stmt, 4, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

int wdb_global_delete_agent(wdb_t *wdb, int id) {
    sqlite3_stmt *stmt = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_DELETE_AGENT) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_DELETE_AGENT];

    if (sqlite3_bind_int(stmt, 1, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

cJSON* wdb_global_select_agent_group(wdb_t *wdb, int id) {
    sqlite3_stmt *stmt = NULL;
    cJSON * result = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return NULL;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_GROUP_CSV_GET) < 0) {
        mdebug1("Cannot cache statement");
        return NULL;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_GROUP_CSV_GET];

    if (sqlite3_bind_int(stmt, 1, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return NULL;
    }

    result = wdb_exec_stmt(stmt);

    if (!result) {
        mdebug1("wdb_exec_stmt(): %s", sqlite3_errmsg(wdb->db));
    }

    return result;
}

cJSON* wdb_global_find_group(wdb_t *wdb, char* group_name) {
    sqlite3_stmt *stmt = NULL;
    cJSON * result = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return NULL;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_FIND_GROUP) < 0) {
        mdebug1("Cannot cache statement");
        return NULL;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_FIND_GROUP];

    if (sqlite3_bind_text(stmt, 1, group_name, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return NULL;
    }

    result = wdb_exec_stmt(stmt);

    if (!result) {
        mdebug1("wdb_exec_stmt(): %s", sqlite3_errmsg(wdb->db));
    }

    return result;
}

int wdb_global_insert_agent_group(wdb_t *wdb, char* group_name) {
    sqlite3_stmt *stmt = NULL;

    if (OS_INVALID == wdb_global_validate_group_name(group_name)) {
        mdebug1("Cannot insert '%s'", group_name);
        return OS_INVALID;
    }

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_INSERT_AGENT_GROUP) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_INSERT_AGENT_GROUP];

    if (sqlite3_bind_text(stmt, 1, group_name, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

cJSON* wdb_global_select_group_belong(wdb_t *wdb, int id_agent) {
    sqlite3_stmt *stmt = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return NULL;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_SELECT_GROUP_BELONG) < 0) {
        mdebug1("Cannot cache statement");
        return NULL;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_SELECT_GROUP_BELONG];

    if (sqlite3_bind_int(stmt, 1, id_agent) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return NULL;
    }

    int sql_status = SQLITE_ERROR;
    cJSON *result = wdb_exec_stmt_sized(stmt, WDB_MAX_RESPONSE_SIZE, &sql_status, STMT_SINGLE_COLUMN);

    if (SQLITE_ROW == sql_status) {
        mwarn("The agent's groups exceed the socket maximum response size.");
    } else if (SQLITE_DONE != sql_status) {
        mdebug1("Failed to get agent groups: %s.", sqlite3_errmsg(wdb->db));
    }

    return result;
}

int wdb_global_insert_agent_belong(wdb_t *wdb, int id_group, int id_agent, int priority) {
    sqlite3_stmt *stmt = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_UNDEF;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_INSERT_AGENT_BELONG) < 0) {
        mdebug1("Cannot cache statement");
        return OS_UNDEF;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_INSERT_AGENT_BELONG];

    if (sqlite3_bind_int(stmt, 1, id_group) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_UNDEF;
    }
    if (sqlite3_bind_int(stmt, 2, id_agent) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_UNDEF;
    }
    if (sqlite3_bind_int(stmt, 3, priority) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_UNDEF;
    }

    return wdb_exec_stmt_silent(stmt);
}

int wdb_global_delete_tuple_belong(wdb_t *wdb, int id_group, int id_agent) {
    sqlite3_stmt *stmt = wdb_init_stmt_in_cache(wdb, WDB_STMT_GLOBAL_DELETE_TUPLE_BELONG);
    if (stmt == NULL) {
        return OS_INVALID;
    }
    sqlite3_bind_int(stmt, 1, id_group);
    sqlite3_bind_int(stmt, 2, id_agent);

    return wdb_exec_stmt_silent(stmt);
}

cJSON* wdb_is_group_empty(wdb_t *wdb, char* group_name) {
    sqlite3_stmt* stmt = wdb_init_stmt_in_cache(wdb, WDB_STMT_GLOBAL_GROUP_BELONG_FIND);
    if (stmt == NULL) {
        return NULL;
    }

    sqlite3_bind_text(stmt, 1, group_name, -1, NULL);

    cJSON* sql_agents_id = wdb_exec_stmt(stmt);

    if (!sql_agents_id) {
        mdebug1("wdb_exec_stmt(): %s", sqlite3_errmsg(wdb->db));
    }

    return sql_agents_id;
}

int wdb_global_delete_group(wdb_t *wdb, char* group_name) {
    cJSON* sql_agents_id = wdb_is_group_empty(wdb, group_name);

    sqlite3_stmt *stmt = NULL;
    cJSON* agent_id_item = NULL;
    int is_worker = OS_INVALID;
    char* sync_status = NULL;
    int result = OS_INVALID;
    bool err_flag = false;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        cJSON_Delete(sql_agents_id);
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_DELETE_GROUP) < 0) {
        mdebug1("Cannot cache statement");
        cJSON_Delete(sql_agents_id);
        return OS_INVALID;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_DELETE_GROUP];

    if (sqlite3_bind_text(stmt, 1, group_name, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        cJSON_Delete(sql_agents_id);
        return OS_INVALID;
    }

    if (OS_SUCCESS == wdb_exec_stmt_silent(stmt)) {
        sync_status = (w_is_single_node(&is_worker) || is_worker)?"synced":"syncreq";
        cJSON_ArrayForEach(agent_id_item, sql_agents_id) {
            cJSON* agent_id = cJSON_GetObjectItem(agent_id_item, "id_agent");
            if (cJSON_IsNumber(agent_id)) {
                if (WDBC_ERROR == wdb_global_if_empty_set_default_agent_group(wdb, agent_id->valueint) ||
                    WDBC_ERROR == wdb_global_recalculate_agent_groups_hash(wdb, agent_id->valueint, sync_status)) {
                    merror("Couldn't recalculate hash group for agent: '%03d'", agent_id->valueint);
                    err_flag = true;
                    break;
                }
            }
        }
        if (!err_flag) {
            result = OS_SUCCESS;
        }
    } else {
        mdebug1("SQLite: %s", sqlite3_errmsg(wdb->db));
    }

    cJSON_Delete(sql_agents_id);
    return result;
}

cJSON* wdb_global_select_groups(wdb_t *wdb) {
    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return NULL;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_SELECT_GROUPS) < 0) {
        mdebug1("Cannot cache statement");
        return NULL;
    }

    sqlite3_stmt *stmt = wdb->stmt[WDB_STMT_GLOBAL_SELECT_GROUPS];

    int sql_status = SQLITE_ERROR;
    cJSON* result = wdb_exec_stmt_sized(stmt, WDB_MAX_RESPONSE_SIZE, &sql_status, STMT_MULTI_COLUMN);

    if (SQLITE_ROW == sql_status) {
        mwarn("The groups exceed the socket maximum response size.");
    } else if (SQLITE_DONE != sql_status) {
        mdebug1("Failed to get groups: %s.", sqlite3_errmsg(wdb->db));
    }

    return result;
}

cJSON* wdb_global_get_group_agents(wdb_t *wdb,  wdbc_result* status, char* group_name, int last_agent_id) {
    sqlite3_stmt* stmt = wdb_init_stmt_in_cache(wdb, WDB_STMT_GLOBAL_GROUP_BELONG_GET);
    if (!stmt) {
        *status = WDBC_ERROR;
        return NULL;
    }

    if (sqlite3_bind_text(stmt, 1, group_name, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        *status = WDBC_ERROR;
        return NULL;
    }

    if (sqlite3_bind_int(stmt, 2, last_agent_id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        *status = WDBC_ERROR;
        return NULL;
    }

    int sql_status = SQLITE_ERROR;
    cJSON* result = wdb_exec_stmt_sized(stmt, WDB_MAX_RESPONSE_SIZE, &sql_status, STMT_SINGLE_COLUMN);

    if (SQLITE_DONE == sql_status) {
        *status = WDBC_OK;
    } else if (SQLITE_ROW == sql_status) {
        *status = WDBC_DUE;
    } else {
        *status = WDBC_ERROR;
    }

    return result;
}

int wdb_global_delete_agent_belong(wdb_t *wdb, int id) {
    sqlite3_stmt *stmt = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_DELETE_AGENT_BELONG) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_DELETE_AGENT_BELONG];

    if (sqlite3_bind_int(stmt, 1, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

char *wdb_global_validate_sync_status(wdb_t *wdb, int id, const char *requested_sync_status) {
    char *old_sync_status = wdb_global_get_sync_status(wdb, id);

    if (!old_sync_status) {
        mwarn("Failed to get old sync_status for agent '%d'", id);
        // If we can't validate, allow the requested one by duplicating it
        char *fallback = NULL;
        os_strdup(requested_sync_status, fallback);
        return fallback;
    }

    bool allowed = false;

    if (strcmp(old_sync_status, "synced") == 0 || strcmp(old_sync_status, "syncreq_keepalive") == 0) {
        allowed = true;
    } else if (strcmp(old_sync_status, "syncreq_status") == 0) {
        allowed = strcmp(requested_sync_status, "syncreq_keepalive") != 0;
    } else if (strcmp(old_sync_status, "syncreq") == 0) {
        allowed = strcmp(requested_sync_status, "syncreq_keepalive") != 0 &&
                  strcmp(requested_sync_status, "syncreq_status") != 0;
    }

    char *final_sync_status = NULL;

    if (allowed) {
        os_strdup(requested_sync_status, final_sync_status);
    } else {
        os_strdup(old_sync_status, final_sync_status);
    }

    os_free(old_sync_status);
    return final_sync_status;
}

char * wdb_global_get_sync_status(wdb_t *wdb, int id) {
    sqlite3_stmt *stmt = NULL;
    char *sync_status = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return NULL;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_SYNC_GET) < 0) {
        mdebug1("Cannot cache statement");
        return NULL;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_SYNC_GET];

    if (sqlite3_bind_int(stmt, 1, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return NULL;
    }

    int step = wdb_step(stmt);
    if (step == SQLITE_ROW) {
        const unsigned char *text = sqlite3_column_text(stmt, 0);
        if (text) {
            os_strdup((const char *)text, sync_status);
        }
    } else if (step != SQLITE_DONE) {
        mdebug1("sqlite3_step(): %s", sqlite3_errmsg(wdb->db));
    }

    return sync_status;
}

int wdb_global_set_sync_status(wdb_t *wdb, int id, const char* sync_status) {
    sqlite3_stmt *stmt = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_SYNC_SET) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_SYNC_SET];

    if (sqlite3_bind_text(stmt, 1, sync_status, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_int(stmt, 2, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

wdbc_result wdb_global_sync_agent_info_get(wdb_t *wdb, int* last_agent_id, char **output) {
    sqlite3_stmt* agent_stmt = NULL;
    unsigned response_size = 2;     //Starts with "[]" size
    wdbc_result status = WDBC_UNKNOWN;

    os_calloc(WDB_MAX_RESPONSE_SIZE, sizeof(char), *output);
    char *response_aux = *output;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        snprintf(*output, WDB_MAX_RESPONSE_SIZE, "%s", "Cannot begin transaction");
        return WDBC_ERROR;
    }

    //Add array start
    *response_aux++ = '[';

    int stmts[] = {
        WDB_STMT_GLOBAL_SYNC_REQ_FULL_GET,
        WDB_STMT_GLOBAL_SYNC_REQ_STATUS_GET,
        WDB_STMT_GLOBAL_SYNC_REQ_KEEPALIVE_GET
    };

    int initial_agent_id = *last_agent_id;

    for (size_t i = 0; i < sizeof(stmts)/sizeof(*stmts); ++i) {
        int stmt_id = stmts[i];

        *last_agent_id = initial_agent_id;
        status = WDBC_UNKNOWN;

        while (status == WDBC_UNKNOWN) {
            //Prepare SQL query
            if (wdb_stmt_cache(wdb, stmt_id) < 0) {
                mdebug1("Cannot cache statement");
                snprintf(*output, WDB_MAX_RESPONSE_SIZE, "%s", "Cannot cache statement");
                status = WDBC_ERROR;
                break;
            }
            agent_stmt = wdb->stmt[stmt_id];
            if (sqlite3_bind_int(agent_stmt, 1, *last_agent_id) != SQLITE_OK) {
                merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
                snprintf(*output, WDB_MAX_RESPONSE_SIZE, "%s", "Cannot bind sql statement");
                status = WDBC_ERROR;
                break;
            }

            //Get agent info
            cJSON* sql_agents_response = wdb_exec_stmt(agent_stmt);
            if (sql_agents_response && sql_agents_response->child) {
                cJSON* json_agent = sql_agents_response->child;
                cJSON* json_id = cJSON_GetObjectItem(json_agent, "id");
                if (cJSON_IsNumber(json_id)) {
                    //Get ID
                    int agent_id = json_id->valueint;

                    //Print Agent info
                    char *agent_str = cJSON_PrintUnformatted(json_agent);
                    unsigned agent_len = strlen(agent_str);

                    //Check if new agent fits in response
                    if (response_size+agent_len+1 < WDB_MAX_RESPONSE_SIZE) {
                        //Add new agent
                        memcpy(response_aux, agent_str, agent_len);
                        response_aux+=agent_len;
                        //Add separator
                        *response_aux++ = ',';
                        //Save size and last ID
                        response_size += agent_len+1;
                        *last_agent_id = agent_id;
                        //Set sync status as synced
                        if (OS_SUCCESS != wdb_global_set_sync_status(wdb, agent_id, "synced")) {
                            merror("Cannot set sync_status for agent %d", agent_id);
                            snprintf(*output, WDB_MAX_RESPONSE_SIZE, "%s %d", "Cannot set sync_status for agent", agent_id);
                            status = WDBC_ERROR;
                        }
                    }
                    else {
                        //Pending agents but buffer is full
                        status = WDBC_DUE;
                    }
                    os_free(agent_str);
                }
                else {
                    //Continue with the next agent
                    (*last_agent_id)++;
                }
            }
            else {
                //All agents have been obtained
                status = WDBC_OK;
            }
            cJSON_Delete(sql_agents_response);
        }

        if (status == WDBC_ERROR || status == WDBC_DUE) {
            break;
        }
    }

    if (status != WDBC_ERROR) {
        if (response_size > 2) {
            //Remove last ','
            response_aux--;
        }
        //Add array end
        *response_aux = ']';
    }

    return status;
}

char* wdb_global_calculate_agent_group_csv(wdb_t *wdb, int id) {
    char* result = NULL;
    sqlite3_stmt *stmt = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return NULL;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_SELECT_GROUP_BELONG) < 0) {
        mdebug1("Cannot cache statement");
        return NULL;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_SELECT_GROUP_BELONG];

    if (sqlite3_bind_int(stmt, 1, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return NULL;
    }

    int _status = SQLITE_ROW;

    while ((_status = wdb_step(stmt)) == SQLITE_ROW) {
        char * group_hash = (char *) sqlite3_column_text(stmt, 0);

        if (group_hash == NULL) {
            mdebug1("Group hash is NULL");
            continue;
        }

        if (result != NULL && WDB_MAX_RESPONSE_SIZE < strlen(result) + strlen(group_hash) + 1) {
            mdebug1("The agent's groups exceed the socket maximum response size.");
            break;
        }
        wm_strcat(&result, group_hash, MULTIGROUP_SEPARATOR);
    }

    if (SQLITE_DONE != _status) {
        mdebug1("SQL statement execution failed");
    }
    return result;
}

wdbc_result wdb_global_set_agent_group_context(wdb_t *wdb, int id, char* csv, char* hash, char* sync_status) {
    sqlite3_stmt* stmt = wdb_init_stmt_in_cache(wdb, WDB_STMT_GLOBAL_GROUP_CTX_SET);
    if (stmt == NULL) {
        return WDBC_ERROR;
    }

    sqlite3_bind_text(stmt, 1, csv, -1, NULL);
    sqlite3_bind_text(stmt, 2, hash, -1, NULL);
    sqlite3_bind_text(stmt, 3, sync_status, -1, NULL);
    sqlite3_bind_int(stmt, 4, id);

    if (OS_SUCCESS == wdb_exec_stmt_silent(stmt)) {
        return WDBC_OK;
    } else {
        mdebug1("Error executing setting the agent group context: %s", sqlite3_errmsg(wdb->db));
        return WDBC_ERROR;
    }
}

wdbc_result wdb_global_set_agent_group_hash(wdb_t *wdb, int id, char* csv, char* hash) {
    sqlite3_stmt* stmt = wdb_init_stmt_in_cache(wdb, WDB_STMT_GLOBAL_GROUP_HASH_SET);
    if (stmt == NULL) {
        return WDBC_ERROR;
    }

    sqlite3_bind_text(stmt, 1, csv, -1, NULL);
    sqlite3_bind_text(stmt, 2, hash, -1, NULL);
    sqlite3_bind_int(stmt, 3, id);

    if (OS_SUCCESS == wdb_exec_stmt_silent(stmt)) {
        return WDBC_OK;
    }
    else {
        mdebug1("Error executing setting the agent group hash: %s", sqlite3_errmsg(wdb->db));
        return WDBC_ERROR;
    }
}

int wdb_global_get_agent_max_group_priority(wdb_t *wdb, int id) {
    sqlite3_stmt *stmt = wdb_init_stmt_in_cache(wdb, WDB_STMT_GLOBAL_GROUP_PRIORITY_GET);
    if (stmt == NULL) {
        return OS_INVALID;
    }

    if (sqlite3_bind_int(stmt, 1, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    int group_priority = OS_INVALID;
    cJSON* j_result = wdb_exec_stmt(stmt);
    if (j_result) {
        if (j_result->child && j_result->child->child) {
            cJSON* j_priority = j_result->child->child;
            group_priority = j_priority->valueint;
        }
        cJSON_Delete(j_result);
    } else {
        mdebug1("wdb_exec_stmt(): %s", sqlite3_errmsg(wdb->db));
    }

    return group_priority;
}

wdbc_result wdb_global_assign_agent_group(wdb_t *wdb, int id, cJSON* j_groups, int priority, const char* create_agent_name) {
    return wdb_global_assign_agent_group_ex(wdb, id, j_groups, priority, create_agent_name, NULL);
}

wdbc_result wdb_global_assign_agent_group_ex(wdb_t *wdb, int id, cJSON* j_groups, int priority, const char* create_agent_name, const char* create_register_ip) {
    cJSON* j_group_name = NULL;
    wdbc_result result = WDBC_OK;
    cJSON_ArrayForEach (j_group_name, j_groups) {
        if (cJSON_IsString(j_group_name)) {
            char* group_name = j_group_name->valuestring;
            cJSON* j_find_response = wdb_global_find_group(wdb, group_name);
            if (j_find_response && cJSON_GetArraySize(j_find_response) > 0) {
                cJSON* j_group_id = cJSON_GetObjectItem(j_find_response->child, "id");
                if (cJSON_IsNumber(j_group_id)) {
                    int insert_result = wdb_global_insert_agent_belong(wdb, j_group_id->valueint, id, priority);
                    if (!create_agent_name && OS_INVALID == insert_result) {
                        // If the agent doesn't exist, we don't want to insert the group relationship.
                        insert_result = OS_NOTFOUND;
                    }
                    if (OS_INVALID == insert_result) {
                        // Check if agent exists
                        if (!wdb_global_agent_exists(wdb, id)) {
                            // Create agent in never_connected state. The master sends the agent's registration
                            // IP with its groups; the client.keys sync that follows only inserts missing agents,
                            // so a placeholder written here would never be corrected. Without it (an older
                            // payload), both addresses keep the 0.0.0.0 placeholder.
                            const char *placeholder_ip = "0.0.0.0";
                            const char *ip = create_register_ip ? NULL : placeholder_ip;
                            const char *register_ip = create_register_ip ? create_register_ip : placeholder_ip;
                            if (OS_INVALID == wdb_global_insert_agent(wdb, id, (char*)create_agent_name, (char*)ip, (char*)register_ip, NULL, NULL, NULL, time(NULL))) {
                                mdebug1("Unable to create agent '%d' in never_connected state", id);
                                result = WDBC_ERROR;
                            } else {
                                // Try to insert the group again
                                insert_result = wdb_global_insert_agent_belong(wdb, j_group_id->valueint, id, priority);
                                if (OS_INVALID == insert_result || OS_UNDEF == insert_result) {
                                    mdebug1("Unable to insert group '%s' for agent '%d', retry failed after creating agent in never_connected state.", group_name, id);
                                    result = WDBC_ERROR;
                                } else {
                                    priority++;
                                }
                            }
                        } else {
                            mdebug1("Unable to insert group '%s' for agent '%d', agent already exists, groups not synced.", group_name, id);
                            result = WDBC_ERROR;
                        }
                    } else if (OS_UNDEF == insert_result) {
                        mdebug1("Unable to insert group '%s' for agent '%d', undefined error.", group_name, id);
                        result = WDBC_ERROR;
                    } else if (OS_NOTFOUND == insert_result) {
                        mdebug1("Unable to insert group '%s' for agent '%d', agent not found.", group_name, id);
                        result = WDBC_ERROR;
                    } else {
                        priority++;
                    }
                } else {
                    mwarn("Invalid response from wdb_global_find_group.");
                    result = WDBC_ERROR;
                }
            } else {
                if (wconfig.is_worker_node) {
                    mdebug1("Unable to find the id of the group '%s'. It may not have been synchronized from the master node yet.", group_name);
                } else {
                    mwarn("Unable to find the id of the group '%s'", group_name);
                }
                result = WDBC_ERROR;
            }
            cJSON_Delete(j_find_response);
        } else {
            mdebug1("Invalid groups set information");
            result = WDBC_ERROR;
        }
    }
    return result;
}

wdbc_result wdb_global_unassign_agent_group(wdb_t *wdb, int id, cJSON* j_groups) {
    cJSON* j_group_name = NULL;
    wdbc_result result = WDBC_OK;
    cJSON_ArrayForEach (j_group_name, j_groups) {
        if (cJSON_IsString(j_group_name)) {
            char* group_name = j_group_name->valuestring;
            cJSON* j_find_response = wdb_global_find_group(wdb, group_name);
            if (j_find_response && cJSON_GetArraySize(j_find_response) > 0) {
                cJSON* j_group_id = cJSON_GetObjectItem(j_find_response->child, "id");
                if (cJSON_IsNumber(j_group_id)) {
                    if (OS_SUCCESS == wdb_global_delete_tuple_belong(wdb, j_group_id->valueint, id)) {
                        if (WDBC_ERROR == wdb_global_if_empty_set_default_agent_group(wdb, id)) {
                            result = WDBC_ERROR;
                        }
                    } else {
                        mdebug1("Unable to delete group '%s' for agent '%d'", group_name, id);
                        result = WDBC_ERROR;
                    }
                } else {
                    mwarn("Invalid response from wdb_global_find_group.");
                    result = WDBC_ERROR;
                }
            } else {
                mwarn("Unable to find the id of the group '%s'", group_name);
                result = WDBC_ERROR;
            }
            cJSON_Delete(j_find_response);
        } else {
            mdebug1("Invalid groups remove information");
            result = WDBC_ERROR;
        }
    }

    return result;
}

int wdb_global_if_empty_set_default_agent_group(wdb_t *wdb, int id) {
    int result = WDBC_OK;
    if (OS_INVALID == wdb_global_get_agent_max_group_priority(wdb, id)) {
        cJSON* j_default_group = cJSON_CreateArray();
        cJSON_AddItemToArray(j_default_group, cJSON_CreateString("default"));
        if (WDBC_OK == wdb_global_assign_agent_group(wdb, id, j_default_group, 0, NULL)) {
            mdebug1("Agent '%03d' reassigned to 'default' group", id);
        } else {
            merror("There was an error assigning the agent '%03d' to default group", id);
            result = WDBC_ERROR;
        }
        cJSON_Delete(j_default_group);
    }
    return result;
}

int wdb_global_groups_number_get(wdb_t *wdb, int agent_id) {
    sqlite3_stmt *stmt = wdb_init_stmt_in_cache(wdb, WDB_STMT_GLOBAL_AGENT_GROUPS_NUMBER_GET);

    if (stmt == NULL) {
        return OS_INVALID;
    }

    if (sqlite3_bind_int(stmt, 1, agent_id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    int groups_number = OS_INVALID;
    cJSON* j_result = wdb_exec_stmt(stmt);

    if (j_result) {
        if (j_result->child && j_result->child->child) {
            cJSON* j_groups_number = j_result->child->child;
            groups_number = j_groups_number->valueint;
        }
        cJSON_Delete(j_result);
    } else {
        mdebug1("wdb_exec_stmt(): %s", sqlite3_errmsg(wdb->db));
    }

    return groups_number;
}

w_err_t wdb_global_validate_group_name(const char *group_name) {
    /* Compile regex once on first call */
    w_mutex_lock(&wdb_global_group_regex_mutex);
    if (!wdb_global_group_regex_compiled) {
        if (regcomp(&wdb_global_group_regex, "^[a-zA-Z0-9_\\.\\-]+$", REG_EXTENDED | REG_NOSUB) != 0) {
            mwarn("Failed to compile group validation regex");
            w_mutex_unlock(&wdb_global_group_regex_mutex);
            return OS_INVALID;
        }
        wdb_global_group_regex_compiled = true;
    }

    if (strlen(group_name) > MAX_GROUP_NAME) {
        mwarn("Invalid group name. The group '%s' exceeds the maximum length of %d characters permitted", group_name, MAX_GROUP_NAME);
        w_mutex_unlock(&wdb_global_group_regex_mutex);
        return OS_INVALID;
    }
    if (regexec(&wdb_global_group_regex, group_name, 0, NULL, 0) != 0) {
        mwarn("Invalid group name. '%s' contains invalid characters", group_name);
        w_mutex_unlock(&wdb_global_group_regex_mutex);
        return OS_INVALID;
    }
    w_mutex_unlock(&wdb_global_group_regex_mutex);

    /* Explicit check for directory references (. and ..) */
    if (strcmp(group_name, ".") == 0) {
        mwarn("Invalid group name. '.' represents the current directory in unix systems");
        return OS_INVALID;
    }
    if (strcmp(group_name, "..") == 0) {
        mwarn("Invalid group name. '..' represents the parent directory in unix systems");
        return OS_INVALID;
    }

    return OS_SUCCESS;
}

void wdb_global_validate_group_name_cleanup(void) {
    w_mutex_lock(&wdb_global_group_regex_mutex);
    if (wdb_global_group_regex_compiled) {
        regfree(&wdb_global_group_regex);
        wdb_global_group_regex_compiled = false;
    }
    w_mutex_unlock(&wdb_global_group_regex_mutex);
}

w_err_t wdb_global_validate_groups(wdb_t *wdb, cJSON *j_groups, int agent_id) {
    cJSON* j_group_name = NULL;
    wdbc_result ret = OS_SUCCESS;
    int groups_counter = 0;

    int groups_number = wdb_global_groups_number_get(wdb, agent_id);

    if (groups_number != OS_INVALID) {
        cJSON_ArrayForEach (j_group_name, j_groups) {
            if (cJSON_IsString(j_group_name)) {
                ++groups_counter;
                if ((groups_counter + groups_number) > MAX_GROUPS_PER_MULTIGROUP) {
                    mwarn("The groups assigned to agent %03d exceed the maximum of %d permitted.", agent_id, MAX_GROUPS_PER_MULTIGROUP);
                    ret = OS_INVALID;
                    break;
                }
                char* group_name = j_group_name->valuestring;
                if (ret = wdb_global_validate_group_name(group_name), ret) {
                    break;
                }
            }
        }
    } else {
        ret = OS_INVALID;
    }

    return ret;
}

wdbc_result wdb_global_set_agent_groups(wdb_t *wdb, wdb_groups_set_mode_t mode, char* sync_status, cJSON* j_agents_group_info) {
    wdbc_result ret = WDBC_OK;
    cJSON* j_group_info = NULL;
    w_err_t valid_groups = OS_SUCCESS;
    cJSON_ArrayForEach (j_group_info, j_agents_group_info) {
        cJSON* j_agent_id = cJSON_GetObjectItem(j_group_info, "id");
        cJSON* j_groups = cJSON_GetObjectItem(j_group_info, "groups");
        if (cJSON_IsNumber(j_agent_id) && cJSON_IsArray(j_groups)) {
            int agent_id = j_agent_id->valueint;
            int group_priority = 0;

            if (mode == WDB_GROUP_REMOVE) {
                if (WDBC_ERROR ==  wdb_global_unassign_agent_group(wdb, agent_id, j_groups)) {
                    ret = WDBC_ERROR;
                    merror("There was an error un-assigning the groups to agent '%03d'", agent_id);
                }
            } else {
                if (mode == WDB_GROUP_OVERRIDE) {
                    if (OS_INVALID == wdb_global_delete_agent_belong(wdb, agent_id)) {
                        ret = WDBC_ERROR;
                        merror("There was an error cleaning the previous agent groups");
                    }
                } else {
                    int last_group_priority = wdb_global_get_agent_max_group_priority(wdb, agent_id);
                    if (last_group_priority >= 0) {
                        if (mode == WDB_GROUP_EMPTY_ONLY) {
                            mdebug1("Agent group set in empty_only mode ignored because the agent already contains groups");
                            continue;
                        }
                        group_priority = last_group_priority+1;
                    }
                }
                if (valid_groups = wdb_global_validate_groups(wdb, j_groups, agent_id), OS_SUCCESS == valid_groups) {
                    char* agent_name = NULL;
                    char* register_ip = NULL;

                    // For override mode, require agent name
                    if (mode == WDB_GROUP_OVERRIDE) {
                        cJSON* j_register_ip = cJSON_GetObjectItem(j_group_info, "register_ip");
                        if (cJSON_IsString(j_register_ip) && j_register_ip->valuestring[0] != '\0') {
                            register_ip = j_register_ip->valuestring;
                        }

                        cJSON* j_agent_name = cJSON_GetObjectItem(j_group_info, "name");
                        if (j_agent_name && cJSON_IsString(j_agent_name)) {
                            agent_name = j_agent_name->valuestring;
                        } else if (wconfig.is_worker_node) {
                            merror("Agent name is required when overriding groups for agent '%03d'", agent_id);
                            ret = WDBC_ERROR;
                            continue;
                        } else {
                            mdebug1("Agent name is not provided for agent '%03d', the agent not will not be created if "
                                    "it does not exist",
                                    agent_id);
                        }
                    }

                    if (WDBC_ERROR == wdb_global_assign_agent_group_ex(wdb, agent_id, j_groups, group_priority, agent_name, register_ip)) {
                        ret = WDBC_ERROR;
                        if (wconfig.is_worker_node) {
                            mdebug1("There was an error assigning the groups to agent '%03d'. The agent-groups synchronization will retry it.", agent_id);
                        } else {
                            merror("There was an error assigning the groups to agent '%03d'", agent_id);
                        }
                    }
                } else {
                    ret = WDBC_ERROR;
                }
            }
            if (OS_SUCCESS == valid_groups) {
                if (WDBC_ERROR == wdb_global_recalculate_agent_groups_hash(wdb, agent_id, sync_status)) {
                    ret = WDBC_ERROR;
                    merror("Couldn't recalculate hash group for agent: '%03d'", agent_id);
                }
            }
        } else {
            ret = WDBC_ERROR;
            mdebug1("Invalid groups set information");
            continue;
        }
    }
    return ret;
}

int wdb_global_recalculate_agent_groups_hash(wdb_t* wdb, int agent_id, char* sync_status) {
    int result = WDBC_OK;
    char* agent_groups_csv = wdb_global_calculate_agent_group_csv(wdb, agent_id);
    char groups_hash[WDB_GROUP_HASH_SIZE+1] = {0};
    if (agent_groups_csv) {
        OS_SHA256_String_sized(agent_groups_csv, groups_hash, WDB_GROUP_HASH_SIZE);
    } else {
        mwarn("The groups were empty right after the set for agent '%03d'", agent_id);
    }
    if (WDBC_ERROR == wdb_global_set_agent_group_context(wdb, agent_id, agent_groups_csv, agent_groups_csv ? groups_hash : NULL, sync_status)) {
        result = WDBC_ERROR;
        merror("There was an error assigning the groups context to agent '%03d'", agent_id);
    }
    os_free(agent_groups_csv);

    wdb_global_group_hash_cache(WDB_GLOBAL_GROUP_HASH_CLEAR, NULL);

    return result;
}

int wdb_global_recalculate_agent_groups_hash_without_sync_status(wdb_t* wdb, int agent_id, char* group) {
    int result = WDBC_OK;
    char* agent_groups_csv = wdb_global_calculate_agent_group_csv(wdb, agent_id);
    char groups_hash[WDB_GROUP_HASH_SIZE+1] = {0};

    if (agent_groups_csv) {
        OS_SHA256_String_sized(agent_groups_csv, groups_hash, WDB_GROUP_HASH_SIZE);
    } else {
        mdebug1("No groups in belongs table for agent '%03d'", agent_id);
    }

    // if the previous group is different from the new one, we update the agent group context
    if ((group && !agent_groups_csv) || (!group && agent_groups_csv) || (group && agent_groups_csv && strcmp(group, agent_groups_csv))) {
        if (WDBC_ERROR == wdb_global_set_agent_group_hash(wdb, agent_id, agent_groups_csv, agent_groups_csv ? groups_hash : NULL)) {
            result = WDBC_ERROR;
            merror("There was an error assigning the groups hash to agent '%03d'", agent_id);
        }
    }

    os_free(agent_groups_csv);
    wdb_global_group_hash_cache(WDB_GLOBAL_GROUP_HASH_CLEAR, NULL);

    return result;
}

int wdb_global_recalculate_all_agent_groups_hash(wdb_t* wdb) {

    //Prepare SQL query
    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_GET_AGENTS_AND_GROUP) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }
    sqlite3_stmt* stmt = wdb->stmt[WDB_STMT_GLOBAL_GET_AGENTS_AND_GROUP];

    if (sqlite3_bind_int(stmt, 1, 0) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    //Get agents to recalculate hash
    int _status = SQLITE_ROW;

    while ((_status = wdb_step(stmt)) == SQLITE_ROW) {
        int id = sqlite3_column_int(stmt, 0);
        char * group = (char *) sqlite3_column_text(stmt, 1);

        if (WDBC_ERROR == wdb_global_recalculate_agent_groups_hash_without_sync_status(wdb, id, group)) {
            merror("Couldn't recalculate hash group for agent: '%03d'", id);
            return OS_INVALID;
        }
    }

    if (SQLITE_DONE != _status) {
        mdebug1("SQL statement execution failed");
    }

    return OS_SUCCESS;
}

int wdb_global_set_agent_groups_sync_status(wdb_t *wdb, int id, const char* sync_status) {
    sqlite3_stmt *stmt = wdb_init_stmt_in_cache(wdb, WDB_STMT_GLOBAL_GROUP_SYNC_SET);
    if (stmt == NULL) {
        return OS_INVALID;
    }

    if (sqlite3_bind_text(stmt, 1, sync_status, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
    if (sqlite3_bind_int(stmt, 2, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

wdbc_result wdb_global_sync_agent_groups_get(wdb_t *wdb, wdb_groups_sync_condition_t condition, int last_agent_id, bool set_synced, bool get_hash, int agent_registration_delta, cJSON** output) {
    wdbc_result status = WDBC_UNKNOWN;

    wdb_stmt sync_statement_index = WDB_STMT_GLOBAL_GROUP_SYNC_REQ_GET;
    switch (condition) {
        case WDB_GROUP_SYNC_STATUS:
            sync_statement_index = WDB_STMT_GLOBAL_GROUP_SYNC_REQ_GET;
            break;
        case WDB_GROUP_ALL:
            sync_statement_index = WDB_STMT_GLOBAL_GROUP_SYNC_ALL_GET;
            break;
        case WDB_GROUP_INVALID_CONDITION:
            mdebug1("Invalid groups sync condition");
            return WDBC_ERROR;
        default:
            break;
    }

    *output = cJSON_CreateArray();
    cJSON* j_response = cJSON_CreateObject();
    cJSON* j_data = cJSON_CreateArray();
    cJSON_AddItemToArray(*output, j_response);
    cJSON_AddItemToObject(j_response, "data", j_data);
    char *out_aux = cJSON_PrintUnformatted(*output);
    size_t response_size = strlen(out_aux);
    os_free(out_aux);

    if (condition != WDB_GROUP_NO_CONDITION) {
        if (!wdb->transaction && wdb_begin2(wdb) < 0) {
            mdebug1("Cannot begin transaction");
            return WDBC_ERROR;
        }

        // Agents registered recently may be excluded depending on the 'agent_registration_delta' value.
        time_t agent_registration_time = time(NULL) - agent_registration_delta;

        while (status == WDBC_UNKNOWN) {
            //Prepare SQL query
            if (wdb_stmt_cache(wdb, sync_statement_index) < 0) {
                mdebug1("Cannot cache statement");
                status = WDBC_ERROR;
                break;
            }
            sqlite3_stmt* sync_stmt = wdb->stmt[sync_statement_index];
            if (sqlite3_bind_int(sync_stmt, 1, last_agent_id) != SQLITE_OK) {
                merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
                status = WDBC_ERROR;
                break;
            }
            if (sqlite3_bind_int(sync_stmt, 2, agent_registration_time) != SQLITE_OK) {
                merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
                status = WDBC_ERROR;
                break;
            }

            //Get agents to sync
            cJSON* j_agent_stmt = wdb_exec_stmt(sync_stmt);
            if (j_agent_stmt && j_agent_stmt->child) {
                cJSON* j_agent = j_agent_stmt->child;
                cJSON* j_id = cJSON_GetObjectItem(j_agent, "id");
                if (cJSON_IsNumber(j_id)) {
                    //Get agent ID
                    last_agent_id = j_id->valueint;

                    //Get the groups of the agent
                    cJSON* j_groups = wdb_global_select_group_belong(wdb, last_agent_id);
                    if (j_groups && j_groups->child) {
                        cJSON_AddItemToObject(j_agent, "groups", j_groups);
                    } else {
                        cJSON_Delete(j_groups);
                        cJSON_AddItemToObject(j_agent, "groups", cJSON_CreateArray());
                    }

                    //Print Agent groups
                    char *agent_str = cJSON_PrintUnformatted(j_agent);
                    unsigned agent_len = strlen(agent_str);

                    //Check if new agent fits in response
                    if (response_size+agent_len+1 < WDB_MAX_RESPONSE_SIZE) {
                        //Add new agent
                        cJSON_AddItemToArray(j_data, cJSON_Duplicate(j_agent, true));
                        //Save size
                        response_size += agent_len+1;

                        if (set_synced) {
                            //Set groups sync status as synced
                            if (OS_SUCCESS != wdb_global_set_agent_groups_sync_status(wdb, last_agent_id, "synced")) {
                                merror("Cannot set group_sync_status for agent %d", last_agent_id);
                                status = WDBC_ERROR;
                            }
                        }
                    } else {
                        //Pending agents but buffer is full
                        status = WDBC_DUE;
                    }
                    os_free(agent_str);
                } else {
                    //Continue with the next agent
                    last_agent_id++;
                }
            } else {
                //All agents have been obtained
                if (get_hash) {
                    status = wdb_global_add_global_group_hash_to_response(wdb, &j_response, response_size);
                } else {
                    status = WDBC_OK;
                }
            }
            cJSON_Delete(j_agent_stmt);
        }
    } else {
        if (get_hash) {
            status = wdb_global_add_global_group_hash_to_response(wdb, &j_response, response_size);
        } else {
            status = WDBC_OK;
        }
    }

    return status;
}

int wdb_global_add_global_group_hash_to_response(wdb_t *wdb, cJSON** response, size_t response_size) {
    if (response == NULL || !cJSON_IsObject(*response)) {
        mdebug1("Invalid JSON object.");
        return WDBC_ERROR;
    }

    size_t hash_len = strlen("hash:\"\"")+sizeof(os_sha1);
    if (response_size+hash_len+1 < WDB_MAX_RESPONSE_SIZE) {
        os_sha1 hash = {0};
        if (OS_SUCCESS == wdb_get_global_group_hash(wdb, hash)) {
            if (hash[0] == 0) {
                cJSON_AddItemToObject(*response, "hash", cJSON_CreateNull());
            } else {
                cJSON_AddStringToObject(*response, "hash", hash);
            }
        } else {
            merror("Cannot obtain the global group hash");
            return WDBC_ERROR;
        }
        return WDBC_OK;
    }
    return WDBC_DUE;
}

int wdb_global_sync_agent_info_set(wdb_t *wdb, cJSON * json_agent) {
    sqlite3_stmt *stmt = NULL;
    int n = 0;
    int index = 0;
    cJSON *json_field = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_UPDATE_AGENT_INFO) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_UPDATE_AGENT_INFO];

    for (n = 0 ; global_db_agent_fields[n] ; n++) {
        // Every column name of Global DB is stored in global_db_agent_fields
        json_field = cJSON_GetObjectItem(json_agent, global_db_agent_fields[n]+1);
        index = sqlite3_bind_parameter_index(stmt, global_db_agent_fields[n]);
        if (cJSON_IsNumber(json_field) && index != 0) {
            if (sqlite3_bind_int(stmt, index , json_field->valueint) != SQLITE_OK) {
                merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
                return OS_INVALID;
            }

        } else if (cJSON_IsString(json_field) && json_field->valuestring != NULL && index != 0) {
            if (sqlite3_bind_text(stmt, index , json_field->valuestring, -1, NULL) != SQLITE_OK) {
                merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
                return OS_INVALID;
            }
        }
    }

    index = sqlite3_bind_parameter_index(stmt, ":sync_status");
    if (sqlite3_bind_text(stmt, index, "synced", -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    return wdb_exec_stmt_silent(stmt);
}

cJSON* wdb_global_get_agent_info(wdb_t *wdb, int id) {
    sqlite3_stmt *stmt = NULL;
    cJSON * result = NULL;

    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return NULL;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_GET_AGENT_INFO) < 0) {
        mdebug1("Cannot cache statement");
        return NULL;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_GET_AGENT_INFO];

    if (sqlite3_bind_int(stmt, 1, id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return NULL;
    }

    result = wdb_exec_stmt(stmt);

    if (!result) {
        mdebug1("wdb_exec_stmt(): %s", sqlite3_errmsg(wdb->db));
    }

    return result;
}

cJSON* wdb_global_get_agents_to_disconnect(wdb_t *wdb, int last_agent_id, int keep_alive, const char *sync_status, wdbc_result* status) {
    sqlite3_stmt* stmt = NULL;

    //Prepare SQL query
    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        *status = WDBC_ERROR;
        return NULL;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_GET_AGENTS_TO_DISCONNECT) < 0) {
        mdebug1("Cannot cache statement");
        *status = WDBC_ERROR;
        return NULL;
    }

    stmt = wdb->stmt[WDB_STMT_GLOBAL_GET_AGENTS_TO_DISCONNECT];

    if (sqlite3_bind_int(stmt, 1, last_agent_id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        *status = WDBC_ERROR;
        return NULL;
    }

    if (sqlite3_bind_int(stmt, 2, keep_alive) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        *status = WDBC_ERROR;
        return NULL;
    }

    //Execute SQL query limited by size
    int sql_status = SQLITE_ERROR;
    cJSON* result = wdb_exec_stmt_sized(stmt, WDB_MAX_RESPONSE_SIZE, &sql_status, STMT_MULTI_COLUMN);
    if (SQLITE_DONE == sql_status) *status = WDBC_OK;
    else if (SQLITE_ROW == sql_status) *status = WDBC_DUE;
    else *status = WDBC_ERROR;

    //Set every obtained agent as 'disconnected'
    cJSON* agent = NULL;
    cJSON_ArrayForEach(agent, result) {
        cJSON* id = cJSON_GetObjectItem(agent, "id");
        if (cJSON_IsNumber(id)) {
            //Set connection status as disconnected
            if (OS_SUCCESS != wdb_global_update_agent_connection_status(wdb, id->valueint, "disconnected", sync_status, NO_KEEPALIVE)) {
                merror("Cannot set connection_status for agent %d", id->valueint);
                *status = WDBC_ERROR;
            }
        }
        else {
            merror("Invalid element returned by disconnect query");
            *status = WDBC_ERROR;
        }
    }

    return result;
}

int wdb_global_get_all_agents_context(wdb_t *wdb) {
    //Prepare SQL query
    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }

    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_GET_AGENTS_CONTEXT) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }
    sqlite3_stmt* stmt = wdb->stmt[WDB_STMT_GLOBAL_GET_AGENTS_CONTEXT];

    return wdb_exec_stmt_send(stmt, wdb->peer);
}

cJSON* wdb_global_get_all_agents(wdb_t *wdb, int last_agent_id, wdbc_result* status) {
    //Prepare SQL query
    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        *status = WDBC_ERROR;
        return NULL;
    }
    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_GET_AGENTS) < 0) {
        mdebug1("Cannot cache statement");
        *status = WDBC_ERROR;
        return NULL;
    }
    sqlite3_stmt* stmt = wdb->stmt[WDB_STMT_GLOBAL_GET_AGENTS];
    if (sqlite3_bind_int(stmt, 1, last_agent_id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        *status = WDBC_ERROR;
        return NULL;
    }

    //Execute SQL query limited by size
    int sql_status = SQLITE_ERROR;
    cJSON* result = wdb_exec_stmt_sized(stmt, WDB_MAX_RESPONSE_SIZE, &sql_status, STMT_MULTI_COLUMN);
    if (SQLITE_DONE == sql_status) *status = WDBC_OK;
    else if (SQLITE_ROW == sql_status) *status = WDBC_DUE;
    else *status = WDBC_ERROR;

    return result;
}

int wdb_global_agent_exists(wdb_t *wdb, int agent_id) {
    //Prepare SQL query
    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        return OS_INVALID;
    }
    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_AGENT_EXISTS) < 0) {
        mdebug1("Cannot cache statement");
        return OS_INVALID;
    }
    sqlite3_stmt* stmt = wdb->stmt[WDB_STMT_GLOBAL_AGENT_EXISTS];
    if (sqlite3_bind_int(stmt, 1, agent_id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    switch (wdb_step(stmt)) {
    case SQLITE_ROW:
        return sqlite3_column_int(stmt, 0);
    case SQLITE_DONE:
        return 0;
    default:
        mdebug1("DB(%s) SQLite: %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }
}

cJSON* wdb_global_get_agents_by_connection_status (wdb_t *wdb, int last_agent_id, const char* connection_status, wdbc_result* status) {
    sqlite3_stmt* stmt;
    //Prepare SQL query
    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        *status = WDBC_ERROR;
        return NULL;
    }
    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_GET_AGENTS_BY_CONNECTION_STATUS) < 0) {
        mdebug1("Cannot cache statement");
        *status = WDBC_ERROR;
        return NULL;
    }
    stmt = wdb->stmt[WDB_STMT_GLOBAL_GET_AGENTS_BY_CONNECTION_STATUS];
    if (sqlite3_bind_int(stmt, 1, last_agent_id) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_int(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        *status = WDBC_ERROR;
        return NULL;
    }
    if (sqlite3_bind_text(stmt, 2, connection_status, -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        *status = WDBC_ERROR;
        return NULL;
    }

    //Execute SQL query limited by size
    int sql_status = SQLITE_ERROR;
    cJSON* result = wdb_exec_stmt_sized(stmt, WDB_MAX_RESPONSE_SIZE, &sql_status, STMT_MULTI_COLUMN);
    if (SQLITE_DONE == sql_status) *status = WDBC_OK;
    else if (SQLITE_ROW == sql_status) *status = WDBC_DUE;
    else *status = WDBC_ERROR;

    return result;
}

// How many backups of one second keep their own name; a later one replaces the last of them.
#define WDB_BACKUP_SAME_SECOND_MAX 1000

/**
 * @brief Finds the last backup already written under a name, which carries the second it was taken at.
 *
 * @param [in] name The backup's file name, without ".gz".
 * @return -1 when there is none, 0 for "<name>.gz", N for "<name>-N.gz" with the highest N present.
 */
static int wdb_global_last_backup_counter(const char *name) {
    DIR *dp = wopendir(WDB_BACKUP_FOLDER);
    int last = -1;

    if (!dp) {
        return last;
    }

    const size_t name_len = strlen(name);
    struct dirent *entry = NULL;

    while (entry = readdir(dp), entry) {
        if (strncmp(entry->d_name, name, name_len) != 0) {
            continue;
        }

        const char *suffix = entry->d_name + name_len;
        int counter = 0;

        if (*suffix == '-') {
            char *end = NULL;
            long value = isdigit((unsigned char)suffix[1]) ? strtol(suffix + 1, &end, 10) : 0;
            if (value < 1 || value >= WDB_BACKUP_SAME_SECOND_MAX) {
                continue;
            }
            counter = (int)value;
            suffix = end;
        }

        if (strcmp(suffix, ".gz") == 0 && counter > last) {
            last = counter;
        }
    }
    closedir(dp);

    return last;
}

int wdb_global_create_backup(wdb_t* wdb, char* output, const char* tag) {
    char path[PATH_MAX-3] = {0};
    char path_compressed[PATH_MAX] = {0};
    int result = OS_INVALID;
    char* timestamp = NULL;

    timestamp = w_get_timestamp(time(NULL));
    wchr_replace(timestamp, ' ', '-');
    wchr_replace(timestamp, '/', '-');
    snprintf(path, PATH_MAX-3, "%s/%s-%s%s", WDB_BACKUP_FOLDER, WDB_GLOB_BACKUP_NAME, timestamp, tag ? tag : "");
    os_free(timestamp);

    // Commiting pending transaction to run VACUUM
    if (wdb_commit2(wdb) < 0) {
        snprintf(output, OS_MAXSTR + 1, "err Cannot commit current transaction to create backup");
        return OS_INVALID;
    }

    // Clear all statements in cache to run VACUUM
    wdb_finalize_all_statements(wdb);

    sqlite3_stmt *stmt = NULL;

    if (sqlite3_prepare_v2(wdb->db, SQL_VACUUM_INTO, -1, &stmt, NULL) != SQLITE_OK) {
        snprintf(output, OS_MAXSTR + 1, "err DB(%s) sqlite3_prepare_v2(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        return OS_INVALID;
    }

    if (sqlite3_bind_text(stmt, 1, path , -1, NULL) != SQLITE_OK) {
        snprintf(output, OS_MAXSTR + 1, "err DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        sqlite3_finalize(stmt);
        return OS_INVALID;
    }

    result = wdb_exec_stmt_silent(stmt);
    if (OS_INVALID == result) {
        snprintf(output, OS_MAXSTR + 1, "err SQLite: %s", sqlite3_errmsg(wdb->db));
    }

    sqlite3_finalize(stmt);

    if (OS_SUCCESS == result) {
        // The name carries the second it was taken at: another backup of the same second keeps its own
        // file under a counter, so no snapshot is overwritten. The counter follows the highest one present,
        // never a gap that the rotation left, so the names of one second stay in creation order.
        const char *name = strrchr(path, '/');
        int last = wdb_global_last_backup_counter(name ? name + 1 : path);
        if (last < 0) {
            snprintf(path_compressed, PATH_MAX, "%s.gz", path);
        } else {
            snprintf(path_compressed, PATH_MAX, "%s-%d.gz", path,
                     last + 1 < WDB_BACKUP_SAME_SECOND_MAX ? last + 1 : WDB_BACKUP_SAME_SECOND_MAX - 1);
        }
        result = w_compress_gzfile(path, path_compressed);
        unlink(path);
        if(OS_SUCCESS == result) {
            mdebug1("Created Global database backup \"%s\"", path_compressed);
            // The backup just written is never the one that the rotation deletes.
            name = strrchr(path_compressed, '/');
            wdb_global_remove_old_backups(name ? name + 1 : path_compressed);
            cJSON* j_path = cJSON_CreateArray();
            cJSON_AddItemToArray(j_path, cJSON_CreateString(path_compressed));
            char* output_str = cJSON_PrintUnformatted(j_path);
            snprintf(output, OS_MAXSTR + 1, "ok %s", output_str);
            cJSON_Delete(j_path);
            os_free(output_str);
        } else {
            snprintf(output, OS_MAXSTR + 1, "err Failed during database backup compression");
        }
    }

    return result;
}

/**
 * @brief Tells whether a backup was written after another one.
 *
 * Backups of one second are told apart by the nanoseconds of their modification time, and on a file
 * system that keeps none by their names: the longer one, then the greater one, carries the higher counter.
 */
static bool wdb_global_backup_is_newer(const char *name, const struct stat *info, const char *other_name,
                                       const struct stat *other_info) {
    if (info->st_mtime != other_info->st_mtime) {
        return info->st_mtime > other_info->st_mtime;
    }
    if (info->st_mtim.tv_nsec != other_info->st_mtim.tv_nsec) {
        return info->st_mtim.tv_nsec > other_info->st_mtim.tv_nsec;
    }

    const size_t len = strlen(name);
    const size_t other_len = strlen(other_name);

    return len != other_len ? len > other_len : strcmp(name, other_name) > 0;
}

/**
 * @brief Finds the most recent or the oldest backup of the backup folder.
 *
 * @param [in] newest True for the most recent backup, false for the oldest one.
 * @param [in] skip File name of a backup to leave out, or NULL.
 * @param [out] backup_name The name of the backup found, to be freed by the caller. Untouched when none.
 * @return The modification time of the backup found, OS_INVALID when there is none.
 */
static time_t wdb_global_pick_backup(bool newest, const char *skip, char **backup_name) {
    DIR* dp = wopendir(WDB_BACKUP_FOLDER);

    if(!dp) {
        mdebug1("Unable to open backup directory '%s'", WDB_BACKUP_FOLDER);
        return OS_INVALID;
    }

    struct dirent *entry = NULL;
    char picked_name[sizeof(entry->d_name)] = {0};
    struct stat picked_info = {0};
    bool found = false;

    while (entry = readdir(dp), entry) {
        if (strncmp(entry->d_name, WDB_GLOB_BACKUP_NAME, sizeof(WDB_GLOB_BACKUP_NAME) - 1) != 0) {
            continue;
        }
        if (skip && strcmp(entry->d_name, skip) == 0) {
            continue;
        }
        char tmp_path[OS_SIZE_512] = {0};
        struct stat backup_info = {0};

        snprintf(tmp_path, OS_SIZE_512, "%s/%s", WDB_BACKUP_FOLDER, entry->d_name);
        if(!w_stat(tmp_path, &backup_info)) {
            if(!found || wdb_global_backup_is_newer(entry->d_name, &backup_info, picked_name, &picked_info) == newest) {
                snprintf(picked_name, sizeof(picked_name), "%s", entry->d_name);
                picked_info = backup_info;
                found = true;
            }
        }
    }

    closedir(dp);
    if(backup_name && found) {
        os_strdup(picked_name, *backup_name);
    }

    return found ? picked_info.st_mtime : OS_INVALID;
}

int wdb_global_remove_old_backups(const char *keep) {
    DIR* dp = wopendir(WDB_BACKUP_FOLDER);

    if(!dp) {
        mdebug1("Unable to open backup directory '%s'", WDB_BACKUP_FOLDER);
        return OS_INVALID;
    }

    int number_of_files = 0;
    struct dirent *entry = NULL;

    while (entry = readdir(dp), entry) {
        if (strncmp(entry->d_name, WDB_GLOB_BACKUP_NAME, sizeof(WDB_GLOB_BACKUP_NAME) - 1) != 0) {
            continue;
        }

        number_of_files++;
    }
    closedir(dp);

    int backups_to_delete = number_of_files - wconfig.wdb_backup_settings[WDB_GLOBAL_BACKUP]->max_files;
    char tmp_path[OS_SIZE_512] = {0};

    for (int i = 0; backups_to_delete > i; i++) {
        char* backup_to_delete_name = NULL;
        wdb_global_pick_backup(false, keep, &backup_to_delete_name);
        if (backup_to_delete_name) {
            snprintf(tmp_path, OS_SIZE_512, "%s/%s", WDB_BACKUP_FOLDER, backup_to_delete_name);
            unlink(tmp_path);
            minfo("Deleted Global database backup: \"%s\"", tmp_path);
            os_free(backup_to_delete_name);
        }
    }

    return OS_SUCCESS;
}

cJSON* wdb_global_get_backups() {
    cJSON* j_backups = NULL;
    struct dirent *entry = NULL;

    DIR* dp = wopendir(WDB_BACKUP_FOLDER);

    if(!dp) {
        mdebug1("Unable to open backup directory '%s'", WDB_BACKUP_FOLDER);
        return NULL;
    }

    j_backups = cJSON_CreateArray();
    while (entry = readdir(dp), entry) {
        if (strncmp(entry->d_name, WDB_GLOB_BACKUP_NAME, sizeof(WDB_GLOB_BACKUP_NAME) - 1) != 0) {
            continue;
        }

        cJSON_AddItemToArray(j_backups, cJSON_CreateString(entry->d_name));
    }

    closedir(dp);
    return j_backups;
}

/**
 * @brief Tell whether a name can only denote a backup created by wdb_global_create_backup().
 *
 * The name is joined to WDB_BACKUP_FOLDER, so it must be a bare file name: the backup prefix, the
 * ".gz" suffix, and only the characters a generated name carries — no '/', no "..".
 */
static bool wdb_global_is_valid_backup_name(const char* name) {
    const size_t prefix_len = sizeof(WDB_GLOB_BACKUP_NAME) - 1;
    const size_t suffix_len = sizeof(".gz") - 1;
    const size_t len = strlen(name);

    if (len <= prefix_len + suffix_len || strncmp(name, WDB_GLOB_BACKUP_NAME, prefix_len) != 0
        || strcmp(name + len - suffix_len, ".gz") != 0 || strstr(name, "..") != NULL) {
        return false;
    }

    return strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.:") == len;
}

int wdb_global_restore_backup(wdb_t** wdb, char* snapshot, bool save_pre_restore_state, char* output) {
    char* backup_to_restore = NULL;

    // If the snapshot is not present, the most recent backup will be used
    if (snapshot) {
        backup_to_restore = snapshot;
    } else {
        wdb_global_get_most_recent_backup(&backup_to_restore);
    }

    char global_path[OS_SIZE_256] = {0};
    char backup_to_restore_path[OS_SIZE_256] = {0};

    snprintf(global_path, OS_SIZE_256, "%s/%s.db", WDB2_DIR, WDB_GLOB_NAME);

    int result = OS_INVALID;

    // Checked before the pre-restore backup, so a refused name leaves nothing behind
    if (backup_to_restore) {
        int written = snprintf(backup_to_restore_path, OS_SIZE_256, "%s/%s", WDB_BACKUP_FOLDER, backup_to_restore);

        if (!wdb_global_is_valid_backup_name(backup_to_restore) || written < 0 || written >= OS_SIZE_256) {
            mdebug1("Invalid snapshot name to restore: '%.64s'", backup_to_restore);
            snprintf(output, OS_MAXSTR + 1, "err Invalid snapshot name");
            goto end;
        }
    }

    if (save_pre_restore_state) {
        if (OS_SUCCESS != wdb_global_create_backup(*wdb, output, "-pre_restore")) {
            merror("Creating pre-restore Global DB snapshot failed. Backup restore stopped: %s", output);
            goto end;
        }
    }

    if (backup_to_restore) {
        char global_tmp_path[OS_SIZE_256] = {0};

        snprintf(global_tmp_path, OS_SIZE_256, "%s/%s.db.back", WDB2_DIR, WDB_GLOB_NAME);

        if (!w_uncompress_gzfile(backup_to_restore_path, global_tmp_path)) {
            // What was decompressed is put in use only if it is a database: a snapshot that was cut
            // or is another kind of file decompresses without an error.
            if (!wdb_is_global_database(global_tmp_path)) {
                merror("Snapshot %s does not hold a Global database. Backup restore stopped.", backup_to_restore_path);
                unlink(global_tmp_path);
                snprintf(output, OS_MAXSTR + 1, "err Snapshot is not a Global database");
                result = OS_INVALID;
                goto end;
            }

            // Preparing DB for restoration. The file is replaced only once the handle is closed:
            // an open handle would keep reading and writing the database being replaced.
            if (wdb_close(*wdb, true) != OS_SUCCESS) {
                merror("Closing %s to restore a snapshot failed. Backup restore stopped.", global_path);
                unlink(global_tmp_path);
                snprintf(output, OS_MAXSTR + 1, "err Cannot close Global database");
                result = OS_INVALID;
                goto end;
            }

            // The cached global group hash describes the database that was open: drop it whether
            // or not the rename below succeeds, so the next request recalculates it from the file
            // that is actually opened next.
            wdb_global_group_hash_cache(WDB_GLOBAL_GROUP_HASH_CLEAR, NULL);

            // rename() replaces the database in one step. The current file is not removed first:
            // when the rename fails it is still there, and the next request opens it again.
            if (rename(global_tmp_path, global_path) != OS_SUCCESS) {
                merror("Renaming %s to %s: %s", global_tmp_path, global_path, strerror(errno));
                unlink(global_tmp_path);
                snprintf(output, OS_MAXSTR + 1, "err Cannot replace Global database");
                result = OS_INVALID;
            }
            else {
                snprintf(output, OS_MAXSTR + 1, "ok");
                result = OS_SUCCESS;
            }
        } else {
            mdebug1("Failed during backup decompression");
            unlink(global_tmp_path);
            snprintf(output, OS_MAXSTR + 1, "err Failed during backup decompression");
            result = OS_INVALID;
        }
    } else {
        mdebug1("Unable to found a snapshot to restore");
        snprintf(output, OS_MAXSTR + 1, "err Unable to found a snapshot to restore");
        result = OS_INVALID;
    }

end:
    if (!snapshot) {
        os_free(backup_to_restore);
    }
    return result;
}

time_t wdb_global_get_most_recent_backup(char **most_recent_backup_name) {
    return wdb_global_pick_backup(true, NULL, most_recent_backup_name);
}

time_t wdb_global_get_oldest_backup(char **oldest_backup_name) {
    return wdb_global_pick_backup(false, NULL, oldest_backup_name);
}

cJSON* wdb_global_get_distinct_agent_groups(wdb_t *wdb, char *group_hash, wdbc_result* status) {
    //Prepare SQL query
    if (!wdb->transaction && wdb_begin2(wdb) < 0) {
        mdebug1("Cannot begin transaction");
        *status = WDBC_ERROR;
        return NULL;
    }
    if (wdb_stmt_cache(wdb, WDB_STMT_GLOBAL_GET_GROUPS) < 0) {
        mdebug1("Cannot cache statement");
        *status = WDBC_ERROR;
        return NULL;
    }
    sqlite3_stmt* stmt = wdb->stmt[WDB_STMT_GLOBAL_GET_GROUPS];
    if (sqlite3_bind_text(stmt, 1, group_hash != NULL ? group_hash : "", -1, NULL) != SQLITE_OK) {
        merror("DB(%s) sqlite3_bind_text(): %s", wdb->id, sqlite3_errmsg(wdb->db));
        *status = WDBC_ERROR;
        return NULL;
    }

    //Execute SQL query limited by size
    int sql_status = SQLITE_ERROR;
    cJSON* result = wdb_exec_stmt_sized(stmt, WDB_MAX_RESPONSE_SIZE, &sql_status, STMT_MULTI_COLUMN);
    if (SQLITE_DONE == sql_status) *status = WDBC_OK;
    else if (SQLITE_ROW == sql_status) *status = WDBC_DUE;
    else *status = WDBC_ERROR;

    return result;
}
