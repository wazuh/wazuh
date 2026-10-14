/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "os_xml.h"
#include "os_regex.h"
#include "os_net.h"
#include "remoted.h"
#include "config.h"
#include "mconf-config.h"
#include "module_limits.h"

/* Global variables */
int pass_empty_keyfile;
unsigned receive_chunk;
unsigned send_chunk;
unsigned send_buffer_size;
int send_timeout_to_retry;
int buffer_relax;
int recv_timeout;
int tcp_keepidle;
int tcp_keepintvl;
int tcp_keepcnt;
int worker_pool;
int merge_shared;
size_t ctrl_msg_queue_size;
int keyupdate_interval;
rlim_t nofile;          // remoted.rlimit_nofile as configured; what getconfig reports
rlim_t nofile_effective; // Soft limit in force once HandleRemote() has raised it
int sender_pool;
int rto_sec;
int rto_msec;
int max_attempts;
int request_pool;
int request_timeout;
int response_timeout;
int shared_reload_interval;
int disk_storage;
size_t batch_events_capacity;
size_t batch_events_per_agent_capacity;
size_t queue_max_bytes;
size_t batch_events_max_bytes;
size_t batch_events_per_agent_max_bytes;
int enrich_cache_expire_time;
int legacy_task_polling_interval;
int unauthenticated_timeout;
int unauthenticated_max;

/* Manager's module limits instance */
module_limits_t manager_module_limits;
bool manager_module_limits_enabled = true;

/* Read the config file (the remote access) */
int RemotedConfig(const char *cfgfile, remoted *cfg)
{
    /* Initialize module limits with default values */
    module_limits_init(&manager_module_limits);

    /* Read module limits from internal_options.conf */
    /* FIM limits */
    manager_module_limits.fim.file = getDefine_Int_default("fim", "file_limit", 0, INT_MAX, 30000);
    /* Per container, not shared across them (#37532 / O10). 30000 matches the
     * host cap beside it: a container gets the same allowance the endpoint
     * does, and nothing about running in a container makes its files less
     * worth reporting. Measured basis: a container monitoring 2,000 files
     * produces 2,005 rows, so this is a blast-radius guard against one
     * pathological container, not a working ceiling (23.2). */
    manager_module_limits.fim.container_file = getDefine_Int_default("fim", "container_file_limit", 0, INT_MAX, 30000);
    manager_module_limits.fim.registry_key = getDefine_Int_default("fim", "registry_key_limit", 0, INT_MAX, 30000);
    manager_module_limits.fim.registry_value = getDefine_Int_default("fim", "registry_value_limit", 0, INT_MAX, 30000);

    /* Syscollector limits */
    manager_module_limits.syscollector.hotfixes = getDefine_Int_default("syscollector", "hotfixes_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.packages = getDefine_Int_default("syscollector", "packages_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.processes = getDefine_Int_default("syscollector", "processes_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.ports = getDefine_Int_default("syscollector", "ports_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.network_iface = getDefine_Int_default("syscollector", "network_iface_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.network_protocol = getDefine_Int_default("syscollector", "network_protocol_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.network_address = getDefine_Int_default("syscollector", "network_address_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.hardware = getDefine_Int_default("syscollector", "hardware_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.os_info = getDefine_Int_default("syscollector", "os_info_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.users = getDefine_Int_default("syscollector", "users_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.groups = getDefine_Int_default("syscollector", "groups_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.services = getDefine_Int_default("syscollector", "services_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.browser_extensions = getDefine_Int_default("syscollector", "browser_extensions_limit", 0, INT_MAX, 30000);

    /* Per container, not shared across them (#37532 / O10). 30000 matches the
     * host caps above, for the same reason. Measured basis: 96-133 inventory
     * rows per container across mixed images, so this is ~200x a realistic
     * container -- a guard against one pathological container rather than a
     * working ceiling (23.2). */
    manager_module_limits.syscollector.container_processes = getDefine_Int_default("syscollector", "container_processes_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.container_ports = getDefine_Int_default("syscollector", "container_ports_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.container_packages = getDefine_Int_default("syscollector", "container_packages_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.container_users = getDefine_Int_default("syscollector", "container_users_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.container_groups = getDefine_Int_default("syscollector", "container_groups_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.container_os_info = getDefine_Int_default("syscollector", "container_os_info_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.container_network_iface = getDefine_Int_default("syscollector", "container_network_iface_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.container_network_protocol = getDefine_Int_default("syscollector", "container_network_protocol_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.container_network_address = getDefine_Int_default("syscollector", "container_network_address_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.container_hardware = getDefine_Int_default("syscollector", "container_hardware_limit", 0, INT_MAX, 30000);
    manager_module_limits.syscollector.container_services = getDefine_Int_default("syscollector", "container_services_limit", 0, INT_MAX, 30000);

    /* SCA limits */
    manager_module_limits.sca.checks = getDefine_Int_default("sca", "checks_limit", 0, INT_MAX, 30000);

    /* How many containers report at all (#37532). The only limit here that
     * defaults to 0, and deliberately: every other one bounds a quantity that
     * rarely reaches it, while this one binds as soon as it is set. Shipping a
     * number would make an upgrade stop showing containers an operator can see
     * today, which reads as data loss rather than as a cap doing its job. */
    manager_module_limits.containers.synced = getDefine_Int_default("containers", "synced_limit", 0, INT_MAX, 0);


    cfg->port = 0;
    cfg->queue_size = 131072;
    cfg->legacy_enabled = false;
    cfg->legacy_ca_delivery = true;
    cfg->allow_higher_versions = REMOTED_ALLOW_AGENTS_HIGHER_VERSIONS_DEFAULT;
    cfg->connection_overtake_time = 60;
    cfg->rids_closing_time = REMOTED_RIDS_CLOSING_TIME_DEFAULT;
    cfg->https.verification_mode = REMOTED_HTTPS_VERIFY_UNSET;
    /* Not 0: that is "no rate limit", a setting an operator can ask for explicitly. UNSET is what
     * makes an <https> block that never mentions these fall back to the module's own defaults. */
    cfg->https.enroll_rate_limit = REMOTED_HTTPS_RATE_LIMIT_UNSET;
    cfg->https.cacerts_rate_limit = REMOTED_HTTPS_RATE_LIMIT_UNSET;

    // Initialize all internal options
    receive_chunk = (unsigned)getDefine_Int_default("remoted", "receive_chunk", 1024, 16384, 4096);
    send_chunk = (unsigned)getDefine_Int_default("remoted", "send_chunk", 512, 16384, 4096);
    buffer_relax = getDefine_Int_default("remoted", "buffer_relax", 0, 2, 1);
    send_buffer_size = (unsigned)getDefine_Int_default("remoted", "send_buffer_size", 65536, 1048576, 131072);
    send_timeout_to_retry = getDefine_Int_default("remoted", "send_timeout_to_retry", 1, 60, 1);
    recv_timeout = getDefine_Int_default("remoted", "recv_timeout", 1, 60, 1);
    tcp_keepidle = getDefine_Int_default("remoted", "tcp_keepidle", 1, 7200, 30);
    tcp_keepintvl = getDefine_Int_default("remoted", "tcp_keepintvl", 1, 100, 10);
    tcp_keepcnt = getDefine_Int_default("remoted", "tcp_keepcnt", 1, 50, 3);
    worker_pool = getDefine_Int_default("remoted", "worker_pool", 1, 16, 4);
    merge_shared = getDefine_Int_default("remoted", "merge_shared", 0, 1, 1);
    pass_empty_keyfile = getDefine_Int_default("remoted", "pass_empty_keyfile", 0, 1, 1);
    ctrl_msg_queue_size = (size_t)getDefine_Int_default("remoted", "control_msg_queue_size", 4096, 0x1 << 20, 16384);
    keyupdate_interval = getDefine_Int_default("remoted", "keyupdate_interval", 1, 3600, 10);
    nofile = getDefine_Int_default("remoted", "rlimit_nofile", 1024, 1048576, 65536);
    nofile_effective = nofile;
    sender_pool = getDefine_Int_default("remoted", "sender_pool", 1, 64, 8);
    request_pool = getDefine_Int_default("remoted", "request_pool", 1, 4096, 1024);
    request_timeout = getDefine_Int_default("remoted", "request_timeout", 1, 600, 10);
    response_timeout = getDefine_Int_default("remoted", "response_timeout", 1, 3600, 60);
    rto_sec = getDefine_Int_default("remoted", "request_rto_sec", 0, 60, 1);
    rto_msec = getDefine_Int_default("remoted", "request_rto_msec", 0, 999, 0);
    max_attempts = getDefine_Int_default("remoted", "max_attempts", 1, 16, 4);
    shared_reload_interval = getDefine_Int_default("remoted", "shared_reload", 1, 18000, 10);
    disk_storage = getDefine_Int_default("remoted", "disk_storage", 0, 1, 0);
    _s_verify_counter = getDefine_Int_default("remoted", "verify_msg_id", 0, 1, 0);
    /* The message-counter options belong to OS_StartCounter() (msgs.c), which runs only once remoted has
     * daemonized. Read them here, on the path `wazuh-remoted -t` also runs, so an out-of-range value
     * (getDefine_Int_default() exits on one) fails the config test, and so `wazuh-manager-control check`
     * and the start, instead of stopping remoted after the start was reported as successful.
     * OS_StartCounter() keeps a counter that is already set, so remoted runs with these very values;
     * the agent, which never calls RemotedConfig(), still has them read there. Same ranges and defaults. */
    _s_recv_flush = (unsigned int)getDefine_Int_default("remoted", "recv_counter_flush", 10, 999999, 128);
    _s_comp_print = (unsigned int)getDefine_Int_default("remoted", "comp_average_printout", 10, 999999, 19999);
    batch_events_capacity = (size_t)getDefine_Int_default("remoted", "batch_events_capacity", 0, 0x1<<20, 131072);
    batch_events_per_agent_capacity = (size_t)getDefine_Int_default("remoted", "batch_events_per_agent_capacity", 0, 0x1<<20, 32768);
    // Byte-capacity limits (0 = unlimited).  Values < 1 KiB are rejected at startup.
    queue_max_bytes = (size_t)getDefine_Int_default("remoted", "queue_max_bytes", 0, INT_MAX, 64 * 1024 * 1024);
    batch_events_max_bytes = (size_t)getDefine_Int_default("remoted", "batch_events_max_bytes", 0, INT_MAX, 32 * 1024 * 1024);
    batch_events_per_agent_max_bytes = (size_t)getDefine_Int_default("remoted", "batch_events_per_agent_max_bytes", 0, INT_MAX, 8 * 1024 * 1024);
    enrich_cache_expire_time = getDefine_Int_default("remoted", "enrich_cache_expire_time", 60, 86400, 300);
    legacy_task_polling_interval = getDefine_Int_default("remoted", "legacy_task_polling_interval", 300, 86400, 900);
    unauthenticated_timeout = getDefine_Int_default("remoted", "unauthenticated_timeout", 10, 3600, 60);
    unauthenticated_max = getDefine_Int_default("remoted", "unauthenticated_max", 64, 1048576, 16384);

    /* Setting default values for global parameters */
    cfg->global.agents_disconnection_time = 900;

    /* /etc/wazuh-manager/wazuh-manager.conf: loaded once per process (schema + defaults applied), then each section
     * of the effective document is read as cJSON (mconf-config.h). */
    if (w_mconf_load(cfgfile) < 0) {
        return (OS_INVALID);
    }

    {
        cJSON *remote = w_mconf_section("remote");
        int ret = Read_Remote_JSON(remote, cfg);
        cJSON_Delete(remote);

        if (ret < 0) {
            return (OS_INVALID);
        }

        cJSON *global = w_mconf_section("global");
        ret = Read_Global_JSON(global, &cfg->global);
        cJSON_Delete(global);

        if (ret < 0) {
            return (OS_INVALID);
        }
    }

    if (cfg->queue_size < 1) {
        merror("Queue size is invalid. Review configuration.");
        return OS_INVALID;
    }

    if (cfg->queue_size > 262144) {
        mwarn("Queue size is very high. The application may run out of memory.");
    }

    if (queue_max_bytes > 0 && queue_max_bytes < 1024) {
        merror("remoted.queue_max_bytes (%zu) is below the minimum of 1024 bytes.", queue_max_bytes);
        return OS_INVALID;
    }

    if (batch_events_max_bytes > 0 && batch_events_max_bytes < 1024) {
        merror("remoted.batch_events_max_bytes (%zu) is below the minimum of 1024 bytes.", batch_events_max_bytes);
        return OS_INVALID;
    }

    if (batch_events_per_agent_max_bytes > 0 && batch_events_per_agent_max_bytes < 1024) {
        merror("remoted.batch_events_per_agent_max_bytes (%zu) is below the minimum of 1024 bytes.", batch_events_per_agent_max_bytes);
        return OS_INVALID;
    }

    /* Get node name and cluster name of the manager */
    node_name = get_node_name();
    cluster_name = get_cluster_name();

    return (1);
}


/* getconfig "remote": the effective `remote` section of /etc/wazuh-manager/wazuh-manager.conf (schema defaults
 * applied, native types), exactly what RemotedConfig() loaded. Feeds one endpoint:
 * GET /cluster/.../configuration/request/remote, which asks the daemon over its socket. */
cJSON *getRemoteConfig(void) {
    cJSON *root = cJSON_CreateObject();
    cJSON *remote = w_mconf_section("remote");

    cJSON_AddItemToObject(root, "remote", remote != NULL ? remote : cJSON_CreateObject());
    return root;
}

cJSON *getRemoteInternalConfig(void) {

    cJSON *root = cJSON_CreateObject();
    cJSON *internals = cJSON_CreateObject();
    cJSON *remoted = cJSON_CreateObject();

    cJSON_AddNumberToObject(remoted,"recv_counter_flush",_s_recv_flush);
    cJSON_AddNumberToObject(remoted,"comp_average_printout",_s_comp_print);
    cJSON_AddNumberToObject(remoted,"verify_msg_id",_s_verify_counter);
    cJSON_AddNumberToObject(remoted,"recv_timeout",recv_timeout);
    cJSON_AddNumberToObject(remoted,"pass_empty_keyfile",pass_empty_keyfile);
    cJSON_AddNumberToObject(remoted,"sender_pool",sender_pool);
    cJSON_AddNumberToObject(remoted,"request_pool",request_pool);
    cJSON_AddNumberToObject(remoted,"request_rto_sec",rto_sec);
    cJSON_AddNumberToObject(remoted,"request_rto_msec",rto_msec);
    cJSON_AddNumberToObject(remoted,"max_attempts",max_attempts);
    cJSON_AddNumberToObject(remoted,"request_timeout",request_timeout);
    cJSON_AddNumberToObject(remoted,"response_timeout",response_timeout);
    cJSON_AddNumberToObject(remoted,"shared_reload",shared_reload_interval);
    cJSON_AddNumberToObject(remoted,"disk_storage",disk_storage);
    cJSON_AddNumberToObject(remoted,"rlimit_nofile",nofile);
    cJSON_AddNumberToObject(remoted,"merge_shared",merge_shared);
    cJSON_AddNumberToObject(remoted,"receive_chunk",receive_chunk);
    cJSON_AddNumberToObject(remoted,"send_chunk",send_chunk);
    cJSON_AddNumberToObject(remoted,"buffer_relax",buffer_relax);
    cJSON_AddNumberToObject(remoted,"send_buffer_size",send_buffer_size);
    cJSON_AddNumberToObject(remoted,"send_timeout_to_retry",send_timeout_to_retry);
    cJSON_AddNumberToObject(remoted,"tcp_keepidle",tcp_keepidle);
    cJSON_AddNumberToObject(remoted,"tcp_keepintvl",tcp_keepintvl);
    cJSON_AddNumberToObject(remoted,"tcp_keepcnt",tcp_keepcnt);
    cJSON_AddNumberToObject(remoted,"debug",isDebug());
    cJSON_AddNumberToObject(remoted,"worker_pool",worker_pool);
    cJSON_AddNumberToObject(remoted,"control_msg_queue_size",ctrl_msg_queue_size);
    cJSON_AddNumberToObject(remoted,"keyupdate_interval",keyupdate_interval);
    cJSON_AddNumberToObject(remoted,"batch_events_capacity",batch_events_capacity);
    cJSON_AddNumberToObject(remoted,"batch_events_per_agent_capacity",batch_events_per_agent_capacity);
    cJSON_AddNumberToObject(remoted,"queue_max_bytes",(double)queue_max_bytes);
    cJSON_AddNumberToObject(remoted,"batch_events_max_bytes",(double)batch_events_max_bytes);
    cJSON_AddNumberToObject(remoted,"batch_events_per_agent_max_bytes",(double)batch_events_per_agent_max_bytes);
    cJSON_AddNumberToObject(remoted,"enrich_cache_expire_time",enrich_cache_expire_time);
    cJSON_AddNumberToObject(remoted, "legacy_task_polling_interval", legacy_task_polling_interval);
    cJSON_AddNumberToObject(remoted, "unauthenticated_timeout", unauthenticated_timeout);
    cJSON_AddNumberToObject(remoted, "unauthenticated_max", unauthenticated_max);

    cJSON_AddItemToObject(internals,"remoted",remoted);
    cJSON_AddItemToObject(root,"internal",internals);

    return root;

}

/* getconfig "global": the effective `global` section of /etc/wazuh-manager/wazuh-manager.conf. */
cJSON *getRemoteGlobalConfig(void) {
    cJSON *root = cJSON_CreateObject();
    cJSON *global = w_mconf_section("global");

    cJSON_AddItemToObject(root, "global", global != NULL ? global : cJSON_CreateObject());
    return root;
}
