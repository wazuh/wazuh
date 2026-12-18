/*
 * Wazuh Module for SQLite database syncing
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "wmodules.h"
#include "sec.h"
#include "remoted_op.h"
#include "wazuhdb_queries_op.h"
#include <cJSON.h>

#ifdef WAZUH_UNIT_TESTING
// Remove STATIC qualifier from tests
#define STATIC
#else
#define STATIC static
#endif

#ifdef INOTIFY_ENABLED
#include <sys/inotify.h>

#define IN_BUFFER_SIZE sizeof(struct inotify_event) + NAME_MAX + 1

static volatile unsigned int queue_i;
static volatile unsigned int queue_j;
static w_queue_t * queue;                 // Queue for pending files
static OSHash * ptable;                 // Table for pending paths
static pthread_mutex_t mutex_queue = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond_pending = PTHREAD_COND_INITIALIZER;

int inotify_fd;

int wd_agents = -2;
int wd_shared_groups = -2;

/* Get current inotify queued events limit */
static int get_max_queued_events();

// Setup inotify reader
static void wm_inotify_setup(wm_database * data);

// Real time inotify reader thread
static void * wm_inotify_start(void * args);

// Insert request into internal structure
void wm_inotify_push(const char * dirname, const char * fname);

// Extract enqueued path from internal structure
char * wm_inotify_pop();

#endif // INOTIFY_ENABLED

wm_database *module;
int is_worker;
int wdb_wmdb_sock = -1;

// Module main function. It won't return
static void* wm_database_main(wm_database *data);
// Stop module
static void wm_database_stop(wm_database *data);
// Destroy data
static void wm_database_destroy(wm_database *data);
// Read config
cJSON *wm_database_dump(const wm_database *data);

static void wm_check_agents();

/**
 * @brief Method to synchronize 'client.keys' and 'global.db'. All new agents found
 *        in 'client.keys will be added to the DB and any agent in the DB that doesn't
 *        have a key will be removed.
 *        This method will also create and remove the agents artifacts according to
 *        the action taken in the database with the agent.
 */
static void wm_sync_agents();

STATIC int wm_sync_shared_group(const char *fname);
static int wm_sync_file(const char *dirname, const char *path);

// Database module context definition
const wm_context WM_DATABASE_CONTEXT = {
    .name = "database",
    .start = (wm_routine)wm_database_main,
    .destroy = (void(*)(void *))wm_database_destroy,
    .dump = (cJSON * (*)(const void *))wm_database_dump,
    .sync = NULL,
    .stop = (void(*)(void *))wm_database_stop,
    .query = NULL,
};

// Module main function. It won't return
void* wm_database_main(wm_database *data) {
    module = data;

    mtinfo(WM_DATABASE_LOGTAG, STARTUP_MSG, (int)getpid());

    // Check if it is a worker node
    is_worker = w_is_worker();


    // During the startup, both workers and master nodes should perform the
    // agents synchronization with the database using the keys. In advance,
    // the agent addition and removal from the database will be held by authd
    // in the master.

    wm_sync_agents();

    // Groups synchronization with the database
    wdb_update_groups(SHAREDCFG_DIR, &wdb_wmdb_sock);

#ifdef INOTIFY_ENABLED
    if (data->real_time) {
        char * path;
        char * file;

        wm_inotify_setup(data);

        while (!wm_shutdown_requested) {
            path = wm_inotify_pop();

            if (!path) break;

            if (!strcmp(path, KEYS_FILE)) {
                // The syncronization with client.keys only happens in worker nodes
                if (is_worker) {
                    wm_sync_agents();
                }
            }
            else {
                if (file = strrchr(path, '/'), file) {
                    *(file++) = '\0';
                    wm_sync_file(path, file);
                } else {
                    mterror(WM_DATABASE_LOGTAG, "Couldn't extract file name from '%s'", path);
                }
            }

            free(path);
        }
    } else {
#endif // INOTIFY_ENABLED

        // Systems that don't support inotify, or real-time disabled

        long long tsleep;
        long long tstart;
        clock_t cstart;
        struct timespec spec0;
        struct timespec spec1;

        // Initial wait
        wm_sleep_interruptible(data->interval);

        while (!wm_shutdown_requested) {
            tstart = (long long) time(NULL);
            cstart = clock();
            gettime(&spec0);

            if (data->sync_agents) {
                wm_check_agents();
                wdb_update_groups(SHAREDCFG_DIR, &wdb_wmdb_sock);
            }

            gettime(&spec1);
            time_sub(&spec1, &spec0);
            mtdebug1(WM_DATABASE_LOGTAG, "Cycle completed: %.3lf ms (%.3f clock ms).", spec1.tv_sec * 1000 + spec1.tv_nsec / 1000000.0, (double)(clock() - cstart) / CLOCKS_PER_SEC * 1000);

            if (tsleep = tstart + (long long) data->interval - (long long) time(NULL), tsleep >= 0) {
                wm_sleep_interruptible((int)tsleep);
            } else {
                mtwarn(WM_DATABASE_LOGTAG, "Time interval exceeded by %lld seconds.", -tsleep);
            }
        }
#ifdef INOTIFY_ENABLED
    }
#endif

    return NULL;
}

void wm_check_agents() {
    static time_t timestamp = 0;
    static ino_t inode = 0;
    struct stat buffer;

    if (w_stat(KEYS_FILE, &buffer) < 0) {
        mterror(WM_DATABASE_LOGTAG, "Couldn't get client.keys stat: %s.", strerror(errno));
    } else {
        if (buffer.st_mtime != timestamp || buffer.st_ino != inode) {
            /* Synchronize */
            if (is_worker) {
                wm_sync_agents();
            }
            timestamp = buffer.st_mtime;
            inode = buffer.st_ino;
        }
    }
}

// Synchronize agents
void wm_sync_agents() {
    keystore keys = KEYSTORE_INITIALIZER;
    clock_t clock0 = clock();
    struct timespec spec0;
    struct timespec spec1;

    gettime(&spec0);

    mtdebug1(WM_DATABASE_LOGTAG, "Synchronizing agents.");
    OS_PassEmptyKeyfile();
    OS_ReadKeys(&keys, W_RAW_KEY, 0);

    sync_keys_with_wdb(&keys);

    OS_FreeKeys(&keys);
    mtdebug1(WM_DATABASE_LOGTAG, "Agents synchronization completed.");
    gettime(&spec1);
    time_sub(&spec1, &spec0);
    mtdebug1(WM_DATABASE_LOGTAG, "wm_sync_agents(): %.3f ms (%.3f clock ms).", spec1.tv_sec * 1000 + spec1.tv_nsec / 1000000.0, (double)(clock() - clock0) / CLOCKS_PER_SEC * 1000);
}

/**
 * @brief Synchronizes a keystore with the agent table of global.db. It will insert
 *        the agents that are in the keystore and are not in global.db.
 *        In addition it will remove from global.db in wazuh-db all the agents that
 *        are not in the keystore. Also it will remove all the artifacts for those
 *        agents.
 *
 * @param keys The keystore structure to be synchronized
 */
void sync_keys_with_wdb(keystore *keys) {
    rb_tree *agents = NULL;
    char **ids = NULL;
    unsigned int i;

    agents = wdb_get_all_agents_rbtree(&wdb_wmdb_sock);

    if (agents == NULL) {
        mterror(WM_DATABASE_LOGTAG, "Couldn't synchronize the keystore with the DB.");
        return;
    }

    // Add new agents to the database
    for (i = 0; i < keys->keysize; i++) {
        keyentry *entry = keys->keyentries[i];
        int agent_id = atoi(entry->id);

        if (agent_id && (rbtree_get(agents, entry->id) == NULL)) {
            char agent_cidr[IPSIZE + 1];

            mtdebug2(WM_DATABASE_LOGTAG, "Synchronizing agent %s '%s'.", entry->id, entry->name);

            /* The registration date comes from queue/agents-timestamp when it names the agent. A
             * worker never writes that file (enrollment happens on the master), so there the row
             * would get date_add 0 (shown as 1970): fall back to the time it is mirrored instead. */
            int keep_date = get_agent_date_added(agent_id) > 0;

            /* No re-enrollment secret: client.keys never carries it (#38993), so a row mirrored from
             * the file (workers, or a master whose global.db was lost) stays NULL there. */
            if (wdb_insert_agent(agent_id, entry->name, NULL, OS_CIDRtoStr(entry->ip, agent_cidr, IPSIZE) ?
                                entry->ip->ip : agent_cidr, entry->raw_key, NULL, NULL, keep_date, &wdb_wmdb_sock)) {
                mtdebug1(WM_DATABASE_LOGTAG, "Couldn't insert agent '%s' in the database.", entry->id);
            }
        }
    }

    ids = rbtree_keys(agents);

    // Delete from the database all the agents without a key and all its artifacts
    for (i = 0; ids[i] != NULL; i++) {
        int agent_id = atoi(ids[i]);

        /* An agent whose client.keys line was left out for its address is still registered: its row and
         * its artifacts stay until the line is fixed or removed */
        if (agent_id && (OS_IsAllowedID(keys, ids[i]) == -1) && !OS_IsSkippedKey(keys, ids[i], NULL)) {
            if (wdb_remove_agent(agent_id, &wdb_wmdb_sock) < 0) {
                mtdebug1(WM_DATABASE_LOGTAG, "Couldn't remove agent '%s' from the database.", ids[i]);
                continue;
            }

            OS_RemoveCounter(ids[i]);
            OS_RemoveAgentTimestamp(ids[i]);
        }
    }

    free_strarray(ids);
    rbtree_destroy(agents);
}

int wm_sync_shared_group(const char *fname) {
    char path[PATH_MAX];
    DIR *dp = NULL;
    clock_t clock0 = clock();

    snprintf(path, PATH_MAX, "%s/%s", SHAREDCFG_DIR, fname);

    dp = wopendir(path);
    if (!dp) {
        int opendir_errno = errno;

        if (opendir_errno == ENOENT) {
            mtdebug2(WM_DATABASE_LOGTAG, "Group directory '%s' no longer exists, removing group '%s' from the database.", path, fname);
        } else if (opendir_errno == ENOTDIR) {
            /* A regular file in shared/ (such as a staged 4.x ar.conf) is not a group */
            mtdebug2(WM_DATABASE_LOGTAG, "'%s' is not a group directory, removing group '%s' from the database.", path, fname);
        } else {
            mtwarn(WM_DATABASE_LOGTAG, "Couldn't open directory '%s' to check group '%s': [(%d)-(%s)]. This is not a confirmed deletion, but a 'delete-group' will be sent anyway.", path, fname, opendir_errno, strerror(opendir_errno));
        }

        /* The group was deleted */
        wdb_remove_group_db(fname, &wdb_wmdb_sock);
    }
    else {
        if(wdb_find_group(fname, &wdb_wmdb_sock) <= 0) {
            wdb_insert_group(fname, &wdb_wmdb_sock);
        }
        closedir(dp);
    }

    mtdebug2(WM_DATABASE_LOGTAG, "wm_sync_shared_group(): %.3f ms.", (double)(clock() - clock0) / CLOCKS_PER_SEC * 1000);

    return OS_SUCCESS;
}

int wm_sync_file(const char *dirname, const char *fname) {
    char path[PATH_MAX] = "";
    int result = OS_INVALID;

    mtdebug2(WM_DATABASE_LOGTAG, "Synchronizing file '%s/%s'", dirname, fname);

    if (snprintf(path, PATH_MAX, "%s/%s", dirname, fname) >= PATH_MAX) {
        mterror(WM_DATABASE_LOGTAG, "At wm_sync_file(): Path '%s/%s' exceeded length limit.", dirname, fname);
        return result;
    }

    if (!strcmp(dirname, SHAREDCFG_DIR)) {
        result = wm_sync_shared_group(fname);
    } else {
        mterror(WM_DATABASE_LOGTAG, "Directory name '%s' not recognized.", dirname);
        return result;
    }

    return result;
}

// Get read data

cJSON *wm_database_dump(const wm_database *data) {

    cJSON *root = cJSON_CreateObject();
    cJSON *wm_db = cJSON_CreateObject();

    if (data->sync_agents) cJSON_AddStringToObject(wm_db,"sync_agents","yes"); else cJSON_AddStringToObject(wm_db,"sync_agents","no");
    if (data->real_time) cJSON_AddStringToObject(wm_db,"real_time","yes"); else cJSON_AddStringToObject(wm_db,"real_time","no");
    cJSON_AddNumberToObject(wm_db,"interval",data->interval);
    cJSON_AddNumberToObject(wm_db,"max_queued_events",data->max_queued_events);

    cJSON_AddItemToObject(root,"database",wm_db);

    return root;
}

// Destroy data
void wm_database_destroy(wm_database *data) {
    free(data);
}

static void wm_database_stop(wm_database *data) {
    (void)data;
#ifdef INOTIFY_ENABLED
    w_mutex_lock(&mutex_queue);
    w_cond_broadcast(&cond_pending);
    w_mutex_unlock(&mutex_queue);
#endif
}

// Read configuration and return a module (if enabled) or NULL (if disabled)
wmodule* wm_database_read() {
    wm_database data;
    wmodule *module = NULL;

#ifdef CLIENT
    data.sync_agents = getDefine_Int("wazuh_database", "sync_agents", 0, 1);
    data.real_time = getDefine_Int("wazuh_database", "real_time", 0, 1);
    data.interval = getDefine_Int("wazuh_database", "interval", 0, 86400);
    data.max_queued_events = getDefine_Int("wazuh_database", "max_queued_events", 0, INT_MAX);
#else
    data.sync_agents = getDefine_Int_default("wazuh_database", "sync_agents", 0, 1, 1);
    data.real_time = getDefine_Int_default("wazuh_database", "real_time", 0, 1, 1);
    data.interval = getDefine_Int_default("wazuh_database", "interval", 0, 86400, 60);
    data.max_queued_events = getDefine_Int_default("wazuh_database", "max_queued_events", 0, INT_MAX, 0);
#endif

    if (data.sync_agents) {
        os_calloc(1, sizeof(wmodule), module);
        os_calloc(1, sizeof(wm_database), module->data);
        module->context = &WM_DATABASE_CONTEXT;
        memcpy(module->data, &data, sizeof(wm_database));
        module->tag = strdup(module->context->name);
    }

    return module;
}

#ifdef INOTIFY_ENABLED

/* Get current inotify queued events limit */
int get_max_queued_events() {
    int size;
    int n;
    FILE *fp;

    if (!(fp = wfopen(MAX_QUEUED_EVENTS_PATH, "r"))) {
        mterror(WM_DATABASE_LOGTAG, FOPEN_ERROR, MAX_QUEUED_EVENTS_PATH, errno, strerror(errno));
        return -1;
    }

    n = fscanf(fp, "%d", &size);
    fclose(fp);

    if (n == 1) {
        return size;
    } else {
        return -1;
    }
}

// Setup inotify reader
void wm_inotify_setup(wm_database * data) {
    if (ptable = OSHash_Create(), !ptable) {
        merror_exit("At wm_inotify_setup(): OSHash_Create()");
    }

    if (queue = queue_init(data->max_queued_events > 0 ? data->max_queued_events : 16384), !queue) {
        merror_exit("At wm_inotify_setup(): queue_init()");
    }

    if (data->max_queued_events) {
        const int current_max_queued_events = get_max_queued_events();

        if (current_max_queued_events >= 0 && current_max_queued_events < data->max_queued_events) {
            mtwarn(WM_DATABASE_LOGTAG,
                   "The system inotify queued events limit is '%d', below the configured value '%d'. "
                   "Update '%s' through the operating system.",
                   current_max_queued_events,
                   data->max_queued_events,
                   MAX_QUEUED_EVENTS_PATH);
        }
    }

    // Start inotify
    if (inotify_fd = inotify_init1(IN_CLOEXEC), inotify_fd < 0) {
        mterror_exit(WM_DATABASE_LOGTAG, "Couldn't init inotify: %s.", strerror(errno));
    }

    // Run thread
    w_create_thread(wm_inotify_start, NULL);

    // Add watches for client.keys and shared group changes
    char keysfile_path[PATH_MAX] = KEYS_FILE;
    char * keysfile_dir = dirname(keysfile_path);

    if (data->sync_agents) {
        if ((wd_agents = inotify_add_watch(inotify_fd, keysfile_dir, IN_CLOSE_WRITE | IN_MOVED_TO)) < 0) {
            mterror(WM_DATABASE_LOGTAG, "Couldn't watch client.keys file: %s.", strerror(errno));
        }

        mtdebug2(WM_DATABASE_LOGTAG, "wd_agents='%d'", wd_agents);

        if ((wd_shared_groups = inotify_add_watch(inotify_fd, SHAREDCFG_DIR, IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_CREATE | IN_DELETE)) < 0) {
            mterror(WM_DATABASE_LOGTAG, "Couldn't watch the shared groups directory: %s.", strerror(errno));
        }

        mtdebug2(WM_DATABASE_LOGTAG, "wd_shared_groups='%d'", wd_shared_groups);
    }
}

// Real time inotify reader thread
static void * wm_inotify_start(__attribute__((unused)) void * args) {
    char buffer[IN_BUFFER_SIZE];
    char keysfile_dir[PATH_MAX] = KEYS_FILE;
    char * keysfile;
    struct inotify_event *event;
    ssize_t count;
    size_t i;

    if (!(keysfile = strrchr(keysfile_dir, '/'))) {
        mterror_exit(WM_DATABASE_LOGTAG, "Couldn't decode keys file path '%s'.", keysfile_dir);
    }

    *(keysfile++) = '\0';

    while (1) {
        // Wait for changes

        mtdebug1(WM_DATABASE_LOGTAG, "Waiting for event notification...");

        do {
            if (count = read(inotify_fd, buffer, IN_BUFFER_SIZE), count < 0) {
                if (errno != EAGAIN)
                    mterror(WM_DATABASE_LOGTAG, "read(): %s.", strerror(errno));

                break;
            }

            buffer[count - 1] = '\0';

            for (i = 0; i < (size_t)count; i += (ssize_t)(sizeof(struct inotify_event) + event->len)) {
                char * dirname = NULL;
                char path[PATH_MAX + 1] = {0};
                event = (struct inotify_event*)&buffer[i];
                mtdebug2(WM_DATABASE_LOGTAG, "inotify: i='%zu', name='%s', mask='%u', wd='%d'", i, event->name, event->mask, event->wd);

                if (event->len > IN_BUFFER_SIZE) {
                    mterror(WM_DATABASE_LOGTAG, "Inotify event too large (%u)", event->len);
                    break;
                }

                if (event->wd == wd_agents) {
                    if (!strcmp(event->name, keysfile)) {
                        dirname = keysfile_dir;
                    } else {
                        continue;
                    }
                } else if (event->wd == wd_shared_groups) {
                    dirname = SHAREDCFG_DIR;
                } else if (event->wd == -1 && event->mask == IN_Q_OVERFLOW) {
                    mterror(WM_DATABASE_LOGTAG, "Inotify event queue overflowed.");
                    continue;
                } else {
                    mterror(WM_DATABASE_LOGTAG, "Unknown watch descriptor '%d', mask='%u'.", event->wd, event->mask);
                    continue;
                }

                snprintf(path, PATH_MAX, "%s/%s", dirname, event->name);

                if (event->name[0] == '.' && IsDir(path)) {
                    mtdebug2(WM_DATABASE_LOGTAG, "Discarding hidden file.");
                    continue;
                }

                wm_inotify_push(dirname, event->name);
            }
        } while (count > 0);
    }

    return NULL;
}

// Insert request into internal structure
void wm_inotify_push(const char * dirname, const char * fname) {
    char path[PATH_MAX + 1];
    char * dup;

    if (snprintf(path, sizeof(path), "%s/%s", dirname, fname) >= (int)sizeof(path)) {
        mterror(WM_DATABASE_LOGTAG, "At wm_inotify_push(): Path too long: '%s'/'%s'", dirname, fname);
        return;
    }

    w_mutex_lock(&mutex_queue);

    if (queue_full(queue)) {
        mterror(WM_DATABASE_LOGTAG, "Internal queue is full (%zu).", queue->size);
        goto end;
    }

    switch (OSHash_Add(ptable, path, (void *)1)) {
    case 0:
        mterror(WM_DATABASE_LOGTAG, "Couldn't insert key into table.");
        break;

    case 1:
        mtdebug2(WM_DATABASE_LOGTAG, "Adding '%s': file already exists at path table.", path);
        break;

    case 2:
        os_strdup(path, dup);
        mtdebug2(WM_DATABASE_LOGTAG, "Adding '%s' to path table.", path);

        if (queue_push(queue, dup) < 0) {
            mterror(WM_DATABASE_LOGTAG, "Couldn't insert key into queue.");
            free(dup);
        }

        w_cond_signal(&cond_pending);
    }

end:
    w_mutex_unlock(&mutex_queue);
}

// Extract enqueued path from internal structure
char * wm_inotify_pop() {
    char * path;

    w_mutex_lock(&mutex_queue);

    while (queue_empty(queue) && !wm_shutdown_requested) {
        w_cond_wait(&cond_pending, &mutex_queue);
    }

    if (wm_shutdown_requested) {
        w_mutex_unlock(&mutex_queue);
        return NULL;
    }

    path = queue_pop(queue);

    if (!OSHash_Delete(ptable, path)) {
        mterror(WM_DATABASE_LOGTAG, "Couldn't delete key '%s' from path table.", path);
    }

    w_mutex_unlock(&mutex_queue);
    mtdebug2(WM_DATABASE_LOGTAG, "Taking '%s' from path table.", path);
    return path;
}

#endif // INOTIFY_ENABLED
