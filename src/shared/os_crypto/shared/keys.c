/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"
#include "sec.h"
#include "md5_op.h"
#include "bf_op.h"

#ifdef WAZUH_UNIT_TESTING
#define STATIC
#else
#define STATIC static
#endif

/* Prototypes */
static void __memclear(char *id, char *name, char *ip, char *key, size_t size) __attribute((nonnull));
STATIC void move_netdata(keystore *keys, const keystore *old_keys) __attribute((nonnull));
static void read_keys_from(keystore *keys, FILE *fp, key_mode_t key_mode, int save_removed) __attribute((nonnull(1)));

static int pass_empty_keyfile = 0;

#ifndef CLIENT
/* When the last failed keys reload was logged */
#define KEYS_RELOAD_REPORT_INTERVAL 60
STATIC time_t keys_reload_last_report = 0;
#endif

/* Clear keys entries */
static void __memclear(char *id, char *name, char *ip, char *key, size_t size)
{
    memset(id, '\0', size);
    memset(name, '\0', size);
    memset(key, '\0', size);
    memset(ip, '\0', size);
}

/* Whether two entries hold the same key material (both NULL counts as equal) */
static bool same_key_material(const char *a, const char *b)
{
    return (a == NULL || b == NULL) ? (a == b) : !strcmp(a, b);
}

/* Carry the runtime state of every agent that survived a client.keys reload with the same address to
 * its reloaded entry. The message counters travel too, when the key is unchanged: the reload re-read
 * them from the rids files, which are only flushed every few messages, so they may lag behind the ones
 * in memory, and a frame captured before the reload would be ahead of them again. The higher of the two
 * pairs is kept. A replaced key starts from the file's counters, since its agent starts a new sequence. */
STATIC void move_netdata(keystore *keys, const keystore *old_keys)
{
    unsigned int i;
    int keyid;
    char strsock[16];

    for (i = 0; i < old_keys->keysize; i++) {
        keyid = OS_IsAllowedID(keys, old_keys->keyentries[i]->id);

        if (keyid >= 0 && !strcmp(keys->keyentries[keyid]->ip->ip, old_keys->keyentries[i]->ip->ip)) {
            keyentry *entry = keys->keyentries[keyid];
            const keyentry *old_entry = old_keys->keyentries[i];

            if (same_key_material(entry->encryption_key, old_entry->encryption_key) &&
                same_key_material(entry->raw_key, old_entry->raw_key) &&
                (old_entry->global > entry->global ||
                 (old_entry->global == entry->global && old_entry->local > entry->local))) {
                entry->global = old_entry->global;
                entry->local = old_entry->local;
            }

            keys->keyentries[keyid]->rcvd = old_keys->keyentries[i]->rcvd;
            keys->keyentries[keyid]->sock = old_keys->keyentries[i]->sock;
            keys->keyentries[keyid]->session_stale = old_keys->keyentries[i]->session_stale;
            keys->keyentries[keyid]->crypto_method = old_keys->keyentries[i]->crypto_method;
            memcpy(&keys->keyentries[keyid]->peer_info, &old_keys->keyentries[i]->peer_info, sizeof(struct sockaddr_storage));

            snprintf(strsock, sizeof(strsock), "%d", keys->keyentries[keyid]->sock);
            rbtree_insert(keys->keytree_sock, strsock, keys->keyentries[keyid]);
        }
    }
}

/* The key an agent is indexed by in keys->keytree_ip, its single-host address, in the registered form
 * authd looks an address up by. Returns false for a network: networks are not indexed, since the tree
 * answers "which agent holds this one address". Indexed by its bare base address (the "/" stripped), a
 * network made a host equal to that base address a duplicate of it, while a host elsewhere in its range
 * was not, and two agents registered with the same network shared, and overwrote, one key. */
static bool keytree_ip_key(const os_ip *ip, char *out, size_t size) {
    bool parsed = (strchr(ip->ip, ':') != NULL) ? (ip->ipv6 != NULL) : (ip->ipv4 != NULL);

    if (!parsed || OS_CIDRtoStr(ip, out, size) != 0) {
        strncpy(out, ip->ip, size - 1);
        out[size - 1] = '\0';
        return true;
    }

    return strchr(out, '/') == NULL;
}

static void save_removed_key(keystore *keys, const char *key) {
    os_realloc(keys->removed_keys, (keys->removed_keys_size + 1) * sizeof(char*), keys->removed_keys);
    keys->removed_keys[keys->removed_keys_size++] = strdup(key);
}

/* Create the final key */
int OS_AddKey(keystore *keys, const char *id, const char *name, const char *ip, const char *key, time_t time_added)
{
    os_md5 filesum1;
    os_md5 filesum2;

    char *tmp_str;
    char _finalstr[KEYSIZE];
    char ip_key[IPSIZE + 1];
    os_ip *agent_ip;

    /* Agent IP: checked before the key store is touched, so that an invalid one leaves it as it was */
    os_calloc(1, sizeof(os_ip), agent_ip);
    if (OS_IsValidIP(ip, agent_ip) == 0) {
        w_free_os_ip(agent_ip);
        return OS_INVALID;
    }

    /* Allocate for the whole structure */
    keys->keyentries = (keyentry **)realloc(keys->keyentries,
                                            (keys->keysize + 2) * sizeof(keyentry *));
    if (!keys->keyentries) {
        merror_exit(MEM_ERROR, errno, strerror(errno));
    }

    keys->keyentries[keys->keysize + 1] = keys->keyentries[keys->keysize];
    os_calloc(1, sizeof(keyentry), keys->keyentries[keys->keysize]);

    /* Set configured values for id */
    os_strdup(id, keys->keyentries[keys->keysize]->id);
    rbtree_insert(keys->keytree_id,
               keys->keyentries[keys->keysize]->id,
               keys->keyentries[keys->keysize]);

    /* Agent IP */
    keys->keyentries[keys->keysize]->ip = agent_ip;

    /* We need to remove the "/" from the CIDR */
    if ((tmp_str = strchr(keys->keyentries[keys->keysize]->ip->ip, '/')) != NULL) {
        *tmp_str = '\0';
    }

    if (keytree_ip_key(keys->keyentries[keys->keysize]->ip, ip_key, sizeof(ip_key))) {
        rbtree_insert(keys->keytree_ip, ip_key, keys->keyentries[keys->keysize]);
    }

    /* Agent name */
    os_strdup(name, keys->keyentries[keys->keysize]->name);

    /* Initialize the variables */
    keys->keyentries[keys->keysize]->post_startup = false;
    keys->keyentries[keys->keysize]->rcvd = 0;
    keys->keyentries[keys->keysize]->local = 0;
    keys->keyentries[keys->keysize]->keyid = keys->keysize;
    keys->keyentries[keys->keysize]->global = 0;
    keys->keyentries[keys->keysize]->fp = NULL;
    keys->keyentries[keys->keysize]->inode = 0;
    keys->keyentries[keys->keysize]->sock = -1;
    keys->keyentries[keys->keysize]->session_stale = false;
    keys->keyentries[keys->keysize]->time_added = time_added;
    keys->keyentries[keys->keysize]->updating_time = 0;
    keys->keyentries[keys->keysize]->rids_node = NULL;
    w_mutex_init(&keys->keyentries[keys->keysize]->mutex, NULL);

    if (keys->flags.key_mode == W_RAW_KEY || keys->flags.key_mode == W_DUAL_KEY) {
        os_strdup(key, keys->keyentries[keys->keysize]->raw_key);
    }

    if (keys->flags.key_mode == W_ENCRYPTION_KEY || keys->flags.key_mode == W_DUAL_KEY) {
        /** Generate final symmetric key **/

        /* MD5 from name, id and key */
        OS_MD5_Str(name, -1, filesum1);
        OS_MD5_Str(id, -1, filesum2);

        /* Generate new filesum1 */
        snprintf(_finalstr, sizeof(_finalstr), "%s%s", filesum1, filesum2);

        /* Use just half of the first MD5 (name/id) */
        OS_MD5_Str(_finalstr, -1, filesum1);
        filesum1[15] = '\0';
        filesum1[16] = '\0';

        /* Second md is just the key */
        OS_MD5_Str(key, -1, filesum2);

        /* Generate final key */
        snprintf(_finalstr, sizeof(_finalstr), "%s%s", filesum2, filesum1);

        /* Final key is 48 * 4 = 192bits */
        os_strdup(_finalstr, keys->keyentries[keys->keysize]->encryption_key);

        /* Clean final string from memory */
        memset_secure(_finalstr, '\0', sizeof(_finalstr));
    }

    /* Ready for next */
    return keys->keysize++;
}

/* Check if the authentication key file is present */
int OS_CheckKeys()
{
    FILE *fp;

    if (File_DateofChange(KEYS_FILE) < 0) {
        merror(NO_AUTHFILE, KEYS_FILE);
        merror(NO_CLIENT_KEYS);
        return (0);
    }

    fp = wfopen(KEYS_FILE, "r");
    if (!fp) {
        /* We can leave from here */
        merror(FOPEN_ERROR, KEYS_FILE, errno, strerror(errno));
        merror(NO_AUTHFILE, KEYS_FILE);
        merror(NO_CLIENT_KEYS);
        return (0);
    }

    fclose(fp);

    /* Authentication keys are present */
    return (1);
}

/* Read the authentication keys */
void OS_ReadKeys(keystore *keys, key_mode_t key_mode, int save_removed)
{
    FILE *fp;

    const char *keys_file = KEYS_FILE;

    /* Check if the keys file is present and we can read it */
    if ((keys->file_change = File_DateofChange(keys_file)) < 0) {
        if (pass_empty_keyfile) {
            mdebug1(NO_AUTHFILE, keys_file);
        } else {
            merror(NO_AUTHFILE, keys_file);
            merror_exit(NO_CLIENT_KEYS);
        }
    }

    keys->inode = File_Inode(keys_file);
    fp = wfopen(keys_file, "r");
    if (!fp) {
        if (!pass_empty_keyfile) {
            /* We can leave from here */
            merror(FOPEN_ERROR, keys_file, errno, strerror(errno));
            merror_exit(NO_CLIENT_KEYS);
        }
    }

    read_keys_from(keys, fp, key_mode, save_removed);
}

/* Build the keystore from an open keys file, which is closed here. A NULL fp leaves it empty. */
static void read_keys_from(keystore *keys, FILE *fp, key_mode_t key_mode, int save_removed)
{
    char buffer[OS_BUFFER_SIZE + 1];
    char name[KEYSIZE + 1];
    char ip[KEYSIZE + 1];
    char id[KEYSIZE + 1];
    char key[KEYSIZE + 1];
    char *end;
    int id_number;
    unsigned int line_number = 0;

    /* Initialize hashes */
    keys->keytree_id = rbtree_init();
    keys->keytree_ip = rbtree_init();
    keys->keytree_sock = rbtree_init();

    if (!(keys->keytree_id && keys->keytree_ip && keys->keytree_sock)) {
        merror_exit(MEM_ERROR, errno, strerror(errno));
    }

    /* Initialize structure */
    os_calloc(1, sizeof(keyentry*), keys->keyentries);
    keys->keysize = 0;
    keys->id_counter = 0;
    keys->flags.key_mode = key_mode;
    keys->flags.save_removed = save_removed;
    w_mutex_init(&keys->keytree_sock_mutex, NULL);

    /* Zero the buffers */
    __memclear(id, name, ip, key, KEYSIZE + 1);
    memset(buffer, '\0', OS_BUFFER_SIZE + 1);

    /* Add additional entry for sender == keysize */
    os_calloc(1, sizeof(keyentry), keys->keyentries[keys->keysize]);
    w_mutex_init(&keys->keyentries[keys->keysize]->mutex, NULL);

    if(fp) {
        /* Read each line. Lines are divided as "id name ip key" */
        while (fgets(buffer, OS_BUFFER_SIZE, fp) != NULL) {
            char *tmp_str;
            char *valid_str;
            char *name_start;
            char *ip_start;
            char *key_start;

            line_number++;

            if ((buffer[0] == '#') || (buffer[0] == ' ')) {
                continue;
            }

            /* Get ID */
            valid_str = buffer;
            tmp_str = strchr(buffer, ' ');
            if (!tmp_str) {
                merror(INVALID_KEY, buffer);
                continue;
            }

            *tmp_str = '\0';
            tmp_str++;
            const int bytes_written = snprintf(id, sizeof(id), "%s", valid_str);

            if (bytes_written < 0) {
                merror(INVALID_KEY " Error %d (%s).", id, errno, strerror(errno));
            }
            else if ((size_t)bytes_written >= sizeof(id)) {
                /* An ID that does not fit is not the ID of the line: the entry is not loaded */
                merror(INVALID_KEY, id);
                continue;
            }

            /* Update counter */

            id_number = strtol(id, &end, 10);

            if (!*end && id_number > keys->id_counter)
                keys->id_counter = id_number;

            /* Removed entry */
            if (*tmp_str == '#' || *tmp_str == '!') {
                if (save_removed) {
                    tmp_str[-1] = ' ';
                    tmp_str = strchr(tmp_str, '\n');

                    if (tmp_str) {
                        *tmp_str = '\0';
                    }

                    save_removed_key(keys, buffer);
                }

                continue;
            }

            /* Get name */
            valid_str = tmp_str;
            tmp_str = strchr(tmp_str, ' ');
            if (!tmp_str) {
                merror(INVALID_KEY, buffer);
                continue;
            }

            *tmp_str = '\0';
            tmp_str++;

            /* A name may be KEYSIZE bytes long, which is what the buffer holds. A longer one is
             * not loaded cut: it would be the name of another agent. */
            if (strlen(valid_str) > KEYSIZE) {
                merror(INVALID_KEY, id);
                continue;
            }
            name_start = valid_str;
            strncpy(name, valid_str, KEYSIZE);

            /* Get IP address */
            valid_str = tmp_str;
            tmp_str = strchr(tmp_str, ' ');
            if (!tmp_str) {
                merror(INVALID_KEY, buffer);
                continue;
            }

            *tmp_str = '\0';
            tmp_str++;
            ip_start = valid_str;
            key_start = tmp_str;
            strncpy(ip, valid_str, KEYSIZE - 1);

            /* Get key */
            valid_str = tmp_str;
            tmp_str = strchr(tmp_str, '\n');
            if (tmp_str) {
                *tmp_str = '\0';
            }

            strncpy(key, valid_str, KEYSIZE - 1);

            /* Generate the key hash. An address that does not parse leaves the entry out instead of
             * stopping the daemon: the agent is not known until the line is fixed, and every other
             * agent keeps working. The line itself is kept as it is, whatever save_removed says: a
             * later rewrite of the file must not lose it, and it is what tells a skipped agent from
             * one that is not registered. */
            if (OS_AddKey(keys, id, name, ip, key, 0) < 0) {
                mwarn("%s line %u: the address '%s' registered for agent '%s' is not a valid address or range; "
                      "the agent is ignored until it is fixed.", KEYS_FILE, line_number, ip, id);

                name_start[-1] = ' ';
                ip_start[-1] = ' ';
                key_start[-1] = ' ';
                save_removed_key(keys, buffer);
            }

            /* Clear the memory */
            __memclear(id, name, ip, key, KEYSIZE + 1);

            continue;
        }

        fclose(fp);
        fp = NULL;

        /* Clear one last time before leaving */
        __memclear(id, name, ip, key, KEYSIZE + 1);
    }

    /* Check if there are any agents available */
    if (keys->keysize == 0) {
        if (pass_empty_keyfile) {
            mdebug1(NO_CLIENT_KEYS);
        } else {
            merror_exit(NO_CLIENT_KEYS);
        }
    }

    return;
}

void OS_FreeKey(keyentry *key) {
    if (key->ip) {
        w_free_os_ip(key->ip);
    }

    if (key->id) {
        free(key->id);
    }

    if (key->raw_key) {
        free(key->raw_key);
    }

    if (key->encryption_key) {
        free(key->encryption_key);
    }

    if (key->name) {
        free(key->name);
    }

    /* Close counter */
    if (key->fp) {
        fclose(key->fp);
    }

    if (key->rids_node) {
        free(key->rids_node);
    }

    w_mutex_destroy(&key->mutex);
    free(key);
}

/* Free the auth keys */
void OS_FreeKeys(keystore *keys)
{
    unsigned int i;

    /* Free the hashes */

    rbtree_destroy(keys->keytree_id);
    rbtree_destroy(keys->keytree_ip);
    rbtree_destroy(keys->keytree_sock);

    for (i = 0; i <= keys->keysize; i++) {
        if (keys->keyentries[i]) {
            OS_FreeKey(keys->keyentries[i]);
            keys->keyentries[i] = NULL;
        }
    }

    /* Zero the entries */
    keys->keysize = 0;
    keys->keytree_id = NULL;
    keys->keytree_ip = NULL;
    keys->keytree_sock = NULL;

    if (keys->removed_keys) {
        for (i = 0; i < keys->removed_keys_size; i++)
            free(keys->removed_keys[i]);

        free(keys->removed_keys);
        keys->removed_keys = NULL;
        keys->removed_keys_size = 0;
    }

    linked_queue_free(keys->opened_fp_queue);

    /* Free structure */
    free(keys->keyentries);
    keys->keyentries = NULL;
    keys->keysize = 0;
    w_mutex_destroy(&keys->keytree_sock_mutex);
}

/* Check if key changed */
int OS_CheckUpdateKeys(const keystore *keys)
{
    return keys->file_change != File_DateofChange(KEYS_FILE) || keys->inode != File_Inode(KEYS_FILE);
}

/* Update the keys if changed */
int OS_UpdateKeys(keystore *keys)
{
    keystore *old_keys;
#ifndef CLIENT
    const char *keys_file = KEYS_FILE;
    time_t file_change;
    ino_t inode;
    FILE *fp;
    int open_error;

    /* The file state is taken before opening it: a change in between is reloaded on the next check */
    file_change = File_DateofChange(keys_file);
    inode = File_Inode(keys_file);
    fp = wfopen(keys_file, "r");
    open_error = errno;

    /* An existing file that cannot be opened: keep the current keys and retry on the next check */
    if (!fp && open_error != ENOENT) {
        time_t now = time(NULL);

        if (now < keys_reload_last_report || now - keys_reload_last_report >= KEYS_RELOAD_REPORT_INTERVAL) {
            merror("Could not open '%s' to reload the agent keys: %s (%d). Keeping the current keys; the reload will be retried.",
                   keys_file, strerror(open_error), open_error);
            keys_reload_last_report = now;
        }

        return -1;
    }
#endif

    mdebug1("Reloading keys");

    mdebug2("OS_DupKeys");
    old_keys = OS_DupKeys(keys);

    mdebug2("Freekeys");
    OS_FreeKeys(keys);

    /* Read keys */
    mdebug2("OS_ReadKeys");
    minfo(ENC_READ);
#ifdef CLIENT
    OS_ReadKeys(keys, keys->flags.key_mode, keys->flags.save_removed);
#else
    keys->file_change = file_change;
    keys->inode = inode;

    /* Missing keys file: same checks as OS_ReadKeys() */
    if (!fp) {
        if (file_change < 0) {
            if (pass_empty_keyfile) {
                mdebug1(NO_AUTHFILE, keys_file);
            } else {
                merror(NO_AUTHFILE, keys_file);
                merror_exit(NO_CLIENT_KEYS);
            }
        }

        if (!pass_empty_keyfile) {
            merror(FOPEN_ERROR, keys_file, open_error, strerror(open_error));
            merror_exit(NO_CLIENT_KEYS);
        }
    }

    read_keys_from(keys, fp, keys->flags.key_mode, keys->flags.save_removed);
#endif

    mdebug2("OS_StartCounter");
#ifdef CLIENT
    OS_StartCounter(keys);
#else
    OS_RestartCounter(keys);
#endif

    mdebug2("move_netdata");
    move_netdata(keys, old_keys);

    OS_FreeKeys(old_keys);
    free(old_keys);

    mdebug1("Key reloading completed");

    return 0;
}

/* Check if an IP address is allowed to connect */
int OS_IsAllowedIP(keystore *keys, const char *srcip)
{
    keyentry *entry;

    if (srcip == NULL) {
        return (-1);
    }

    entry = (keyentry *) rbtree_get(keys->keytree_ip, srcip);
    if (entry) {
        return ((int)entry->keyid);
    }

    return (-1);
}

/* Check if the agent name is valid */
int OS_IsAllowedName(const keystore *keys, const char *name)
{
    unsigned int i = 0;

    for (i = 0; i < keys->keysize; i++) {
        if (strcmp(keys->keyentries[i]->name, name) == 0) {
            return ((int)i);
        }
    }

    return (-1);
}

int OS_IsSkippedKey(const keystore *keys, const char *id, const char *name)
{
    size_t i;

    /* Left-out entries are kept, as written, with the removed ones: "id name ip key", where a removed
     * entry has a name starting with '#' or '!' */
    for (i = 0; i < keys->removed_keys_size; i++) {
        const char *line = keys->removed_keys[i];
        const char *line_name = strchr(line, ' ');
        const char *name_end;

        if (!line_name || *++line_name == '#' || *line_name == '!') {
            continue;
        }

        if (id && strlen(id) == (size_t)(line_name - 1 - line) && strncmp(line, id, strlen(id)) == 0) {
            return 1;
        }

        name_end = strchr(line_name, ' ');
        if (name && name_end && strlen(name) == (size_t)(name_end - line_name) &&
            strncmp(line_name, name, strlen(name)) == 0) {
            return 1;
        }
    }

    return 0;
}

int OS_DeleteSkippedKey(keystore *keys, const char *id, int purge, char *name, size_t name_size, char *ip, size_t ip_size)
{
    const size_t id_len = strlen(id);
    size_t i;

    for (i = 0; i < keys->removed_keys_size; i++) {
        char *line = keys->removed_keys[i];
        const char *line_name = line + id_len + 1;
        const char *line_ip;
        const char *line_key;

        if (strncmp(line, id, id_len) != 0 || line[id_len] != ' ' || *line_name == '#' || *line_name == '!') {
            continue;
        }

        line_ip = strchr(line_name, ' ');
        line_key = line_ip ? strchr(line_ip + 1, ' ') : NULL;
        if (!line_key) {
            continue;
        }

        snprintf(name, name_size, "%.*s", (int)(line_ip - line_name), line_name);
        snprintf(ip, ip_size, "%.*s", (int)(line_key - line_ip - 1), line_ip + 1);

        if (keys->flags.save_removed && !purge) {
            /* Kept as any other removed entry: "id !name ip key" */
            char *removed;

            os_calloc(strlen(line) + 2, sizeof(char), removed);
            snprintf(removed, strlen(line) + 2, "%s !%s", id, line_name);
            keys->removed_keys[i] = removed;
        } else {
            keys->removed_keys_size--;
            memmove(&keys->removed_keys[i], &keys->removed_keys[i + 1],
                    (keys->removed_keys_size - i) * sizeof(char *));
        }

        memset_secure(line, '\0', strlen(line));
        free(line);
        return 0;
    }

    return -1;
}

int OS_IsAllowedID(keystore *keys, const char *id)
{
    keyentry *entry;

    if (id == NULL) {
        return (-1);
    }

    entry = (keyentry *) rbtree_get(keys->keytree_id, id);
    if (entry) {
        return ((int)entry->keyid);
    }
    return (-1);
}


/* Used for dynamic IP addresses */
int OS_IsAllowedDynamicID(keystore *keys, const char *id, const char *srcip)
{
    keyentry *entry;

    if (id == NULL) {
        return (-1);
    }

    entry = (keyentry *) rbtree_get(keys->keytree_id, id);
    if (entry) {
        if (OS_IPFound(srcip, entry->ip)) {
            return ((int)entry->keyid);
        }
    }

    return (-1);
}

/* Configure to pass if keys file is empty */
void OS_PassEmptyKeyfile() {
    pass_empty_keyfile = 1;
}

/* Delete a key */
int OS_DeleteKey(keystore *keys, const char *id, int purge) {
    if (keys->flags.key_mode != W_RAW_KEY && keys->flags.key_mode != W_DUAL_KEY) {
        merror("Wrong key store usage, it should have been initialized in RAW or DUAL mode");
        return -1;
    }

    int i = OS_IsAllowedID(keys, id);

    if (i < 0)
        return -1;

    /* Save removed key */

    if (keys->flags.save_removed && !purge) {
        char buffer[OS_BUFFER_SIZE + 1];
        keyentry *entry = keys->keyentries[i];
        snprintf(buffer, OS_BUFFER_SIZE, "%s !%s %s %s", entry->id, entry->name, entry->ip->ip, entry->raw_key);
        save_removed_key(keys, buffer);
    }

    rbtree_delete(keys->keytree_id, id);

    /* Several agents may share an IP key ("any"): only the first is indexed, so remove the key only
     * when it is this agent's, never another agent's entry. */
    char ip_key[IPSIZE + 1];
    if (keytree_ip_key(keys->keyentries[i]->ip, ip_key, sizeof(ip_key)) &&
        rbtree_get(keys->keytree_ip, ip_key) == keys->keyentries[i]) {
        rbtree_delete(keys->keytree_ip, ip_key);
    }

    if (keys->keyentries[i]->sock >= 0) {
        char strsock[16] = "";
        snprintf(strsock, sizeof(strsock), "%d", keys->keyentries[i]->sock);
        w_mutex_lock(&keys->keytree_sock_mutex);
        rbtree_delete(keys->keytree_sock, strsock);
        w_mutex_unlock(&keys->keytree_sock_mutex);
    }

    OS_FreeKey(keys->keyentries[i]);
    keys->keysize--;

    if (i < (int)keys->keysize) {
        keys->keyentries[i] = keys->keyentries[keys->keysize];
        keys->keyentries[i]->keyid = i;
    }

    keys->keyentries[keys->keysize] = keys->keyentries[keys->keysize + 1];
    return i;
}

/* Write keystore on client keys file */
int OS_WriteKeys(const keystore *keys) {
    if (keys->flags.key_mode != W_RAW_KEY && keys->flags.key_mode != W_DUAL_KEY) {
        merror("Wrong key store usage, it should have been initialized in RAW or DUAL mode");
        return -1;
    }

    unsigned int i;
    File file;
    char cidr[IPSIZE + 1];

    if (TempFile(&file, KEYS_FILE, 0) < 0)
        return -1;

   for (i = 0; i < keys->keysize; i++) {
        keyentry *entry = keys->keyentries[i];

        if (fprintf(file.fp, "%s %s %s %s\n", entry->id, entry->name, OS_CIDRtoStr(entry->ip, cidr, IPSIZE) ? entry->ip->ip : cidr, entry->raw_key) < 0) {
            merror(FWRITE_ERROR, file.name, errno, strerror(errno));
            fclose(file.fp);
            goto error;
        }
    }

    /* Write saved removed keys */

    for (i = 0; i < keys->removed_keys_size; i++) {
        if (fprintf(file.fp, "%s\n", keys->removed_keys[i]) < 0) {
            merror(FWRITE_ERROR, file.name, errno, strerror(errno));
            fclose(file.fp);
            goto error;
        }
    }

    if (fclose(file.fp) != 0) {
        merror(FCLOSE_ERROR, file.name, errno, strerror(errno));
        goto error;
    }

    if (OS_MoveFile(file.name, KEYS_FILE) < 0) {
        goto error;
    }

    free(file.name);
    return 0;

error:
    unlink(file.name);
    free(file.name);
    return -1;
}

/* Duplicate keystore except key hashes and file pointer */
keystore* OS_DupKeys(const keystore *keys) {
    keystore *copy;
    unsigned int i;

    os_calloc(1, sizeof(keystore), copy);
    os_calloc(keys->keysize + 1, sizeof(keyentry *), copy->keyentries);

    copy->keysize = keys->keysize;
    copy->file_change = keys->file_change;
    copy->inode = keys->inode;
    copy->id_counter = keys->id_counter;
    w_mutex_init(&copy->keytree_sock_mutex, NULL);

    for (i = 0; i <= keys->keysize; i++) {
        copy->keyentries[i] = OS_DupKeyEntry(keys->keyentries[i]);
    }

    if (keys->removed_keys) {
        copy->removed_keys_size = keys->removed_keys_size;
        os_calloc(keys->removed_keys_size, sizeof(char*), copy->removed_keys);

        for (i = 0; i < keys->removed_keys_size; i++)
            copy->removed_keys[i] = strdup(keys->removed_keys[i]);
    }

    return copy;
}

/* Duplicate key entry except key hashes and file pointer */
keyentry * OS_DupKeyEntry(const keyentry * key) {
    keyentry * copy;

    os_calloc(1, sizeof(keyentry), copy);

    copy->post_startup = key->post_startup;
    copy->rcvd = key->rcvd;
    copy->local = key->local;
    copy->keyid = key->keyid;
    copy->global = key->global;

    if (key->id)
        copy->id = strdup(key->id);

    if (key->raw_key)
        copy->raw_key = strdup(key->raw_key);

    if (key->encryption_key)
        copy->encryption_key = strdup(key->encryption_key);

    if (key->name)
        copy->name = strdup(key->name);

    if (key->ip) {
        os_calloc(1, sizeof(os_ip), copy->ip);
        copy->ip->ip = strdup(key->ip->ip);
        copy->ip->is_ipv6 = key->ip->is_ipv6;
        if (key->ip->is_ipv6) {
            os_calloc(1, sizeof(os_ipv6), copy->ip->ipv6);
            memcpy(copy->ip->ipv6->ip_address, key->ip->ipv6->ip_address, sizeof(copy->ip->ipv6->ip_address));
            memcpy(copy->ip->ipv6->netmask, key->ip->ipv6->netmask, sizeof(copy->ip->ipv6->netmask));

        } else {
            os_calloc(1, sizeof(os_ipv4), copy->ip->ipv4);
            copy->ip->ipv4->ip_address = key->ip->ipv4->ip_address;
            copy->ip->ipv4->netmask = key->ip->ipv4->netmask;
        }
    }

    copy->sock = key->sock;
    copy->time_added = key->time_added;
    w_mutex_init(&copy->mutex, NULL);
    copy->peer_info = key->peer_info;
    copy->crypto_method = key->crypto_method;

    return copy;
}

// Add socket number into keystore
int OS_AddSocket(keystore * keys, unsigned int i, int sock) {
    char strsock[16] = "";

    snprintf(strsock, sizeof(strsock), "%d", sock);

    w_mutex_lock(&keys->keytree_sock_mutex);
    int r = rbtree_insert(keys->keytree_sock, strsock, keys->keyentries[i]) ? OS_ADDSOCKET_KEY_ADDED :
            rbtree_replace(keys->keytree_sock, strsock, keys->keyentries[i]) ? OS_ADDSOCKET_KEY_UPDATED :
            OS_ADDSOCKET_ERROR;
    w_mutex_unlock(&keys->keytree_sock_mutex);

    return r;
}

// Delete socket number from keystore
int OS_DeleteSocket(keystore * keys, int sock) {
    char strsock[16] = "";
    keyentry * entry;
    int retval = 0;

    snprintf(strsock, sizeof(strsock), "%d", sock);
    w_mutex_lock(&keys->keytree_sock_mutex);

    if (entry = rbtree_get(keys->keytree_sock, strsock), entry) {
        w_mutex_lock(&entry->mutex);

        if (sock == entry->sock) {
            entry->sock = -1;
            entry->conflict_ts = 0; // Connection closed: clear conflict
        }

        w_mutex_unlock(&entry->mutex);
        rbtree_delete(keys->keytree_sock, strsock);
    } else {
        retval = -1;
    }

    w_mutex_unlock(&keys->keytree_sock_mutex);
    return retval;
}

// Delete socket number from keystore, only while it is bound to the given agent
int OS_DeleteSocketOwnedBy(keystore * keys, int sock, const char * id, void (*owned)(int sock)) {
    char strsock[16] = "";
    keyentry * entry;
    int retval = -1;

    snprintf(strsock, sizeof(strsock), "%d", sock);
    w_mutex_lock(&keys->keytree_sock_mutex);

    if (entry = rbtree_get(keys->keytree_sock, strsock), entry && entry->id && id && strcmp(entry->id, id) == 0) {
        // The binding is removed before its descriptor is closed, so while it is seen under this
        // mutex the number still names the agent's connection.
        if (owned) {
            owned(sock);
        }

        w_mutex_lock(&entry->mutex);

        if (sock == entry->sock) {
            entry->sock = -1;
            entry->conflict_ts = 0;
        }

        w_mutex_unlock(&entry->mutex);
        rbtree_delete(keys->keytree_sock, strsock);
        retval = 0;
    }

    w_mutex_unlock(&keys->keytree_sock_mutex);
    return retval;
}

int w_get_agent_net_protocol_from_keystore(keystore * keys, const char * agent_id) {

    if (!keys->keytree_id) {
        return -1;
    }

    const int key_id = OS_IsAllowedID(keys, agent_id);

    return (key_id >= 0 ? keys->keyentries[key_id]->net_protocol : key_id);
}

// Parse the agent timestamps file into the keystore structure

int OS_ReadTimestamps(keystore * keys) {
    char line[OS_BUFFER_SIZE];

    FILE * fp = wfopen(TIMESTAMP_FILE, "r");

    if (fp == NULL) {
        return errno == ENOENT ? 0 : -1;
    }

    while (fgets(line, OS_BUFFER_SIZE, fp) != NULL) {
        char * sep;
        char * date = line;

        /*
         * Forward to the next character after the third whitespace
         * Example:
         * 001 my-agent any 2021-08-03 10:32:34
         */

        for (int i = 0; i < 3; i++) {
            sep = strchr(date, ' ');

            if (sep != NULL) {
                *sep = '\0';
                date = sep + 1;
            } else {
                break;
            }
        }

        if (sep == NULL) {
            continue;
        }

        int keyid = OS_IsAllowedID(keys, line);

        if (keyid != -1) {
            struct tm tm = { .tm_isdst = -1 };

            if (sscanf(date, "%d-%d-%d %d:%d:%d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min, &tm.tm_sec) == 6) {
                tm.tm_year -= 1900;
                tm.tm_mon -= 1;
                keys->keyentries[keyid]->time_added = mktime(&tm);
            }
        }
    }

    fclose(fp);
    return 0;
}

// Write the agent timestamp data into the timestamps file

int OS_WriteTimestamps(keystore * keys) {
    File file;
    int r = 0;

    if (TempFile(&file, TIMESTAMP_FILE, 0) < 0) {
        merror("Couldn't open timestamp file for writing.");
        return -1;
    }

    for (unsigned i = 0; i < keys->keysize; i++) {
        keyentry *entry = keys->keyentries[i];

        if (entry->time_added == 0) {
            continue;
        }

        char timestamp[40];
        char cidr[IPSIZE + 1];
        struct tm tm_result = { .tm_sec = 0 };

        strftime(timestamp, 40, "%Y-%m-%d %H:%M:%S", localtime_r(&entry->time_added, &tm_result));

        if (fprintf(file.fp, "%s %s %s %s\n", entry->id, entry->name, OS_CIDRtoStr(entry->ip, cidr, IPSIZE) ? entry->ip->ip : cidr, timestamp) < 0) {
            merror(FWRITE_ERROR, file.name, errno, strerror(errno));
            r = -1;
            break;
        }
    }

    if (fclose(file.fp) != 0) {
        merror(FCLOSE_ERROR, file.name, errno, strerror(errno));
        r = -1;
    }

    if (r == 0) {
        r = OS_MoveFile(file.name, TIMESTAMP_FILE);
    }

    if (r != 0) {
        unlink(file.name);
    }

    free(file.name);

    return r;
}

int w_get_key_hash(keyentry *key_entry, os_sha1 output) {
    if (!key_entry || !output) {
        mdebug2("Unable to hash agent's key due to empty parameters.");
        return OS_INVALID;
    }

    if (!key_entry->id || !key_entry->name || !key_entry->raw_key) {
        mdebug2("Unable to hash agent's key due to empty value.");
        return OS_INVALID;
    }

    OS_SHA1_strings(output, key_entry->id, key_entry->name, key_entry->raw_key, NULL);
    return OS_SUCCESS;
}
