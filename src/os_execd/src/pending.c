/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* Pending stateful active responses: the timeout list kept on disk, so that a
 * reversal outlives the execd that scheduled it (restart, crash, host reboot).
 *
 * The file is a journal of JSON lines. The first one is {"version":1}; each of
 * the others adds an entry ("op":"add", which also replaces an entry with the
 * same key) or deletes one ("op":"del"). Every change appends one line, so its
 * cost does not depend on how many responses are pending; once the journal
 * holds many more lines than live entries it is rewritten with the live ones.
 *
 * Each entry carries the boot it was applied in: a reboot may have undone it
 * (a firewall rule), so an entry from another boot is applied again by the
 * next matching event instead of being taken as still in place. */

#include "shared.h"
#include "list_op.h"
#include "cJSON.h"
#include "execd.h"

#ifdef WIN32
#include <io.h>
#elif defined(__MACH__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <sys/sysctl.h>
#endif

#ifdef WAZUH_UNIT_TESTING
// Remove static qualifier when unit testing
#define STATIC
#else
#define STATIC static
#endif

STATIC const char *pending_path = EXECD_PENDING_FILE;

/* Lines in the journal, header excluded; known once the file was rewritten or removed by this process */
STATIC int pending_records = 0;

/* Identifier of the current boot, "" if the system gives none */
STATIC char pending_boot[128];
STATIC bool pending_boot_read = false;

/* Rewrite the journal once it holds more lines than this for the given live entries */
#define PENDING_COMPACT_THRESHOLD(live) (2 * (live) + 64)

#ifndef WIN32
typedef int pending_file_t;
#define PENDING_FILE_INVALID (-1)
#else
typedef FILE *pending_file_t;
#define PENDING_FILE_INVALID NULL
#endif

static const char *pending_boot_id(void)
{
    if (pending_boot_read) {
        return pending_boot;
    }

    pending_boot_read = true;
    pending_boot[0] = '\0';

#if defined(__linux__)
    FILE *fp = wfopen("/proc/sys/kernel/random/boot_id", "r");
    if (fp) {
        if (fgets(pending_boot, sizeof(pending_boot), fp)) {
            pending_boot[strcspn(pending_boot, "\r\n")] = '\0';
        } else {
            pending_boot[0] = '\0';
        }
        fclose(fp);
    }

    /* A container restarted on the same host gets a new network namespace, without the firewall rules
     * applied in the previous one. Its number can be handed out again, so the start time of the
     * namespace's first process (the container's init) is added too. */
    char ns[64];
    ssize_t ns_length = readlink("/proc/self/ns/net", ns, sizeof(ns) - 1);
    if (ns_length > 0) {
        ns[ns_length] = '\0';
        size_t used = strlen(pending_boot);
        snprintf(pending_boot + used, sizeof(pending_boot) - used, "/%s", ns);
    }

    char stat_line[OS_SIZE_1024];
    FILE *init_fp = wfopen("/proc/1/stat", "r");
    if (init_fp) {
        if (fgets(stat_line, sizeof(stat_line), init_fp)) {
            // Field 22, counted after the command name, which may hold spaces and parentheses
            char *field = strrchr(stat_line, ')');
            for (int i = 0; field && i < 20; i++) {
                field = strchr(field + 1, ' ');
            }
            if (field) {
                size_t used = strlen(pending_boot);
                snprintf(pending_boot + used, sizeof(pending_boot) - used, "/%llu", strtoull(field + 1, NULL, 10));
            }
        }
        fclose(init_fp);
    }
#elif defined(__MACH__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    int mib[2] = {CTL_KERN, KERN_BOOTTIME};
    struct timeval boottime;
    size_t size = sizeof(boottime);

    if (sysctl(mib, 2, &boottime, &size, NULL, 0) == 0) {
        snprintf(pending_boot, sizeof(pending_boot), "%lld.%06ld", (long long)boottime.tv_sec, (long)boottime.tv_usec);
    }
#endif
    // Elsewhere (Windows, whose firewall rules outlive a reboot) every entry counts as from this boot

    return pending_boot;
}

/* Make a file created or renamed in the journal's folder survive a power loss */
static void pending_sync_dir(void)
{
#ifndef WIN32
    char dir[PATH_MAX];
    char *slash;
    int fd;

    snprintf(dir, sizeof(dir), "%s", pending_path);
    if (slash = strrchr(dir, '/'), !slash) {
        snprintf(dir, sizeof(dir), ".");
    } else {
        *slash = '\0';
    }

    if (fd = open(dir, O_RDONLY), fd >= 0) {
        fsync(fd);
        close(fd);
    }
#endif
}

/* Open the journal (append) or a new temporary file (truncate). Never follows a symbolic link. For the
 * journal, *size is its size, and *newline whether a line must be ended before appending: the last one
 * was cut short by an unclean stop or a failed write. */
static pending_file_t pending_open(const char *path, bool append, off_t *size, bool *newline)
{
#ifndef WIN32
    int flags = O_CREAT | O_NOFOLLOW | (append ? O_RDWR | O_APPEND : O_WRONLY | O_TRUNC);
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(path, flags, 0640);
    struct stat st;
    char last;

    if (fd >= 0 && append) {
        *size = fstat(fd, &st) == 0 ? st.st_size : 0;
        *newline = *size > 0 && pread(fd, &last, 1, *size - 1) == 1 && last != '\n';
    }
    return fd;
#else
    FILE *fp = wfopen(path, append ? "ab+" : "wb");

    if (fp && append) {
        *size = fseek(fp, 0, SEEK_END) == 0 ? ftell(fp) : 0;
        *newline = *size > 0 && fseek(fp, -1, SEEK_END) == 0 && fgetc(fp) != '\n';
        fseek(fp, 0, SEEK_END);
    }
    return fp;
#endif
}

/* Write a whole line */
static bool pending_write(pending_file_t file, const char *line)
{
    size_t length = strlen(line);
#ifndef WIN32
    // Plain write(2): nothing is left in a stdio buffer for exit() to flush later
    while (length > 0) {
        ssize_t written = write(file, line, length);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        line += written;
        length -= (size_t)written;
    }
    return true;
#else
    return fwrite(line, 1, length, file) == length;
#endif
}

/* Flush to disk and close; false if either failed */
static bool pending_close(pending_file_t file, bool ok)
{
#ifndef WIN32
    ok = ok && fsync(file) == 0;
    return close(file) == 0 && ok;
#else
    ok = ok && fflush(file) == 0 && _commit(_fileno(file)) == 0;
    return fclose(file) == 0 && ok;
#endif
}

/* The journal line of an object, newline included */
static char *pending_line(cJSON *item)
{
    char *json = cJSON_PrintUnformatted(item);
    char *line = NULL;

    cJSON_Delete(item);

    if (json) {
        os_malloc(strlen(json) + 2, line);
        snprintf(line, strlen(json) + 2, "%s\n", json);
        os_free(json);
    }
    return line;
}

static char *pending_add_line(const timeout_data *entry)
{
    cJSON *item = cJSON_CreateObject();

    cJSON_AddStringToObject(item, "op", "add");
    cJSON_AddStringToObject(item, "command", entry->command[0]);
    cJSON_AddStringToObject(item, "parameters", entry->parameters);
    cJSON_AddStringToObject(item, "rkey", entry->rkey);
    cJSON_AddNumberToObject(item, "added", (double)entry->time_of_addition);
    cJSON_AddNumberToObject(item, "timeout", entry->time_to_block);
    // An entry still to be applied again in this boot keeps no boot of its own
    cJSON_AddStringToObject(item, "boot", entry->other_boot ? "" : pending_boot_id());

    return pending_line(item);
}

static bool pending_entry_storable(const timeout_data *entry)
{
    return entry && entry->command && entry->command[0] && entry->parameters && entry->rkey;
}

/* Remove a file; true if it is gone */
static bool pending_unlink(const char *path)
{
    if (unlink(path) < 0 && errno != ENOENT) {
        mwarn("Could not remove '%s': %s (%d).", path, strerror(errno), errno);
        return false;
    }
    return true;
}

static bool pending_remove_files(void)
{
    char tmp_path[PATH_MAX];

    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", pending_path);
    pending_unlink(tmp_path);

    if (!pending_unlink(pending_path)) {
        return false;
    }

    pending_records = 0;
    return true;
}

void ExecdPendingRemove(void)
{
    pending_remove_files();
}

int ExecdPendingSave(const OSList *list)
{
    char tmp_path[PATH_MAX];
    int records = 0;
    bool ok;

    if (!list || !list->first_node) {
        ExecdPendingRemove();
        return 0;
    }

    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", pending_path);

    pending_file_t file = pending_open(tmp_path, false, NULL, NULL);
    if (file == PENDING_FILE_INVALID) {
        mwarn(EXEC_PENDING_SAVE_ERROR, pending_path, strerror(errno));
        return -1;
    }

    ok = pending_write(file, EXECD_PENDING_HEADER "\n");

    // Walk the nodes directly: the list's own cursor may be in use by the caller.
    for (const OSListNode *node = list->first_node; node && ok; node = node->next) {
        const timeout_data *entry = (const timeout_data *)node->data;
        char *line;

        if (!pending_entry_storable(entry)) {
            continue;
        }
        if (line = pending_add_line(entry), !line) {
            ok = false;
            break;
        }
        ok = pending_write(file, line);
        os_free(line);
        records++;
    }

    if (!pending_close(file, ok)) {
        mwarn(EXEC_PENDING_SAVE_ERROR, pending_path, strerror(errno));
        pending_unlink(tmp_path);
        return -1;
    }

    if (rename_ex(tmp_path, pending_path) < 0) {
        mwarn(EXEC_PENDING_SAVE_ERROR, pending_path, "the new file could not replace it");
        pending_unlink(tmp_path);
        return -1;
    }

    pending_sync_dir();
    pending_records = records;
    return 0;
}

/* Append one line to the journal, writing the header first if the file is new */
static int pending_append(const char *line)
{
    off_t size = 0;
    bool newline = false;
    bool ok;

    pending_file_t file = pending_open(pending_path, true, &size, &newline);
    if (file == PENDING_FILE_INVALID) {
        mwarn(EXEC_PENDING_SAVE_ERROR, pending_path, strerror(errno));
        return -1;
    }

    ok = (size > 0 || pending_write(file, EXECD_PENDING_HEADER "\n")) && (!newline || pending_write(file, "\n")) &&
         pending_write(file, line);

    if (!pending_close(file, ok)) {
        mwarn(EXEC_PENDING_SAVE_ERROR, pending_path, strerror(errno));
        return -1;
    }

    if (size == 0) {
        pending_sync_dir();
    }

    pending_records++;
    return 0;
}

/* Rewrite the journal with the live entries once it has grown well past them */
static void pending_compact_if_needed(const OSList *list)
{
    if (pending_records > PENDING_COMPACT_THRESHOLD(list->currently_size)) {
        ExecdPendingSave(list);
    }
}

int ExecdPendingAdd(const OSList *list, const timeout_data *entry)
{
    char *line;
    int retval;

    if (!list || !pending_entry_storable(entry)) {
        return -1;
    }

    if (line = pending_add_line(entry), !line) {
        mwarn(EXEC_PENDING_SAVE_ERROR, pending_path, "could not serialize the entry");
        return -1;
    }

    retval = pending_append(line);
    os_free(line);

    if (retval == 0) {
        pending_compact_if_needed(list);
    }
    return retval;
}

int ExecdPendingDelete(const OSList *list, const char *rkey)
{
    int retval;

    if (!list || !rkey) {
        return -1;
    }

    // Nothing left pending: no file at all, or, if it cannot be removed, the deletion recorded in it
    if (!list->first_node && pending_remove_files()) {
        return 0;
    }

    cJSON *item = cJSON_CreateObject();
    cJSON_AddStringToObject(item, "op", "del");
    cJSON_AddStringToObject(item, "rkey", rkey);

    char *line = pending_line(item);
    if (!line) {
        mwarn(EXEC_PENDING_SAVE_ERROR, pending_path, "could not serialize the entry");
        return -1;
    }

    retval = pending_append(line);
    os_free(line);

    if (retval == 0) {
        pending_compact_if_needed(list);
    }
    return retval;
}

/* Whether the command of a stored entry is an executable execd may run */
static bool pending_command_valid(const char *command)
{
    static const char prefix[] = AR_BINDIR "/";

    if (strncmp(command, prefix, sizeof(prefix) - 1) != 0 || command[sizeof(prefix) - 1] == '\0') {
        return false;
    }

    return !w_ref_parent_folder(command + sizeof(prefix) - 1);
}

static timeout_data *pending_find(const OSList *list, const char *rkey, OSListNode **found)
{
    for (OSListNode *node = list->first_node; node; node = node->next) {
        timeout_data *entry = (timeout_data *)node->data;
        if (entry && strcmp(entry->rkey, rkey) == 0) {
            if (found) {
                *found = node;
            }
            return entry;
        }
    }
    return NULL;
}

/* Apply one journal line to the replayed entries. Returns 1, 0 if the line is not valid, or -1 if it could
 * not be stored. */
static int pending_replay(OSList *replayed, const char *line, time_t now)
{
    cJSON *item = cJSON_Parse(line);
    cJSON *op = cJSON_GetObjectItem(item, "op");
    cJSON *rkey = cJSON_GetObjectItem(item, "rkey");
    cJSON *command = cJSON_GetObjectItem(item, "command");
    cJSON *parameters = cJSON_GetObjectItem(item, "parameters");
    cJSON *added = cJSON_GetObjectItem(item, "added");
    cJSON *timeout = cJSON_GetObjectItem(item, "timeout");
    cJSON *boot = cJSON_GetObjectItem(item, "boot");
    OSListNode *node = NULL;
    timeout_data *previous = NULL;
    timeout_data *entry = NULL;
    int valid = 0;

    if (!cJSON_IsString(op) || !cJSON_IsString(rkey)) {
        goto end;
    }

    previous = pending_find(replayed, rkey->valuestring, &node);

    if (strcmp(op->valuestring, "del") == 0) {
        if (previous) {
            FreeTimeoutEntry(previous);
            OSList_DeleteThisNode(replayed, node);
        }
        valid = 1;
        goto end;
    }

    // The comparisons are written so that NaN fails them
    if (strcmp(op->valuestring, "add") != 0 || !cJSON_IsString(command) || !cJSON_IsString(parameters) ||
        !cJSON_IsNumber(added) || !(added->valuedouble >= 0) || !cJSON_IsNumber(timeout) ||
        !(timeout->valuedouble >= 1 && timeout->valuedouble <= INT_MAX) || (boot && !cJSON_IsString(boot)) ||
        !pending_command_valid(command->valuestring)) {
        goto end;
    }

    os_calloc(1, sizeof(timeout_data), entry);
    os_calloc(2, sizeof(char *), entry->command);
    os_strdup(command->valuestring, entry->command[0]);
    os_strdup(parameters->valuestring, entry->parameters);
    os_strdup(rkey->valuestring, entry->rkey);
    entry->time_to_block = (int)timeout->valuedouble;

    // An addition time later than now, after the clock was set back, is taken as now: the response then
    // stays applied for its whole timeout from now, never longer
    entry->time_of_addition = added->valuedouble > (double)now ? now : (time_t)added->valuedouble;

    entry->other_boot = strcmp(boot ? boot->valuestring : "", pending_boot_id()) != 0;

    // A later line for the same key replaces the earlier one
    if (previous) {
        FreeTimeoutEntry(previous);
        node->data = entry;
    } else if (!OSList_AddData(replayed, entry)) {
        merror(LIST_ADD_ERROR);
        FreeTimeoutEntry(entry);
        valid = -1;
        goto end;
    }
    valid = 1;

end:
    cJSON_Delete(item);
    return valid;
}

/* Read a line, without its newline. Returns its length, -1 at the end of the file, or -2 if it is longer
 * than EXECD_PENDING_MAX_LINE or holds a NUL byte (then skipped), or -3 on a read error. *complete says
 * whether it ended with a newline. */
static long pending_read_line(FILE *fp, char **buffer, size_t *size, bool *complete)
{
    size_t length = 0;
    bool read_any = false;
    bool unusable = false;
    int c;

    *complete = false;

    while ((c = fgetc(fp)) != EOF) {
        read_any = true;

        if (c == '\n') {
            *complete = true;
            break;
        }

        if (unusable) {
            // Skip the rest of the line
            continue;
        }

        if (c == '\0') {
            unusable = true;
            continue;
        }

        if (length + 1 >= *size) {
            if (*size >= EXECD_PENDING_MAX_LINE) {
                unusable = true;
                continue;
            }
            *size *= 2;
            os_realloc(*buffer, *size, *buffer);
        }

        (*buffer)[length++] = (char)c;
    }

    (*buffer)[length] = '\0';

    if (c == EOF && ferror(fp)) {
        return -3;
    }
    if (!read_any) {
        return -1;
    }
    return unusable ? -2 : (long)length;
}

/* Move an unusable file aside, for a person to look at, and log why */
static void pending_set_aside(const char *reason)
{
    char invalid_path[PATH_MAX];

    snprintf(invalid_path, sizeof(invalid_path), "%s.invalid", pending_path);

    if (rename_ex(pending_path, invalid_path) == 0) {
        mwarn(EXEC_PENDING_LOAD_ERROR, pending_path, reason, invalid_path);
    } else {
        // Left in place, the changes of this run would be appended to it and lost with it at the next start
        mwarn(EXEC_PENDING_LOAD_DROP, pending_path, reason);
        pending_unlink(pending_path);
    }
}

int ExecdPendingLoad(OSList *list, time_t now)
{
    size_t size = OS_MAXSTR;
    char *buffer;
    bool complete;
    long length;
    int loaded = 0;

    if (!list) {
        return 0;
    }

    FILE *fp = wfopen(pending_path, "r");
    if (!fp) {
        if (errno != ENOENT) {
            pending_set_aside(strerror(errno));
            return -1;
        }
        return 0;
    }

    os_malloc(size, buffer);

    // Header
    length = pending_read_line(fp, &buffer, &size, &complete);

    if (length == -3) {
        fclose(fp);
        os_free(buffer);
        pending_set_aside(strerror(errno));
        return -1;
    }

    if (length == -1 || (length >= 0 && !complete)) {
        /* Empty, or cut while being created: the header and the first entry are written before the
         * script is told to go on, so nothing was applied yet */
        fclose(fp);
        os_free(buffer);
        mdebug1("The pending active responses file '%s' was cut before its first entry.", pending_path);
        return 0;
    }

    cJSON *header = length >= 0 ? cJSON_Parse(buffer) : NULL;
    cJSON *version = cJSON_GetObjectItem(header, "version");
    bool header_ok = cJSON_IsNumber(version) && version->valuedouble == EXECD_PENDING_VERSION;
    cJSON_Delete(header);

    if (!header_ok) {
        fclose(fp);
        os_free(buffer);
        pending_set_aside("invalid format");
        return -1;
    }

    // From here on, a failure returns -1 without setting the file aside: it is still good for the next start
    OSList *replayed = OSList_Create();
    if (!replayed) {
        merror(LIST_ERROR);
        fclose(fp);
        os_free(buffer);
        return -1;
    }

    int replayed_ok = 1;

    while (length = pending_read_line(fp, &buffer, &size, &complete), length != -1) {
        if (length == 0 && complete) {
            continue;
        }

        if (length == -3) {
            // Kept as it is: the next start may read it
            merror("Could not read the pending active responses file '%s': %s.", pending_path, strerror(errno));
            replayed_ok = -1;
            break;
        }

        if (length != -2 && (replayed_ok = pending_replay(replayed, buffer, now)) < 0) {
            break;
        }

        if (length == -2 || !replayed_ok) {
            // Every line is written with its newline: one without it was cut by an unclean stop
            if (length >= 0 && !complete) {
                mdebug1("Ignoring an incomplete last line in the pending active responses file '%s'.", pending_path);
            } else {
                mwarn("Ignoring an invalid entry in the pending active responses file '%s'.", pending_path);
            }
        }
    }

    fclose(fp);
    os_free(buffer);

    bool failed = replayed_ok < 0;

    for (OSListNode *node = replayed->first_node; node; node = node->next) {
        timeout_data *entry = (timeout_data *)node->data;
        node->data = NULL;

        if (failed) {
            FreeTimeoutEntry(entry);
            continue;
        }

        struct stat exec_stat;
        if (stat(entry->command[0], &exec_stat) < 0 && (errno == ENOENT || errno == ENOTDIR)) {
            mwarn("Pending active response '%s' cannot be reverted: '%s' not found.", entry->rkey, entry->command[0]);
            FreeTimeoutEntry(entry);
            continue;
        }

        if (pending_find(list, entry->rkey, NULL)) {
            FreeTimeoutEntry(entry);
            continue;
        }

        if (!OSList_AddData(list, entry)) {
            merror(LIST_ADD_ERROR);
            FreeTimeoutEntry(entry);
            failed = true;
            continue;
        }

        time_t left = entry->time_to_block - (now - entry->time_of_addition);
        mdebug1("Loaded pending active response '%s' (%ds left%s).", entry->rkey, left > 0 ? (int)left : 0,
                entry->other_boot ? ", from before a reboot" : "");
        loaded++;
    }

    OSList_Destroy(replayed);
    return failed ? -1 : loaded;
}
