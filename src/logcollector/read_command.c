/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "logcollector.h"


/* Longest line sent in one message; longer lines are split */
#define CMD_LINE_MAX (OS_MAXSTR - OS_LOG_HEADER - 256 - 1)

/* Reads only what the command already wrote. Returns the bytes read, 0 at the end of the output, -1 if nothing is ready */
static ssize_t read_ready(FILE *output, char *buffer, size_t size) {
#ifdef WIN32
    HANDLE pipe = (HANDLE)_get_osfhandle(_fileno(output));
    DWORD avail = 0;
    DWORD nbytes = 0;

    if (!PeekNamedPipe(pipe, NULL, 0, NULL, &avail, NULL)) {
        return 0;
    }

    if (avail == 0) {
        return -1;
    }

    if (!ReadFile(pipe, buffer, avail < size ? avail : (DWORD)size, &nbytes, NULL)) {
        return 0;
    }

    return nbytes;
#else
    ssize_t nbytes = read(fileno(output), buffer, size);

    if (nbytes < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return -1;
    }

    return nbytes < 0 ? 0 : nbytes;
#endif
}

/* Read Output of commands */
void *read_command(logreader *lf, int *rc, int drop_it) {
    size_t cmd_size = 0;
    size_t start = 0;
    char str[OS_MAXSTR + 1];
    int lines = 0;

    str[OS_MAXSTR] = '\0';
    *rc = 0;

    if (!lf->cmd_output) {
        mdebug2("Running command '%s'", lf->command);

        lf->cmd_output = popen(lf->command, "r");
        if (!lf->cmd_output) {
            merror("Unable to execute command: '%s'.",
                   lf->command);

            lf->command = NULL;
            return (NULL);
        }

#ifndef WIN32
        int fd = fileno(lf->cmd_output);
        int flags = fcntl(fd, F_GETFL);

        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            mwarn("Cannot read the output of command '%s' without blocking: %s (%d).", lf->command, strerror(errno), errno);
        }
#endif
        os_malloc(CMD_LINE_MAX, lf->cmd_buffer);
        lf->cmd_length = 0;
    }

    snprintf(str, 256, "ossec: output: '%s': ",
             (NULL != lf->alias)
             ? lf->alias
             : lf->command);
    cmd_size = strlen(str);

    while (can_read() && (!maximum_lines || lines < maximum_lines)) {
        char *data = lf->cmd_buffer + start;
        size_t pending = lf->cmd_length - start;
        char *end = memchr(data, '\n', pending);
        size_t length;

        if (!end && pending < CMD_LINE_MAX) {
            ssize_t nbytes;

            memmove(lf->cmd_buffer, data, pending);
            lf->cmd_length = pending;
            start = 0;

            nbytes = read_ready(lf->cmd_output, lf->cmd_buffer + pending, CMD_LINE_MAX - pending);

            if (nbytes < 0) {
                break;
            }

            if (nbytes > 0) {
                lf->cmd_length += nbytes;
                continue;
            }

            if (pending == 0) {
                pclose(lf->cmd_output);
                lf->cmd_output = NULL;
                os_free(lf->cmd_buffer);
                lf->cmd_length = 0;
                break;
            }

            /* End of output: send the last line, which has no newline */
            data = lf->cmd_buffer;
        }

        length = end ? (size_t)(end - data) : pending;
        memcpy(str + cmd_size, data, length);
        str[cmd_size + length] = '\0';
        start += end ? length + 1 : length;

        lines++;

#ifdef WIN32
        /* The pipe is read in binary mode */
        if (end && length > 0 && str[cmd_size + length - 1] == '\r') {
            str[cmd_size + length - 1] = '\0';
        }
#endif

        /* Remove empty lines */
#ifdef WIN32
        if (str[cmd_size] == '\r' && str[cmd_size + 1] == '\0') {
            continue;
        }
#endif
        if (str[cmd_size] == '\0') {
            continue;
        }

        /* Check ignore and restrict log regex, if configured. */
        if (check_ignore_and_restrict(lf->regex_ignore, lf->regex_restrict, str)) {
            continue;
        }

        mdebug2("Reading command message: '%s'", str);

        /* Send message to queue */
        if (drop_it == 0) {
            w_msg_hash_queues_push(str, lf->alias ? lf->alias : lf->command, strlen(str) + 1, lf->log_target, LOCALFILE_MQ);
        }
    }

    if (lf->cmd_output && start > 0) {
        lf->cmd_length -= start;
        memmove(lf->cmd_buffer, lf->cmd_buffer + start, lf->cmd_length);
    }

    mdebug2("Read %d lines from command '%s'", lines, lf->command);
    return (NULL);
}
