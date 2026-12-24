/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2010 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "logcollector.h"


/* Read Output of commands */
void *read_fullcommand(logreader *lf, int *rc, int drop_it) {
   size_t n = 0;
    size_t cmd_size = 0;
    char *p;
    char str[OS_MAXSTR + 1];
    char strfinal[OS_MAXSTR + 1];
    const size_t max_read = OS_MAXSTR - OS_LOG_HEADER - 256;
    FILE *cmd_output;

    str[OS_MAXSTR] = '\0';
    strfinal[OS_MAXSTR] = '\0';
    *rc = 0;

    mdebug2("Running full command '%s'", lf->command);

    cmd_output = popen(lf->command, "r");
    if (!cmd_output) {
        merror("Unable to execute command: '%s'.",
               lf->command);

        lf->command = NULL;
        return (NULL);
    }

    snprintf(str, 256, "wazuh: output: '%s':\n",
             (NULL != lf->alias)
             ? lf->alias
             : lf->command);
    cmd_size = strlen(str);

    /* One byte more than max_read tells a cut output from one that fills it exactly */
    n = fread(str + cmd_size, 1, max_read + 1, cmd_output);
    if (n > 0) {
        const bool cut = n > max_read;

        n = cmd_size + (cut ? max_read : n);

        /* The last line in the block is partial unless the block or the extra byte ends it */
        const bool partial = cut && str[n - 1] != '\n' && str[n] != '\n' && str[n] != '\r';
        str[n] = '\0';

        /* Output cut by the buffer: drop the partial last line, unless nothing else is left */
        if (partial && (p = strrchr(str + cmd_size, '\n')) != NULL) {
            size_t end = (size_t)(p - str);

            while (end > cmd_size && (str[end - 1] == '\n' || str[end - 1] == '\r')) {
                end--;
            }
            if (end > cmd_size) {
                n = end;
            }
        }

        /* Trim trailing \n and \r from the output only; the header's \n stays */
        while (n > cmd_size && (str[n - 1] == '\n' || str[n - 1] == '\r')) {
            n--;
        }
        str[n] = '\0';

        mdebug2("Reading command message: '%s'", str);

        /* Remove empty lines */
        n = 0;
        p = str;
        while (*p != '\0') {
            if (p[0] == '\r') {
                p++;
                continue;
            }

            /* Compare with the last kept char so runs of empty lines (and \r\n\r\n) collapse */
            if (p[0] == '\n' && n > 0 && strfinal[n - 1] == '\n') {
                p++;
                continue;
            }

            strfinal[n] = *p;
            n++;
            p++;
        }
        strfinal[n] = '\0';

        /* Check ignore and restrict log regex, if configured. */
        if (drop_it == 0 && !check_ignore_and_restrict(lf->regex_ignore, lf->regex_restrict, strfinal)) {
            /* Send message to queue */
            w_msg_hash_queues_push(strfinal, lf->alias ? lf->alias : lf->command, strlen(strfinal) + 1, lf->log_target, LOCALFILE_MQ);
        }
    }

    pclose(cmd_output);

    return (NULL);
}
