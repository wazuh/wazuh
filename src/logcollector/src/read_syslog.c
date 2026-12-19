/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* Read the syslog */

#include "shared.h"
#include "logcollector.h"
#include "sha1_op.h"


/* Read syslog files */
void *read_syslog(logreader *lf, int *rc, int drop_it) {
    int __ms_reported = 0;
    char str[OS_MAXSTR + 1];
    int64_t current_position = 0;
    int lines = 0;
    int64_t offset = 0;
    int64_t rbytes = 0;
    w_lc_slot_t slot;

    str[OS_MAXSTR] = '\0';
    *rc = 0;

    w_lc_slot_init(&slot, lf);

    /* Obtain context to calculate hash */
    current_position = w_ftell(lf->fp);

    EVP_MD_CTX *context = EVP_MD_CTX_new();
    bool is_valid_context_file = w_get_hash_context(lf, &context, current_position);

    for (offset = w_ftell(lf->fp); can_read() && (!maximum_lines || lines < maximum_lines) && offset >= 0 &&
         (drop_it || w_lc_slot_take(&slot)) && fgets(str, OS_MAXSTR - OS_LOG_HEADER, lf->fp); offset += rbytes) {
        rbytes = w_ftell(lf->fp) - offset;
        lines++;

        /* Flow control */
        if (rbytes <= 0) {
            break;
        }

        /* Get the last occurrence of \n */
        if (str[rbytes - 1] == '\n') {
            if (is_valid_context_file) {
                OS_SHA1_Stream_Bytes(context, str, (size_t) rbytes);
            }
            str[rbytes - 1] = '\0';

            if ((int64_t)strlen(str) != rbytes - 1)
            {
                mdebug2("Line in '%s' contains some zero-bytes (valid=" FTELL_TT "/ total=" FTELL_TT "). Dropping line.", lf->file, FTELL_INT64 strlen(str), FTELL_INT64 rbytes - 1);
                current_position = offset + rbytes;
                continue;
            }
        }

        /* If we didn't get the new line, because the
         * size is large, send what we got so far.
         */
        else if (rbytes == OS_MAXSTR - OS_LOG_HEADER - 1) {
            /* Message size > maximum allowed */
            if (is_valid_context_file) {
                OS_SHA1_Stream_Bytes(context, str, (size_t) rbytes);
            }
            str[rbytes - 1] = '\0';

            /* Discard the rest of the line now, before any continue below can skip it */
            char rest[OS_SIZE_1024];
            int64_t rest_offset = offset + rbytes;
            int64_t rest_bytes;

            while (fgets(rest, sizeof(rest), lf->fp) != NULL) {
                rest_bytes = w_ftell(lf->fp) - rest_offset;

                /* Flow control */
                if (rest_bytes <= 0) {
                    rest_offset += rest_bytes;
                    break;
                }

                if (is_valid_context_file) {
                    OS_SHA1_Stream_Bytes(context, rest, (size_t) rest_bytes);
                }

                rest_offset += rest_bytes;

                if (rest[rest_bytes - 1] == '\n') {
                    break;
                }
            }

            if (!__ms_reported) {
                merror("Large message size from file '%s' (length = " FTELL_TT "): '%.*s'...", lf->file, FTELL_INT64 (rest_offset - offset), sample_log_length, str);
                __ms_reported = 1;
            } else {
                mdebug2("Large message size from file '%s' (length = " FTELL_TT "): '%.*s'...", lf->file, FTELL_INT64 (rest_offset - offset), sample_log_length, str);
            }

            /* rbytes stays the size of the chunk sent below, so the loop step must land at the end of the line */
            offset = rest_offset - rbytes;
        } else {
            /* We may not have gotten a line feed
             * because we reached EOF.
             */
             if (feof(lf->fp)) {
                /* Message not complete. Return. */
                mdebug2("Message not complete from '%s'. Trying again: '%.*s'%s", lf->file, sample_log_length, str, rbytes > sample_log_length ? "..." : "");
                if(current_position >= 0) {
                    w_fseek(lf->fp, current_position, SEEK_SET);
                }
                break;
            }
        }

#ifdef WIN32
        char * p;

        if ((p = strrchr(str, '\r')) != NULL) {
            *p = '\0';
        }

        /* Look for empty string (only on Windows) */
        if (rbytes <= 2) {
            current_position = w_ftell(lf->fp);
            continue;
        }

        /* Windows can have comment on their logs */
        if (str[0] == '#') {
            current_position = w_ftell(lf->fp);
            continue;
        }
#endif

        mdebug2("Reading syslog message: '%.*s'%s", sample_log_length, str, rbytes > sample_log_length ? "..." : "");

        /* Check ignore and restrict log regex, if configured. */
        if (drop_it == 0 && !check_ignore_and_restrict(lf->regex_ignore, lf->regex_restrict, str)) {
            /* Send message to queue */
            w_msg_hash_queues_push_slot(str, lf->file, rbytes, lf->log_target, LOCALFILE_MQ, &slot);
        }

        current_position = w_ftell(lf->fp);
    }

    w_lc_slot_release(&slot);

    if (is_valid_context_file) {
        w_update_file_status(lf->file, current_position, context);
    } else {
        EVP_MD_CTX_free(context);
    }

    mdebug2("Read %d lines from %s", lines, lf->file);
    return (NULL);
}
