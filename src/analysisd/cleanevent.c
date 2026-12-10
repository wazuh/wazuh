/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "cleanevent.h"

#include "shared.h"
#include "os_regex/os_regex.h"
#include "analysisd.h"
#include "fts.h"
#include "config.h"

/* To translate between month (int) to month (char) */
static const char *(month[]) = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                   "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
                  };


/**
 * @brief Measure an ISO 8601 timestamp with fractional seconds.
 *
 * Expected form: YYYY-MM-DDTHH:MM:SS.<digits>[Z|z|UTC|+HH:MM|+HHMM|+HH] (or '-' offset).
 * Requires str[19] == '.' and strlen(str) >= 20. Positions 0-18 are only
 * partially validated by the caller (it checks positions 4, 7, 10, 13 and 16).
 * "UTC" is not ISO 8601, but some loggers print it in place of 'Z'.
 *
 * @param str Start of the timestamp (NUL-terminated).
 * @return Length of the timestamp, or 0 if the fraction or the offset is malformed.
 */
static size_t iso8601_frac_len(const char *str) {
    size_t i = 20;

    while (isdigit((unsigned char)str[i])) {
        i++;
    }

    if (i == 20) {
        return 0;
    }

    if (str[i] == 'Z' || str[i] == 'z') {
        return i + 1;
    }

    if (str[i] == 'U' && str[i + 1] == 'T' && str[i + 2] == 'C') {
        return i + 3;
    }

    if (str[i] == '+' || str[i] == '-') {
        if (isdigit((unsigned char)str[i + 1]) && isdigit((unsigned char)str[i + 2])) {
            if (str[i + 3] == ':' && isdigit((unsigned char)str[i + 4]) && isdigit((unsigned char)str[i + 5])) {
                return i + 6;
            }
            if (isdigit((unsigned char)str[i + 3]) && isdigit((unsigned char)str[i + 4])) {
                return i + 5;
            }
            if (str[i + 3] != ':' && !isdigit((unsigned char)str[i + 3])) {
                return i + 3;   /* +HH */
            }
        }
        return 0;
    }

    return i;
}

/* Format a received message in the Eventinfo structure */
int OS_CleanMSG(char *msg, Eventinfo *lf)
{
    char loc_buff[OS_SIZE_8192 + OS_SIZE_256 + 3] = {0};
    size_t loglen;
    size_t ts_len = 0;
    char *pieces;
    char *msg_cpy;
    struct tm p = { .tm_sec = 0 };
    struct timespec local_c_timespec;

    /* The message is formated in the following way:
     * id:location:message.
     */

    /* Ignore the id of the message in here */
    msg += 2;

    /* Look for the first non scape ":" */
    msg_cpy = msg;
    if (pieces = wstr_chr_escape(msg_cpy, ':', '|'), pieces == NULL) {
        merror(FORMAT_ERROR);
        return (-1);
    }
    *pieces = '\0';
    pieces++;

    if (OS_INVALID == wstr_unescape(loc_buff, sizeof(loc_buff), msg, '|')) {
        merror(FORMAT_ERROR);
        return (-1);
    }

    os_strdup(loc_buff, lf->location);

    /* Get the log length */
    loglen = strlen(pieces) + 1;

    /* Assign the values in the structure (lf->full_log) */
    os_malloc((2 * loglen) + 1, lf->full_log);

    /* Set the whole message at full_log */
    strncpy(lf->full_log, pieces, loglen);

    /* Log is the one used for parsing in the decoders and rules */
    lf->log = lf->full_log + loglen;
    strncpy(lf->log, pieces, loglen);

    /* check if month contains an umlaut and repair
     * umlauts are non-ASCII and use 2 slots in the char array
     * repair to only one slot so we can detect the correct date format in the next step
     * ex: Mär 02 17:30:52
     */
    if (loglen >= 3 && pieces[1] == (char) 195) {
        if (pieces[2] == (char) 164) {
            pieces[0] = '\0';
            pieces[1] = 'M';
            pieces[2] = 'a';
            pieces++;
        }
    }

    /* Check for the syslog date format
     * ( ex: Dec 29 10:00:01
     *   or  2015 Dec 29 10:00:01
     *   or  2007-06-14T15:48:55-04:00 for syslog-ng isodate
     *   or  2022-12-19T15:02:53.288+00:00 for syslog isodate
     *   or  2009-05-22T09:36:46.214994-07:00 for rsyslog
     *   or  any ISO 8601 with fractional seconds: .<digits> followed by
     *       Z, +HH:MM, +HHMM or no offset (ex: 2021-04-06T14:54:34.255Z) )
     *   or  2015-04-16 21:51:02,805 (proftpd 1.3.5)
     *   or  2021-04-21 10:16:09.404756-0700 (for macos ULS --syslog output)
     */
    if (
        (
            (loglen > 17) &&
            (pieces[3] == ' ') &&
            (pieces[6] == ' ') &&
            (pieces[9] == ':') &&
            (pieces[12] == ':') &&
            (pieces[15] == ' ') && (lf->log += 16)
        )
        ||
	(
	    (loglen > 24) &&
	    (pieces[4] == '-') &&
	    (pieces[7] == '-') &&
	    (pieces[10] == ' ') &&
	    (pieces[13] == ':') &&
	    (pieces[16] == ':') &&
	    (pieces[19] == ',') &&
	    (lf->log += 24)
	)
	||
        (
            (loglen > 33) &&
            (pieces[4] == '-') &&
            (pieces[7] == '-') &&
            (pieces[10] == 'T') &&
            (pieces[13] == ':') &&
            (pieces[16] == ':') &&

            (
                ((pieces[22] == ':') &&
                 (pieces[25] == ' ') && (lf->log += 26)) ||

                ((pieces[19] == '.') &&
                 (ts_len = iso8601_frac_len(pieces)) &&
                 (pieces[ts_len] != '\0') &&
                 (lf->log += ts_len + 1))
            )
        )
     ||
        (
            (loglen > 21) &&
            (isdigit(pieces[0])) &&
            (pieces[4] == ' ') &&
            (pieces[8] == ' ') &&
            (pieces[11] == ' ') &&
            (pieces[14] == ':') &&
            (pieces[17] == ':') &&
            (pieces[20] == ' ') && (lf->log += 21)
        )
     ||
        (
            (loglen > 33) &&
            (isdigit(pieces[0])) &&
            (pieces[4] == '-') &&
            (pieces[7] == '-') &&
            (pieces[10] == ' ') &&
            (pieces[13] == ':') &&
            (pieces[16] == ':') &&
            (pieces[19] == '.') &&
            (pieces[26] == '-' || pieces[26] == '+') &&
            (pieces[31] == ' ') && (lf->log += 32)
        )

    ) {

        lf->dec_timestamp = lf->full_log + loglen;
        lf->log[-1] = '\0';

        /* Check for an extra space in here */
        if (*lf->log == ' ') {
            lf->log++;
        }


        /* Hostname */
        pieces = lf->hostname = lf->log;


        /* Check for a valid hostname */
        while (isValidChar(*pieces) == 1) {
            pieces++;
        }

        /* Check if it is a syslog without hostname (common on Solaris) */
        if (*pieces == ':' && pieces[1] == ' ') {
            /* Getting solaris 8/9 messages without hostname.
             * In these cases, the process_name should be there.
             * http://www.ossec.net/wiki/index.php/Log_Samples_Solaris
             */
            lf->program_name = lf->hostname;
            lf->hostname = NULL;

            /* End the program name string */
            *pieces = '\0';

            pieces += 2;
            lf->log = pieces;
        }

        /* Extract the hostname */
        else if (*pieces != ' ') {
            /* Invalid hostname */
            lf->hostname = NULL;
            pieces = NULL;
        } else {
            /* End the hostname string */
            *pieces = '\0';

            /* Move pieces to the beginning of the log message */
            pieces++;
            lf->log = pieces;

            /* Get program_name */
            lf->program_name = pieces;

            /* Extract program_name */
            /* Valid names:
             * p_name:
             * p_name[pid]:
             * p_name[pid]: [ID xx facility.severity]
             * auth|security:info p_name:
             */
            while (isValidChar(*pieces) == 1) {
                pieces++;
            }

            /* Check for the first format: p_name: */
            if (*pieces == ':') {
                *pieces = '\0';
                pieces++;

                // The space after ':' is optional
                pieces += *pieces == ' ';
            }

            /* Check for the second format: p_name[pid]: */
            else if ((*pieces == '[') && (isdigit((int)pieces[1]))) {
                *pieces = '\0';
                pieces += 2;
                while (isdigit((int)*pieces)) {
                    pieces++;
                }

                if ((*pieces == ']') && (pieces[1] == ':')) {
                    pieces += 2;

                    // The space after ':' is optional
                    pieces += *pieces == ' ';
                }
                /* Some systems are not terminating the program name with
                 * a ':'. Working around this in here...
                 */
                else if ((*pieces == ']') && (pieces[1] == ' ')) {
                    pieces += 2;
                } else {
                    /* Fix for some weird log formats */
                    pieces--;
                    while (isdigit((int)*pieces)) {
                        pieces--;
                    }

                    if (*pieces == '\0') {
                        *pieces = '[';
                    }
                    pieces = NULL;
                    lf->program_name = NULL;
                }
            }
            /* AIX syslog */
            else if ((*pieces == '|') && islower((int)pieces[1])) {
                pieces += 2;

                /* Remove facility */
                while (isalnum((int)*pieces)) {
                    pieces++;
                }

                if (*pieces == ':') {
                    /* Remove severity */
                    pieces++;
                    while (isalnum((int)*pieces)) {
                        pieces++;
                    }

                    if (*pieces == ' ') {
                        pieces++;
                        lf->program_name = pieces;


                        /* Get program name again */
                        while (isValidChar(*pieces) == 1) {
                            pieces++;
                        }

                        /* Check for the first format: p_name: */
                        if ((*pieces == ':') && (pieces[1] == ' ')) {
                            *pieces = '\0';
                            pieces += 2;
                        }

                        /* Check for the second format: p_name[pid]: */
                        else if ((*pieces == '[') && (isdigit((int)pieces[1]))) {
                            *pieces = '\0';
                            pieces += 2;
                            while (isdigit((int)*pieces)) {
                                pieces++;
                            }

                            if ((*pieces == ']') && (pieces[1] == ':') &&
                                    (pieces[2] == ' ')) {
                                pieces += 3;
                            } else {
                                pieces = NULL;
                            }
                        }
                    } else {
                        pieces = NULL;
                        lf->program_name = NULL;
                    }
                }
                /* Invalid AIX */
                else {
                    pieces = NULL;
                    lf->program_name = NULL;
                }
            } else {
                pieces = NULL;
                lf->program_name = NULL;
            }
        }

        /* Remove [ID xx facility.severity] */
        if (pieces) {
            /* Set log after program name */
            lf->log = pieces;

            if ((pieces[0] == '[') &&
                    (pieces[1] == 'I') &&
                    (pieces[2] == 'D') &&
                    (pieces[3] == ' ')) {
                pieces += 4;

                /* Going after the ] */
                pieces = strchr(pieces, ']');
                if (pieces) {
                    pieces++;

                    // The space after ']' is optional
                    pieces += *pieces == ' ';
                    lf->log = pieces;
                }
            }
        }

        /* Get program name size */
        if (lf->program_name) {
            lf->p_name_size = strlen(lf->program_name);
        }
    }

    /* xferlog date format
     * Mon Apr 17 18:27:14 2006 1 64.160.42.130
     */
    else if ((loglen > 28) &&
             (pieces[3] == ' ') &&
             (pieces[7] == ' ') &&
             (pieces[10] == ' ') &&
             (pieces[13] == ':') &&
             (pieces[16] == ':') &&
             (pieces[19] == ' ') &&
             (pieces[24] == ' ') &&
             (pieces[26] == ' ')) {
        /* Move log to the beginning of the message */
        lf->log += 25;
        lf->dec_timestamp = lf->full_log + loglen;
        lf->log[-1] = '\0';
    }

    /* Check for snort date format
     * ex: 01/28-09:13:16.240702  [**]
     */
    else if ( (loglen > 24) &&
              (pieces[2] == '/') &&
              (pieces[5] == '-') &&
              (pieces[8] == ':') &&
              (pieces[11] == ':') &&
              (pieces[14] == '.') &&
              (pieces[21] == ' ') ) {
        lf->log += 23;
        lf->dec_timestamp = lf->full_log + loglen;
        lf->log[-2] = '\0';
    }

    /* Check for suricata (new) date format
     * ex: 01/28/1979-09:13:16.240702  [**]
     */
    else if ( (loglen > 28) &&
              (pieces[2] == '/') &&
              (pieces[5] == '/') &&
              (pieces[10] == '-') &&
              (pieces[13] == ':') &&
              (pieces[16] == ':') &&
              (pieces[19] == '.') &&
              (pieces[26] == ' ') ) {
        lf->log += 28;
        lf->dec_timestamp = lf->full_log + loglen;
        lf->log[-2] = '\0';
    }


    /* Check for apache log format */
    /* [Fri Feb 11 18:06:35 2004] [warn] */
    else if ( (loglen > 27) &&
              (pieces[0] == '[') &&
              (pieces[4] == ' ') &&
              (pieces[8] == ' ') &&
              (pieces[11] == ' ') &&
              (pieces[14] == ':') &&
              (pieces[17] == ':') &&
              (pieces[20] == ' ') &&
              (pieces[25] == ']') ) {
        lf->log += 27;
        lf->dec_timestamp = lf->full_log + loglen + 1;
        lf->log[-2] = '\0';
    }

    /* Check for the osx asl log format.
     * Examples:
     * [Time 2006.12.28 15:53:55 UTC] [Facility auth] [Sender sshd] [PID 483] [Message error: PAM: Authentication failure for username from 192.168.0.2] [Level 3] [UID -2] [GID -2] [Host Hostname]
     * [Time 2006.11.02 14:02:11 UTC] [Facility auth] [Sender sshd] [PID 856]
     [Message refused connect from 59.124.44.34] [Level 4] [UID -2] [GID -2]
     [Host robert-wyatts-emac]
     */
    else if ((loglen > 26) &&
             (pieces[0] == '[')  &&
             (pieces[1] == 'T')  &&
             (pieces[5] == ' ')  &&
             (pieces[10] == '.') &&
             (pieces[13] == '.') &&
             (pieces[16] == ' ') &&
             (pieces[19] == ':')) {
        /* Do not read more than 1 message entry -> log tampering */
        short unsigned int done_message = 0;

        /* Remove the date */
        lf->log += 25;

        /* Get the desired values */
        pieces = strchr(lf->log, '[');
        while (pieces) {
            pieces++;

            /* Get the sender (set to program name) */
            if ((strncmp(pieces, "Sender ", 7) == 0) &&
                    (lf->program_name == NULL)) {
                pieces += 7;
                lf->program_name = pieces;

                /* Get the closing brackets */
                pieces = strchr(pieces, ']');
                if (pieces) {
                    *pieces = '\0';

                    /* Set program_name size */
                    lf->p_name_size = strlen(lf->program_name);

                    pieces++;
                }
                /* Invalid program name */
                else {
                    lf->program_name = NULL;
                    break;
                }
            }

            /* Get message */
            else if ((strncmp(pieces, "Message ", 8) == 0) &&
                     (done_message == 0)) {
                pieces += 8;
                done_message = 1;

                lf->log = pieces;

                /* Get the closing brackets */
                pieces = strchr(pieces, ']');
                if (pieces) {
                    *pieces = '\0';
                    pieces++;
                }
                /* Invalid log closure */
                else {
                    break;
                }
            }

            /* Get hostname */
            else if (strncmp(pieces, "Host ", 5) == 0) {
                pieces += 5;
                lf->hostname = pieces;

                /* Get the closing brackets */
                pieces = strchr(pieces, ']');
                if (pieces) {
                    *pieces = '\0';
                    pieces++;
                }

                /* Invalid hostname */
                else {
                    lf->hostname = NULL;
                }
                break;
            }

            /* Get next entry */
            pieces = strchr(pieces, '[');
        }
    }

    /* Check for squid date format
     * 1140804070.368  11623
     * seconds from 00:00:00 1970-01-01 UTC
     */
    else if ((loglen > 32) &&
             (pieces[0] == '1') &&
             (isdigit((int)pieces[1])) &&
             (isdigit((int)pieces[2])) &&
             (isdigit((int)pieces[3])) &&
             (pieces[10] == '.') &&
             (isdigit((int)pieces[13])) &&
             (pieces[14] == ' ') &&
             ((pieces[21] == ' ') || (pieces[22] == ' '))) {
        lf->log += 14;

        /* We need to start at the size of the event */
        while (*lf->log == ' ') {
            lf->log++;
        }

        lf->dec_timestamp = lf->full_log + loglen;
        lf->log[-1] = '\0';
    }

    /* Every message must be in the format
     * hostname->location or
     * [id] (agent) ip->location.
     */

    /* Set hostname for local messages */
    if (lf->location[0] == '[') {
        /* Messages from an agent */
        char *orig = lf->location;
        bool extra_info = false;

        lf->agent_id = lf->location + 1;
        lf->location = strchr(lf->agent_id, ']');

        if (!lf->location) {
            lf->location = orig;
            lf->agent_id = NULL;
            lf->hostname = NULL;
            merror(FORMAT_ERROR);
            return (-1);
        }

        if (strlen(lf->location) > 1) {
            extra_info = true;
        }

        *lf->location = '\0';
        os_strdup(lf->agent_id, lf->agent_id);

        if (extra_info) {
            os_strdup(lf->location + 2, lf->location);
        } else {
            os_strdup("", lf->location);
        }


        if (lf->location[0] == '(') {
            char * end;

            os_strdup(lf->location + 1, lf->hostname);

            if (end = strchr(lf->hostname, ')'), end) {
                *end = '\0';
            } else {
                lf->hostname[0] = '\0';
            }
        } else {
            os_strdup("", lf->hostname);
        }

        free(orig);
    } else {
        os_strdup(lf->hostname ? lf->hostname : __shost, lf->hostname);
        os_strdup("000", lf->agent_id);
    }

    /* Set up the event data */
    gettime(&local_c_timespec);
    time(&lf->generate_time);
    lf->time = local_c_timespec;
    localtime_r(&lf->time.tv_sec, &p);

    /* Assign hour, day, year and month values */
    lf->day = p.tm_mday;
    lf->year = p.tm_year + 1900;
    strncpy(lf->mon, month[p.tm_mon], 3);
    snprintf(lf->hour, 9, "%02d:%02d:%02d",
             p.tm_hour,
             p.tm_min,
             p.tm_sec);

#ifdef TESTRULE
    if (!alert_only) {
        print_out("**Phase 1: Completed pre-decoding.");
        print_out("       full event: '%s'", lf->full_log);
        print_out("       timestamp: '%s'", lf->dec_timestamp);
        print_out("       hostname: '%s'", lf->hostname);
        print_out("       program_name: '%s'", lf->program_name);
        print_out("       log: '%s'", lf->log);
    }
#endif

    return (0);
}

char *extract_module_from_message(char *msg) {
    char *module_name = NULL;
    char *end = NULL;

    msg += 2;

    if (*msg == '[') {
        if (!(module_name = strstr(msg, "->"))) {
            merror(FORMAT_ERROR);
            return NULL;
        }
    }

    if (module_name == NULL) {
        module_name = msg;
    } else {
        module_name += 2;
    }

    end = strchr(module_name, ':');
    if (!end) {
        merror(FORMAT_ERROR);
        return NULL;
    }

    *end = '\0';

    return module_name;
}

const char *extract_module_from_location(const char *location) {
    const char *module_name = strstr(location, "->");

    if (module_name == NULL) {
        module_name = location;
    } else {
        module_name += 2;
    }

    return module_name;
}
