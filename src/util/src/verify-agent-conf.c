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
#include "localfile-config.h"
#include "config.h"
#include "logcollector.h"

#undef ARGV0
#define ARGV0 "verify-agent-conf"

#define AGENT_CONF_FILE "agent.conf"

/* Prototypes */
static void helpmsg(void) __attribute__((noreturn));
static int verify_agent_conf(const char * path);


static void helpmsg()
{
    printf("\n%s %s: Verify agent.conf syntax for errors.\n", __wazuh_name, ARGV0);
    printf("Usage:  %s [-f <agent.conf file>] [-d] [-V]\n\n", ARGV0);
    printf("Available options:\n");
    printf("\t-h          This help message.\n");
    printf("\t-d          Debug mode.\n");
    printf("\t-V          Print version.\n");
    printf("\t-f          Full file name and path to config file to be tested.\n");
    printf("\t            If this option is not specified, this program will scan \n");
    printf("\t            all folders inside the 'shared' folder.\n");
    exit(1);
}

int main(int argc, char **argv)
{
    const char *ar = SHAREDCFG_DIR;
    char path[PATH_MAX + 1];
    char path_f[PATH_MAX + 1];
    DIR *gdir, *subdir;
    struct dirent *entry = NULL;
    int c = 0;
    int error = 0;
    int file_given = 0;

    /* Set the name */
    OS_SetName(ARGV0);

    /* The findings are for whoever runs the tool, not for the manager's log */
    w_logging_stderr_only();

    /* Define current working directory */
    char * home_path = w_homedir(argv[0]);
    if (chdir(home_path) == -1) {
        merror_exit(CHDIR_ERROR, home_path, errno, strerror(errno));
    }

    /* User arguments */
    if (argc > 1) {
        while ((c = getopt(argc, argv, "Vdhf:")) != -1) {
            switch (c) {
                case 'V':
                    print_version();
                    break;
                case 'h':
                    helpmsg();
                    break;
                case 'd':
                    nowDebug();
                    break;
                case 'f':
                    file_given = 1;
                    if (!optarg) {
                        merror("-f needs an argument");
                        helpmsg();
                    }
                    else{
                        if (IsFile(optarg) < 0){
                            merror("[%s] is not a valid file.\n", optarg);
                            error = 1;
                            break;
                        }

                        if (verify_agent_conf(optarg) < 0)
                            error = 1;
                        else
                            printf("%s: OK\n", ARGV0);
                    }
                    break;
                default:
                    helpmsg();
                    break;
            } // switch
        } // while
    }//if

    if (optind < argc) {
        merror("Unexpected argument: '%s'", argv[optind]);
        helpmsg();
    }

    if (!file_given) {
        gdir = wopendir(ar);
        if (!gdir) {
            merror("Opening directory: '%s'", ar);
            return 1;
        }

        while (entry = readdir(gdir), entry) {
            // Skip "." and ".."
            if (entry->d_name[0] == '.' && (entry->d_name[1] == '\0' || (entry->d_name[1] == '.' && entry->d_name[2] == '\0'))) {
                continue;
            }

            if (snprintf(path, PATH_MAX + 1, "%s/%s", ar, entry->d_name) > PATH_MAX) {
                merror("Path too long.");
                error = 1;
                break;
            }

            subdir = wopendir(path);

            if (!subdir) {
                if (errno != ENOTDIR) {
                    merror("Could not open directory '%s'", path);
                    error = 1;
                }
                continue;
            }

            if (snprintf(path_f, PATH_MAX + 1, "%s/%s", path, AGENT_CONF_FILE) > PATH_MAX) {
                merror("Path too long.");
                error = 1;
                closedir(subdir);
                break;
            }

            printf("\n%s: Verifying [%s]\n", ARGV0, path_f);

            if (IsFile(path_f) < 0){
                printf("%s: File not found\n", ARGV0);
                error = 1;
                closedir(subdir);
                continue;
            }

            if (verify_agent_conf(path_f) < 0)
                error = 1;
            else
                printf("%s: OK\n", ARGV0);

            closedir(subdir);
        }
        closedir(gdir);
    }
    printf("\n");

    mdebug1(WAZUH_HOMEDIR, home_path);
    os_free(home_path);

    return (error);
}

int verify_agent_conf(const char * path) {

    if (Test_Syscheck(path) < 0) {
        return -1;
    } else if (Test_Rootcheck(path) < 0) {
        return -1;
    }

    /* A reserved ("_"-prefixed) label loads here, skipped with a warning, but agents whose reader
     * predates that skip never finish reading the file: refuse it before it is distributed. */
    (void)Localfile_TakeReservedLabels();
    if (Test_Localfile(path) < 0) {
        return -1;
    } else if (Localfile_TakeReservedLabels() > 0) {
        merror(XML_VALUEERR, "label", "keys starting with _ are reserved for internal use");
        merror(RCONFIG_ERROR, "Localfile", path);
        return -1;
    } else if (Test_Agent(path) < 0) {
        return -1;
    } else if (Test_WModule(path) < 0) {
        return -1;
    }

    return 0;
}
