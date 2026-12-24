/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "shared.h"

/* Only the child changes directory and exits on a configuration error. */
static int check_error(const char *home, const char *expected) {
    char output[4096] = {0};
    FILE *errors = tmpfile();
    int status;
    int result = EXIT_FAILURE;

    if (!errors) {
        return EXIT_FAILURE;
    }

    pid_t child = fork();
    if (child == 0) {
        if (chdir(home) != 0 || dup2(fileno(errors), STDERR_FILENO) < 0) {
            _exit(2);
        }
        w_logging_init();
        _exit(0);
    }

    if (child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1) {
        rewind(errors);
        size_t length = fread(output, 1, sizeof(output) - 1, errors);
        output[length] = '\0';
        if (strstr(output, expected)) {
            result = EXIT_SUCCESS;
        } else {
            fputs(output, stderr);
        }
    }

    fclose(errors);
    return result;
}

int main(void) {
    char home[] = "/tmp/test_agent_logging_XXXXXX";
    char etc[sizeof(home) + sizeof("/etc")];
    char path[sizeof(home) + sizeof("/etc/ossec.conf")];
    int result = EXIT_FAILURE;

    if (!mkdtemp(home)) {
        return EXIT_FAILURE;
    }
    snprintf(etc, sizeof(etc), "%s/etc", home);
    snprintf(path, sizeof(path), "%s/etc/ossec.conf", home);
    if (mkdir(etc, 0700) != 0) {
        goto remove_home;
    }

    /* No input was read, so line zero is correct for a missing file. */
    int missing = check_error(home, "XMLERR: File 'etc/ossec.conf' not found. (line 0).");

    FILE *config = fopen(path, "w");
    if (!config) {
        goto remove_etc;
    }
    int written = fputs("<ossec_config>\n<unclosed><x>1</x>\n</ossec_config>\n", config);
    if (fclose(config) == 0 && written >= 0 &&
        check_error(home, "XMLERR: Element 'unclosed' not closed. (line 3).") == EXIT_SUCCESS &&
        missing == EXIT_SUCCESS) {
        result = EXIT_SUCCESS;
    }

    if (unlink(path) != 0) {
        result = EXIT_FAILURE;
    }
remove_etc:
    if (rmdir(etc) != 0) {
        result = EXIT_FAILURE;
    }
remove_home:
    if (rmdir(home) != 0) {
        result = EXIT_FAILURE;
    }
    return result;
}
