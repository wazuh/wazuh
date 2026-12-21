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

/* Logging initialization exits on malformed agent XML. Capture the child's diagnostic. */
static int check_error(const char *expected) {
    char output[4096] = {0};
    FILE *errors = tmpfile();
    int status;
    int result = EXIT_FAILURE;

    if (!errors) {
        return EXIT_FAILURE;
    }

    pid_t child = fork();
    if (child == 0) {
        if (dup2(fileno(errors), STDERR_FILENO) < 0) {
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
    int result = EXIT_FAILURE;

    if (!mkdtemp(home)) {
        return EXIT_FAILURE;
    }
    if (chdir(home) != 0 || mkdir("etc", 0700) != 0) {
        rmdir(home);
        return EXIT_FAILURE;
    }

    /* No input was read, so line zero is correct for a missing file. */
    int missing = check_error("XMLERR: File 'etc/ossec.conf' not found. (line 0).");

    FILE *config = fopen("etc/ossec.conf", "w");
    if (!config) {
        goto cleanup;
    }
    fputs("<ossec_config>\n<unclosed><x>1</x>\n</ossec_config>\n", config);
    if (fclose(config) != 0) {
        goto cleanup;
    }

    if (check_error("XMLERR: Element 'unclosed' not closed. (line 3).") == EXIT_SUCCESS && missing == EXIT_SUCCESS) {
        result = EXIT_SUCCESS;
    }

cleanup:
    unlink("etc/ossec.conf");
    rmdir("etc");
    if (chdir("/") != 0) {
        return EXIT_FAILURE;
    }
    rmdir(home);
    return result;
}
