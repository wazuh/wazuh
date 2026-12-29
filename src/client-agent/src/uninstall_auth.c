/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"
#include "agentd.h"
#include "uninstall_auth.h"

#include <openssl/crypto.h>

/* Longest line accepted, without its line feed */
#define MAX_LINE_LENGTH (OS_SIZE_8192 - 2)

/* Reads one line into a new string, without its line feed; NULL when the line is empty or missing.
 * Returns false if the stream fails, the line does not fit or it holds a NUL: it is never truncated. */
static bool w_uninstall_auth_read_line(FILE *in, char **value) {
    char line[MAX_LINE_LENGTH + 1];
    size_t length = 0;
    bool valid = true;
    int c;

    *value = NULL;

    while (valid && (c = fgetc(in)) != EOF && c != '\n') {
        if (c == '\0' || length == MAX_LINE_LENGTH) {
            valid = false;
        } else {
            line[length++] = (char)c;
        }
    }
    valid = valid && !ferror(in);

    if (valid && length > 0) {
        line[length] = '\0';
        os_strdup(line, *value);
    }

    OPENSSL_cleanse(line, sizeof(line));

    return valid;
}

static void w_uninstall_auth_wipe(char **value) {
    if (*value != NULL) {
        OPENSSL_cleanse(*value, strlen(*value));
        os_free(*value);
    }
}

void w_uninstall_auth_free(w_uninstall_auth_t *auth) {
    w_uninstall_auth_wipe(&auth->token);
    w_uninstall_auth_wipe(&auth->login);
}

bool w_uninstall_auth_read(FILE *in, w_uninstall_auth_t *auth) {
    auth->token = NULL;
    auth->login = NULL;

    /* Nobody is going to type them, so waiting on a terminal would look like a hang */
    if (isatty(fileno(in))) {
        merror("The uninstall credentials must be piped or redirected to the standard input.");
        return false;
    }

    /* The buffer of the stream would keep a copy of the credentials that nobody wipes */
    setvbuf(in, NULL, _IONBF, 0);

    if (!w_uninstall_auth_read_line(in, &auth->token) || !w_uninstall_auth_read_line(in, &auth->login)) {
        merror("Could not read the uninstall credentials: read error, NUL byte or line longer than %d bytes.",
               MAX_LINE_LENGTH);
        w_uninstall_auth_free(auth);
        return false;
    }

    /* A line feed inside a value would shift or cut the credentials */
    if (fgetc(in) != EOF) {
        merror("The uninstall credentials must be two lines at most: the token and the login.");
        w_uninstall_auth_free(auth);
        return false;
    }

    if (auth->token == NULL && auth->login == NULL) {
        merror("No uninstall credentials in the standard input.");
        return false;
    }

    return true;
}

int w_uninstall_auth_run(FILE *in, const char *host, bool ssl_verify) {
    w_uninstall_auth_t auth;

    if (!w_uninstall_auth_read(in, &auth)) {
        return 1;
    }

    /* package_uninstall_validation() returns true when the removal is denied */
    const bool denied = package_uninstall_validation(auth.token, auth.login, host, ssl_verify);
    w_uninstall_auth_free(&auth);

    return denied ? 1 : 0;
}
