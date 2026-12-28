/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef UNINSTALL_AUTH_H
#define UNINSTALL_AUTH_H

#include <stdbool.h>
#include <stdio.h>

/** @brief Server API credentials that authorize removing the agent package. NULL when not given. */
typedef struct {
    char *token;    ///< API token
    char *login;    ///< API user and password separated by colon
} w_uninstall_auth_t;

/**
 * @brief Reads the credentials from a stream: the token on the first line and the login on the
 *        second one. An empty or missing line is a credential that was not given.
 *
 * Anything after the second line is refused, so a value cannot hold a line feed.
 *
 * They come from a stream and never from an argument, because any local user can read the
 * arguments of a running process.
 *
 * @param in Stream to read, not read from before: it becomes unbuffered. A terminal is refused.
 * @param auth Receives the credentials. The caller must release them with w_uninstall_auth_free().
 * @return true if at least one credential was read, false otherwise (the reason is logged).
 */
bool w_uninstall_auth_read(FILE *in, w_uninstall_auth_t *auth);

/**
 * @brief Wipes and releases the credentials.
 * @param auth Credentials to release.
 */
void w_uninstall_auth_free(w_uninstall_auth_t *auth);

/**
 * @brief Asks the Server API whether the package can be removed, with the credentials in a stream.
 * @param in Stream w_uninstall_auth_read() reads.
 * @param host Host and port of the Server API.
 * @param ssl_verify Enable SSL verification.
 * @return Exit status for the caller: 0 if the removal is authorized, 1 if not.
 */
int w_uninstall_auth_run(FILE *in, const char *host, bool ssl_verify);

#endif /* UNINSTALL_AUTH_H */
