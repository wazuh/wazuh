/* Copyright (C) Wazuh Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef LEGACY_MERGED_SUM_H
#define LEGACY_MERGED_SUM_H

#include <stddef.h>
#include "shared.h"
#include "md5_op.h"

/* Optional operator copy of the 4.x manager's etc/shared/ar.conf. */
#define LEGACY_AR_CONF_FILE SHAREDCFG_DIR "/ar.conf"

/* Larger files are ignored and the built-in 4.x default is used instead. */
#define LEGACY_AR_CONF_MAX_SIZE (1024 * 1024)

/* The ar.conf every 4.x manager wrote on start before appending its own active responses. */
extern const char LEGACY_AR_CONF_DEFAULT[];

/* What legacy_ar_conf_load() used. */
#define LEGACY_AR_CONF_STAGED   1   ///< the operator's copy at the given path
#define LEGACY_AR_CONF_ABSENT   0   ///< the built-in default: no file at the path
#define LEGACY_AR_CONF_UNUSABLE (-1) ///< the built-in default: a file is there but cannot be used

/**
 * @brief Load the ar.conf a 4.x manager put in every merged.mg.
 *
 * Reads @p path when it is a regular file no larger than LEGACY_AR_CONF_MAX_SIZE, and falls back to
 * LEGACY_AR_CONF_DEFAULT otherwise.
 *
 * @param path Staged ar.conf path.
 * @param[out] content Newly allocated, NUL-terminated content (the caller frees it).
 * @param[out] length Content length in bytes.
 * @param[out] sum MD5 of the content.
 * @param[out] reason Why a file at @p path was not used; empty unless LEGACY_AR_CONF_UNUSABLE is returned.
 * @param reason_size Size of @p reason.
 * @return LEGACY_AR_CONF_STAGED, LEGACY_AR_CONF_ABSENT or LEGACY_AR_CONF_UNUSABLE.
 */
int legacy_ar_conf_load(const char *path, char **content, size_t *length, os_md5 sum, char *reason, size_t reason_size);

/**
 * @brief Hash a merged.mg as it is, and as a 4.x manager would have built it.
 *
 * A 4.x merged.mg is the 5.x one with an ar.conf entry ("!<size> ar.conf\n<content>") inserted right
 * after the "#<group>" header line. Both sums are computed in a single read, so they always describe
 * the same file content.
 *
 * @param merged_path merged.mg path.
 * @param ar_conf ar.conf content to insert.
 * @param ar_conf_length Length of @p ar_conf.
 * @param[out] current MD5 of the file as it is.
 * @param[out] legacy MD5 of the 4.x layout.
 * @return 0 on success, -1 if the file cannot be read or has no header line.
 */
int legacy_merged_sum(const char *merged_path, const char *ar_conf, size_t ar_conf_length, os_md5 current, os_md5 legacy);

#endif /* LEGACY_MERGED_SUM_H */
