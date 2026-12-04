/* Copyright (C) Wazuh Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/*
 * The merged.mg sum a 4.x agent reports, as the 4.x layout would give it.
 *
 * A 4.x manager put its shared/ar.conf right after the "#<group>" header of every merged.mg; 5.x
 * does not. A 4.x agent reports the MD5 of the merged.mg it holds and reloads on every merged.mg it
 * receives, whether the content changed or not, dropping the events it kept while the manager was
 * unreachable. Computing the 4.x-layout sum of the current merged.mg lets remoted recognise a 4.x
 * agent whose group configuration is unchanged and leave it alone.
 */

#include <openssl/evp.h>

#include "shared.h"
#include "legacy_merged_sum.h"

/* Written by 4.x analysisd on every start (src/analysisd/active-response.c in 4.14). */
const char LEGACY_AR_CONF_DEFAULT[] = "restart-ossec0 - restart-ossec.sh - 0\n"
                                      "restart-ossec0 - restart-ossec.cmd - 0\n"
                                      "restart-wazuh0 - restart-ossec.sh - 0\n"
                                      "restart-wazuh0 - restart-ossec.cmd - 0\n"
                                      "restart-wazuh0 - restart-wazuh - 0\n"
                                      "restart-wazuh0 - restart-wazuh.exe - 0\n";

static void md5_hex(EVP_MD_CTX *ctx, os_md5 output) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    size_t i;

    EVP_DigestFinal(ctx, digest, NULL);

    for (i = 0; i < 16; i++) {
        snprintf(output + i * 2, 3, "%02x", digest[i]);
    }
}

/* Read a regular file of at most LEGACY_AR_CONF_MAX_SIZE bytes. Returns NULL when it is absent (reason left
 * empty) or cannot be used (reason filled). */
static char *read_staged_ar_conf(const char *path, size_t *length, char *reason, size_t reason_size) {
    struct stat attrib;
    FILE *fp = NULL;
    char *content = NULL;
    size_t size;

    reason[0] = '\0';

    if (fp = wfopen(path, "rb"), fp == NULL) {
        if (errno != ENOENT) {
            snprintf(reason, reason_size, "cannot open it: %s (%d)", strerror(errno), errno);
        }
        return NULL;
    }

    if (fstat(fileno(fp), &attrib) != 0 || !S_ISREG(attrib.st_mode)) {
        snprintf(reason, reason_size, "it is not a regular file");
        fclose(fp);
        return NULL;
    }

    if (attrib.st_size > LEGACY_AR_CONF_MAX_SIZE) {
        snprintf(reason, reason_size, "it is larger than %d bytes", LEGACY_AR_CONF_MAX_SIZE);
        fclose(fp);
        return NULL;
    }

    size = (size_t)attrib.st_size;
    os_calloc(size + 1, sizeof(char), content);

    if (size > 0 && fread(content, 1, size, fp) != size) {
        snprintf(reason, reason_size, "cannot read it");
        os_free(content);
        fclose(fp);
        return NULL;
    }

    fclose(fp);
    *length = size;
    return content;
}

int legacy_ar_conf_load(const char *path, char **content, size_t *length, os_md5 sum, char *reason, size_t reason_size) {
    int result = LEGACY_AR_CONF_STAGED;

    *content = read_staged_ar_conf(path, length, reason, reason_size);

    if (*content == NULL) {
        result = reason[0] ? LEGACY_AR_CONF_UNUSABLE : LEGACY_AR_CONF_ABSENT;
        os_strdup(LEGACY_AR_CONF_DEFAULT, *content);
        *length = strlen(LEGACY_AR_CONF_DEFAULT);
    }

    OS_MD5_Str(*content, (ssize_t)*length, sum);
    return result;
}

int legacy_merged_sum(const char *merged_path, const char *ar_conf, size_t ar_conf_length, os_md5 current, os_md5 legacy) {
    FILE *fp = NULL;
    EVP_MD_CTX *ctx_current = NULL;
    EVP_MD_CTX *ctx_legacy = NULL;
    char buf[4096];
    char entry[64];
    size_t n;
    bool header_done = false;
    int retval = -1;

    memset(current, 0, sizeof(os_md5));
    memset(legacy, 0, sizeof(os_md5));

    if (fp = wfopen(merged_path, "rb"), fp == NULL) {
        return -1;
    }

    ctx_current = EVP_MD_CTX_new();
    ctx_legacy = EVP_MD_CTX_new();

    if (ctx_current == NULL || ctx_legacy == NULL) {
        goto end;
    }

    EVP_DigestInit(ctx_current, EVP_md5());
    EVP_DigestInit(ctx_legacy, EVP_md5());

    /* Same framing as MergeAppendFile(): "!<size> <basename>\n" followed by the content. */
    snprintf(entry, sizeof(entry), "!%ld ar.conf\n", (long)ar_conf_length);

    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
        EVP_DigestUpdate(ctx_current, buf, n);

        if (header_done) {
            EVP_DigestUpdate(ctx_legacy, buf, n);
            continue;
        }

        char *newline = memchr(buf, '\n', n);

        if (newline == NULL) {
            EVP_DigestUpdate(ctx_legacy, buf, n);
            continue;
        }

        size_t head = (size_t)(newline - buf) + 1;

        EVP_DigestUpdate(ctx_legacy, buf, head);
        EVP_DigestUpdate(ctx_legacy, entry, strlen(entry));
        EVP_DigestUpdate(ctx_legacy, ar_conf, ar_conf_length);
        EVP_DigestUpdate(ctx_legacy, buf + head, n - head);
        header_done = true;
    }

    if (ferror(fp) || !header_done) {
        goto end;
    }

    md5_hex(ctx_current, current);
    md5_hex(ctx_legacy, legacy);
    retval = 0;

end:
    EVP_MD_CTX_free(ctx_current);
    EVP_MD_CTX_free(ctx_legacy);
    fclose(fp);

    if (retval != 0) {
        memset(current, 0, sizeof(os_md5));
        memset(legacy, 0, sizeof(os_md5));
    }

    return retval;
}
