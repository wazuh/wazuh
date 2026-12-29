/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"
#include "json_nul.h"

#define ESCAPED_NUL           "\\u0000"
#define UNICODE_ESCAPE_LENGTH (sizeof(ESCAPED_NUL) - 1)

/* Bytes that are never part of valid UTF-8 */
static const char MARKS[] = "\xFF\xFE\xFD\xFC\xFB\xFA\xF9\xF8\xF7\xF6\xF5\xC1\xC0";

static bool is_in_labels(char mark, const wlabel_t * labels) {
    for (int i = 0; labels && labels[i].key; i++) {
        if (strchr(labels[i].key, mark) || strchr(labels[i].value, mark)) {
            return true;
        }
    }

    return false;
}

/* Returns '\0' if every mark is taken */
static char find_free_mark(const char * text, const wlabel_t * labels) {
    const char * mark = MARKS;

    while (*mark && (strchr(text, *mark) || is_in_labels(*mark, labels))) {
        mark++;
    }

    return *mark;
}

/* Length of the character or escape at the start of the text. An escape is one unit: the second backslash of an escaped
 * one does not start another. cJSON takes the four characters after \u without checking them. */
static size_t sequence_length(const char * text) {
    if (*text != '\\') {
        return 1;
    }

    return text[1] == 'u' ? UNICODE_ESCAPE_LENGTH : 2;
}

char * w_json_hide_nuls(const char * text, const wlabel_t * labels, char * mark) {
    char * hidden;
    char * out;
    char free_mark;

    if (!strstr(text, ESCAPED_NUL) || (free_mark = find_free_mark(text, labels)) == '\0') {
        return NULL;
    }

    os_malloc(strlen(text) + 1, hidden);
    out = hidden;

    while (*text) {
        if (strncmp(text, ESCAPED_NUL, UNICODE_ESCAPE_LENGTH) == 0) {
            *out++ = free_mark;
            text += UNICODE_ESCAPE_LENGTH;
            continue;
        }

        size_t length = strnlen(text, sequence_length(text));
        memcpy(out, text, length);
        out += length;
        text += length;
    }

    *out = '\0';
    *mark = free_mark;
    return hidden;
}

char * w_json_restore_nuls(const char * text, char mark) {
    size_t length = strlen(text);
    size_t nuls = 0;
    char * restored;
    char * out;

    for (const char * found = strchr(text, mark); found; found = strchr(found + 1, mark)) {
        nuls++;
    }

    os_malloc(length + nuls * (UNICODE_ESCAPE_LENGTH - 1) + 1, restored);
    out = restored;

    for (; *text; text++) {
        if (*text == mark) {
            memcpy(out, ESCAPED_NUL, UNICODE_ESCAPE_LENGTH);
            out += UNICODE_ESCAPE_LENGTH;
        } else {
            *out++ = *text;
        }
    }

    *out = '\0';
    return restored;
}
