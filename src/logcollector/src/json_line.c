/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"
#include "json_line.h"
#include "json_integers.h"
#include "json_nul.h"

/* Configured labels take precedence over members of the same name in the log line */
static void set_labels(cJSON * object, const wlabel_t * labels) {
    for (int i = 0; labels && labels[i].key; i++) {
        W_JSON_RemoveField(object, labels[i].key);
    }

    for (int i = 0; labels && labels[i].key; i++) {
        W_JSON_AddField(object, labels[i].key, labels[i].value);
    }
}

/* Returns NULL if the text does not start with a JSON object */
static char * rebuild_object(const char * text, const wlabel_t * labels) {
    const char * json_err;
    char * rebuilt = NULL;
    cJSON * object = cJSON_ParseWithOpts(text, &json_err, 0);

    if (cJSON_IsObject(object)) {
        w_json_keep_integers(object, text);
        set_labels(object, labels);
        rebuilt = cJSON_PrintUnformatted(object);
    }

    cJSON_Delete(object);
    return rebuilt;
}

char * w_json_line_to_event(const char * line, const wlabel_t * labels) {
    char mark;
    char * hidden = w_json_hide_nuls(line, labels, &mark);

    if (!hidden) {
        return rebuild_object(line, labels);
    }

    char * event = NULL;
    char * rebuilt = rebuild_object(hidden, labels);

    if (rebuilt) {
        event = w_json_restore_nuls(rebuilt, mark);
    }

    free(rebuilt);
    free(hidden);
    return event;
}
