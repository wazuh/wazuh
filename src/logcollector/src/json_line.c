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

/* Configured labels take precedence over members of the same name in the log line */
static void set_labels(cJSON * object, const wlabel_t * labels) {
    for (int i = 0; labels && labels[i].key; i++) {
        W_JSON_RemoveField(object, labels[i].key);
    }

    for (int i = 0; labels && labels[i].key; i++) {
        W_JSON_AddField(object, labels[i].key, labels[i].value);
    }
}

char * w_json_line_to_event(const char * line, const wlabel_t * labels) {
    const char * json_err;
    char * event = NULL;
    cJSON * object = cJSON_ParseWithOpts(line, &json_err, 0);

    if (cJSON_IsObject(object)) {
        w_json_keep_integers(object, line);
        set_labels(object, labels);
        event = cJSON_PrintUnformatted(object);
    }

    cJSON_Delete(object);
    return event;
}
