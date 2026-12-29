/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef JSON_NUL_H
#define JSON_NUL_H

#include "labels_op.h"

/**
 * @brief Replace the escaped NULs of a JSON text with a byte that stands for them
 *
 * cJSON holds names and strings as C strings, which end at the first NUL. The byte is never part of valid UTF-8, and it
 * is in neither the text nor the labels.
 *
 * @param text JSON text
 * @param labels Labels to be added to the JSON. It may be NULL
 * @param mark Byte that stands for a NUL, set only when the function returns a text
 * @return Copy of the text to be freed by the caller. NULL if there is nothing to replace, or no byte is free for it
 */
char * w_json_hide_nuls(const char * text, const wlabel_t * labels, char * mark);

/**
 * @brief Put back the escaped NULs that w_json_hide_nuls() replaced
 *
 * @param text JSON text
 * @param mark Byte that stands for a NUL
 * @return Copy of the text to be freed by the caller
 */
char * w_json_restore_nuls(const char * text, char mark);

#endif /* JSON_NUL_H */
