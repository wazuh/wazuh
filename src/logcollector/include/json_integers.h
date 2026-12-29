/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef JSON_INTEGERS_H
#define JSON_INTEGERS_H

#include <cJSON.h>

/**
 * @brief Make the long integers of a parsed JSON print with the digits they were written with
 *
 * cJSON holds a number as a double, which cannot represent every integer of more than 15 digits.
 *
 * @param root Value that cJSON parsed from text, not modified since then
 * @param text Text the value was parsed from
 */
void w_json_keep_integers(cJSON * root, const char * text);

#endif /* JSON_INTEGERS_H */
