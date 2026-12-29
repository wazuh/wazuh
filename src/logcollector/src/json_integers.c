/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <math.h>
#include "shared.h"
#include "json_integers.h"

/* Every integer of up to this many digits is exact in a double, and cJSON prints it as an integer */
#define MAX_EXACT_DIGITS 15
#define MIN_LONG_INTEGER 1e15

/* Whether any number is as large as an integer of more than MAX_EXACT_DIGITS digits */
static bool has_large_number(const cJSON * item) {
    if (cJSON_IsNumber(item) && fabs(item->valuedouble) >= MIN_LONG_INTEGER) {
        return true;
    }

    for (const cJSON * child = item->child; child; child = child->next) {
        if (has_large_number(child)) {
            return true;
        }
    }

    return false;
}

/* Skip a string. The text points to its opening quote */
static const char * skip_string(const char * text) {
    for (text++; *text && *text != '"'; text++) {
        if (*text == '\\' && text[1]) {
            text++;
        }
    }

    return *text ? text + 1 : text;
}

/* Find the next number, leaving out the digits inside strings */
static const char * find_number(const char * text) {
    while (*text && *text != '-' && !isdigit((unsigned char) *text)) {
        text = *text == '"' ? skip_string(text) : text + 1;
    }

    return text;
}

/* Whether a number is an integer, valid in JSON, that cJSON may print with other digits */
static bool is_long_integer(const char * number, size_t length) {
    const char * digits = *number == '-' ? number + 1 : number;
    size_t count = strspn(digits, "0123456789");

    return count > MAX_EXACT_DIGITS && *digits != '0' && digits + count == number + length;
}

/* Visit the values in the order they are written, so each number is the next one in the text. Returns the text after
 * the last number visited. The depth is limited by cJSON when it parses. */
static const char * keep_integers(cJSON * item, const char * text) {
    if (cJSON_IsNumber(item)) {
        const char * number = find_number(text);
        size_t length = strspn(number, "0123456789+-.eE");

        if (is_long_integer(number, length)) {
            item->valuestring = w_strndup(number, length);
            item->type = cJSON_Raw;
        }

        return number + length;
    }

    for (cJSON * child = item->child; child; child = child->next) {
        text = keep_integers(child, text);
    }

    return text;
}

void w_json_keep_integers(cJSON * root, const char * text) {
    if (has_large_number(root)) {
        keep_integers(root, text);
    }
}
