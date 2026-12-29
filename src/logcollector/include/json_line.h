/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef JSON_LINE_H
#define JSON_LINE_H

#include "labels_op.h"

/**
 * @brief Build the event sent for a line of a json log
 *
 * @param line Line read from the log, without its line break
 * @param labels Labels configured for the log, which take precedence over members of the same name. It may be NULL
 * @return Text of the JSON object in one line and without whitespace, to be freed by the caller. NULL if the line does
 *         not start with a JSON object
 */
char * w_json_line_to_event(const char * line, const wlabel_t * labels);

#endif /* JSON_LINE_H */
